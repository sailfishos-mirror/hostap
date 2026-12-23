# RADIUS/TLS (RadSec) server tests
# Copyright (c) Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import hashlib
import hmac
import logging
logger = logging.getLogger()
import os
import select
import socket
import ssl
import struct
import time

import hostapd
import hwsim_utils
from utils import *
from test_ap_eap import check_check_cert_subject_support, check_hlr_auc_gw_support

RADSEC_PORT = 2083

def radsec_server_params():
    return {"ssid": "as", "beacon_int": "2000",
            "radius_server_clients": "auth_serv/radius_clients.conf",
            "radius_server_auth_port": "0",
            "radius_server_tls_port": str(RADSEC_PORT),
            "radius_server_tls_ca_cert": "auth_serv/ca.pem",
            "radius_server_tls_server_cert": "auth_serv/server.pem",
            "radius_server_tls_private_key": "auth_serv/server.key",
            "eap_server": "1",
            "eap_user_file": "auth_serv/eap_user.conf",
            "ca_cert": "auth_serv/ca.pem",
            "server_cert": "auth_serv/server.pem",
            "private_key": "auth_serv/server.key"}

def radsec_client_params(params, acct=True, cert="auth_serv/user",
                         addr="127.0.0.1"):
    for s in ["auth", "acct"] if acct else ["auth"]:
        params[s + '_server_addr'] = addr
        params[s + '_server_port'] = str(RADSEC_PORT)
        params[s + '_server_type'] = "TLS"
        params[s + '_server_shared_secret'] = "radsec"
        params[s + '_server_ca_cert'] = "auth_serv/ca.pem"
        params[s + '_server_client_cert'] = cert + ".pem"
        params[s + '_server_private_key'] = cert + ".key"
    return params

def radsec_ap(apdev, **kwargs):
    params = hostapd.wpa2_eap_params(ssid="radsec")
    return hostapd.add_ap(apdev, radsec_client_params(params, **kwargs))

def radsec_connect(dev, wait_connect=True):
    dev.connect("radsec", key_mgmt="WPA-EAP", eap="TTLS",
                identity="user", anonymous_identity="ttls",
                password="password", ca_cert="auth_serv/ca.pem",
                phase2="autheap=GTC", scan_freq="2412",
                wait_connect=wait_connect)

def server_mib(srv):
    return srv.get_mib(param="radius_server")

def wait_server_mib(srv, field, value):
    for i in range(50):
        mib = server_mib(srv)
        if int(mib[field]) >= value:
            return mib
        time.sleep(0.1)
    raise Exception("Unexpected RADIUS server MIB value: %s=%s (expected %d)" %
                    (field, mib[field], value))

def check_no_requests(srv):
    mib = server_mib(srv)
    for f in ["radiusAuthServTotalAccessRequests",
              "radiusAccServTotalRequests"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected request processed: %s=%s" %
                            (f, mib[f]))

def test_radsec_server(dev, apdev):
    """RADIUS/TLS server and client in hostapd"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = radsec_ap(apdev[0])
    radsec_connect(dev[0])
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    # Second EAP authentication through the already established connection
    radsec_connect(dev[1])
    hapd.wait_sta()

    # Accounting-On and two Accounting-Request/Start
    mib = wait_server_mib(srv, "radiusAccServTotalResponses", 3)
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    # Accounting-Request/Stop
    mib = wait_server_mib(srv, "radiusAccServTotalResponses", 4)

    if int(mib["radiusAuthServTotalAccessAccepts"]) != 2:
        raise Exception("Unexpected number of Access-Accept messages: " +
                        mib["radiusAuthServTotalAccessAccepts"])
    for f in ["radiusAuthServTotalBadAuthenticators",
              "radiusAuthServTotalMalformedAccessRequests",
              "radiusAuthServTotalUnknownTypes",
              "radiusAccServTotalBadAuthenticators",
              "radiusAccServTotalMalformedRequests"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected server counter: %s=%s" % (f, mib[f]))

    mib = hapd.get_mib()
    for f in ["radiusAuthClientAccessRetransmissions",
              "radiusAuthClientBadAuthenticators",
              "radiusAccClientRetransmissions",
              "radiusAccClientBadAuthenticators"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected client counter: %s=%s" % (f, mib[f]))

def test_radsec_server_macacl(dev, apdev):
    """RADIUS/TLS server and MAC ACL"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    params = {"ssid": "radsec", "macaddr_acl": "2"}
    hapd = hostapd.add_ap(apdev[0], radsec_client_params(params, acct=False))
    dev[0].connect("radsec", key_mgmt="NONE", scan_freq="2412")
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)

def test_radsec_server_and_udp(dev, apdev):
    """RADIUS/TLS and RADIUS/UDP clients with the same server"""
    params = radsec_server_params()
    params["radius_server_auth_port"] = "18127"
    srv = hostapd.add_ap(apdev[1], params)

    radsec_ap(apdev[0])
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    hostapd.remove_bss(apdev[0])

    params = hostapd.wpa2_eap_params(ssid="radius-udp")
    params['auth_server_port'] = "18127"
    hostapd.add_ap(apdev[0], params)
    dev[1].connect("radius-udp", key_mgmt="WPA-EAP", eap="TTLS",
                   identity="user", anonymous_identity="ttls",
                   password="password", ca_cert="auth_serv/ca.pem",
                   phase2="autheap=GTC", scan_freq="2412")
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 2)

def test_radsec_server_restart(dev, apdev):
    """RADIUS/TLS server restart and client reconnection"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = radsec_ap(apdev[0])
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAccServTotalResponses", 2)
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    wait_server_mib(srv, "radiusAccServTotalResponses", 3)

    srv.disable()
    ev = srv.wait_event(["AP-DISABLED"], timeout=10)
    if ev is None:
        raise Exception("RADIUS server not stopped")
    srv.enable()
    ev = srv.wait_event(["AP-ENABLED", "AP-DISABLED"], timeout=10)
    if ev is None or "AP-ENABLED" not in ev:
        raise Exception("RADIUS server could not be restarted")

    radsec_connect(dev[0])
    # The counters are initialized when the server is started
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)
    wait_server_mib(srv, "radiusAccServTotalResponses", 1)

def run_radsec_server_reject(dev, apdev, server_params={}, **kwargs):
    params = radsec_server_params()
    params.update(server_params)
    srv = hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0], **kwargs)
    radsec_connect(dev[0], wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED"], timeout=10)
    if ev is None:
        raise Exception("EAP authentication not started")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-PROPOSED-METHOD",
                            "CTRL-EVENT-CONNECTED"], timeout=5)
    if ev is not None:
        raise Exception("Unexpected response from RADIUS server: " + ev)
    check_no_requests(srv)

def test_radsec_server_untrusted_client(dev, apdev):
    """RADIUS/TLS server and client certificate from an untrusted CA"""
    run_radsec_server_reject(dev, apdev, cert="auth_serv/rsa3072-user")

def test_radsec_server_unknown_client_addr(dev, apdev):
    """RADIUS/TLS server and unknown client address"""
    params = {"radius_server_clients": "auth_serv/radius_clients_none.conf"}
    run_radsec_server_reject(dev, apdev, server_params=params)

def test_radsec_server_client_subject_mismatch(dev, apdev):
    """RADIUS/TLS server and client certificate subject mismatch"""
    check_check_cert_subject_support(dev[0])
    params = {"radius_server_tls_check_cert_subject": "C=FI/O=w1.fi/CN=AP*"}
    run_radsec_server_reject(dev, apdev, server_params=params)

def test_radsec_server_client_subject_match(dev, apdev):
    """RADIUS/TLS server and client certificate subject match"""
    check_check_cert_subject_support(dev[0])
    params = radsec_server_params()
    params["radius_server_tls_check_cert_subject"] = "C=FI/O=w1.fi/CN=Test*"
    hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0])
    radsec_connect(dev[0])

def test_radsec_server_invalid_config(dev, apdev):
    """RADIUS/TLS server and invalid configuration"""
    for field, value in [("radius_server_tls_ca_cert", None),
                         ("radius_server_tls_server_cert", None),
                         ("radius_server_tls_private_key", None),
                         ("radius_server_tls_ca_cert",
                          "auth_serv/does-not-exist.pem"),
                         ("radius_server_tls_private_key",
                          "auth_serv/user.key")]:
        params = radsec_server_params()
        if value:
            params[field] = value
        else:
            del params[field]
        srv = hostapd.add_ap(apdev[1], params, no_enable=True)
        if "FAIL" not in srv.request("ENABLE"):
            raise Exception("Invalid configuration accepted: %s=%s" %
                            (field, value))
        hostapd.remove_bss(apdev[1])

    srv = hostapd.add_ap(apdev[1], radsec_server_params(), no_enable=True)
    for cmd in ["radius_server_tls_port -1", "radius_server_tls_port 65536",
                "radius_server_tls_check_cert_subject "]:
        if "FAIL" not in srv.request("SET " + cmd):
            raise Exception("Invalid value accepted: " + cmd)

class RadSecClient:
    """RADIUS/TLS client that controls how its requests are split into TLS
    records and TCP segments"""
    def __init__(self, cert="auth_serv/user", tls_version=None, rcvbuf=None,
                 handshake=True):
        self.stream = b''
        self.id = 0
        self.pending = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if rcvbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.settimeout(5)
        self.sock.connect(("127.0.0.1", RADSEC_PORT))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.load_verify_locations("auth_serv/ca.pem")
        if cert:
            ctx.load_cert_chain(cert + ".pem", cert + ".key")
        if tls_version:
            ctx.minimum_version = tls_version
            ctx.maximum_version = tls_version
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = ctx.wrap_bio(self.incoming, self.outgoing)
        if handshake:
            self.handshake()
            self.flush()

    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        self.sock.close()

    def flush(self):
        data = self.outgoing.read()
        if data:
            self.sock.sendall(data)

    def handshake(self):
        """Run TLS handshake, but leave the last message to be sent"""
        while True:
            try:
                self.tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                self.flush()
                self.recv()

    def recv(self):
        data = self.sock.recv(4096)
        if not data:
            raise ConnectionResetError("Connection closed by the server")
        self.incoming.write(data)

    def acct_req(self, secret=b"radsec"):
        self.id = (self.id + 1) % 256
        attrs = struct.pack('>BBL', 40, 6, 1) # Acct-Status-Type = Start
        hdr = struct.pack('>BBH', 4, self.id, 20 + len(attrs))
        auth = hashlib.md5(hdr + 16 * b'\x00' + attrs + secret).digest()
        self.pending[self.id] = auth
        return hdr + auth + attrs

    def access_req(self, user, proxy_state=0):
        self.id = (self.id + 1) % 256
        auth = os.urandom(16)
        attrs = struct.pack('BB', 1, 2 + len(user)) + user
        attrs += proxy_state * (struct.pack('BB', 33, 255) + 253 * b'P')
        msg_auth = struct.pack('BB', 80, 18)
        hdr = struct.pack('>BBH', 1, self.id, 20 + len(attrs) + 18)
        req = hdr + auth + attrs + msg_auth
        digest = hmac.new(b"radsec", req + 16 * b'\x00', hashlib.md5).digest()
        self.pending[self.id] = auth
        return req + digest

    def process(self):
        """Process received responses and return the number of them"""
        while True:
            try:
                data = self.tls.read(4096)
            except ssl.SSLWantReadError:
                break
            if not data:
                raise ConnectionResetError("TLS connection closed")
            self.stream += data
        count = 0
        while len(self.stream) >= 20:
            length = struct.unpack('>H', self.stream[2:4])[0]
            if len(self.stream) < length:
                break
            resp = self.stream[0:length]
            self.stream = self.stream[length:]
            req_auth = self.pending.pop(resp[1])
            digest = hashlib.md5(resp[0:4] + req_auth + resp[20:] +
                                 b"radsec").digest()
            if digest != resp[4:20]:
                raise Exception("Invalid Response Authenticator")
            count += 1
        return count

    def wait_responses(self, num):
        count = self.process()
        while count < num:
            self.recv()
            count += self.process()
        if count != num or self.pending:
            raise Exception("Unexpected number of responses")

    def wait_closed(self, timeout=5):
        self.sock.settimeout(timeout)
        try:
            while True:
                self.recv()
                if self.process():
                    raise Exception("Unexpected response")
        except (ConnectionResetError, ssl.SSLError):
            return
        except socket.timeout:
            raise Exception("Connection not closed by the server")

def run_radsec_server_stream(apdev, tls_version):
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    with RadSecClient(tls_version=tls_version, handshake=False) as c:
        logger.info("Requests in the same segment with TLS handshake message")
        c.handshake()
        if tls_version == ssl.TLSVersion.TLSv1_2:
            c.flush()
        c.tls.write(c.acct_req())
        c.tls.write(c.acct_req())
        c.flush()
        c.wait_responses(2)

        logger.info("Separate records in a single segment")
        c.tls.write(c.acct_req())
        c.tls.write(c.acct_req())
        c.tls.write(c.acct_req())
        c.flush()
        c.wait_responses(3)

        logger.info("Multiple messages in a single record")
        c.tls.write(c.acct_req() + c.acct_req() + c.acct_req())
        c.flush()
        c.wait_responses(3)

        logger.info("Message split into multiple records and segments")
        for cut in [1, 3, 19, 20, 25]:
            req = c.acct_req()
            c.tls.write(req[0:cut])
            c.flush()
            time.sleep(0.05)
            c.tls.write(req[cut:])
            c.flush()
            c.wait_responses(1)

        logger.info("Record split into multiple segments")
        c.tls.write(c.acct_req())
        data = c.outgoing.read()
        for i in range(0, len(data), 10):
            c.sock.sendall(data[i:i + 10])
            time.sleep(0.01)
        c.wait_responses(1)

        logger.info("End of a message and start of the next one in a record")
        req = c.acct_req() + c.acct_req()
        c.tls.write(req[0:15])
        c.flush()
        time.sleep(0.05)
        c.tls.write(req[15:40])
        c.flush()
        time.sleep(0.05)
        c.tls.write(req[40:])
        c.flush()
        c.wait_responses(2)

    mib = server_mib(srv)
    if int(mib["radiusAccServTotalRequests"]) != 16 or \
       int(mib["radiusAccServTotalResponses"]) != 16:
        raise Exception("Unexpected number of requests/responses: %s/%s" %
                        (mib["radiusAccServTotalRequests"],
                         mib["radiusAccServTotalResponses"]))

def test_radsec_server_stream(dev, apdev):
    """RADIUS/TLS server and requests coalesced and split (TLS 1.3)"""
    run_radsec_server_stream(apdev, ssl.TLSVersion.TLSv1_3)

def test_radsec_server_stream_tls12(dev, apdev):
    """RADIUS/TLS server and requests coalesced and split (TLS 1.2)"""
    run_radsec_server_stream(apdev, ssl.TLSVersion.TLSv1_2)

def test_radsec_server_no_client_cert(dev, apdev):
    """RADIUS/TLS server and client without a certificate"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    # The client completes TLS 1.3 handshake before the server has checked the
    # client certificate.
    with RadSecClient(cert=None, tls_version=ssl.TLSVersion.TLSv1_3,
                      handshake=False) as c:
        c.handshake()
        c.tls.write(c.acct_req())
        c.flush()
        c.wait_closed()
    try:
        with RadSecClient(cert=None, tls_version=ssl.TLSVersion.TLSv1_2):
            pass
        raise Exception("TLS handshake completed without a certificate")
    except (ConnectionResetError, ssl.SSLError):
        pass
    check_no_requests(srv)

def test_radsec_server_invalid_msg(dev, apdev):
    """RADIUS/TLS server closing the connection on invalid messages"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    with RadSecClient() as valid:
        for txt, msg in [("Too short Length", struct.pack('>BBH', 4, 1, 19)),
                         ("Zero Length", struct.pack('>BBH', 4, 1, 0)),
                         ("Too long Length", struct.pack('>BBH', 4, 1, 4097))]:
            logger.info(txt)
            with RadSecClient() as c:
                c.tls.write(msg + 16 * b'\x00')
                c.flush()
                c.wait_closed()
        check_no_requests(srv)

        logger.info("Malformed attributes")
        for code in [1, 4]:
            with RadSecClient() as c:
                c.tls.write(struct.pack('>BBH', code, 1, 22) + 16 * b'\x00' +
                            struct.pack('BB', 40, 0))
                c.flush()
                c.wait_closed()
        check_no_requests(srv)

        logger.info("Incorrect shared secret")
        with RadSecClient() as c:
            # The second message is not processed
            c.tls.write(c.acct_req(secret=b"radius") + c.acct_req())
            c.flush()
            c.wait_closed()
        with RadSecClient() as c:
            req = c.access_req(b"user")
            c.tls.write(req[0:-1] + bytes([req[-1] ^ 1]))
            c.flush()
            c.wait_closed()

        logger.info("Data that is not TLS")
        with RadSecClient(handshake=False) as c:
            c.sock.sendall(c.acct_req())
            c.wait_closed()
        with RadSecClient() as c:
            c.sock.sendall(100 * b'\x00')
            c.wait_closed()

        # Unknown code is ignored without closing the connection and other
        # connections are not affected by the errors.
        valid.tls.write(struct.pack('>BBH', 255, 1, 20) + 16 * b'\x00')
        valid.tls.write(valid.acct_req())
        valid.flush()
        valid.wait_responses(1)

    mib = server_mib(srv)
    for f, val in [("radiusAuthServTotalMalformedAccessRequests", 1),
                   ("radiusAuthServTotalBadAuthenticators", 1),
                   ("radiusAuthServTotalUnknownTypes", 1),
                   ("radiusAccServTotalMalformedRequests", 1),
                   ("radiusAccServTotalBadAuthenticators", 1),
                   ("radiusAccServTotalRequests", 2),
                   ("radiusAccServTotalResponses", 1)]:
        if int(mib[f]) != val:
            raise Exception("Unexpected server counter: %s=%s (expected %d)" %
                            (f, mib[f], val))

def test_radsec_server_handshake_timeout(dev, apdev):
    """RADIUS/TLS server and TLS handshake timeout"""
    hostapd.add_ap(apdev[1], radsec_server_params())
    with RadSecClient() as valid:
        with RadSecClient(handshake=False) as c:
            start = time.time()
            c.wait_closed(timeout=15)
            elapsed = time.time() - start
            logger.info("Connection closed after %f seconds" % elapsed)
            if elapsed < 5:
                raise Exception("Connection closed too early")
        # A connection with completed handshake remains open
        time.sleep(1)
        valid.tls.write(valid.acct_req())
        valid.flush()
        valid.wait_responses(1)

def test_radsec_server_blocked_tx(dev, apdev, test_params):
    """RADIUS/TLS server and client not reading responses"""
    require_under_vm()
    fname = "/proc/sys/net/ipv4/tcp_wmem"
    with open(fname, "r") as f:
        orig = f.read()
    try:
        # Use small socket buffers to fill them with fewer messages
        with open(fname, "w") as f:
            f.write("4096 8192 8192")
        run_radsec_server_blocked_tx(apdev, test_params)
    finally:
        with open(fname, "w") as f:
            f.write(orig)

def run_radsec_server_blocked_tx(apdev, test_params):
    user_file = test_params['prefix'] + '.eap_user'
    with open(user_file, 'w') as f:
        f.write('"user" TTLS\n')
    params = radsec_server_params()
    params["eap_user_file"] = user_file
    srv = hostapd.add_ap(apdev[1], params)

    with RadSecClient(rcvbuf=4096) as c:
        # Access-Reject includes a copy of the Proxy-State attributes
        num = 100
        for i in range(num):
            c.tls.write(c.access_req(b"unknown", proxy_state=15))
        data = c.outgoing.read()

        c.sock.setblocking(False)
        while data:
            r, w, x = select.select([], [c.sock], [], 1)
            if not w:
                break
            data = data[c.sock.send(data):]
        if not data:
            raise Exception("Server did not stop reading requests")
        rejects = int(server_mib(srv)["radiusAuthServTotalAccessRejects"])
        logger.info("%d bytes not sent, %d rejects" % (len(data), rejects))
        if rejects >= num:
            raise Exception("All requests processed")

        count = 0
        while count < num:
            r, w, x = select.select([c.sock], [c.sock] if data else [], [], 5)
            if not r and not w:
                raise Exception("Timeout while waiting for responses")
            if w:
                data = data[c.sock.send(data):]
            if r:
                c.recv()
                count += c.process()

def test_radsec_server_ipv6(dev, apdev):
    """RADIUS/TLS server and IPv6"""
    params = radsec_server_params()
    params["radius_server_ipv6"] = "1"
    params["radius_server_clients"] = "auth_serv/radius_clients_ipv6.conf"
    srv = hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0], addr="::1")
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAccServTotalResponses", 2)

def run_radius_server_unknown_user(dev, apdev, test_params, tls):
    user_file = test_params['prefix'] + '.eap_user'
    with open(user_file, 'w') as f:
        f.write('"user" TTLS\n')
    params = radsec_server_params()
    params["radius_server_ipv6"] = "1"
    params["radius_server_clients"] = "auth_serv/radius_clients_ipv6.conf"
    params["eap_user_file"] = user_file
    if not tls:
        params["radius_server_auth_port"] = "18127"
    hostapd.add_ap(apdev[1], params)

    if tls:
        hapd = radsec_ap(apdev[0], addr="::1")
    else:
        params = hostapd.wpa2_eap_params(ssid="radsec")
        params['auth_server_addr'] = "::1"
        params['auth_server_port'] = "18127"
        hapd = hostapd.add_ap(apdev[0], params)
    radsec_connect(dev[0], wait_connect=False)
    # Access-Reject results in immediate disconnection
    ev = dev[0].wait_event(["CTRL-EVENT-DISCONNECTED"], timeout=2)
    if ev is None or "reason=23" not in ev:
        raise Exception("Authentication failure not reported")
    if int(hapd.get_mib()["radiusAuthClientAccessRejects"]) < 1:
        raise Exception("Access-Reject not received")

def test_radsec_server_ipv6_unknown_user(dev, apdev, test_params):
    """RADIUS/TLS server, IPv6, and Access-Reject for an unknown user"""
    run_radius_server_unknown_user(dev, apdev, test_params, True)

def test_radius_server_ipv6_unknown_user(dev, apdev, test_params):
    """RADIUS/UDP server, IPv6, and Access-Reject for an unknown user"""
    run_radius_server_unknown_user(dev, apdev, test_params, False)

def radsec_connect_aka(dev, wait_connect=True):
    dev.connect("radsec", key_mgmt="WPA-EAP", eap="AKA",
                identity="0232010000000000",
                password="90dca4eda45b53cf0f12d7c9c3bc6a89:cb9cccc4b9258e6dca4760379fb82581:000000000123",
                scan_freq="2412", wait_connect=wait_connect)

def test_radsec_server_eap_pending(dev, apdev):
    """RADIUS/TLS server and pending EAP processing"""
    check_hlr_auc_gw_support()
    params = radsec_server_params()
    params["eap_sim_db"] = "unix:/tmp/hlr_auc_gw.sock"
    hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0])
    radsec_connect_aka(dev[0])

def test_radsec_server_eap_pending_close(dev, apdev, test_params):
    """RADIUS/TLS connection closed during pending EAP processing"""
    fname = "/tmp/radsec-hlr.sock"
    if os.path.exists(fname):
        os.unlink(fname)
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as hlr:
        hlr.bind(fname)
        hlr.settimeout(10)
        try:
            run_radsec_server_eap_pending_close(dev, apdev, hlr, fname)
        finally:
            os.unlink(fname)

def run_radsec_server_eap_pending_close(dev, apdev, hlr, fname):
    params = radsec_server_params()
    params["eap_sim_db"] = "unix:" + fname
    params["eap_sim_db_timeout"] = "10"
    srv = hostapd.add_ap(apdev[1], params)
    hapd = radsec_ap(apdev[0])
    radsec_connect_aka(dev[0], wait_connect=False)
    req, addr = hlr.recvfrom(1000)
    logger.info("HLR request: " + str(req))
    if not req.startswith(b"AKA-REQ-AUTH "):
        raise Exception("Unexpected HLR/AuC request")
    challenges = int(server_mib(srv)["radiusAuthServTotalAccessChallenges"])

    # Close the RADIUS/TLS connection before replying
    hapd.disable()
    dev[0].request("REMOVE_NETWORK all")
    time.sleep(0.1)
    imsi = req.split(b' ')[1]
    hlr.sendto(b"AKA-RESP-AUTH " + imsi + b" " + 32 * b"1" + b" " +
               32 * b"2" + b" " + 32 * b"3" + b" " + 32 * b"4" + b" " +
               16 * b"5", addr)
    time.sleep(0.1)
    mib = server_mib(srv)
    if int(mib["radiusAuthServTotalAccessChallenges"]) != challenges:
        raise Exception("Pending request processed after connection was closed")

    # The server is still operational
    with RadSecClient() as c:
        c.tls.write(c.acct_req())
        c.flush()
        c.wait_responses(1)
