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
import subprocess
import time

import hostapd
import hwsim_utils
from utils import *
from test_ap_eap import check_check_cert_subject_support, check_hlr_auc_gw_support, check_domain_match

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
                         addr="127.0.0.1", domain_match=None):
    for s in ["auth", "acct"] if acct else ["auth"]:
        params[s + '_server_addr'] = addr
        params[s + '_server_port'] = str(RADSEC_PORT)
        params[s + '_server_type'] = "TLS"
        params[s + '_server_shared_secret'] = "radsec"
        params[s + '_server_ca_cert'] = "auth_serv/ca.pem"
        params[s + '_server_client_cert'] = cert + ".pem"
        params[s + '_server_private_key'] = cert + ".key"
        if domain_match:
            params[s + '_server_domain_match'] = domain_match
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
        self.responses = []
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

    def acct_req(self, secret=b"radsec", extra=b''):
        self.id = (self.id + 1) % 256
        attrs = struct.pack('>BBL', 40, 6, 1) # Acct-Status-Type = Start
        attrs += extra
        hdr = struct.pack('>BBH', 4, self.id, 20 + len(attrs))
        auth = hashlib.md5(hdr + 16 * b'\x00' + attrs + secret).digest()
        self.pending[self.id] = auth
        return hdr + auth + attrs

    def access_req(self, user, proxy_state=0, password=None):
        self.id = (self.id + 1) % 256
        auth = os.urandom(16)
        attrs = struct.pack('BB', 1, 2 + len(user)) + user
        if password:
            # User-Password (up to 16 octets)
            pad = hashlib.md5(b"radsec" + auth).digest()
            attrs += struct.pack('BB', 2, 18)
            attrs += bytes(a ^ b for a, b in zip(password.ljust(16, b'\x00'),
                                                 pad))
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
            self.responses.append(resp)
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

def test_radsec_server_acct_proxy_state(dev, apdev):
    """RADIUS/TLS server and Proxy-State in Accounting-Request"""
    hostapd.add_ap(apdev[1], radsec_server_params())
    proxy = struct.pack('BB', 33, 7) + b'first' + \
        struct.pack('BB', 33, 8) + b'second'
    with RadSecClient() as c:
        c.tls.write(c.acct_req(extra=proxy))
        c.flush()
        c.wait_responses(1)
        attrs = c.responses[0][20:]
        logger.info("Attributes in Accounting-Response: " + str(attrs))
        if attrs != proxy:
            raise Exception("Proxy-State attributes not copied")

def test_radsec_server_many_macacl(dev, apdev):
    """RADIUS/TLS server and large number of requests without EAP"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    user = b"020000000000"
    batch = 50
    # More than the maximum number of sessions (1000)
    count = 1100
    with RadSecClient() as c:
        logger.info("MAC ACL requests")
        for i in range(0, count, batch):
            for j in range(batch):
                c.tls.write(c.access_req(user, password=user))
            c.flush()
            c.wait_responses(batch)
        codes = [r[0] for r in c.responses]
        logger.info("Access-Accept %d, Access-Reject %d" %
                    (codes.count(2), codes.count(3)))
        if codes.count(2) != count:
            raise Exception("Not all MAC ACL requests were accepted")

    # Requests that match a user entry, but do not include EAP-Message, are
    # dropped
    with RadSecClient() as c:
        logger.info("Requests without EAP-Message")
        for i in range(0, count, batch):
            for j in range(batch):
                c.tls.write(c.access_req(b"user"))
            c.flush()
    wait_server_mib(srv, "radiusAuthServTotalPacketsDropped", count)

    with RadSecClient() as c:
        c.tls.write(c.access_req(user, password=user))
        c.flush()
        c.wait_responses(1)
        if c.responses[0][0] != 2:
            raise Exception("MAC ACL request not accepted after dropped requests")

def test_radsec_server_invalid_hs20_timestamp(dev, apdev):
    """RADIUS/TLS server and too short HS20-Timestamp"""
    hostapd.add_ap(apdev[1], radsec_server_params())
    params = hostapd.wpa2_eap_params(ssid="radsec")
    radsec_client_params(params, acct=False)
    # WFA VSA: HS20-Timestamp without the actual timestamp field
    params["radius_auth_req_attr"] = "26:x:00009f680802"
    hostapd.add_ap(apdev[0], params)
    radsec_connect(dev[0])

def test_radsec_server_reload_during_eap(dev, apdev, test_params):
    """RADIUS/TLS server configuration reload during EAP authentication"""
    prefix = test_params['prefix']
    user_file = prefix + '.eap_user'
    with open(user_file, 'w') as f:
        f.write('"ttls" TTLS\n')
        for i in range(10):
            f.write('radius_accept_attr=18:s:' + 200 * chr(65 + i) + '\n')
        f.write('"user" GTC "password" [2]\n')
        for i in range(10):
            f.write('radius_accept_attr=18:s:' + 200 * chr(75 + i) + '\n')
    params = radsec_server_params()
    params["eap_user_file"] = user_file
    conf = prefix + '.server.conf'
    with open(conf, 'w') as f:
        f.write("driver=nl80211\n")
        f.write("interface=%s\n" % apdev[1]['ifname'])
        f.write("ctrl_interface=/var/run/hostapd\n")
        f.write("hw_mode=g\nchannel=1\n")
        for field, value in params.items():
            f.write("%s=%s\n" % (field, value))

    # Use add_bss() since that makes hostapd remember the configuration file
    # name and reload the configuration from that file.
    srv = hostapd.add_bss(apdev[1], apdev[1]['ifname'], conf)
    for i in range(50):
        if srv.get_status_field("state") == "ENABLED":
            break
        time.sleep(0.1)
    radsec_ap(apdev[0], acct=False)
    dev[0].connect("radsec", key_mgmt="WPA-EAP", eap="TTLS",
                   identity="user", anonymous_identity="ttls",
                   ca_cert="auth_serv/ca.pem", phase2="autheap=GTC",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-REQ-PASSWORD", "CTRL-REQ-OTP"], timeout=10)
    if ev is None:
        raise Exception("Password request timed out")
    with open(conf, 'a') as f:
        f.write("ssid=as-reloaded\n")
    if "OK" not in srv.request("RELOAD_CONFIG"):
        raise Exception("RELOAD_CONFIG failed")
    if srv.get_status_field("ssid[0]") != "as-reloaded":
        raise Exception("Configuration file was not reloaded")
    field = ev.split(':')[0].split('-')[2]
    id = ev.split(':')[0].split('-')[-1]
    dev[0].request("CTRL-RSP-%s-%s:password" % (field, id))
    dev[0].wait_connected()
    if "PONG" not in srv.request("PING"):
        raise Exception("PING failed")

def radsec_backup_server(hapd, tls):
    """Configure an additional authentication and accounting server"""
    for s in ["auth", "acct"]:
        if tls:
            params = radsec_client_params({}, acct=True)
            for field, value in params.items():
                if field.startswith(s):
                    hapd.set(field, value)
        else:
            hapd.set(s + "_server_addr", "127.0.0.1")
            hapd.set(s + "_server_port", "1812" if s == "auth" else "1813")
            hapd.set(s + "_server_shared_secret", "radius")

def radsec_enable(hapd):
    hapd.enable()
    ev = hapd.wait_event(["AP-ENABLED", "AP-DISABLED"], timeout=30)
    if ev is None or "AP-ENABLED" not in ev:
        raise Exception("AP startup failed")

def test_radsec_client_failover_from_udp(dev, apdev):
    """RADIUS client failover from RADIUS/UDP server to RADIUS/TLS server"""
    require_under_vm()
    addr = "192.168.213.17"
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    subprocess.call(['ip', 'ro', 'replace', addr, 'dev', 'lo'])
    try:
        params = hostapd.wpa2_eap_params(ssid="radsec")
        for s in ["auth", "acct"]:
            params[s + "_server_addr"] = addr
            params[s + "_server_port"] = "18120"
            params[s + "_server_shared_secret"] = "testing"
        hapd = hostapd.add_ap(apdev[0], params, no_enable=True)
        radsec_backup_server(hapd, True)
        radsec_enable(hapd)
        subprocess.call(['ip', 'ro', 'replace', 'prohibit', addr])
        # Pending request is dropped on failover, so make the station retry
        dev[0].request("SET EAPOL::authPeriod 5")
        radsec_connect(dev[0], wait_connect=False)
        dev[0].wait_connected(timeout=30)
        mib = wait_server_mib(srv, "radiusAccServTotalResponses", 1)
        if int(mib["radiusAccServTotalBadAuthenticators"]) != 0:
            raise Exception("Accounting message with invalid authenticator")
    finally:
        dev[0].request("SET EAPOL::authPeriod 30")
        subprocess.call(['ip', 'ro', 'del', addr])

def test_radsec_client_failover_to_udp(dev, apdev):
    """RADIUS client failover from RADIUS/TLS server to RADIUS/UDP server"""
    require_under_vm()
    addr = "192.168.213.17"
    as_hapd = hostapd.Hostapd("as")
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    subprocess.call(['ip', 'addr', 'add', addr + '/32', 'dev', 'lo'])
    try:
        params = hostapd.wpa2_eap_params(ssid="radsec")
        hapd = hostapd.add_ap(apdev[0], radsec_client_params(params, addr=addr),
                              no_enable=True)
        radsec_backup_server(hapd, False)
        radsec_enable(hapd)
        radsec_connect(dev[0])
        wait_server_mib(srv, "radiusAccServTotalResponses", 2)

        # Stop the RADIUS/TLS server and prevent new connections
        srv.disable()
        time.sleep(0.5)
        subprocess.call(['ip', 'addr', 'del', addr + '/32', 'dev', 'lo'])
        subprocess.call(['ip', 'ro', 'replace', 'prohibit', addr])

        start = server_mib(as_hapd)
        radsec_connect(dev[1], wait_connect=False)
        dev[1].wait_connected(timeout=30)
        time.sleep(1)
        end = server_mib(as_hapd)
        for f in ["radiusAuthServMalformedAccessRequests",
                  "radiusAuthServBadAuthenticators",
                  "radiusAccServMalformedRequests",
                  "radiusAccServBadAuthenticators"]:
            f = f.replace("Serv", "ServTotal", 1)
            if start[f] != end[f]:
                raise Exception("Invalid message sent to the UDP server: " + f)
        if int(end["radiusAccServTotalResponses"]) <= \
           int(start["radiusAccServTotalResponses"]):
            raise Exception("No accounting message received by the UDP server")
    finally:
        subprocess.call(['ip', 'addr', 'del', addr + '/32', 'dev', 'lo'],
                        stderr=subprocess.DEVNULL)
        subprocess.call(['ip', 'ro', 'del', addr], stderr=subprocess.DEVNULL)

@long_duration_test
def test_radsec_client_failover_refused(dev, apdev):
    """RADIUS client failover from RADIUS/TLS server refusing connections"""
    as_hapd = hostapd.Hostapd("as")
    start = server_mib(as_hapd)
    # There is no server listening on the RADIUS/TLS port
    params = hostapd.wpa2_eap_params(ssid="radsec")
    hapd = hostapd.add_ap(apdev[0], radsec_client_params(params),
                          no_enable=True)
    radsec_backup_server(hapd, False)
    radsec_enable(hapd)
    # Accounting-On is delivered to the backup server
    f = "radiusAccServTotalResponses"
    for i in range(100):
        end = server_mib(as_hapd)
        if int(end[f]) > int(start[f]):
            break
        time.sleep(1)
    if int(end[f]) <= int(start[f]):
        raise Exception("No failover to the backup server")
    f = "radiusAccServTotalBadAuthenticators"
    if end[f] != start[f]:
        raise Exception("Accounting message with invalid authenticator")
    time.sleep(2)
    radsec_connect(dev[0])

def test_radsec_client_no_handshake_response(dev, apdev):
    """RADIUS/TLS client and server not responding to TLS handshake"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as lsock:
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind(("127.0.0.1", RADSEC_PORT))
        lsock.listen(1)
        lsock.settimeout(20)
        radsec_ap(apdev[0], acct=False)
        conn, addr = lsock.accept()
        start = time.time()
        conn2, addr = lsock.accept()
        elapsed = time.time() - start
        logger.info("New connection after %f seconds" % elapsed)
        if elapsed < 5:
            raise Exception("Too short handshake timeout")
        conn.close()
        conn2.close()
    hostapd.add_ap(apdev[1], radsec_server_params())
    radsec_connect(dev[0])

def test_radsec_client_blocked_tx(dev, apdev):
    """RADIUS/TLS client and server not reading requests"""
    require_under_vm()
    fname = "/proc/sys/net/ipv4/tcp_wmem"
    with open(fname, "r") as f:
        orig = f.read()
    try:
        # Use small socket buffers to fill them with fewer messages
        with open(fname, "w") as f:
            f.write("4096 8192 8192")
        run_radsec_client_blocked_tx(dev, apdev)
    finally:
        with open(fname, "w") as f:
            f.write(orig)

def run_radsec_client_blocked_tx(dev, apdev):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("auth_serv/server.pem", "auth_serv/server.key")
    params = {"ssid": "radsec"}
    radsec_client_params(params)
    for f in list(params.keys()):
        if f.startswith("auth_server"):
            del params[f]
    # Reply-Message is used here just to make the messages longer
    params["radius_acct_req_attr"] = 10 * ["18:s:" + 250 * 'a']

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as lsock:
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        lsock.bind(("127.0.0.1", RADSEC_PORT))
        lsock.listen(1)
        lsock.settimeout(10)
        hostapd.add_ap(apdev[0], params)
        conn, addr = lsock.accept()
        conn.settimeout(5)
        with ctx.wrap_socket(conn, server_side=True) as tls:
            # Generate accounting messages without reading them
            dev[0].connect("radsec", key_mgmt="NONE", scan_freq="2412")
            for i in range(10):
                dev[0].request("DISCONNECT")
                dev[0].wait_disconnected()
                dev[0].request("RECONNECT")
                dev[0].wait_connected()

            # A new connection is needed since the old one has only a part of
            # the last TLS record.
            conn2, addr = lsock.accept()
            conn2.settimeout(5)
            with ctx.wrap_socket(conn2, server_side=True) as tls2:
                data = b''
                while len(data) < 4 or \
                      len(data) < struct.unpack('>H', data[2:4])[0]:
                    data += tls2.recv(4096)
                length = struct.unpack('>H', data[2:4])[0]
                req = data[0:length]
                auth = hashlib.md5(req[0:4] + 16 * b'\x00' + req[20:] +
                                   b"radsec").digest()
                if req[0] != 4 or req[4:20] != auth:
                    raise Exception("Invalid Accounting-Request")

def test_radsec_client_different_ca(dev, apdev):
    """RADIUS/TLS client and different CA for authentication and accounting"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    params = hostapd.wpa2_eap_params(ssid="radsec")
    radsec_client_params(params)
    # The server does not have a certificate from this CA, so only the
    # authentication server connection can be established.
    params["acct_server_ca_cert"] = "auth_serv/rsa3072-ca.pem"
    hostapd.add_ap(apdev[0], params)
    time.sleep(0.5)
    radsec_connect(dev[0], wait_connect=False)
    dev[0].wait_connected(timeout=5)
    time.sleep(4)
    mib = server_mib(srv)
    if int(mib["radiusAccServTotalRequests"]) != 0:
        raise Exception("Accounting server accepted based on incorrect CA")

def test_radsec_client_no_ca_cert(dev, apdev):
    """RADIUS/TLS client without trusted CA certificate"""
    for s in ["auth", "acct"]:
        params = hostapd.wpa2_eap_params(ssid="radsec")
        radsec_client_params(params)
        del params[s + "_server_ca_cert"]
        hapd = hostapd.add_ap(apdev[0], params, no_enable=True)
        if "FAIL" not in hapd.request("ENABLE"):
            raise Exception("Configuration without CA certificate accepted")
        hostapd.remove_bss(apdev[0])

def test_radsec_client_domain_match(dev, apdev):
    """RADIUS/TLS client and server domain name match"""
    check_domain_match(dev[0])
    hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = radsec_ap(apdev[0], domain_match="radius.example.com;server.w1.fi")
    for s in ["auth", "acct"]:
        if "FAIL" not in hapd.request("SET " + s + "_server_domain_match "):
            raise Exception("Empty domain name accepted")
    radsec_connect(dev[0])

def test_radsec_client_domain_mismatch(dev, apdev):
    """RADIUS/TLS client and server domain name mismatch"""
    check_domain_match(dev[0])
    run_radsec_server_reject(dev, apdev, domain_match="w1.fi")

def test_radsec_client_reload(dev, apdev):
    """RADIUS client configuration reload from RADIUS/UDP to RADIUS/TLS"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = hostapd.add_ap(apdev[0], hostapd.wpa2_eap_params(ssid="radsec"))
    radsec_connect(dev[0])
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()
    check_no_requests(srv)

    # Change the parameters of the currently used server
    for field, value in [("type", "TLS"),
                         ("port", str(RADSEC_PORT)),
                         ("shared_secret", "radsec"),
                         ("ca_cert", "auth_serv/ca.pem"),
                         ("client_cert", "auth_serv/user.pem"),
                         ("private_key", "auth_serv/user.key")]:
        hapd.set("auth_server_" + field, value)
    if "OK" not in hapd.request("RELOAD"):
        raise Exception("RELOAD failed")
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)
