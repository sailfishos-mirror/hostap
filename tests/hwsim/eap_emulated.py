# Emulated EAP server
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import hashlib
import hmac
import logging
import os
import socket
import struct

from test_eap_proto import start_radius_server, stop_radius_server
import hostapd

logger = logging.getLogger()

try:
    import OpenSSL
    openssl_imported = True
except ImportError:
    openssl_imported = False

RADIUS_ACCESS_REQUEST = 1
RADIUS_ACCESS_ACCEPT = 2
RADIUS_ACCESS_REJECT = 3
RADIUS_ACCESS_CHALLENGE = 11

EAP_CODE_REQUEST = 1
EAP_CODE_RESPONSE = 2
EAP_CODE_SUCCESS = 3
EAP_CODE_FAILURE = 4

EAP_TYPE_IDENTITY = 1
EAP_TYPE_NAK = 3
EAP_TYPE_MD5 = 4
EAP_TYPE_GTC = 6
EAP_TYPE_TLS = 13
EAP_TYPE_TTLS = 21
EAP_TYPE_PEAP = 25
EAP_TYPE_MSCHAPV2 = 26
EAP_TYPE_TNC = 38
EAP_TYPE_PWD = 52
EAP_TYPE_TEAP = 55

EAP_TLS_FLAGS_LENGTH = 0x80
EAP_TLS_FLAGS_MORE = 0x40
EAP_TLS_FLAGS_START = 0x20
EAP_TLS_FLAGS_OUTER_TLV_LEN = 0x10

def tls_connection(server, max_version=None, session=None, client_cert=None):
    ctx = OpenSSL.SSL.Context(OpenSSL.SSL.TLS_METHOD)
    if max_version is None:
        max_version = OpenSSL.SSL.TLS1_2_VERSION
    ctx.set_max_proto_version(max_version)
    ctx.set_session_cache_mode(OpenSSL.SSL.SESS_CACHE_OFF)
    ctx.set_options(OpenSSL.SSL.OP_NO_TICKET)
    if server:
        ctx.use_certificate_file("auth_serv/server.pem")
        ctx.use_privatekey_file("auth_serv/server.key")
    elif client_cert:
        ctx.use_certificate_file("auth_serv/%s.pem" % client_cert)
        ctx.use_privatekey_file("auth_serv/%s.key" % client_cert)
    conn = OpenSSL.SSL.Connection(ctx, None)
    if server:
        conn.set_accept_state()
    else:
        if session:
            conn.set_session(session)
        conn.set_connect_state()
    return conn

def tls_handshake(conn, data):
    """Process received data; return (whether completed, data to be sent)"""
    if data:
        conn.bio_write(data)
    try:
        conn.do_handshake()
        done = True
    except OpenSSL.SSL.WantReadError:
        done = False
    return done, tls_output(conn)

def tls_output(conn):
    data = b''
    while True:
        try:
            data += conn.bio_read(4096)
        except OpenSSL.SSL.WantReadError:
            return data

def tls_encrypt(conn, data):
    conn.send(data)
    return tls_output(conn)

def tls_decrypt(conn, data):
    if data:
        conn.bio_write(data)
    try:
        return conn.recv(16384)
    except OpenSSL.SSL.WantReadError:
        return b''

# Emulated EAP server. The exchange is described with generators that yield the
# contents of an EAP-Request (starting from the Type field) and get back the
# contents of the matching EAP-Response. EAP-Success/Failure is sent out by
# yielding the EAP code.

def eap_server_handler(flow):
    def handler(ctx, req):
        logger.info("EAP server RX: " + binascii.hexlify(req).decode())
        if len(req) < 5 or req[0] != EAP_CODE_RESPONSE:
            return None
        try:
            if req[4] == EAP_TYPE_IDENTITY:
                ctx['flow'] = flow()
                out = next(ctx['flow'])
            elif 'flow' in ctx:
                out = ctx['flow'].send(req[4:])
            else:
                return None
        except StopIteration:
            return None
        if isinstance(out, int):
            return struct.pack(">BBH", out, req[1], 4)
        return struct.pack(">BBH", EAP_CODE_REQUEST, (req[1] + 1) % 256,
                           4 + len(out)) + out
    return handler

def srv_tls_send(eap_type, version, data, limit=1200):
    """Send TLS data in fragments and return the response to the last one"""
    first = True
    while True:
        frag = data[0:limit]
        data = data[limit:]
        flags = version
        length = b''
        if data:
            flags |= EAP_TLS_FLAGS_MORE
            if first:
                flags |= EAP_TLS_FLAGS_LENGTH
                length = struct.pack(">L", len(frag) + len(data))
        resp = yield struct.pack("BB", eap_type, flags) + length + frag
        first = False
        if not data:
            return resp

def srv_tls_recv(eap_type, version, resp):
    """Reassemble TLS data starting from the received response"""
    data = b''
    while True:
        if resp[0] != eap_type:
            raise Exception("Unexpected EAP type in response: %d" % resp[0])
        flags = resp[1]
        pos = 2
        if flags & EAP_TLS_FLAGS_LENGTH:
            pos += 4
        data += resp[pos:]
        if not flags & EAP_TLS_FLAGS_MORE:
            return data
        resp = yield struct.pack("BB", eap_type, version)

def srv_tls_handshake(conn, eap_type, version):
    """Go through TLS handshake; return the last (unsent) server flight"""
    resp = yield struct.pack("BB", eap_type, EAP_TLS_FLAGS_START | version)
    while True:
        data = yield from srv_tls_recv(eap_type, version, resp)
        done, out = tls_handshake(conn, data)
        if done:
            return out
        resp = yield from srv_tls_send(eap_type, version, out)

def srv_tls_exchange(conn, eap_type, version, plain, prefix=b''):
    """Send encrypted data and return the decrypted response"""
    out = prefix + tls_encrypt(conn, plain)
    resp = yield from srv_tls_send(eap_type, version, out)
    data = yield from srv_tls_recv(eap_type, version, resp)
    return tls_decrypt(conn, data)

class EmulatedServer:
    def __init__(self, apdev, flow, ssid="test-wpa2-eap"):
        self.srv = start_radius_server(eap_server_handler(flow))
        try:
            params = hostapd.wpa2_eap_params(ssid=ssid)
            params['auth_server_port'] = "18138"
            self.hapd = hostapd.add_ap(apdev, params)
        except:
            stop_radius_server(self.srv)
            raise

    def __enter__(self):
        return self.hapd

    def __exit__(self, type, value, traceback):
        stop_radius_server(self.srv)

# Emulated EAP peer that uses RADIUS directly with the authentication server
class EmulatedPeer:
    def __init__(self, identity, port=18128, secret=b'radius'):
        self.identity = identity.encode()
        self.secret = secret
        self.radius_id = 0
        self.state = None
        self.eap_id = 0
        self.code = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(5)
        self.sock.connect(("127.0.0.1", port))

    def close(self):
        self.sock.close()

    def attr(self, type, data):
        return struct.pack("BB", type, 2 + len(data)) + data

    def exchange_eap(self, eap):
        """Send an EAP packet and return the EAP packet from the server"""
        self.radius_id = (self.radius_id + 1) % 256
        attrs = self.attr(1, self.identity)
        attrs += self.attr(4, b'\x7f\x00\x00\x01')
        while eap:
            attrs += self.attr(79, eap[0:253])
            eap = eap[253:]
        if self.state:
            attrs += self.attr(24, self.state)
        attrs += self.attr(80, 16 * b'\x00')
        msg = struct.pack(">BBH", RADIUS_ACCESS_REQUEST, self.radius_id,
                          20 + len(attrs)) + os.urandom(16) + attrs
        mac = hmac.new(self.secret, msg, digestmod=hashlib.md5).digest()
        self.sock.send(msg[0:-16] + mac)

        resp = self.sock.recv(5000)
        self.code = resp[0]
        attrs = resp[20:]
        eap = b''
        self.state = None
        while len(attrs) >= 2:
            data = attrs[2:attrs[1]]
            if attrs[0] == 79:
                eap += data
            elif attrs[0] == 24:
                self.state = data
            attrs = attrs[attrs[1]:]
        logger.info("EAP peer RX (RADIUS code %d): %s" %
                    (self.code, binascii.hexlify(eap).decode()))
        if len(eap) >= 4:
            self.eap_id = eap[1]
        return eap

    def start(self):
        """Send EAP-Response/Identity and return the request payload"""
        return self.respond(struct.pack("B", EAP_TYPE_IDENTITY) +
                            self.identity)

    def respond(self, payload):
        """Send EAP-Response with the payload starting from the Type field"""
        eap = self.exchange_eap(struct.pack(">BBH", EAP_CODE_RESPONSE,
                                            self.eap_id, 4 + len(payload)) +
                                payload)
        return eap[4:]

    def tls_send(self, eap_type, version, data):
        req = self.respond(struct.pack("BB", eap_type, version) + data)
        return self.tls_recv(eap_type, version, req)

    def tls_recv(self, eap_type, version, req):
        data = b''
        while self.code == RADIUS_ACCESS_CHALLENGE:
            if req[0] != eap_type:
                raise Exception("Unexpected EAP type %d" % req[0])
            pos = 2
            if req[1] & EAP_TLS_FLAGS_LENGTH:
                pos += 4
            data += req[pos:]
            if not req[1] & EAP_TLS_FLAGS_MORE:
                break
            req = self.respond(struct.pack("BB", eap_type, version))
        return data

    def tls_connect(self, eap_type, version, **kwargs):
        """TLS handshake; return data following it from the last message"""
        req = self.start()
        if req[0] != eap_type or not req[1] & EAP_TLS_FLAGS_START:
            raise Exception("Unexpected EAP method start")
        self.conn = tls_connection(False, **kwargs)
        self.eap_type = eap_type
        self.version = version
        done, out = tls_handshake(self.conn, b'')
        while not done:
            data = self.tls_send(eap_type, version, out)
            done, out = tls_handshake(self.conn, data)
        data = self.tls_send(eap_type, version, out) if out else b''
        return tls_decrypt(self.conn, data)

    def tunnel(self, plain):
        """Send encrypted data and return the decrypted response"""
        data = self.tls_send(self.eap_type, self.version,
                             tls_encrypt(self.conn, plain) if plain else b'')
        return tls_decrypt(self.conn, data)
