# Additional test cases for Device Provisioning Protocol (DPP) covering
# unexpected messages, timeouts, and state handling
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import logging
logger = logging.getLogger()
import socket
import struct
import threading
import time

import hostapd
from utils import *
from test_dpp import check_dpp_capab, wait_auth_success, update_hapd_config, \
    params1_ap_connector, params1_csign, params1_ap_netaccesskey, \
    params1_sta_connector, params1_sta_netaccesskey, \
    run_dpp_reconfig_connector
from test_dpp3 import dpp_pb_ap

DPP_PA_AUTHENTICATION_REQ = 0
DPP_PA_AUTHENTICATION_RESP = 1
DPP_PA_AUTHENTICATION_CONF = 2
DPP_PA_PEER_DISCOVERY_RESP = 6
DPP_PA_CONFIGURATION_RESULT = 11
DPP_PA_CONNECTION_STATUS_RESULT = 12
DPP_PA_PRESENCE_ANNOUNCEMENT = 13
DPP_PA_RECONFIG_ANNOUNCEMENT = 14
DPP_PA_RECONFIG_AUTH_REQ = 15
DPP_PA_RECONFIG_AUTH_RESP = 16
DPP_PA_RECONFIG_AUTH_CONF = 17
DPP_PA_PB_PRESENCE_ANNOUNCEMENT = 19

ATTR_STATUS = 0x1000
ATTR_I_BOOTSTRAP_KEY_HASH = 0x1001
ATTR_R_BOOTSTRAP_KEY_HASH = 0x1002
ATTR_I_PROTOCOL_KEY = 0x1003
ATTR_WRAPPED_DATA = 0x1004
ATTR_R_PROTOCOL_KEY = 0x1009
ATTR_CONFIG_OBJ = 0x100c
ATTR_CONNECTOR = 0x100d
ATTR_FINITE_CYCLIC_GROUP = 0x1012
ATTR_ENROLLEE_NONCE = 0x1014
ATTR_PROTOCOL_VERSION = 0x1019
ATTR_C_SIGN_KEY_HASH = 0x101e
ATTR_A_NONCE = 0x1020
ATTR_E_PRIME_ID = 0x1021

# x|y coordinates of the P-256 generator point (used as a valid public key)
P256_G = binascii.unhexlify("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")

def dpp_attr(attr, data):
    return struct.pack('<HH', attr, len(data)) + data

def dpp_msg(frame_type, attrs):
    # OUI, OUI type, Crypto Suite, DPP frame type
    return struct.pack('BBBBBB', 0x50, 0x6f, 0x9a, 0x1a, 1, frame_type) + attrs

def mac(addr):
    return binascii.unhexlify(addr.replace(':', ''))

def dpp_inject(dev, src, frame_type, attrs, freq=2412, ext=False):
    """Make dev process a DPP Public Action frame from src

    ext=True if the caller has already enabled ext_mgmt_frame_handling and
    wants to leave it enabled.
    """
    frame = struct.pack('<HH', 0x00d0, 0) + mac(dev.own_addr()) + mac(src)
    frame += b'\xff' * 6 + struct.pack('<H', 0)
    frame += struct.pack('BB', 4, 9) + dpp_msg(frame_type, attrs)
    if not ext:
        dev.set("ext_mgmt_frame_handling", "1")
    process_frame(dev, frame, freq)
    if not ext:
        dev.set("ext_mgmt_frame_handling", "0")

def process_frame(dev, frame, freq=2412):
    cmd = "MGMT_RX_PROCESS freq=%d datarate=0 ssi_signal=-30 frame=%s" % (freq, binascii.hexlify(frame).decode())
    if "OK" not in dev.request(cmd):
        raise Exception("MGMT_RX_PROCESS failed")

def dpp_frame_type(msg):
    payload = msg['payload']
    if len(payload) < 8 or payload[0:6] != b'\x04\x09\x50\x6f\x9a\x1a':
        return -1
    return struct.unpack('B', payload[7:8])[0]

def dpp_wait_frame(dev, frame_type, freq=2412):
    """Process received Management frames until the specified frame"""
    for i in range(50):
        msg = dev.mgmt_rx(timeout=25)
        if msg is None:
            break
        if dpp_frame_type(msg) == frame_type:
            return msg
        process_frame(dev, msg['frame'], int(msg.get('freq', freq)))
    raise Exception("DPP frame type %d not received" % frame_type)

def dpp_bootstrap_info(dev, id, field):
    for line in dev.request("DPP_BOOTSTRAP_INFO %d" % id).splitlines():
        name, value = line.split('=', 1)
        if name == field:
            return value
    raise Exception("Bootstrap info %s not found" % field)

def dpp_pkhash(dev, id):
    return binascii.unhexlify(dpp_bootstrap_info(dev, id, "pkhash"))

def check_alive(dev):
    if "PONG" not in dev.request("PING"):
        raise Exception("Process not responding")

def dpp_invalid_attrs(r_hash, i_hash=None):
    """Attributes that look valid without knowing any of the keys"""
    attrs = dpp_attr(ATTR_STATUS, b'\x00')
    attrs += dpp_attr(ATTR_R_BOOTSTRAP_KEY_HASH, r_hash)
    if i_hash:
        attrs += dpp_attr(ATTR_I_BOOTSTRAP_KEY_HASH, i_hash)
    attrs += dpp_attr(ATTR_PROTOCOL_VERSION, b'\x02')
    attrs += dpp_attr(ATTR_R_PROTOCOL_KEY, P256_G)
    attrs += dpp_attr(ATTR_WRAPPED_DATA, 80 * b'\x11')
    return attrs

def reconfig_announcement(csign_hash, group=19):
    return dpp_attr(ATTR_C_SIGN_KEY_HASH, csign_hash) + \
        dpp_attr(ATTR_FINITE_CYCLIC_GROUP, struct.pack('<H', group)) + \
        dpp_attr(ATTR_A_NONCE, P256_G) + \
        dpp_attr(ATTR_E_PRIME_ID, P256_G)

def dpp_tcp_connect(port=8908):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", port))
    return sock

def dpp_tcp_send(sock, msg):
    sock.sendall(struct.pack('>L', len(msg)) + msg)

def dpp_tcp_recv(sock):
    data = b''
    while len(data) < 4:
        val = sock.recv(4 - len(data))
        if len(val) == 0:
            return None
        data += val
    mlen = struct.unpack('>L', data)[0]
    data = b''
    while len(data) < mlen:
        val = sock.recv(mlen - len(data))
        if len(val) == 0:
            return None
        data += val
    return data

class DppTcpProxy:
    """TCP proxy that sends DPP frames of the specified type twice"""
    def __init__(self, dup_type, port=8908, dst_port=8910):
        self.dup_type = dup_type
        self.dst_port = dst_port
        self.duplicated = 0
        self.socks = []
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Other test cases might have changed the default timeout
        self.server.settimeout(None)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", port))
        self.server.listen(5)
        self.start(self.accept)

    def start(self, func, *args):
        threading.Thread(target=func, args=args, daemon=True).start()

    def accept(self):
        while True:
            try:
                conn, addr = self.server.accept()
                dst = dpp_tcp_connect(self.dst_port)
            except OSError:
                return
            conn.settimeout(None)
            dst.settimeout(None)
            self.socks += [conn, dst]
            self.start(self.forward, conn, dst)
            self.start(self.forward, dst, conn)

    def forward(self, src, dst):
        try:
            while True:
                msg = dpp_tcp_recv(src)
                if msg is None:
                    break
                dpp_tcp_send(dst, msg)
                # Public Action field, OUI, OUI type, Crypto Suite, frame type
                if len(msg) > 6 and msg[0] == 9 and msg[6] == self.dup_type:
                    dpp_tcp_send(dst, msg)
                    self.duplicated += 1
            dst.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self):
        for sock in [self.server] + self.socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

def test_dpp_tcp_conf_resp_before_auth(dev, apdev):
    """DPP over TCP and Configuration Response before authentication"""
    check_dpp_capab(dev[0], min_ver=2)
    try:
        from Cryptodome.Cipher import AES
    except ImportError:
        try:
            from Crypto.Cipher import AES
        except ImportError:
            raise HwsimSkip("Cryptodome python module not available")

    id_c = dev[1].dpp_bootstrap_gen()
    uri_c = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id_c)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(5)
    server.bind(("127.0.0.1", 8908))
    server.listen(1)
    conn = None
    try:
        dev[0].dpp_auth_init(uri=uri_c, role="enrollee", tcp_addr="127.0.0.1")
        conn, addr = server.accept()
        conn.settimeout(5)
        req = dpp_tcp_recv(conn)
        if req is None:
            raise Exception("Authentication Request not received")

        conf = b'{"wi-fi_tech":"infra","discovery":{"ssid":"rogue"},"cred":{"akm":"psk","pass":"12345678"}}'
        plain = dpp_attr(ATTR_ENROLLEE_NONCE, 16 * b'\x00')
        plain += dpp_attr(ATTR_CONFIG_OBJ, conf)
        status = dpp_attr(ATTR_STATUS, b'\x00')
        cipher = AES.new(32 * b'\x00', AES.MODE_SIV)
        cipher.update(status)
        ciphertext, tag = cipher.encrypt_and_digest(plain)
        attrs = status + dpp_attr(ATTR_WRAPPED_DATA, tag + ciphertext)

        # GAS Initial Response: dialog token, status, comeback delay
        msg = struct.pack('<BBHH', 11, 0, 0, 0)
        # Advertisement Protocol element
        msg += binascii.unhexlify("6c087fdd05506f9a1a01")
        msg += struct.pack('<H', len(attrs)) + attrs
        dpp_tcp_send(conn, msg)
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED"], timeout=2)
        if ev is not None:
            raise Exception("Configuration accepted without authentication")
        check_alive(dev[0])
    finally:
        if conn:
            conn.close()
        server.close()

def dpp_controller_pkex(dev, code):
    ssid = binascii.hexlify("sae".encode()).decode()
    password = binascii.hexlify("sae-password".encode()).decode()
    dev.set("dpp_configurator_params",
            "conf=sta-sae ssid=%s pass=%s" % (ssid, password))
    if "OK" not in dev.request("DPP_CONTROLLER_START"):
        raise Exception("Failed to start Controller")
    id1 = dev.dpp_bootstrap_gen(type="pkex")
    if "FAIL" in dev.request("DPP_PKEX_ADD own=%d code=%s" % (id1, code)):
        raise Exception("Failed to set PKEX data (responder)")
    return id1

def test_dpp_tcp_pkex_code_mismatch_limit(dev, apdev):
    """DPP/PKEXv2 over TCP and limit for code mismatches"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)
    try:
        dpp_controller_pkex(dev[1], "secret")
        for i in range(5):
            dev[0].dpp_pkex_init(identifier=None, code="unknown%d" % i,
                                 role="enrollee", tcp_addr="127.0.0.1")
            ev = dev[1].wait_event(["DPP-FAIL"], timeout=5)
            if ev is None:
                raise Exception("Failure not reported")
        dev[0].dump_monitor()
        dev[1].dump_monitor()
        dev[0].dpp_pkex_init(identifier=None, code="secret",
                             role="enrollee", tcp_addr="127.0.0.1")
        ev = dev[1].wait_event(["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is not None:
            raise Exception("PKEX allowed after too many failures")
    finally:
        dev[1].request("DPP_CONTROLLER_STOP")
        dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_tcp_pkex_code_single_use(dev, apdev):
    """DPP/PKEXv2 over TCP and code cleared after success"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)
    try:
        dpp_controller_pkex(dev[1], "secret")
        dev[0].dpp_pkex_init(identifier=None, code="secret",
                             role="enrollee", tcp_addr="127.0.0.1")
        wait_auth_success(dev[1], dev[0], configurator=dev[1], enrollee=dev[0],
                          allow_enrollee_failure=True,
                          allow_configurator_failure=True)
        dev[0].dump_monitor()
        dev[1].dump_monitor()
        dev[2].dpp_pkex_init(identifier=None, code="secret",
                             role="enrollee", tcp_addr="127.0.0.1")
        ev = dev[1].wait_event(["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is not None:
            raise Exception("PKEX code accepted for the second time")
    finally:
        dev[1].request("DPP_CONTROLLER_STOP")
        dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_tcp_pkex_code_reuse_public_action(dev, apdev):
    """DPP/PKEXv2 code used over TCP and reused with Public Action frames"""
    run_dpp_pkex_code_reuse(dev, dev[1], tcp_first=True)

def test_dpp_tcp_pkex_code_reuse_public_action_hostapd(dev, apdev):
    """DPP/PKEXv2 code used over TCP and reused with Public Action frames (hostapd)"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured", "channel": "6"})
    run_dpp_pkex_code_reuse(dev, hapd, tcp_first=True)

def test_dpp_pkex_code_reuse_tcp(dev, apdev):
    """DPP/PKEXv2 code used with Public Action frames and reused over TCP"""
    run_dpp_pkex_code_reuse(dev, dev[1], tcp_first=False)

def test_dpp_pkex_code_reuse_tcp_hostapd(dev, apdev):
    """DPP/PKEXv2 code used with Public Action frames and reused over TCP (hostapd)"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured", "channel": "6"})
    run_dpp_pkex_code_reuse(dev, hapd, tcp_first=False)

def run_dpp_pkex_code_reuse(dev, responder, tcp_first):
    for d in [dev[0], dev[2], responder]:
        check_dpp_capab(d, min_ver=3)
    try:
        dpp_controller_pkex(responder, "secret")
        responder.dpp_listen(2437, role="configurator")
        dev[0].dpp_pkex_init(identifier=None, code="secret", role="enrollee",
                             tcp_addr="127.0.0.1" if tcp_first else None)
        wait_auth_success(responder, dev[0], configurator=responder,
                          enrollee=dev[0], allow_enrollee_failure=True,
                          allow_configurator_failure=True)
        time.sleep(0.5)
        responder.dump_monitor()
        responder.dpp_listen(2437, role="configurator")
        dev[2].dpp_pkex_init(identifier=None, code="secret", role="enrollee",
                             tcp_addr=None if tcp_first else "127.0.0.1")
        ev = responder.wait_event(["DPP-AUTH-SUCCESS"], timeout=5)
        if ev is not None:
            raise Exception("PKEX code accepted for the second time")
    finally:
        responder.request("DPP_CONTROLLER_STOP")
        responder.request("DPP_STOP_LISTEN")
        responder.request("SET dpp_configurator_params ")

def test_dpp_tcp_auth_resp_replay(dev, apdev):
    """DPP over TCP and replayed Authentication Response"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    proxy = DppTcpProxy(DPP_PA_AUTHENTICATION_RESP)
    try:
        id1 = dev[1].dpp_bootstrap_gen()
        uri1 = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id1)
        if "OK" not in dev[1].request("DPP_CONTROLLER_START role=enrollee tcp_port=8910"):
            raise Exception("Failed to start Controller")
        dev[0].dpp_auth_init(uri=uri1, role="configurator", conf="sta-dpp",
                             configurator=dev[0].dpp_configurator_add(),
                             tcp_addr="127.0.0.1")
        wait_auth_success(dev[1], dev[0], configurator=dev[0], enrollee=dev[1])
        if proxy.duplicated != 1:
            raise Exception("Authentication Response not replayed")
    finally:
        proxy.close()
        dev[1].request("DPP_CONTROLLER_STOP")

def test_dpp_tcp_pkex_auth_other_key(dev, apdev):
    """DPP over TCP and PKEX bootstrapping key used without PKEX"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)
    try:
        id1 = dpp_controller_pkex(dev[1], "secret")
        uri = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id1)
        if not uri.startswith("DPP:"):
            raise Exception("Bootstrapping URI not available: " + uri)
        dev[0].dpp_auth_init(uri=uri, role="enrollee", tcp_addr="127.0.0.1")
        ev = dev[1].wait_event(["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is not None:
            raise Exception("Authentication allowed without PKEX")
    finally:
        dev[1].request("DPP_CONTROLLER_STOP")
        dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_tcp_config_query_unknown_enrollee(dev, apdev):
    """DPP over TCP and configuration query for unknown Enrollee"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        dev[1].set("dpp_configurator_params", "conf=query")
        if "OK" not in dev[1].request("DPP_CONTROLLER_START"):
            raise Exception("Failed to start Controller")
        id1 = dev[1].dpp_bootstrap_gen()
        uri1 = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id1)
        dev[0].dpp_auth_init(uri=uri1, role="enrollee", tcp_addr="127.0.0.1")
        ev = dev[1].wait_event(["DPP-CONF-NEEDED"], timeout=5)
        if ev is None:
            raise Exception("Configuration query not seen")
        peer = int(ev.split("peer=")[1].split(' ')[0])
        ssid = binascii.hexlify(b"sae").decode()
        password = binascii.hexlify(b"password").decode()
        cmd = "DPP_CONF_SET peer=%d conf=sta-sae ssid=%s pass=%s" % (peer, ssid, password)
        if "OK" not in dev[1].request(cmd):
            raise Exception("DPP_CONF_SET failed")
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                               timeout=5)
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Configuration not received")
    finally:
        dev[1].request("DPP_CONTROLLER_STOP")
        dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_temporary_peer_entry(dev, apdev):
    """DPP and temporary peer entry not used as bootstrapping information"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    sock = None
    try:
        if "OK" not in dev[1].request("DPP_CONTROLLER_START"):
            raise Exception("Failed to start Controller")
        dev[1].set("dpp_configurator_params", "conf=query")
        id1 = dev[1].dpp_bootstrap_gen(chan="81/1", mac=True)
        uri1 = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id1)
        dev[1].dpp_listen(2412, role="configurator")
        dev[0].dpp_auth_init(uri=uri1, role="enrollee")
        ev = dev[1].wait_event(["DPP-CONF-NEEDED"], timeout=5)
        if ev is None:
            raise Exception("Configuration query not seen")
        peer = int(ev.split("peer=")[1].split(' ')[0])

        # The entry does not have a key, so it must not match an unknown key.
        sock = dpp_tcp_connect()
        msg = b'\x09' + dpp_msg(DPP_PA_PRESENCE_ANNOUNCEMENT,
                                dpp_attr(ATTR_R_BOOTSTRAP_KEY_HASH,
                                         32 * b'\x00'))
        dpp_tcp_send(sock, msg)
        time.sleep(0.5)
        check_alive(dev[1])

        if "FAIL" not in dev[1].request("DPP_BOOTSTRAP_INFO %d" % peer):
            raise Exception("Temporary entry reported as bootstrapping info")
        if "FAIL" not in dev[1].request("DPP_BOOTSTRAP_REMOVE %d" % peer):
            raise Exception("Temporary entry removed")

        ssid = binascii.hexlify(b"sae").decode()
        password = binascii.hexlify(b"password").decode()
        cmd = "DPP_CONF_SET peer=%d conf=sta-sae ssid=%s pass=%s" % (peer, ssid, password)
        if "OK" not in dev[1].request(cmd):
            raise Exception("DPP_CONF_SET failed")
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                               timeout=5)
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Configuration not received")
    finally:
        if sock:
            sock.close()
        dev[1].request("DPP_CONTROLLER_STOP")
        dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_reconfig_announcement_no_ack(dev, apdev):
    """DPP Reconfig Announcement from a device that does not ACK (wpa_supplicant)"""
    check_dpp_capab(dev[0], min_ver=2)
    conf_id = dev[0].dpp_configurator_add()
    run_dpp_reconfig_announcement_no_ack(dev[0], conf_id)

def test_dpp_reconfig_announcement_no_ack_hostapd(dev, apdev):
    """DPP Reconfig Announcement from a device that does not ACK (hostapd)"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured",
                                     "channel": "1"})
    check_dpp_capab(hapd, min_ver=2)
    conf_id = hapd.dpp_configurator_add()
    run_dpp_reconfig_announcement_no_ack(hapd, conf_id)

def run_dpp_reconfig_announcement_no_ack(dev, conf_id):
    kid = dev.request("DPP_CONFIGURATOR_GET_KEY %d" % conf_id)
    csign_hash = dpp_csign_hash(kid)
    try:
        ext_mgmt(dev, True)
        dpp_inject(dev, "02:11:22:33:44:55", DPP_PA_RECONFIG_ANNOUNCEMENT,
                   reconfig_announcement(csign_hash), ext=True)
        ev = dev.wait_event(["DPP-TX "], timeout=5)
        if ev is None or "type=15" not in ev:
            raise Exception("Reconfig Authentication Request not sent")
        ev = process_until(dev, ["DPP-TX-STATUS"], timeout=2)
        if ev is None or "SUCCESS" in ev:
            raise Exception("Missing ACK not reported: " + str(ev))
    finally:
        ext_mgmt(dev, False)
    time.sleep(2.5)
    check_alive(dev)
    ev = dev.wait_event(["DPP-TX "], timeout=0.1)
    if ev is not None and "type=0" in ev:
        raise Exception("Unexpected Authentication Request")

def dpp_csign_hash(key_hex):
    """Get SHA256(C-sign-key) from the private key (ASN.1 ECPrivateKey)"""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        raise HwsimSkip("cryptography python module not available")
    key = serialization.load_der_private_key(binascii.unhexlify(key_hex), None,
                                             default_backend())
    pub = key.public_key().public_bytes(serialization.Encoding.X962,
                                        serialization.PublicFormat.UncompressedPoint)
    digest = hashes.Hash(hashes.SHA256(), default_backend())
    digest.update(pub)
    return digest.finalize()

def dpp_start(dev, initiator, own=False, mutual=False, **kwargs):
    """Start DPP Authentication from initiator to dev[0]"""
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    dev[0].dpp_listen(2412)
    peer = initiator.dpp_qr_code(uri0)
    if mutual:
        id1 = initiator.dpp_bootstrap_gen(chan="81/1", mac=True)
        uri1 = initiator.request("DPP_BOOTSTRAP_GET_URI %d" % id1)
        dev[0].dpp_qr_code(uri1)
        kwargs['own'] = id1
    initiator.dpp_auth_init(peer=peer, **kwargs)
    return id0, peer

def ext_mgmt(dev, val):
    dev.request("SET ext_mgmt_frame_handling " + ("1" if val else "0"))

def process_until(dev, events, timeout=5, freq=2412):
    """Process Management frames and TX status until one of the events

    This is for the case where ext_mgmt_frame_handling is enabled.
    """
    for i in range(100):
        ev = dev.wait_event(events + ["MGMT-RX", "MGMT-TX-STATUS"],
                            timeout=timeout)
        if ev is None:
            return None
        if "MGMT-TX-STATUS" in ev:
            dev.request("MGMT_TX_STATUS_PROCESS " + ev.split(' ', 1)[1])
        elif "MGMT-RX" in ev:
            vals = ev.split(' ')
            if vals[1].startswith("freq="):
                freq = int(vals[1].split('=')[1])
            process_frame(dev, binascii.unhexlify(vals[-1]), freq)
        else:
            return ev
    raise Exception("Too many frames")

def dpp_wait_auth_conf_timeout(dev):
    """Wait for the Responder to stop waiting for Authentication Confirm"""
    ev = dev.wait_event(["DPP-AUTH-SUCCESS",
                         "DPP-FAIL No Auth Confirm received"], timeout=5)
    if ev is None:
        raise Exception("Authentication Confirm timeout not reported")
    if "DPP-AUTH-SUCCESS" in ev:
        raise Exception("Authentication completed with removed key (Responder)")

def test_dpp_bootstrap_remove_during_auth(dev, apdev):
    """DPP bootstrapping information removed during authentication"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        ext_mgmt(dev[1], True)
        dpp_start(dev, dev[1], conf="sta-dpp",
                  configurator=dev[1].dpp_configurator_add())
        msg = dpp_wait_frame(dev[1], DPP_PA_AUTHENTICATION_RESP)
        if "OK" not in dev[0].request("DPP_BOOTSTRAP_REMOVE *"):
            raise Exception("DPP_BOOTSTRAP_REMOVE failed")
        process_frame(dev[1], msg['frame'])
        dpp_wait_auth_conf_timeout(dev[0])
        check_alive(dev[0])
        dev[0].dump_monitor()
        dev[1].dump_monitor()

        # Removal on the Initiator
        dpp_start(dev, dev[1], conf="sta-dpp",
                  configurator=dev[1].dpp_configurator_add())
        msg = dpp_wait_frame(dev[1], DPP_PA_AUTHENTICATION_RESP)
        if "OK" not in dev[1].request("DPP_BOOTSTRAP_REMOVE *"):
            raise Exception("DPP_BOOTSTRAP_REMOVE failed")
        process_frame(dev[1], msg['frame'])
        ev = dev[1].wait_event(["DPP-AUTH-SUCCESS"], timeout=1)
        if ev is not None:
            raise Exception("Authentication completed with removed key (Initiator)")
        check_alive(dev[1])
        # The Responder uses a similar timeout, so make sure that its failure
        # event is not left pending for the next exchange.
        dpp_wait_auth_conf_timeout(dev[0])
        ext_mgmt(dev[1], False)
        dev[0].dump_monitor()
        dev[1].dump_monitor()

        # New exchange needs to work
        dpp_start(dev, dev[1], conf="sta-dpp",
                  configurator=dev[1].dpp_configurator_add())
        wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0])
    finally:
        ext_mgmt(dev[1], False)

def test_dpp_configurator_remove_during_exchange(dev, apdev):
    """DPP Configurator removed during an exchange"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])
    try:
        conf_id = dev[1].dpp_configurator_add()
        ext_mgmt(dev[1], True)
        dpp_start(dev, dev[1], conf="sta-dpp", configurator=conf_id)
        msg = dpp_wait_frame(dev[1], DPP_PA_AUTHENTICATION_RESP)
        process_frame(dev[1], msg['frame'])
        msg = dev[1].mgmt_rx()
        if msg is None:
            raise Exception("Config Request not seen")
        dev[1].dpp_configurator_remove(conf_id)
        process_frame(dev[1], msg['frame'])
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED"], timeout=2)
        if ev is not None:
            raise Exception("Configuration received from removed Configurator")
        check_alive(dev[1])
    finally:
        ext_mgmt(dev[1], False)

def test_dpp_invalid_second_conf(dev, apdev):
    """DPP and invalid second Config Object parameters"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    ssid = binascii.hexlify(b"test").decode()
    extra = "conf=sta-psk pass=%s ssid=%s @CONF-OBJ-SEP@ conf=sta-psk pass=%s ssid=foo" % (ssid * 2, ssid, ssid * 2)
    dev[1].dpp_auth_init(uri=uri0, extra=extra, expect_fail=True)
    check_alive(dev[1])

def test_dpp_qr_code_mutual_repeated_scan(dev, apdev):
    """DPP mutual authentication and QR Code scanned twice"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    id1 = dev[1].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri1 = dev[1].request("DPP_BOOTSTRAP_GET_URI %d" % id1)
    dev[0].dpp_listen(2412, qr="mutual")
    dev[1].dpp_auth_init(uri=uri0, own=id1)
    ev = dev[1].wait_event(["DPP-RESPONSE-PENDING"], timeout=5)
    if ev is None:
        raise Exception("Pending response not reported")
    ev = dev[0].wait_event(["DPP-TX-STATUS"], timeout=1)
    if ev is None:
        raise Exception("No TX status reported for response")
    time.sleep(0.1)
    try:
        ext_mgmt(dev[1], True)
        dev[0].dpp_qr_code(uri1)
        msg = dpp_wait_frame(dev[1], DPP_PA_AUTHENTICATION_RESP)
        dev[0].dpp_qr_code(uri1)
        time.sleep(0.1)
        process_frame(dev[1], msg['frame'])
    finally:
        ext_mgmt(dev[1], False)
    wait_auth_success(dev[0], dev[1], stop_responder=True)

def test_dpp_push_button_overlap_during_auth(dev, apdev):
    """DPP push button session overlap during authentication"""
    check_dpp_capab(dev[0], min_ver=3)
    check_sae_capab(dev[0])
    hapd = dpp_pb_ap(apdev[0])
    try:
        ext_mgmt(dev[0], True)
        if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
            raise Exception("Failed to press push button on the AP")
        if "OK" not in dev[0].request("DPP_PUSH_BUTTON"):
            raise Exception("Failed to press push button on the station")
        msg = dpp_wait_frame(dev[0], DPP_PA_AUTHENTICATION_REQ)
        dpp_inject(hapd, "02:11:22:33:44:55", DPP_PA_PB_PRESENCE_ANNOUNCEMENT,
                   dpp_attr(ATTR_R_BOOTSTRAP_KEY_HASH, 32 * b'\x11'))
        ev = hapd.wait_event(["DPP-PB-RESULT"], timeout=1)
        if ev is None or "session-overlap" not in ev:
            raise Exception("Session overlap not reported")
        process_frame(dev[0], msg['frame'], int(msg['freq']))
        ev = hapd.wait_event(["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is not None:
            raise Exception("Authentication completed after session overlap")
        check_alive(hapd)
    finally:
        ext_mgmt(dev[0], False)
        dev[0].request("DPP_STOP_LISTEN")

def test_dpp_push_button_during_pkex_responder(dev, apdev):
    """DPP push button announcement during PKEX exchange as Responder"""
    check_dpp_capab(dev[0], min_ver=3)
    params = {"ssid": "sae",
              "channel": "6",
              "dpp_configurator_connectivity": "1",
              "wpa": "2",
              "wpa_key_mgmt": "SAE",
              "ieee80211w": "2",
              "rsn_pairwise": "CCMP",
              "sae_password": "sae-password"}
    check_sae_capab(dev[0])
    hapd = hostapd.add_ap(apdev[0], params)
    attrs = dpp_attr(ATTR_R_BOOTSTRAP_KEY_HASH, 32 * b'\x11')
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP")
    dpp_inject(hapd, "02:11:22:33:44:55", DPP_PA_PB_PRESENCE_ANNOUNCEMENT,
               attrs)
    ev = hapd.wait_event(["DPP-TX "], timeout=1)
    if ev is None or "type=20" not in ev:
        raise Exception("Announcement response not sent")
    # Wait until PKEX can be initiated
    time.sleep(16.5)

    id1 = hapd.dpp_bootstrap_gen(type="pkex")
    if "FAIL" in hapd.request("DPP_PKEX_ADD own=%d code=secret" % id1):
        raise Exception("Failed to set PKEX data (responder)")
    try:
        ext_mgmt(dev[0], True)
        dev[0].dpp_pkex_init(identifier=None, code="secret")
        for i in range(10):
            ev = hapd.wait_event(["DPP-RX"], timeout=5)
            if ev is None:
                raise Exception("PKEX Exchange Request not received")
            if "type=18" in ev:
                break
        dpp_inject(hapd, "02:11:22:33:44:55", DPP_PA_PB_PRESENCE_ANNOUNCEMENT,
                   attrs)
        time.sleep(0.5)
        check_alive(hapd)
    finally:
        ext_mgmt(dev[0], False)

@long_duration_test
def test_dpp_push_button_restart_timeout(dev, apdev):
    """DPP push button timeout when pressing the button again"""
    check_dpp_capab(dev[0], min_ver=3)
    hapd = dpp_pb_ap(apdev[0])
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP")
    time.sleep(50)
    if "OK" not in hapd.request("DPP_PUSH_BUTTON"):
        raise Exception("Failed to press push button on the AP (2)")
    ev = hapd.wait_event(["DPP-PB-RESULT"], timeout=80)
    if ev is not None:
        raise Exception("Push button mode stopped too early: " + ev)
    ev = hapd.wait_event(["DPP-PB-RESULT"], timeout=30)
    if ev is None or "failed" not in ev:
        raise Exception("Push button timeout not reported: " + str(ev))

def test_dpp_relay_controller_bss_removed(dev, apdev):
    """DPP Relay Controller entry removed with the BSS"""
    check_dpp_capab(dev[0], min_ver=2)
    pkhash = 32 * b'\x22'
    params = {"ssid": "unconfigured",
              "channel": "1",
              "dpp_controller": "ipaddr=127.0.0.1 pkhash=" + binascii.hexlify(pkhash).decode()}
    hapd2 = hostapd.add_ap(apdev[1], {"ssid": "another", "channel": "1"})
    check_dpp_capab(hapd2, min_ver=2)
    hapd = hostapd.add_ap(apdev[0], params)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.settimeout(2)
    server.bind(("127.0.0.1", 8908))
    server.listen(5)
    conn = None
    try:
        attrs = dpp_attr(ATTR_R_BOOTSTRAP_KEY_HASH, pkhash)
        attrs += dpp_attr(ATTR_I_BOOTSTRAP_KEY_HASH, 32 * b'\x33')
        attrs += dpp_attr(ATTR_I_PROTOCOL_KEY, P256_G)
        attrs += dpp_attr(ATTR_PROTOCOL_VERSION, b'\x02')
        attrs += dpp_attr(ATTR_WRAPPED_DATA, 80 * b'\x11')
        dpp_inject(hapd, "02:11:22:33:44:55", DPP_PA_AUTHENTICATION_REQ, attrs)
        conn, addr = server.accept()
        if dpp_tcp_recv(conn) is None:
            raise Exception("Relayed message not received")
        conn.close()
        conn = None

        hostapd.remove_bss(apdev[0])
        dpp_inject(hapd2, "02:11:22:33:44:66", DPP_PA_AUTHENTICATION_REQ, attrs)
        try:
            conn, addr = server.accept()
        except socket.timeout:
            pass
        if conn:
            # Reply to make the Relay use the removed BSS
            dpp_tcp_recv(conn)
            dpp_tcp_send(conn, b'\x09' + dpp_msg(DPP_PA_AUTHENTICATION_RESP,
                                                 dpp_attr(ATTR_STATUS, b'\x00')))
            time.sleep(0.5)
        check_alive(hapd2)
        if conn:
            raise Exception("Controller of a removed BSS used")
    finally:
        if conn:
            conn.close()
        server.close()

def test_dpp_intro_peer_connector_expiry(dev, apdev):
    """DPP network introduction and PMKSA expiration based on peer Connector"""
    check_dpp_capab(dev[0], min_ver=2)
    params = {"ssid": "dpp",
              "wpa": "2",
              "wpa_key_mgmt": "DPP",
              "ieee80211w": "2",
              "rsn_pairwise": "CCMP"}
    hapd = hostapd.add_ap(apdev[0], params)
    check_dpp_capab(hapd, min_ver=2)
    conf_id = hapd.dpp_configurator_add()
    cmd = "DPP_CONFIGURATOR_SIGN conf=ap-dpp configurator=%d" % conf_id
    if "FAIL" in hapd.request(cmd):
        raise Exception("Failed to generate own configuration")
    update_hapd_config(hapd)
    try:
        dev[0].set("dpp_config_processing", "2")
        expiry = int(time.time()) + 1000
        dpp_start(dev, hapd, conf="sta-dpp", configurator=conf_id,
                  extra="expiry=%d" % expiry)
        wait_auth_success(dev[0], hapd, configurator=hapd, enrollee=dev[0])
        dev[0].wait_connected()
        found = False
        for line in hapd.request("PMKSA").splitlines():
            if dev[0].own_addr() not in line:
                continue
            logger.info("PMKSA: " + line)
            found = True
            if int(line.split(' ')[3]) > 1000:
                raise Exception("PMKSA lifetime longer than Connector lifetime")
        if not found:
            raise Exception("PMKSA cache entry not found")
    finally:
        dev[0].set("dpp_config_processing", "0", allow_fail=True)

def test_dpp_auth_resp_after_success(dev, apdev):
    """DPP Authentication Response after completed authentication"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        ext_mgmt(dev[1], True)
        id0, peer = dpp_start(dev, dev[1], conf="sta-dpp",
                              configurator=dev[1].dpp_configurator_add())
        msg = dpp_wait_frame(dev[1], DPP_PA_AUTHENTICATION_RESP)
        process_frame(dev[1], msg['frame'])
        ev = dev[1].wait_event(["DPP-AUTH-SUCCESS"], timeout=1)
        if ev is None:
            raise Exception("Authentication not completed")
        gas = dev[1].mgmt_rx()
        if gas is None:
            raise Exception("Configuration Request not received")

        # Replayed frame
        process_frame(dev[1], msg['frame'])
        ev = dev[1].wait_event(["DPP-AUTH-DIRECTION", "DPP-AUTH-SUCCESS"],
                               timeout=0.1)
        replayed = ev is not None

        # Forged frame with another protocol key
        dpp_inject(dev[1], dev[0].own_addr(), DPP_PA_AUTHENTICATION_RESP,
                   dpp_invalid_attrs(dpp_pkhash(dev[0], id0)), ext=True)

        process_frame(dev[1], gas['frame'])
        ev = process_until(dev[1], ["DPP-CONF-SENT", "DPP-CONF-FAILED"])
        if ev is None or "DPP-CONF-SENT" not in ev:
            raise Exception("Configuration failed after forged Authentication Response")
        if replayed:
            raise Exception("Replayed Authentication Response processed")
    finally:
        ext_mgmt(dev[1], False)

def test_dpp_auth_resp_forged(dev, apdev):
    """DPP Authentication Response forged before the valid one"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    run_dpp_auth_resp_forged(dev, dev[1])

def test_dpp_auth_resp_forged_hostapd(dev, apdev):
    """DPP Authentication Response forged before the valid one (hostapd)"""
    check_dpp_capab(dev[0], min_ver=2)
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured", "channel": "1"})
    check_dpp_capab(hapd, min_ver=2)
    run_dpp_auth_resp_forged(dev, hapd)

def run_dpp_auth_resp_forged(dev, initiator):
    try:
        ext_mgmt(initiator, True)
        id0, peer = dpp_start(dev, initiator, mutual=True, conf="sta-dpp",
                              configurator=initiator.dpp_configurator_add())
        for i in range(20):
            ev = initiator.wait_event(["MGMT-RX", "MGMT-TX-STATUS"], timeout=5)
            if ev is None:
                raise Exception("Authentication Response not received")
            if "MGMT-TX-STATUS" in ev:
                initiator.request("MGMT_TX_STATUS_PROCESS " + ev.split(' ', 1)[1])
                continue
            frame = binascii.unhexlify(ev.split(' ')[-1])
            if dpp_frame_type({'payload': frame[24:]}) == DPP_PA_AUTHENTICATION_RESP:
                break
        dpp_inject(initiator, dev[0].own_addr(), DPP_PA_AUTHENTICATION_RESP,
                   dpp_invalid_attrs(dpp_pkhash(dev[0], id0)), ext=True)
        process_frame(initiator, frame)
        ev = process_until(initiator, ["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is None:
            raise Exception("Valid Authentication Response not accepted")
        ev = process_until(initiator, ["DPP-CONF-SENT", "DPP-CONF-FAILED"])
        if ev is None or "DPP-CONF-SENT" not in ev:
            raise Exception("Configuration not completed")
    finally:
        ext_mgmt(initiator, False)

def test_dpp_auth_conf_forged(dev, apdev):
    """DPP Authentication Confirm forged before the valid one"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        ext_mgmt(dev[0], True)
        id0, peer = dpp_start(dev, dev[1], conf="sta-dpp",
                              configurator=dev[1].dpp_configurator_add())
        msg = dpp_wait_frame(dev[0], DPP_PA_AUTHENTICATION_CONF)
        dpp_inject(dev[0], dev[1].own_addr(), DPP_PA_AUTHENTICATION_CONF,
                   dpp_invalid_attrs(dpp_pkhash(dev[0], id0)), ext=True)
        process_frame(dev[0], msg['frame'])
        ev = process_until(dev[0], ["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"])
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Valid Authentication Confirm not accepted")
    finally:
        ext_mgmt(dev[0], False)

def test_dpp_chirp_forged_auth_req(dev, apdev):
    """DPP chirping not stopped by an invalid Authentication Request"""
    check_dpp_capab(dev[0], min_ver=2)
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    if "OK" not in dev[0].request("DPP_CHIRP own=%d iter=5" % id0):
        raise Exception("DPP_CHIRP failed")
    ev = dev[0].wait_event(["DPP-TX "], timeout=10)
    if ev is None or "type=13" not in ev:
        raise Exception("Presence Announcement not sent")
    dpp_inject(dev[0], "02:11:22:33:44:55", DPP_PA_AUTHENTICATION_REQ,
               dpp_invalid_attrs(32 * b'\x11', 32 * b'\x22'))
    dev[0].dump_monitor()
    ev = dev[0].wait_event(["DPP-TX ", "DPP-CHIRP-STOPPED"], timeout=40)
    if ev is None or "type=13" not in ev:
        raise Exception("Presence Announcements stopped")
    dev[0].request("DPP_STOP_CHIRP")

def test_dpp_no_config_request(dev, apdev):
    """DPP Configurator and no Configuration Request"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    run_dpp_no_config_request(dev, dev[1])

def test_dpp_no_config_request_hostapd(dev, apdev):
    """DPP Configurator and no Configuration Request (hostapd)"""
    check_dpp_capab(dev[0], min_ver=2)
    hapd = hostapd.add_ap(apdev[0], {"ssid": "unconfigured", "channel": "1"})
    check_dpp_capab(hapd, min_ver=2)
    run_dpp_no_config_request(dev, hapd, inject=True)

def run_dpp_no_config_request(dev, configurator, inject=False):
    try:
        ext_mgmt(dev[0], True)
        dpp_start(dev, configurator, conf="sta-dpp",
                  configurator=configurator.dpp_configurator_add())
        dpp_wait_frame(dev[0], DPP_PA_AUTHENTICATION_CONF)
        ev = configurator.wait_event(["DPP-AUTH-SUCCESS"], timeout=2)
        if ev is None:
            raise Exception("Authentication not completed")
        if inject:
            # GAS Initial Request from another device
            frame = struct.pack('<HH', 0x00d0, 0) + mac(configurator.own_addr())
            frame += mac("02:11:22:33:44:55") + mac(configurator.own_addr())
            frame += struct.pack('<H', 0) + struct.pack('BBB', 4, 10, 1)
            frame += binascii.unhexlify("6c087fdd05506f9a1a01")
            data = dpp_attr(ATTR_WRAPPED_DATA, 60 * b'\x11')
            frame += struct.pack('<H', len(data)) + data
            ext_mgmt(configurator, True)
            process_frame(configurator, frame)
            ext_mgmt(configurator, False)
        ev = configurator.wait_event(["DPP-CONF-FAILED"], timeout=12)
        if ev is None:
            raise Exception("Configuration failure not reported")
    finally:
        ext_mgmt(dev[0], False)

def test_dpp_conf_result_forged(dev, apdev):
    """DPP Configuration Result forged before the valid one"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        ext_mgmt(dev[1], True)
        dpp_start(dev, dev[1], conf="sta-dpp",
                  configurator=dev[1].dpp_configurator_add())
        msg = dpp_wait_frame(dev[1], DPP_PA_CONFIGURATION_RESULT)
        dpp_inject(dev[1], dev[0].own_addr(), DPP_PA_CONFIGURATION_RESULT,
                   dpp_attr(ATTR_WRAPPED_DATA, 60 * b'\x11'), ext=True)
        process_frame(dev[1], msg['frame'])
    finally:
        ext_mgmt(dev[1], False)
    ev = dev[1].wait_event(["DPP-CONF-SENT", "DPP-CONF-FAILED"], timeout=2)
    if ev is None or "DPP-CONF-SENT" not in ev:
        raise Exception("Valid Configuration Result not accepted: " + str(ev))

def test_dpp_conn_status_result_forged(dev, apdev):
    """DPP Connection Status Result forged before the valid one"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    passphrase = "secret passphrase"
    params = hostapd.wpa2_params(ssid="dpp-status", passphrase=passphrase)
    hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("dpp_config_processing", "2")
        ext_mgmt(dev[1], True)
        dpp_start(dev, dev[1], conf="sta-psk", ssid="dpp-status",
                  passphrase=passphrase, conn_status=True)
        msg = dpp_wait_frame(dev[1], DPP_PA_CONNECTION_STATUS_RESULT)
        attrs = dpp_attr(ATTR_WRAPPED_DATA, 60 * b'\x11')
        for addr in ["02:11:22:33:44:55", dev[0].own_addr()]:
            dpp_inject(dev[1], addr, DPP_PA_CONNECTION_STATUS_RESULT, attrs,
                       ext=True)
        process_frame(dev[1], msg['frame'])
        ev = dev[1].wait_event(["DPP-CONN-STATUS-RESULT", "DPP-CONF-FAILED"],
                               timeout=20)
        if ev is None or "result=0" not in ev:
            raise Exception("Valid status not accepted: " + str(ev))
    finally:
        ext_mgmt(dev[1], False)
        dev[0].set("dpp_config_processing", "0", allow_fail=True)

def test_dpp_conn_status_channel_list(dev, apdev):
    """DPP Connection Status Result and full channel list"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        dev[0].set("dpp_config_processing", "2")
        dpp_start(dev, dev[1], conf="sta-psk", ssid="dpp-status",
                  passphrase="secret passphrase", conn_status=True)
        wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0])
        ev = dev[1].wait_event(["DPP-CONN-STATUS-RESULT"], timeout=20)
        if ev is None or "result=10" not in ev:
            raise Exception("Unexpected connection status: " + str(ev))
        channels = ev.split("channel_list=")[1].split(' ')[0]
        for ch in ["81/1", "115/", "125/"]:
            if ch not in channels:
                raise Exception("Channel missing from the list: " + ev)
    finally:
        dev[0].set("dpp_config_processing", "0", allow_fail=True)

def test_dpp_pkex_responder_timeout(dev, apdev):
    """DPP PKEX Responder timeout for Commit-Reveal Request"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)
    check_dpp_capab(dev[2], min_ver=3)
    try:
        ext_mgmt(dev[1], True)
        dev[0].dpp_pkex_resp(2437, identifier="test", code="secret")
        dev[1].dpp_pkex_init(identifier="test", code="secret")
        if dev[1].mgmt_rx() is None:
            raise Exception("PKEX Exchange Response not received")
        dev[1].request("DPP_PKEX_REMOVE *")
        time.sleep(6)
        dev[0].dump_monitor()
        dev[2].dpp_pkex_init(identifier="test", code="secret")
        wait_auth_success(dev[0], dev[2])
    finally:
        ext_mgmt(dev[1], False)

def test_dpp_configurator_ppkey_curve_mismatch(dev, apdev):
    """DPP Configurator with ppKey using different curve"""
    check_dpp_capab(dev[0], min_ver=2)
    id1 = dev[0].dpp_configurator_add(curve="prime256v1")
    id2 = dev[0].dpp_configurator_add(curve="secp384r1")
    key1 = dev[0].request("DPP_CONFIGURATOR_GET_KEY %d" % id1)
    key2 = dev[0].request("DPP_CONFIGURATOR_GET_KEY %d" % id2)
    cmd = "DPP_CONFIGURATOR_ADD curve=prime256v1 key=%s ppkey=%s"
    if "FAIL" in dev[0].request(cmd % (key1, key1)):
        raise Exception("Valid ppKey rejected")
    if "FAIL" not in dev[0].request(cmd % (key1, key2)):
        raise Exception("ppKey with mismatching curve accepted")

def test_dpp_configurator_unsupported_curve(dev, apdev):
    """DPP Configurator with C-sign-key using an unsupported curve"""
    check_dpp_capab(dev[0], min_ver=2)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.backends import default_backend
    except ImportError:
        raise HwsimSkip("cryptography python module not available")
    id = dev[0].dpp_configurator_add(curve="prime256v1")
    ppkey = dev[0].request("DPP_CONFIGURATOR_GET_KEY %d" % id)
    key = ec.generate_private_key(ec.SECP224R1(), default_backend())
    der = key.private_bytes(serialization.Encoding.DER,
                            serialization.PrivateFormat.TraditionalOpenSSL,
                            serialization.NoEncryption())
    cmd = "DPP_CONFIGURATOR_ADD key=%s ppkey=%s" % (binascii.hexlify(der).decode(), ppkey)
    if "FAIL" not in dev[0].request(cmd):
        raise Exception("C-sign-key with unsupported curve accepted")
    check_alive(dev[0])

def test_dpp_mud_url_control_char(dev, apdev):
    """DPP MUD URL with control characters"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    try:
        # The value is used without escaping, so this results in a JSON escape
        dev[0].set("dpp_mud_url", "https://example.com/\\nFOO")
        dpp_start(dev, dev[1], conf="sta-dpp",
                  configurator=dev[1].dpp_configurator_add())
        while True:
            ev = dev[1].wait_event(["DPP-MUD-URL", "DPP-CONF-SENT"], timeout=5)
            if ev is None:
                raise Exception("Configuration not completed")
            if "DPP-CONF-SENT" in ev:
                break
            if "\n" in ev or "FOO" not in ev:
                raise Exception("MUD URL with a newline indicated")
    finally:
        dev[0].set("dpp_mud_url", "")

def test_dpp_pb_result_only_for_pb(dev, apdev):
    """DPP push button result not indicated for QR Code"""
    check_dpp_capab(dev[0], min_ver=3)
    check_dpp_capab(dev[1], min_ver=3)
    dpp_start(dev, dev[1], conf="sta-dpp",
              configurator=dev[1].dpp_configurator_add())
    wait_auth_success(dev[0], dev[1], configurator=dev[1], enrollee=dev[0])
    ev = dev[0].wait_event(["DPP-PB-RESULT"], timeout=0.5)
    if ev is not None:
        raise Exception("Unexpected push button result: " + ev)

def dpp_intro_ap(apdev):
    params = {"ssid": "dpp",
              "wpa": "2",
              "wpa_key_mgmt": "DPP",
              "ieee80211w": "2",
              "rsn_pairwise": "CCMP",
              "dpp_connector": params1_ap_connector,
              "dpp_csign": params1_csign,
              "dpp_netaccesskey": params1_ap_netaccesskey}
    return hostapd.add_ap(apdev, params)

def dpp_intro_connect(dev, **kwargs):
    dev.connect("dpp", key_mgmt="DPP", scan_freq="2412", ieee80211w="2",
                dpp_csign=params1_csign, dpp_connector=params1_sta_connector,
                dpp_netaccesskey=params1_sta_netaccesskey, **kwargs)

def test_dpp_peer_discovery_resp_replay(dev, apdev):
    """DPP Peer Discovery Response replayed after introduction"""
    check_dpp_capab(dev[0])
    dpp_intro_ap(apdev[0])
    try:
        ext_mgmt(dev[0], True)
        dpp_intro_connect(dev[0], wait_connect=False)
        msg = dpp_wait_frame(dev[0], DPP_PA_PEER_DISCOVERY_RESP)
        process_frame(dev[0], msg['frame'])
        dev[0].wait_connected()
        dev[0].dump_monitor()
        process_frame(dev[0], msg['frame'])
        ev = dev[0].wait_event(["DPP-INTRO", "CTRL-EVENT-DISCONNECTED",
                                "Trying to associate",
                                "Trying to authenticate"], timeout=1)
        if ev is not None:
            raise Exception("Replayed frame processed: " + ev)
    finally:
        ext_mgmt(dev[0], False)

def test_dpp_private_peer_introduction_events(dev, apdev):
    """DPP private peer introduction events"""
    check_dpp_capab(dev[0], min_ver=3)
    dpp_intro_ap(apdev[0])
    dpp_intro_connect(dev[0], dpp_connector_privacy="1", wait_connect=False)
    ev = dev[0].wait_event(["DPP-TX "], timeout=10)
    if ev is None or "type=21" not in ev:
        raise Exception("Query not sent: " + str(ev))
    seen_intro = False
    seen_update = False
    while not (seen_intro and seen_update):
        ev = dev[0].wait_event(["DPP-INTRO", "DPP-TX "], timeout=5)
        if ev is None:
            raise Exception("Private introduction events not seen")
        if "DPP-INTRO" in ev:
            if "peer=" + apdev[0]['bssid'] not in ev:
                raise Exception("Unexpected peer address: " + ev)
            seen_intro = True
        else:
            if "type=23" not in ev:
                raise Exception("Unexpected TX type: " + ev)
            seen_update = True
    dev[0].wait_connected()

def dpp_reconfig_start(dev, apdev):
    """Provision dev[0] with dev[1] and start sending Reconfig Announcements"""
    run_dpp_reconfig_connector(dev, apdev, test_retries=True)
    ssid = binascii.hexlify(b"reconfig").decode()
    password = binascii.hexlify(b"another secret passphrase").decode()
    dev[1].set("dpp_configurator_params",
               "conf=sta-psk ssid=%s pass=%s" % (ssid, password))

def dpp_reconfig_cleanup(dev):
    for d in dev[0:2]:
        ext_mgmt(d, False)
        d.request("DPP_STOP_CHIRP")
        d.request("DPP_STOP_LISTEN")
    dev[0].set("dpp_config_processing", "0", allow_fail=True)
    dev[1].set("dpp_configurator_params", "", allow_fail=True)

def test_dpp_reconfig_replayed_frames(dev, apdev):
    """DPP reconfiguration and replayed authentication frames"""
    try:
        dpp_reconfig_start(dev, apdev)
        ext_mgmt(dev[0], True)
        ext_mgmt(dev[1], True)
        dev[1].dpp_listen(2437)
        dev[0].dump_monitor()

        # Forward frames until both ends have completed authentication
        resp = None
        conf = None
        for i in range(500):
            for d in dev[0:2]:
                msg = d.mgmt_rx(timeout=0.05)
                if msg is None:
                    continue
                frame_type = dpp_frame_type(msg)
                process_frame(d, msg['frame'], int(msg['freq']))
                if frame_type == DPP_PA_RECONFIG_AUTH_RESP:
                    resp = msg
                elif frame_type == DPP_PA_RECONFIG_AUTH_CONF:
                    conf = msg
            if conf:
                break
        if not resp or not conf:
            raise Exception("Reconfiguration authentication not completed")
        ev = dev[0].wait_event(["GAS-QUERY-START"], timeout=1)
        if ev is None:
            raise Exception("Configuration Request not sent")
        dev[1].dump_monitor()
        process_frame(dev[0], conf['frame'], 2437)
        ev = dev[0].wait_event(["GAS-QUERY-START"], timeout=0.2)
        if ev is not None:
            raise Exception("Replayed Reconfig Authentication Confirm processed")
        process_frame(dev[1], resp['frame'], 2437)
        ev = dev[1].wait_event(["DPP-TX "], timeout=0.2)
        if ev is not None:
            raise Exception("Replayed Reconfig Authentication Response processed")
    finally:
        dpp_reconfig_cleanup(dev)

def test_dpp_reconfig_no_auth_conf(dev, apdev):
    """DPP reconfiguration and missing Authentication Confirm"""
    try:
        dpp_reconfig_start(dev, apdev)
        ext_mgmt(dev[0], True)
        dev[1].dpp_listen(2437)
        dpp_wait_frame(dev[0], DPP_PA_RECONFIG_AUTH_CONF, freq=2437)
        ext_mgmt(dev[0], False)
        dev[1].request("DPP_STOP_LISTEN")
        dev[0].request("DPP_STOP_CHIRP")
        time.sleep(3)
        dev[0].dump_monitor()
        # The previous exchange needs to have been terminated
        dpp_start(dev, dev[2], conf="sta-dpp",
                  configurator=dev[2].dpp_configurator_add())
        wait_auth_success(dev[0], dev[2], configurator=dev[2], enrollee=dev[0])
    finally:
        dpp_reconfig_cleanup(dev)

def test_dpp_reconfig_announcement_other_curve(dev, apdev):
    """DPP reconfiguration after forged announcement with another curve"""
    try:
        dpp_reconfig_start(dev, apdev)
        csign_hash = dpp_csign_hash(dev[1].request("DPP_CONFIGURATOR_GET_KEY 1"))
        dpp_inject(dev[1], "02:11:22:33:44:55", DPP_PA_RECONFIG_ANNOUNCEMENT,
                   reconfig_announcement(csign_hash, group=20))
        ev = dev[1].wait_event(["DPP-TX "], timeout=2)
        if ev is None or "type=15" not in ev:
            raise Exception("Reconfig Authentication Request not sent")
        time.sleep(3)
        dev[0].dump_monitor()
        dev[1].dump_monitor()
        dev[1].dpp_listen(2437)
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                               timeout=60)
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Reconfiguration failed")
        dev[0].wait_connected()
    finally:
        dpp_reconfig_cleanup(dev)

def dpp_get_attr(msg, attr):
    """Get an attribute from a DPP frame received over TCP"""
    pos = 7
    while pos + 4 <= len(msg):
        attr_id, attr_len = struct.unpack('<HH', msg[pos:pos + 4])
        pos += 4
        if attr_id == attr:
            return msg[pos:pos + attr_len]
        pos += attr_len
    raise Exception("Attribute 0x%x not found" % attr)

def test_dpp_reconfig_tcp_other_curve(dev, apdev):
    """DPP reconfiguration over TCP and concurrent use of different curves"""
    check_dpp_capab(dev[1], min_ver=2)
    conf_id = dev[1].dpp_configurator_add()
    csign_hash = dpp_csign_hash(dev[1].request("DPP_CONFIGURATOR_GET_KEY %d" % conf_id))
    if "OK" not in dev[1].request("DPP_CONTROLLER_START"):
        raise Exception("Failed to start Controller")
    socks = []
    connectors = []
    try:
        # The Connector used in the first exchange, which remains pending, must
        # not be replaced due to the other curve in the second one.
        for group in [19, 20, 19]:
            sock = dpp_tcp_connect()
            socks.append(sock)
            attrs = reconfig_announcement(csign_hash, group=group)
            dpp_tcp_send(sock, b'\x09' + dpp_msg(DPP_PA_RECONFIG_ANNOUNCEMENT,
                                                 attrs))
            msg = dpp_tcp_recv(sock)
            if msg is None or msg[6] != DPP_PA_RECONFIG_AUTH_REQ:
                raise Exception("Reconfig Authentication Request not received")
            connectors.append(dpp_get_attr(msg, ATTR_CONNECTOR))
        if connectors[0] == connectors[1]:
            raise Exception("Same Connector used with different curves")
        if connectors[0] != connectors[2]:
            raise Exception("Connector replaced during a pending exchange")
    finally:
        for sock in socks:
            sock.close()
        dev[1].request("DPP_CONTROLLER_STOP")

def test_dpp_reconfig_relay_auth_resp_replay(dev, apdev):
    """DPP reconfiguration through Relay and replayed Authentication Response"""
    proxy = DppTcpProxy(DPP_PA_RECONFIG_AUTH_RESP)
    try:
        dpp_reconfig_start(dev, apdev)
        id1 = dev[1].dpp_bootstrap_gen()
        pkhash = dpp_bootstrap_info(dev[1], id1, "pkhash")
        if "OK" not in dev[1].request("DPP_CONTROLLER_START tcp_port=8910"):
            raise Exception("Failed to start Controller")
        params = {"ssid": "unconfigured", "channel": "6",
                  "dpp_controller": "ipaddr=127.0.0.1 pkhash=" + pkhash}
        relay = hostapd.add_ap(apdev[1], params)
        check_dpp_capab(relay, min_ver=2)
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                               timeout=60)
        if proxy.duplicated < 1:
            raise Exception("Reconfig Authentication Response not replayed")
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Reconfiguration failed")
        if proxy.duplicated != 1:
            raise Exception("Reconfiguration did not succeed on the first attempt")
    finally:
        proxy.close()
        dev[1].request("DPP_CONTROLLER_STOP")
        dpp_reconfig_cleanup(dev)

def test_dpp_reconfig_continue_after_no_auth_conf(dev, apdev):
    """DPP Reconfig Announcements continue after missing Authentication Confirm"""
    try:
        dpp_reconfig_start(dev, apdev)
        ext_mgmt(dev[0], True)
        dev[1].dpp_listen(2437)
        dpp_wait_frame(dev[0], DPP_PA_RECONFIG_AUTH_CONF, freq=2437)
        ext_mgmt(dev[0], False)
        dev[1].request("DPP_STOP_LISTEN")
        dev[0].dump_monitor()
        dev[1].dump_monitor()
        ev = dev[0].wait_event(["DPP-TX "], timeout=40)
        if ev is None or "type=14" not in ev:
            raise Exception("Reconfig Announcements stopped")
        dev[1].dpp_listen(2437)
        ev = dev[0].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                               timeout=60)
        if ev is None or "DPP-CONF-RECEIVED" not in ev:
            raise Exception("Reconfiguration failed")
        dev[0].wait_connected()
    finally:
        dpp_reconfig_cleanup(dev)

def test_dpp_reconfig_auth_req_after_chirp(dev, apdev):
    """DPP Reconfig Authentication Request after last announcement"""
    try:
        dpp_reconfig_start(dev, apdev)
        dev[0].request("DPP_STOP_CHIRP")
        ext_mgmt(dev[0], True)
        dev[1].dpp_listen(2437)
        time.sleep(0.1)
        id = dev[0].list_networks()[0]['id']
        if "OK" not in dev[0].request("DPP_RECONFIG %s iter=1" % id):
            raise Exception("Failed to start reconfiguration")
        dev[0].dump_monitor()
        msg = dpp_wait_frame(dev[0], DPP_PA_RECONFIG_AUTH_REQ, freq=2437)
        dev[1].request("DPP_STOP_LISTEN")
        ev = dev[0].wait_event(["DPP-CHIRP-STOPPED"], timeout=30)
        if ev is None:
            raise Exception("Announcements not completed")
        process_frame(dev[0], msg['frame'], 2437)
        ev = dev[0].wait_event(["DPP-TX "], timeout=2)
        if ev is None or "type=16" not in ev:
            raise Exception("Reconfig Authentication Response not sent")
        ev = dev[0].wait_event(["DPP-TX "], timeout=5)
        if ev is not None:
            raise Exception("Unexpected frame sent after the timeout: " + ev)
        check_alive(dev[0])
    finally:
        dpp_reconfig_cleanup(dev)

def test_dpp_configurator_backup_invalid(dev, apdev):
    """DPP Configurator backup with an invalid key package"""
    check_dpp_capab(dev[0], min_ver=2)
    check_dpp_capab(dev[1], min_ver=2)
    conf_id = dev[0].dpp_configurator_add()
    id0 = dev[0].dpp_bootstrap_gen(chan="81/1", mac=True)
    uri0 = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id0)
    try:
        dev[0].set("dpp_configurator_params",
                   "conf=configurator configurator=%d" % conf_id)
        dev[0].dpp_listen(2412, role="configurator")
        with alloc_fail(dev[1], 1, "dpp_parse_one_asymmetric_key"):
            dev[1].dpp_auth_init(uri=uri0, role="enrollee",
                                 netrole="configurator")
            ev = dev[1].wait_event(["DPP-CONF-RECEIVED", "DPP-CONF-FAILED"],
                                   timeout=5)
            if ev is None:
                raise Exception("Configuration result not reported")
            if "DPP-CONF-RECEIVED" in ev:
                raise Exception("Invalid Configurator backup accepted")
    finally:
        dev[0].set("dpp_configurator_params", "", allow_fail=True)
