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

def check_alive(dev):
    if "PONG" not in dev.request("PING"):
        raise Exception("Process not responding")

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

def test_dpp_tcp_conf_resp_before_auth(dev, apdev):
    """DPP over TCP and Configuration Response before authentication"""
    check_dpp_capab(dev[0], min_ver=2)
    try:
        from Cryptodome.Cipher import AES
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
        ev = dev[0].wait_event(["DPP-AUTH-SUCCESS"], timeout=1)
        if ev is not None:
            raise Exception("Authentication completed with removed key (Responder)")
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
