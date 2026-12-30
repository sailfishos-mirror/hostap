# EAP protocol tests with emulated servers and peers for tunneled methods
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()

import hostapd
from utils import *
from eap_emulated import *
from eap_utils import *

NO_TLS13 = "tls_disable_tlsv1_3=1"
ONLY_TLS13 = "tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1 tls_disable_tlsv1_2=1 tls_disable_tlsv1_3=0"

def check_openssl():
    if not openssl_imported:
        raise HwsimSkip("OpenSSL python method not available")

def run_skip_phase2_on_reauth(dev, apdev, method, eap_type, version, identity,
                              **kwargs):
    check_openssl()
    check_eap_capa(dev[0], "MSCHAPV2")

    logger.info("Full authentication with the real authentication server")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, method, identity, password="password",
                ca_cert="auth_serv/ca.pem", **kwargs)
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.disable()
    dev[0].flush_scan_cache()
    dev[0].dump_monitor()

    def flow():
        conn = tls_connection(True)
        out = yield from srv_tls_handshake(conn, eap_type, version)
        yield from srv_tls_send(eap_type, version, out)
        logger.info("Skip Phase 2 even though the session was not resumed")
        yield EAP_CODE_SUCCESS

    logger.info("Server that does not resume the session and skips Phase 2")
    with EmulatedServer(apdev[1], flow) as hapd2:
        dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)
        dev[0].request("RECONNECT")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-METHOD"], timeout=15)
        if ev is None:
            raise Exception("EAP method not started")
        wait_eap_result(dev[0], False)
        dev[0].request("REMOVE_NETWORK all")

def test_eap_tunnel_peap_reauth_skip_phase2(dev, apdev):
    """EAP-PEAP reauthentication with server skipping Phase 2 without session resumption"""
    run_skip_phase2_on_reauth(dev, apdev, "PEAP", EAP_TYPE_PEAP, 0, "user",
                              anonymous_identity="peap",
                              phase1="peapver=0 " + NO_TLS13,
                              phase2="auth=MSCHAPV2")

def test_eap_tunnel_ttls_reauth_skip_phase2(dev, apdev):
    """EAP-TTLS reauthentication with server skipping Phase 2 without session resumption"""
    run_skip_phase2_on_reauth(dev, apdev, "TTLS", EAP_TYPE_TTLS, 0, "user",
                              anonymous_identity="ttls", phase1=NO_TLS13,
                              phase2="autheap=MSCHAPV2")

def peap_gtc_flow(end):
    def flow():
        conn = tls_connection(True)
        out = yield from srv_tls_handshake(conn, EAP_TYPE_PEAP, 0)
        yield from srv_tls_send(EAP_TYPE_PEAP, 0, out)
        resp = yield from srv_tls_exchange(conn, EAP_TYPE_PEAP, 0,
                                           struct.pack("B", EAP_TYPE_IDENTITY))
        logger.info("Phase 2 identity: " + str(resp))
        resp = yield from srv_tls_exchange(conn, EAP_TYPE_PEAP, 0,
                                           struct.pack("B", EAP_TYPE_GTC) +
                                           b'Password')
        logger.info("Phase 2 GTC: " + str(resp))
        if resp != struct.pack("B", EAP_TYPE_GTC) + b'password':
            raise Exception("Unexpected GTC response")
        yield from end(conn)
    return flow

def run_peap_tls_ack(dev, apdev, phase1, success):
    check_openssl()
    check_eap_capa(dev[0], "GTC")

    def end(conn):
        yield struct.pack("BB", EAP_TYPE_PEAP, 0)
        yield EAP_CODE_SUCCESS

    with EmulatedServer(apdev[0], peap_gtc_flow(end)):
        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", scan_freq="2412",
                       eap="PEAP", identity="user", password="password",
                       ca_cert="auth_serv/ca.pem", phase2="auth=GTC",
                       phase1=phase1 + " " + NO_TLS13, wait_connect=False)
        wait_eap_result(dev[0], success)
        dev[0].request("REMOVE_NETWORK all")

def test_eap_tunnel_peap_tls_ack(dev, apdev):
    """EAP-PEAPv0 terminated with TLS ACK"""
    run_peap_tls_ack(dev, apdev, "peapver=0", True)

def test_eap_tunnel_peap_tls_ack_crypto_binding(dev, apdev):
    """EAP-PEAPv0 terminated with TLS ACK when cryptobinding is required"""
    run_peap_tls_ack(dev, apdev, "peapver=0 crypto_binding=2", False)

def check_peap_version(dev, version):
    status = dev.request("STATUS")
    if "EAP-PEAPv%d" % version not in status:
        raise Exception("Unexpected PEAP version: " + status)

def test_eap_tunnel_peap_crypto_binding_version(dev, apdev):
    """EAP-PEAP version selection when cryptobinding is required"""
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_eap_server_params()
    hapd = hostapd.add_ap(apdev[0], params)
    args = {"anonymous_identity": "peap", "password": "password",
            "ca_cert": "auth_serv/ca.pem", "phase2": "auth=MSCHAPV2"}

    logger.info("PEAPv1 is used by default")
    eap_connect(dev[0], hapd, "PEAP", "user", **args)
    check_peap_version(dev[0], 1)

    logger.info("Peer requires cryptobinding")
    eap_connect(dev[1], hapd, "PEAP", "user", phase1="crypto_binding=2",
                **args)
    check_peap_version(dev[1], 0)

    logger.info("Server requires cryptobinding")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    dev[1].request("REMOVE_NETWORK all")
    dev[1].wait_disconnected()
    hapd.disable()
    hapd.set("eap_peap_crypto_binding", "2")
    hapd.enable()
    dev[0].flush_scan_cache()
    dev[1].flush_scan_cache()
    dev[0].dump_monitor()
    dev[1].dump_monitor()
    eap_connect(dev[0], hapd, "PEAP", "user", **args)
    check_peap_version(dev[0], 0)

    logger.info("Server requires cryptobinding and peer does not support it")
    # The peer considers the exchange completed successfully when sending its
    # last message, so there is no EAP failure event for the EAP-Failure that
    # the server sends.
    dev[1].connect("test-wpa2-eap", key_mgmt="WPA-EAP", scan_freq="2412",
                   eap="PEAP", identity="user", phase1="crypto_binding=0",
                   wait_connect=False, **args)
    ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-DISCONNECTED"], timeout=15)
    if ev is None or "CTRL-EVENT-DISCONNECTED" not in ev:
        raise Exception("Connection without cryptobinding not rejected")

def test_eap_tunnel_tls_unexpected_appl_data(dev, apdev):
    """EAP-TLS and unexpected application data from server"""
    check_openssl()
    responses = []

    def flow():
        conn = tls_connection(True)
        out = yield from srv_tls_handshake(conn, EAP_TYPE_TLS, 0)
        out += tls_encrypt(conn, struct.pack(">BBHB", EAP_CODE_RESPONSE, 0, 5,
                                             EAP_TYPE_IDENTITY))
        resp = yield from srv_tls_send(EAP_TYPE_TLS, 0, out)
        responses.append(resp)
        yield EAP_CODE_SUCCESS

    with EmulatedServer(apdev[0], flow):
        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", scan_freq="2412",
                       eap="TLS", identity="tls user",
                       ca_cert="auth_serv/ca.pem",
                       client_cert="auth_serv/user.pem",
                       private_key="auth_serv/user.key",
                       phase1=NO_TLS13, wait_connect=False)
        wait_eap_result(dev[0], False)
        dev[0].request("REMOVE_NETWORK all")
    if len(responses) != 1 or responses[0][0] != EAP_TYPE_TLS:
        raise Exception("Unexpected response from the peer: " + str(responses))

def test_eap_tunnel_peap_tls_unexpected_appl_data(dev, apdev):
    """EAP-PEAP/EAP-TLS and unexpected application data from server"""
    check_openssl()
    check_eap_capa(dev[0], "TLS")
    responses = []

    def flow():
        conn = tls_connection(True)
        out = yield from srv_tls_handshake(conn, EAP_TYPE_PEAP, 0)
        yield from srv_tls_send(EAP_TYPE_PEAP, 0, out)
        yield from srv_tls_exchange(conn, EAP_TYPE_PEAP, 0,
                                    struct.pack("B", EAP_TYPE_IDENTITY))

        conn2 = tls_connection(True)
        inner = srv_tls_handshake(conn2, EAP_TYPE_TLS, 0)
        plain = next(inner)
        while True:
            resp = yield from srv_tls_exchange(conn, EAP_TYPE_PEAP, 0, plain)
            try:
                plain = inner.send(resp)
            except StopIteration as e:
                out = e.value
                break
        # Shorter than the EAP header
        out += tls_encrypt(conn2, b'A')
        resp = yield from srv_tls_exchange(conn, EAP_TYPE_PEAP, 0,
                                           struct.pack("BB", EAP_TYPE_TLS, 0) +
                                           out)
        responses.append(resp)
        yield EAP_CODE_FAILURE

    with EmulatedServer(apdev[0], flow):
        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", scan_freq="2412",
                       eap="PEAP", identity="tls user",
                       ca_cert="auth_serv/ca.pem",
                       ca_cert2="auth_serv/ca.pem",
                       client_cert2="auth_serv/user.pem",
                       private_key2="auth_serv/user.key",
                       phase1="peapver=0 " + NO_TLS13,
                       phase2="auth=TLS " + NO_TLS13, wait_connect=False)
        wait_eap_result(dev[0], False)
        dev[0].request("REMOVE_NETWORK all")
    if len(responses) != 1 or responses[0] != struct.pack("BB", EAP_TYPE_TLS,
                                                          0):
        raise Exception("Unexpected response from the peer: " + str(responses))

def run_inner_eap_tls13(dev, apdev, method, params, **kwargs):
    check_tls13_support(dev[0])
    check_eap_capa(dev[0], method)
    params["tls_flags"] = "[ENABLE-TLSv1.3]"
    hapd = hostapd.add_ap(apdev[0], params)
    check_tls13_support(hapd)
    eap_connect(dev[0], hapd, method, "cert user",
                anonymous_identity=method,
                ca_cert="auth_serv/ca.pem", phase1=NO_TLS13,
                ca_cert2="auth_serv/ca.pem",
                client_cert2="auth_serv/user.pem",
                private_key2="auth_serv/user.key", **kwargs)

def test_eap_tunnel_peap_eap_tls13(dev, apdev):
    """EAP-PEAP with inner EAP-TLS using TLS 1.3"""
    run_inner_eap_tls13(dev, apdev, "PEAP", int_eap_server_params(),
                        phase2="auth=TLS " + ONLY_TLS13)

def test_eap_tunnel_ttls_eap_tls13(dev, apdev):
    """EAP-TTLS with inner EAP-TLS using TLS 1.3"""
    run_inner_eap_tls13(dev, apdev, "TTLS", int_eap_server_params(),
                        phase2="autheap=TLS " + ONLY_TLS13)

def test_eap_tunnel_teap_eap_tls13(dev, apdev):
    """EAP-TEAP with inner EAP-TLS using TLS 1.3"""
    run_inner_eap_tls13(dev, apdev, "TEAP", int_teap_server_params(),
                        phase2="auth=TLS " + ONLY_TLS13)

def test_eap_tunnel_ttls_tls13_resumption_fragmentation(dev, apdev):
    """EAP-TTLS session resumption with TLS 1.3 and fragmentation"""
    check_tls13_support(dev[0])
    params = int_eap_server_params()
    params["tls_flags"] = "[ENABLE-TLSv1.3]"
    params["tls_session_lifetime"] = "60"
    params["fragment_size"] = "100"
    hapd = hostapd.add_ap(apdev[0], params)
    check_tls13_support(hapd)
    eap_connect(dev[0], hapd, "TTLS", "pap user",
                anonymous_identity="ttls", password="password",
                ca_cert="auth_serv/ca.pem", phase1=ONLY_TLS13,
                phase2="auth=PAP")
    if dev[0].get_status_field("tls_session_reused") != '0':
        raise Exception("Unexpected session resumption on the first connection")
    eap_reauth(dev[0], "TTLS")
    if dev[0].get_status_field("tls_session_reused") != '1':
        raise Exception("Session resumption not used on the second connection")

def write_user_file(params, name, users):
    fname = params['prefix'] + '.' + name
    with open(fname, "w") as f:
        f.write(users)
    return fname

def run_inner_tnc_only(dev, apdev, params, method, hparams, **kwargs):
    if not os.path.exists("tnc/libhostap_imc.so"):
        raise HwsimSkip("No IMC installed")
    check_eap_capa(dev[0], method)
    check_eap_capa(dev[0], "TNC")
    hparams["eap_user_file"] = write_user_file(params, 'eap_user',
                                               '"tnc-only"\tTNC\t[2]\n*\t%s\n' % method)
    hparams["tnc"] = "1"
    hapd = hostapd.add_ap(apdev[0], hparams)
    # Leave the IMVs loaded, but do not start TNC again after the inner EAP-TNC
    hapd.disable()
    hapd.set("tnc", "0")
    hapd.enable()

    logger.info("EAP-TNC as the only inner method when explicitly allowed")
    eap_connect(dev[0], hapd, method, "tnc-only", password="password",
                anonymous_identity=method, ca_cert="auth_serv/ca.pem",
                phase2="auth=TNC", **kwargs)

    logger.info("EAP-TNC as the only inner method when not allowed")
    eap_connect(dev[1], hapd, method, "tnc-only", password="password",
                anonymous_identity=method, ca_cert="auth_serv/ca.pem",
                phase2="auth=MSCHAPV2", expect_failure=True,
                local_error_report=True, **kwargs)

def int_fast_server_params():
    params = int_eap_server_params()
    params["pac_opaque_encr_key"] = "000102030405060708090a0b0c0d0e00"
    params["eap_fast_a_id"] = "101112131415161718191a1b1c1d1e00"
    params["eap_fast_a_id_info"] = "test server"
    return params

def test_eap_tunnel_fast_tnc_only(dev, apdev, params):
    """EAP-FAST peer and server using only TNC in Phase 2"""
    run_inner_tnc_only(dev, apdev, params, "FAST", int_fast_server_params(),
                       phase1="fast_provisioning=2",
                       pac_file="blob://fast_pac_tnc_only")

def test_eap_tunnel_teap_tnc_only(dev, apdev, params):
    """EAP-TEAP peer and server using only TNC in Phase 2"""
    run_inner_tnc_only(dev, apdev, params, "TEAP", int_teap_server_params())

def test_eap_tunnel_teap_tnc(dev, apdev):
    """EAP-TEAP with TNC after inner EAP-MSCHAPv2"""
    if not os.path.exists("tnc/libhostap_imc.so"):
        raise HwsimSkip("No IMC installed")
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    for separate in [None, "1"]:
        params = int_teap_server_params(eap_teap_separate_result=separate)
        params["tnc"] = "1"
        hapd = hostapd.add_ap(apdev[0], params)
        eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                    anonymous_identity="TEAP", ca_cert="auth_serv/ca.pem",
                    phase2="auth=MSCHAPV2")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()
        hapd.disable()
        dev[0].flush_scan_cache()
        dev[0].dump_monitor()

def run_interactive_password(dev, apdev, method, params, **kwargs):
    check_eap_capa(dev[0], method)
    check_eap_capa(dev[0], "MSCHAPV2")
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", scan_freq="2412",
                   eap=method, anonymous_identity=method, identity="user",
                   ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                   wait_connect=False, **kwargs)
    ev = dev[0].wait_event(["CTRL-REQ-PASSWORD", "CTRL-EVENT-EAP-FAILURE"],
                           timeout=10)
    if ev is None or "CTRL-REQ-PASSWORD" not in ev:
        raise Exception("Password not requested")
    id = ev.split(':')[0].split('-')[-1]
    dev[0].request("CTRL-RSP-PASSWORD-" + id + ":password")
    dev[0].wait_connected(timeout=10)

def test_eap_tunnel_fast_interactive_password(dev, apdev):
    """EAP-FAST with inner method requesting password"""
    run_interactive_password(dev, apdev, "FAST", int_fast_server_params(),
                             phase1="fast_provisioning=2",
                             pac_file="blob://fast_pac_interactive")

def test_eap_tunnel_teap_interactive_password(dev, apdev):
    """EAP-TEAP with inner method requesting password"""
    run_interactive_password(dev, apdev, "TEAP", int_teap_server_params())

def test_eap_tunnel_fast_unknown_identity(dev, apdev, params):
    """EAP-FAST and unknown identity in PAC-Opaque"""
    check_eap_capa(dev[0], "FAST")
    hparams = int_fast_server_params()
    hapd = hostapd.add_ap(apdev[0], hparams)
    eap_connect(dev[0], hapd, "FAST", "user", password="password",
                anonymous_identity="FAST", ca_cert="auth_serv/ca.pem",
                phase1="fast_provisioning=2", phase2="auth=GTC",
                pac_file="blob://fast_pac_unknown_id")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.disable()
    dev[0].flush_scan_cache()
    dev[0].dump_monitor()

    hparams = int_fast_server_params()
    hparams["eap_user_file"] = write_user_file(params, 'eap_user',
                                               '"FAST"\tFAST\n"other"\tGTC\t"password"\t[2]\n')
    hapd = hostapd.add_ap(apdev[1], hparams)
    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].request("RECONNECT")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-METHOD"], timeout=15)
    if ev is None:
        raise Exception("EAP method not started")
    wait_eap_result(dev[0], False, timeout=5)

def test_eap_tunnel_teap_unknown_client_cert(dev, apdev, params):
    """EAP-TEAP and unknown client certificate requiring inner authentication"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    hparams = int_teap_server_params(eap_teap_auth="2")
    hparams["eap_user_file"] = write_user_file(params, 'eap_user',
                                               '"TEAP"\tTEAP\n"user"\tMSCHAPV2\t"password"\t[2]\n')
    hapd = hostapd.add_ap(apdev[0], hparams)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP", ca_cert="auth_serv/ca.pem",
                client_cert="auth_serv/user.pem",
                private_key="auth_serv/user.key", phase2="auth=MSCHAPV2")

def test_eap_tunnel_teap_separate_result_user_and_machine(dev, apdev):
    """EAP-TEAP with separate Result TLV and both user and machine credentials"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    args = {"password": "password", "anonymous_identity": "TEAP",
            "ca_cert": "auth_serv/ca.pem"}
    machine = {"machine_identity": "machine",
               "machine_password": "machine-password"}
    for auth, seq in [("0", "0"), ("0", "1"), ("1", "0")]:
        logger.info("eap_teap_auth=%s eap_teap_method_sequence=%s" %
                    (auth, seq))
        params = int_teap_server_params(eap_teap_auth=auth, eap_teap_id="5",
                                        eap_teap_separate_result="1",
                                        eap_teap_method_sequence=seq)
        hapd = hostapd.add_ap(apdev[0], params)
        if auth == "0":
            args["phase2"] = "auth=MSCHAPV2"
        elif "phase2" in args:
            del args["phase2"]
        eap_connect(dev[0], hapd, "TEAP", "user", **args, **machine)
        logger.info("Machine credential not available")
        eap_connect(dev[1], hapd, "TEAP", "user", expect_failure=True,
                    local_error_report=True, **args)
        for i in range(2):
            dev[i].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()
        hapd.disable()
        for i in range(2):
            dev[i].flush_scan_cache()
            dev[i].dump_monitor()

def run_phase2_user_db(dev, apdev, params, method, key):
    check_eap_capa(dev[0], method)
    hparams = int_eap_server_params()
    users = '"inner"\t%s\t%s\n' % (method, 32 * "f")
    users += '"inner"\t%s\t%s\t[2]\n' % (method, key)
    users += '*\tTTLS\n'
    hparams["eap_user_file"] = write_user_file(params, 'eap_user', users)
    hapd = hostapd.add_ap(apdev[0], hparams)
    eap_connect(dev[0], hapd, "TTLS", "inner", password_hex=key,
                anonymous_identity="ttls", ca_cert="auth_serv/ca.pem",
                phase2="autheap=" + method)
    logger.info("Phase 1 credential must not be accepted in Phase 2")
    eap_connect(dev[1], hapd, "TTLS", "inner", password_hex=32 * "f",
                anonymous_identity="ttls", ca_cert="auth_serv/ca.pem",
                phase2="autheap=" + method, expect_failure=True,
                local_error_report=True)

def test_eap_tunnel_ttls_eap_pax_user_db(dev, apdev, params):
    """EAP-TTLS/EAP-PAX and separate Phase 1/2 credentials"""
    run_phase2_user_db(dev, apdev, params, "PAX",
                       "0123456789abcdef0123456789abcdef")

def test_eap_tunnel_ttls_eap_psk_user_db(dev, apdev, params):
    """EAP-TTLS/EAP-PSK and separate Phase 1/2 credentials"""
    run_phase2_user_db(dev, apdev, params, "PSK",
                       "0123456789abcdef0123456789abcdef")

def test_eap_tunnel_ttls_eap_ikev2_user_db(dev, apdev, params):
    """EAP-TTLS/EAP-IKEv2 and separate Phase 1/2 credentials"""
    run_phase2_user_db(dev, apdev, params, "IKEV2",
                       "0123456789abcdef0123456789abcdef")

def test_eap_tunnel_ikev2_not_allowed_user(dev, apdev):
    """EAP-IKEv2 with IDr for a user that is not allowed to use EAP-IKEv2"""
    check_eap_capa(dev[0], "IKEV2")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "IKEV2", "gpsk user",
                anonymous_identity="ikev2 user",
                password="abcdefghijklmnop0123456789abcdef",
                expect_failure=True, local_error_report=True)

def parse_teap_tlvs(data):
    tlvs = {}
    while len(data) >= 4:
        tlv_type, tlv_len = struct.unpack(">HH", data[0:4])
        tlvs[tlv_type & 0x3fff] = data[4:4 + tlv_len]
        data = data[4 + tlv_len:]
    logger.info("TEAP TLVs: " + str(tlvs))
    return tlvs

TEAP_TLV_IDENTITY_TYPE = 2
TEAP_TLV_RESULT = 3
TEAP_TLV_CRYPTO_BINDING = 12
TEAP_TLV_BASIC_PASSWORD_AUTH_REQ = 13
TEAP_TLV_BASIC_PASSWORD_AUTH_RESP = 14

def test_eap_tunnel_teap_skip_user_auth(dev, apdev):
    """EAP-TEAP server and peer trying to skip user authentication"""
    check_openssl()
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="5")
    start_radius_eap_server(apdev[0], params)
    peer = EmulatedPeer("TEAP")
    try:
        plain = peer.tls_connect(EAP_TYPE_TEAP, 1)
        if not plain:
            plain = peer.tunnel(b'')
        tlvs = parse_teap_tlvs(plain)
        if TEAP_TLV_BASIC_PASSWORD_AUTH_REQ not in tlvs:
            raise Exception("Basic-Password-Auth-Req not received")
        if tlvs[TEAP_TLV_IDENTITY_TYPE] != b'\x00\x01':
            raise Exception("User identity not requested")

        logger.info("Do not reply to the user authentication request")
        tlvs = parse_teap_tlvs(peer.tunnel(struct.pack(">HHH",
                                                       TEAP_TLV_IDENTITY_TYPE,
                                                       2, 1)))
        id_type = tlvs.get(TEAP_TLV_IDENTITY_TYPE)

        logger.info("Try to authenticate with only the machine credential")
        cred = b'\x07machine\x10machine-password'
        msg = struct.pack(">HH", TEAP_TLV_BASIC_PASSWORD_AUTH_RESP,
                          len(cred)) + cred
        msg += struct.pack(">HHH", TEAP_TLV_IDENTITY_TYPE, 2, 2)
        tlvs = parse_teap_tlvs(peer.tunnel(msg))
        if TEAP_TLV_CRYPTO_BINDING in tlvs or \
           tlvs.get(TEAP_TLV_RESULT) == b'\x00\x01':
            raise Exception("Server accepted authentication without user credential")
        if id_type != b'\x00\x01':
            raise Exception("User identity not requested again")
    finally:
        peer.close()

def ttls_avp(code, data):
    avp = struct.pack(">LL", code, 0x40000000 | (8 + len(data))) + data
    while len(avp) % 4:
        avp += b'\x00'
    return avp

def ttls_parse_eap(data):
    if len(data) < 8:
        return b''
    code, length = struct.unpack(">LL", data[0:8])
    if code != 79:
        raise Exception("Unexpected AVP code %d" % code)
    return data[8:length & 0xffffff]

def test_eap_tunnel_ttls_nak_tnc(dev, apdev):
    """EAP-TTLS server and peer trying to skip TNC"""
    check_openssl()
    if not os.path.exists("tnc/libhostap_imv.so"):
        raise HwsimSkip("No IMV installed")
    params = int_eap_server_params()
    params["tnc"] = "1"
    start_radius_eap_server(apdev[0], params)
    peer = EmulatedPeer("ttls")

    def inner(id, payload):
        eap = struct.pack(">BBH", EAP_CODE_RESPONSE, id,
                          4 + len(payload)) + payload
        return ttls_parse_eap(peer.tunnel(ttls_avp(79, eap)))

    try:
        peer.tls_connect(EAP_TYPE_TTLS, 0)
        eap = inner(0, struct.pack("B", EAP_TYPE_IDENTITY) + b'user')
        if eap[4] != EAP_TYPE_MSCHAPV2:
            raise Exception("Unexpected first inner method")
        eap = inner(eap[1], struct.pack("BBB", EAP_TYPE_NAK, EAP_TYPE_MD5,
                                        EAP_TYPE_GTC))
        if eap[4] != EAP_TYPE_MD5:
            raise Exception("Unexpected second inner method")
        digest = hashlib.md5(eap[1:2] + b'password' +
                             eap[6:6 + eap[5]]).digest()
        eap = inner(eap[1], struct.pack("BB", EAP_TYPE_MD5, 16) + digest)
        if eap[4] != EAP_TYPE_TNC:
            raise Exception("TNC not started")
        eap = inner(eap[1], struct.pack("BB", EAP_TYPE_NAK, EAP_TYPE_GTC))
        if peer.code == RADIUS_ACCESS_CHALLENGE and len(eap) > 4 and \
           eap[4] == EAP_TYPE_GTC:
            eap = inner(eap[1], struct.pack("B", EAP_TYPE_GTC) + b'password')
        if peer.code == RADIUS_ACCESS_ACCEPT:
            raise Exception("Server accepted authentication without TNC")
        if peer.code != RADIUS_ACCESS_REJECT:
            raise Exception("Authentication not rejected")
    finally:
        peer.close()

def test_eap_tunnel_ttls_tls13_resumption_success_ind(dev, apdev):
    """EAP-TTLS server and fragmented protected success indication"""
    check_openssl()
    params = int_eap_server_params()
    params["tls_flags"] = "[ENABLE-TLSv1.3]"
    params["tls_session_lifetime"] = "60"
    params["fragment_size"] = "100"
    hapd = start_radius_eap_server(apdev[0], params)
    check_tls13_support(hapd)
    tls13 = OpenSSL.SSL.TLS1_3_VERSION

    peer = EmulatedPeer("ttls")
    try:
        peer.tls_connect(EAP_TYPE_TTLS, 0, max_version=tls13)
        peer.tunnel(ttls_avp(1, b'pap user') +
                    ttls_avp(2, b'password' + 8 * b'\x00'))
        if peer.code != RADIUS_ACCESS_ACCEPT:
            raise Exception("Full authentication failed")
        session = peer.conn.get_session()
        # Prevent OpenSSL from marking the session not resumable when freeing
        # the connection
        peer.conn.set_shutdown(OpenSSL.SSL.SENT_SHUTDOWN)
    finally:
        peer.close()

    peer = EmulatedPeer("ttls")
    try:
        data = peer.tls_connect(EAP_TYPE_TTLS, 0, max_version=tls13,
                                session=session)
        if peer.code != RADIUS_ACCESS_CHALLENGE:
            raise Exception("Authentication completed before all fragments were sent")
        # This is sent only if the TLS session was resumed.
        if data != b'\x00':
            raise Exception("Protected success indication not received")
        peer.tls_send(EAP_TYPE_TTLS, 0, b'')
        if peer.code != RADIUS_ACCESS_ACCEPT:
            raise Exception("Session resumption failed")
    finally:
        peer.close()

def test_eap_tls_tls13_resumption_same_session(dev, apdev):
    """EAP-TLS server and the same TLS v1.3 session resumed multiple times"""
    check_openssl()
    params = int_eap_server_params()
    params["tls_flags"] = "[ENABLE-TLSv1.3]"
    params["tls_session_lifetime"] = "60"
    hapd = start_radius_eap_server(apdev[0], params)
    check_tls13_support(hapd)

    session = None
    for i in range(6):
        logger.info("Authentication attempt %d" % (i + 1))
        peer = EmulatedPeer("erp-tls@example.com")
        try:
            data = peer.tls_connect(EAP_TYPE_TLS, 0,
                                    max_version=OpenSSL.SSL.TLS1_3_VERSION,
                                    session=session, client_cert="user")
            if data != b'\x00':
                raise Exception("Protected success indication not received")
            peer.tls_send(EAP_TYPE_TLS, 0, b'')
            if peer.code != RADIUS_ACCESS_ACCEPT:
                raise Exception("Authentication failed")
            if session is None:
                session = peer.conn.get_session()
            # Prevent OpenSSL from marking the session not resumable when
            # freeing the connection
            peer.conn.set_shutdown(OpenSSL.SSL.SENT_SHUTDOWN)
        finally:
            peer.close()
    if not hapd.ping():
        raise Exception("No response to PING")
