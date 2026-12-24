# EAP protocol tests with emulated servers and peers for tunneled methods
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()

import hostapd
from utils import *
from test_ap_eap import check_eap_capa, eap_connect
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
