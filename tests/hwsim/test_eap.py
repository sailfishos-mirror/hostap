# EAP authentication tests
# Copyright (c) 2019-2024, Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
import os
import shutil
import stat
import subprocess
import tempfile
import time

logger = logging.getLogger()

import hostapd
from wpasupplicant import WpaSupplicant
from hwsim import HWSimRadio
from utils import alloc_fail, fail_test, wait_fail_trigger, HwsimSkip
from eap_utils import *
from eap_emulated import *

def test_eap_teap_eap_mschapv2(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")
    eap_reauth(dev[0], "TEAP")

def test_eap_teap_eap_pwd(dev, apdev):
    """EAP-TEAP with inner EAP-PWD"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "PWD")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user-pwd-2",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=PWD")

def test_eap_teap_eap_eke(dev, apdev):
    """EAP-TEAP with inner EAP-EKE"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "EKE")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user-eke-2",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=EKE")

def test_eap_teap_basic_password_auth(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem")

def test_eap_teap_basic_password_auth_failure(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth failure"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="incorrect",
                ca_cert="auth_serv/ca.pem", expect_failure=True)

def test_eap_teap_basic_password_auth_no_password(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth and no password configured"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP",
                ca_cert="auth_serv/ca.pem", expect_failure=True)

def test_eap_teap_basic_password_auth_id0(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth (eap_teap_id=0)"""
    run_eap_teap_basic_password_auth_id(dev, apdev, 0)

def test_eap_teap_basic_password_auth_id1(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth (eap_teap_id=1)"""
    run_eap_teap_basic_password_auth_id(dev, apdev, 1)

def test_eap_teap_basic_password_auth_id2(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth (eap_teap_id=2)"""
    run_eap_teap_basic_password_auth_id(dev, apdev, 2, failure=True)

def test_eap_teap_basic_password_auth_id3(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth (eap_teap_id=3)"""
    run_eap_teap_basic_password_auth_id(dev, apdev, 3)

def test_eap_teap_basic_password_auth_id4(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth (eap_teap_id=4)"""
    run_eap_teap_basic_password_auth_id(dev, apdev, 4)

def run_eap_teap_basic_password_auth_id(dev, apdev, eap_teap_id, failure=False):
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1",
                                    eap_teap_id=str(eap_teap_id))
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem",
                expect_failure=failure)

def test_eap_teap_basic_password_auth_machine(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth using machine credential"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="2")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem")

def test_eap_teap_basic_password_auth_user_and_machine(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth using user and machine credentials"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem")

def test_eap_teap_basic_password_auth_user_and_machine_fail_user(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth using user and machine credentials (fail user)"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="wrong-password",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem",
                expect_failure=True)

def test_eap_teap_basic_password_auth_user_and_machine_fail_machine(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth using user and machine credentials (fail machine)"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="machine",
                machine_password="wrong-machine-password",
                ca_cert="auth_serv/ca.pem",
                expect_failure=True)

def test_eap_teap_basic_password_auth_user_and_machine_no_machine(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth using user and machine credentials (no machine)"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                ca_cert="auth_serv/ca.pem",
                expect_failure=True)

def test_eap_teap_basic_password_auth_not_allowed(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth when only MSCHAPv2 is allowed"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)

    logger.info("Verify that the server accepts the password")
    eap_connect(dev[1], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem")

    logger.info("Password must not be sent if phase2 allows only MSCHAPv2")
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                expect_failure=True)

def test_eap_teap_basic_password_auth_not_allowed_machine(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth when only MSCHAPv2 is allowed (machine)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_auth="1", eap_teap_id="2")
    hapd = hostapd.add_ap(apdev[0], params)

    logger.info("Verify that the server accepts the password")
    eap_connect(dev[1], hapd, "TEAP", "",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem")

    logger.info("Password must not be sent if machine_phase2 allows only MSCHAPv2")
    eap_connect(dev[0], hapd, "TEAP", "",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem", machine_phase2="auth=MSCHAPV2",
                expect_failure=True)

def test_eap_teap_basic_password_auth_not_allowed_hash(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth when only MSCHAPv2 is allowed (NT hash)"""
    run_eap_teap_basic_password_auth_hash(dev, apdev, phase2="auth=MSCHAPV2")

def test_eap_teap_basic_password_auth_hash(dev, apdev):
    """EAP-TEAP with Basic-Password-Auth and password configured as NT hash"""
    run_eap_teap_basic_password_auth_hash(dev, apdev)

def run_eap_teap_basic_password_auth_hash(dev, apdev, **kwargs):
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)

    # The plaintext password of this user on the server is the 16 octet binary
    # value of the NT hash, i.e., authentication succeeds if the hash is sent.
    nt_hash = "8846f7eaee8fb117ad06bdd830b7586c"
    logger.info("Verify that the server would accept the NT hash as password")
    eap_connect(dev[1], hapd, "TEAP", "user-nt-hash-as-password",
                anonymous_identity="TEAP", password_hex=nt_hash,
                ca_cert="auth_serv/ca.pem")

    logger.info("NT hash must not be sent")
    eap_connect(dev[0], hapd, "TEAP", "user-nt-hash-as-password",
                anonymous_identity="TEAP", password_hex="hash:" + nt_hash,
                ca_cert="auth_serv/ca.pem", expect_failure=True, **kwargs)

def test_eap_teap_peer_outer_tlvs(dev, apdev):
    """EAP-TEAP with peer Outer TLVs"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                phase1="teap_test_outer_tlvs=1")

def test_eap_teap_eap_mschapv2_separate_result(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 and separate message for Result TLV"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_separate_result="1")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")

def test_eap_teap_eap_mschapv2_id0(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 (eap_teap_id=0)"""
    run_eap_teap_eap_mschapv2_id(dev, apdev, 0)

def test_eap_teap_eap_mschapv2_id1(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 (eap_teap_id=1)"""
    run_eap_teap_eap_mschapv2_id(dev, apdev, 1)

def test_eap_teap_eap_mschapv2_id2(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 (eap_teap_id=2)"""
    run_eap_teap_eap_mschapv2_id(dev, apdev, 2, failure=True)

def test_eap_teap_eap_mschapv2_id3(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 (eap_teap_id=3)"""
    run_eap_teap_eap_mschapv2_id(dev, apdev, 3)

def test_eap_teap_eap_mschapv2_id4(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 (eap_teap_id=4)"""
    run_eap_teap_eap_mschapv2_id(dev, apdev, 4)

def run_eap_teap_eap_mschapv2_id(dev, apdev, eap_teap_id, failure=False):
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id=str(eap_teap_id))
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                expect_failure=failure)

def test_eap_teap_eap_mschapv2_machine(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using machine credential"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="2")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")

def test_eap_teap_eap_mschapv2_user_and_machine(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using user and machine credentials"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")

def test_eap_teap_eap_mschapv2_user_and_machine_seq1(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using user and machine credentials (seq1)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="5",
                                    eap_teap_method_sequence="1")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")

def test_eap_teap_eap_mschapv2_user_and_machine_fail_user(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using user and machine credentials (fail user)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="wrong-password",
                anonymous_identity="TEAP",
                machine_identity="machine", machine_password="machine-password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                expect_failure=True)

def test_eap_teap_eap_mschapv2_user_and_machine_fail_machine(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using user and machine credentials (fail machine)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="machine",
                machine_password="wrong-machine-password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                expect_failure=True)

def test_eap_teap_eap_mschapv2_user_and_machine_no_machine(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 using user and machine credentials (no machine)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                expect_failure=True)

def test_eap_teap_eap_mschapv2_user_and_eap_tls_machine(dev, apdev):
    """EAP-TEAP with inner EAP-MSCHAPv2 user and EAP-TLS machine credentials"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    check_eap_capa(dev[0], "TLS")
    params = int_teap_server_params(eap_teap_id="5")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                anonymous_identity="TEAP",
                machine_identity="cert user",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                machine_phase2="auth=TLS",
                machine_ca_cert="auth_serv/ca.pem",
                machine_client_cert="auth_serv/user.pem",
                machine_private_key="auth_serv/user.key")

def run_eap_password_hash(dev, apdev, method, identity,
                          local_error_report=False, **kwargs):
    check_eap_capa(dev[0], method)
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)

    # The plaintext password of this user on the server is the 16 octet binary
    # value of the NT hash, i.e., authentication succeeds if the hash is sent.
    nt_hash = "8846f7eaee8fb117ad06bdd830b7586c"
    logger.info("Verify that the server would accept the NT hash as password")
    eap_connect(dev[1], hapd, method, identity,
                anonymous_identity=method, password_hex=nt_hash,
                ca_cert="auth_serv/ca.pem", **kwargs)

    logger.info("NT hash must not be sent")
    eap_connect(dev[0], hapd, method, identity,
                anonymous_identity=method, password_hex="hash:" + nt_hash,
                ca_cert="auth_serv/ca.pem", expect_failure=True,
                local_error_report=local_error_report, **kwargs)

def test_eap_peap_gtc_password_hash(dev, apdev):
    """EAP-PEAP/GTC selected by server and password configured as NT hash"""
    check_eap_capa(dev[0], "GTC")
    run_eap_password_hash(dev, apdev, "PEAP", "gtc-nt-hash-as-password")

def test_eap_ttls_gtc_password_hash(dev, apdev):
    """EAP-TTLS/EAP-GTC selected by server and password configured as NT hash"""
    check_eap_capa(dev[0], "GTC")
    run_eap_password_hash(dev, apdev, "TTLS", "gtc-nt-hash-as-password")

def test_eap_teap_gtc_password_hash(dev, apdev):
    """EAP-TEAP/GTC selected by server and password configured as NT hash"""
    check_eap_capa(dev[0], "GTC")
    run_eap_password_hash(dev, apdev, "TEAP", "gtc-nt-hash-as-password")

def test_eap_ttls_pap_password_hash(dev, apdev):
    """EAP-TTLS/PAP and password configured as NT hash"""
    # wpa_supplicant rejects this locally without a response to the server
    run_eap_password_hash(dev, apdev, "TTLS", "pap-nt-hash-as-password",
                          local_error_report=True, phase2="auth=PAP")

def run_inner_eap_tls_server_match(dev, apdev, prefix, suffix):
    # Constraints for the server certificate in the inner EAP-TLS. The
    # server certificate of the tunnel is the same and it is accepted.
    good = [("altsubject_match", "DNS:server.w1.fi"),
            ("domain_match", "server.w1.fi"),
            ("domain_suffix_match", "w1.fi"),
            ("check_cert_subject", "/C=FI/O=w1.fi/CN=server.w1.fi")]
    bad = [("altsubject_match", "DNS:server.example.com"),
           ("domain_match", "w1.fi"),
           ("domain_suffix_match", "example.com"),
           ("check_cert_subject", "/C=FI/O=w1.fi/CN=example.com")]

    check_eap_capa(dev[0], "TLS")
    if prefix:
        check_eap_capa(dev[0], "TEAP")
        check_eap_capa(dev[0], "MSCHAPV2")
        params = int_teap_server_params(eap_teap_id="5")
    else:
        params = int_eap_server_params()
    tls = dev[0].request("GET tls_library")
    if not tls.startswith("OpenSSL"):
        raise HwsimSkip("check_cert_subject not supported with this TLS library: " + tls)
    hapd = hostapd.add_ap(apdev[0], params)

    for tests, expect_failure in [(good, False), (bad, True)]:
        for field, value in tests:
            logger.info("%s%s%s=%s" % (prefix, field, suffix, value))
            args = {prefix + field + suffix: value}
            if prefix:
                eap_connect(dev[0], hapd, "TEAP", "user", password="password",
                            anonymous_identity="TEAP",
                            machine_identity="cert user",
                            ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                            machine_phase2="auth=TLS",
                            machine_ca_cert="auth_serv/ca.pem",
                            machine_client_cert="auth_serv/user.pem",
                            machine_private_key="auth_serv/user.key",
                            expect_failure=expect_failure, **args)
            else:
                eap_connect(dev[0], hapd, "PEAP", "cert user",
                            ca_cert="auth_serv/ca.pem", phase2="auth=TLS",
                            ca_cert2="auth_serv/ca.pem",
                            client_cert2="auth_serv/user.pem",
                            private_key2="auth_serv/user.key",
                            expect_failure=expect_failure, **args)
            dev[0].request("REMOVE_NETWORK all")
            if not expect_failure:
                dev[0].wait_disconnected()
                hapd.wait_sta_disconnect()
            dev[0].dump_monitor()
            hapd.dump_monitor()

def test_eap_teap_machine_eap_tls_server_match(dev, apdev):
    """EAP-TEAP machine credential with EAP-TLS and server certificate constraints"""
    run_inner_eap_tls_server_match(dev, apdev, "machine_", "")

def test_eap_peap_eap_tls_server_match(dev, apdev):
    """EAP-PEAP with inner EAP-TLS and Phase 2 server certificate constraints"""
    run_inner_eap_tls_server_match(dev, apdev, "", "2")

def test_eap_teap_fragmentation(dev, apdev):
    """EAP-TEAP with fragmentation"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                fragment_size="100")

def test_eap_teap_tls_cs_sha1(dev, apdev):
    """EAP-TEAP with TLS cipher suite that uses SHA-1"""
    run_eap_teap_tls_cs(dev, apdev, "AES128-SHA")

def test_eap_teap_tls_cs_sha256(dev, apdev):
    """EAP-TEAP with TLS cipher suite that uses SHA-256"""
    run_eap_teap_tls_cs(dev, apdev, "AES128-SHA256")

def test_eap_teap_tls_cs_sha384(dev, apdev):
    """EAP-TEAP with TLS cipher suite that uses SHA-384"""
    run_eap_teap_tls_cs(dev, apdev, "AES256-GCM-SHA384")

def run_eap_teap_tls_cs(dev, apdev, cipher):
    check_eap_capa(dev[0], "TEAP")
    tls = dev[0].request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("wolfSSL"):
        raise HwsimSkip("TLS library not supported for TLS CS configuration: " + tls)
    params = int_teap_server_params(eap_teap_auth="1")
    params['openssl_ciphers'] = cipher
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem")

def wait_eap_proposed(dev, wait_trigger=None):
    ev = dev.wait_event(["CTRL-EVENT-EAP-PROPOSED-METHOD"], timeout=10)
    if ev is None:
        raise Exception("Timeout on EAP start")
    if wait_trigger:
        wait_fail_trigger(dev, wait_trigger)
    dev.request("REMOVE_NETWORK all")
    dev.wait_disconnected()
    dev.dump_monitor()

def test_eap_teap_errors(dev, apdev):
    """EAP-TEAP local errors"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                   scan_freq="2412",
                   eap="TEAP", identity="user", password="password",
                   anonymous_identity="TEAP",
                   ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                   wait_connect=False)
    wait_eap_proposed(dev[0])

    tests = [(1, "eap_teap_tlv_eap_payload"),
             (1, "eap_teap_process_eap_payload_tlv"),
             (1, "eap_teap_compound_mac"),
             (1, "eap_teap_tlv_result"),
             (1, "eap_peer_select_phase2_methods"),
             (1, "eap_peer_tls_ssl_init"),
             (1, "eap_teap_session_id"),
             (1, "wpabuf_alloc;=eap_teap_process_crypto_binding"),
             (1, "eap_peer_tls_encrypt"),
             (1, "eap_peer_tls_decrypt"),
             (1, "eap_teap_getKey"),
             (1, "eap_teap_session_id"),
             (1, "eap_teap_init")]
    for count, func in tests:
        with alloc_fail(dev[0], count, func):
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                           scan_freq="2412",
                           eap="TEAP", identity="user", password="password",
                           anonymous_identity="TEAP",
                           ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                           wait_connect=False)
            wait_eap_proposed(dev[0], wait_trigger="GET_ALLOC_FAIL")

    tests = [(1, "eap_teap_derive_eap_msk"),
             (1, "eap_teap_derive_eap_emsk"),
             (1, "eap_teap_write_crypto_binding"),
             (1, "eap_teap_process_crypto_binding"),
             (1, "eap_teap_derive_msk;eap_teap_process_crypto_binding"),
             (1, "eap_teap_compound_mac;eap_teap_process_crypto_binding"),
             (1, "eap_teap_derive_imck")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                           scan_freq="2412",
                           eap="TEAP", identity="user", password="password",
                           anonymous_identity="TEAP",
                           ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                           wait_connect=False)
            wait_eap_proposed(dev[0], wait_trigger="GET_FAIL")

def test_eap_teap_errors2(dev, apdev):
    """EAP-TEAP local errors 2 (Basic-Password-Auth specific)"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "MSCHAPV2")
    params = int_teap_server_params(eap_teap_auth="1")
    hapd = hostapd.add_ap(apdev[0], params)

    tests = [(1, "eap_teap_process_basic_auth_req")]
    for count, func in tests:
        with alloc_fail(dev[0], count, func):
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                           scan_freq="2412",
                           eap="TEAP", identity="user", password="password",
                           anonymous_identity="TEAP",
                           ca_cert="auth_serv/ca.pem",
                           wait_connect=False)
            wait_eap_proposed(dev[0], wait_trigger="GET_ALLOC_FAIL")

    tests = [(1, "eap_teap_derive_imck")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                           scan_freq="2412",
                           eap="TEAP", identity="user", password="password",
                           anonymous_identity="TEAP",
                           ca_cert="auth_serv/ca.pem",
                           wait_connect=False)
            wait_eap_proposed(dev[0], wait_trigger="GET_FAIL")

def test_eap_teap_eap_vendor(dev, apdev):
    """EAP-TEAP with inner EAP-vendor"""
    check_eap_capa(dev[0], "TEAP")
    check_eap_capa(dev[0], "VENDOR-TEST")
    params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
    hapd = hostapd.add_ap(apdev[0], params)
    eap_connect(dev[0], hapd, "TEAP", "vendor-test-2",
                anonymous_identity="TEAP",
                ca_cert="auth_serv/ca.pem", phase2="auth=VENDOR-TEST")

def test_eap_teap_client_cert(dev, apdev):
    """EAP-TEAP with client certificate in Phase 1"""
    check_eap_capa(dev[0], "TEAP")
    params = int_teap_server_params(eap_teap_auth="2")
    hapd = hostapd.add_ap(apdev[0], params)

    # verify server accept a client with certificate, but no Phase 2
    # configuration
    eap_connect(dev[0], hapd, "TEAP", "user",
                anonymous_identity="TEAP",
                client_cert="auth_serv/user.pem",
                private_key="auth_serv/user.key",
                ca_cert="auth_serv/ca.pem")
    dev[0].dump_monitor()
    res = eap_reauth(dev[0], "TEAP")
    if res['tls_session_reused'] != '1':
        # This is not yet supported without PAC.
        logger.info("EAP-TEAP could not use session ticket")
        #raise Exception("EAP-TEAP could not use session ticket")

    # verify server accepts a client without certificate
    eap_connect(dev[1], hapd, "TEAP", "user",
                anonymous_identity="TEAP", password="password",
                ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2")

def test_eap_sim_fast_reauth_limit(dev, apdev):
    """EAP-SIM fast re-authentication limit with default identity requests"""
    run_eap_sim_fast_reauth_limit(dev, apdev)

def test_eap_sim_fast_reauth_limit_no_id_req(dev, apdev):
    """EAP-SIM fast re-authentication limit without a new identity request"""
    run_eap_sim_fast_reauth_limit(dev, apdev, eap_sim_id="7")

def run_eap_sim_fast_reauth_limit(dev, apdev, eap_sim_id=None):
    check_hlr_auc_gw_support()
    check_eap_capa(dev[0], "SIM")

    def full_auth():
        # GSM authentication is needed only for full authentication
        ev = dev[0].wait_event(["CTRL-REQ-SIM", "CTRL-EVENT-EAP-SUCCESS",
                                "CTRL-EVENT-EAP-FAILURE"], timeout=15)
        if ev is None:
            raise Exception("No EAP-SIM result")
        if "CTRL-EVENT-EAP-FAILURE" in ev:
            raise Exception("EAP-SIM failed")
        if "CTRL-EVENT-EAP-SUCCESS" in ev:
            return False
        p = ev.split(':', 2)
        if p[1] != "GSM-AUTH":
            raise Exception("Unexpected CTRL-REQ-SIM type")
        req_id = p[0].split('-')[3]
        rand = p[2].split(' ')[0]
        res = subprocess.check_output(["../../hostapd/hlr_auc_gw", "-m",
                                       "auth_serv/hlr_auc_gw.milenage_db",
                                       "GSM-AUTH-REQ 232010000000000 " +
                                       rand]).decode()
        if "GSM-AUTH-RESP" not in res:
            raise Exception("Unexpected hlr_auc_gw response")
        dev[0].request("CTRL-RSP-SIM-" + req_id + ":GSM-AUTH:" +
                       res.split(' ')[2].rstrip())
        wait_eap_result(dev[0], True)
        return True

    params = int_eap_server_params()
    params["eap_sim_db"] = "unix:/tmp/hlr_auc_gw.sock"
    params["eap_sim_aka_fast_reauth_limit"] = "2"
    if eap_sim_id:
        params["eap_sim_id"] = eap_sim_id
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("external_sim", "1")
        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", eap="SIM",
                       identity="1232010000000000", scan_freq="2412",
                       wait_connect=False)
        res = []
        for i in range(5):
            if i > 0:
                dev[0].request("REAUTHENTICATE")
            res.append(full_auth())
            ev = dev[0].wait_event(["WPA: Key negotiation completed"],
                                   timeout=10)
            if ev is None:
                raise Exception("Key negotiation did not complete")
            ev = hapd.wait_event(["EAPOL-4WAY-HS-COMPLETED"], timeout=5)
            if ev is None:
                raise Exception("4-way handshake did not complete on the AP")
        if res != [True, False, False, True, False]:
            raise Exception("Unexpected full authentication sequence: " +
                            str(res))
        dev[0].request("REMOVE_NETWORK all")
    finally:
        dev[0].set("external_sim", "0")

def test_eap_aka_fast_reauth_limit_no_id_req(dev, apdev):
    """EAP-AKA fast re-authentication limit without a new identity request"""
    run_eap_aka_fast_reauth_limit_no_id_req(dev, apdev, "AKA",
                                            "0232010000000000",
                                            "90dca4eda45b53cf0f12d7c9c3bc6a89:cb9cccc4b9258e6dca4760379fb82581:000000000123")

def test_eap_aka_prime_fast_reauth_limit_no_id_req(dev, apdev):
    """EAP-AKA' fast re-authentication limit without a new identity request"""
    run_eap_aka_fast_reauth_limit_no_id_req(dev, apdev, "AKA'",
                                            "6555444333222111",
                                            "5122250214c33e723a5dd523fc145fc0:981d464c7c52eb6e5036234984ad0bcf:000000000123")

def run_eap_aka_fast_reauth_limit_no_id_req(dev, apdev, method, identity,
                                            password):
    check_hlr_auc_gw_support()
    check_eap_capa(dev[0], method)

    params = int_eap_server_params()
    params["eap_sim_db"] = "unix:/tmp/hlr_auc_gw.sock"
    params["eap_sim_aka_fast_reauth_limit"] = "2"
    params["eap_sim_id"] = "7"
    hapd = hostapd.add_ap(apdev[0], params)

    # Use the failure testing counters to detect which requests the server
    # builds. The initial value is large enough to not trigger a failure.
    count = "1000:"
    id_req = count + "eap_aka_build_identity"
    reauth_req = count + "eap_aka_build_reauth"
    id_res = []
    reauth_res = []
    try:
        for i in range(5):
            if "OK" not in hapd.request("TEST_ALLOC_FAIL " + id_req) or \
               "OK" not in hapd.request("TEST_FAIL " + reauth_req):
                raise HwsimSkip("TEST_ALLOC_FAIL/TEST_FAIL not supported")
            if i == 0:
                eap_connect(dev[0], hapd, method, identity, password=password)
            else:
                eap_reauth(dev[0], method)
                hapd.wait_4way_hs()
            id_res.append(hapd.request("GET_ALLOC_FAIL") != id_req)
            reauth_res.append(hapd.request("GET_FAIL") != reauth_req)
    finally:
        hapd.request("TEST_ALLOC_FAIL 0:")
        hapd.request("TEST_FAIL 0:")

    if reauth_res != [False, True, True, False, True]:
        raise Exception("Unexpected fast re-authentication sequence: " +
                        str(reauth_res))
    if id_res != [True, False, False, False, False]:
        raise Exception("Unexpected identity request sequence: " + str(id_res))

def test_eap_pwd_inbuf_left(dev, apdev):
    """EAP-pwd server rebuilding Commit when inbuf is left from ID exchange"""
    params = int_eap_server_params()
    start_radius_eap_server(apdev[0], params)
    peer = EmulatedPeer("pwd user")
    try:
        req = peer.start()
        idr = req[2:11] + b'pwd user'
        # L bit set, M bit not set
        req = peer.respond(struct.pack("BB", EAP_TYPE_PWD, 0x81) +
                           struct.pack(">H", len(idr)) + idr)
        if req[0] != EAP_TYPE_PWD or req[1] & 0x3f != 2:
            raise Exception("no Commit request")
        seen = set([req])
        for i in range(20):
            req = peer.respond(struct.pack("BB", EAP_TYPE_PWD, 0x82) +
                               b'\x00\x10A')
            logger.info("round %d code %d" % (i, peer.code))
            if peer.code != RADIUS_ACCESS_CHALLENGE:
                break
            seen.add(req)
        if len(seen) > 1:
            raise Exception("Server generated %d different Commit requests" % len(seen))
    finally:
        peer.close()

def test_eap_pwd_invalid_fragments(dev, apdev):
    """EAP-pwd server and invalid fragments in Commit response"""
    params = int_eap_server_params()
    start_radius_eap_server(apdev[0], params)
    # Total-Length field missing, too large Total-Length, empty first fragment
    for exch in [b'\x82', b'\xc2\xff\xffA', b'\xc2\x00\x10']:
        logger.info("Commit: " + str(exch))
        peer = EmulatedPeer("pwd user")
        try:
            req = peer.start()
            if req[0] != EAP_TYPE_PWD or req[1] != 1:
                raise Exception("EAP-pwd ID request not received")
            req = peer.respond(req[0:11] + b'pwd user')
            if req[0] != EAP_TYPE_PWD or req[1] & 0x3f != 2:
                raise Exception("EAP-pwd Commit request not received")
            peer.respond(struct.pack("B", EAP_TYPE_PWD) + exch)
            if peer.code != RADIUS_ACCESS_REJECT:
                raise Exception("Invalid fragment not rejected")
        finally:
            peer.close()

def md4(data):
    return hashlib.new('md4', data).digest()

def mschapv2_auth_response(password, nt_response, peer_challenge,
                           auth_challenge, username):
    hash_hash = md4(md4(password.encode("utf-16-le")))
    digest = hashlib.sha1(hash_hash + nt_response +
                          b"Magic server to client signing constant").digest()
    challenge = hashlib.sha1(peer_challenge + auth_challenge +
                             username).digest()[0:8]
    digest = hashlib.sha1(digest + challenge +
                          b"Pad to make it do more than one iteration").digest()
    return binascii.hexlify(digest).upper()

def test_eap_mschapv2_ext_password_change(dev, apdev):
    """EAP-MSCHAPv2 password change with external password storage"""
    check_eap_capa(dev[0], "MSCHAPV2")
    challenge = 16 * b'\x11'
    completed = []

    def msg(op, id, data):
        return struct.pack(">BBBH", EAP_TYPE_MSCHAPV2, op, id,
                           4 + len(data)) + data

    def flow():
        resp = yield msg(1, 1, b'\x10' + 16 * b'\x22' + b'server')
        completed.append("challenge")
        resp = yield msg(4, 1, b"E=648 R=1 C=" +
                         binascii.hexlify(challenge).upper() +
                         b" V=3 M=Password expired")
        if len(resp) < 5 + 516 + 16 + 16 + 8 + 24 or resp[1] != 7:
            raise Exception("Change-Password packet not received")
        pos = 5 + 516 + 16
        peer_challenge = resp[pos:pos + 16]
        nt_response = resp[pos + 24:pos + 48]
        auth_resp = mschapv2_auth_response("new-password", nt_response,
                                           peer_challenge, challenge, b"user")
        yield msg(3, resp[2], b"S=" + auth_resp + b" M=OK")
        completed.append("changed")
        yield EAP_CODE_SUCCESS

    dev[0].set("ext_password_backend", "test:pw1=password")
    try:
        with EmulatedServer(apdev[0], flow):
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP",
                           scan_freq="2412", eap="MSCHAPV2", identity="user",
                           password_hex="ext:pw1", wait_connect=False)
            ev = dev[0].wait_event(["CTRL-REQ-NEW_PASSWORD"], timeout=10)
            if ev is None:
                raise Exception("New password not requested")
            id = ev.split(':')[0].split('-')[-1]
            dev[0].request("CTRL-RSP-NEW_PASSWORD-" + id + ":new-password")
            ev = dev[0].wait_event(["CTRL-EVENT-PASSWORD-CHANGED"], timeout=10)
            if ev is None:
                raise Exception("Password change not reported")
            wait_eap_result(dev[0], True)

            logger.info("Verify that the external password can still be used")
            dev[0].request("REAUTHENTICATE")
            ev = dev[0].wait_event(["CTRL-REQ-NEW_PASSWORD"], timeout=10)
            if ev is None:
                raise Exception("New password not requested again")
            if completed != ["challenge", "changed", "challenge"]:
                raise Exception("Unexpected exchange: " + str(completed))
            dev[0].request("REMOVE_NETWORK all")
    finally:
        dev[0].set("ext_password_backend", "")

class PrefixWpas(object):
    """wpa_supplicant with a required configuration file prefix (-x)"""

    def __init__(self, params):
        self.logfile = params['prefix'] + '.log-wpas'
        # wpa_supplicant appends to the log, so remove one of an earlier run
        if os.path.exists(self.logfile):
            os.remove(self.logfile)
        self.prg = os.path.join(params['logdir'],
                                'alt-wpa_supplicant/wpa_supplicant/wpa_supplicant')
        if not os.path.exists(self.prg):
            self.prg = '../../wpa_supplicant/wpa_supplicant'

    def __enter__(self):
        self.tmpdir = tempfile.mkdtemp()
        allowed = os.path.join(self.tmpdir, "allowed")
        other = os.path.join(self.tmpdir, "other")
        os.mkdir(allowed)
        os.mkdir(other)
        self.good = os.path.join(allowed, "fast.pac")
        self.bad = os.path.join(other, "fast.pac")
        sock = os.path.join(self.tmpdir, "global")
        arg = [self.prg, '-ddtK', '-f', self.logfile, '-g', sock,
               '-x', allowed + '/']
        logger.info("Start wpa_supplicant: " + str(arg))
        self.cmd = subprocess.Popen(arg)
        try:
            for i in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            self.wpas = WpaSupplicant(global_iface=sock)
        except:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, type, value, traceback):
        self.cmd.terminate()
        self.cmd.wait()
        shutil.rmtree(self.tmpdir)

    def check_rejected(self):
        if os.path.exists(self.bad):
            raise Exception("PAC file written outside the required prefix")
        with open(self.logfile, "r") as f:
            if "EAP-FAST: PAC file '%s' is not acceptable" % self.bad not in f.read():
                raise Exception("Unacceptable PAC file not reported")

def test_eap_fast_pac_file_link(dev, apdev, params):
    """EAP-FAST PAC file replacing a link"""
    check_eap_capa(dev[0], "FAST")
    hostapd.add_ap(apdev[0], hostapd.wpa2_eap_params(ssid="test-wpa2-eap"))
    pac_file = params['prefix'] + ".pac"
    target = params['prefix'] + ".target"

    for func in [os.symlink, os.link, None]:
        for f in [pac_file, target]:
            if os.path.lexists(f):
                os.remove(f)
        # An empty PAC file is accepted
        open(target, "w").close()
        os.chmod(target, 0o644)
        mode = 0o644
        if func:
            func(target, pac_file)
            if func == os.symlink:
                # Permissions are not copied from the target of a symlink
                mode = 0o600
        else:
            mode = 0o640
            open(pac_file, "w").close()
            os.chmod(pac_file, mode)

        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", eap="FAST",
                       identity="user", anonymous_identity="FAST",
                       password="password", ca_cert="auth_serv/ca.pem",
                       phase2="auth=GTC", phase1="fast_provisioning=2",
                       pac_file=pac_file, scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

        if os.path.getsize(target) != 0:
            raise Exception("File behind a link was modified")
        if os.path.islink(pac_file) or os.stat(target).st_nlink != 1:
            raise Exception("Link was not replaced")
        with open(pac_file, "r") as f:
            if "PAC-Key=" not in f.read():
                raise Exception("PAC file not written")
        res = os.stat(pac_file).st_mode & 0o777
        if res != mode:
            raise Exception("Unexpected PAC file permissions: %o (expected %o)" %
                            (res, mode))
        dirname = os.path.dirname(pac_file)
        for f in os.listdir(dirname):
            if f.startswith(os.path.basename(pac_file) + ".tmp-"):
                raise Exception("Temporary file not removed")

def test_eap_fast_pac_file_device(dev, apdev, params):
    """EAP-FAST PAC file and a device node"""
    check_eap_capa(dev[0], "FAST")
    hostapd.add_ap(apdev[0], hostapd.wpa2_eap_params(ssid="test-wpa2-eap"))

    tmpdir = tempfile.mkdtemp()
    try:
        # Use a separate device node that matches /dev/null to avoid breaking
        # the real one should it be replaced.
        pac_file = os.path.join(tmpdir, "null")
        os.mknod(pac_file, 0o666 | stat.S_IFCHR, os.makedev(1, 3))

        # Failure to store the PAC does not prevent the connection
        dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", eap="FAST",
                       identity="user", anonymous_identity="FAST",
                       password="password", ca_cert="auth_serv/ca.pem",
                       phase2="auth=GTC", phase1="fast_provisioning=2",
                       pac_file=pac_file, scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

        if not stat.S_ISCHR(os.lstat(pac_file).st_mode):
            raise Exception("Device node was replaced")
        if os.listdir(tmpdir) != ["null"]:
            raise Exception("Unexpected files: " + str(os.listdir(tmpdir)))
    finally:
        shutil.rmtree(tmpdir)

def wait_eap_res(wpas):
    ev = wpas.wait_event(["CTRL-EVENT-EAP-SUCCESS",
                          "CTRL-EVENT-EAP-FAILURE"], timeout=15)
    if ev is None:
        raise Exception("EAP result not reported")

def run_eap_fast_pac_file_prefix(dev, apdev, params, phase1=""):
    check_eap_capa(dev[0], "FAST")
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_eap_params(ssid="test-wpa2-eap"))

    with HWSimRadio() as (radio, iface), PrefixWpas(params) as p:
        wpas = p.wpas
        wpas.interface_add(iface)

        # Change pac_file while waiting for the identity, i.e., after the
        # association, but before EAP-FAST has been started.
        for pac_file in [p.good, p.bad]:
            id = wpas.connect("test-wpa2-eap", key_mgmt="WPA-EAP", eap="FAST",
                              password="password", ca_cert="auth_serv/ca.pem",
                              phase2="auth=GTC",
                              phase1="fast_provisioning=2" + phase1,
                              pac_file=p.good + "-unused",
                              scan_freq="2412", wait_connect=False)
            ev = wpas.wait_event(["CTRL-REQ-IDENTITY"], timeout=10)
            if ev is None:
                raise Exception("Request for identity timed out")
            wpas.set_network_quoted(id, "anonymous_identity", "FAST")
            wpas.set_network_quoted(id, "pac_file", pac_file)
            wpas.request("CTRL-RSP-IDENTITY-%d:user" % id)
            wait_eap_res(wpas)
            if pac_file == p.good:
                wpas.wait_connected()
                if not os.path.exists(p.good):
                    raise Exception("PAC file not written within the required prefix")
            wpas.request("REMOVE_NETWORK all")
            wpas.wait_disconnected()
            wpas.dump_monitor()

        p.check_rejected()

def test_eap_fast_pac_file_prefix(dev, apdev, params):
    """EAP-FAST PAC file prefix and pac_file change after association"""
    run_eap_fast_pac_file_prefix(dev, apdev, params)

def test_eap_fast_pac_file_prefix_bin(dev, apdev, params):
    """EAP-FAST PAC file prefix and pac_file change after association (binary)"""
    run_eap_fast_pac_file_prefix(dev, apdev, params,
                                 phase1=" fast_pac_format=binary")

def test_eap_fast_pac_file_prefix_preauth(dev, apdev, params):
    """EAP-FAST PAC file prefix and RSN pre-authentication"""
    check_eap_capa(dev[0], "FAST")
    try:
        hapd = hostapd.add_ap(apdev[0], {"ssid": "open", "bridge": "ap-br0"})
        hapd.cmd_execute(['brctl', 'setfd', 'ap-br0', '0'])
        hapd.cmd_execute(['ip', 'link', 'set', 'dev', 'ap-br0', 'up'])
        ap_params = hostapd.wpa2_eap_params(ssid="test-wpa2-eap")
        ap_params['bridge'] = 'ap-br0'
        ap_params['rsn_preauth'] = '1'
        ap_params['rsn_preauth_interfaces'] = 'ap-br0'
        hapd1 = hostapd.add_ap(apdev[1], ap_params)

        with HWSimRadio() as (radio, iface), PrefixWpas(params) as p:
            wpas = p.wpas
            wpas.interface_add(iface)
            # There is no PMKSA for an open network, so the configuration can be
            # changed without this resulting in disconnection.
            id = wpas.connect("open", key_mgmt="NONE", eap="FAST",
                              identity="user", anonymous_identity="FAST",
                              password="password", ca_cert="auth_serv/ca.pem",
                              phase2="auth=GTC", phase1="fast_provisioning=2",
                              pac_file=p.good, scan_freq="2412")
            hapd.wait_sta()

            for pac_file in [p.good, p.bad]:
                wpas.set_network_quoted(id, "pac_file", pac_file)
                if "OK" not in wpas.request("PREAUTH " + hapd1.own_addr()):
                    raise Exception("PREAUTH failed")
                wait_eap_res(wpas)
                if pac_file == p.good and not os.path.exists(p.good):
                    raise Exception("PAC file not written within the required prefix")
            p.check_rejected()
    finally:
        hostapd.cmd_execute(apdev[0], ['ip', 'link', 'set', 'dev',
                                       'ap-br0', 'down', '2>', '/dev/null'],
                            shell=True)
        hostapd.cmd_execute(apdev[0], ['brctl', 'delbr', 'ap-br0',
                                       '2>', '/dev/null'], shell=True)
