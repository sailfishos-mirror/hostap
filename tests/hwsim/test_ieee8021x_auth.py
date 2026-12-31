# Test cases for IEEE 802.1X authentication using Authentication frames
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import hashlib
import hmac
import logging
import os
import struct
import time

import hostapd
import hwsim_utils
from utils import *
from tshark import run_tshark
from wpasupplicant import WpaSupplicant
from hwsim import HWSimRadio
from tshark import run_tshark
from test_eht import eht_mld_ap_wpa2_params, eht_mld_enable_ap, eht_verify_status
from test_eap_pqc import check_mldsa_support
from test_ap_psk import parse_eapol

logger = logging.getLogger()

# ML-DSA certificates require TLS v1.3, which is not enabled by default. The
# shared RADIUS server does not have ML-DSA credentials, so use the integrated
# EAP server for these tests.
MLDSA_AP_PARAMS = {"eap_server": "1",
                   "eap_user_file": "auth_serv/eap_user.conf",
                   "ca_cert": "auth_serv/mldsa-ca.pem",
                   "server_cert": "auth_serv/mldsa-server.pem",
                   "private_key": "auth_serv/mldsa-server.key",
                   "tls_flags": "[ENABLE-TLSv1.3]"}

MLDSA_STA_CERTS = {"ca_cert": "auth_serv/mldsa-ca.pem",
                   "client_cert": "auth_serv/mldsa-user.pem",
                   "private_key": "auth_serv/mldsa-user.key",
                   "phase1": "tls_disable_tlsv1_3=0"}

def check_hlr_auc_gw_support():
    if not os.path.exists("/tmp/hlr_auc_gw.sock"):
        raise HwsimSkip("No hlr_auc_gw available")

def check_eap_capa(dev, method):
    res = dev.get_capability("eap")
    if method not in res:
        raise HwsimSkip("EAP method %s not supported in the build" % method)

def test_ieee8021x_auth_alg_eap_tls(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-TLS"""
    ssid = "test-ieee8021x-auth-tls"

    params = hostapd.wpa2_eap_params(ssid=ssid)

    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_groups_invalid(dev, apdev):
    """Invalid and valid ieee8021x_auth_groups values"""
    ssid = "test-ieee8021x-auth-groups"
    invalid = ["19 19", "19 20 19", "22"]

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params, no_enable=True)
    for val in invalid:
        if "FAIL" not in hapd.request("SET ieee8021x_auth_groups " + val):
            raise Exception("Invalid hostapd value accepted: " + val)

    hapd.set("ieee8021x_auth_groups", "21 20 19")
    hapd.enable()

    try:
        id = dev[0].add_network()
        for val in invalid:
            if "FAIL" not in dev[0].request("SET ieee8021x_auth_groups " + val):
                raise Exception("Invalid wpa_supplicant value accepted: " + val)

            if "FAIL" not in dev[0].request("SET_NETWORK %d ieee8021x_auth_groups %s" %
                                            (id, val)):
                raise Exception("Invalid network value accepted: " + val)

        dev[0].set_network(id, "ieee8021x_auth_groups", "21 20 19")
        dev[0].remove_network(id)

        # With valid values on both sides, the connection succeeds
        dev[0].set("ieee8021x_auth_groups", "21 20 19")
        dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA256", eap="TLS",
                       identity="tls user", ca_cert="auth_serv/ca.pem",
                       client_cert="auth_serv/user.pem",
                       private_key="auth_serv/user.key", scan_freq="2412",
                       eap_over_auth_frame="1")
        hapd.wait_sta()
        if hapd.get_sta(dev[0].own_addr()).get("auth_alg") != "8":
            raise Exception("IEEE 802.1X authentication frames not used")

        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("ieee8021x_auth_groups", "")

def test_ieee8021x_auth_alg_eap_tls_sec_prof_sta_ap_no_sec_prof(dev, apdev, params):
    """IEEE 802.1X auth frames with security profiles enabled only on STA"""
    ssid = "test-ieee8021x-auth-sta-sec-prof"

    capfile = os.path.join(params['logdir'], "hwsim0.pcapng")
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["ieee80211w"] = "2"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("security_profiles", "1")
    except:
        raise HwsimSkip("Security profiles not supported")

    try:
        dev[0].connect(ssid,
                       key_mgmt="WPA-EAP-SHA256",
                       ieee80211w="2",
                       eap="TLS",
                       identity="tls user",
                       ca_cert="auth_serv/ca.pem",
                       client_cert="auth_serv/user.pem",
                       private_key="auth_serv/user.key",
                       scan_freq="2412",
                       eap_over_auth_frame="1")

        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-5':
            raise Exception("Incorrect AKMSuiteSelector value: " +
                            sta["AKMSuiteSelector"])
        if sta.get("auth_alg") != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " +
                            str(sta.get("auth_alg")))
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("security_profiles", "0")

    # Verify that the STA included a Security Profile element in the
    # Authentication frames even though the AP does not support it
    filt = "wlan.fc.type_subtype == 0x000b && wlan.sa == %s && " \
           "frame contains ff:04:a2:00:00:00" % dev[0].own_addr()
    out = run_tshark(capfile, filt, ["wlan.sa"])
    if out is None or dev[0].own_addr() not in out:
        raise Exception("Security Profile element not included in Authentication frame")

def test_ieee8021x_auth_alg_eap_ttls_mschapv2(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-TTLS/MSCHAPv2"""
    ssid = "test-ieee8021x-auth-ttls"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TTLS",
                   identity="user",
                   anonymous_identity="ttls",
                   password="password",
                   phase2="autheap=MSCHAPV2",
                   ca_cert="auth_serv/ca.pem",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_peap_mschapv2(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-PEAP/MSCHAPv2"""
    ssid = "test-ieee8021x-auth-peap"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="PEAP",
                   identity="user",
                   anonymous_identity="peap",
                   password="password",
                   phase2="auth=MSCHAPV2",
                   ca_cert="auth_serv/ca.pem",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_multiple_clients(dev, apdev):
    """IEEE 802.1X authentication with multiple clients"""
    ssid = "test-ieee8021x-auth-multi"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()

    dev[1].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TTLS",
                   identity="user",
                   anonymous_identity="ttls",
                   password="password",
                   phase2="autheap=MSCHAPV2",
                   ca_cert="auth_serv/ca.pem",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()

    sta0 = hapd.get_sta(dev[0].own_addr())
    sta1 = hapd.get_sta(dev[1].own_addr())

    if sta0["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector for client 0")

    if sta1["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector for client 1")

    auth_alg0 = sta0.get("auth_alg")
    logger.info("Auth Algorithm client 0: " + str(auth_alg0))
    if str(auth_alg0) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) for client 0, got: " + str(auth_alg0))

    auth_alg1 = sta1.get("auth_alg")
    logger.info("Auth Algorithm client 1: " + str(auth_alg1))
    if str(auth_alg1) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) for client 1, got: " + str(auth_alg1))
    hwsim_utils.test_connectivity(dev[0], hapd)
    hwsim_utils.test_connectivity(dev[1], hapd)

def test_ieee8021x_auth_alg_eap_tls_wpa_eap(dev, apdev):
    """IEEE 802.1X authentication with WPA-EAP (non-SHA256) AKM"""
    ssid = "test-ieee8021x-auth-wpa-eap"

    # Setup AP with WPA2-EAP (standard AKM, not SHA256)
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-1':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "0":
        raise Exception("Expected OPEN_SYSTEM auth (0) for WPA-EAP, got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_wpa_eap_sha384(dev, apdev):
    """IEEE 802.1X authentication with WPA-EAP-SHA384 AKM"""
    ssid = "test-ieee8021x-auth-sha384"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA384"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["ieee80211w"] = "2"  # Required for SHA384

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA384",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   ieee80211w="2",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-23':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_mixed_akm(dev, apdev):
    """IEEE 802.1X authentication with mixed AKM support"""
    ssid = "test-ieee8021x-auth-mixed"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta0 = hapd.get_sta(dev[0].own_addr())

    if sta0["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector for SHA256 client")

    auth_alg0 = sta0.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg0))
    if str(auth_alg0) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg0))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_suite_b_192(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with Suite B 192-bit"""
    if "WPA-EAP-SUITE-B-192" not in dev[0].get_capability("key_mgmt"):
        raise HwsimSkip("WPA-EAP-SUITE-B-192 not supported")

    ssid = "test-ieee8021x-auth-suite-b-192"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SUITE-B-192"
    params["wpa_pairwise"] = "GCMP-256"
    params["rsn_pairwise"] = "GCMP-256"
    params["ieee80211w"] = "2"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SUITE-B-192",
                   ieee80211w="2",
                   group="GCMP-256",
                   pairwise="GCMP-256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-12':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_sim(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-SIM"""
    check_hlr_auc_gw_support()
    ssid = "test-ieee8021x-auth-sim"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="SIM",
                   identity="1232010000000000",
                   password="90dca4eda45b53cf0f12d7c9c3bc6a89:cb9cccc4b9258e6dca4760379fb82581",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_aka(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-AKA"""
    check_hlr_auc_gw_support()
    ssid = "test-ieee8021x-auth-aka"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="AKA",
                   identity="0232010000000000",
                   password="90dca4eda45b53cf0f12d7c9c3bc6a89:cb9cccc4b9258e6dca4760379fb82581:000000000123",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_aka_prime(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-AKA'"""
    check_hlr_auc_gw_support()
    ssid = "test-ieee8021x-auth-aka-prime"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="AKA'",
                   identity="6555444333222111",
                   password="5122250214c33e723a5dd523fc145fc0:981d464c7c52eb6e5036234984ad0bcf:000000000123",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_pwd(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-pwd"""
    check_eap_capa(dev[0], "PWD")
    ssid = "test-ieee8021x-auth-pwd"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="PWD",
                   identity="pwd user",
                   password="secret password",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_pax(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-PAX"""
    ssid = "test-ieee8021x-auth-pax"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="PAX",
                   identity="pax.user@example.com",
                   password_hex="0123456789abcdef0123456789abcdef",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_psk(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-PSK"""
    ssid = "test-ieee8021x-auth-psk"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="PSK",
                   identity="psk.user@example.com",
                   password_hex="0123456789abcdef0123456789abcdef",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_sake(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-SAKE"""
    ssid = "test-ieee8021x-auth-sake"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="SAKE",
                   identity="sake user",
                   password_hex="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_gpsk(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-GPSK"""
    ssid = "test-ieee8021x-auth-gpsk"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="GPSK",
                   identity="gpsk user",
                   password="abcdefghijklmnop0123456789abcdef",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_eke(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-EKE"""
    ssid = "test-ieee8021x-auth-eke"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="EKE",
                   identity="eke user",
                   password="hello",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_ikev2(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-IKEv2"""
    check_eap_capa(dev[0], "IKEV2")
    ssid = "test-ieee8021x-auth-ikev2"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="IKEV2",
                   identity="ikev2 user",
                   password="ike password",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_fast(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with EAP-FAST"""
    check_eap_capa(dev[0], "FAST")
    ssid = "test-ieee8021x-auth-fast"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="FAST",
                   identity="user",
                   anonymous_identity="FAST",
                   password="password",
                   ca_cert="auth_serv/ca.pem",
                   phase2="auth=MSCHAPV2",
                   phase1="fast_provisioning=1",
                   pac_file="blob://fast_pac",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_mlo_single_link(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO single-link EAP-TLS"""
    ssid = "test-ieee8021x-auth-mlo-1l"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        # AP MLD: single link (link-0)
        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="WPA-EAP-SHA256")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        # Non-AP MLD supplicant
        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        # Connect with EAP-TLS over IEEE 802.1X Authentication Frames
        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
		     eap_over_auth_frame="1")

        hapd0.wait_sta()

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-5':
            raise Exception("Incorrect AKMSuiteSelector (single-link)")

        auth_alg = sta.get("auth_alg")
        logger.info("Auth Algorithm: " + str(auth_alg))
        if str(auth_alg) != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))

        # Verify MLD state: single link active
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)
        hwsim_utils.test_connectivity(wpas, hapd0)

def check_auth_comeback_result(params, known_sta):
    out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                     "wlan.fc.type_subtype == 0x000b && wlan.fixed.status_code == 0x00a9",
                     display=['frame.number'])

    if not known_sta and not out.splitlines():
        raise Exception("Authentication frame with statusCode AUTH_REFUSED_TEMPORARILY not found")

    if known_sta and out.splitlines():
        raise Exception("Unexpected AUTH_REFUSED_TEMPORARILY with known STA identification")

def check_auth_comeback_cleanup(hapds):
    for hapd in hapds:
        ev = hapd.wait_event(["AP-STA-DISCONNECTED"], timeout=20)
        if ev:
            return

    raise Exception("Expected old association cleanup after SA Query timeout")

def run_reassoc_change_sta_link_addr(dev, apdev, params, known_sta=False):
    """Authentication comeback on reassociation with a different STA link address"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="WPA-EAP-SHA256", mfp="2",
                                           pwe='1', beacon_prot=1)
        ap_params.update(hostapd.radius_params())
        ap_params["ieee8021x"] = "1"
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        ap_params['assoc_frame_encryption'] = '1'
        ap_params['pmksa_caching_privacy'] = '1'
        ap_params["eap_using_authentication_frames"] = "1"
        if known_sta:
            ap_params['known_sta_identification'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, ap_params)


        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
		     eap_over_auth_frame="1")

        wpas.request("REASSOCIATE")

        check_auth_comeback_result(params, known_sta)
        check_auth_comeback_cleanup([hapd0])

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

def test_ieee8021x_auth_reassoc_change_sta_link_addr(dev, apdev, params):
    """Authentication comeback on reassociation with a different STA link address"""
    run_reassoc_change_sta_link_addr(dev, apdev, params)

def test_ieee8021x_auth_reassoc_change_sta_link_addr_known_sta(dev, apdev,
                                                               params):
    """Single link reassociation with Known STA Identification"""
    run_reassoc_change_sta_link_addr(dev, apdev, params, known_sta=True)

# Initial:
#    AP MLD-0 <-> STA Link Addr=L1, STA MLD Addr=M1

# Roam:
#    AP MLD-1 <-> STA Link Addr=L2, STA MLD Addr=M1
#
def run_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                          ieee8021x_auth_on_initial=True,
                                          ieee8021x_auth_on_reassociate=True):
    with HWSimRadio(use_mlo=True) as (hapd0_radio, hapd0_iface), \
        HWSimRadio(use_mlo=True) as (hapd1_radio, hapd1_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)

        # Start the first AP MLD
        ssid = "mld_ap_one_link"
        passphrase = 'qwertyuiop'
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="WPA-EAP-SHA256", mfp="2",
                                           pwe='1', beacon_prot=1)
        ap_params.update(hostapd.radius_params())
        ap_params["ieee8021x"] = "1"
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        if ieee8021x_auth_on_initial is True:
            ap_params['assoc_frame_encryption'] = '1'
            ap_params['pmksa_caching_privacy'] = '1'
            ap_params["eap_using_authentication_frames"] = "1"
        ap_params['known_sta_identification'] = '1'

        hapd0 = eht_mld_enable_ap(hapd0_iface, 0, ap_params)

        id = wpas.connect(ssid,
                          key_mgmt="WPA-EAP-SHA256",
                          ieee80211w="2",  # PMF required for MLO
                          eap="TLS",
                          identity="tls user",
                          ca_cert="auth_serv/ca.pem",
                          client_cert="auth_serv/user.pem",
                          private_key="auth_serv/user.key",
                          scan_freq="2412",
		          eap_over_auth_frame="1")

        # Start the second AP MLD
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="WPA-EAP-SHA256",
                                           mfp="2", pwe='1', beacon_prot=1)
        ap_params["channel"] = '6'
        ap_params.update(hostapd.radius_params())
        ap_params["ieee8021x"] = "1"
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        if ieee8021x_auth_on_reassociate is True:
            ap_params['assoc_frame_encryption'] = '1'
            ap_params['pmksa_caching_privacy'] = '1'
            ap_params["eap_using_authentication_frames"] = "1"
        ap_params['known_sta_identification'] = '1'

        hapd1 = eht_mld_enable_ap(hapd1_iface, 0, ap_params)

        wpas.set_network(id, 'scan_freq', '2412 2437')
        wpas.set_network(id, 'bssid_ignore', hapd0.own_addr())
        wpas.request("REASSOCIATE")

        if ieee8021x_auth_on_reassociate is True:
            out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                             "wlan.fc.type_subtype == 0x000b && wlan.fixed.status_code == 0x00a9",
                             display=['frame.number'])
            if not out.splitlines():
                raise Exception("Authentication frame with statusCode AUTH_REFUSED_TEMPORARILY not found")

            ev = hapd0.wait_event(["AP-STA-DISCONNECTED"], timeout=20)
            if ev is None:
                raise Exception("Expected old Association cleanup post SA Query timeout")

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd1, 2437, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

def test_ieee8021x_auth_roam_across_different_ap_mlds(dev, apdev, params):
    """Authentication comeback while roaming between AP MLDs"""
    run_slo_roam_across_different_ap_mlds(dev, apdev, params)

def test_ieee8021x_auth_non_11bi_to_11bi(dev, apdev, params):
    """Roam from non-11bi to 11bi connection"""
    run_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                          ieee8021x_auth_on_initial=False)

def test_ieee8021x_auth_11bi_to_non_11bi(dev, apdev, params):
    """Roam from 11bi to non-11bi connection"""
    run_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                          ieee8021x_auth_on_reassociate=False)

def test_ieee8021x_auth_mlo_two_links(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO two-link EAP-TLS"""
    ssid = "test-ieee8021x-auth-mlo-2l"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        # AP MLD: two links (link-0 @ ch1, link-1 @ ch6)
        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="WPA-EAP-SHA256")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        # Non-AP MLD supplicant
        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412 2437",
		     eap_over_auth_frame="1")

        for hapd in (hapd0, hapd1):
            try:
                hapd.wait_sta()
            except Exception:
                pass

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-5':
            raise Exception("Incorrect AKMSuiteSelector (two-links)")

        auth_alg = sta.get("auth_alg")
        logger.info("Auth Algorithm: " + str(auth_alg))
        if str(auth_alg) != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))

        # Verify MLD state: two links => bitmap 0b11 == 3
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)
        hwsim_utils.test_connectivity(wpas, hapd0)

def run_reassoc_two_link_change_sta_link_addr(dev, apdev, params,
                                              known_sta=False):
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="WPA-EAP-SHA256", mfp="2",
                                           pwe='1', beacon_prot=1)
        ap_params.update(hostapd.radius_params())
        ap_params["ieee8021x"] = "1"
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        ap_params['assoc_frame_encryption'] = '1'
        ap_params['pmksa_caching_privacy'] = '1'
        if known_sta:
            ap_params['known_sta_identification'] = '1'
        ap_params['eap_using_authentication_frames'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, ap_params)

        ap_params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, ap_params)

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412 2437",
                     eap_over_auth_frame="1")

        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)
        wpas.request("REASSOCIATE")

        check_auth_comeback_result(params, known_sta)
        check_auth_comeback_cleanup([hapd0, hapd1])

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)

def test_ieee8021x_auth_2link_reassoc_change_sta_link_addr(dev, apdev, params):
    """Two-link reassociation with STA link address change"""
    run_reassoc_two_link_change_sta_link_addr(dev, apdev, params)

def test_ieee8021x_auth_2link_reassoc_change_sta_link_addr_known_sta(dev, apdev,
                                                                     params):
    """Two-link reassociation with Known STA Identification"""
    run_reassoc_two_link_change_sta_link_addr(dev, apdev, params,
                                              known_sta=True)

def test_ieee8021x_auth_mlo_three_links(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO three-link EAP-TLS"""
    ssid = "test-ieee8021x-auth-mlo-3l"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="WPA-EAP-SHA256")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)
        params['channel'] = '11'
        hapd2 = eht_mld_enable_ap(hapd_iface, 2, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412 2437 2462",
		     eap_over_auth_frame="1")

        for hapd in (hapd0, hapd1, hapd2):
            try:
                hapd.wait_sta()
            except Exception:
                pass

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-5':
            raise Exception("Incorrect AKMSuiteSelector (three-links)")

        auth_alg = sta.get("auth_alg")
        logger.info("Auth Algorithm: " + str(auth_alg))
        if str(auth_alg) != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))

        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=7, active_links=7)
        hwsim_utils.test_connectivity(wpas, hapd0)

def test_ieee8021x_auth_mlo_connect_disconnect_reconnect(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO two-link connect/disconnect/reconnect"""
    ssid = "test-ieee8021x-auth-mlo-cdr"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="WPA-EAP-SHA256")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     ieee80211w="2",  # PMF required for MLO
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412 2437",
		     eap_over_auth_frame="1")

        for hapd in (hapd0, hapd1):
            try:
                hapd.wait_sta()
            except Exception:
                pass

        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)

        sta = hapd0.get_sta(wpas.own_addr())
        auth_alg = sta.get("auth_alg")
        logger.info("Auth Algorithm: " + str(auth_alg))
        if str(auth_alg) != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
        hwsim_utils.test_connectivity(wpas, hapd0)

        for _ in range(2):
            wpas.request("DISCONNECT")
            wpas.wait_disconnected(timeout=5)
            wpas.request("RECONNECT")
            wpas.wait_connected(timeout=15)

            for hapd in (hapd0, hapd1):
                try:
                    hapd.wait_sta()
                except Exception:
                    pass
            hwsim_utils.test_connectivity(wpas, hapd0)

def test_ieee8021x_auth_mlo_pqc(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO with a PQC AKM"""
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-mlo-pqc"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["rsn_pairwise"] = "GCMP-256"
        params["group_cipher"] = "GCMP-256"
        # Only BIP-GMAC-256 is accepted once a security profile is selected.
        params["group_mgmt_cipher"] = "BIP-GMAC-256"
        params["security_profiles"] = "18"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"
        params["pmksa_caching_privacy"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        wpas.set("security_profiles", "1")

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP",
                     ieee80211w="2",
                     pairwise="GCMP-256",
                     group="GCMP-256",
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
                     pmksa_privacy="1",
                     eap_over_auth_frame="1",
                     security_profiles="18")

        hapd0.wait_sta()

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-31':
            raise Exception("Incorrect AKMSuiteSelector: " +
                            sta["AKMSuiteSelector"])

        val = wpas.get_status_field("security_profile")
        if val != "18":
            raise Exception("Unexpected security_profile: " + str(val))

        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

        # The PTK is derived over the Authentication frame transcript, so a
        # transcript mismatch only shows up as a data path failure here.
        hwsim_utils.test_connectivity(wpas, hapd0)

        # Exercise the EAPOL-Key integrity and key wrap algorithms, which for
        # the PQC AKMs are AKM defined rather than derived from the cipher.
        if "OK" not in hapd0.request("REKEY_GTK"):
            raise Exception("REKEY_GTK failed")
        ev = wpas.wait_event(["RSN: Group rekeying completed"], timeout=5)
        if ev is None:
            raise Exception("GTK rekey timed out")

        hwsim_utils.test_connectivity(wpas, hapd0)

def test_ieee8021x_auth_mlo_pqc_two_links(dev, apdev):
    """IEEE 802.1X Authentication frames: MLO two links with a PQC AKM"""
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-mlo-pqc-2l"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["rsn_pairwise"] = "GCMP-256"
        params["group_cipher"] = "GCMP-256"
        # Only BIP-GMAC-256 is accepted once a security profile is selected.
        params["group_mgmt_cipher"] = "BIP-GMAC-256"
        params["security_profiles"] = "18"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"
        params["pmksa_caching_privacy"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        wpas.set("security_profiles", "1")

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP",
                     ieee80211w="2",
                     pairwise="GCMP-256",
                     group="GCMP-256",
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412 2437",
                     pmksa_privacy="1",
                     eap_over_auth_frame="1",
                     security_profiles="18")

        for hapd in (hapd0, hapd1):
            try:
                hapd.wait_sta()
            except Exception:
                pass

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-31':
            raise Exception("Incorrect AKMSuiteSelector: " +
                            sta["AKMSuiteSelector"])

        val = wpas.get_status_field("security_profile")
        if val != "18":
            raise Exception("Unexpected security_profile: " + str(val))

        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)

        # The per-link GTKs are delivered in the encrypted (Re)Association
        # Response frame, so a wrong MLO GTK offset shows up only as a broadcast
        # failure on the affected link.
        for hapd in (hapd0, hapd1):
            hwsim_utils.test_connectivity(wpas, hapd)

        # Exercise the EAPOL-Key integrity and key wrap algorithms, which for
        # the PQC AKMs are AKM defined rather than derived from the cipher.
        if "OK" not in hapd0.request("REKEY_GTK"):
            raise Exception("REKEY_GTK failed")
        ev = wpas.wait_event(["RSN: Group rekeying completed"], timeout=5)
        if ev is None:
            raise Exception("GTK rekey timed out")

        for hapd in (hapd0, hapd1):
            hwsim_utils.test_connectivity(wpas, hapd)

def test_ieee8021x_auth_mlo_pqc_pmksa_caching(dev, apdev):
    """IEEE 802.1X Authentication frames: PQC AKM with PMKSA caching reuse"""
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-pqc-pmksa"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["rsn_pairwise"] = "GCMP-256"
        params["group_cipher"] = "GCMP-256"
        # Only BIP-GMAC-256 is accepted once a security profile is selected.
        params["group_mgmt_cipher"] = "BIP-GMAC-256"
        params["security_profiles"] = "18"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"
        params["pmksa_caching_privacy"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        wpas.set("security_profiles", "1")

        wpas.connect(ssid,
                     key_mgmt="WPA-EAP",
                     ieee80211w="2",
                     pairwise="GCMP-256",
                     group="GCMP-256",
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
                     pmksa_privacy="1",
                     eap_over_auth_frame="1",
                     security_profiles="18")

        hapd0.wait_sta()
        hwsim_utils.test_connectivity(wpas, hapd0)

        ap_mld_addr = hapd0.own_mld_addr()
        pmksa1 = wpas.get_pmksa(ap_mld_addr)
        if not pmksa1:
            raise Exception("No PMKSA cache entry after the initial connection")

        wpas.request("DISCONNECT")
        wpas.wait_disconnected()
        wpas.dump_monitor()

        # The reconnect is expected to reuse the cached PMKSA. The
        # Authentication frames then carry no EAP exchange, but they still
        # contribute to the transcript used for the PTK derivation.
        wpas.request("RECONNECT")
        ev = wpas.wait_event(["CTRL-EVENT-EAP-STARTED",
                              "CTRL-EVENT-CONNECTED"], timeout=15)
        if ev is None:
            raise Exception("Reconnect timed out")
        if "CTRL-EVENT-EAP-STARTED" in ev:
            raise Exception("Unexpected EAP exchange instead of PMKSA caching")

        hapd0.wait_sta()

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-31':
            raise Exception("Incorrect AKMSuiteSelector after PMKSA caching: " +
                            sta["AKMSuiteSelector"])

        val = wpas.get_status_field("security_profile")
        if val != "18":
            raise Exception("Unexpected security_profile after PMKSA caching: " +
                            str(val))

        pmksa2 = wpas.get_pmksa(ap_mld_addr)
        if not pmksa2:
            raise Exception("No PMKSA cache entry after PMKSA caching")
        # The cached PMK is reused, but PMKID privacy re-derives the PMKID from
        # the nonces exchanged in this association.
        if pmksa2['pmkid'] == pmksa1['pmkid']:
            raise Exception("PMKID was not re-derived for the new association")

        hwsim_utils.test_connectivity(wpas, hapd0)

def test_ieee8021x_auth_mlo_pqc_implied_config(dev, apdev):
    """IEEE 802.1X Authentication frames: PQC AKM with implied configuration"""
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-pqc-implied"
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
         HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        params = eht_mld_ap_wpa2_params(ssid, key_mgmt="")
        params.update(hostapd.radius_params())
        params["ieee8021x"] = "1"
        params["rsn_pairwise"] = "GCMP-256"
        params["group_cipher"] = "GCMP-256"
        # Only BIP-GMAC-256 is accepted once a security profile is selected.
        params["group_mgmt_cipher"] = "BIP-GMAC-256"
        params["security_profiles"] = "18"
        params["eap_using_authentication_frames"] = "1"
        params["assoc_frame_encryption"] = "1"
        params["pmksa_caching_privacy"] = "1"

        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        wpas.set("security_profiles", "1")

        # ieee80211w, pmksa_privacy and eap_over_auth_frame are implied by the
        # PQC security profile and are not configured here.
        wpas.connect(ssid,
                     key_mgmt="WPA-EAP",
                     pairwise="GCMP-256",
                     group="GCMP-256",
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
                     security_profiles="18")

        hapd0.wait_sta()

        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-31':
            raise Exception("Incorrect AKMSuiteSelector: " +
                            sta["AKMSuiteSelector"])

        val = wpas.get_status_field("security_profile")
        if val != "18":
            raise Exception("Unexpected security_profile: " + str(val))

        hwsim_utils.test_connectivity(wpas, hapd0)

def test_ieee8021x_auth_connect_disconnect_reconnect(dev, apdev):
    """IEEE 802.1X Authentication frames: non-MLO connect/disconnect/reconnect"""
    ssid = "test-ieee8021x-auth-cdr"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()

    sta = hapd.get_sta(dev[0].own_addr())
    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

    for _ in range(2):
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected(timeout=5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15, error="Reconnect timed out")
        hapd.wait_sta()
        hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_kdk_secure_ltf(dev, apdev):
    """IEEE 802.1X Authentication frames with Secure LTF on both peers"""
    run_ieee8021x_auth_kdk_secure_ltf(apdev, True, True)

def test_ieee8021x_auth_kdk_secure_ltf_no_ap_support(dev, apdev):
    """IEEE 802.1X Authentication frames without AP Secure LTF support"""
    run_ieee8021x_auth_kdk_secure_ltf(apdev, False, True)

def test_ieee8021x_auth_kdk_secure_ltf_no_sta_support(dev, apdev):
    """IEEE 802.1X Authentication frames without STA Secure LTF support"""
    run_ieee8021x_auth_kdk_secure_ltf(apdev, True, False)

def run_ieee8021x_auth_kdk_secure_ltf(apdev, ap_secure_ltf, sta_secure_ltf):
    ssid = "test-ieee8021x-auth-sec-ltf"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    if ap_secure_ltf:
        params["driver_params"] = "secure_ltf=1"
    hapd = hostapd.add_ap(apdev[0], params)

    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    drv_params = "secure_ltf=1" if sta_secure_ltf else None
    wpas.interface_add("wlan5", drv_params=drv_params)

    try:
        wpas.connect(ssid,
                     key_mgmt="WPA-EAP-SHA256",
                     eap="TLS",
                     identity="tls user",
                     ca_cert="auth_serv/ca.pem",
                     client_cert="auth_serv/user.pem",
                     private_key="auth_serv/user.key",
                     scan_freq="2412",
                     eap_over_auth_frame="1")

        hapd.wait_sta()
        sta = hapd.get_sta(wpas.own_addr())
        if sta.get("auth_alg") != "8":
            raise Exception("Expected IEEE 802.1X auth (8), got: " +
                            str(sta.get("auth_alg")))

        ptksa = wpas.get_ptksa(hapd.own_addr(), "CCMP")
        if not ptksa:
            raise Exception("No PTKSA entry for IEEE 802.1X authentication")

        secure_ltf = ap_secure_ltf and sta_secure_ltf
        if secure_ltf and not ptksa["kdk"]:
            raise Exception("KDK was not derived with Secure LTF")
        if not secure_ltf and ptksa["kdk"]:
            raise Exception("KDK derived without Secure LTF on both peers")

        hwsim_utils.test_connectivity(wpas, hapd)
    finally:
        wpas.interface_remove("wlan5")

def test_ieee8021x_auth_alg_legacy_akm_wpa_eap(dev, apdev):
    """Legacy WPA-EAP authentication with AKM 1 (supplicant should not use IEEE 802.1X Authentication frames with AKM 1)"""
    ssid = "test-legacy-akm-wpa-eap"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-1':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "OPEN_SYSTEM" and str(auth_alg) != "0":
        raise Exception("Expected legacy OPEN_SYSTEM auth, got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_pmksa_privacy(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and PMKSA caching privacy"""
    ssid = "test-ieee8021x-auth-tls-pmksa"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   pmksa_privacy="1",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

    pmksa1 = dev[0].get_pmksa(hapd.own_addr())
    if pmksa1 is None:
        raise Exception("No PMKSA entry after first connection")
    pmkid1 = pmksa1['pmkid']
    logger.info("PMKID after first connection: " + pmkid1)

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")

    hapd.wait_sta()

    pmksa2 = dev[0].get_pmksa(hapd.own_addr())
    if pmksa2 is None:
        raise Exception("No PMKSA entry after second connection")
    pmkid2 = pmksa2['pmkid']
    logger.info("PMKID after second connection: " + pmkid2)

    if pmkid1 == pmkid2:
        raise Exception("PMKID did not rotate: %s == %s" % (pmkid1, pmkid2))

    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value after PMKSA caching")

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm after PMKSA caching: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) after PMKSA caching, got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_pmksa_not_retained_without_ap_pmksa_privacy(dev, apdev, params):
    """IEEE 802.1X authentication PMKSA not retained over MAC address change without AP PMKSA caching privacy"""
    ssid = "test-ieee8021x-auth-tls-pmksa"

    ap_params = hostapd.wpa2_eap_params(ssid=ssid)
    ap_params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    ap_params["eap_using_authentication_frames"] = "1"
    ap_params["assoc_frame_encryption"] = "1"
    ap_params["pmksa_caching_privacy"] = "0"
    hapd = hostapd.add_ap(apdev[0], ap_params)

    try:
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA256", eap="TLS",
                       identity="tls user", ca_cert="auth_serv/ca.pem",
                       client_cert="auth_serv/user.pem",
                       private_key="auth_serv/user.key", pmksa_privacy="1",
                       scan_freq="2412", eap_over_auth_frame="1",
                       mac_addr="1")
        prev_addr = dev[0].own_addr()
        hapd.wait_sta(prev_addr)
        sta = hapd.get_sta(prev_addr)
        if sta["AKMSuiteSelector"] != '00-0f-ac-5' or sta["auth_alg"] != '8':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        prev_pmk = ieee8021x_auth_get_ap_pmk(hapd, prev_addr)
        if dev[0].get_pmksa(hapd.own_addr()) is None:
            raise Exception("No PMKSA cache entry on STA")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        # Let driver fully process disconnect before MAC address change
        time.sleep(0.5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15, error="Reconnect timed out")
        new_addr = dev[0].own_addr()
        if new_addr == prev_addr:
            raise Exception("MAC address did not change")
        hapd.wait_sta(new_addr)
        sta = hapd.get_sta(new_addr)
        if sta["AKMSuiteSelector"] != '00-0f-ac-5' or sta["auth_alg"] != '8':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after reconnection")
        if ieee8021x_auth_get_ap_pmk(hapd, new_addr) == prev_pmk:
            raise Exception("PMKSA was retained over MAC address change without PMKSA caching privacy")
        hwsim_utils.test_connectivity(dev[0], hapd)

        # The PMKID is not anonymized without PMKSA caching privacy, so the STA
        # must not send it from the new MAC address. hostapd would not find a
        # PMKSA for the new SPA and fall back to full EAP authentication anyway,
        # so this can only be detected from the transmitted frames.
        out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                         "wlan.fc.type_subtype == 0x000b && wlan.sa == " +
                         new_addr + " && wlan.rsn.pmkid.count > 0",
                         ["wlan.pmkid.akms"])
        if out.strip():
            raise Exception("PMKID used after MAC address change: " + out)
    finally:
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")

def test_ieee8021x_auth_alg_eap_tls_ptk_rekey_periodic(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and periodic PTK rekey"""
    ssid = "test-ieee8021x-tls-ptk-rekey"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["wpa_ptk_rekey"] = "3"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

    ev = dev[0].wait_event(["WPA: Key negotiation completed"], timeout=11)
    if ev is None:
        raise Exception("PTK rekey timed out")

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_gtk_rekey(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and GTK rekey"""
    ssid = "test-ieee8021x-tls-gtk-rekey"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["wpa_group_rekey"] = "2"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))

    ev = dev[0].wait_event(["RSN: Group rekeying completed"], timeout=11)
    if ev is None:
        raise Exception("GTK rekey timed out")

    hwsim_utils.test_connectivity(dev[0], hapd)

def ieee8021x_auth_get_ap_pmk(hapd, addr):
    pmk = hapd.request("GET_PMK " + addr)
    if "FAIL" in pmk:
        raise Exception("No PMK found from hostapd for " + addr)
    return pmk

def ieee8021x_auth_get_pmksa(dev, hapd, id):
    res = dev.request("PMKSA_GET %s" % id)
    if "FAIL" in res:
        raise HwsimSkip("PMKSA_GET not supported in the build")
    if not res.startswith(hapd.own_addr()):
        raise Exception("No PMKSA entry for the network: " + res)
    vals = res.split(' ')
    pmk_h = ieee8021x_auth_get_ap_pmk(hapd, dev.own_addr())
    if pmk_h != vals[2]:
        raise Exception("PMK mismatch: hostapd %s, wpa_supplicant %s" %
                        (pmk_h, vals[2]))
    return vals[1], vals[2]

def run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, privacy=False,
                                             eap_reauth=False,
                                             pmksa_caching=False):
    ssid = "test-ieee8021x-tls-ptk-rekey"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1" if privacy else "0"

    hapd = hostapd.add_ap(apdev[0], params)

    id = dev[0].connect(ssid,
                        key_mgmt="WPA-EAP-SHA256",
                        eap="TLS",
                        identity="tls user",
                        ca_cert="auth_serv/ca.pem",
                        client_cert="auth_serv/user.pem",
                        private_key="auth_serv/user.key",
                        scan_freq="2412",
                        pmksa_privacy="1" if privacy else "0",
                        eap_over_auth_frame="1")

    hapd.wait_sta()

    if pmksa_caching:
        pmkid1, pmk1 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        dev[0].dump_monitor()
        hapd.dump_monitor()
        dev[0].request("RECONNECT")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                                "CTRL-EVENT-CONNECTED"], timeout=15)
        if ev is None:
            raise Exception("Reconnect timed out")
        if "CTRL-EVENT-EAP-STARTED" in ev:
            raise Exception("Unexpected EAP exchange instead of PMKSA caching")
        hapd.wait_sta()
        pmkid2, pmk2 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)
        if pmk2 != pmk1:
            raise Exception("PMKSA caching was not used")
        hwsim_utils.test_connectivity(dev[0], hapd)

    time.sleep(1)
    if eap_reauth:
        if "OK" not in hapd.request("EAPOL_REAUTH " + dev[0].own_addr()):
            raise Exception("EAPOL_REAUTH failed")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED"], timeout=5)
        if ev is None:
            raise Exception("EAP authentication did not start")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-SUCCESS"], timeout=5)
        if ev is None:
            raise Exception("EAP authentication did not succeed")
    else:
        if "OK" not in hapd.request("REKEY_PTK " + dev[0].own_addr()):
            raise Exception("REKEY_PTK failed")
        ev = dev[0].wait_event(["WPA: Key negotiation completed",
                                "CTRL-EVENT-DISCONNECTED"], timeout=5)
        if ev is None:
            raise Exception("PTK rekey timed out")
        if "CTRL-EVENT-DISCONNECTED" in ev:
            raise Exception("Disconnected during PTK rekey")

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and PTK rekey"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev)

def test_ieee8021x_auth_alg_eap_tls_ptk_rekey_privacy(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and PTK rekey with PMKID privacy"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, privacy=True)

def test_ieee8021x_auth_alg_eap_tls_eap_reauth(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and EAP reauth"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, eap_reauth=True)

def test_ieee8021x_auth_alg_eap_tls_eap_reauth_privacy(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and EAP reauth with PMKID privacy"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, privacy=True,
                                             eap_reauth=True)

def test_ieee8021x_auth_alg_eap_tls_pmksa_caching_ptk_rekey(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and PTK rekey after PMKSA caching"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, pmksa_caching=True)

def test_ieee8021x_auth_alg_eap_tls_pmksa_caching_ptk_rekey_privacy(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and PTK rekey after PMKSA caching with PMKID privacy"""
    run_ieee8021x_auth_alg_eap_tls_ptk_rekey(dev, apdev, privacy=True,
                                             pmksa_caching=True)

def ieee8021x_auth_tls_pmksa_ap(apdev):
    params = hostapd.wpa2_eap_params(ssid="test-ieee8021x-auth-tls-pmksa")
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"
    return hostapd.add_ap(apdev, params)

def ieee8021x_auth_tls_pmksa_connect(dev, sta_privacy, **kwargs):
    return dev.connect("test-ieee8021x-auth-tls-pmksa",
                       key_mgmt="WPA-EAP-SHA256", eap="TLS",
                       identity="tls user", ca_cert="auth_serv/ca.pem",
                       client_cert="auth_serv/user.pem",
                       private_key="auth_serv/user.key",
                       pmksa_privacy="1" if sta_privacy else "0",
                       scan_freq="2412", eap_over_auth_frame="1", **kwargs)

def ieee8021x_auth_check_sta(hapd, addr):
    hapd.wait_sta(addr)
    sta = hapd.get_sta(addr)
    if sta["AKMSuiteSelector"] != '00-0f-ac-5' or sta["auth_alg"] != '8':
        raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")

def test_ieee8021x_auth_alg_eap_tls_pmksa_privacy_mac_change(dev, apdev):
    """IEEE 802.1X authentication PMKSA caching privacy with MAC address change"""
    hapd = ieee8021x_auth_tls_pmksa_ap(apdev[0])

    try:
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        id = ieee8021x_auth_tls_pmksa_connect(dev[0], True, mac_addr="1")
        addr1 = dev[0].own_addr()
        ieee8021x_auth_check_sta(hapd, addr1)
        hwsim_utils.test_connectivity(dev[0], hapd)
        pmkid1, pmk1 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        dev[0].dump_monitor()
        # Let driver fully process disconnect before MAC address change
        time.sleep(0.5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15, error="Reconnect timed out")
        addr2 = dev[0].own_addr()
        if addr1 == addr2:
            raise Exception("MAC address did not change")
        ieee8021x_auth_check_sta(hapd, addr2)
        hwsim_utils.test_connectivity(dev[0], hapd)

        pmkid2, pmk2 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)
        if pmk1 != pmk2:
            raise Exception("PMKSA caching was not used")
        if pmkid1 == pmkid2:
            raise Exception("PMKID did not change")
    finally:
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")

def run_ieee8021x_auth_pmksa_other_addr(dev, apdev, sta_privacy):
    hapd = ieee8021x_auth_tls_pmksa_ap(apdev[0])

    id0 = ieee8021x_auth_tls_pmksa_connect(dev[0], sta_privacy)
    ieee8021x_auth_check_sta(hapd, dev[0].own_addr())
    pmkid1, pmk1 = ieee8021x_auth_get_pmksa(dev[0], hapd, id0)
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()

    # Use the PMKSA from another MAC address
    id1 = ieee8021x_auth_tls_pmksa_connect(dev[1], sta_privacy,
                                           only_add_network=True)
    copy_pmksa(dev[0], id0, dev[1], id1)
    dev[1].select_network(id1, freq="2412")
    ev = dev[1].wait_event(["CTRL-EVENT-EAP-STARTED",
                            "CTRL-EVENT-CONNECTED"], timeout=15)
    if ev is None:
        raise Exception("Connection timed out")
    if sta_privacy and "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("Unexpected EAP exchange instead of PMKSA caching")
    if not sta_privacy and "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("PMKSA caching was used unexpectedly")
    if "CTRL-EVENT-CONNECTED" not in ev:
        dev[1].wait_connected()
    ieee8021x_auth_check_sta(hapd, dev[1].own_addr())
    hwsim_utils.test_connectivity(dev[1], hapd)

    pmkid2, pmk2 = ieee8021x_auth_get_pmksa(dev[1], hapd, id1)
    if not sta_privacy:
        # Without PMKSA caching privacy negotiated, the AP looks up the PMKSA
        # based on the MAC address, does not find it, and falls back to full
        # EAP authentication.
        if pmk1 == pmk2:
            raise Exception("PMKSA caching was used unexpectedly")
        if pmkid1 == pmkid2:
            raise Exception("PMKID did not change")
    elif pmk1 != pmk2:
        raise Exception("PMKSA caching was not used")

def test_ieee8021x_auth_alg_eap_tls_pmksa_privacy_other_addr(dev, apdev):
    """IEEE 802.1X authentication PMKSA caching privacy with PMKSA used from another MAC address"""
    run_ieee8021x_auth_pmksa_other_addr(dev, apdev, True)

def test_ieee8021x_auth_alg_eap_tls_pmksa_other_addr_sta_no_privacy(dev, apdev):
    """IEEE 802.1X authentication PMKSA used from another MAC address without STA PMKSA caching privacy"""
    run_ieee8021x_auth_pmksa_other_addr(dev, apdev, False)

def test_ieee8021x_auth_protocol_eap_tls_pmksa_not_found_by_ap(dev, apdev):
    """IEEE 802.1X authentication with PMKSA caching fallback when AP does not recognize PMKID"""
    ssid = "test-ieee8021x-pmksa-fallback"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["ieee80211w"] = "2"

    hapd = hostapd.add_ap(apdev[0], params)

    # First connection to establish PMKSA cache
    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   ieee80211w="2",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()

    # Disconnect
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()

    # Flush AP's PMKSA cache to simulate AP not recognizing the PMKID
    hapd.request("PMKSA_FLUSH")

    hapd.dump_monitor()
    dev[0].dump_monitor()

    # Reconnect - wpa_supplicant will try PMKSA caching but AP won't recognize
    # it, triggering fallback to full EAP authentication
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15,
                          error="Reconnect with PMKSA fallback timed out")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector after PMKSA fallback")

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) after PMKSA fallback, got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_sta_eap_over_auth_frame_ap_no_support(dev, apdev):
    """STA requests EAP over auth frames but AP does not support it; connection succeeds with Open System auth"""
    ssid = "test-ieee8021x-auth-sta-only"

    # AP does not set eap_using_authentication_frames, so it will not
    # advertise or accept IEEE 802.1X Authentication frames. wpa_supplicant
    # sets eap_over_auth_frame=1 but must gracefully fall back to the
    # standard 802.11 Open System authentication + EAP-over-EAPOL path.
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "0":
        raise Exception("Expected OPEN_SYSTEM auth (0) when AP lacks auth frame support, got: " + str(auth_alg))
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_sta_opts_out_of_auth_frames(dev, apdev):
    """AP supports auth frames but STA explicitly opts out (eap_over_auth_frame=0)"""
    ssid = "test-ieee8021x-sta-opts-out"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="0")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) not in ("0", "OPEN_SYSTEM"):
        raise Exception("Expected OPEN_SYSTEM auth (0) when STA opts out, got: " + str(auth_alg))

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_eap_failure_wrong_password(dev, apdev):
    """EAP authentication failure (wrong password) during auth frames exchange"""
    ssid = "test-ieee8021x-eap-fail-pw"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TTLS",
                   identity="user",
                   anonymous_identity="ttls",
                   password="WRONG_PASSWORD",
                   phase2="autheap=MSCHAPV2",
                   ca_cert="auth_serv/ca.pem",
                   scan_freq="2412",
                   eap_over_auth_frame="1",
                   wait_connect=False)

    ev = dev[0].wait_event(["CTRL-EVENT-EAP-FAILURE",
                            "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=15)
    if ev is None:
        raise Exception("Expected EAP failure event, got nothing")
    logger.info("Got expected failure event: " + ev)

def test_ieee8021x_auth_eap_tls_cert_failure(dev, apdev):
    """EAP-TLS certificate failure during auth frames exchange"""
    ssid = "test-ieee8021x-tls-cert-fail"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    # Use wrong CA cert so TLS handshake fails
    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca-sha384.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1",
                   wait_connect=False)

    ev = dev[0].wait_event(["CTRL-EVENT-EAP-FAILURE",
                            "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=15)
    if ev is None:
        raise Exception("Expected EAP-TLS certificate failure event, got nothing")
    logger.info("Got expected TLS cert failure event: " + ev)

def test_ieee8021x_auth_data_connectivity(dev, apdev):
    """Verify data plane works after EAP-over-auth-frames connection"""
    ssid = "test-ieee8021x-data-plane"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8), got: " + str(auth_alg))

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_repeated_reconnects_auth_alg_stable(dev, apdev):
    """Verify auth_alg=8 is stable across 5 connect/disconnect cycles"""
    ssid = "test-ieee8021x-repeat-reconnect"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()

    for cycle in range(5):
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected(timeout=5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=20,
                              error="Reconnect failed on cycle %d" % cycle)
        hapd.wait_sta()

        sta = hapd.get_sta(dev[0].own_addr())
        auth_alg = sta.get("auth_alg")
        logger.info("Cycle %d auth_alg: %s" % (cycle, str(auth_alg)))
        if str(auth_alg) != "8":
            raise Exception("auth_alg not 8 on cycle %d: %s" % (cycle, str(auth_alg)))

        hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_gcmp256_cipher(dev, apdev):
    """IEEE 802.1X auth frames with GCMP-256 pairwise cipher"""
    ssid = "test-ieee8021x-gcmp256"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["rsn_pairwise"] = "GCMP-256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["ieee80211w"] = "2"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   pairwise="GCMP-256",
                   group="GCMP-256",
                   ieee80211w="2",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) with GCMP-256, got: " + str(auth_alg))

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_deauth_during_exchange(dev, apdev):
    """AP deauthenticates STA after connection; reconnect succeeds cleanly"""
    ssid = "test-ieee8021x-deauth"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if str(sta.get("auth_alg")) != "8":
        raise Exception("Expected auth_alg=8 before deauth")

    # Force AP to deauthenticate the STA
    hapd.request("DEAUTHENTICATE " + dev[0].own_addr())
    dev[0].wait_disconnected(timeout=5)

    # Reconnect must succeed cleanly (no leaked state)
    dev[0].wait_connected(timeout=20, error="Reconnect after deauth failed")
    hapd.wait_sta()

    sta = hapd.get_sta(dev[0].own_addr())
    auth_alg = sta.get("auth_alg")
    logger.info("Auth Algorithm after reconnect: " + str(auth_alg))
    if str(auth_alg) != "8":
        raise Exception("Expected auth_alg=8 after reconnect, got: " + str(auth_alg))

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_roam_to_non_auth_frame_ap(dev, apdev):
    """Roam from auth-frame AP to standard AP: STA falls back to Open System auth"""
    ssid = "test-ieee8021x-roam"

    params1 = hostapd.wpa2_eap_params(ssid=ssid)
    params1["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params1["eap_using_authentication_frames"] = "1"
    params1["assoc_frame_encryption"] = "1"
    hapd1 = hostapd.add_ap(apdev[0], params1)

    params2 = hostapd.wpa2_eap_params(ssid=ssid)
    params2["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    hapd2 = hostapd.add_ap(apdev[1], params2)

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd1.wait_sta()

    sta1 = hapd1.get_sta(dev[0].own_addr())
    auth_alg1 = sta1.get("auth_alg")
    logger.info("Auth Algorithm on AP1: " + str(auth_alg1))
    if str(auth_alg1) != "8":
        raise Exception("Expected auth_alg=8 on AP1, got: " + str(auth_alg1))

    # Roam to AP2 (no auth frame support)
    dev[0].roam(apdev[1]['bssid'])
    hapd2.wait_sta()

    sta2 = hapd2.get_sta(dev[0].own_addr())
    auth_alg2 = sta2.get("auth_alg")
    logger.info("Auth Algorithm on AP2: " + str(auth_alg2))
    if str(auth_alg2) not in ("0", "OPEN_SYSTEM"):
        raise Exception("Expected OPEN_SYSTEM auth (0) on AP2, got: " + str(auth_alg2))

    hwsim_utils.test_connectivity(dev[0], hapd2)

def test_ieee8021x_auth_roam_between_auth_frame_aps(dev, apdev):
    """Roam between two auth-frame APs: second AP requires full EAP, first uses PMKSA fast path on return"""
    ssid = "test-ieee8021x-roam-both"

    params1 = hostapd.wpa2_eap_params(ssid=ssid)
    params1["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params1["eap_using_authentication_frames"] = "1"
    params1["assoc_frame_encryption"] = "1"
    hapd1 = hostapd.add_ap(apdev[0], params1)

    params2 = hostapd.wpa2_eap_params(ssid=ssid)
    params2["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params2["eap_using_authentication_frames"] = "1"
    params2["assoc_frame_encryption"] = "1"
    hapd2 = hostapd.add_ap(apdev[1], params2)

    # Initial connection to AP1
    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd1.wait_sta()

    sta1 = hapd1.get_sta(dev[0].own_addr())
    if str(sta1.get("auth_alg")) != "8":
        raise Exception("Expected auth_alg=8 on AP1")

    # Roam to AP2 (no PMKSA cache entry for AP2 yet — full EAP)
    dev[0].roam(apdev[1]['bssid'])
    hapd2.wait_sta()

    sta2 = hapd2.get_sta(dev[0].own_addr())
    auth_alg2 = sta2.get("auth_alg")
    logger.info("Auth Algorithm on AP2: " + str(auth_alg2))
    if str(auth_alg2) != "8":
        raise Exception("Expected auth_alg=8 on AP2, got: " + str(auth_alg2))

    # Roam back to AP1 (PMKSA cache hit — fast path)
    dev[0].roam(apdev[0]['bssid'])
    hapd1.wait_sta()

    sta1b = hapd1.get_sta(dev[0].own_addr())
    auth_alg1b = sta1b.get("auth_alg")
    logger.info("Auth Algorithm back on AP1: " + str(auth_alg1b))
    if str(auth_alg1b) != "8":
        raise Exception("Expected auth_alg=8 on return to AP1, got: " + str(auth_alg1b))

    hwsim_utils.test_connectivity(dev[0], hapd1)

def test_ieee8021x_auth_mixed_concurrent(dev, apdev):
    """One STA uses EAP-over-auth-frames, another uses standard Open System + EAPOL simultaneously"""
    ssid = "test-ieee8021x-mixed-concurrent"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)

    # dev[0]: uses IEEE 802.1X Authentication frames
    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()

    # dev[1]: uses standard Open System auth + EAP-over-EAPOL (no auth frames)
    dev[1].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412")
    hapd.wait_sta()

    sta0 = hapd.get_sta(dev[0].own_addr())
    sta1 = hapd.get_sta(dev[1].own_addr())

    if sta0["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector for dev[0]")
    if sta1["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector for dev[1]")

    auth_alg0 = sta0.get("auth_alg")
    logger.info("Auth Algorithm dev[0]: " + str(auth_alg0))
    if str(auth_alg0) != "8":
        raise Exception("Expected IEEE 802.1X auth (8) for dev[0], got: " + str(auth_alg0))

    auth_alg1 = sta1.get("auth_alg")
    logger.info("Auth Algorithm dev[1]: " + str(auth_alg1))
    if str(auth_alg1) not in ("0", "OPEN_SYSTEM"):
        raise Exception("Expected OPEN_SYSTEM auth (0) for dev[1], got: " + str(auth_alg1))

    # Test STA-to-STA data delivery in both directions including broadcast.
    # Verifies the AP correctly forwards frames between an auth-frame STA
    # (auth_alg=8) and a standard EAPOL STA (auth_alg=0).
    # The GTK is delivered to dev[0] in the encrypted Association Response
    # (Key Delivery element), so broadcast should work immediately.
    hwsim_utils.test_connectivity(dev[0], dev[1])
    hwsim_utils.test_connectivity(dev[1], dev[0])

def _run_ieee8021x_auth_security_profile_pqc(dev, apdev, expected_akm,
                                             expected_profile, mldsa=False):
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-secprof-pqc"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    # The PQC AKM and the PQC profile are implied by the security profile.
    params["wpa_key_mgmt"] = ""
    params["rsn_pairwise"] = "GCMP-256"
    params["group_cipher"] = "GCMP-256"
    params["ieee80211w"] = "2"
    params["security_profiles"] = str(expected_profile)
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"
    if mldsa:
        params.update(MLDSA_AP_PARAMS)

    hapd = hostapd.add_ap(apdev[0], params)
    if mldsa:
        check_mldsa_support(hapd)
        check_mldsa_support(dev[0])
        certs = MLDSA_STA_CERTS
    else:
        certs = {"ca_cert": "auth_serv/ca.pem",
                 "client_cert": "auth_serv/user.pem",
                 "private_key": "auth_serv/user.key"}

    try:
        dev[0].set("security_profiles", "1")
    except:
        raise HwsimSkip("Security profiles not supported")

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP",
                   ieee80211w="2",
                   pairwise="GCMP-256",
                   group="GCMP-256",
                   eap="TLS",
                   identity="tls user",
                   scan_freq="2412",
                   pmksa_privacy="1",
                   eap_over_auth_frame="1",
                   security_profiles=str(expected_profile),
                   **certs)

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != expected_akm:
        raise Exception("Incorrect AKMSuiteSelector value: " +
                        sta["AKMSuiteSelector"])

    val = dev[0].get_status_field("security_profile")
    if val != str(expected_profile):
        raise Exception("Unexpected security_profile: " + str(val))

    # Each profile uses a different hash and key length in the transcript based
    # PTK derivation, so a mismatch only shows up as a data path failure.
    hwsim_utils.test_connectivity(dev[0], hapd)

    # The EAPOL-Key integrity and key wrap algorithms are AKM defined for the
    # PQC AKMs, but their lengths follow the profile.
    if "OK" not in hapd.request("REKEY_GTK"):
        raise Exception("REKEY_GTK failed")
    ev = dev[0].wait_event(["RSN: Group rekeying completed"], timeout=5)
    if ev is None:
        raise Exception("GTK rekey timed out")

    hwsim_utils.test_connectivity(dev[0], hapd)

    # Disconnect and reconnect to verify PMKSA caching works
    for i in range(2):
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected(timeout=5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15,
                              error="Reconnect %d timed out" % (i + 1))
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != expected_akm:
            raise Exception("Incorrect AKMSuiteSelector after reconnect %d: " %
                            (i + 1) + sta["AKMSuiteSelector"])
        hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_alg_eap_tls_security_profile_16(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and Security Profile 16 (PQC profile 0)"""
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 16)

def test_ieee8021x_auth_alg_eap_tls_security_profile_17(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and Security Profile 17 (PQC profile 1)"""
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 17)

def test_ieee8021x_auth_alg_eap_tls_security_profile_18(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and Security Profile 18 (PQC profile 2)"""
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 18)

def test_ieee8021x_auth_alg_eap_tls_security_profile_19(dev, apdev):
    """IEEE 802.1X authentication with EAP-TLS and Security Profile 19 (PQC profile 3)"""
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 19)

def test_ieee8021x_auth_alg_eap_tls_mldsa(dev, apdev):
    """IEEE 802.1X authentication using Authentication frames with ML-DSA certificates"""
    check_pqc_capab(dev[0])

    ssid = "test-ieee8021x-auth-mldsa"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params.update(MLDSA_AP_PARAMS)

    hapd = hostapd.add_ap(apdev[0], params)
    check_mldsa_support(hapd)
    check_mldsa_support(dev[0])

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   eap="TLS",
                   identity="tls user",
                   scan_freq="2412",
                   eap_over_auth_frame="1",
                   **MLDSA_STA_CERTS)

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())

    if sta["AKMSuiteSelector"] != '00-0f-ac-5':
        raise Exception("Incorrect AKMSuiteSelector value: " + sta["AKMSuiteSelector"])

    ver = dev[0].get_status_field("eap_tls_version")
    if ver != "TLSv1.3":
        raise Exception("Unexpected TLS version: " + str(ver))

def test_ieee8021x_auth_alg_eap_tls_mldsa_security_profile_18(dev, apdev):
    """IEEE 802.1X authentication with Security Profile 18 and ML-DSA certificates"""
    # Fully post-quantum: ML-KEM in the PTK derivation and ML-DSA in the
    # credential used for the EAP authentication.
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 18,
                                             mldsa=True)

def test_ieee8021x_auth_alg_eap_tls_mldsa_security_profile_19(dev, apdev):
    """IEEE 802.1X authentication with Security Profile 19 and ML-DSA certificates"""
    _run_ieee8021x_auth_security_profile_pqc(dev, apdev, "00-0f-ac-31", 19,
                                             mldsa=True)

def mgmt_rx_process(hapd, frame):
    cmd = "MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + frame
    if "OK" not in hapd.request(cmd):
        raise Exception("MGMT_RX_PROCESS failed")

def build_802_1x_auth_frame(hapd, addr, auth_transaction=1, status=0, body=b''):
    bssid = hapd.own_addr().replace(':', '')
    hdr = "b0003a01" + bssid + addr.replace(':', '') + bssid + "1000"
    fixed = struct.pack("<HHH", WLAN_AUTH_802_1X, auth_transaction, status)
    return hdr + binascii.hexlify(fixed + body).decode()

def eapol_start_encap():
    """Encapsulation Length field followed by an EAPOL-Start PDU"""
    pdu = struct.pack(">BBH", 2, 1, 0)
    return struct.pack("<H", len(pdu)) + pdu

def test_ieee8021x_auth_alg_not_enabled(dev, apdev):
    """IEEE 802.1X over Authentication frames when the AP has not enabled them"""
    ssid = "test-ieee8021x-auth-not-enabled"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["ieee80211w"] = "2"

    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")

    # The AP rejects the frame before a STA entry has been allocated.
    mgmt_rx_process(hapd, build_802_1x_auth_frame(hapd, "02:03:04:05:06:07",
                                                  body=eapol_start_encap()))

    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the Authentication frame")

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP-SHA256",
                   ieee80211w="2",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412")

def test_ieee8021x_auth_pqc_akm_without_pqc_element(dev, apdev):
    """IEEE 802.1X over Authentication frames with a PQC AKM and no PQC Parameter element"""
    if "EAP-PQC" not in dev[0].get_capability("key_mgmt"):
        raise HwsimSkip("EAP-PQC not supported")

    ssid = "test-ieee8021x-auth-pqc-no-elem"

    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = ""
    params["rsn_pairwise"] = "GCMP-256"
    params["group_cipher"] = "GCMP-256"
    params["ieee80211w"] = "2"
    params["security_profiles"] = "18"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"

    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")

    # AKM Suite Selector element advertising 00-0F-AC:31 without the PQC
    # Parameter element that carries the security profile.
    akm = struct.pack(">BBBBBBB", 255, 5, 114, 0x00, 0x0f, 0xac, 31)
    body = eapol_start_encap() + akm

    mgmt_rx_process(hapd, build_802_1x_auth_frame(hapd, "02:03:04:05:06:07",
                                                  body=body))

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].set("security_profiles", "1")
    dev[0].connect(ssid,
                   key_mgmt="WPA-EAP",
                   ieee80211w="2",
                   pairwise="GCMP-256",
                   group="GCMP-256",
                   eap="TLS",
                   identity="tls user",
                   ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key",
                   scan_freq="2412",
                   pmksa_privacy="1",
                   eap_over_auth_frame="1",
                   security_profiles="18")

    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != "00-0f-ac-31":
        raise Exception("Incorrect AKMSuiteSelector value: " +
                        sta["AKMSuiteSelector"])

    val = dev[0].get_status_field("security_profile")
    if val != "18":
        raise Exception("Unexpected security_profile: " + str(val))

SECURITY_PROFILE_MAX = 23
SECURITY_PROFILE_8021X_PQC_0 = 16
SECURITY_PROFILE_8021X_PQC_1 = 17
SECURITY_PROFILE_8021X_PQC_2 = 18
SECURITY_PROFILE_8021X_PQC_3 = 19

RSN_AKM_802_1X_PQC = b'\x00\x0f\xac\x1f'
RSN_AKM_FT_802_1X_PQC = b'\x00\x0f\xac\x20'
RSN_AKM_802_1X_SHA256 = b'\x00\x0f\xac\x05'
RSN_CIPHER_CCMP = b'\x00\x0f\xac\x04'
RSN_CIPHER_GCMP_256 = b'\x00\x0f\xac\x09'

def pqc_ap_params(ssid, profiles=str(SECURITY_PROFILE_8021X_PQC_2)):
    """AP parameters for IEEE 802.1X over Authentication frames with EAP-PQC"""
    params = hostapd.wpa2_eap_params(ssid=ssid)
    # The PQC AKM has no wpa_key_mgmt name of its own; it is implied by the
    # configured security profiles.
    params["wpa_key_mgmt"] = ""
    # Only BIP-GMAC-256 is accepted once a security profile is selected.
    params["group_mgmt_cipher"] = "BIP-GMAC-256"
    params["rsn_pairwise"] = "GCMP-256"
    params["group_cipher"] = "GCMP-256"
    params["ieee80211w"] = "2"
    params["security_profiles"] = profiles
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"
    return params

# EAP-PSK keeps the Authentication frames small enough to be forwarded over
# the control interface, unlike the certificate exchange of EAP-TLS.
EAP_PSK_PARAMS = {"eap": "PSK",
                  "identity": "psk.user@example.com",
                  "password_hex": "0123456789abcdef0123456789abcdef"}

EAP_TLS_PARAMS = {"eap": "TLS",
                  "identity": "tls user",
                  "ca_cert": "auth_serv/ca.pem",
                  "client_cert": "auth_serv/user.pem",
                  "private_key": "auth_serv/user.key"}

def pqc_connect(dev, ssid, profiles=str(SECURITY_PROFILE_8021X_PQC_2),
                eap_params=EAP_TLS_PARAMS, **kwargs):
    """Connect with EAP-PQC using IEEE 802.1X over Authentication frames"""
    kwargs.setdefault("security_profiles", profiles)
    dev.set("security_profiles", "1")
    dev.connect(ssid, key_mgmt="WPA-EAP", ieee80211w="2", pairwise="GCMP-256",
                group="GCMP-256", scan_freq="2412", pmksa_privacy="1",
                eap_over_auth_frame="1", **eap_params, **kwargs)

def rsne_elem(akm=RSN_AKM_802_1X_PQC, add_pmkid=False,
              pairwise=RSN_CIPHER_GCMP_256, pmkid=16*'ee'):
    """Build an RSNE with GCMP-256 as the group cipher

    The akm and pairwise arguments are one or more suite selectors.
    """
    data = struct.pack("<H", 1) + RSN_CIPHER_GCMP_256
    data += struct.pack("<H", len(pairwise) // 4) + pairwise
    data += struct.pack("<H", len(akm) // 4) + akm
    data += struct.pack("<H", 0x00c0)
    if add_pmkid:
        data += binascii.unhexlify('0100' + pmkid)
    return struct.pack("BB", WLAN_EID_RSN, len(data)) + data

def nonce_elem(nonce=32 * b'\x11'):
    """Build a Nonce element"""
    return struct.pack("BBB", WLAN_EID_EXTENSION, 1 + len(nonce),
                       WLAN_EID_EXT_NONCE) + nonce

def akm_suite_selector_elem(akm=RSN_AKM_802_1X_PQC):
    """Build an AKM Suite Selector element"""
    return struct.pack("BBB", WLAN_EID_EXTENSION, 1 + len(akm),
                       WLAN_EID_EXT_AKM_SUITE_SELECTOR) + akm

def pqc_parameter_elem(sec_prof, content_present, payload=b'', datalen=None):
    """Build a PQC Parameter element carried in an Extended Length element"""
    data = struct.pack("BB", sec_prof, content_present) + payload
    if datalen is None:
        datalen = len(data)
    return struct.pack("<BHH", WLAN_EID_EXT_LEN_ELEM,
                       WLAN_EID_EXT_LEN_PQC_PARAMETER, datalen) + data

def enc_assoc_auth_body(pqc_elem, add_pmkid=False, **kwargs):
    """Build the body of the first IEEE 802.1X Authentication frame

    The AP only processes the PQC Parameter element when the STA indicates
    support for (re)association frame encryption and includes an RSNE and a
    Nonce element.
    """
    return eapol_start_encap() + \
        rsnxe_elem([WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION,
                    WLAN_RSNX_CAPAB_802_1X_IN_AUTH_FRAMES,
                    WLAN_RSNX_CAPAB_PMKSA_CACHING_PRIVACY]) + \
        rsne_elem(add_pmkid=add_pmkid, **kwargs) + nonce_elem() + pqc_elem

def auth_resp_status(hapd, timeout=5):
    """Get the status code of the Authentication frame sent by the AP

    Returns None if the AP did not respond.
    """
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=timeout)
    if ev is None:
        return None
    buf = binascii.unhexlify(ev.split("buf=")[1].split(' ')[0])
    if len(buf) < 30:
        raise Exception("Too short Authentication frame from the AP")
    alg, transaction, status = struct.unpack("<HHH", buf[24:30])
    if alg != WLAN_AUTH_802_1X:
        raise Exception("Unexpected authentication algorithm %d" % alg)
    return status

def test_ieee8021x_auth_pqc_invalid_parameters(dev, apdev):
    """IEEE 802.1X over Authentication frames with an invalid PQC Parameters element"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-invalid"
    # Advertise a security profile without an ECP group (16) and one with an
    # ECP group (18) so that both Content Present variants can be exercised.
    profiles = "%d %d" % (SECURITY_PROFILE_8021X_PQC_0,
                          SECURITY_PROFILE_8021X_PQC_2)
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, profiles=profiles))

    # The ECDH public key is the x coordinate of the point, i.e., the prime
    # length of ECP group 20 (P-384) used by security profile 18.
    p384_x = 48 * b'\xff'

    tests = [("Security profile number above the maximum",
              pqc_parameter_elem(SECURITY_PROFILE_MAX + 1, 1),
              WLAN_STATUS_REJECTED_INVALID_SECURITY_PROFILE),
             ("Security profile not advertised by the AP",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_1, 3),
              WLAN_STATUS_REJECTED_INVALID_SECURITY_PROFILE),
             ("Security profile without a PQC profile",
              pqc_parameter_elem(3, 1),
              WLAN_STATUS_REJECTED_INVALID_SECURITY_PROFILE),
             ("Invalid Content Present value",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 7),
              WLAN_STATUS_UNSPECIFIED_FAILURE),
             ("Missing ECDH public key for a profile with an ECP group",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 1,
                                 32 * b'\x00'),
              WLAN_STATUS_UNSPECIFIED_FAILURE),
             ("Unexpected ECDH public key for a profile without an ECP group",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 3, p384_x),
              WLAN_STATUS_UNSPECIFIED_FAILURE),
             ("Truncated ECDH public key",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 3,
                                 8 * b'\x00'),
              WLAN_STATUS_INVALID_PUBLIC_KEY),
             ("Invalid ECDH public key",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 3,
                                 p384_x + 32 * b'\x00'),
              WLAN_STATUS_INVALID_PUBLIC_KEY),
             ("Invalid ML-KEM encapsulation key",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 1,
                                 32 * b'\x00'),
              WLAN_STATUS_INVALID_ML_KEM_PARAMETER)]

    hapd.set("ext_mgmt_frame_handling", "1")
    for i, (note, elem, expected) in enumerate(tests):
        logger.info(note)
        # Use a separate address for each case so that the AP always starts
        # from a new STA entry.
        addr = "02:03:04:05:06:%02x" % i
        hapd.dump_monitor()
        body = enc_assoc_auth_body(elem, add_pmkid=True)
        frame = build_802_1x_auth_frame(hapd, addr, body=body)
        mgmt_rx_process(hapd, frame)
        status = auth_resp_status(hapd)
        if status != expected:
            raise Exception("Unexpected status code %s (expected %d) for: %s" %
                            (str(status), expected, note))

    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the Authentication frames")

    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid)

def test_ieee8021x_auth_pqc_ext_len_elem_parsing(dev, apdev):
    """IEEE 802.1X over Authentication frames with a malformed Extended Length element"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-ele"
    profiles = "%d %d" % (SECURITY_PROFILE_8021X_PQC_0,
                          SECURITY_PROFILE_8021X_PQC_2)
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, profiles=profiles))

    # A PQC Parameter element without any Content Present information
    valid = pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 0)

    tests = [("Truncated Extended Length element header",
              struct.pack("<BH", WLAN_EID_EXT_LEN_ELEM,
                          WLAN_EID_EXT_LEN_PQC_PARAMETER), False),
             ("Length field beyond the end of the frame",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 0,
                                 datalen=1000), False),
             ("Zero length PQC Parameter element",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 0)[:5], False),
             ("PQC Parameter element without the Content Present field",
              struct.pack("<BHH", WLAN_EID_EXT_LEN_ELEM,
                          WLAN_EID_EXT_LEN_PQC_PARAMETER, 1) + b'\x10',
              False),
             ("Unknown Extended Length Element ID",
              struct.pack("<BHH", WLAN_EID_EXT_LEN_ELEM, 0xffff, 2) +
              b'\x10\x00', False),
             # An unknown Extended Length element is skipped based on its
             # Length field, so the elements that follow it are still parsed.
             ("Unknown Extended Length Element ID before a valid element",
              struct.pack("<BHH", WLAN_EID_EXT_LEN_ELEM, 0xffff, 0) + valid,
              True)]

    hapd.set("ext_mgmt_frame_handling", "1")
    for i, (note, elem, accept) in enumerate(tests):
        logger.info(note)
        addr = "02:03:04:05:07:%02x" % i
        hapd.dump_monitor()
        body = enc_assoc_auth_body(elem)
        frame = build_802_1x_auth_frame(hapd, addr, body=body)
        mgmt_rx_process(hapd, frame)
        status = auth_resp_status(hapd, timeout=1)
        if accept:
            if status != 0:
                raise Exception("AP rejected the frame (status %s) for: %s" %
                                (str(status), note))
        elif status == 0:
            # The AP may either drop the frame or reject it, but it must not
            # accept it.
            raise Exception("AP accepted the frame for: " + note)
        if "PONG" not in hapd.request("PING"):
            raise Exception("hostapd did not survive: " + note)

    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid)

def test_ieee8021x_auth_pqc_akm_not_in_rsne(dev, apdev):
    """PQC AKMs are not required to be advertised in the RSNE of Beacon and Probe Response frames"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-rsne"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    bssid = apdev[0]['bssid']

    dev[0].scan_for_bss(bssid, freq=2412)

    for field in ["ie", "beacon_ie"]:
        rsne = get_bss_elem(dev[0], bssid, WLAN_EID_RSN, field=field)
        if rsne is None:
            if field == "beacon_ie":
                continue
            raise Exception("No RSNE in " + field)
        akms = rsne_akm_suites(rsne)
        logger.info("%s RSNE AKM suites: %s" %
                    (field, [binascii.hexlify(a).decode() for a in akms]))
        # IEEE P802.11bt/D1.0, 12.12.10: the PQC AKM suite selectors are not
        # advertised in the RSNE; the Security Profile element is used instead.
        for akm in [RSN_AKM_802_1X_PQC, RSN_AKM_FT_802_1X_PQC]:
            if akm in akms:
                raise Exception("PQC AKM %s advertised in the %s RSNE" %
                                (binascii.hexlify(akm).decode(), field))

        secp = get_bss_elem(dev[0], bssid, WLAN_EID_EXTENSION,
                            ext_id=WLAN_EID_EXT_SECURITY_PROFILE, field=field)
        if secp is None:
            raise Exception("No Security Profile element in " + field)
        # [reduced RSN capabilities][indication][bitmap]
        bitmap_octets = secp[1] & 0x0f
        if not bitmap_octets or len(secp) < 2 + bitmap_octets:
            raise Exception("Invalid Security Profile element in " + field)
        bitmap = secp[2:2 + bitmap_octets]
        prof = SECURITY_PROFILE_8021X_PQC_2
        if not bitmap[prof // 8] & (1 << (prof % 8)):
            raise Exception("Security Profile %d not advertised in %s" %
                            (prof, field))

    # The AKM is still usable even though it is not advertised in the RSNE.
    pqc_connect(dev[0], ssid)
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != "00-0f-ac-31":
        raise Exception("Incorrect AKMSuiteSelector value: " +
                        sta["AKMSuiteSelector"])

def test_ieee8021x_auth_pqc_rsnxe_capab(dev, apdev):
    """RSNXE capabilities for IEEE 802.1X over Authentication frames"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-rsnxe"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    bssid = apdev[0]['bssid']

    dev[0].scan_for_bss(bssid, freq=2412)

    for field in ["ie", "beacon_ie"]:
        rsnxe = get_bss_elem(dev[0], bssid, WLAN_EID_RSNX, field=field)
        if rsnxe is None:
            if field == "beacon_ie":
                continue
            raise Exception("No RSNXE in " + field)
        logger.info("%s RSNXE: %s" % (field, binascii.hexlify(rsnxe).decode()))
        # IEEE P802.11bt/D1.0, 12.12.10 requires the IEEE 802.1X
        # Authentication Utilizing Authentication Frame Support field to be
        # set when the AP supports IEEE 802.1X over Authentication frames.
        # While these are not required to be in the RSNXE since the Security
        # Profile element is used, the AP configuration in this test cases does
        # include them in both those elements.
        for (bit, name) in [(WLAN_RSNX_CAPAB_802_1X_IN_AUTH_FRAMES,
                             "IEEE 802.1X in Authentication frames"),
                            (WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION,
                             "(Re)Association frame encryption"),
                            (WLAN_RSNX_CAPAB_PMKSA_CACHING_PRIVACY,
                             "PMKSA caching privacy")]:
            if not rsnxe_capab(rsnxe, bit):
                raise Exception("%s not indicated in the %s RSNXE" %
                                (name, field))

    pqc_connect(dev[0], ssid)

def test_ieee8021x_auth_pqc_profile_negotiation(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC profile negotiation"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-negotiation"

    # The AP advertises only security profile 19.
    prof3 = str(SECURITY_PROFILE_8021X_PQC_3)
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, profiles=prof3))
    pqc_connect(dev[0], ssid,
                profiles="%d %d" % (SECURITY_PROFILE_8021X_PQC_1,
                                    SECURITY_PROFILE_8021X_PQC_3))
    val = dev[0].get_status_field("security_profile")
    if val != str(SECURITY_PROFILE_8021X_PQC_3):
        raise Exception("Unexpected security_profile: " + str(val))
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    # IEEE P802.11bt/D1.0, 12.12.10: PQC profile 2 is mandatory, so
    # security profile 18 is the default when neither side configures one.
    hapd2 = hostapd.add_ap(apdev[1], pqc_ap_params(ssid + "-2"))
    pqc_connect(dev[1], ssid + "-2")
    val = dev[1].get_status_field("security_profile")
    if val != str(SECURITY_PROFILE_8021X_PQC_2):
        raise Exception("Unexpected default security_profile: " + str(val))
    hapd2.wait_sta()
    hwsim_utils.test_connectivity(dev[1], hapd2)

def test_ieee8021x_auth_pqc_profile_preference(dev, apdev):
    """IEEE 802.1X over Authentication frames with an unsupported PQC profile"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-preference"

    # The AP advertises security profiles 16 and 19, but only 19 is supported
    # locally, so security profile 19 has to be selected.
    profiles = "%d %d" % (SECURITY_PROFILE_8021X_PQC_0,
                          SECURITY_PROFILE_8021X_PQC_3)
    hostapd.add_ap(apdev[0], pqc_ap_params(ssid, profiles=profiles))
    pqc_connect(dev[0], ssid, profiles=str(SECURITY_PROFILE_8021X_PQC_3))
    val = dev[0].get_status_field("security_profile")
    if val != str(SECURITY_PROFILE_8021X_PQC_3):
        raise Exception("Unexpected security_profile: " + str(val))

def _verify_pqc_roam(dev, hapd, bssid, profile, note):
    if dev.get_status_field("bssid") != bssid:
        raise Exception("Not connected to %s (%s)" % (bssid, note))

    val = dev.get_status_field("security_profile")
    if val != str(profile):
        raise Exception("Unexpected security_profile %s (%s)" % (str(val),
                                                                 note))

    hapd.wait_sta(addr=dev.own_addr(), timeout=10)
    sta = hapd.get_sta(dev.own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-31':
        raise Exception("Incorrect AKMSuiteSelector %s (%s)" %
                        (sta["AKMSuiteSelector"], note))

    hwsim_utils.test_connectivity(dev, hapd)

def test_ieee8021x_auth_pqc_roam_back(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and roaming back to the first AP"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-roam"
    profile = SECURITY_PROFILE_8021X_PQC_0
    params = pqc_ap_params(ssid, profiles=str(profile))

    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    pqc_connect(dev[0], ssid, profiles=str(profile))
    _verify_pqc_roam(dev[0], hapd, bssid, profile, "initial association")

    pmksa = dev[0].get_pmksa(bssid)
    if pmksa is None:
        raise Exception("No PMKSA cache entry created for AP1")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = apdev[1]['bssid']

    logger.info("Roam to AP2")
    dev[0].scan_for_bss(bssid2, freq="2412")
    hapd.dump_monitor()
    hapd2.dump_monitor()
    dev[0].roam(bssid2)
    _verify_pqc_roam(dev[0], hapd2, bssid2, profile, "roam to AP2")

    if dev[0].get_pmksa(bssid2) is None:
        raise Exception("No PMKSA cache entry created for AP2")

    logger.info("Roam back to AP1")
    dev[0].scan_for_bss(bssid, freq="2412", force_scan=True)
    hapd.dump_monitor()
    hapd2.dump_monitor()
    dev[0].dump_monitor()

    # The reassociation with AP1 has to be accepted using the PMKSA that was
    # created during the first association, i.e., without running EAP again.
    if "OK" not in dev[0].request("ROAM " + bssid):
        raise Exception("ROAM back to AP1 failed")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                            "CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("Roaming back to AP1 timed out")
    if "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("Unexpected EAP exchange when roaming back to AP1")
    if "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("Disconnected instead of reassociating with AP1")

    _verify_pqc_roam(dev[0], hapd, bssid, profile, "roam back to AP1")

    # PMKSA caching privacy replaces the PMKID on each association, so only the
    # presence of the entry can be checked here.
    if dev[0].get_pmksa(bssid) is None:
        raise Exception("No PMKSA cache entry for AP1 after roaming back")

    ev = dev[0].wait_event(["CTRL-EVENT-DISCONNECTED",
                            "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=5)
    if ev is not None:
        raise Exception("Unexpected event after roaming back: " + ev)

def test_ieee8021x_auth_pqc_pmksa_caching_pmk(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and PMK after PMKSA caching"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-pmksa-pmk"
    profile = SECURITY_PROFILE_8021X_PQC_0
    params = pqc_ap_params(ssid, profiles=str(profile))
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    pqc_connect(dev[0], ssid, profiles=str(profile))
    _verify_pqc_roam(dev[0], hapd, bssid, profile, "initial association")
    id = dev[0].get_status_field("id")
    pmkid1, pmk1 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()
    dev[0].dump_monitor()
    hapd.dump_monitor()
    dev[0].request("RECONNECT")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                            "CTRL-EVENT-CONNECTED"], timeout=15)
    if ev is None:
        raise Exception("Reconnect timed out")
    if "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("Unexpected EAP exchange instead of PMKSA caching")
    _verify_pqc_roam(dev[0], hapd, bssid, profile, "PMKSA caching")

    # The AP has to configure the PMK from the cached PMKSA to the WPA
    # authenticator state machine since that PMK is needed for operations
    # after the association, e.g., PTK rekeying.
    pmkid2, pmk2 = ieee8021x_auth_get_pmksa(dev[0], hapd, id)
    if pmk2 != pmk1:
        raise Exception("PMKSA caching was not used")

def test_ieee8021x_auth_pqc_roam_back_no_pmksa(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and roaming back without a PMKSA on the AP"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-roam-nopmksa"
    profile = SECURITY_PROFILE_8021X_PQC_0
    params = pqc_ap_params(ssid, profiles=str(profile))

    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    pqc_connect(dev[0], ssid, profiles=str(profile))
    _verify_pqc_roam(dev[0], hapd, bssid, profile, "initial association")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = apdev[1]['bssid']

    logger.info("Roam to AP2")
    dev[0].scan_for_bss(bssid2, freq="2412")
    hapd.dump_monitor()
    hapd2.dump_monitor()
    dev[0].roam(bssid2)
    _verify_pqc_roam(dev[0], hapd2, bssid2, profile, "roam to AP2")

    # AP1 no longer has the PMKSA, so the reassociation has to fall back to a
    # new IEEE 802.1X exchange over Authentication frames instead of failing to
    # obtain a PMK.
    if "OK" not in hapd.request("PMKSA_FLUSH"):
        raise Exception("PMKSA_FLUSH on AP1 failed")

    logger.info("Roam back to AP1")
    dev[0].scan_for_bss(bssid, freq="2412", force_scan=True)
    hapd.dump_monitor()
    hapd2.dump_monitor()
    dev[0].roam(bssid)
    _verify_pqc_roam(dev[0], hapd, bssid, profile, "roam back to AP1")

    ev = dev[0].wait_event(["CTRL-EVENT-DISCONNECTED",
                            "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=5)
    if ev is not None:
        raise Exception("Unexpected event after roaming back: " + ev)

def _run_pqc_transcript(dev, hapd, ssid, tamper):
    """Forward Authentication frames to the AP, optionally modifying one

    The transcript covers the Authentication frame bodies exchanged during
    IEEE 802.1X authentication (IEEE P802.11bt/D1.0, 12.17.5), so appending
    an element that both sides otherwise ignore makes the AP and the STA
    derive the PTK from different transcripts.
    """

    # A Vendor Specific element with an unassigned OUI that is ignored by the
    # receiver but is still part of the Authentication frame body.
    extra = struct.pack("BBBBB", WLAN_EID_VENDOR_SPECIFIC, 3, 0x00, 0x11, 0x22)
    tampered = False
    restarted = False

    hapd.set("ext_mgmt_frame_handling", "1")
    pqc_connect(dev, ssid, eap_params=EAP_PSK_PARAMS, wait_connect=False)

    ev = None
    for i in range(50):
        req = hapd.mgmt_rx(timeout=5)
        if req is None:
            break
        frame = req['frame']
        if req['subtype'] == 11 and len(frame) >= 30 and \
           struct.unpack("<H", frame[24:26])[0] == WLAN_AUTH_802_1X:
            trans = struct.unpack("<H", frame[26:28])[0]
            if tamper and not tampered and trans > 1:
                logger.info("Appending an element to Authentication frame %d" %
                            trans)
                frame += extra
                tampered = True
            elif tampered and trans == 1:
                # The STA gave up and started a new exchange that is not
                # modified, so the modified one has already been rejected.
                restarted = True
                break
        mgmt_rx_process(hapd, binascii.hexlify(frame).decode())
        ev = dev.wait_event(["CTRL-EVENT-CONNECTED", "CTRL-EVENT-DISCONNECTED",
                             "CTRL-EVENT-AUTH-REJECT",
                             "CTRL-EVENT-ASSOC-REJECT"], timeout=0.1)
        if ev:
            break

    if tamper and not tampered:
        raise Exception("No Authentication frame was modified")

    if ev is None and not restarted:
        ev = dev.wait_event(["CTRL-EVENT-CONNECTED", "CTRL-EVENT-DISCONNECTED",
                             "CTRL-EVENT-AUTH-REJECT",
                             "CTRL-EVENT-ASSOC-REJECT"], timeout=10)

    hapd.set("ext_mgmt_frame_handling", "0")
    return ev is not None and "CTRL-EVENT-CONNECTED" in ev

def test_ieee8021x_auth_pqc_transcript_mismatch(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and a modified transcript"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-transcript"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))

    dev[0].note("Unmodified connection")
    # Verify that forwarding the frames unmodified results in a successful
    # connection so that the negative case below cannot pass for the wrong
    # reason.
    if not _run_pqc_transcript(dev[0], hapd, ssid, False):
        raise Exception("Connection failed without modifying the transcript")

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()
    hapd.dump_monitor()

    dev[0].note("Modified connection")
    if _run_pqc_transcript(dev[0], hapd, ssid, True):
        raise Exception("Connection succeeded with a modified transcript")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the modified transcript")

def build_802_1x_auth_resp(hapd, addr, auth_transaction=2, status=0, body=b''):
    """Build an IEEE 802.1X Authentication frame sent by the AP to the STA"""
    bssid = hapd.own_addr().replace(':', '')
    hdr = "b0003a01" + addr.replace(':', '') + bssid + bssid + "1000"
    fixed = struct.pack("<HHH", WLAN_AUTH_802_1X, auth_transaction, status)
    return binascii.unhexlify(hdr) + fixed + body

def auth_resp_body(rsne, pqc_elem=b'', nonce=None):
    """Build the body of an Authentication frame sent by the AP"""
    if nonce is None:
        nonce = nonce_elem()
    return struct.pack("<H", 0) + rsne + nonce + pqc_elem

def sta_auth_frame(hapd, timeout=5):
    """Wait for an IEEE 802.1X Authentication frame sent by the STA"""
    for i in range(10):
        req = hapd.mgmt_rx(timeout=timeout)
        if req is None:
            return None
        if req['subtype'] == 11 and len(req['frame']) >= 30 and \
           struct.unpack("<H", req['frame'][24:26])[0] == WLAN_AUTH_802_1X:
            return req
    return None

def auth_frame_rsne(req):
    """Get the RSNE from an Authentication frame sent by the STA"""
    body = req['frame'][30:]
    if len(body) < 2:
        raise Exception("Too short Authentication frame from the STA")
    encap_len, = struct.unpack("<H", body[0:2])
    for (eid, ext, data) in parse_elems(body[2 + encap_len:]):
        if eid == WLAN_EID_RSN:
            return struct.pack("BB", WLAN_EID_RSN, len(data)) + data
    raise Exception("No RSNE in the Authentication frame from the STA")

def _run_pqc_sta_auth_resp(dev, hapd, sock, ssid, build_body, expected, note):
    """Inject a crafted AP Authentication frame and check the STA reaction

    The AP is kept in external management frame handling mode so that it does
    not respond by itself and the STA only processes the injected frame. The
    body is built from the RSNE that the STA used so that it is only rejected
    for the reason under test.
    """
    dev.dump_monitor()
    hapd.dump_monitor()
    pqc_connect(dev, ssid, wait_connect=False)

    req = sta_auth_frame(hapd)
    if req is None:
        raise Exception("No Authentication frame from the STA for: " + note)

    body = build_body(auth_frame_rsne(req))
    frame = build_802_1x_auth_resp(hapd, req['sa'], body=body)
    sock.send(radiotap_build() + frame)

    ev = dev.wait_event([expected, "CTRL-EVENT-CONNECTED"], timeout=5)
    if ev is None:
        raise Exception("STA did not report the expected failure for: " + note)
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("STA accepted the frame for: " + note)

    dev.request("DISCONNECT")
    dev.request("REMOVE_NETWORK all")
    dev.dump_monitor()

def _pqc_sta_prepare(dev, apdev, ssid):
    """Start a PQC AP and a monitor interface for injecting AP frames"""
    # Reset apdev[1] into a known state before using it as monitor interface.
    hapd2 = hostapd.add_ap(apdev[1], {"ssid": "monitor"})
    hapd2.disable()

    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    dev.scan_for_bss(hapd.own_addr(), freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    return hapd, start_monitor(apdev[1]["ifname"])

def test_ieee8021x_auth_pqc_sta_invalid_parameters(dev, apdev):
    """IEEE 802.1X over Authentication frames with an invalid PQC Parameter element from the AP"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-sta-params"
    hapd, sock = _pqc_sta_prepare(dev[0], apdev, ssid)

    # The STA uses the mandatory PQC profile 2, i.e., security profile 18,
    # which uses ECP group 20 (P-384) with a 48 octet public key and ML-KEM-768.
    prof = SECURITY_PROFILE_8021X_PQC_2
    p384_x = 48 * b'\xff'

    tests = [("Missing PQC Parameter element", b'',
              "IEEE 802.1X: Missing or too short PQC Parameter element"),
             # A truncated element makes the whole frame malformed, while an
             # element that is well formed but too short is ignored.
             ("Truncated Extended Length Element",
              pqc_parameter_elem(prof, 2)[:6],
              "IEEE 802.1X: Failed to parse Authentication frame elements"),
             ("PQC Parameter element without the Content Present field",
              pqc_parameter_elem(prof, 2, datalen=1)[:6],
              "IEEE 802.1X: Missing or too short PQC Parameter element"),
             ("Security profile not the one selected by the STA",
              pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_0, 2),
              "IEEE 802.1X: PQC security profile mismatch"),
             ("Content Present value used only by the STA",
              pqc_parameter_elem(prof, 1),
              "IEEE 802.1X: Unexpected PQC content present value"),
             ("Truncated ECDH public key",
              pqc_parameter_elem(prof, 4, 8 * b'\x00'),
              "IEEE 802.1X: PQC DH pubkey too short"),
             ("Invalid ECDH public key",
              pqc_parameter_elem(prof, 4, p384_x + 32 * b'\x00'),
              "IEEE 802.1X: Failed to compute PQC DH shared secret"),
             ("Missing ML-KEM ciphertext",
              pqc_parameter_elem(prof, 2),
              "IEEE 802.1X: ECDH was initialized but the AP did not use it"),
             ("Invalid ML-KEM ciphertext",
              pqc_parameter_elem(prof, 2, 100 * b'\x00'),
              "IEEE 802.1X: ECDH was initialized but the AP did not use it")]

    try:
        for note, elem, expected in tests:
            logger.info(note)
            _run_pqc_sta_auth_resp(dev[0], hapd, sock, ssid,
                                   lambda rsne, e=elem: auth_resp_body(rsne, e),
                                   expected, note)
    finally:
        stop_monitor(apdev[1]["ifname"])

    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid)

def test_ieee8021x_auth_pqc_sta_invalid_elements(dev, apdev):
    """IEEE 802.1X over Authentication frames with invalid elements from the AP"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-sta-elems"
    hapd, sock = _pqc_sta_prepare(dev[0], apdev, ssid)

    # A PQC Parameter element that is not the reason for rejecting the frame.
    pqc = pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 2, 100 * b'\x00')

    tests = [("Encapsulated data longer than the frame",
              lambda rsne: struct.pack("<H", 1000),
              "IEEE 802.1X: Encapsulated data exceeds frame length"),
             ("Missing RSNE",
              lambda rsne: struct.pack("<H", 0) + nonce_elem() + pqc,
              "IEEE 802.1X: Missing required elements"),
             ("Missing Nonce element",
              lambda rsne: struct.pack("<H", 0) + rsne + pqc,
              "IEEE 802.1X: Missing required elements"),
             ("Too short Nonce element",
              lambda rsne: auth_resp_body(rsne, pqc, nonce_elem(16 * b'\x11')),
              "IEEE 802.1X: Missing required elements")]

    try:
        for note, build_body, expected in tests:
            logger.info(note)
            dev[0].note(note)
            _run_pqc_sta_auth_resp(dev[0], hapd, sock, ssid, build_body,
                                   expected, note)
    finally:
        stop_monitor(apdev[1]["ifname"])

    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid)

def ap_mgmt_tx(hapd, timeout=5):
    """Get the next management frame sent by the AP and report it as ACKed

    TX status events are not processed automatically by hostapd when
    ext_mgmt_frame_handling is enabled.
    """
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=timeout)
    if ev is None:
        return None
    ev = ev.replace("ok=0", "ok=1")
    if "OK" not in hapd.request("MGMT_TX_STATUS_PROCESS " +
                                " ".join(ev.split(' ')[1:4])):
        raise Exception("MGMT_TX_STATUS_PROCESS failed")
    return binascii.unhexlify(ev.split("buf=")[1].split(' ')[0])

def pqc_run_eap(dev, hapd, ssid, profiles=str(SECURITY_PROFILE_8021X_PQC_2)):
    """Run EAP using Authentication frames until EAP-Success with a PQC AKM

    Returns the first Authentication frame from the STA and the one that
    follows EAP-Success. The latter one has the PQC Parameter element that is
    needed for deriving the PTK and it is not delivered to the AP.
    """
    # Probe Request frames are not replied to with ext_mgmt_frame_handling=1
    dev.scan_for_bss(hapd.own_addr(), freq=2412)
    hapd.dump_monitor()
    hapd.set("ext_mgmt_frame_handling", "1")
    pqc_connect(dev, ssid, profiles=profiles, eap_params=EAP_PSK_PARAMS,
                wait_connect=False)
    first = sta_auth_frame(hapd)
    if first is None:
        raise Exception("No Authentication frame from the STA")
    req = first
    for i in range(20):
        mgmt_rx_process(hapd, binascii.hexlify(req['frame']).decode())
        resp = ap_mgmt_tx(hapd)
        if resp is None:
            raise Exception("No Authentication frame from the AP")
        alg, trans, status = struct.unpack("<HHH", resp[24:30])
        if alg != WLAN_AUTH_802_1X:
            raise Exception("Unexpected authentication algorithm %d" % alg)
        req = sta_auth_frame(hapd)
        if req is None:
            raise Exception("No Authentication frame from the STA")
        if status == WLAN_STATUS_802_1_X_AUTH_SUCCESS:
            return first, req
        if status != 0:
            raise Exception("Unexpected status code %d from the AP" % status)
    raise Exception("EAP authentication was not completed")

def pqc_assoc_req(hapd, ssid, first, mic_hash=hashlib.sha384):
    """Build an Association Request frame with a MIC that uses an empty KCK

    The RSNE, RSNXE, and Security Profile element are the ones that the STA
    used in its first Authentication frame.
    """
    bssid = hapd.own_addr().replace(':', '')
    addr = first['sa'].replace(':', '')
    body = first['frame'][30:]
    encap_len, = struct.unpack("<H", body[0:2])
    rsne = rsnxe = secp = None
    for (eid, ext, data) in parse_elems(body[2 + encap_len:]):
        if eid == WLAN_EID_RSN:
            rsne = struct.pack("BB", eid, len(data)) + data
        elif eid == WLAN_EID_RSNX:
            rsnxe = struct.pack("BB", eid, len(data)) + data
        elif eid == WLAN_EID_EXTENSION and \
             ext == WLAN_EID_EXT_SECURITY_PROFILE:
            secp = struct.pack("BBB", eid, 1 + len(data), ext) + data
    if rsne is None or rsnxe is None or secp is None:
        raise Exception("Missing element in the first Authentication frame")

    mic = hmac.new(b'', binascii.unhexlify(bssid + addr) + rsne + rsnxe,
                   mic_hash).digest()
    mic = mic[0:len(mic) // 2]

    frame = binascii.unhexlify("00003a01" + bssid + addr + bssid + "2000")
    frame += struct.pack("<HH", 0x0431, 5)
    frame += struct.pack("BB", 0, len(ssid)) + ssid.encode()
    frame += binascii.unhexlify("010802040b160c121824")
    frame += rsne + rsnxe + secp
    return frame + struct.pack("BB", WLAN_EID_MIC, len(mic)) + mic

def test_ieee8021x_auth_pqc_assoc_without_ptk(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and association before PTK derivation"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-no-ptk"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    addr = dev[0].own_addr()

    # EAP authentication has been completed, but the AP has not yet received
    # the PQC Parameter element from the STA and as such, there is no PTK. An
    # association must not be accepted at this point, since anyone could
    # generate such a frame with the source address of the STA.
    first, last = pqc_run_eap(dev[0], hapd, ssid)
    hapd.dump_monitor()
    mgmt_rx_process(hapd,
                    binascii.hexlify(pqc_assoc_req(hapd, ssid, first)).decode())
    for i in range(5):
        resp = ap_mgmt_tx(hapd, timeout=1)
        if resp is None:
            break
        if resp[0] == 0x10 and struct.unpack("<H", resp[26:28])[0] == 0:
            raise Exception("Association accepted without a PTK")

    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the Association Request frame")
    sta = hapd.get_sta(addr)
    if "flags" in sta and ("[AUTH]" in sta["flags"] or
                           "[ASSOC]" in sta["flags"]):
        raise Exception("STA associated without a PTK: " + sta["flags"])

    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()
    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

def pqc_enc_key(sec_prof):
    """Build a valid PQC Parameter element with public keys from the STA

    The ECDH public key is the x coordinate of the base point of the curve. An
    ML-KEM encapsulation key with all the coefficients being zero is a valid
    one (FIPS 203, 7.2).
    """
    if sec_prof == SECURITY_PROFILE_8021X_PQC_0:
        return pqc_parameter_elem(sec_prof, 1, 1568 * b'\x00')
    if sec_prof == SECURITY_PROFILE_8021X_PQC_1:
        x = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
        return pqc_parameter_elem(sec_prof, 3,
                                  binascii.unhexlify(x) + 800 * b'\x00')
    if sec_prof == SECURITY_PROFILE_8021X_PQC_2:
        x = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
        return pqc_parameter_elem(sec_prof, 3,
                                  binascii.unhexlify(x) + 1184 * b'\x00')
    raise Exception("Security profile not supported")

def run_pqc_change_security_profile(dev, apdev, orig, number, elem):
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-change"
    profiles = "%d %d" % (number, orig)
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, profiles=profiles))
    addr = dev[0].own_addr()

    first, last = pqc_run_eap(dev[0], hapd, ssid, profiles=str(orig))
    trans, = struct.unpack("<H", last['frame'][26:28])
    hapd.dump_monitor()
    body = struct.pack("<H", 0) + elem
    mgmt_rx_process(hapd, build_802_1x_auth_frame(hapd, addr,
                                                  auth_transaction=trans,
                                                  body=body))
    status = auth_resp_status(hapd)
    if status is None:
        raise Exception("No response to a changed security profile")

    hapd.dump_monitor()
    mgmt_rx_process(hapd,
                    binascii.hexlify(pqc_assoc_req(hapd, ssid, first)).decode())
    time.sleep(0.1)
    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive a changed security profile")
    if status == 0:
        raise Exception("Changed security profile accepted")

    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()
    hapd.set("ext_mgmt_frame_handling", "0")
    pqc_connect(dev[0], ssid, profiles=str(orig))

def test_ieee8021x_auth_pqc_change_security_profile(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and changed security profile"""
    # Both of these security profiles use SHA-512 and ML-KEM-1024, but the
    # latter one does not use ECDH.
    run_pqc_change_security_profile(dev, apdev, SECURITY_PROFILE_8021X_PQC_3,
                                    SECURITY_PROFILE_8021X_PQC_0,
                                    pqc_enc_key(SECURITY_PROFILE_8021X_PQC_0))

def test_ieee8021x_auth_pqc_change_security_profile_non_pqc(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and change to non-PQC security profile"""
    run_pqc_change_security_profile(dev, apdev, SECURITY_PROFILE_8021X_PQC_2,
                                    3, pqc_parameter_elem(3, 1))

def run_pqc_first_auth_frame(hapd, tests):
    """Verify the status code in the response to the first Authentication frame

    Each test is a tuple of description, PQC Parameter element, arguments for
    rsne_elem(), and the expected status code.
    """
    hapd.set("ext_mgmt_frame_handling", "1")
    for i, (note, elem, kwargs, expected) in enumerate(tests):
        logger.info(note)
        hapd.dump_monitor()
        body = enc_assoc_auth_body(elem, **kwargs)
        mgmt_rx_process(hapd,
                        build_802_1x_auth_frame(hapd, "02:03:04:05:08:%02x" % i,
                                                body=body))
        status = auth_resp_status(hapd)
        if status != expected:
            raise Exception("Unexpected status code %s (expected %d) for: %s" %
                            (str(status), expected, note))
    hapd.set("ext_mgmt_frame_handling", "0")

def test_ieee8021x_auth_pqc_rsne_mismatch(dev, apdev):
    """IEEE 802.1X over Authentication frames with RSNE not matching the PQC security profile"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-rsne-mismatch"
    # Security profile 22 enables the FT AKM
    params = pqc_ap_params(ssid,
                           profiles="%d 22" % SECURITY_PROFILE_8021X_PQC_2)
    params["rsn_pairwise"] = "CCMP GCMP-256"
    hapd = hostapd.add_ap(apdev[0], params)

    elem = pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 0)
    tests = [("Matching AKM and pairwise cipher", elem, {}, 0),
             ("Pairwise cipher from outside the security profile", elem,
              {"pairwise": RSN_CIPHER_CCMP},
              WLAN_STATUS_REJECTED_INVALID_SECURITY_PROFILE),
             ("AKM from another security profile", elem,
              {"akm": RSN_AKM_FT_802_1X_PQC},
              WLAN_STATUS_REJECTED_INVALID_SECURITY_PROFILE)]
    run_pqc_first_auth_frame(hapd, tests)

def test_ieee8021x_auth_pqc_multiple_suites(dev, apdev):
    """IEEE 802.1X over Authentication frames with multiple suites in RSNE"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-multi-suites"
    params = pqc_ap_params(ssid)
    params["rsn_pairwise"] = "CCMP GCMP-256"
    hapd = hostapd.add_ap(apdev[0], params)

    elem = pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 0)
    tests = [("Single AKM and pairwise cipher", elem, {}, 0),
             ("Two pairwise ciphers", elem,
              {"pairwise": RSN_CIPHER_CCMP + RSN_CIPHER_GCMP_256},
              WLAN_STATUS_INVALID_PAIRWISE_CIPHER),
             ("Two AKMs", elem,
              {"akm": RSN_AKM_802_1X_SHA256 + RSN_AKM_802_1X_PQC},
              WLAN_STATUS_INVALID_AKMP)]
    run_pqc_first_auth_frame(hapd, tests)

def test_ieee8021x_auth_pqc_unexpected_transaction(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and unexpected transaction number"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-trans"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))

    first, last = pqc_run_eap(dev[0], hapd, ssid)
    trans, = struct.unpack("<H", last['frame'][26:28])
    for num in [trans - 1, trans + 1, trans + 2]:
        # The frame that reuses the number of the last frame from the AP would
        # not be included in the transcript.
        frame = last['frame'][0:26] + struct.pack("<H", num) + \
            last['frame'][28:]
        hapd.dump_monitor()
        mgmt_rx_process(hapd, binascii.hexlify(frame).decode())
        status = auth_resp_status(hapd, timeout=0.2)
        if status is not None:
            raise Exception("Response (status %d) to a frame with unexpected transaction number %d (expected %d)" %
                            (status, num, trans))

    # The dropped frames must not prevent the exchange from being completed
    mgmt_rx_process(hapd, binascii.hexlify(last['frame']).decode())
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].wait_connected()
    hapd.wait_sta()

def auth_with_pmkid(hapd, addr, sec_prof, pmkid):
    """Check whether the AP accepts PMKSA caching with a PQC AKM

    Returns the status code and the length of the Encapsulation field from the
    response. There is an EAPOL PDU in the response only if PMKSA caching is
    not used.
    """
    hapd.dump_monitor()
    body = enc_assoc_auth_body(pqc_enc_key(sec_prof), add_pmkid=True,
                               pmkid=pmkid)
    mgmt_rx_process(hapd, build_802_1x_auth_frame(hapd, addr, body=body))
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("No response to the first Authentication frame")
    buf = binascii.unhexlify(ev.split("buf=")[1].split(' ')[0])
    return struct.unpack("<HH", buf[28:32])

def test_ieee8021x_auth_pqc_pmksa_mismatch(dev, apdev):
    """IEEE 802.1X over Authentication frames with PQC and PMKSA that does not match"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-pmksa-mismatch"
    profiles = "%d %d" % (SECURITY_PROFILE_8021X_PQC_1,
                          SECURITY_PROFILE_8021X_PQC_2)
    params = pqc_ap_params(ssid, profiles=profiles)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA384"
    hapd = hostapd.add_ap(apdev[0], params)
    addr = dev[0].own_addr()

    tests = []

    # PMKSA from an AKM that does not use PQC. The length of the PMK is the
    # one that is used with security profile 18.
    dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA384", ieee80211w="2",
                   pairwise="GCMP-256", group="GCMP-256", scan_freq="2412",
                   **EAP_TLS_PARAMS)
    hapd.wait_sta()
    pmksa = hapd.get_pmksa(addr)
    if pmksa is None:
        raise Exception("No PMKSA for AKM without PQC")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()
    hapd.set("ext_mgmt_frame_handling", "1")
    status, encap_len = auth_with_pmkid(hapd, addr,
                                        SECURITY_PROFILE_8021X_PQC_2,
                                        pmksa['pmkid'])
    if status != 0:
        raise Exception("Authentication rejected (status %d) with PMKSA from another AKM" % status)
    if encap_len == 0:
        raise Exception("PMKSA from another AKM accepted")
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()
    hapd.request("PMKSA_FLUSH")

    # PMKSA from a PQC security profile with a different PMK length
    pqc_connect(dev[0], ssid, profiles=str(SECURITY_PROFILE_8021X_PQC_1))
    hapd.wait_sta()
    pmksa = hapd.get_pmksa(addr)
    if pmksa is None:
        raise Exception("No PMKSA for PQC AKM")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()
    hapd.set("ext_mgmt_frame_handling", "1")
    status, encap_len = auth_with_pmkid(hapd, addr,
                                        SECURITY_PROFILE_8021X_PQC_2,
                                        pmksa['pmkid'])
    if status != 0 or encap_len == 0:
        raise Exception("No fallback to EAP with PMKSA from another PQC security profile (status %d)" % status)
    status, encap_len = auth_with_pmkid(hapd, addr,
                                        SECURITY_PROFILE_8021X_PQC_1,
                                        pmksa['pmkid'])
    if status != 0 or encap_len != 0:
        raise Exception("Matching PMKSA not accepted (status %d)" % status)
    hapd.set("ext_mgmt_frame_handling", "0")

def test_ieee8021x_auth_pqc_sta_no_assoc_enc(dev, apdev):
    """PQC security profile with an AP that does not support association frame encryption"""
    check_pqc_capab(dev[0])

    ssid = "test-8021x-pqc-no-enc"
    params = pqc_ap_params(ssid)
    params["assoc_frame_encryption"] = "0"
    params["pmksa_caching_privacy"] = "0"
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    pqc_connect(dev[0], ssid, wait_connect=False)
    ev = dev[0].wait_event(["PQC AKM cannot be used",
                            "CTRL-EVENT-CONNECTED"], timeout=2)
    req = sta_auth_frame(hapd, timeout=0.5)
    if req is not None:
        raise Exception("STA tried to authenticate without the PQC parameters")
    if ev is None or "PQC AKM cannot be used" not in ev:
        raise Exception("STA did not reject the AP")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

    # Verify that the STA can still connect to another AP
    ssid2 = "test-8021x-pqc-enc"
    hapd2 = hostapd.add_ap(apdev[1], pqc_ap_params(ssid2))
    pqc_connect(dev[0], ssid2)
    hapd2.wait_sta()

def pqc_wait_ptk_rekey(dev, hapd):
    """Wait for a PTK rekey and verify the connection is still usable"""
    ev = dev.wait_event(["WPA: Key negotiation completed",
                         "CTRL-EVENT-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("PTK rekey timed out")

    if "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("Disconnected during PTK rekey")

    hapd.wait_ptkinitdone(dev.own_addr())
    hwsim_utils.test_connectivity(dev, hapd)

def run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, profile):
    check_pqc_capab(dev[0])
    ssid = "test-pqc-rekey"
    params = pqc_ap_params(ssid, str(profile))
    params["wpa_ptk_rekey"] = "2"
    hapd = hostapd.add_ap(apdev[0], params)
    pqc_connect(dev[0], ssid, str(profile), eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)
    for i in range(2):
        pqc_wait_ptk_rekey(dev[0], hapd)

def log_hexdump(line):
    return binascii.unhexlify(line.strip().split('): ', 1)[1].replace(' ', ''))

def test_ieee8021x_auth_pqc_ptk_rekey_transcript(dev, apdev, params):
    """PTK rekeying with the PQC AKM: transcript covers the full EAPOL-Key PDUs"""
    run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, SECURITY_PROFILE_8021X_PQC_2)
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].relog()

    # IEEE P802.11bt/D1.1, 12.17.4: the EAPOL-Key PDU starts at Protocol
    # Version; Key MIC of msg 2/4 set to 0. Profile 18 uses SHA-384.
    mic_offset = 4 + 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8
    mic_len = 24
    msg1 = None
    checked = 0
    with open(os.path.join(params['logdir'], 'log0'), 'r') as f:
        for l in f.readlines():
            if "WPA: RX EAPOL-Key - hexdump" in l:
                msg1 = log_hexdump(l)
                key_info = struct.unpack('>H', msg1[5:7])[0]

                if key_info & 0x0100:
                    msg1 = None
            elif "RSN: PQC: T - hexdump" in l and msg1:
                t = log_hexdump(l)
            elif "WPA: TX EAPOL-Key - hexdump" in l and msg1:
                msg2 = bytearray(log_hexdump(l))
                msg2[mic_offset:mic_offset + mic_len] = mic_len * b'\x00'
                data = struct.pack('<I', len(msg1)) + msg1 + \
                    struct.pack('<I', len(msg2)) + bytes(msg2)

                if hashlib.sha384(data).digest() != t:
                    raise Exception("Transcript does not cover the full EAPOL-Key PDUs")

                checked += 1
                msg1 = None
    if checked < 2:
        raise Exception("Only %d rekey transcripts found" % checked)

def test_ieee8021x_auth_pqc_ptk_rekey_profile_16(dev, apdev):
    """PTK rekeying with the PQC AKM and security profile 16"""
    run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, 16)

def test_ieee8021x_auth_pqc_ptk_rekey_profile_17(dev, apdev):
    """PTK rekeying with the PQC AKM and security profile 17"""
    run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, 17)

def test_ieee8021x_auth_pqc_ptk_rekey_profile_18(dev, apdev):
    """PTK rekeying with the PQC AKM and security profile 18"""
    run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, 18)

def test_ieee8021x_auth_pqc_ptk_rekey_profile_19(dev, apdev):
    """PTK rekeying with the PQC AKM and security profile 19"""
    run_ieee8021x_auth_pqc_ptk_rekey(dev, apdev, 19)

def test_ieee8021x_auth_pqc_ptk_rekey_extra_pqc_param(dev, apdev):
    """PTK rekeying with the PQC AKM and two PQC Parameters in msg 1/4"""
    check_pqc_capab(dev[0])
    ssid = "test-pqc-rekey"
    params = pqc_ap_params(ssid)
    params["wpa_ptk_rekey"] = "2"
    params["eapol_m1_elements"] = binascii.hexlify(
        pqc_parameter_elem(SECURITY_PROFILE_8021X_PQC_2, 0)).decode()

    hapd = hostapd.add_ap(apdev[0], params)
    pqc_connect(dev[0], ssid, eap_params=EAP_PSK_PARAMS)

    hapd.wait_sta()
    ev = dev[0].wait_event(["WPA: Key negotiation completed",
                            "CTRL-EVENT-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("No disconnection on invalid msg 1/4")

    if "CTRL-EVENT-DISCONNECTED" not in ev:
        raise Exception("PTK rekey accepted two PQC Parameters")

    if "reason=1 locally_generated=1" not in ev:
        raise Exception("Unexpected disconnection reason: " + ev)

def pqc_relay_eapol(src, dst, peer):
    """Forward the next EAPOL frame from src to dst and return it"""
    ev = src.wait_event(["EAPOL-TX"], timeout=5)
    if ev is None:
        raise Exception("EAPOL frame not sent")

    frame = ev.split(' ')[2]
    if "OK" not in dst.request("EAPOL_RX " + peer + " " + frame):
        raise Exception("EAPOL_RX failed")

    return binascii.unhexlify(frame)

def test_ieee8021x_auth_pqc_ptk_rekey_msg1_retry(dev, apdev):
    """PTK rekeying with the PQC AKM: reply to an earlier msg 1/4"""
    check_pqc_capab(dev[0])
    ssid = "test-pqc-rekey"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    pqc_connect(dev[0], ssid, eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    bssid = hapd.own_addr()
    addr = dev[0].own_addr()
    hapd.set("ext_eapol_frame_io", "1")
    dev[0].set("ext_eapol_frame_io", "1")
    try:
        if "OK" not in hapd.request("REKEY_PTK " + addr):
            raise Exception("REKEY_PTK failed")

        # Hold back the first msg 1/4 until the AP retransmits it
        msg1 = []
        for i in range(2):
            ev = hapd.wait_event(["EAPOL-TX"], timeout=5)
            if ev is None:
                raise Exception("msg 1/4 (%d) not sent" % (i + 1))

            msg1.append(binascii.unhexlify(ev.split(' ')[2]))

        # The retransmission differs only in the Key Replay Counter field
        # (octets 9-16: after the EAPOL header, Descriptor Type, Key
        # Information and Key Length fields).
        replay = [parse_eapol(m)['rsn_replay_counter'] for m in msg1]
        if replay[0] == replay[1] or \
           msg1[0][:9] + msg1[0][17:] != msg1[1][:9] + msg1[1][17:]:
            raise Exception("Unexpected msg 1/4 retransmission")

        # Reply to the first msg 1/4
        res = dev[0].request("EAPOL_RX " + bssid + " " +
                             binascii.hexlify(msg1[0]).decode())
        if "OK" not in res:
            raise Exception("EAPOL_RX to wpa_supplicant failed")

        msg2 = parse_eapol(pqc_relay_eapol(dev[0], hapd, addr))
        if msg2['rsn_replay_counter'] != replay[0]:
            raise Exception("msg 2/4 does not reply to the first msg 1/4")

        # The AP accepts msg 2/4 (and sends msg 3/4, which has the Key MIC
        # bit set) only if its transcript covers the msg 1/4 that the STA
        # replied to. Otherwise, it retransmits msg 1/4.
        msg3 = parse_eapol(pqc_relay_eapol(hapd, dev[0], bssid))
        if not (msg3['rsn_key_info'] & 0x0100):
            raise Exception("msg 2/4 was not accepted (no msg 3/4)")

        # msg 4/4
        pqc_relay_eapol(dev[0], hapd, addr)
    finally:
        hapd.set("ext_eapol_frame_io", "0")
        dev[0].set("ext_eapol_frame_io", "0")

    ev = dev[0].wait_event(["WPA: Key negotiation completed",
                            "CTRL-EVENT-DISCONNECTED"], timeout=5)
    if ev is None or "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("PTK rekey failed")

    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_pqc_ptk_rekey_msg1_retry_both(dev, apdev):
    """PTK rekeying with the PQC AKM: reply to both msg 1/4 transmissions"""
    check_pqc_capab(dev[0])
    ssid = "test-pqc-rekey"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid))
    pqc_connect(dev[0], ssid, eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    bssid = hapd.own_addr()
    addr = dev[0].own_addr()
    hapd.set("ext_eapol_frame_io", "1")
    dev[0].set("ext_eapol_frame_io", "1")
    try:
        if "OK" not in hapd.request("REKEY_PTK " + addr):
            raise Exception("REKEY_PTK failed")

        # Hold back the msg 2/4 frames until the STA has replied to both the
        # first msg 1/4 and its retransmission
        msg2 = []
        for i in range(2):
            pqc_relay_eapol(hapd, dev[0], bssid)
            ev = dev[0].wait_event(["EAPOL-TX"], timeout=5)
            if ev is None:
                raise Exception("msg 2/4 (%d) not sent" % (i + 1))

            msg2.append(ev.split(' ')[2])

        # The AP uses the first msg 2/4 and ignores the second one. The PTK is
        # different for these since the transcript covers the Key Replay
        # Counter field.
        for m in msg2:
            if "OK" not in hapd.request("EAPOL_RX " + addr + " " + m):
                raise Exception("EAPOL_RX to hostapd failed")

        msg3 = parse_eapol(pqc_relay_eapol(hapd, dev[0], bssid))
        if not (msg3['rsn_key_info'] & 0x0100):
            raise Exception("msg 2/4 was not accepted (no msg 3/4)")

        # msg 4/4; not sent if the Key MIC in msg 3/4 could not be verified
        pqc_relay_eapol(dev[0], hapd, addr)
    finally:
        hapd.set("ext_eapol_frame_io", "0")
        dev[0].set("ext_eapol_frame_io", "0")

    ev = dev[0].wait_event(["WPA: Key negotiation completed",
                            "CTRL-EVENT-DISCONNECTED"], timeout=5)
    if ev is None or "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("PTK rekey failed")

    hwsim_utils.test_connectivity(dev[0], hapd)

def wait_eap_reauth(dev, hapd):
    """Wait for EAP reauthentication and the following 4-way handshake"""
    ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS",
                         "CTRL-EVENT-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("EAP reauthentication timed out")
    if "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("Disconnected during EAP reauthentication")

    ev = dev.wait_event(["WPA: Key negotiation completed",
                         "CTRL-EVENT-DISCONNECTED"], timeout=5)
    if ev is None:
        raise Exception("No 4-way handshake after EAP reauthentication")
    if "CTRL-EVENT-DISCONNECTED" in ev:
        raise Exception("Disconnected after EAP reauthentication")

    hapd.wait_ptkinitdone(dev.own_addr())
    hwsim_utils.test_connectivity(dev, hapd)

def run_eap_reauth_and_ptk_rekey(dev, hapd):
    """Request EAP reauthentication and PTK rekeying after that"""
    addr = dev.own_addr()
    for i in range(2):
        dev.dump_monitor()
        if "OK" not in hapd.request("EAPOL_REAUTH " + addr):
            raise Exception("EAPOL_REAUTH failed")
        wait_eap_reauth(dev, hapd)

        dev.dump_monitor()
        if "OK" not in hapd.request("REKEY_PTK " + addr):
            raise Exception("REKEY_PTK failed")
        pqc_wait_ptk_rekey(dev, hapd)

def start_ieee8021x_auth_eap_reauth(dev, apdev, eap_reauth_period=None,
                                    privacy="1"):
    ssid = "test-ieee8021x-auth-reauth"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["ieee80211w"] = "2"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = privacy
    if eap_reauth_period:
        params["eap_reauth_period"] = eap_reauth_period
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA256", ieee80211w="2",
                   scan_freq="2412", pmksa_privacy=privacy,
                   eap_over_auth_frame="1", **EAP_PSK_PARAMS)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)
    return hapd

def test_ieee8021x_auth_eap_reauth(dev, apdev):
    """IEEE 802.1X Authentication frames and periodic EAP reauthentication"""
    hapd = start_ieee8021x_auth_eap_reauth(dev, apdev, eap_reauth_period="2")
    for i in range(3):
        wait_eap_reauth(dev[0], hapd)

def test_ieee8021x_auth_eap_reauth_ptk_rekey(dev, apdev):
    """IEEE 802.1X Authentication frames and PTK rekeying after EAP reauthentication"""
    hapd = start_ieee8021x_auth_eap_reauth(dev, apdev)
    run_eap_reauth_and_ptk_rekey(dev[0], hapd)

def run_ieee8021x_auth_pqc_eap_reauth(dev, apdev, profile):
    check_pqc_capab(dev[0])
    ssid = "test-pqc-reauth"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, str(profile)))
    pqc_connect(dev[0], ssid, str(profile), eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    run_eap_reauth_and_ptk_rekey(dev[0], hapd)

    # The PMKSA from EAP reauthentication has to be valid for PMKSA caching
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()
    dev[0].dump_monitor()
    dev[0].request("RECONNECT")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                            "CTRL-EVENT-CONNECTED"], timeout=15)
    if ev is None:
        raise Exception("Reconnect timed out")
    if "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("Unexpected EAP exchange instead of PMKSA caching")
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_pqc_eap_reauth_profile_16(dev, apdev):
    """EAP reauthentication with the PQC AKM and security profile 16 (64-octet PMK)"""
    run_ieee8021x_auth_pqc_eap_reauth(dev, apdev, 16)

def test_ieee8021x_auth_pqc_eap_reauth_profile_17(dev, apdev):
    """EAP reauthentication with the PQC AKM and security profile 17 (32-octet PMK)"""
    run_ieee8021x_auth_pqc_eap_reauth(dev, apdev, 17)

def test_ieee8021x_auth_pqc_eap_reauth_profile_18(dev, apdev):
    """EAP reauthentication with the PQC AKM and security profile 18 (48-octet PMK)"""
    run_ieee8021x_auth_pqc_eap_reauth(dev, apdev, 18)

def test_ieee8021x_auth_pqc_eap_reauth_profile_19(dev, apdev):
    """EAP reauthentication with the PQC AKM and security profile 19 (64-octet PMK)"""
    run_ieee8021x_auth_pqc_eap_reauth(dev, apdev, 19)

def reconnect_with_pmksa_caching(dev, hapd):
    dev.request("DISCONNECT")
    dev.wait_disconnected()
    hapd.wait_sta_disconnect()
    dev.dump_monitor()
    dev.request("RECONNECT")
    ev = dev.wait_event(["CTRL-EVENT-EAP-STARTED",
                         "CTRL-EVENT-CONNECTED"], timeout=15)
    if ev is None:
        raise Exception("Reconnect timed out")
    if "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("Unexpected EAP exchange instead of PMKSA caching")
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev, hapd)

def test_ieee8021x_auth_pmksa_caching_eap_reauth(dev, apdev):
    """IEEE 802.1X Authentication frames and periodic EAP reauthentication after PMKSA caching"""
    hapd = start_ieee8021x_auth_eap_reauth(dev, apdev, eap_reauth_period="3")
    reconnect_with_pmksa_caching(dev[0], hapd)
    for i in range(2):
        wait_eap_reauth(dev[0], hapd)

def run_pmksa_caching_eap_reauth_ptk_rekey(dev, hapd):
    reconnect_with_pmksa_caching(dev, hapd)
    run_eap_reauth_and_ptk_rekey(dev, hapd)
    # Verify the PMKSA from EAP reauthentication
    reconnect_with_pmksa_caching(dev, hapd)
    run_eap_reauth_and_ptk_rekey(dev, hapd)

def test_ieee8021x_auth_pmksa_caching_eap_reauth_ptk_rekey(dev, apdev):
    """IEEE 802.1X Authentication frames and EAP reauthentication and PTK rekeying after PMKSA caching"""
    hapd = start_ieee8021x_auth_eap_reauth(dev, apdev)
    run_pmksa_caching_eap_reauth_ptk_rekey(dev[0], hapd)

def test_ieee8021x_auth_pmksa_caching_eap_reauth_ptk_rekey_no_privacy(dev, apdev):
    """IEEE 802.1X Authentication frames and EAP reauthentication after PMKSA caching without privacy"""
    hapd = start_ieee8021x_auth_eap_reauth(dev, apdev, privacy="0")
    run_pmksa_caching_eap_reauth_ptk_rekey(dev[0], hapd)

def test_ieee8021x_auth_pqc_pmksa_caching_eap_reauth(dev, apdev):
    """EAP reauthentication and PTK rekeying with the PQC AKM after PMKSA caching"""
    check_pqc_capab(dev[0])
    ssid = "test-pqc-reauth"
    hapd = hostapd.add_ap(apdev[0], pqc_ap_params(ssid, "16"))
    pqc_connect(dev[0], ssid, "16", eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()
    run_pmksa_caching_eap_reauth_ptk_rekey(dev[0], hapd)

def run_ieee8021x_auth_pqc_pmkid(dev, apdev, profile, hash_alg):
    check_pqc_capab(dev[0])
    ssid = "test-pqc-pmkid"
    params = pqc_ap_params(ssid, str(profile))
    # The PMKID from the initial association is replaced with PMKSA caching
    # privacy, so disable that to be able to check the initial value.
    params["pmksa_caching_privacy"] = "0"
    hapd = hostapd.add_ap(apdev[0], params)
    pqc_connect(dev[0], ssid, str(profile), eap_params=EAP_PSK_PARAMS)
    hapd.wait_sta()

    aa = binascii.unhexlify(hapd.own_addr().replace(':', ''))
    spa = binascii.unhexlify(dev[0].own_addr().replace(':', ''))
    id = dev[0].get_status_field("id")
    pmkid, pmk = ieee8021x_auth_get_pmksa(dev[0], hapd, id)
    expected = hmac.new(binascii.unhexlify(pmk), b"PMK Name" + aa + spa,
                        hash_alg).hexdigest()[0:32]
    if pmkid != expected:
        raise Exception("Unexpected PMKID in wpa_supplicant: %s (expected %s)" %
                        (pmkid, expected))
    if expected not in hapd.request("PMKSA"):
        raise Exception("Expected PMKID not found in hostapd")

    reconnect_with_pmksa_caching(dev[0], hapd)

    # Without a PMKSA cache entry, the AP derives the PMKID for EAPOL-Key msg
    # 1/4 from the PMK. That needs to match the initial PMKID to avoid having to
    # go through full EAP authentication.
    hapd.request("PMKSA_FLUSH")
    dev[0].dump_monitor()
    if "OK" not in hapd.request("REKEY_PTK " + dev[0].own_addr()):
        raise Exception("REKEY_PTK failed")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                            "WPA: Key negotiation completed",
                            "CTRL-EVENT-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("PTK rekey timed out")
    if "WPA: Key negotiation completed" not in ev:
        raise Exception("PMKID in msg 1/4 not accepted: " + ev)
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_ieee8021x_auth_pqc_pmkid_profile_16(dev, apdev):
    """PMKID with the PQC AKM and security profile 16 (SHA-512)"""
    run_ieee8021x_auth_pqc_pmkid(dev, apdev, 16, hashlib.sha512)

def test_ieee8021x_auth_pqc_pmkid_profile_17(dev, apdev):
    """PMKID with the PQC AKM and security profile 17 (SHA-256)"""
    run_ieee8021x_auth_pqc_pmkid(dev, apdev, 17, hashlib.sha256)

def test_ieee8021x_auth_pqc_pmkid_profile_18(dev, apdev):
    """PMKID with the PQC AKM and security profile 18 (SHA-384)"""
    run_ieee8021x_auth_pqc_pmkid(dev, apdev, 18, hashlib.sha384)

def test_ieee8021x_auth_pqc_pmkid_profile_19(dev, apdev):
    """PMKID with the PQC AKM and security profile 19 (SHA-512)"""
    run_ieee8021x_auth_pqc_pmkid(dev, apdev, 19, hashlib.sha512)
