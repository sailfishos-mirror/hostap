# Test cases for SAE
# Copyright (c) 2013-2020, Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

from remotehost import remote_compatible
import binascii
import hashlib
import hmac
import os
import re
import time
import logging
logger = logging.getLogger()
import socket
import struct
import subprocess
import tempfile

import hwsim_utils
import hostapd
from wpasupplicant import WpaSupplicant
from utils import *
from test_ap_psk import find_wpas_process, read_process_memory, verify_not_present, get_key_locations, recv_eapol, build_eapol_key_1_4, build_eapol, send_eapol, pmk_to_ptk, aes_wrap, pad_key_data, build_eapol_key_3_4

def ext_rx_mgmt(dev, stype, txt):
    for i in range(0, 10):
        req = dev.mgmt_rx()
        if req is None:
            raise Exception("MGMT RX wait timed out (%s)" % txt)
        if req['subtype'] == stype:
            return req

    raise Exception("Authentication frame (%s) not received" % txt)

def ext_tx_mgmt(dev, req, payload):
    dev.dump_monitor()
    resp = {}
    resp['fc'] = req['fc']
    resp['da'] = req['sa']
    resp['sa'] = req['da']
    resp['bssid'] = req['bssid']
    resp['payload'] = payload
    dev.mgmt_tx(resp)
    ev = dev.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("Management frame TX status not reported")
    if "stype=11 ok=1" not in ev:
        raise Exception("Unexpected management frame TX status: " + ev)

@remote_compatible
def test_sae(dev, apdev):
    """SAE with default group"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    key_mgmt = hapd.get_config()['key_mgmt']
    if key_mgmt.split(' ')[0] != "SAE":
        raise Exception("Unexpected GET_CONFIG(key_mgmt): " + key_mgmt)

    dev[0].flush_scan_cache()
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        scan_freq="2412")
    hapd.wait_sta()
    if dev[0].get_status_field('sae_group') != '19':
            raise Exception("Expected default SAE group not used")
    bss = dev[0].get_bss(apdev[0]['bssid'])
    if 'flags' not in bss:
        raise Exception("Could not get BSS flags from BSS table")
    if "[WPA2-SAE-CCMP]" not in bss['flags']:
        raise Exception("Unexpected BSS flags: " + bss['flags'])

    res = hapd.request("STA-FIRST")
    if "sae_group=19" not in res.splitlines():
        raise Exception("hostapd STA output did not specify SAE group")

    pmk_h = hapd.request("GET_PMK " + dev[0].own_addr())
    pmk_w = dev[0].get_pmk(id)
    if pmk_h != pmk_w:
        raise Exception("Fetched PMK does not match: hostapd %s, wpa_supplicant %s" % (pmk_h, pmk_w))
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    pmk_h2 = hapd.request("GET_PMK " + dev[0].own_addr())
    if pmk_h != pmk_h2:
        raise Exception("Fetched PMK from PMKSA cache does not match: %s, %s" % (pmk_h, pmk_h2))
    if "FAIL" not in hapd.request("GET_PMK foo"):
        raise Exception("Invalid GET_PMK did not return failure")
    if "FAIL" not in hapd.request("GET_PMK 02:ff:ff:ff:ff:ff"):
        raise Exception("GET_PMK for unknown STA did not return failure")

@remote_compatible
def test_sae_password_ecc(dev, apdev):
    """SAE with number of different passwords (ECC)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "19")

    for i in range(10):
        password = "12345678-" + str(i)
        hapd.set("wpa_passphrase", password)
        dev[0].connect("test-sae", psk=password, key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

@remote_compatible
def test_sae_password_ffc(dev, apdev):
    """SAE with number of different passwords (FFC)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '15'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "15")

    for i in range(10):
        password = "12345678-" + str(i)
        hapd.set("wpa_passphrase", password)
        dev[0].connect("test-sae", psk=password, key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

@remote_compatible
def test_sae_pmksa_caching(dev, apdev):
    """SAE and PMKSA caching"""
    run_sae_pmksa_caching(dev, apdev)

@remote_compatible
def test_sae_pmksa_caching_pmkid(dev, apdev):
    """SAE and PMKSA caching (PMKID in AssocReq after SAE)"""
    try:
        dev[0].set("sae_pmkid_in_assoc", "1")
        run_sae_pmksa_caching(dev, apdev)
    finally:
        dev[0].set("sae_pmkid_in_assoc", "0")

def run_sae_pmksa_caching(dev, apdev):
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    ev = hapd.wait_event(["AP-STA-CONNECTED"], timeout=5)
    if ev is None:
        raise Exception("No connection event received from hostapd")
    sta0 = hapd.get_sta(dev[0].own_addr())
    if sta0['wpa'] != '2' or sta0['AKMSuiteSelector'] != '00-0f-ac-8':
        raise Exception("SAE STA(0) AKM suite selector reported incorrectly")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")
    val = dev[0].get_status_field('sae_group')
    if val is not None:
        raise Exception("SAE group claimed to have been used: " + val)
    sta0 = hapd.get_sta(dev[0].own_addr())
    if sta0['wpa'] != '2' or sta0['AKMSuiteSelector'] != '00-0f-ac-8':
        raise Exception("SAE STA(0) AKM suite selector reported incorrectly after PMKSA caching")

@remote_compatible
def test_sae_pmksa_caching_disabled(dev, apdev):
    """SAE and PMKSA caching disabled"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['disable_pmksa_caching'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    ev = hapd.wait_event(["AP-STA-CONNECTED"], timeout=5)
    if ev is None:
        raise Exception("No connection event received from hostapd")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")
    if dev[0].get_status_field('sae_group') != '19':
            raise Exception("Expected default SAE group not used")

def test_sae_pmksa_mac_change(dev, apdev):
    """SAE PMKSA flushed on MAC address change"""
    check_sae_capab(dev[0])
    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    try:
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412", mac_addr="1")
        addr1 = dev[0].own_addr()
        hapd.wait_sta(addr1)
        pmksa1 = dev[0].get_pmksa(bssid)
        if pmksa1 is None:
            raise Exception("No PMKSA cache entry created")

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        dev[0].dump_monitor()
        # Let driver fully process disconnect before MAC address change
        time.sleep(0.5)
        dev[0].request("RECONNECT")
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-ASSOC-REJECT"], timeout=15)
        if ev is None:
            raise Exception("Connection result not reported")
        if "CTRL-EVENT-CONNECTED" not in ev:
            raise Exception("Unexpected connection result: " + ev)

        addr2 = dev[0].own_addr()
        if addr1 == addr2:
            raise Exception("MAC address did not change")
        hapd.wait_sta(addr2)
        hwsim_utils.test_connectivity(dev[0], hapd)

        pmksa2 = dev[0].get_pmksa(bssid)
        if pmksa2 is None:
            raise Exception("No PMKSA cache entry after reconnection")
        if pmksa1['pmkid'] == pmksa2['pmkid']:
            raise Exception("PMKSA caching was used unexpectedly")
    finally:
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")

def test_sae_pmksa_other_addr(dev, apdev):
    """SAE PMKSA used from another MAC address"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    id0 = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                         ieee80211w="2", scan_freq="2412")
    hapd.wait_sta(dev[0].own_addr())
    pmksa1 = dev[0].get_pmksa(bssid)
    if pmksa1 is None:
        raise Exception("No PMKSA cache entry created")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    hapd.wait_sta_disconnect()

    # Use the PMKSA from another MAC address
    id1 = dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE",
                         ieee80211w="2", scan_freq="2412",
                         only_add_network=True)
    copy_pmksa(dev[0], id0, dev[1], id1)
    dev[1].select_network(id1, freq="2412")
    # The AP does not support PMKSA caching privacy, so it does not find the
    # PMKSA for the other MAC address and rejects the PMKSA caching attempt.
    ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-ASSOC-REJECT"], timeout=15)
    if ev is None:
        raise Exception("Connection result not reported")
    if "CTRL-EVENT-ASSOC-REJECT" not in ev or "status_code=53" not in ev:
        raise Exception("PMKSA caching not attempted: " + ev)
    # The STA falls back to full SAE authentication.
    dev[1].wait_connected()
    hapd.wait_sta(dev[1].own_addr())
    hwsim_utils.test_connectivity(dev[1], hapd)

    pmksa2 = dev[1].get_pmksa(bssid)
    if pmksa2 is None:
        raise Exception("No PMKSA cache entry after reconnection")
    if pmksa1['pmkid'] == pmksa2['pmkid']:
        raise Exception("PMKSA caching was used unexpectedly")

@remote_compatible
def test_sae_pmksa_caching_disabled_sta(dev, apdev):
    """SAE and PMKSA caching disabled on STA"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   disable_pmksa_caching="1", scan_freq="2412")
    ev = hapd.wait_event(["AP-STA-CONNECTED"], timeout=5)
    if ev is None:
        raise Exception("No connection event received from hostapd")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")
    if dev[0].get_status_field('sae_group') != '19':
            raise Exception("Expected default SAE group not used")

def test_sae_groups(dev, apdev):
    """SAE with all supported groups"""
    check_sae_capab(dev[0])
    # This is the full list of supported groups, but groups 14-16 (2048-4096 bit
    # MODP) and group 21 (521-bit random ECP group) are a bit too slow on some
    # VMs and can result in hitting the mac80211 authentication timeout, so
    # allow them to fail and just report such failures in the debug log.
    sae_groups = [19, 25, 26, 20, 21, 1, 2, 5, 14, 15, 16, 22, 23, 24]
    tls = dev[0].request("GET tls_library")
    if tls.startswith("OpenSSL") and "run=OpenSSL 1." in tls:
        logger.info("Add Brainpool EC groups since OpenSSL is new enough")
        sae_groups += [27, 28, 29, 30]
    heavy_groups = [14, 15, 16]
    suitable_groups = [15, 16, 17, 18, 19, 20, 21]
    groups = [str(g) for g in sae_groups]
    params = hostapd.wpa2_params(ssid="test-sae-groups",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = ' '.join(groups)
    hapd = hostapd.add_ap(apdev[0], params)

    for g in groups:
        logger.info("Testing SAE group " + g)
        dev[0].set("sae_groups", g)
        id = dev[0].connect("test-sae-groups", psk="12345678", key_mgmt="SAE",
                            scan_freq="2412", wait_connect=False)
        if int(g) in heavy_groups:
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=5)
            if ev is None:
                logger.info("No connection with heavy SAE group %s did not connect - likely hitting timeout in mac80211" % g)
                dev[0].remove_network(id)
                time.sleep(0.1)
                dev[0].dump_monitor()
                continue
            logger.info("Connection with heavy SAE group " + g)
        else:
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=10)
            if ev is None:
                if "BoringSSL" in tls and int(g) in [25]:
                    logger.info("Ignore connection failure with group " + g + " with BoringSSL")
                    dev[0].remove_network(id)
                    dev[0].dump_monitor()
                    continue
                if int(g) not in suitable_groups:
                    logger.info("Ignore connection failure with unsuitable group " + g)
                    dev[0].remove_network(id)
                    dev[0].dump_monitor()
                    continue
                raise Exception("Connection timed out with group " + g)
        if dev[0].get_status_field('sae_group') != g:
            raise Exception("Expected SAE group not used")
        pmksa = dev[0].get_pmksa(hapd.own_addr())
        if not pmksa:
            raise Exception("No PMKSA cache entry added")
        if pmksa['pmkid'] == '00000000000000000000000000000000':
            raise Exception("All zeros PMKID derived for group %s" % g)
        dev[0].remove_network(id)
        dev[0].wait_disconnected()
        dev[0].dump_monitor()

@remote_compatible
def test_sae_group_nego(dev, apdev):
    """SAE group negotiation"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae-group-nego",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '19'
    hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "25 20 19")
    dev[0].connect("test-sae-group-nego", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    if dev[0].get_status_field('sae_group') != '19':
        raise Exception("Expected SAE group not used")

def test_sae_group_nego_no_match(dev, apdev):
    """SAE group negotiation (no match)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae-group-nego",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    # None-existing SAE group to force all attempts to be rejected
    params['sae_groups'] = '0'
    hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae-group-nego", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=10)
    dev[0].request("REMOVE_NETWORK all")
    if ev is None:
        raise Exception("Network profile disabling not reported")

@remote_compatible
def test_sae_anti_clogging(dev, apdev):
    """SAE anti clogging"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_anti_clogging_threshold'] = '1'
    hostapd.add_ap(apdev[0], params)

    id = {}
    for i in range(0, 2):
        dev[i].scan(freq="2412")
        id[i] = dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                               scan_freq="2412", only_add_network=True)
    for i in range(0, 2):
        dev[i].select_network(id[i])
    for i in range(0, 2):
        dev[i].wait_connected(timeout=10)

def test_sae_forced_anti_clogging(dev, apdev):
    """SAE anti clogging (forced)"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_anti_clogging_threshold'] = '0'
    hostapd.add_ap(apdev[0], params)
    dev[2].connect("test-sae", psk="12345678", scan_freq="2412")
    for i in range(0, 2):
        dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")

def test_sae_mixed(dev, apdev):
    """Mixed SAE and non-SAE network"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_anti_clogging_threshold'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[2].connect("test-sae", psk="12345678", scan_freq="2412")
    for i in range(0, 2):
        dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
    sta0 = hapd.get_sta(dev[0].own_addr())
    sta2 = hapd.get_sta(dev[2].own_addr())
    if sta0['wpa'] != '2' or sta0['AKMSuiteSelector'] != '00-0f-ac-8':
        raise Exception("SAE STA(0) AKM suite selector reported incorrectly")
    if sta2['wpa'] != '2' or sta2['AKMSuiteSelector'] != '00-0f-ac-2':
        raise Exception("PSK STA(2) AKM suite selector reported incorrectly")

def test_sae_mixed_diff_passwords(dev, apdev):
    """Mixed SAE and non-SAE network with different passwords"""
    check_sae_capab(dev[0])

    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['ieee80211w'] = '1'
    params['sae_password'] = 'password'
    hapd = hostapd.add_ap(apdev[0], params)

    logger.info("Valid WPA2-Personal passphrase")
    dev[0].connect("test-sae", psk="12345678", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Invalid WPA2-Personal passphrase")
    dev[0].connect("test-sae", psk="password", scan_freq="2412",
                   wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "WPA: 4-Way Handshake failed"], timeout=10)
    if ev is None:
        raise Exception("PSK failure not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected PSK success")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

    logger.info("Valid WPA3-Personal password")
    dev[0].connect("test-sae", psk="password", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Invalid WPA3-Personal password")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-AUTH-REJECT"], timeout=10)
    if ev is None:
        raise Exception("SAE failure not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected SAE success")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

def test_sae_mixed_diff_passwords_dynamic(dev, apdev, params):
    """Mixed SAE and non-SAE network with different passwords and dynamic adding"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])

    psk_file = params['prefix'] + '.wpa_psk'
    with open(psk_file, 'w') as f:
        f.write('00:00:00:00:00:00 passphrase0\n')
        f.write('00:00:00:00:00:00 passphrase1\n')
        f.write(dev[0].own_addr() + ' passphrase2\n')

    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_password_psk'] = '1'
    params['ieee80211w'] = '1'
    params['wpa_psk_file'] = psk_file
    hapd = hostapd.add_ap(apdev[0], params)

    logger.info("Valid WPA2-Personal passphrase")
    dev[0].connect("test-sae", psk="12345678", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Valid WPA2-Personal passphrase(0)")
    dev[0].connect("test-sae", psk="passphrase0", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Valid WPA2-Personal passphrase(2)")
    dev[0].connect("test-sae", psk="passphrase2", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Invalid WPA3-Personal password")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-AUTH-REJECT"], timeout=10)
    if ev is None:
        raise Exception("SAE failure not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected SAE success")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

    logger.info("Invalid WPA3-Personal password(2)")
    dev[0].connect("test-sae", psk="passphrase2", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-AUTH-REJECT"], timeout=10)
    if ev is None:
        raise Exception("SAE failure not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected SAE success")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

    logger.info("Valid WPA3-Personal passphrase")
    hapd.set("sae_password", "password|mac=" + dev[0].own_addr())
    dev[0].connect("test-sae", psk="password", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    logger.info("Invalid WPA3-Personal password[1]")
    dev[1].connect("test-sae", psk="password", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412", wait_connect=False)
    ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-AUTH-REJECT"], timeout=10)
    if ev is None:
        raise Exception("SAE failure not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected SAE success")
    dev[1].request("REMOVE_NETWORK all")
    dev[1].dump_monitor()

    logger.info("Valid WPA3-Personal passphrase[1]")
    hapd.set("sae_password", "password1|mac=" + dev[1].own_addr())
    dev[1].connect("test-sae", psk="password1", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")
    dev[1].request("REMOVE_NETWORK all")
    dev[1].wait_disconnected()

def test_sae_and_psk(dev, apdev):
    """SAE and PSK enabled in network profile"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE WPA-PSK",
                   scan_freq="2412")

def test_sae_and_psk2(dev, apdev):
    """SAE and PSK enabled in network profile (use PSK)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-psk", psk="12345678", key_mgmt="SAE WPA-PSK",
                   scan_freq="2412")

def test_sae_and_psk_disable_sae(dev, apdev):
    """SAE and PSK enabled in network profile; SAE first, then SAE disabled"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['ieee80211w'] = '1'
    params['sae_require_mfp'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="1", scan_freq="2412")
    hapd.disable()
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    logger.info("Disable SAE on AP and try to reconnect to the same AP")
    hapd.set('wpa_key_mgmt', 'WPA-PSK')
    hapd.enable()
    dev[0].wait_connected()

def test_sae_wpa3_roam(dev, apdev):
    """SAE and WPA3-Personal transition mode roaming"""
    check_sae_capab(dev[0])

    # WPA3-Personal only AP
    params = hostapd.wpa2_params(ssid="test", passphrase="12345678")
    params['ieee80211w'] = '2'
    params['wpa_key_mgmt'] = 'SAE'
    hapd0 = hostapd.add_ap(apdev[0], params)

    # WPA2-Personal only AP
    params = hostapd.wpa2_params(ssid="test", passphrase="12345678")
    hapd1 = hostapd.add_ap(apdev[1], params)

    dev[0].connect("test", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="1", scan_freq="2412")
    bssid = dev[0].get_status_field('bssid')

    # Disable the current AP to force roam to the other one
    if bssid == apdev[0]['bssid']:
        hapd0.disable()
    else:
        hapd1.disable()
    dev[0].wait_connected()

    # Disable the current AP to force roam to the other (previous) one
    if bssid == apdev[0]['bssid']:
        hapd0.enable()
        hapd1.disable()
    else:
        hapd1.enable()
        hapd0.disable()
    dev[0].wait_connected()

    # Force roam to an AP in WPA3-Personal transition mode
    if bssid == apdev[0]['bssid']:
        hapd1.set("ieee80211w", "1")
        hapd1.set("sae_require_mfp", "1")
        hapd1.set("wpa_key_mgmt", "SAE WPA-PSK")
        hapd1.enable()
        hapd0.disable()
    else:
        hapd0.set("ieee80211w", "1")
        hapd0.set("sae_require_mfp", "1")
        hapd0.set("wpa_key_mgmt", "SAE WPA-PSK")
        hapd0.enable()
        hapd1.disable()
    dev[0].wait_connected()
    status = dev[0].get_status()
    if status['key_mgmt'] != "SAE":
        raise Exception("Did not use SAE with WPA3-Personal transition mode AP")
    if status['pmf'] != "1":
        raise Exception("Did not use PMF with WPA3-Personal transition mode AP")

def test_sae_mixed_mfp(dev, apdev):
    """Mixed SAE and non-SAE network and MFP required with SAE"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params["ieee80211w"] = "1"
    params['sae_require_mfp'] = '1'
    hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")
    dev[0].dump_monitor()

    dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="0",
                   scan_freq="2412", wait_connect=False)
    ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-ASSOC-REJECT"], timeout=10)
    if ev is None:
        raise Exception("No connection result reported")
    if "CTRL-EVENT-ASSOC-REJECT" not in ev:
        raise Exception("SAE connection without MFP was not rejected")
    if "status_code=31" not in ev:
        raise Exception("Unexpected status code in rejection: " + ev)
    dev[1].request("DISCONNECT")
    dev[1].dump_monitor()

    dev[2].connect("test-sae", psk="12345678", ieee80211w="0", scan_freq="2412")
    dev[2].dump_monitor()

def _test_sae_mixed_check_mfp(dev, apdev):
    """Mixed SAE and non-SAE network with the sae_check_mfp option"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    check_sae_capab(dev[2])

    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params["ieee80211w"] = "1"
    hostapd.add_ap(apdev[0], params)

    params = hostapd.wpa2_params(ssid="test-sae-no-mfp", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params["ieee80211w"] = "0"
    hostapd.add_ap(apdev[1], params)

    dev[0].set("sae_check_mfp", "0")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="0", scan_freq="2412")
    dev[0].dump_monitor()
    status = dev[0].get_status()
    if status['key_mgmt'] != "SAE":
        raise Exception("SAE without sae_check_mfp was not allowed")

    # Confirm SAE is used when sae_check_mfp is not set for non-PMF AP.
    dev[2].set("sae_check_mfp", "0")
    dev[2].connect("test-sae-no-mfp", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="1", scan_freq="2412")
    status = dev[2].get_status()
    if status['key_mgmt'] != "SAE":
        raise Exception("SAE without sae_check_mfp was not allowed")
    dev[2].dump_monitor()

    # Confirm SAE is not used with the PMF disabled network configuration.
    dev[1].set("sae_check_mfp", "1")
    dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="0", scan_freq="2412")
    status = dev[1].get_status()
    dev[1].request("DISCONNECT")
    dev[1].wait_disconnected()
    dev[1].dump_monitor()
    if status['key_mgmt'] != "WPA2-PSK":
        raise Exception("SAE without MFP was allowed")
    dev[1].request("REMOVE_NETWORK all")

    # Confirm SAE is not used connecting to PMF disabled AP.
    dev[1].set("sae_check_mfp", "1")
    dev[1].connect("test-sae-no-mfp", psk="12345678", key_mgmt="SAE WPA-PSK",
                   ieee80211w="1", scan_freq="2412")
    status = dev[1].get_status()
    if status['key_mgmt'] != "WPA2-PSK":
        raise Exception("SAE without MFP was allowed")

def test_sae_mixed_check_mfp(dev, apdev):
    """Mixed SAE and non-SAE network with the sae_check_mfp option"""
    try:
        _test_sae_mixed_check_mfp(dev, apdev)
    finally:
        dev[0].set("sae_check_mfp", "0")
        dev[1].set("sae_check_mfp", "0")
        dev[2].set("sae_check_mfp", "0")

def test_sae_and_psk_transition_disable(dev, apdev):
    """SAE and PSK transition disable indication"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params["ieee80211w"] = "1"
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['transition_disable'] = '0x01'
    hapd = hostapd.add_ap(apdev[0], params)

    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE WPA-PSK",
                        ieee80211w="1", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["TRANSITION-DISABLE"], timeout=15)
    if ev is None:
        raise Exception("Transition disable not indicated")
    if ev.split(' ')[1] != "01":
        raise Exception("Unexpected transition disable bitmap: " + ev)

    val = dev[0].get_network(id, "ieee80211w")
    if val != "2":
        raise Exception("Unexpected ieee80211w value: " + val)
    val = dev[0].get_network(id, "key_mgmt")
    if val != "SAE":
        raise Exception("Unexpected key_mgmt value: " + val)
    val = dev[0].get_network(id, "group")
    if val != "CCMP":
        raise Exception("Unexpected group value: " + val)
    val = dev[0].get_network(id, "proto")
    if val != "RSN":
        raise Exception("Unexpected proto value: " + val)

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].request("RECONNECT")
    dev[0].wait_connected()

def test_sae_mfp(dev, apdev):
    """SAE and MFP enabled without sae_require_mfp"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params["ieee80211w"] = "1"
    hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")

    dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="0",
                   scan_freq="2412")

@remote_compatible
def test_sae_missing_password(dev, apdev):
    """SAE and missing password"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    id = dev[0].connect("test-sae",
                        raw_psk="46b4a73b8a951ad53ebd2e0afdb9c5483257edd4c21d12b7710759da70945858",
                        key_mgmt="SAE", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(['CTRL-EVENT-SSID-TEMP-DISABLED'], timeout=10)
    if ev is None:
        raise Exception("Invalid network not temporarily disabled")


def test_sae_key_lifetime_in_memory(dev, apdev, params):
    """SAE and key lifetime in memory"""
    check_sae_capab(dev[0])
    password = "5ad144a7c1f5a5503baa6fa01dabc15b1843e8c01662d78d16b70b5cd23cf8b"
    p = hostapd.wpa2_params(ssid="test-sae", passphrase=password)
    p['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], p)

    pid = find_wpas_process(dev[0])

    id = dev[0].connect("test-sae", psk=password, key_mgmt="SAE",
                        scan_freq="2412")

    # The decrypted copy of GTK is freed only after the CTRL-EVENT-CONNECTED
    # event has been delivered, so verify that wpa_supplicant has returned to
    # eloop before reading process memory.
    time.sleep(1)
    dev[0].ping()
    password = password.encode()
    buf = read_process_memory(pid, password)

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()

    dev[0].relog()
    sae_k = None
    sae_keyseed = None
    sae_kck = None
    pmk = None
    ptk = None
    gtk = None
    with open(os.path.join(params['logdir'], 'log0'), 'r') as f:
        for l in f.readlines():
            if "SAE: k - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                sae_k = binascii.unhexlify(val)
            if "SAE: keyseed - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                sae_keyseed = binascii.unhexlify(val)
            if "SAE: KCK - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                sae_kck = binascii.unhexlify(val)
            if "SAE: PMK - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                pmk = binascii.unhexlify(val)
            if "WPA: PTK - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                ptk = binascii.unhexlify(val)
            if "WPA: Group Key - hexdump" in l:
                val = l.strip().split(':')[3].replace(' ', '')
                gtk = binascii.unhexlify(val)
    if not sae_k or not sae_keyseed or not sae_kck or not pmk or not ptk or not gtk:
        raise Exception("Could not find keys from debug log")
    if len(gtk) != 16:
        raise Exception("Unexpected GTK length")

    kck = ptk[0:16]
    kek = ptk[16:32]
    tk = ptk[32:48]

    fname = os.path.join(params['logdir'],
                         'sae_key_lifetime_in_memory.memctx-')

    logger.info("Checking keys in memory while associated")
    get_key_locations(buf, password, "Password")
    get_key_locations(buf, pmk, "PMK")
    if password not in buf:
        raise HwsimSkip("Password not found while associated")
    if pmk not in buf:
        raise HwsimSkip("PMK not found while associated")
    if kck not in buf:
        raise Exception("KCK not found while associated")
    if kek not in buf:
        raise Exception("KEK not found while associated")
    #if tk in buf:
    #    raise Exception("TK found from memory")
    verify_not_present(buf, sae_k, fname, "SAE(k)")
    verify_not_present(buf, sae_keyseed, fname, "SAE(keyseed)")
    verify_not_present(buf, sae_kck, fname, "SAE(KCK)")

    logger.info("Checking keys in memory after disassociation")
    buf = read_process_memory(pid, password)

    # Note: Password is still present in network configuration
    # Note: PMK is in PMKSA cache

    get_key_locations(buf, password, "Password")
    get_key_locations(buf, pmk, "PMK")
    verify_not_present(buf, kck, fname, "KCK")
    verify_not_present(buf, kek, fname, "KEK")
    verify_not_present(buf, tk, fname, "TK")
    if gtk in buf:
        get_key_locations(buf, gtk, "GTK")
    verify_not_present(buf, gtk, fname, "GTK")
    verify_not_present(buf, sae_k, fname, "SAE(k)")
    verify_not_present(buf, sae_keyseed, fname, "SAE(keyseed)")
    verify_not_present(buf, sae_kck, fname, "SAE(KCK)")

    dev[0].request("PMKSA_FLUSH")
    logger.info("Checking keys in memory after PMKSA cache flush")
    buf = read_process_memory(pid, password)
    get_key_locations(buf, password, "Password")
    get_key_locations(buf, pmk, "PMK")
    verify_not_present(buf, pmk, fname, "PMK")

    dev[0].request("REMOVE_NETWORK all")

    logger.info("Checking keys in memory after network profile removal")
    buf = read_process_memory(pid, password)

    get_key_locations(buf, password, "Password")
    get_key_locations(buf, pmk, "PMK")
    verify_not_present(buf, password, fname, "password")
    verify_not_present(buf, pmk, fname, "PMK")
    verify_not_present(buf, kck, fname, "KCK")
    verify_not_present(buf, kek, fname, "KEK")
    verify_not_present(buf, tk, fname, "TK")
    verify_not_present(buf, gtk, fname, "GTK")
    verify_not_present(buf, sae_k, fname, "SAE(k)")
    verify_not_present(buf, sae_keyseed, fname, "SAE(keyseed)")
    verify_not_present(buf, sae_kck, fname, "SAE(KCK)")

@remote_compatible
def test_sae_oom_wpas(dev, apdev):
    """SAE and OOM in wpa_supplicant"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '19 25 26 20'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "20")
    with alloc_fail(dev[0], 1, "sae_set_group"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")

    dev[0].set("sae_groups", "")
    with alloc_fail(dev[0], 2, "sae_set_group"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")

    with alloc_fail(dev[0], 1, "wpabuf_alloc;sme_auth_build_sae_commit"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")

    with alloc_fail(dev[0], 1, "wpabuf_alloc;sme_auth_build_sae_confirm"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        wait_fail_trigger(dev[0], "GET_ALLOC_FAIL")
        dev[0].request("REMOVE_NETWORK all")

    with alloc_fail(dev[0], 1, "=sme_authenticate"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        wait_fail_trigger(dev[0], "GET_ALLOC_FAIL")
        dev[0].request("REMOVE_NETWORK all")

    with alloc_fail(dev[0], 1, "radio_add_work;sme_authenticate"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        wait_fail_trigger(dev[0], "GET_ALLOC_FAIL")
        dev[0].request("REMOVE_NETWORK all")

@remote_compatible
def test_sae_proto_ecc(dev, apdev):
    """SAE protocol testing (ECC)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "19")

    tests = [("Confirm mismatch",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              "0000800edebc3f260dc1fe7e0b20888af2b8a3316252ec37388a8504e25b73dc4240"),
             ("Commit without even full cyclic group field",
              "13",
              None),
             ("Too short commit",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02",
              None),
             ("Invalid commit scalar (0)",
              "1300" + "0000000000000000000000000000000000000000000000000000000000000000" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              None),
             ("Invalid commit scalar (1)",
              "1300" + "0000000000000000000000000000000000000000000000000000000000000001" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              None),
             ("Invalid commit scalar (> r)",
              "1300" + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              None),
             ("Commit element not on curve",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728d0000000000000000000000000000000000000000000000000000000000000000",
              None),
             ("Invalid commit element (y coordinate > P)",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
              None),
             ("Invalid commit element (x coordinate > P)",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              None),
             ("Different group in commit",
              "1400" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              None),
             ("Too short confirm",
              "1300" + "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03" + "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728dd3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8",
              "0000800edebc3f260dc1fe7e0b20888af2b8a3316252ec37388a8504e25b73dc42")]
    for (note, commit, confirm) in tests:
        logger.info(note)
        dev[0].scan_for_bss(bssid, freq=2412)
        hapd.set("ext_mgmt_frame_handling", "1")
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)

        logger.info("Commit")
        req = ext_rx_mgmt(hapd, 11, "commit")

        payload = binascii.unhexlify("030001000000" + commit)
        ext_tx_mgmt(hapd, req, payload)

        if confirm:
            logger.info("Confirm")
            req = ext_rx_mgmt(hapd, 11, "confirm")
            payload = binascii.unhexlify("030002000000" + confirm)
            ext_tx_mgmt(hapd, req, payload)

        time.sleep(0.1)
        dev[0].request("REMOVE_NETWORK all")
        hapd.set("ext_mgmt_frame_handling", "0")
        hapd.dump_monitor()

@remote_compatible
def test_sae_proto_ffc(dev, apdev):
    """SAE protocol testing (FFC)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "2")

    tests = [("Confirm mismatch",
              "0200" + "0c70519d874e3e4930a917cc5e17ea7a26028211159f217bab28b8d6c56691805e49f03249b2c6e22c7c9f86b30e04ccad2deedd5e5108ae07b737c00001c59cd0eb08b1dfc7f1b06a1542e2b6601a963c066e0c65940983a03917ae57a101ce84b5cbbc76ff33ebb990aac2e54aa0f0ab6ec0a58113d927683502b2cb2347d2" + "a8c00117493cdffa5dd671e934bc9cb1a69f39e25e9dd9cd9afd3aea2441a0f5491211c7ba50a753563f9ce943b043557cb71193b28e86ed9544f4289c471bf91b70af5c018cf4663e004165b0fd0bc1d8f3f78adf42eee92bcbc55246fd3ee9f107ab965dc7d4986f23eb71d616ebfe6bfe0a6c1ac5dc1718acee17c9a17486",
              "0000f3116a9731f1259622e3eb55d4b3b50ba16f8c5f5565b28e609b180c51460251"),
             ("Too short commit",
              "0200" + "0c70519d874e3e4930a917cc5e17ea7a26028211159f217bab28b8d6c56691805e49f03249b2c6e22c7c9f86b30e04ccad2deedd5e5108ae07b737c00001c59cd0eb08b1dfc7f1b06a1542e2b6601a963c066e0c65940983a03917ae57a101ce84b5cbbc76ff33ebb990aac2e54aa0f0ab6ec0a58113d927683502b2cb2347d2" + "a8c00117493cdffa5dd671e934bc9cb1a69f39e25e9dd9cd9afd3aea2441a0f5491211c7ba50a753563f9ce943b043557cb71193b28e86ed9544f4289c471bf91b70af5c018cf4663e004165b0fd0bc1d8f3f78adf42eee92bcbc55246fd3ee9f107ab965dc7d4986f23eb71d616ebfe6bfe0a6c1ac5dc1718acee17c9a174",
              None),
             ("Invalid element (0) in commit",
              "0200" + "0c70519d874e3e4930a917cc5e17ea7a26028211159f217bab28b8d6c56691805e49f03249b2c6e22c7c9f86b30e04ccad2deedd5e5108ae07b737c00001c59cd0eb08b1dfc7f1b06a1542e2b6601a963c066e0c65940983a03917ae57a101ce84b5cbbc76ff33ebb990aac2e54aa0f0ab6ec0a58113d927683502b2cb2347d2" + "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              None),
             ("Invalid element (1) in commit",
              "0200" + "0c70519d874e3e4930a917cc5e17ea7a26028211159f217bab28b8d6c56691805e49f03249b2c6e22c7c9f86b30e04ccad2deedd5e5108ae07b737c00001c59cd0eb08b1dfc7f1b06a1542e2b6601a963c066e0c65940983a03917ae57a101ce84b5cbbc76ff33ebb990aac2e54aa0f0ab6ec0a58113d927683502b2cb2347d2" + "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
              None),
             ("Invalid element (> P) in commit",
              "0200" + "0c70519d874e3e4930a917cc5e17ea7a26028211159f217bab28b8d6c56691805e49f03249b2c6e22c7c9f86b30e04ccad2deedd5e5108ae07b737c00001c59cd0eb08b1dfc7f1b06a1542e2b6601a963c066e0c65940983a03917ae57a101ce84b5cbbc76ff33ebb990aac2e54aa0f0ab6ec0a58113d927683502b2cb2347d2" + "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
              None)]
    for (note, commit, confirm) in tests:
        logger.info(note)
        dev[0].scan_for_bss(bssid, freq=2412)
        hapd.set("ext_mgmt_frame_handling", "1")
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)

        logger.info("Commit")
        req = ext_rx_mgmt(hapd, 11, "commit")

        payload = binascii.unhexlify("030001000000" + commit)
        ext_tx_mgmt(hapd, req, payload)

        if confirm:
            logger.info("Confirm")
            req = ext_rx_mgmt(hapd, 11, "confirm")
            payload = binascii.unhexlify("030002000000" + confirm)
            ext_tx_mgmt(hapd, req, payload)

        time.sleep(0.1)
        dev[0].request("REMOVE_NETWORK all")
        hapd.set("ext_mgmt_frame_handling", "0")
        hapd.dump_monitor()


def test_sae_proto_commit_delayed(dev, apdev):
    """SAE protocol testing - Commit delayed"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "19")

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    logger.info("Commit")
    req = ext_rx_mgmt(hapd, 11, "commit")

    hapd.dump_monitor()
    time.sleep(2.5)
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Commit/Confirm")
    for i in range(0, 10):
        req = hapd.mgmt_rx()
        if req is None:
            raise Exception("MGMT RX wait timed out (confirm)")
        if req['subtype'] == 11:
            trans, = struct.unpack('<H', req['payload'][2:4])
            if trans == 1:
                logger.info("Extra Commit")
                hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
                continue
            break
        req = None
    if not req:
        raise Exception("Authentication frame (confirm) not received")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Association Request")
    req = ext_rx_mgmt(hapd, 0, "AssocReq")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("Management frame TX status not reported (1)")
    if "stype=1 ok=1" not in ev:
        raise Exception("Unexpected management frame TX status (1): " + ev)
    cmd = "MGMT_TX_STATUS_PROCESS %s" % (" ".join(ev.split(' ')[1:4]))
    if "OK" not in hapd.request(cmd):
        raise Exception("MGMT_TX_STATUS_PROCESS failed")

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].wait_connected()

def test_sae_proto_commit_replay(dev, apdev):
    """SAE protocol testing - Commit replay"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "19")

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    logger.info("Commit")
    req = ext_rx_mgmt(hapd, 11, "commit")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    logger.info("Replay Commit")
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Confirm")
    for i in range(0, 10):
        req = hapd.mgmt_rx()
        if req is None:
            raise Exception("MGMT RX wait timed out (confirm)")
        if req['subtype'] == 11:
            trans, = struct.unpack('<H', req['payload'][2:4])
            if trans == 1:
                logger.info("Extra Commit")
                hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
                continue
            break
        req = None
    if not req:
        raise Exception("Authentication frame (confirm) not received")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Association Request")
    req = ext_rx_mgmt(hapd, 0, "AssocReq")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    for i in range(0, 10):
        ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
        if ev is None:
            raise Exception("Management frame TX status not reported (1)")
        if "stype=11 ok=1" in ev:
            continue
        if "stype=12 ok=1" in ev:
            continue
        if "stype=1 ok=1" not in ev:
            raise Exception("Unexpected management frame TX status (1): " + ev)
        cmd = "MGMT_TX_STATUS_PROCESS %s" % (" ".join(ev.split(' ')[1:4]))
        if "OK" not in hapd.request(cmd):
            raise Exception("MGMT_TX_STATUS_PROCESS failed")
        break

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].wait_connected()

def test_sae_proto_confirm_replay(dev, apdev):
    """SAE protocol testing - Confirm replay"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "19")

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    logger.info("Commit")
    req = ext_rx_mgmt(hapd, 11, "commit")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Confirm")
    req = ext_rx_mgmt(hapd, 11, "confirm")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Replay Confirm")
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Association Request")
    req = ext_rx_mgmt(hapd, 0, "AssocReq")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("Management frame TX status not reported (1)")
    if "stype=1 ok=1" not in ev:
        raise Exception("Unexpected management frame TX status (1): " + ev)
    cmd = "MGMT_TX_STATUS_PROCESS %s" % (" ".join(ev.split(' ')[1:4]))
    if "OK" not in hapd.request(cmd):
        raise Exception("MGMT_TX_STATUS_PROCESS failed")

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].wait_connected()

def sae_proto_accepted(dev, apdev):
    # Complete SAE authentication and return the Association Request frame
    # without having delivered it to hostapd
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "19")
    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    rx_process_frame(hapd, ext_rx_mgmt(hapd, 11, "commit")['frame'])
    rx_process_frame(hapd, ext_rx_mgmt(hapd, 11, "confirm")['frame'])
    return hapd, ext_rx_mgmt(hapd, 0, "AssocReq")['frame']

def test_sae_proto_commit_after_accept(dev, apdev):
    """SAE protocol testing - New Commit between Confirm and association"""
    hapd, assoc_req = sae_proto_accepted(dev, apdev)
    addr = dev[0].own_addr()

    # Another SAE exchange is started, but not completed
    scalar = "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03"
    element_x = "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728d"
    element_y = "d3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8"
    status, data = sae_rx_auth(hapd, addr.replace(':', ''), 1, 0,
                               "1300" + scalar + element_x + element_y)
    if status != 0:
        raise Exception("Unexpected response to Commit: status=%d" % status)

    status, resp = rx_process_assoc_req(hapd, addr, assoc_req)
    if status == 0:
        raise Exception("Association accepted without completed SAE authentication")

    # The STA tries again and that is expected to succeed
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].wait_connected(timeout=30)

def test_sae_proto_invalid_confirm_after_accept(dev, apdev):
    """SAE protocol testing - Invalid Confirm in Accepted state"""
    hapd, assoc_req = sae_proto_accepted(dev, apdev)
    addr = dev[0].own_addr()

    # Incremented send-confirm, but incorrect confirm value
    hapd.dump_monitor()
    bssid = hapd.own_addr().replace(':', '')
    frame = "b0003a01" + bssid + addr.replace(':', '') + bssid + "1000"
    frame += "030002000000" + "0500" + 32 * "11"
    rx_process_frame(hapd, binascii.unhexlify(frame))
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=0.5)
    if ev is not None:
        raise Exception("Invalid Confirm not silently discarded: " + ev)

    status, resp = rx_process_assoc_req(hapd, addr, assoc_req)
    if status != 0:
        raise Exception("Association rejected: status=%d" % status)
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].wait_connected()

def run_sae_proto_rejected_after_accept(dev, apdev, trans, status, payload,
                                        resp_status=None):
    hapd, assoc_req = sae_proto_accepted(dev, apdev)
    addr = dev[0].own_addr()
    bssid = hapd.own_addr().replace(':', '')
    cmd = ['iw', 'dev', hapd.ifname, 'station', 'get', addr]

    res, out = hapd.cmd_execute(cmd)
    if res != 0:
        raise Exception("STA not in the driver after SAE authentication: " + out)

    hapd.dump_monitor()
    frame = binascii.unhexlify("b0003a01" + bssid + addr.replace(':', '') +
                               bssid + "1000")
    frame += struct.pack('<HHH', 3, trans, status) + binascii.unhexlify(payload)
    rx_process_frame(hapd, frame)
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=0.5)
    if resp_status is None:
        if ev is not None:
            raise Exception("Frame not silently discarded: " + ev)
    else:
        if ev is None:
            raise Exception("No response to the frame")
        resp = binascii.unhexlify(ev.split(' ')[3].split('=')[1])
        val = struct.unpack('<HHH', resp[24:30])
        if val != (3, trans, resp_status):
            raise Exception("Unexpected response: " + str(val))
        if "OK" not in hapd.request("MGMT_TX_STATUS_PROCESS " + " ".join(ev.split(' ')[1:4])):
            raise Exception("MGMT_TX_STATUS_PROCESS failed")

    res, out = hapd.cmd_execute(cmd)
    if res != 0:
        raise Exception("STA removed from the driver: " + out)

    status, resp = rx_process_assoc_req(hapd, addr, assoc_req)
    if status != 0:
        raise Exception("Association rejected: status=%d" % status)
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].wait_connected()

def test_sae_proto_commit_failure_after_accept(dev, apdev):
    """SAE protocol testing - Commit with failure status in Accepted state"""
    run_sae_proto_rejected_after_accept(dev, apdev, 1, 1, "")

def test_sae_proto_truncated_commit_after_accept(dev, apdev):
    """SAE protocol testing - Truncated Commit in Accepted state"""
    run_sae_proto_rejected_after_accept(dev, apdev, 1, 0, "1300",
                                        resp_status=1)

def test_sae_proto_confirm_failure_after_accept(dev, apdev):
    """SAE protocol testing - Confirm with failure status in Accepted state"""
    run_sae_proto_rejected_after_accept(dev, apdev, 2, 1, "")

def test_sae_proto_short_confirm_after_accept(dev, apdev):
    """SAE protocol testing - Too short Confirm in Accepted state"""
    run_sae_proto_rejected_after_accept(dev, apdev, 2, 0, "05")

def sae_log_value(log, name):
    val = re.findall(re.escape(name) + r" - hexdump\(len=\d+\): ([0-9a-f ]+)",
                     log)
    if not val:
        raise Exception("Could not find '%s' from hostapd debug log" % name)
    return binascii.unhexlify(val[-1].replace(' ', ''))

def test_sae_proto_confirm_retry_after_accept(dev, apdev, params):
    """SAE protocol testing - Retransmitted Confirm in Accepted state"""
    hapd, assoc_req = sae_proto_accepted(dev, apdev)
    addr = dev[0].own_addr().replace(':', '')
    bssid = hapd.own_addr().replace(':', '')

    # Build the Confirm messages that a STA would send if it did not receive
    # the Confirm message from the AP. The needed values from the accepted
    # exchange are available in the hostapd debug log.
    with open(os.path.join(params['logdir'], 'hostapd'),
              errors='replace') as f:
        log = f.read()
    kck = sae_log_value(log, "SAE: KCK")
    data = b''
    for name in ["Peer", "own"]:
        for val in ["scalar", "element(x)", "element(y)"]:
            data += sae_log_value(log, "SAE: %s commit-%s" % (name, val))

    hdr = binascii.unhexlify("b0003a01" + bssid + addr + bssid + "1000" +
                             "030002000000")
    for i in range(2, 4):
        send_confirm = struct.pack('<H', i)
        confirm = hmac.new(kck, send_confirm + data, hashlib.sha256).digest()
        hapd.dump_monitor()
        rx_process_frame(hapd, hdr + send_confirm + confirm)
        ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=1)
        if ev is None:
            raise Exception("No reply to retransmitted Confirm %d" % i)
        resp = binascii.unhexlify(ev.split(' ')[3].split('=')[1])
        alg, trans, status = struct.unpack('<HHH', resp[24:30])
        if alg != 3 or trans != 2 or status != 0:
            raise Exception("Unexpected reply to retransmitted Confirm %d: alg=%d trans=%d status=%d" % (i, alg, trans, status))

    # The STA starts new SAE authentication with the same group while the AP
    # still has the STA entry in Accepted state
    dev[0].request("DISCONNECT")
    hapd.dump_monitor()
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].request("PMKSA_FLUSH")
    dev[0].dump_monitor()
    dev[0].request("RECONNECT")
    dev[0].wait_connected()

def test_sae_proto_hostapd(dev, apdev):
    """SAE protocol testing with hostapd"""
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19 65535"
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")
    bssid = hapd.own_addr().replace(':', '')
    addr = "020000000000"
    addr2 = "020000000001"
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    hdr2 = "b0003a01" + bssid + addr2 + bssid + "1000"
    group = "1300"
    scalar = "f7df19f4a7fef1d3b895ea1de150b7c5a7a705c8ebb31a52b623e0057908bd93"
    element_x = "21931572027f2e953e2a49fab3d992944102cc95aa19515fc068b394fb25ae3c"
    element_y = "cb4eeb94d7b0b789abfdb73a67ab9d6d5efa94dd553e0e724a6289821cbce530"
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar + element_x + element_y)
    # "SAE: Not enough data for scalar"
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar[:-2])
    # "SAE: Do not allow group to be changed"
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + "ffff" + scalar[:-2])
    # "SAE: Unsupported Finite Cyclic Group 65535"
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr2 + "030001000000" + "ffff" + scalar[:-2])

def test_sae_proto_hostapd_ecc(dev, apdev):
    """SAE protocol testing with hostapd (ECC)"""
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="foofoofoo")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19"
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")
    bssid = hapd.own_addr().replace(':', '')
    addr = "020000000000"
    addr2 = "020000000001"
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    hdr2 = "b0003a01" + bssid + addr2 + bssid + "1000"
    group = "1300"
    scalar = "9e9a959bf2dda875a4a29ce9b2afef46f2d83060930124cd9e39ddce798cd69a"
    element_x = "dfc55fd8622b91d362f4d1fc9646474d7fba0ff7cce6ca58b8e96a931e070220"
    element_y = "dac8a4e80724f167c1349cc9e1f9dd82a7c77b29d49789b63b72b4c849301a28"
    # sae_parse_commit_element_ecc() failure to parse peer element
    # (depending on crypto library, either crypto_ec_point_from_bin() failure
    # or crypto_ec_point_is_on_curve() returning 0)
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar + element_x + element_y)
    # Unexpected continuation of the connection attempt with confirm
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030002000000" + "0000" + "fd7b081ff4e8676f03612a4140eedcd3c179ab3a13b93863c6f7ca451340b9ae")

def test_sae_proto_hostapd_ffc(dev, apdev):
    """SAE protocol testing with hostapd (FFC)"""
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="foofoofoo")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "22"
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")
    bssid = hapd.own_addr().replace(':', '')
    addr = "020000000000"
    addr2 = "020000000001"
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    hdr2 = "b0003a01" + bssid + addr2 + bssid + "1000"
    group = "1600"
    scalar = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000044cc46a73c07ef479dc66ec1f5e8ccf25131fa40"
    element = "0f1d67025e12fc874cf718c35b19d1ab2db858215623f1ce661cbd1d7b1d7a09ceda7dba46866cf37044259b5cac4db15e7feb778edc8098854b93a84347c1850c02ee4d7dac46db79c477c731085d5b39f56803cda1eeac4a2fbbccb9a546379e258c00ebe93dfdd0a34cf8ce5c55cf905a89564a590b7e159fb89198e9d5cd"
    # sae_parse_commit_element_ffc() failure to parse peer element
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar + element)
    # Unexpected continuation of the connection attempt with confirm
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030002000000" + "0000" + "fd7b081ff4e8676f03612a4140eedcd3c179ab3a13b93863c6f7ca451340b9ae")

def sae_start_ap(apdev, sae_pwe):
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="foofoofoo")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19"
    params['sae_pwe'] = str(sae_pwe)
    return hostapd.add_ap(apdev, params)

def check_commit_status(hapd, use_status, expect_status):
    hapd.set("ext_mgmt_frame_handling", "1")
    bssid = hapd.own_addr().replace(':', '')
    addr = "020000000000"
    addr2 = "020000000001"
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    hdr2 = "b0003a01" + bssid + addr2 + bssid + "1000"
    group = "1300"
    scalar = "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03"
    element_x = "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728d"
    element_y = "d3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8"
    status = binascii.hexlify(struct.pack('<H', use_status)).decode()
    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "03000100" + status + group + scalar + element_x + element_y)
    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev:
        msg = ev.split(' ')[3].split('=')[1]
        if not msg.startswith("b0"):
            ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("MGMT-TX-STATUS not seen")
    msg = ev.split(' ')[3].split('=')[1]
    body = msg[2 * 24:]
    status, = struct.unpack('<H', binascii.unhexlify(body[8:12]))
    if status != expect_status:
        raise Exception("Unexpected status code: %d" % status)

def test_sae_proto_hostapd_status_126(dev, apdev):
    """SAE protocol testing with hostapd (status code 126)"""
    hapd = sae_start_ap(apdev[0], 0)
    check_commit_status(hapd, 126, 1)
    check_commit_status(hapd, 0, 0)

def test_sae_proto_hostapd_status_127(dev, apdev):
    """SAE protocol testing with hostapd (status code 127)"""
    hapd = sae_start_ap(apdev[0], 2)
    check_commit_status(hapd, 127, 1)
    check_commit_status(hapd, 0, 0)

def sae_rx_auth(hapd, addr, transaction, status, payload):
    hapd.dump_monitor()
    bssid = hapd.own_addr().replace(':', '')
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    auth = binascii.hexlify(struct.pack('<HHH', 3, transaction, status)).decode()
    if "OK" not in hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + auth + payload):
        raise Exception("MGMT_RX_PROCESS failed")

    # Return Status Code and the following fields from the response
    while True:
        ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
        if ev is None:
            raise Exception("No response to SAE authentication frame")
        msg = ev.split(' ')[3].split('=')[1]
        if msg.startswith("b0") and msg[8:20] == addr:
            break
    alg, trans, status = struct.unpack('<HHH', binascii.unhexlify(msg[48:60]))
    if alg != 3 or trans != transaction:
        raise Exception("Unexpected response to SAE authentication frame: " + msg)
    return status, msg[60:]

def rx_process_frame(hapd, frame):
    if "OK" not in hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(frame).decode()):
        raise Exception("MGMT_RX_PROCESS failed")

def rx_process_assoc_req(hapd, addr, frame):
    # Deliver an Association Request frame to hostapd and return the Status
    # Code and the Association Response frame
    hapd.dump_monitor()
    rx_process_frame(hapd, frame)
    while True:
        ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
        if ev is None:
            raise Exception("No response to Association Request frame")
        resp = binascii.unhexlify(ev.split(' ')[3].split('=')[1])
        if resp[0] == 0x10 and binascii.hexlify(resp[4:10]).decode() == addr.replace(':', ''):
            break
    cmd = "MGMT_TX_STATUS_PROCESS %s" % (" ".join(ev.split(' ')[1:4]))
    if "OK" not in hapd.request(cmd):
        raise Exception("MGMT_TX_STATUS_PROCESS failed")
    status, = struct.unpack('<H', resp[26:28])
    return status, resp

def run_sae_proto_hostapd_group_0(dev, apdev, sae_pwe, sae_groups):
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="foofoofoo")
    params['wpa_key_mgmt'] = 'SAE'
    params['ieee80211w'] = '2'
    params['sae_pwe'] = str(sae_pwe)
    if sae_groups:
        params['sae_groups'] = sae_groups
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")
    success = 126 if sae_pwe == 1 else 0
    addr = "020000000000"
    addr2 = "020000000001"
    scalar = "033d3635b39666ed427fd4a3e7d37acec2810afeaf1687f746a14163ff0e6d03"
    element_x = "559cb8928db4ce4e3cbd6555e837591995e5ebe503ef36b503d9ca519d63728d"
    element_y = "d3c7c676b8e8081831b6bc3a64bdf136061a7de175e17d1965bfa41983ed02f8"
    commit = scalar + element_x + element_y

    def check_group_0(sta, payload):
        status, data = sae_rx_auth(hapd, sta, 1, success, "0000" + payload)
        # Unsupported finite cyclic group and the rejected group
        if status != 77 or data != "0000":
            raise Exception("Unexpected response to group 0: status=%d data=%s" % (status, data))

    def check_valid(sta):
        status, data = sae_rx_auth(hapd, sta, 1, success, "1300" + commit)
        if status != success or not data.startswith("1300"):
            raise Exception("Unexpected response to valid commit: status=%d data=%s" % (status, data))

    # No group has been selected for the STA
    check_group_0(addr, commit)
    check_group_0(addr, "")
    # Unexpected continuation with confirm
    status, data = sae_rx_auth(hapd, addr, 2, 0, "0000" + 32 * "11")
    if status == 0:
        raise Exception("Confirm accepted after group 0")
    # The same STA can continue with an enabled group
    check_valid(addr)

    # Group 0 after a valid commit
    check_valid(addr2)
    check_group_0(addr2, commit)
    check_valid(addr2)

    # hostapd continues to work with other STAs
    hapd.set("ext_mgmt_frame_handling", "0")
    try:
        dev[0].set("sae_groups", "")
        dev[0].set("sae_pwe", str(sae_pwe))
        dev[0].connect("test-sae", psk="foofoofoo", key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412")
        hapd.wait_sta()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_proto_hostapd_group_0(dev, apdev):
    """SAE protocol testing with hostapd (STA using group 0)"""
    check_sae_capab(dev[0])
    run_sae_proto_hostapd_group_0(dev, apdev, 0, None)

def test_sae_proto_hostapd_group_0_h2e(dev, apdev):
    """SAE protocol testing with hostapd (STA using group 0 with H2E)"""
    check_sae_capab(dev[0])
    run_sae_proto_hostapd_group_0(dev, apdev, 1, "19 20")

def test_sae_proto_hostapd_valid_commit_after_fail(dev, apdev):
    """SAE protocol testing with hostapd and valid commit after failed one"""
    params = hostapd.wpa2_params(ssid="test-sae")
    params['sae_password'] = ["foofoofoo", "another|id=pw id"]
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19"
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_mgmt_frame_handling", "1")
    bssid = hapd.own_addr().replace(':', '')
    addr = "020000000000"
    addr2 = "020000000001"
    hdr = "b0003a01" + bssid + addr + bssid + "1000"
    hdr2 = "b0003a01" + bssid + addr2 + bssid + "1000"
    group = "1300"
    scalar = "f7df19f4a7fef1d3b895ea1de150b7c5a7a705c8ebb31a52b623e0057908bd93"
    element_x = "21931572027f2e953e2a49fab3d992944102cc95aa19515fc068b394fb25ae3c"
    element_y = "cb4eeb94d7b0b789abfdb73a67ab9d6d5efa94dd553e0e724a6289821cbce530"
    pw_id = "ff022130"

    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar + element_x + element_y + pw_id)
    ev = hapd.wait_event(['MGMT-TX-STATUS'], timeout=1)
    buf = ev.split(' ')[3].split('=')[1]
    # Check for status = Unknown Password ID
    if buf[48:] != '0300' + '0100' + '7b00':
        raise Exception("Unexpected response to SAE commit with unknown password id: " + buf)

    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + hdr + "030001000000" + group + scalar + element_x + element_y)

    ev = hapd.wait_event(['MGMT-TX-STATUS'], timeout=1)
    if ev is None:
        raise Exception("No response to valid SAE commit")
    buf = ev.split(' ')[3].split('=')[1]
    # Check for status = Success
    payload = buf[48:]
    if payload[8:12] != '0000':
        raise Exception("Unexpected Status Code for valid SAE commit: " + buf)

@remote_compatible
def test_sae_no_ffc_by_default(dev, apdev):
    """SAE and default groups rejecting FFC"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "15 16")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", scan_freq="2412",
                   wait_connect=False)
    ev = dev[0].wait_event(["SME: Trying to authenticate"], timeout=3)
    if ev is None:
        raise Exception("Did not try to authenticate")
    ev = dev[0].wait_event(["SME: Trying to authenticate"], timeout=3)
    if ev is None:
        raise Exception("Did not try to authenticate (2)")
    dev[0].request("REMOVE_NETWORK all")

def sae_reflection_attack(apdev, dev, group):
    check_sae_capab(dev)
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="no-knowledge-of-passphrase")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev, params)
    bssid = apdev['bssid']

    dev.scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")

    dev.set("sae_groups", "%d" % group)
    dev.connect("test-sae", psk="reflection-attack", key_mgmt="SAE",
                scan_freq="2412", wait_connect=False)

    # Commit
    req = ext_rx_mgmt(hapd, 11, "commit")
    ext_tx_mgmt(hapd, req, req['payload'])

    # Confirm
    req = hapd.mgmt_rx(timeout=0.5)
    if req is not None:
        if req['subtype'] == 11:
            raise Exception("Unexpected Authentication frame seen")

@remote_compatible
def test_sae_reflection_attack_ecc(dev, apdev):
    """SAE reflection attack (ECC)"""
    sae_reflection_attack(apdev[0], dev[0], 19)

@remote_compatible
def test_sae_reflection_attack_ffc(dev, apdev):
    """SAE reflection attack (FFC)"""
    sae_reflection_attack(apdev[0], dev[0], 15)

def sae_reflection_attack_internal(apdev, dev, group):
    check_sae_capab(dev)
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="no-knowledge-of-passphrase")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_reflection_attack'] = '1'
    hapd = hostapd.add_ap(apdev, params)
    bssid = apdev['bssid']

    dev.scan_for_bss(bssid, freq=2412)
    dev.set("sae_groups", "%d" % group)
    dev.connect("test-sae", psk="reflection-attack", key_mgmt="SAE",
                scan_freq="2412", wait_connect=False)
    ev = dev.wait_event(["SME: Trying to authenticate"], timeout=10)
    if ev is None:
        raise Exception("No authentication attempt seen")
    ev = dev.wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

@remote_compatible
def test_sae_reflection_attack_ecc_internal(dev, apdev):
    """SAE reflection attack (ECC) - internal"""
    sae_reflection_attack_internal(apdev[0], dev[0], 19)

@remote_compatible
def test_sae_reflection_attack_ffc_internal(dev, apdev):
    """SAE reflection attack (FFC) - internal"""
    sae_reflection_attack_internal(apdev[0], dev[0], 15)

@remote_compatible
def test_sae_commit_override(dev, apdev):
    """SAE commit override (hostapd)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_commit_override'] = '13ffbad00d215867a7c5ff37d87bb9bdb7cb116e520f71e8d7a794ca2606d537ddc6c099c40e7a25372b80a8fd443cd7dd222c8ea21b8ef372d4b3e316c26a73fd999cc79ad483eb826e7b3893ea332da68fa13224bcdeb4fb18b0584dd100a2c514'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

@remote_compatible
def test_sae_commit_override2(dev, apdev):
    """SAE commit override (wpa_supplicant)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].set('sae_commit_override', '13ffbad00d215867a7c5ff37d87bb9bdb7cb116e520f71e8d7a794ca2606d537ddc6c099c40e7a25372b80a8fd443cd7dd222c8ea21b8ef372d4b3e316c26a73fd999cc79ad483eb826e7b3893ea332da68fa13224bcdeb4fb18b0584dd100a2c514')
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

def test_sae_commit_invalid_scalar_element_ap(dev, apdev):
    """SAE commit invalid scalar/element from AP"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_commit_override'] = '1300' + 96*'00'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

def test_sae_commit_invalid_element_ap(dev, apdev):
    """SAE commit invalid element from AP"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_commit_override'] = '1300' + 31*'00' + '02' + 64*'00'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

def test_sae_commit_invalid_scalar_element_sta(dev, apdev):
    """SAE commit invalid scalar/element from STA"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].set('sae_commit_override', '1300' + 96*'00')
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

def test_sae_commit_invalid_element_sta(dev, apdev):
    """SAE commit invalid element from STA"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].set('sae_commit_override', '1300' + 31*'00' + '02' + 64*'00')
    dev[0].connect("test-sae", psk="test-sae", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected connection")

@remote_compatible
def test_sae_anti_clogging_proto(dev, apdev):
    """SAE anti clogging protocol testing"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="no-knowledge-of-passphrase")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")

    dev[0].connect("test-sae", psk="anti-cloggign", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    # Commit
    req = ext_rx_mgmt(hapd, 11, "commit")
    payload = binascii.unhexlify("030001004c00" + "ffff00")
    ext_tx_mgmt(hapd, req, payload)

    # Confirm (not received due to DH group being rejected)
    req = hapd.mgmt_rx(timeout=0.5)
    if req is not None:
        if req['subtype'] == 11:
            raise Exception("Unexpected Authentication frame seen")

@remote_compatible
def test_sae_no_random(dev, apdev):
    """SAE and no random numbers available"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    tests = [(1, "os_get_random;sae_derive_pwe_ecc")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412")
            dev[0].request("REMOVE_NETWORK all")
            dev[0].wait_disconnected()

@remote_compatible
def test_sae_pwe_failure(dev, apdev):
    """SAE and pwe failure"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '19 15'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "19")
    with fail_test(dev[0], 1, "hmac_sha256_vector;sae_derive_pwe_ecc"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()
    with fail_test(dev[0], 1, "sae_test_pwd_seed_ecc"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

    dev[0].set("sae_groups", "15")
    with fail_test(dev[0], 1, "hmac_sha256_vector;sae_derive_pwe_ffc"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

    dev[0].set("sae_groups", "15")
    with fail_test(dev[0], 1, "sae_test_pwd_seed_ffc"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()
    with fail_test(dev[0], 2, "sae_test_pwd_seed_ffc"):
        dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()

@remote_compatible
def test_sae_bignum_failure(dev, apdev):
    """SAE and bignum failure"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '19 15 22'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "19")
    tests = [(1, "crypto_bignum_init_set;dragonfly_get_rand_1_to_p_1"),
             (1, "crypto_bignum_init;dragonfly_is_quadratic_residue_blind"),
             (1, "crypto_bignum_mulmod;dragonfly_is_quadratic_residue_blind"),
             (2, "crypto_bignum_mulmod;dragonfly_is_quadratic_residue_blind"),
             (3, "crypto_bignum_mulmod;dragonfly_is_quadratic_residue_blind"),
             (1, "crypto_bignum_legendre;dragonfly_is_quadratic_residue_blind"),
             (1, "crypto_bignum_init_set;sae_test_pwd_seed_ecc"),
             (1, "crypto_ec_point_compute_y_sqr;sae_test_pwd_seed_ecc"),
             (1, "crypto_bignum_to_bin;sae_derive_pwe_ecc"),
             (1, "crypto_ec_point_compute_y_sqr;sae_derive_pwe_ecc"),
             (1, "crypto_ec_point_init;sae_derive_commit_element_ecc"),
             (1, "crypto_ec_point_mul;sae_derive_commit_element_ecc"),
             (1, "crypto_ec_point_invert;sae_derive_commit_element_ecc"),
             (1, "crypto_bignum_init;=sae_derive_commit"),
             (1, "crypto_ec_point_init;sae_derive_k_ecc"),
             (1, "crypto_ec_point_mul;sae_derive_k_ecc"),
             (1, "crypto_ec_point_add;sae_derive_k_ecc"),
             (2, "crypto_ec_point_mul;sae_derive_k_ecc"),
             (1, "crypto_ec_point_to_bin;sae_derive_k_ecc"),
             (1, "crypto_bignum_legendre;dragonfly_get_random_qr_qnr"),
             (1, "sha256_prf_bits;sae_derive_keys"),
             (1, "crypto_bignum_init;sae_derive_keys"),
             (1, "crypto_bignum_init_set;sae_parse_commit_scalar"),
             (1, "crypto_bignum_to_bin;sae_parse_commit_element_ecc"),
             (1, "crypto_ec_point_from_bin;sae_parse_commit_element_ecc")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            hapd.request("NOTE STA failure testing %d:%s" % (count, func))
            dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412", wait_connect=False)
            wait_fail_trigger(dev[0], "GET_FAIL", timeout=0.1)
            dev[0].request("REMOVE_NETWORK all")
            dev[0].dump_monitor()
            hapd.dump_monitor()

    dev[0].set("sae_groups", "15")
    tests = [(1, "crypto_bignum_init_set;sae_set_group"),
             (2, "crypto_bignum_init_set;sae_set_group"),
             (1, "crypto_bignum_init;sae_derive_commit"),
             (2, "crypto_bignum_init;sae_derive_commit"),
             (1, "crypto_bignum_init_set;sae_test_pwd_seed_ffc"),
             (1, "crypto_bignum_exptmod;sae_test_pwd_seed_ffc"),
             (1, "crypto_bignum_init;sae_derive_pwe_ffc"),
             (1, "crypto_bignum_init;sae_derive_commit_element_ffc"),
             (1, "crypto_bignum_exptmod;sae_derive_commit_element_ffc"),
             (1, "crypto_bignum_inverse;sae_derive_commit_element_ffc"),
             (1, "crypto_bignum_init;sae_derive_k_ffc"),
             (1, "crypto_bignum_exptmod;sae_derive_k_ffc"),
             (1, "crypto_bignum_mulmod;sae_derive_k_ffc"),
             (2, "crypto_bignum_exptmod;sae_derive_k_ffc"),
             (1, "crypto_bignum_to_bin;sae_derive_k_ffc"),
             (1, "crypto_bignum_init_set;sae_parse_commit_element_ffc"),
             (1, "crypto_bignum_init;sae_parse_commit_element_ffc"),
             (2, "crypto_bignum_init_set;sae_parse_commit_element_ffc"),
             (1, "crypto_bignum_exptmod;sae_parse_commit_element_ffc")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            hapd.request("NOTE STA failure testing %d:%s" % (count, func))
            dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412", wait_connect=False)
            wait_fail_trigger(dev[0], "GET_FAIL", timeout=0.1)
            dev[0].request("REMOVE_NETWORK all")
            dev[0].dump_monitor()
            hapd.dump_monitor()

def test_sae_bignum_failure_unsafe_group(dev, apdev):
    """SAE and bignum failure unsafe group"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '22'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "22")
    tests = [(1, "crypto_bignum_init_set;sae_test_pwd_seed_ffc"),
             (1, "crypto_bignum_sub;sae_test_pwd_seed_ffc"),
             (1, "crypto_bignum_div;sae_test_pwd_seed_ffc")]
    for count, func in tests:
        with fail_test(dev[0], count, func):
            hapd.request("NOTE STA failure testing %d:%s" % (count, func))
            dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412", wait_connect=False)
            wait_fail_trigger(dev[0], "GET_FAIL")
            dev[0].request("REMOVE_NETWORK all")
            dev[0].dump_monitor()
            hapd.dump_monitor()

def test_sae_invalid_anti_clogging_token_req(dev, apdev):
    """SAE and invalid anti-clogging token request"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    # Beacon more frequently since Probe Request frames are practically ignored
    # in this test setup (ext_mgmt_frame_handled=1 on hostapd side) and
    # wpa_supplicant scans may end up getting ignored if no new results are
    # available due to the missing Probe Response frames.
    params['beacon_int'] = '20'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "19")
    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["SME: Trying to authenticate"])
    if ev is None:
        raise Exception("No authentication attempt seen (1)")
    dev[0].dump_monitor()

    req = ext_rx_mgmt(hapd, 11, "commit")
    payload = binascii.unhexlify("030001004c0013")
    ext_tx_mgmt(hapd, req, payload)

    ev = dev[0].wait_event(["SME: Trying to authenticate"])
    if ev is None:
        raise Exception("No authentication attempt seen (2)")
    dev[0].dump_monitor()

    req = ext_rx_mgmt(hapd, 11, "commit (2)")
    payload = binascii.unhexlify("030001000100")
    ext_tx_mgmt(hapd, req, payload)

    ev = dev[0].wait_event(["SME: Trying to authenticate"])
    if ev is None:
        raise Exception("No authentication attempt seen (3)")
    dev[0].dump_monitor()

    dev[0].request("DISCONNECT")

def test_sae_password(dev, apdev):
    """SAE and sae_password in hostapd configuration"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_password'] = "sae-password"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="sae-password", key_mgmt="SAE",
                   scan_freq="2412")
    dev[1].connect("test-sae", psk="12345678", scan_freq="2412")
    dev[2].connect("test-sae", sae_password="sae-password", key_mgmt="SAE",
                   scan_freq="2412")

def test_sae_password_dynamic(dev, apdev):
    """SAE and password added dynamically"""
    check_sae_capab(dev[0])
    params = hostapd.wpa3_params(ssid="test-sae")
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        dev[0].connect("test-sae", sae_password="password", key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["EVENT-AUTH-REJECT"], timeout=10)
        if ev is None:
            raise Exception("Authentication was not rejected")
        hapd.set("sae_password", "password")
        dev[0].wait_connected()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_password_short(dev, apdev):
    """SAE and short password"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = "secret"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="secret", key_mgmt="SAE",
                   scan_freq="2412")

def test_sae_password_long(dev, apdev):
    """SAE and long password"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = 100*"A"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password=100*"A", key_mgmt="SAE",
                   scan_freq="2412")

def test_sae_password_multiple(dev, apdev):
    """SAE with multiple default password entries"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    check_sae_capab(dev[2])
    passwords = ["owner", "iot", "guest"]
    params = hostapd.wpa3_params(ssid="test-sae", password=passwords)
    params['sae_track_password'] = "10"
    params['sae_confirm_immediate'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    for i in range(3):
        dev[i].connect("test-sae", sae_password=passwords[i], key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412")

    for i in range(3):
        dev[i].request("DISCONNECT")
        dev[i].wait_disconnected()
    hapd.dump_monitor()

    for i in range(3):
        dev[i].request("RECONNECT")
        ev = dev[i].wait_event(["CTRL-EVENT-CONNECTED",
                                "PMKSA-CACHE-ADDED",
                                "CTRL-EVENT-AUTH-REJECT"], timeout=10)
        if "CTRL-EVENT-AUTH-REJECT" in ev:
            raise Exception("Unexpected authentication rejection")
        if "PMKSA-CACHE-ADDED" in ev:
            raise Exception("Unexpected new PMKSA entry")

    for i in range(3):
        dev[i].request("DISCONNECT")
        dev[i].wait_disconnected()
    hapd.dump_monitor()

    for i in range(3):
        dev[i].request("PMKSA_FLUSH")
        dev[i].request("RECONNECT")
        ev = dev[i].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-AUTH-REJECT"], timeout=10)
        if "CTRL-EVENT-AUTH-REJECT" in ev:
            raise Exception("Unexpected authentication rejection")

def test_sae_password_multiple_vlan(dev, apdev):
    """SAE with multiple default password entries and VLANs"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    check_sae_capab(dev[2])
    passwords = [("owner", 1), ("iot", 2), ("guest", 3)]
    pw = ['%s|vlanid=%d' % (x[0], x[1]) for x in passwords]
    params = hostapd.wpa3_params(ssid="test-sae", password=pw)
    params['sae_track_password'] = "10"
    params['sae_confirm_immediate'] = '1'
    params['dynamic_vlan'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    for i in range(3):
        dev[i].connect("test-sae", sae_password=passwords[i][0], key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412")
        ev = hapd.wait_sta(addr=dev[i].own_addr())
        vlanid = int(ev.split()[2].split('=')[1])
        if vlanid != passwords[i][1]:
            raise Exception("Unexpected VLANID for dev[%d]: %s" % (i, ev))

    for i in range(3):
        dev[i].request("DISCONNECT")
        dev[i].wait_disconnected()
    hapd.dump_monitor()

    for i in range(3):
        dev[i].request("RECONNECT")
        ev = dev[i].wait_event(["CTRL-EVENT-CONNECTED",
                                "PMKSA-CACHE-ADDED",
                                "CTRL-EVENT-AUTH-REJECT"], timeout=10)
        if "CTRL-EVENT-AUTH-REJECT" in ev:
            raise Exception("Unexpected authentication rejection")
        if "PMKSA-CACHE-ADDED" in ev:
            raise Exception("Unexpected new PMKSA entry")
        ev = hapd.wait_sta(addr=dev[i].own_addr())
        vlanid = int(ev.split()[2].split('=')[1])
        if vlanid != passwords[i][1]:
            raise Exception("Unexpected VLANID for dev[%d]: %s" % (i, ev))

    for i in range(3):
        dev[i].request("DISCONNECT")
        dev[i].wait_disconnected()
    hapd.dump_monitor()

    for i in range(3):
        dev[i].request("PMKSA_FLUSH")
        dev[i].request("RECONNECT")
        ev = dev[i].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-AUTH-REJECT"], timeout=10)
        if "CTRL-EVENT-AUTH-REJECT" in ev:
            raise Exception("Unexpected authentication rejection")
        ev = hapd.wait_sta(addr=dev[i].own_addr())
        vlanid = int(ev.split()[2].split('=')[1])
        if vlanid != passwords[i][1]:
            raise Exception("Unexpected VLANID for dev[%d]: %s" % (i, ev))

    for i in range(3):
        dev[i].request("DISCONNECT")
        dev[i].wait_disconnected()
    hapd.dump_monitor()

    hostapd.remove_bss(apdev[0])
    hapd = hostapd.add_ap(apdev[0], params)

    for i in range(3):
        res = hapd.request("SAE_PASSWORD_BIND %s %s" % (dev[i].own_addr(),
                                                        passwords[i][0]))
        if "OK" not in res:
            raise Exception("SAE_PASSWORD_BIND failed")
        dev[i].request("RECONNECT")
        ev = dev[i].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-AUTH-REJECT"], timeout=10)
        if "CTRL-EVENT-AUTH-REJECT" in ev:
            raise Exception("Unexpected authentication rejection")
        ev = hapd.wait_sta(addr=dev[i].own_addr())
        vlanid = int(ev.split()[2].split('=')[1])
        if vlanid != passwords[i][1]:
            raise Exception("Unexpected VLANID for dev[%d]: %s" % (i, ev))

def sae_password_multiple_vlan_ap(apdev, passwords):
    pw = ['%s|vlanid=%d' % (x[0], x[1]) for x in passwords]
    params = hostapd.wpa3_params(ssid="test-sae", password=pw)
    params['sae_track_password'] = "10"
    params['dynamic_vlan'] = '1'
    return hostapd.add_ap(apdev[0], params)

def sae_sta_vlanid(hapd, addr):
    ev = hapd.wait_sta(addr=addr)
    for val in ev.split():
        if val.startswith("vlanid="):
            return int(val.split('=')[1])
    return 0

def test_sae_password_multiple_change(dev, apdev):
    """SAE with multiple default password entries and STA changing password"""
    check_sae_capab(dev[0])
    passwords = [("owner", 1), ("guest", 2)]
    hapd = sae_password_multiple_vlan_ap(apdev, passwords)
    addr = dev[0].own_addr()

    for password, vlan in [("owner", 1), ("guest", 2), ("owner", 1)]:
        dev[0].connect("test-sae", sae_password=password, key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412", timeout=20)
        vlanid = sae_sta_vlanid(hapd, addr)
        if vlanid != vlan:
            raise Exception("Unexpected VLAN ID %d with password %s" %
                            (vlanid, password))
        dev[0].request("REMOVE_NETWORK all")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        hapd.dump_monitor()

def test_sae_password_multiple_wrong_vlan(dev, apdev):
    """SAE with multiple default password entries and VLAN after wrong password"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    passwords = [("owner", 1), ("guest", 2)]
    hapd = sae_password_multiple_vlan_ap(apdev, passwords)

    # Each STA fails with all passwords and then corrects its password
    # without leaving the AP, so that the AP still has the SAE state of the
    # failed attempts. One STA moves on to the password that the AP tried
    # first and the other one to the password that the AP tried last.
    for i in range(len(passwords)):
        password, vlan = passwords[i]
        id = dev[i].connect("test-sae", sae_password="wrong", key_mgmt="SAE",
                            ieee80211w="2", scan_freq="2412",
                            wait_connect=False)
        for j in range(len(passwords)):
            ev = dev[i].wait_event(["CTRL-EVENT-AUTH-REJECT",
                                    "CTRL-EVENT-CONNECTED"], timeout=15)
            if ev is None:
                raise Exception("Wrong password not rejected")
            if "CTRL-EVENT-CONNECTED" in ev:
                raise Exception("Unexpected connection with wrong password")

        dev[i].set_network_quoted(id, "sae_password", password)
        dev[i].select_network(id)
        dev[i].wait_connected(timeout=20,
                              error="No connection with password " + password)
        vlanid = sae_sta_vlanid(hapd, dev[i].own_addr())
        if vlanid != vlan:
            raise Exception("Unexpected VLAN ID %d with password %s" %
                            (vlanid, password))
        hapd.dump_monitor()

def run_sae_retry_other_params(dev, apdev, first, second, vlan, group=None):
    """Fail SAE authentication and retry with other parameters"""
    check_sae_capab(dev[0])
    pw = ['default|vlanid=1', 'secret2|vlanid=2|id=id2', 'secret3|id=id3']
    params = hostapd.wpa3_params(ssid="test-sae", password=pw)
    params['wpa_key_mgmt'] = 'SAE SAE-EXT-KEY'
    params['sae_pwe'] = '2'
    params['dynamic_vlan'] = '1'
    if group:
        params['sae_groups'] = group
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        if group:
            dev[0].set("sae_groups", group)
        dev[0].set("sae_pwe", "2")
        dev[0].connect("test-sae", ieee80211w="2", scan_freq="2412",
                       wait_connect=False, **first)
        ev = dev[0].wait_event(["CTRL-EVENT-AUTH-REJECT",
                                "CTRL-EVENT-CONNECTED"], timeout=15)
        if ev is None or "CTRL-EVENT-CONNECTED" in ev:
            raise Exception("Wrong password not rejected")
        dev[0].request("REMOVE_NETWORK all")
        dev[0].dump_monitor()

        # The AP still has the state from the first attempt
        dev[0].connect("test-sae", ieee80211w="2", scan_freq="2412", **second)
        vlanid = sae_sta_vlanid(hapd, dev[0].own_addr())
        if vlanid != vlan:
            raise Exception("Unexpected VLAN ID %d (expected %d)" %
                            (vlanid, vlan))
    finally:
        dev[0].set("sae_pwe", "0")
        dev[0].set("sae_groups", "")

def test_sae_retry_add_password_id(dev, apdev):
    """SAE retry with a password identifier after failure without one"""
    run_sae_retry_other_params(dev, apdev,
                               {'sae_password': 'wrong', 'key_mgmt': 'SAE'},
                               {'sae_password': 'secret2',
                                'sae_password_id': 'id2', 'key_mgmt': 'SAE'},
                               2)

def test_sae_retry_password_id_no_vlan(dev, apdev):
    """SAE retry with a password that does not have a VLAN ID"""
    run_sae_retry_other_params(dev, apdev,
                               {'sae_password': 'wrong', 'key_mgmt': 'SAE'},
                               {'sae_password': 'secret3',
                                'sae_password_id': 'id3', 'key_mgmt': 'SAE'},
                               0)

def test_sae_retry_other_password_id(dev, apdev):
    """SAE retry with another password identifier"""
    run_sae_retry_other_params(dev, apdev,
                               {'sae_password': 'wrong',
                                'sae_password_id': 'id2', 'key_mgmt': 'SAE'},
                               {'sae_password': 'secret3',
                                'sae_password_id': 'id3', 'key_mgmt': 'SAE'},
                               0)

def test_sae_retry_no_password_id(dev, apdev):
    """SAE retry without a password identifier"""
    run_sae_retry_other_params(dev, apdev,
                               {'sae_password': 'wrong',
                                'sae_password_id': 'id2', 'key_mgmt': 'SAE'},
                               {'sae_password': 'default', 'key_mgmt': 'SAE'},
                               1)

def test_sae_retry_other_akm(dev, apdev):
    """SAE retry with another AKM"""
    run_sae_retry_other_params(dev, apdev,
                               {'sae_password': 'wrong',
                                'key_mgmt': 'SAE-EXT-KEY'},
                               {'sae_password': 'default', 'key_mgmt': 'SAE'},
                               1, group="20")

def test_sae_connect_cmd(dev, apdev):
    """SAE with connect command"""
    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    wpas.interface_add("wlan5", drv_params="force_connect_cmd=1")
    check_sae_capab(wpas)
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    wpas.connect("test-sae", psk="12345678", key_mgmt="SAE",
                 scan_freq="2412", wait_connect=False)
    # mac80211_hwsim does not support SAE offload, so accept both a successful
    # connection and association rejection.
    ev = wpas.wait_event(["CTRL-EVENT-CONNECTED", "CTRL-EVENT-ASSOC-REJECT",
                          "Association request to the driver failed"],
                         timeout=15)
    if ev is None:
        raise Exception("No connection result reported")

def run_sae_password_id(dev, apdev, groups=None):
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    if groups:
        params['sae_groups'] = groups
    else:
        groups = ""
    params['sae_password'] = ['secret|mac=ff:ff:ff:ff:ff:ff|id=pw id',
                              'foo|mac=02:02:02:02:02:02',
                              'another secret|mac=ff:ff:ff:ff:ff:ff|id=' + 29*'A']
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", groups)
    dev[0].connect("test-sae", sae_password="secret", sae_password_id="pw id",
                   key_mgmt="SAE", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    # SAE Password Identifier element with the exact same length as the
    # optional Anti-Clogging Token field
    dev[0].connect("test-sae", sae_password="another secret",
                   sae_password_id=29*'A',
                   key_mgmt="SAE", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    dev[0].connect("test-sae", sae_password="secret", sae_password_id="unknown",
                   key_mgmt="SAE", scan_freq="2412", wait_connect=False)

    ev = dev[0].wait_event(["CTRL-EVENT-SAE-UNKNOWN-PASSWORD-IDENTIFIER"],
                           timeout=10)
    if ev is None:
        raise Exception("Unknown password identifier not reported")
    dev[0].request("REMOVE_NETWORK all")

def test_sae_password_id(dev, apdev):
    """SAE and password identifier"""
    run_sae_password_id(dev, apdev, "")

def test_sae_password_id_ecc(dev, apdev):
    """SAE and password identifier (ECC)"""
    run_sae_password_id(dev, apdev, "19")

def test_sae_password_id_ffc(dev, apdev):
    """SAE and password identifier (FFC)"""
    run_sae_password_id(dev, apdev, "15")

def test_sae_password_id_only(dev, apdev):
    """SAE and password identifier (exclusively)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="secret", sae_password_id="pw id",
                   key_mgmt="SAE", scan_freq="2412")

def test_sae_password_id_pwe_looping(dev, apdev):
    """SAE and password identifier with forced PWE looping"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = 'secret|id=pw id'
    params['sae_pwe'] = "3"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "3")
        dev[0].connect("test-sae", sae_password="secret",
                       sae_password_id="pw id",
                       key_mgmt="SAE", scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-SAE-UNKNOWN-PASSWORD-IDENTIFIER"],
                               timeout=10)
        dev[0].request("DISCONNECT")
        if ev is None:
            raise Exception("Unknown password identifier not reported")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_password_id_pwe_check_ap(dev, apdev):
    """SAE and password identifier with STA using unexpected PWE derivation"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "3")
        dev[0].connect("test-sae", sae_password="secret",
                       sae_password_id="pw id",
                       key_mgmt="SAE", scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=10)
        if ev is None or "CTRL-EVENT-SSID-TEMP-DISABLED" not in ev:
            raise Exception("Connection failure not reported")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_password_id_pwe_check_sta(dev, apdev):
    """SAE and password identifier with AP using unexpected PWE derivation"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "3"
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="secret",
                   sae_password_id="pw id",
                   key_mgmt="SAE", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-NETWORK-NOT-FOUND"], timeout=10)
    if ev is None or "CTRL-EVENT-NETWORK-NOT-FOUND" not in ev:
        raise Exception("Connection failure not reported")

def test_sae_forced_anti_clogging_pw_id(dev, apdev):
    """SAE anti clogging (forced and Password Identifier)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_anti_clogging_threshold'] = '0'
    params['sae_password'] = 'secret|id=' + 29*'A'
    hostapd.add_ap(apdev[0], params)
    for i in range(0, 2):
        dev[i].connect("test-sae", sae_password="secret",
                       sae_password_id=29*'A', key_mgmt="SAE", scan_freq="2412")

def test_sae_reauth(dev, apdev):
    """SAE reauthentication"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params["ieee80211w"] = "2"
    hapd = hostapd.add_ap(apdev[0], params)

    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        ieee80211w="2", scan_freq="2412")

    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected(timeout=10)
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].request("PMKSA_FLUSH")
    dev[0].request("REASSOCIATE")
    dev[0].wait_connected(timeout=10, error="Timeout on re-connection")

def test_sae_anti_clogging_during_attack(dev, apdev):
    """SAE anti clogging during an attack"""
    try:
        run_sae_anti_clogging_during_attack(dev, apdev)
    finally:
        stop_monitor(apdev[1]["ifname"])

def build_sae_commit(bssid, addr, group=21, token=None):
    if group == 19:
        scalar = binascii.unhexlify("7332d3ebff24804005ccd8c56141e3ed8d84f40638aa31cd2fac11d4d2e89e7b")
        element = binascii.unhexlify("954d0f4457066bff3168376a1d7174f4e66620d1792406f613055b98513a7f03a538c13dfbaf2029e2adc6aa96aa0ddcf08ac44887b02f004b7f29b9dbf4b7d9")
    elif group == 21:
        scalar = binascii.unhexlify("001eec673111b902f5c8a61c8cb4c1c4793031aeea8c8c319410903bc64bcbaea134ab01c4e016d51436f5b5426f7e2af635759a3033fb4031ea79f89a62a3e2f828")
        element = binascii.unhexlify("00580eb4b448ea600ea277d5e66e4ed37db82bb04ac90442e9c3727489f366ba4b82f0a472d02caf4cdd142e96baea5915d71374660ee23acbaca38cf3fe8c5fb94b01abbc5278121635d7c06911c5dad8f18d516e1fbe296c179b7c87a1dddfab393337d3d215ed333dd396da6d8f20f798c60d054f1093c24d9c2d98e15c030cc375f0")
        pass
    frame = binascii.unhexlify("b0003a01")
    frame += bssid + addr + bssid
    frame += binascii.unhexlify("1000")
    auth_alg = 3
    transact = 1
    status = 0
    frame += struct.pack("<HHHH", auth_alg, transact, status, group)
    if token:
        frame += token
    frame += scalar + element
    return frame

def sae_rx_commit_token_req(sock, radiotap, send_two=False):
    try:
        msg = sock.recv(1500)
    except TimeoutError:
        return False
    ver, pad, length, present = struct.unpack('<BBHL', msg[0:8])
    frame = msg[length:]
    if len(frame) < 4:
        return False
    fc, duration = struct.unpack('<HH', frame[0:4])
    if fc != 0xb0:
        return False
    frame = frame[4:]
    da = frame[0:6]
    if da[0] != 0xf2:
        return False
    sa = frame[6:12]
    bssid = frame[12:18]
    body = frame[20:]

    if len(body) < 8:
        return False
    alg, seq, status, group = struct.unpack('<HHHH', body[0:8])
    if alg != 3 or seq != 1 or status != 76:
        return False
    token = body[8:]

    frame = build_sae_commit(bssid, da, token=token)
    sock.send(radiotap + frame)
    if send_two:
        sock.send(radiotap + frame)
    return True

def run_sae_anti_clogging_during_attack(dev, apdev):
    check_sae_capab(dev[0])

    # Reset apdev[1] into known state before using it as monitor interface.
    # Issues were seen when the previous test case used it as a 5 GHz AP.
    params = {"ssid": "monitor"}
    hapd2 = hostapd.add_ap(apdev[1], params)
    hapd2.disable()

    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = '21'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].set("sae_groups", "21")
    dev[1].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[1].set("sae_groups", "21")

    sock = start_monitor(apdev[1]["ifname"])
    radiotap = radiotap_build()

    bssid = binascii.unhexlify(hapd.own_addr().replace(':', ''))
    for i in range(16):
        addr = binascii.unhexlify("f2%010x" % i)
        frame = build_sae_commit(bssid, addr)
        sock.send(radiotap + frame)
        sock.send(radiotap + frame)

    count = 0
    for i in range(150):
        if sae_rx_commit_token_req(sock, radiotap, send_two=True):
            count += 1
    logger.info("Number of token responses sent: %d" % count)
    if count < 10:
        raise Exception("Too few token responses seen: %d" % count)

    for i in range(16):
        addr = binascii.unhexlify("f201%08x" % i)
        frame = build_sae_commit(bssid, addr)
        sock.send(radiotap + frame)

    count = 0
    for i in range(150):
        if sae_rx_commit_token_req(sock, radiotap):
            count += 1
            if count == 10:
                break
    if count < 5:
        raise Exception("Too few token responses in second round: %d" % count)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    count = 0
    connected0 = False
    connected1 = False
    i = 0
    start = os.times()[4]
    now = os.times()[4]
    while i < 1000 or (i < 10000 and (now - start < 30)):
        i += 1
        if i % 1000 == 0:
            logger.info("i=%d count=%d" % (i, count))
        if sae_rx_commit_token_req(sock, radiotap):
            count += 1
            addr = binascii.unhexlify("f202%08x" % i)
            frame = build_sae_commit(bssid, addr)
            sock.send(radiotap + frame)
        while dev[0].mon.pending():
            if start is None:
                start = os.times()[4]
            ev = dev[0].mon.recv()
            logger.debug("EV0: " + ev)
            if "CTRL-EVENT-CONNECTED" in ev:
                connected0 = True
        while dev[1].mon.pending():
            if start is None:
                start = os.times()[4]
            ev = dev[1].mon.recv()
            logger.debug("EV1: " + ev)
            if "CTRL-EVENT-CONNECTED" in ev:
                connected1 = True
        if connected0 and connected1:
            break
        time.sleep(0.00000001)
        now = os.times()[4]
    logger.info("Total number of iterations: %d" % i)
    if not connected0:
        raise Exception("Real station(0) did not get connected")
    if not connected1:
        raise Exception("Real station(1) did not get connected")
    if count < 1:
        raise Exception("Too few token responses in third round: %d" % count)

def test_sae_sync(dev, apdev):
    """SAE dot11RSNASAESync"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_sync'] = '1'
    hostapd.add_ap(apdev[0], params)

    # TODO: More complete dot11RSNASAESync testing. For now, this is really only
    # checking that sae_sync config parameter is accepted.
    id = {}
    for i in range(0, 2):
        dev[i].scan(freq="2412")
        id[i] = dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                               scan_freq="2412", only_add_network=True)
    for i in range(0, 2):
        dev[i].select_network(id[i])
    for i in range(0, 2):
        dev[i].wait_connected(timeout=10)

def test_sae_confirm_immediate(dev, apdev):
    """SAE and AP sending Confirm message without waiting STA"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_confirm_immediate'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", scan_freq="2412")

def test_sae_confirm_immediate2(dev, apdev):
    """SAE and AP sending Confirm message without waiting STA (2)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_confirm_immediate'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", scan_freq="2412")

def test_sae_pwe_group_19(dev, apdev):
    """SAE PWE derivation options with group 19"""
    run_sae_pwe_group(dev, apdev, 19)

def test_sae_pwe_group_20(dev, apdev):
    """SAE PWE derivation options with group 20"""
    run_sae_pwe_group(dev, apdev, 20)

def test_sae_pwe_group_21(dev, apdev):
    """SAE PWE derivation options with group 21"""
    run_sae_pwe_group(dev, apdev, 21)

def test_sae_pwe_group_25(dev, apdev):
    """SAE PWE derivation options with group 25"""
    run_sae_pwe_group(dev, apdev, 25)

def test_sae_pwe_group_28(dev, apdev):
    """SAE PWE derivation options with group 28"""
    run_sae_pwe_group(dev, apdev, 28)

def test_sae_pwe_group_29(dev, apdev):
    """SAE PWE derivation options with group 29"""
    run_sae_pwe_group(dev, apdev, 29)

def test_sae_pwe_group_30(dev, apdev):
    """SAE PWE derivation options with group 30"""
    run_sae_pwe_group(dev, apdev, 30)

def test_sae_pwe_group_1(dev, apdev):
    """SAE PWE derivation options with group 1"""
    run_sae_pwe_group(dev, apdev, 1)

def test_sae_pwe_group_2(dev, apdev):
    """SAE PWE derivation options with group 2"""
    run_sae_pwe_group(dev, apdev, 2)

def test_sae_pwe_group_5(dev, apdev):
    """SAE PWE derivation options with group 5"""
    run_sae_pwe_group(dev, apdev, 5)

def test_sae_pwe_group_14(dev, apdev):
    """SAE PWE derivation options with group 14"""
    run_sae_pwe_group(dev, apdev, 14)

def test_sae_pwe_group_15(dev, apdev):
    """SAE PWE derivation options with group 15"""
    run_sae_pwe_group(dev, apdev, 15)

def test_sae_pwe_group_16(dev, apdev):
    """SAE PWE derivation options with group 16"""
    run_sae_pwe_group(dev, apdev, 16)

def test_sae_pwe_group_22(dev, apdev):
    """SAE PWE derivation options with group 22"""
    run_sae_pwe_group(dev, apdev, 22)

def test_sae_pwe_group_23(dev, apdev):
    """SAE PWE derivation options with group 23"""
    run_sae_pwe_group(dev, apdev, 23)

def test_sae_pwe_group_24(dev, apdev):
    """SAE PWE derivation options with group 24"""
    run_sae_pwe_group(dev, apdev, 24)

def start_sae_pwe_ap(apdev, group, sae_pwe, pmf=False):
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = str(group)
    params['sae_pwe'] = str(sae_pwe)
    if pmf:
        params['ieee80211w'] = '2'
    return hostapd.add_ap(apdev, params)

def run_sae_pwe_group(dev, apdev, group):
    check_sae_capab(dev[0])
    tls = dev[0].request("GET tls_library")
    if group == 25 and "run=BoringSSL" in tls:
        raise HwsimSkip("Group 15 not supported")
    if group in [27, 28, 29, 30]:
        if tls.startswith("OpenSSL") and ("run=OpenSSL" in tls):
            logger.info("Add Brainpool EC groups since OpenSSL is new enough")
        elif tls.startswith("wolfSSL"):
            logger.info("Make sure Brainpool EC groups were enabled when compiling wolfSSL")
        else:
            raise HwsimSkip("Brainpool curve not supported")
    start_sae_pwe_ap(apdev[0], group, 2)
    try:
        check_sae_pwe_group(dev[0], group, 0)
        check_sae_pwe_group(dev[0], group, 1)
        check_sae_pwe_group(dev[0], group, 2)
    finally:
        dev[0].set("sae_pwe", "0")

def check_sae_pwe_group(dev, group, sae_pwe, check_ssid=False):
    dev.set("sae_groups", str(group))
    dev.set("sae_pwe", str(sae_pwe))
    dev.connect("sae-pwe", psk="12345678", key_mgmt="SAE", scan_freq="2412")
    if check_ssid and dev.get_status_field("ssid_verified") != "1":
        raise Exception("ssid_verified=1 not in STATUS")
    dev.request("REMOVE_NETWORK all")
    dev.wait_disconnected()
    dev.dump_monitor()

def test_sae_pwe_h2e_only_ap(dev, apdev):
    """SAE PWE derivation with H2E-only AP"""
    check_sae_capab(dev[0])
    start_sae_pwe_ap(apdev[0], 19, 1)
    try:
        check_sae_pwe_group(dev[0], 19, 1, check_ssid=True)
        check_sae_pwe_group(dev[0], 19, 2, check_ssid=True)
    finally:
        dev[0].set("sae_pwe", "0")

    dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE", scan_freq="2412",
                   wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-NETWORK-NOT-FOUND"], timeout=10)
    if ev is None:
        raise Exception("No indication of mismatching network seen")

def test_sae_pwe_h2e_only_ap_sta_forcing_loop(dev, apdev):
    """SAE PWE derivation with H2E-only AP and STA forcing loop"""
    check_sae_capab(dev[0])
    start_sae_pwe_ap(apdev[0], 19, 1)
    dev[0].set("ignore_sae_h2e_only", "1")
    dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE", scan_freq="2412",
                   wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=10)
    dev[0].request("DISCONNECT")
    if ev is None:
        raise Exception("No indication of temporary disabled network seen")

def test_sae_pwe_loop_only_ap(dev, apdev):
    """SAE PWE derivation with loop-only AP"""
    check_sae_capab(dev[0])
    start_sae_pwe_ap(apdev[0], 19, 0)
    try:
        check_sae_pwe_group(dev[0], 19, 0)
        check_sae_pwe_group(dev[0], 19, 2)
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-NETWORK-NOT-FOUND"], timeout=10)
        if ev is None:
            raise Exception("No indication of mismatching network seen")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_pwe_both(dev, apdev):
    """SAE PWE derivation with both options"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    hapd = start_sae_pwe_ap(apdev[0], 19, 2, pmf=True)
    try:
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412")
        dev[1].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       ieee80211w="2", scan_freq="2412")
        if dev[0].get_status_field("sae_h2e") != "1":
            raise Exception("SAE H2E was not used on dev[0]")
        if dev[1].get_status_field("sae_h2e") != "0":
            raise Exception("SAE H2E was used on dev[1]")
    finally:
        dev[0].set("sae_pwe", "0")

    dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE", scan_freq="2412",
                   wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-NETWORK-NOT-FOUND"], timeout=10)
    if ev is None:
        raise Exception("No indication of mismatching network seen")

def test_sae_h2e_rejected_groups(dev, apdev):
    """SAE H2E and rejected groups indication"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19"
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "21 20 19")
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        addr = dev[0].own_addr()
        hapd.wait_sta(addr)
        sta = hapd.get_sta(addr)
        if 'sae_rejected_groups' not in sta:
            raise Exception("No sae_rejected_groups")
        val = sta['sae_rejected_groups']
        if val != "21 20":
            raise Exception("Unexpected sae_rejected_groups value: " + val)
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rejected_groups_diff_ap(dev, apdev):
    """SAE H2E and rejected groups with different APs and different config"""
    check_sae_capab(dev[0])

    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19"
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_groups", "21 20 19")
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412")
        addr = dev[0].own_addr()
        hapd.wait_sta(addr)

        params['sae_groups'] = "20"
        hapd2 = hostapd.add_ap(apdev[1], params)
        bssid2 = hapd2.own_addr()

        dev[0].scan_for_bss(bssid2, freq=2412)
        dev[0].roam(bssid2)
        hapd2.wait_sta(addr)
        sta = hapd2.get_sta(addr)
        if 'sae_rejected_groups' not in sta:
            raise Exception("No sae_rejected_groups")
        val = sta['sae_rejected_groups']
        if val != "21":
            raise Exception("Unexpected sae_rejected_groups value: " + val)
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rejected_groups_unexpected(dev, apdev):
    """SAE H2E and rejected groups indication (unexpected group)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19 20"
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "21 19")
        dev[0].set("extra_sae_rejected_groups", "19")
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=10)
        dev[0].request("DISCONNECT")
        if ev is None:
            raise Exception("No indication of temporary disabled network seen")
        if "CTRL-EVENT-CONNECTED" in ev:
            raise Exception("Unexpected connection")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rejected_groups_invalid(dev, apdev):
    """SAE protocol testing - Invalid Rejected Groups element"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_groups'] = "19 20"
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_groups", "20 19")
        dev[0].set("sae_pwe", "1")
        run_sae_h2e_rejected_groups_invalid(dev[0], hapd)
    finally:
        dev[0].set("sae_pwe", "0")

def run_sae_h2e_rejected_groups_invalid(dev, hapd):
    addr = dev.own_addr()
    bssid = hapd.own_addr()

    dev.scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev.connect("test-sae", psk="12345678", key_mgmt="SAE",
                scan_freq="2412", wait_connect=False)

    logger.info("Commit (group 20)")
    req = ext_rx_mgmt(hapd, 11, "commit")
    group, = struct.unpack('<H', req['payload'][6:8])
    if group != 20:
        raise Exception("Unexpected group %d in SAE Commit" % group)
    hapd.dump_monitor()

    # Discard this SAE Commit message without AP processing and instead, send
    # an unsupported group indication to the STA.
    resp = {}
    resp['fc'] = 0xb0
    resp['da'] = addr
    resp['sa'] = bssid
    resp['bssid'] = bssid
    resp['payload'] = binascii.unhexlify("030001004d001400")
    hapd.mgmt_tx(resp)

    logger.info("Commit (group 19)")
    req = ext_rx_mgmt(hapd, 11, "commit")
    group, = struct.unpack('<H', req['payload'][6:8])
    if group != 19:
        raise Exception("Unexpected group %d in SAE Commit" % group)
    hapd.dump_monitor()

    # Replace the Rejected Groups element with an invalid one and process the
    # modified SAE Commit message in hostapd.
    rej_groups = req['frame'][-5:]
    if rej_groups != binascii.unhexlify('ff035c1400'):
        raise Exception("No Rejected Groups element: " + binascii.hexlify(rej_groups).decode())
    frame = req['frame'][:-5] + binascii.unhexlify('ff025c14')
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(frame).decode())

    ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
    if ev is None:
        raise Exception("Management frame TX status not reported")
    if "stype=11 ok=1" not in ev:
        raise Exception("Unexpected Management frame TX status: " + ev)
    buf = ev.split(' ')[3].split('=')[1]
    payload = buf[48:]
    if payload != "030001000100":
        raise Exception("Unexpected AP response to SAE Commit with invalid Rejected Groups element: " + payload)

    # Stop modifying frames and verify that connection is eventually established
    # with automatic retries.
    hapd.set("ext_mgmt_frame_handling", "0")
    dev.wait_connected(timeout=60)

def test_sae_h2e_password_id(dev, apdev):
    """SAE H2E and password identifier"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '1'
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        dev[0].connect("test-sae", sae_password="secret",
                       sae_password_id="pw id",
                       key_mgmt="SAE", scan_freq="2412")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_pwe_in_psk_ap(dev, apdev):
    """sae_pwe parameter in PSK-only-AP"""
    params = hostapd.wpa2_params(ssid="test-psk", passphrase="12345678")
    params['sae_pwe'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-psk", psk="12345678", scan_freq="2412")

def test_sae_auth_restart(dev, apdev):
    """SAE and authentication restarts with H2E/looping"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '2'
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        for pwe in [1, 0, 1]:
            dev[0].set("sae_pwe", str(pwe))
            dev[0].connect("test-sae", sae_password="secret",
                           sae_password_id="pw id",
                           key_mgmt="SAE", scan_freq="2412")
            # Disconnect without hostapd removing the STA entry so that the
            # following SAE authentication instance starts with an existing
            # STA entry that has maintained some SAE state.
            hapd.set("ext_mgmt_frame_handling", "1")
            dev[0].request("REMOVE_NETWORK all")
            req = hapd.mgmt_rx()
            dev[0].wait_disconnected()
            dev[0].dump_monitor()
            hapd.set("ext_mgmt_frame_handling", "0")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_rsne_mismatch(dev, apdev):
    """SAE and RSNE mismatch in EAPOL-Key msg 2/4"""
    check_sae_capab(dev[0])

    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    # First, test with matching RSNE to confirm testing capability
    dev[0].set("rsne_override_eapol",
               "30140100000fac040100000fac040100000fac080c00")
    dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Then, test with modified RSNE
    tests = ["30140100000fac040100000fac040100000fac080c10", "0000"]
    for ie in tests:
        dev[0].set("rsne_override_eapol", ie)
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["Associated with"], timeout=10)
        if ev is None:
            raise Exception("No indication of association seen")
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-DISCONNECTED"], timeout=5)
        dev[0].request("REMOVE_NETWORK all")
        if ev is None:
            raise Exception("No disconnection seen")
        if "CTRL-EVENT-DISCONNECTED" not in ev:
            raise Exception("Unexpected connection")
        dev[0].dump_monitor()

def test_sae_h2e_rsnxe_mismatch(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 2/4"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "19")
        dev[0].set("sae_pwe", "1")
        for rsnxe in ["F40100", "F400", ""]:
            dev[0].set("rsnxe_override_eapol", rsnxe)
            dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412", wait_connect=False)
            ev = dev[0].wait_event(["Associated with"], timeout=10)
            if ev is None:
                raise Exception("No indication of association seen")
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                    "CTRL-EVENT-DISCONNECTED"], timeout=5)
            dev[0].request("REMOVE_NETWORK all")
            if ev is None:
                raise Exception("No disconnection seen")
            if "CTRL-EVENT-DISCONNECTED" not in ev:
                raise Exception("Unexpected connection")
            dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rsnxe_mismatch_retries(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 2/4 retries"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "19")
        dev[0].set("sae_pwe", "1")
        rsnxe = "F40100"
        dev[0].set("rsnxe_override_eapol", rsnxe)
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["Associated with"], timeout=10)
        if ev is None:
            raise Exception("No indication of association seen")
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-DISCONNECTED"], timeout=5)
        if ev is None:
            raise Exception("No disconnection seen")
        if "CTRL-EVENT-DISCONNECTED" not in ev:
            raise Exception("Unexpected connection")

        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-DISCONNECTED"], timeout=10)
        if ev is None:
            raise Exception("No disconnection seen (2)")
        if "CTRL-EVENT-DISCONNECTED" not in ev:
            raise Exception("Unexpected connection (2)")

        dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rsnxe_mismatch_assoc(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 2/4 (assoc)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "19")
        dev[0].set("sae_pwe", "1")
        for rsnxe in ["F40100", "F400", ""]:
            dev[0].set("rsnxe_override_assoc", rsnxe)
            dev[0].set("rsnxe_override_eapol", "F40120")
            dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412", wait_connect=False)
            ev = dev[0].wait_event(["Associated with"], timeout=10)
            if ev is None:
                raise Exception("No indication of association seen")
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                    "CTRL-EVENT-DISCONNECTED"], timeout=5)
            dev[0].request("REMOVE_NETWORK all")
            if ev is None:
                raise Exception("No disconnection seen")
            if "CTRL-EVENT-DISCONNECTED" not in ev:
                raise Exception("Unexpected connection")
            dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_h2e_rsnxe_mismatch_ap(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 3/4"""
    run_sae_h2e_rsnxe_mismatch_ap(dev, apdev, "F40100")

def test_sae_h2e_rsnxe_mismatch_ap2(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 3/4"""
    run_sae_h2e_rsnxe_mismatch_ap(dev, apdev, "F400")

def test_sae_h2e_rsnxe_mismatch_ap3(dev, apdev):
    """SAE H2E and RSNXE mismatch in EAPOL-Key msg 3/4"""
    run_sae_h2e_rsnxe_mismatch_ap(dev, apdev, "")

def run_sae_h2e_rsnxe_mismatch_ap(dev, apdev, rsnxe):
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "1"
    params['rsnxe_override_eapol'] = rsnxe
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", "19")
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["Associated with"], timeout=10)
        if ev is None:
            raise Exception("No indication of association seen")
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-DISCONNECTED"], timeout=5)
        dev[0].request("REMOVE_NETWORK all")
        if ev is None:
            raise Exception("No disconnection seen")
        if "CTRL-EVENT-DISCONNECTED" not in ev:
            raise Exception("Unexpected connection")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_forced_anti_clogging_h2e(dev, apdev):
    """SAE anti clogging (forced, H2E)"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_pwe'] = "1"
    params['sae_anti_clogging_threshold'] = '0'
    hostapd.add_ap(apdev[0], params)
    dev[2].connect("test-sae", psk="12345678", scan_freq="2412")
    try:
        for i in range(2):
            dev[i].set("sae_pwe", "1")
            dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412")
    finally:
        for i in range(2):
            dev[i].set("sae_pwe", "0")

def test_sae_forced_anti_clogging_h2e_loop(dev, apdev):
    """SAE anti clogging (forced, H2E + loop)"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_pwe'] = "2"
    params['sae_anti_clogging_threshold'] = '0'
    hostapd.add_ap(apdev[0], params)
    dev[2].connect("test-sae", psk="12345678", scan_freq="2412")
    try:
        for i in range(2):
            dev[i].set("sae_pwe", "2")
            dev[i].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           scan_freq="2412")
    finally:
        for i in range(2):
            dev[i].set("sae_pwe", "0")

def test_sae_okc(dev, apdev):
    """SAE and opportunistic key caching"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['okc'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].flush_scan_cache()
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        okc=True, scan_freq="2412")
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2)
    dev[0].dump_monitor()
    hapd2.wait_sta()
    if "sae_group" in dev[0].get_status():
        raise Exception("SAE authentication used during roam to AP2")

    dev[0].roam(bssid)
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" in dev[0].get_status():
        raise Exception("SAE authentication used during roam to AP1")

def test_sae_okc_sta_only(dev, apdev):
    """SAE and opportunistic key caching only on STA"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].flush_scan_cache()
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        okc=True, scan_freq="2412")
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2, assoc_reject_ok=True)
    dev[0].dump_monitor()
    hapd2.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used during roam to AP2")

def test_sae_okc_pmk_lifetime(dev, apdev):
    """SAE and opportunistic key caching and PMK lifetime"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['okc'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].flush_scan_cache()
    dev[0].set("dot11RSNAConfigPMKLifetime", "10")
    dev[0].set("dot11RSNAConfigPMKReauthThreshold", "30")
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        okc=True, scan_freq="2412")
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    time.sleep(5)
    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2)
    dev[0].dump_monitor()
    hapd2.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used during roam to AP2 after reauth threshold")

def test_sae_okc_different_ssid(dev, apdev):
    """SAE and opportunistic key caching between different SSIDs"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae-guest",
                                 passphrase="guest-password")
    params['wpa_key_mgmt'] = 'SAE'
    params['okc'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    params = hostapd.wpa2_params(ssid="test-sae-main",
                                 passphrase="main-password")
    params['wpa_key_mgmt'] = 'SAE'
    params['okc'] = '1'
    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    dev[0].flush_scan_cache()
    id = dev[0].connect("test-sae-guest", psk="guest-password", key_mgmt="SAE",
                        scan_freq="2412")
    hapd.wait_sta()
    pmksa = dev[0].request("PMKSA_GET %d" % id).splitlines()
    if len(pmksa) != 1:
        raise Exception("Unexpected number of PMKSA cache entries")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Try to use the PMKSA from the first network with the second one without
    # knowing the password of the second network.
    id = dev[0].connect("test-sae-main", psk="incorrect-password",
                        key_mgmt="SAE", scan_freq="2412",
                        only_add_network=True)
    entry = pmksa[0].split(' ', 1)[1]
    if "OK" not in dev[0].request("PMKSA_ADD %d %s %s" % (id, bssid2, entry)):
        raise Exception("PMKSA_ADD failed")
    dev[0].select_network(id, freq=2412)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-ASSOC-REJECT"], timeout=10)
    dev[0].request("DISCONNECT")
    if ev is None:
        raise Exception("Association result not reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("PMKSA from another SSID accepted")
    if "status_code=53" not in ev:
        raise Exception("Unexpected association rejection: " + ev)

def test_sae_pmk_lifetime(dev, apdev):
    """SAE and PMK lifetime"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].set("dot11RSNAConfigPMKLifetime", "10")
    dev[0].set("dot11RSNAConfigPMKReauthThreshold", "50")
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        scan_freq="2412")
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used")

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    dev[0].flush_scan_cache()
    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2)
    dev[0].dump_monitor()
    hapd2.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used during roam to AP2")

    dev[0].roam(bssid)
    dev[0].dump_monitor()
    hapd.wait_sta()
    if "sae_group" in dev[0].get_status():
        raise Exception("SAE authentication used during roam to AP1")

    time.sleep(6)
    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2)
    dev[0].dump_monitor()
    hapd2.wait_sta()
    if "sae_group" not in dev[0].get_status():
        raise Exception("SAE authentication not used during roam to AP2 after reauth threshold")

    ev = dev[0].wait_event(["PMKSA-CACHE-REMOVED"], 11)
    if ev is None:
        raise Exception("PMKSA cache entry did not expire")
    if bssid2 in ev:
        raise Exception("Unexpected expiration of the current SAE PMKSA cache entry")

def test_sae_and_psk_multiple_passwords(dev, apdev, params):
    """SAE and PSK with multiple passwords/passphrases"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    addr0 = dev[0].own_addr()
    addr1 = dev[1].own_addr()
    psk_file = os.path.join(params['logdir'],
                            'sae_and_psk_multiple_passwords.wpa_psk')
    with open(psk_file, 'w') as f:
        f.write(addr0 + ' passphrase0\n')
        f.write(addr1 + ' passphrase1\n')
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE WPA-PSK'
    params['sae_password'] = ['passphrase0|mac=' + addr0,
                              'passphrase1|mac=' + addr1]
    params['wpa_psk_file'] = psk_file
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="passphrase0",
                   key_mgmt="SAE", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    dev[0].connect("test-sae", psk="passphrase0", scan_freq="2412")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()

    dev[1].connect("test-sae", sae_password="passphrase1",
                   key_mgmt="SAE", scan_freq="2412")
    dev[1].request("REMOVE_NETWORK all")
    dev[1].wait_disconnected()

    dev[1].connect("test-sae", psk="passphrase1", scan_freq="2412")
    dev[1].request("REMOVE_NETWORK all")
    dev[1].wait_disconnected()

def test_sae_pmf_roam(dev, apdev):
    """SAE/PMF roam"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['ieee80211w'] = '2'
    params['skip_prune_assoc'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].flush_scan_cache()
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        ieee80211w="2", scan_freq="2412")
    dev[0].dump_monitor()
    hapd.wait_sta()

    hapd2 = hostapd.add_ap(apdev[1], params)
    bssid2 = hapd2.own_addr()

    dev[0].scan_for_bss(bssid2, freq=2412)
    dev[0].roam(bssid2)
    dev[0].dump_monitor()
    hapd2.wait_sta()

    dev[0].roam(bssid)
    dev[0].dump_monitor()

def test_sae_ocv_pmk(dev, apdev):
    """SAE with OCV and fetching PMK (successful 4-way handshake)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['ieee80211w'] = '2'
    params['ocv'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ocv="1",
                        ieee80211w="2", scan_freq="2412")
    hapd.wait_sta()

    pmk_h = hapd.request("GET_PMK " + dev[0].own_addr())
    if "FAIL" in pmk_h or len(pmk_h) == 0:
        raise Exception("Failed to fetch PMK from hostapd during a successful authentication")

    pmk_w = dev[0].get_pmk(id)
    if pmk_h != pmk_w:
        raise Exception("Fetched PMK does not match: hostapd %s, wpa_supplicant %s" % (pmk_h, pmk_w))

def test_sae_ocv_pmk_failure(dev, apdev):
    """SAE with OCV and fetching PMK (failed 4-way handshake)"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['ieee80211w'] = '2'
    params['ocv'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("oci_freq_override_eapol", "2462")
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ocv="1",
                        ieee80211w="2", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-DISCONNECTED"], timeout=15)
    if ev is None:
        raise Exception("No connection result reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected connection")

    pmk_h = hapd.request("GET_PMK " + dev[0].own_addr())
    if "FAIL" in pmk_h or len(pmk_h) == 0:
        raise Exception("Failed to fetch PMK from hostapd during a successful authentication")

    res = dev[0].request("PMKSA_GET %d" % id)
    if not res.startswith(hapd.own_addr()):
        raise Exception("PMKSA from wpa_supplicant does not have matching BSSID")
    pmk_w = res.split(' ')[2]
    if pmk_h != pmk_w:
        raise Exception("Fetched PMK does not match: hostapd %s, wpa_supplicant %s" % (pmk_h, pmk_w))

    dev[0].request("DISCONNECT")
    time.sleep(0.1)
    pmk_h2 = hapd.request("GET_PMK " + dev[0].own_addr())
    res = dev[0].request("PMKSA_GET %d" % id)
    pmk_w2 = res.split(' ')[2]
    if pmk_h2 != pmk_h:
        raise Exception("hostapd did not report correct PMK after disconnection")
    if pmk_w2 != pmk_w:
        raise Exception("wpa_supplicant did not report correct PMK after disconnection")

def test_sae_reject(dev, apdev):
    """SAE and AP rejecting connection"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['max_num_sta'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                        scan_freq="2412", wait_connect=False)
    if not dev[0].wait_event(["CTRL-EVENT-AUTH-REJECT"], timeout=10):
        raise Exception("Authentication rejection not reported")
    dev[0].request("REMOVE_NETWORK all")
    dev[0].dump_monitor()

def test_sae_ext_key_19(dev, apdev):
    """SAE with extended key AKM (group 19)"""
    run_sae_ext_key(dev, apdev, 19)

def test_sae_ext_key_20(dev, apdev):
    """SAE with extended key AKM (group 20)"""
    run_sae_ext_key(dev, apdev, 20)

def test_sae_ext_key_21(dev, apdev):
    """SAE with extended key AKM (group 21)"""
    run_sae_ext_key(dev, apdev, 21)

def test_sae_ext_key_19_gcmp256(dev, apdev):
    """SAE with extended key AKM (group 19) with GCMP256 pairwise cipher"""
    run_sae_ext_key(dev, apdev, 19, cipher="GCMP-256")

def test_sae_ext_key_20_gcmp256(dev, apdev):
    """SAE with extended key AKM (group 20) with GCMP-256 pairwise cipher"""
    run_sae_ext_key(dev, apdev, 20, cipher="GCMP-256")

def test_sae_ext_key_21_gcmp256(dev, apdev):
    """SAE with extended key AKM (group 21) with GCMP-256 pairwise cipher"""
    run_sae_ext_key(dev, apdev, 21, cipher="GCMP-256")

def test_sae_ext_key_21_gcmp256_gcmp256(dev, apdev):
    """SAE with extended key AKM (group 21) with GCMP-256 pairwise and group cipher"""
    run_sae_ext_key(dev, apdev, 21, cipher="GCMP-256", group_cipher="GCMP-256")

def run_sae_ext_key(dev, apdev, group, cipher="CCMP", group_cipher="CCMP"):
    check_sae_capab(dev[0])

    if cipher not in dev[0].get_capability("pairwise"):
        raise HwsimSkip("Cipher %s not supported" % cipher)
    if group_cipher not in dev[0].get_capability("group"):
        raise HwsimSkip("Cipher %s not supported" % group_cipher)

    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE-EXT-KEY'
    params['sae_groups'] = str(group)
    params['ieee80211w'] = '2'
    params['rsn_pairwise'] = cipher
    params['group_cipher'] = group_cipher

    hapd = hostapd.add_ap(apdev[0], params)
    key_mgmt = hapd.get_config()['key_mgmt']
    if key_mgmt.split(' ')[0] != "SAE-EXT-KEY":
        raise Exception("Unexpected GET_CONFIG(key_mgmt): " + key_mgmt)

    dev[0].flush_scan_cache()
    dev[0].set("sae_groups", str(group))
    id = dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE-EXT-KEY",
                        pairwise=cipher, group=group_cipher,
                        ieee80211w="2", scan_freq="2412")
    hapd.wait_sta()
    if dev[0].get_status_field('sae_group') != str(group):
            raise Exception("Expected SAE group not used")
    bss = dev[0].get_bss(apdev[0]['bssid'])
    if 'flags' not in bss:
        raise Exception("Could not get BSS flags from BSS table")
    if "[WPA2-SAE-EXT-KEY-" + cipher + "]" not in bss['flags']:
        raise Exception("Unexpected BSS flags: " + bss['flags'])

    res = hapd.request("STA-FIRST")
    if ("sae_group=%d" % group) not in res.splitlines():
        raise Exception("hostapd STA output did not specify SAE group")

    sta0 = hapd.get_sta(dev[0].own_addr())
    if sta0['wpa'] != '2' or sta0['AKMSuiteSelector'] != '00-0f-ac-24':
        raise Exception("SAE STA(0) AKM suite selector reported incorrectly")

    pmk_h = hapd.request("GET_PMK " + dev[0].own_addr())
    pmk_w = dev[0].get_pmk(id)
    if pmk_h != pmk_w:
        raise Exception("Fetched PMK does not match: hostapd %s, wpa_supplicant %s" % (pmk_h, pmk_w))
    if group == 19:
        pmk_len = 32
    elif group == 20:
        pmk_len = 48
    elif group == 21:
        pmk_len = 64
    if len(pmk_h) != 2 * pmk_len:
        raise Exception("Unexpected SAE PMK length: %d" % (len(pmk_h) / 2))
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    pmk_h2 = hapd.request("GET_PMK " + dev[0].own_addr())
    if pmk_h != pmk_h2:
        raise Exception("Fetched PMK from PMKSA cache does not match: %s, %s" % (pmk_h, pmk_h2))

    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")
    val = dev[0].get_status_field('sae_group')
    if val is not None:
        raise Exception("SAE group claimed to have been used: " + val)
    sta0 = hapd.get_sta(dev[0].own_addr())
    if sta0['wpa'] != '2' or sta0['AKMSuiteSelector'] != '00-0f-ac-24':
        raise Exception("SAE STA(0) AKM suite selector reported incorrectly after PMKSA caching")

def test_sae_akms(dev, apdev):
    """SAE with both AKMs)"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    check_sae_capab(dev[2])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE SAE-EXT-KEY'
    params['sae_groups'] = "19 20"
    params['ieee80211w'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "20")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE-EXT-KEY",
                   ieee80211w="2", scan_freq="2412")

    dev[1].set("sae_groups", "20")
    dev[1].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412")

    dev[2].set("sae_groups", "19")
    dev[2].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412")

def test_sae_ext_key_h2e_rejected_group(dev, apdev):
    """SAE-EXT-KEY, H2E, and rejected groups indication"""
    run_sae_ext_key_h2e_rejected_group(dev, apdev, "19", "20 19", "20")

def test_sae_ext_key_h2e_rejected_group2(dev, apdev):
    """SAE-EXT-KEY, H2E, and rejected groups indication (2)"""
    run_sae_ext_key_h2e_rejected_group(dev, apdev, "20", "19 20", "19")

def run_sae_ext_key_h2e_rejected_group(dev, apdev, ap_groups, sta_groups,
                                       rejected_groups):
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="sae-pwe", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE-EXT-KEY'
    params['sae_groups'] = ap_groups
    params['sae_pwe'] = "1"
    params['ieee80211w'] = "2"
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        dev[0].set("sae_groups", sta_groups)
        dev[0].set("sae_pwe", "1")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE-EXT-KEY",
                       ieee80211w="2", scan_freq="2412")
        addr = dev[0].own_addr()
        hapd.wait_sta(addr)
        sta = hapd.get_sta(addr)
        if 'sae_rejected_groups' not in sta:
            raise Exception("No sae_rejected_groups")
        val = sta['sae_rejected_groups']
        if val != rejected_groups:
            raise Exception("Unexpected sae_rejected_groups value: " + val)
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_pref_ap_wrong_password(dev, apdev):
    """SAE and preferred AP using wrong password"""
    check_sae_capab(dev[0])

    params = hostapd.wpa3_params(ssid="test-sae", password="correct")
    params['ieee80211n'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)

    params = hostapd.wpa3_params(ssid="test-sae", password="wrong")
    hapd2 = hostapd.add_ap(apdev[1], params)

    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)

    dev[0].connect("test-sae", sae_password="correct", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412")

def test_sae_pref_ap_wrong_password2(dev, apdev):
    """SAE and preferred AP using wrong password (2)"""
    check_sae_capab(dev[0])

    params = hostapd.wpa3_params(ssid="test-sae", password="wrong")
    hapd2 = hostapd.add_ap(apdev[1], params)

    dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)

    dev[0].connect("test-sae", sae_password="correct", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-SSID-TEMP-DISABLED"], timeout=30)
    if ev is None:
        raise Exception("Temporary disabled of SSID not seen")

    params = hostapd.wpa3_params(ssid="test-sae", password="correct")
    params['ieee80211n'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].wait_connected(timeout=40)

def test_sae_password_file(dev, apdev):
    """SAE and sae_password_file in hostapd configuration"""
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    check_sae_capab(dev[2])
    fd, fn = tempfile.mkstemp()
    try:
        f = os.fdopen(fd, 'w')
        f.write("pw1|id=id1\n")
        f.write("pw2|id=id2\n")
        f.write("pw3|id=id3\n")
        f.close()

        params = hostapd.wpa2_params(ssid="test-sae", wpa_key_mgmt="SAE")
        params['sae_password_file'] = fn
        hapd = hostapd.add_ap(apdev[0], params)

        dev[0].connect("test-sae", sae_password="pw1", sae_password_id="id1",
                       key_mgmt="SAE", scan_freq="2412")

        dev[1].connect("test-sae", sae_password="pw2", sae_password_id="id2",
                       key_mgmt="SAE", scan_freq="2412")

        dev[2].connect("test-sae", sae_password="pw3", sae_password_id="id3",
                       key_mgmt="SAE", scan_freq="2412")
    finally:
        os.unlink(fn)

def test_sae_ssid_protection(dev, apdev):
    """SAE with SSID protection in 4-way handshake"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['ssid_protection'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   ssid_protection="1",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["RSN: SSID matched expected value"], timeout=10)
    if ev is None:
        raise Exception("SSID protection event not seen")
    dev[0].wait_connected()
    hapd.wait_sta()

    if dev[0].get_status_field("ssid_verified") != "1":
        raise Exception("ssid_verified=1 not in STATUS")

def test_sae_eapol_key_reserved_random(dev, apdev):
    """SAE with EAPOL-Key Reserved field set to random value"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['eapol_key_reserved_random'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")

def test_sae_eapol_key_2_reserved_key_info(dev, apdev):
    """SAE with EAPOL-Key msg 2/4 Key Info field reserved bits set"""
    check_sae_capab(dev[0])
    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("eapol_2_key_info_set_mask", "c000")
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE", ieee80211w="2",
                   scan_freq="2412")

def test_sae_long_rsnxe(dev, apdev):
    """RSNXE extensibility"""
    check_sae_capab(dev[0])

    rsnxe = "F4FF2F0000000000000000000000000000FF" + 239*"EE"

    params = hostapd.wpa3_params(ssid="sae-pwe", password="12345678")
    params['sae_pwe'] = "1"
    params['rsnxe_override'] = rsnxe
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("rsnxe_override_assoc", rsnxe)
    dev[0].set("rsnxe_override_eapol", rsnxe)
    try:
        dev[0].set("sae_pwe", "2")
        dev[0].connect("sae-pwe", psk="12345678", key_mgmt="SAE",
                       scan_freq="2412", ieee80211w="2")
        if dev[0].get_status_field("sae_h2e") != "1":
            raise Exception("SAE H2E was not used")
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_dump_beacon(dev, apdev):
    """SAE and DUMP_BEACON"""
    check_sae_capab(dev[0])
    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="12345678", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412")
    hapd.wait_sta()
    res = hapd.request("DUMP_BEACON")
    if "FAIL" in res:
        raise Exception("DUMP_BEACON failed")
    logger.info("DUMP_BEACON: " + res)

    # Make sure there is enough time to capture at least one Beacon frame
    time.sleep(0.2)

def test_sae_inactivity_timeout(dev, apdev):
    """SAE and inactivity timeout"""
    check_sae_capab(dev[0])
    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    params['ap_max_inactivity'] = "3"
    params['skip_inactivity_poll'] = "-1"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", sae_password="12345678", key_mgmt="SAE",
                   ieee80211w="2", scan_freq="2412")
    hapd.wait_sta()
    ev = hapd.wait_event(["AP-STA-DISCONNECTED"], timeout=10)
    if ev is None:
        raise Exception("STA disconnection on inactivity was not reported")
    dev[0].wait_disconnected()
    dev[0].wait_connected()

def test_sae_password_id_change(dev, apdev):
    """SAE and password identifier change"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '1'
    params['sae_pw_id_num'] = '3'
    params['sae_pw_id_key'] = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    params['sae_password'] = 'secret|id=pw id'
    params['disable_pmksa_caching'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        dev[0].connect("test-sae", sae_password="secret",
                       sae_password_id="pw id",
                       sae_password_id_change="1",
                       key_mgmt="SAE", scan_freq="2412")
        dev[0].dump_monitor()

        for i in range(2):
            dev[0].request("DISCONNECT")
            dev[0].wait_disconnected()
            dev[0].dump_monitor()
            dev[0].request("PMKSA_FLUSH")

            dev[0].request("RECONNECT")
            dev[0].wait_connected()
            dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_password_id_change_ap_reject(dev, apdev):
    """SAE and password identifier change with AP rejection"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '1'
    params['sae_pw_id_num'] = '2'
    params['sae_pw_id_key'] = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    params['sae_password'] = 'secret|id=pw id'
    params['disable_pmksa_caching'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        dev[0].connect("test-sae", sae_password="secret",
                       sae_password_id="pw id",
                       sae_password_id_change="1",
                       key_mgmt="SAE", scan_freq="2412")
        dev[0].dump_monitor()

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")

        # Change sae_pw_id_key to force hostapd to be unable to decrypt the
        # encrypted password identifier.
        hapd.set('sae_pw_id_key',
                 'ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')

        dev[0].request("RECONNECT")
        dev[0].wait_connected()
        dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

def test_sae_password_id_change_config_file(dev, apdev, params):
    """SAE and password identifier change in config file """
    config = params['prefix'] + '.conf.wlan5'
    with open(config, "w") as f:
        f.write("update_config=1\n")

    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    wpas.interface_add("wlan5", config=config)
    check_sae_capab(wpas)

    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '1'
    params['sae_pw_id_num'] = '2'
    params['sae_pw_id_key'] = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    params['sae_password'] = 'secret|id=pw id'
    hapd = hostapd.add_ap(apdev[0], params)

    wpas.set("sae_pwe", "1")
    wpas.connect("test-sae", sae_password="secret",
                   sae_password_id="pw id",
                   sae_password_id_change="1",
                   key_mgmt="SAE", scan_freq="2412")
    wpas.request("DISCONNECT")
    wpas.wait_disconnected()

    wpas.interface_remove("wlan5")
    wpas.interface_add("wlan5", config=config)
    wpas.wait_connected()

def test_sae_pmksa_caching_ap_lost_entry(dev, apdev):
    """SAE and PMKSA caching when AP lost an entry"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()

    hapd.request("PMKSA_FLUSH");
    dev[0].request("RECONNECT")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")

def test_sae_pmksa_caching_reject_preserves_other_ap(dev, apdev):
    """SAE PMKSA rejection preserves another AP's cached key"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'

    # Full SAE with AP1 caches a PMKSA for AP1
    hapd0 = hostapd.add_ap(apdev[0], params)
    bssid0 = hapd0.own_addr()
    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    pmksa0 = dev[0].get_pmksa(bssid0)
    if pmksa0 is None:
        raise Exception("Missing PMKSA entry for AP1")

    # Full SAE with AP2 caches a second PMKSA, for AP2
    hapd1 = hostapd.add_ap(apdev[1], params)
    bssid1 = hapd1.own_addr()
    dev[0].scan_for_bss(bssid1, freq="2412")
    dev[0].roam(bssid1)
    pmksa1 = dev[0].get_pmksa(bssid1)
    if pmksa1 is None:
        raise Exception("Missing PMKSA entry for AP2")

    # AP1 drops its PMKSA, so the STA's AP1 PMKID becomes stale
    if "OK" not in hapd0.request("PMKSA_FLUSH"):
        raise Exception("AP1 PMKSA_FLUSH failed")

    # PMKSA caching back to AP1 is rejected with status 53 (invalid PMKID)
    dev[0].dump_monitor()
    if "OK" not in dev[0].request("ROAM " + bssid0):
        raise Exception("ROAM to AP1 failed")
    ev = dev[0].wait_event(["CTRL-EVENT-ASSOC-REJECT"], timeout=10)
    if ev is None or "status_code=53" not in ev:
        raise Exception(f"Expected invalid PMKID rejection: {ev}")

    # Full SAE fallback reconnects to AP1 with a new PMKSA
    dev[0].wait_connected(timeout=15)
    if dev[0].get_status_field('bssid') != bssid0:
        raise Exception("Did not reconnect to AP1")
    hwsim_utils.test_connectivity(dev[0], hapd0)
    replacement = dev[0].get_pmksa(bssid0)
    if replacement is None or replacement['pmkid'] == pmksa0['pmkid']:
        raise Exception("AP1 stale PMKSA entry was not replaced")

    # Only the AP1 entry was flushed; the AP2 entry is kept
    preserved = dev[0].get_pmksa(bssid1)
    if preserved is None or preserved['pmkid'] != pmksa1['pmkid']:
        raise Exception("AP2 PMKSA entry lost after AP1 rejection")

    # Roaming back to AP2 reuses the kept PMKSA (no new SAE)
    dev[0].roam(bssid1)
    reused = dev[0].get_pmksa(bssid1)
    if reused is None or reused['pmkid'] != pmksa1['pmkid']:
        raise Exception("AP2 PMKSA entry not reused on roam back")
    hwsim_utils.test_connectivity(dev[0], hapd1)

def test_sae_alt_sae_password_id_config(dev, apdev):
    """Configuration of alternative SAE password identifiers"""
    check_sae_capab(dev[0])
    id = dev[0].connect("test-sae", sae_password="12345678",
                        sae_password_id="pw id", key_mgmt="SAE",
                        only_add_network=True)
    dev[0].set_network(id, "alt_sae_password_ids", "001122334455")
    dev[0].set_network(id, "alt_sae_password_ids", "001122334466")
    dev[0].set_network(id, "alt_sae_password_ids", "")
    dev[0].set_network(id, "alt_sae_password_ids", "001122334477")

def test_sae_pmksa_caching_reject_deauth(dev, apdev):
    """SAE PMKSA caching attempt rejected with Deauthentication frame"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae",
                                 passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                   scan_freq="2412")
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()

    # The AP loses its PMKSA cache entry and rejects the PMKSA caching
    # attempt by deauthenticating the STA (e.g., with reason code 9) instead
    # of responding to the Association Request frame with an error status
    # code. wpa_supplicant needs to drop its own PMKSA cache entry and fall
    # back to a full SAE authentication for the connection to recover.
    hapd.request("PMKSA_FLUSH")
    hapd.set("ext_mgmt_frame_handling", "1")
    hapd.dump_monitor()
    dev[0].request("RECONNECT")
    sae_auth = False
    for i in range(30):
        req = hapd.mgmt_rx()
        if req is None:
            raise Exception("MGMT RX wait timed out")
        if req['subtype'] == 11:
            algo, = struct.unpack('<H', req['payload'][0:2])
            if algo == 3:
                # Fallback to SAE authentication seen; process this frame
                # normally and let the connection complete.
                sae_auth = True
                hapd.set("ext_mgmt_frame_handling", "0")
                hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
                break
        if req['subtype'] == 0:
            # Association Request frame of the PMKSA caching attempt: do not
            # respond to it; deauthenticate the STA instead.
            hapd.request("DEAUTHENTICATE " + dev[0].own_addr() +
                         " reason=9")
            continue
        hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    if not sae_auth:
        raise Exception("No fallback to SAE authentication seen")
    dev[0].wait_connected(timeout=15, error="Reconnect timed out")

def test_sae_wrong_password_two_ssids(dev, apdev):
    """SAE with wrong password for the preferred of two SSIDs"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae-1", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)
    params = hostapd.wpa2_params(ssid="test-sae-2", passphrase="87654321")
    params['wpa_key_mgmt'] = 'SAE'
    hapd2 = hostapd.add_ap(apdev[1], params)

    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)
    id1 = dev[0].connect("test-sae-1", psk="wrong-password", key_mgmt="SAE",
                         scan_freq="2412", only_add_network=True)
    dev[0].set_network(id1, "priority", "1")
    id2 = dev[0].connect("test-sae-2", psk="87654321", key_mgmt="SAE",
                         scan_freq="2412", only_add_network=True)
    dev[0].request("ENABLE_NETWORK all")

    ev = dev[0].wait_event(["CTRL-EVENT-AUTH-REJECT"], timeout=10)
    if ev is None:
        raise Exception("Wrong password not rejected")
    if hapd.own_addr() not in ev:
        raise Exception("Unexpected BSS rejected: " + ev)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=30)
    if ev is None:
        raise Exception("No connection with the second network")
    if "[id=%d " % id2 not in ev:
        raise Exception("Unexpected network used: " + ev)
    hapd2.wait_sta()

def test_sae_proto_pw_id_change_1(dev, apdev):
    """SAE protocol testing - Password Identifier changing between Commit messages"""
    run_sae_proto_pw_id_change(dev, apdev)

def test_sae_proto_pw_id_change_2(dev, apdev):
    """SAE protocol testing - Password Identifier changing between Commit messages and an Pw Id configured"""
    run_sae_proto_pw_id_change(dev, apdev, id_in_use=True)

def test_sae_proto_pw_id_change_3(dev, apdev):
    """SAE protocol testing - Password Identifier changing between Commit messages and an Pw Id configured"""
    run_sae_proto_pw_id_change(dev, apdev, id_in_use=True, rejected_groups=True)

def test_sae_proto_pw_id_change_4(dev, apdev):
    """SAE protocol testing - Password Identifier changing between Commit messages"""
    run_sae_proto_pw_id_change(dev, apdev, rejected_groups=True)

def test_sae_proto_pw_id_change_5(dev, apdev):
    """SAE protocol testing - Password Identifier changing between Commit messages"""
    run_sae_proto_pw_id_change(dev, apdev, use_wpa_passphrase=True)

def run_sae_proto_pw_id_change(dev, apdev, id_in_use=False,
                               rejected_groups=False, use_wpa_passphrase=False):
    check_sae_capab(dev[0])
    try:
        dev[0].set("sae_pwe", "2")
        _run_sae_proto_pw_id_change(dev, apdev, id_in_use, rejected_groups,
                                    use_wpa_passphrase)
    finally:
        dev[0].set("sae_pwe", "0")

def _run_sae_proto_pw_id_change(dev, apdev, id_in_use=False,
                                rejected_groups=False,
                                use_wpa_passphrase=False):
    params = hostapd.wpa2_params(ssid="test-sae")
    params['wpa_key_mgmt'] = 'SAE'
    if use_wpa_passphrase:
        params['wpa_passphrase'] = "12345678"
        if id_in_use:
            params['sae_password'] = ["foo|id=test"]
    else:
        params['sae_password'] = ["12345678"]
        if id_in_use:
            params['sae_password'] += ["foo|id=test"]
    params['sae_pwe'] = '2'
    params['sae_groups'] = '19 20 21'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = apdev[0]['bssid']

    dev[0].set("sae_groups", "20 19")

    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect("test-sae", sae_password="12345678", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)

    logger.info("Commit")
    req = ext_rx_mgmt(hapd, 11, "commit")

    hapd.dump_monitor()

    # Inject a Password Identifier element with unknown password identifier into
    # the frame. In addition, add an unexpected Rejected Groups element, if
    # used for the test case, to bypass some earlier protection in hostapd.
    frame = binascii.hexlify(req['frame']).decode()
    pw_id_elem = 'ff06217077206964'
    rejected_groups_elem = 'ff035c1500'
    extra = pw_id_elem
    if rejected_groups:
        extra += rejected_groups_elem;
    logger.info("Commit (modified)")
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + frame + extra)
    logger.info("Commit")
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + frame)

    logger.info("Confirm")
    for i in range(0, 10):
        req = hapd.mgmt_rx()
        if req is None:
            raise Exception("MGMT RX wait timed out (confirm)")
        if req['subtype'] == 11:
            trans, = struct.unpack('<H', req['payload'][2:4])
            if trans == 1:
                logger.info("Extra Commit")
                hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
                continue
            break
        req = None
    if not req:
        raise Exception("Authentication frame (confirm) not received")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())

    logger.info("Association Request")
    req = ext_rx_mgmt(hapd, 0, "AssocReq")

    hapd.dump_monitor()
    hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(req['frame']).decode())
    for i in range(0, 10):
        ev = hapd.wait_event(["MGMT-TX-STATUS"], timeout=5)
        if ev is None:
            raise Exception("Management frame TX status not reported (1)")
        if "stype=11 ok=1" in ev:
            continue
        if "stype=12 ok=1" in ev:
            continue
        if "stype=1 ok=1" not in ev:
            raise Exception("Unexpected management frame TX status (1): " + ev)
        cmd = "MGMT_TX_STATUS_PROCESS %s" % (" ".join(ev.split(' ')[1:4]))
        if "OK" not in hapd.request(cmd):
            raise Exception("MGMT_TX_STATUS_PROCESS failed")
        break

    hapd.set("ext_mgmt_frame_handling", "0")

    dev[0].wait_connected()

def test_sae_pmksa_caching_two_ess(dev, apdev):
    """SAE and PMKSA caching with two ESSs"""
    check_sae_capab(dev[0])

    params = hostapd.wpa3_params(ssid="test-sae",
                                 password="12345678")
    hapd1 = hostapd.add_ap(apdev[0], params)
    params = hostapd.wpa3_params(ssid="test-sae-2",
                                 password="password")
    hapd2 = hostapd.add_ap(apdev[1], params)

    # Generate a PMKSA for network 1
    dev[0].set("sae_groups", "")
    id1 = dev[0].connect("test-sae", sae_password="12345678", key_mgmt="SAE",
                         ieee80211w="2", scan_freq="2412")
    hapd1.wait_sta()
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Generate a PMKSA for network 2
    id2 = dev[0].connect("test-sae-2", sae_password="password", key_mgmt="SAE",
                         ieee80211w="2", scan_freq="2412")
    hapd2.wait_sta()
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Verify SAE PMKSA caching with network 1
    hapd1.dump_monitor()
    dev[0].select_network(id1, freq="2412")
    dev[0].wait_connected()
    val = dev[0].get_status_field('sae_group')
    if val is not None:
        raise Exception("SAE group claimed to have been used: " + val)
    hapd1.wait_sta()
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Verify SAE PMKSA caching with network 2 using external 4-way handshake
    addr = dev[0].own_addr()
    bssid = hapd2.own_addr()
    pmk = binascii.unhexlify(hapd2.request("GET_PMK " + addr))
    pmkid = binascii.unhexlify(hapd2.get_pmksa(addr)['pmkid'])

    hapd2.dump_monitor()
    hapd2.set("ext_eapol_frame_io", "1")
    dev[0].set("ext_eapol_frame_io", "1")

    dev[0].select_network(id2, freq="2412")

    # Wait for EAPOL-Key msg 1/4 from hostapd to determine when associated
    msg = recv_eapol(hapd2)

    # Build own EAPOL-Key msg 1/4
    anonce = binascii.unhexlify('2222222222222222222222222222222222222222222222222222222222222222')
    counter = 1
    # PMKID KDE
    key_data = binascii.unhexlify("dd14000fac04") + pmkid
    msg = build_eapol_key_1_4(anonce, replay_counter=counter, key_info=0x88,
                              key_data=key_data)
    counter += 1
    time.sleep(0.01)
    send_eapol(dev[0], bssid, build_eapol(msg))

    # Receive EAPOL-Key msg 2/4
    msg = recv_eapol(dev[0])
    snonce = msg['rsn_key_nonce']

    (ptk, kck, kek) = pmk_to_ptk(pmk, addr, bssid, snonce, anonce, sha256=True)

    # Build own EAPOL-Key msg 3/4
    dev[0].dump_monitor()
    plain = binascii.unhexlify('30140100000fac040100000fac040100000fac08cc00dd16000fac010100dc11188831bf4aa4a8678d2b41498618')
    wrapped = aes_wrap(kek, pad_key_data(plain))
    msg = build_eapol_key_3_4(anonce, kck, wrapped, replay_counter=counter,
                              key_info=0x13c8, cmac=True)
    counter += 1
    send_eapol(dev[0], bssid, build_eapol(msg))

    dev[0].wait_connected()

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Verify SAE PMKSA caching fails if AP tries to use unrelated PMKSA
    addr = dev[0].own_addr()
    bssid = hapd2.own_addr()

    hapd1.dump_monitor()
    hapd1.set("ext_eapol_frame_io", "1")
    dev[0].set("ext_eapol_frame_io", "1")

    dev[0].select_network(id1, freq="2412")

    # Wait for EAPOL-Key msg 1/4 from hostapd to determine when associated
    msg = recv_eapol(hapd1)

    # Build own EAPOL-Key msg 1/4
    anonce = binascii.unhexlify('3333333333333333333333333333333333333333333333333333333333333333')
    counter = 1
    # PMKID KDE
    key_data = binascii.unhexlify("dd14000fac04") + pmkid
    msg = build_eapol_key_1_4(anonce, replay_counter=counter, key_info=0x88,
                              key_data=key_data)
    counter += 1
    time.sleep(0.01)
    send_eapol(dev[0], bssid, build_eapol(msg))

    # Receive EAPOL-Key msg 2/4
    msg = recv_eapol(dev[0])
    snonce = msg['rsn_key_nonce']

    (ptk, kck, kek) = pmk_to_ptk(pmk, addr, bssid, snonce, anonce, sha256=True)

    # Build own EAPOL-Key msg 3/4
    dev[0].dump_monitor()
    plain = binascii.unhexlify('30140100000fac040100000fac040100000fac08cc00dd16000fac010100dc11188831bf4aa4a8678d2b41498618')
    wrapped = aes_wrap(kek, pad_key_data(plain))
    msg = build_eapol_key_3_4(anonce, kck, wrapped, replay_counter=counter,
                              key_info=0x13c8, cmac=True)
    counter += 1
    send_eapol(dev[0], bssid, build_eapol(msg))

    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-DISCONNECTED"], timeout=10)
    dev[0].request("DISCONNECT")
    if ev is None:
        raise Exception("No connection result reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected connection")

def test_sae_pmksa_caching_and_psk(dev, apdev):
    """SAE and PMKSA caching and another ESS with PSK"""
    check_sae_capab(dev[0])

    # First, generate a PMKSA using SAE in network 1

    params = hostapd.wpa3_params(ssid="test-sae", password="12345678")
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "")
    id1 = dev[0].connect("test-sae", sae_password="12345678", key_mgmt="SAE",
                         ieee80211w="2", scan_freq="2412")
    hapd.wait_sta()
    addr = dev[0].own_addr()
    bssid = hapd.own_addr()
    pmk = binascii.unhexlify(hapd.request("GET_PMK " + addr))
    pmkid = binascii.unhexlify(hapd.get_pmksa(addr)['pmkid'])
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    dev[0].dump_monitor()

    # Then, try to use PSK and see if AP can force PMKSA caching using
    # unexpected entry from a different network.

    params = hostapd.wpa2_params(ssid="test-psk", passphrase="password")
    hapd = hostapd.add_ap(apdev[0], params)
    hapd.set("ext_eapol_frame_io", "1")
    dev[0].set("ext_eapol_frame_io", "1")

    id2 = dev[0].connect("test-psk", psk="password", scan_freq="2412",
                         wait_connect=False)

    # Wait for EAPOL-Key msg 1/4 from hostapd to determine when associated
    msg = recv_eapol(hapd)

    # Build own EAPOL-Key msg 1/4
    anonce = binascii.unhexlify('2222222222222222222222222222222222222222222222222222222222222222')
    counter = 1
    # PMKID KDE
    key_data = binascii.unhexlify("dd14000fac04") + pmkid
    msg = build_eapol_key_1_4(anonce, replay_counter=counter,
                              key_data=key_data)
    counter += 1
    send_eapol(dev[0], bssid, build_eapol(msg))

    # Receive EAPOL-Key msg 2/4
    msg = recv_eapol(dev[0])
    snonce = msg['rsn_key_nonce']

    (ptk, kck, kek) = pmk_to_ptk(pmk, addr, bssid, snonce, anonce)

    plain = binascii.unhexlify('30140100000fac040100000fac040100000fac020c00dd16000fac010100dc11188831bf4aa4a8678d2b41498618')
    wrapped = aes_wrap(kek, pad_key_data(plain))
    msg = build_eapol_key_3_4(anonce, kck, wrapped, replay_counter=counter)
    counter += 1
    send_eapol(dev[0], bssid, build_eapol(msg))

    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-DISCONNECTED"], timeout=10)
    dev[0].request("DISCONNECT")
    if ev is None:
        raise Exception("No connection result reported")
    if "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected connection")

def test_sae_accept_h2e_without_use(dev, apdev):
    """SAE AP accepting a STA that indicates H2E support without using it"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="test-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['ieee80211w'] = '2'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        # Use hunting-and-pecking, but claim support for H2E in the RSNXE
        dev[0].set("sae_pwe", "0")
        dev[0].set("sae_groups", "")
        dev[0].set("rsnxe_override_assoc", "f40120")
        dev[0].set("rsnxe_override_eapol", "f40120")
        for accept in [False, True]:
            hapd.set("sae_accept_h2e_without_use", "1" if accept else "0")
            dev[0].connect("test-sae", psk="12345678", key_mgmt="SAE",
                           ieee80211w="2", scan_freq="2412",
                           wait_connect=False)
            ev = dev[0].wait_event(["CTRL-EVENT-ASSOC-REJECT",
                                    "CTRL-EVENT-CONNECTED"], timeout=10)
            if ev is None:
                raise Exception("Connection result not reported")
            if ("CTRL-EVENT-CONNECTED" in ev) != accept:
                raise Exception("Unexpected connection result (accept=%s): %s" % (str(accept), ev))
            if accept:
                hapd.wait_sta()
                if dev[0].get_status_field("sae_h2e") != "0":
                    raise Exception("Hunting-and-pecking was not used")
            dev[0].request("REMOVE_NETWORK all")
            dev[0].request("BSSID_IGNORE clear")
            dev[0].dump_monitor()
    finally:
        dev[0].set("rsnxe_override_assoc", "NULL")
        dev[0].set("rsnxe_override_eapol", "NULL")

def test_sae_unsupported_rsne_version(dev, apdev):
    """SAE enabled and WPA AP with unsupported RSNE version"""
    skip_without_tkip(dev[0])
    check_sae_capab(dev[0])
    ssid = "test-sae"
    params = {"ssid": ssid, "wpa": "1", "wpa_key_mgmt": "WPA-PSK",
              "wpa_pairwise": "CCMP", "wpa_passphrase": "87654321",
              "vendor_elements": "30020200"}
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("sae_groups", "")
    dev[0].connect(ssid, psk="12345678", key_mgmt="WPA-PSK SAE",
                   scan_freq="2412", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], timeout=5)
    if ev is None:
        raise Exception("Scan not completed")
    time.sleep(1)
    hapd.disable()

    # Verify that the failed attempt does not prevent new connections
    params = hostapd.wpa2_params(ssid=ssid, passphrase="12345678")
    hapd2 = hostapd.add_ap(apdev[1], params)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=20)
    if ev is None:
        work = dev[0].request("RADIO_WORK show")
        raise Exception("Could not connect to the valid AP (radio work: %s)" % work.strip())
    if hapd2.own_addr() not in ev:
        raise Exception("Connected to unexpected AP: " + ev)
