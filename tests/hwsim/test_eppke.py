# Test cases for Enhanced Privacy Protection Key Exchange (EPPKE)
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import os
import time

import hostapd
import hwsim_utils
from wpasupplicant import WpaSupplicant
from utils import *
from tshark import run_tshark
from hwsim import HWSimRadio
from test_eht import eht_mld_ap_wpa2_params, eht_mld_enable_ap, traffic_test, eht_verify_status
from tshark import run_tshark

def check_eppke_capab(dev):
    if "EPPKE" not in dev.get_capability("auth_alg"):
        raise HwsimSkip("EPPKE not supported")

def eppke_get_ap_pmk(hapd, addr):
    pmk = hapd.request("GET_PMK " + addr)
    if "FAIL" in pmk:
        raise Exception("No PMK found from hostapd for " + addr)
    return pmk

def eppke_check_pmksa_cached(hapd, addr, prev_pmk, i):
    if eppke_get_ap_pmk(hapd, addr) != prev_pmk:
        raise Exception("PMKSA caching was not used on iteration %d" % i)

def test_eppke_akm_suite_and_rsnxe_feature_flags(dev, apdev):
    """AP EPPKE AKM Advertisement with SAE base AKM and EPPKE related feature flags"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    params = hostapd.wpa3_params(ssid=ssid,
                                 password = "1234567890")
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'

    hapd = hostapd.add_ap(apdev[0], params)
    time.sleep(2)
    #TODO: Add pcap file checks to validate correct
    #RSNXE bits and AKM suite presence in Beacon frames

    #Disable all EPPKE related RSNXE flags and test
    params['assoc_frame_encryption'] = '0'
    params['pmksa_caching_privacy'] = '0'
    params['eap_using_authentication_frames'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)
    time.sleep(2)

def run_eppke_sae_ext_key(dev, apdev, group, ap_uncompressed=False,
                          sta_uncompressed=False):
    """EPPKE authentication with a Non-MLO AP with base AKM SAE-EXT-KEY and non-MLD client"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    params['pasn_groups'] = str(group)
    params['sae_groups'] = str(group)
    if ap_uncompressed:
        params['pasn_ecdh_uncompressed'] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        if sta_uncompressed:
            dev[0].set("pasn_ecdh_uncompressed", "1")
        dev[0].set("pasn_groups", str(group))
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

    finally:
        if sta_uncompressed:
            dev[0].set("pasn_ecdh_uncompressed", "0")
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_ap_with_base_akm_sae_ext_non_mld_client_19(dev, apdev):
    """EPPKE authentication with a Non-MLO AP with base AKM SAE-EXT-KEY and non-MLD client, group 19"""
    run_eppke_sae_ext_key(dev, apdev, 19)

def test_eppke_ap_with_base_akm_sae_ext_non_mld_client_20(dev, apdev):
    """EPPKE authentication with a Non-MLO AP with base AKM SAE-EXT-KEY and non-MLD client, group 20"""
    run_eppke_sae_ext_key(dev, apdev, 20)

def test_eppke_ap_with_base_akm_sae_ext_non_mld_client_21(dev, apdev):
    """EPPKE authentication with a Non-MLO AP with base AKM SAE-EXT-KEY and non-MLD client, group 21"""
    run_eppke_sae_ext_key(dev, apdev, 21)

def test_eppke_ecdh_uncompressed_ap(dev, apdev):
    """EPPKE and ECDH uncompressed representation from AP"""
    run_eppke_sae_ext_key(dev, apdev, 19, ap_uncompressed=True)

def test_eppke_ecdh_uncompressed_sta(dev, apdev):
    """EPPKE and ECDH uncompressed representation from STA"""
    run_eppke_sae_ext_key(dev, apdev, 20, sta_uncompressed=True)

def test_eppke_ecdh_uncompressed(dev, apdev):
    """EPPKE and ECDH uncompressed representation"""
    run_eppke_sae_ext_key(dev, apdev, 21, ap_uncompressed=True,
                          sta_uncompressed=True)

def test_eppke_mld_ap_with_base_akm_sae_ext_non_mld_client(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and non-MLD client"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface):
        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2", pwe='1')
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        try:
            dev[0].set("pasn_groups", "")
            dev[0].set("sae_pwe", "1")
            dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                           key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                           beacon_prot="1", pairwise="CCMP GCMP-256")
            bssid = dev[0].get_status_field("bssid")
            if hapd0.own_addr() == bssid:
                hapd0.wait_sta();
                sta = hapd0.get_sta(dev[0].own_addr())
                if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                    raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            elif hapd1.own_addr() == bssid:
                hapd1.wait_sta();
                sta = hapd1.get_sta(dev[0].own_addr())
                if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                    raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            else:
                raise Exception("Unknown BSSID: " + bssid)
            hwsim_utils.test_connectivity(dev[0], hapd0)
        finally:
            dev[0].set("pasn_groups", "")
            dev[0].set("sae_pwe", "0")

def run_eppke_mld(dev, apdev, key_mgmt, links):
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_eppke_capab(wpas)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt=key_mgmt, mfp="2", pwe='1',
                                        beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"

        freqs = []
        hapds = []
        for link in range(links):
            freqs.append(str(2412 + 5 * link))
            params["channel"] = str(link + 1)
            hapds.append(eht_mld_enable_ap(hapd_iface, link, params))
        hapd0 = hapds[0]

        wpas.set("pasn_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password=passphrase, scan_freq=" ".join(freqs),
                     key_mgmt=key_mgmt, ieee80211w="2", beacon_prot="1",
                     pairwise="CCMP GCMP-256")
        exp_links = 2 ** links - 1
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=exp_links, active_links=exp_links)
        hapd0.wait_sta();
        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(wpas, hapd0)

def test_eppke_with_base_akm_sae_ext_single_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using single link"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=1)

def test_eppke_with_base_akm_sae_ext_two_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using two links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=2)

def test_eppke_with_base_akm_sae_three_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using three links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=3)

def test_eppke_with_base_akm_sae_4_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using 4 links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=4)

def test_eppke_with_base_akm_sae_5_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using 5 links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=5)

def test_eppke_with_base_akm_sae_6_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using 6 links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=6)

def test_eppke_with_base_akm_sae_7_link(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using 7 links"""
    run_eppke_mld(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE", links=7)

def test_eppke_ap_with_base_akm_sae_ext_non_mld_client_pmksa_cached(dev, apdev):
    """EPPKE authentication with a Non-MLO AP with base AKM SAE-EXT-KEY and non-MLD client"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP", pmksa_privacy="1",
                       mac_addr="1")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        for i in range(3):
            prev_addr = dev[0].own_addr()
            prev_pmk = eppke_get_ap_pmk(hapd, prev_addr)
            dev[0].request("DISCONNECT")
            dev[0].wait_disconnected()
            # Let driver fully process disconnect before MAC address change
            time.sleep(0.5)
            dev[0].request("RECONNECT")
            dev[0].wait_connected(timeout=15, error="Reconnect timed out")
            new_addr = dev[0].own_addr()
            if new_addr == prev_addr:
                raise Exception("MAC address did not change on iteration %d" % i)
            val = dev[0].get_status_field('sae_group')
            if val is not None:
                raise Exception("SAE group claimed to have been used: " + val)
            sta = hapd.get_sta(new_addr)
            if sta['auth_alg'] != '9' or sta['AKMSuiteSelector'] != '00-0f-ac-24':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after PMKSA caching")
            eppke_check_pmksa_cached(hapd, new_addr, prev_pmk, i)
            hwsim_utils.test_connectivity(dev[0], hapd)

    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")
        dev[0].set("sae_pwe", "0")

def test_eppke_pmksa_not_retained_without_ap_pmksa_privacy(dev, apdev, params):
    """EPPKE PMKSA not retained over MAC address change without AP PMKSA caching privacy"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    ap_params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    ap_params['wpa_key_mgmt'] = ap_params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    ap_params['assoc_frame_encryption'] = '1'
    ap_params['pmksa_caching_privacy'] = '0'
    ap_params['eap_using_authentication_frames'] = '1'
    ap_params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], ap_params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP", pmksa_privacy="1",
                       mac_addr="1")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        prev_addr = dev[0].own_addr()
        prev_pmk = eppke_get_ap_pmk(hapd, prev_addr)
        if dev[0].get_pmksa(hapd.own_addr()) is None:
            raise Exception("No PMKSA cache entry on STA")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        # Let driver fully process disconnect before MAC address change
        time.sleep(0.5)
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15, error="Reconnect timed out")
        new_addr = dev[0].own_addr()
        if new_addr == prev_addr:
            raise Exception("MAC address did not change")
        hapd.wait_sta()
        sta = hapd.get_sta(new_addr)
        if sta['auth_alg'] != '9' or sta['AKMSuiteSelector'] != '00-0f-ac-24':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after reconnection")
        if eppke_get_ap_pmk(hapd, new_addr) == prev_pmk:
            raise Exception("PMKSA was retained over MAC address change without PMKSA caching privacy")
        hwsim_utils.test_connectivity(dev[0], hapd)

        # The PMKID is not anonymized without PMKSA caching privacy, so the STA
        # must not send it from the new MAC address. hostapd would not find a
        # PMKSA for the new SPA and fall back to full EPPKE anyway, so this can
        # only be detected from the transmitted frames.
        out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                         "wlan.fc.type_subtype == 0x000b && wlan.sa == " +
                         new_addr + " && wlan.rsn.pmkid.count > 0",
                         ["wlan.pmkid.akms"])
        if out.strip():
            raise Exception("PMKID used after MAC address change: " + out)

    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")
        dev[0].set("sae_pwe", "0")

def test_eppke_mld_ap_with_base_akm_sae_ext_non_mld_client_pmksa_cached(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and non-MLD client"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface):
        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2", pwe='1')
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        try:
            dev[0].set("pasn_groups", "")
            dev[0].set("sae_pwe", "1")
            dev[0].set("preassoc_mac_addr", "1")
            dev[0].set("rand_addr_lifetime", "0")
            dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                           key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                           beacon_prot="1", pairwise="CCMP GCMP-256",
                           pmksa_privacy="1", mac_addr="1")
            bssid = dev[0].get_status_field("bssid")
            if hapd0.own_addr() == bssid:
                hapd0.wait_sta();
                sta = hapd0.get_sta(dev[0].own_addr())
                if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                    raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            elif hapd1.own_addr() == bssid:
                hapd1.wait_sta();
                sta = hapd1.get_sta(dev[0].own_addr())
                if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                    raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            else:
                raise Exception("Unknown BSSID: " + bssid)
            hwsim_utils.test_connectivity(dev[0], hapd0)

            for i in range(3):
                prev_addr = dev[0].own_addr()
                if hapd0.own_addr() == bssid:
                    prev_pmk = eppke_get_ap_pmk(hapd0, prev_addr)
                else:
                    prev_pmk = eppke_get_ap_pmk(hapd1, prev_addr)
                dev[0].request("DISCONNECT")
                dev[0].wait_disconnected()
                # Let driver fully process disconnect before MAC address change
                time.sleep(0.5)
                dev[0].request("RECONNECT")
                dev[0].wait_connected(timeout=15, error="Reconnect timed out")
                new_addr = dev[0].own_addr()
                if new_addr == prev_addr:
                    raise Exception("MAC address did not change on iteration %d" % i)
                val = dev[0].get_status_field('sae_group')
                if val is not None:
                    raise Exception("SAE group claimed to have been used: " + val)

                bssid = dev[0].get_status_field("bssid")
                if hapd0.own_addr() == bssid:
                    hapd0.wait_sta();
                    sta = hapd0.get_sta(new_addr)
                    eppke_check_pmksa_cached(hapd0, new_addr, prev_pmk, i)
                elif hapd1.own_addr() == bssid:
                    hapd1.wait_sta();
                    sta = hapd1.get_sta(new_addr)
                    eppke_check_pmksa_cached(hapd1, new_addr, prev_pmk, i)
                else:
                    raise Exception("Unknown BSSID: " + bssid)

                if sta['auth_alg'] != '9' or sta['AKMSuiteSelector'] != '00-0f-ac-24':
                    raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after PMKSA caching")

                hwsim_utils.test_connectivity(dev[0], hapd0)

        finally:
            dev[0].set("pasn_groups", "")
            dev[0].set("preassoc_mac_addr", "0")
            dev[0].set("rand_addr_lifetime", "60")
            dev[0].set("sae_pwe", "0")

def run_eppke_mld_one_link_pmksa_cached(dev, apdev, key_mgmt):
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt=key_mgmt, mfp="2", pwe='1',
                                        beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas.set("pasn_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.set("preassoc_mac_addr", "1")
        wpas.set("rand_addr_lifetime", "0")
        try:
            wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                         key_mgmt=key_mgmt, ieee80211w="2", beacon_prot="1",
                         pairwise="CCMP GCMP-256", pmksa_privacy="1",
                         mac_addr="1")
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=1, active_links=1)
            hapd0.wait_sta();
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            hwsim_utils.test_connectivity(wpas, hapd0)

            for i in range(3):
                prev_addr = wpas.own_addr()
                prev_pmk = eppke_get_ap_pmk(hapd0, prev_addr)
                wpas.request("DISCONNECT")
                wpas.wait_disconnected()
                # Let driver fully process disconnect before MAC address change
                time.sleep(0.5)
                wpas.request("RECONNECT")
                wpas.wait_connected(timeout=15, error="Reconnect timed out")
                new_addr = wpas.own_addr()
                if new_addr == prev_addr:
                    raise Exception("MAC address did not change on iteration %d" % i)
                val = wpas.get_status_field('sae_group')
                if val is not None:
                    raise Exception("SAE group claimed to have been used: " + val)
                hapd0.wait_sta()
                eppke_check_pmksa_cached(hapd0, new_addr, prev_pmk, i)
                eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                                  valid_links=1, active_links=1)
                hwsim_utils.test_connectivity(wpas, hapd0)
        finally:
            wpas.set("preassoc_mac_addr", "0")
            wpas.set("rand_addr_lifetime", "60")
            wpas.set("sae_pwe", "0")

def test_eppke_with_base_akm_sae_ext_single_link_pmksa_cached(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using single link"""
    run_eppke_mld_one_link_pmksa_cached(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE")

def run_eppke_mld_two_links_pmksa_cached(dev, apdev, key_mgmt):
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt=key_mgmt, mfp="2", pwe='1',
                                        beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        wpas.set("pasn_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.set("preassoc_mac_addr", "1")
        wpas.set("rand_addr_lifetime", "0")
        try:
            wpas.connect(ssid, sae_password=passphrase, scan_freq="2412 2437",
                         key_mgmt=key_mgmt, ieee80211w="2", beacon_prot="1",
                         pairwise="CCMP GCMP-256", pmksa_privacy="1",
                         mac_addr="1")
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=3, active_links=3)
            hapd0.wait_sta();
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            hwsim_utils.test_connectivity(wpas, hapd0)

            for i in range(3):
                prev_addr = wpas.own_addr()
                prev_pmk = eppke_get_ap_pmk(hapd0, prev_addr)
                wpas.request("DISCONNECT")
                wpas.wait_disconnected()
                # Let driver fully process disconnect before MAC change
                time.sleep(0.5)
                wpas.request("RECONNECT")
                wpas.wait_connected(timeout=15, error="Reconnect timed out")
                new_addr = wpas.own_addr()
                if new_addr == prev_addr:
                    raise Exception("MAC address did not change on iteration %d" % i)
                val = wpas.get_status_field('sae_group')
                if val is not None:
                    raise Exception("SAE group claimed to have been used: " + val)
                hapd0.wait_sta()
                eppke_check_pmksa_cached(hapd0, new_addr, prev_pmk, i)
                eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                                  valid_links=3, active_links=3)
                hwsim_utils.test_connectivity(wpas, hapd0)
        finally:
            wpas.set("preassoc_mac_addr", "0")
            wpas.set("rand_addr_lifetime", "60")
            wpas.set("sae_pwe", "0")

def test_eppke_with_base_akm_sae_ext_two_link_pmksa_cached(dev, apdev):
    """EPPKE authentication with an MLD AP with base AKM SAE-EXT and MLD client using two links"""
    run_eppke_mld_two_links_pmksa_cached(dev, apdev, key_mgmt="SAE-EXT-KEY EPPKE")

def test_eppke_ap_gtk_rekey_with_base_akm_sae_ext_non_mld_client(dev, apdev):
    """EPPKE AP and GTK rekey"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    params['wpa_group_rekey'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        ev = dev[0].wait_event(["RSN: Group rekeying completed"], timeout=11)
        if ev is None:
            raise Exception("GTK rekey timed out")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_ap_gtk_rekey_with_base_akm_sae_ext_key_one_link(dev, apdev):
    """EPPKE AP and GTK rekey with MLO AP with 1 link"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2", pwe='1',
                                        beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        params['wpa_group_rekey'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas.set("pasn_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                     key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                     beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)
        hapd0.wait_sta();
        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(wpas, hapd0)
        ev = wpas.wait_event(["RSN: Group rekeying completed"], timeout=11)
        if ev is None:
            raise Exception("GTK rekey timed out")
        hwsim_utils.test_connectivity(wpas, hapd0)

def test_eppke_ap_gtk_rekey_with_base_akm_sae_ext_key_two_link(dev, apdev):
    """EPPKE AP and GTK rekey with MLO AP with 2 links"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2", pwe='1',
                                        beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['eap_using_authentication_frames'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        params['wpa_group_rekey'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        wpas.set("pasn_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password=passphrase, scan_freq="2412 2437",
                     key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                     beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)
        hapd0.wait_sta();
        sta = hapd0.get_sta(wpas.own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(wpas, hapd0)
        ev = wpas.wait_event(["RSN: Group rekeying completed"], timeout=11)
        if ev is None:
            raise Exception("GTK rekey timed out")
        hwsim_utils.test_connectivity(wpas, hapd0)

def run_eppke_ap_ptk_rekey_with_base_akm_sae_ext_non_mld_client(dev, apdev,
                                                                group=None):
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase,
                                 wpa_key_mgmt='SAE-EXT-KEY EPPKE')
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '1'
    params['wpa_ptk_rekey'] = '2'
    if group:
        params['pasn_groups'] = str(group)
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", str(group) if group else "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        s = wpas.get_status()
        eppke_check_key_len(group if group else 19, s, "initial")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        ev = dev[0].wait_event(["WPA: Key negotiation completed"])
        if ev is None:
            raise Exception("PTK rekey timed out")
        s = wpas.get_status()
        eppke_check_key_len(group if group else 19, s, "rekey")
        hwsim_utils.test_connectivity(dev[0], hapd)

    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_ap_ptk_rekey_with_base_akm_sae_ext_non_mld_client(dev, apdev):
    """EPPKE AP and PTK rekey"""
    run_eppke_sae_ptk_rekey(dev, apdev, None)

def test_eppke_ap_ptk_rekey_with_base_akm_sae_ext_non_mld_client_19(dev, apdev):
    """EPPKE AP and PTK rekey - group 19"""
    run_eppke_sae_ptk_rekey(dev, apdev, 19)

def test_eppke_ap_ptk_rekey_with_base_akm_sae_ext_non_mld_client_20(dev, apdev):
    """EPPKE AP and PTK rekey - group 20"""
    run_eppke_sae_ptk_rekey(dev, apdev, 20)

def test_eppke_ap_ptk_rekey_with_base_akm_sae_ext_non_mld_client_21(dev, apdev):
    """EPPKE AP and PTK rekey - group 21"""
    run_eppke_sae_ptk_rekey(dev, apdev, 21)

def test_eppke_ap_with_non_eppke_non_mld_client(dev, apdev):
    """Negative test: SAE authentication with an EPPKE AP and non-EPPKE non-MLD client"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY", ieee80211w="2", beacon_prot="1",
                       pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '3':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_client_with_non_eppke_ap(dev, apdev):
    """Negative test: SAE authentication with a non-EPPKE AP and EPPKE client"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2", beacon_prot="1",
                       pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '3':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_authentication_pmkid_in_assoc(dev, apdev):
    """EPPKE authentication (PMKID in Association Request after EPPKE)"""
    try:
        dev[0].set("sae_pmkid_in_assoc", "1")
        run_eppke_sae_ext_key(dev, apdev, 19)
    finally:
        dev[0].set("sae_pmkid_in_assoc", "0")

def test_eppke_fallback_no_sae_ext_key_in_ap_rsne(dev, apdev):
    """EPPKE fallback to SAE: AP does not advertise SAE-EXT-KEY in its RSNE"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-fb-no-sae-ext-key"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password = passphrase)
    # AP advertises EPPKE but only SAE (not SAE-EXT-KEY) as the base AKM.
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        # Must fall back to SAE (auth_alg=3), not EPPKE (auth_alg=9).
        if sta["AKMSuiteSelector"] != '00-0f-ac-8' or sta["auth_alg"] != '3':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def _eppke_sae_pw_id_change_params(ssid, passphrase):
    """Build hostapd params for EPPKE with SAE changing password identifiers"""
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    params["wpa_key_mgmt"] = params["wpa_key_mgmt"] + " SAE-EXT-KEY EPPKE"
    params["assoc_frame_encryption"] = "1"
    params["pmksa_caching_privacy"] = "1"
    params["sae_pwe"] = "2"
    # Changing SAE password identifier support (IEEE P802.11bi, 12.16.9)
    params["sae_pw_id_key"] = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    params["sae_pw_id_num"] = "3"
    return params

def _eppke_connect_and_wait_pw_id_change(dev, ssid, passphrase, pw_id,
                                         extra_kwargs=None):
    """Connect with EPPKE + sae_password_id_change and capture the
    'RSN: Received N SAE Password Identifier(s)' event that is emitted
    during the encrypted association response processing.

    Returns the 'RSN: Received' event string, or raises an exception if
    the connection or the KDE delivery failed.
    """
    kwargs = dict(
        sae_password=passphrase,
        sae_password_id=pw_id,
        sae_password_id_change="1",
        key_mgmt="SAE-EXT-KEY EPPKE",
        ieee80211w="2",
        beacon_prot="1",
        pairwise="CCMP",
        scan_freq="2412",
        wait_connect=False,
    )
    if extra_kwargs:
        kwargs.update(extra_kwargs)
    dev.connect(ssid, **kwargs)

    # The 'RSN: Received' event is emitted before CTRL-EVENT-CONNECTED, so
    # we must capture both in a single wait_event loop.
    pw_id_ev = None
    start = os.times()[4]
    timeout = 15
    while True:
        remaining = start + timeout - os.times()[4]
        if remaining <= 0:
            raise Exception("Connection timed out waiting for EPPKE connect")
        ev = dev.wait_event(["CTRL-EVENT-CONNECTED",
                             "RSN: Received",
                             "CTRL-EVENT-DISCONNECTED",
                             "CTRL-EVENT-SSID-TEMP-DISABLED"],
                            timeout=remaining,
        )
        if ev is None:
            raise Exception("Connection timed out waiting for EPPKE connect")
        if "CTRL-EVENT-CONNECTED" in ev:
            break
        if "CTRL-EVENT-DISCONNECTED" in ev or \
           "CTRL-EVENT-SSID-TEMP-DISABLED" in ev:
            raise Exception("Connection failed: " + ev)
        if "RSN: Received" in ev and "SAE Password Identifier" in ev:
            pw_id_ev = ev

    if pw_id_ev is None:
        raise Exception("SAE Password Identifiers KDE not received in encrypted assoc response")
    return pw_id_ev

def test_eppke_sae_pw_id_change(dev, apdev):
    """EPPKE: SAE password identifier change delivered in encrypted assoc resp"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-pwid-change"
    passphrase = "1234567890"
    pw_id = "eppke-pw-id"

    params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    params["sae_password"] = passphrase + "|id=" + pw_id
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        _eppke_connect_and_wait_pw_id_change(dev[0], ssid, passphrase, pw_id)
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != "00-0f-ac-24" or sta["auth_alg"] != "9":
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_pw_id_change_reconnect(dev, apdev):
    """EPPKE: reconnect using alternative password identifier received via encrypted assoc resp"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-pwid-reconnect"
    passphrase = "1234567890"
    pw_id = "eppke-pw-id"

    params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    params["sae_password"] = passphrase + "|id=" + pw_id
    params["disable_pmksa_caching"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        # First connection: AP delivers SAE PW IDs KDE in encrypted assoc resp
        _eppke_connect_and_wait_pw_id_change(dev[0], ssid, passphrase, pw_id)
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != "00-0f-ac-24" or sta["auth_alg"] != "9":
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        # Reconnect: the STA should use one of the alternative password
        # identifiers received in the previous encrypted assoc response.
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")

        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15,
                              error="Reconnect with alt pw id timed out")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != "00-0f-ac-24" or sta["auth_alg"] != "9":
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector after reconnect")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_pw_id_change_ap_reject(dev, apdev):
    """EPPKE: AP rejects EPPKE auth with UNKNOWN_PASSWORD_IDENTIFIER"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-pwid-reject"
    passphrase = "1234567890"
    pw_id = "eppke-pw-id"

    params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    params["sae_password"] = passphrase + "|id=" + pw_id
    params["disable_pmksa_caching"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        # First connection: AP delivers SAE PW IDs KDE
        _eppke_connect_and_wait_pw_id_change(dev[0], ssid, passphrase, pw_id)
        hapd.wait_sta()

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")

        # Rotate the AP key so it can no longer decrypt the alternative
        # password identifier the STA will present, forcing a rejection with
        # WLAN_STATUS_UNKNOWN_PASSWORD_IDENTIFIER.
        hapd.set("sae_pw_id_key",
                 "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

        dev[0].request("RECONNECT")
        # The STA should receive CTRL-EVENT-SAE-UNKNOWN-PASSWORD-IDENTIFIER
        ev = dev[0].wait_event(["CTRL-EVENT-SAE-UNKNOWN-PASSWORD-IDENTIFIER",
                                "CTRL-EVENT-CONNECTED"],
                               timeout=15)
        if ev is None:
            raise Exception("No event after AP rejection of alt password id")
        if "CTRL-EVENT-SAE-UNKNOWN-PASSWORD-IDENTIFIER" not in ev:
            raise Exception("Expected UNKNOWN_PASSWORD_IDENTIFIER event, got: " + ev)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_pw_id_change_config_file(dev, apdev, params):
    """EPPKE: SAE password identifier change persisted to config file"""
    config = params["prefix"] + ".conf.wlan5"
    with open(config, "w") as f:
        f.write("update_config=1\n")

    wpas = WpaSupplicant(global_iface="/tmp/wpas-wlan5")
    wpas.interface_add("wlan5", config=config)
    check_eppke_capab(wpas)

    ssid = "test-eppke-pwid-cfg"
    passphrase = "1234567890"
    pw_id = "eppke-pw-id"

    ap_params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    ap_params["sae_password"] = passphrase + "|id=" + pw_id
    hapd = hostapd.add_ap(apdev[0], ap_params)

    wpas.set("pasn_groups", "")
    wpas.set("sae_pwe", "1")
    _eppke_connect_and_wait_pw_id_change(wpas, ssid, passphrase, pw_id)
    hapd.wait_sta()
    hwsim_utils.test_connectivity(wpas, hapd)

    wpas.request("DISCONNECT")
    wpas.wait_disconnected()

    # Reload the interface from the config file; the alternative password
    # identifiers written by wpa_supplicant_sae_pw_id_change() must survive
    # the reload and allow a successful reconnect.
    wpas.interface_remove("wlan5")
    wpas.interface_add("wlan5", config=config)
    wpas.wait_connected(timeout=15,
                        error="Reconnect after config reload timed out")

def test_eppke_sae_pw_id_change_rsnxe_capab(dev, apdev):
    """EPPKE: STA advertises SAE_PW_ID_CHANGE capability in RSNXE when configured"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-pwid-rsnxe"
    passphrase = "1234567890"
    pw_id = "eppke-pw-id"

    params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    params["sae_password"] = passphrase + "|id=" + pw_id
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        # With sae_password_id_change=1: AP must deliver the KDE (bit 34 set)
        _eppke_connect_and_wait_pw_id_change(dev[0], ssid, passphrase, pw_id)
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != "00-0f-ac-24" or sta["auth_alg"] != "9":
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        # Verify that without sae_password_id_change the capability is NOT
        # advertised and the AP does NOT deliver the KDE.
        # Disable sae_password_id_change on the existing network and reconnect.
        net_id = dev[0].get_status_field("id")
        dev[0].set_network(net_id, "sae_password_id_change", "0")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")
        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15, error="Second connection timed out")
        hapd.wait_sta()
        ev = dev[0].wait_event(["RSN: Received"], timeout=3)
        if ev is not None and "SAE Password Identifier" in ev:
            raise Exception("AP delivered SAE PW IDs KDE even though STA did not advertise SAE_PW_ID_CHANGE capability")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_pw_id_change_reconnect_kde(dev, apdev):
    """EPPKE: KDE delivered on reconnect uses decrypted (real) password identifier"""
    # Regression test: when the STA reconnects using an encrypted alternative
    # password identifier, the AP must use the *decrypted* identifier (e.g.,
    # "eppke-pw-id") as the plaintext when generating the next SAE PW IDs KDE,
    # not the raw encrypted blob. If the raw blob were used, add_sae_pw_ids()
    # would encrypt garbage and the STA would not be able to use the resulting
    # KDE on a third connection.
    check_eppke_capab(dev[0])
    ssid = 'test-eppke-pwid-kde'
    passphrase = '1234567890'
    pw_id = 'eppke-pw-id'

    params = _eppke_sae_pw_id_change_params(ssid, passphrase)
    params['sae_password'] = passphrase + '|id=' + pw_id
    params['disable_pmksa_caching'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")

        # First connection: AP delivers SAE PW IDs KDE with the plaintext
        # identifier "eppke-pw-id".
        _eppke_connect_and_wait_pw_id_change(dev[0], ssid, passphrase, pw_id)
        hapd.wait_sta()

        # Second connection via RECONNECT: STA uses one of the encrypted
        # alternative identifiers received in the first KDE. The AP must:
        #   1. Decrypt the identifier to recover "eppke-pw-id"
        #   2. Use "eppke-pw-id" (not the encrypted blob) as the plaintext
        #      when generating the next SAE PW IDs KDE.
        # We verify (2) by checking that the AP delivers the KDE again on
        # this second connection (which requires sm->sae_pw_id to be set to
        # the decrypted identifier so the condition in wpa_auth_eid_key_delivery
        # is satisfied).
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")

        # Use wait_connect=False so we can capture the RSN: Received event
        # that is emitted before CTRL-EVENT-CONNECTED.
        dev[0].request("RECONNECT")
        pw_id_ev = None
        start = os.times()[4]
        timeout = 15
        while True:
            remaining = start + timeout - os.times()[4]
            if remaining <= 0:
                raise Exception("Second connection timed out")
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                    "RSN: Received",
                                    "CTRL-EVENT-DISCONNECTED",
                                    "CTRL-EVENT-SSID-TEMP-DISABLED"],
                                   timeout=remaining)
            if ev is None:
                raise Exception("Second connection timed out")
            if "CTRL-EVENT-CONNECTED" in ev:
                break
            if "CTRL-EVENT-DISCONNECTED" in ev or \
               "CTRL-EVENT-SSID-TEMP-DISABLED" in ev:
                raise Exception("Second connection failed: " + ev)
            if "RSN: Received" in ev and "SAE Password Identifier" in ev:
                pw_id_ev = ev
        hapd.wait_sta()
        if pw_id_ev is None:
            raise Exception("AP did not deliver SAE PW IDs KDE on second connection (dec_pw_id not set correctly)")

        # Third connection: STA uses another encrypted alternative identifier
        # from the second KDE. If the second KDE was generated with the raw
        # encrypted blob as plaintext, decryption would fail and the AP would
        # reject the third connection.
        net_id = dev[0].get_status_field("id")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].dump_monitor()
        dev[0].request("PMKSA_FLUSH")

        dev[0].request("RECONNECT")
        dev[0].wait_connected(timeout=15,
                              error="Third connection timed out - second KDE likely used wrong plaintext")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector on third connection")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def run_eppke_sae_ext_key_group_retry(dev, apdev):
    """EPPKE authentication with PASN group retry - AP supports groups 20 and 21,
    STA starts with group 19, gets rejected, retries with group 20"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid,
				 password=passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    params['pasn_groups'] = "20 21"
    params['sae_groups'] = "20 21"
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "19 20")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_ap_with_base_akm_sae_ext_legacy_client_group_retry(dev, apdev):
    """EPPKE Non-MLO AP: PASN group retry from 19 to 20 (AP supports groups 20 and 21)"""
    run_eppke_sae_ext_key_group_retry(dev, apdev)

def run_eppke_mld_ap_mld_sta_group_retry(dev, apdev):
    """EPPKE authentication with MLD AP and MLD STA (single link) with PASN group retry - AP supports groups 20 and 21, STA starts with group 19, gets rejected, retries with group 20"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2",
                                        pwe='1', beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        params['pasn_groups'] = "20 21"
        params['sae_groups'] = "20 21"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        try:
            wpas.set("pasn_groups", "19 20")
            wpas.set("sae_pwe", "1")
            wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                         key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                         beacon_prot="1", pairwise="CCMP GCMP-256")
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=1, active_links=1)
            hapd0.wait_sta()
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-24' or \
               sta["auth_alg"] != '9':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            hwsim_utils.test_connectivity(wpas, hapd0)
        finally:
            wpas.set("pasn_groups", "")
            wpas.set("sae_pwe", "0")

def test_eppke_mld_ap_with_base_akm_sae_ext_mld_sta_group_retry(dev, apdev):
    """EPPKE MLD AP with MLD STA (single link): PASN group retry from 19 to 20 (AP supports groups 20 and 21)"""
    run_eppke_mld_ap_mld_sta_group_retry(dev, apdev)

def run_eppke_mld_sta_group_retry(dev, apdev):
    """EPPKE authentication with MLD AP and MLD STA with PASN group retry - AP supports groups 20 and 21, STA starts with group 19, gets rejected, retries with group 20"""
    check_eppke_capab(dev[0])
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                        key_mgmt="SAE-EXT-KEY", mfp="2",
                                        pwe='1', beacon_prot=1)
        params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' ' + 'EPPKE'
        params['assoc_frame_encryption'] = '1'
        params['pmksa_caching_privacy'] = '1'
        params['rsn_pairwise'] = "CCMP GCMP-256"
        params['pasn_groups'] = "20 21"
        params['sae_groups'] = "20 21"
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

        try:
            wpas.set("pasn_groups", "19 20")
            wpas.set("sae_pwe", "1")
            wpas.connect(ssid, sae_password=passphrase, scan_freq="2412 2437",
                         key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                         beacon_prot="1", pairwise="CCMP GCMP-256")
            hapd0.wait_sta()
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=3, active_links=3)
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-24' or \
               sta["auth_alg"] != '9':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
            hwsim_utils.test_connectivity(wpas, hapd0)
        finally:
            wpas.set("pasn_groups", "")
            wpas.set("sae_pwe", "0")

def test_eppke_mld_sta_with_base_akm_sae_ext_group_retry(dev, apdev):
    """EPPKE MLD AP with MLD STA: PASN group retry from 19 to 20 (AP supports groups 20 and 21)"""
    run_eppke_mld_sta_group_retry(dev, apdev)

def test_eppke_without_base_akm(dev, apdev):
    """EPPKE authentication without a base AKM (eppke_unauth=1)"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-nobaseakm"
    params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="EPPKE",
                                 ieee80211w="2")
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eppke_unauth'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid, scan_freq="2412", key_mgmt="EPPKE", ieee80211w="2",
                   beacon_prot="1", pairwise="CCMP")
    hapd.wait_sta()
    sta = hapd.get_sta(dev[0].own_addr())
    if sta["AKMSuiteSelector"] != '00-0f-ac-29' or sta["auth_alg"] != '9':
        raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_eppke_sec_prof_sta_ap_no_sec_prof(dev, apdev, params):
    """EPPKE with security profiles enabled only on STA"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-sta-sec-prof"
    capfile = os.path.join(params['logdir'], "hwsim0.pcapng")
    params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="EPPKE",
                                 ieee80211w="2")
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eppke_unauth'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("security_profiles", "1")
    except:
        raise HwsimSkip("Security profiles not supported")

    try:
        dev[0].connect(ssid, scan_freq="2412", key_mgmt="EPPKE",
                       ieee80211w="2", beacon_prot="1", pairwise="CCMP")

        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-29' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("security_profiles", "0")

    # Verify that the STA included a Security Profile element in the
    # Authentication frames even though the AP does not support it
    filt = "wlan.fc.type_subtype == 0x000b && wlan.sa == %s && " \
           "wlan.ext_tag.number == 162" % dev[0].own_addr()
    out = run_tshark(capfile, filt, ["wlan.sa"])
    if out is None or dev[0].own_addr() not in out:
        raise Exception("Security Profile element not included in Authentication frame")

def test_eppke_without_base_akm_noauth_disabled(dev, apdev):
    """Negative test: EPPKE without base AKM when eppke_unauth is disabled"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-nobaseakm-neg"
    params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="EPPKE",
                                 ieee80211w="2")
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eppke_unauth'] = '0'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect(ssid, scan_freq="2412", key_mgmt="EPPKE", ieee80211w="2",
                   beacon_prot="1", pairwise="CCMP", wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                            "CTRL-EVENT-AUTH-REJECT",
                            "CTRL-EVENT-ASSOC-REJECT"], timeout=10)
    if ev and "CTRL-EVENT-CONNECTED" in ev:
        raise Exception("Unexpected connection succeeded with eppke_unauth=0")

def test_eppke_owe_mixed(dev, apdev):
    """EPPKE preferred over OWE when AP and station profile enable both"""
    check_eppke_capab(dev[0])
    check_owe_capab(dev[0])
    ssid = "test-eppke-owe-mixed"
    params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="OWE EPPKE",
                                 ieee80211w="2")
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eppke_unauth'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    dev[0].scan_for_bss(bssid, freq="2412")
    # Verify the AP advertises both the OWE (00-0f-ac-18) and the EPPKE
    # (00-0f-ac-29) AKM suite selectors in its RSNE
    ie = dev[0].get_bss(bssid)['ie']
    if '000fac12' not in ie or '000fac1d' not in ie:
        raise Exception("AP did not advertise both OWE and EPPKE AKMs: " + ie)

    dev[0].connect(ssid, scan_freq="2412", key_mgmt="OWE EPPKE",
                   ieee80211w="2", beacon_prot="1", pairwise="CCMP")
    hapd.wait_sta()

    status = dev[0].get_status()
    if status['key_mgmt'] != 'EPPKE':
        raise Exception("EPPKE not preferred over OWE; key_mgmt: " +
                        status['key_mgmt'])
    sta = hapd.get_sta(dev[0].own_addr())
    if sta['AKMSuiteSelector'] != '00-0f-ac-29' or sta['auth_alg'] != '9':
        raise Exception("Incorrect Auth Algo/AKMSuiteSelector value: " +
                        sta['auth_alg'] + " " + sta['AKMSuiteSelector'])
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_eppke_without_base_akm_mld_ap(dev, apdev):
    """EPPKE authentication without base AKM on an MLD AP (eppke_unauth=1)"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-nobaseakm-mld"

    try:
        with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
             HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
            wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
            wpas.interface_add(wpas_iface)

            params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="EPPKE",
                                         ieee80211w="2")
            params['ieee80211n'] = '1'
            params['ieee80211ax'] = '1'
            params['ieee80211be'] = '1'
            params['channel'] = '1'
            params['hw_mode'] = 'g'
            params['group_mgmt_cipher'] = "AES-128-CMAC"
            params['beacon_prot'] = '1'
            params['assoc_frame_encryption'] = '1'
            params['pmksa_caching_privacy'] = '1'
            params['eppke_unauth'] = '1'

            hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

            params['channel'] = '6'
            hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

            wpas.connect(ssid, scan_freq="2412 2437", key_mgmt="EPPKE",
                         ieee80211w="2", beacon_prot="1", pairwise="CCMP")
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=3, active_links=3)
            hapd0.wait_sta()
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-29' or \
               sta["auth_alg"] != '9':
                raise Exception(
                    "Incorrect Auth Algo/AKMSuiteSelector value")
            hwsim_utils.test_connectivity(wpas, hapd0)
    except Exception as e:
        if "MLD not supported" in str(e) or "Failed to add" in str(e):
            raise HwsimSkip("MLD not supported")
        raise

def eppke_check_key_len(group, vals, text):
    pmk_len = 32
    kck_len = 32
    if group == 19:
        kek_len = 16
        mic_len = 16
    elif group == 20:
        kek_len = 32
        mic_len = 24
    if group == 21:
        kek_len = 32
        mic_len = 32

    pmk = int(vals['pmk_len'])
    kck = int(vals['kck_len'])
    kek = int(vals['kek_len'])
    mic = int(vals['mic_len'])

    if pmk_len != pmk:
        raise Exception("Unexpected PMK length: %u != %u (%s)" % (pmk, pmk_len, text))
    if kck_len != kck:
        raise Exception("Unexpected KCK length: %u != %u (%s)" % (kck, kck_len, text))
    if kek_len != kek:
        raise Exception("Unexpected KEK length: %u != %u (%s)" % (kek, kek_len, text))
    if mic_len != mic:
        raise Exception("Unexpected MIC length: %u != %u (%s)" % (mic, mic_len, text))

def run_eppke_without_base_akm_with_rekey(dev, apdev, group, gtk=False,
                                          ptk=False):
    """EPPKE authentication without base AKM with GTK/PTK rekey and different groups"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-nobaseakm-mld"

    try:
        with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
             HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
            wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
            wpas.interface_add(wpas_iface)

            params = hostapd.wpa2_params(ssid=ssid, wpa_key_mgmt="EPPKE",
                                         ieee80211w="2")
            params['ieee80211n'] = '1'
            params['ieee80211ax'] = '1'
            params['ieee80211be'] = '1'
            params['channel'] = '1'
            params['hw_mode'] = 'g'
            params['group_mgmt_cipher'] = "AES-128-CMAC"
            params['beacon_prot'] = '1'
            params['assoc_frame_encryption'] = '1'
            params['pmksa_caching_privacy'] = '1'
            params['eppke_unauth'] = '1'
            params['pasn_groups'] = str(group)

            if gtk:
               params['wpa_group_rekey'] = '1'

            if ptk:
               params['wpa_ptk_rekey'] = '1'

            hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)

            params['channel'] = '6'
            hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)

            wpas.set("pasn_groups", str(group))
            wpas.connect(ssid, scan_freq="2412 2437", key_mgmt="EPPKE",
                         ieee80211w="2", beacon_prot="1", pairwise="CCMP")
            s = wpas.get_status()
            eppke_check_key_len(group, s, "initial")
            eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                              valid_links=3, active_links=3)
            hapd0.wait_sta()
            sta = hapd0.get_sta(wpas.own_addr())
            if sta["AKMSuiteSelector"] != '00-0f-ac-29' or \
               sta["auth_alg"] != '9':
                raise Exception(
                    "Incorrect Auth Algo/AKMSuiteSelector value")
            if gtk:
               ev = wpas.wait_event(["RSN: Group rekeying completed"],
                                    timeout=11)
               if ev is None:
                  raise Exception("GTK rekey timed out")

            if ptk:
               ev = wpas.wait_event(["WPA: Key negotiation completed"])
               if ev is None:
                  raise Exception("PTK rekey timed out")

            hwsim_utils.test_connectivity(wpas, hapd0)
            s = wpas.get_status()
            eppke_check_key_len(group, s, "rekey")
    except Exception as e:
        if "MLD not supported" in str(e) or "Failed to add" in str(e):
            raise HwsimSkip("MLD not supported")
        raise

def test_eppke_without_base_akm_with_gtk_rekey_19(dev, apdev):
    """EPPKE authentication without base AKM with GTK rekey and group 19"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 19, gtk=True, ptk=False)

def test_eppke_without_base_akm_with_gtk_rekey_20(dev, apdev):
    """EPPKE authentication without base AKM with GTK rekey and group 20"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 20, gtk=True, ptk=False)

def test_eppke_without_base_akm_with_gtk_rekey_21(dev, apdev):
    """EPPKE authentication without base AKM with GTK rekey and group 21"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 21, gtk=True, ptk=False)

def test_eppke_without_base_akm_with_ptk_rekey_19(dev, apdev):
    """EPPKE authentication without base AKM with PTK rekey and group 19"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 19, gtk=False, ptk=True)

def test_eppke_without_base_akm_with_ptk_rekey_20(dev, apdev):
    """EPPKE authentication without base AKM with PTK rekey and group 20"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 20, gtk=False, ptk=True)

def test_eppke_without_base_akm_with_ptk_rekey_21(dev, apdev):
    """EPPKE authentication without base AKM with PTK rekey and group 21"""
    run_eppke_without_base_akm_with_rekey(dev, apdev, 21, gtk=False, ptk=True)

def test_eppke_mixed_concurrent(dev, apdev):
    """One STA uses EPPKE (auth_alg=9), another uses SAE-EXT-KEY (auth_alg=3) simultaneously"""
    check_eppke_capab(dev[0])
    check_eppke_capab(dev[1])
    ssid = "test-eppke-mixed-concurrent"
    passphrase = '1234567890'

    # AP advertises both SAE-EXT-KEY and EPPKE so each STA can choose its
    # own authentication algorithm.
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    params['wpa_key_mgmt'] = params['wpa_key_mgmt'] + ' SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        # dev[0]: connects with EPPKE (auth_alg=9, AKMSuiteSelector=00-0f-ac-24)
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta()

        sta0 = hapd.get_sta(dev[0].own_addr())
        if sta0["AKMSuiteSelector"] != '00-0f-ac-24':
            raise Exception("Incorrect AKMSuiteSelector for dev[0]: " +
                            sta0["AKMSuiteSelector"])
        if sta0["auth_alg"] != '9':
            raise Exception("Expected EPPKE auth (9) for dev[0], got: " +
                            sta0["auth_alg"])

        # dev[1]: connects with SAE-EXT-KEY only (no EPPKE), falls back to
        # standard SAE authentication (auth_alg=3, AKMSuiteSelector=00-0f-ac-24)
        dev[1].set("pasn_groups", "")
        dev[1].set("sae_pwe", "1")
        dev[1].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta()

        sta1 = hapd.get_sta(dev[1].own_addr())
        if sta1["AKMSuiteSelector"] != '00-0f-ac-24':
            raise Exception("Incorrect AKMSuiteSelector for dev[1]: " +
                            sta1["AKMSuiteSelector"])
        if sta1["auth_alg"] != '3':
            raise Exception("Expected SAE auth (3) for dev[1], got: " +
                            sta1["auth_alg"])

        # Test STA-to-STA data delivery in both directions including broadcast.
        # Verifies the AP correctly forwards frames between an EPPKE STA
        # (auth_alg=9) and a standard SAE STA (auth_alg=3).
        # The GTK is delivered to dev[0] in the encrypted Association Response
        # (Key Delivery element), so broadcast should work immediately.
        hwsim_utils.test_connectivity(dev[0], dev[1])
        hwsim_utils.test_connectivity(dev[1], dev[0])

    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")
        dev[1].set("pasn_groups", "")
        dev[1].set("sae_pwe", "0")

def test_eppke_mld_two_links_different_security(dev, apdev):
    """AP MLD links configured in different AKMs"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_eppke_capab(wpas)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        link_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                             key_mgmt=None, mfp="2", pwe='1',
                                             beacon_prot=1)
        link_params['wpa_key_mgmt'] = 'WPA-PSK EPPKE'
        link_params['assoc_frame_encryption'] = '1'
        link_params['pmksa_caching_privacy'] = '1'
        link_params['eap_using_authentication_frames'] = '1'
        link_params['rsn_pairwise'] = "CCMP GCMP-256"
        link_params['eppke_unauth'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, link_params)

        link_params['channel'] = '6'
        link_params['wpa_key_mgmt'] = 'SAE-EXT-KEY EPPKE'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, link_params)

        wpas.connect(ssid, scan_freq="2412 2437", key_mgmt="EPPKE",
                     ieee80211w="2", beacon_prot="1", pairwise="CCMP")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)

def test_eppke_rsno(dev, apdev):
    """EPPKE with RSNO"""
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa2_params(ssid=ssid,
                                 passphrase=passphrase,
                                 ieee80211w='1')
    params['rsn_override_key_mgmt'] = 'SAE-EXT-KEY EPPKE'
    params['rsn_override_pairwise'] = 'CCMP GCMP-256'
    params['rsn_override_mfp'] = '2'
    params['beacon_prot'] = '1'
    params['sae_groups'] = '19'
    params['sae_require_mfp'] = '1'
    params['sae_pwe'] = '2'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].set("rsn_overriding", "1")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")
        dev[0].set("rsn_overriding", "0")

def run_eppke_sae_ptk_rekey(dev, apdev, group):
    check_eppke_capab(dev[0])
    ssid = "test-eppke-authentication"
    passphrase = '1234567890'
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase,
                                 wpa_key_mgmt='SAE-EXT-KEY EPPKE')
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    params['wpa_ptk_rekey'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "1")
        dev[0].set("preassoc_mac_addr", "1")
        dev[0].set("rand_addr_lifetime", "0")
        dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP", pmksa_privacy="1",
                       mac_addr="1")
        hapd.wait_sta();
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)

        for i in range(3):
            prev_addr = dev[0].own_addr()
            prev_pmk = eppke_get_ap_pmk(hapd, prev_addr)
            dev[0].request("DISCONNECT")
            dev[0].wait_disconnected()
            # Let driver fully process disconnect before MAC address change
            time.sleep(0.5)
            dev[0].request("RECONNECT")
            dev[0].wait_connected(timeout=15, error="Reconnect timed out")
            new_addr = dev[0].own_addr()
            if new_addr == prev_addr:
                raise Exception("MAC address did not change on iteration %d" % i)
            val = dev[0].get_status_field('sae_group')
            if val is not None:
                raise Exception("SAE group claimed to have been used: " + val)
            sta = hapd.get_sta(new_addr)
            if sta['auth_alg'] != '9' or sta['AKMSuiteSelector'] != '00-0f-ac-24':
                raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after PMKSA caching")
            eppke_check_pmksa_cached(hapd, new_addr, prev_pmk, i)
            hwsim_utils.test_connectivity(dev[0], hapd)

    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("preassoc_mac_addr", "0")
        dev[0].set("rand_addr_lifetime", "60")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_ptk_rekey_group_19(dev, apdev):
    """EPPKE[SAE] authentication and PTK rekeying with group 19"""
    run_eppke_sae_ptk_rekey(dev, apdev, 19)

def test_eppke_sae_ptk_rekey_group_20(dev, apdev):
    """EPPKE[SAE] authentication and PTK rekeying with group 20"""
    run_eppke_sae_ptk_rekey(dev, apdev, 20)

def test_eppke_sae_ptk_rekey_group_21(dev, apdev):
    """EPPKE[SAE] authentication and PTK rekeying with group 21"""
    run_eppke_sae_ptk_rekey(dev, apdev, 21)

def check_auth_comeback_result(params, known_sta):
    out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                     "wlan.fc.type_subtype == 0x000b && wlan.fixed.status_code == 0x00a9",
                     display=['frame.number'])
    if not known_sta and not out.splitlines():
        raise Exception("Authentication frame 2 with statusCode AUTH_REFUSED_TEMPORARILY not found")

    if known_sta and out.splitlines():
        raise Exception("Unexpected AUTH_REFUSED_TEMPORARILY with Known STA identification")

def check_auth_comeback_cleanup(hapds):
    for hapd in hapds:
        ev = hapd.wait_event(["AP-STA-DISCONNECTED"], timeout=20)
        if ev:
            return

    # A missing disconnected event could indicate either:
    # - No EPPKE Auth1 received post SA Query time out, or
    # - Cleanup was not performed on receipt of EPPKE Auth1 after SA Query
    #   timed out.
    raise Exception("Expected old association cleanup after SA Query timeout")

def run_reassoc_change_sta_link_addr(dev, apdev, params, known_sta=False):
    """Authentication comeback on reassociation with a different STA link address"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_eppke_capab(wpas)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="SAE-EXT-KEY EPPKE",
                                           mfp="2", pwe='1', beacon_prot=1)
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        ap_params['assoc_frame_encryption'] = '1'
        ap_params['pmksa_caching_privacy'] = '1'
        if known_sta:
            ap_params['known_sta_identification'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, ap_params)

        wpas.set("sae_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                     key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                     beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

        wpas.request("REASSOCIATE")

        check_auth_comeback_result(params, known_sta)
        check_auth_comeback_cleanup([hapd0])

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

def test_eppke_reassoc_change_sta_link_addr(dev, apdev, params):
    """Single link reassociation with STA link address change"""
    run_reassoc_change_sta_link_addr(dev, apdev, params)

def test_eppke_reassoc_change_sta_link_addr_known_sta(dev, apdev, params):
    """Single link reassociation with Known STA identification"""
    run_reassoc_change_sta_link_addr(dev, apdev, params, known_sta=True)

def run_reassoc_two_link_change_sta_link_addr(dev, apdev, params,
                                              known_sta=False):
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_eppke_capab(wpas)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="SAE-EXT-KEY EPPKE",
                                           mfp="2", pwe='1', beacon_prot=1)
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        ap_params['assoc_frame_encryption'] = '1'
        ap_params['pmksa_caching_privacy'] = '1'
        if known_sta:
            ap_params['known_sta_identification'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, ap_params)

        ap_params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, ap_params)

        wpas.set("sae_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password=passphrase, scan_freq="2412 2437",
                     key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                     beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)
        wpas.request("REASSOCIATE")

        check_auth_comeback_result(params, known_sta)
        check_auth_comeback_cleanup([hapd0, hapd1])

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd1, 2412, 20, is_ht=True, mld=True,
                          valid_links=3, active_links=3)

def test_eppke_two_link_reassoc_change_sta_link_addr(dev, apdev, params):
    """Two link reassociation with STA link address change"""
    run_reassoc_two_link_change_sta_link_addr(dev, apdev, params)

def test_eppke_two_link_reassoc_change_sta_link_addr_known_sta(dev, apdev,
                                                               params):
    """Two link reassociation with known STA identification"""
    run_reassoc_two_link_change_sta_link_addr(dev, apdev, params,
                                              known_sta=True)

# Initial:
#    AP MLD Link-1 (2.412 GHz) <-> STA Link Addr=L1, STA MLD Addr=M1
#
# Roam:
#    AP MLD Link-2 (2.437 GHz) <-> STA Link Addr=L2, STA MLD Addr=M1
#
def run_roam_across_links_in_ap_mld(dev, apdev, params, known_sta=False):
    """Authentication comeback while roaming across AP MLD links"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_eppke_capab(wpas)

        passphrase = '1234567890'
        ssid = "test-eppke-authentication"
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="SAE-EXT-KEY EPPKE",
                                           mfp="2", pwe='1', beacon_prot=1)
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        ap_params['assoc_frame_encryption'] = '1'
        ap_params['pmksa_caching_privacy'] = '1'
        ap_params['bssid'] = '00:11:22:33:44:01'
        if known_sta:
            ap_params['known_sta_identification'] = '1'
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, ap_params)

        ap_params['channel'] = '6'
        ap_params['bssid'] = '00:11:22:33:44:02'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, ap_params)

        wpas.set("sae_groups", "")
        wpas.set("sae_pwe", "1")
        wpas.set("mld_connect_bssid_pref", "00:11:22:33:44:01")
        wpas.set("mld_force_single_link", "1")
        id = wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                          key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                          beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

        wpas.set("mld_force_single_link", "1")

        wpas.set_network(id, 'scan_freq', '2412 2437')
        wpas.set_network(id, 'bssid_ignore', hapd0.own_addr())
        wpas.request("REASSOCIATE")

        check_auth_comeback_result(params, known_sta)
        check_auth_comeback_cleanup([hapd0])

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd1, 2437, 20, is_ht=True, mld=True,
                          valid_links=2, active_links=2)

def test_eppke_roam_across_links_in_ap_mld(dev, apdev, params):
    """Authentication comeback while roaming across AP MLD links"""
    run_roam_across_links_in_ap_mld(dev, apdev, params)

def test_eppke_roam_across_links_in_ap_mld_known_sta(dev, apdev, params):
    """Authentication comeback while roaming across AP MLD links with a Known STA"""
    run_roam_across_links_in_ap_mld(dev, apdev, params, known_sta=True)

# Initial:
#    AP MLD-0 <-> STA Link Addr=L1, STA MLD Addr=M1

# Roam:
#    AP MLD-1 <-> STA Link Addr=L2, STA MLD Addr=M1
#
def run_eppke_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                                eppke_on_initial=True,
                                                eppke_on_reassociate=True):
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
                                           key_mgmt="SAE-EXT-KEY EPPKE",
                                           mfp="2", pwe='1', beacon_prot=1)
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        if eppke_on_initial:
            ap_params['assoc_frame_encryption'] = '1'
            ap_params['pmksa_caching_privacy'] = '1'
        ap_params['known_sta_identification'] = '1'
        hapd0 = eht_mld_enable_ap(hapd0_iface, 0, ap_params)

        wpas.set("sae_pwe", "1")
        id = wpas.connect(ssid, sae_password=passphrase, scan_freq="2412",
                          key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                          beacon_prot="1", pairwise="CCMP GCMP-256")
        eht_verify_status(wpas, hapd0, 2412, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

        # Start the second AP MLD
        ap_params = eht_mld_ap_wpa2_params(ssid, passphrase,
                                           key_mgmt="SAE-EXT-KEY EPPKE",
                                           mfp="2", beacon_prot=1)
        ap_params["channel"] = '6'
        ap_params['rsn_pairwise'] = "CCMP GCMP-256"
        if eppke_on_reassociate:
            ap_params['assoc_frame_encryption'] = '1'
            ap_params['pmksa_caching_privacy'] = '1'
        ap_params['known_sta_identification'] = '1'
        hapd1 = eht_mld_enable_ap(hapd1_iface, 0, ap_params)

        wpas.set_network(id, 'scan_freq', '2412 2437')
        wpas.set_network(id, 'bssid_ignore', hapd0.own_addr())
        wpas.request("REASSOCIATE")

        if eppke_on_reassociate:
            out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                             "wlan.fc.type_subtype == 0x000b && wlan.fixed.status_code == 0x00a9",
                             display=['frame.number'])
            if not out.splitlines():
                raise Exception("Authentication frame 2 with statusCode AUTH_REFUSED_TEMPORARILY not found")

            ev = hapd0.wait_event(["AP-STA-DISCONNECTED"], timeout=20)
            # A missing disconnected event could indicate either:
            # - No EPPKE Auth1 received post SA Query time out, or
            # - Cleanup was not performed on receipt of EPPKE Auth1 after
            #   SA Query timed out.
            if ev is None:
                raise Exception("Expected old Association cleanup on incoming EPPKE Auth post SA Query timeout on hapd0")

        wpas.wait_connected(timeout=10)
        eht_verify_status(wpas, hapd1, 2437, 20, is_ht=True, mld=True,
                          valid_links=1, active_links=1)

def test_eppke_roam_across_different_ap_mlds(dev, apdev, params):
    """Authentication comeback while roaming between AP MLDs"""
    run_eppke_slo_roam_across_different_ap_mlds(dev, apdev, params)

def test_eppke_roam_non_11bi_to_11bi(dev, apdev, params):
    """Authentication comeback for non-11bi to 11bi connection"""
    run_eppke_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                                eppke_on_initial=False)

def test_eppke_roam_11bi_to_non_11bi(dev, apdev, params):
    """Roam from 11bi to non-11bi connection"""
    run_eppke_slo_roam_across_different_ap_mlds(dev, apdev, params,
                                                eppke_on_reassociate=False)

def eppke_get_pmksa(dev, hapd, id):
    res = dev.request("PMKSA_GET %s" % id)
    if "FAIL" in res:
        raise HwsimSkip("PMKSA_GET not supported in the build")
    if not res.startswith(hapd.own_addr()):
        raise Exception("No PMKSA entry for the network: " + res)
    vals = res.split(' ')
    pmk_h = hapd.request("GET_PMK " + dev.own_addr())
    if pmk_h != vals[2]:
        raise Exception("PMK mismatch: hostapd %s, wpa_supplicant %s" %
                        (pmk_h, vals[2]))
    return vals[1], vals[2]

def run_eppke_pmksa_privacy(dev, apdev, privacy):
    check_eppke_capab(dev[0])
    ssid = "test-eppke-pmksa-privacy"
    passphrase = "12345678"
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    params['wpa_key_mgmt'] += ' SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        id = dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                            key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                            pairwise="CCMP",
                            pmksa_privacy="1" if privacy else "0")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[0], hapd)
        addr = dev[0].own_addr()
        pmkid1, pmk1 = eppke_get_pmksa(dev[0], hapd, id)

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        dev[0].dump_monitor()
        dev[0].request("RECONNECT")
        dev[0].wait_connected()
        hapd.wait_sta()

        if dev[0].own_addr() != addr:
            raise Exception("Unexpected MAC address change")
        sta = hapd.get_sta(addr)
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after PMKSA caching")
        hwsim_utils.test_connectivity(dev[0], hapd)

        pmkid2, pmk2 = eppke_get_pmksa(dev[0], hapd, id)
        if pmk1 != pmk2:
            raise Exception("PMKSA caching was not used")
        if privacy and pmkid1 == pmkid2:
            raise Exception("PMKID did not rotate")
        if not privacy and pmkid1 != pmkid2:
            raise Exception("PMKID changed unexpectedly")
    finally:
        dev[0].set("sae_pwe", "0")

def test_eppke_pmksa_privacy(dev, apdev):
    """EPPKE with PMKSA caching privacy"""
    run_eppke_pmksa_privacy(dev, apdev, True)

def test_eppke_pmksa_privacy_disabled(dev, apdev):
    """EPPKE with PMKSA caching privacy disabled on the STA"""
    run_eppke_pmksa_privacy(dev, apdev, False)

def run_eppke_pmksa_other_addr(dev, apdev, sta_privacy):
    check_eppke_capab(dev[0])
    check_eppke_capab(dev[1])
    ssid = "test-eppke-pmksa-privacy"
    passphrase = "12345678"
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    params['wpa_key_mgmt'] += ' SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)
    privacy = "1" if sta_privacy else "0"

    try:
        for i in range(2):
            dev[i].set("sae_pwe", "1")
        id0 = dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                             key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                             pairwise="CCMP", pmksa_privacy=privacy)
        hapd.wait_sta(dev[0].own_addr())
        pmkid1, pmk1 = eppke_get_pmksa(dev[0], hapd, id0)
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()

        # Use the PMKSA from another MAC address
        id1 = dev[1].connect(ssid, sae_password=passphrase, scan_freq="2412",
                             key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                             pairwise="CCMP", pmksa_privacy=privacy,
                             only_add_network=True)
        copy_pmksa(dev[0], id0, dev[1], id1)
        dev[1].select_network(id1, freq="2412")
        dev[1].wait_connected()
        addr1 = dev[1].own_addr()
        hapd.wait_sta(addr1)
        sta = hapd.get_sta(addr1)
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '9':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        hwsim_utils.test_connectivity(dev[1], hapd)

        pmkid2, pmk2 = eppke_get_pmksa(dev[1], hapd, id1)
        if not sta_privacy:
            # Without PMKSA caching privacy negotiated, the AP looks up the
            # PMKSA based on the MAC address, does not find it, and falls back
            # to full EPPKE authentication.
            if pmk1 == pmk2:
                raise Exception("PMKSA caching was used unexpectedly")
            if pmkid1 == pmkid2:
                raise Exception("PMKID did not change")
        elif pmk1 != pmk2:
            raise Exception("PMKSA caching was not used")
    finally:
        for i in range(2):
            dev[i].set("sae_pwe", "0")

def test_eppke_pmksa_privacy_other_addr(dev, apdev):
    """EPPKE PMKSA caching privacy with PMKSA used from another MAC address"""
    run_eppke_pmksa_other_addr(dev, apdev, True)

def test_eppke_pmksa_other_addr_sta_no_privacy(dev, apdev):
    """EPPKE PMKSA used from another MAC address without STA PMKSA caching privacy"""
    run_eppke_pmksa_other_addr(dev, apdev, False)

def test_eppke_ap_sae_pmksa_other_addr(dev, apdev):
    """EPPKE AP and SAE PMKSA used from another MAC address"""
    check_eppke_capab(dev[0])
    check_sae_capab(dev[0])
    check_sae_capab(dev[1])
    ssid = "test-eppke-pmksa-privacy"
    passphrase = "12345678"
    params = hostapd.wpa3_params(ssid=ssid, password=passphrase)
    params['wpa_key_mgmt'] += ' SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)
    bssid = hapd.own_addr()

    try:
        for i in range(2):
            dev[i].set("sae_groups", "")
            dev[i].set("sae_pwe", "1")
        # The STAs use SAE authentication instead of EPPKE.
        id0 = dev[0].connect(ssid, sae_password=passphrase, scan_freq="2412",
                             key_mgmt="SAE-EXT-KEY", ieee80211w="2",
                             pairwise="CCMP", pmksa_privacy="1")
        addr0 = dev[0].own_addr()
        hapd.wait_sta(addr0)
        sta = hapd.get_sta(addr0)
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '3':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value")
        pmksa1 = dev[0].get_pmksa(bssid)
        if pmksa1 is None:
            raise Exception("No PMKSA cache entry created")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()

        # Use the PMKSA from another MAC address
        id1 = dev[1].connect(ssid, sae_password=passphrase, scan_freq="2412",
                             key_mgmt="SAE-EXT-KEY", ieee80211w="2",
                             pairwise="CCMP", pmksa_privacy="1",
                             only_add_network=True)
        copy_pmksa(dev[0], id0, dev[1], id1)
        dev[1].select_network(id1, freq="2412")
        # PMKSA caching privacy is not used with SAE authentication even
        # though the AP supports it with EPPKE, so the AP does not find the
        # PMKSA for the other MAC address and rejects the PMKSA caching
        # attempt.
        ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-ASSOC-REJECT"], timeout=15)
        if ev is None:
            raise Exception("Connection result not reported")
        if "CTRL-EVENT-ASSOC-REJECT" not in ev or "status_code=53" not in ev:
            raise Exception("PMKSA caching not attempted: " + ev)
        # The STA falls back to full SAE authentication.
        dev[1].wait_connected()
        addr1 = dev[1].own_addr()
        hapd.wait_sta(addr1)
        sta = hapd.get_sta(addr1)
        if sta["AKMSuiteSelector"] != '00-0f-ac-24' or sta["auth_alg"] != '3':
            raise Exception("Incorrect Auth Algo/AKMSuiteSelector value after reconnection")
        hwsim_utils.test_connectivity(dev[1], hapd)

        pmksa2 = dev[1].get_pmksa(bssid)
        if pmksa2 is None:
            raise Exception("No PMKSA cache entry after reconnection")
        if pmksa1['pmkid'] == pmksa2['pmkid']:
            raise Exception("PMKSA caching was used unexpectedly")
    finally:
        for i in range(2):
            dev[i].set("sae_pwe", "0")

def run_eppke_sae_vlan(dev, apdev, password, password_id, vlan):
    check_eppke_capab(dev[0])
    ssid = "test-eppke-vlan"
    pw = ['default|vlanid=1', 'secret2|vlanid=2|id=id2']
    params = hostapd.wpa3_params(ssid=ssid, password=pw)
    params['wpa_key_mgmt'] = 'SAE SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['sae_pwe'] = '2'
    params['pasn_groups'] = '19'
    params['sae_groups'] = '19'
    params['dynamic_vlan'] = '1'
    hapd = hostapd.add_ap(apdev[0], params)
    addr = dev[0].own_addr()

    try:
        dev[0].set("pasn_groups", "19")
        dev[0].set("sae_pwe", "1")
        dev[0].connect(ssid, sae_password=password,
                       sae_password_id=password_id, scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        for i in range(2):
            ev = hapd.wait_sta(addr=addr)
            if "vlanid=%d" % vlan not in ev.split():
                raise Exception("Unexpected VLAN ID (%d): %s" % (i, ev))
            sta = hapd.get_sta(addr)
            if sta["auth_alg"] != '9':
                raise Exception("EPPKE not used: " + sta["auth_alg"])
            if i == 0:
                # Reconnect using PMKSA caching
                dev[0].request("DISCONNECT")
                dev[0].wait_disconnected()
                hapd.wait_sta_disconnect(addr=addr)
                dev[0].request("RECONNECT")
                dev[0].wait_connected()
    finally:
        dev[0].set("pasn_groups", "")
        dev[0].set("sae_pwe", "0")

def test_eppke_sae_vlan(dev, apdev):
    """EPPKE with base AKM SAE-EXT-KEY and VLAN ID for the password"""
    run_eppke_sae_vlan(dev, apdev, "default", None, 1)

def test_eppke_sae_vlan_password_id(dev, apdev):
    """EPPKE with base AKM SAE-EXT-KEY and VLAN ID based on password identifier"""
    run_eppke_sae_vlan(dev, apdev, "secret2", "id2", 2)
