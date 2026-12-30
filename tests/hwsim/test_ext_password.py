# External password storage
# Copyright (c) 2014, Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

from remotehost import remote_compatible
import logging
logger = logging.getLogger()
import os
import tempfile

import hostapd
from utils import *
from wpasupplicant import WpaSupplicant
from test_ap_hs20 import hs20_ap_params
from test_ap_hs20 import interworking_select
from test_ap_hs20 import interworking_connect
from test_eppke import check_eppke_capab
from test_pasn import check_pasn_akmp_cipher, check_pasn_capab, start_pasn_ap
from test_sae_pk import SAE_PK_SSID, SAE_PK_SEC3_PW, SAE_PK_SEC3_M, SAE_PK_19_PK

@remote_compatible
def test_ext_password_psk(dev, apdev):
    """External password storage for PSK"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)
    dev[0].request("SET ext_password_backend test:psk1=12345678")
    dev[0].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412")

def test_ext_password_psk_ap_scan_2(dev, apdev):
    """External password storage for PSK with ap_scan=2"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)
    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    wpas.interface_add("wlan5", drv_params="force_connect_cmd=1")
    wpas.set("ext_password_backend", "test:psk1=12345678")
    if "OK" not in wpas.request("AP_SCAN 2"):
        raise Exception("Failed to set AP_SCAN 2")
    # There is no BSS entry, so the SSID of the network is used
    wpas.connect("ext-pw-psk", raw_psk="ext:psk1", key_mgmt="WPA-PSK",
                 proto="RSN", pairwise="CCMP", group="CCMP", scan_freq="2412")
    wpas.request("DISCONNECT")
    wpas.wait_disconnected()

def test_ext_password_psk_not_found(dev, apdev):
    """External password storage for PSK and PSK not found"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)
    dev[0].request("SET ext_password_backend test:psk1=12345678")
    dev[0].connect("ext-pw-psk", raw_psk="ext:psk2", scan_freq="2412",
                   wait_connect=False)
    dev[1].request("SET ext_password_backend test:psk1=1234567")
    dev[1].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412",
                   wait_connect=False)
    dev[2].request("SET ext_password_backend test:psk1=1234567890123456789012345678901234567890123456789012345678901234567890")
    dev[2].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412",
                   wait_connect=False)
    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    wpas.interface_add("wlan5")
    wpas.request("SET ext_password_backend test:psk1=123456789012345678901234567890123456789012345678901234567890123q")
    wpas.connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412",
                 wait_connect=False)

    ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED"], timeout=1)
    if ev is not None:
        raise Exception("Unexpected association")
    ev = dev[1].wait_event(["CTRL-EVENT-CONNECTED"], timeout=0.1)
    if ev is not None:
        raise Exception("Unexpected association")
    ev = dev[2].wait_event(["CTRL-EVENT-CONNECTED"], timeout=0.1)
    if ev is not None:
        raise Exception("Unexpected association")
    ev = wpas.wait_event(["CTRL-EVENT-CONNECTED"], timeout=0.1)
    if ev is not None:
        raise Exception("Unexpected association")

def test_ext_password_eap(dev, apdev):
    """External password storage for EAP password"""
    params = hostapd.wpa2_eap_params(ssid="ext-pw-eap")
    hostapd.add_ap(apdev[0], params)
    dev[0].request("SET ext_password_backend test:pw0=hello|pw1=password|pw2=secret")
    dev[0].connect("ext-pw-eap", key_mgmt="WPA-EAP", eap="PEAP",
                   identity="user", password_hex="ext:pw1",
                   ca_cert="auth_serv/ca.pem", phase2="auth=MSCHAPV2",
                   scan_freq="2412")

def test_ext_password_interworking(dev, apdev):
    """External password storage for Interworking network selection"""
    skip_with_fips(dev[0])
    bssid = apdev[0]['bssid']
    params = hs20_ap_params()
    hostapd.add_ap(apdev[0], params)

    dev[0].hs20_enable()
    dev[0].request("SET ext_password_backend test:pw1=password")
    id = dev[0].add_cred_values({'realm': "example.com",
                                 'username': "hs20-test"})
    dev[0].set_cred(id, "password", "ext:pw1")
    interworking_select(dev[0], bssid, freq="2412")
    interworking_connect(dev[0], bssid, "TTLS")

def test_ext_password_file_psk(dev, apdev):
    """External password (file) storage for PSK"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)
    fd, fn = tempfile.mkstemp()
    with open(fn, "w") as f:
        f.write("psk1=12345678\n")
    os.close(fd)
    dev[0].request("SET ext_password_backend file:%s" % fn)
    dev[0].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412")
    for i in range(2):
        dev[0].request("REMOVE_NETWORK all")
        if i == 0:
            dev[0].wait_disconnected()
            dev[0].connect("ext-pw-psk", raw_psk="ext:psk2", scan_freq="2412",
                           wait_connect=False)
        else:
            dev[0].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412",
                           wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "EXT PW: No PSK found from external storage"],
                               timeout=10)
        if i == 0:
            os.unlink(fn)
        if ev is None:
            raise Exception("No connection result reported")
        if "CTRL-EVENT-CONNECTED" in ev:
            raise Exception("Unexpected connection")

def test_ext_password_file_psk_with_hash(dev, apdev):
    """External password (file) storage for PSK with hash"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678#foo")
    hostapd.add_ap(apdev[0], params)
    fd, fn = tempfile.mkstemp()
    with open(fn, "w") as f:
        f.write("# comment\n\n")
        f.write("psk1=12345678#foo\n")
    os.close(fd)
    dev[0].request("SET ext_password_backend file:%s" % fn)
    dev[0].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412")

def test_ext_password_file_with_partially_matching_keys(dev, apdev):
    """External password (file) storage with partially matching keys"""
    params = hostapd.wpa2_params(ssid="ext-pw-psk", passphrase="12345678")
    hostapd.add_ap(apdev[0], params)
    fd, fn = tempfile.mkstemp()
    with open(fn, "w") as f:
        f.write("psk=password\n")
        f.write("psk1=12345678\n")
    os.close(fd)
    dev[0].set("ext_password_backend", "file:%s" % fn)
    dev[0].connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412")
    for i in range(2):
        dev[0].request("REMOVE_NETWORK all")
        if i == 0:
            dev[0].wait_disconnected()
            dev[0].connect("ext-pw-psk", raw_psk="ext:psk12", scan_freq="2412",
                           wait_connect=False)
        else:
            dev[0].connect("ext-pw-psk", raw_psk="ext:ps", scan_freq="2412",
                           wait_connect=False)
        ev = dev[0].wait_event(["EXT PW: No PSK found from external storage"],
                               timeout=10)
        if ev is None:
            raise Exception("No connection result reported")
    dev[0].request("REMOVE_NETWORK all")
    os.unlink(fn)

@remote_compatible
def test_ext_password_sae(dev, apdev):
    """External password storage for SAE"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("ext_password_backend", "test:sae1=12345678")
    dev[0].connect("ext-pw-sae", raw_psk="ext:sae1", key_mgmt="SAE",
                   scan_freq="2412")

@remote_compatible
def test_ext_password_sae_h2e(dev, apdev):
    """External password storage for SAE with H2E"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        for sae_pwe in ["1", "2"]:
            dev[0].set("sae_pwe", sae_pwe)
            dev[0].set("ext_password_backend", "test:sae1=12345678")
            id = dev[0].connect("ext-pw-sae", raw_psk="ext:sae1",
                                key_mgmt="SAE", scan_freq="2412")
            if dev[0].get_status_field("sae_h2e") != "1":
                raise Exception("SAE H2E not used with sae_pwe=" + sae_pwe)
            dev[0].request("DISCONNECT")
            dev[0].wait_disconnected()

            # The external password can change while the network stays the same
            dev[0].request("PMKSA_FLUSH")
            dev[0].set("ext_password_backend", "test:sae1=87654321")
            dev[0].select_network(id, freq=2412)
            ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                    "CTRL-EVENT-SSID-TEMP-DISABLED"],
                                   timeout=15)
            if ev is None or "CTRL-EVENT-CONNECTED" in ev:
                raise Exception("Changed external password not used")
            dev[0].request("DISCONNECT")
            dev[0].set("ext_password_backend", "test:sae1=12345678")
            dev[0].select_network(id, freq=2412)
            dev[0].wait_connected()
            dev[0].request("REMOVE_NETWORK all")
            dev[0].wait_disconnected()
            dev[0].request("PMKSA_FLUSH")
            dev[0].dump_monitor()
    finally:
        dev[0].set("sae_pwe", "0")

@remote_compatible
def test_ext_password_sae_ext_key(dev, apdev):
    """External password storage for SAE-EXT-KEY"""
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE-EXT-KEY'
    params['ieee80211w'] = '2'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("ext_password_backend", "test:sae1=12345678")
    dev[0].connect("ext-pw-sae", raw_psk="ext:sae1", key_mgmt="SAE-EXT-KEY",
                   ieee80211w="2", scan_freq="2412")

@remote_compatible
def test_ext_password_sae_pk(dev, apdev):
    """External password storage for SAE-PK"""
    check_sae_pk_capab(dev[0])
    params = hostapd.wpa2_params(ssid=SAE_PK_SSID)
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = ['%s|pk=%s:%s' % (SAE_PK_SEC3_PW, SAE_PK_SEC3_M,
                                               SAE_PK_19_PK)]
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("ext_password_backend", "test:sae1=" + SAE_PK_SEC3_PW)
    dev[0].connect(SAE_PK_SSID, raw_psk="ext:sae1", key_mgmt="SAE",
                   scan_freq="2412")
    status = dev[0].get_status()
    if status.get("sae_h2e") != "1" or status.get("sae_pk") != "1":
        raise Exception("SAE-PK or H2E not indicated in STATUS")

def test_ext_password_sae_pk_unknown(dev, apdev, params):
    """No SAE-PK downgrade with an unreadable external password"""
    check_sae_pk_capab(dev[0])
    logfile = os.path.join(params['logdir'], 'log0')
    params = hostapd.wpa2_params(ssid=SAE_PK_SSID)
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_password'] = SAE_PK_SEC3_PW
    hapd = hostapd.add_ap(apdev[0], params)
    params['sae_password'] = ['%s|pk=%s:%s' % (SAE_PK_SEC3_PW, SAE_PK_SEC3_M,
                                               SAE_PK_19_PK)]
    # Make the station prefer the BSS without SAE-PK by default
    params['ieee80211n'] = '0'
    hapd2 = hostapd.add_ap(apdev[1], params)

    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)
    dev[0].set("ext_password_backend", "test:other=" + SAE_PK_SEC3_PW)
    dev[0].connect(SAE_PK_SSID, raw_psk="ext:sae1", key_mgmt="SAE",
                   scan_freq="2412", wait_connect=False)
    for i in range(50):
        with open(logfile, 'r') as f:
            log = f.read()
        if "SAE: No password available" in log:
            break
        time.sleep(0.1)
    else:
        raise Exception("No connection attempt")
    dev[0].request("DISCONNECT")
    if "selected BSS " + hapd2.own_addr() not in log:
        raise Exception("BSS with SAE-PK not selected")
    if "selected BSS " + hapd.own_addr() in log:
        raise Exception("BSS without SAE-PK selected")

@remote_compatible
def test_ext_password_pasn_sae(dev, apdev):
    """External password storage for PASN with SAE"""
    check_pasn_capab(dev[0])
    check_sae_capab(dev[0])
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE PASN'
    params['sae_pwe'] = "2"
    hapd = start_pasn_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "2")
        dev[0].set("ext_password_backend", "test:sae1=12345678")
        dev[0].connect("ext-pw-sae", raw_psk="ext:sae1", key_mgmt="SAE",
                       scan_freq="2412", only_add_network=True)
        check_pasn_akmp_cipher(dev[0], hapd, "SAE", "CCMP", nid="0")
    finally:
        dev[0].set("sae_pwe", "0")

def test_ext_password_pasn_during_sae(dev, apdev, params):
    """External password storage and PASN during an SAE connection"""
    check_pasn_capab(dev[0])
    check_sae_capab(dev[0])
    logfile = os.path.join(params['logdir'], 'log0')
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE'
    params['sae_pwe'] = "2"
    params['sae_groups'] = "20"
    hapd = hostapd.add_ap(apdev[0], params)
    params = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params['wpa_key_mgmt'] = 'SAE PASN'
    params['sae_pwe'] = "2"
    hapd2 = start_pasn_ap(apdev[1], params)

    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    dev[0].scan_for_bss(hapd2.own_addr(), freq=2412)
    try:
        dev[0].set("sae_pwe", "2")
        dev[0].set("sae_groups", "19 20")
        dev[0].set("ext_password_backend", "test:sae1=12345678")
        hapd.set("ext_mgmt_frame_handling", "1")
        dev[0].connect("ext-pw-sae", raw_psk="ext:sae1", key_mgmt="SAE",
                       bssid=hapd.own_addr(), scan_freq="2412",
                       wait_connect=False)

        # Hold the SAE commit with group 19 and run PASN with the other AP
        for i in range(10):
            req = hapd.mgmt_rx()
            if req is None:
                raise Exception("No Authentication frame seen")
            if req['subtype'] == 11:
                break
        else:
            raise Exception("No Authentication frame seen")
        cmd = "PASN_DRIVER auth bssid=%s akmp=SAE cipher=CCMP" % hapd2.own_addr()
        if "OK" not in dev[0].request(cmd):
            raise Exception("PASN_DRIVER failed")

        # The AP rejects group 19, so the station needs its PT for group 20
        hapd.set("ext_mgmt_frame_handling", "0")
        hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" +
                     req['frame'].hex())
        dev[0].wait_connected()
        with open(logfile, 'r') as f:
            if "Could not find PT for group" in f.read():
                raise Exception("PASN changed the PT of the SAE connection")
    finally:
        hapd.set("ext_mgmt_frame_handling", "0")
        dev[0].request("PASN_STOP")
        dev[0].set("sae_groups", "")
        dev[0].set("sae_pwe", "0")

def test_ext_password_eppke(dev, apdev):
    """External password storage for EPPKE with SAE-EXT-KEY"""
    check_eppke_capab(dev[0])
    params = hostapd.wpa3_params(ssid="ext-pw-sae", password="12345678")
    params['wpa_key_mgmt'] += ' SAE-EXT-KEY EPPKE'
    params['assoc_frame_encryption'] = '1'
    params['pmksa_caching_privacy'] = '1'
    params['eap_using_authentication_frames'] = '1'
    params['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params)

    try:
        dev[0].set("sae_pwe", "1")
        dev[0].set("ext_password_backend", "test:sae1=12345678")
        dev[0].connect("ext-pw-sae", raw_psk="ext:sae1", scan_freq="2412",
                       key_mgmt="SAE-EXT-KEY EPPKE", ieee80211w="2",
                       beacon_prot="1", pairwise="CCMP")
        hapd.wait_sta()
        sta = hapd.get_sta(dev[0].own_addr())
        if sta["auth_alg"] != "9":
            raise Exception("EPPKE not used")
    finally:
        dev[0].set("sae_pwe", "0")

def test_ext_password_save_config(dev, apdev, params):
    """External password storage and SAVE_CONFIG"""
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    params_sae = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params_sae['wpa_key_mgmt'] = 'SAE'
    params_sae['ieee80211w'] = '2'
    hapd2 = hostapd.add_ap(apdev[1], params_sae)
    config = os.path.join(params['logdir'], 'ext_password_save_config.conf')
    with open(config, "w") as f:
        f.write("update_config=1\n")
        f.write("ext_password_backend=test:psk1=12345678\n")

    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    try:
        wpas.interface_add("wlan5", config=config)
        check_sae_capab(wpas)
        wpas.connect("ext-pw-psk", raw_psk="ext:psk1", scan_freq="2412",
                     only_add_network=True)
        wpas.connect("ext-pw-sae", raw_psk="ext:psk1", key_mgmt="SAE",
                     ieee80211w="2", scan_freq="2412", only_add_network=True)
        if "OK" not in wpas.request("SAVE_CONFIG"):
            raise Exception("Failed to save configuration file")
        with open(config, "r") as f:
            data = f.read()
        logger.info("Configuration file contents: " + data)
        if data.count("psk=ext:psk1") != 2:
            raise Exception("Networks with an external PSK were not saved")

        wpas.interface_remove("wlan5")
        wpas.interface_add("wlan5", config=config)
        for ssid in ["ext-pw-psk", "ext-pw-sae"]:
            ids = [n['id'] for n in wpas.list_networks() if n['ssid'] == ssid]
            if len(ids) != 1:
                raise Exception("Saved network not found: " + ssid)
            wpas.select_network(ids[0])
            wpas.wait_connected()
            wpas.request("DISCONNECT")
            wpas.wait_disconnected()
    finally:
        try:
            wpas.interface_remove("wlan5")
        except:
            pass
