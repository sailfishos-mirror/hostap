# External password storage
# Copyright (c) 2014, Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

from remotehost import remote_compatible
import ctypes
import logging
logger = logging.getLogger()
import glob
import hashlib
import os
import shutil
import signal
import subprocess
import tempfile
import time

import hostapd
from hwsim import HWSimRadio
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

def softhsm_module():
    util = shutil.which("softhsm2-util")
    if not util:
        raise HwsimSkip("softhsm2-util not available")
    prefix = os.path.dirname(os.path.dirname(os.path.realpath(util)))
    paths = [os.path.join(prefix, "lib", "softhsm", "libsofthsm2.so")]
    paths += glob.glob(os.path.join(prefix, "lib", "*", "softhsm",
                                    "libsofthsm2.so"))
    paths += glob.glob(os.path.join(prefix, "lib*", "pkcs11",
                                    "libsofthsm2.so"))
    for path in paths:
        if os.path.exists(path):
            return util, path
    raise HwsimSkip("SoftHSM PKCS#11 module not found")

def softhsm_token(params, prefix, pin="1234"):
    """Create a SoftHSM token labeled wifi"""
    util, module = softhsm_module()
    # Not prefix.*: run-tests.py reads those files after the test
    tokens = os.path.join(params['logdir'], 'softhsm-' + prefix)
    if os.path.exists(tokens):
        shutil.rmtree(tokens)
    os.mkdir(tokens)
    conf = os.path.join(params['logdir'], prefix + '.softhsm2.conf')
    with open(conf, "w") as f:
        f.write("directories.tokendir = %s\n" % tokens)
        f.write("objectstore.backend = file\n")
    env = dict(os.environ, SOFTHSM2_CONF=conf)
    subprocess.check_call([util, "--init-token", "--free", "--label", "wifi",
                           "--so-pin", "5678", "--pin", pin], env=env,
                          stdout=subprocess.DEVNULL)
    return module, env

def softhsm_objects(module, env, label, create=None, private=False,
                    destroyable=True, value=None):
    """Count the data objects with the label on the token wifi

    With create, first add an object with that value. With value, count only
    the objects with that value.
    """
    CK_ULONG = ctypes.c_ulong
    class CK_ATTRIBUTE(ctypes.Structure):
        _fields_ = [("type", CK_ULONG), ("pValue", ctypes.c_void_p),
                    ("ulValueLen", CK_ULONG)]

    def attrs(vals):
        bufs = [ctypes.create_string_buffer(v, len(v)) for t, v in vals]
        a = (CK_ATTRIBUTE * len(vals))()
        for i, (t, v) in enumerate(vals):
            a[i] = CK_ATTRIBUTE(t, ctypes.cast(bufs[i], ctypes.c_void_p),
                                len(v))
        return a, bufs

    def call(func, *args):
        res = getattr(lib, func)(*args)
        if res != 0:
            raise Exception("%s failed: 0x%x" % (func, res))

    lib = ctypes.CDLL(module)
    old = os.environ.get("SOFTHSM2_CONF")
    os.environ["SOFTHSM2_CONF"] = env["SOFTHSM2_CONF"]
    call("C_Initialize", None)
    try:
        slots = (CK_ULONG * 8)()
        num = CK_ULONG(8)
        call("C_GetSlotList", ctypes.c_ubyte(1), slots, ctypes.byref(num))
        for slot in slots[:num.value]:
            info = ctypes.create_string_buffer(512)
            call("C_GetTokenInfo", CK_ULONG(slot), info)
            if info.raw[:32].rstrip() == b"wifi":
                break
        else:
            raise Exception("Token not found")

        session = CK_ULONG()
        # CKF_RW_SESSION | CKF_SERIAL_SESSION
        call("C_OpenSession", CK_ULONG(slot), CK_ULONG(6), None, None,
             ctypes.byref(session))
        call("C_Login", session, CK_ULONG(1), b"1234", CK_ULONG(4))

        # CKA_CLASS = CKO_DATA, CKA_LABEL
        templ = [(0, bytes(CK_ULONG(0))), (3, label.encode())]
        if create:
            # CKA_TOKEN, CKA_PRIVATE, CKA_DESTROYABLE, CKA_VALUE
            a, bufs = attrs(templ + [(1, b"\x01"),
                                     (2, b"\x01" if private else b"\x00"),
                                     (0x172,
                                      b"\x01" if destroyable else b"\x00"),
                                     (0x11, create.encode())])
            obj = CK_ULONG()
            call("C_CreateObject", session, a, CK_ULONG(len(a)),
                 ctypes.byref(obj))

        if value:
            templ.append((0x11, value.encode()))
        a, bufs = attrs(templ)
        objs = (CK_ULONG * 32)()
        num = CK_ULONG()
        call("C_FindObjectsInit", session, a, CK_ULONG(len(a)))
        call("C_FindObjects", session, objs, CK_ULONG(32), ctypes.byref(num))
        call("C_FindObjectsFinal", session)
        return num.value
    finally:
        lib.C_Finalize(None)
        if old is None:
            del os.environ["SOFTHSM2_CONF"]
        else:
            os.environ["SOFTHSM2_CONF"] = old

class Pkcs11Wpas(object):
    """wpa_supplicant with the pkcs11 backend, in its own environment"""

    def __init__(self, iface, params, prefix, env=None):
        self.iface = iface
        self.env = env
        self.wpas = None
        self.logfile = os.path.join(params['logdir'], prefix + '.log-wpas')
        self.pidfile = os.path.join(params['logdir'], prefix + '.pid-wpas')
        self.conffile = os.path.join(params['logdir'], prefix + '.conf')
        # wpa_supplicant appends to the log, so remove one of an earlier run
        for f in [self.logfile, self.pidfile]:
            if os.path.exists(f):
                os.unlink(f)
        self.prg = os.path.join(params['logdir'], 'alt-wpa_supplicant',
                                'wpa_supplicant', 'wpa_supplicant')
        if not os.path.exists(self.prg):
            self.prg = '../../wpa_supplicant/wpa_supplicant'
        with open(self.prg, "rb") as f:
            if b"EXT PW PKCS11:" not in f.read():
                raise HwsimSkip("pkcs11 external password backend not "
                                "supported in the build")

    def log(self):
        with open(self.logfile, "r") as f:
            return f.read()

    def write_config(self, backend, extra="", end=""):
        with open(self.conffile, "w") as f:
            f.write("ctrl_interface=DIR=/var/run/wpa_supplicant\n")
            f.write("update_config=1\n")
            f.write(extra)
            f.write("ext_password_backend=%s\n" % backend)
            f.write('network={\n\tssid="ext-pw-psk"\n\tpsk=ext:psk1\n')
            f.write('\tscan_freq=2412\n\tdisabled=1\n%s}\n' % end)

    def start(self, backend, extra="", fail=False, args=[], end=""):
        self.write_config(backend, extra, end)
        arg = [self.prg, '-BddtK', '-P', self.pidfile, '-f', self.logfile,
               '-Dnl80211', '-c', self.conffile, '-i', self.iface] + args
        logger.info("Start wpa_supplicant: " + str(arg))
        res = subprocess.call(arg, env=self.env)
        if res != 0:
            if fail:
                return None
            raise Exception("wpa_supplicant did not start")
        if fail:
            raise Exception("wpa_supplicant started with an invalid backend")
        self.wpas = WpaSupplicant(ifname=self.iface)
        return self.wpas

    def stop(self):
        if self.wpas:
            self.wpas.close_monitor()
            self.wpas.request("TERMINATE")
            self.wpas = None
        for i in range(50):
            if not os.path.exists(self.pidfile):
                return
            time.sleep(0.1)
        with open(self.pidfile, "r") as f:
            os.kill(int(f.read().strip()), signal.SIGTERM)

    def restart(self, backend, extra=""):
        self.stop()
        return self.start(backend, extra)

    def save_fail(self):
        with open(self.conffile, "r") as f:
            before = f.read()
        if "FAIL" not in self.wpas.request("SAVE_CONFIG"):
            raise Exception("SAVE_CONFIG did not fail")
        with open(self.conffile, "r") as f:
            if f.read() != before:
                raise Exception("Configuration file changed")

    def save(self, secret):
        if "OK" not in self.wpas.request("SAVE_CONFIG"):
            raise Exception("Failed to save configuration file")
        with open(self.conffile, "r") as f:
            data = f.read()
        logger.info("Configuration file contents: " + data)
        if "psk=ext:psk1" not in data:
            raise Exception("External PSK not saved")
        if secret in data:
            raise Exception("PSK saved in the configuration file")

def pkcs11_connect(wpas, expect):
    wpas.select_network(0)
    ev = wpas.wait_event(["CTRL-EVENT-CONNECTED",
                          "WPA: 4-Way Handshake failed",
                          "EXT PW: No PSK found from external storage"],
                         timeout=15)
    if ev is None:
        raise Exception("No connection result reported")
    if expect not in ev:
        raise Exception("Unexpected connection result: " + ev)
    wpas.request("DISCONNECT")
    if "CTRL-EVENT-CONNECTED" in ev:
        wpas.wait_disconnected()

def test_ext_password_pkcs11_psk(dev, apdev, params):
    """External password storage on a PKCS#11 token for PSK"""
    prefix = "ext_password_pkcs11_psk"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            run_ext_password_pkcs11_psk(p, module)
        finally:
            p.stop()

def run_ext_password_pkcs11_psk(p, module):
    uri = "pkcs11:token=wifi?module-path=" + module

    # Nothing is stored on the token yet
    wpas = p.start(uri + "&pin-value=1234")
    pkcs11_connect(wpas, "No PSK found")

    # SAVE_CONFIG stores the passphrase on the token
    wpas.set_network_quoted(0, "psk", "12345678")
    p.save("12345678")
    wpas = p.restart(uri + "&pin-value=1234")
    pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")

    # A second save replaces it
    wpas.set_network_quoted(0, "psk", "87654321")
    p.save("87654321")
    wpas = p.restart(uri + "&pin-value=1234")
    pkcs11_connect(wpas, "4-Way Handshake failed")
    wpas.set_network_quoted(0, "psk", "12345678")
    p.save("12345678")
    wpas = p.restart(uri + "&pin-value=1234")
    pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")

    # The object is private: it cannot be read without the PIN
    wpas = p.restart(uri)
    pkcs11_connect(wpas, "No PSK found")

    # A token that is not there is reported when the PSK is read
    wpas = p.restart("pkcs11:token=other?module-path=%s&pin-value=1234" %
                     module)
    pkcs11_connect(wpas, "No PSK found")
    if "No token matches the PKCS#11 URI" not in p.log():
        raise Exception("Missing token not reported")

def test_ext_password_pkcs11_raw_psk(dev, apdev, params):
    """External password storage on a PKCS#11 token for a raw PSK"""
    prefix = "ext_password_pkcs11_raw_psk"
    psk = hashlib.pbkdf2_hmac('sha1', b"12345678", b"ext-pw-psk", 4096,
                              32).hex()
    params_ap = hostapd.wpa2_params(ssid="ext-pw-psk")
    params_ap['wpa_psk'] = psk
    hapd = hostapd.add_ap(apdev[0], params_ap)
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri)
            wpas.set_network(0, "psk", psk)
            p.save(psk)
            wpas = p.restart(uri)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
        finally:
            p.stop()

def test_ext_password_pkcs11_pin_source(dev, apdev, params):
    """External password storage on a PKCS#11 token with a PIN file"""
    prefix = "ext_password_pkcs11_pin_source"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    pin = os.path.join(params['logdir'], prefix + '.pin')
    with open(pin, "w") as f:
        f.write("1234\n")
    # The module comes from pkcs11_module_path. The space in the name needs
    # percent-encoding in the URI.
    link = os.path.join(params['logdir'], prefix + ' module.so')
    if os.path.lexists(link):
        os.unlink(link)
    os.symlink(module, link)
    extra = "pkcs11_module_path=%s\n" % link
    uri = "pkcs11:token=wifi?pin-source=file:" + pin
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri, extra)
            wpas.set_network_quoted(0, "psk", "12345678")
            p.save("12345678")
            wpas = p.restart(uri, extra)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
        finally:
            p.stop()

def test_ext_password_pkcs11_wrong_pin(dev, apdev, params):
    """External password storage on a PKCS#11 token with a wrong PIN"""
    prefix = "ext_password_pkcs11_wrong_pin"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=0000" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri)
            # Saving fails when the PSK cannot be stored
            wpas.set_network_quoted(0, "psk", "12345678")
            p.save_fail()
            wpas = p.restart(uri)
            pkcs11_connect(wpas, "No PSK found")
            if "C_Login failed" not in p.log():
                raise Exception("Wrong PIN not reported")
        finally:
            p.stop()

def test_ext_password_pkcs11_wrong_pin_retry(dev, apdev, params):
    """External password storage on a PKCS#11 token and wrong PIN retries"""
    prefix = "ext_password_pkcs11_wrong_pin_retry"
    params_sae = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params_sae['wpa_key_mgmt'] = 'SAE'
    hapd = hostapd.add_ap(apdev[0], params_sae)
    module, env = softhsm_token(params, prefix)
    softhsm_objects(module, env, "psk1", create="12345678", private=True)
    pin = os.path.join(params['logdir'], prefix + '.pin')
    with open(pin, "w") as f:
        f.write("0000\n")
    uri = "pkcs11:token=wifi?module-path=%s&pin-source=file:%s" % (module, pin)
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri)
            check_sae_capab(wpas)
            wpas.set_network_quoted(0, "ssid", "ext-pw-sae")
            wpas.set_network(0, "key_mgmt", "SAE")
            if "OK" not in wpas.request("SAVE_CONFIG"):
                raise Exception("Failed to save configuration file")

            # The PIN is tried only once, and not again for a new connection
            for i in range(3):
                wpas.dump_monitor()
                wpas.select_network(0)
                ev = wpas.wait_event(["No password found from external"],
                                     timeout=10)
                if ev is None:
                    raise Exception("Missing password not reported")
                wpas.request("DISCONNECT")
            log = p.log()
            if log.count("C_Login failed") != 1:
                raise Exception("Unexpected number of logins with a wrong PIN: %d" %
                                log.count("C_Login failed"))
            if "Not using the PIN again" not in log:
                raise Exception("Refused PIN not reported")

            # An empty PIN is not tried
            with open(pin, "w") as f:
                f.write("\n")
            if "OK" not in wpas.request("RECONFIGURE"):
                raise Exception("Failed to reload the configuration")
            wpas.dump_monitor()
            wpas.select_network(wpas.list_networks()[0]['id'])
            ev = wpas.wait_event(["No password found from external"],
                                 timeout=10)
            if ev is None:
                raise Exception("Missing password not reported")
            wpas.request("DISCONNECT")
            log = p.log()
            if "The PIN is empty" not in log:
                raise Exception("Empty PIN not reported")
            if log.count("C_Login failed") != 1:
                raise Exception("Empty PIN used for a login")

            # The new PIN is used after the configuration is reloaded
            with open(pin, "w") as f:
                f.write("1234\n")
            if "OK" not in wpas.request("RECONFIGURE"):
                raise Exception("Failed to reload the configuration")
            wpas.select_network(wpas.list_networks()[0]['id'])
            wpas.wait_connected()
        finally:
            p.stop()

def test_ext_password_pkcs11_sae_h2e(dev, apdev, params):
    """External password storage on a PKCS#11 token for SAE with H2E"""
    prefix = "ext_password_pkcs11_sae_h2e"
    params_sae = hostapd.wpa2_params(ssid="ext-pw-sae", passphrase="12345678")
    params_sae['wpa_key_mgmt'] = 'SAE'
    params_sae['sae_pwe'] = '2'
    hapd = hostapd.add_ap(apdev[0], params_sae)
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri, extra="sae_pwe=1\n")
            check_sae_capab(wpas)
            wpas.set_network_quoted(0, "ssid", "ext-pw-sae")
            wpas.set_network(0, "key_mgmt", "SAE")
            wpas.set_network_quoted(0, "psk", "12345678")

            # Connect with the inline passphrase and then with the stored one
            for i in range(2):
                reads = p.log().count("EXT PW PKCS11: get(")
                wpas.select_network(0)
                wpas.wait_connected()
                if wpas.get_status_field("sae_h2e") != "1":
                    raise Exception("SAE H2E not used")
                wpas.request("DISCONNECT")
                wpas.wait_disconnected()
                wpas.request("PMKSA_FLUSH")
                # The token can be slow, so it is read only once
                reads = p.log().count("EXT PW PKCS11: get(") - reads
                if reads != i:
                    raise Exception("Unexpected number of reads: %d" % reads)
                if i == 0:
                    p.save("12345678")
        finally:
            p.stop()

def test_ext_password_pkcs11_module_path_change(dev, apdev, params):
    """External password storage on a PKCS#11 token and module path change"""
    prefix = "ext_password_pkcs11_module_path_change"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    softhsm_objects(module, env, "psk1", create="12345678", private=True)
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            # An empty path is the same as no path
            wpas = p.start("pkcs11:token=wifi?pin-value=1234",
                           extra="pkcs11_module_path=\n")
            if "EXT PW PKCS11: Loaded" in p.log():
                raise Exception("Module loaded with an empty path")
            wpas.set("pkcs11_module_path", module)
            if "EXT PW PKCS11: Loaded" not in p.log():
                raise Exception("New module path not used")
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
        finally:
            p.stop()

def test_ext_password_pkcs11_no_pin(dev, apdev, params):
    """External password storage on a PKCS#11 token without a PIN"""
    prefix = "ext_password_pkcs11_no_pin"
    module, env = softhsm_token(params, prefix)
    extra = "pkcs11_module_path=%s\n" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            # An empty query part, a misspelled pin-value, and no URI at all
            for i, uri in enumerate(["pkcs11:token=wifi",
                                     "pkcs11:token=wifi?",
                                     "pkcs11:token=wifi?pin-valu=1234",
                                     "pkcs11"]):
                if i == 0:
                    wpas = p.start(uri, extra)
                else:
                    wpas = p.restart(uri, extra)
                wpas.set_network_quoted(0, "psk", "12345678")
                p.save_fail()
                # The log has the lines of all starts
                if p.log().count("without a PIN") != i + 1:
                    raise Exception("Missing PIN not reported")
                if p.log().count("No pin-value or pin-source") != i + 1:
                    raise Exception("No warning about the missing PIN")
                if softhsm_objects(module, env, "psk1") != 0:
                    raise Exception("PSK stored without a PIN")
        finally:
            p.stop()

def test_ext_password_pkcs11_pin_chars(dev, apdev, params):
    """External password storage on a PKCS#11 token and special PIN characters"""
    prefix = "ext_password_pkcs11_pin_chars"
    # The module path is added after the PIN
    for pin, val in [("1234?", "1234?"), ("12#&%?", "12%23%26%25%3f")]:
        module, env = softhsm_token(params, prefix, pin=pin)
        extra = "pkcs11_module_path=%s\n" % module
        with HWSimRadio() as (radio, iface):
            p = Pkcs11Wpas(iface, params, prefix, env)
            try:
                wpas = p.start("pkcs11:token=wifi?pin-value=" + val, extra)
                wpas.set_network_quoted(0, "psk", "12345678")
                p.save("12345678")
            finally:
                p.stop()

def test_ext_password_pkcs11_objects(dev, apdev, params):
    """External password storage on a PKCS#11 token with several objects"""
    prefix = "ext_password_pkcs11_objects"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            # A public object is not used when there is a PIN
            softhsm_objects(module, env, "psk1", create="12345678")
            wpas = p.start(uri)
            pkcs11_connect(wpas, "No PSK found")

            # It does not hide the private one, and it does not prevent
            # storing a new one, even if it cannot be destroyed
            p.stop()
            softhsm_objects(module, env, "psk1", create="87654321",
                            destroyable=False)
            softhsm_objects(module, env, "psk1", create="12345678",
                            private=True)
            wpas = p.start(uri)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
            wpas.set_network_quoted(0, "psk", "12345678")
            p.save("12345678")
            wpas = p.restart(uri)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")

            # Two private objects are an error
            p.stop()
            for i in range(10):
                num = softhsm_objects(module, env, "psk1", create="87654321",
                                      private=True)
            if num != 13:
                raise Exception("Unexpected number of objects: %d" % num)
            wpas = p.start(uri)
            pkcs11_connect(wpas, "No PSK found")
            if "More than one object" not in p.log():
                raise Exception("Duplicate objects not reported")

            # Saving a new PSK replaces all private ones
            wpas.set_network_quoted(0, "psk", "12345678")
            p.save("12345678")
            wpas = p.restart(uri)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
            p.stop()
            num = softhsm_objects(module, env, "psk1")
            if num != 3:
                raise Exception("Unexpected number of objects after save: %d" %
                                num)
        finally:
            p.stop()

def test_ext_password_pkcs11_not_destroyable(dev, apdev, params):
    """External password storage on a PKCS#11 token and a fixed object"""
    prefix = "ext_password_pkcs11_not_destroyable"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            softhsm_objects(module, env, "psk1", create="12345678",
                            private=True, destroyable=False)
            wpas = p.start(uri)
            wpas.set_network_quoted(0, "psk", "87654321")
            p.save_fail()
            # The old PSK still works
            wpas = p.restart(uri)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
            p.stop()
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("Unexpected number of objects")
        finally:
            p.stop()

def test_ext_password_pkcs11_shared_name(dev, apdev, params):
    """External password storage on a PKCS#11 token and networks with one name"""
    prefix = "ext_password_pkcs11_shared_name"
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri)
            wpas.set_network_quoted(0, "psk", "12345678")
            id = wpas.add_network()
            wpas.set_network_quoted(id, "ssid", "ext-pw-psk2")
            wpas.set_network(id, "psk", "ext:psk1")

            # Different new values: nothing is stored and none is lost
            for psk in ['"abcdefgh"', 64 * "1"]:
                wpas.set_network(id, "psk", psk)
                if "FAIL" not in wpas.request("SAVE_CONFIG"):
                    raise Exception("SAVE_CONFIG did not fail")
                if softhsm_objects(module, env, "psk1") != 0:
                    raise Exception("PSK stored")
            if "have different new PSKs for 'psk1'" not in p.log():
                raise Exception("Different PSKs not reported")
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")

            # The same new value
            wpas.set_network_quoted(id, "psk", "12345678")
            p.save("12345678")
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("PSK not stored")
            wpas.dump_monitor()
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
        finally:
            p.stop()

def test_ext_password_pkcs11_two_ifaces(dev, apdev, params):
    """External password storage on a PKCS#11 token and two interfaces"""
    prefix = "ext_password_pkcs11_two_ifaces"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    ctrl = "/tmp/wpas-pkcs11-global"
    with HWSimRadio() as (radio, iface), HWSimRadio() as (radio2, iface2):
        p = Pkcs11Wpas(iface, params, prefix, env)
        p2 = Pkcs11Wpas(iface2, params, prefix + "2", env)
        try:
            p2.write_config(uri)
            wpas = p.start(uri, args=['-g', ctrl, '-N', '-Dnl80211',
                                      '-c', p2.conffile, '-i', iface2])
            wpas2 = WpaSupplicant(ifname=iface2)
            id2 = wpas2.list_networks()[0]['id']
            wpas_global = WpaSupplicant(global_iface=ctrl)

            # Different new values: nothing is stored and none is lost
            wpas.set_network_quoted(0, "psk", "12345678")
            wpas2.set_network_quoted(id2, "psk", "abcdefgh")
            if "FAIL" not in wpas_global.global_request("SAVE_CONFIG"):
                raise Exception("Global SAVE_CONFIG did not fail")
            p.save_fail()
            if softhsm_objects(module, env, "psk1") != 0:
                raise Exception("PSK stored")

            wpas2.set_network_quoted(id2, "psk", "12345678")
            if "OK" not in wpas_global.global_request("SAVE_CONFIG"):
                raise Exception("Failed to save configuration files")
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("PSK not stored")
        finally:
            p.stop()

def test_ext_password_pkcs11_two_ifaces_pin(dev, apdev, params):
    """External password storage on a PKCS#11 token and a PIN refused on one of two interfaces"""
    prefix = "ext_password_pkcs11_two_ifaces_pin"
    module, env = softhsm_token(params, prefix)
    pin = os.path.join(params['logdir'], prefix + '.pin')
    uri = "pkcs11:token=wifi?module-path=%s&pin-source=file:%s" % (module, pin)
    with HWSimRadio() as (radio, iface), HWSimRadio() as (radio2, iface2):
        p = Pkcs11Wpas(iface, params, prefix, env)
        p2 = Pkcs11Wpas(iface2, params, prefix + "2", env)
        try:
            with open(pin, "w") as f:
                f.write("9999\n")
            p2.write_config(uri)
            wpas = p.start(uri, args=['-N', '-Dnl80211', '-c', p2.conffile,
                                      '-i', iface2])
            wpas2 = WpaSupplicant(ifname=iface2)
            id2 = wpas2.list_networks()[0]['id']
            wpas2.set_network_quoted(id2, "psk", "12345678")
            if "FAIL" not in wpas2.request("SAVE_CONFIG"):
                raise Exception("SAVE_CONFIG did not fail")

            # Only the first interface uses the new PIN
            with open(pin, "w") as f:
                f.write("1234\n")
            if "OK" not in wpas.request("RECONFIGURE"):
                raise Exception("RECONFIGURE failed")
            net = wpas.list_networks()[0]['id']
            wpas.set_network_quoted(net, "psk", "12345678")
            p.save("12345678")

            # The other one cannot read the PSK, so it must keep its copy
            if "FAIL" not in wpas2.request("SAVE_CONFIG"):
                raise Exception("PSK dropped, but it cannot be read")
        finally:
            p.stop()

def test_ext_password_pkcs11_same_file(dev, apdev, params):
    """External password storage on a PKCS#11 token and a shared configuration"""
    prefix = "ext_password_pkcs11_same_file"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    ctrl = "/tmp/wpas-pkcs11-global"
    # The file has a new PSK, and each interface loads its own copy of it
    psk = '}\nnetwork={\n\tssid="other"\n\tpsk=ext:psk2\n\tpsk="%s"\n'
    with HWSimRadio(use_p2p_device=True) as (radio, iface), \
         HWSimRadio() as (radio2, iface2):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            # The copy of the P2P Device interface is not used
            wpas = p.start(uri, args=['-g', ctrl], end=psk % "provisioned")
            wpas_global = WpaSupplicant(global_iface=ctrl)
            if "p2p-dev-" not in wpas_global.global_request("INTERFACES"):
                raise HwsimSkip("No P2P Device interface")
            for req, val in [(wpas.request, "changed1"),
                             (wpas_global.global_request, "changed2")]:
                wpas.set_network_quoted(1, "psk", val)
                if "OK" not in req("SAVE_CONFIG"):
                    raise Exception("SAVE_CONFIG failed")
                if softhsm_objects(module, env, "psk2", value=val) != 1:
                    raise Exception("Unexpected PSK on the token")
            p.stop()

            # A PSK that was stored for one interface is not new for the other
            wpas = p.start(uri, end=psk % "provisioned",
                           args=['-N', '-Dnl80211', '-c', p.conffile,
                                 '-i', iface2])
            p.save("provisioned")
            wpas.set_network_quoted(1, "psk", "changed3")
            p.save("changed3")
            if softhsm_objects(module, env, "psk2", value="changed3") != 1:
                raise Exception("Unexpected PSK on the token")
        finally:
            p.stop()

def test_ext_password_pkcs11_not_saved(dev, apdev, params):
    """External password storage on a PKCS#11 token and failing SAVE_CONFIG"""
    prefix = "ext_password_pkcs11_not_saved"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        # Not prefix.*: run-tests.py reads those files after the test
        confdir = os.path.join(params['logdir'], 'conf-' + prefix)
        for d in [confdir, confdir + ".moved"]:
            shutil.rmtree(d, ignore_errors=True)
        os.mkdir(confdir)
        p.conffile = os.path.join(confdir, "wpas.conf")
        try:
            wpas = p.start(uri)

            # Names that would not read back from the configuration file
            for name in ["", "psk#1", "psk1 ", 256 * "a"]:
                wpas.set_network(0, "psk", "ext:" + name)
                wpas.set_network_quoted(0, "psk", "12345678")
                p.save_fail()
                if softhsm_objects(module, env, name) != 0:
                    raise Exception("PSK stored with an invalid name")

            # The configuration file cannot be written
            wpas.set_network(0, "psk", "ext:psk1")
            wpas.set_network_quoted(0, "psk", "12345678")
            os.rename(confdir, confdir + ".moved")
            if "FAIL" not in wpas.request("SAVE_CONFIG"):
                raise Exception("SAVE_CONFIG did not fail")
            if softhsm_objects(module, env, "psk1") != 0:
                raise Exception("PSK stored, but the file was not written")
            os.rename(confdir + ".moved", confdir)
            p.save("12345678")
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("PSK not stored")
        finally:
            p.stop()

def test_ext_password_pkcs11_global_save(dev, apdev, params):
    """External password storage on a PKCS#11 token and global SAVE_CONFIG"""
    prefix = "ext_password_pkcs11_global_save"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    ctrl = "/tmp/wpas-pkcs11-global"
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri, args=['-g', ctrl])
            wpas.set_network_quoted(0, "psk", "12345678")
            wpas_global = WpaSupplicant(global_iface=ctrl)
            if "OK" not in wpas_global.global_request("SAVE_CONFIG"):
                raise Exception("Failed to save configuration file")
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("PSK not stored")
        finally:
            p.stop()

def test_ext_password_pkcs11_not_stored(dev, apdev, params):
    """External password storage on a PKCS#11 token and other networks"""
    prefix = "ext_password_pkcs11_not_stored"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri)
            for param, value in [("mem_only_psk", "1"), ("mode", "2")]:
                id = wpas.add_network()
                wpas.set_network_quoted(id, "ssid", "ext-pw-" + param)
                wpas.set_network(id, "psk", "ext:" + param)
                wpas.set_network(id, param, value)
                wpas.set_network_quoted(id, "psk", "12345678")
                if "OK" not in wpas.request("SAVE_CONFIG"):
                    raise Exception("Failed to save configuration file")
                if softhsm_objects(module, env, param) != 0:
                    raise Exception("PSK stored with " + param)
        finally:
            p.stop()

def test_ext_password_pkcs11_read_only(dev, apdev, params):
    """External password storage on a PKCS#11 token and a read-only network"""
    prefix = "ext_password_pkcs11_read_only"
    module, env = softhsm_token(params, prefix)
    uri = "pkcs11:token=wifi?module-path=%s&pin-value=1234" % module
    # Not prefix.*: run-tests.py reads those files after the test
    ro_conf = os.path.join(params['logdir'], 'conf-ro-' + prefix)
    with open(ro_conf, "w") as f:
        f.write('network={\n\tssid="ext-pw-ro"\n\tpsk=ext:ro1\n')
        f.write('\tdisabled=1\n}\n')
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri, args=['-I', ro_conf])
            ids = {n['ssid']: n['id'] for n in wpas.list_networks()}
            wpas.set_network_quoted(ids["ext-pw-ro"], "psk", "12345678")
            wpas.set_network_quoted(ids["ext-pw-psk"], "psk", "12345678")
            p.save("12345678")
            if softhsm_objects(module, env, "psk1") != 1:
                raise Exception("PSK not stored")
            # The read-only network is not saved, so its PSK is not stored
            if softhsm_objects(module, env, "ro1") != 0:
                raise Exception("PSK of a read-only network stored")
        finally:
            p.stop()

def test_ext_password_pkcs11_module_name(dev, apdev, params):
    """External password storage on a PKCS#11 token with module-name"""
    prefix = "ext_password_pkcs11_module_name"
    if not os.path.exists("/usr/share/p11-kit/modules/softhsm2.module"):
        raise HwsimSkip("SoftHSM not registered with p11-kit")
    hapd = hostapd.add_ap(apdev[0],
                          hostapd.wpa2_params(ssid="ext-pw-psk",
                                              passphrase="12345678"))
    module, env = softhsm_token(params, prefix)
    # pkcs11_module_path is not used when the URI has module-name
    extra = "pkcs11_module_path=%s\n" % module
    uri = "pkcs11:token=wifi?module-name=softhsm2&pin-value=1234"
    with HWSimRadio() as (radio, iface):
        p = Pkcs11Wpas(iface, params, prefix, env)
        try:
            wpas = p.start(uri, extra)
            wpas.set_network_quoted(0, "psk", "12345678")
            p.save("12345678")
            wpas = p.restart(uri, extra)
            pkcs11_connect(wpas, "CTRL-EVENT-CONNECTED")
        finally:
            p.stop()

def test_ext_password_pkcs11_uri_errors(dev, apdev, params):
    """External password storage on a PKCS#11 token with invalid URIs"""
    tests = [("pkcs11:token=wifi?pin-value=1234&pin-source=file:/dev/null",
              "pin-value and pin-source cannot be used together"),
             ("pkcs11:token=wifi;foo=bar",
              "Unsupported attribute in the PKCS#11 URI"),
             ("pkcs11:token=wifi?pin-source=pin",
              "pin-source must be"),
             ("pkcs11:token=%zz", "Invalid PKCS#11 URI"),
             ("pkcs11:token=wifi?module-path=/nonexistent/libnone.so",
              "Cannot load /nonexistent/libnone.so")]
    with HWSimRadio() as (radio, iface):
        for i, (uri, error) in enumerate(tests):
            p = Pkcs11Wpas(iface, params,
                           "ext_password_pkcs11_uri_errors%d" % i)
            try:
                p.start(uri, fail=True)
                if error not in p.log():
                    raise Exception("Error not reported for %s: %s" %
                                    (uri, error))
            finally:
                p.stop()
