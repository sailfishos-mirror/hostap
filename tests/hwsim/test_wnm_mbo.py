# WNM, BSS transition management, MBO, and OCE error case tests
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import logging
logger = logging.getLogger()
import struct
import time

import hostapd
import hwsim_utils
from utils import *

WNM_SSID = "test-wnm-mbo"
WNM_PSK = "12345678"

BTM_RESP_NO_SUITABLE_CANDIDATES = 7

def mac_hex(addr):
    return addr.replace(':', '')

def mgmt_hdr(da, sa, bssid, fc="d000", seq="1000"):
    return fc + "3a01" + mac_hex(da) + mac_hex(sa) + mac_hex(bssid) + seq

def rx_process(dev, frame):
    if "OK" not in dev.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + frame):
        raise Exception("MGMT_RX_PROCESS failed")

def start_ap(apdev, extra=None, ssid=WNM_SSID):
    params = {"ssid": ssid, "bss_transition": "1", "wnm_sleep_mode": "1"}
    if extra:
        params.update(extra)
    return hostapd.add_ap(apdev, params)

def start_pmf_ap(apdev, extra=None):
    params = hostapd.wpa2_params(ssid=WNM_SSID, passphrase=WNM_PSK,
                                 wpa_key_mgmt="WPA-PSK-SHA256", ieee80211w="2")
    if extra:
        params.update(extra)
    return start_ap(apdev, params)

def connect_open(dev, hapd):
    dev.connect(WNM_SSID, key_mgmt="NONE", scan_freq="2412")
    hapd.wait_sta()

def connect_pmf(dev, hapd, **kwargs):
    dev.connect(WNM_SSID, psk=WNM_PSK, key_mgmt="WPA-PSK-SHA256",
                proto="WPA2", ieee80211w="2", scan_freq="2412", **kwargs)
    hapd.wait_sta()

def wait_wnm_sleep(hapd, addr):
    for i in range(20):
        if "[WNM_SLEEP_MODE]" in hapd.get_sta(addr)['flags']:
            return
        time.sleep(0.1)
    raise Exception("Station failed to enter WNM Sleep Mode")

def test_wnm_ap_unauthorized_sta(dev, apdev):
    """WNM Action frames from associated, but not authorized, STA"""
    hapd = start_pmf_ap(apdev[0], {"coloc_intf_reporting": "1"})
    addr = dev[0].own_addr()
    # Prevent 4-way handshake from being completed
    hapd.set("ext_eapol_frame_io", "1")
    dev[0].connect(WNM_SSID, psk=WNM_PSK, key_mgmt="WPA-PSK-SHA256",
                   proto="WPA2", ieee80211w="2", scan_freq="2412",
                   wait_connect=False)
    ev = hapd.wait_event(["EAPOL-TX"], timeout=10)
    if ev is None:
        raise Exception("4-way handshake not started")
    flags = hapd.get_sta(addr)['flags']
    if "[ASSOC]" not in flags or "[MFP]" not in flags or \
       "[AUTHORIZED]" in flags:
        raise Exception("Unexpected STA flags before the test: " + flags)

    hapd.set("ext_mgmt_frame_handling", "1")
    # Claim the frames to have been protected
    hdr = mgmt_hdr(hapd.own_addr(), addr, hapd.own_addr(), fc="d040")
    rx_process(hapd, hdr + "0a10015d0400000000")
    rx_process(hapd, hdr + "0a060100")
    rx_process(hapd, hdr + "0a08010000112233445566")
    rx_process(hapd, hdr + "0a0c0160")
    flags = hapd.get_sta(addr)['flags']
    ev = hapd.wait_event(["BSS-TM-QUERY", "BSS-TM-RESP", "COLOC-INTF-REPORT"],
                         timeout=0.1)
    hapd.set("ext_mgmt_frame_handling", "0")
    dev[0].request("DISCONNECT")
    if "[WNM_SLEEP_MODE]" in flags:
        raise Exception("Not authorized STA was moved to WNM Sleep Mode")
    if ev is not None:
        raise Exception("Frame from not authorized STA processed: " + ev)

def test_wnm_sleep_mode_reassoc(dev, apdev):
    """WNM Sleep Mode and reassociation without exiting it"""
    hapd = start_pmf_ap(apdev[0])
    connect_pmf(dev[0], hapd)
    addr = dev[0].own_addr()

    if "OK" not in dev[0].request("WNM_SLEEP enter"):
        raise Exception("WNM_SLEEP failed")
    wait_wnm_sleep(hapd, addr)

    dev[0].dump_monitor()
    hapd.dump_monitor()
    if "OK" not in dev[0].request("REASSOCIATE"):
        raise Exception("REASSOCIATE failed")
    dev[0].wait_connected()
    hapd.wait_4way_hs()
    if "[WNM_SLEEP_MODE]" in hapd.get_sta(addr)['flags']:
        raise Exception("STA still in WNM Sleep Mode after reassociation")

    for i in range(2):
        if "OK" not in hapd.request("REKEY_GTK"):
            raise Exception("REKEY_GTK failed")
        ev = dev[0].wait_event(["RSN: Group rekeying completed"], timeout=2)
        if ev is None:
            raise Exception("GTK rekey timed out after reassociation")
    hwsim_utils.test_connectivity(dev[0], hapd)

def test_wnm_sleep_mode_unknown_action_type(dev, apdev):
    """WNM Sleep Mode Request with unknown Action Type"""
    hapd = start_ap(apdev[0])
    connect_open(dev[0], hapd)
    addr = dev[0].own_addr()

    dev[0].set("ext_mgmt_frame_handling", "1")
    hapd.set("ext_mgmt_frame_handling", "1")
    hdr = mgmt_hdr(hapd.own_addr(), addr, hapd.own_addr())
    dev[0].dump_monitor()

    for action_type in [2, 255]:
        rx_process(hapd, hdr + "0a10015d04%02x000000" % action_type)
        ev = dev[0].wait_event(["MGMT-RX"], timeout=0.3)
        if ev is not None:
            raise Exception("Response to unknown Action Type %d: %s" % (action_type, ev))

    # Verify that the request with a known Action Type is replied to
    rx_process(hapd, hdr + "0a10015d0400000000")
    ev = dev[0].wait_event(["MGMT-RX"], timeout=5)
    if ev is None:
        raise Exception("No response to a valid request")
    if "0a110100005d0400" not in ev:
        raise Exception("Unexpected response: " + ev)
    dev[0].set("ext_mgmt_frame_handling", "0")
    hapd.set("ext_mgmt_frame_handling", "0")

def test_wnm_sleep_mode_ocv_oom(dev, apdev):
    """WNM Sleep Mode Request with OCV and OOM on STA"""
    hapd = start_pmf_ap(apdev[0], {"ocv": "1"})
    connect_pmf(dev[0], hapd, ocv="1")
    if "OK" not in dev[0].request("WNM_SLEEP enter"):
        raise Exception("WNM_SLEEP failed")
    wait_wnm_sleep(hapd, dev[0].own_addr())
    # Allocations for WNM Sleep Mode element, TFS elements, OCI element, and
    # the frame. An error for the last one resulted in a memory leak.
    for i in range(1, 5):
        with alloc_fail(dev[0], i, "=ieee802_11_send_wnmsleep_req"):
            if "FAIL" not in dev[0].request("WNM_SLEEP exit"):
                raise Exception("WNM_SLEEP succeeded during OOM (%d)" % i)
    if "OK" not in dev[0].request("WNM_SLEEP exit"):
        raise Exception("WNM_SLEEP exit failed")

def test_wnm_disassoc_imminent_invalid_timer(dev, apdev):
    """WNM Disassociation Imminent and invalid timer value"""
    hapd = start_ap(apdev[0])
    connect_open(dev[0], hapd)
    for val in ["-1", "65536"]:
        if "FAIL" not in hapd.request("DISASSOC_IMMINENT %s %s" % (dev[0].own_addr(), val)):
            raise Exception("Invalid disassociation timer accepted: " + val)

def test_wnm_disassoc_timer_long(dev, apdev):
    """WNM disassociation timer with large values"""
    hapd = start_ap(apdev[0], {"beacon_int": "1000"})
    connect_open(dev[0], hapd)
    dev[0].dump_monitor()

    # 33555 * 1000 TU is 34360320 ms, but the calculation of this does not fit
    # into 32 bits and used to end up with about 0.6 seconds.
    if "OK" not in hapd.request("ESS_DISASSOC %s 33555 http://example.com/" % dev[0].own_addr()):
        raise Exception("ESS_DISASSOC failed")
    ev = dev[0].wait_event(["ESS-DISASSOC-IMMINENT"], timeout=5)
    if ev is None:
        raise Exception("ESS disassociation imminent not reported")
    ev2 = hapd.wait_event(["AP-STA-DISCONNECTED"], timeout=2)
    if ev2 is not None:
        raise Exception("STA disconnected too early")
    if " 34360320 " not in ev:
        raise Exception("Unexpected time in the event: " + ev)

def test_wnm_notification_deauth_req_long_url(dev, apdev):
    """WNM-Notification for HS 2.0 deauthentication request with long URL"""
    hapd = start_pmf_ap(apdev[0])
    connect_pmf(dev[0], hapd)
    addr = dev[0].own_addr()
    # The subelement has room for 255 - 4 - 4 octets of URL
    url = "http://example.com/"
    url += (247 - len(url)) * "a"
    if "FAIL" not in hapd.request("HS20_DEAUTH_REQ %s 1 120 %s" % (addr, url + "a")):
        raise Exception("Too long URL accepted")
    if "OK" not in hapd.request("HS20_DEAUTH_REQ %s 1 120 %s" % (addr, url)):
        raise Exception("Maximum length URL not accepted")
    ev = dev[0].wait_event(["HS20-DEAUTH-IMMINENT-NOTICE"], timeout=5)
    if ev is None or not ev.endswith(url):
        raise Exception("Unexpected deauthentication notice: " + str(ev))
