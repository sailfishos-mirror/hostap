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

def test_wnm_bss_tm_req_params(dev, apdev):
    """WNM BSS Transition Management Request command parameters"""
    hapd = start_ap(apdev[0], {"mbo": "1"})
    connect_open(dev[0], hapd)
    addr = dev[0].own_addr()
    dev[0].dump_monitor()

    url = "http://example.com/?mbo=1"
    if "OK" not in hapd.request("BSS_TM_REQ %s url=%s" % (addr, url)):
        raise Exception("URL with mbo= not accepted")
    ev = dev[0].wait_event(["ESS-DISASSOC-IMMINENT"], timeout=5)
    if ev is None or url not in ev:
        raise Exception("URL not reported: " + str(ev))
    hapd.wait_event(["BSS-TM-RESP"], timeout=5)

    # The maximum length of the optional subelements is 255 - 13 octets
    nei = " neighbor=02:11:22:33:44:55,0x0000,81,1,7,"
    subelems = "ddf0" + 240 * "00"
    if "OK" not in hapd.request("BSS_TM_REQ " + addr + nei + subelems):
        raise Exception("Maximum length subelements not accepted")
    if "FAIL" not in hapd.request("BSS_TM_REQ " + addr + nei + subelems + "00"):
        raise Exception("Too long subelements accepted")
    if "FAIL" not in dev[0].request("WNM_BSS_QUERY 0" + nei + subelems + "00"):
        raise Exception("Too long subelements accepted for query")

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

def reassoc_req(hapd, dev, elems):
    bssid = hapd.own_addr()
    ssid = binascii.hexlify(WNM_SSID.encode()).decode()
    frame = mgmt_hdr(bssid, dev.own_addr(), bssid, fc="2000")
    frame += "0104" + "0500" + mac_hex(bssid)
    frame += "00%02x" % len(WNM_SSID) + ssid
    frame += "010882848b960c121824" + "32043048606c"
    rx_process(hapd, frame + elems)
    ev = hapd.wait_event(["MGMT-TX-STATUS", "AP-STA-CONNECTED"], timeout=0.2)
    sta = hapd.get_sta(dev.own_addr())
    if 'flags' not in sta:
        raise Exception("STA entry not found")
    return sta

def test_mbo_reassoc_sta_info(dev, apdev):
    """MBO information from STA when reassociating with different elements"""
    hapd = start_ap(apdev[0], {"mbo": "1"})
    try:
        dev[0].set("mbo_cell_capa", "1")
        dev[0].set("non_pref_chan", "81:7:200:1")
        connect_open(dev[0], hapd)
        sta = hapd.get_sta(dev[0].own_addr())
        if sta.get('mbo_cell_capa') != '1' or \
           sta.get('non_pref_chan[0]') != '81:200:1:7':
            raise Exception("Unexpected MBO information after association")

        hapd.set("ext_mgmt_frame_handling", "1")

        hapd.note("Non-preferred channels without cellular data capabilities")
        sta = reassoc_req(hapd, dev[0], "dd0a506f9a16020451090102")
        if 'mbo_cell_capa' in sta:
            raise Exception("Old cellular data capability maintained")
        if sta.get('non_pref_chan[0]') != '81:1:2:9':
            raise Exception("Non-preferred channels not reported")

        hapd.note("Cellular data capabilities without non-preferred channels")
        sta = reassoc_req(hapd, dev[0], "dd07506f9a16030102")
        if sta.get('mbo_cell_capa') != '2':
            raise Exception("Cellular data capability not updated")
        if 'non_pref_chan[0]' in sta:
            raise Exception("Old non-preferred channel list maintained")

        hapd.note("No MBO element")
        sta = reassoc_req(hapd, dev[0], "")
        if 'mbo_cell_capa' in sta or 'non_pref_chan[0]' in sta:
            raise Exception("Old MBO information maintained")
    finally:
        hapd.set("ext_mgmt_frame_handling", "0")
        dev[0].set("mbo_cell_capa", "3")
        dev[0].set("non_pref_chan", "")

def test_oce_rssi_reject_timeout_range(dev, apdev):
    """OCE RSSI-based association rejection timeout range"""
    hapd = start_ap(apdev[0])
    for val in ["-1", "256", "65536"]:
        if "FAIL" not in hapd.request("SET rssi_reject_assoc_timeout " + val):
            raise Exception("Invalid timeout accepted: " + val)
    for val in ["0", "255"]:
        if "OK" not in hapd.request("SET rssi_reject_assoc_timeout " + val):
            raise Exception("Valid timeout not accepted: " + val)

def run_wnm_bss_tm_rejected_candidate(dev, apdev, ssid2, drv_reject):
    hapd = start_ap(apdev[0])
    hapd2 = start_ap(apdev[1], {"channel": "11"}, ssid=ssid2)
    bssid2 = hapd2.own_addr()
    try:
        # Do not allow any signal strength to override the rejection
        dev[0].set("disassoc_imminent_rssi_threshold", "0")
        dev[0].flush_scan_cache()
        dev[0].scan_for_bss(bssid2, freq=2462)
        id = dev[0].connect(WNM_SSID, key_mgmt="NONE", scan_freq="2412",
                            bssid=hapd.own_addr())
        hapd.wait_sta()
        dev[0].set_network(id, "scan_freq", "")
        dev[0].set_network(id, "bssid", "")
        dev[0].dump_monitor()

        cmd = "BSS_TM_REQ %s disassoc_imminent=1 pref=1 abridged=1 mbo=3:0 valid_int=255 neighbor=%s,0x0000,81,11,7,0301ff" % (dev[0].own_addr(), bssid2)
        if drv_reject:
            func = "nl80211_get_bss_transition_status"
            # Both before and after the scan
            with fail_test(dev[0], 1, "simulate;" + func,
                           1, bssid2 + ";" + func,
                           1, "simulate;" + func,
                           1, bssid2 + ";" + func):
                if "OK" not in hapd.request(cmd):
                    raise Exception("BSS_TM_REQ command failed")
                ev = hapd.wait_event(["BSS-TM-RESP"], timeout=10)
        else:
            if "OK" not in hapd.request(cmd):
                raise Exception("BSS_TM_REQ command failed")
            ev = hapd.wait_event(["BSS-TM-RESP"], timeout=10)
        if ev is None:
            raise Exception("No BSS Transition Management Response")
        if bssid2 in ev:
            raise Exception("Unacceptable BSS selected as the target: " + ev)
        # The request is accepted due to the disassociation imminent indication
        if "status_code=0 " not in ev or \
           "target_bssid=00:00:00:00:00:00" not in ev:
            raise Exception("Unexpected response: " + ev)
        ev = dev[0].wait_event(["Trying to authenticate",
                                "CTRL-EVENT-DISCONNECTED"], timeout=1)
        if ev is not None:
            raise Exception("Unexpected transition: " + ev)
    finally:
        dev[0].set("disassoc_imminent_rssi_threshold", "-75")

def test_wnm_bss_tm_mbo_drv_reject(dev, apdev):
    """WNM BSS TM with MBO and driver rejecting the only candidate"""
    run_wnm_bss_tm_rejected_candidate(dev, apdev, WNM_SSID, True)

def test_wnm_bss_tm_mbo_other_ssid(dev, apdev):
    """WNM BSS TM with MBO and candidate from another ESS"""
    run_wnm_bss_tm_rejected_candidate(dev, apdev, "another-ess", False)

def test_wnm_bss_tm_mbo_elem(dev, apdev):
    """WNM BSS TM Request with MBO element variants"""
    hapd = start_ap(apdev[0])
    connect_open(dev[0], hapd)
    hdr = mgmt_hdr(dev[0].own_addr(), hapd.own_addr(), hapd.own_addr())
    btm = "0a070100000001"
    tests = [("Only MBO element", "dd07506f9a16060103"),
             ("Another vendor specific element before MBO element",
              "dd0500112233ff" + "dd07506f9a16060103"),
             ("Unknown attribute before a known attribute",
              "dd0b506f9a16" + "f0020000" + "060103"),
             ("Unknown attribute after a known attribute",
              "dd09506f9a16" + "060103" + "f000")]
    dev[0].set("ext_mgmt_frame_handling", "1")
    for title, elems in tests:
        dev[0].note(title)
        logger.info(title)
        dev[0].dump_monitor()
        rx_process(dev[0], hdr + btm + elems)
        ev = dev[0].wait_event(["MBO-TRANSITION-REASON"], timeout=1)
        if ev is None or "reason=3" not in ev:
            raise Exception("MBO transition reason not reported: " + title)
    dev[0].set("ext_mgmt_frame_handling", "0")

def test_wnm_bss_tm_short_neighbor_report(dev, apdev):
    """WNM BSS TM Request with too short Neighbor Report element"""
    hapd = start_ap(apdev[0])
    connect_open(dev[0], hapd)
    hdr = mgmt_hdr(dev[0].own_addr(), hapd.own_addr(), hapd.own_addr())
    dev[0].dump_monitor()
    dev[0].set("ext_mgmt_frame_handling", "1")
    # Preferred Candidate List Included
    btm = "0a0701010000ff"
    for elems in ["3400", "340c" + 12 * "11", "3400" + "340c" + 12 * "11"]:
        rx_process(dev[0], hdr + btm + elems)
        ev = hapd.wait_event(["BSS-TM-RESP"], timeout=10)
        if ev is None:
            raise Exception("No BSS Transition Management Response")
        if "status_code=%d " % BTM_RESP_NO_SUITABLE_CANDIDATES not in ev:
            raise Exception("Unexpected response: " + ev)
        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=0.2)
        if ev is not None:
            raise Exception("Unexpected scan based on invalid candidate")
    dev[0].set("ext_mgmt_frame_handling", "0")

def test_wnm_bss_tm_group_addressed(dev, apdev):
    """WNM BSS TM Request with group address"""
    hapd = start_ap(apdev[0])
    connect_open(dev[0], hapd)
    bssid = hapd.own_addr()
    dev[0].set("ext_mgmt_frame_handling", "1")
    # No candidates; Preferred Candidate List Included without candidates
    for btm in ["0a070100000001", "0a070101000001"]:
        rx_process(dev[0], mgmt_hdr("ff:ff:ff:ff:ff:ff", bssid, bssid) + btm)
        ev = hapd.wait_event(["BSS-TM-RESP"], timeout=0.5)
        if ev is not None:
            raise Exception("Response to group-addressed request: " + ev)
        rx_process(dev[0], mgmt_hdr(dev[0].own_addr(), bssid, bssid) + btm)
        ev = hapd.wait_event(["BSS-TM-RESP"], timeout=5)
        if ev is None:
            raise Exception("No response to individually addressed request")
    dev[0].set("ext_mgmt_frame_handling", "0")

def get_query_candidates(dev, hapd, freq, expected):
    for i in range(5):
        dev.scan(freq=freq)
        hapd.dump_monitor()
        if "OK" not in dev.request("WNM_BSS_QUERY 0 list"):
            raise Exception("WNM_BSS_QUERY failed")
        ev = hapd.wait_event(["BSS-TM-QUERY"], timeout=5)
        if ev is None:
            raise Exception("No BSS Transition Management Query")
        if "neighbor=" not in ev:
            continue
        buf = binascii.unhexlify(ev.split("neighbor=")[1])
        info = {}
        while len(buf) >= 2:
            elem = buf[2:2 + buf[1]]
            bssid = ':'.join(["%02x" % x for x in elem[0:6]])
            # BSSID Information, Operating Class, Channel Number, PHY Type
            info[bssid] = struct.unpack('<LBBB', elem[6:13])
            buf = buf[2 + buf[1]:]
        logger.info("Candidates: " + str(info))
        if all([bssid in info for bssid in expected]):
            return info
    raise Exception("Candidate list with all BSSs not seen")

def test_wnm_bss_tm_query_candidates(dev, apdev):
    """WNM BSS TM Query and candidate list contents"""
    hapd = start_ap(apdev[0])
    hapd2 = start_ap(apdev[1], {"ieee80211n": "0"})
    dev[0].flush_scan_cache()
    id = dev[0].connect(WNM_SSID, key_mgmt="NONE", scan_freq="2412",
                        bssid=hapd.own_addr())
    hapd.wait_sta()
    dev[0].set_network(id, "bssid", "")
    info = get_query_candidates(dev[0], hapd, "2412", [hapd.own_addr()])
    if info[hapd.own_addr()][1:] != (81, 1, 7):
        raise Exception("Unexpected information for the HT BSS: " + str(info))
    info = get_query_candidates(dev[0], hapd, "2412",
                                [hapd.own_addr(), hapd2.own_addr()])
    if info[hapd2.own_addr()][1:] != (81, 1, 6):
        raise Exception("Unexpected information for the non-HT BSS: " + str(info))

def test_wnm_bss_tm_query_candidates_ht_sta_width(dev, apdev):
    """WNM BSS TM Query candidate list and HT STA Channel Width"""
    # Use HT40 to avoid roaming to the other BSS based on throughput estimate
    hapd = start_ap(apdev[0], {"ht_capab": "[HT40+]"})
    dev[0].flush_scan_cache()
    id = dev[0].connect(WNM_SSID, key_mgmt="NONE", scan_freq="2412",
                        bssid=hapd.own_addr())
    hapd.wait_sta()
    dev[0].set_network(id, "bssid", "")

    # HT Operation element for primary channel 5 with the given HT parameters:
    # Secondary Channel Offset above without and with STA Channel Width
    # allowing any width and Secondary Channel Offset below with STA Channel
    # Width allowing any width.
    for ht_param, op_class in [(0x01, 81), (0x05, 83), (0x07, 84)]:
        ht_oper = "3d16" + "05" + "%02x" % ht_param + 20 * "00"
        hapd2 = start_ap(apdev[1], {"channel": "5", "ieee80211n": "0",
                                    "vendor_elements": ht_oper})
        dev[0].request("BSS_FLUSH 0")
        info = get_query_candidates(dev[0], hapd, "2412,2432",
                                    [hapd.own_addr(), hapd2.own_addr()])
        if info[hapd2.own_addr()][1:] != (op_class, 5, 7):
            raise Exception("Unexpected information for HT parameters 0x%02x: %s" % (ht_param, str(info)))
        hostapd.remove_bss(apdev[1])

def test_wnm_bss_tm_query_candidates_vht(dev, apdev):
    """WNM BSS TM Query and candidate list contents with VHT80"""
    hapd = None
    try:
        hapd = start_ap(apdev[0], {"country_code": "FI", "hw_mode": "a",
                                   "channel": "36", "ht_capab": "[HT40+]",
                                   "ieee80211ac": "1",
                                   "vht_oper_chwidth": "1",
                                   "vht_oper_centr_freq_seg0_idx": "42"})
        dev[0].flush_scan_cache()
        dev[0].connect(WNM_SSID, key_mgmt="NONE", scan_freq="5180")
        hapd.wait_sta()
        info = get_query_candidates(dev[0], hapd, "5180", [hapd.own_addr()])
        if info[hapd.own_addr()][1] != 128 or info[hapd.own_addr()][3] != 9:
            raise Exception("Unexpected information for the VHT BSS: " + str(info))
    finally:
        clear_regdom(hapd, dev)

def test_wnm_bss_tm_query_mobility_domain(dev, apdev):
    """WNM BSS TM Query and mobility domain in candidate list"""
    # Mobility Domain element with only the last octet of the MDID differing
    hapd = start_ap(apdev[0], {"vendor_elements": "3603a1b201"})
    hapd2 = start_ap(apdev[1], {"vendor_elements": "3603a1b301"})
    dev[0].flush_scan_cache()
    id = dev[0].connect(WNM_SSID, key_mgmt="NONE", scan_freq="2412",
                        bssid=hapd.own_addr())
    hapd.wait_sta()
    dev[0].set_network(id, "bssid", "")

    info = get_query_candidates(dev[0], hapd, "2412",
                                [hapd.own_addr(), hapd2.own_addr()])
    # B10 of the BSSID Information field is Mobility Domain
    if not info[hapd.own_addr()][0] & 0x400:
        raise Exception("Mobility domain not indicated for the current BSS")
    if info[hapd2.own_addr()][0] & 0x400:
        raise Exception("Different mobility domain indicated as the same")

def test_mbo_without_pmf_no_notification(dev, apdev):
    """MBO and no WNM-Notification without PMF on misbehaving AP"""
    params = hostapd.wpa2_params(ssid=WNM_SSID, passphrase=WNM_PSK)
    params["vendor_elements"] = "dd07506f9a16010100"
    hapd = hostapd.add_ap(apdev[0], params)
    dev[0].connect(WNM_SSID, psk=WNM_PSK, scan_freq="2412")
    hapd.wait_sta()
    hapd.set("ext_mgmt_frame_handling", "1")
    hapd.dump_monitor()
    try:
        dev[0].set("mbo_cell_capa", "1")
        dev[0].set("non_pref_chan", "81:7:200:1")
        # WNM-Notification Request frame with Vendor Specific type
        for i in range(20):
            ev = hapd.wait_event(["MGMT-RX"], timeout=0.5)
            if ev is None:
                break
            if ev.split(' ')[1].startswith("d0"):
                raise Exception("Unexpected frame received: " + ev)
    finally:
        dev[0].set("mbo_cell_capa", "3")
        dev[0].set("non_pref_chan", "")
        hapd.set("ext_mgmt_frame_handling", "0")

def test_mbo_non_pref_chan_long(dev, apdev):
    """MBO non-preferred channel list with large number of channels"""
    hapd = start_ap(apdev[0], {"mbo": "1"})
    addr = dev[0].own_addr()
    if "FAIL" not in dev[0].request("SET non_pref_chan 81:7:200:256"):
        raise Exception("Invalid reason code accepted")
    try:
        # Each channel uses a separate attribute due to the unique preference
        chans = ["131:%d:%d:1" % (1 + 4 * i, i) for i in range(59)]
        dev[0].set("non_pref_chan", ' '.join(chans))
        connect_open(dev[0], hapd)
        sta = hapd.get_sta(addr)
        if sta.get('mbo_cell_capa') != '3':
            raise Exception("Cellular data capability not reported")
        # 6 octets per attribute and 6 octets for the capabilities
        num = len([k for k in sta if k.startswith("non_pref_chan[")])
        if num != (251 - 6) // 6:
            raise Exception("Unexpected number of reported attributes: %d" % num)

        # More than 255 channels
        chans = ["131:%d:1:1" % (1 + 4 * i) for i in range(59)]
        for op_class, num in [(132, 59), (133, 59), (134, 59), (135, 59)]:
            for i in range(num):
                val = "%d:%d:1:1" % (op_class, 1 + 4 * i)
                chans.append(val)
        logger.info("Number of channels: %d" % len(chans))
        if len(chans) < 256:
            raise Exception("Not enough channels for the test")
        if "OK" not in dev[0].request("SET non_pref_chan " + ' '.join(chans),
                                      timeout=5):
            raise Exception("Long channel list not accepted")
        if not dev[0].ping():
            raise Exception("wpa_supplicant not responding")
        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        dev[0].request("RECONNECT")
        dev[0].wait_connected()
    finally:
        dev[0].request("SET non_pref_chan ")
