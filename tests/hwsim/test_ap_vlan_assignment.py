# Test cases for AP VLAN assignment in different security configurations
# Copyright (c) Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()

import hwsim_utils
import hostapd
from utils import *

PAX_KEY = "0123456789abcdef0123456789abcdef"

class StaVlans:
    """Tagged VLAN interfaces on top of a station interface"""
    def __init__(self, dev, vlans):
        self.dev = dev
        self.vlans = vlans

    def __enter__(self):
        for vlan in self.vlans:
            ifname = "%s.%d" % (self.dev.ifname, vlan)
            self.dev.cmd_execute(['ip', 'link', 'add', 'link', self.dev.ifname,
                                  'name', ifname, 'type', 'vlan',
                                  'id', str(vlan)])
            self.dev.cmd_execute(['ip', 'link', 'set', 'dev', ifname, 'up'])

    def __exit__(self, type, value, traceback):
        for vlan in self.vlans:
            self.dev.cmd_execute(['ip', 'link', 'del',
                                  "%s.%d" % (self.dev.ifname, vlan)])

def vlan_check(hapd, dev, untagged=None, tagged=[]):
    """Verify VLAN assignment and data connectivity for an associated STA

    This needs to be called within a "with StaVlans()" block if tagged VLANs
    are used."""
    sta = hapd.get_sta(dev.own_addr())
    vlan_id = sta['vlan_id'] if 'vlan_id' in sta else None
    logger.info("STA %s vlan_id=%s (expected untagged=%s tagged=%s)" %
                (dev.own_addr(), vlan_id, untagged, tagged))
    if tagged:
        # A locally selected value is used with tagged VLANs
        if vlan_id is None:
            raise Exception("STA not bound to a VLAN (expected tagged VLAN)")
    elif vlan_id != (str(untagged) if untagged else None):
        raise Exception("Unexpected VLAN ID %s (expected %s)" %
                        (vlan_id, untagged))

    if untagged:
        hwsim_utils.test_connectivity_iface(dev, hapd, "brvlan%d" % untagged)
    elif not tagged:
        hwsim_utils.test_connectivity(dev, hapd)
    for vlan in tagged:
        hwsim_utils.run_connectivity_test(dev, hapd, 0,
                                          ifname1="%s.%d" % (dev.ifname, vlan),
                                          ifname2="brvlan%d" % vlan)

def vlan_reconnect(hapd, dev, pmksa_caching):
    """Reconnect and verify that PMKSA caching was used, if applicable"""
    bssid = hapd.own_addr()
    pmksa = dev.get_pmksa(bssid)
    if pmksa_caching and pmksa is None:
        raise Exception("No PMKSA cache entry created")
    dev.request("DISCONNECT")
    dev.wait_disconnected()
    hapd.wait_sta_disconnect()
    dev.dump_monitor()
    dev.request("RECONNECT")
    ev = dev.wait_event(["CTRL-EVENT-EAP-STARTED", "CTRL-EVENT-CONNECTED"],
                        timeout=15)
    if ev is None:
        raise Exception("Reconnection timed out")
    if "CTRL-EVENT-EAP-STARTED" in ev:
        raise Exception("EAP authentication used instead of PMKSA caching")
    hapd.wait_sta()
    if pmksa_caching:
        pmksa2 = dev.get_pmksa(bssid)
        if pmksa2 is None or pmksa2['pmkid'] != pmksa['pmkid']:
            raise Exception("PMKSA cache entry was not used")

# Users in the default authentication server: identity, untagged, tagged
USERS_UNTAGGED = [("vlan1", 1, []),
                  ("vlan1b", 1, []),
                  ("pax.user@example.com", None, [])]
USERS_TAGGED = [("vlan1tagged", None, [1]),
                ("vlan12mixed", 2, [1])]

def run_vlan_eap(dev, apdev, users, ap_params={}, **kwargs):
    params = hostapd.wpa2_eap_params(ssid="test-vlan")
    params['dynamic_vlan'] = "1"
    params.update(ap_params)
    hapd = hostapd.add_ap(apdev[0], params)

    args = {'key_mgmt': "WPA-EAP", 'eap': "PAX", 'password_hex': PAX_KEY,
            'scan_freq': "2412"}
    args.update(kwargs)
    for identity, untagged, tagged in users:
        logger.info("Identity " + identity)
        dev.connect("test-vlan", identity=identity, **args)
        hapd.wait_sta()
        with StaVlans(dev, tagged):
            vlan_check(hapd, dev, untagged, tagged)
            for i in range(2):
                logger.info("PMKSA caching")
                vlan_reconnect(hapd, dev, True)
                vlan_check(hapd, dev, untagged, tagged)
        dev.request("REMOVE_NETWORK all")
        dev.wait_disconnected()
        hapd.wait_sta_disconnect()
        dev.request("PMKSA_FLUSH")
        dev.dump_monitor()

def test_ap_vlan_wpa2_eap_pmksa(dev, apdev):
    """AP VLAN with WPA2-Enterprise and PMKSA caching (untagged)"""
    run_vlan_eap(dev[0], apdev, USERS_UNTAGGED)

def test_ap_vlan_wpa2_eap_pmksa_tagged(dev, apdev):
    """AP VLAN with WPA2-Enterprise and PMKSA caching (tagged)"""
    run_vlan_eap(dev[0], apdev, USERS_TAGGED)

def run_vlan_wpa3_eap(dev, apdev, users):
    run_vlan_eap(dev, apdev, users,
                 ap_params={"wpa_key_mgmt": "WPA-EAP-SHA256",
                            "ieee80211w": "2"},
                 key_mgmt="WPA-EAP-SHA256", ieee80211w="2")

def test_ap_vlan_wpa3_eap_pmksa(dev, apdev):
    """AP VLAN with WPA3-Enterprise and PMKSA caching (untagged)"""
    run_vlan_wpa3_eap(dev[0], apdev, USERS_UNTAGGED)

def test_ap_vlan_wpa3_eap_pmksa_tagged(dev, apdev):
    """AP VLAN with WPA3-Enterprise and PMKSA caching (tagged)"""
    run_vlan_wpa3_eap(dev[0], apdev, USERS_TAGGED)

def run_vlan_eap_in_auth(dev, apdev, users):
    run_vlan_eap(dev, apdev, users,
                 ap_params={"wpa_key_mgmt": "WPA-EAP-SHA256",
                            "ieee80211w": "2",
                            "eap_using_authentication_frames": "1",
                            "assoc_frame_encryption": "1"},
                 key_mgmt="WPA-EAP-SHA256", ieee80211w="2",
                 eap_over_auth_frame="1")

def test_ap_vlan_eap_in_auth_pmksa(dev, apdev):
    """AP VLAN with EAP-in-Authentication-frames and PMKSA caching (untagged)"""
    run_vlan_eap_in_auth(dev[0], apdev, USERS_UNTAGGED)
