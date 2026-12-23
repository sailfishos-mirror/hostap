# Test cases for AP VLAN assignment in different security configurations
# Copyright (c) Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()
import time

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

def tunnel_attrs(vlan):
    """Tunnel-Type, Tunnel-Medium-Type, Tunnel-Private-Group-ID"""
    return ["64:d:13", "65:d:6", "81:s:%d" % vlan]

def tunnel_attrs_tag(tag, vlan):
    return ["64:x:%02x00000d" % tag, "65:x:%02x000006" % tag,
            "81:x:%02x%s" % (tag, str(vlan).encode().hex())]

def egress_attrs(untagged=None, tagged=[]):
    """Egress-VLANID"""
    attrs = ["56:x:31%06x" % vlan for vlan in tagged]
    if untagged:
        attrs.append("56:x:32%06x" % untagged)
    return attrs

def start_vlan_as(apdev, test_params, users, erp=False):
    """Start an authentication server with user specific RADIUS attributes"""
    user_file = test_params['prefix'] + '.eap_user'
    with open(user_file, 'w') as f:
        for identity, method, attrs in users:
            if method == "MACACL":
                f.write('"%s"\tMACACL\t"%s"\n' % (identity, identity))
            elif identity == "*":
                f.write('*\t%s\n' % method)
            else:
                f.write('"%s"\t%s\t%s\n' % (identity, method, PAX_KEY))
            for attr in attrs:
                f.write("radius_accept_attr=%s\n" % attr)
            f.write("\n")
    params = {"ssid": "as",
              "beacon_int": "2000",
              "radius_server_clients": "auth_serv/radius_clients.conf",
              "radius_server_auth_port": '18128',
              "eap_server": "1",
              "eap_user_file": user_file,
              "ca_cert": "auth_serv/ca.pem",
              "server_cert": "auth_serv/server.pem",
              "private_key": "auth_serv/server.key"}
    if erp:
        params["eap_server_erp"] = "1"
        params["erp_domain"] = "example.com"
    return hostapd.add_ap(apdev, params)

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

def test_ap_vlan_eap_in_auth_pmksa_tagged(dev, apdev):
    """AP VLAN with EAP-in-Authentication-frames and PMKSA caching (tagged)"""
    run_vlan_eap_in_auth(dev[0], apdev, USERS_TAGGED[0:1])

def test_ap_vlan_eap_in_auth_pmksa_mixed(dev, apdev):
    """AP VLAN with EAP-in-Authentication-frames and PMKSA caching (tagged+untagged)"""
    run_vlan_eap_in_auth(dev[0], apdev, USERS_TAGGED[1:])

def run_vlan_eap_users(dev, apdev, test_params, users, ap_params={},
                       as_erp=False, **kwargs):
    start_vlan_as(apdev[1], test_params,
                  [(identity, "PAX", attrs)
                   for identity, attrs, untagged, tagged in users], erp=as_erp)
    params = {"auth_server_port": "18128"}
    params.update(ap_params)
    run_vlan_eap(dev, apdev,
                 [(identity, untagged, tagged)
                  for identity, attrs, untagged, tagged in users],
                 ap_params=params, **kwargs)

def run_vlan_fils(dev, apdev, test_params, users):
    if "FILS" not in dev.get_capability("fils"):
        raise HwsimSkip("FILS not supported")
    if "ERP" not in dev.get_capability("erp"):
        raise HwsimSkip("ERP not supported")
    dev.request("ERP_FLUSH")
    run_vlan_eap_users(dev, apdev, test_params, users, as_erp=True,
                       ap_params={"wpa_key_mgmt": "FILS-SHA256",
                                  "erp_send_reauth_start": "1",
                                  "erp_domain": "example.com",
                                  "fils_realm": "example.com"},
                       key_mgmt="FILS-SHA256", erp="1")

def test_ap_vlan_fils_pmksa(dev, apdev, test_params):
    """AP VLAN with FILS and PMKSA caching (untagged)"""
    run_vlan_fils(dev[0], apdev, test_params,
                  [("sta1@example.com", tunnel_attrs(1), 1, [])])

def test_ap_vlan_fils_pmksa_tagged(dev, apdev, test_params):
    """AP VLAN with FILS and PMKSA caching (tagged+untagged)"""
    run_vlan_fils(dev[0], apdev, test_params,
                  [("sta2@example.com", egress_attrs(2, [1]), 2, [1])])

def test_ap_vlan_fils_erp(dev, apdev, test_params):
    """AP VLAN with FILS using ERP"""
    if "FILS" not in dev[0].get_capability("fils"):
        raise HwsimSkip("FILS not supported")
    if "ERP" not in dev[0].get_capability("erp"):
        raise HwsimSkip("ERP not supported")
    attrs = egress_attrs(2, [1])
    # The wildcard entry is used for the ERP keyName-NAI
    start_vlan_as(apdev[1], test_params,
                  [("sta3@example.com", "PAX", attrs), ("*", "PAX", attrs)],
                  erp=True)
    params = hostapd.wpa2_eap_params(ssid="test-vlan")
    params['dynamic_vlan'] = "1"
    params['wpa_key_mgmt'] = "FILS-SHA256"
    params['auth_server_port'] = "18128"
    params['erp_domain'] = "example.com"
    params['fils_realm'] = "example.com"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].request("ERP_FLUSH")
    dev[0].connect("test-vlan", key_mgmt="FILS-SHA256", eap="PAX", erp="1",
                   identity="sta3@example.com", password_hex=PAX_KEY,
                   scan_freq="2412")
    hapd.wait_sta()
    with StaVlans(dev[0], [1]):
        vlan_check(hapd, dev[0], 2, [1])

        dev[0].request("DISCONNECT")
        dev[0].wait_disconnected()
        hapd.wait_sta_disconnect()
        dev[0].request("PMKSA_FLUSH")
        dev[0].dump_monitor()
        dev[0].request("RECONNECT")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED",
                                "EVENT-ASSOC-REJECT",
                                "CTRL-EVENT-CONNECTED"], timeout=15)
        if ev is None:
            raise Exception("Connection using FILS/ERP timed out")
        if "CTRL-EVENT-CONNECTED" not in ev:
            raise Exception("FILS/ERP was not used: " + ev)
        hapd.wait_sta()
        vlan_check(hapd, dev[0], 2, [1])

        logger.info("PMKSA caching with the entry from ERP")
        vlan_reconnect(hapd, dev[0], True)
        vlan_check(hapd, dev[0], 2, [1])

def test_ap_vlan_radius_attributes(dev, apdev, test_params):
    """AP VLAN with different RADIUS attribute combinations"""
    run_vlan_eap_users(dev[0], apdev, test_params, [
        # The tunnel with the lowest tag is used
        ("tags", tunnel_attrs_tag(2, 3) + tunnel_attrs_tag(1, 2), 2, []),
        # Tunnel attributes are preferred for the untagged VLAN
        ("both", egress_attrs(1) + tunnel_attrs(2), 2, []),
        # Multiple tagged VLANs in non-ascending order
        ("tagged", egress_attrs(None, [3, 1]), None, [1, 3]),
        ("all", egress_attrs(2, [3, 1]), 2, [1, 3]),
        # Incomplete tunnel attributes are ignored
        ("incomplete", ["81:s:1"], None, [])])

def test_ap_vlan_radius_invalid(dev, apdev, test_params):
    """AP VLAN with invalid and unknown VLANs from RADIUS server"""
    vlan_file = test_params['prefix'] + '.vlan'
    with open(vlan_file, 'w') as f:
        f.write("1\t%s.1\tbrvlan1\n" % apdev[0]['ifname'])
    users = [("invalid", "PAX", tunnel_attrs(5000)),
             ("invalid-tagged", "PAX", egress_attrs(1, [5000])),
             ("unknown", "PAX", tunnel_attrs(2)),
             ("known", "PAX", tunnel_attrs(1))]
    start_vlan_as(apdev[1], test_params, users)
    params = hostapd.wpa2_eap_params(ssid="test-vlan")
    params['dynamic_vlan'] = "1"
    params['vlan_file'] = vlan_file
    params['auth_server_port'] = "18128"
    hapd = hostapd.add_ap(apdev[0], params)

    for identity, method, attrs in users:
        dev[0].connect("test-vlan", key_mgmt="WPA-EAP", eap="PAX",
                       identity=identity, password_hex=PAX_KEY,
                       scan_freq="2412", wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-CONNECTED",
                                "CTRL-EVENT-DISCONNECTED"], timeout=20)
        if ev is None:
            raise Exception("Timeout on connection attempt")
        if identity == "known":
            if "CTRL-EVENT-CONNECTED" not in ev:
                raise Exception("Connection with a known VLAN failed")
            hapd.wait_sta()
            vlan_check(hapd, dev[0], 1)
        elif "CTRL-EVENT-CONNECTED" in ev:
            raise Exception("Unexpected connection for " + identity)
        dev[0].request("REMOVE_NETWORK all")
        dev[0].request("PMKSA_FLUSH")
        time.sleep(0.1)
        dev[0].dump_monitor()

def test_ap_vlan_radius_disabled(dev, apdev):
    """RADIUS VLAN attributes ignored when dynamic VLANs are disabled"""
    run_vlan_eap(dev[0], apdev, [("vlan1", None, []),
                                 ("vlan1tagged", None, [])],
                 ap_params={"dynamic_vlan": "0"})

def vlan_security(dev, security):
    """Return AP parameters, STA parameters, and use of PMKSA caching"""
    if security == "open":
        return {}, {"key_mgmt": "NONE"}, False
    if security == "psk":
        return hostapd.wpa2_params(passphrase="12345678"), \
            {"psk": "12345678"}, False
    params = hostapd.wpa2_params()
    params["ieee80211w"] = "2"
    if security == "sae":
        check_sae_capab(dev)
        params["wpa_key_mgmt"] = "SAE"
        params["sae_password"] = "12345678"
        return params, {"sae_password": "12345678", "key_mgmt": "SAE",
                        "ieee80211w": "2"}, True
    if security == "owe":
        if "OWE" not in dev.get_capability("key_mgmt"):
            raise HwsimSkip("OWE not supported")
        params["wpa_key_mgmt"] = "OWE"
        return params, {"key_mgmt": "OWE", "ieee80211w": "2"}, True
    raise Exception("Unknown security: " + security)

def run_vlan_stas(dev, hapd, exp, sta_params, pmksa_caching):
    """Verify VLANs with multiple associated STAs and after reconnection"""
    with StaVlans(dev[0], exp[0][1]), StaVlans(dev[1], exp[1][1]), \
         StaVlans(dev[2], exp[2][1]):
        for i in range(3):
            dev[i].connect("test-vlan", scan_freq="2412", **sta_params)
            hapd.wait_sta()
        for i in range(3):
            vlan_check(hapd, dev[i], *exp[i])
        for i in range(3):
            vlan_reconnect(hapd, dev[i], pmksa_caching)
        for i in range(3):
            vlan_check(hapd, dev[i], *exp[i])

def run_vlan_mac(dev, apdev, security, ap_params, exp, check_pmksa=True):
    params, sta_params, pmksa_caching = vlan_security(dev[0], security)
    if not check_pmksa:
        pmksa_caching = False
    params["ssid"] = "test-vlan"
    params["dynamic_vlan"] = "1"
    params.update(ap_params)
    hapd = hostapd.add_ap(apdev[0], params)
    if security == "sae":
        for i in range(3):
            dev[i].set("sae_groups", "")
    run_vlan_stas(dev, hapd, exp, sta_params, pmksa_caching)

def run_vlan_radius_mac_acl(dev, apdev, test_params, security,
                            check_pmksa=True):
    attrs = [tunnel_attrs(1), egress_attrs(None, [1, 3]), egress_attrs(2, [1])]
    start_vlan_as(apdev[1], test_params,
                  [(dev[i].own_addr().replace(':', ''), "MACACL", attrs[i])
                   for i in range(3)])
    ap_params = hostapd.radius_params()
    ap_params["auth_server_port"] = "18128"
    ap_params["macaddr_acl"] = "2"
    run_vlan_mac(dev, apdev, security, ap_params,
                 [(1, []), (None, [1, 3]), (2, [1])], check_pmksa)

def test_ap_vlan_radius_mac_acl_open(dev, apdev, test_params):
    """AP VLAN based on RADIUS MAC ACL (open)"""
    run_vlan_radius_mac_acl(dev, apdev, test_params, "open")

def test_ap_vlan_radius_mac_acl_psk(dev, apdev, test_params):
    """AP VLAN based on RADIUS MAC ACL (WPA2-Personal)"""
    run_vlan_radius_mac_acl(dev, apdev, test_params, "psk")

def test_ap_vlan_radius_mac_acl_sae(dev, apdev, test_params):
    """AP VLAN based on RADIUS MAC ACL (WPA3-Personal)"""
    run_vlan_radius_mac_acl(dev, apdev, test_params, "sae", check_pmksa=False)

def test_ap_vlan_radius_mac_acl_sae_pmksa(dev, apdev, test_params):
    """AP VLAN based on RADIUS MAC ACL and PMKSA caching (WPA3-Personal)"""
    run_vlan_radius_mac_acl(dev, apdev, test_params, "sae")

def test_ap_vlan_radius_mac_acl_owe(dev, apdev, test_params):
    """AP VLAN based on RADIUS MAC ACL and PMKSA caching (OWE)"""
    run_vlan_radius_mac_acl(dev, apdev, test_params, "owe")

def run_vlan_accept_mac(dev, apdev, test_params, security):
    fname = test_params['prefix'] + '.accept'
    with open(fname, 'w') as f:
        f.write("%s 1\n%s 2\n" % (dev[0].own_addr(), dev[1].own_addr()))
    run_vlan_mac(dev, apdev, security, {"accept_mac_file": fname},
                 [(1, []), (2, []), (None, [])])

def test_ap_vlan_accept_mac_sae(dev, apdev, test_params):
    """AP VLAN based on accept_mac_file and PMKSA caching (WPA3-Personal)"""
    run_vlan_accept_mac(dev, apdev, test_params, "sae")

def test_ap_vlan_accept_mac_owe(dev, apdev, test_params):
    """AP VLAN based on accept_mac_file and PMKSA caching (OWE)"""
    run_vlan_accept_mac(dev, apdev, test_params, "owe")

def run_vlan_psk_mac(dev, apdev, test_params, key_mgmt, pmf):
    psk_file = test_params['prefix'] + '.wpa_psk'
    with open(psk_file, 'w') as f:
        # The last matching entry is used
        f.write('00:00:00:00:00:00 same passphrase\n')
        f.write('vlanid=1 %s same passphrase\n' % dev[0].own_addr())
        f.write('vlanid=2 %s same passphrase\n' % dev[1].own_addr())
    params = hostapd.wpa2_params(ssid="test-vlan")
    params['dynamic_vlan'] = "1"
    params['wpa_psk_file'] = psk_file
    params['wpa_key_mgmt'] = key_mgmt
    params['ieee80211w'] = pmf
    hapd = hostapd.add_ap(apdev[0], params)
    run_vlan_stas(dev, hapd, [(1, []), (2, []), (None, [])],
                  {"psk": "same passphrase", "key_mgmt": key_mgmt,
                   "ieee80211w": pmf}, False)

def test_ap_vlan_psk_mac(dev, apdev, test_params):
    """AP VLAN based on STA specific entries in wpa_psk_file"""
    run_vlan_psk_mac(dev, apdev, test_params, "WPA-PSK", "0")

def test_ap_vlan_psk_mac_sha256(dev, apdev, test_params):
    """AP VLAN based on STA specific entries in wpa_psk_file (SHA256 and PMF)"""
    run_vlan_psk_mac(dev, apdev, test_params, "WPA-PSK-SHA256", "2")

def run_vlan_sae_mac(dev, apdev, sae_pwe, key_mgmt="SAE", password_file=None):
    for i in range(3):
        check_sae_capab(dev[i])
        if key_mgmt not in dev[i].get_capability("key_mgmt"):
            raise HwsimSkip(key_mgmt + " not supported")
    # STA specific entries with the same password and an entry for other STAs;
    # the last matching entry is used
    passwords = ['same password',
                 'same password|mac=%s|vlanid=1' % dev[0].own_addr(),
                 'same password|mac=%s|vlanid=2' % dev[1].own_addr()]
    params = hostapd.wpa2_params(ssid="test-vlan")
    params['wpa_key_mgmt'] = key_mgmt
    params['ieee80211w'] = "2"
    params['dynamic_vlan'] = "1"
    params['sae_pwe'] = sae_pwe
    if password_file:
        with open(password_file, 'w') as f:
            f.write('\n'.join(passwords) + '\n')
        params['sae_password_file'] = password_file
    else:
        params['sae_password'] = passwords
    hapd = hostapd.add_ap(apdev[0], params)
    try:
        for i in range(3):
            dev[i].set("sae_groups", "")
            dev[i].set("sae_pwe", sae_pwe)
        run_vlan_stas(dev, hapd, [(1, []), (2, []), (None, [])],
                      {"sae_password": "same password", "key_mgmt": key_mgmt,
                       "ieee80211w": "2"}, True)
    finally:
        for i in range(3):
            dev[i].set("sae_pwe", "0")

def test_ap_vlan_sae_mac_pmksa(dev, apdev):
    """AP VLAN based on STA specific SAE passwords and PMKSA caching"""
    run_vlan_sae_mac(dev, apdev, "0")

def test_ap_vlan_sae_mac_pmksa_h2e(dev, apdev, test_params):
    """AP VLAN based on STA specific sae_password_file entries and PMKSA caching (H2E)"""
    run_vlan_sae_mac(dev, apdev, "1",
                     password_file=test_params['prefix'] + '.sae')

def test_ap_vlan_sae_mac_pmksa_ext_key(dev, apdev):
    """AP VLAN based on STA specific SAE passwords and PMKSA caching (SAE-EXT-KEY)"""
    run_vlan_sae_mac(dev, apdev, "1", key_mgmt="SAE-EXT-KEY")

def run_vlan_ft_eap(dev, apdev, identity, untagged, tagged, over_ds=False):
    keys = [2 * "300102030405060708090a0b0c0d0e0f",
            2 * "200102030405060708090a0b0c0d0e0f"]
    hapd = []
    for i in range(2):
        peer = 1 - i
        params = hostapd.wpa2_eap_params(ssid="test-vlan")
        params['wpa_key_mgmt'] = "FT-EAP"
        params['dynamic_vlan'] = "1"
        params['mobility_domain'] = "a1b2"
        params['r0_key_lifetime'] = "10000"
        params['pmk_r1_push'] = "1"
        params['reassociation_deadline'] = "1000"
        params['nas_identifier'] = "nas%d.example.com" % i
        params['r1_key_holder'] = "00010203040%d" % i
        params['r0kh'] = "%s nas%d.example.com %s" % (apdev[peer]['bssid'],
                                                      peer, keys[peer])
        params['r1kh'] = "%s 00:01:02:03:04:0%d %s" % (apdev[peer]['bssid'],
                                                       peer, keys[i])
        if over_ds:
            params['ft_over_ds'] = "1"
        hapd.append(hostapd.add_ap(apdev[i], params))

    dev.connect("test-vlan", key_mgmt="FT-EAP", proto="WPA2", eap="PAX",
                identity=identity, password_hex=PAX_KEY, scan_freq="2412")
    cur = 0 if dev.get_status_field('bssid') == apdev[0]['bssid'] else 1
    hapd[cur].wait_sta()
    with StaVlans(dev, tagged):
        vlan_check(hapd[cur], dev, untagged, tagged)
        for i in range(3):
            cur = 1 - cur
            bssid = apdev[cur]['bssid']
            dev.scan_for_bss(bssid, freq="2412")
            dev.dump_monitor()
            if over_ds:
                dev.roam_over_ds(bssid)
            else:
                dev.roam(bssid)
            hapd[cur].wait_sta()
            vlan_check(hapd[cur], dev, untagged, tagged)

def test_ap_vlan_ft_eap_tagged(dev, apdev):
    """AP VLAN with FT-EAP (tagged)"""
    run_vlan_ft_eap(dev[0], apdev, "vlan1tagged", None, [1])

def test_ap_vlan_ft_eap_mixed_over_ds(dev, apdev):
    """AP VLAN with FT-EAP over DS (tagged+untagged)"""
    run_vlan_ft_eap(dev[0], apdev, "vlan12mixed", 2, [1], over_ds=True)
