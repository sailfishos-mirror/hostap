# Test cases for fixed security issues in processing of remotely provided data
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()
import binascii
import os
import socket
import struct
import subprocess
import time

import hostapd
import hwsim_utils
from hwsim import HWSimRadio
from utils import *
from test_dbus import (TestDbus, prepare_dbus, WPAS_DBUS_SERVICE,
                       WPAS_DBUS_IFACE, WPAS_DBUS_IFACE_P2PDEVICE,
                       WPAS_DBUS_P2P_PEER)
from test_ap_hs20 import get_permanent_neighbors
from test_dpp import check_dpp_capab
from test_eht import eht_mld_ap_wpa2_params, eht_mld_enable_ap
from test_ieee8021x_auth import build_802_1x_auth_frame, eapol_start_encap, \
    mgmt_rx_process, nonce_elem
from wpasupplicant import WpaSupplicant

try:
    import dbus
except ImportError:
    pass

def check_wpas_alive(dev):
    try:
        if "PONG" not in dev.request("PING"):
            raise Exception("Unexpected PING response")
    except (OSError, ConnectionRefusedError) as e:
        raise Exception("wpa_supplicant is not running anymore: %s" % e)

def test_security_dbus_cert_altsubject(dev, apdev, params):
    """D-Bus and server certificate altSubjectName that is not valid UTF-8"""
    (bus, wpas_obj, path, if_obj) = prepare_dbus(dev[0])

    # The server certificate is not trusted by the station, i.e., this does not
    # depend on the attacker having a certificate that would be accepted.
    cert = params['prefix'] + ".pem"
    key = params['prefix'] + ".key"
    # SEQUENCE { [2] dNSName "test" 0xff 0xfe "." 0xc3 0xa4 }
    san = "300b8209" + b"test\xff\xfe.\xc3\xa4".hex()
    conf = params['prefix'] + ".cnf"
    with open(conf, 'w') as f:
        f.write("[req]\ndistinguished_name=dn\nx509_extensions=ext\n")
        f.write("prompt=no\n[dn]\nCN=server.w1.fi\n")
        f.write("[ext]\nsubjectAltName=DER:" + san + "\n")
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
           "-keyout", key, "-out", cert, "-days", "365", "-config", conf]
    try:
        res = subprocess.run(cmd, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
    except OSError as e:
        raise HwsimSkip("Could not run openssl: %s" % e)
    if res.returncode != 0:
        logger.info(res.stdout.decode())
        raise HwsimSkip("Could not generate the server certificate")

    ap = {"ssid": "test-wpa2-eap", "wpa": "2", "wpa_key_mgmt": "WPA-EAP",
          "rsn_pairwise": "CCMP", "ieee8021x": "1", "eap_server": "1",
          "eap_user_file": "auth_serv/eap_user.conf",
          "ca_cert": cert, "server_cert": cert, "private_key": key}
    hostapd.add_ap(apdev[0], ap)

    class TestDbusCert(TestDbus):
        def __init__(self, bus):
            TestDbus.__init__(self, bus)
            self.altsubject = None

        def __enter__(self):
            self.set_timeout(10000)
            self.add_signal(self.certification, WPAS_DBUS_IFACE,
                            "Certification", byte_arrays=True)
            dev[0].connect("test-wpa2-eap", key_mgmt="WPA-EAP", eap="TTLS",
                           identity="pap user", anonymous_identity="ttls",
                           password="password",
                           ca_cert="auth_serv/ca.pem", phase2="auth=PAP",
                           scan_freq="2412", wait_connect=False)
            self.loop.run()
            return self

        def certification(self, args):
            logger.debug("certification: %s" % str(args))
            if 'altsubject' in args:
                self.altsubject = [str(a) for a in args['altsubject']]
                self.loop.quit()

    with TestDbusCert(bus) as t:
        check_wpas_alive(dev[0])
        if t.altsubject is None:
            raise Exception("No Certification signal with altsubject")
        if t.altsubject != ["DNS:test__.\u00e4"]:
            raise Exception("Unexpected altsubject: " + str(t.altsubject))

def test_security_dbus_p2p_peer(dev, apdev):
    """D-Bus and P2P peer device information that is not valid UTF-8"""
    (bus, wpas_obj, path, if_obj) = prepare_dbus(dev[0])

    addr1 = dev[1].p2p_dev_addr()
    fields = {"manufacturer": "Manufacturer",
              "model_name": "ModelName",
              "model_number": "ModelNumber",
              "serial_number": "SerialNumber",
              "device_name": "DeviceName"}
    orig = {}
    # overlong encoding, surrogate, truncated sequence
    val = b"A\xc0\x80B\xed\xa0\x80\xc3\xa4\xe2\x82"
    try:
        for f in fields:
            orig[f] = dev[1].request("GET " + f)
            if "OK" not in dev[1].ctrl.request(b"SET " + f.encode() +
                                               b" " + val):
                raise Exception("Could not set " + f)
        dev[1].p2p_listen()
        if not dev[0].discover_peer(addr1, social=True):
            raise Exception("Peer not found")
        obj = bus.get_object(WPAS_DBUS_SERVICE,
                             path + "/Peers/" + addr1.replace(':', ''))
        try:
            props = obj.GetAll(WPAS_DBUS_P2P_PEER,
                               dbus_interface=dbus.PROPERTIES_IFACE)
        except dbus.exceptions.DBusException as e:
            check_wpas_alive(dev[0])
            raise
    finally:
        for f in orig:
            v = orig[f] if "FAIL" not in orig[f] else ""
            dev[1].request("SET " + f + " " + v)
        dev[1].p2p_stop_find()

    check_wpas_alive(dev[0])
    for f in fields.values():
        logger.info("%s: %s" % (f, str(props[f])))
        if props[f] != "A__B___\u00e4__":
            raise Exception("Unexpected %s value: %s" % (f, props[f]))

def test_security_dpp_tcp_reset(dev, apdev):
    """DPP over TCP and peer closing the connection before the response"""
    check_dpp_capab(dev[0])
    check_dpp_capab(dev[1])
    try:
        run_security_dpp_tcp_reset(dev)
    finally:
        try:
            dev[0].request("DPP_CONTROLLER_STOP")
        except (OSError, ConnectionRefusedError):
            pass

def run_security_dpp_tcp_reset(dev):
    conf_id = dev[0].dpp_configurator_add()
    dev[0].set("dpp_configurator_params",
               " conf=sta-dpp configurator=%d" % conf_id)
    id_c = dev[0].dpp_bootstrap_gen()
    uri_c = dev[0].request("DPP_BOOTSTRAP_GET_URI %d" % id_c)
    if "OK" not in dev[0].request("DPP_CONTROLLER_START"):
        raise Exception("Could not start Controller")

    # Fetch a valid DPP Authentication Request message
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 8909))
        s.listen(1)
        s.settimeout(5)
        dev[1].dpp_auth_init(uri=uri_c, role="enrollee",
                             tcp_addr="127.0.0.1", tcp_port="8909")
        conn, addr = s.accept()
        with conn:
            conn.settimeout(5)
            msg = conn.recv(5000)
    msglen, = struct.unpack('>L', msg[0:4])
    if len(msg) != 4 + msglen:
        raise Exception("Unexpected Authentication Request length")

    # Close and reset the connection immediately after having sent the request
    # so that the Controller cannot send the response.
    for i in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect(("127.0.0.1", 8908))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                         struct.pack('ii', 1, 0))
            s.send(msg)
            s.shutdown(socket.SHUT_WR)
        time.sleep(0.05)
        check_wpas_alive(dev[0])

    ev = dev[0].wait_event(["DPP-RX"], timeout=1)
    logger.info("Controller event: " + str(ev))
    dev[0].dump_monitor()

def hostapd_proc_file(name):
    """Contents of a proc file of the hostapd process that is under test"""
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % pid, "rb") as f:
                cmd = f.read().split(b"\0")
            if not cmd[0].endswith(b"/hostapd") or \
               not any([b"hostapd-global" in c for c in cmd]):
                continue
            with open("/proc/%s/%s" % (pid, name)) as f:
                return f.read()
        except FileNotFoundError:
            pass
    raise HwsimSkip("Could not find the hostapd process")

def hostapd_rss():
    """Resident set size (in kB) of the hostapd process that is under test"""
    for line in hostapd_proc_file("status").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    raise HwsimSkip("Could not determine memory use of hostapd")

def hostapd_uses_asan():
    return "libasan" in hostapd_proc_file("maps")

def test_security_mld_truncated_sae_commit(dev, apdev):
    """AP MLD and truncated SAE commit messages"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface):
        params = eht_mld_ap_wpa2_params("mld-ap", "qwertyuiop", key_mgmt="SAE",
                                        mfp="2", pwe='1')
        hapd = eht_mld_enable_ap(hapd_iface, 0, params)
        hapd.set("ext_mgmt_frame_handling", "1")
        bssid = hapd.own_addr().replace(':', '')

        # Group 21 and only one octet of the scalar
        cmd = "MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame="
        cmd += "b0003a01" + bssid + "020000000001" + bssid + "1000"
        cmd += "030001007e00" + "1500" + "00"

        def send_frames(count):
            for i in range(count):
                if "OK" not in hapd.request(cmd):
                    raise Exception("MGMT_RX_PROCESS failed")
                if i % 100 == 0:
                    hapd.dump_monitor()

        # Get beyond the initial allocations before the reference value
        send_frames(100)
        start = hostapd_rss()
        send_frames(500)
        end = hostapd_rss()
        logger.info("RSS %d -> %d kB" % (start, end))
        if hostapd_uses_asan():
            # Freed memory is not released immediately
            raise HwsimSkip("Memory use cannot be checked with ASAN")
        if end - start > 1000:
            raise Exception("hostapd memory use increased from %d kB to %d kB" %
                            (start, end))

def test_security_8021x_auth_no_dhss(dev, apdev):
    """IEEE 802.1X in Authentication frames and failed new exchange"""
    ssid = "test-security-8021x-auth"
    params = hostapd.wpa2_eap_params(ssid=ssid)
    params["wpa_key_mgmt"] = "WPA-EAP-SHA256"
    params["eap_using_authentication_frames"] = "1"
    params["assoc_frame_encryption"] = "1"
    hapd = hostapd.add_ap(apdev[0], params)
    addr = dev[0].own_addr()

    # RSNE: CCMP, AKM 00-0F-AC:5, MFPC
    rsne = binascii.unhexlify("30140100000fac040100000fac040100000fac058000")
    rsnxe = rsnxe_elem([WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION,
                        WLAN_RSNX_CAPAB_802_1X_IN_AUTH_FRAMES])
    # Diffie-Hellman Parameter element: group 19 and a point that is not on
    # the curve
    dh = struct.pack("<BBBH", WLAN_EID_EXTENSION, 1 + 2 + 32,
                     32, 19) + 32 * b'\xff'
    invalid = build_802_1x_auth_frame(hapd, addr,
                                      body=eapol_start_encap() + rsne + rsnxe +
                                      nonce_elem() + dh)

    # hostapd does not reply to Probe Request frames in this testing mode
    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)
    hapd.set("ext_mgmt_frame_handling", "1")
    dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA256", eap="TLS",
                   identity="tls user", ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key", scan_freq="2412",
                   eap_over_auth_frame="1", wait_connect=False)

    injected = False
    end = time.time() + 5
    while time.time() < end:
        rx = hapd.mgmt_rx(timeout=0.5)
        if rx is None:
            if injected:
                break
            continue
        if rx['subtype'] != 11:
            continue
        alg, transaction = struct.unpack("<HH", rx['payload'][0:4])
        if alg != WLAN_AUTH_802_1X:
            raise Exception("Unexpected authentication algorithm")
        if transaction == 3 and not injected:
            logger.info("Inject invalid transaction 1 frame")
            mgmt_rx_process(hapd, invalid)
            injected = True
        mgmt_rx_process(hapd, binascii.hexlify(rx['frame']).decode())
    if not injected:
        raise Exception("EAP authentication was not started")
    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the Authentication frames")

    # Verify that a new exchange works
    dev[0].request("REMOVE_NETWORK all")
    hapd.set("ext_mgmt_frame_handling", "0")
    hapd.dump_monitor()
    dev[0].dump_monitor()
    dev[0].connect(ssid, key_mgmt="WPA-EAP-SHA256", eap="TLS",
                   identity="tls user", ca_cert="auth_serv/ca.pem",
                   client_cert="auth_serv/user.pem",
                   private_key="auth_serv/user.key", scan_freq="2412",
                   eap_over_auth_frame="1")
    hapd.wait_sta()

def start_mld_vlan_ap(iface):
    params = eht_mld_ap_wpa2_params("mld-vlan", key_mgmt="SAE", mfp="2",
                                    pwe='1')
    params['sae_password'] = 'pw1|vlanid=1'
    params['dynamic_vlan'] = "1"
    hapd0 = eht_mld_enable_ap(iface, 0, params)
    params['channel'] = '6'
    hapd1 = eht_mld_enable_ap(iface, 1, params)
    return hapd0, hapd1

def mld_vlan_connect(iface, hapds, assoc_link):
    wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
    wpas.interface_add(iface)
    check_sae_capab(wpas)
    wpas.set("sae_pwe", "1")
    # Both links need to be known to be able to include them in association
    for hapd, freq in zip(hapds, ["2412", "2437"]):
        wpas.scan_for_bss(hapd.own_addr(), freq=freq)
    wpas.connect("mld-vlan", sae_password="pw1", scan_freq="2412 2437",
                 key_mgmt="SAE", ieee80211w="2",
                 bssid=hapds[assoc_link].own_addr())
    if "link_id=%d" % (1 - assoc_link) not in wpas.request("MLO_STATUS"):
        # mac80211 may refuse to add a link for a STA that is in a VLAN
        raise HwsimSkip("Kernel does not support multiple links with VLANs")
    return wpas

def mld_reconf_link(wpas, hapds, link_id, add):
    op = "add" if add else "delete"
    if "OK" not in wpas.request("SETUP_LINK_RECONFIG %s=%d" % (op, link_id)):
        raise Exception("Failed to request link reconfiguration")
    # The event is on the link that was used for the frame exchange
    for i in range(50):
        for hapd in hapds:
            ev = hapd.wait_event(["CTRL-EVENT-LINK-STA-" +
                                  ("ADDED" if add else "REMOVED")],
                                 timeout=0.05)
            if ev:
                break
        if ev:
            break
    if ev is None:
        raise Exception("No link STA event seen for %s=%d" % (op, link_id))
    if "sta=%s link_id=%d" % (wpas.own_addr(), link_id) not in ev:
        raise Exception("Unexpected link STA event: " + ev)
    # Allow the station to process the response
    time.sleep(0.1)

def mld_rekey_gtk(hapd, stas):
    # This starts rekeying on all affiliated links of the AP MLD
    time.sleep(0.1)
    for wpas in stas:
        wpas.dump_monitor()
    if "OK" not in hapd.request("REKEY_GTK"):
        raise Exception("REKEY_GTK failed")
    for wpas in stas:
        ev = wpas.wait_event(["RSN: Group rekeying completed",
                              "CTRL-EVENT-DISCONNECTED"], timeout=5)
        if ev is None or "DISCONNECTED" in ev:
            raise Exception("GTK rekey failed")

def test_security_mld_vlan_remove_assoc_link(dev, apdev):
    """AP MLD, VLAN, and removal of the association link"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        hapd0, hapd1 = start_mld_vlan_ap(hapd_iface)
        wpas = mld_vlan_connect(wpas_iface, [hapd0, hapd1], 1)
        hapd1.wait_sta()

        # The group for VLAN 1 on link 1 is referenced only by this STA
        mld_reconf_link(wpas, [hapd0, hapd1], 1, False)
        mld_rekey_gtk(hapd0, [wpas])
        mld_reconf_link(wpas, [hapd0, hapd1], 1, True)
        mld_rekey_gtk(hapd0, [wpas])
        mld_reconf_link(wpas, [hapd0, hapd1], 0, False)
        mld_rekey_gtk(hapd1, [wpas])
        wpas.request("DISCONNECT")
        wpas.wait_disconnected()
        for hapd in [hapd0, hapd1]:
            if "PONG" not in hapd.request("PING"):
                raise Exception("hostapd did not survive link removal")

def test_security_mld_vlan_other_sta(dev, apdev):
    """AP MLD, VLAN, and link reconfiguration affecting another STA"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio2, wpas_iface2):
        hapd0, hapd1 = start_mld_vlan_ap(hapd_iface)
        wpas = mld_vlan_connect(wpas_iface, [hapd0, hapd1], 1)
        # The connection is reported on both links. Process both events to avoid
        # confusing them with the ones for the second STA.
        for hapd in [hapd0, hapd1]:
            hapd.wait_sta(addr=wpas.own_addr())
        hwsim_utils.test_connectivity_iface(wpas, hapd1, "brvlan1")

        wpas2 = mld_vlan_connect(wpas_iface2, [hapd0, hapd1], 0)
        for hapd in [hapd0, hapd1]:
            hapd.wait_sta(addr=wpas2.own_addr())

        for i in range(3):
            mld_reconf_link(wpas2, [hapd0, hapd1], 1, False)
            mld_reconf_link(wpas2, [hapd0, hapd1], 1, True)
        mld_rekey_gtk(hapd0, [wpas, wpas2])
        hwsim_utils.test_connectivity_iface(wpas, hapd1, "brvlan1")

        wpas2.request("DISCONNECT")
        wpas2.wait_disconnected()

        # The first STA has to remain connected in the VLAN
        mld_rekey_gtk(hapd0, [wpas])
        hwsim_utils.test_connectivity_iface(wpas, hapd1, "brvlan1")
        wpas.request("DISCONNECT")
        wpas.wait_disconnected()

def build_security_ns(src_ll, ip_src):
    """Neighbor Solicitation from ip_src with Source Link-Layer Address"""
    ll = binascii.unhexlify(src_ll.replace(':', ''))
    target = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    ip_dst = socket.inet_pton(socket.AF_INET6, "ff02::1:ff00:1")
    icmp = struct.pack('>BBHL', 135, 0, 0, 0) + target + b'\x01\x01' + ll
    # Checksum including the IPv6 pseudo header
    data = ip_src + ip_dst + struct.pack('>LL', len(icmp), 58) + icmp
    val = sum(struct.unpack('>%dH' % (len(data) // 2), data))
    while val >> 16:
        val = (val & 0xffff) + (val >> 16)
    icmp = icmp[0:2] + struct.pack('>H', val ^ 0xffff) + icmp[4:]
    return b'\x33\x33\xff\x00\x00\x01' + ll + b'\x86\xdd' + \
        struct.pack('>LHBB', 6 << 28, len(icmp), 58, 255) + \
        ip_src + ip_dst + icmp

def test_security_proxyarp_ipv6_addr_limit(dev, apdev):
    """ProxyARP and STA using large number of IPv6 addresses"""
    try:
        run_security_proxyarp_ipv6_addr_limit(dev, apdev)
    finally:
        subprocess.call(['ip', 'link', 'set', 'dev', 'ap-br0', 'down'],
                        stderr=open('/dev/null', 'w'))
        subprocess.call(['brctl', 'delbr', 'ap-br0'],
                        stderr=open('/dev/null', 'w'))

def run_security_proxyarp_ipv6_addr_limit(dev, apdev):
    params = {'ssid': 'open', 'proxy_arp': '1'}
    hapd = hostapd.add_ap(apdev[0], params, no_enable=True)
    hapd.set("ap_isolate", "1")
    hapd.set('bridge', 'ap-br0')
    try:
        hapd.enable()
    except:
        raise HwsimSkip("Could not start hostapd - assume proxyarp not supported in kernel version")
    ev = hapd.wait_event(["AP-ENABLED", "AP-DISABLED"], timeout=10)
    if ev is None or "AP-ENABLED" not in ev:
        raise Exception("AP startup failed")
    subprocess.call(['brctl', 'setfd', 'ap-br0', '0'])
    subprocess.call(['ip', 'link', 'set', 'dev', 'ap-br0', 'up'])

    dev[0].connect("open", key_mgmt="NONE", scan_freq="2412")
    hapd.wait_sta()
    time.sleep(1.1)

    addr = dev[0].own_addr()
    for i in range(300):
        ip_src = socket.inet_pton(socket.AF_INET6, "2001:db8::%x" % (i + 0x100))
        pkt = build_security_ns(addr, ip_src)
        if "OK" not in dev[0].request("DATA_TEST_FRAME " +
                                      binascii.hexlify(pkt).decode()):
            raise Exception("DATA_TEST_FRAME failed")
        if i % 20 == 0:
            time.sleep(0.01)
    time.sleep(0.5)

    # The last used addresses need to be included in the entries
    ipv6 = [n for n in get_permanent_neighbors("ap-br0") if "2001:db8::" in n]
    logger.info("Number of neighbor entries: %d" % len(ipv6))
    if not any(["2001:db8::%x " % (299 + 0x100) in n for n in ipv6]):
        raise Exception("The last IPv6 address not included")
    if len(ipv6) > 100:
        raise Exception("Too many neighbor entries: %d" % len(ipv6))

    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    time.sleep(0.5)
    ipv6 = [n for n in get_permanent_neighbors("ap-br0") if "2001:db8::" in n]
    if ipv6:
        raise Exception("Neighbor entries not removed after disconnection")

def test_security_mld_tdls_discovery_resp(dev, apdev):
    """AP MLD connection and large number of TDLS Discovery Response frames"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)

        ssid = "mld-tdls"
        params = eht_mld_ap_wpa2_params(ssid, passphrase="12345678",
                                        key_mgmt="SAE", mfp="2", pwe='1')
        hapd = eht_mld_enable_ap(hapd_iface, 0, params)
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password="12345678", key_mgmt="SAE",
                     ieee80211w="2", scan_freq="2412")
        hapd.wait_sta()

        own = wpas.own_addr().replace(':', '')
        bssid = hapd.own_addr().replace(':', '')

        def disc_resp(i):
            addr = "0200000100%02x" % i
            frame = "d0003a01" + own + addr + "ffffffffffff" + "1000"
            # Public Action - TDLS Discovery Response with Link Identifier
            frame += "040e" + "01" + "0000" + "6512" + bssid + own + addr
            cmd = "MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame="
            if "OK" not in wpas.request(cmd + frame):
                raise Exception("MGMT_RX_PROCESS failed")

        def count_peers():
            count = 0
            for i in range(200):
                res = wpas.request("TDLS_LINK_STATUS 02:00:00:01:00:%02x" % i)
                if "peer not connected" in res:
                    count += 1
            return count

        # The unprotected frames are from devices that are not associated with
        # the AP.
        wpas.set("ext_mgmt_frame_handling", "1")
        for i in range(200):
            disc_resp(i)
        count = count_peers()
        logger.info("Number of TDLS peer entries: %d" % count)
        if "peer not connected" not in wpas.request("TDLS_LINK_STATUS 02:00:00:01:00:c7"):
            raise Exception("The last discovered peer not included")
        if count > 50:
            raise Exception("Too many TDLS peer entries: %d" % count)
        wpas.set("ext_mgmt_frame_handling", "0")
        hwsim_utils.test_connectivity(wpas, hapd)

def test_security_mld_vlan_three_links(dev, apdev):
    """AP MLD, VLAN, and reconfiguration after having added a link"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        params = eht_mld_ap_wpa2_params("mld-vlan", key_mgmt="SAE", mfp="2",
                                        pwe='1')
        params['sae_password'] = 'pw1|vlanid=1'
        params['dynamic_vlan'] = "1"
        hapds = []
        for link_id, channel in enumerate(['1', '6', '11']):
            params['channel'] = channel
            hapds.append(eht_mld_enable_ap(hapd_iface, link_id, params))

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)
        wpas.set("sae_pwe", "1")
        for hapd, freq in zip(hapds, ["2412", "2437", "2462"]):
            wpas.scan_for_bss(hapd.own_addr(), freq=freq)
        wpas.connect("mld-vlan", sae_password="pw1",
                     scan_freq="2412 2437 2462", key_mgmt="SAE",
                     ieee80211w="2", bssid=hapds[0].own_addr())
        hapds[0].wait_sta()
        status = wpas.request("MLO_STATUS")
        for link_id in range(3):
            if "link_id=%d" % link_id not in status:
                raise HwsimSkip("Kernel does not support multiple links with VLANs")

        # Removal of link 2 must not change the group used on the added link 1
        mld_reconf_link(wpas, hapds, 1, False)
        mld_reconf_link(wpas, hapds, 1, True)
        mld_reconf_link(wpas, hapds, 2, False)
        mld_rekey_gtk(hapds[0], [wpas])

        # Leave only link 1 to verify that the STA has the correct GTK for it
        mld_reconf_link(wpas, hapds, 0, False)
        hwsim_utils.test_connectivity_iface(wpas, hapds[1], "brvlan1")
        wpas.request("DISCONNECT")
        wpas.wait_disconnected()

def test_security_mld_remove_link_during_rekey(dev, apdev):
    """AP MLD and removal of a link during group key handshake"""
    run_security_mld_remove_link_during_rekey(0)

def test_security_mld_remove_assoc_link_during_rekey(dev, apdev):
    """AP MLD and removal of the association link during group key handshake"""
    run_security_mld_remove_link_during_rekey(1)

def run_security_mld_remove_link_during_rekey(assoc_link):
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio2, wpas_iface2):
        ssid = "mld-rekey"
        params = eht_mld_ap_wpa2_params(ssid, passphrase="12345678",
                                        key_mgmt="SAE", mfp="2", pwe='1')
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)
        hapds = [hapd0, hapd1]

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)
        wpas.set("sae_pwe", "1")
        for hapd, freq in zip(hapds, ["2412", "2437"]):
            wpas.scan_for_bss(hapd.own_addr(), freq=freq)
        wpas.connect(ssid, sae_password="12345678", key_mgmt="SAE",
                     ieee80211w="2", scan_freq="2412 2437",
                     bssid=hapds[assoc_link].own_addr())
        # The connection is reported on both links. Process both events to avoid
        # confusing them with the one for the second STA.
        for hapd in hapds:
            hapd.wait_sta(addr=wpas.own_addr())
        if "link_id=%d" % (1 - assoc_link) not in wpas.request("MLO_STATUS"):
            raise Exception("Second link not included in the association")

        # The second STA uses only link 1
        wpas2 = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas2.interface_add(wpas_iface2)
        wpas2.set("sae_pwe", "1")
        wpas2.set("mld_force_single_link", "1")
        wpas2.connect(ssid, sae_password="12345678", key_mgmt="SAE",
                      ieee80211w="2", scan_freq="2437",
                      bssid=hapd1.own_addr())
        hapd1.wait_sta(addr=wpas2.own_addr())
        if "link_id=0" in wpas2.request("MLO_STATUS"):
            raise Exception("Unexpected link 0 for the second STA")
        hwsim_utils.test_connectivity(wpas2, hapd1)

        # Remove link 1 of the first STA while its group key handshake is
        # pending
        wpas.set("ext_eapol_frame_io", "1")
        wpas.dump_monitor()
        mld_rekey_gtk(hapd0, [wpas2])
        ev = wpas.wait_event(["EAPOL-RX"], timeout=2)
        if ev is None:
            raise Exception("Group key handshake not started")
        mld_reconf_link(wpas, hapds, 1, False)
        wpas.set("ext_eapol_frame_io", "0")
        # Wait for hostapd to retransmit the EAPOL-Key frame to complete the
        # handshake
        time.sleep(1.1)

        # The following rekeying needs to be completed on link 1 as well for
        # the second STA to be able to receive group addressed frames.
        for i in range(2):
            hwsim_utils.test_connectivity(wpas2, hapd1)
            mld_rekey_gtk(hapd0, [wpas, wpas2])
            time.sleep(0.1)
        hwsim_utils.test_connectivity(wpas2, hapd1)

def test_security_mld_rekey_during_rekey(dev, apdev):
    """AP MLD and new GTK rekeying during group key handshake"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        ssid = "mld-rekey"
        params = eht_mld_ap_wpa2_params(ssid, passphrase="12345678",
                                        key_mgmt="SAE", mfp="2", pwe='1')
        hapd = eht_mld_enable_ap(hapd_iface, 0, params)

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)
        wpas.set("sae_pwe", "1")
        wpas.connect(ssid, sae_password="12345678", key_mgmt="SAE",
                     ieee80211w="2", scan_freq="2412")
        hapd.wait_sta()

        # Do not send EAPOL-Key group msg 2/2 before the second rekeying
        time.sleep(0.1)
        wpas.set("ext_eapol_frame_io", "1")
        for i in range(2):
            if "OK" not in hapd.request("REKEY_GTK"):
                raise Exception("REKEY_GTK failed")
            time.sleep(0.1)
        wpas.set("ext_eapol_frame_io", "0")
        # Wait for hostapd to retransmit the EAPOL-Key frame to complete the
        # handshake
        time.sleep(1.1)

        for i in range(2):
            mld_rekey_gtk(hapd, [wpas])
            time.sleep(0.1)
            hwsim_utils.test_connectivity(wpas, hapd)

def test_security_mld_vlan_add_link_failure(dev, apdev):
    """AP MLD, VLAN, and group setup failure when adding a link"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        hapd0, hapd1 = start_mld_vlan_ap(hapd_iface)
        wpas = mld_vlan_connect(wpas_iface, [hapd0, hapd1], 0)
        hapd0.wait_sta()
        mld_reconf_link(wpas, [hapd0, hapd1], 1, False)

        # The link must not be added with the group keys of the main BSS
        with alloc_fail(hapd0, 1, "wpa_group_init;wpa_auth_sta_set_vlan"):
            if "OK" not in wpas.request("SETUP_LINK_RECONFIG add=1"):
                raise Exception("Failed to request link reconfiguration")
            for hapd in [hapd0, hapd1]:
                ev = hapd.wait_event(["CTRL-EVENT-LINK-STA-ADDED"], timeout=0.5)
                if ev is not None:
                    raise Exception("Link added without the VLAN group")

        # Verify that the link can be added after the failure
        mld_reconf_link(wpas, [hapd0, hapd1], 1, True)
        mld_rekey_gtk(hapd0, [wpas])
        hwsim_utils.test_connectivity_iface(wpas, hapd0, "brvlan1")
        wpas.request("DISCONNECT")
        wpas.wait_disconnected()

def test_security_mld_reconf_no_response(dev, apdev):
    """MLD STA and no response to a link reconfiguration request"""
    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface), \
        HWSimRadio(use_mlo=True) as (wpas_radio, wpas_iface):
        ssid = "mld-reconf"
        params = eht_mld_ap_wpa2_params(ssid, passphrase="12345678",
                                        key_mgmt="SAE", mfp="2", pwe='1')
        hapd0 = eht_mld_enable_ap(hapd_iface, 0, params)
        params['channel'] = '6'
        hapd1 = eht_mld_enable_ap(hapd_iface, 1, params)
        hapds = [hapd0, hapd1]

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add(wpas_iface)
        check_sae_capab(wpas)
        wpas.set("sae_pwe", "1")
        for hapd, freq in zip(hapds, ["2412", "2437"]):
            wpas.scan_for_bss(hapd.own_addr(), freq=freq)
        wpas.connect(ssid, sae_password="12345678", key_mgmt="SAE",
                     ieee80211w="2", scan_freq="2412 2437",
                     bssid=hapd0.own_addr())
        hapd0.wait_sta()
        mld_reconf_link(wpas, hapds, 1, False)

        # Make the AP MLD ignore the request
        for hapd in hapds:
            hapd.set("ext_mgmt_frame_handling", "1")
        if "OK" not in wpas.request("SETUP_LINK_RECONFIG add=1"):
            raise Exception("Failed to request link reconfiguration")
        # The driver disconnects from the AP MLD on timeout
        time.sleep(1)
        check_wpas_alive(wpas)
        wpas.wait_disconnected()
        wpas.request("DISCONNECT")
        for hapd in hapds:
            hapd.set("ext_mgmt_frame_handling", "0")
        # The AP MLD ignored the Deauthentication frame, so remove the STA entry
        hapd0.request("DEAUTHENTICATE " + wpas.own_addr() + " tx=0")

        # Verify that the connection works after the failure
        wpas.request("RECONNECT")
        wpas.wait_connected(timeout=15)
        hwsim_utils.test_connectivity(wpas, hapd0)

def test_security_mld_vlan_file_disable_link(dev, apdev, params):
    """AP MLD with vlan_file and disabling of links"""
    vlan_file = os.path.join(params['logdir'],
                             'security_mld_vlan_file_disable_link.vlan')
    # The last line is the first entry in the list
    with open(vlan_file, 'w') as f:
        f.write("*\tmldvlan#\n1\tmldvlan1\n")

    with HWSimRadio(use_mlo=True) as (hapd_radio, hapd_iface):
        params = eht_mld_ap_wpa2_params("mld-vlan", passphrase="12345678",
                                        key_mgmt="SAE", mfp="2", pwe='1')
        params['dynamic_vlan'] = "1"
        params['vlan_file'] = vlan_file
        hapds = []
        for link_id, channel in enumerate(['1', '6', '11']):
            params['channel'] = channel
            hapds.append(eht_mld_enable_ap(hapd_iface, link_id, params))

        # Disable a link that is not the first one and then the first one
        for i in [1, 0, 2]:
            hapds[i].disable()
            for hapd in hapds:
                if not hapd.ping():
                    raise Exception("hostapd is not running anymore")
