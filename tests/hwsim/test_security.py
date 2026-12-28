# Test cases for fixed security issues in processing of remotely provided data
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()
import os
import socket
import struct
import subprocess
import time

import hostapd
from hwsim import HWSimRadio
from utils import *
from test_dbus import (TestDbus, prepare_dbus, WPAS_DBUS_SERVICE,
                       WPAS_DBUS_IFACE, WPAS_DBUS_IFACE_P2PDEVICE,
                       WPAS_DBUS_P2P_PEER)
from test_dpp import check_dpp_capab
from test_eht import eht_mld_ap_wpa2_params, eht_mld_enable_ap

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
