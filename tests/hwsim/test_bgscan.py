# bgscan tests
# Copyright (c) 2014-2017, Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import time
import logging
logger = logging.getLogger()
import os
import shutil
import subprocess
import tempfile

import hostapd
from hwsim import HWSimRadio
from utils import alloc_fail, fail_test, wait_fail_trigger
from wpasupplicant import WpaSupplicant

def test_bgscan_simple(dev, apdev):
    """bgscan_simple"""
    hostapd.add_ap(apdev[0], {"ssid": "bgscan"})
    hostapd.add_ap(apdev[1], {"ssid": "bgscan"})

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:2")
    dev[1].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-45:2")

    dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-45")
    dev[2].request("REMOVE_NETWORK all")
    dev[2].wait_disconnected()

    dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:0:0")
    dev[2].request("REMOVE_NETWORK all")
    dev[2].wait_disconnected()

    dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple")
    dev[2].request("REMOVE_NETWORK all")
    dev[2].wait_disconnected()

    dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1")
    dev[2].request("REMOVE_NETWORK all")
    dev[2].wait_disconnected()

    ev = dev[0].wait_event(["CTRL-EVENT-SIGNAL-CHANGE"], timeout=10)
    if ev is None:
        raise Exception("dev0 did not indicate signal change event")
    if "above=0" not in ev:
        raise Exception("Unexpected signal change event contents from dev0: " + ev)

    ev = dev[1].wait_event(["CTRL-EVENT-SIGNAL-CHANGE"], timeout=10)
    if ev is None:
        raise Exception("dev1 did not indicate signal change event")
    if "above=1" not in ev:
        raise Exception("Unexpected signal change event contents from dev1: " + ev)

    ev = dev[0].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=3)
    if ev is None:
        raise Exception("dev0 did not start a scan")

    ev = dev[1].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=3)
    if ev is None:
        raise Exception("dev1 did not start a scan")

    ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 5)
    if ev is None:
        raise Exception("dev0 did not complete a scan")
    ev = dev[1].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 5)
    if ev is None:
        raise Exception("dev1 did not complete a scan")

def test_bgscan_simple_beacon_loss(dev, apdev):
    """bgscan_simple and beacon loss"""
    params = hostapd.wpa2_params(ssid="bgscan", passphrase="12345678")
    params["wpa_key_mgmt"] = "WPA-PSK-SHA256"
    params["ieee80211w"] = "2"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("disable_sa_query", "1")
    dev[0].connect("bgscan", ieee80211w="2", key_mgmt="WPA-PSK-SHA256",
                   psk="12345678", scan_freq="2412",
                   bgscan="simple:100:-20:200")
    hapd.set("ext_mgmt_frame_handling", "1")
    if "OK" not in hapd.request("STOP_AP"):
        raise Exception("Failed to stop AP")
    hapd.disable()
    hapd.set("ssid", "foo")
    hapd.set("beacon_int", "10000")
    hapd.enable()
    ev = dev[0].wait_event(["CTRL-EVENT-BEACON-LOSS"], timeout=10)
    if ev is None:
        raise Exception("Beacon loss not reported")

def test_bgscan_simple_scan_failure(dev, apdev):
    """bgscan_simple and scan failure"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:2")
    with alloc_fail(dev[0], 1,
                    "wpa_supplicant_trigger_scan;bgscan_simple_timeout"):
        wait_fail_trigger(dev[0], "GET_ALLOC_FAIL")
    ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
    if ev is None:
        raise Exception("Scanning not continued after failure")

def test_bgscan_simple_scanning(dev, apdev):
    """bgscan_simple and scanning behavior"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:2")
    # Go through seven bgscan_simple_timeout calls for code coverage. This falls
    # back from short to long scan interval and then reduces short_scan_count
    # back to zero.
    for i in range(7):
        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
        if ev is None:
            raise Exception("Scanning not continued")

def test_bgscan_simple_same_scan_int(dev, apdev):
    """bgscan_simple and same short/long scan interval"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:1")
    for i in range(2):
        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
        if ev is None:
            raise Exception("Scanning not continued")

def test_bgscan_simple_btm_query(dev, apdev):
    """bgscan_simple and BTM query"""
    params = {"ssid": "bgscan",
              "bss_transition": "1"}
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:1:2")
    ev = dev[0].wait_event(["WNM: BSS Transition Management Request"], 10)
    if ev is None:
        raise Exception("BSS TM not used")
    for i in range(2):
        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
        if ev is None:
            raise Exception("Scanning not continued")

def test_bgscan_simple_btm_query_no_ap_support(dev, apdev):
    """bgscan_simple and BTM query and no AP support"""
    params = {"ssid": "bgscan",
              "bss_transition": "0"}
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="simple:1:-20:1:2")
    ev = dev[0].wait_event(["WNM: BSS Transition Management Request",
                            "CTRL-EVENT-SCAN-RESULTS"], 10)
    if ev is None:
        raise Exception("No background scan seen")
    if "WNM: BSS" in ev:
        raise Exception("Unexpected use of BSS TM")

def test_bgscan_simple_oom(dev, apdev):
    """bgscan_simple OOM"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    with alloc_fail(dev[0], 1, "bgscan_simple_init"):
        dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="simple:1:-20:2")

def test_bgscan_simple_driver_conf_failure(dev, apdev):
    """bgscan_simple driver configuration failure"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    with fail_test(dev[0], 1, "bgscan_simple_init"):
        dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="simple:1:-20:2")

def test_bgscan_learn(dev, apdev):
    """bgscan_learn"""
    hostapd.add_ap(apdev[0], {"ssid": "bgscan"})
    hostapd.add_ap(apdev[1], {"ssid": "bgscan"})

    try:
        os.remove("/tmp/test_bgscan_learn.bgscan")
    except:
        pass

    try:
        dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:1:-20:2")
        id = dev[1].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                            bgscan="learn:1:-45:2:/tmp/test_bgscan_learn.bgscan")

        dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:1:-45")
        dev[2].request("REMOVE_NETWORK all")
        dev[2].wait_disconnected()

        dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:0:0")
        dev[2].request("REMOVE_NETWORK all")
        dev[2].wait_disconnected()

        dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn")
        dev[2].request("REMOVE_NETWORK all")
        dev[2].wait_disconnected()

        dev[2].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:1")
        dev[2].request("REMOVE_NETWORK all")
        dev[2].wait_disconnected()

        ev = dev[0].wait_event(["CTRL-EVENT-SIGNAL-CHANGE"], timeout=10)
        if ev is None:
            raise Exception("dev0 did not indicate signal change event")
        if "above=0" not in ev:
            raise Exception("Unexpected signal change event contents from dev0: " + ev)

        ev = dev[1].wait_event(["CTRL-EVENT-SIGNAL-CHANGE"], timeout=10)
        if ev is None:
            raise Exception("dev1 did not indicate signal change event")
        if "above=1" not in ev:
            raise Exception("Unexpected signal change event contents from dev1: " + ev)

        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=3)
        if ev is None:
            raise Exception("dev0 did not start a scan")

        ev = dev[1].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=3)
        if ev is None:
            raise Exception("dev1 did not start a scan")

        ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 5)
        if ev is None:
            raise Exception("dev0 did not complete a scan")
        ev = dev[1].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 5)
        if ev is None:
            raise Exception("dev1 did not complete a scan")

        dev[0].request("DISCONNECT")
        dev[1].request("DISCONNECT")
        dev[0].request("REMOVE_NETWORK all")

        with open("/tmp/test_bgscan_learn.bgscan", "r") as f:
            lines = f.read().splitlines()
        if lines[0] != "wpa_supplicant-bgscan-learn":
            raise Exception("Unexpected bgscan header line")
        if 'BSS 02:00:00:00:03:00 2412' not in lines:
            raise Exception("Missing BSS1")
        if 'BSS 02:00:00:00:04:00 2412' not in lines:
            raise Exception("Missing BSS2")
        if 'NEIGHBOR 02:00:00:00:03:00 02:00:00:00:04:00' not in lines:
            raise Exception("Missing BSS1->BSS2 neighbor entry")
        if 'NEIGHBOR 02:00:00:00:04:00 02:00:00:00:03:00' not in lines:
            raise Exception("Missing BSS2->BSS1 neighbor entry")

        dev[1].set_network(id, "scan_freq", "")
        dev[1].connect_network(id)

        ev = dev[1].wait_event(["CTRL-EVENT-SCAN-STARTED"], timeout=10)
        if ev is None:
            raise Exception("dev1 did not start a scan")

        ev = dev[1].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
        if ev is None:
            raise Exception("dev1 did not complete a scan")

        dev[1].request("REMOVE_NETWORK all")
    finally:
        try:
            os.remove("/tmp/test_bgscan_learn.bgscan")
        except:
            pass

def test_bgscan_learn_beacon_loss(dev, apdev):
    """bgscan_simple and beacon loss"""
    params = hostapd.wpa2_params(ssid="bgscan", passphrase="12345678")
    params["wpa_key_mgmt"] = "WPA-PSK-SHA256"
    params["ieee80211w"] = "2"
    hapd = hostapd.add_ap(apdev[0], params)

    dev[0].set("disable_sa_query", "1")
    dev[0].connect("bgscan", ieee80211w="2", key_mgmt="WPA-PSK-SHA256",
                   psk="12345678", scan_freq="2412", bgscan="learn:100:-20:200")
    hapd.set("ext_mgmt_frame_handling", "1")
    if "OK" not in hapd.request("STOP_AP"):
        raise Exception("Failed to stop AP")
    hapd.disable()
    hapd.set("ssid", "foo")
    hapd.set("beacon_int", "10000")
    hapd.enable()
    ev = dev[0].wait_event(["CTRL-EVENT-BEACON-LOSS"], timeout=10)
    if ev is None:
        raise Exception("Beacon loss not reported")

def test_bgscan_learn_scan_failure(dev, apdev):
    """bgscan_learn and scan failure"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="learn:1:-20:2")
    with alloc_fail(dev[0], 1,
                    "wpa_supplicant_trigger_scan;bgscan_learn_timeout"):
        wait_fail_trigger(dev[0], "GET_ALLOC_FAIL")
    ev = dev[0].wait_event(["CTRL-EVENT-SCAN-RESULTS"], 10)
    if ev is None:
        raise Exception("Scanning not continued after failure")

def test_bgscan_learn_oom(dev, apdev):
    """bgscan_learn OOM"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    with alloc_fail(dev[0], 1, "bgscan_learn_init"):
        dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:1:-20:2")

def test_bgscan_learn_driver_conf_failure(dev, apdev):
    """bgscan_learn driver configuration failure"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    with fail_test(dev[0], 1, "bgscan_learn_init"):
        dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                       bgscan="learn:1:-20:2")

def test_bgscan_unknown_module(dev, apdev):
    """bgscan init failing due to unknown module"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "bgscan"})
    dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                   bgscan="unknown:-20:2")

def test_bgscan_reconfig(dev, apdev):
    """bgscan parameter update"""
    hostapd.add_ap(apdev[0], {"ssid": "bgscan"})
    hostapd.add_ap(apdev[1], {"ssid": "bgscan"})

    id = dev[0].connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                        bgscan="simple:1:-20:2")
    dev[0].set_network_quoted(id, "bgscan", "simple:1:-45:2")
    dev[0].set_network_quoted(id, "bgscan", "learn:1:-20:2")
    dev[0].set_network_quoted(id, "bgscan", "")

def run_bgscan_learn_db(wpas, path, written, use_global=False,
                        remove=True):
    """Connect using the specified database file and check if it was written"""
    real = os.path.realpath(path)
    if remove and os.path.exists(real):
        os.remove(real)

    bgscan = "learn:1:-45:2:" + path
    if use_global:
        wpas.set("bgscan", '"' + bgscan + '"')
        wpas.connect("bgscan", key_mgmt="NONE", scan_freq="2412")
    else:
        wpas.connect("bgscan", key_mgmt="NONE", scan_freq="2412",
                     bgscan=bgscan)
    # The database file is written when bgscan is stopped
    wpas.request("REMOVE_NETWORK all")
    wpas.wait_disconnected()
    if use_global:
        wpas.set("bgscan", '""')

    if os.path.exists(real) != written:
        raise Exception("Database file %s was %swritten" %
                        (path, "not " if written else ""))

def run_bgscan_learn_db_link(wpas, path, target, use_link, use_global):
    """Check that a link is replaced without modifying the file it points to"""
    data = "wpa_supplicant-bgscan-learn\n"
    with open(target, "w") as f:
        f.write(data)
    os.chmod(target, 0o644)
    use_link(target, path)
    run_bgscan_learn_db(wpas, path, True, use_global, remove=False)
    with open(target, "r") as f:
        if f.read() != data:
            raise Exception("File behind a link was modified")
    with open(path, "r") as f:
        if "BSS " not in f.read():
            raise Exception("Database not written")
    if os.path.islink(path) or os.stat(target).st_nlink != 1:
        raise Exception("Link was not replaced")
    # Permissions are not copied from the target of a symlink
    mode = 0o600 if use_link == os.symlink else 0o644
    res = os.stat(path).st_mode & 0o777
    if res != mode:
        raise Exception("Unexpected database file permissions: %o (expected %o)" %
                        (res, mode))
    os.remove(path)

def run_bgscan_learn_restricted(apdev, params, name, use_prefix):
    hostapd.add_ap(apdev[0], {"ssid": "bgscan"})

    logfile = os.path.join(params['logdir'], name + '.log-wpas')
    # wpa_supplicant appends to the log, so remove one of an earlier run
    if os.path.exists(logfile):
        os.remove(logfile)
    prg = os.path.join(params['logdir'],
                       'alt-wpa_supplicant/wpa_supplicant/wpa_supplicant')
    if not os.path.exists(prg):
        prg = '../../wpa_supplicant/wpa_supplicant'

    tmpdir = tempfile.mkdtemp()
    try:
        allowed = os.path.join(tmpdir, "allowed")
        other = os.path.join(tmpdir, "other")
        os.mkdir(allowed)
        os.mkdir(other)
        link = os.path.join(allowed, "link")
        target = os.path.join(other, "target")
        sock = os.path.join(tmpdir, "global")

        arg = [prg, '-ddt', '-f', logfile, '-g', sock]
        if use_prefix:
            arg += ['-x', allowed + '/']

        with HWSimRadio() as (radio, iface):
            logger.info("Start wpa_supplicant: " + str(arg))
            cmd = subprocess.Popen(arg)
            try:
                for i in range(50):
                    if os.path.exists(sock):
                        break
                    time.sleep(0.1)
                wpas = WpaSupplicant(global_iface=sock)
                wpas.interface_add(iface)

                for use_global in [False, True]:
                    run_bgscan_learn_db(wpas, os.path.join(allowed, "db"),
                                        True, use_global)
                    run_bgscan_learn_db(wpas, os.path.join(other, "db"),
                                        not use_prefix, use_global)
                    run_bgscan_learn_db(wpas, allowed + "/../other/db2",
                                        not use_prefix, use_global)
                    for func in [os.symlink, os.link]:
                        run_bgscan_learn_db_link(wpas, link, target, func,
                                                 use_global)
                    missing = os.path.join(allowed, "missing", "db")
                    run_bgscan_learn_db(wpas, missing, False, use_global)
            finally:
                cmd.terminate()
                cmd.wait()

        with open(logfile, "r") as f:
            log = f.read()
        if "Failed to open database file '%s'" % missing not in log:
            raise Exception("Failure to open the database file not reported")
        if use_prefix and "disabling database file" not in log:
            raise Exception("Unacceptable database file not reported")
    finally:
        shutil.rmtree(tmpdir)

def test_bgscan_learn_file_prefix(dev, apdev, params):
    """bgscan_learn database file and required configuration file prefix"""
    run_bgscan_learn_restricted(apdev, params, "bgscan_learn_file_prefix", True)

def test_bgscan_learn_file_link(dev, apdev, params):
    """bgscan_learn database file and links"""
    run_bgscan_learn_restricted(apdev, params, "bgscan_learn_file_link",
                                False)
