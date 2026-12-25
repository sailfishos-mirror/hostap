# AP DSCP Policy hwsim tests
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import logging
logger = logging.getLogger()
import socket
import struct
import time

import hostapd
from utils import *


def ap_client_connect(dev, apdev, params=None, enable_dscp=False):
    if params is None:
        params = {}

    p = hostapd.wpa2_params(ssid="dscp-ap", passphrase="12345678")
    p["wpa_key_mgmt"] = "WPA-PSK-SHA256"
    p["ieee80211w"] = "2"
    p.update(params)
    if enable_dscp:
        p["enable_dscp_policy_capa"] = "1"

    try:
        hapd = hostapd.add_ap(apdev[0], p)
    except:
        raise HwsimSkip("AP DSCP policy not supported")

    # Enable DSCP capability in STA.
    if "OK" not in dev[0].request("SET enable_dscp_policy_capa 1"):
        raise Exception("Failed to enable STA DSCP capability")
    dev[0].connect(p.get("ssid", "dscp-ap"), psk="12345678", ieee80211w="2",
                   key_mgmt="WPA-PSK-SHA256", scan_freq="2412")
    hapd.wait_sta()
    return hapd

def set_ap_dscp_policy(hapd, sta, policy):
    cmd = "DSCP_POLICY " + sta + " " + policy
    res = hapd.request(cmd)
    if "UNKNOWN COMMAND" in res:
        raise HwsimSkip("AP DSCP policy ctrl_iface not supported")
    if "OK" in res:
        return

    raise Exception("Failed to configure AP DSCP policy: " + cmd +
                    " (initial response: " + res.strip() + ")")

def set_ap_dscp_policy_fail(hapd, sta, policy):
    cmd = "DSCP_POLICY " + sta + " " + policy
    res = hapd.request(cmd)
    if "UNKNOWN COMMAND" in res:
        raise HwsimSkip("AP DSCP policy ctrl_iface not supported")
    if "FAIL" not in res:
        raise Exception("Invalid AP DSCP policy accepted: " + cmd)

def send_unsolicited_dscp_req(hapd, sta, reset, policy_ids):
    policy_list = "_".join([str(x) for x in policy_ids])
    cmd = ("SEND_UNSOLICITED_DSCP_REQ " + sta + " reset=" + str(reset) +
           " policy_id_list=" + policy_list)
    res = hapd.request(cmd)
    if "UNKNOWN COMMAND" in res:
        raise HwsimSkip("AP DSCP policy ctrl_iface not supported")
    if "OK" in res:
        return

    policy_list = ",".join([str(x) for x in policy_ids])
    cmd = ("SEND_UNSOLICITED_DSCP_REQ " + sta + " reset=" + str(reset) +
           " policy_id_list=" + policy_list)
    res = hapd.request(cmd)
    if "UNKNOWN COMMAND" in res:
        raise HwsimSkip("AP DSCP policy ctrl_iface not supported")
    if "OK" not in res:
        raise Exception("Failed to send unsolicited DSCP policy request")

def expect_dscp_event(dev, expected):
    ev = dev.wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
    if ev is None:
        raise Exception("No DSCP event reported")
    if ev != expected:
        raise Exception("Unexpected DSCP event (%s; expected: %s)" % (ev, expected))

def expect_dscp_event_contains(dev, expected):
    ev = dev.wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
    if ev is None:
        raise Exception("No DSCP event reported")
    if expected not in ev:
        raise Exception("Unexpected DSCP event (%s; expected to contain: %s)"
                        % (ev, expected))

def test_ap_dscp_unsolicited_request(dev, apdev):
    """AP DSCP: unsolicited request with multiple policies"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 request_type=Add dscp=46 "
                       "classifier_mask=0x55 ip_version=4 "
                       "dst_ip=192.168.1.148 dst_port=5002 protocol=17")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=2 request_type=Add dscp=34 "
                       "classifier_mask=0x5F ip_version=4 "
                       "src_ip=192.168.1.155 dst_ip=192.168.1.148 "
                       "src_port=7003 dst_port=5003 protocol=17")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=3 request_type=Add dscp=24 "
                       "domain_name=video.wifitest.org")
    send_unsolicited_dscp_req(hapd, sta, 0, [1, 2, 3])

    expect_dscp_event_contains(dev[0], "request_start")
    expect_dscp_event_contains(dev[0], "add policy_id=1 dscp=46")
    expect_dscp_event_contains(dev[0], "add policy_id=2 dscp=34")
    expect_dscp_event_contains(dev[0], "add policy_id=3 dscp=24")
    expect_dscp_event_contains(dev[0], "request_end")

def test_ap_dscp_unsolicited_request_reset(dev, apdev):
    """AP DSCP: unsolicited request with reset flag"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=7 dscp=36 "
                       "start_port=12345 end_port=23456")
    send_unsolicited_dscp_req(hapd, sta, 1, [7])

    expect_dscp_event(dev[0],
                      "<3>CTRL-EVENT-DSCP-POLICY request_start clear_all")
    expect_dscp_event(
        dev[0],
        "<3>CTRL-EVENT-DSCP-POLICY add policy_id=7 dscp=36 ip_version=0 start_port=12345 end_port=23456",
    )
    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY request_end")

def test_ap_dscp_query_triggers_request(dev, apdev):
    """AP DSCP: STA query triggers policy request"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=2 dscp=10 "
                       "start_port=1000 end_port=2000")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=3 dscp=20 "
                       "domain_name=example.com")

    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY request_wait end"],
                               timeout=6)
        if ev is None:
            raise Exception("STA failed to send DSCP Query")
        if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
            raise Exception("STA failed to send DSCP Query")

    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY request_start")
    expect_dscp_event(
        dev[0],
        "<3>CTRL-EVENT-DSCP-POLICY add policy_id=2 dscp=10 ip_version=0 start_port=1000 end_port=2000",
    )
    expect_dscp_event(
        dev[0],
        "<3>CTRL-EVENT-DSCP-POLICY add policy_id=3 dscp=20 ip_version=0 domain_name=example.com",
    )
    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY request_end")

def test_ap_dscp_policy_length(dev, apdev):
    """AP DSCP: policy that does not fit in a QoS Management element"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    # Attributes of a policy with a domain name: DSCP Policy (5 octets), Domain
    # Name (2 + n) and the ones added below; at most 251 octets together
    ipv4 = " classifier_mask=0x41 ip_version=4 protocol=17"
    ipv6 = " classifier_mask=0x41 ip_version=6 protocol=17"
    ports = " start_port=1000 end_port=2000"
    policy_id = 1
    for params, max_len in [("", 244),
                            (ports, 244 - 6),
                            (ipv4, 244 - 2 - 18),
                            (ipv6, 244 - 2 - 44),
                            (ipv6 + ports, 244 - 2 - 44 - 6)]:
        policy = "policy_id=%d request_type=Add dscp=46%s domain_name=" % \
            (policy_id, params)
        set_ap_dscp_policy_fail(hapd, sta, policy + (max_len + 1) * "a")
        # Not stored, so there is nothing to send
        send_unsolicited_dscp_req(hapd, sta, 0, [policy_id])
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=0.2)
        if ev is not None:
            raise Exception("Refused policy was sent: " + ev)

        set_ap_dscp_policy(hapd, sta, policy + max_len * "a")
        send_unsolicited_dscp_req(hapd, sta, 0, [policy_id])
        expect_dscp_event_contains(dev[0], "request_start")
        expect_dscp_event_contains(dev[0], "domain_name=" + max_len * "a")
        expect_dscp_event_contains(dev[0], "request_end")
        policy_id += 1

def test_ap_dscp_invalid_policy(dev, apdev):
    """AP DSCP: invalid policy combinations rejected"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy_fail(hapd, sta,
                            "policy_id=10 dscp=36 "
                            "classifier_mask=4 ip_version=4 "
                            "dst_ip=192.168.0.2 domain_name=example.com")
    set_ap_dscp_policy_fail(hapd, sta,
                            "policy_id=11 dscp=36 "
                            "classifier_mask=16 ip_version=4 dst_port=2345 "
                            "start_port=100 end_port=200")

def test_ap_dscp_remove_policy(dev, apdev):
    """AP DSCP: remove policy request"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=12 request_type=remove")
    send_unsolicited_dscp_req(hapd, sta, 0, [12])

    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY request_start")
    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY remove policy_id=12")
    expect_dscp_event(dev[0], "<3>CTRL-EVENT-DSCP-POLICY request_end")

def test_ap_dscp_add_send_remove_send(dev, apdev):
    """AP DSCP: add policies, send request, remove and send request"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    # Add policies on AP for this STA.
    set_ap_dscp_policy(
        hapd,
        sta,
        "policy_id=1 request_type=Add dscp=46 "
        "classifier_mask=0x55 ip_version=4 "
        "dst_ip=192.168.1.148 dst_port=5002 protocol=17",
    )
    set_ap_dscp_policy(
        hapd,
        sta,
        "policy_id=2 request_type=Add dscp=34 "
        "classifier_mask=0x5F ip_version=4 "
        "src_ip=192.168.1.155 dst_ip=192.168.1.148 "
        "src_port=7003 dst_port=5003 protocol=17",
    )
    set_ap_dscp_policy(
        hapd,
        sta,
        "policy_id=4 request_type=Add dscp=50 "
        "classifier_mask=0x5F ip_version=6 "
        "src_ip=::0 dst_ip=::0 src_port=7001 dst_port=5001 protocol=17",
    )

    # Send unsolicited request for the added policies.
    send_unsolicited_dscp_req(hapd, sta, 0, [1, 2, 4])
    expect_dscp_event_contains(dev[0], "request_start")
    expect_dscp_event_contains(dev[0], "add policy_id=1 dscp=46")
    expect_dscp_event_contains(dev[0], "add policy_id=2 dscp=34")
    expect_dscp_event_contains(dev[0], "add policy_id=4 dscp=50")
    expect_dscp_event_contains(dev[0], "request_end")

    # Update policy 1 as remove and send again.
    set_ap_dscp_policy(hapd, sta, "policy_id=1 request_type=Remove")
    send_unsolicited_dscp_req(hapd, sta, 0, [1, 2, 4])
    expect_dscp_event_contains(dev[0], "request_start")
    expect_dscp_event_contains(dev[0], "remove policy_id=1")
    expect_dscp_event_contains(dev[0], "add policy_id=2 dscp=34")
    expect_dscp_event_contains(dev[0], "add policy_id=4 dscp=50")
    expect_dscp_event_contains(dev[0], "request_end")

def test_ap_dscp_rejected_policy_then_query(dev, apdev):
    """AP DSCP: STA rejects a policy, then sends a wildcard query"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 request_type=Add dscp=46 "
                       "classifier_mask=0x51 ip_version=4 "
                       "dst_port=5002 protocol=17")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=2 request_type=Add dscp=34 "
                       "domain_name=video.wifitest.org")
    send_unsolicited_dscp_req(hapd, sta, 0, [1, 2])
    expect_dscp_event_contains(dev[0], "request_start")
    expect_dscp_event_contains(dev[0], "add policy_id=1")
    expect_dscp_event_contains(dev[0], "add policy_id=2")
    expect_dscp_event_contains(dev[0], "request_end")

    if "OK" not in dev[0].request("DSCP_RESP policy_id=1 status=1 policy_id=2 status=0"):
        raise Exception("DSCP_RESP failed")
    time.sleep(0.1)

    # The rejected policy is gone; the query gets the other one
    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        raise Exception("DSCP_QUERY failed")
    expect_dscp_event_contains(dev[0], "request_start")
    expect_dscp_event_contains(dev[0], "add policy_id=2")
    expect_dscp_event_contains(dev[0], "request_end")
    if "PONG" not in hapd.request("PING"):
        raise Exception("hostapd did not survive the query")

QM_ATTR_PORT_RANGE = 1
QM_ATTR_DSCP_POLICY = 2
QM_ATTR_TCLAS = 3
QM_ATTR_DOMAIN_NAME = 4

def dscp_query_connect(dev, apdev):
    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    # Queries are not allowed while waiting for the initial request
    ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY request_wait end"],
                           timeout=10)
    if ev is None:
        raise Exception("DSCP policy request wait did not end")
    return hapd

def dscp_attr(attr_id, value):
    return struct.pack("BB", attr_id, len(value)) + value

def dscp_tclas(ip_version, src_ip=None, dst_ip=None, src_port=None,
               dst_port=None, protocol=None):
    family = socket.AF_INET if ip_version == 4 else socket.AF_INET6
    any_addr = "0.0.0.0" if ip_version == 4 else "::"
    mask = 0x01
    if src_ip:
        mask |= 0x02
    if dst_ip:
        mask |= 0x04
    if src_port:
        mask |= 0x08
    if dst_port:
        mask |= 0x10
    if protocol:
        mask |= 0x40
    val = struct.pack("BBB", 4, mask, ip_version)
    val += socket.inet_pton(family, src_ip if src_ip else any_addr)
    val += socket.inet_pton(family, dst_ip if dst_ip else any_addr)
    val += struct.pack(">HHBB", src_port if src_port else 0,
                       dst_port if dst_port else 0, 0,
                       protocol if protocol else 0)
    # Reserved (IPv4) or Flow Label (IPv6)
    val += b'\x00' * (1 if ip_version == 4 else 3)
    return dscp_attr(QM_ATTR_TCLAS, val)

def send_dscp_query(dev, hapd, elems, dialog_token=1):
    """Send a DSCP Policy Query with one QoS Management element for each entry
    of elems"""
    payload = struct.pack(">BLBB", 126, 0x506f9a1a, 0, dialog_token)
    for attrs in elems:
        payload += struct.pack(">BBL", 221, 4 + len(attrs), 0x506f9a22) + attrs
    bssid = hapd.own_addr()
    if "OK" not in dev.request("MGMT_TX %s %s freq=2412 action=%s" %
                               (bssid, bssid,
                                binascii.hexlify(payload).decode())):
        raise Exception("Could not send DSCP Policy Query")

def expect_dscp_policies(dev, policy_ids, desc):
    expect_dscp_event_contains(dev, "request_start")
    received = []
    while True:
        ev = dev.wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
        if ev is None:
            raise Exception("DSCP Policy Request not completed (%s)" % desc)
        if "request_end" in ev:
            break
        received.append(int(ev.split("policy_id=")[1].split(' ')[0]))
    if received != policy_ids:
        raise Exception("Unexpected policies in response to a query (%s): %s (expected: %s)" %
                        (desc, str(received), str(policy_ids)))

def test_ap_dscp_query_domain_name(dev, apdev):
    """AP DSCP: STA query for a specific domain name"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta, "policy_id=1 dscp=10 domain_name=example.com")
    set_ap_dscp_policy(hapd, sta, "policy_id=2 dscp=20 domain_name=example.org")
    set_ap_dscp_policy(hapd, sta, "policy_id=3 dscp=30 start_port=1 end_port=2")

    for name, policies in [("example.org", [2]), ("example.net", []),
                           ("example.co", []), ("example.com", [1])]:
        if "OK" not in dev[0].request("DSCP_QUERY domain_name=" + name):
            raise Exception("STA failed to send DSCP Query")
        expect_dscp_policies(dev[0], policies, name)

def test_ap_dscp_query_port_range(dev, apdev):
    """AP DSCP: STA query for a port range"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 dscp=10 start_port=1000 end_port=2000")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=2 dscp=20 start_port=3000 end_port=4000")

    tests = [(1500, 1600, [1]),
             (2000, 2999, [1]),
             (2001, 2999, []),
             (2500, 3000, [2]),
             (1, 65535, [1, 2])]
    for start, end, policies in tests:
        attr = dscp_attr(QM_ATTR_PORT_RANGE, struct.pack(">HH", start, end))
        send_dscp_query(dev[0], hapd, [attr])
        expect_dscp_policies(dev[0], policies, "%d-%d" % (start, end))

    # One query with multiple QoS Management elements
    elems = [dscp_attr(QM_ATTR_PORT_RANGE, struct.pack(">HH", 3500, 3500)),
             dscp_attr(QM_ATTR_PORT_RANGE, struct.pack(">HH", 1000, 1000))]
    send_dscp_query(dev[0], hapd, elems)
    expect_dscp_policies(dev[0], [2, 1], "two elements")

def test_ap_dscp_query_tclas_ipv4(dev, apdev):
    """AP DSCP: STA query with an IPv4 classifier"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 dscp=10 classifier_mask=0x55 ip_version=4 "
                       "dst_ip=192.168.1.1 dst_port=5002 protocol=17")
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=2 dscp=20 classifier_mask=0x5f ip_version=4 "
                       "src_ip=192.168.1.2 dst_ip=192.168.1.1 "
                       "src_port=7003 dst_port=5003 protocol=17")

    tests = [({"dst_ip": "192.168.1.1", "dst_port": 5002, "protocol": 17}, [1]),
             ({"dst_ip": "192.168.1.3", "dst_port": 5002, "protocol": 17}, []),
             ({"dst_ip": "192.168.1.1", "dst_port": 5003, "protocol": 17}, []),
             ({"dst_ip": "192.168.1.1", "dst_port": 5002, "protocol": 6}, []),
             ({"src_ip": "192.168.1.2", "dst_ip": "192.168.1.1",
               "src_port": 7003, "dst_port": 5003, "protocol": 17}, [2]),
             ({"src_ip": "192.168.1.4", "dst_ip": "192.168.1.1",
               "src_port": 7003, "dst_port": 5003, "protocol": 17}, []),
             ({"src_ip": "192.168.1.2", "dst_ip": "192.168.1.1",
               "src_port": 7004, "dst_port": 5003, "protocol": 17}, [])]
    for params, policies in tests:
        send_dscp_query(dev[0], hapd, [dscp_tclas(4, **params)])
        expect_dscp_policies(dev[0], policies, str(params))

def test_ap_dscp_query_tclas_ipv6(dev, apdev):
    """AP DSCP: STA query with an IPv6 classifier"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 dscp=10 classifier_mask=0x5f ip_version=6 "
                       "src_ip=2001:db8::2 dst_ip=2001:db8::1 "
                       "src_port=7001 dst_port=5001 protocol=17")

    match = {"src_ip": "2001:db8::2", "dst_ip": "2001:db8::1",
             "src_port": 7001, "dst_port": 5001, "protocol": 17}
    tests = [({}, [1]),
             ({"src_ip": "2001:db8::3"}, []),
             ({"dst_ip": "2001:db8::3"}, []),
             ({"src_port": 7002}, []),
             ({"dst_port": 5002}, []),
             ({"protocol": 6}, [])]
    for change, policies in tests:
        params = dict(match)
        params.update(change)
        send_dscp_query(dev[0], hapd, [dscp_tclas(6, **params)])
        expect_dscp_policies(dev[0], policies, str(params))

def test_ap_dscp_query_invalid(dev, apdev):
    """AP DSCP: invalid STA queries are ignored"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()
    set_ap_dscp_policy(hapd, sta,
                       "policy_id=1 dscp=10 start_port=1000 end_port=2000")

    ports = dscp_attr(QM_ATTR_PORT_RANGE, struct.pack(">HH", 1000, 2000))
    name = dscp_attr(QM_ATTR_DOMAIN_NAME, b"example.com")
    tclas = dscp_tclas(4, dst_ip="192.168.1.1")
    tests = [("DSCP Policy attribute", dscp_attr(QM_ATTR_DSCP_POLICY,
                                                 b'\x01\x00\x0a')),
             ("short Port Range", dscp_attr(QM_ATTR_PORT_RANGE, b'\x00\x01')),
             ("duplicate Port Range", ports + ports),
             ("empty Domain Name", dscp_attr(QM_ATTR_DOMAIN_NAME, b'')),
             ("duplicate Domain Name", name + name),
             ("empty TCLAS", dscp_attr(QM_ATTR_TCLAS, b'')),
             ("short TCLAS", dscp_attr(QM_ATTR_TCLAS, b'\x04\x01')),
             ("duplicate TCLAS", tclas + tclas),
             ("classifier type", dscp_attr(QM_ATTR_TCLAS, b'\x05\x01\x04')),
             ("no IP version", dscp_attr(QM_ATTR_TCLAS, b'\x04\x00\x04')),
             ("unknown IP version", dscp_attr(QM_ATTR_TCLAS, b'\x04\x01\x05')),
             ("short IPv4", dscp_attr(QM_ATTR_TCLAS, b'\x04\x01\x04')),
             ("short IPv6", dscp_attr(QM_ATTR_TCLAS, b'\x04\x01\x06')),
             ("Domain Name and IPv4 destination", name + tclas),
             ("Domain Name and IPv6 destination",
              name + dscp_tclas(6, dst_ip="2001:db8::1")),
             ("Port Range and IPv4 destination port",
              ports + dscp_tclas(4, dst_port=1000)),
             ("Port Range and IPv6 destination port",
              ports + dscp_tclas(6, dst_port=1000))]
    for desc, attrs in tests:
        logger.info("Invalid query: " + desc)
        send_dscp_query(dev[0], hapd, [attrs])
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=0.1)
        if ev is not None:
            raise Exception("Response to an invalid query (%s): %s" %
                            (desc, ev))
        # The first element is valid; the whole query is still dropped
        send_dscp_query(dev[0], hapd, [ports, attrs])
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=0.1)
        if ev is not None:
            raise Exception("Response to an invalid query (2; %s): %s" %
                            (desc, ev))

    logger.info("Dialog Token 0")
    send_dscp_query(dev[0], hapd, [ports], dialog_token=0)
    ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=0.1)
    if ev is not None:
        raise Exception("Response to a query with Dialog Token 0: " + ev)

    send_dscp_query(dev[0], hapd, [ports])
    expect_dscp_policies(dev[0], [1], "valid query")

def test_ap_dscp_query_multiple_requests(dev, apdev):
    """AP DSCP: policies that do not fit into a single request"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    count = 15
    for i in range(1, count + 1):
        name = "policy-%d." % i + 3 * (60 * "a" + ".") + "example.com"
        set_ap_dscp_policy(hapd, sta,
                           "policy_id=%d dscp=10 domain_name=%s" % (i, name))

    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        raise Exception("STA failed to send DSCP Query")

    received = []
    requests = 0
    more = True
    while more:
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
        if ev is None or "request_start" not in ev:
            raise Exception("DSCP Policy Request not received: " + str(ev))
        requests += 1
        more = " more" in ev
        ids = []
        while True:
            ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
            if ev is None:
                raise Exception("DSCP Policy Request not completed")
            if "request_end" in ev:
                break
            ids.append(int(ev.split("policy_id=")[1].split(' ')[0]))
        received += ids
        resp = "solicited " + " ".join(["policy_id=%d status=0" % i
                                        for i in ids])
        if more:
            resp += " more"
        if "OK" not in dev[0].request("DSCP_RESP " + resp):
            raise Exception("DSCP_RESP failed")
        if requests > count:
            raise Exception("Too many requests")

    if requests < 3:
        raise Exception("Policies were not split into enough requests: %d" %
                        requests)
    if received != list(range(1, count + 1)):
        raise Exception("Unexpected policies received: " + str(received))

    ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=0.5)
    if ev is not None:
        raise Exception("Unexpected DSCP event: " + ev)

def test_ap_dscp_sta_reset(dev, apdev):
    """AP DSCP: unsolicited reset from the STA removes its policies"""
    hapd = dscp_query_connect(dev, apdev)
    sta = dev[0].own_addr()

    set_ap_dscp_policy(hapd, sta, "policy_id=1 dscp=10 domain_name=example.com")
    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        raise Exception("STA failed to send DSCP Query")
    expect_dscp_policies(dev[0], [1], "before reset")

    if "OK" not in dev[0].request("DSCP_RESP reset"):
        raise Exception("DSCP_RESP reset failed")
    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        raise Exception("STA failed to send DSCP Query (2)")
    expect_dscp_policies(dev[0], [], "after reset")

    set_ap_dscp_policy(hapd, sta, "policy_id=2 dscp=20 domain_name=example.org")
    if "OK" not in dev[0].request("DSCP_QUERY wildcard"):
        raise Exception("STA failed to send DSCP Query (3)")
    expect_dscp_policies(dev[0], [2], "new policy after reset")

def test_ap_dscp_rejected_policy_more(dev, apdev):
    """AP DSCP: STA rejects a policy of the first of two requests"""

    hapd = ap_client_connect(dev, apdev, enable_dscp=True)
    sta = dev[0].own_addr()

    # Seven policies with long domain names do not fit in one frame
    ids = list(range(1, 8))
    for i in ids:
        name = "%d." % i + 200 * "a" + ".example.org"
        set_ap_dscp_policy(hapd, sta,
                           "policy_id=%d request_type=Add dscp=%d "
                           "domain_name=%s" % (i, 10 + i, name))
    send_unsolicited_dscp_req(hapd, sta, 0, ids)
    ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY request_start"],
                           timeout=5)
    if ev is None:
        raise Exception("No DSCP Policy Request")
    if "more" not in ev:
        raise Exception("First request did not set More: " + ev)
    first = []
    while True:
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
        if ev is None:
            raise Exception("DSCP Policy Request incomplete")
        if "request_end" in ev:
            break
        first.append(int(ev.split("policy_id=")[1].split()[0]))
    if first != ids[:len(first)] or len(first) < 3 or len(first) == len(ids):
        raise Exception("Unexpected first batch: " + str(first))

    # Reject the second policy and ask for the rest
    statuses = " ".join(["policy_id=%d status=%d" % (i, 1 if i == 2 else 0)
                         for i in first])
    if "OK" not in dev[0].request("DSCP_RESP solicited %s more" % statuses):
        raise Exception("DSCP_RESP failed")
    ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY request_start"],
                           timeout=5)
    if ev is None:
        raise Exception("No second DSCP Policy Request")
    second = []
    while True:
        ev = dev[0].wait_event(["CTRL-EVENT-DSCP-POLICY"], timeout=5)
        if ev is None:
            raise Exception("Second DSCP Policy Request incomplete")
        if "request_end" in ev:
            break
        second.append(int(ev.split("policy_id=")[1].split()[0]))
    if second != ids[len(first):]:
        raise Exception("Second batch %s, expected %s" %
                        (str(second), str(ids[len(first):])))
