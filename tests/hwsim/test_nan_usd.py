# Test cases for Wi-Fi Aware unsynchronized service discovery (NAN USD)
# Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import os
import time

import logging
logger = logging.getLogger()

import hostapd
from utils import *
from p2p_utils import *
from tshark import run_tshark

def check_nan_usd_capab(dev):
    capa = dev.request("GET_CAPABILITY nan")
    if "USD" not in capa:
        raise HwsimSkip("NAN USD not supported")

def test_nan_usd_publish_invalid_param(dev):
    """NAN USD Publish with invalid parameters"""
    check_nan_usd_capab(dev[0])

    # Both solicited and unsolicited disabled is invalid
    cmd = "NAN_PUBLISH service_name=_test solicited=0 unsolicited=0"
    id0 = dev[0].request(cmd)
    if "FAIL" not in id0:
        raise Exception("NAN_PUBLISH accepts both solicited=0 and unsolicited=0")

def test_nan_usd_pairing_setup_info_preserves_parameters(dev):
    """NAN USD pairing setup info preserves following parameters"""
    check_nan_usd_capab(dev[0])

    cmd = "NAN_PUBLISH service_name=_test pairing_setup_info=key=value ttl=1"
    publish_id = dev[0].request(cmd)
    if "FAIL" in publish_id:
        raise Exception("NAN_PUBLISH with pairing setup info failed")

    try:
        ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=4)
        if ev is None:
            raise Exception("Publish did not honor the following ttl parameter")
        if "publish_id=" + publish_id not in ev:
            raise Exception("Unexpected publish_id: " + ev)
    finally:
        dev[0].request("NAN_CANCEL_PUBLISH publish_id=" + publish_id)

def test_nan_usd_publish(dev, apdev):
    """NAN USD Publish"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    cmd = "NAN_UPDATE_PUBLISH publish_id=" + id0 + " ssi=1122334455"
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_UPDATE_PUBLISH failed")

    cmd = "NAN_CANCEL_PUBLISH publish_id=" + id0
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_CANCEL_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=1)
    if ev is None:
        raise Exception("PublishTerminated event not seen")
    if "publish_id=" + id0 not in ev:
        raise Exception("Unexpected publish_id: " + ev)
    if "reason=user-request" not in ev:
        raise Exception("Unexpected reason: " + ev)

    cmd = "NAN_PUBLISH service_name=_test"
    count = 0
    for i in range(256):
        if "FAIL" in dev[0].request(cmd):
            break
        count += 1
    logger.info("Maximum services: %d" % count)
    for i in range(count):
        cmd = "NAN_CANCEL_PUBLISH publish_id=%s" % (i + 1)
        if "FAIL" in dev[0].request(cmd):
            raise Exception("NAN_CANCEL_PUBLISH failed")

        ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=1)
        if ev is None:
            raise Exception("PublishTerminated event not seen")

def test_nan_usd_subscribe(dev, apdev):
    """NAN USD Subscribe"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_SUBSCRIBE service_name=_test active=1 srv_proto_type=2 ssi=1122334455"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    cmd = "NAN_CANCEL_SUBSCRIBE subscribe_id=" + id0
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_CANCEL_SUBSCRIBE failed")

    ev = dev[0].wait_event(["NAN-SUBSCRIBE-TERMINATED"], timeout=1)
    if ev is None:
        raise Exception("SubscribeTerminated event not seen")
    if "subscribe_id=" + id0 not in ev:
        raise Exception("Unexpected subscribe_id: " + ev)
    if "reason=user-request" not in ev:
        raise Exception("Unexpected reason: " + ev)

def test_nan_usd_match(dev, apdev):
    """NAN USD Publish/Subscribe match"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ssi=1122334455"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 ttl=5"
    id1 = dev[1].request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    if "srv_proto_type=2" not in ev.split(' '):
        raise Exception("Unexpected srv_proto_type: " + ev)
    if "ssi=6677" not in ev.split(' '):
        raise Exception("Unexpected ssi: " + ev)

    dev[0].request("NAN_CANCEL_SUBSCRIBE id=" + id0)
    dev[1].request("NAN_CANCEL_PUBLISH id=" + id1)

def test_nan_usd_match2(dev, apdev):
    """NAN USD Publish/Subscribe match (2)"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 ttl=10 fsd=0"
    id0 = dev[1].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    time.sleep(1)

    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ssi=1122334455 active=1"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    if "srv_proto_type=2" not in ev.split(' '):
        raise Exception("Unexpected srv_proto_type: " + ev)
    if "ssi=6677" not in ev.split(' '):
        raise Exception("Unexpected ssi: " + ev)

    # Check for publisher and subscriber functionality to time out
    ev = dev[0].wait_event(["NAN-SUBSCRIBE-TERMINATED"], timeout=2)
    if ev is None:
        raise Exception("Subscribe not terminated")
    ev = dev[1].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=10)
    if ev is None:
        raise Exception("Publish not terminated")

def test_nan_usd_match3(dev, apdev):
    """NAN USD Publish/Subscribe match (3)"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ssi=1122334455 active=1"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    time.sleep(0.05)

    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 ttl=10"
    id1 = dev[1].request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    if "srv_proto_type=2" not in ev.split(' '):
        raise Exception("Unexpected srv_proto_type: " + ev)
    if "ssi=6677" not in ev.split(' '):
        raise Exception("Unexpected ssi: " + ev)

    dev[0].request("NAN_CANCEL_SUBSCRIBE id=" + id0)
    dev[1].request("NAN_CANCEL_PUBLISH id=" + id1)

def test_nan_usd_match_p2p(dev, apdev):
    """NAN USD Publish/Subscribe match with P2P connection"""
    check_nan_usd_capab(dev[0])

    # Use separate P2P group interface for P2P to avoid issues with NAN USD
    dev[0].global_request("SET p2p_no_group_iface 0")
    dev[1].global_request("SET p2p_no_group_iface 0")

    cmd = "NAN_PUBLISH service_name=_test unsolicited=0 srv_proto_type=2 ssi=6677 ttl=10"
    id1 = dev[1].request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    # Set up a P2P GO and connect a P2P client to it. Before doing so, sleep a
    # little to allow the USD logic to start publishing.
    time.sleep(1)
    autogo(dev[1])
    connect_cli(dev[1], dev[0], social=True, freq=2412)
    hwsim_utils.test_connectivity_p2p(dev[0], dev[1])

    cmd = "NAN_SUBSCRIBE service_name=_test active=1 srv_proto_type=2 ssi=1122334455"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    if "srv_proto_type=2" not in ev.split(' '):
        raise Exception("Unexpected srv_proto_type: " + ev)
    if "ssi=6677" not in ev.split(' '):
        raise Exception("Unexpected ssi: " + ev)

    if "OK" not in dev[0].request("NAN_CANCEL_SUBSCRIBE subscribe_id=" + id0):
        raise Exception("NAN_CANCEL_SUBSCRIBE failed")
    if "OK" not in dev[1].request("NAN_CANCEL_PUBLISH publish_id=" + id1):
        raise Exception("NAN_CANCEL_PUBLISH failed")
    time.sleep(1)

    dev[1].remove_group()
    dev[0].wait_go_ending_session()

def split_nan_event(ev):
    vals = dict()
    for p in ev.split(' ')[1:]:
        name, val = p.split('=')
        vals[name] = val
    return vals

def test_nan_usd_followup(dev, apdev):
    """NAN USD Publish/Subscribe match and follow-up"""
    check_nan_usd_capab(dev[0])
    run_nan_usd_followup(dev[0], dev[1])

def test_nan_usd_followup_multi_chan(dev, apdev):
    """NAN USD Publish/Subscribe match and follow-up with multi channels"""
    check_nan_usd_capab(dev[0])
    run_nan_usd_followup(dev[0], dev[1], multi_chan=True)

def test_nan_usd_followup_hostapd(dev, apdev):
    """NAN USD Publish/Subscribe match and follow-up with hostapd"""
    check_nan_usd_capab(dev[0])
    hapd = hostapd.add_ap(apdev[0], {"ssid": "open",
                                     "channel": "6"})
    run_nan_usd_followup(hapd, dev[1])

def run_nan_usd_followup(dev0, dev1, multi_chan=False):
    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=3 ssi=1122334455"
    if multi_chan:
        cmd += " freq=2462"
    id0 = dev0.request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=3 ssi=6677 ttl=10"
    if multi_chan:
        cmd += " freq=2412 freq_list=2437,2462"
    id1 = dev1.request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    ev = dev0.wait_event(["NAN-DISCOVERY-RESULT"], timeout=10)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    vals = split_nan_event(ev)
    if vals['srv_proto_type'] != '3':
        raise Exception("Unexpected srv_proto_type: " + ev)
    if vals['ssi'] != '6677':
        raise Exception("Unexpected ssi: " + ev)
    if vals['subscribe_id'] != id0:
        raise Exception("Unexpected subscribe_id: " + ev)
    if vals['publish_id'] != id1:
        raise Exception("Unexpected publish_id: " + ev)
    addr1 = vals['address']

    # Automatically sent Follow-up message without ssi
    ev = dev1.wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals2 = split_nan_event(ev)
    if vals2['ssi'] != '':
        raise Exception("Unexpected ssi in Follow-up: " + ev)

    # Follow-up from subscriber to publisher
    time.sleep(0.2)
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=8899".format(vals['subscribe_id'], vals['publish_id'], addr1)
    if "FAIL" in dev0.request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev1.wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != '8899':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id1:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id0:
        raise Exception("Unexpected peer_instance_id: " + ev)
    addr0 = vals['address']

    # Follow-up from publisher to subscriber
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=aabbccdd".format(id1, vals['peer_instance_id'], addr0)
    if "FAIL" in dev1.request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev0.wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != 'aabbccdd':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id0:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id1:
        raise Exception("Unexpected peer_instance_id: " + ev)

    # Another Follow-up message from publisher to subscriber
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=eeff".format(id1, vals['peer_instance_id'], addr0)
    if "FAIL" in dev1.request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev0.wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != 'eeff':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id0:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id1:
        raise Exception("Unexpected peer_instance_id: " + ev)

    # And one more Follow-up message from publisher to subscriber after some
    # delay.
    time.sleep(0.5)
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=22334455".format(id1, vals['peer_instance_id'], addr0)
    if "FAIL" in dev1.request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev0.wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != '22334455':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id0:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id1:
        raise Exception("Unexpected peer_instance_id: " + ev)

    dev0.request("NAN_CANCEL_SUBSCRIBE id=" + id0)
    dev1.request("NAN_CANCEL_PUBLISH id=" + id1)

def test_nan_usd_solicited_publisher(dev, apdev):
    """NAN USD Publish/Subscribe match with solicited-only Publisher"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test unsolicited=0 srv_proto_type=2 ssi=6677"
    id1 = dev[1].request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    cmd = "NAN_SUBSCRIBE service_name=_test active=1 srv_proto_type=2 ssi=1122334455"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    vals = split_nan_event(ev)
    if vals['srv_proto_type'] != "2":
        raise Exception("Unexpected ssi: " + ev)
    if vals['ssi'] != "6677":
        raise Exception("Unexpected ssi: " + ev)

    ev = dev[1].wait_event(["NAN-REPLIED"], timeout=5)
    if ev is None:
        raise Exception("Replied event not seen")
    vals = split_nan_event(ev)
    if vals['publish_id'] != id1:
        raise Exception("Unexpected publish_id: " + ev)
    if vals['subscribe_id'] != id0:
        raise Exception("Unexpected subscribe_id: " + ev)
    if vals['address'] != dev[0].own_addr():
        raise Exception("Unexpected address: " + ev)
    if vals['srv_proto_type'] != "2":
        raise Exception("Unexpected ssi: " + ev)
    if vals['ssi'] != "1122334455":
        raise Exception("Unexpected ssi: " + ev)

def test_nan_usd_solicited_publisher_timeout(dev, apdev):
    """NAN USD solicited Publisher timeout"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test unsolicited=0 ttl=10 srv_proto_type=2 ssi=6677"
    id = dev[0].request(cmd)
    if "FAIL" in id:
        raise Exception("NAN_PUBLISH failed")
    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=2)
    if ev is not None:
        raise Exception("Too quick Publish termination")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=10)
    if ev is None:
        raise Exception("Publish not terminated")
    if "reason=timeout" not in ev:
        raise Exception("Unexpected reason: " + ev)

def test_nan_usd_unsolicited_publisher_timeout(dev, apdev):
    """NAN USD unsolicited Publisher timeout"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test solicited=0 ttl=10 srv_proto_type=2 ssi=6677"
    id = dev[0].request(cmd)
    if "FAIL" in id:
        raise Exception("NAN_PUBLISH failed")
    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=2)
    if ev is not None:
        raise Exception("Too quick Publish termination")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=10)
    if ev is None:
        raise Exception("Publish not terminated")
    if "reason=timeout" not in ev:
        raise Exception("Unexpected reason: " + ev)

def test_nan_usd_publish_all_chans(dev, apdev):
    """NAN USD Publish - all channels"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 freq_list=all ttl=10"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=15)
    if ev is None:
        raise Exception("PublishTerminated event not seen")

def test_nan_usd_publish_multi_chan(dev, apdev):
    """NAN USD Publish - multi channel"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 freq_list=2412,2462 ttl=10"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=15)
    if ev is None:
        raise Exception("PublishTerminated event not seen")

def test_nan_usd_publish_multi_chan_solicited(dev, apdev):
    """NAN USD Publish - multi channel - solicited"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test unsolicited=0 srv_proto_type=2 ssi=6677 freq_list=2412,2462 ttl=10"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=15)
    if ev is None:
        raise Exception("PublishTerminated event not seen")

def nan_transmit_until_received(sender, receiver, cmd):
    # A multi-channel publisher might not be on the channel on which it was
    # discovered when the Follow-up message is sent, so retry if needed.
    for i in range(10):
        if "FAIL" in sender.request(cmd):
            raise Exception("NAN_TRANSMIT failed")
        ev = receiver.wait_event(["NAN-RECEIVE"], timeout=0.5)
        if ev:
            return ev
    return None

def test_nan_usd_publish_multi_chan_pause(dev, apdev):
    """NAN USD Publish - multi channel"""
    check_nan_usd_capab(dev[0])
    cmd = "NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 freq_list=2412,2462 ttl=10"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    time.sleep(1)

    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ssi=1122334455"
    id1 = dev[1].request(cmd)
    if "FAIL" in id1:
        raise Exception("NAN_SUBSCRIBE failed")

    cmd = "NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ssi=8899 active=1"
    id2 = dev[2].request(cmd)
    if "FAIL" in id2:
        raise Exception("NAN_SUBSCRIBE failed")

    ev = dev[0].wait_event(["NAN-RECEIVE", "NAN-REPLIED"], timeout=10)
    if ev is None:
        raise Exception("No receive or replied event not seen")
    if "address=" + dev[1].own_addr() in ev.split():
        dev1 = dev[1]
        dev2 = dev[2]
    elif "address=" + dev[2].own_addr() in ev.split():
        dev1 = dev[2]
        dev2 = dev[1]
    else:
        raise Exception("Unexpected address in NAN-RECEIVE/NAN-REPLIED: " + ev)

    ev = dev1.wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen (1)")
    vals = split_nan_event(ev)

    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=8899".format(vals['subscribe_id'], vals['publish_id'], dev[0].own_addr())
    ev = nan_transmit_until_received(dev1, dev[0], cmd)
    if ev is None:
        raise Exception("Receive event not seen for follow-up (1)")

    # Stop the subscriber that completed service discovery so that it does not
    # get selected again and wait for the publisher to be discovered by the
    # other subscriber after having been unpaused.
    if "OK" not in dev1.request("NAN_CANCEL_SUBSCRIBE subscribe_id=" + vals['subscribe_id']):
        raise Exception("NAN_CANCEL_SUBSCRIBE failed")
    dev2.dump_monitor()

    vals = split_nan_event(ev)
    cmd = "NAN_UNPAUSE_PUBLISH publish_id={} peer_instance_id={} peer={}".format(vals['id'], vals['peer_instance_id'], vals['address'])
    if "OK" not in dev[0].request(cmd):
        raise Exception("NAN_UNPAUSE_PUBLISH failed")

    ev = dev2.wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen (2)")
    vals = split_nan_event(ev)
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=8899".format(vals['subscribe_id'], vals['publish_id'], dev[0].own_addr())
    ev = nan_transmit_until_received(dev2, dev[0], cmd)
    if ev is None:
        raise Exception("Receive event not seen for follow-up (2)")

    ev = dev[0].wait_event(["NAN-PUBLISH-TERMINATED"], timeout=15)
    if ev is None:
        raise Exception("PublishTerminated event not seen")

def test_nan_usd_provisioning(dev, apdev):
    """NAN USD for provisioning protocols"""
    check_nan_usd_capab(dev[0])
    check_nan_usd_capab(dev[1])

    hostapd.add_ap(apdev[0], {"ssid": "ap",
                              "channel": "11"})

    cmd = "NAN_PUBLISH service_name=_test_provisioning srv_proto_type=3 ssi=6677 ttl=10"
    id0 = dev[0].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")

    cmd = "NAN_SUBSCRIBE service_name=_test_provisioning srv_proto_type=3 ssi=1122334455"
    id1 = dev[1].request(cmd)
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")

    ev = dev[1].wait_event(["NAN-DISCOVERY-RESULT"], timeout=10)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    vals = split_nan_event(ev)
    if vals['srv_proto_type'] != '3':
        raise Exception("Unexpected srv_proto_type: " + ev)
    if vals['ssi'] != '6677':
        raise Exception("Unexpected ssi: " + ev)
    if vals['subscribe_id'] != id1:
        raise Exception("Unexpected subscribe_id: " + ev)
    if vals['publish_id'] != id0:
        raise Exception("Unexpected publish_id: " + ev)
    addr0 = vals['address']

    # Automatically sent Follow-up message without ssi
    ev = dev[0].wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals2 = split_nan_event(ev)
    if vals2['ssi'] != '':
        raise Exception("Unexpected ssi in Follow-up: " + ev)

    # Follow-up from subscriber to publisher
    time.sleep(0.2)
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=8899".format(vals['subscribe_id'], vals['publish_id'], addr0)
    if "FAIL" in dev[1].request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev[0].wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != '8899':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id0:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id1:
        raise Exception("Unexpected peer_instance_id: " + ev)
    addr1 = vals['address']

    # Follow-up from publisher to subscriber
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=aabbccdd".format(id0, vals['peer_instance_id'], addr1)
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev[1].wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals1 = split_nan_event(ev)
    if vals1['ssi'] != 'aabbccdd':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals1['id'] != id1:
        raise Exception("Unexpected id: " + ev)
    if vals1['peer_instance_id'] != id0:
        raise Exception("Unexpected peer_instance_id: " + ev)

    # Simulate provisioning of a network profile and connection using it.
    # Stop NAN USD listen operation first to avoid parallel radio operations
    # while trying to connect.
    cmd = "NAN_PUBLISH_STOP_LISTEN id=" + id0;
    if "OK" not in dev[0].request(cmd):
        raise Exception("Failed to stop publisher listen operation")
    # Add the provisioned network profile and connect.
    id = dev[0].add_network()
    dev[0].set_network_quoted(id, "ssid", "ap")
    dev[0].set_network(id, "key_mgmt", "NONE")
    dev[0].set_network(id, "scan_freq", "2462")
    dev[0].select_network(id)
    dev[0].wait_connected()

    # Another Follow-up message from publisher to subscriber to simulate
    # connection result reporting
    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=eeff".format(id0, vals['peer_instance_id'], addr1)
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_TRANSMIT failed")

    ev = dev[1].wait_event(["NAN-RECEIVE"], timeout=5)
    if ev is None:
        raise Exception("Receive event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != 'eeff':
        raise Exception("Unexpected ssi in Follow-up: " + ev)
    if vals['id'] != id1:
        raise Exception("Unexpected id: " + ev)
    if vals['peer_instance_id'] != id0:
        raise Exception("Unexpected peer_instance_id: " + ev)

    dev[0].request("NAN_CANCEL_PUBLISH id=" + id0)
    dev[1].request("NAN_CANCEL_SUBSCRIBE id=" + id1)

def test_nan_usd_followup_a3(dev, apdev, params):
    """NAN USD Follow-up from a passive subscriber uses its NAN Cluster ID"""
    check_nan_usd_capab(dev[0])
    check_nan_usd_capab(dev[1])
    addr0 = dev[0].own_addr()

    id0 = dev[0].request("NAN_SUBSCRIBE service_name=_test srv_proto_type=3 ssi=1122334455")
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")
    id1 = dev[1].request("NAN_PUBLISH service_name=_test srv_proto_type=3 ssi=6677 ttl=10")
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")

    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=10)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    vals = split_nan_event(ev)
    addr1 = vals['address']

    cmd = "NAN_TRANSMIT handle={} req_instance_id={} address={} ssi=8899".format(id0, vals['publish_id'], addr1)
    if "FAIL" in dev[0].request(cmd):
        raise Exception("NAN_TRANSMIT failed")
    for i in range(3):
        ev = dev[1].wait_event(["NAN-RECEIVE"], timeout=5)
        if ev is None:
            raise Exception("Receive event not seen")
        if split_nan_event(ev)['ssi'] == '8899':
            break
    else:
        raise Exception("Follow-up with SSI not received")

    # The subscriber has not sent a Subscribe, but its Follow-ups still carry
    # a NAN Cluster ID in A3
    time.sleep(0.2)
    out = run_tshark(os.path.join(params['logdir'], "hwsim0.pcapng"),
                     "wlan.fc.type_subtype == 0x000d && wlan.sa == %s && wlan.da == %s" % (addr0, addr1),
                     ["wlan.bssid"])
    a3s = out.splitlines() if out else []
    if not a3s:
        raise Exception("No Follow-up from the subscriber captured")
    for a3 in a3s:
        if not a3.startswith("50:6f:9a:01:"):
            raise Exception("Unexpected A3 in a Follow-up of the subscriber: " +
                            a3)

def test_nan_usd_publish_hostapd(dev, apdev):
    """NAN USD Publish commands in hostapd"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "open", "channel": "6"})

    for cmd in ["NAN_PUBLISH service_name=_test foo=bar",
                "NAN_PUBLISH service_name=_test ssi=q",
                "NAN_PUBLISH service_name=_test ssi=11 ssi=22",
                "NAN_PUBLISH service_name=_test solicited=0 unsolicited=0",
                "NAN_PUBLISH ttl=10",
                "NAN_UPDATE_PUBLISH ssi=1122",
                "NAN_UPDATE_PUBLISH publish_id=1 ssi=q",
                "NAN_UPDATE_PUBLISH publish_id=1 foo=bar",
                "NAN_UPDATE_PUBLISH publish_id=1 ssi=1122",
                "NAN_CANCEL_PUBLISH foo=bar",
                "NAN_CANCEL_PUBLISH publish_id=0"]:
        if "FAIL" not in hapd.request(cmd):
            raise Exception("Invalid command accepted: " + cmd)

    id0 = hapd.request("NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677")
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed")
    if "OK" not in hapd.request("NAN_UPDATE_PUBLISH publish_id=" + id0 +
                                " ssi=1122334455"):
        raise Exception("NAN_UPDATE_PUBLISH failed")
    if "OK" not in hapd.request("NAN_CANCEL_PUBLISH publish_id=" + id0):
        raise Exception("NAN_CANCEL_PUBLISH failed")
    ev = hapd.wait_event(["NAN-PUBLISH-TERMINATED"], timeout=1)
    if ev is None:
        raise Exception("PublishTerminated event not seen")
    vals = split_nan_event(ev)
    if vals['publish_id'] != id0 or vals['reason'] != "user-request":
        raise Exception("Unexpected PublishTerminated event: " + ev)

    id0 = hapd.request("NAN_PUBLISH service_name=_test ttl=2")
    if "FAIL" in id0:
        raise Exception("NAN_PUBLISH failed (2)")
    ev = hapd.wait_event(["NAN-PUBLISH-TERMINATED"], timeout=5)
    if ev is None:
        raise Exception("PublishTerminated event not seen (2)")
    vals = split_nan_event(ev)
    if vals['publish_id'] != id0 or vals['reason'] != "timeout":
        raise Exception("Unexpected PublishTerminated event (2): " + ev)

def test_nan_usd_followup_hostapd_publisher(dev, apdev):
    """NAN USD Publish/Subscribe match and follow-up with hostapd as Publisher"""
    check_nan_usd_capab(dev[1])
    hapd = hostapd.add_ap(apdev[0], {"ssid": "open",
                                     "channel": "6"})
    run_nan_usd_followup(dev[1], hapd)

def test_nan_usd_solicited_publisher_hostapd(dev, apdev):
    """NAN USD solicited-only Publisher in hostapd and SSI update"""
    check_nan_usd_capab(dev[0])
    hapd = hostapd.add_ap(apdev[0], {"ssid": "open", "channel": "6"})

    id1 = hapd.request("NAN_PUBLISH service_name=_test unsolicited=0 srv_proto_type=2 ssi=6677")
    if "FAIL" in id1:
        raise Exception("NAN_PUBLISH failed")
    if "OK" not in hapd.request("NAN_UPDATE_PUBLISH publish_id=" + id1 +
                                " ssi=8899"):
        raise Exception("NAN_UPDATE_PUBLISH failed")

    # A passive subscriber does not trigger a solicited Publish message
    id0 = dev[0].request("NAN_SUBSCRIBE service_name=_test srv_proto_type=2 ttl=3")
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed")
    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT",
                            "NAN-SUBSCRIBE-TERMINATED"], timeout=10)
    if ev is None or "NAN-SUBSCRIBE-TERMINATED" not in ev:
        raise Exception("Passive subscriber did not time out: " + str(ev))

    id0 = dev[0].request("NAN_SUBSCRIBE service_name=_test active=1 srv_proto_type=2 ssi=1122334455")
    if "FAIL" in id0:
        raise Exception("NAN_SUBSCRIBE failed (2)")
    ev = dev[0].wait_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    vals = split_nan_event(ev)
    if vals['ssi'] != "8899":
        raise Exception("Updated ssi not used: " + ev)
    if vals['publish_id'] != id1 or vals['address'] != hapd.own_addr():
        raise Exception("Unexpected publisher: " + ev)

    ev = hapd.wait_event(["NAN-REPLIED"], timeout=5)
    if ev is None:
        raise Exception("Replied event not seen")
    vals = split_nan_event(ev)
    if vals['publish_id'] != id1 or vals['subscribe_id'] != id0 or \
       vals['address'] != dev[0].own_addr() or vals['ssi'] != "1122334455":
        raise Exception("Unexpected Replied event: " + ev)

    if "OK" not in dev[0].request("NAN_CANCEL_SUBSCRIBE subscribe_id=" + id0):
        raise Exception("NAN_CANCEL_SUBSCRIBE failed")
    if "OK" not in hapd.request("NAN_CANCEL_PUBLISH publish_id=" + id1):
        raise Exception("NAN_CANCEL_PUBLISH failed")

def test_nan_usd_randomized_service_id(dev):
    """NAN USD and request for Service ID randomization"""
    check_nan_usd_capab(dev[0])
    # This is rejected in builds that do not support randomization
    for cmd in ("NAN_PUBLISH service_name=_test ttl=2 randomized_service_id=1",
                "NAN_SUBSCRIBE service_name=_test ttl=2 active=1 randomized_service_id=1"):
        dev[0].request(cmd)
        time.sleep(0.5)
        if "PONG" not in dev[0].request("PING"):
            raise Exception("PING failed")
