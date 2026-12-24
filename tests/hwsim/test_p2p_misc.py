# P2P/P2PS/P2P2 protocol tests for unexpected frames and state handling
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
from utils import *
from wpasupplicant import WpaSupplicant
from p2p_utils import *
from test_gas import anqp_adv_proto
from test_p2p_messages import (
    ie_ssid, ie_supp_rates, ie_p2p, ie_wsc, wsc_attr_config_methods,
    p2p_attr_status, p2p_attr_capability, p2p_attr_config_timeout,
    p2p_attr_listen_channel, p2p_attr_group_bssid,
    p2p_attr_intended_interface_addr, p2p_attr_channel_list,
    p2p_attr_device_info, p2p_attr_group_id, p2p_attr_operating_channel,
    p2p_attr_invitation_flags, p2p_hdr, parse_p2p_public_action, mgmt_tx,
    rx_go_neg_req, check_p2p_go_neg_fail_event, ACTION_CATEG_PUBLIC,
    MGMT_SUBTYPE_ACTION, GAS_INITIAL_REQUEST, GAS_INITIAL_RESPONSE,
    GAS_COMEBACK_REQUEST, GAS_COMEBACK_RESPONSE)
from test_p2p2 import check_p2p2_capab, set_p2p2_configs
from test_p2p2 import test_p2p_bootstrapping_comeback_pairing as comeback_pairing
from test_p2ps import p2ps_advertise, p2ps_exact_seek

P2P_SC_SUCCESS_DEFERRED = 12
P2P_ATTR_DEVICE_IDENTITY_RESOLUTION = 32
P2P_ATTR_ACTION_FRAME_WRAPPER = 35

WPS_CONFIG_P2PS = 0x1000

SVC_NAME = 'org.wi-fi.wfds.send.rx'
SVC_INFO = 'I can receive files upto size 2 GB'

def mac(addr):
    return binascii.unhexlify(addr.replace(':', ''))

def p2p_attr(attr_id, val):
    return struct.pack('<BH', attr_id, len(val)) + val

def p2p_ies(attrs):
    # Split the attributes to as many P2P IEs as needed
    ies = b''
    while attrs:
        ies += ie_p2p(attrs[0:251])
        attrs = attrs[251:]
    return ies

def start_hapd(ap, freq):
    params = {'ssid': "test", 'beacon_int': "2000",
              'channel': str((int(freq) - 2407) // 5)}
    hapd = hostapd.add_ap(ap, params)
    hapd.set("ext_mgmt_frame_handling", "1")
    return hapd

def rx_p2p(hapd, subtype, timeout=5):
    # Wait for a P2P Public Action frame of the specified type
    end = time.time() + timeout
    while time.time() < end:
        msg = hapd.mgmt_rx(timeout=1)
        if not msg:
            continue
        if msg['subtype'] != MGMT_SUBTYPE_ACTION:
            continue
        p2p = parse_p2p_public_action(msg['payload'])
        if p2p and p2p['subtype'] == subtype:
            return p2p
    raise Exception("P2P Public Action frame (subtype %d) not received" % subtype)

def pd_exchange(hapd, dev, req):
    # The device might not yet be on its Listen channel, so try multiple times
    for i in range(5):
        dev.p2p_stop_find()
        dev.p2p_listen()
        time.sleep(0.1)
        hapd.dump_monitor()
        hapd.mgmt_tx(req)
        try:
            return rx_p2p(hapd, P2P_PROV_DISC_RESP, timeout=1)
        except Exception as e:
            logger.info("No PD Response yet: " + str(e))
    raise Exception("No Provision Discovery Response received")

def action_tx(dev, dst, freq, payload):
    mgmt_tx(dev, "MGMT_TX {} {} freq={} wait_time=200 no_cck=1 action={}".format(
        dst, dst, freq, binascii.hexlify(payload).decode()))

def inject(sock, fc, da, sa, payload, count=1):
    frame = struct.pack('<HH', fc, 0) + mac(da) + mac(sa) + mac(da)
    frame += struct.pack('<H', 0) + payload
    for i in range(count):
        sock.send(radiotap_build() + frame)

def inject_probe_req(sock, sa, freq, extra=b''):
    attrs = p2p_attr_capability()
    attrs += p2p_attr_listen_channel(chan=(int(freq) - 2407) // 5)
    inject(sock, MGMT_SUBTYPE_PROBE_REQ << 4, "ff:ff:ff:ff:ff:ff", sa,
           ie_ssid("DIRECT-") + ie_supp_rates() + ie_p2p(attrs) + extra)

def add_peer(dev, sock, sa, freq, extra=b''):
    # Make sure the device is on its Listen channel
    for i in range(50):
        inject_probe_req(sock, sa, freq, extra=extra)
        time.sleep(0.05)
        if dev.peer_known(sa, False):
            return
    raise Exception("Probe Request frame did not add a peer")

def p2ps_pd_attrs(sa, adv_id, adv_mac, session_id, session_mac, status=None,
                  conncap=1):
    attrs = b''
    if status is not None:
        attrs += p2p_attr_status(status=status)
    attrs += p2p_attr_capability()
    attrs += p2p_attr_device_info(sa, config_methods=WPS_CONFIG_P2PS)
    # Connection Capability: 1 = New, 2 = Client, 4 = GO
    attrs += p2p_attr(P2P_ATTR_CONNECTION_CAPABILITY,
                      struct.pack('B', conncap))
    attrs += p2p_attr(P2P_ATTR_ADVERTISEMENT_ID,
                      struct.pack('<L', adv_id) + mac(adv_mac))
    attrs += p2p_attr_config_timeout()
    attrs += p2p_attr_listen_channel()
    attrs += p2p_attr_channel_list()
    attrs += p2p_attr(P2P_ATTR_SESSION_ID,
                      struct.pack('<L', session_id) + mac(session_mac))
    attrs += p2p_attr(P2P_ATTR_FEATURE_CAPABILITY, struct.pack('BB', 1, 0))
    if conncap in [1, 4]:
        attrs += p2p_attr_group_id(sa, "DIRECT-xx")
        attrs += p2p_attr_intended_interface_addr(sa)
        attrs += p2p_attr_operating_channel()
    return attrs

def p2ps_pd_req(dst, src, *args, dialog_token=1, **kwargs):
    msg = p2p_hdr(dst, src, type=P2P_PROV_DISC_REQ, dialog_token=dialog_token)
    msg['payload'] += p2p_ies(p2ps_pd_attrs(src, *args, **kwargs))
    msg['payload'] += ie_wsc(wsc_attr_config_methods(WPS_CONFIG_P2PS))
    return msg

def p2ps_deferred_start(dev):
    """Start P2PS provisioning that needs to be deferred (dev[1] -> dev[0])"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    p2ps_advertise(r_dev=dev[0], r_role='0', svc_name=SVC_NAME,
                   srv_info=SVC_INFO)
    [adv_id, name] = p2ps_exact_seek(i_dev=dev[1], r_dev=dev[0],
                                     svc_name=SVC_NAME, srv_info='2 GB')
    dev[1].asp_provision(addr0, adv_id=str(adv_id), adv_mac=addr0,
                         session_id=1, session_mac=addr1)
    ev = dev[0].wait_global_event(["P2PS-PROV-START"], timeout=10)
    if ev is None:
        raise Exception("P2PS-PROV-START timeout on Advertiser side")
    ev = dev[1].wait_global_event(["P2P-PROV-DISC-FAILURE"], timeout=10)
    if ev is None:
        raise Exception("P2P-PROV-DISC-FAILURE timeout on seeker side")
    return adv_id

def p2ps_deferred_complete(dev, adv_id):
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    dev[1].p2p_ext_listen(500, 500)
    dev[0].p2p_stop_find()
    dev[0].asp_provision(addr1, adv_id=str(adv_id), adv_mac=addr0,
                         session_id=1, session_mac=addr1, status=12)
    for d in [dev[1], dev[0]]:
        ev = d.wait_global_event(["P2PS-PROV-DONE"], timeout=10)
        if ev is None:
            raise Exception("P2PS-PROV-DONE timeout")
        if "status=0" not in ev and "status=12" not in ev:
            raise Exception("Unexpected P2PS-PROV-DONE status: " + ev)
        if adv_id not in ev:
            raise Exception("Unexpected P2PS-PROV-DONE adv_id: " + ev)

def test_p2ps_follow_on_pd_mismatch(dev, apdev):
    """P2PS Follow-on PD Request that does not match the pending session"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    adv_id = p2ps_deferred_start(dev)

    hapd = start_hapd(apdev[0], dev[0].get_peer(addr1)['listen_freq'])
    bssid = hapd.own_addr()

    tests = [("Session ID mismatch", int(adv_id, 16), addr0, 2, addr1),
             ("Session MAC mismatch", int(adv_id, 16), addr0, 1, bssid),
             ("Advertisement ID mismatch", int(adv_id, 16) ^ 1, addr0, 1,
              addr1),
             ("Advertisement MAC mismatch", int(adv_id, 16), bssid, 1, addr1),
             ("Transmitter mismatch", int(adv_id, 16), addr0, 1, addr1)]
    token = 1
    for title, a_id, a_mac, s_id, s_mac in tests:
        logger.info(title)
        req = p2ps_pd_req(addr1, bssid, a_id, a_mac, s_id, s_mac,
                          status=P2P_SC_SUCCESS_DEFERRED, conncap=4,
                          dialog_token=token)
        resp = pd_exchange(hapd, dev[1], req)
        if resp['dialog_token'] != token:
            raise Exception("Unexpected dialog token")
        if resp['p2p_status'] == P2P_SC_SUCCESS:
            raise Exception("Request accepted: " + title)
        token += 1

        hapd.mgmt_tx(p2ps_pd_req(addr1, bssid, a_id, a_mac, s_id, s_mac,
                                 status=P2P_SC_FAIL_REJECTED_BY_USER,
                                 dialog_token=token))
        token += 1

    ev = dev[1].wait_global_event(["P2PS-PROV-DONE"], timeout=0.5)
    if ev is not None:
        raise Exception("Unexpected provisioning result: " + ev)
    hapd.disable()

    p2ps_deferred_complete(dev, adv_id)

def test_p2ps_repeated_pd_req(dev, apdev):
    """P2PS repeated PD Request for a service without auto accept"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    adv_id = p2ps_advertise(r_dev=dev[0], r_role='0', svc_name=SVC_NAME,
                            srv_info=SVC_INFO)
    if not dev[1].discover_peer(addr0):
        raise Exception("Peer not found")
    dev[1].p2p_stop_find()
    hapd = start_hapd(apdev[0], dev[1].get_peer(addr0)['listen_freq'])
    bssid = hapd.own_addr()

    for token in range(1, 5):
        req = p2ps_pd_req(addr0, bssid, int(adv_id, 16), addr0, token,
                          bssid, dialog_token=token)
        resp = pd_exchange(hapd, dev[0], req)
        if resp['dialog_token'] != token:
            raise Exception("Unexpected dialog token")
        if resp['p2p_status'] != P2P_SC_FAIL_INFO_CURRENTLY_UNAVAILABLE:
            raise Exception("Unexpected status %d for request %d" % (resp['p2p_status'], token))
        session = resp['p2p_attrs'][P2P_ATTR_SESSION_ID]
        if struct.unpack('<L', session[0:4])[0] != token:
            raise Exception("Unexpected Session ID for request %d" % token)
        ev = dev[0].wait_global_event(["P2PS-PROV-START"], timeout=1)
        if ev is None:
            raise Exception("P2PS-PROV-START not reported for request %d" % token)
        if " session=%x " % token not in ev:
            raise Exception("Unexpected session reported: " + ev)
        dev[0].dump_monitor()

def test_p2ps_long_session_info(dev):
    """P2PS provisioning with long session information"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    p2ps_advertise(r_dev=dev[0], r_role='0', svc_name=SVC_NAME,
                   srv_info=SVC_INFO)
    [adv_id, name] = p2ps_exact_seek(i_dev=dev[1], r_dev=dev[0],
                                     svc_name=SVC_NAME, srv_info='2 GB')
    info = 140 * 'a'
    dev[1].asp_provision(addr0, adv_id=str(adv_id), adv_mac=addr0,
                         session_id=1, session_mac=addr1, info=info)
    ev = dev[0].wait_global_event(["P2PS-PROV-START"], timeout=10)
    if ev is None:
        raise Exception("P2PS-PROV-START timeout on Advertiser side")
    if "info='" + info + "'" not in ev:
        raise Exception("Incorrect session information: " + ev)

def test_p2ps_stale_group_client_removal(dev):
    """P2PS and removal of one client from a stale persistent group"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    go_neg_pin_authorized_persistent(i_dev=dev[0], i_intent=15,
                                     r_dev=dev[1], r_intent=0)
    dev[0].remove_group()
    dev[1].wait_go_ending_session()
    dev[1].p2pdev_request("FLUSH")

    other1 = "02:11:22:33:44:55"
    other2 = "02:11:22:33:44:66"
    clients = " ".join([other1, addr1, other2])
    id = dev[0].list_networks(p2p=True)[0]['id']
    if "OK" not in dev[0].p2pdev_request("SET_NETWORK " + id + " p2p_client_list " + clients):
        raise Exception("Could not set p2p_client_list")

    p2ps_advertise(r_dev=dev[1], r_role='1', svc_name=SVC_NAME,
                   srv_info=SVC_INFO)
    [adv_id, name] = p2ps_exact_seek(i_dev=dev[0], r_dev=dev[1],
                                     svc_name=SVC_NAME, srv_info='2 GB')
    dev[0].asp_provision(addr1, adv_id=str(adv_id), adv_mac=addr1,
                         session_id=1, session_mac=addr0)
    ev = dev[0].wait_global_event(["P2PS-PROV-DONE"], timeout=10)
    if ev is None:
        raise Exception("P2PS-PROV-DONE timeout")
    res = dev[0].global_request("GET_NETWORK " + id + " p2p_client_list")
    logger.info("p2p_client_list: " + res)
    if sorted(res.split()) != sorted([other1, other2]):
        raise Exception("Unexpected client list: " + res)

def sd_start(dev):
    """Start service discovery with raw frame processing on dev[0]"""
    addr0 = dev[0].p2p_dev_addr()
    dev[1].global_request("P2P_SERV_DISC_REQ " + addr0 + " 02000001")
    dev[0].request("SET ext_mgmt_frame_handling 1")

def sd_rx_req(dev, action, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        msg = dev.mgmt_rx(timeout=1)
        if msg and msg['subtype'] == MGMT_SUBTYPE_ACTION and \
           msg['payload'][0] == ACTION_CATEG_PUBLIC and \
           msg['payload'][1] == action:
            return msg
    raise Exception("GAS request (action %d) not received" % action)

def sd_discover(dev):
    addr0 = dev[0].p2p_dev_addr()
    dev[0].p2p_listen()
    if not dev[1].discover_peer(addr0):
        raise Exception("Peer not found")
    dev[1].p2p_stop_find()
    dev[1].dump_monitor()

def sd_check_find_continues(dev, dev_new, peer_dev):
    dev_new.p2p_listen()
    ev = dev.wait_global_event(["P2P-DEVICE-FOUND " + peer_dev], timeout=10)
    if ev is None:
        raise Exception("P2P_FIND did not continue after failed SD")

def sd_comeback_start(dev):
    addr1 = dev[1].p2p_dev_addr()
    req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
    payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC, GAS_INITIAL_RESPONSE,
                          req['payload'][2], 0, 1)
    payload += anqp_adv_proto() + struct.pack('<H', 0)
    action_tx(dev[0], addr1, req['freq'], payload)
    return sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)

def test_p2p_sd_no_comeback_response(dev):
    """P2P find continues after a missing GAS Comeback Response"""
    addr2 = dev[2].p2p_dev_addr()
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        sd_comeback_start(dev)
        dev[0].p2p_stop_find()
        dev[0].request("SET ext_mgmt_frame_handling 0")
        sd_check_find_continues(dev[1], dev[2], addr2)
    finally:
        dev[0].request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_unicast_after_broadcast(dev):
    """P2P service discovery with peer specific and broadcast queries"""
    addr0 = dev[0].p2p_dev_addr()
    sd_discover(dev)

    # The later added query is processed first
    dev[1].global_request("P2P_SERV_DISC_REQ " + addr0 + " 02000001")
    dev[1].global_request("P2P_SERV_DISC_REQ 00:00:00:00:00:00 02000002")
    dev[1].p2p_find(social=True)
    ids = []
    for i in range(2):
        ev = dev[1].wait_global_event(["P2P-SERV-DISC-RESP"], timeout=10)
        if ev is None:
            raise Exception("SD response %d not received" % (i + 1))
        # <len(2)><protocol><transaction ID>
        ids.append(ev.split(' ')[-1][6:8])
    dev[1].p2p_stop_find()
    if sorted(ids) != ["01", "02"]:
        raise Exception("Unexpected SD transactions: " + str(ids))
