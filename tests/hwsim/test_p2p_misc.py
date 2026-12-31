# P2P/P2PS/P2P2 protocol tests for unexpected frames and state handling
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import logging
logger = logging.getLogger()
import os
import signal
import struct
import time

import hostapd
from utils import *
from wpasupplicant import WpaSupplicant
from p2p_utils import *
from test_ap_psk import find_wpas_process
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

WLAN_STATUS_QUERY_RESP_OUTSTANDING = 95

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
        dst, dst, freq, binascii.hexlify(payload).decode()), p2p_dev=True)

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
                  conncap=1, cpt=1):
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
    attrs += p2p_attr(P2P_ATTR_FEATURE_CAPABILITY, struct.pack('BB', cpt, 0))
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

def test_p2ps_pending_session_unrelated_pd(dev, apdev):
    """P2PS pending session and unrelated PD Request"""
    addr1 = dev[1].p2p_dev_addr()
    adv_id = p2ps_deferred_start(dev)

    hapd = start_hapd(apdev[0], dev[0].get_peer(addr1)['listen_freq'])
    bssid = hapd.own_addr()

    logger.info("PD Request without P2PS")
    msg = p2p_hdr(addr1, bssid, type=P2P_PROV_DISC_REQ, dialog_token=1)
    attrs = p2p_attr_capability()
    attrs += p2p_attr_device_info(bssid, config_methods=0x0108)
    msg['payload'] += ie_p2p(attrs)
    msg['payload'] += ie_wsc(wsc_attr_config_methods(0x0080))
    pd_exchange(hapd, dev[1], msg)

    logger.info("Malformed P2PS PD Request with failure status")
    msg = p2p_hdr(addr1, bssid, type=P2P_PROV_DISC_REQ, dialog_token=2)
    attrs = p2p_attr_status(status=P2P_SC_FAIL_REJECTED_BY_USER)
    attrs += p2p_attr(P2P_ATTR_ADVERTISEMENT_ID,
                      struct.pack('<L', int(adv_id, 16)) + mac(addr1))
    msg['payload'] += ie_p2p(attrs)
    msg['payload'] += ie_wsc(wsc_attr_config_methods(WPS_CONFIG_P2PS))
    hapd.mgmt_tx(msg)

    ev = dev[1].wait_global_event(["P2PS-PROV-DONE"], timeout=0.5)
    if ev is not None:
        raise Exception("Unexpected provisioning result: " + ev)
    hapd.disable()

    p2ps_deferred_complete(dev, adv_id)

def test_p2ps_pending_session_rejected_pd(dev, apdev):
    """P2PS pending session and rejected PD Request for another service"""
    addr1 = dev[1].p2p_dev_addr()
    adv_id = p2ps_deferred_start(dev)
    own_id = p2ps_advertise(r_dev=dev[1], r_role='0',
                            svc_name='org.example.other', srv_info='test')

    hapd = start_hapd(apdev[0], dev[0].get_peer(addr1)['listen_freq'])
    bssid = hapd.own_addr()

    # Unsupported Coordination Protocol Transport
    req = p2ps_pd_req(addr1, bssid, int(own_id, 16), addr1, 99, bssid, cpt=0x80)
    resp = pd_exchange(hapd, dev[1], req)
    if resp['p2p_status'] != P2P_SC_FAIL_INCOMPATIBLE_PARAMS:
        raise Exception("Unexpected status: %d" % resp['p2p_status'])
    hapd.disable()

    p2ps_deferred_complete(dev, adv_id)

def test_p2ps_pending_session_copied_ids(dev, apdev):
    """P2PS pending session and PD Request with copied session identifiers"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    adv_id = p2ps_deferred_start(dev)

    hapd = start_hapd(apdev[0], dev[0].get_peer(addr1)['listen_freq'])
    bssid = hapd.own_addr()

    # Initial PD Request with the identifiers of the pending session
    req = p2ps_pd_req(addr1, bssid, int(adv_id, 16), addr0, 1, addr1)
    resp = pd_exchange(hapd, dev[1], req)
    if resp['p2p_status'] != P2P_SC_FAIL_INCOMPATIBLE_PARAMS:
        raise Exception("Unexpected status: %d" % resp['p2p_status'])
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
    dev[0].p2pdev_request("SET ext_mgmt_frame_handling 1")

def sd_rx_req(dev, action, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        msg = dev.mgmt_rx(timeout=1, p2p_dev=True)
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

def test_p2p_sd_invalid_response(dev):
    """P2P find continues after an invalid service discovery response"""
    addr1 = dev[1].p2p_dev_addr()
    addr2 = dev[2].p2p_dev_addr()
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        # Unexpected status code
        payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC,
                              GAS_INITIAL_RESPONSE, req['payload'][2], 1, 0)
        payload += anqp_adv_proto() + struct.pack('<H', 0)
        action_tx(dev[0], addr1, req['freq'], payload)
        dev[0].p2p_stop_find()
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")
        sd_check_find_continues(dev[1], dev[2], addr2)
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_repeated_failure(dev):
    """P2P service discovery with a peer that always indicates failure"""
    addr1 = dev[1].p2p_dev_addr()
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        count = 0
        end = time.time() + 5
        while time.time() < end and count < 50:
            msg = dev[0].mgmt_rx(timeout=0.5, p2p_dev=True)
            if not msg or msg['subtype'] != MGMT_SUBTYPE_ACTION or \
               msg['payload'][0] != ACTION_CATEG_PUBLIC or \
               msg['payload'][1] != GAS_INITIAL_REQUEST:
                continue
            payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC,
                                  GAS_INITIAL_RESPONSE, msg['payload'][2], 1, 0)
            payload += anqp_adv_proto() + struct.pack('<H', 0)
            try:
                action_tx(dev[0], addr1, msg['freq'], payload)
            except Exception as e:
                # The peer might have already timed out and left the channel
                if "did not ack" not in str(e):
                    raise
                continue
            count += 1
        logger.info("Number of received queries: %d" % count)
        if count < 2:
            raise Exception("SD query was not retried")
        if count >= 50:
            raise Exception("SD query was sent continuously")
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def sd_comeback_start(dev, delay=1):
    addr1 = dev[1].p2p_dev_addr()
    req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
    payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC, GAS_INITIAL_RESPONSE,
                          req['payload'][2], 0, delay)
    payload += anqp_adv_proto() + struct.pack('<H', 0)
    action_tx(dev[0], addr1, req['freq'], payload)
    return sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)

def sd_comeback_resp(dev, req, frag_id, more, data, status=0, delay=0):
    payload = struct.pack("<BBBHBH", ACTION_CATEG_PUBLIC,
                          GAS_COMEBACK_RESPONSE, req['payload'][2], status,
                          frag_id | (0x80 if more else 0), delay)
    payload += anqp_adv_proto() + struct.pack('<H', len(data)) + data
    action_tx(dev[0], dev[1].p2p_dev_addr(), req['freq'], payload)

def test_p2p_sd_no_comeback_response(dev):
    """P2P find continues after a missing GAS Comeback Response"""
    addr2 = dev[2].p2p_dev_addr()
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        sd_comeback_start(dev)
        dev[0].p2p_stop_find()
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")
        sd_check_find_continues(dev[1], dev[2], addr2)
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def sd_resp_frag(tlvs, total):
    # ANQP header, OUI, P2P OUI type, Service Update Indicator, TLVs
    return struct.pack('<HH', 56797, 4 + 2 + total) + \
        struct.pack('>L', 0x506f9a09) + struct.pack('<H', 0) + tlvs

def test_p2p_sd_fragment_order(dev):
    """P2P service discovery response fragments in incorrect order"""
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)

        logger.info("Valid fragmented response")
        tlv = struct.pack('<HBBB', 3 + 20, 2, 1, 0) + 20 * b'A'
        req = sd_comeback_start(dev)
        sd_comeback_resp(dev, req, 0, True, sd_resp_frag(tlv[0:10], len(tlv)))
        req = sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)
        sd_comeback_resp(dev, req, 1, False, tlv[10:])
        ev = dev[1].wait_global_event(["P2P-SERV-DISC-RESP"], timeout=5)
        if ev is None:
            raise Exception("Valid SD response not reported")
        if binascii.hexlify(tlv).decode() not in ev:
            raise Exception("Unexpected SD response contents: " + ev)

        logger.info("Repeated fragment")
        dev[1].global_request("P2P_SERV_DISC_REQ " + dev[0].p2p_dev_addr() + " 02000001")
        req = sd_comeback_start(dev)
        sd_comeback_resp(dev, req, 0, True, sd_resp_frag(tlv[0:10], len(tlv)))
        req = sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)
        sd_comeback_resp(dev, req, 0, True, sd_resp_frag(tlv[0:10], len(tlv)))
        sd_comeback_resp(dev, req, 1, False, tlv[10:])
        ev = dev[1].wait_global_event(["P2P-SERV-DISC-RESP"], timeout=5)
        if ev is None:
            raise Exception("SD response with a repeated fragment not reported")
        if not ev.endswith(" " + binascii.hexlify(tlv).decode()):
            raise Exception("Unexpected SD response contents: " + ev)

        logger.info("Missing fragment")
        dev[1].global_request("P2P_SERV_DISC_REQ " + dev[0].p2p_dev_addr() + " 02000001")
        req = sd_comeback_start(dev)
        sd_comeback_resp(dev, req, 0, True, sd_resp_frag(tlv[0:10], len(tlv)))
        req = sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)
        sd_comeback_resp(dev, req, 2, False, tlv[10:])
        ev = dev[1].wait_global_event(["P2P-SERV-DISC-RESP"], timeout=1)
        if ev is not None:
            raise Exception("SD response with a missing fragment accepted")
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def sd_tlv(val):
    return struct.pack('<HBBB', 3 + len(val), 2, 1, 0) + val

def sd_resp(dev, req, tlvs, token=None):
    """Send a complete SD response in GAS Initial Response frame"""
    if token is None:
        token = req['payload'][2]
    data = sd_resp_frag(tlvs, len(tlvs))
    payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC, GAS_INITIAL_RESPONSE,
                          token, 0, 0)
    payload += anqp_adv_proto() + struct.pack('<H', len(data)) + data
    action_tx(dev[0], dev[1].p2p_dev_addr(), req['freq'], payload)

def sd_check_resp(dev, tlvs):
    ev = dev.wait_global_event(["P2P-SERV-DISC-RESP"], timeout=5)
    if ev is None:
        raise Exception("SD response not reported")
    if not ev.endswith(" " + binascii.hexlify(tlvs).decode()):
        raise Exception("Unexpected SD response contents: " + ev)

def test_p2p_sd_dialog_token(dev):
    """P2P service discovery and dialog token matching"""
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)

        logger.info("GAS Initial Response with unexpected dialog token")
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        token = req['payload'][2]
        sd_resp(dev, req, sd_tlv(b'old'), token=token ^ 0x80)
        sd_resp(dev, req, sd_tlv(b'new'))
        sd_check_resp(dev[1], sd_tlv(b'new'))

        logger.info("GAS Comeback Response with unexpected dialog token")
        dev[1].global_request("P2P_SERV_DISC_REQ " + dev[0].p2p_dev_addr() + " 02000001")
        req = sd_comeback_start(dev)
        token2 = req['payload'][2]
        if token == token2:
            raise Exception("Dialog token was reused")
        tlv = sd_tlv(b'test')
        old = {'payload': b'\0\0' + struct.pack('B', token),
               'freq': req['freq']}
        sd_comeback_resp(dev, old, 0, False, sd_resp_frag(tlv, len(tlv)),
                         status=1)
        sd_comeback_resp(dev, req, 0, False, sd_resp_frag(tlv, len(tlv)))
        sd_check_resp(dev[1], tlv)
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_slow_response(dev):
    """P2P service discovery with a peer that needs more time to respond"""
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        # Reply only after the response timeout for the first attempt
        time.sleep(0.3)
        end = time.time() + 5
        while True:
            try:
                sd_resp(dev, req, sd_tlv(b'test'))
                break
            except Exception as e:
                # The peer might not be on the channel at this point
                if "did not ack" not in str(e) or time.time() > end:
                    raise
        sd_check_resp(dev[1], sd_tlv(b'test'))
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def sd_start_broadcast(dev):
    dev[1].global_request("P2P_SERV_DISC_REQ 00:00:00:00:00:00 02000001")
    dev[0].p2pdev_request("SET ext_mgmt_frame_handling 1")
    dev[1].p2p_find(social=True)

def test_p2p_sd_broadcast_retry(dev):
    """P2P broadcast service discovery query retry"""
    try:
        sd_discover(dev)
        sd_start_broadcast(dev)
        sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        logger.info("Do not reply to the first query")
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        sd_resp(dev, req, sd_tlv(b'test'))
        sd_check_resp(dev[1], sd_tlv(b'test'))
        try:
            sd_rx_req(dev[0], GAS_INITIAL_REQUEST, timeout=3)
        except Exception as e:
            if "not received" not in str(e):
                raise
        else:
            raise Exception("Completed broadcast query sent again")
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_broadcast_no_response(dev):
    """P2P broadcast service discovery query without response"""
    try:
        sd_discover(dev)
        sd_start_broadcast(dev)
        count = 0
        end = time.time() + 15
        while time.time() < end:
            msg = dev[0].mgmt_rx(timeout=0.5, p2p_dev=True)
            if msg and msg['subtype'] == MGMT_SUBTYPE_ACTION and \
               msg['payload'][0] == ACTION_CATEG_PUBLIC and \
               msg['payload'][1] == GAS_INITIAL_REQUEST:
                count += 1
        logger.info("Number of received queries: %d" % count)
        if count != 5:
            raise Exception("Unexpected number of broadcast query attempts: %d" % count)
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")
        sd_check_find_continues(dev[1], dev[2], dev[2].p2p_dev_addr())
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_broadcast_cancel(dev):
    """P2P broadcast service discovery query canceled while pending"""
    try:
        sd_discover(dev)
        dev[1].global_request("P2P_SERV_DISC_REQ 00:00:00:00:00:00 02000001")
        id2 = dev[1].global_request("P2P_SERV_DISC_REQ 00:00:00:00:00:00 02000002")
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 1")
        dev[1].p2p_find(social=True)

        # Broadcast queries are processed in the order they were added
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        sd_resp(dev, req, sd_tlv(b'test'))
        sd_check_resp(dev[1], sd_tlv(b'test'))

        # Cancel the last pending query while waiting for a response
        sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        if "OK" not in dev[1].global_request("P2P_SERV_DISC_CANCEL_REQ " + id2):
            raise Exception("Could not cancel SD request")
        try:
            sd_rx_req(dev[0], GAS_INITIAL_REQUEST, timeout=3)
        except Exception as e:
            if "not received" not in str(e):
                raise
        else:
            raise Exception("Completed broadcast query sent again")
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_comeback_delay(dev):
    """P2P service discovery and GAS comeback delay"""
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        tlv = sd_tlv(b'test')

        # A comeback request is not received within the delay
        start = time.time()
        req = sd_comeback_start(dev, delay=500)
        if time.time() - start < 0.5:
            raise Exception("Comeback delay in initial response ignored")

        start = time.time()
        sd_comeback_resp(dev, req, 0, False, b'',
                         status=WLAN_STATUS_QUERY_RESP_OUTSTANDING, delay=500)
        req = sd_rx_req(dev[0], GAS_COMEBACK_REQUEST)
        if time.time() - start < 0.5:
            raise Exception("Comeback delay in comeback response ignored")

        sd_comeback_resp(dev, req, 0, False, sd_resp_frag(tlv, len(tlv)))
        sd_check_resp(dev[1], tlv)
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_sd_comeback_delay_too_long(dev):
    """P2P service discovery and too long GAS comeback delay"""
    addr2 = dev[2].p2p_dev_addr()
    try:
        sd_discover(dev)
        sd_start(dev)
        dev[1].p2p_find(social=True)
        # The query is tried again instead of waiting for a minute
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        payload = struct.pack("<BBBHH", ACTION_CATEG_PUBLIC,
                              GAS_INITIAL_RESPONSE, req['payload'][2], 0, 65535)
        payload += anqp_adv_proto() + struct.pack('<H', 0)
        action_tx(dev[0], dev[1].p2p_dev_addr(), req['freq'], payload)
        req = sd_rx_req(dev[0], GAS_INITIAL_REQUEST)
        dev[0].p2p_stop_find()
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")
        sd_check_find_continues(dev[1], dev[2], addr2)
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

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

def test_p2p_go_neg_resp_dialog_token(dev):
    """P2P GO Negotiation Response with unexpected Dialog Token"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    dev[1].p2p_listen()
    if not dev[0].discover_peer(addr1):
        raise Exception("Peer not found")
    dev[0].p2p_stop_find()
    try:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
        dev[0].dump_monitor()
        if "OK" not in dev[0].global_request("P2P_CONNECT " + addr1 + " pbc"):
            raise Exception("P2P_CONNECT failed")
        req = rx_go_neg_req(dev[1], p2p_dev=True)
        for token, status in [((req['dialog_token'] + 7) % 256,
                               P2P_SC_FAIL_LIMIT_REACHED),
                              (req['dialog_token'],
                               P2P_SC_FAIL_REJECTED_BY_USER)]:
            msg = p2p_hdr(addr0, addr1, type=P2P_GO_NEG_RESP,
                          dialog_token=token)
            msg['payload'] += ie_p2p(p2p_attr_status(status=status))
            action_tx(dev[1], addr0, req['freq'], msg['payload'])
        check_p2p_go_neg_fail_event(dev[0], P2P_SC_FAIL_REJECTED_BY_USER)
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")

def test_p2p_go_neg_peer_flood(dev, apdev):
    """P2P GO Negotiation and large number of new peers"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    dev[1].p2p_listen()
    if not dev[0].discover_peer(addr1):
        raise Exception("Peer not found")
    dev[0].p2p_stop_find()
    # Learn the Listen channel of dev[0]
    dev[0].p2p_listen()
    if not dev[2].discover_peer(addr0):
        raise Exception("Peer not found (2)")
    freq = dev[2].get_peer(addr0)['listen_freq']
    dev[2].p2p_stop_find()
    dev[0].p2p_stop_find()
    dev[0].dump_monitor()

    # The peer is not ready for GO Negotiation, so this will remain waiting for
    # the peer.
    if "OK" not in dev[0].global_request("P2P_CONNECT " + addr1 + " pbc"):
        raise Exception("P2P_CONNECT failed")
    ev = dev[1].wait_global_event(["P2P-GO-NEG-REQUEST"], timeout=10)
    if ev is None:
        raise Exception("GO Negotiation Request not received")
    dev[1].p2p_stop_find()

    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    try:
        for i in range(20):
            for j in range(30):
                inject_probe_req(sock, "02:00:00:00:%02x:%02x" % (i, j), freq)
                time.sleep(0.005)
            ev = dev[0].wait_global_event(["P2P-GO-NEG-FAILURE"], timeout=0.01)
            if ev is not None:
                raise Exception("GO Negotiation failed due to new peers")
    finally:
        stop_monitor(apdev[1]["ifname"])
    dev[0].get_peer(addr1)
    count = 0
    res = dev[0].global_request("P2P_PEER FIRST").splitlines()
    while res and ':' in res[0]:
        count += 1
        res = dev[0].global_request("P2P_PEER NEXT-" + res[0]).splitlines()
    logger.info("Number of peers: %d" % count)
    if count < 50:
        raise Exception("Test did not add enough peers")

def test_p2p_go_long_client_info(dev):
    """P2P GO and a client with too long P2P Device Info"""
    addr1 = dev[1].p2p_dev_addr()
    addr2 = dev[2].p2p_dev_addr()
    # P2P Device Info with maximum number of Secondary Device Types
    name = b'Test'
    info = mac(addr1) + struct.pack('>H', 0x0188)
    info += binascii.unhexlify("00010050F2040001")
    info += struct.pack('B', 30) + 30 * binascii.unhexlify("00010050F2040001")
    info += struct.pack('>HH', 0x1011, len(name)) + name
    ies = p2p_ies(p2p_attr_capability() + p2p_attr(P2P_ATTR_DEVICE_INFO, info))
    try:
        if "OK" not in dev[1].request("VENDOR_ELEM_ADD 13 " + binascii.hexlify(ies).decode()):
            raise Exception("VENDOR_ELEM_ADD failed")
        dev[0].p2p_start_go(freq=2412)
        bssid = dev[0].get_group_status_field('bssid')
        # The latest client is listed first in the P2P Group Info attribute
        for d in [dev[2], dev[1]]:
            pin = d.wps_read_pin()
            dev[0].p2p_go_authorize_client(pin)
            d.p2p_connect_group(dev[0].p2p_dev_addr(), pin, timeout=20,
                                social=True, freq=2412)
        dev[0].dump_monitor()

        wpas = WpaSupplicant(global_iface='/tmp/wpas-wlan5')
        wpas.interface_add("wlan5")
        wpas.scan_for_bss(bssid, freq=2412, force_scan=True)
        bss = wpas.request("BSS " + bssid)
        logger.info("BSS:\n" + bss)
        # Only the client that has valid information is expected to be listed
        if 'p2p_group_client: dev=' + addr2 not in bss:
            raise Exception("Client with valid information not listed")

        dev[2].remove_group()
        dev[1].remove_group()
    finally:
        dev[1].request("VENDOR_ELEM_REMOVE 13 *")

def test_p2p_invitation_during_invitation(dev, apdev):
    """P2P Invitation Request reception during own invitation"""
    form(dev[0], dev[1])
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    dev[0].dump_monitor()
    dev[1].dump_monitor()
    ssid = dev[0].list_networks(p2p=True)[0]['ssid']

    # Learn the Listen channel of dev[0]
    dev[0].p2p_listen()
    if not dev[2].discover_peer(addr0):
        raise Exception("Peer not found")
    freq = dev[2].get_peer(addr0)['listen_freq']
    dev[2].p2p_stop_find()
    dev[0].p2p_stop_find()

    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    sa = "02:00:00:00:00:01"
    msg = p2p_hdr(addr0, sa, type=P2P_INVITATION_REQ, dialog_token=1)
    attrs = p2p_attr_config_timeout()
    attrs += p2p_attr_invitation_flags(bitmap=1)
    attrs += p2p_attr_operating_channel()
    attrs += p2p_attr_group_bssid(sa)
    attrs += p2p_attr_channel_list()
    attrs += p2p_attr_group_id(sa, "DIRECT-other")
    attrs += p2p_attr_device_info(sa)
    msg['payload'] += ie_p2p(attrs)

    try:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
        invite(dev[0], dev[1])
        count = 0
        end = time.time() + 10
        while time.time() < end and count < 6:
            inject(sock, MGMT_SUBTYPE_ACTION << 4, addr0, sa, msg['payload'])
            rx = dev[1].mgmt_rx(timeout=0.02, p2p_dev=True)
            if not rx or rx['subtype'] != MGMT_SUBTYPE_ACTION:
                continue
            req = parse_p2p_public_action(rx['payload'])
            if not req or req['subtype'] != P2P_INVITATION_REQ:
                continue
            count += 1
            group_id = req['p2p_attrs'][P2P_ATTR_GROUP_ID]
            if group_id[6:].decode() != ssid:
                raise Exception("Unexpected SSID in invitation %d: %s" % (count, str(group_id[6:])))
        if count < 3:
            raise Exception("Not enough Invitation Request frames received")
    finally:
        stop_monitor(apdev[1]["ifname"])
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
        dev[0].p2p_stop_find()
        dev[1].p2p_stop_find()

def test_p2p_peer_strings_ctrl_char(dev, apdev):
    """P2P peer information with control characters"""
    addr0 = dev[0].p2p_dev_addr()
    dev[0].p2p_listen()
    if not dev[1].discover_peer(addr0):
        raise Exception("Peer not found")
    dev[1].p2p_stop_find()
    freq = dev[1].get_peer(addr0)['listen_freq']
    dev[0].p2p_listen()

    sa = "02:00:00:00:00:01"
    wsc = b''
    for attr, txt in [(0x1021, b'manuf\ninjected1=1'),
                      (0x1023, b'model\ninjected2=1'),
                      (0x1024, b'1\ninjected3=1'),
                      (0x1042, b'2\ninjected4=1')]:
        wsc += struct.pack('>HH', attr, len(txt)) + txt
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    try:
        add_peer(dev[0], sock, sa, freq, extra=ie_wsc(wsc))
    finally:
        stop_monitor(apdev[1]["ifname"])
    peer = dev[0].get_peer(sa)
    logger.info("Peer: " + str(peer))
    if 'manufacturer' not in peer or \
       not peer['manufacturer'].startswith('manuf'):
        raise Exception("Manufacturer string not included")
    for i in range(1, 5):
        if "injected%d" % i in peer:
            raise Exception("Peer was able to add a line to P2P_PEER output")

def pasn_auth1(attrs):
    # Authentication algorithm 7 (PASN), transaction 1, status 0
    p2p2 = struct.pack('>L', 0x506f9a28)
    ies = b''
    while attrs:
        ies += struct.pack('BB', 221, 4 + len(attrs[0:251])) + p2p2
        ies += attrs[0:251]
        attrs = attrs[251:]
    return struct.pack('<HHH', 7, 1, 0) + ies

def invitation_wrapper(da, sa, ssid):
    msg = p2p_hdr(da, sa, type=P2P_INVITATION_REQ, dialog_token=1)
    attrs = p2p_attr_config_timeout()
    attrs += p2p_attr_invitation_flags(bitmap=1)
    attrs += p2p_attr_operating_channel()
    attrs += p2p_attr_channel_list()
    attrs += p2p_attr_group_id(sa, ssid)
    attrs += p2p_attr_device_info(sa)
    return p2p_attr(P2P_ATTR_ACTION_FRAME_WRAPPER,
                    msg['payload'] + ie_p2p(attrs))

def test_p2p2_unauth_invitation_unknown_peer(dev, apdev):
    """P2P2 invitation from an unknown device and existing persistent group"""
    check_p2p2_capab(dev[0])
    set_p2p2_configs(dev[0])
    addr0 = dev[0].p2p_dev_addr()
    go_neg_pin_authorized_persistent(i_dev=dev[0], i_intent=0,
                                     r_dev=dev[1], r_intent=15)
    dev[1].remove_group()
    dev[0].wait_go_ending_session()
    networks = dev[0].list_networks(p2p=True)
    dev[0].p2p_listen()
    if not dev[2].discover_peer(addr0):
        raise Exception("Peer not found")
    dev[2].p2p_stop_find()
    freq = dev[2].get_peer(addr0)['listen_freq']

    sa = "02:00:00:00:00:01"
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    try:
        dev[0].global_request("SET persistent_reconnect 1")
        dev[0].p2p_listen()
        add_peer(dev[0], sock, sa, freq)
        for i in range(5):
            inject(sock, 11 << 4, addr0, sa,
                   pasn_auth1(invitation_wrapper(addr0, sa, "DIRECT-evil")))
            time.sleep(0.05)
        networks2 = dev[0].list_networks(p2p=True)
        logger.info("Networks before: " + str(networks))
        logger.info("Networks after: " + str(networks2))
        if networks != networks2:
            raise Exception("Unauthenticated device modified a persistent group")
    finally:
        dev[0].global_request("SET persistent_reconnect 0")
        stop_monitor(apdev[1]["ifname"])

def usd_discover(dev0, dev1):
    cmd = "NAN_SUBSCRIBE service_name=_test active=1 srv_proto_type=2 ssi=1122334455 ttl=10 p2p=1"
    id0 = dev0.global_request(cmd)
    cmd = "NAN_PUBLISH service_name=_test unsolicited=0 srv_proto_type=2 ssi=6677 ttl=10 p2p=1"
    id1 = dev1.global_request(cmd)
    if "FAIL" in id0 or "FAIL" in id1:
        raise Exception("Could not start USD")
    ev = dev0.wait_global_event(["NAN-DISCOVERY-RESULT"], timeout=5)
    if ev is None:
        raise Exception("DiscoveryResult event not seen")
    dev0.global_request("NAN_CANCEL_SUBSCRIBE subscribe_id=" + id0)
    dev1.global_request("NAN_CANCEL_PUBLISH publish_id=" + id1)

def p2p2_persistent_group(dev, go, cli):
    check_p2p2_capab(go)
    check_p2p2_capab(cli)
    set_p2p2_configs(go)
    set_p2p2_configs(cli)
    usd_discover(cli, go)
    cmd = "P2P_CONNECT " + cli.p2p_dev_addr() + " pair provdisc he go_intent=15 p2p2 bstrapmethod=2 auth password=975310123 freq=2437 persistent"
    if "FAIL" in go.global_request(cmd):
        raise Exception("P2P_CONNECT auth failed")
    cmd = "P2P_CONNECT " + go.p2p_dev_addr() + " pair provdisc he go_intent=5 p2p2 bstrapmethod=32 password=975310123 persistent"
    if "FAIL" in cli.global_request(cmd):
        raise Exception("P2P_CONNECT failed")
    for d in [go, cli]:
        ev = d.wait_global_event(["P2P-GROUP-STARTED"], timeout=30)
        if ev is None:
            raise Exception("Group formation timed out")
        d.group_form_result(ev, no_pwd="passphrase=" not in ev)

def test_p2p2_unauth_invitation_known_peer(dev, apdev):
    """P2P2 invitation using a replayed DIRA"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    p2p2_persistent_group(dev, dev[1], dev[0])
    dira_addr, nonce, tag = dev[1].group_request("P2P_GET_DIRA").split()
    dev[1].remove_group()
    dev[0].wait_go_ending_session()
    networks = dev[0].list_networks(p2p=True)
    if len(networks) != 1:
        raise Exception("Persistent group not stored")

    # Update the DIK ID for the peer
    usd_discover(dev[0], dev[1])

    dev[0].p2p_listen()
    if not dev[2].discover_peer(addr0):
        raise Exception("Peer not found")
    dev[2].p2p_stop_find()
    freq = dev[2].get_peer(addr0)['listen_freq']
    dira = struct.pack('B', 0) + binascii.unhexlify(nonce + tag)

    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    try:
        dev[0].global_request("SET persistent_reconnect 1")
        dev[0].p2p_listen()
        # Verify that the device is on its Listen channel
        add_peer(dev[0], sock, "02:00:00:00:00:01", freq)
        attrs = p2p_attr(P2P_ATTR_DEVICE_IDENTITY_RESOLUTION, dira)
        attrs += invitation_wrapper(addr0, addr1, "DIRECT-evil")
        for i in range(5):
            inject(sock, 11 << 4, addr0, addr1, pasn_auth1(attrs))
            time.sleep(0.05)
        networks2 = dev[0].list_networks(p2p=True)
        logger.info("Networks before: " + str(networks))
        logger.info("Networks after: " + str(networks2))
        if networks != networks2:
            raise Exception("Unauthenticated device modified a persistent group")
    finally:
        dev[0].global_request("SET persistent_reconnect 0")
        stop_monitor(apdev[1]["ifname"])

def test_p2p2_remove_identity(dev):
    """P2P2 and P2P_REMOVE_IDENTITY"""
    p2p2_persistent_group(dev, dev[1], dev[0])
    dira_addr, nonce, tag = dev[1].group_request("P2P_GET_DIRA").split()
    cmd = "P2P_VALIDATE_DIRA " + dira_addr + " nonce=" + nonce + " tag=" + tag
    if "FAIL" in dev[0].p2pdev_request(cmd):
        raise Exception("DIRA validation failed")
    dev[1].remove_group()
    dev[0].wait_go_ending_session()
    if "OK" not in dev[0].p2pdev_request("P2P_REMOVE_IDENTITY"):
        raise Exception("P2P_REMOVE_IDENTITY failed")
    if "FAIL" not in dev[0].p2pdev_request(cmd):
        raise Exception("DIRA validation succeeded without identity")
    if "OK" not in dev[0].p2pdev_request("P2P_REMOVE_IDENTITY"):
        raise Exception("P2P_REMOVE_IDENTITY without identities failed")

def test_p2p2_bootstrapping_comeback_after_0(dev, apdev):
    """P2P2 bootstrapping with comeback after value 0"""
    try:
        for i in range(2):
            dev[i].global_request("P2P_SET comeback_after 0")
        comeback_pairing(dev, apdev)
    finally:
        for i in range(2):
            dev[i].global_request("P2P_SET comeback_after 977")

def p2p2_check_group_formation(dev):
    for i in range(2):
        ev = dev[i].wait_global_event(["P2P-GROUP-STARTED",
                                       "P2P-GO-NEG-FAILURE"], timeout=15)
        if ev is None:
            raise Exception("Group formation timed out")
        if "P2P-GROUP-STARTED" not in ev:
            raise Exception("Group formation failed: " + ev)
        # The password is reported only on the GO (dev[1])
        dev[i].group_form_result(ev, no_pwd=(i == 0))
    dev[1].wait_sta()
    dev[1].remove_group()
    dev[0].wait_go_ending_session()

def test_p2p2_bootstrapping_comeback_password(dev, apdev):
    """P2P2 pairing with password and bootstrapping comeback"""
    for i in range(2):
        check_sae_capab(dev[i])
        check_p2p2_capab(dev[i])
        set_p2p2_configs(dev[i])
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    usd_discover(dev[0], dev[1])

    cmd = "P2P_CONNECT " + addr1 + " pair provdisc he go_intent=5 p2p2 bstrapmethod=32 password=975310123"
    if "FAIL" in dev[0].global_request(cmd):
        raise Exception("P2P_CONNECT failed")
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST"], timeout=10)
    if ev is None:
        raise Exception("Bootstrap request event not received")

    # Be available on the channel on which the peer is going to retry
    freq = int(dev[0].get_peer(addr1)['listen_freq'])
    dev[1].global_request("P2P_SET listen_channel %d" % ((freq - 2407) // 5))
    cmd = "P2P_CONNECT " + addr0 + " pair provdisc he go_intent=15 p2p2 bstrapmethod=2 auth password=975310123 freq=2437"
    if "FAIL" in dev[1].global_request(cmd):
        raise Exception("P2P_CONNECT auth failed")
    dev[1].p2p_listen()
    p2p2_check_group_formation(dev)

def test_p2p2_opportunistic_after_password(dev, apdev):
    """P2P2 opportunistic pairing after a request with a password"""
    for i in range(2):
        check_p2p2_capab(dev[i])
        set_p2p2_configs(dev[i])
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    usd_discover(dev[0], dev[1])

    # Different passwords that are not to be used with the following requests
    for i, addr in [(0, addr1), (1, addr0)]:
        cmd = "P2P_CONNECT " + addr + " pair he p2p2 bstrapmethod=32 auth password=97531012%d freq=2437" % i
        if "FAIL" in dev[i].global_request(cmd):
            raise Exception("P2P_CONNECT auth with password failed")

    cmd = "P2P_CONNECT " + addr0 + " pair he go_intent=15 p2p2 bstrapmethod=1 auth freq=2437"
    if "FAIL" in dev[1].global_request(cmd):
        raise Exception("P2P_CONNECT auth failed")
    cmd = "P2P_CONNECT " + addr1 + " pair provdisc he go_intent=5 p2p2 bstrapmethod=1"
    if "FAIL" in dev[0].global_request(cmd):
        raise Exception("P2P_CONNECT failed")
    p2p2_check_group_formation(dev)

def p2p2_auth(dev, peer, method=1, extra=""):
    cmd = "P2P_CONNECT " + peer.p2p_dev_addr() + " pair provdisc he go_intent=15 p2p2 bstrapmethod=%d auth freq=2437" % method + extra
    if "FAIL" in dev.global_request(cmd):
        raise Exception("P2P_CONNECT auth failed")

def p2p2_connect(dev, peer, method=1, extra="", provdisc=True):
    cmd = "P2P_CONNECT " + peer.p2p_dev_addr() + " pair he go_intent=5 p2p2 bstrapmethod=%d" % method + extra
    if provdisc:
        cmd += " provdisc"
    if "FAIL" in dev.global_request(cmd):
        raise Exception("P2P_CONNECT failed")

def p2p2_start(dev):
    for i in range(2):
        check_sae_capab(dev[i])
        check_p2p2_capab(dev[i])
        set_p2p2_configs(dev[i])
    usd_discover(dev[0], dev[1])

def p2p2_check_no_group(dev, timeout=3):
    ev = dev.wait_global_event(["P2P-GO-NEG-SUCCESS", "P2P-GROUP-STARTED"],
                               timeout=timeout)
    if ev is not None:
        raise Exception("Unexpected group formation: " + ev)

def p2p2_listen_on_peer_freq(dev, peer):
    """Be available on the channel on which the peer sends its requests"""
    freq = int(peer.get_peer(dev.p2p_dev_addr())['listen_freq'])
    dev.global_request("P2P_SET listen_channel %d" % ((freq - 2407) // 5))
    # Wait for the previous remain-on-channel operation (e.g., from USD) to be
    # fully stopped. mac80211 could delay the start of the new one by more than
    # a second if it were to be requested before that.
    dev.p2p_stop_find()
    time.sleep(0.05)
    dev.p2p_listen()

def test_p2p2_unauthorize(dev, apdev):
    """P2P2 and P2P_UNAUTHORIZE"""
    p2p2_start(dev)
    for method, peer_method, pw in [(1, 1, ""),
                                    (2, 32, " password=975310123")]:
        p2p2_auth(dev[1], dev[0], method=method, extra=pw)
        if "OK" not in dev[1].global_request("P2P_UNAUTHORIZE " + dev[0].p2p_dev_addr()):
            raise Exception("P2P_UNAUTHORIZE failed")
        p2p2_listen_on_peer_freq(dev[1], dev[0])
        p2p2_connect(dev[0], dev[1], method=peer_method, extra=pw)
        ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST",
                                       "P2P-GO-NEG-SUCCESS",
                                       "P2P-GROUP-STARTED"], timeout=10)
        if ev is None:
            raise Exception("Bootstrap request not reported")
        if "P2P-BOOTSTRAP-REQUEST" not in ev:
            raise Exception("Unauthorized pairing: " + ev)
        p2p2_check_no_group(dev[1], timeout=2)
        dev[0].global_request("P2P_CANCEL")
        for i in range(2):
            dev[i].p2p_stop_find()
            dev[i].dump_monitor()

    # Pairing is still possible after a new authorization
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def test_p2p2_authorization_single_use(dev, apdev):
    """P2P2 authorization is not valid after completed group formation"""
    p2p2_start(dev)
    p2p2_auth(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

    logger.info("PASN without bootstrapping")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1], provdisc=False)
    p2p2_check_no_group(dev[1])
    dev[0].global_request("P2P_CANCEL")
    dev[0].dump_monitor()

    logger.info("Bootstrapping")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST",
                                   "P2P-GO-NEG-SUCCESS"], timeout=10)
    if ev is None:
        raise Exception("Bootstrap request not reported")
    if "P2P-BOOTSTRAP-REQUEST" not in ev:
        raise Exception("Old authorization accepted: " + ev)
    dev[0].global_request("P2P_CANCEL")

def test_p2p2_too_long_password(dev, apdev):
    """P2P2 and too long password"""
    p2p2_start(dev)
    cmd = "P2P_CONNECT " + dev[1].p2p_dev_addr() + " pair he p2p2 bstrapmethod=32 password="
    for extra in [" auth freq=2437", "", " provdisc", " join", " join auth"]:
        if "FAIL" not in dev[0].global_request(cmd + 100 * 'a' + extra):
            raise Exception("Too long password accepted:" + extra)
    if "FAIL" in dev[0].global_request(cmd + 99 * 'a' + " auth freq=2437"):
        raise Exception("Maximum length password rejected")

def test_p2p2_opportunistic_prov_disc_after_password(dev, apdev):
    """P2P2 opportunistic P2P_PROV_DISC after a request with a password"""
    p2p2_start(dev)
    addr0 = dev[0].p2p_dev_addr()
    p2p2_auth(dev[1], dev[0], method=2, extra=" password=975310123")
    if "FAIL" in dev[1].global_request("P2P_PROV_DISC " + addr0 + " bstrapmethod=1"):
        raise Exception("P2P_PROV_DISC failed")
    ev = dev[1].wait_global_event(["P2P-PROV-DISC-FAILURE",
                                   "P2P-BOOTSTRAP-FAILURE",
                                   "P2P-BOOTSTRAP-SUCCESS"], timeout=20)
    logger.info("Provision discovery result: " + str(ev))
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def test_p2p2_cancel_bootstrapping_request(dev, apdev):
    """P2P2 and P2P_CANCEL during bootstrapping request"""
    p2p2_start(dev)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    # Reply to the request only after it has been canceled
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        p2p2_connect(dev[0], dev[1])
        msg = dev[1].mgmt_rx(timeout=10, p2p_dev=True)
        if msg is None:
            raise Exception("PD Request not received")
        res = dev[0].global_request("P2P_CANCEL")
        if "OK" not in dev[1].p2pdev_request("MGMT_RX_PROCESS freq={} datarate={} ssi_signal={} frame={}".format(
                msg['freq'], msg['datarate'], msg['ssi_signal'],
                binascii.hexlify(msg['frame']).decode())):
            raise Exception("MGMT_RX_PROCESS failed")
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST"], timeout=5)
    if ev is None:
        raise Exception("Bootstrap request event not received")
    p2p2_auth(dev[1], dev[0])
    p2p2_check_no_group(dev[1])
    if "OK" not in res:
        raise Exception("P2P_CANCEL failed")

    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def test_p2p2_cancel_bootstrapping_comeback(dev, apdev):
    """P2P2 and P2P_CANCEL while waiting for bootstrapping comeback"""
    p2p2_start(dev)
    p2p2_connect(dev[0], dev[1])
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST"], timeout=10)
    if ev is None:
        raise Exception("Bootstrap request event not received")
    # The comeback indication is reported as a failure with status 13
    ev = dev[0].wait_global_event(["P2P-BOOTSTRAP-FAILURE"], timeout=5)
    if ev is None:
        raise Exception("Comeback not reported")
    res = dev[0].global_request("P2P_CANCEL")
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_check_no_group(dev[1])
    if "OK" not in res:
        raise Exception("P2P_CANCEL failed")

    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def p2p2_pasn_work(dev):
    for w in dev.p2pdev_request("RADIO_WORK show").splitlines():
        if w.startswith("p2p-pasn-start-auth@"):
            return w
    return None

def p2p2_check_not_authorized(dev, peer):
    """Verify that a request from the peer needs a new authorization"""
    dev.dump_monitor()
    p2p2_listen_on_peer_freq(dev, peer)
    p2p2_connect(peer, dev)
    ev = dev.wait_global_event(["P2P-BOOTSTRAP-REQUEST", "P2P-GO-NEG-SUCCESS",
                                "P2P-GROUP-STARTED"], timeout=10)
    if ev is None:
        raise Exception("Bootstrap request not reported")
    if "P2P-BOOTSTRAP-REQUEST" not in ev:
        raise Exception("Old authorization accepted: " + ev)
    peer.global_request("P2P_CANCEL")
    peer.dump_monitor()
    dev.p2p_stop_find()

def test_p2p2_cancel_pasn(dev, apdev):
    """P2P2 and P2P_CANCEL during unanswered PASN authentication"""
    p2p2_start(dev)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    # Acknowledge the Authentication frame without replying to it
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        p2p2_connect(dev[0], dev[1], provdisc=False)
        msg = dev[1].mgmt_rx(timeout=10, p2p_dev=True)
        if msg is None:
            raise Exception("Authentication frame not received")
        before = p2p2_pasn_work(dev[0])
        res = dev[0].global_request("P2P_CANCEL")
        after = p2p2_pasn_work(dev[0])
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
    if before is None or ":1:" not in before:
        raise Exception("PASN radio work not started")
    if "OK" not in res:
        raise Exception("P2P_CANCEL failed")
    if after is not None:
        raise Exception("PASN radio work not removed: " + after)

    # A new attempt is not blocked or stopped by the canceled one
    dev[0].dump_monitor()
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def test_p2p2_pasn_no_ack(dev, apdev):
    """P2P2 and PASN authentication without the peer being available"""
    p2p2_start(dev)
    dev[1].p2p_stop_find()
    # Wait for the previous offchannel operation to be completed
    time.sleep(1.5)
    dev[0].dump_monitor()
    start = time.time()
    p2p2_connect(dev[0], dev[1], provdisc=False)
    time.sleep(1)
    if p2p2_pasn_work(dev[0]) is None:
        raise Exception("PASN stopped too early")
    ev = dev[0].wait_global_event(["P2P-GROUP-FORMATION-FAILURE"], timeout=15)
    if ev is None:
        raise Exception("Group formation failure not reported")
    duration = time.time() - start
    logger.info("Failure reported after %.3f seconds" % duration)
    if duration > 8:
        raise Exception("PASN retries not limited")
    if p2p2_pasn_work(dev[0]) is not None:
        raise Exception("PASN radio work not removed")

    # The failed attempt does not leave the peer authorized
    time.sleep(1.5)
    p2p2_check_not_authorized(dev[0], dev[1])

    # A new attempt is possible
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1])
    p2p2_check_group_formation(dev)

def test_p2p2_pasn_no_ack_cancel(dev, apdev):
    """P2P2 and P2P_CANCEL during PASN retries"""
    p2p2_start(dev)
    dev[1].p2p_stop_find()
    time.sleep(1.5)
    p2p2_connect(dev[0], dev[1], provdisc=False)
    time.sleep(0.55)
    if "OK" not in dev[0].global_request("P2P_CANCEL"):
        raise Exception("P2P_CANCEL failed")
    # The canceled authentication is not continued with an available peer
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_check_no_group(dev[1])

def test_p2p2_pasn_peer_available_later(dev, apdev):
    """P2P2 and PASN authentication with the peer becoming available later"""
    p2p2_start(dev)
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    if "FAIL" in dev[0].global_request("P2P_PROV_DISC " + dev[1].p2p_dev_addr() + " bstrapmethod=1"):
        raise Exception("P2P_PROV_DISC failed")
    ev = dev[0].wait_global_event(["P2P-BOOTSTRAP-SUCCESS"], timeout=15)
    if ev is None:
        raise Exception("Bootstrapping not completed")
    dev[1].p2p_stop_find()
    time.sleep(1.5)
    p2p2_connect(dev[0], dev[1], provdisc=False)
    time.sleep(1)
    if p2p2_pasn_work(dev[0]) is None:
        raise Exception("PASN not waiting for the peer")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_check_group_formation(dev)

def test_p2p2_pasn_unexpected_auth_during_retries(dev, apdev):
    """P2P2 and unexpected Authentication frame during PASN retries"""
    p2p2_start(dev)
    p2p2_bootstrap_only(dev, 1, 1)
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    freq = dev[0].get_peer(addr1)['listen_freq']
    dev[1].p2p_stop_find()
    time.sleep(1.5)
    p2p2_connect(dev[0], dev[1], provdisc=False)
    time.sleep(0.5)

    # Authentication frame 1 without an Action frame is rejected
    frame = struct.pack('<HH', 11 << 4, 0) + mac(addr0) + mac(addr1)
    frame += mac(addr0) + struct.pack('<H', 0)
    frame += pasn_auth1(p2p_attr_capability())
    dev[0].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        p2p2_mgmt_rx_process(dev[0], {'freq': freq, 'datarate': 0,
                                      'ssi_signal': -30, 'frame': frame})
    finally:
        dev[0].p2pdev_request("SET ext_mgmt_frame_handling 0")

    time.sleep(0.5)
    if p2p2_pasn_work(dev[0]) is None:
        raise Exception("PASN not waiting for the peer")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_check_group_formation(dev)

def test_p2p2_cancel_queued_pasn(dev, apdev):
    """P2P2 and P2P_CANCEL before PASN authentication has been started"""
    p2p2_start(dev)
    id = dev[0].p2pdev_request("RADIO_WORK add test-work")
    if "FAIL" in id:
        raise Exception("Failed to add radio work")
    ev = dev[0].wait_global_event(["EXT-RADIO-WORK-START"], timeout=5)
    if ev is None:
        raise Exception("Test radio work not started")
    p2p2_connect(dev[0], dev[1], provdisc=False)
    before = p2p2_pasn_work(dev[0])
    res = dev[0].global_request("P2P_CANCEL")
    after = p2p2_pasn_work(dev[0])
    dev[0].p2pdev_request("RADIO_WORK done " + id)
    if before is None or ":0:" not in before:
        raise Exception("PASN radio work not queued: " + str(before))
    if "OK" not in res:
        raise Exception("P2P_CANCEL failed")
    if after is not None:
        raise Exception("PASN radio work not removed: " + after)

    # The peer is not authorized anymore
    p2p2_check_not_authorized(dev[0], dev[1])

def p2p2_prov_disc_without_password(dev):
    p2p2_start(dev)
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    if "FAIL" in dev[1].global_request("P2P_PROV_DISC " + addr0 + " bstrapmethod=32"):
        raise Exception("P2P_PROV_DISC failed")
    dev[1].wait_global_event(["P2P-PROV-DISC-FAILURE",
                              "P2P-BOOTSTRAP-FAILURE"], timeout=15)
    dev[1].dump_monitor()

    p2p2_listen_on_peer_freq(dev[1], dev[0])
    if "FAIL" in dev[0].global_request("P2P_PROV_DISC " + addr1 + " bstrapmethod=2"):
        raise Exception("P2P_PROV_DISC failed")
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST"], timeout=5)
    ev2 = dev[0].wait_global_event(["P2P-BOOTSTRAP-SUCCESS",
                                    "P2P-BOOTSTRAP-FAILURE"], timeout=5)
    return ev, ev2

def test_p2p2_prov_disc_without_password(dev, apdev):
    """P2P2 P2P_PROV_DISC does not authorize pairing without a password"""
    ev, ev2 = p2p2_prov_disc_without_password(dev)
    # Try to start PASN without a password
    p2p2_connect(dev[0], dev[1], provdisc=False)
    p2p2_check_no_group(dev[1])
    if ev is None:
        raise Exception("Bootstrap request not reported")
    if ev2 is None or "status=13" not in ev2:
        raise Exception("Comeback not requested: " + str(ev2))

def p2p2_bootstrap_only(dev, method, peer_method, extra=""):
    """Complete bootstrapping without starting PASN authentication"""
    p2p2_auth(dev[1], dev[0], method=method, extra=extra)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    if "FAIL" in dev[0].global_request("P2P_PROV_DISC " + dev[1].p2p_dev_addr() + " bstrapmethod=%d" % peer_method):
        raise Exception("P2P_PROV_DISC failed")
    ev = dev[0].wait_global_event(["P2P-BOOTSTRAP-SUCCESS"], timeout=15)
    if ev is None:
        raise Exception("Bootstrapping not completed")

def p2p2_check_only_bootstrapping(dev):
    ev = dev[0].wait_global_event(["P2P-BOOTSTRAP-SUCCESS"], timeout=15)
    if ev is None:
        raise Exception("Bootstrapping not completed")
    ev = dev[0].wait_global_event(["P2P-GO-NEG-SUCCESS", "P2P-GO-NEG-FAILURE",
                                   "P2P-GROUP-STARTED"], timeout=2)
    if ev is not None:
        raise Exception("Unexpected GO Negotiation after P2P_PROV_DISC: " + ev)

    # The peer is still authorized and the new parameters are used
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1], provdisc=False)
    p2p2_check_group_formation(dev)

def test_p2p2_prov_disc_after_auth(dev, apdev):
    """P2P2 P2P_PROV_DISC does not start PASN after P2P_CONNECT auth"""
    p2p2_start(dev)
    # Leave behind parameters from a P2P_CONNECT command that is not used
    p2p2_auth(dev[0], dev[1])
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    if "FAIL" in dev[0].global_request("P2P_PROV_DISC " + dev[1].p2p_dev_addr() + " bstrapmethod=1"):
        raise Exception("P2P_PROV_DISC failed")
    p2p2_check_only_bootstrapping(dev)

def test_p2p2_prov_disc_comeback_after_auth(dev, apdev):
    """P2P2 P2P_PROV_DISC with comeback does not start PASN after P2P_CONNECT auth"""
    p2p2_start(dev)
    # Leave behind parameters from a P2P_CONNECT command that is not used
    p2p2_auth(dev[0], dev[1])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    if "FAIL" in dev[0].global_request("P2P_PROV_DISC " + dev[1].p2p_dev_addr() + " bstrapmethod=1"):
        raise Exception("P2P_PROV_DISC failed")
    ev = dev[1].wait_global_event(["P2P-BOOTSTRAP-REQUEST"], timeout=10)
    if ev is None:
        raise Exception("Bootstrap request event not received")
    p2p2_auth(dev[1], dev[0])
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_check_only_bootstrapping(dev)

def run_p2p2_password_after_opportunistic(dev, unauthorize):
    p2p2_start(dev)
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    p2p2_bootstrap_only(dev, 1, 1)
    if unauthorize:
        if "OK" not in dev[1].global_request("P2P_UNAUTHORIZE " + addr0):
            raise Exception("P2P_UNAUTHORIZE failed")

    # Require a password and allow the peer to become the GO
    if "FAIL" in dev[1].global_request("P2P_CONNECT " + addr0 + " pair provdisc he go_intent=0 p2p2 bstrapmethod=32 auth password=975310123"):
        raise Exception("P2P_CONNECT auth failed")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    for i in range(2):
        dev[i].dump_monitor()

    # Try to start PASN without the password and without new bootstrapping
    if "FAIL" in dev[0].global_request("P2P_CONNECT " + addr1 + " pair he go_intent=15 p2p2 bstrapmethod=1 freq=2437"):
        raise Exception("P2P_CONNECT failed")
    p2p2_check_no_group(dev[1])

def test_p2p2_password_after_opportunistic(dev, apdev):
    """P2P2 password required after opportunistic bootstrapping"""
    run_p2p2_password_after_opportunistic(dev, False)

def test_p2p2_password_after_opportunistic_unauthorize(dev, apdev):
    """P2P2 password required after opportunistic bootstrapping and P2P_UNAUTHORIZE"""
    run_p2p2_password_after_opportunistic(dev, True)

def run_p2p2_password_change(dev, password):
    p2p2_start(dev)
    p2p2_bootstrap_only(dev, 32, 2, extra=" password=975310123")
    p2p2_auth(dev[1], dev[0], method=32, extra=" password=135792468")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    for i in range(2):
        dev[i].dump_monitor()
    p2p2_connect(dev[0], dev[1], method=2, extra=" password=" + password,
                 provdisc=False)

def test_p2p2_password_change(dev, apdev):
    """P2P2 password changed after bootstrapping"""
    run_p2p2_password_change(dev, "135792468")
    p2p2_check_group_formation(dev)

def test_p2p2_password_change_old(dev, apdev):
    """P2P2 password changed after bootstrapping and peer using old password"""
    run_p2p2_password_change(dev, "975310123")
    p2p2_check_no_group(dev[1])

def test_p2p2_prov_disc_and_password(dev, apdev):
    """P2P2 P2P_PROV_DISC followed by pairing with a password"""
    p2p2_prov_disc_without_password(dev)
    for i in range(2):
        dev[i].global_request("P2P_CANCEL")
        dev[i].dump_monitor()
    p2p2_auth(dev[1], dev[0], method=32, extra=" password=975310123")
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_connect(dev[0], dev[1], method=2, extra=" password=975310123")
    p2p2_check_group_formation(dev)

MGMT_SUBTYPE_AUTH = 11

def rsne_replace_pmkid(rsne, pmkid):
    # Version, Group Data Cipher Suite, Pairwise Cipher Suite Count
    pos = 6
    # Pairwise Cipher Suite List, AKM Suite List, RSN Capabilities
    for i in range(2):
        pos += 2 + 4 * struct.unpack('<H', rsne[pos:pos + 2])[0]
    pos += 2
    end = pos
    if len(rsne) >= pos + 2:
        end += 2 + 16 * struct.unpack('<H', rsne[pos:pos + 2])[0]
    return rsne[:pos] + struct.pack('<H', 1) + pmkid + rsne[end:]

def pasn_auth1_without_wrapper(auth1, pmkid=None):
    """Build PASN Auth1 without a P2P action frame wrapper from a valid Auth1"""
    ies = b''
    for eid, ext_id, data in parse_elems(auth1['payload'][6:]):
        if eid == WLAN_EID_VENDOR_SPECIFIC:
            continue
        if eid == WLAN_EID_RSN and pmkid:
            data = rsne_replace_pmkid(data, pmkid)
        if ext_id is not None:
            data = struct.pack('B', ext_id) + data
        ies += struct.pack('BB', eid, len(data)) + data
    p2p2 = pasn_auth1(p2p_attr_capability())
    return p2p2[0:6] + ies + p2p2[6:]

def p2p2_mgmt_rx_process(dev, msg):
    if "OK" not in dev.p2pdev_request("MGMT_RX_PROCESS freq={} datarate={} ssi_signal={} frame={}".format(
            msg['freq'], msg['datarate'], msg['ssi_signal'],
            binascii.hexlify(msg['frame']).decode())):
        raise Exception("MGMT_RX_PROCESS failed")

def p2p2_rx_pasn(dev, trans, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        msg = dev.mgmt_rx(timeout=0.1, p2p_dev=True)
        if msg and msg['subtype'] == MGMT_SUBTYPE_AUTH and \
           struct.unpack('<HH', msg['payload'][0:4]) == (7, trans):
            return msg
    return None

def p2p2_process_auth3(dev):
    auth3 = p2p2_rx_pasn(dev, 3)
    if auth3 is None:
        raise Exception("Authentication frame 3 not received")
    p2p2_mgmt_rx_process(dev, auth3)

def p2p2_inject_auth1_without_wrapper(sock, dev, peer, auth1):
    """Send unexpected Auth1 frames to dev using the address of the peer

    The peer needs to be using ext_mgmt_frame_handling=1."""
    da = dev.p2p_dev_addr()
    sa = peer.p2p_dev_addr()
    peer.dump_monitor()
    inject(sock, MGMT_SUBTYPE_AUTH << 4, da, sa,
           pasn_auth1_without_wrapper(auth1))
    for i in [0, 7, 40, 0x7f]:
        pmkid = struct.pack('B', i) + 15 * b'\x11'
        inject(sock, MGMT_SUBTYPE_AUTH << 4, da, sa,
               pasn_auth1_without_wrapper(auth1, pmkid))
    auth2 = p2p2_rx_pasn(peer, 2, timeout=0.5)
    if "PONG" not in dev.request("PING"):
        raise Exception("wpa_supplicant did not reply to PING")
    if auth2:
        raise Exception("Unexpected Auth1 was processed")

def run_p2p2_pasn_auth1_on_initiator(dev, apdev, extra="", peer_extra="",
                                     method=1, peer_method=1):
    p2p2_start(dev)
    p2p2_auth(dev[1], dev[0], method=peer_method, extra=peer_extra)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    freq = dev[0].get_peer(dev[1].p2p_dev_addr())['listen_freq']
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        p2p2_connect(dev[0], dev[1], method=method, extra=extra,
                     provdisc=False)
        auth1 = p2p2_rx_pasn(dev[1], 1)
        if auth1 is None:
            raise Exception("Authentication frame not received")
        p2p2_inject_auth1_without_wrapper(sock, dev[0], dev[1], auth1)
        # The unexpected frames do not prevent pairing from being completed
        p2p2_mgmt_rx_process(dev[1], auth1)
        p2p2_process_auth3(dev[1])
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
        stop_monitor(apdev[1]["ifname"])
    p2p2_check_group_formation(dev)
    return auth1

def test_p2p2_pasn_auth1_on_initiator(dev, apdev):
    """P2P2 and unexpected PASN Auth1 on initiator"""
    auth1 = run_p2p2_pasn_auth1_on_initiator(dev, apdev)

    logger.info("Unexpected Auth1 after completed pairing")
    freq = dev[0].get_peer(dev[1].p2p_dev_addr())['listen_freq']
    dev[0].global_request("P2P_SET listen_channel %d" % ((int(freq) - 2407) // 5))
    for i in range(2):
        dev[i].p2p_stop_find()
    time.sleep(0.05)
    dev[0].p2p_listen()
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        # Verify that the device is on its Listen channel
        add_peer(dev[0], sock, "02:00:00:00:00:01", freq)
        dev[1].p2p_listen()
        p2p2_inject_auth1_without_wrapper(sock, dev[0], dev[1], auth1)
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
        stop_monitor(apdev[1]["ifname"])

def test_p2p2_pasn_auth1_on_initiator_password(dev, apdev):
    """P2P2 and unexpected PASN Auth1 on initiator with password"""
    run_p2p2_pasn_auth1_on_initiator(dev, apdev, method=32, peer_method=2,
                                     extra=" password=975310123",
                                     peer_extra=" password=975310123")

def test_p2p2_pasn_auth1_after_failed_auth2(dev, apdev):
    """P2P2 and unexpected PASN Auth1 after rejected authentication"""
    p2p2_start(dev)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    freq = dev[0].get_peer(addr1)['listen_freq']
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        p2p2_connect(dev[0], dev[1], provdisc=False)
        auth1 = p2p2_rx_pasn(dev[1], 1)
        if auth1 is None:
            raise Exception("Authentication frame not received")
        inject_pasn_auth2_reject(sock, addr0, addr1)
        p2p2_inject_auth1_without_wrapper(sock, dev[0], dev[1], auth1)
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
        stop_monitor(apdev[1]["ifname"])
        dev[0].global_request("P2P_CANCEL")

def inject_pasn_auth2_reject(sock, da, sa):
    # PASN Auth2 with status code 1 and the responder as the BSSID
    payload = struct.pack('<HHH', 7, 2, 1)
    payload += pasn_auth1(p2p_attr_capability())[6:]
    frame = struct.pack('<HH', MGMT_SUBTYPE_AUTH << 4, 0)
    frame += mac(da) + mac(sa) + mac(sa) + struct.pack('<H', 0)
    sock.send(radiotap_build() + frame + payload)

def p2p2_reject_after_auth2(dev, apdev, start):
    """Make dev[0] receive an unexpected Auth2 before TX status for Auth3"""
    addr0 = dev[0].p2p_dev_addr()
    addr1 = dev[1].p2p_dev_addr()
    freq = dev[0].get_peer(addr1)['listen_freq']
    pid = find_wpas_process(dev[0])
    sock = start_monitor(apdev[1]["ifname"], freq=freq)
    dev[1].p2pdev_request("SET ext_mgmt_frame_handling 1")
    try:
        start()
        auth1 = p2p2_rx_pasn(dev[1], 1)
        if auth1 is None:
            raise Exception("Authentication frame not received")
        # Both frames are queued before the first one is processed
        os.kill(pid, signal.SIGSTOP)
        try:
            p2p2_mgmt_rx_process(dev[1], auth1)
            time.sleep(0.1)
            inject_pasn_auth2_reject(sock, addr0, addr1)
            time.sleep(0.1)
        finally:
            os.kill(pid, signal.SIGCONT)
        p2p2_process_auth3(dev[1])
    finally:
        dev[1].p2pdev_request("SET ext_mgmt_frame_handling 0")
        stop_monitor(apdev[1]["ifname"])

def test_p2p2_pasn_password_reject_after_auth2(dev, apdev):
    """P2P2 pairing with password and unexpected Auth2 before Auth3 TX status"""
    p2p2_start(dev)
    pw = " password=975310123"
    p2p2_auth(dev[1], dev[0], method=2, extra=pw)
    p2p2_listen_on_peer_freq(dev[1], dev[0])
    p2p2_reject_after_auth2(dev, apdev,
                            lambda: p2p2_connect(dev[0], dev[1], method=32,
                                                 extra=pw, provdisc=False))
    p2p2_check_group_formation(dev)

def test_p2p2_invitation_reject_after_auth2(dev, apdev):
    """P2P2 invitation and unexpected Auth2 before Auth3 TX status"""
    p2p2_persistent_group(dev, dev[1], dev[0])
    dev[1].remove_group()
    dev[0].wait_go_ending_session()
    usd_discover(dev[0], dev[1])
    addr1 = dev[1].p2p_dev_addr()
    try:
        for i in range(2):
            dev[i].global_request("SET persistent_reconnect 1")
            dev[i].dump_monitor()
        peer = dev[0].get_peer(addr1)
        if 'persistent' not in peer:
            raise Exception("Missing information on persistent group for the peer")
        p2p2_listen_on_peer_freq(dev[1], dev[0])

        def invite():
            cmd = "P2P_INVITE persistent=" + peer['persistent'] + " peer=" + addr1 + " p2p2"
            if "FAIL" in dev[0].global_request(cmd):
                raise Exception("P2P_INVITE failed")

        p2p2_reject_after_auth2(dev, apdev, invite)
        for i in range(2):
            ev = dev[i].wait_global_event(["P2P-GROUP-STARTED"], timeout=15)
            if ev is None:
                raise Exception("Group re-invocation failed on dev%d" % i)
            dev[i].group_form_result(ev, no_pwd="passphrase=" not in ev)
        dev[1].remove_group()
        dev[0].wait_go_ending_session()
    finally:
        for i in range(2):
            dev[i].global_request("SET persistent_reconnect 0")

def run_p2p2_password_role_swap(dev, passwords):
    p2p2_start(dev)
    devs = [dev[0], dev[1]]
    for password in passwords:
        pw = " password=" + password
        p2p2_auth(devs[1], devs[0], method=2, extra=pw)
        p2p2_listen_on_peer_freq(devs[1], devs[0])
        p2p2_connect(devs[0], devs[1], method=32, extra=pw)
        p2p2_check_group_formation(devs)
        for i in range(2):
            devs[i].p2p_stop_find()
            devs[i].dump_monitor()
        devs.reverse()

def test_p2p2_password_role_swap(dev, apdev):
    """P2P2 pairing with password and PASN roles swapped"""
    run_p2p2_password_role_swap(dev, ["975310123", "975310123"])

def test_p2p2_password_role_swap_new_password(dev, apdev):
    """P2P2 pairing with PASN roles swapped and a new password"""
    run_p2p2_password_role_swap(dev, ["975310123", "135792468"])
