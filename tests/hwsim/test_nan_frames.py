# Test cases for NAN with modified, forged, and replayed frames
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import binascii
import hashlib
import logging
logger = logging.getLogger()
import struct
import time

from utils import *

from test_nan import (NanDevice, hwsim_nan_radios, split_nan_event,
                      nan_pre_bootstrap, nan_sync_discovery, run_nan_pairing,
                      pkbst_config, pkbst_discover_bootstrap,
                      _nan_discover_service, _nan_schedule_config,
                      _nan_test_connectivity, PKR_A, ISK_A, PKR_B, ISK_B)
from test_nan_usd import check_nan_usd_capab

NAF_DP_REQUEST = 5
NAF_DP_RESPONSE = 6
NAF_DP_CONFIRM = 7

ATTR_SDA = 0x03
ATTR_NDP = 0x10
ATTR_NDL = 0x14
ATTR_ELEM_CONTAINER = 0x1d
ATTR_SKDA = 0x24
ATTR_NDP_EXT = 0x29
ATTR_NPBA = 0x2c
ATTR_PBEA = 0x2f

def nan_process_frame(nan, freq, frame):
    cmd = f"MGMT_RX_PROCESS freq={freq} datarate=0 ssi_signal=-30 frame="
    if "OK" not in nan.wpas.request(cmd + bytes(frame).hex()):
        raise Exception("MGMT_RX_PROCESS failed")

def nan_action(frame):
    """Return (protected, OUI type) of a NAN SDF/NAF or None"""
    if len(frame) < 31 or frame[0] != 0xd0 or frame[24] not in (4, 9) or \
       frame[25:29] != b"\x09\x50\x6f\x9a":
        return None
    return frame[24] == 9, frame[29]

def nan_is_naf(frame, subtype):
    act = nan_action(frame)
    return act is not None and act[1] == 0x18 and frame[30] == subtype

def nan_is_sdf(frame):
    act = nan_action(frame)
    return act is not None and act[1] == 0x13

def nan_auth_seq(frame):
    """Return the transaction sequence number of a PASN frame or None"""
    if len(frame) < 30 or frame[0] != 0xb0 or \
       struct.unpack("<H", frame[24:26])[0] != 7:
        return None
    return struct.unpack("<H", frame[26:28])[0]

def nan_attr(frame, attr_id):
    """Return (offset, length) of the body of an attribute or None"""
    pos = 30 if nan_is_sdf(frame) else 31
    while pos + 3 <= len(frame):
        alen = struct.unpack("<H", frame[pos + 1:pos + 3])[0]
        if frame[pos] == attr_id:
            return pos + 3, alen
        pos += 3 + alen
    return None

def nan_unprotected_group(frame):
    """Convert the frame to an unprotected one sent to the NAN Network ID

    Unprotected frames from a paired peer are dropped before NAN processing if
    they are individually addressed."""
    frame = bytearray(frame)
    frame[1] &= ~0x40
    frame[4:10] = b"\x51\x6f\x9a\x01\x00\x00"
    frame[24] = 4
    return frame

def nan_hold_frames(nan, enable=True):
    if "OK" not in nan.wpas.request("SET ext_mgmt_frame_handling " +
                                    ("1" if enable else "0")):
        raise Exception("Could not set ext_mgmt_frame_handling")

def nan_filter(nan, events, modify, timeout=5):
    """Process received frames through modify() until one of events is seen

    modify() returns the list of the frames to process instead of the received
    one or None to process that without modifications. nan_hold_frames() needs
    to be used before this."""

    end = time.monotonic() + timeout
    while time.monotonic() < end:
        ev = nan.wpas.wait_event(events + ["MGMT-RX"],
                                 timeout=max(0.01, end - time.monotonic()))
        if ev is None:
            return None
        if "MGMT-RX" not in ev:
            return ev
        freq = split_nan_event(ev)['freq']
        frame = bytearray.fromhex(ev.split(' ')[-1])
        frames = modify(frame)
        for f in [frame] if frames is None else frames:
            nan_process_frame(nan, freq, f)
    return None

def nan_check_followup(pub, sub, pid, sid):
    """Check that protected Follow-up frames work in both directions"""
    for tx, rx, tx_id, rx_id, ssi in ((sub, pub, sid, pid, "aabbccddeeff"),
                                      (pub, sub, pid, sid, "ffeeddccbbaa")):
        rx.wpas.dump_monitor()
        tx.transmit(handle=tx_id, req_instance_id=rx_id,
                    address=rx.wpas.own_addr(), ssi=ssi)
        ev = rx.wpas.wait_event(["NAN-RECEIVE"], timeout=2)
        if ev is None or f"ssi={ssi}" not in ev:
            raise Exception(f"Follow-up not received on {rx.ifname}")

def nan_dp_setup(pub, sub, csid=None, password=None):
    """Discover a service and send an NDP request, holding frames on pub"""
    pid, sid, paddr, saddr = _nan_discover_service(
        pub, sub, "test_service", "aabbccdd", "ddbbccaa", csid=csid,
        data_path=True)
    for dev in (pub, sub):
        _nan_schedule_config(dev, (2437, "0e000000"), (5180, "f0ffffff"))
    nan_hold_frames(pub)
    if "OK" not in sub.ndp_request(sub.ndi_name, sid, paddr, pid, "aabbcc",
                                   csid=csid, password=password):
        raise Exception("NDP request failed")
    return pid, sid, paddr, saddr

def nan_dp_accept(pub, sub, ev, pid, saddr, csid=None, password=None):
    if ev is None:
        raise Exception("NAN-NDP-REQUEST not seen")
    vals = split_nan_event(ev)
    if "OK" not in pub.ndp_response("accept", saddr, ndi=pub.ndi_name,
                                    ndp_id=vals['ndp_id'],
                                    init_ndi=vals['init_ndi'], handle=pid,
                                    ssi="ddeeff", csid=csid,
                                    password=password):
        raise Exception("NDP response failed")

def nan_dp_connected(*devs):
    for dev in devs:
        ev = dev.wpas.wait_event(["NAN-NDP-CONNECTED",
                                  "NAN-NDP-DISCONNECTED"], timeout=5)
        if ev is None or "NAN-NDP-CONNECTED" not in ev:
            raise Exception(f"NDP not connected on {dev.ifname}: {ev}")

def run_nan_dp_forged_response(forge):
    """Process a modified Data Path Response before the valid one"""
    forged = []

    def modify(frame):
        if forged or not nan_is_naf(frame, NAF_DP_RESPONSE):
            return None
        bad = forge(frame)
        forged.append(bad)
        return [bad, frame]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        nan_hold_frames(sub, False)
        pid, sid, paddr, saddr = nan_dp_setup(pub, sub, csid=1,
                                              password="NAN")
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], lambda frame: None)
        nan_hold_frames(pub, False)
        nan_hold_frames(sub)
        nan_dp_accept(pub, sub, ev, pid, saddr, csid=1, password="NAN")
        ev = nan_filter(sub, ["NAN-NDP-CONNECTED", "NAN-NDP-DISCONNECTED"],
                        modify)
        nan_hold_frames(sub, False)
        if not forged:
            raise Exception("Data Path Response not seen")
        if ev is None or "NAN-NDP-CONNECTED" not in ev:
            raise Exception(f"NDP not connected on subscriber: {ev}")
        nan_dp_connected(pub)
        _nan_test_connectivity(pub, sub)

@country_US
def test_nan_dp_forged_response(dev, apdev, params):
    """NAN DP and a forged Data Path Response before the valid one"""
    def forge(frame):
        pos, alen = nan_attr(frame, ATTR_SKDA)
        bad = bytearray(frame)
        # Key MIC in the EAPOL-Key descriptor
        bad[pos + 1 + 77] ^= 0x01
        return bad

    run_nan_dp_forged_response(forge)

@country_US
def test_nan_dp_malformed_response(dev, apdev, params):
    """NAN DP and a malformed Data Path Response before the valid one"""
    def forge(frame):
        pos, alen = nan_attr(frame, ATTR_NDP_EXT)
        # An extra octet that is not a valid TLV at the end of the NDPE
        bad = frame[:pos + alen] + b"\x00" + frame[pos + alen:]
        bad[pos - 2:pos] = struct.pack("<H", alen + 1)
        return bad

    run_nan_dp_forged_response(forge)

@country_US
def test_nan_dp_early_confirm(dev, apdev, params):
    """NAN DP and Data Path Confirm before the request has been accepted"""
    seen = []

    def modify(frame):
        if nan_is_naf(frame, NAF_DP_REQUEST):
            seen.append(frame)
        return None

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        pid, sid, paddr, saddr = nan_dp_setup(pub, sub)
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], modify)
        if ev is None or not seen:
            raise Exception("NAN-NDP-REQUEST not seen")

        confirm = bytearray(seen[0])
        confirm[30] = NAF_DP_CONFIRM
        for attr_id in (ATTR_NDP, ATTR_NDP_EXT, ATTR_NDL):
            attr = nan_attr(confirm, attr_id)
            if attr:
                # Type Confirm, Status Accepted
                confirm[attr[0] + 1] = 0x12
        nan_process_frame(pub, 2437, confirm)
        nan_hold_frames(pub, False)

        ev2 = pub.wpas.wait_event(["NAN-NDP-CONNECTED",
                                   "NAN-NDP-DISCONNECTED"], timeout=0.5)
        if ev2 is not None:
            raise Exception("Data Path Confirm processed: " + ev2)
        nan_dp_accept(pub, sub, ev, pid, saddr)
        nan_dp_connected(pub, sub)

@country_US
def test_nan_dp_invalid_request(dev, apdev, params):
    """NAN DP and an invalid Data Path Request before the valid one"""
    seen = []

    def modify(frame):
        if seen or not nan_is_naf(frame, NAF_DP_REQUEST):
            return None
        pos, alen = nan_attr(frame, ATTR_SKDA)
        bad = bytearray(frame)
        # Clear the Key Information field of the EAPOL-Key descriptor
        bad[pos + 2] = 0
        bad[pos + 3] = 0
        seen.append(bad)
        return [bad, frame]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        pid, sid, paddr, saddr = nan_dp_setup(pub, sub, csid=1,
                                              password="NAN")
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], modify)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Data Path Request not seen")
        nan_dp_accept(pub, sub, ev, pid, saddr, csid=1, password="NAN")
        nan_dp_connected(pub, sub)

@country_US
def test_nan_dp_type_mismatch(dev, apdev, params):
    """NAN DP and a Data Path Request in another NAF subtype"""
    seen = []

    def modify(frame):
        if seen or not nan_is_naf(frame, NAF_DP_REQUEST):
            return None
        bad = bytearray(frame)
        bad[30] = NAF_DP_CONFIRM
        seen.append(bad)
        return [bad]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        nan_dp_setup(pub, sub)
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], modify, timeout=2)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Data Path Request not seen")
        if ev is not None:
            raise Exception("Request in Data Path Confirm frame accepted")

@country_US
def test_nan_dp_truncated_elements(dev, apdev, params):
    """NAN DP with truncated elements in the Element Container attribute"""
    seen = []

    def modify(frame):
        if not nan_is_naf(frame, NAF_DP_REQUEST):
            return None
        attr = nan_attr(frame, ATTR_ELEM_CONTAINER)
        if not attr:
            raise Exception("No Element Container attribute")
        pos, alen = attr
        # HT Capabilities and VHT Capabilities with a single octet
        elems = bytes.fromhex("2d01efbf01b1")
        body = frame[pos:pos + 1] + elems
        bad = frame[:pos - 3] + frame[pos + alen:] + \
            struct.pack("<BH", ATTR_ELEM_CONTAINER, len(body)) + body
        seen.append(bad)
        return [bad]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        pid, sid, paddr, saddr = nan_dp_setup(pub, sub)
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], modify)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Data Path Request not seen")
        nan_dp_accept(pub, sub, ev, pid, saddr)
        # The peer station cannot be added without its capabilities
        ev = pub.wpas.wait_event(["NAN-NDP-CONNECTED",
                                  "NAN-NDP-DISCONNECTED"], timeout=5)
        if ev is None:
            raise Exception("No result for the NDP setup")
        if "PONG" not in pub.wpas.request("PING"):
            raise Exception("PING failed")

@country_US
def test_nan_dp_unprotected_request_paired(dev, apdev, params):
    """NAN DP and an unprotected Data Path Request from a paired peer"""
    seen = []

    def modify(frame):
        if not nan_is_naf(frame, NAF_DP_REQUEST):
            return None
        if not nan_action(frame)[0]:
            raise Exception("Data Path Request not protected")
        bad = nan_unprotected_group(frame)
        seen.append(bad)
        return [bad]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0", "ndi0") as pub, \
         NanDevice(wpas2, "nan1", "ndi1") as sub:
        for nan in (pub, sub):
            _nan_schedule_config(nan, (2437, "0e000000"))
        pid = pub.publish("test_service", ssi="aabbccdd", unsolicited=0,
                          pbm=0x1, data_path=True)
        sid = sub.subscribe("test_service", ssi="ddbbccaa")
        if sub.wpas.wait_event(["NAN-DISCOVERY-RESULT"], timeout=2) is None:
            raise Exception("NAN-DISCOVERY-RESULT not seen")
        if pub.wpas.wait_event(["NAN-REPLIED"], timeout=2) is None:
            raise Exception("NAN-REPLIED not seen")
        paddr = pub.wpas.own_addr()
        pmk = run_nan_pairing(sub, pub, pid, sid, "SAE", "password123")

        nan_hold_frames(pub)
        if "OK" not in sub.ndp_request(sub.ndi_name, sid, paddr, pid, "aabbcc",
                                       csid=1, pmk=pmk):
            raise Exception("NDP request failed")
        ev = nan_filter(pub, ["NAN-NDP-REQUEST"], modify, timeout=2)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Data Path Request not seen")
        if ev is not None:
            raise Exception("Unprotected Data Path Request processed")

def run_nan_pairing_auth_modify(nan_rx, pub, sub, event, modify):
    """Pair the devices with frames received by nan_rx processed in modify()"""
    for nan in (pub, sub):
        # Keep alive would keep the NMI station and the NM-TK in place
        nan.set("default_ka", "0")
        _nan_schedule_config(nan, (2437, "0e000000"))
    pid, sid, paddr, saddr = nan_sync_discovery(pub, sub, "test_service",
                                                pssi="aabbccdd",
                                                sssi="ddbbccaa",
                                                unsolicited=0)
    nan_hold_frames(nan_rx)
    for nan, peer, resp in ((pub, sub, True), (sub, pub, False)):
        nan.pairing_request(peer, sid, pid, "SAE", responder=resp,
                            password="password123")
    ev = nan_filter(nan_rx, [event], modify)
    nan_hold_frames(nan_rx, False)
    if ev is None:
        raise Exception(event + " not seen")
    return pid, sid, saddr, ev

def run_nan_pairing_replayed_auth1(npk_caching):
    """Reject a new pairing request after having completed pairing"""
    auth = {}

    def modify(frame):
        seq = nan_auth_seq(frame)
        if seq:
            auth[seq] = bytearray(frame)
        return None

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        if npk_caching:
            for nan in (pub, sub):
                nan.set("npk_caching", "1")
                nan.set("pairing_verification", "1")
        event = "NAN-NIK-RECEIVED" if npk_caching else "NAN-PAIRING-STATUS"
        pid, sid, saddr, ev = run_nan_pairing_auth_modify(pub, pub, sub, event,
                                                          modify)
        if not npk_caching and "status=success" not in ev:
            raise Exception("Pairing failed on publisher")
        ev = sub.wpas.wait_event([event], timeout=5)
        if ev is None:
            raise Exception(event + " not seen on subscriber")
        if not npk_caching and "status=success" not in ev:
            raise Exception("Pairing failed on subscriber")
        nan_check_followup(pub, sub, pid, sid)

        nan_hold_frames(pub)
        nan_process_frame(pub, 2437, auth[1])
        nan_hold_frames(pub, False)

        ev = pub.wpas.wait_event(["NAN-PAIRING-STATUS",
                                  "NAN-PAIRING-REQUEST"], timeout=0.5)
        if ev is None or "NAN-PAIRING-REQUEST" not in ev:
            raise Exception(f"New pairing request not indicated: {ev}")
        if "OK" not in pub.pair_abort(saddr):
            raise Exception("NAN_PAIR_ABORT failed")
        # Wait for the TX status of the possible rejection
        time.sleep(0.1)

        # The existing pairing has to remain valid
        nan_check_followup(pub, sub, pid, sid)

def run_nan_pairing_forged_auth(forge, initiator=False, new_request=False):
    """Forged PASN frame between completed pairing and the NIK exchange"""
    auth = {}
    done = []

    def modify(frame):
        seq = nan_auth_seq(frame)
        if seq:
            auth[seq] = bytearray(frame)
        if done or not nan_is_sdf(frame) or not nan_attr(frame, ATTR_SKDA):
            return None
        done.append(True)
        return [forge(auth), frame]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        for nan in (pub, sub):
            nan.set("npk_caching", "1")
            nan.set("pairing_verification", "1")
        pid, sid, saddr, _ = run_nan_pairing_auth_modify(
            sub if initiator else pub, pub, sub, "NAN-NIK-RECEIVED", modify)
        if not done:
            raise Exception("Follow-up frame with NIK not seen")
        if new_request:
            # The indicated request can be rejected after the NIK exchange
            if "OK" not in pub.pair_abort(saddr):
                raise Exception("NAN_PAIR_ABORT failed")
            time.sleep(0.1)
        nan_check_followup(pub, sub, pid, sid)

def test_nan_pairing_forged_auth3(dev, apdev, params):
    """NAN pairing and invalid PASN frame 3 after completed pairing"""
    def forge(auth):
        frame = auth[3]
        frame[-1] ^= 0x01
        return frame

    run_nan_pairing_forged_auth(forge)

def test_nan_pairing_forged_auth2(dev, apdev, params):
    """NAN pairing and unexpected PASN frame 2 after completed pairing"""
    def forge(auth):
        frame = auth[2]
        # Status code: unspecified failure
        frame[28] = 1
        return frame

    run_nan_pairing_forged_auth(forge, initiator=True)

def test_nan_pairing_forged_auth1(dev, apdev, params):
    """NAN pairing and repeated PASN frame 1 after completed pairing"""
    run_nan_pairing_forged_auth(lambda auth: auth[1], new_request=True)

def test_nan_pairing_replayed_auth1(dev, apdev, params):
    """NAN pairing and rejected PASN frame 1 after completed pairing"""
    run_nan_pairing_replayed_auth1(npk_caching=False)

def test_nan_pairing_replayed_auth1_nik(dev, apdev, params):
    """NAN pairing and rejected PASN frame 1 after completed NIK exchange"""
    run_nan_pairing_replayed_auth1(npk_caching=True)

def test_nan_pairing_forged_nik_followup(dev, apdev, params):
    """NAN pairing and a forged Follow-up frame during the NIK exchange"""
    seen = []

    def modify(frame):
        if seen or not nan_is_sdf(frame):
            return None
        attr = nan_attr(frame, ATTR_SKDA)
        if not attr:
            return None
        pos, alen = attr
        bad = bytearray(frame)
        for i in range(alen - 24, alen):
            bad[pos + i] ^= 0xff
        bad = nan_unprotected_group(bad)
        seen.append(bad)
        return [bad, frame]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        for nan in (pub, sub):
            nan.set("npk_caching", "1")
            nan.set("pairing_verification", "1")
            _nan_schedule_config(nan, (2437, "0e000000"))
        pid, sid, paddr, saddr = nan_sync_discovery(pub, sub, "test_service",
                                                    pssi="aabbccdd",
                                                    sssi="ddbbccaa",
                                                    unsolicited=0)
        nan_hold_frames(pub)
        for nan, peer, resp in ((pub, sub, True), (sub, pub, False)):
            nan.pairing_request(peer, sid, pid, "SAE", responder=resp,
                                password="password123")
        ev = nan_filter(pub, ["NAN-NIK-RECEIVED"], modify)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Follow-up frame with NIK not seen")
        if ev is None:
            raise Exception("NIK not received")
        nan_check_followup(pub, sub, pid, sid)

def test_nan_pairing_many_peers(dev, apdev, params):
    """NAN pairing maintained when receiving frames from many devices"""
    seen = []

    def modify(frame):
        if nan_is_sdf(frame):
            seen.append(frame)
        return None

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        for nan in (pub, sub):
            _nan_schedule_config(nan, (2437, "0e000000"))
        nan_hold_frames(pub)
        pid = pub.publish("test_service", ssi="aabbccdd", unsolicited=0)
        sid = sub.subscribe("test_service", ssi="ddbbccaa")
        ev = nan_filter(pub, ["NAN-REPLIED"], modify)
        nan_hold_frames(pub, False)
        if ev is None:
            raise Exception("NAN-REPLIED not seen")
        if sub.wpas.wait_event(["NAN-DISCOVERY-RESULT"], timeout=2) is None:
            raise Exception("NAN-DISCOVERY-RESULT not seen")
        run_nan_pairing(sub, pub, pid, sid, "SAE", "password123")
        nan_check_followup(pub, sub, pid, sid)

        nan_hold_frames(pub)
        frame = seen[-1]
        for i in range(40):
            frame[10:16] = struct.pack(">HI", 0x0200, i + 1)
            nan_process_frame(pub, 2437, frame)
        nan_hold_frames(pub, False)
        nan_check_followup(pub, sub, pid, sid)

def test_nan_bootstrap_comeback_without_method(dev, apdev, params):
    """NAN bootstrap comeback request without a method"""
    seen = []

    def modify(frame):
        attr = nan_attr(frame, ATTR_NPBA) if nan_is_sdf(frame) else None
        if not attr:
            return None
        pos, alen = attr
        # Request with Status Comeback
        if frame[pos + 1] != 0x21:
            return None
        frame[pos + alen - 2:pos + alen] = b"\x00\x00"
        seen.append(frame)
        return [frame]

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        pid, sid, paddr, saddr = nan_pre_bootstrap(pub, sub, pmb=0x4)
        nan_hold_frames(pub)
        sub.bootstrap(paddr, sid, pid, 0x40)
        if nan_filter(pub, ["NAN-BOOTSTRAP-REQUEST"], modify) is None:
            raise Exception("NAN-BOOTSTRAP-REQUEST not seen")
        ev = nan_filter(pub, ["NAN-BOOTSTRAP-SUCCESS"], modify, timeout=3)
        nan_hold_frames(pub, False)
        if not seen:
            raise Exception("Comeback request not seen")
        if ev is not None:
            raise Exception("Bootstrapping accepted without authorization")

def test_nan_pkbst_other_method_not_accepted(dev, apdev):
    """NAN PKBST peer requesting another bootstrapping method"""
    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        method = 1
        pkbst_config(pub, method, self_pkr=PKR_A, self_isk=ISK_A,
                     peer_pkr=PKR_B)
        pkbst_config(sub, method, self_pkr=PKR_B, self_isk=ISK_B,
                     peer_pkr=PKR_A)
        paddr = pub.wpas.own_addr()
        pid = pub.publish("test_service", ssi="aabbccdd", unsolicited=0,
                          pbm=0x4, extended_pbm=method)
        sid = sub.subscribe("test_service", ssi="ddbbccaa",
                            extended_pbm=method)
        if sub.wpas.wait_event(["NAN-DISCOVERY-RESULT"], timeout=2) is None:
            raise Exception("NAN-DISCOVERY-RESULT not seen")
        if pub.wpas.wait_event(["NAN-REPLIED"], timeout=2) is None:
            raise Exception("NAN-REPLIED not seen")

        sub.bootstrap(paddr, sid, pid, 0x40)
        ev = pub.wpas.wait_event(["NAN-BOOTSTRAP-REQUEST",
                                  "NAN-BOOTSTRAP-SUCCESS"], timeout=2)
        if ev is None:
            raise Exception("No bootstrapping event")
        if "NAN-BOOTSTRAP-REQUEST" not in ev:
            raise Exception("Bootstrapping accepted without authorization")

def test_nan_subscribe_invalid_srf(dev, apdev, params):
    """NAN subscribe with invalid SRF MAC address list"""
    with hwsim_nan_radios(count=1) as [wpas1], \
         NanDevice(wpas1, "nan0") as nan:
        for val in ("zz", "0", "0011223344", "00112233445q"):
            res = nan.wpas.request("NAN_SUBSCRIBE service_name=test sync=1 active=1 srf_include=1 srf_mac_list=" + val)
            if "FAIL" not in res:
                raise Exception(f"Invalid srf_mac_list={val} accepted")
        if "PONG" not in nan.wpas.request("PING"):
            raise Exception("PING failed")

def test_nan_usd_followup_pairing_attrs(dev, apdev):
    """NAN USD Follow-up with pairing attributes when NAN is not supported"""
    check_nan_usd_capab(dev[0])
    res = dev[0].request("NAN_PUBLISH service_name=_test srv_proto_type=2 ssi=6677 ttl=10")
    if "FAIL" in res:
        raise Exception("NAN_PUBLISH failed")
    service_id = hashlib.sha256(b"_test").digest()[0:6]
    pid = int(res)
    addr = binascii.unhexlify(dev[0].own_addr().replace(':', ''))
    hdr = b"\xd0\x00\x00\x00" + addr + b"\x02\x00\x00\x00\x00\x01" + \
        b"\x50\x6f\x9a\x01\x00\x00" + b"\x00\x00" + \
        b"\x04\x09\x50\x6f\x9a\x13"
    # Follow-up with Service Info
    sda = service_id + struct.pack("BBB", 1, pid, 0x12) + b"\x02\xaa\xbb"
    npba = b"\x01\x01\x00\x01\x00"
    skda = b"\x01" + 95 * b"\x00"
    if "OK" not in dev[0].request("SET ext_mgmt_frame_handling 1"):
        raise Exception("Could not set ext_mgmt_frame_handling")
    try:
        for attr_id, body in ((ATTR_NPBA, npba), (ATTR_SKDA, skda)):
            frame = hdr
            for i, b in ((ATTR_SDA, sda), (attr_id, body)):
                frame += struct.pack("<BH", i, len(b)) + b
            res = dev[0].request("MGMT_RX_PROCESS freq=2437 datarate=0 ssi_signal=-30 frame=" + frame.hex())
            if "OK" not in res:
                raise Exception("MGMT_RX_PROCESS failed")
            if "PONG" not in dev[0].request("PING"):
                raise Exception("PING failed")
    finally:
        dev[0].request("SET ext_mgmt_frame_handling 0")
    dev[0].request("NAN_CANCEL_PUBLISH publish_id=%d" % pid)

def nan_mark_non_cluster(nan, cmd, sdf):
    """Process an SDF that has A3 from another cluster"""
    # Only services that are not bound to a cluster accept the frame. Block the
    # listen operations of the service since the devices would not be able to
    # receive the PASN frames during those.
    if "FAIL" in nan.wpas.request("RADIO_WORK add block-listen timeout=30"):
        raise Exception("RADIO_WORK add failed")
    if nan.wpas.wait_event(["EXT-RADIO-WORK-START"], timeout=2) is None:
        raise Exception("Radio work not started")
    res = nan.wpas.request(cmd + " service_name=test_service")
    if "FAIL" in res:
        raise Exception("Could not add unsynchronized service")
    sdf = bytearray(sdf)
    sdf[20:22] = b"\xfe\xfe"
    # Requestor Instance ID that is not for a specific service
    sda = nan_attr(sdf, ATTR_SDA)
    sdf[sda[0] + 7] = 0
    nan_hold_frames(nan)
    nan_process_frame(nan, 2437, sdf)
    nan_hold_frames(nan, False)

def test_nan_pairing_non_cluster(dev, apdev, params):
    """NAN pairing with a password and a peer not in the same cluster"""
    run_nan_pairing_non_cluster("SAE", password="password123")

def test_nan_pairing_non_cluster_opportunistic(dev, apdev, params):
    """NAN opportunistic pairing with a peer not in the same cluster"""
    run_nan_pairing_non_cluster("PASN")

def run_nan_pairing_non_cluster(auth, password=None):
    sdf = {}

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        for nan in (pub, sub):
            nan.set("npk_caching", "1")
            nan.set("pairing_verification", "1")
            _nan_schedule_config(nan, (2437, "0e000000"))
            nan_hold_frames(nan)
        pid = pub.publish("test_service", ssi="aabbccdd", unsolicited=0)
        sid = sub.subscribe("test_service", ssi="ddbbccaa")
        for nan, event in ((pub, "NAN-REPLIED"),
                           (sub, "NAN-DISCOVERY-RESULT")):
            def modify(frame):
                if nan_is_sdf(frame):
                    sdf[nan] = bytes(frame)
                return None
            if nan_filter(nan, [event], modify) is None:
                raise Exception(event + " not seen")
            nan_hold_frames(nan, False)
        nan_mark_non_cluster(pub, "NAN_PUBLISH unsolicited=0", sdf[pub])
        nan_mark_non_cluster(sub, "NAN_SUBSCRIBE", sdf[sub])

        for nan, peer, resp in ((pub, sub, True), (sub, pub, False)):
            nan.pairing_request(peer, sid, pid, auth, responder=resp,
                                password=password)
        pmk = []
        for nan in (pub, sub):
            ev = nan.wpas.wait_event(["NAN-NIK-RECEIVED"], timeout=5)
            if ev is None:
                raise Exception(f"NIK not received on {nan.ifname}")
            pmk.append(split_nan_event(ev)['pmk'])
        if pmk[0] != pmk[1]:
            raise Exception("NPK mismatch")
        # The default PASN PMK is "PMKz" padded with zeros
        if pmk[0].startswith("504d4b7a00000000"):
            raise Exception("Default PASN PMK stored as the NPK")

def test_nan_pkbst_mutual_downgrade(dev, apdev):
    """NAN PKBST mutual mode and PKBST methods changed during pairing"""
    sdf = []
    done = []

    def modify(frame):
        if nan_is_sdf(frame) and not sdf:
            # PBEA without any extended bootstrapping methods
            pbea = struct.pack("<BHBH", ATTR_PBEA, 3, 0x01, 0)
            sdf.append(nan_unprotected_group(frame) + pbea)
        if nan_auth_seq(frame) == 3 and sdf and not done:
            done.append(True)
            return [sdf[0], frame]
        return None

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        method = 2
        pkbst_config(pub, method, self_pkr=PKR_A, self_isk=ISK_A,
                     peer_pkr=PKR_B)
        # The subscriber does not have the private key of its record
        pkbst_config(sub, method, self_pkr=PKR_B, self_isk=ISK_A,
                     peer_pkr=PKR_A)
        pid, sid = pkbst_discover_bootstrap(pub, sub, method)

        nan_hold_frames(pub)
        sub.subscribe("other_service", active=1, extended_pbm=method)
        end = time.monotonic() + 3
        while not sdf and time.monotonic() < end:
            nan_filter(pub, ["NAN-REPLIED"], modify, timeout=0.6)
        if not sdf:
            raise Exception("SDF not seen")
        pub.pairing_request(sub, sid, pid, "SAE", responder=True,
                            password="unused")
        sub.pairing_request(pub, sid, pid, "SAE", password="unused")
        ev = nan_filter(pub, ["NAN-PAIRING-STATUS"], modify)
        nan_hold_frames(pub, False)
        if not done:
            raise Exception("PASN frame 3 not seen")
        if ev is None:
            raise Exception("Pairing result not seen")
        if "status=success" in ev:
            raise Exception("Pairing completed without the private key")

def test_nan_pkbst_mode_changed(dev, apdev):
    """NAN PKBST mode changed by an unprotected frame during pairing"""
    sdf = []
    done = []

    def modify(frame):
        if nan_is_sdf(frame) and not sdf:
            # PBEA without any extended bootstrapping methods
            pbea = struct.pack("<BHBH", ATTR_PBEA, 3, 0x01, 0)
            sdf.append(nan_unprotected_group(frame) + pbea)
        if nan_auth_seq(frame) == 2 and sdf and not done:
            done.append(True)
            return [sdf[0], frame]
        return None

    with hwsim_nan_radios() as (wpas1, wpas2), \
         NanDevice(wpas1, "nan0") as pub, NanDevice(wpas2, "nan1") as sub:
        method = 2
        for nan in (pub, sub):
            nan.set("npk_caching", "1")
            nan.set("pairing_verification", "1")
        pkbst_config(pub, method, self_pkr=PKR_A, self_isk=ISK_A,
                     peer_pkr=PKR_B)
        pkbst_config(sub, method, self_pkr=PKR_B, self_isk=ISK_B,
                     peer_pkr=PKR_A)
        pid, sid = pkbst_discover_bootstrap(pub, sub, method)

        nan_hold_frames(sub)
        pub.publish("other_service", extended_pbm=method)
        end = time.monotonic() + 3
        while not sdf and time.monotonic() < end:
            nan_filter(sub, ["NAN-DISCOVERY-RESULT"], modify, timeout=0.6)
        if not sdf:
            raise Exception("SDF not seen")
        pub.pairing_request(sub, sid, pid, "SAE", responder=True,
                            password="unused")
        sub.pairing_request(pub, sid, pid, "SAE", password="unused")
        ev = nan_filter(sub, ["NAN-PAIRING-STATUS"], modify)
        nan_hold_frames(sub, False)
        if not done:
            raise Exception("PASN frame 2 not seen")
        if ev is None or "status=success" not in ev:
            raise Exception(f"Pairing failed on subscriber: {ev}")
        ev = pub.wpas.wait_event(["NAN-PAIRING-STATUS"], timeout=5)
        if ev is None or "status=success" not in ev:
            raise Exception(f"Pairing failed on publisher: {ev}")

        # NIKs are not exchanged when using PKBST
        if pub.wpas.wait_event(["NAN-NIK-RECEIVED"], timeout=2) is not None:
            raise Exception("NIK sent after PKBST pairing")
