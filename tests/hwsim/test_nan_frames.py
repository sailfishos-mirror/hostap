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
