#
# 802.11 frame helpers for frame relay handling
#
# Copyright (C) 2026 Intel Corporation
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.
#

import struct

IEEE80211_FCTL_RETRY = 0x0800
IEEE80211_FCTL_PM = 0x1000
IEEE80211_FCTL_MOREDATA = 0x2000
IEEE80211_FCTL_PROTECTED = 0x4000
IEEE80211_FCTL_FTYPE = 0x000c
IEEE80211_FTYPE_MGMT = 0x0000

STYPE_ASSOC_REQ = 0
STYPE_ASSOC_RESP = 1
STYPE_REASSOC_RESP = 3
STYPE_PROBE_RESP = 5
STYPE_BEACON = 8
STYPE_DEAUTH = 12

MGMT_HDR_LEN = 24

WLAN_EID_EXTENSION = 255

def frame_fc(frame):
    return struct.unpack_from('<H', frame, 0)[0]

def is_ftype_mgmt(frame):
    return (frame_fc(frame) & IEEE80211_FCTL_FTYPE) == IEEE80211_FTYPE_MGMT

def mgmt_subtype(frame):
    return (frame_fc(frame) >> 4) & 0xf

def is_mgmt_subtype(frame, stype):
    return is_ftype_mgmt(frame) and mgmt_subtype(frame) == stype

def is_beacon(frame):
    return is_mgmt_subtype(frame, STYPE_BEACON)

def is_protected_mgmt(frame):
    if len(frame) < MGMT_HDR_LEN:
        return False
    return is_ftype_mgmt(frame) and bool(frame_fc(frame) & IEEE80211_FCTL_PROTECTED)

def is_protected_deauth(frame):
    return is_protected_mgmt(frame) and is_mgmt_subtype(frame, STYPE_DEAUTH)

def ies_start_offset(frame):
    """Byte offset of the IE section for beacon/probe-resp/assoc-resp."""
    stype = mgmt_subtype(frame)
    if stype in (STYPE_BEACON, STYPE_PROBE_RESP):
        return 24 + 12  # timestamp(8) + beacon_interval(2) + capab(2)
    if stype in (STYPE_ASSOC_RESP, STYPE_REASSOC_RESP):
        return 24 + 6  # capab(2) + status(2) + aid(2)
    raise ValueError("unsupported mgmt subtype %d for IE parsing" % stype)

def iter_elements(buf, start=0):
    """Yield (eid, ext_id_or_None, elem_start, payload_off, payload_len)."""
    i = start
    while i + 2 <= len(buf):
        eid = buf[i]
        elen = buf[i + 1]
        if i + 2 + elen > len(buf):
            break
        payload_off = i + 2
        payload_len = elen
        ext_id = None
        if eid == WLAN_EID_EXTENSION and elen >= 1:
            ext_id = buf[payload_off]
            payload_off += 1
            payload_len -= 1
        yield eid, ext_id, i, payload_off, payload_len
        i += 2 + elen

def find_element(buf, start, eid, ext_id=None):
    for e, x, elem_start, payload_off, payload_len in iter_elements(buf, start):
        if e == eid and x == ext_id:
            elem_total_len = (payload_off + payload_len) - elem_start
            return elem_start, elem_total_len, payload_off, payload_len
    return None

def build_element(payload, eid=None, ext_id=None):
    if ext_id is None:
        return struct.pack('BB', eid, len(payload)) + payload
    return struct.pack('BBB', WLAN_EID_EXTENSION, 1 + len(payload), ext_id) + payload

def client_addr(frame):
    addr1, addr2, bssid = frame[4:10], frame[10:16], frame[16:22]
    return addr1 if addr2 == bssid else addr2

def masked_fc_aad(frame, extra_mask=0):
    fc = frame_fc(frame)
    masked_fc = (fc & ~(IEEE80211_FCTL_RETRY | IEEE80211_FCTL_PM |
                        IEEE80211_FCTL_MOREDATA)) | extra_mask
    return struct.pack('<H', masked_fc) + frame[4:22]

class ProtectedFrame:
    @classmethod
    def match(cls, src, freq, frame):
        return frame if is_protected_mgmt(frame) else None
