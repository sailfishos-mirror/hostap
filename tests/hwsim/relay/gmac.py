#
# BIP-GMAC-256 group management frame authentication (relay layer)
#
# Copyright (C) 2026 Intel Corporation
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.
#

try:
    from Cryptodome.Cipher import AES
except ImportError:
    from Crypto.Cipher import AES

from . import RelayLayer
from .frame import MGMT_HDR_LEN, is_beacon
from .bip import find_mme, bip_aad, group_key_getter

GMAC_MIC_LEN = 16

def bip_gmac_mic(key, frame):
    aad = bip_aad(frame)
    body = bytearray(frame[MGMT_HDR_LEN:])
    if is_beacon(frame):
        body[0:8] = b'\x00' * 8
    body[-GMAC_MIC_LEN:] = b'\x00' * GMAC_MIC_LEN

    mme = find_mme(frame, GMAC_MIC_LEN)
    ipn = mme[4:10]
    nonce = frame[10:16] + bytes(reversed(ipn))

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=GMAC_MIC_LEN)
    cipher.update(aad + bytes(body))
    _, mic = cipher.encrypt_and_digest(b'')
    return mic

def resign_frame(frame, key):
    if find_mme(frame, GMAC_MIC_LEN) is None:
        return frame
    return frame[:-GMAC_MIC_LEN] + bip_gmac_mic(key, frame)


class GroupMgmtSigner(RelayLayer):
    """
    Recalculate the MIC for a group-addressed frame after the inner
    layers have changed it.

    get_key: callable get_key(frame) or hostapd instance
    """

    def __init__(self, upstream, get_key):
        super().__init__(upstream)
        self._get_key = get_key if callable(get_key) else \
            group_key_getter(get_key)

    def _run(self, src, freq, frame):
        out_frame = self._call_next(src, freq, frame)
        if out_frame is None or find_mme(out_frame, GMAC_MIC_LEN) is None:
            return out_frame
        return self._resign(frame, out_frame)

    def _resign(self, old, frame):
        if frame == old:
            return frame
        key = self._get_key(frame)
        return resign_frame(frame, key) if key is not None else frame
