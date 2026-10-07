#
# Copyright (C) 2026 Intel Corporation
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Hash import CMAC
except ImportError:
    from Crypto.Cipher import AES
    from Crypto.Hash import CMAC

from . import RelayLayer
from .frame import MGMT_HDR_LEN, is_beacon, masked_fc_aad

WLAN_EID_MME = 76

def find_mme(frame, mic_len=8):
    mme_len = 2 + 2 + 6 + mic_len
    if len(frame) < MGMT_HDR_LEN + mme_len:
        return None
    mme = frame[-mme_len:]
    if mme[0] != WLAN_EID_MME or mme[1] != mme_len - 2:
        return None
    return mme

def bip_aad(frame):
    return masked_fc_aad(frame)

def bip_cmac_mic(key, frame, mic_len=8):
    aad = bip_aad(frame)
    body = bytearray(frame[MGMT_HDR_LEN:])
    if is_beacon(frame):
        body[0:8] = b'\x00' * 8
    body[-mic_len:] = b'\x00' * mic_len

    c = CMAC.new(key, ciphermod=AES)
    c.update(aad + bytes(body))
    return c.digest()[:mic_len]

def resign_frame(frame, key):
    mme = find_mme(frame)
    if mme is None:
        return frame
    mic_len = len(mme) - (2 + 2 + 6)
    mic = bip_cmac_mic(key, frame, mic_len)
    return frame[:-mic_len] + mic

def group_key_getter(hapd):
    def get_key(frame):
        cmd = "GET_BIGTK" if is_beacon(frame) else "GET_IGTK"
        res = hapd.request(cmd)
        if res is None or "FAIL" in res:
            return None
        return bytes.fromhex(res.strip())
    return get_key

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
        if out_frame is None or find_mme(out_frame) is None:
            return out_frame
        return self._resign(frame, out_frame)

    def _resign(self, old, frame):
        if frame == old:
            return frame
        key = self._get_key(frame)
        return resign_frame(frame, key) if key is not None else frame
