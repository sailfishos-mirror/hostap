#
# GCMP-256 protected management frame crypto (relay layer)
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
from .frame import (IEEE80211_FCTL_PROTECTED, MGMT_HDR_LEN, is_protected_mgmt,
                    masked_fc_aad, client_addr)
from .ccmp import sta_tk_getter

GCMP_HDR_LEN = 8
GCMP_MIC_LEN = 16

def _mgmt_aad_nonce(frame):
    aad = masked_fc_aad(frame, extra_mask=IEEE80211_FCTL_PROTECTED)
    aad += bytes([frame[22] & 0x0f, 0])

    gcmp_hdr = frame[MGMT_HDR_LEN:MGMT_HDR_LEN + GCMP_HDR_LEN]
    pn = bytes([gcmp_hdr[7], gcmp_hdr[6], gcmp_hdr[5], gcmp_hdr[4],
               gcmp_hdr[1], gcmp_hdr[0]])
    return aad, frame[10:16] + pn

def gcmp_decrypt_mgmt(frame, tk):
    aad, nonce = _mgmt_aad_nonce(frame)

    body_start = MGMT_HDR_LEN + GCMP_HDR_LEN
    ciphertext = frame[body_start:len(frame) - GCMP_MIC_LEN]
    mic = frame[len(frame) - GCMP_MIC_LEN:]

    cipher = AES.new(tk, AES.MODE_GCM, nonce=nonce, mac_len=GCMP_MIC_LEN)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, mic)

def gcmp_encrypt_mgmt(frame, tk, body):
    aad, nonce = _mgmt_aad_nonce(frame)

    cipher = AES.new(tk, AES.MODE_GCM, nonce=nonce, mac_len=GCMP_MIC_LEN)
    cipher.update(aad)
    ciphertext, mic = cipher.encrypt_and_digest(body)

    body_start = MGMT_HDR_LEN + GCMP_HDR_LEN
    return frame[:body_start] + ciphertext + mic

class ProtectedMgmtCrypto(RelayLayer):
    """
    Decrypt GCMP-256-protected management frames and pass them to
    the next layer unencrypted (but protected bit still set)

    get_tk: callable get_tk(client_addr) or hostapd instance
    """
    def __init__(self, upstream, get_tk):
        super().__init__(upstream)
        self._get_tk = get_tk if callable(get_tk) else \
            sta_tk_getter(get_tk, cipher="GCMP-256")

    def _run(self, src, freq, frame):
        if is_protected_mgmt(frame):
            tk = self._get_tk(client_addr(frame))
            if tk is not None:
                try:
                    body = gcmp_decrypt_mgmt(frame, tk)
                except (ValueError, IndexError):
                    body = None
                if body is not None:
                    clear_frame = frame[:MGMT_HDR_LEN] + body
                    out_frame = self._call_next(src, freq, clear_frame)
                    if out_frame is not None and is_protected_mgmt(out_frame):
                        return gcmp_encrypt_mgmt(frame, tk,
                                                 out_frame[MGMT_HDR_LEN:])
                    return out_frame
        return self._call_next(src, freq, frame)
