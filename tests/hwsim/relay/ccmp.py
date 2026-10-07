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

CCMP_HDR_LEN = 8

def _mgmt_aad_nonce(frame):
    aad = masked_fc_aad(frame, extra_mask=IEEE80211_FCTL_PROTECTED)
    aad += bytes([frame[22] & 0x0f, 0])

    ccmp_hdr = frame[MGMT_HDR_LEN:MGMT_HDR_LEN + CCMP_HDR_LEN]
    pn = bytes([ccmp_hdr[7], ccmp_hdr[6], ccmp_hdr[5], ccmp_hdr[4],
               ccmp_hdr[1], ccmp_hdr[0]])
    nonce = bytes([0x10]) + frame[10:16] + pn
    return aad, nonce

def ccmp_decrypt_mgmt(frame, tk, mic_len=8):
    aad, nonce = _mgmt_aad_nonce(frame)

    body_start = MGMT_HDR_LEN + CCMP_HDR_LEN
    ciphertext = frame[body_start:len(frame) - mic_len]
    mic = frame[len(frame) - mic_len:]

    cipher = AES.new(tk, AES.MODE_CCM, nonce=nonce, mac_len=mic_len)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, mic)

def ccmp_encrypt_mgmt(frame, tk, body, mic_len=8):
    aad, nonce = _mgmt_aad_nonce(frame)

    cipher = AES.new(tk, AES.MODE_CCM, nonce=nonce, mac_len=mic_len)
    cipher.update(aad)
    ciphertext, mic = cipher.encrypt_and_digest(body)

    body_start = MGMT_HDR_LEN + CCMP_HDR_LEN
    return frame[:body_start] + ciphertext + mic

def sta_tk_getter(hapd, cipher="CCMP"):
    def get_tk(addr):
        addr_str = addr.hex(':')

        # might be a link address, try to resolve it
        sta = hapd.get_link_sta(addr_str)
        resolved = sta.get('addr')
        if resolved and resolved != 'FAIL':
            addr_str = resolved

        ptksa = hapd.get_ptksa(addr_str, cipher)
        if ptksa is None:
            return None
        return bytes.fromhex(ptksa['tk'])
    return get_tk

class ProtectedMgmtCrypto(RelayLayer):
    """
    Decrypt CCMP-protected management frames and pass them to
    the next layer unencrypted (but protected bit still set)

    get_tk: callable get_tk(client_addr) or hostapd instance
    """
    def __init__(self, upstream, get_tk):
        super().__init__(upstream)
        self._get_tk = get_tk if callable(get_tk) else sta_tk_getter(get_tk)

    def _run(self, src, freq, frame):
        if is_protected_mgmt(frame):
            tk = self._get_tk(client_addr(frame))
            if tk is not None:
                try:
                    body = ccmp_decrypt_mgmt(frame, tk)
                except (ValueError, IndexError):
                    body = None
                if body is not None:
                    clear_frame = frame[:MGMT_HDR_LEN] + body
                    out_frame = self._call_next(src, freq, clear_frame)
                    if out_frame is not None and is_protected_mgmt(out_frame):
                        return ccmp_encrypt_mgmt(frame, tk,
                                                 out_frame[MGMT_HDR_LEN:])
                    return out_frame
        return self._call_next(src, freq, frame)
