# Test cases for MKA protocol details with a scripted peer
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()
import binascii
import os
import select
import socket
import struct
import subprocess
import time

import hostapd
import hwsim_utils
from wpasupplicant import WpaSupplicant
from utils import HwsimSkip, fail_test, wait_fail_trigger
from test_macsec import (add_veth, add_wpas_interfaces, cleanup_macsec,
                         cleanup_macsec_hostapd, log_ip_macsec, macsec_tx_an,
                         set_mka_eap_config, set_mka_psk_config,
                         wait_macsec_tx_an, wait_mka_done)

try:
    from cryptography.hazmat.primitives import cmac, keywrap
    from cryptography.hazmat.primitives.ciphers import algorithms
    from cryptography.hazmat.backends import default_backend
    crypto_imported = True
except ImportError:
    crypto_imported = False

ETH_P_PAE = 0x888e
PAE_GROUP_ADDR = binascii.unhexlify("0180c2000003")
MKA_ALGO_AGILITY = binascii.unhexlify("0080c201")
CS_GCM_AES_128 = binascii.unhexlify("0080c20001000001")
CS_GCM_AES_256 = binascii.unhexlify("0080c20001000002")
CAK = "000102030405060708090a0b0c0d0e0f"
CKN = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

MKA_LIVE_PEER_LIST = 1
MKA_POTENTIAL_PEER_LIST = 2
MKA_SAK_USE = 3
MKA_DISTRIBUTED_SAK = 4

def aes_cmac(key, data):
    c = cmac.CMAC(algorithms.AES(key), backend=default_backend())
    c.update(data)
    return c.finalize()

def mka_kdf(key, label, context, bits):
    res = b''
    for i in range((bits + 127) // 128):
        res += aes_cmac(key, struct.pack('B', i + 1) + label + b'\x00' +
                        context + struct.pack('>H', bits))
    return res[0:bits // 8]

def param_set(ptype, octet2, flags, body):
    pad = (4 - len(body) % 4) % 4
    return struct.pack('BBBB', ptype, octet2, flags | (len(body) >> 8),
                       len(body) & 0xff) + body + pad * b'\x00'

class MkaPeer:
    """Scripted MKA participant that knows the CAK"""
    def __init__(self, ifname, addr, port=1, priority=255, key_server=False,
                 cak=CAK, ckn=CKN):
        self.addr = binascii.unhexlify(addr.replace(':', ''))
        self.sci = self.addr + struct.pack('>H', port)
        self.priority = priority
        self.key_server = key_server
        cak = binascii.unhexlify(cak)
        self.ckn = binascii.unhexlify(ckn)
        keyid = self.ckn[0:16].ljust(16, b'\x00')
        self.kek = mka_kdf(cak, b"IEEE8021 KEK", keyid, 8 * len(cak))
        self.ick = mka_kdf(cak, b"IEEE8021 ICK", keyid, 8 * len(cak))
        self.mi = os.urandom(12)
        self.mn = 0
        self.peers = {}
        self.dist_saks = []
        self.last_tx = None
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                  socket.htons(ETH_P_PAE))
        self.sock.bind((ifname, ETH_P_PAE))
        SOL_PACKET = 263
        PACKET_ADD_MEMBERSHIP = 1
        PACKET_MR_MULTICAST = 0
        mreq = struct.pack('iHH8s', socket.if_nametoindex(ifname),
                           PACKET_MR_MULTICAST, 6, PAE_GROUP_ADDR)
        self.sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)

    def close(self):
        self.sock.close()

    def add_icv(self, frame):
        return frame + aes_cmac(self.ick, frame)

    def mkpdu(self, params=b'', live=None, mn=None):
        """Build an MKPDU; live = list of (MI, MN) tuples"""
        if mn is None:
            self.mn += 1
            mn = self.mn
        if live is None:
            live = [(mi, p['mn']) for mi, p in self.peers.items()]
        flags = 0x40 | (2 << 4)
        if self.key_server:
            flags |= 0x80
        basic = self.sci + self.mi + struct.pack('>I', mn)
        basic += MKA_ALGO_AGILITY + self.ckn
        body = param_set(1, self.priority, flags, basic)
        if live:
            peers = b''.join([mi + struct.pack('>I', m) for mi, m in live])
            body += param_set(MKA_LIVE_PEER_LIST, 0, 0, peers)
        body += params
        frame = PAE_GROUP_ADDR + self.addr + struct.pack('>H', ETH_P_PAE)
        frame += struct.pack('>BBH', 3, 5, len(body) + 16) + body
        return self.add_icv(frame)

    def send(self, params=b'', live=None, mn=None):
        self.last_tx = self.mkpdu(params, live, mn)
        self.sock.send(self.last_tx)

    def sak_use(self, lki=None, lan=0, ltx=True, lrx=True, llpn=1,
                delay_protect=False):
        """Build MACsec SAK Use; lki = (Key Server MI, KN)"""
        octet2 = lan << 6
        if ltx:
            octet2 |= 0x20
        if lrx:
            octet2 |= 0x10
        flags = 0x10 if delay_protect else 0
        body = lki[0] + struct.pack('>II', lki[1], llpn)
        body += 12 * b'\x00' + struct.pack('>II', 0, 1)
        return param_set(MKA_SAK_USE, octet2, flags, body)

    def dist_sak(self, kn, an, sak, cs=None, body_len=None):
        """Build Distributed SAK"""
        body = struct.pack('>I', kn)
        if cs:
            body += cs
        body += keywrap.aes_key_wrap(self.kek, sak, default_backend())
        if body_len:
            body = body[0:body_len]
        # Confidentiality offset 0
        return param_set(MKA_DISTRIBUTED_SAK, (an << 6) | (1 << 4), 0, body)

    def process(self, frame, dut):
        """Process a received frame; returns whether it was from DUT"""
        if frame[6:12] != dut or len(frame) < 18 + 32 or frame[15] != 5:
            return False
        length, = struct.unpack('>H', frame[16:18])
        frame = frame[0:18 + length]
        if aes_cmac(self.ick, frame[0:-16]) != frame[-16:]:
            raise Exception("Invalid ICV from DUT")
        body = frame[18:-16]
        blen = ((body[2] & 0x0f) << 8) | body[3]
        sci = body[4:12]
        mi = body[12:24]
        mn, = struct.unpack('>I', body[24:28])
        info = {'mn': mn, 'sci': sci, 'key_server': bool(body[2] & 0x80),
                'live': [], 'potential': [], 'sak_use': None}
        # Keep only the latest MI for the DUT
        self.peers = {mi: info}
        pos = 4 + ((blen + 3) & ~3)
        while len(body) - pos >= 4:
            ptype = body[pos]
            octet2 = body[pos + 1]
            blen = ((body[pos + 2] & 0x0f) << 8) | body[pos + 3]
            val = body[pos + 4:pos + 4 + blen]
            if ptype in [MKA_LIVE_PEER_LIST, MKA_POTENTIAL_PEER_LIST]:
                name = 'live' if ptype == MKA_LIVE_PEER_LIST else 'potential'
                info[name] = [val[i:i + 12] for i in range(0, blen, 16)]
            elif ptype == MKA_SAK_USE and blen >= 40:
                info['sak_use'] = {'lan': octet2 >> 6,
                                   'ltx': bool(octet2 & 0x20),
                                   'lrx': bool(octet2 & 0x10),
                                   'lki': (val[0:12],
                                           struct.unpack('>I', val[12:16])[0]),
                                   'oki': (val[20:32],
                                           struct.unpack('>I', val[32:36])[0])}
            elif ptype == MKA_DISTRIBUTED_SAK and blen >= 28:
                kn, = struct.unpack('>I', val[0:4])
                wrapped = val[4:] if blen == 28 else val[12:]
                sak = keywrap.aes_key_unwrap(self.kek, wrapped,
                                             default_backend())
                info['dist_sak'] = (mi, kn, octet2 >> 6, sak)
                if (mi, kn, octet2 >> 6, sak) not in self.dist_saks:
                    self.dist_saks.append((mi, kn, octet2 >> 6, sak))
            pos += 4 + ((blen + 3) & ~3)
        return True

    def dut_info(self):
        for info in self.peers.values():
            return info
        return None

def mka_run(dut, peers, timeout, cond=None, params=None):
    """Reply to each MKPDU from DUT with MKPDUs from all peers

    params is a function that returns additional parameter sets for a peer.
    Returns True if the condition was met.
    """
    if isinstance(dut, str):
        dut = binascii.unhexlify(dut.replace(':', ''))
    end = time.monotonic() + timeout
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            return False
        r, _, _ = select.select([p.sock for p in peers], [], [], remaining)
        for p in peers:
            if p.sock not in r:
                continue
            if p.process(p.sock.recv(2000), dut):
                p.send(params(p) if params else b'')
        if cond and cond():
            return True

def mka_send_all(peers, params=None):
    for p in peers:
        p.send(params(p) if params else b'')

def is_live(peer):
    info = peer.dut_info()
    return info is not None and peer.mi in info['live']

def mka_peer_mn(wpas, mi):
    """Get the stored MN for a peer from MIB"""
    mi = binascii.hexlify(mi).decode()
    match = False
    for line in wpas.request("MIB").splitlines():
        if line.startswith("ieee8021XKayMkaPeerListMI="):
            match = line.split('=', 1)[1] == mi
        if match and line.startswith("ieee8021XKayMkaPeerListMN="):
            return int(line.split('=', 1)[1])
    raise Exception("Peer not found from MIB")

def macsec_rx_sas(ifname):
    """Get receive SA state: dict of SCI: dict of AN: next PN"""
    out = subprocess.check_output(["ip", "macsec", "show", ifname]).decode()
    logger.info("ip macsec show:\n" + out)
    res = {}
    sci = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("RXSC:"):
            sci = line.split()[1].rstrip(',')
            res[sci] = {}
        elif sci and ": PN " in line:
            an, rest = line.split(':', 1)
            res[sci][int(an)] = int(rest.split()[1].rstrip(','))
    return res

def sci_str(peer):
    return binascii.hexlify(peer.sci).decode()

def add_veth_up():
    add_veth()
    for i in range(2):
        subprocess.check_call(["ip", "link", "set", "dev", "veth%d" % i, "up"])

def start_macsec_dut(mka_priority=None, **kwargs):
    if not crypto_imported:
        raise HwsimSkip("No cryptography python library available")
    add_veth_up()
    wpas = add_wpas_interfaces(count=1)[0]
    set_mka_psk_config(wpas, mka_priority=mka_priority, **kwargs)
    return wpas

def macsec_ifname(dev):
    return dev.get_driver_status_field("parent_ifname")

def wait_live(dut, peers, params=None):
    if not mka_run(dut, peers, 15,
                   lambda: all([is_live(p) for p in peers]), params):
        raise Exception("Peer did not become live")

def test_mka_reflected_mkpdu(dev, apdev, params):
    """MKA and MKPDUs reflected back to the transmitter"""
    sock = None
    try:
        add_veth()
        wpa = add_wpas_interfaces()
        for w in wpa:
            set_mka_psk_config(w)
        wait_mka_done(wpa)
        addr = binascii.unhexlify(wpa[0].own_addr().replace(':', ''))
        mi = [w.get_status_field("mi") for w in wpa]
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.htons(ETH_P_PAE))
        sock.bind(("veth1", ETH_P_PAE))
        sock.settimeout(5)
        for i in range(3):
            while True:
                frame = sock.recv(2000)
                if frame[6:12] == addr:
                    break
            sock.send(frame)
            time.sleep(0.1)
            if wpa[0].get_status_field("mi") != mi[0]:
                raise Exception("MI changed due to a reflected MKPDU")
        time.sleep(4)
        for i in range(2):
            if wpa[i].get_status_field("mi") != mi[i]:
                raise Exception("MI changed")
            if wpa[i].get_status_field("live_peers") != "1":
                raise Exception("Live peer lost")
        hwsim_utils.test_connectivity(wpa[0], wpa[1],
                                      ifname1=macsec_ifname(wpa[0]),
                                      ifname2=macsec_ifname(wpa[1]),
                                      send_len=1400)
    finally:
        if sock:
            sock.close()
        cleanup_macsec()

def test_mka_mn_in_live_peer_list(dev, apdev, params):
    """MKA and old MN for a peer in Live Peer List from another peer"""
    peers = []
    try:
        wpas = start_macsec_dut(mka_priority=1)
        peers = [MkaPeer("veth1", "02:00:00:00:01:01"),
                 MkaPeer("veth1", "02:00:00:00:01:02")]
        dut = wpas.own_addr()
        wait_live(dut, peers)
        peers[0].mn = 100
        peers[0].send()
        replay = peers[0].last_tx
        time.sleep(0.1)
        if mka_peer_mn(wpas, peers[0].mi) != 101:
            raise Exception("MN not updated")

        live = [(mi, p['mn']) for mi, p in peers[1].peers.items()]
        for mn in [50, 200]:
            peers[1].send(live=live + [(peers[0].mi, mn)])
            time.sleep(0.1)
            val = mka_peer_mn(wpas, peers[0].mi)
            if val != 101:
                raise Exception("MN changed to %d" % val)

        # A replayed MKPDU needs to be ignored, but the next one accepted
        peers[0].sock.send(replay)
        peers[0].send()
        time.sleep(0.1)
        if mka_peer_mn(wpas, peers[0].mi) != 102:
            raise Exception("Next MKPDU not accepted")
    finally:
        for p in peers:
            p.close()
        cleanup_macsec()

def run_mka_delay_protect(dut, get_ifname, peers, window=0):
    ks = peers[0]
    sak = os.urandom(16)
    ki = (ks.mi, 1)
    wait_live(dut, peers)
    llpn = {p: 1 for p in peers}

    def params(p):
        res = p.sak_use(ki, 0, llpn=llpn[p], delay_protect=True)
        if p == ks:
            res += p.dist_sak(1, 0, sak)
        return res

    mka_send_all(peers, params)
    if not mka_run(dut, peers, 10,
                   lambda: (ks.dut_info()['sak_use'] and
                            ks.dut_info()['sak_use']['lrx']), params):
        raise Exception("SAK not taken into use")
    ifname = get_ifname()
    for pn0, pn1 in [(1000, 1), (1000, 5000), (2000, 5000)]:
        llpn[peers[0]] = pn0
        llpn[peers[1]] = pn1
        mka_send_all(peers, params)
        time.sleep(0.2)
        sas = macsec_rx_sas(ifname)
        for p in peers:
            pn = sas[sci_str(p)][0]
            # The kernel accepts PNs starting from next PN - replay window
            expected = llpn[p] + window if llpn[p] > 1 else 1
            if pn != expected:
                raise Exception("Unexpected PN %d for %s (expected %d)" %
                                (pn, sci_str(p), expected))

def test_mka_delay_protect(dev, apdev, params):
    """MKA and delay protection"""
    peers = []
    try:
        wpas = start_macsec_dut()
        peers = [MkaPeer("veth1", "02:00:00:00:01:01", priority=1,
                         key_server=True),
                 MkaPeer("veth1", "02:00:00:00:01:02")]
        run_mka_delay_protect(wpas.own_addr(), lambda: macsec_ifname(wpas),
                              peers)
    finally:
        for p in peers:
            p.close()
        cleanup_macsec()

def start_hostapd_dut(ifname="veth1", eap=False, **kwargs):
    params = {"driver": "macsec_linux",
              "interface": ifname,
              "eapol_version": "3",
              "macsec_policy": "1"}
    if eap:
        params["ieee8021x"] = "1"
        params["mka_priority"] = "1"
        params["auth_server_addr"] = "127.0.0.1"
        params["auth_server_port"] = "1812"
        params["auth_server_shared_secret"] = "radius"
        params["nas_identifier"] = "nas.w1.fi"
    else:
        params["mka_cak"] = CAK
        params["mka_ckn"] = CKN
    params.update(kwargs)
    try:
        return hostapd.add_ap({'ifname': ifname}, params,
                              driver="macsec_linux")
    except Exception as e:
        raise HwsimSkip("No CONFIG_MACSEC=y in hostapd: " + str(e))

def test_mka_delay_protect_hostapd(dev, apdev, params):
    """MKA and delay protection in hostapd"""
    if not crypto_imported:
        raise HwsimSkip("No cryptography python library available")
    peers = []
    try:
        add_veth_up()
        hapd = start_hostapd_dut()
        peers = [MkaPeer("veth0", "02:00:00:00:01:01", priority=1,
                         key_server=True),
                 MkaPeer("veth0", "02:00:00:00:01:02")]
        # hostapd enables MKA only after having received an EAPOL frame
        peers[0].send()
        run_mka_delay_protect(hapd.own_addr(), lambda: macsec_ifname(hapd),
                              peers)
    finally:
        for p in peers:
            p.close()
        cleanup_macsec_hostapd()

def test_mka_delay_protect_replay_window(dev, apdev, params):
    """MKA and delay protection with replay window"""
    if not crypto_imported:
        raise HwsimSkip("No cryptography python library available")
    peers = []
    try:
        add_veth_up()
        hapd = start_hostapd_dut(macsec_replay_protect="1",
                                 macsec_replay_window="100")
        peers = [MkaPeer("veth0", "02:00:00:00:01:01", priority=1,
                         key_server=True),
                 MkaPeer("veth0", "02:00:00:00:01:02")]
        # hostapd enables MKA only after having received an EAPOL frame
        peers[0].send()
        run_mka_delay_protect(hapd.own_addr(), lambda: macsec_ifname(hapd),
                              peers, window=100)
    finally:
        for p in peers:
            p.close()
        cleanup_macsec_hostapd()

def test_mka_third_peer_soon(dev, apdev, params):
    """MKA and a third peer joining soon after SAK distribution"""
    peers = []
    try:
        wpas = start_macsec_dut(mka_priority=1)
        dut = wpas.own_addr()

        def use_sak(p):
            if not p.dist_saks:
                return b''
            sak = p.dist_saks[-1]
            return p.sak_use((sak[0], sak[1]), sak[2])

        peers = [MkaPeer("veth1", "02:00:00:00:01:01")]
        if not mka_run(dut, peers, 15, lambda: len(peers[0].dist_saks) > 0,
                       use_sak):
            raise Exception("SAK not distributed to the first peer")
        peers.append(MkaPeer("veth1", "02:00:00:00:01:02"))
        # The second peer may have seen the distribution of the first SAK before
        # having become a live peer, so wait for a new one.
        old = peers[0].dist_saks[-1]
        if not mka_run(dut, peers, 15,
                       lambda: (is_live(peers[1]) and
                                all([p.dist_saks and p.dist_saks[-1] != old
                                     for p in peers])),
                       use_sak):
            raise Exception("New SAK not distributed to both peers")
        if peers[0].dist_saks[-1] != peers[1].dist_saks[-1]:
            raise Exception("Different SAK distributed")
        mka_run(dut, peers, 5, None, use_sak)
        sas = macsec_rx_sas(macsec_ifname(wpas))
        for p in peers:
            if p.dist_saks[-1][2] not in sas[sci_str(p)]:
                raise Exception("No receive SA for " + sci_str(p))
    finally:
        for p in peers:
            p.close()
        cleanup_macsec()

def test_mka_new_sak_while_ready(dev, apdev, params):
    """MKA and a new SAK distributed when the previous one is being used"""
    peers = []
    try:
        wpas = start_macsec_dut()
        dut = wpas.own_addr()
        ks = MkaPeer("veth1", "02:00:00:00:01:01", priority=1, key_server=True)
        peers = [ks]
        sak = [os.urandom(16) for i in range(4)]
        wait_live(dut, peers)

        def params(kn, ltx=True):
            an = kn - 1
            return lambda p: (p.sak_use((p.mi, kn), an, ltx=ltx) +
                              p.dist_sak(kn, an, sak[kn - 1]))

        mka_send_all(peers, params(1))
        if not mka_run(dut, peers, 12,
                       lambda: ks.dut_info()['sak_use'] and
                       ks.dut_info()['sak_use']['oki'] == (ks.mi, 1),
                       params(1)):
            raise Exception("First SAK not in use")

        # Second SAK without the key server having started to use it for TX
        mka_send_all(peers, params(2, ltx=False))
        time.sleep(0.1)
        # Start of TX with the second SAK and distribution of the third one in
        # the same MKPDU
        ks.send(ks.sak_use((ks.mi, 2), 1) + ks.dist_sak(3, 2, sak[2]))
        time.sleep(0.1)
        if "PONG" not in wpas.request("PING"):
            raise Exception("No response to PING")
        if not mka_run(dut, peers, 12,
                       lambda: ks.dut_info()['sak_use'] and
                       ks.dut_info()['sak_use']['oki'] == (ks.mi, 3),
                       params(3)):
            raise Exception("Third SAK not in use")
        sas = macsec_rx_sas(macsec_ifname(wpas))
        if list(sas[sci_str(ks)].keys()) != [2]:
            raise Exception("Unexpected receive SAs: " + str(sas))
    finally:
        for p in peers:
            p.close()
        cleanup_macsec()

def test_mka_invalid_dist_sak(dev, apdev, params):
    """MKA and invalid Distributed SAK"""
    ks = None
    try:
        wpas = start_macsec_dut()
        dut = wpas.own_addr()
        ks = MkaPeer("veth1", "02:00:00:00:01:01", priority=1, key_server=True)
        wait_live(dut, [ks])
        sak = os.urandom(32)
        bad_wrap = bytearray(ks.dist_sak(1, 0, sak[0:16]))
        bad_wrap[-1] ^= 1
        tests = [("too short for GCM-AES-256",
                  ks.dist_sak(1, 0, sak, CS_GCM_AES_256, body_len=36)),
                 ("unknown cipher suite",
                  ks.dist_sak(1, 0, sak[0:16], b'\x00' * 8)),
                 ("invalid key wrap", bytes(bad_wrap)),
                 ("too short", ks.dist_sak(1, 0, sak[0:16], body_len=20))]
        for txt, val in tests:
            logger.info("Distributed SAK: " + txt)
            ks.send(val)
            time.sleep(0.1)
            if wpas.get_status_field("Secured") != "No":
                raise Exception("Secured after invalid SAK: " + txt)
            if wpas.get_status_field("Number of Keys Received") != "0":
                raise Exception("Key accepted: " + txt)

        params = lambda p: (p.sak_use((p.mi, 1), 0) +
                            p.dist_sak(1, 0, sak[0:16]))
        mka_send_all([ks], params)
        time.sleep(0.1)
        if wpas.get_status_field("Secured") != "Yes":
            raise Exception("Valid SAK not accepted")
    finally:
        if ks:
            ks.close()
        cleanup_macsec()

def test_mka_malformed_mkpdu(dev, apdev, params):
    """MKA and malformed MKPDUs with a valid ICV"""
    peer = None
    try:
        wpas = start_macsec_dut(mka_priority=1)
        dut = wpas.own_addr()
        peer = MkaPeer("veth1", "02:00:00:00:01:01")
        wait_live(dut, [peer])
        tests = []
        for ptype in list(range(0, 9)) + [255]:
            for blen in [0, 1, 16, 20, 27, 28, 36, 40, 44, 4095]:
                for actual in [0, 4, 28, blen]:
                    if actual > 1000:
                        continue
                    val = struct.pack('BBBB', ptype, 0xff,
                                      0x10 | (blen >> 8), blen & 0xff)
                    actual = (actual + 3) & ~3
                    tests.append(val + actual * b'\xff')
        for val in tests:
            peer.send(val)
        # Incorrect lengths in the header
        frame = peer.mkpdu()
        for length in [0, 1, 16, 31, 32, 48, 65535]:
            mod = frame[0:16] + struct.pack('>H', length) + frame[18:-16]
            peer.sock.send(peer.add_icv(mod))
        for length in [0, 27, 28, 29, 61, 200, 4095]:
            mod = frame[0:20] + struct.pack('>H', length) + frame[22:-16]
            peer.sock.send(peer.add_icv(mod))
        for length in range(14, 70, 5):
            peer.sock.send(frame[0:length])
        # Invalid ICV
        peer.sock.send(frame[0:-1] + b'\x00')
        time.sleep(0.5)
        if "PONG" not in wpas.request("PING"):
            raise Exception("No response to PING")
        peer.dist_saks = []
        if not mka_run(dut, [peer], 20, lambda: len(peer.dist_saks) > 0):
            raise Exception("No SAK received after malformed MKPDUs")
    finally:
        if peer:
            peer.close()
        cleanup_macsec()

def test_mka_system_clock_change(dev, apdev, params):
    """MKA and system clock change"""
    offset = 0
    try:
        add_veth()
        wpa = add_wpas_interfaces()
        for w in wpa:
            set_mka_psk_config(w)
        wait_mka_done(wpa)
        time.sleep(3)
        keys = wpa[0].get_status_field("Number of Keys Distributed") + \
            wpa[0].get_status_field("Number of Keys Received")
        try:
            time.clock_settime(time.CLOCK_REALTIME, time.time() + 3600)
        except PermissionError:
            raise HwsimSkip("Cannot set system clock")
        offset = 3600
        # Remain below the time in which a new connection would be established
        for i in range(20):
            for w in wpa:
                if w.get_status_field("live_peers") != "1" or \
                   w.get_status_field("Secured") != "Yes":
                    raise Exception("Connection lost due to clock change")
            time.sleep(0.2)
        val = wpa[0].get_status_field("Number of Keys Distributed") + \
            wpa[0].get_status_field("Number of Keys Received")
        if val != keys:
            raise Exception("New SAK distributed")
    finally:
        if offset:
            time.clock_settime(time.CLOCK_REALTIME, time.time() - offset)
        cleanup_macsec()

def test_mka_same_mac_addr_different_port(dev, apdev, params):
    """MKA between participants with same MAC address and different port"""
    try:
        add_veth()
        subprocess.check_call(["ip", "link", "set", "dev", "veth0", "address",
                               "02:00:00:00:02:01"])
        subprocess.check_call(["ip", "link", "set", "dev", "veth1", "address",
                               "02:00:00:00:02:01"])
        wpa = add_wpas_interfaces()
        set_mka_psk_config(wpa[0], port=3)
        set_mka_psk_config(wpa[1], port=2)
        for i in range(40):
            if all([w.get_status_field("Secured") == "Yes" for w in wpa]):
                break
            time.sleep(0.5)
        else:
            raise Exception("MKA not completed successfully")
        # The lower SCI is elected
        if [w.get_status_field("is_key_server") for w in wpa] != ["No", "Yes"]:
            raise Exception("Unexpected key server")
        if [w.get_status_field("Is Key Server") for w in wpa] != ["No", "Yes"]:
            raise Exception("Unexpected Is Key Server value")
    finally:
        cleanup_macsec()

def test_mka_pn_exhaustion(dev, apdev, params):
    """MKA and new SAK on PN exhaustion"""
    try:
        add_veth()
        wpa = add_wpas_interfaces()
        set_mka_psk_config(wpa[0], mka_priority=1)
        set_mka_psk_config(wpa[1])
        wait_mka_done(wpa)
        time.sleep(7)
        ifnames = [macsec_ifname(w) for w in wpa]
        # Both own and peer PN exhaustion
        for i in range(2):
            an = macsec_tx_an(ifnames[i])
            subprocess.check_call(["ip", "macsec", "set", ifnames[i], "tx",
                                   "sa", str(an), "pn", "0xC1000000"])
            wait_macsec_tx_an(ifnames[0], an)
            wait_macsec_tx_an(ifnames[1], an)
            time.sleep(7)
        hwsim_utils.test_connectivity(wpa[0], wpa[1], ifname1=ifnames[0],
                                      ifname2=ifnames[1], send_len=1400)
    finally:
        cleanup_macsec()

def test_mka_icv_indicator_replay_protect(dev, apdev, params):
    """MKA with ICV Indicator and MACsec replay protection"""
    try:
        add_veth()
        wpa = add_wpas_interfaces()
        for w in wpa:
            set_mka_psk_config(w)
            w.request("DISCONNECT")
            w.set_network(0, "macsec_icv_indicator", "1")
            w.set_network(0, "macsec_replay_protect", "1")
            w.set_network(0, "macsec_replay_window", "10")
            w.select_network(0)
        wait_mka_done(wpa)
        time.sleep(7)
        wait_mka_done(wpa)
        ifnames = [macsec_ifname(w) for w in wpa]
        for ifname in ifnames:
            out = subprocess.check_output(["ip", "-d", "link", "show",
                                           ifname]).decode()
            if "replay on window 10" not in out:
                raise Exception("Replay protection not enabled: " + out)
        hwsim_utils.test_connectivity(wpa[0], wpa[1], ifname1=ifnames[0],
                                      ifname2=ifnames[1], send_len=1400)
    finally:
        cleanup_macsec()

def count_macsec_links():
    out = subprocess.check_output(["ip", "-o", "link", "show", "type",
                                   "macsec"]).decode()
    return len(out.splitlines())

def test_mka_create_failure(dev, apdev, params):
    """MKA participant creation failing"""
    try:
        add_veth()
        wpas = add_wpas_interfaces(count=1)[0]
        for func in ["ieee802_1x_kek_aes_cmac", "ieee802_1x_ick_aes_cmac"]:
            with fail_test(wpas, 1, "aes_kdf;" + func):
                set_mka_psk_config(wpas)
                wait_fail_trigger(wpas, "GET_FAIL")
                time.sleep(0.1)
            if count_macsec_links() != 0:
                raise Exception("MACsec link not removed: " + func)
            wpas.request("REMOVE_NETWORK all")
        set_mka_psk_config(wpas)
        for i in range(20):
            if count_macsec_links() == 1:
                break
            time.sleep(0.1)
        else:
            raise Exception("MACsec link not added")
    finally:
        cleanup_macsec()
