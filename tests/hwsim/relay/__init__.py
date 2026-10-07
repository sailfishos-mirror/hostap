#
# hwsim relay - Interceptor for hwsim using wmediumd API
#
# Copyright (C) 2026 Intel Corporation
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.
#
#
# This code allows intercepting and manipulating/dropping frames that
# are being transmitted over the hwsim medium simulation, for testing
# purposes.
#
# Note that it will only really work in UML's time-travel.
#

import asyncio
import os
import errno
import logging

import netlink

logger = logging.getLogger()

HWSIM_CMD_REGISTER = 1
HWSIM_CMD_FRAME = 2
HWSIM_CMD_TX_INFO_FRAME = 3

HWSIM_ATTR_ADDR_RECEIVER = 1
HWSIM_ATTR_ADDR_TRANSMITTER = 2
HWSIM_ATTR_FRAME = 3
HWSIM_ATTR_FLAGS = 4
HWSIM_ATTR_RX_RATE = 5
HWSIM_ATTR_SIGNAL = 6
HWSIM_ATTR_TX_INFO = 7
HWSIM_ATTR_COOKIE = 8
HWSIM_ATTR_FREQ = 19
HWSIM_ATTR_NO_MONITOR = 32

HWSIM_TX_CTL_REQ_TX_STATUS = 1 << 0
HWSIM_TX_CTL_NO_ACK = 1 << 1
HWSIM_TX_STAT_ACK = 1 << 2

IEEE80211_TX_MAX_RATES = 4


def _tx_info_all_invalid():
    # struct hwsim_tx_rate { idx = -1, count = 0 }
    return b'\xff\x00' * IEEE80211_TX_MAX_RATES


def radio_addr_for_iface(ifname):
    phy = os.path.basename(os.readlink(
        '/sys/class/net/%s/phy80211' % ifname))
    with open('/sys/class/ieee80211/%s/addresses' % phy) as f:
        addrs = f.read().split()
    return bytes.fromhex(addrs[1].replace(':', ''))


class RelayLayer:
    """
    Base implementation for frame interception layers.
    Implement subclasses of this that have ._run().

    Used as

        with XyzLayer(prev, ...) as layer:
            ...

    where where prev is either another layer or the relay.
    """

    def __init__(self, upstream):
        assert isinstance(upstream, (RelayLayer, HwsimRelay))
        self._upstream = upstream
        self._next = None

    def __enter__(self):
        assert self._upstream._next is None
        self._upstream._next = self
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self._upstream._next = None

    def _call_next(self, src, freq, frame):
        if self._next:
            frame = self._next._run(src, freq, frame)
        return frame

    def _run(self, src, freq, frame):
        """
        Example:

        if should_drop_frame:
            return None

        # could modify / drop frame here

        frame = self._call_next(src, freq, frame)

        # could also modify / drop frame here, but
        # note it might have been dropped (be None)
        # by the next layer

        return frame
        """
        raise NotImplementedError


class WaitFrame(RelayLayer):
    def __init__(self, upstream, matchers):
        super().__init__(upstream)
        self._matchers = list(matchers)
        self._results = asyncio.Queue()

    def _run(self, src, freq, frame):
        for matcher in self._matchers:
            result = matcher.match(src, freq, frame)
            if result is not None:
                self._results.put_nowait(result)
                break
        return self._call_next(src, freq, frame)

    async def wait_for_frame(self, timeout=5):
        try:
            return await asyncio.wait_for(self._results.get(), timeout=timeout)
        except asyncio.TimeoutError:
            return None


class DropFrames(RelayLayer):
    """
    Drop some frames matching the match function, e.g. to simulate beacon loss.
    """

    def __init__(self, upstream, count, match=None):
        super().__init__(upstream)
        self._remaining = count
        self._match = match

    def _run(self, src, freq, frame):
        if self._remaining > 0 and (self._match is None or self._match(frame)):
            self._remaining -= 1
            return None
        return self._call_next(src, freq, frame)


_MGMT_SUBTYPES = {
     0: 'AssocReq',
     1: 'AssocResp',
     2: 'ReassocReq',
     3: 'ReassocResp',
     4: 'ProbeReq',
     5: 'ProbeResp',
     6: 'TimingAdv',
     8: 'Beacon',
     9: 'ATIM',
    10: 'Disassoc',
    11: 'Auth',
    12: 'Deauth',
    13: 'Action',
    14: 'ActionNoAck',
}


def _frame_type_str(frame):
    if len(frame) < 2:
        return '?'

    fc = frame[0]
    ftype = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xf
    if ftype == 0:
        return _MGMT_SUBTYPES.get(subtype, 'Mgmt(%d)' % subtype)

    return {
        1: 'Ctrl',
        2: 'Data',
        3: 'Ext'
    }[ftype] + '(%d)' % subtype


class HwsimRelay:
    def __init__(self, intercept=None, rx_rate=1, signal=-30, radios=None):
        """
        By default every frame is passed through unmodified to every
        radio other than the sender, but the intercept call can override
        that.

        intercept(src_addr: bytes, freq: int|None, frame: bytes) -> frame: bytes | None

        The returned frame (or None to drop it) is sent to every radio
        other than the sender - all receivers always see the same frame,
        as they would over the air.
        Note that when the intercept function is used, no further layer
        can be used (and will fail).

        Used as "async with HwsimRelay() as relay:".
        """
        self._conn = netlink.Connection(netlink.NETLINK_GENERIC)
        self._fid = netlink.genl_controller.get_family_id(b'MAC80211_HWSIM')
        self._radios = set()
        for addr in (radios or []):
            self.add_radio(addr)

        self._next = None
        if intercept:
            class InterceptFn(RelayLayer):
                _run = lambda _, addr, freq, frame: intercept(addr, freq, frame)
            self._next = InterceptFn(self)

        self._rx_rate = rx_rate
        self._signal = signal
        self._running = False
        self._exc = None
        self._task = None

    def add_radio(self, addr):
        if isinstance(addr, str):
            addr = bytes.fromhex(addr.replace(':', ''))
        self._radios.add(addr)

    def add_radio_for_iface(self, ifname):
        self.add_radio(radio_addr_for_iface(ifname))

    def register(self):
        msg = netlink.GenlMessage(self._fid, HWSIM_CMD_REGISTER,
                                  flags=netlink.NLM_F_REQUEST |
                                        netlink.NLM_F_ACK)
        msg.send_and_recv(self._conn)

    async def __aenter__(self):
        self.register()
        self._running = True
        self._task = asyncio.current_task()
        asyncio.get_running_loop().add_reader(self._conn.descriptor.fileno(),
                                              self._on_readable)
        return self

    async def __aexit__(self, exc_type, exc_value, traceback):
        asyncio.get_running_loop().remove_reader(self._conn.descriptor.fileno())
        self._running = False
        self._conn.descriptor.close()
        if self._exc is not None:
            exc, self._exc = self._exc, None
            # replaces the CancelledError we injected below to unblock
            # whatever the body was awaiting when the reader died
            raise exc

    def _recv_one(self):
        msg = self._conn.recv()
        if msg.type != self._fid or len(msg.payload) < 4:
            return
        cmd = msg.payload[0]
        if cmd != HWSIM_CMD_FRAME:
            logger.debug("hwsim_relay: non-FRAME cmd=%d" % (cmd,))
            return
        attrs = netlink.parse_attributes(msg.payload[4:])
        self._handle_frame(attrs)

    def _on_readable(self):
        try:
            self._recv_one()
        except OSError as e:
            # hwsim rejects frames for radios not started with EINVAL
            if e.errno != errno.EINVAL:
                logger.warning("hwsim_relay: dropping failed op: %r" % (e,))
        except Exception as e:
            self._exc = e
            # wake up whatever the body is currently awaiting instead of
            # waiting for it to time out or hang forever
            if self._task is not None:
                self._task.cancel()

    def _handle_frame(self, attrs):
        if HWSIM_ATTR_ADDR_TRANSMITTER not in attrs or \
           HWSIM_ATTR_FRAME not in attrs or \
           HWSIM_ATTR_COOKIE not in attrs:
            return

        src = attrs[HWSIM_ATTR_ADDR_TRANSMITTER].str()
        frame = attrs[HWSIM_ATTR_FRAME].str()
        freq = attrs[HWSIM_ATTR_FREQ].u32() if HWSIM_ATTR_FREQ in attrs else None
        flags = attrs[HWSIM_ATTR_FLAGS].u32() if HWSIM_ATTR_FLAGS in attrs else 0
        cookie = attrs[HWSIM_ATTR_COOKIE].str()

        self._radios.add(src)
        delivered = False
        logger.debug("hwsim_relay: %s src=%s len=%d freq=%s flags=0x%x" %
                    (_frame_type_str(frame), src.hex(), len(frame), freq, flags))

        try:
            if self._next:
                frame = self._next._run(src, freq, frame)

            if frame is not None:
                for dst in tuple(self._radios):
                    if dst != src:
                        self._deliver(src, dst, frame, freq, cookie)
                        delivered = True
        finally:
            self._ack(src, flags, cookie, delivered)

    def _deliver(self, src, dst, frame, freq, cookie):
        attrs = [
            netlink.StrAttr(HWSIM_ATTR_ADDR_TRANSMITTER, src),
            netlink.StrAttr(HWSIM_ATTR_ADDR_RECEIVER, dst),
            netlink.StrAttr(HWSIM_ATTR_FRAME, frame),
            netlink.U32Attr(HWSIM_ATTR_RX_RATE, self._rx_rate),
            netlink.U32Attr(HWSIM_ATTR_SIGNAL, self._signal & 0xffffffff),
            netlink.Attr(HWSIM_ATTR_COOKIE, cookie),
        ]
        if freq is not None:
            attrs.append(netlink.U32Attr(HWSIM_ATTR_FREQ, freq))
        msg = netlink.GenlMessage(self._fid, HWSIM_CMD_FRAME, attrs=attrs,
                                  flags=netlink.NLM_F_REQUEST)
        msg.send(self._conn)

    def _ack(self, src, flags, cookie, delivered):
        tx_flags = HWSIM_TX_STAT_ACK if delivered and \
            not (flags & HWSIM_TX_CTL_NO_ACK) else 0
        attrs = [
            netlink.StrAttr(HWSIM_ATTR_ADDR_TRANSMITTER, src),
            netlink.U32Attr(HWSIM_ATTR_FLAGS, tx_flags),
            netlink.Attr(HWSIM_ATTR_COOKIE, cookie),
            netlink.U32Attr(HWSIM_ATTR_SIGNAL, self._signal & 0xffffffff),
            netlink.StrAttr(HWSIM_ATTR_TX_INFO, _tx_info_all_invalid()),
        ]
        if not delivered:
            attrs.append(netlink.FlagAttr(HWSIM_ATTR_NO_MONITOR))
        msg = netlink.GenlMessage(self._fid, HWSIM_CMD_TX_INFO_FRAME,
                                  attrs=attrs, flags=netlink.NLM_F_REQUEST)
        msg.send(self._conn)
