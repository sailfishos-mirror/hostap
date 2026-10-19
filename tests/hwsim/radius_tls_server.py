# RADIUS/TLS server for testing hostapd as a RADIUS/TLS client
# Copyright (c) 2026, Seb Adamski <seb@bionic.network>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import hashlib
import hmac
import logging
logger = logging.getLogger()
import queue
import select
import socket
import ssl
import struct
import threading
import time

import pyrad.packet

RADIUS_HDR_LEN = 20
RADIUS_MAX_LEN = 4096
ATTR_MESSAGE_AUTHENTICATOR = 80
SEND_TIMEOUT = 5

class RadiusTlsConn:
    def __init__(self, sock, peer):
        self.sock = sock
        self.peer = peer
        self.buf = b''
        # "auth" or "acct" based on the first request on the connection
        self.kind = None

class RadiusTlsServer:
    """RADIUS/TLS server (RFC 6614) with mutual TLS authentication

    Access-Request messages are relayed unchanged over UDP to a backend
    RADIUS server on localhost that uses the same shared secret, and the
    responses are sent back on the TLS connection the request came from.
    Accounting-Request messages are answered locally. Disconnect-Request and
    CoA-Request messages can be sent to the client on its authentication or
    accounting connection (reverse CoA) with send_das() or, for testing the
    framing, as raw data with send_raw().

    All socket operations are done in a single server thread; the test calls
    are passed to it as commands."""

    def __init__(self, dict, port=2084, backend_port=18140,
                 secret=b"radsec", ca_cert="auth_serv/ca.pem",
                 server_cert="auth_serv/server.pem",
                 private_key="auth_serv/server.key", rcvbuf=None):
        self.dict = dict
        self.port = port
        self.rcvbuf = rcvbuf
        self.paused = False
        self.backend = ("127.0.0.1", backend_port)
        self.secret = secret
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.verify_mode = ssl.CERT_REQUIRED
        self.ctx.load_verify_locations(ca_cert)
        self.ctx.load_cert_chain(server_cert, private_key)
        self.ctx.num_tickets = 0
        self.conns = []
        self.conn_event = threading.Condition()
        self.pending = {}
        self.acct_reqs = []
        self.acct_event = threading.Condition()
        self.cmdq = queue.Queue()
        self.das_replies = queue.Queue()
        self.stop_event = threading.Event()
        self.thread = None
        self.lsock = None
        self.usock = None
        self.wake_r = None
        self.wake_w = None

    def start(self):
        try:
            self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if self.rcvbuf:
                self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF,
                                      self.rcvbuf)
            self.lsock.bind(("127.0.0.1", self.port))
            self.lsock.listen(5)
            self.usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.usock.bind(("127.0.0.1", 0))
            self.wake_r, self.wake_w = socket.socketpair()
            self.thread = threading.Thread(target=self.run, daemon=True)
            self.thread.start()
        except:
            self.close_sockets()
            raise
        logger.info("RADIUS/TLS server listening on 127.0.0.1:%d" % self.port)

    def close_sockets(self):
        for c in list(self.conns):
            self.close_conn(c)
        for s in [self.lsock, self.usock, self.wake_r, self.wake_w]:
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self.lsock = None
        self.usock = None
        self.wake_r = None
        self.wake_w = None

    def stop(self):
        self.stop_event.set()
        alive = False
        if self.thread:
            try:
                self.wake_w.send(b'x')
            except OSError:
                pass
            self.thread.join(5)
            alive = self.thread.is_alive()
            self.thread = None
        self.close_sockets()
        if alive:
            logger.info("RADIUS/TLS server: thread did not stop")

    def run(self):
        while not self.stop_event.is_set():
            rlist = [self.lsock, self.usock, self.wake_r]
            if not self.paused:
                rlist += [c.sock for c in self.conns]
            try:
                r, w, x = select.select(rlist, [], [], 1)
            except (OSError, ValueError) as e:
                logger.info("RADIUS/TLS server: select failed: " + str(e))
                break
            for s in r:
                try:
                    if s == self.lsock:
                        self.accept()
                    elif s == self.usock:
                        self.backend_rx()
                    elif s == self.wake_r:
                        self.wake_r.recv(100)
                        self.run_commands()
                    else:
                        for c in self.conns:
                            if c.sock == s:
                                self.conn_rx(c)
                                break
                except Exception as e:
                    logger.info("RADIUS/TLS server: exception: " + str(e))

    def run_commands(self):
        while True:
            try:
                cmd = self.cmdq.get_nowait()
            except queue.Empty:
                return
            cmd()

    def call(self, func, timeout=SEND_TIMEOUT + 5):
        """Run func() in the server thread and wait for it to complete"""
        done = threading.Event()
        def cmd():
            try:
                func()
            finally:
                done.set()
        self.cmdq.put(cmd)
        self.wake_w.send(b'x')
        if not done.wait(timeout):
            raise Exception("RADIUS/TLS server command timed out")

    def accept(self):
        s, peer = self.lsock.accept()
        s.settimeout(5)
        try:
            tls = self.ctx.wrap_socket(s, server_side=True)
        except (ssl.SSLError, OSError) as e:
            logger.info("RADIUS/TLS server: TLS handshake with %s failed: %s"
                        % (str(peer), str(e)))
            s.close()
            return
        cert = tls.getpeercert()
        logger.info("RADIUS/TLS server: connection from %s (%s), client %s"
                    % (str(peer), tls.version(),
                       str(cert.get('subject') if cert else None)))
        tls.setblocking(False)
        self.conns.append(RadiusTlsConn(tls, peer))

    def close_conn(self, c):
        logger.info("RADIUS/TLS server: close %s connection from %s" %
                    (c.kind, str(c.peer)))
        with self.conn_event:
            if c in self.conns:
                self.conns.remove(c)
            self.conn_event.notify_all()
        try:
            c.sock.close()
        except OSError:
            pass

    def get_conn(self, kind):
        for c in reversed(list(self.conns)):
            if c.kind == kind:
                return c
        return None

    def wait_conn(self, kind="auth", timeout=5):
        """Wait for a connection that has carried a request of the given
        kind ("auth" or "acct")"""
        with self.conn_event:
            if not self.conn_event.wait_for(
                    lambda: self.get_conn(kind) is not None, timeout):
                raise Exception("No RADIUS/TLS %s connection" % kind)

    def wait_conn_closed(self, kind="auth", timeout=5):
        with self.conn_event:
            if not self.conn_event.wait_for(
                    lambda: self.get_conn(kind) is None, timeout):
                raise Exception("RADIUS/TLS %s connection not closed" % kind)

    def set_kind(self, c, kind):
        if c.kind != kind:
            with self.conn_event:
                c.kind = kind
                self.conn_event.notify_all()

    def conn_rx(self, c):
        while True:
            try:
                data = c.sock.recv(RADIUS_MAX_LEN)
            except ssl.SSLWantReadError:
                break
            except (ssl.SSLError, OSError) as e:
                logger.info("RADIUS/TLS server: recv failed: " + str(e))
                self.close_conn(c)
                return
            if not data:
                self.close_conn(c)
                return
            c.buf += data

        # RADIUS/TLS is a stream: use the RADIUS Length field for framing
        while len(c.buf) >= 4:
            length = struct.unpack('>H', c.buf[2:4])[0]
            if length < RADIUS_HDR_LEN or length > RADIUS_MAX_LEN:
                logger.info("RADIUS/TLS server: invalid length %d" % length)
                self.close_conn(c)
                return
            if len(c.buf) < length:
                break
            pkt = c.buf[0:length]
            c.buf = c.buf[length:]
            self.handle(c, pkt)

    def handle(self, c, pkt):
        code = pkt[0]
        logger.info("RADIUS/TLS server: received code=%d id=%d len=%d from %s"
                    % (code, pkt[1], len(pkt), str(c.peer)))
        if code == pyrad.packet.AccessRequest:
            self.set_kind(c, "auth")
            self.pending[pkt[1]] = c
            self.usock.sendto(pkt, self.backend)
        elif code == pyrad.packet.AccountingRequest:
            self.set_kind(c, "acct")
            req = pyrad.packet.AcctPacket(packet=pkt, dict=self.dict,
                                          secret=self.secret)
            if not req.VerifyAcctRequest():
                logger.info("RADIUS/TLS server: invalid Accounting-Request authenticator - drop")
                return
            attrs = {}
            for a in list(req.keys()):
                attrs[a] = req[a]
            with self.acct_event:
                self.acct_reqs.append(attrs)
                self.acct_event.notify_all()
            reply = req.CreateReply()
            self.send(c, reply.ReplyPacket())
        elif code in [pyrad.packet.DisconnectACK, pyrad.packet.DisconnectNAK,
                      pyrad.packet.CoAACK, pyrad.packet.CoANAK]:
            self.das_replies.put(pkt)
        else:
            logger.info("RADIUS/TLS server: unexpected code %d - drop" % code)

    def backend_rx(self):
        pkt, addr = self.usock.recvfrom(RADIUS_MAX_LEN)
        if len(pkt) < RADIUS_HDR_LEN:
            return
        c = self.pending.pop(pkt[1], None)
        if c is None or c not in self.conns:
            logger.info("RADIUS/TLS server: no connection for backend response id=%d" % pkt[1])
            return
        self.send(c, pkt)

    def send(self, c, data):
        """Send data in one TLS write; returns False if the connection was
        closed"""
        deadline = time.time() + SEND_TIMEOUT
        while data:
            try:
                sent = c.sock.send(data)
                data = data[sent:]
            except ssl.SSLWantWriteError:
                if time.time() > deadline:
                    logger.info("RADIUS/TLS server: send timed out")
                    self.close_conn(c)
                    return False
                select.select([], [c.sock], [], 0.1)
            except (ssl.SSLError, OSError) as e:
                logger.info("RADIUS/TLS server: send failed: " + str(e))
                self.close_conn(c)
                return False
        return True

    def send_raw(self, chunks, kind="auth", cork=False, delay=0,
                 reset=False):
        """Send each chunk with a separate TLS write on the connection of
        the given kind. cork=True sends all of them in one TCP segment,
        delay waits between the chunks, and reset=True closes the connection
        with a TCP RST after the last chunk."""
        def send_chunks():
            c = self.get_conn(kind)
            if c is None:
                logger.info("RADIUS/TLS server: no %s connection" % kind)
                return
            if cork:
                c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 1)
            for i, data in enumerate(chunks):
                if i and delay:
                    time.sleep(delay)
                if not self.send(c, data):
                    return
            if cork:
                c.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CORK, 0)
            if reset:
                c.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                  struct.pack('ii', 1, 0))
                self.close_conn(c)
        self.call(send_chunks)

    def pause(self, paused):
        """Stop (paused=True) or resume reading from the connections"""
        def set_paused():
            self.paused = paused
        self.call(set_paused)

    def clear_das_replies(self):
        while not self.das_replies.empty():
            self.das_replies.get()

    def get_das_replies(self, count, timeout=3):
        """Return up to count raw DAS replies received within timeout"""
        replies = []
        end = time.time() + timeout
        while len(replies) < count:
            left = end - time.time()
            if left <= 0:
                break
            try:
                replies.append(self.das_replies.get(timeout=left))
            except queue.Empty:
                break
        return replies

    def wait_acct(self, status_type, timeout=5):
        """Wait for an Accounting-Request with the given Acct-Status-Type
        (1 = Start, 2 = Stop) and return its attributes"""
        def find():
            for attrs in self.acct_reqs:
                if attrs.get('Acct-Status-Type', [None])[0] == status_type:
                    return attrs
            return None
        with self.acct_event:
            self.acct_event.wait_for(lambda: find() is not None, timeout)
            attrs = find()
        if attrs is None:
            raise Exception("No Accounting-Request with Acct-Status-Type %d"
                            % status_type)
        return attrs

    def send_das(self, req, kind="auth", timeout=2):
        """Send a Disconnect-Request or CoA-Request on the connection of the
        given kind and wait for the reply on the same connection. Returns the
        verified reply packet or None on timeout."""
        data = req.RequestPacket()
        self.clear_das_replies()
        self.send_raw([data], kind=kind)
        end = time.time() + timeout
        while True:
            left = end - time.time()
            if left <= 0:
                return None
            try:
                pkt = self.das_replies.get(timeout=left)
            except queue.Empty:
                return None
            if pkt[1] != req.id:
                logger.info("RADIUS/TLS server: ignore reply with id=%d" %
                            pkt[1])
                continue
            self.check_reply_auth(pkt, req.authenticator)
            reply = pyrad.packet.Packet(packet=pkt, dict=self.dict,
                                        secret=self.secret)
            logger.debug("DAS reply code=%d" % reply.code)
            for a in list(reply.keys()):
                logger.debug("%s: %s" % (a, reply[a]))
            return reply

    def check_reply_auth(self, pkt, req_auth):
        hdr = pkt[0:4]
        attrs = pkt[RADIUS_HDR_LEN:]
        auth = hashlib.md5(hdr + req_auth + attrs + self.secret).digest()
        if auth != pkt[4:20]:
            raise Exception("Invalid Response Authenticator in DAS reply")

        pos = 0
        while pos + 2 <= len(attrs):
            t, l = attrs[pos], attrs[pos + 1]
            if l < 2:
                break
            if t == ATTR_MESSAGE_AUTHENTICATOR and l == 18:
                zeroed = attrs[0:pos + 2] + 16 * b'\x00' + attrs[pos + 18:]
                mac = hmac.new(self.secret, hdr + req_auth + zeroed,
                               hashlib.md5).digest()
                if mac != attrs[pos + 2:pos + 18]:
                    raise Exception("Invalid Message-Authenticator in DAS reply")
                return
            pos += l
        raise Exception("No Message-Authenticator in DAS reply")
