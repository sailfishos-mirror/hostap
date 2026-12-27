# WPS robustness tests
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import base64
import binascii
import logging
logger = logging.getLogger()
import socket
import struct
import time
from http.client import HTTPConnection
from urllib.parse import urlparse

import hostapd
from utils import *
import test_ap_wps as ap_wps
from test_ap_wps import ATTR_ASSOC_STATE, ATTR_AUTH_TYPE, ATTR_CONFIG_ERROR, \
    ATTR_CONFIG_METHODS, ATTR_DEV_PASSWORD_ID, ATTR_ENCR_TYPE, \
    ATTR_ENROLLEE_NONCE, ATTR_E_HASH1, ATTR_E_HASH2, \
    ATTR_E_SNONCE1, ATTR_E_SNONCE2, ATTR_MAC_ADDR, \
    ATTR_NETWORK_INDEX, ATTR_NETWORK_KEY, ATTR_PRIMARY_DEV_TYPE, \
    ATTR_PUBLIC_KEY, ATTR_REGISTRAR_NONCE, ATTR_REQUEST_TYPE, \
    ATTR_RF_BANDS, ATTR_R_HASH1, ATTR_R_HASH2, ATTR_R_SNONCE1, \
    ATTR_R_SNONCE2, ATTR_SELECTED_REGISTRAR, \
    ATTR_SELECTED_REGISTRAR_CONFIG_METHODS, ATTR_SSID, \
    ATTR_UUID_E, ATTR_UUID_R, ATTR_VERSION, WPSAPHTTPServer, \
    WPS_M1, WPS_M2, WPS_M2D, WPS_M3, WPS_M4, WPS_M5, WPS_M6, \
    WPS_M7, WPS_M8, WPS_WSC_DONE, WSC_Done, WSC_MSG, WSC_NACK, \
    WSC_Start, add_ssdp_ap, build_ack, build_attr_authenticator, \
    build_attr_encr_settings, build_attr_msg_type, \
    build_eap_wsc, build_m1, build_m2, build_wsc_attr, \
    gen_upnp_info, get_wsc_msg, recv_wsc_msg, \
    run_wps_er_proto_test, send_wlanevent, send_wsc_msg, \
    ssdp_get_location, ssdp_send_msearch, start_wps_ap, \
    start_wps_er, upnp_get_urls, wps_er_start, \
    wps_ext_eap_identity_req, wps_ext_eap_identity_resp, \
    wps_run_ap_settings_proto, wsc_dev_pw_hash, wsc_dh_init, \
    wsc_dh_kdf

AP_UUID = "27ea801a-9e5c-4e73-bd82-f89cbcd10d7e"
AP_PIN = "12345670"

def check_alive(dev, txt):
    # Give the process some time to handle whatever was sent to it
    for i in range(3):
        time.sleep(0.1)
        try:
            res = dev.request("PING")
        except Exception as e:
            raise Exception("No response from the process: " + txt)
        if "PONG" not in res:
            raise Exception("Unexpected PING response: " + txt)

def http_req_and_reset(url, count=50):
    """Send an HTTP request and reset the connection without reading response"""
    addr = (url.hostname, url.port)
    req = "GET /unknown HTTP/1.1\r\nHost: %s:%d\r\n\r\n" % addr
    linger = struct.pack('ii', 1, 0)
    for i in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
        s.settimeout(1)
        try:
            s.connect(addr)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            s.send(req.encode())
            # Get the peer into CLOSE-WAIT state before sending a TCP RST
            s.shutdown(socket.SHUT_WR)
        except OSError as e:
            logger.info("HTTP connection failed: " + str(e))
        s.close()

def test_wps_upnp_http_server_reset(dev, apdev):
    """WPS UPnP and HTTP connection reset before response"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    http_req_and_reset(urlparse(location))
    check_alive(hapd, "HTTP connection reset")
    upnp_get_urls(location)

def test_wps_er_http_server_reset(dev, apdev):
    """WPS ER and HTTP connection reset before response"""
    try:
        server, sock = wps_er_start(dev[0], WPSAPHTTPServer, max_age=15)
        for i in range(3):
            server.handle_request()
        server.server_close()
        sock.close()
        if ap_wps.wps_event_url is None:
            raise Exception("Did not get event URL")
        http_req_and_reset(urlparse(ap_wps.wps_event_url))
        check_alive(dev[0], "HTTP connection reset")
    finally:
        dev[0].request("WPS_ER_STOP")

def soap_post(location, path, action, name, args):
    """Send a SOAP request with binary arguments"""
    body = '<?xml version="1.0"?>\n'
    body += '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">\n<s:Body>\n'
    body += '<u:%s xmlns:u="urn:schemas-wifialliance-org:service:WFAWLANConfig:1">\n' % name
    for key, val in args.items():
        body += '<%s>%s</%s>\n' % (key, val, key)
    body += '</u:%s>\n</s:Body>\n</s:Envelope>\n' % name
    headers = {"Content-type": 'text/xml; charset="utf-8"',
               "SOAPAction": '"urn:schemas-wifialliance-org:service:WFAWLANConfig:1#%s"' % action}
    conn = HTTPConnection(urlparse(location).netloc)
    conn.request("POST", path, body, headers)
    status = conn.getresponse().status
    conn.close()
    return status

def test_wps_upnp_action_prefix(dev, apdev):
    """WPS UPnP and truncated SOAP action name"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    path = urlparse(upnp_get_urls(location)['control_url']).path
    for action, expected in [("GetDeviceInfo", 200), ("getdeviceinfo", 200),
                             ("", 401), ("G", 401), ("GetDeviceInf", 401),
                             ("GetDeviceInfo2", 401), ("Put", 401)]:
        status = soap_post(location, path, action, "GetDeviceInfo", {})
        if status != expected:
            raise Exception("Unexpected status %d for action '%s'" % (status, action))

def test_wps_upnp_chunked_trailer(dev, apdev):
    """WPS UPnP and chunked encoding trailer in a separate segment"""
    add_ssdp_ap(apdev[0], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    for trailer in [[b"\r\n"], [b"\r", b"\n"], [b"Foo: bar\r\n", b"\r\n"]]:
        conn = HTTPConnection(urlparse(location).netloc)
        conn.putrequest("POST", "hello")
        conn.putheader('Transfer-Encoding', 'chunked')
        conn.endheaders()
        conn.send(b"a\r\nabcdefghij\r\n0\r\n")
        for t in trailer:
            time.sleep(0.1)
            conn.send(t)
        resp = conn.getresponse()
        if resp.status != 404:
            raise Exception("Unexpected HTTP response: %d" % resp.status)
        conn.close()

def test_wps_upnp_msearch_reply_failures(dev, apdev):
    """WPS UPnP and M-SEARCH reply failures"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    for i in range(20):
        with alloc_fail(hapd, 1,
                        "next_advertisement;msearchreply_state_machine_handler"):
            ssdp_send_msearch("uuid:" + AP_UUID, no_recv=True)
            wait_fail_trigger(hapd, "GET_ALLOC_FAIL", max_iter=100)
    ssdp_get_location(AP_UUID)

def ap_params(ssid="test-wps-robust", **kwargs):
    params = {"ssid": ssid, "eap_server": "1", "wps_state": "2",
              "wpa_passphrase": "12345678", "wpa": "2",
              "wpa_key_mgmt": "WPA-PSK", "rsn_pairwise": "CCMP"}
    params.update(kwargs)
    return params

def test_wps_upnp_ssdp_port_in_use(dev, apdev):
    """WPS UPnP initialization failure due to SSDP port being in use"""
    params = ap_params(upnp_iface="lo", uuid=AP_UUID)
    hapd = hostapd.add_ap(apdev[0], ap_params(ssid="other"))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # No SO_REUSEADDR to prevent hostapd from binding to the same port
        sock.bind(("0.0.0.0", 1900))
        hapd2 = hostapd.add_ap(apdev[1], params, no_enable=True)
        hapd2.request("ENABLE")
        check_alive(hapd, "SSDP socket failure")
    finally:
        sock.close()

class WPSAPHTTPServerLongURL(WPSAPHTTPServer):
    def handle_upnp_info(self):
        self.wfile.write(gen_upnp_info(controlURL='wps_control' + 3000 * 'A'))

def test_wps_er_long_control_url(dev, apdev):
    """WPS ER and long controlURL"""
    run_wps_er_proto_test(dev[0], WPSAPHTTPServerLongURL)
    check_alive(dev[0], "long controlURL")

class ExtRegistrar:
    """External Registrar (STA) implementation using a STA for association"""
    def __init__(self, dev, hapd, pin):
        self.dev = dev
        self.hapd = hapd
        self.pin = pin
        self.addr = dev.own_addr()
        self.bssid = hapd.own_addr()

    def recv(self, msg_type):
        self.msg, self.attrs, self.raw = recv_wsc_msg(self.hapd, WSC_MSG,
                                                      msg_type)

    def send(self, msg_type, attrs, snonce):
        msg = build_wsc_attr(ATTR_VERSION, '\x10')
        msg += build_attr_msg_type(msg_type)
        msg += build_wsc_attr(ATTR_ENROLLEE_NONCE, self.e_nonce)
        msg += attrs
        msg += build_attr_encr_settings(self.authkey, self.keywrapkey, snonce)
        msg += build_attr_authenticator(self.authkey, self.raw, msg)
        send_wsc_msg(self.hapd, self.addr,
                     build_eap_wsc(2, self.msg['eap_identifier'], msg))

    def to_m3(self):
        self.dev.scan_for_bss(self.bssid, freq=2412)
        self.hapd.dump_monitor()
        self.hapd.request("SET ext_eapol_frame_io 1")
        self.dev.request("SET ext_eapol_frame_io 1")
        self.dev.request("WPS_REG " + self.bssid + " " + self.pin)
        wps_ext_eap_identity_req(self.dev, self.hapd, self.bssid)
        wps_ext_eap_identity_resp(self.hapd, self.dev, self.addr)

        self.recv(WPS_M1)
        self.e_nonce = self.attrs[ATTR_ENROLLEE_NONCE]
        e_pk = self.attrs[ATTR_PUBLIC_KEY]
        r_nonce = 16*b'\x44'
        own_private, r_pk = wsc_dh_init()
        self.authkey, self.keywrapkey = \
            wsc_dh_kdf(e_pk, own_private, self.attrs[ATTR_MAC_ADDR],
                       self.e_nonce, r_nonce)
        self.r_s1, self.r_s2, self.r_hash1, self.r_hash2 = \
            wsc_dev_pw_hash(self.authkey, self.pin, e_pk, r_pk)
        m2, raw = build_m2(self.authkey, self.raw, self.msg['eap_identifier'],
                           self.e_nonce, r_nonce, 16*b'\x33', r_pk, eap_code=2)
        send_wsc_msg(self.hapd, self.addr, m2)
        self.recv(WPS_M3)
        self.hapd.request("SET ext_eapol_frame_io 0")

    def send_m4(self):
        self.send(WPS_M4,
                  build_wsc_attr(ATTR_R_HASH1, self.r_hash1) +
                  build_wsc_attr(ATTR_R_HASH2, self.r_hash2),
                  build_wsc_attr(ATTR_R_SNONCE1, self.r_s1))

    def send_m6(self):
        self.send(WPS_M6, b'', build_wsc_attr(ATTR_R_SNONCE2, self.r_s2))

def expect_setup_locked(hapd, txt):
    # Skip possible retransmissions of the last message
    for i in range(10):
        msg = get_wsc_msg(hapd)
        if msg['wsc_opcode'] == WSC_NACK:
            break
        if msg['wsc_msg_type'] in [WPS_M5, WPS_M7]:
            raise Exception("AP verified AP PIN while locked: " + txt)
    if msg['wsc_opcode'] != WSC_NACK:
        raise Exception("No WSC_NACK seen: " + txt)
    if msg['wsc_attrs'][ATTR_CONFIG_ERROR] != b'\x00\x0f':
        raise Exception("Unexpected configuration error: " + txt)

def run_wps_ap_pin_parallel(dev, apdev, m6):
    hapd = hostapd.add_ap(apdev[0], ap_params(ap_pin=AP_PIN))
    bssid = hapd.own_addr()

    # Bring a session with the correct AP PIN to the point where the next
    # message would verify a half of the AP PIN.
    er = ExtRegistrar(dev[1], hapd, AP_PIN)
    er.to_m3()
    if m6:
        hapd.request("SET ext_eapol_frame_io 1")
        er.send_m4()
        for i in range(5):
            msg = get_wsc_msg(hapd)
            if msg['wsc_msg_type'] == WPS_M5:
                break
        if msg['wsc_msg_type'] != WPS_M5:
            raise Exception("No M5 received")
        er.msg = msg
        er.raw = msg['raw_attrs']
        hapd.request("SET ext_eapol_frame_io 0")

    # Lock the AP setup with another station
    dev[0].scan_for_bss(bssid, freq=2412)
    for i in range(3):
        dev[0].dump_monitor()
        dev[0].request("WPS_REG " + bssid + " 11111111")
        ev = dev[0].wait_event(["WPS-FAIL"], timeout=10)
        if ev is None:
            raise Exception("WPS failure not reported")
        dev[0].request("WPS_CANCEL")
        dev[0].wait_disconnected()
    ev = hapd.wait_event(["WPS-AP-SETUP-LOCKED"], timeout=5)
    if ev is None:
        raise Exception("AP setup not locked")

    # The ongoing session must not be able to continue
    hapd.dump_monitor()
    hapd.request("SET ext_eapol_frame_io 1")
    if m6:
        er.send_m6()
        expect_setup_locked(hapd, "M6")
    else:
        er.send_m4()
        expect_setup_locked(hapd, "M4")

def test_wps_ap_pin_lock_ongoing_m4(dev, apdev):
    """WPS AP PIN lockout and an ongoing session at M4"""
    run_wps_ap_pin_parallel(dev, apdev, False)

def test_wps_ap_pin_lock_ongoing_m6(dev, apdev):
    """WPS AP PIN lockout and an ongoing session at M6"""
    run_wps_ap_pin_parallel(dev, apdev, True)

class ExtEnrollee:
    """External Enrollee implementation using a STA for association"""
    def __init__(self, dev, hapd, pin, uuid_e, manufacturer=''):
        self.dev = dev
        self.hapd = hapd
        self.pin = pin
        self.uuid_e = uuid_e
        self.manufacturer = manufacturer
        self.addr = dev.own_addr()
        self.bssid = hapd.own_addr()

    def start(self):
        """Connect and wait for WSC_Start"""
        self.dev.scan_for_bss(self.bssid, freq=2412)
        self.hapd.dump_monitor()
        self.dev.dump_monitor()
        self.hapd.request("SET ext_eapol_frame_io 1")
        self.dev.request("SET ext_eapol_frame_io 1")
        self.dev.request("WPS_PIN " + self.bssid + " " + self.pin)
        wps_ext_eap_identity_req(self.dev, self.hapd, self.bssid)
        wps_ext_eap_identity_resp(self.hapd, self.dev, self.addr)

        msg = get_wsc_msg(self.hapd)
        if msg['wsc_opcode'] != WSC_Start:
            raise Exception("Unexpected Op-Code for WSC/Start")
        self.msg = msg

    def send_m1(self):
        mac_addr = binascii.unhexlify(self.addr.replace(':', ''))
        e_nonce = 16*b'\x22'
        self.own_private, self.e_pk = wsc_dh_init()
        m1, raw = build_m1(self.msg['eap_identifier'], self.uuid_e, mac_addr,
                           e_nonce, self.e_pk, manufacturer=self.manufacturer,
                           config_methods='\x00\x08')
        send_wsc_msg(self.hapd, self.addr, m1)

    def to_m2(self):
        """Send M1 and return whether M2 (instead of M2D) was received"""
        self.start()
        self.send_m1()
        self.msg = get_wsc_msg(self.hapd)
        self.attrs = self.msg['wsc_attrs']
        self.hapd.request("SET ext_eapol_frame_io 0")
        if self.msg['wsc_msg_type'] == WPS_M2D:
            return False
        if self.msg['wsc_msg_type'] != WPS_M2:
            raise Exception("Unexpected response to M1")
        self.authkey, self.keywrapkey = \
            wsc_dh_kdf(self.attrs[ATTR_PUBLIC_KEY], self.own_private,
                       binascii.unhexlify(self.addr.replace(':', '')),
                       16*b'\x22', self.attrs[ATTR_REGISTRAR_NONCE])
        return True

    def send_m3(self):
        e_s1, e_s2, e_hash1, e_hash2 = \
            wsc_dev_pw_hash(self.authkey, self.pin, self.e_pk,
                            self.attrs[ATTR_PUBLIC_KEY])
        msg = build_wsc_attr(ATTR_VERSION, '\x10')
        msg += build_attr_msg_type(WPS_M3)
        msg += build_wsc_attr(ATTR_REGISTRAR_NONCE,
                              self.attrs[ATTR_REGISTRAR_NONCE])
        msg += build_wsc_attr(ATTR_E_HASH1, e_hash1)
        msg += build_wsc_attr(ATTR_E_HASH2, e_hash2)
        msg += build_attr_authenticator(self.authkey, self.msg['raw_attrs'],
                                        msg)
        send_wsc_msg(self.hapd, self.addr,
                     build_eap_wsc(2, self.msg['eap_identifier'], msg))
        self.e_s1 = e_s1
        self.e_s2 = e_s2

    def recv(self, msg_type):
        for i in range(5):
            self.msg = get_wsc_msg(self.hapd)
            if self.msg['wsc_msg_type'] == msg_type:
                return
        raise Exception("Expected message %d not received" % msg_type)

    def send(self, msg_type, encr):
        msg = build_wsc_attr(ATTR_VERSION, '\x10')
        msg += build_attr_msg_type(msg_type)
        msg += build_wsc_attr(ATTR_REGISTRAR_NONCE,
                              self.attrs[ATTR_REGISTRAR_NONCE])
        msg += build_attr_encr_settings(self.authkey, self.keywrapkey, encr)
        msg += build_attr_authenticator(self.authkey, self.msg['raw_attrs'],
                                        msg)
        send_wsc_msg(self.hapd, self.addr,
                     build_eap_wsc(2, self.msg['eap_identifier'], msg))

    def complete(self):
        """Complete the exchange after M2"""
        self.hapd.dump_monitor()
        self.hapd.request("SET ext_eapol_frame_io 1")
        self.send_m3()
        self.recv(WPS_M4)
        self.send(WPS_M5, build_wsc_attr(ATTR_E_SNONCE1, self.e_s1))
        self.recv(WPS_M6)
        self.send(WPS_M7, build_wsc_attr(ATTR_E_SNONCE2, self.e_s2))
        self.recv(WPS_M8)
        msg = build_wsc_attr(ATTR_VERSION, '\x10')
        msg += build_attr_msg_type(WPS_WSC_DONE)
        msg += build_wsc_attr(ATTR_ENROLLEE_NONCE, 16*b'\x22')
        msg += build_wsc_attr(ATTR_REGISTRAR_NONCE,
                              self.attrs[ATTR_REGISTRAR_NONCE])
        # The STA entry is removed soon after the end of the exchange, so do
        # not wait for anything here.
        send_wsc_msg(self.hapd, self.addr,
                     build_eap_wsc(2, self.msg['eap_identifier'], msg,
                                   opcode=WSC_Done))

    def stop(self):
        self.dev.request("WPS_CANCEL")
        self.dev.wait_disconnected()
        self.dev.request("SET ext_eapol_frame_io 0")
        # Make sure the session gets terminated on the AP as well
        self.hapd.request("DEAUTHENTICATE " + self.addr)
        self.hapd.request("DISASSOCIATE " + self.addr)
        time.sleep(0.1)

def run_wps_pin_lock(dev, apdev, uuid1, uuid2, pin_uuid):
    hapd = hostapd.add_ap(apdev[0], ap_params())
    pin = "12345670"
    hapd.request("WPS_PIN %s %s" % (pin_uuid, pin))

    enrollee1 = ExtEnrollee(dev[0], hapd, pin, uuid1)
    if not enrollee1.to_m2():
        raise Exception("No M2 received for the first Enrollee")

    # The PIN is now in use, so no other session can use it regardless of how
    # many times that is tried.
    enrollee2 = ExtEnrollee(dev[1], hapd, pin, uuid2)
    for i in range(3):
        if enrollee2.to_m2():
            raise Exception("PIN used by two concurrent sessions")
        enrollee2.stop()

    # The first session is able to continue
    hapd.dump_monitor()
    hapd.request("SET ext_eapol_frame_io 1")
    enrollee1.send_m3()
    for i in range(5):
        msg = get_wsc_msg(hapd)
        if msg['wsc_msg_type'] == WPS_M4:
            break
    if msg['wsc_msg_type'] != WPS_M4:
        raise Exception("No M4 received")

    # The PIN has not been fully revealed yet, so a single additional attempt
    # is allowed after the first session gets terminated.
    hapd.request("SET ext_eapol_frame_io 0")
    enrollee1.stop()
    if not enrollee1.to_m2():
        raise Exception("PIN was not unlocked at the end of the session")
    enrollee1.stop()

def test_wps_pin_lock_uuid(dev, apdev):
    """WPS and concurrent use of a PIN with a specific UUID-E"""
    run_wps_pin_lock(dev, apdev, 16*b'\x11', 16*b'\x11',
                     "11111111-1111-1111-1111-111111111111")

def test_wps_pin_lock_wildcard(dev, apdev):
    """WPS and concurrent use of a wildcard PIN"""
    run_wps_pin_lock(dev, apdev, 16*b'\x11', 16*b'\x55', "any")

def test_wps_pin_replacing_pbc(dev, apdev):
    """WPS PIN enabled while PBC mode is active"""
    hapd = hostapd.add_ap(apdev[0], ap_params())
    bssid = hapd.own_addr()
    addr = dev[0].own_addr()
    hapd.request("WPS_PBC")
    if "PBC Status: Active" not in hapd.request("WPS_GET_STATUS"):
        raise Exception("PBC status not shown correctly")
    pin = dev[0].wps_read_pin()
    hapd.request("WPS_PIN any " + pin + " 100 " + addr)
    ev = hapd.wait_event(["WPS-PBC-DISABLE"], timeout=1)
    if ev is None:
        raise Exception("PBC mode was not disabled")
    if "PBC Status: Disabled" not in hapd.request("WPS_GET_STATUS"):
        raise Exception("PBC status not updated")
    dev[0].scan_for_bss(bssid, freq=2412, force_scan=True)
    bss = dev[0].get_bss(bssid)
    if addr.replace(':', '') + 5 * "ffffffffffff" in bss['ie'] or \
       "ffffffffffff" in bss['ie']:
        raise Exception("All stations still authorized")
    dev[0].request("WPS_PIN " + bssid + " " + pin)
    dev[0].wait_connected(timeout=30)

def test_wps_ap_settings_reload(dev, apdev, params):
    """WPS and ap_settings change with configuration reload"""
    bssid = apdev[0]['bssid']
    files = []
    for i in range(2):
        data = build_wsc_attr(ATTR_NETWORK_INDEX, b'\x01')
        data += build_wsc_attr(ATTR_SSID, b"settings-%d" % i)
        data += build_wsc_attr(ATTR_AUTH_TYPE, b'\x00\x20')
        data += build_wsc_attr(ATTR_ENCR_TYPE, b'\x00\x08')
        data += build_wsc_attr(ATTR_NETWORK_KEY, b'passphrase-%d' % i)
        data += build_wsc_attr(ATTR_MAC_ADDR,
                               binascii.unhexlify(bssid.replace(':', '')))
        fname = params['prefix'] + ".ap_settings-%d" % i
        with open(fname, "wb") as f:
            f.write(data)
        files.append(fname)

    hapd = hostapd.add_ap(apdev[0], ap_params(ap_pin=AP_PIN,
                                              ap_settings=files[0]))
    hapd.set("ap_settings", files[1])
    if "OK" not in hapd.request("RELOAD"):
        raise Exception("RELOAD failed")

    dev[0].scan_for_bss(bssid, freq=2412)
    # Have the received credential included in the event message
    dev[0].request("SET wps_cred_processing 1")
    try:
        dev[0].request("WPS_REG " + bssid + " " + AP_PIN)
        ev = dev[0].wait_event(["WPS-CRED-RECEIVED", "WPS-FAIL"], timeout=15)
        if ev is None or "WPS-CRED-RECEIVED" not in ev:
            raise Exception("AP Settings not received")
        if binascii.hexlify(b"settings-1").decode() not in ev:
            raise Exception("Updated AP Settings not used: " + ev)
        dev[0].request("WPS_CANCEL")
    finally:
        dev[0].request("SET wps_cred_processing 0")
        dev[0].request("REMOVE_NETWORK all")

def test_wps_disable_on_reload(dev, apdev):
    """WPS disabled on configuration reload"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    ssdp_get_location(AP_UUID)
    hapd.set("wps_state", "0")
    if "OK" not in hapd.request("RELOAD"):
        raise Exception("RELOAD failed")
    hapd.request("WPS_AP_PIN disable")
    check_alive(hapd, "AP PIN disable")
    if "FAIL" not in hapd.request("WPS_PBC"):
        raise Exception("WPS_PBC accepted with WPS disabled")

def test_wps_disabled_nfc_commands(dev, apdev):
    """WPS NFC control interface commands with WPS disabled"""
    hapd = hostapd.add_ap(apdev[0], {"ssid": "test-wps-disabled"})
    hapd.request("WPS_NFC_TOKEN disable")
    check_alive(hapd, "NFC token disable")
    if "FAIL" not in hapd.request("WPS_NFC_TOKEN enable"):
        raise Exception("NFC token enable accepted")
    if "FAIL" not in hapd.request("NFC_GET_HANDOVER_SEL NDEF WPS-CR"):
        raise Exception("NFC handover select accepted")
    req = dev[0].request("NFC_GET_HANDOVER_REQ NDEF WPS-CR").rstrip()
    if "FAIL" in req:
        raise Exception("Failed to generate NFC connection handover request")
    if "FAIL" not in hapd.request("NFC_REPORT_HANDOVER RESP WPS " + req + " " + req):
        raise Exception("NFC handover report accepted")
    check_alive(hapd, "NFC handover report")

def test_wps_disabled_eap_wsc(dev, apdev, params):
    """EAP-WSC method in EAP user database with WPS disabled"""
    fname = params['prefix'] + ".eap_user"
    with open(fname, "w") as f:
        f.write('"WFA-SimpleConfig-Registrar-1-0"\tWSC\n')
        f.write('"WFA-SimpleConfig-Enrollee-1-0"\tWSC\n')
    ap = hostapd.wpa2_eap_params(ssid="test-wps-disabled")
    ap["eap_server"] = "1"
    ap["eap_user_file"] = fname
    for i in ["auth_server_addr", "auth_server_port",
              "auth_server_shared_secret"]:
        if i in ap:
            del ap[i]
    hapd = hostapd.add_ap(apdev[0], ap)
    for i in ["Registrar", "Enrollee"]:
        dev[0].connect("test-wps-disabled", key_mgmt="WPA-EAP", eap="WSC",
                       identity="WFA-SimpleConfig-%s-1-0" % i,
                       phase1="pin=12345670", scan_freq="2412",
                       wait_connect=False)
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED"], timeout=10)
        if ev is None:
            raise Exception("EAP not started")
        ev = dev[0].wait_event(["CTRL-EVENT-EAP-FAILURE",
                                "CTRL-EVENT-DISCONNECTED"], timeout=15)
        if ev is None:
            raise Exception("EAP failure not reported")
        check_alive(hapd, i)
        dev[0].request("REMOVE_NETWORK all")
        dev[0].dump_monitor()

def test_wps_er_pin_addr_without_er(dev, apdev):
    """WPS_ER_PIN with a MAC address without ER running"""
    if "FAIL" not in dev[0].request("WPS_ER_PIN 02:11:22:33:44:55 12345670"):
        raise Exception("WPS_ER_PIN accepted without ER")
    check_alive(dev[0], "WPS_ER_PIN")

def test_wps_nfc_handover_sel_and_registrar(dev, apdev):
    """WPS AP as an Enrollee after NFC connection handover select"""
    hapd = hostapd.add_ap(apdev[0], ap_params(ap_pin=AP_PIN))
    bssid = hapd.own_addr()
    if "FAIL" in hapd.request("NFC_GET_HANDOVER_SEL NDEF WPS-CR"):
        raise Exception("Failed to generate NFC connection handover select")

    dev[0].scan_for_bss(bssid, freq=2412)
    dev[0].request("WPS_REG " + bssid + " " + AP_PIN)
    ev = dev[0].wait_event(["WPS-CRED-RECEIVED", "WPS-FAIL"], timeout=15)
    check_alive(hapd, "Registrar after NFC handover")
    if ev is None or "WPS-CRED-RECEIVED" not in ev:
        raise Exception("AP Settings not received")
    dev[0].wait_connected()

def subscribe_er(location):
    urls = upnp_get_urls(location)
    eventurl = urlparse(urls['event_sub_url'])
    conn = HTTPConnection(urlparse(location).netloc)
    headers = {"callback": '<http://127.0.0.1:12345/event>',
               "NT": "upnp:event",
               "timeout": "Second-1234"}
    conn.request("SUBSCRIBE", eventurl.path, "\r\n\r\n", headers)
    resp = conn.getresponse()
    if resp.status != 200:
        raise Exception("Unexpected HTTP response: %d" % resp.status)
    sid = resp.getheader("sid")
    conn.close()
    return urls, sid

def set_selected_registrar(location, urls):
    msg = build_wsc_attr(ATTR_VERSION, '\x10')
    msg += build_wsc_attr(ATTR_SELECTED_REGISTRAR, '\x01')
    msg += build_wsc_attr(ATTR_DEV_PASSWORD_ID, '\x00\x00')
    msg += build_wsc_attr(ATTR_SELECTED_REGISTRAR_CONFIG_METHODS, b'\x01\x08')
    status = soap_post(location, urlparse(urls['control_url']).path,
                       "SetSelectedRegistrar", "SetSelectedRegistrar",
                       {"NewMessage": base64.b64encode(msg).decode()})
    if status != 200:
        raise Exception("SetSelectedRegistrar failed: %d" % status)

def check_sel_reg(dev, bssid, expected):
    for i in range(3):
        dev.request("BSS_FLUSH 0")
        dev.scan_for_bss(bssid, freq="2412", force_scan=True)
        bss = dev.get_bss(bssid)
        if ("wps_selected_registrar" in bss) == expected:
            return
    raise Exception("Unexpected Selected Registrar state for %s (expected %s)" % (bssid, expected))

def test_wps_upnp_multi_bss_unsubscribe(dev, apdev):
    """WPS UPnP and Selected Registrar update for all BSSs on unsubscribe"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    hapd2 = add_ssdp_ap(apdev[1], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    urls, sid = subscribe_er(location)
    set_selected_registrar(location, urls)
    check_sel_reg(dev[0], hapd.own_addr(), True)
    check_sel_reg(dev[0], hapd2.own_addr(), True)

    conn = HTTPConnection(urlparse(location).netloc)
    conn.request("UNSUBSCRIBE", urlparse(urls['event_sub_url']).path,
                 "\r\n\r\n", {"sid": sid})
    if conn.getresponse().status != 200:
        raise Exception("UNSUBSCRIBE failed")
    check_sel_reg(dev[0], hapd.own_addr(), False)
    check_sel_reg(dev[0], hapd2.own_addr(), False)

@long_duration_test
def test_wps_upnp_multi_bss_remove(dev, apdev):
    """WPS UPnP and BSS removal with an active Selected Registrar timeout"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    hapd2 = add_ssdp_ap(apdev[1], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    urls, sid = subscribe_er(location)
    set_selected_registrar(location, urls)
    hostapd.remove_bss(apdev[1])
    time.sleep(121)
    check_alive(hapd, "Selected Registrar timeout")
    check_sel_reg(dev[0], hapd.own_addr(), False)

def put_wlan_response(location, urls, addr, msg):
    status = soap_post(location, urlparse(urls['control_url']).path,
                       "PutWLANResponse", "PutWLANResponse",
                       {"NewMessage": base64.b64encode(msg).decode(),
                        "NewWLANEventType": "2",
                        "NewWLANEventMAC": addr})
    if status != 200:
        raise Exception("PutWLANResponse failed: %d" % status)

def test_wps_upnp_er_msg_other_sta(dev, apdev):
    """WPS UPnP and message from an ER for another station"""
    hapd = add_ssdp_ap(apdev[0], AP_UUID)
    location = ssdp_get_location(AP_UUID)
    urls, sid = subscribe_er(location)
    set_selected_registrar(location, urls)

    def m2d(uuid_r):
        msg = build_wsc_attr(ATTR_VERSION, '\x10')
        msg += build_attr_msg_type(WPS_M2D)
        msg += build_wsc_attr(ATTR_ENROLLEE_NONCE, 16*b'\x22')
        msg += build_wsc_attr(ATTR_REGISTRAR_NONCE, 16*b'\x33')
        msg += build_wsc_attr(ATTR_UUID_R, uuid_r)
        return msg

    # Two stations that are in process of using WPS
    enrollee1 = ExtEnrollee(dev[0], hapd, "12345670", 16*b'\x11')
    enrollee1.start()
    enrollee2 = ExtEnrollee(dev[1], hapd, "12345670", 16*b'\x55')
    enrollee2.start()

    # More messages for the first station than what the AP is willing to store
    enrollee1.send_m1()
    enrollee1.recv(WPS_M2D)
    for i in range(30):
        put_wlan_response(location, urls, enrollee1.addr, m2d(16*b'\x77'))
    check_alive(hapd, "pending ER messages")

    # The second station starts its protocol run
    hapd.dump_monitor()
    enrollee2.send_m1()
    enrollee2.recv(WPS_M2D)
    put_wlan_response(location, urls, enrollee2.addr, m2d(16*b'\x88'))

    # Both stations receive only the messages that were sent to them
    for enrollee, uuid_r in [(enrollee1, 16*b'\x77'),
                             (enrollee2, 16*b'\x88')]:
        hapd.dump_monitor()
        ack, attrs = build_ack(enrollee.msg['eap_identifier'], 16*b'\x22',
                               enrollee.msg['wsc_attrs'][ATTR_REGISTRAR_NONCE],
                               eap_code=2)
        send_wsc_msg(hapd, enrollee.addr, ack)
        enrollee.recv(WPS_M2D)
        res = enrollee.msg['wsc_attrs'][ATTR_UUID_R]
        if res != uuid_r:
            raise Exception("Unexpected message delivered to %s: %s" % (enrollee.addr, binascii.hexlify(res).decode()))

    hapd.request("SET ext_eapol_frame_io 0")
    enrollee1.stop()
    enrollee2.stop()

def test_wps_er_concurrent_enrollees(dev, apdev):
    """WPS ER and two concurrent Enrollees"""
    try:
        start_wps_ap(apdev[0])
        hapd = hostapd.Hostapd(apdev[0]['ifname'])
        bssid = hapd.own_addr()
        start_wps_er(dev[0])
        dev[0].request("WPS_ER_LEARN " + AP_UUID + " " + AP_PIN)
        ev = dev[0].wait_event(["WPS-ER-AP-SETTINGS"], timeout=15)
        if ev is None:
            raise Exception("AP learn timed out")
        pins = []
        for i in range(1, 3):
            dev[i].scan_for_bss(bssid, freq=2412)
            pin = dev[i].wps_read_pin()
            uuid = dev[i].get_status_field("uuid")
            dev[0].request("WPS_ER_PIN %s %s %s" % (uuid, pin,
                                                   dev[i].own_addr()))
            pins.append(pin)
        time.sleep(0.2)
        for i in range(1, 3):
            dev[i].dump_monitor()
            dev[i].request("WPS_PIN " + bssid + " " + pins[i - 1])
        for i in range(1, 3):
            ev = dev[i].wait_event(["WPS-SUCCESS", "WPS-FAIL"], timeout=20)
            if ev is None or "WPS-SUCCESS" not in ev:
                raise Exception("Enrollee %d did not report success" % i)
            dev[i].wait_connected()
    finally:
        dev[0].request("WPS_ER_STOP")

def wsc_probe_req(hapd, addr, uuid_e):
    bssid = binascii.unhexlify(hapd.own_addr().replace(':', ''))
    attrs = build_wsc_attr(ATTR_VERSION, '\x10')
    attrs += build_wsc_attr(ATTR_REQUEST_TYPE, '\x01')
    attrs += build_wsc_attr(ATTR_CONFIG_METHODS, b'\x00\x80')
    attrs += build_wsc_attr(ATTR_UUID_E, uuid_e)
    attrs += build_wsc_attr(ATTR_PRIMARY_DEV_TYPE, 8*'\x00')
    attrs += build_wsc_attr(ATTR_DEV_PASSWORD_ID, '\x00\x04')
    ie = b'\x00\x50\xf2\x04' + attrs
    frame = struct.pack('<HH6s6s6sH', 0x0040, 0, bssid, addr, bssid, 0)
    frame += b'\x00\x00' + b'\x01\x04\x02\x04\x0b\x16'
    frame += struct.pack('BB', 221, len(ie)) + ie
    res = hapd.request("MGMT_RX_PROCESS freq=2412 datarate=0 ssi_signal=-30 frame=" + binascii.hexlify(frame).decode())
    if "OK" not in res:
        raise Exception("MGMT_RX_PROCESS failed")
    # Do not let the pending event messages fill the socket buffer
    hapd.dump_monitor()

def test_wps_pbc_many_probe_req(dev, apdev):
    """WPS PBC session overlap detection with a large number of Probe Requests"""
    hapd = hostapd.add_ap(apdev[0], ap_params())
    hapd.set("ext_mgmt_frame_handling", "1")
    # A single Enrollee using multiple addresses does not result in overlap
    for i in range(250):
        wsc_probe_req(hapd, b'\x02\x00\x01\x00\x00' + struct.pack('B', i),
                      16*b'\x11')
    if "OK" not in hapd.request("WPS_PBC"):
        raise Exception("WPS_PBC failed")
    hapd.request("WPS_CANCEL")

    # The second Enrollee must not get hidden by more frames from the first one
    wsc_probe_req(hapd, b'\x02\x00\x02\x00\x00\x00', 16*b'\x22')
    for i in range(250):
        wsc_probe_req(hapd, b'\x02\x00\x03\x00\x00' + struct.pack('B', i),
                      16*b'\x11')
    if "FAIL" not in hapd.request("WPS_PBC"):
        raise Exception("PBC session overlap not detected")

    # Large number of different Enrollees
    for i in range(250):
        wsc_probe_req(hapd, b'\x02\x00\x04\x00\x00' + struct.pack('B', i),
                      15*b'\x33' + struct.pack('B', i))
    if "FAIL" not in hapd.request("WPS_PBC"):
        raise Exception("PBC session overlap not detected (2)")

def start_fake_ap(dev):
    ap_wps.wps_event_url = None
    server, sock = wps_er_start(dev, WPSAPHTTPServer, max_age=60)
    for i in range(3):
        server.handle_request()
    server.server_close()
    sock.close()
    ev = dev.wait_event(["WPS-ER-AP-ADD"], timeout=10)
    if ev is None:
        raise Exception("No WPS-ER-AP-ADD event")
    return urlparse(ap_wps.wps_event_url)

def test_wps_er_many_enrollees(dev, apdev):
    """WPS ER and a large number of Enrollees"""
    attrs = build_wsc_attr(ATTR_VERSION, '\x10')
    attrs += build_wsc_attr(ATTR_REQUEST_TYPE, '\x01')
    attrs += build_wsc_attr(ATTR_CONFIG_METHODS, b'\x01\x08')
    attrs += build_wsc_attr(ATTR_UUID_E, 16*b'\x11')
    attrs += build_wsc_attr(ATTR_PRIMARY_DEV_TYPE, 8*'\x00')
    attrs += build_wsc_attr(ATTR_RF_BANDS, '\x01')
    attrs += build_wsc_attr(ATTR_ASSOC_STATE, '\x00\x00')
    attrs += build_wsc_attr(ATTR_CONFIG_ERROR, '\x00\x00')
    attrs += build_wsc_attr(ATTR_DEV_PASSWORD_ID, '\x00\x00')
    try:
        url = start_fake_ap(dev[0])
        def probe_req(i):
            data = b'\x01' + (b'02:00:00:00:01:%02x' % i) + attrs
            send_wlanevent(url, AP_UUID, data)
            return dev[0].wait_event(["WPS-ER-ENROLLEE-ADD"], timeout=2)
        for i in range(120):
            if probe_req(i) is None:
                raise Exception("Enrollee %d not added" % i)
        dev[0].dump_monitor()
        # The latest entry remains and the oldest one was removed
        send_wlanevent(url, AP_UUID, b'\x01' + b'02:00:00:00:01:77' + attrs)
        if dev[0].wait_event(["WPS-ER-ENROLLEE-ADD"], timeout=0.5):
            raise Exception("The latest entry was not found")
        if probe_req(0) is None:
            raise Exception("The oldest entry was not removed")
    finally:
        dev[0].request("WPS_ER_STOP")

def test_wps_er_many_aps(dev, apdev):
    """WPS ER and a large number of APs"""
    try:
        dev[0].request("WPS_ER_START ifname=lo")
        for i in range(1, 151):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                            socket.inet_aton("127.0.0.1"))
            sock.bind(("127.0.1.%d" % i, 0))
            msg = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            msg += "CACHE-CONTROL: max-age=60\r\n"
            msg += "LOCATION: http://127.0.1.%d:12345/foo.xml\r\n" % i
            msg += "NT: urn:schemas-wifialliance-org:device:WFADevice:1\r\n"
            msg += "NTS: ssdp:alive\r\n"
            msg += "USN: uuid:27ea801a-9e5c-4e73-bd82-f89cbcd1%04x::urn:schemas-wifialliance-org:device:WFADevice:1\r\n\r\n" % i
            sock.sendto(msg.encode(), ("239.255.255.250", 1900))
            sock.close()
        check_alive(dev[0], "many APs")
    finally:
        dev[0].request("WPS_ER_STOP")
    check_alive(dev[0], "ER stop with many APs")

def test_wps_sta_info_ctrl_chars(dev, apdev):
    """WPS and control characters in STA information"""
    hapd = hostapd.add_ap(apdev[0], ap_params())
    pin = "12345670"
    hapd.request("WPS_PIN any " + pin)
    enrollee = ExtEnrollee(dev[0], hapd, pin, 16*b'\x11',
                           manufacturer="Foo\nflags=[AUTHORIZED]")
    if not enrollee.to_m2():
        raise Exception("No M2 received")
    enrollee.complete()
    ev = hapd.wait_event(["WPS-REG-SUCCESS"], timeout=5)
    if ev is None:
        raise Exception("WPS exchange was not completed")
    res = hapd.request("STA " + dev[0].own_addr())
    if "wpsManufacturer=" not in res:
        raise Exception("Device information not included")
    if "wpsManufacturer=Foo_flags=[AUTHORIZED]" not in res.splitlines():
        raise Exception("Control character not masked")
    enrollee.stop()

class WPSAPHTTPServerCtrlChars(WPSAPHTTPServer):
    def handle_upnp_info(self):
        info = gen_upnp_info().decode()
        hdr, payload = info.split('\r\n\r\n', 1)
        name = "<friendlyName>WPS Access Point</friendlyName>"
        # Keep the length of the payload unmodified
        payload = payload.replace(name,
                                  "<friendlyName>WPS\nAccess\rPoint</friendlyName>")
        self.wfile.write((hdr + '\r\n\r\n' + payload).encode())

def test_wps_er_ctrl_chars(dev, apdev):
    """WPS ER and control characters in AP information"""
    try:
        server, sock = wps_er_start(dev[0], WPSAPHTTPServerCtrlChars,
                                    max_age=15)
        for i in range(3):
            server.handle_request()
        server.server_close()
        sock.close()
        ev = dev[0].wait_event(["WPS-ER-AP-ADD"], timeout=10)
        if ev is None:
            raise Exception("No WPS-ER-AP-ADD event")
        if "|WPS_Access_Point|" not in ev:
            raise Exception("Control characters not masked: " + ev)
    finally:
        dev[0].request("WPS_ER_STOP")

def test_wps_ap_settings_invalid_psk(dev, apdev):
    """WPS and AP Settings with invalid 64-character Network Key"""
    ap_settings = build_wsc_attr(ATTR_NETWORK_INDEX, '\x01')
    ap_settings += build_wsc_attr(ATTR_SSID, "test")
    ap_settings += build_wsc_attr(ATTR_AUTH_TYPE, '\x00\x20')
    ap_settings += build_wsc_attr(ATTR_ENCR_TYPE, '\x00\x08')
    ap_settings += build_wsc_attr(ATTR_NETWORK_KEY, 63*'1' + 'q')
    ap_settings += build_wsc_attr(ATTR_MAC_ADDR, binascii.unhexlify(apdev[0]['bssid'].replace(':', '')))
    wps_run_ap_settings_proto(dev, apdev, ap_settings, False)

def test_wps_ap_settings_psk(dev, apdev):
    """WPS and AP Settings with PSK as Network Key"""
    ap_settings = build_wsc_attr(ATTR_NETWORK_INDEX, '\x01')
    ap_settings += build_wsc_attr(ATTR_SSID, "test")
    ap_settings += build_wsc_attr(ATTR_AUTH_TYPE, '\x00\x20')
    ap_settings += build_wsc_attr(ATTR_ENCR_TYPE, '\x00\x08')
    ap_settings += build_wsc_attr(ATTR_NETWORK_KEY, 32*'aF')
    ap_settings += build_wsc_attr(ATTR_MAC_ADDR, binascii.unhexlify(apdev[0]['bssid'].replace(':', '')))
    wps_run_ap_settings_proto(dev, apdev, ap_settings, True)

def test_wps_config_token_from_network(dev, apdev):
    """WPS NFC configuration token from a network profile"""
    psk = 32*"a5"
    id = dev[0].add_network()
    dev[0].set_network_quoted(id, "ssid", "psk")
    dev[0].set_network(id, "psk", psk)
    dev[0].set_network(id, "key_mgmt", "WPA-PSK")
    dev[0].set_network(id, "proto", "RSN")
    dev[0].set_network(id, "pairwise", "CCMP")
    token = dev[0].request("WPS_NFC_CONFIG_TOKEN WPS %d" % id)
    if "FAIL" in token:
        raise Exception("Failed to generate configuration token")
    key = build_wsc_attr(ATTR_NETWORK_KEY, psk)
    if key not in binascii.unhexlify(token.strip()):
        raise Exception("PSK not included in hexstring format")

    id = dev[0].add_network()
    dev[0].set_network_quoted(id, "ssid", "open")
    dev[0].set_network(id, "key_mgmt", "NONE")
    if "FAIL" in dev[0].request("WPS_NFC_CONFIG_TOKEN WPS %d" % id):
        raise Exception("Failed to generate configuration token (open)")

    tests = [("SAE", "sae_password"), ("WPA-EAP", "identity")]
    for key_mgmt, field in tests:
        id = dev[0].add_network()
        dev[0].set_network_quoted(id, "ssid", "secure")
        dev[0].set_network(id, "key_mgmt", key_mgmt)
        dev[0].set_network_quoted(id, field, "something")
        if "FAIL" not in dev[0].request("WPS_NFC_CONFIG_TOKEN WPS %d" % id):
            raise Exception("Configuration token generated for " + key_mgmt)
    dev[0].request("REMOVE_NETWORK all")

def test_wps_long_extra_cred(dev, apdev, params):
    """WPS with long extra_cred"""
    fname = params['prefix'] + ".extra_cred"
    with open(fname, "wb") as f:
        # Unknown attribute to increase the length of the data
        f.write(build_wsc_attr(0x1fff, 1500 * b'\x00'))
    hapd = hostapd.add_ap(apdev[0], ap_params(extra_cred=fname))
    bssid = hapd.own_addr()
    dev[0].scan_for_bss(bssid, freq=2412)
    hapd.request("WPS_PBC")
    dev[0].request("WPS_PBC " + bssid)
    ev = dev[0].wait_event(["WPS-SUCCESS", "WPS-FAIL"], timeout=30)
    check_alive(hapd, "long extra_cred")
    if ev is None or "WPS-SUCCESS" not in ev:
        raise Exception("WPS provisioning failed")
    dev[0].wait_connected()

    if "FAIL" in hapd.request("WPS_NFC_CONFIG_TOKEN WPS"):
        raise Exception("Failed to generate configuration token")
    check_alive(hapd, "configuration token")

def test_wps_long_application_ext(dev, apdev):
    """WPS with long application extension"""
    ext = 16*'11' + 600*'22'
    hapd = hostapd.add_ap(apdev[0], ap_params(wps_application_ext=ext))
    check_alive(hapd, "long wps_application_ext")
    dev[0].scan_for_bss(hapd.own_addr(), freq=2412)

def test_wps_small_fragment_size(dev, apdev):
    """WPS and too small fragment size"""
    hapd = hostapd.add_ap(apdev[0], ap_params(fragment_size="1"))
    bssid = hapd.own_addr()
    dev[0].scan_for_bss(bssid, freq=2412)
    try:
        for val in ["1", "3", "4"]:
            hapd.set("fragment_size", val)
            dev[0].request("SET wps_fragment_size " + val)
            hapd.request("WPS_PBC")
            dev[0].request("WPS_PBC " + bssid)
            # There may not be enough EAP round trips available to complete
            # this, so check only that the attempt is processed.
            dev[0].wait_event(["WPS-SUCCESS", "WPS-FAIL",
                               "CTRL-EVENT-EAP-FAILURE"], timeout=10)
            check_alive(hapd, "hostapd")
            check_alive(dev[0], "wpa_supplicant")
            dev[0].request("WPS_CANCEL")
            hapd.request("WPS_CANCEL")
            dev[0].request("DISCONNECT")
            dev[0].request("ABORT_SCAN")
            dev[0].dump_monitor()
    finally:
        dev[0].request("SET wps_fragment_size 0")
