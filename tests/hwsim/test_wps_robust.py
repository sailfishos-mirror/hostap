# WPS robustness tests
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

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
from test_ap_wps import WPSAPHTTPServer, add_ssdp_ap, gen_upnp_info, \
    run_wps_er_proto_test, ssdp_get_location, ssdp_send_msearch, \
    upnp_get_urls, wps_er_start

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
