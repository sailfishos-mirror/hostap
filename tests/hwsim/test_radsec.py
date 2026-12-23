# RADIUS/TLS (RadSec) server tests
# Copyright (c) Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import logging
logger = logging.getLogger()
import time

import hostapd
import hwsim_utils
from utils import *
from test_ap_eap import check_check_cert_subject_support

RADSEC_PORT = 2083

def radsec_server_params():
    return {"ssid": "as", "beacon_int": "2000",
            "radius_server_clients": "auth_serv/radius_clients.conf",
            "radius_server_auth_port": "0",
            "radius_server_tls_port": str(RADSEC_PORT),
            "radius_server_tls_ca_cert": "auth_serv/ca.pem",
            "radius_server_tls_server_cert": "auth_serv/server.pem",
            "radius_server_tls_private_key": "auth_serv/server.key",
            "eap_server": "1",
            "eap_user_file": "auth_serv/eap_user.conf",
            "ca_cert": "auth_serv/ca.pem",
            "server_cert": "auth_serv/server.pem",
            "private_key": "auth_serv/server.key"}

def radsec_client_params(params, acct=True, cert="auth_serv/user",
                         addr="127.0.0.1"):
    for s in ["auth", "acct"] if acct else ["auth"]:
        params[s + '_server_addr'] = addr
        params[s + '_server_port'] = str(RADSEC_PORT)
        params[s + '_server_type'] = "TLS"
        params[s + '_server_shared_secret'] = "radsec"
        params[s + '_server_ca_cert'] = "auth_serv/ca.pem"
        params[s + '_server_client_cert'] = cert + ".pem"
        params[s + '_server_private_key'] = cert + ".key"
    return params

def radsec_ap(apdev, **kwargs):
    params = hostapd.wpa2_eap_params(ssid="radsec")
    return hostapd.add_ap(apdev, radsec_client_params(params, **kwargs))

def radsec_connect(dev, wait_connect=True):
    dev.connect("radsec", key_mgmt="WPA-EAP", eap="TTLS",
                identity="user", anonymous_identity="ttls",
                password="password", ca_cert="auth_serv/ca.pem",
                phase2="autheap=GTC", scan_freq="2412",
                wait_connect=wait_connect)

def server_mib(srv):
    return srv.get_mib(param="radius_server")

def wait_server_mib(srv, field, value):
    for i in range(50):
        mib = server_mib(srv)
        if int(mib[field]) >= value:
            return mib
        time.sleep(0.1)
    raise Exception("Unexpected RADIUS server MIB value: %s=%s (expected %d)" %
                    (field, mib[field], value))

def check_no_requests(srv):
    mib = server_mib(srv)
    for f in ["radiusAuthServTotalAccessRequests",
              "radiusAccServTotalRequests"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected request processed: %s=%s" %
                            (f, mib[f]))

def test_radsec_server(dev, apdev):
    """RADIUS/TLS server and client in hostapd"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = radsec_ap(apdev[0])
    radsec_connect(dev[0])
    hapd.wait_sta()
    hwsim_utils.test_connectivity(dev[0], hapd)

    # Second EAP authentication through the already established connection
    radsec_connect(dev[1])
    hapd.wait_sta()

    # Accounting-On and two Accounting-Request/Start
    mib = wait_server_mib(srv, "radiusAccServTotalResponses", 3)
    dev[0].request("DISCONNECT")
    dev[0].wait_disconnected()
    # Accounting-Request/Stop
    mib = wait_server_mib(srv, "radiusAccServTotalResponses", 4)

    if int(mib["radiusAuthServTotalAccessAccepts"]) != 2:
        raise Exception("Unexpected number of Access-Accept messages: " +
                        mib["radiusAuthServTotalAccessAccepts"])
    for f in ["radiusAuthServTotalBadAuthenticators",
              "radiusAuthServTotalMalformedAccessRequests",
              "radiusAuthServTotalUnknownTypes",
              "radiusAccServTotalBadAuthenticators",
              "radiusAccServTotalMalformedRequests"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected server counter: %s=%s" % (f, mib[f]))

    mib = hapd.get_mib()
    for f in ["radiusAuthClientAccessRetransmissions",
              "radiusAuthClientBadAuthenticators",
              "radiusAccClientRetransmissions",
              "radiusAccClientBadAuthenticators"]:
        if int(mib[f]) != 0:
            raise Exception("Unexpected client counter: %s=%s" % (f, mib[f]))

def test_radsec_server_macacl(dev, apdev):
    """RADIUS/TLS server and MAC ACL"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    params = {"ssid": "radsec", "macaddr_acl": "2"}
    hapd = hostapd.add_ap(apdev[0], radsec_client_params(params, acct=False))
    dev[0].connect("radsec", key_mgmt="NONE", scan_freq="2412")
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)

def test_radsec_server_and_udp(dev, apdev):
    """RADIUS/TLS and RADIUS/UDP clients with the same server"""
    params = radsec_server_params()
    params["radius_server_auth_port"] = "18127"
    srv = hostapd.add_ap(apdev[1], params)

    radsec_ap(apdev[0])
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    hostapd.remove_bss(apdev[0])

    params = hostapd.wpa2_eap_params(ssid="radius-udp")
    params['auth_server_port'] = "18127"
    hostapd.add_ap(apdev[0], params)
    dev[1].connect("radius-udp", key_mgmt="WPA-EAP", eap="TTLS",
                   identity="user", anonymous_identity="ttls",
                   password="password", ca_cert="auth_serv/ca.pem",
                   phase2="autheap=GTC", scan_freq="2412")
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 2)

def test_radsec_server_restart(dev, apdev):
    """RADIUS/TLS server restart and client reconnection"""
    srv = hostapd.add_ap(apdev[1], radsec_server_params())
    hapd = radsec_ap(apdev[0])
    radsec_connect(dev[0])
    wait_server_mib(srv, "radiusAccServTotalResponses", 2)
    dev[0].request("REMOVE_NETWORK all")
    dev[0].wait_disconnected()
    wait_server_mib(srv, "radiusAccServTotalResponses", 3)

    srv.disable()
    ev = srv.wait_event(["AP-DISABLED"], timeout=10)
    if ev is None:
        raise Exception("RADIUS server not stopped")
    srv.enable()
    ev = srv.wait_event(["AP-ENABLED", "AP-DISABLED"], timeout=10)
    if ev is None or "AP-ENABLED" not in ev:
        raise Exception("RADIUS server could not be restarted")

    radsec_connect(dev[0])
    # The counters are initialized when the server is started
    wait_server_mib(srv, "radiusAuthServTotalAccessAccepts", 1)
    wait_server_mib(srv, "radiusAccServTotalResponses", 1)

def run_radsec_server_reject(dev, apdev, server_params={}, **kwargs):
    params = radsec_server_params()
    params.update(server_params)
    srv = hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0], **kwargs)
    radsec_connect(dev[0], wait_connect=False)
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-STARTED"], timeout=10)
    if ev is None:
        raise Exception("EAP authentication not started")
    ev = dev[0].wait_event(["CTRL-EVENT-EAP-PROPOSED-METHOD",
                            "CTRL-EVENT-CONNECTED"], timeout=5)
    if ev is not None:
        raise Exception("Unexpected response from RADIUS server: " + ev)
    check_no_requests(srv)

def test_radsec_server_untrusted_client(dev, apdev):
    """RADIUS/TLS server and client certificate from an untrusted CA"""
    run_radsec_server_reject(dev, apdev, cert="auth_serv/rsa3072-user")

def test_radsec_server_unknown_client_addr(dev, apdev):
    """RADIUS/TLS server and unknown client address"""
    params = {"radius_server_clients": "auth_serv/radius_clients_none.conf"}
    run_radsec_server_reject(dev, apdev, server_params=params)

def test_radsec_server_client_subject_mismatch(dev, apdev):
    """RADIUS/TLS server and client certificate subject mismatch"""
    check_check_cert_subject_support(dev[0])
    params = {"radius_server_tls_check_cert_subject": "C=FI/O=w1.fi/CN=AP*"}
    run_radsec_server_reject(dev, apdev, server_params=params)

def test_radsec_server_client_subject_match(dev, apdev):
    """RADIUS/TLS server and client certificate subject match"""
    check_check_cert_subject_support(dev[0])
    params = radsec_server_params()
    params["radius_server_tls_check_cert_subject"] = "C=FI/O=w1.fi/CN=Test*"
    hostapd.add_ap(apdev[1], params)
    radsec_ap(apdev[0])
    radsec_connect(dev[0])

def test_radsec_server_invalid_config(dev, apdev):
    """RADIUS/TLS server and invalid configuration"""
    for field, value in [("radius_server_tls_ca_cert", None),
                         ("radius_server_tls_server_cert", None),
                         ("radius_server_tls_private_key", None),
                         ("radius_server_tls_ca_cert",
                          "auth_serv/does-not-exist.pem"),
                         ("radius_server_tls_private_key",
                          "auth_serv/user.key")]:
        params = radsec_server_params()
        if value:
            params[field] = value
        else:
            del params[field]
        srv = hostapd.add_ap(apdev[1], params, no_enable=True)
        if "FAIL" not in srv.request("ENABLE"):
            raise Exception("Invalid configuration accepted: %s=%s" %
                            (field, value))
        hostapd.remove_bss(apdev[1])

    srv = hostapd.add_ap(apdev[1], radsec_server_params(), no_enable=True)
    for cmd in ["radius_server_tls_port -1", "radius_server_tls_port 65536",
                "radius_server_tls_check_cert_subject "]:
        if "FAIL" not in srv.request("SET " + cmd):
            raise Exception("Invalid value accepted: " + cmd)
