# EAP helper functions
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import os

import hostapd
from utils import HwsimSkip

def wait_eap_result(dev, success, timeout=10):
    ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS", "CTRL-EVENT-EAP-FAILURE"],
                        timeout=timeout)
    if ev is None:
        raise Exception("EAP result not reported")
    if success and "CTRL-EVENT-EAP-SUCCESS" not in ev:
        raise Exception("EAP failed unexpectedly")
    if not success and "CTRL-EVENT-EAP-SUCCESS" in ev:
        raise Exception("EAP succeeded unexpectedly")

def check_eap_capa(dev, method):
    res = dev.get_capability("eap")
    if method not in res:
        raise HwsimSkip("EAP method %s not supported in the build" % method)

def check_tls13_support(dev):
    tls = dev.request("GET tls_library")
    ok = ['run=OpenSSL', 'wolfSSL']
    for s in ok:
        if s in tls:
            return
    raise HwsimSkip("TLS v1.3 not supported")

def check_subject_match_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("wolfSSL"):
        raise HwsimSkip("subject_match not supported with this TLS library: " + tls)

def check_check_cert_subject_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("wolfSSL"):
        raise HwsimSkip("check_cert_subject not supported with this TLS library: " + tls)

def check_altsubject_match_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("wolfSSL"):
        raise HwsimSkip("altsubject_match not supported with this TLS library: " + tls)

def check_domain_match(dev):
    tls = dev.request("GET tls_library")
    if tls.startswith("internal"):
        raise HwsimSkip("domain_match not supported with this TLS library: " + tls)

def check_domain_suffix_match(dev):
    tls = dev.request("GET tls_library")
    if tls.startswith("internal"):
        raise HwsimSkip("domain_suffix_match not supported with this TLS library: " + tls)

def check_domain_match_full(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("wolfSSL"):
        raise HwsimSkip("domain_suffix_match requires full match with this TLS library: " + tls)

def check_cert_probe_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL") and not tls.startswith("internal"):
        raise HwsimSkip("Certificate probing not supported with this TLS library: " + tls)

def check_ext_cert_check_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("OpenSSL"):
        raise HwsimSkip("ext_cert_check not supported with this TLS library: " + tls)

def check_ocsp_support(dev):
    tls = dev.request("GET tls_library")
    #if tls.startswith("internal"):
    #    raise HwsimSkip("OCSP not supported with this TLS library: " + tls)
    #if "BoringSSL" in tls:
    #    raise HwsimSkip("OCSP not supported with this TLS library: " + tls)
    #if tls.startswith("wolfSSL"):
    #    raise HwsimSkip("OCSP not supported with this TLS library: " + tls)

def check_pkcs5_v15_support(dev):
    tls = dev.request("GET tls_library")
    if "BoringSSL" in tls or "GnuTLS" in tls:
        raise HwsimSkip("PKCS#5 v1.5 not supported with this TLS library: " + tls)

def check_ocsp_multi_support(dev):
    tls = dev.request("GET tls_library")
    if not tls.startswith("internal"):
        raise HwsimSkip("OCSP-multi not supported with this TLS library: " + tls)
    as_hapd = hostapd.Hostapd("as")
    res = as_hapd.request("GET tls_library")
    del as_hapd
    if not res.startswith("internal"):
        raise HwsimSkip("Authentication server does not support ocsp_multi")

def check_pkcs12_support(dev):
    tls = dev.request("GET tls_library")
    #if tls.startswith("internal"):
    #    raise HwsimSkip("PKCS#12 not supported with this TLS library: " + tls)
    if tls.startswith("wolfSSL"):
        raise HwsimSkip("PKCS#12 not supported with this TLS library: " + tls)

def check_dh_dsa_support(dev):
    tls = dev.request("GET tls_library")
    if tls.startswith("internal"):
        raise HwsimSkip("DH DSA not supported with this TLS library: " + tls)

def check_ec_support(dev):
    tls = dev.request("GET tls_library")
    if tls.startswith("internal"):
        raise HwsimSkip("EC not supported with this TLS library: " + tls)

def eap_connect(dev, hapd, method, identity, raw_identity=None,
                sha256=False, expect_failure=False, local_error_report=False,
                maybe_local_error=False, report_failure=False,
                expect_cert_error=None, sha384=False, **kwargs):
    id = dev.connect("test-wpa2-eap", key_mgmt="WPA-EAP WPA-EAP-SHA256 WPA-EAP-SHA384",
                     eap=method, identity=identity, raw_identity=raw_identity,
                     wait_connect=False, scan_freq="2412", ieee80211w="1",
                     **kwargs)
    eap_check_auth(dev, method, True, sha256=sha256,
                   expect_failure=expect_failure,
                   local_error_report=local_error_report,
                   maybe_local_error=maybe_local_error,
                   report_failure=report_failure,
                   expect_cert_error=expect_cert_error,
                   sha384=sha384)
    if expect_failure:
        return id
    if hapd:
        ev = hapd.wait_event(["AP-STA-CONNECTED"], timeout=5)
        if ev is None:
            raise Exception("No connection event received from hostapd")
    return id

def eap_check_auth(dev, method, initial, rsn=True, sha256=False,
                   expect_failure=False, local_error_report=False,
                   maybe_local_error=False, report_failure=False,
                   expect_cert_error=None, sha384=False):
    ev = dev.wait_event(["CTRL-EVENT-EAP-STARTED"], timeout=16)
    if ev is None:
        raise Exception("Association and EAP start timed out")
    ev = dev.wait_event(["CTRL-EVENT-EAP-METHOD",
                         "CTRL-EVENT-EAP-FAILURE"], timeout=10)
    if ev is None:
        raise Exception("EAP method selection timed out")
    if "CTRL-EVENT-EAP-FAILURE" in ev:
        if maybe_local_error:
            return
        raise Exception("Could not select EAP method")
    if method not in ev:
        raise Exception("Unexpected EAP method")
    if expect_cert_error is not None:
        ev = dev.wait_event(["CTRL-EVENT-EAP-TLS-CERT-ERROR",
                             "CTRL-EVENT-EAP-FAILURE",
                             "CTRL-EVENT-EAP-SUCCESS"], timeout=5)
        if ev is None or "reason=%d " % expect_cert_error not in ev:
            raise Exception("Expected certificate error not reported")
    if expect_failure:
        ev = dev.wait_event(["CTRL-EVENT-EAP-FAILURE",
                             "CTRL-EVENT-EAP-SUCCESS"], timeout=5)
        if ev is None:
            raise Exception("EAP failure timed out")
        if "CTRL-EVENT-EAP-SUCCESS" in ev:
            raise Exception("Unexpected EAP success")
        ev = dev.wait_disconnected(timeout=10)
        if maybe_local_error and "locally_generated=1" in ev:
            return
        if not local_error_report:
            if "reason=23" not in ev:
                raise Exception("Proper reason code for disconnection not reported: " + ev)
        return
    if report_failure:
        ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS",
                             "CTRL-EVENT-EAP-FAILURE"], timeout=10)
        if ev is None:
            raise Exception("EAP success timed out")
        if "CTRL-EVENT-EAP-SUCCESS" not in ev:
            raise Exception("EAP failed")
    else:
        ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS"], timeout=10)
        if ev is None:
            raise Exception("EAP success timed out")

    if initial:
        ev = dev.wait_event(["CTRL-EVENT-CONNECTED"], timeout=10)
    else:
        ev = dev.wait_event(["WPA: Key negotiation completed"], timeout=10)
    if ev is None:
        raise Exception("Association with the AP timed out")
    status = dev.get_status()
    if status["wpa_state"] != "COMPLETED":
        raise Exception("Connection not completed")

    if status["suppPortStatus"] != "Authorized":
        raise Exception("Port not authorized")
    if "selectedMethod" not in status:
        logger.info("Status: " + str(status))
        raise Exception("No selectedMethod in status")
    if method not in status["selectedMethod"]:
        raise Exception("Incorrect EAP method status")
    if sha256:
        e = "WPA2-EAP-SHA256"
    elif sha384:
        e = "WPA2-EAP-SHA384"
    elif rsn:
        e = "WPA2/IEEE 802.1X/EAP"
    else:
        e = "WPA/IEEE 802.1X/EAP"
    if status["key_mgmt"] != e:
        raise Exception("Unexpected key_mgmt status: " + status["key_mgmt"])
    return status

def eap_reauth(dev, method, rsn=True, sha256=False, expect_failure=False, sha384=False):
    dev.request("REAUTHENTICATE")
    return eap_check_auth(dev, method, False, rsn=rsn, sha256=sha256,
                          expect_failure=expect_failure, sha384=sha384)

def int_eap_server_params():
    params = {"ssid": "test-wpa2-eap", "wpa": "2", "wpa_key_mgmt": "WPA-EAP",
              "rsn_pairwise": "CCMP", "ieee8021x": "1",
              "eap_server": "1", "eap_user_file": "auth_serv/eap_user.conf",
              "ca_cert": "auth_serv/ca.pem",
              "server_cert": "auth_serv/server.pem",
              "private_key": "auth_serv/server.key",
              "dh_file": "auth_serv/dh.conf"}
    return params

def start_radius_eap_server(apdev, params):
    params["radius_server_clients"] = "auth_serv/radius_clients.conf"
    params["radius_server_auth_port"] = '18128'
    return hostapd.add_ap(apdev, params)

def int_teap_server_params(eap_teap_auth=None,
                           eap_teap_separate_result=None, eap_teap_id=None,
                           eap_teap_method_sequence=None):
    params = int_eap_server_params()
    params['eap_fast_a_id'] = "101112131415161718191a1b1c1dff00"
    params['eap_fast_a_id_info'] = "test server 0"
    if eap_teap_auth:
        params['eap_teap_auth'] = eap_teap_auth
    if eap_teap_separate_result:
        params['eap_teap_separate_result'] = eap_teap_separate_result
    if eap_teap_id:
        params['eap_teap_id'] = eap_teap_id
    if eap_teap_method_sequence:
        params['eap_teap_method_sequence'] = eap_teap_method_sequence
    return params

def check_hlr_auc_gw_support():
    if not os.path.exists("/tmp/hlr_auc_gw.sock"):
        raise HwsimSkip("No hlr_auc_gw available")
