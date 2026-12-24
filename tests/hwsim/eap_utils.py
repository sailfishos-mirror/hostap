# EAP helper functions
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import hostapd

def wait_eap_result(dev, success, timeout=10):
    ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS", "CTRL-EVENT-EAP-FAILURE"],
                        timeout=timeout)
    if ev is None:
        raise Exception("EAP result not reported")
    if success and "CTRL-EVENT-EAP-SUCCESS" not in ev:
        raise Exception("EAP failed unexpectedly")
    if not success and "CTRL-EVENT-EAP-SUCCESS" in ev:
        raise Exception("EAP succeeded unexpectedly")

def start_radius_eap_server(apdev, params):
    params["radius_server_clients"] = "auth_serv/radius_clients.conf"
    params["radius_server_auth_port"] = '18128'
    return hostapd.add_ap(apdev, params)
