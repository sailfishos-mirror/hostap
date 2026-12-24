# EAP helper functions
# Copyright (c), Jouni Malinen <j@w1.fi>
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

def wait_eap_result(dev, success, timeout=10):
    ev = dev.wait_event(["CTRL-EVENT-EAP-SUCCESS", "CTRL-EVENT-EAP-FAILURE"],
                        timeout=timeout)
    if ev is None:
        raise Exception("EAP result not reported")
    if success and "CTRL-EVENT-EAP-SUCCESS" not in ev:
        raise Exception("EAP failed unexpectedly")
    if not success and "CTRL-EVENT-EAP-SUCCESS" in ev:
        raise Exception("EAP succeeded unexpectedly")
