#
# Trivial test for the hwsim relay
#
# Copyright (C) 2026 Intel Corporation
#
# This software may be distributed under the terms of the BSD license.
# See README for more details.

import hostapd
import hwsim_utils
from relay import HwsimRelay, WaitFrame, radio_addr_for_iface
from relay import bip, ccmp
from relay import frame as frame_mod

async def test_hwsim_relay_passthrough(dev, apdev):
    """Simple test for HwsimRelay() without interceptor function"""
    async with HwsimRelay() as relay:
        relay.add_radio_for_iface(apdev[0]['ifname'])
        relay.add_radio_for_iface(dev[0].ifname)

        hapd = await hostapd.add_ap_async(apdev[0], {"ssid": "open"})
        await dev[0].connect_async("open", key_mgmt="NONE", scan_freq="2412",
                                   bg_scan_period="0")
        ev = await hapd.wait_event_async(["AP-STA-CONNECTED"], timeout=5)
        if ev is None:
            raise Exception("STA didn't connect")
        await hwsim_utils.test_connectivity_async(dev[0], hapd)

async def test_hwsim_relay_bip_verify(dev, apdev):
    """Check python CMAC/CCMP calculations against mac80211"""
    hapd = None

    async with HwsimRelay() as relay:
        relay.add_radio_for_iface(apdev[0]['ifname'])
        relay.add_radio_for_iface(dev[0].ifname)

        def get_tk(addr):
            if hapd is None:
                return None
            ptksa = hapd.get_ptksa(addr.hex(':'), "CCMP")
            if ptksa is None:
                return None
            return bytes.fromhex(ptksa['tk'])

        class CheckBip:
            @staticmethod
            def match(src, freq, frame):
                mme = bip.find_mme(frame)
                if mme is None or not frame_mod.is_beacon(frame) or hapd is None:
                    return None
                key = bytes.fromhex(hapd.request("GET_BIGTK"))
                mic = bip.bip_cmac_mic(key, frame)
                assert mic == mme[-8:], \
                       f"MIC mismatch: {mic.hex()} != {bytes(mme[-8:]).hex()}"
                return frame

        with ccmp.ProtectedMgmtCrypto(relay, get_tk) as pmc, \
             WaitFrame(pmc, [CheckBip]) as bip_waiter, \
             WaitFrame(bip_waiter, [frame_mod.ProtectedFrame]) as prot_waiter:

            params = hostapd.wpa2_params(ssid="test-beacon-prot",
                                         passphrase="12345678")
            params["wpa_key_mgmt"] = "WPA-PSK-SHA256"
            params["ieee80211w"] = "2"
            params["beacon_prot"] = "1"
            params["group_mgmt_cipher"] = "AES-128-CMAC"
            hapd = await hostapd.add_ap_async(apdev[0], params)
            await dev[0].connect_async("test-beacon-prot", psk="12345678",
                                       ieee80211w="2", beacon_prot="1",
                                       key_mgmt="WPA-PSK-SHA256", proto="WPA2",
                                       scan_freq="2412")

            assert await bip_waiter.wait_for_frame(), \
                "No protected beacon found"

            # disconnect to check CCMP with the encrypted deauth
            dev[0].request("DISCONNECT")
            assert await prot_waiter.wait_for_frame(), \
                   "No protected management frame found"
            assert await dev[0].wait_event_async(["CTRL-EVENT-DISCONNECTED"],
                                                 timeout=5), \
                   "STA did not disconnect"

async def test_hwsim_relay_drop_frame(dev, apdev):
    """Validate relay frame dropping"""
    dropped = []
    sta_radio = radio_addr_for_iface(dev[0].ifname)

    def intercept(src, freq, frame):
        if src == sta_radio and \
           frame_mod.is_mgmt_subtype(frame, frame_mod.STYPE_DEAUTH):
            dropped.append(frame)
            return None
        return frame

    async with HwsimRelay(intercept=intercept) as relay:
        relay.add_radio_for_iface(apdev[0]['ifname'])
        relay.add_radio_for_iface(dev[0].ifname)

        hapd = await hostapd.add_ap_async(apdev[0], {"ssid": "open"})
        await dev[0].connect_async("open", key_mgmt="NONE", scan_freq="2412",
                                   bg_scan_period="0")
        ev = await hapd.wait_event_async(["AP-STA-CONNECTED"], timeout=5)
        if ev is None:
            raise Exception("STA didn't connect")
        await hwsim_utils.test_connectivity_async(dev[0], hapd)

        dev[0].request("DISCONNECT")
        ev = await dev[0].wait_event_async(["CTRL-EVENT-DISCONNECTED"],
                                           timeout=5)
        assert ev, "STA did not disconnect"

        ev = await hapd.wait_event_async(["AP-STA-DISCONNECTED"], timeout=1)
        assert ev is None, "AP received the dropped deauth"

    assert dropped, "no deauth frame dropped"

async def test_hwsim_relay_intercept_exception(dev, apdev):
    """Intercept callbacks can raise exceptions and that bubbles out"""
    class InjectedError(Exception):
        pass

    def intercept(src, freq, frame):
        if frame_mod.is_mgmt_subtype(frame, frame_mod.STYPE_ASSOC_REQ):
            raise InjectedError("boom")
        return frame

    try:
        async with HwsimRelay(intercept=intercept) as relay:
            relay.add_radio_for_iface(apdev[0]['ifname'])
            relay.add_radio_for_iface(dev[0].ifname)

            hapd = await hostapd.add_ap_async(apdev[0], {"ssid": "open"})
            await dev[0].connect_async("open", key_mgmt="NONE",
                                       scan_freq="2412", bg_scan_period="0")
    except InjectedError as e:
        pass
    else:
        assert False, "intercept exception was not propagated"
