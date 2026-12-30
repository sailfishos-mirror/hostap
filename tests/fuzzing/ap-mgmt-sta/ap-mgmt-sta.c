/*
 * hostapd - Management frame fuzzer with prepared stations
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: WPA2-PSK (default is open)
 *	bits 1-2: ieee80211w (0 = disabled, 1 = optional, 2 and 3 = required);
 *		only used with WPA2-PSK
 *	bit 3: WMM
 *	bit 4: HT
 *	bit 5: VHT; uses the 5 GHz band and enables HT (default is 2.4 GHz)
 *	bit 6: HE
 *	bit 7: radio measurements
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | frame (len)
 *
 * op: bits 5-7 select the event (modulo 6):
 *	0 = receive a frame
 *	1 = receive a frame and report all pending transmitted frames as
 *	    acknowledged once the frame has been processed
 *	2 = report the TX status of a pending transmitted frame
 *	3 = let time pass and run the timers that expire
 *	4 = Data frame from a station that is not associated in the driver
 *	5 = low acknowledgment rate for a station
 *
 * Events 0 and 1 use the frame of the record and these op bits:
 *     bits 0-2 select the transmitter (modulo 5):
 *	0 = pass the frame through untouched (bits 3 and 4 are ignored)
 *	1 = authenticated station
 *	2 = authenticated and associated station
 *	3 = authenticated, associated, and authorized station (using PMF if
 *	    that is enabled)
 *	4 = station that is not known to the AP
 *     bit 3: use broadcast DA and BSSID (default is the address of the AP)
 *     bit 4: set the Protected Frame subfield, i.e., the frame was received
 *	encrypted and has already been decrypted by the driver
 *
 * DA, SA, BSSID, and Sequence Control are replaced in the frame unless the
 * transmitter is 0. In an open BSS, an associated station is authorized
 * without a separate step, so stations 2 and 3 have the same state.
 *
 * Event 2:
 *     bit 0: the frame was not acknowledged
 *     bit 1: use the oldest pending frame (default is the most recent one)
 * Event 3:
 *     bits 0-2: index to the run_time_ms array
 * Events 4 and 5:
 *     bits 0-2 select the station like the transmitter above, but for 0, the
 *	address is in the first six octets of the record
 *     bit 4: the Data frame used the 4-address format (event 4 only)
 * The other op bits and the record contents are ignored in events 2-5.
 *
 * The driver operations store the transmitted frames until their TX status is
 * reported. This is done at most once for each frame, but it can happen after
 * the station has been removed. The events are passed to
 * wpa_supplicant_event(), i.e., they are processed like the events from a real
 * driver interface.
 *
 * eloop does not have a way to run timeouts before their time. The Makefile
 * uses the --wrap option of the linker to replace os_get_reltime() and the
 * select() call in eloop_run() with a virtual clock. Waiting for a timeout
 * moves the clock forward, so the timers are run in the correct order and at
 * the correct (virtual) time without any real delay. The clock is stopped
 * during the other events.
 *
 * There is no 4-way handshake and the EAPOL-Key timeout is only 1 ms with
 * TEST_FUZZ, so all WPA2-PSK stations other than the prepared station 3 are
 * disconnected soon after association if time passes.
 */

#include "utils/includes.h"

#include "utils/common.h"
#include "utils/crc32.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/ieee802_11_defs.h"
#include "drivers/driver.h"
#include "ap/hostapd.h"
#include "ap/ieee802_11.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"
#include "ap/wpa_auth_i.h"
#include "ap/wpa_auth_glue.h"
#include "ap/ap_drv_ops.h"
#include "ap/gas_serv.h"
#include "ap/hw_features.h"
#include "ap/neighbor_db.h"
#include "ap/rrm.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define MAX_TX_FRAMES 8
/* Maximum number of eloop iterations for each event that runs timers */
#define MAX_TIMEOUTS 100

#define CONF_WPA2		BIT(0)
#define CONF_PMF_SHIFT		1
#define CONF_PMF_MASK		0x03
#define CONF_WMM		BIT(3)
#define CONF_HT			BIT(4)
#define CONF_VHT		BIT(5)
#define CONF_HE			BIT(6)
#define CONF_RRM		BIT(7)

#define OP_STA_MASK		0x07
#define OP_BROADCAST		BIT(3)
#define OP_PROTECTED		BIT(4)
#define OP_NO_ACK		BIT(0)
#define OP_OLDEST		BIT(1)
#define OP_TIME_MASK		0x07
#define OP_4ADDR		BIT(4)
#define OP_EVENT_SHIFT		5

enum fuzz_event {
	FUZZ_RX,
	FUZZ_RX_AUTO_ACK,
	FUZZ_TX_STATUS,
	FUZZ_RUN_TIMERS,
	FUZZ_RX_FROM_UNKNOWN,
	FUZZ_LOW_ACK,
	NUM_FUZZ_EVENT
};

enum fuzz_sta {
	STA_RAW,
	STA_AUTH,
	STA_ASSOC,
	STA_AUTHORIZED,
	STA_UNKNOWN,
	NUM_STA
};

const struct wpa_driver_ops *const wpa_drivers[] =
{
	NULL
};

static const u8 ap_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x03, 0x00 };
static const u8 sta_addrs[NUM_STA][ETH_ALEN] = {
	[STA_AUTH] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },
	[STA_ASSOC] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 },
	[STA_AUTHORIZED] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 },
	[STA_UNKNOWN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x04 },
};

/*
 * No time (only the timeouts that are already due), SA Query retry, SA Query
 * timeout, TX status timeout for Deauthentication and Disassociation frames,
 * removal after deauthentication, deauthentication after disassociation,
 * association timeout, and inactivity timeout
 */
static const unsigned int run_time_ms[] = {
	0, 250, 1100, 2000, 5000, 30000, 60000, 300000
};

struct tx_frame {
	u8 *buf;
	size_t len;
};

struct arg_ctx {
	struct hapd_interfaces interfaces;
	struct hostapd_iface *iface;
	struct hostapd_data *hapd;
	u16 seq;
	/* Transmitted frames that are waiting for TX status; oldest first */
	struct tx_frame tx[MAX_TX_FRAMES];
	unsigned int num_tx;
	struct os_reltime last_rx[NUM_STA];
};

static struct os_reltime fuzz_time;
static unsigned int num_timeouts;


int __wrap_os_get_reltime(struct os_reltime *t);
int __wrap_select(int nfds, fd_set *readfds, fd_set *writefds,
		  fd_set *exceptfds, struct timeval *timeout);


int __wrap_os_get_reltime(struct os_reltime *t)
{
	*t = fuzz_time;
	return 0;
}


/* No sockets are registered, so this is only used to wait for a timeout */
int __wrap_select(int nfds, fd_set *readfds, fd_set *writefds,
		  fd_set *exceptfds, struct timeval *timeout)
{
	if (++num_timeouts >= MAX_TIMEOUTS || !timeout) {
		eloop_terminate();
		return 0;
	}

	fuzz_time.sec += timeout->tv_sec;
	fuzz_time.usec += timeout->tv_usec;
	if (fuzz_time.usec >= 1000000) {
		fuzz_time.sec++;
		fuzz_time.usec -= 1000000;
	}

	return 0;
}


static void remove_tx_frame(struct arg_ctx *ctx, unsigned int idx)
{
	ctx->num_tx--;
	os_memmove(&ctx->tx[idx], &ctx->tx[idx + 1],
		   (ctx->num_tx - idx) * sizeof(ctx->tx[0]));
}


static int fuzz_send_mlme(void *priv, const u8 *data, size_t data_len,
			  int noack, unsigned int freq, const u16 *csa_offs,
			  size_t csa_offs_len, int no_encrypt,
			  unsigned int wait, int link_id)
{
	struct arg_ctx *ctx = priv;
	u8 *buf;

	/* TX status is not reported for frames that do not need an ACK */
	if (noack || data_len < IEEE80211_HDRLEN)
		return 0;

	/* A copy of the exact size to detect out of bounds reads */
	buf = os_memdup(data, data_len);
	if (!buf)
		return -1;

	if (ctx->num_tx == MAX_TX_FRAMES) {
		os_free(ctx->tx[0].buf);
		remove_tx_frame(ctx, 0);
	}
	ctx->tx[ctx->num_tx].buf = buf;
	ctx->tx[ctx->num_tx].len = data_len;
	ctx->num_tx++;

	return 0;
}


static int fuzz_send_action(void *priv, unsigned int freq, unsigned int wait,
			    const u8 *dst, const u8 *src, const u8 *bssid,
			    const u8 *data, size_t data_len, int no_cck,
			    int link_id)
{
	struct ieee80211_hdr *hdr;
	u8 *buf;
	int ret;

	buf = os_zalloc(IEEE80211_HDRLEN + data_len);
	if (!buf)
		return -1;
	hdr = (struct ieee80211_hdr *) buf;
	hdr->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_ACTION);
	os_memcpy(hdr->addr1, dst, ETH_ALEN);
	os_memcpy(hdr->addr2, src, ETH_ALEN);
	os_memcpy(hdr->addr3, bssid, ETH_ALEN);
	os_memcpy(buf + IEEE80211_HDRLEN, data, data_len);
	ret = fuzz_send_mlme(priv, buf, IEEE80211_HDRLEN + data_len, 0, freq,
			     NULL, 0, 0, wait, link_id);
	os_free(buf);

	return ret;
}


static int send_disconnect(void *priv, u16 stype, const u8 *own_addr,
			   const u8 *addr, u16 reason)
{
	struct ieee80211_mgmt mgmt;

	os_memset(&mgmt, 0, sizeof(mgmt));
	mgmt.frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT, stype);
	os_memcpy(mgmt.da, addr, ETH_ALEN);
	os_memcpy(mgmt.sa, own_addr, ETH_ALEN);
	os_memcpy(mgmt.bssid, own_addr, ETH_ALEN);
	/* The Reason Code field is at the same location in both frames */
	mgmt.u.deauth.reason_code = host_to_le16(reason);
	return fuzz_send_mlme(priv, (const u8 *) &mgmt,
			      IEEE80211_HDRLEN + sizeof(mgmt.u.deauth), 0, 0,
			      NULL, 0, 0, 0, -1);
}


static int fuzz_sta_deauth(void *priv, const u8 *own_addr, const u8 *addr,
			   u16 reason, int link_id)
{
	return send_disconnect(priv, WLAN_FC_STYPE_DEAUTH, own_addr, addr,
			       reason);
}


static int fuzz_sta_disassoc(void *priv, const u8 *own_addr, const u8 *addr,
			     u16 reason, int link_id)
{
	return send_disconnect(priv, WLAN_FC_STYPE_DISASSOC, own_addr, addr,
			       reason);
}


static void fuzz_poll_client(void *priv, const u8 *own_addr, const u8 *addr,
			     int qos)
{
	struct ieee80211_hdr hdr;

	os_memset(&hdr, 0, sizeof(hdr));
	hdr.frame_control = IEEE80211_FC(WLAN_FC_TYPE_DATA,
					 WLAN_FC_STYPE_NULLFUNC);
	hdr.frame_control |= host_to_le16(WLAN_FC_FROMDS);
	os_memcpy(hdr.addr1, addr, ETH_ALEN);
	os_memcpy(hdr.addr2, own_addr, ETH_ALEN);
	os_memcpy(hdr.addr3, own_addr, ETH_ALEN);
	fuzz_send_mlme(priv, (const u8 *) &hdr, IEEE80211_HDRLEN, 0, 0, NULL,
		       0, 0, 0, -1);
}


static int fuzz_get_inact_sec(void *priv, const u8 *addr)
{
	struct arg_ctx *ctx = priv;
	struct os_reltime age;
	unsigned int i;

	for (i = STA_AUTH; i < NUM_STA; i++) {
		if (ether_addr_equal(addr, sta_addrs[i]))
			break;
	}
	if (i == NUM_STA)
		i = STA_RAW;
	os_reltime_sub(&fuzz_time, &ctx->last_rx[i], &age);

	return age.sec;
}


/* The other operations are not available */
static const struct wpa_driver_ops fuzz_driver = {
	.name = "fuzz",
	.send_mlme = fuzz_send_mlme,
	.send_action = fuzz_send_action,
	.sta_deauth = fuzz_sta_deauth,
	.sta_disassoc = fuzz_sta_disassoc,
	.poll_client = fuzz_poll_client,
	.get_inact_sec = fuzz_get_inact_sec,
};


static struct hostapd_hw_modes * gen_modes(bool band5)
{
	static const int rates[] = {
		10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540
	};
	/* No IEEE 802.11b rates in the 5 GHz band */
	int skip = band5 ? 4 : 0;
	struct hostapd_hw_modes *mode;
	struct he_capabilities *he;
	int i;

	mode = os_zalloc(sizeof(*mode));
	if (!mode)
		return NULL;

	mode->mode = band5 ? HOSTAPD_MODE_IEEE80211A : HOSTAPD_MODE_IEEE80211G;

	mode->num_channels = band5 ? 4 : 11;
	mode->channels = os_calloc(mode->num_channels,
				   sizeof(struct hostapd_channel_data));
	mode->num_rates = ARRAY_SIZE(rates) - skip;
	mode->rates = os_memdup(&rates[skip], mode->num_rates * sizeof(int));
	if (!mode->channels || !mode->rates) {
		hostapd_free_hw_features(mode, 1);
		return NULL;
	}
	for (i = 0; i < mode->num_channels; i++) {
		mode->channels[i].chan = band5 ? 36 + 4 * i : 1 + i;
		mode->channels[i].freq = band5 ? 5180 + 20 * i : 2412 + 5 * i;
	}

	/* Two spatial streams */
	mode->ht_capab = HT_CAP_INFO_SUPP_CHANNEL_WIDTH_SET;
	mode->mcs_set[0] = 0xff;
	mode->mcs_set[1] = 0xff;

	if (band5) {
		WPA_PUT_LE16(&mode->vht_mcs_set[0], 0xfffa);
		WPA_PUT_LE16(&mode->vht_mcs_set[4], 0xfffa);
	}

	he = &mode->he_capab[IEEE80211_MODE_AP];
	he->he_supported = 1;
	he->phy_cap[HE_PHYCAP_CHANNEL_WIDTH_SET_IDX] = band5 ?
		HE_PHYCAP_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G :
		HE_PHYCAP_CHANNEL_WIDTH_SET_40MHZ_IN_2G;
	WPA_PUT_LE16(&he->mcs[0], 0xfffa);
	WPA_PUT_LE16(&he->mcs[2], 0xfffa);

	return mode;
}


static int init_conf(struct hostapd_config *iconf, u8 conf)
{
	static const u8 lci[] = { 0x01, 0x00, MEASURE_TYPE_LCI, 0x00, 0x00 };
	static const u8 civic[] = {
		0x01, 0x00, MEASURE_TYPE_LOCATION_CIVIC, 0x00, 0x00
	};
	struct hostapd_bss_config *bss = iconf->bss[0];
	bool band5 = conf & CONF_VHT;
	u8 pmf = (conf >> CONF_PMF_SHIFT) & CONF_PMF_MASK;

	iconf->driver = &fuzz_driver;
	iconf->hw_mode = band5 ? HOSTAPD_MODE_IEEE80211A :
		HOSTAPD_MODE_IEEE80211G;
	iconf->channel = band5 ? 36 : 1;
	/* The default value is random */
	iconf->he_op.he_bss_color = 1;

	if (conf & (CONF_HT | CONF_VHT)) {
		iconf->ieee80211n = 1;
		iconf->ht_capab |= HT_CAP_INFO_SUPP_CHANNEL_WIDTH_SET;
		iconf->secondary_channel = 1;
		iconf->obss_interval = 300;
	}
	if (conf & CONF_VHT) {
		iconf->ieee80211ac = 1;
		iconf->vht_oper_chwidth = CONF_OPER_CHWIDTH_80MHZ;
		iconf->vht_oper_centr_freq_seg0_idx = 42;
	}
	if (conf & CONF_HE) {
		iconf->ieee80211ax = 1;
		iconf->he_oper_chwidth = iconf->vht_oper_chwidth;
		iconf->he_oper_centr_freq_seg0_idx =
			iconf->vht_oper_centr_freq_seg0_idx;
	}

	os_strlcpy(bss->iface, "fuzz", sizeof(bss->iface));
	os_memcpy(bss->ssid.ssid, "test", 4);
	bss->ssid.ssid_len = 4;
	bss->ssid.ssid_set = 1;
	bss->ssid.short_ssid = ieee80211_crc32(bss->ssid.ssid,
					       bss->ssid.ssid_len);
	bss->wmm_enabled = !!(conf & CONF_WMM);
	bss->enable_dscp_policy_capa = bss->wmm_enabled;
	/* These are used only in the driver events */
	bss->wds_sta = 1;
	bss->disassoc_low_ack = 1;

	if (conf & CONF_WPA2) {
		/* A PSK instead of a passphrase to avoid slow PBKDF2 */
		bss->ssid.wpa_psk = os_zalloc(sizeof(*bss->ssid.wpa_psk));
		if (!bss->ssid.wpa_psk)
			return -1;
		bss->ssid.wpa_psk->group = 1;
		os_memset(bss->ssid.wpa_psk->psk, 0x44, PMK_LEN);
		bss->wpa = WPA_PROTO_RSN;
		bss->wpa_key_mgmt = WPA_KEY_MGMT_PSK;
		bss->rsn_pairwise = WPA_CIPHER_CCMP;
		bss->ieee80211w = pmf >= 2 ? MGMT_FRAME_PROTECTION_REQUIRED :
			(pmf ? MGMT_FRAME_PROTECTION_OPTIONAL :
			 NO_MGMT_FRAME_PROTECTION);
	}

	if (conf & CONF_RRM) {
		bss->radio_measurements[0] = WLAN_RRM_CAPS_LINK_MEASUREMENT |
			WLAN_RRM_CAPS_NEIGHBOR_REPORT |
			WLAN_RRM_CAPS_BEACON_REPORT_PASSIVE |
			WLAN_RRM_CAPS_BEACON_REPORT_ACTIVE |
			WLAN_RRM_CAPS_BEACON_REPORT_TABLE;
		bss->radio_measurements[1] = WLAN_RRM_CAPS_LCI_MEASUREMENT;
		bss->radio_measurements[4] = WLAN_RRM_CAPS_FTM_RANGE_REPORT |
			WLAN_RRM_CAPS_CIVIC_LOCATION_MEASUREMENT;
		iconf->stationary_ap = 1;
		iconf->lci = wpabuf_alloc_copy(lci, sizeof(lci));
		iconf->civic = wpabuf_alloc_copy(civic, sizeof(civic));
		if (!iconf->lci || !iconf->civic)
			return -1;
	}

	hostapd_set_security_params(bss, 1);
	return hostapd_config_check(iconf, 1);
}


/*
 * The parts of hostapd_setup_interface() and hostapd_setup_bss() that are
 * needed to process management frames. RADIUS, EAP server, and EAPOL
 * authenticator are not used in open and WPA2-PSK BSSs.
 */
static int init_hapd(struct arg_ctx *ctx, u8 conf)
{
	struct hostapd_iface *iface;
	struct hostapd_data *hapd;

	iface = hostapd_alloc_iface();
	if (!iface)
		return -1;
	ctx->iface = iface;

	ctx->interfaces.for_each_interface = hostapd_for_each_interface;
	ctx->interfaces.count = 1;
	ctx->interfaces.iface = &ctx->iface;
	dl_list_init(&ctx->interfaces.global_ctrl_dst);
	dl_list_init(&ctx->interfaces.eth_p_oui);
	iface->interfaces = &ctx->interfaces;

	iface->conf = hostapd_config_defaults();
	if (!iface->conf || init_conf(iface->conf, conf) < 0)
		return -1;

	iface->bss = os_calloc(1, sizeof(struct hostapd_data *));
	if (!iface->bss)
		return -1;
	hapd = hostapd_alloc_bss_data(iface, iface->conf, iface->conf->bss[0]);
	if (!hapd)
		return -1;
	iface->bss[0] = hapd;
	iface->num_bss = 1;
	ctx->hapd = hapd;
	os_memcpy(hapd->own_addr, ap_addr, ETH_ALEN);
	hapd->drv_priv = ctx;

	iface->drv_flags = WPA_DRIVER_FLAGS_HT_2040_COEX |
		WPA_DRIVER_FLAGS_DEAUTH_TX_STATUS |
		WPA_DRIVER_FLAGS_FULL_AP_CLIENT_STATE;
	iface->drv_rrm_flags = WPA_DRIVER_FLAGS_TX_POWER_INSERTION;
	iface->hw_features = gen_modes(conf & CONF_VHT);
	if (!iface->hw_features)
		return -1;
	iface->num_hw_features = 1;
	iface->current_mode = iface->hw_features;
	iface->freq = iface->current_mode->channels[0].freq;

	if (hostapd_prepare_rates(hapd, iface->current_mode))
		return -1;
	hapd->started = 1;
	if (hapd->conf->wpa && hostapd_setup_wpa(hapd))
		return -1;
	if (gas_serv_init(hapd))
		return -1;
	if (hapd->wpa_auth && wpa_init_keys(hapd->wpa_auth) < 0)
		return -1;
	hostapd_neighbor_set_own_report(hapd);
	iface->state = HAPD_IFACE_ENABLED;

	return 0;
}


static void deinit_hapd(struct arg_ctx *ctx)
{
	if (ctx->hapd) {
		hostapd_free_stas(ctx->hapd);
		hostapd_free_hapd_data(ctx->hapd);
	}
	if (ctx->iface)
		hostapd_interface_free(ctx->iface);
	while (ctx->num_tx)
		os_free(ctx->tx[--ctx->num_tx].buf);
}


static int add_rsn(struct hostapd_data *hapd, struct sta_info *sta,
		   enum fuzz_sta type)
{
	u8 rsne[] = {
		WLAN_EID_RSN, 20, 0x01, 0x00,
		0x00, 0x0f, 0xac, 0x04, /* CCMP */
		0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, /* CCMP */
		0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, /* PSK */
		0x00, 0x00
	};
	u16 capab = 0;

	if (hapd->conf->ieee80211w == MGMT_FRAME_PROTECTION_REQUIRED)
		capab = WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR;
	else if (hapd->conf->ieee80211w == MGMT_FRAME_PROTECTION_OPTIONAL &&
		 type == STA_AUTHORIZED)
		capab = WPA_CAPABILITY_MFPC;
	WPA_PUT_LE16(&rsne[sizeof(rsne) - 2], capab);

	sta->wpa_sm = wpa_auth_sta_init(hapd->wpa_auth, sta->addr, NULL);
	if (!sta->wpa_sm)
		return -1;
	wpa_auth_set_auth_alg(sta->wpa_sm, sta->auth_alg);
	if (wpa_validate_wpa_ie(hapd->wpa_auth, sta->wpa_sm, hapd->iface->freq,
				rsne, sizeof(rsne), NULL, 0, NULL, 0, NULL, 0,
				NULL, false, NULL) != WPA_IE_OK)
		return -1;
	if (wpa_auth_uses_mfp(sta->wpa_sm))
		sta->flags |= WLAN_STA_MFP;

	return 0;
}


/* The state after handle_auth(), handle_assoc(), and their TX status */
static int add_sta(struct hostapd_data *hapd, enum fuzz_sta type)
{
	struct sta_info *sta;

	sta = ap_sta_add(hapd, sta_addrs[type]);
	if (!sta)
		return -1;
	sta->auth_alg = WLAN_AUTH_OPEN;
	sta->flags |= WLAN_STA_AUTH;
	if (type == STA_AUTH) {
		/* Added to the driver in ap_sta_re_add() */
		sta->added_unassoc = 1;
		return 0;
	}

	sta->capability = WLAN_CAPABILITY_ESS | WLAN_CAPABILITY_SHORT_SLOT_TIME;
	sta->listen_interval = 1;
	if (hapd->conf->wmm_enabled)
		sta->flags |= WLAN_STA_WMM;
	os_memcpy(sta->rrm_enabled_capa, hapd->conf->radio_measurements,
		  sizeof(sta->rrm_enabled_capa));
	if (hostapd_get_aid(hapd, sta) < 0)
		return -1;
	if (hapd->wpa_auth && add_rsn(hapd, sta, type) < 0)
		return -1;

	sta->flags |= WLAN_STA_ASSOC_REQ_OK | WLAN_STA_ASSOC;
	wpa_auth_sm_event(sta->wpa_sm, WPA_ASSOC);
	hostapd_new_assoc_sta(hapd, sta, 0);

	if (type == STA_AUTHORIZED) {
		if (sta->wpa_sm) {
			/*
			 * The state after a completed 4-way handshake; the
			 * pending EAPOL-Key timeout would disconnect the
			 * station in the earlier states.
			 */
			sta->wpa_sm->wpa_ptk_state = WPA_PTK_PTKINITDONE;
			sta->wpa_sm->pairwise_set = true;
			sta->wpa_sm->has_GTK = true;
		}
		ap_sta_set_authorized(hapd, sta, 1);
	}

	return 0;
}


/* Leave measurement requests pending so that the reports are expected */
static void send_rrm_requests(struct hostapd_data *hapd)
{
	const u8 *addr = sta_addrs[STA_AUTHORIZED];

	hostapd_send_lci_req(hapd, addr);
	hostapd_send_range_req(hapd, addr, 0, 1, hapd->own_addr, 1);
	hostapd_send_link_measurement_req(hapd, addr);
}


static void rx_frame(struct arg_ctx *ctx, u8 op, const u8 *data, size_t len)
{
	struct hostapd_frame_info fi;
	struct ieee80211_hdr *hdr;
	enum fuzz_sta type = (op & OP_STA_MASK) % NUM_STA;
	u8 *frame;

	/* A copy of the exact size to detect out of bounds reads */
	frame = os_memdup(data, len);
	if (!frame)
		return;

	if (type != STA_RAW && len >= IEEE80211_HDRLEN) {
		hdr = (struct ieee80211_hdr *) frame;
		os_memcpy(hdr->addr1, ap_addr, ETH_ALEN);
		os_memcpy(hdr->addr2, sta_addrs[type], ETH_ALEN);
		os_memcpy(hdr->addr3, ap_addr, ETH_ALEN);
		if (op & OP_BROADCAST) {
			os_memset(hdr->addr1, 0xff, ETH_ALEN);
			os_memset(hdr->addr3, 0xff, ETH_ALEN);
		}
		if (op & OP_PROTECTED)
			hdr->frame_control |= host_to_le16(WLAN_FC_PROTECTED);
		ctx->seq++;
		hdr->seq_ctrl = host_to_le16(ctx->seq << 4);
	}

	os_memset(&fi, 0, sizeof(fi));
	fi.freq = ctx->iface->freq;
	fi.ssi_signal = -40;
	wpa_hexdump(MSG_MSGDUMP, "fuzzer - frame", frame, len);
	ctx->last_rx[type] = fuzz_time;
	ieee802_11_mgmt(ctx->hapd, frame, len, &fi);
	os_free(frame);
}


static void tx_status(struct arg_ctx *ctx, unsigned int idx, bool ack)
{
	union wpa_event_data event;
	struct tx_frame frame;
	const struct ieee80211_hdr *hdr;
	u16 fc;

	if (idx >= ctx->num_tx)
		return;
	/* Processing of the event may transmit new frames */
	frame = ctx->tx[idx];
	remove_tx_frame(ctx, idx);

	hdr = (const struct ieee80211_hdr *) frame.buf;
	fc = le_to_host16(hdr->frame_control);
	os_memset(&event, 0, sizeof(event));
	if (WLAN_FC_GET_TYPE(fc) == WLAN_FC_TYPE_DATA) {
		/* Only an acknowledged poll is reported */
		if (ack) {
			os_memcpy(event.client_poll.addr, hdr->addr1, ETH_ALEN);
			wpa_supplicant_event(ctx->hapd,
					     EVENT_DRIVER_CLIENT_POLL_OK,
					     &event);
		}
	} else {
		event.tx_status.type = WLAN_FC_GET_TYPE(fc);
		event.tx_status.stype = WLAN_FC_GET_STYPE(fc);
		event.tx_status.dst = hdr->addr1;
		event.tx_status.data = frame.buf;
		event.tx_status.data_len = frame.len;
		event.tx_status.ack = ack;
		event.tx_status.link_id = -1;
		wpa_supplicant_event(ctx->hapd, EVENT_TX_STATUS, &event);
	}
	os_free(frame.buf);
}


static void stop_timers(void *eloop_data, void *user_ctx)
{
	eloop_terminate();
}


static void run_timers(unsigned int ms)
{
	num_timeouts = 0;
	/* This is run after the other timeouts that expire at the same time */
	if (eloop_register_timeout(ms / 1000, (ms % 1000) * 1000, stop_timers,
				   NULL, NULL) < 0)
		return;
	eloop_run();
	eloop_cancel_timeout(stop_timers, NULL, NULL);
}


static void sta_event(struct arg_ctx *ctx, enum fuzz_event type, u8 op,
		      const u8 *data, size_t len)
{
	union wpa_event_data event;
	enum fuzz_sta sta = (op & OP_STA_MASK) % NUM_STA;
	const u8 *addr = sta_addrs[sta];

	if (sta == STA_RAW) {
		if (len < ETH_ALEN)
			return;
		addr = data;
	}

	os_memset(&event, 0, sizeof(event));
	if (type == FUZZ_LOW_ACK) {
		os_memcpy(event.low_ack.addr, addr, ETH_ALEN);
		wpa_supplicant_event(ctx->hapd, EVENT_STATION_LOW_ACK, &event);
		return;
	}

	ctx->last_rx[sta] = fuzz_time;
	event.rx_from_unknown.bssid = ap_addr;
	event.rx_from_unknown.addr = addr;
	event.rx_from_unknown.wds = !!(op & OP_4ADDR);
	event.rx_from_unknown.link_id = -1;
	wpa_supplicant_event(ctx->hapd, EVENT_RX_FROM_UNKNOWN, &event);
}


static void process_record(struct arg_ctx *ctx, u8 op, const u8 *data,
			   size_t len)
{
	enum fuzz_event type = (op >> OP_EVENT_SHIFT) % NUM_FUZZ_EVENT;
	unsigned int i;

	switch (type) {
	case FUZZ_RX:
		rx_frame(ctx, op, data, len);
		break;
	case FUZZ_RX_AUTO_ACK:
		rx_frame(ctx, op, data, len);
		/* The TX status handlers may transmit more frames */
		for (i = 0; i < 2 * MAX_TX_FRAMES && ctx->num_tx; i++)
			tx_status(ctx, 0, true);
		break;
	case FUZZ_TX_STATUS:
		if (ctx->num_tx)
			tx_status(ctx, op & OP_OLDEST ? 0 : ctx->num_tx - 1,
				  !(op & OP_NO_ACK));
		break;
	case FUZZ_RUN_TIMERS:
		run_timers(run_time_ms[op & OP_TIME_MASK]);
		break;
	case FUZZ_RX_FROM_UNKNOWN:
	case FUZZ_LOW_ACK:
		sta_event(ctx, type, op, data, len);
		break;
	default:
		break;
	}
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct arg_ctx ctx;
	const u8 *pos, *end;
	unsigned int records, i;

	if (size < 1 || size > 10000)
		return 0;

	wpa_fuzzer_set_debug_level();

	if (os_program_init())
		return 0;

	/* An arbitrary non-zero time since boot */
	fuzz_time.sec = 1000;
	fuzz_time.usec = 0;

	if (eloop_init()) {
		wpa_printf(MSG_ERROR, "Failed to initialize event loop");
		os_program_deinit();
		return 0;
	}

	os_memset(&ctx, 0, sizeof(ctx));
	for (i = 0; i < NUM_STA; i++)
		ctx.last_rx[i] = fuzz_time;
	if (init_hapd(&ctx, data[0]) < 0 ||
	    add_sta(ctx.hapd, STA_AUTH) < 0 ||
	    add_sta(ctx.hapd, STA_ASSOC) < 0 ||
	    add_sta(ctx.hapd, STA_AUTHORIZED) < 0) {
		wpa_printf(MSG_ERROR, "Failed to initialize the BSS");
		goto fail;
	}
	if (data[0] & CONF_RRM)
		send_rrm_requests(ctx.hapd);

	pos = data + 1;
	end = data + size;
	for (records = 0; records < MAX_RECORDS && end - pos >= 3; records++) {
		u8 op = pos[0];
		u16 len = WPA_GET_BE16(&pos[1]);

		pos += 3;
		if (len > end - pos)
			break;
		process_record(&ctx, op, pos, len);
		pos += len;
	}

fail:
	deinit_hapd(&ctx);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
