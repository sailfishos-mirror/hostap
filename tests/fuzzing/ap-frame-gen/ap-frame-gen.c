/*
 * hostapd - Beacon, Probe Response, and (Re)Association Response generation
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * The length of the frames that an AP generates is estimated separately from
 * writing the elements into them. This fuzzer builds a configuration from the
 * input and makes hostapd generate the frames with it to find the cases in
 * which more is written than was allocated.
 *
 * The configuration is written directly into struct hostapd_config and struct
 * hostapd_bss_config, but only with values that hostapd/config_file.c accepts.
 * hostapd_config_check() is used as is, i.e., combinations that it rejects are
 * skipped.
 *
 * Input format:
 *
 * HDR_LEN octets of configuration (see enum hdr_field)
 * NUM_BLOBS times: len (2, BE) | data (len)
 *	0 = vendor_elements, 1 = assocresp_elements, 2 = payload of the WPS
 *	element(s) in Beacon frames, 3 = same for Probe Response frames
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | data (len)
 *
 * op: bits 0-2 = enum fuzz_op, bits 3-5 = index of the BSS (modulo the number
 * of BSSs on all interfaces), bits 6-7 = flags that depend on the operation
 *
 * There is no driver to transmit frames and to report their TX status. The
 * stubs read each octet of the frames and templates. Timers are registered and
 * canceled, but their handlers are never run.
 */

#include "utils/includes.h"

#include "utils/common.h"
#include "utils/crc32.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/ieee802_11_defs.h"
#include "common/ieee802_11_common.h"
#include "common/hw_features_common.h"
#include "common/wpa_common.h"
#include "radius/radius_client.h"
#include "ap/hostapd.h"
#include "ap/ieee802_11.h"
#include "ap/beacon.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"
#include "ap/wpa_auth_glue.h"
#include "ap/gas_serv.h"
#include "ap/hw_features.h"
#include "ap/neighbor_db.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define MAX_IFACES 2
#define MAX_BSS 4
/* Maximum MMPDU size without assuming VHT or newer capabilities */
#define MAX_RX_FRAME 2304

/* A configuration file line is at most 4095 characters, including the name of
 * the parameter, and these are encoded as a hexdump. */
#define MAX_VENDOR_ELEMS 2039
#define MAX_ASSOCRESP_ELEMS 2037
/* Clearly more than what wps_build_beacon_ie() and wps_build_probe_resp_ie()
 * use with the maximum length attributes */
#define MAX_WPS_PAYLOAD 600
/* hostapd accepts up to 255 characters */
#define MAX_TIME_ZONE 255

enum hdr_field {
	H_CHAN,		/* 0-1: band (2.4, 5, 6, 2.4 GHz), 2-4: width,
			 * 5-7: position of the primary channel */
	H_PHY,		/* 0: HT, 1: VHT, 2: HE, 3: EHT, 4: UHR, 5: vendor VHT,
			 * 6: use_sta_nsts, 7: AP MLD */
	H_BSS,		/* 0-1: number of BSSs - 1, 2-3: mbssid, 4: second
			 * interface on another band, 5: rnr,
			 * 6-7: unsol_bcast_probe_resp_interval */
	H_REG,		/* 0: 802.11d, 1: 802.11h, 2: local_pwr_constraint,
			 * 3: spectrum_mgmt_required,
			 * 4-6: he_6ghz_reg_pwr_type, 7: reg_*_cli_eirp* */
	H_TXPOWER,	/* channels that have a different maximum TX power */
	H_SSID,		/* 0-4: length - 1, 5-6: ignore_broadcast_ssid */
	H_SEC,		/* 0-1: wpa, 2-3: ieee80211w, 4: beacon_prot,
			 * 5: ssid_protection, 6: rsn_preauth, 7: spp_amsdu */
	H_AKM,		/* 0-5: wpa_key_mgmt, 6-7: group_mgmt_cipher */
	H_CIPHER,	/* 0-4: pairwise, 5-7: rsn_override_pairwise* */
	H_RSNO,		/* 0: rsn_override_key_mgmt, 1: same with _2,
			 * 2: rsn_override_omit_rsnxe, 3-4: security_profiles,
			 * 5-6: rsn_override_mfp*, 7: rsn_override_mlo_compat */
	H_IW,		/* 0: WMM, 1: U-APSD, 2: interworking, 3: hs20,
			 * 4: time_advertisement, 5: bss_load_update_period,
			 * 6: proxy_arp, 7: venue_info and hessid */
	H_MISC,		/* 0: wnm_sleep_mode, 1: bss_transition, 2-3: tdls,
			 * 4: FTM, 5: coloc_intf_reporting, 6-7: multi_ap */
	H_RRM0,		/* radio_measurements[0] */
	H_RRM1,		/* radio_measurements[1] */
	H_ROAMING,	/* 0-2: number of OIs, 3-7: length of an OI */
	H_QOS_MAP,	/* length of qos_map_set */
	H_TIME_ZONE,	/* length of time_zone */
	H_SPR,		/* sr_control */
	H_HE,		/* 0: color disabled, 1: color partial, 2: beamformer,
			 * 3: TWT, 4: bss_max_idle, 5: channel_usage,
			 * 6: he_er_su_disable, 7: he_6ghz_* antenna patterns */
	H_PUNCT0,	/* punct_bitmap (BE) */
	H_PUNCT1,
	H_DBE,		/* 0-2: dbe_bandwidth, 4-7: dbe_punct_bitmap */
	H_DRV,		/* 0: PPE thresholds, 1: 320 MHz, 2: DBE,
			 * 3-5: extended capabilities, 6: DFS channels */
	H_BEACON_INT,	/* beacon_int / 10, dtim_period */
	H_RATES,	/* 0-1: supported/basic rates, 2-7: number of
			 * neighbor database entries */
	H_CHAN_UTIL,	/* channel utilization */
	H_NAS_ID,	/* length of nas_identifier */
	H_BSS_DIFF,	/* 0-3: BSSs with other security, 4-7: BSSs with other
			 * SSID length */
	H_BSS_DISABLE,	/* 0-2: disable_11* for the BSSs selected with 4-7 */
	H_EXT_CAPA,	/* 0: ext_capa, 1: ext_capa_mask, 2-7: length */
	H_WPS,		/* 0-1: wps_state, 2-3: hs20_release,
			 * 4: anqp_domain_id, 5: disable_dgaf, 6: OBSS */
	H_COUNTRY,	/* country3 and power constraint */
	HDR_LEN
};

enum fuzz_blob {
	BLOB_VENDOR,
	BLOB_ASSOCRESP,
	BLOB_WPS_BEACON,
	BLOB_WPS_PROBE_RESP,
	NUM_BLOBS
};

enum fuzz_op {
	/* Update the Beacon template */
	OP_BEACON,
	/* Probe Request frame with data as additional elements.
	 * Flags: 0 = broadcast, 1 = include the SSID of the BSS */
	OP_PROBE_REQ,
	/* Authentication frame. Flags: 0 = data is the complete body instead of
	 * additional elements */
	OP_AUTH,
	/* Authentication (open) and (Re)Association Request frame.
	 * data: capabilities (1, STA_*), links (1), additional elements
	 * Flags: 0 = reassociation, 1 = non-AP MLD */
	OP_ASSOC,
	/* FT authentication and reassociation with FT-PSK.
	 * data: capabilities (1, STA_*), RIC elements */
	OP_FT,
	/* Start a channel switch. data: H_CHAN, H_PUNCT0, H_PUNCT1 */
	OP_CSA,
	/* Start a BSS color change */
	OP_CCA,
	/* Update the beacons of all BSSs */
	OP_BEACON_ALL,
};

#define OP_FLAG0 BIT(6)
#define OP_FLAG1 BIT(7)

#define STA_HT BIT(0)
#define STA_VHT BIT(1)
#define STA_HE BIT(2)
#define STA_EHT BIT(3)
#define STA_UHR BIT(4)
#define STA_WMM BIT(5)
#define STA_VENDOR_VHT BIT(6)
#define STA_EXT_CAPAB BIT(7)

struct fuzz_chan {
	int band; /* 0 = 2.4 GHz, 1 = 5 GHz, 2 = 6 GHz */
	int bw;
	u8 chan;
	u8 seg0;
	u8 op_class; /* only for 6 GHz */
	u8 bit_pos; /* of the primary channel within the bandwidth */
	int sec;
};

struct arg_ctx {
	struct hapd_interfaces interfaces;
	struct hostapd_iface *ifaces[MAX_IFACES];
	struct hostapd_data *hapds[MAX_IFACES * MAX_BSS];
	unsigned int num_hapds;
	const u8 *hdr;
	const u8 *blob[NUM_BLOBS];
	size_t blob_len[NUM_BLOBS];
	u8 ext_capa[EXT_CAPAB_DEFINED_OCTETS];
	u8 ext_capa_mask[EXT_CAPAB_DEFINED_OCTETS];
	u16 seq;
	/* From the last FT Authentication frame sent by the AP */
	bool ft_auth_ok;
	u8 ft_anonce[WPA_NONCE_LEN];
};

static const u8 sta_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
static const u8 ft_sta_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
static const u8 mld_link_sta_addr[ETH_ALEN] = {
	0x02, 0x00, 0x00, 0x00, 0x01, 0x00
};
static const u8 mld_sta_addr[ETH_ALEN] = {
	0x02, 0x00, 0x00, 0x00, 0x02, 0x00
};
static const u8 bcast[ETH_ALEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

static volatile u32 octet_sum;


/* Have the sanitizers check each octet */
static void read_octets(const void *buf, size_t len)
{
	const u8 *pos = buf;
	u32 sum = 0;
	size_t i;

	if (!pos)
		return;
	for (i = 0; i < len; i++)
		sum += pos[i];
	octet_sum += sum;
}


static void read_wpabuf(const struct wpabuf *buf)
{
	if (buf)
		read_octets(wpabuf_head(buf), wpabuf_len(buf));
}


static void read_mbssid(const struct mbssid_data *mbssid)
{
	unsigned int i;

	read_octets(mbssid->mbssid_elem, mbssid->mbssid_elem_len);
	read_octets(mbssid->rnr_elem, mbssid->rnr_elem_len);
	for (i = 0; mbssid->mbssid_elem && i < mbssid->mbssid_elem_count; i++)
		read_octets(mbssid->mbssid_elem_offset[i], 1);
	/* The last offset can be the end of the buffer */
	for (i = 0; mbssid->rnr_elem && i < mbssid->rnr_elem_count; i++)
		read_octets(&mbssid->rnr_elem_offset[i], sizeof(u8 *));
}


static void read_beacon_data(const struct beacon_data *beacon)
{
	read_octets(beacon->head, beacon->head_len);
	read_octets(beacon->tail, beacon->tail_len);
	read_octets(beacon->beacon_ies, beacon->beacon_ies_len);
	read_octets(beacon->proberesp_ies, beacon->proberesp_ies_len);
	read_octets(beacon->assocresp_ies, beacon->assocresp_ies_len);
	read_octets(beacon->probe_resp, beacon->probe_resp_len);
	read_mbssid(&beacon->mbssid);
}


static int fuzz_send_mlme(void *priv, const u8 *data, size_t data_len,
			  int noack, unsigned int freq, const u16 *csa_offs,
			  size_t csa_offs_len, int no_encrypt,
			  unsigned int wait, int link_id)
{
	struct arg_ctx *ctx = priv;
	const struct ieee80211_mgmt *mgmt =
		(const struct ieee80211_mgmt *) data;
	size_t hdr_len = offsetof(struct ieee80211_mgmt, u.auth.variable);
	struct wpa_ft_ies parse;

	wpa_hexdump(MSG_MSGDUMP, "fuzzer - TX frame", data, data_len);
	read_octets(data, data_len);
	if (csa_offs)
		read_octets(csa_offs, csa_offs_len * sizeof(*csa_offs));

	if (data_len > hdr_len &&
	    WLAN_FC_GET_STYPE(le_to_host16(mgmt->frame_control)) ==
	    WLAN_FC_STYPE_AUTH &&
	    le_to_host16(mgmt->u.auth.auth_alg) == WLAN_AUTH_FT &&
	    le_to_host16(mgmt->u.auth.status_code) == WLAN_STATUS_SUCCESS &&
	    wpa_ft_parse_ies(mgmt->u.auth.variable, data_len - hdr_len, &parse,
			     WPA_KEY_MGMT_FT_PSK, false) == 0) {
		if (parse.fte_anonce) {
			os_memcpy(ctx->ft_anonce, parse.fte_anonce,
				  WPA_NONCE_LEN);
			ctx->ft_auth_ok = true;
		}
		wpa_ft_parse_ies_free(&parse);
	}

	return 0;
}


static int fuzz_set_ap(void *priv, struct wpa_driver_ap_params *params)
{
	wpa_hexdump(MSG_MSGDUMP, "fuzzer - Beacon tail",
		    params->tail, params->tail_len);
	read_octets(params->head, params->head_len);
	read_octets(params->tail, params->tail_len);
	read_octets(params->proberesp, params->proberesp_len);
	read_wpabuf(params->beacon_ies);
	read_wpabuf(params->proberesp_ies);
	read_wpabuf(params->assocresp_ies);
	read_mbssid(&params->mbssid);
	read_octets(params->ubpr.unsol_bcast_probe_resp_tmpl,
		    params->ubpr.unsol_bcast_probe_resp_tmpl_len);

	return 0;
}


static int fuzz_switch_channel(void *priv, struct csa_settings *settings)
{
	read_beacon_data(&settings->beacon_csa);
	read_beacon_data(&settings->beacon_after);
	read_octets(settings->ubpr.unsol_bcast_probe_resp_tmpl,
		    settings->ubpr.unsol_bcast_probe_resp_tmpl_len);

	return 0;
}


static int fuzz_switch_color(void *priv, struct cca_settings *settings)
{
	read_beacon_data(&settings->beacon_cca);
	read_beacon_data(&settings->beacon_after);
	read_octets(settings->ubpr.unsol_bcast_probe_resp_tmpl,
		    settings->ubpr.unsol_bcast_probe_resp_tmpl_len);

	return 0;
}


const struct wpa_driver_ops *const wpa_drivers[] =
{
	NULL
};

/* The name makes hostapd_setup_wpa() not open packet sockets for FT */
static const struct wpa_driver_ops fuzz_driver = {
	.name = "none",
	.send_mlme = fuzz_send_mlme,
	.set_ap = fuzz_set_ap,
	.switch_channel = fuzz_switch_channel,
	.switch_color = fuzz_switch_color,
};


static int fuzz_mld_ctrl_iface_init(struct hostapd_mld *mld)
{
	return 0;
}


static void fuzz_mld_ctrl_iface_deinit(struct hostapd_mld *mld)
{
}


static int chan_to_freq(int band, u8 chan)
{
	if (band == 0)
		return 2407 + 5 * chan;
	return (band == 1 ? 5000 : 5950) + 5 * chan;
}


/* max_bw is in units of 20 MHz as a power of two */
static void get_chan(struct fuzz_chan *chan, int band, u8 val, int max_bw)
{
	static const u8 op_classes[] = { 131, 132, 133, 134, 137 };
	int bw = (val >> 2) & 0x07;
	int num = 1, base, pos = val >> 5;

	os_memset(chan, 0, sizeof(*chan));
	if (bw > max_bw)
		bw = max_bw;
	chan->band = band;
	chan->bw = 20 << bw;

	if (band == 0) {
		chan->chan = 6;
		if (bw) {
			chan->sec = (pos & 1) ? -1 : 1;
			chan->seg0 = 6 + 2 * chan->sec;
		}
		return;
	}

	num <<= bw;
	if (band == 1) {
		/* Channels 36-64 or 100-128 */
		base = (val & BIT(7)) && bw < 4 ? 100 : 36;
		pos = pos & 0x07;
	} else {
		/* Channels 1-29 or, with 320 MHz, 1-61 */
		base = 1;
		if (bw == 4)
			pos *= 2;
		chan->op_class = op_classes[bw];
	}
	chan->chan = base + 4 * pos;
	chan->bit_pos = pos % num;
	chan->seg0 = base + 4 * (pos - pos % num) + 2 * (num - 1);
	if (bw)
		chan->sec = (pos & 1) ? -1 : 1;
}


static int add_channels(struct hostapd_hw_modes *mode, int band, u8 txpower,
			bool dfs)
{
	int i, num;

	num = band == 0 ? 13 : (band == 1 ? 28 : 59);
	mode->channels = os_calloc(num, sizeof(struct hostapd_channel_data));
	if (!mode->channels)
		return -1;
	mode->num_channels = num;
	for (i = 0; i < num; i++) {
		struct hostapd_channel_data *chan = &mode->channels[i];

		if (band == 0)
			chan->chan = 1 + i;
		else if (band == 2)
			chan->chan = 1 + 4 * i;
		else if (i < 8)
			chan->chan = 36 + 4 * i;
		else if (i < 20)
			chan->chan = 100 + 4 * (i - 8);
		else
			chan->chan = 149 + 4 * (i - 20);
		chan->freq = chan_to_freq(band, chan->chan);
		chan->max_tx_power = (txpower & BIT(i % 8)) ? 23 : 20;
		if (dfs && band == 1 && i >= 4 && i < 20)
			chan->flag |= HOSTAPD_CHAN_RADAR |
				HOSTAPD_CHAN_DFS_AVAILABLE;
	}

	return 0;
}


static struct hostapd_hw_modes * gen_mode(int band, const u8 *hdr)
{
	static const int rates[] = {
		10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540
	};
	/* IEEE 802.11b rates only in the 2.4 GHz band */
	int skip = band ? 4 : 0;
	struct hostapd_hw_modes *mode;
	struct he_capabilities *he;
	struct eht_capabilities *eht;
	struct uhr_capabilities *uhr;

	mode = os_zalloc(sizeof(*mode));
	if (!mode)
		return NULL;

	mode->mode = band ? HOSTAPD_MODE_IEEE80211A : HOSTAPD_MODE_IEEE80211G;
	mode->is_6ghz = band == 2;
	mode->num_rates = ARRAY_SIZE(rates) - skip;
	mode->rates = os_memdup(&rates[skip], mode->num_rates * sizeof(int));
	if (!mode->rates ||
	    add_channels(mode, band, hdr[H_TXPOWER],
			 hdr[H_DRV] & BIT(6)) < 0) {
		hostapd_free_hw_features(mode, 1);
		return NULL;
	}

	/* Two spatial streams */
	mode->ht_capab = HT_CAP_INFO_SUPP_CHANNEL_WIDTH_SET;
	mode->mcs_set[0] = 0xff;
	mode->mcs_set[1] = 0xff;
	WPA_PUT_LE16(&mode->vht_mcs_set[0], 0xfffa);
	WPA_PUT_LE16(&mode->vht_mcs_set[4], 0xfffa);

	he = &mode->he_capab[IEEE80211_MODE_AP];
	he->he_supported = 1;
	he->phy_cap[HE_PHYCAP_CHANNEL_WIDTH_SET_IDX] = band ?
		HE_PHYCAP_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G |
		HE_PHYCAP_CHANNEL_WIDTH_SET_160MHZ_IN_5G :
		HE_PHYCAP_CHANNEL_WIDTH_SET_40MHZ_IN_2G;
	os_memset(he->mcs, 0xff, sizeof(he->mcs));
	WPA_PUT_LE16(&he->mcs[0], 0xfffa);
	WPA_PUT_LE16(&he->mcs[2], 0xfffa);
	WPA_PUT_LE16(&he->mcs[4], 0xfffa);
	WPA_PUT_LE16(&he->mcs[6], 0xfffa);

	eht = &mode->eht_capab[IEEE80211_MODE_AP];
	eht->eht_supported = true;
	if (band == 2 && (hdr[H_DRV] & BIT(1)))
		eht->phy_cap[EHT_PHYCAP_320MHZ_IN_6GHZ_SUPPORT_IDX] |=
			EHT_PHYCAP_320MHZ_IN_6GHZ_SUPPORT_MASK;
	os_memset(eht->mcs, 0x22, sizeof(eht->mcs));

	if (hdr[H_DRV] & BIT(0)) {
		/* Eight spatial streams and all RU sizes */
		he->phy_cap[HE_PHYCAP_PPE_THRESHOLD_PRESENT_IDX] |=
			HE_PHYCAP_PPE_THRESHOLD_PRESENT;
		he->ppet[0] = 0x7f;
		eht->phy_cap[EHT_PHYCAP_PPE_THRESHOLD_PRESENT_IDX] |=
			EHT_PHYCAP_PPE_THRESHOLD_PRESENT;
		WPA_PUT_LE16(eht->ppet, 0x01f7);
	}

	uhr = &mode->uhr_capab[IEEE80211_MODE_AP];
	uhr->uhr_supported = true;
	if (band && (hdr[H_DRV] & BIT(2)))
		uhr->mac[1] |= IEEE80211_UHR_MAC_CAP1_DBE_SUPP;

	return mode;
}


static int get_akms(u8 val, bool band6)
{
	int akm = 0;

	if (val & BIT(0))
		akm |= WPA_KEY_MGMT_PSK;
	if (val & BIT(1))
		akm |= WPA_KEY_MGMT_PSK_SHA256;
	if (val & BIT(2))
		akm |= WPA_KEY_MGMT_FT_PSK;
	/* These AKMs are not allowed in the 6 GHz band */
	if (band6)
		akm = 0;
	if (val & BIT(3))
		akm |= WPA_KEY_MGMT_IEEE8021X;
	if (val & BIT(4))
		akm |= WPA_KEY_MGMT_IEEE8021X_SHA256;
	if (val & BIT(5))
		akm |= WPA_KEY_MGMT_FT_IEEE8021X;
	if (!akm)
		akm = band6 ? WPA_KEY_MGMT_IEEE8021X_SHA256 :
			WPA_KEY_MGMT_PSK;
	return akm;
}


static int set_security(struct hostapd_bss_config *bss, const u8 *hdr, int band,
			bool alt)
{
	static const int bip[] = {
		WPA_CIPHER_AES_128_CMAC, WPA_CIPHER_BIP_GMAC_128,
		WPA_CIPHER_BIP_GMAC_256, WPA_CIPHER_BIP_CMAC_256
	};
	static const int profiles[][4] = {
		{ -1 }, { 0, -1 }, { 0, 1, 9, -1 }, { 127, -1 }
	};
	u8 sec = hdr[H_SEC], akm = hdr[H_AKM], cipher = hdr[H_CIPHER];
	u8 rsno = hdr[H_RSNO], profile = (rsno >> 3) & 0x03;
	int pmf = (sec >> 2) & 0x03;

	if (alt) {
		sec ^= 0x03;
		akm ^= 0x3f;
	}

	bss->wpa = sec & 0x03;
	if (band == 2) {
		bss->wpa = WPA_PROTO_RSN;
		pmf = 2;
	}
	if (!bss->wpa)
		return 0;

	bss->ieee80211w = pmf >= 2 ? MGMT_FRAME_PROTECTION_REQUIRED :
		(pmf ? MGMT_FRAME_PROTECTION_OPTIONAL :
		 NO_MGMT_FRAME_PROTECTION);
	bss->beacon_prot = !!(sec & BIT(4));
	bss->ssid_protection = !!(sec & BIT(5));
	bss->rsn_preauth = !!(sec & BIT(6));
	bss->spp_amsdu = !!(sec & BIT(7));

	bss->wpa_key_mgmt = get_akms(akm, band == 2);
	bss->group_mgmt_cipher = bip[akm >> 6];
	if (wpa_key_mgmt_wpa_ieee8021x(bss->wpa_key_mgmt)) {
		bss->ieee802_1x = 1;
		bss->eap_server = 1;
	}

	bss->rsn_pairwise = 0;
	if ((cipher & BIT(0)) && band != 2)
		bss->rsn_pairwise |= WPA_CIPHER_TKIP;
	if (cipher & BIT(1))
		bss->rsn_pairwise |= WPA_CIPHER_CCMP;
	if (cipher & BIT(2))
		bss->rsn_pairwise |= WPA_CIPHER_GCMP;
	if (cipher & BIT(3))
		bss->rsn_pairwise |= WPA_CIPHER_CCMP_256;
	if (cipher & BIT(4))
		bss->rsn_pairwise |= WPA_CIPHER_GCMP_256;
	if (!bss->rsn_pairwise)
		bss->rsn_pairwise = WPA_CIPHER_CCMP;
	bss->wpa_pairwise = bss->rsn_pairwise;

	/* A PSK instead of a passphrase to avoid slow PBKDF2 */
	bss->ssid.wpa_psk = os_zalloc(sizeof(*bss->ssid.wpa_psk));
	if (!bss->ssid.wpa_psk)
		return -1;
	bss->ssid.wpa_psk->group = 1;
	os_memset(bss->ssid.wpa_psk->psk, 0x44, PMK_LEN);
	bss->ft_psk_generate_local = 1;

	if (rsno & BIT(0)) {
		bss->rsn_override_key_mgmt = get_akms(akm >> 1, band == 2);
		bss->rsn_override_pairwise = (cipher & BIT(5)) ?
			WPA_CIPHER_GCMP_256 | WPA_CIPHER_CCMP : WPA_CIPHER_CCMP;
		bss->rsn_override_mfp = (rsno >> 5) & 0x01 ?
			MGMT_FRAME_PROTECTION_REQUIRED :
			NO_MGMT_FRAME_PROTECTION;
	}
	if (rsno & BIT(1)) {
		bss->rsn_override_key_mgmt_2 = get_akms(akm >> 2, band == 2);
		bss->rsn_override_pairwise_2 = (cipher & BIT(6)) ?
			WPA_CIPHER_GCMP_256 | WPA_CIPHER_GCMP |
			WPA_CIPHER_CCMP_256 : WPA_CIPHER_GCMP_256;
		bss->rsn_override_mfp_2 = (rsno >> 6) & 0x01 ?
			MGMT_FRAME_PROTECTION_REQUIRED :
			NO_MGMT_FRAME_PROTECTION;
	}
	bss->rsn_override_omit_rsnxe = !!(rsno & BIT(2));
	bss->rsn_override_mlo_compat = !!(rsno & BIT(7));
	if (profile) {
		bss->security_profiles = os_memdup(profiles[profile],
						   sizeof(profiles[profile]));
		if (!bss->security_profiles)
			return -1;
	}

	return 0;
}


static char * gen_str(size_t len)
{
	char *str = os_zalloc(len + 1);

	if (str)
		os_memset(str, 'A', len);
	return str;
}


static int set_interworking(struct hostapd_bss_config *bss, const u8 *hdr)
{
	u8 iw = hdr[H_IW];
	unsigned int i, len;

	bss->proxy_arp = !!(iw & BIT(6));
	bss->bss_load_update_period = (iw & BIT(5)) ? 50 : 0;

	if (iw & BIT(4)) {
		bss->time_advertisement = 2;
		len = hdr[H_TIME_ZONE];
		if (len) {
			if (len < 4)
				len = 4;
			if (len > MAX_TIME_ZONE)
				len = MAX_TIME_ZONE;
			bss->time_zone = gen_str(len);
			if (!bss->time_zone)
				return -1;
		}
	}

	len = hdr[H_QOS_MAP] % 59 & ~1;
	if (len >= 16) {
		bss->qos_map_set_len = len;
		os_memset(bss->qos_map_set, 0x07, len);
	}

	if (!(iw & BIT(2)))
		return 0;
	bss->interworking = 1;
	bss->access_network_type = 2;
	bss->internet = 1;
	if (iw & BIT(7)) {
		bss->venue_info_set = 1;
		bss->venue_group = 7;
		bss->venue_type = 1;
		os_memset(bss->hessid, 0x02, ETH_ALEN);
	}

	bss->roaming_consortium_count = hdr[H_ROAMING] & 0x07;
	if (bss->roaming_consortium_count) {
		bss->roaming_consortium =
			os_calloc(bss->roaming_consortium_count,
				  sizeof(struct hostapd_roaming_consortium));
		if (!bss->roaming_consortium) {
			bss->roaming_consortium_count = 0;
			return -1;
		}
	}
	for (i = 0; i < bss->roaming_consortium_count; i++)
		bss->roaming_consortium[i].len = 3 + (hdr[H_ROAMING] >> 3) % 13;

	if ((iw & BIT(3)) && (bss->wpa & WPA_PROTO_RSN) &&
	    (bss->rsn_pairwise & ~WPA_CIPHER_TKIP)) {
		bss->hs20 = 1;
		bss->hs20_release = 1 + ((hdr[H_WPS] >> 2) & 0x03) % 3;
		bss->anqp_domain_id = (hdr[H_WPS] & BIT(4)) ? 1234 : 0;
		bss->disable_dgaf = !!(hdr[H_WPS] & BIT(5));
	}

	return 0;
}


static int set_bss(struct arg_ctx *ctx, struct hostapd_config *iconf,
		   unsigned int iface_idx, unsigned int idx, int band)
{
	static const int rates_a[] = { 60, 120, 240, 0 };
	struct hostapd_bss_config *bss = iconf->bss[idx];
	const u8 *hdr = ctx->hdr;
	size_t len;
	int res;

	os_memset(bss->bssid, 0, ETH_ALEN);
	bss->bssid[0] = 0x02;
	bss->bssid[4] = 0x03 + iface_idx;
	bss->bssid[5] = idx;

	len = 1 + (hdr[H_SSID] & 0x1f);
	if (hdr[H_BSS_DIFF] & BIT(4 + idx))
		len = 33 - len;
	os_memset(bss->ssid.ssid, 'a' + idx, len);
	bss->ssid.ssid_len = len;
	bss->ssid.ssid_set = 1;
	bss->ssid.short_ssid = ieee80211_crc32(bss->ssid.ssid, len);
	bss->ignore_broadcast_ssid = ((hdr[H_SSID] >> 5) & 0x03) % 3;
	if (iconf->mbssid)
		bss->ignore_broadcast_ssid = 0;

	if (set_security(bss, hdr, band, hdr[H_BSS_DIFF] & BIT(idx)) < 0 ||
	    set_interworking(bss, hdr) < 0)
		return -1;

	bss->nas_identifier = gen_str(1 + hdr[H_NAS_ID] % FT_R0KH_ID_MAX_LEN);
	if (!bss->nas_identifier)
		return -1;
	bss->mobility_domain[0] = 0xa1;
	bss->mobility_domain[1] = 0xb2 + idx;
	os_memcpy(bss->r1_key_holder, bss->bssid, ETH_ALEN);

	if (hdr[H_BSS_DISABLE] & BIT(4 + idx)) {
		res = hdr[H_BSS_DISABLE] & 0x07;
		bss->disable_11n = res == 1 || res == 2;
		bss->disable_11ac = res == 2 || res == 3;
		bss->disable_11ax = res == 4;
		bss->disable_11be = res == 4 || res == 5;
		bss->disable_11bn = res >= 4;
	}
	if (iconf->ieee80211be && !bss->disable_11be && (hdr[H_PHY] & BIT(7)))
		bss->mld_ap = 1;
	/* The interface name is shared by the affiliated APs of an AP MLD */
	if (bss->mld_ap)
		os_snprintf(bss->iface, sizeof(bss->iface), "mld%u", idx);
	else
		os_snprintf(bss->iface, sizeof(bss->iface), "wlan%u-%u",
			    iface_idx, idx);

	bss->vendor_vht = !!(hdr[H_PHY] & BIT(5));
	bss->use_sta_nsts = !!(hdr[H_PHY] & BIT(6));
	bss->rnr = !!(hdr[H_BSS] & BIT(5));
	bss->unsol_bcast_probe_resp_interval = ((hdr[H_BSS] >> 6) & 0x03) * 5;

	bss->wmm_enabled = !!(hdr[H_IW] & BIT(0));
	bss->wmm_uapsd = !!(hdr[H_IW] & BIT(1));

	bss->wnm_sleep_mode = !!(hdr[H_MISC] & BIT(0));
	bss->bss_transition = !!(hdr[H_MISC] & BIT(1));
	bss->tdls = (hdr[H_MISC] >> 2) & 0x03;
	bss->ftm_responder = !!(hdr[H_MISC] & BIT(4));
	bss->ftm_initiator = !!(hdr[H_MISC] & BIT(4));
	bss->coloc_intf_reporting = !!(hdr[H_MISC] & BIT(5));
	bss->multi_ap = (hdr[H_MISC] >> 6) & 0x03;
	bss->bss_max_idle = !!(hdr[H_HE] & BIT(4));
	bss->radio_measurements[0] = hdr[H_RRM0];
	bss->radio_measurements[1] = hdr[H_RRM1];
	bss->dtim_period = 1 + hdr[H_BEACON_INT] % 255;

	if (hdr[H_RATES] & BIT(0)) {
		bss->supported_rates = os_memdup(rates_a, sizeof(rates_a));
		if (!bss->supported_rates)
			return -1;
	}
	if (hdr[H_RATES] & (BIT(0) | BIT(1))) {
		bss->basic_rates = os_memdup(rates_a, sizeof(rates_a));
		if (!bss->basic_rates)
			return -1;
	}

	/* This can only change bits; the length comes from the driver */
	len = 1 + (hdr[H_EXT_CAPA] >> 2);
	if (hdr[H_EXT_CAPA] & BIT(0)) {
		bss->ext_capa = wpabuf_alloc(len);
		if (!bss->ext_capa)
			return -1;
		os_memset(wpabuf_put(bss->ext_capa, len), 0xff, len);
	}
	if (hdr[H_EXT_CAPA] & BIT(1)) {
		bss->ext_capa_mask = wpabuf_alloc(len);
		if (!bss->ext_capa_mask)
			return -1;
		os_memset(wpabuf_put(bss->ext_capa_mask, len), 0xff, len);
	}

	len = ctx->blob_len[BLOB_VENDOR];
	if (len) {
		bss->vendor_elements =
			wpabuf_alloc_copy(ctx->blob[BLOB_VENDOR],
					  len > MAX_VENDOR_ELEMS ?
					  MAX_VENDOR_ELEMS : len);
		if (!bss->vendor_elements)
			return -1;
	}
	len = ctx->blob_len[BLOB_ASSOCRESP];
	if (len) {
		bss->assocresp_elements =
			wpabuf_alloc_copy(ctx->blob[BLOB_ASSOCRESP],
					  len > MAX_ASSOCRESP_ELEMS ?
					  MAX_ASSOCRESP_ELEMS : len);
		if (!bss->assocresp_elements)
			return -1;
	}

	/* WPS is not used in the 6 GHz band */
	if (band != 2)
		bss->wps_state = (hdr[H_WPS] & 0x03) % 3;

	hostapd_set_security_params(bss, 1);
	return 0;
}


/* Same as hostapd_config_bss() */
static int add_bss_config(struct hostapd_config *iconf)
{
	struct hostapd_bss_config **all, *bss;

	all = os_realloc_array(iconf->bss, iconf->num_bss + 1,
			       sizeof(struct hostapd_bss_config *));
	if (!all)
		return -1;
	iconf->bss = all;
	bss = os_zalloc(sizeof(*bss));
	if (!bss)
		return -1;
	bss->radius = os_zalloc(sizeof(*bss->radius));
	if (!bss->radius) {
		os_free(bss);
		return -1;
	}
	iconf->bss[iconf->num_bss++] = bss;
	iconf->last_bss = bss;
	hostapd_config_defaults_bss(bss);
	return 0;
}


static void set_reg(struct hostapd_config *iconf, const u8 *hdr, int band)
{
	u8 reg = hdr[H_REG];

	iconf->country[0] = 'U';
	iconf->country[1] = 'S';
	iconf->country[2] = hdr[H_COUNTRY];
	if (reg & BIT(0)) {
		iconf->ieee80211d = 1;
		iconf->ieee80211h = !!(reg & BIT(1));
		if (reg & BIT(2)) {
			iconf->local_pwr_constraint = hdr[H_COUNTRY];
			iconf->spectrum_mgmt_required = !!(reg & BIT(3));
		}
	}
	iconf->he_6ghz_reg_pwr_type = (reg >> 4) & 0x07;
	if (iconf->he_6ghz_reg_pwr_type > HE_REG_INFO_6GHZ_AP_TYPE_MAX)
		iconf->he_6ghz_reg_pwr_type = 0;
	if (reg & BIT(7)) {
		iconf->reg_def_cli_eirp_psd = 10;
		iconf->reg_sub_cli_eirp_psd = 12;
		iconf->reg_def_cli_eirp = 30;
	}
}


static void set_phy(struct hostapd_config *iconf, const u8 *hdr,
		    const struct fuzz_chan *chan)
{
	u8 phy = hdr[H_PHY], he = hdr[H_HE], bitmap = hdr[H_DBE] >> 4;
	u16 punct = WPA_GET_BE16(&hdr[H_PUNCT0]);
	enum oper_chan_width width;

	iconf->ieee80211n = !!(phy & BIT(0));
	iconf->ieee80211ac = !!(phy & BIT(1));
	iconf->ieee80211ax = !!(phy & BIT(2)) || chan->band == 2;
	iconf->ieee80211be = iconf->ieee80211ax && (phy & BIT(3));
	/* UHR can only be used with an AP MLD */
	iconf->ieee80211bn = iconf->ieee80211be && (phy & BIT(4)) &&
		(phy & BIT(7));

	iconf->hw_mode = chan->band ? HOSTAPD_MODE_IEEE80211A :
		HOSTAPD_MODE_IEEE80211G;
	iconf->channel = chan->chan;
	iconf->op_class = chan->op_class;
	iconf->secondary_channel = chan->sec;
	if (chan->sec)
		iconf->ht_capab |= HT_CAP_INFO_SUPP_CHANNEL_WIDTH_SET;
	if (hdr[H_WPS] & BIT(6))
		iconf->obss_interval = 300;

	width = chan->bw == 80 ? CONF_OPER_CHWIDTH_80MHZ :
		(chan->bw == 160 ? CONF_OPER_CHWIDTH_160MHZ :
		 (chan->bw == 320 ? CONF_OPER_CHWIDTH_320MHZ :
		  CONF_OPER_CHWIDTH_USE_HT));
	hostapd_set_oper_chwidth(iconf, width);
	if (chan->bw > 40 || chan->band == 2)
		hostapd_set_oper_centr_freq_seg0_idx(iconf, chan->seg0);

	/* The default value is random */
	iconf->he_op.he_bss_color = 1;
	iconf->he_op.he_bss_color_disabled = !!(he & BIT(0));
	iconf->he_op.he_bss_color_partial = !!(he & BIT(1));
	iconf->he_phy_capab.he_su_beamformer = !!(he & BIT(2));
	iconf->he_phy_capab.he_su_beamformee = !!(he & BIT(2));
	iconf->he_phy_capab.he_mu_beamformer = !!(he & BIT(2));
	iconf->eht_phy_capab.su_beamformer = !!(he & BIT(2));
	iconf->he_op.he_twt_responder = !!(he & BIT(3));
	iconf->channel_usage = !!(he & BIT(5));
	iconf->he_op.he_er_su_disable = !!(he & BIT(6));
	iconf->he_6ghz_rx_ant_pat = !!(he & BIT(7));
	iconf->he_6ghz_tx_ant_pat = !!(he & BIT(7));
	iconf->spr.sr_control = hdr[H_SPR] & 0x1f;

	/* hostapd_set_freq_params() rejects the other bitmaps */
	if (iconf->ieee80211be && chan->bw >= 80 &&
	    is_punct_bitmap_valid(chan->bw, chan->bit_pos, punct))
		iconf->punct_bitmap = punct;
	if (iconf->ieee80211bn && chan->band) {
		iconf->dbe_bandwidth = (hdr[H_DBE] & 0x07) % 6;
		if (iconf->dbe_bandwidth)
			iconf->dbe_punct_bitmap = bitmap;
	}
}


static struct wpabuf * gen_wps_ie(const u8 *data, size_t len)
{
	struct wpabuf *buf;

	if (len > MAX_WPS_PAYLOAD)
		len = MAX_WPS_PAYLOAD;
	buf = wpabuf_alloc(len + 6 * (len / 251 + 1));
	if (!buf)
		return NULL;
	while (len) {
		size_t frag = len > 251 ? 251 : len;

		wpabuf_put_u8(buf, WLAN_EID_VENDOR_SPECIFIC);
		wpabuf_put_u8(buf, 4 + frag);
		wpabuf_put_be32(buf, WPS_IE_VENDOR_TYPE);
		wpabuf_put_data(buf, data, frag);
		data += frag;
		len -= frag;
	}

	return buf;
}


static int add_neighbors(struct hostapd_data *hapd, unsigned int num)
{
	struct wpa_ssid_value ssid;
	u8 bssid[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x08, 0x00 };
	unsigned int i;

	os_memset(&ssid, 0, sizeof(ssid));
	os_memcpy(ssid.ssid, "neighbor", 8);
	ssid.ssid_len = 8;

	for (i = 0; i < num; i++) {
		struct wpabuf *nr;
		int res;

		bssid[5] = i;
		nr = wpabuf_alloc(ETH_ALEN + 4 + 3);
		if (!nr)
			return -1;
		wpabuf_put_data(nr, bssid, ETH_ALEN);
		wpabuf_put_le32(nr, 0);
		wpabuf_put_u8(nr, 115);
		wpabuf_put_u8(nr, 36);
		wpabuf_put_u8(nr, 9);
		res = hostapd_neighbor_set(hapd, bssid, &ssid, nr, NULL, NULL,
					   0, 0);
		wpabuf_free(nr);
		if (res < 0)
			return -1;
	}

	return 0;
}


/* The parts of hostapd_setup_bss() that affect the generated frames */
static int setup_bss(struct arg_ctx *ctx, struct hostapd_data *hapd)
{
	struct hostapd_iface *iface = hapd->iface;
	static const u8 time_adv[] = {
		WLAN_EID_TIME_ADVERTISEMENT, 17, 2, 0xe5, 0x07, 1, 1, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 1
	};

	if (hostapd_prepare_rates(hapd, iface->current_mode))
		return -1;
	hapd->started = 1;
	if (hapd->iconf->ieee80211bn)
		hapd->sta_aid[1] |= 0x7f800000;

#ifdef CONFIG_IEEE80211BE
	if (hapd->conf->mld_ap) {
		if (!hapd->mld)
			return -1;
		if (!hapd->mld->fbss)
			os_memcpy(hapd->mld->mld_addr, hapd->own_addr,
				  ETH_ALEN);
		if (hostapd_mld_add_link(hapd))
			return -1;
	}
#endif /* CONFIG_IEEE80211BE */

	/* The real contents depend on the current time */
	if (hapd->conf->time_advertisement == 2) {
		hapd->time_adv = wpabuf_alloc_copy(time_adv, sizeof(time_adv));
		if (!hapd->time_adv)
			return -1;
	}

	if (hapd->conf->wpa &&
	    (hostapd_setup_wpa(hapd) || wpa_init_keys(hapd->wpa_auth) < 0))
		return -1;
	if (gas_serv_init(hapd))
		return -1;

	if (hapd->conf->wps_state) {
		if (ctx->blob_len[BLOB_WPS_BEACON])
			hapd->wps_beacon_ie = gen_wps_ie(
				ctx->blob[BLOB_WPS_BEACON],
				ctx->blob_len[BLOB_WPS_BEACON]);
		if (ctx->blob_len[BLOB_WPS_PROBE_RESP])
			hapd->wps_probe_resp_ie = gen_wps_ie(
				ctx->blob[BLOB_WPS_PROBE_RESP],
				ctx->blob_len[BLOB_WPS_PROBE_RESP]);
	}

	hostapd_neighbor_set_own_report(hapd);
	return add_neighbors(hapd, ctx->hdr[H_RATES] >> 2);
}


static int add_iface(struct arg_ctx *ctx, int band)
{
	const u8 *hdr = ctx->hdr;
	unsigned int idx = ctx->interfaces.count;
	struct hostapd_iface *iface;
	struct hostapd_config *iconf;
	struct fuzz_chan chan;
	size_t i, num_bss = 1 + (hdr[H_BSS] & 0x03);
	int max_bw;

	iface = hostapd_alloc_iface();
	if (!iface)
		return -1;
	ctx->ifaces[idx] = iface;
	ctx->interfaces.count++;
	iface->interfaces = &ctx->interfaces;

	iconf = iface->conf = hostapd_config_defaults();
	if (!iconf)
		return -1;
	iconf->driver = &fuzz_driver;

	max_bw = band == 0 ? 1 : 3;
	if (band == 2 && (hdr[H_PHY] & BIT(3)) && (hdr[H_DRV] & BIT(1)))
		max_bw = 4;
	if (band < 2 && !(hdr[H_PHY] & (BIT(1) | BIT(2))))
		max_bw = 1;
	if (band < 2 && !(hdr[H_PHY] & BIT(0)))
		max_bw = 0;
	get_chan(&chan, band, hdr[H_CHAN], max_bw);
	set_phy(iconf, hdr, &chan);
	set_reg(iconf, hdr, band);
	iconf->beacon_int = 10 * (1 + hdr[H_BEACON_INT]);
	if (iconf->ieee80211ax)
		iconf->mbssid = ((hdr[H_BSS] >> 2) & 0x03) % 3;

	while (iconf->num_bss < num_bss) {
		if (add_bss_config(iconf) < 0)
			return -1;
	}
	for (i = 0; i < num_bss; i++) {
		if (set_bss(ctx, iconf, idx, i, band) < 0)
			return -1;
	}
	if (hostapd_config_check(iconf, 1) < 0)
		return -1;

	iface->drv_flags = WPA_DRIVER_FLAGS_HT_2040_COEX |
		WPA_DRIVER_FLAGS_AP_CSA |
		WPA_DRIVER_FLAGS_AP_UAPSD |
		WPA_DRIVER_FLAGS_BEACON_PROTECTION |
		WPA_DRIVER_FLAGS_PROBE_RESP_OFFLOAD |
		WPA_DRIVER_FLAGS_FULL_AP_CLIENT_STATE;
	iface->drv_flags2 = WPA_DRIVER_FLAGS2_MLO;
	iface->mbssid_max_interfaces = 16;
	iface->ema_max_periodicity = 16;
	iface->channel_utilization = hdr[H_CHAN_UTIL];
	iface->extended_capa = ctx->ext_capa;
	iface->extended_capa_mask = ctx->ext_capa_mask;
	iface->extended_capa_len = ((hdr[H_DRV] >> 3) & 0x07) * 2;

	iface->hw_features = gen_mode(band, hdr);
	if (!iface->hw_features)
		return -1;
	iface->num_hw_features = 1;
	iface->current_mode = iface->hw_features;
	iface->freq = chan_to_freq(band, chan.chan);

	iface->bss = os_calloc(num_bss, sizeof(struct hostapd_data *));
	if (!iface->bss)
		return -1;
	for (i = 0; i < num_bss; i++) {
		struct hostapd_data *hapd;

		hapd = hostapd_alloc_bss_data(iface, iconf, iconf->bss[i]);
		if (!hapd)
			return -1;
		iface->bss[i] = hapd;
		iface->num_bss++;
		hapd->msg_ctx = hapd;
		hapd->drv_priv = ctx;
		os_memcpy(hapd->own_addr, iconf->bss[i]->bssid, ETH_ALEN);
		hostapd_bss_setup_multi_link(hapd, &ctx->interfaces);
		ctx->hapds[ctx->num_hapds++] = hapd;
	}

	return 0;
}


static int init_ap(struct arg_ctx *ctx)
{
	int band = (ctx->hdr[H_CHAN] & 0x03) % 3;
	unsigned int i;

	ctx->interfaces.for_each_interface = hostapd_for_each_interface;
	ctx->interfaces.mld_ctrl_iface_init = fuzz_mld_ctrl_iface_init;
	ctx->interfaces.mld_ctrl_iface_deinit = fuzz_mld_ctrl_iface_deinit;
	ctx->interfaces.iface = ctx->ifaces;
	dl_list_init(&ctx->interfaces.global_ctrl_dst);
	dl_list_init(&ctx->interfaces.eth_p_oui);
	os_memset(ctx->ext_capa, 0x55, sizeof(ctx->ext_capa));
	os_memset(ctx->ext_capa_mask, 0x55, sizeof(ctx->ext_capa_mask));

	if (add_iface(ctx, band) < 0)
		return -1;
	/* A co-located AP on another band */
	if ((ctx->hdr[H_BSS] & BIT(4)) &&
	    add_iface(ctx, band == 2 ? 1 : 2) < 0)
		return -1;

	for (i = 0; i < ctx->num_hapds; i++) {
		if (setup_bss(ctx, ctx->hapds[i]) < 0)
			return -1;
	}
	for (i = 0; i < ctx->interfaces.count; i++)
		ctx->ifaces[i]->state = HAPD_IFACE_ENABLED;

	return 0;
}


static void deinit_ap(struct arg_ctx *ctx)
{
	unsigned int i;

	for (i = 0; i < ctx->interfaces.count; i++) {
		if (ctx->ifaces[i]->conf)
			hostapd_interface_deinit(ctx->ifaces[i]);
	}
	for (i = 0; i < ctx->interfaces.count; i++)
		hostapd_interface_free(ctx->ifaces[i]);
#ifdef CONFIG_IEEE80211BE
	for (i = 0; i < ctx->interfaces.mld_count; i++) {
		os_free(ctx->interfaces.mld[i]->ctrl_interface);
		os_free(ctx->interfaces.mld[i]);
	}
	os_free(ctx->interfaces.mld);
#endif /* CONFIG_IEEE80211BE */
}


static struct wpabuf * start_frame(struct arg_ctx *ctx, u16 stype,
				   const u8 *da, const u8 *sa, const u8 *bssid,
				   size_t extra_len)
{
	struct wpabuf *buf;

	buf = wpabuf_alloc(2000 + extra_len);
	if (!buf)
		return NULL;
	wpabuf_put_le16(buf, WLAN_FC_TYPE_MGMT << 2 | stype << 4);
	wpabuf_put_le16(buf, 0);
	wpabuf_put_data(buf, da, ETH_ALEN);
	wpabuf_put_data(buf, sa, ETH_ALEN);
	wpabuf_put_data(buf, bssid, ETH_ALEN);
	ctx->seq++;
	wpabuf_put_le16(buf, ctx->seq << 4);
	return buf;
}


static void rx_frame(struct arg_ctx *ctx, struct hostapd_data *hapd,
		     struct wpabuf *buf)
{
	const struct ieee80211_mgmt *mgmt = wpabuf_head(buf);
	struct hostapd_frame_info fi;
	unsigned int i;

	os_memset(&fi, 0, sizeof(fi));
	fi.freq = hapd->iface->freq;
	fi.ssi_signal = -40;
	wpa_hexdump_buf(MSG_MSGDUMP, "fuzzer - RX frame", buf);

	if (wpabuf_len(buf) > MAX_RX_FRAME) {
		wpabuf_free(buf);
		return;
	}

	if (!is_broadcast_ether_addr(mgmt->bssid)) {
		ieee802_11_mgmt(hapd, wpabuf_head(buf), wpabuf_len(buf), &fi);
	} else {
		for (i = 0; i < hapd->iface->num_bss; i++)
			ieee802_11_mgmt(hapd->iface->bss[i], wpabuf_head(buf),
					wpabuf_len(buf), &fi);
	}
	wpabuf_free(buf);
}


static void put_ssid_rates(struct wpabuf *buf, struct hostapd_data *hapd,
			   bool ssid)
{
	static const u8 rates[] = {
		WLAN_EID_SUPP_RATES, 8, 12, 18, 24, 36, 48, 72, 96, 108
	};
	size_t len = ssid ? hapd->conf->ssid.ssid_len : 0;

	wpabuf_put_u8(buf, WLAN_EID_SSID);
	wpabuf_put_u8(buf, len);
	wpabuf_put_data(buf, hapd->conf->ssid.ssid, len);
	wpabuf_put_data(buf, rates, sizeof(rates));
}


static void rx_probe_req(struct arg_ctx *ctx, struct hostapd_data *hapd, u8 op,
			 const u8 *data, size_t len)
{
	const u8 *addr = (op & OP_FLAG0) ? bcast : hapd->own_addr;
	struct wpabuf *buf;

	buf = start_frame(ctx, WLAN_FC_STYPE_PROBE_REQ, addr, sta_addr, addr,
			  len);
	if (!buf)
		return;
	put_ssid_rates(buf, hapd, op & OP_FLAG1);
	wpabuf_put_data(buf, data, len);
	rx_frame(ctx, hapd, buf);
}


/* Basic Multi-Link element of a non-AP MLD */
static void put_basic_mle(struct wpabuf *buf, struct hostapd_data *hapd,
			  u16 links, bool assoc)
{
	u8 *len_pos;
	unsigned int link;

	wpabuf_put_u8(buf, WLAN_EID_EXTENSION);
	len_pos = wpabuf_put(buf, 1);
	wpabuf_put_u8(buf, WLAN_EID_EXT_MULTI_LINK);
	wpabuf_put_le16(buf, MULTI_LINK_CONTROL_TYPE_BASIC |
			(assoc ? BASIC_MULTI_LINK_CTRL_PRES_MLD_CAPA : 0));
	wpabuf_put_u8(buf, 1 + ETH_ALEN + (assoc ? 2 : 0));
	wpabuf_put_data(buf, mld_sta_addr, ETH_ALEN);
	if (assoc) {
		wpabuf_put_le16(buf, 1);
		/* The elements of the profiles are inherited */
		for (link = 0; link < 3; link++) {
			if (!(links & BIT(link)) || link == hapd->mld_link_id)
				continue;
			wpabuf_put_u8(buf,
				      MULTI_LINK_SUB_ELEM_ID_PER_STA_PROFILE);
			wpabuf_put_u8(buf, 2 + 1 + ETH_ALEN + 2);
			wpabuf_put_le16(buf, link |
					BASIC_MLE_STA_CTRL_COMPLETE_PROFILE |
					BASIC_MLE_STA_CTRL_PRES_STA_MAC);
			wpabuf_put_u8(buf, 1 + ETH_ALEN);
			wpabuf_put_data(buf, mld_link_sta_addr, ETH_ALEN - 1);
			wpabuf_put_u8(buf, link);
			wpabuf_put_le16(buf, WLAN_CAPABILITY_ESS |
					WLAN_CAPABILITY_PRIVACY);
		}
	}
	*len_pos = (u8 *) wpabuf_put(buf, 0) - len_pos - 1;
}


static const u8 * get_sta_addr(struct hostapd_data *hapd, bool mld, u8 *addr)
{
	if (!mld)
		return sta_addr;
	os_memcpy(addr, mld_link_sta_addr, ETH_ALEN);
	addr[5] = hapd->mld_link_id;
	return addr;
}


static void rx_auth(struct arg_ctx *ctx, struct hostapd_data *hapd, bool mld,
		    const u8 *data, size_t len, bool raw)
{
	struct wpabuf *buf;
	u8 addr[ETH_ALEN];

	buf = start_frame(ctx, WLAN_FC_STYPE_AUTH, hapd->own_addr,
			  get_sta_addr(hapd, mld, addr), hapd->own_addr, len);
	if (!buf)
		return;
	if (!raw) {
		wpabuf_put_le16(buf, WLAN_AUTH_OPEN);
		wpabuf_put_le16(buf, 1);
		wpabuf_put_le16(buf, WLAN_STATUS_SUCCESS);
		if (mld)
			put_basic_mle(buf, hapd, 0, false);
	}
	wpabuf_put_data(buf, data, len);
	rx_frame(ctx, hapd, buf);
}


/* RSNE/WPA IE that the BSS accepts */
static void put_rsne(struct wpabuf *buf, struct hostapd_data *hapd,
		     int key_mgmt, const u8 *pmkid)
{
	struct hostapd_bss_config *conf = hapd->conf;
	int proto = (conf->wpa & WPA_PROTO_RSN) ? WPA_PROTO_RSN : WPA_PROTO_WPA;
	int pairwise = proto == WPA_PROTO_RSN ? conf->rsn_pairwise :
		conf->wpa_pairwise;
	u16 capab = 0;
	u8 *len_pos;
	int akm;

	if (!conf->wpa)
		return;

	pairwise = wpa_pick_pairwise_cipher(pairwise, 0);
	if (pairwise < 0)
		return;
	if (!key_mgmt)
		key_mgmt = conf->wpa_key_mgmt;
	if (key_mgmt & WPA_KEY_MGMT_PSK)
		akm = WPA_KEY_MGMT_PSK;
	else if (key_mgmt & WPA_KEY_MGMT_IEEE8021X)
		akm = WPA_KEY_MGMT_IEEE8021X;
	else if (key_mgmt & WPA_KEY_MGMT_PSK_SHA256)
		akm = WPA_KEY_MGMT_PSK_SHA256;
	else if (key_mgmt & WPA_KEY_MGMT_IEEE8021X_SHA256)
		akm = WPA_KEY_MGMT_IEEE8021X_SHA256;
	else if (key_mgmt & WPA_KEY_MGMT_FT_PSK)
		akm = WPA_KEY_MGMT_FT_PSK;
	else
		akm = WPA_KEY_MGMT_FT_IEEE8021X;

	if (proto == WPA_PROTO_WPA) {
		wpabuf_put_u8(buf, WLAN_EID_VENDOR_SPECIFIC);
		len_pos = wpabuf_put(buf, 1);
		wpabuf_put_be32(buf, WPA_IE_VENDOR_TYPE);
		wpabuf_put_le16(buf, WPA_VERSION);
		wpabuf_put_be32(buf, wpa_cipher_to_suite(proto,
							 conf->wpa_group));
		wpabuf_put_le16(buf, 1);
		wpabuf_put_be32(buf, wpa_cipher_to_suite(proto, pairwise));
		wpabuf_put_le16(buf, 1);
		wpabuf_put_be32(buf, akm == WPA_KEY_MGMT_IEEE8021X ?
				WPA_AUTH_KEY_MGMT_UNSPEC_802_1X :
				WPA_AUTH_KEY_MGMT_PSK_OVER_802_1X);
		goto out;
	}

	if (conf->ieee80211w == MGMT_FRAME_PROTECTION_REQUIRED)
		capab = WPA_CAPABILITY_MFPC | WPA_CAPABILITY_MFPR;
	else if (conf->ieee80211w == MGMT_FRAME_PROTECTION_OPTIONAL)
		capab = WPA_CAPABILITY_MFPC;
	wpabuf_put_u8(buf, WLAN_EID_RSN);
	len_pos = wpabuf_put(buf, 1);
	wpabuf_put_le16(buf, RSN_VERSION);
	wpabuf_put_be32(buf, wpa_cipher_to_suite(proto, conf->wpa_group));
	wpabuf_put_le16(buf, 1);
	wpabuf_put_be32(buf, wpa_cipher_to_suite(proto, pairwise));
	wpabuf_put_le16(buf, 1);
	wpabuf_put_be32(buf, wpa_akm_to_suite(akm));
	wpabuf_put_le16(buf, capab);
	wpabuf_put_le16(buf, pmkid ? 1 : 0);
	if (pmkid)
		wpabuf_put_data(buf, pmkid, PMKID_LEN);
	if (capab)
		wpabuf_put_be32(buf, wpa_cipher_to_suite(
					proto, conf->group_mgmt_cipher));
out:
	*len_pos = (u8 *) wpabuf_put(buf, 0) - len_pos - 1;
}


/* The capabilities of the station are the same as those of the AP */
static void put_sta_capab(struct wpabuf *buf, struct hostapd_data *hapd,
			  u8 capab)
{
	static const u8 wmm[] = {
		WLAN_EID_VENDOR_SPECIFIC, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01,
		0x00
	};
	u8 *start = wpabuf_put(buf, 0), *pos = start;

	if (capab & STA_EXT_CAPAB) {
		*pos++ = WLAN_EID_EXT_CAPAB;
		*pos++ = 10;
		os_memset(pos, 0xff, 10);
		pos += 10;
	}
	if (capab & STA_HT)
		pos = hostapd_eid_ht_capabilities(hapd, pos);
	if ((capab & STA_VHT) && hapd->iconf->ieee80211ac)
		pos = hostapd_eid_vht_capabilities(hapd, pos, 0);
	if ((capab & STA_HE) && hostapd_is_he_enabled(hapd)) {
		pos = hostapd_eid_he_capab(hapd, pos, IEEE80211_MODE_AP);
		pos = hostapd_eid_he_6ghz_band_cap(hapd, pos);
	}
	if ((capab & STA_EHT) && hostapd_is_eht_enabled(hapd))
		pos = hostapd_eid_eht_capab(hapd, pos, IEEE80211_MODE_AP);
	if ((capab & STA_UHR) && hostapd_is_uhr_enabled(hapd))
		pos = hostapd_eid_uhr_capab(hapd, pos, IEEE80211_MODE_AP);
	if ((capab & STA_VENDOR_VHT) && hapd->conf->vendor_vht)
		pos = hostapd_eid_vendor_vht(hapd, pos);
	wpabuf_put(buf, pos - start);
	if (capab & STA_WMM)
		wpabuf_put_data(buf, wmm, sizeof(wmm));
}


static struct wpabuf * start_assoc(struct arg_ctx *ctx,
				   struct hostapd_data *hapd, const u8 *addr,
				   bool reassoc, size_t len)
{
	struct wpabuf *buf;

	buf = start_frame(ctx, reassoc ? WLAN_FC_STYPE_REASSOC_REQ :
			  WLAN_FC_STYPE_ASSOC_REQ, hapd->own_addr, addr,
			  hapd->own_addr, len);
	if (!buf)
		return NULL;
	wpabuf_put_le16(buf, WLAN_CAPABILITY_ESS |
			(hapd->conf->wpa ? WLAN_CAPABILITY_PRIVACY : 0));
	wpabuf_put_le16(buf, 1);
	if (reassoc)
		wpabuf_put_data(buf, hapd->own_addr, ETH_ALEN);
	put_ssid_rates(buf, hapd, true);
	return buf;
}


static void rx_assoc(struct arg_ctx *ctx, struct hostapd_data *hapd, u8 op,
		     const u8 *data, size_t len)
{
	bool mld = (op & OP_FLAG1) && hapd->conf->mld_ap;
	struct wpabuf *buf;
	u8 addr[ETH_ALEN];
	u8 capab, links;

	if (len < 2)
		return;
	capab = data[0];
	links = data[1];
	data += 2;
	len -= 2;

	rx_auth(ctx, hapd, mld, NULL, 0, false);
	buf = start_assoc(ctx, hapd, get_sta_addr(hapd, mld, addr),
			  op & OP_FLAG0, len);
	if (!buf)
		return;
	put_rsne(buf, hapd, 0, NULL);
	put_sta_capab(buf, hapd, capab);
	if (mld)
		put_basic_mle(buf, hapd, links, true);
	wpabuf_put_data(buf, data, len);
	rx_frame(ctx, hapd, buf);
}


static void put_mde(struct wpabuf *buf, struct hostapd_data *hapd)
{
	wpabuf_put_u8(buf, WLAN_EID_MOBILITY_DOMAIN);
	wpabuf_put_u8(buf, sizeof(struct rsn_mdie));
	wpabuf_put_data(buf, hapd->conf->mobility_domain,
			MOBILITY_DOMAIN_ID_LEN);
	wpabuf_put_u8(buf, 0);
}


static struct rsn_ftie * put_fte(struct wpabuf *buf, struct hostapd_data *hapd,
				 const u8 *anonce, const u8 *snonce)
{
	const char *r0kh_id = hapd->conf->nas_identifier;
	struct rsn_ftie *fte;
	u8 *len_pos;

	wpabuf_put_u8(buf, WLAN_EID_FAST_BSS_TRANSITION);
	len_pos = wpabuf_put(buf, 1);
	fte = wpabuf_put(buf, sizeof(*fte));
	os_memset(fte, 0, sizeof(*fte));
	os_memcpy(fte->snonce, snonce, WPA_NONCE_LEN);
	if (anonce) {
		os_memcpy(fte->anonce, anonce, WPA_NONCE_LEN);
		wpabuf_put_u8(buf, FTIE_SUBELEM_R1KH_ID);
		wpabuf_put_u8(buf, FT_R1KH_ID_LEN);
		wpabuf_put_data(buf, hapd->conf->r1_key_holder, FT_R1KH_ID_LEN);
	}
	wpabuf_put_u8(buf, FTIE_SUBELEM_R0KH_ID);
	wpabuf_put_u8(buf, os_strlen(r0kh_id));
	wpabuf_put_str(buf, r0kh_id);
	*len_pos = (u8 *) wpabuf_put(buf, 0) - len_pos - 1;

	return fte;
}


/* A station that knows the PSK moves to this BSS using FT */
static void rx_ft(struct arg_ctx *ctx, struct hostapd_data *hapd,
		  const u8 *data, size_t len)
{
	struct hostapd_bss_config *conf = hapd->conf;
	u8 pmk_r0[PMK_LEN_MAX], pmk_r0_name[WPA_PMK_NAME_LEN];
	u8 pmk_r1[PMK_LEN_MAX], pmk_r1_name[WPA_PMK_NAME_LEN];
	u8 ptk_name[WPA_PMK_NAME_LEN], snonce[WPA_NONCE_LEN], capab;
	u8 mic[WPA_EAPOL_KEY_MIC_MAX_LEN];
	struct wpa_ft_ies parse;
	struct wpa_ptk ptk;
	struct rsn_ftie *fte;
	struct wpabuf *buf;
	const u8 *ies;
	int cipher, akm = WPA_KEY_MGMT_FT_PSK;

	if (!hapd->wpa_auth || !(conf->wpa & WPA_PROTO_RSN) ||
	    !(conf->wpa_key_mgmt & akm) || len < 1)
		return;
	cipher = wpa_pick_pairwise_cipher(conf->rsn_pairwise, 0);
	capab = *data++;
	len--;
	os_memset(snonce, 0x5a, sizeof(snonce));

	if (cipher < 0 ||
	    wpa_derive_pmk_r0(conf->ssid.wpa_psk->psk, PMK_LEN, conf->ssid.ssid,
			      conf->ssid.ssid_len, conf->mobility_domain,
			      (const u8 *) conf->nas_identifier,
			      os_strlen(conf->nas_identifier), ft_sta_addr,
			      pmk_r0, pmk_r0_name, akm) < 0 ||
	    wpa_derive_pmk_r1(pmk_r0, PMK_LEN, pmk_r0_name, conf->r1_key_holder,
			      ft_sta_addr, pmk_r1, pmk_r1_name) < 0)
		return;

	buf = start_frame(ctx, WLAN_FC_STYPE_AUTH, hapd->own_addr, ft_sta_addr,
			  hapd->own_addr, 0);
	if (!buf)
		return;
	wpabuf_put_le16(buf, WLAN_AUTH_FT);
	wpabuf_put_le16(buf, 1);
	wpabuf_put_le16(buf, WLAN_STATUS_SUCCESS);
	put_rsne(buf, hapd, akm, pmk_r0_name);
	put_mde(buf, hapd);
	put_fte(buf, hapd, NULL, snonce);
	ctx->ft_auth_ok = false;
	rx_frame(ctx, hapd, buf);
	if (!ctx->ft_auth_ok)
		return;

	if (wpa_pmk_r1_to_ptk(pmk_r1, PMK_LEN, snonce, ctx->ft_anonce,
			      ft_sta_addr, hapd->own_addr, pmk_r1_name, NULL, 0,
			      &ptk, ptk_name, akm, cipher, 0) < 0)
		return;

	buf = start_assoc(ctx, hapd, ft_sta_addr, true, len);
	if (!buf)
		return;
	put_rsne(buf, hapd, akm, pmk_r1_name);
	put_mde(buf, hapd);
	fte = put_fte(buf, hapd, ctx->ft_anonce, snonce);
	put_sta_capab(buf, hapd, capab);
	wpabuf_put_data(buf, data, len);

	fte->mic_control[1] = 3;
	if (len && data[0] == WLAN_EID_RIC_DATA)
		fte->mic_control[1] += ieee802_11_ie_count(data, len);
	ies = wpabuf_head_u8(buf) +
		offsetof(struct ieee80211_mgmt, u.reassoc_req.variable);
	if (wpa_ft_parse_ies(ies, (u8 *) wpabuf_put(buf, 0) - ies, &parse, akm,
			     false) == 0) {
		if (wpa_ft_mic(akm, ptk.kck, ptk.kck_len, ft_sta_addr,
			       hapd->own_addr, 5,
			       parse.mdie - 2, parse.mdie_len + 2,
			       (const u8 *) fte - 2,
			       2 + ((const u8 *) fte)[-1],
			       parse.rsn - 2, parse.rsn_len + 2,
			       parse.ric, parse.ric_len, NULL, 0, NULL,
			       mic) == 0)
			os_memcpy(fte->mic, mic, sizeof(fte->mic));
		wpa_ft_parse_ies_free(&parse);
	}
	rx_frame(ctx, hapd, buf);
}


static void start_csa(struct hostapd_data *hapd, const u8 *data, size_t len)
{
	struct hostapd_iface *iface = hapd->iface;
	struct hostapd_config *iconf = iface->conf;
	struct csa_settings settings;
	struct fuzz_chan chan;
	int band, max_bw;
	size_t i;
	u16 punct;

	if (len < 3)
		return;
	band = is_6ghz_op_class(iconf->op_class) ? 2 : (iface->freq > 4000);
	max_bw = band == 0 ? 1 : 3;
	if (band == 2 && iconf->ieee80211be &&
	    (iface->current_mode->eht_capab[IEEE80211_MODE_AP].phy_cap[
		    EHT_PHYCAP_320MHZ_IN_6GHZ_SUPPORT_IDX] &
	     EHT_PHYCAP_320MHZ_IN_6GHZ_SUPPORT_MASK))
		max_bw = 4;
	if (band < 2 && !iconf->ieee80211ac && !iconf->ieee80211ax)
		max_bw = 1;
	if (band < 2 && !iconf->ieee80211n)
		max_bw = 0;
	get_chan(&chan, band, data[0], max_bw);
	punct = WPA_GET_BE16(&data[1]);
	if (!iconf->ieee80211be || chan.bw < 80 ||
	    !is_punct_bitmap_valid(chan.bw, chan.bit_pos, punct))
		punct = 0;

	for (i = 0; i < iface->num_bss; i++) {
		os_memset(&settings, 0, sizeof(settings));
		settings.cs_count = 5;
		settings.block_tx = 1;
		settings.freq_params.mode = iconf->hw_mode;
		settings.freq_params.freq = chan_to_freq(band, chan.chan);
		settings.freq_params.ht_enabled = iconf->ieee80211n;
		settings.freq_params.vht_enabled = iconf->ieee80211ac;
		settings.freq_params.he_enabled = iconf->ieee80211ax;
		settings.freq_params.eht_enabled = iconf->ieee80211be;
		settings.freq_params.sec_channel_offset = chan.sec;
		settings.freq_params.bandwidth = chan.bw;
		settings.freq_params.center_freq1 =
			chan_to_freq(band, chan.seg0 ? chan.seg0 : chan.chan);
		settings.freq_params.punct_bitmap = punct;
		hostapd_switch_channel(iface->bss[i], &settings);
	}
}


static void start_cca(struct hostapd_data *hapd)
{
	if (!hapd->iconf->ieee80211ax)
		return;
	/* Collisions seen for long enough */
	hapd->first_color_collision.sec = 1;
	hapd->last_color_collision.sec = 101;
	hostapd_switch_color_timeout_handler(hapd, NULL);
}


static void run_op(struct arg_ctx *ctx, u8 op, const u8 *data, size_t len)
{
	struct hostapd_data *hapd;
	unsigned int i;

	hapd = ctx->hapds[((op >> 3) & 0x07) % ctx->num_hapds];

	switch ((enum fuzz_op) (op & 0x07)) {
	case OP_BEACON:
		ieee802_11_set_beacon(hapd);
		break;
	case OP_PROBE_REQ:
		rx_probe_req(ctx, hapd, op, data, len);
		break;
	case OP_AUTH:
		rx_auth(ctx, hapd, false, data, len, op & OP_FLAG0);
		break;
	case OP_ASSOC:
		rx_assoc(ctx, hapd, op, data, len);
		break;
	case OP_FT:
		rx_ft(ctx, hapd, data, len);
		break;
	case OP_CSA:
		start_csa(hapd, data, len);
		break;
	case OP_CCA:
		start_cca(hapd);
		break;
	case OP_BEACON_ALL:
		for (i = 0; i < ctx->num_hapds; i++)
			ieee802_11_set_beacon(ctx->hapds[i]);
		break;
	}
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct arg_ctx ctx;
	const u8 *pos, *end;
	unsigned int i;

	if (size < HDR_LEN || size > 10000)
		return 0;

	wpa_fuzzer_set_debug_level();

	if (os_program_init())
		return 0;
	/* os_random() is used for the new BSS color */
	srandom(1);

	if (eloop_init()) {
		wpa_printf(MSG_ERROR, "Failed to initialize event loop");
		os_program_deinit();
		return 0;
	}

	os_memset(&ctx, 0, sizeof(ctx));
	ctx.hdr = data;
	pos = data + HDR_LEN;
	end = data + size;
	for (i = 0; i < NUM_BLOBS && end - pos >= 2; i++) {
		u16 len = WPA_GET_BE16(pos);

		pos += 2;
		if (len > end - pos)
			len = end - pos;
		ctx.blob[i] = pos;
		ctx.blob_len[i] = len;
		pos += len;
	}

	if (init_ap(&ctx) < 0) {
		wpa_printf(MSG_DEBUG, "Failed to initialize the AP");
		goto fail;
	}

	for (i = 0; i < MAX_RECORDS && end - pos >= 3; i++) {
		u8 op = pos[0];
		u16 len = WPA_GET_BE16(&pos[1]);

		pos += 3;
		if (len > end - pos)
			break;
		run_op(&ctx, op, pos, len);
		pos += len;
	}

fail:
	deinit_ap(&ctx);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
