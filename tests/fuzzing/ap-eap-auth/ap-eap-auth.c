/*
 * hostapd - IEEE 802.1X authentication using Authentication frames, EPPKE, and
 * (Re)Association frame encryption fuzzer
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: disable (Re)Association frame encryption
 *	bit 1: PMKSA caching privacy
 *	bit 2: enable EPPKE with SAE-EXT-KEY as the base AKM
 *	bit 3: allow unauthenticated EPPKE
 *	bit 4: PMF required (default is optional)
 *	bit 5: Known STA Identification
 *	bits 6-7: IEEE 802.1X AKMs: 0 = WPA-EAP-SHA256, 1 = WPA-EAP and
 *		WPA-EAP-SHA256, 2 = WPA-EAP-SHA384, 3 = WPA-EAP-SHA256 and
 *		WPA-EAP-SHA384
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | data (len)
 *
 * op: bits 0-3 select the operation (modulo 9):
 *	0 = receive data as a frame without any changes
 *	1 = receive data as a frame after having replaced DA, SA, BSSID, and
 *	    Sequence Control
 *	2 = report the TX status of a pending transmitted frame
 *	3 = let time pass and run the timers that expire
 *	4 = receive the first IEEE 802.1X Authentication frame (EAPOL-Start)
 *	5 = receive the next IEEE 802.1X Authentication frame (EAP)
 *	6 = receive a (Re)Association Request frame that matches the
 *	    authentication exchange of the station
 *	7 = receive the first EPPKE Authentication frame
 *	8 = receive the third EPPKE Authentication frame that is based on the
 *	    last response from the AP
 *     bits 4-5: the transmitting station (not used with operations 0, 2,
 *	and 3)
 *     bit 6: once the operation has been processed, report all pending
 *	transmitted frames as acknowledged and run the timers that are due
 *     bit 7: set the Protected Frame subfield (operation 1); the frame was not
 *	acknowledged (operation 2)
 *
 * The first octet of the data selects the options in operations 2-8. The rest
 * of the data is added to the end of the frame in operations 4, 6, and 7.
 *
 * Operation 2:
 *     bit 0: use the oldest pending frame (default is the most recent one)
 * Operation 3:
 *     bits 0-2: index to the run_time_ms array
 * Operation 4:
 *     bit 0: do not use (Re)Association frame encryption, i.e., include only
 *	the AKM Suite Selector element
 *     bit 1: include the PMKID from the previous exchange of the station
 *     bit 2: indicate support for PMKSA caching privacy
 *     bit 3: use the second AKM
 *     bit 4: use the PMKID that was derived for PMKSA caching privacy
 *     bit 5: use the PMKID of the next station
 * Operation 5: the value of the first octet:
 *	0 = EAP-Response/Identity
 *	1 = the expected EAP-Response for the test method
 *	2 = EAP-Response for the test method with the second octet of the data
 *	    as the payload
 *	3 = the rest of the data as an EAP packet
 *	other = the rest of the data as an EAPOL PDU
 * Operation 6:
 *     bit 0: Reassociation Request frame
 *     bit 1: do not set the Protected Frame subfield
 *     bit 2: do not include the MIC element
 *     bit 3: include a Nonce element
 *     bit 4: do not indicate support for (Re)Association frame encryption
 *     bit 5: indicate support for PMKSA caching privacy
 * Operation 7:
 *     bit 0: do not use a base AKM (unauthenticated EPPKE or PMKSA caching)
 *     bit 1: use a password that is not known to the AP
 *     bit 2: indicate support for PMKSA caching privacy
 *
 * The integrated EAP server uses EAP-VENDOR-TEST. This allows the exchange to
 * be completed without the fuzzer having to produce valid cryptographic
 * values for an EAP method. The station side of the ECDH exchange, the PTK
 * derivation, and the MIC of the (Re)Association Request frame are calculated
 * here based on the values from the frames that the AP sends. The station side
 * of EPPKE uses the PASN initiator implementation.
 *
 * There is no driver that would decrypt the frames, so the Protected Frame
 * subfield only indicates that the driver would have done this.
 *
 * The virtual clock is the same as in ap-mgmt-sta.
 */

/* RAND_set_rand_method() is deprecated in OpenSSL 3.0 */
#define OPENSSL_SUPPRESS_DEPRECATED

#include "utils/includes.h"
#include <openssl/rand.h>

#include "utils/common.h"
#include "utils/crc32.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/eapol_common.h"
#include "common/ieee802_11_defs.h"
#include "common/ieee802_11_common.h"
#include "common/sae.h"
#include "common/wpa_common.h"
#include "crypto/crypto.h"
#include "crypto/sha512.h"
#include "drivers/driver.h"
#include "eap_common/eap_defs.h"
#include "eap_server/eap_methods.h"
#include "pasn/pasn_common.h"
#include "radius/radius_client.h"
#include "ap/hostapd.h"
#include "ap/authsrv.h"
#include "ap/beacon.h"
#include "ap/ieee802_11.h"
#include "ap/ieee802_1x.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"
#include "ap/wpa_auth_glue.h"
#include "ap/hw_features.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define MAX_TX_FRAMES 8
#define NUM_STA 4
/* Maximum number of eloop iterations for each event that runs timers */
#define MAX_TIMEOUTS 100
#define AUTH_HDR_LEN offsetof(struct ieee80211_mgmt, u.auth.variable)
#define EAP_VENDOR_TEST_TYPE 0xfcfbfaf9
#define EAP_VENDOR_TEST_HDR_LEN (sizeof(struct eap_hdr) + 8)

#define CONF_NO_ENC_ASSOC	BIT(0)
#define CONF_PMKSA_PRIVACY	BIT(1)
#define CONF_EPPKE		BIT(2)
#define CONF_EPPKE_UNAUTH	BIT(3)
#define CONF_PMF_REQUIRED	BIT(4)
#define CONF_KNOWN_STA		BIT(5)
#define CONF_AKM_SHIFT		6

#define OP_MASK			0x0f
#define OP_STA_SHIFT		4
#define OP_STA_MASK		0x03
#define OP_AUTO			BIT(6)
#define OP_PROTECTED		BIT(7)
#define OP_NO_ACK		BIT(7)

#define TX_OLDEST		BIT(0)
#define TIME_MASK		0x07

#define START_NO_ENC_ASSOC	BIT(0)
#define START_PMKID		BIT(1)
#define START_PMKSA_PRIVACY	BIT(2)
#define START_SECOND_AKM	BIT(3)
#define START_NEXT_PMKID	BIT(4)
#define START_OTHER_STA_PMKID	BIT(5)

#define ASSOC_REASSOC		BIT(0)
#define ASSOC_NOT_PROTECTED	BIT(1)
#define ASSOC_NO_MIC		BIT(2)
#define ASSOC_NONCE		BIT(3)
#define ASSOC_NO_ENC_ASSOC	BIT(4)
#define ASSOC_PMKSA_PRIVACY	BIT(5)

#define EPPKE_NO_BASE_AKM	BIT(0)
#define EPPKE_WRONG_PW		BIT(1)
#define EPPKE_PMKSA_PRIVACY	BIT(2)

enum fuzz_op {
	OP_RAW,
	OP_FRAME,
	OP_TX_STATUS,
	OP_RUN_TIMERS,
	OP_8021X_START,
	OP_8021X_EAP,
	OP_ASSOC,
	OP_EPPKE_1,
	OP_EPPKE_3,
	NUM_OP
};

enum eap_resp {
	RESP_IDENTITY,
	RESP_TEST,
	RESP_TEST_VALUE,
	RESP_EAP,
	RESP_EAPOL
};

static const char ssid[] = "test-epp";
static const char password[] = "password";
static const u8 ap_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x03, 0x00 };

/*
 * No time (only the timeouts that are already due), SA Query retry, SA Query
 * timeout, TX status timeout for Deauthentication and Disassociation frames,
 * removal after deauthentication, deauthentication after disassociation,
 * association timeout, and inactivity timeout
 */
static const unsigned int run_time_ms[] = {
	0, 250, 1100, 2000, 5000, 30000, 60000, 300000
};

const struct wpa_driver_ops *const wpa_drivers[] =
{
	NULL
};

struct tx_frame {
	u8 *buf;
	size_t len;
};

/* A station that has the credentials */
struct peer {
	u8 addr[ETH_ALEN];
	u16 auth_alg;

	/* IEEE 802.1X authentication using Authentication frames */
	struct crypto_ecdh *ecdh;
	struct wpabuf *ap_pub;
	u8 snonce[WPA_NONCE_LEN];
	u8 anonce[WPA_NONCE_LEN];
	bool anonce_set;
	int akm;
	u8 pmk[PMK_LEN_MAX];
	size_t pmk_len;
	u8 pmkid[PMKID_LEN];
	bool pmkid_set;
	u8 pmkid_next[PMKID_LEN];
	bool pmkid_next_set;
	bool cached;
	u16 ap_trans;
	bool eap_req;
	u8 eap_id;
	u8 eap_test_value;
	u8 assoc_snonce[WPA_NONCE_LEN];
	bool assoc_snonce_set;

	/* EPPKE */
	struct pasn_data *pasn;
	struct rsn_pmksa_cache_supp *pmksa;
	struct wpabuf *pasn_auth2;
	struct wpabuf *pasn_tx;
};

struct arg_ctx {
	struct hapd_interfaces interfaces;
	struct hostapd_iface *iface;
	struct hostapd_data *hapd;
	struct peer peers[NUM_STA];
	int akms[2];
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
struct rsn_pmksa_cache_supp * pasn_initiator_pmksa_cache_init(void);
void pasn_initiator_pmksa_cache_deinit(struct rsn_pmksa_cache_supp *pmksa);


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


/*
 * os_get_random() is deterministic in fuzzing builds, but the ECDH keys and
 * the SAE values are generated with the OpenSSL random number generator.
 */
static u32 rand_state;

static int fuzz_rand_bytes(unsigned char *buf, int num)
{
	int i;

	for (i = 0; i < num; i++) {
		rand_state = rand_state * 1103515245 + 12345;
		buf[i] = rand_state >> 16;
	}

	return 1;
}


static int fuzz_rand_status(void)
{
	return 1;
}


static const RAND_METHOD fuzz_rand = {
	.bytes = fuzz_rand_bytes,
	.pseudorand = fuzz_rand_bytes,
	.status = fuzz_rand_status,
};


static struct peer * get_peer(struct arg_ctx *ctx, const u8 *addr)
{
	int i;

	for (i = 0; i < NUM_STA; i++) {
		if (ether_addr_equal(addr, ctx->peers[i].addr))
			return &ctx->peers[i];
	}

	return NULL;
}


static size_t mic_len(int akm)
{
	return wpa_key_mgmt_sha384(akm) ? 24 : 16;
}


/* Store the values that the station needs from the frames sent by the AP */
static void peer_rx_8021x(struct peer *peer, const struct ieee80211_mgmt *mgmt,
			  size_t len)
{
	struct ieee802_11_elems elems;
	const u8 *pos = mgmt->u.auth.variable;
	const u8 *end = ((const u8 *) mgmt) + len;
	const u8 *eap;
	u16 status = le_to_host16(mgmt->u.auth.status_code);
	size_t encap_len, eap_len;

	peer->ap_trans = le_to_host16(mgmt->u.auth.auth_transaction);
	peer->eap_req = false;

	if (end - pos < 2)
		return;
	encap_len = WPA_GET_LE16(pos);
	pos += 2;
	if (encap_len > (size_t) (end - pos))
		return;

	if (encap_len >= sizeof(struct ieee802_1x_hdr) + sizeof(struct eap_hdr)) {
		eap = pos + sizeof(struct ieee802_1x_hdr);
		eap_len = encap_len - sizeof(struct ieee802_1x_hdr);
		if (eap[0] == EAP_CODE_REQUEST) {
			peer->eap_req = true;
			peer->eap_id = eap[1];
			if (eap_len > EAP_VENDOR_TEST_HDR_LEN)
				peer->eap_test_value =
					eap[EAP_VENDOR_TEST_HDR_LEN];
		}
	}
	pos += encap_len;

	if (ieee802_11_parse_elems(pos, end - pos, &elems, 0) == ParseFailed)
		return;

	if (elems.owe_dh && elems.owe_dh_len > 2) {
		wpabuf_free(peer->ap_pub);
		peer->ap_pub = wpabuf_alloc_copy(elems.owe_dh + 2,
						 elems.owe_dh_len - 2);
	}
	if (elems.nonce && elems.nonce_len == WPA_NONCE_LEN) {
		os_memcpy(peer->anonce, elems.nonce, WPA_NONCE_LEN);
		peer->anonce_set = true;
	}

	if (status == WLAN_STATUS_802_1_X_AUTH_SUCCESS && !peer->cached) {
		/* EAP-VENDOR-TEST uses a fixed MSK */
		peer->pmk_len = wpa_key_mgmt_sha384(peer->akm) ?
			PMK_LEN_SUITE_B_192 : PMK_LEN;
		os_memset(peer->pmk, 0x11, PMK_LEN);
		os_memset(peer->pmk + PMK_LEN, 0x22, PMK_LEN);
		rsn_pmkid(peer->pmk, peer->pmk_len, ap_addr, peer->addr,
			  peer->pmkid, peer->akm, RSN_HASH_NOT_SPECIFIED);
		peer->pmkid_set = true;
		peer->pmkid_next_set = false;
	}
}


static void peer_rx_assoc_resp(struct peer *peer,
			       const struct ieee80211_mgmt *mgmt, size_t len,
			       bool reassoc)
{
	struct ieee802_11_elems elems;
	const u8 *pos, *end = ((const u8 *) mgmt) + len;
	u16 status;

	/* The fixed fields are the same in both frames */
	if (len < IEEE80211_HDRLEN + sizeof(mgmt->u.assoc_resp))
		return;
	pos = mgmt->u.assoc_resp.variable;
	status = le_to_host16(mgmt->u.assoc_resp.status_code);
	if (status != WLAN_STATUS_SUCCESS || !peer->assoc_snonce_set ||
	    !peer->pmk_len ||
	    ieee802_11_parse_elems(pos, end - pos, &elems, 0) == ParseFailed ||
	    !elems.nonce || elems.nonce_len != WPA_NONCE_LEN)
		return;

	peer->pmkid_next_set =
		rsn_pmkid_privacy(elems.nonce, peer->assoc_snonce, peer->akm,
				  peer->pmk_len, peer->pmkid_next) == 0;
}


static void peer_rx(struct arg_ctx *ctx, const u8 *data, size_t data_len)
{
	const struct ieee80211_mgmt *mgmt = (const struct ieee80211_mgmt *) data;
	struct peer *peer;
	u16 fc, stype, alg;

	if (data_len < IEEE80211_HDRLEN)
		return;
	fc = le_to_host16(mgmt->frame_control);
	if (WLAN_FC_GET_TYPE(fc) != WLAN_FC_TYPE_MGMT)
		return;
	peer = get_peer(ctx, mgmt->da);
	if (!peer)
		return;

	stype = WLAN_FC_GET_STYPE(fc);
	if (stype == WLAN_FC_STYPE_ASSOC_RESP ||
	    stype == WLAN_FC_STYPE_REASSOC_RESP) {
		peer_rx_assoc_resp(peer, mgmt, data_len,
				   stype == WLAN_FC_STYPE_REASSOC_RESP);
		return;
	}

	if (stype != WLAN_FC_STYPE_AUTH || data_len < AUTH_HDR_LEN)
		return;
	alg = le_to_host16(mgmt->u.auth.auth_alg);
	if (alg == WLAN_AUTH_802_1X) {
		peer_rx_8021x(peer, mgmt, data_len);
	} else if (alg == WLAN_AUTH_EPPKE &&
		   le_to_host16(mgmt->u.auth.auth_transaction) == 2) {
		wpabuf_free(peer->pasn_auth2);
		peer->pasn_auth2 = wpabuf_alloc_copy(data, data_len);
	}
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

	peer_rx(ctx, data, data_len);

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


static int fuzz_get_inact_sec(void *priv, const u8 *addr)
{
	struct arg_ctx *ctx = priv;
	struct os_reltime age;
	int i;

	for (i = 0; i < NUM_STA; i++) {
		if (ether_addr_equal(addr, ctx->peers[i].addr))
			break;
	}
	if (i == NUM_STA)
		return 0;
	os_reltime_sub(&fuzz_time, &ctx->last_rx[i], &age);

	return age.sec;
}


/* The other operations are not available */
static const struct wpa_driver_ops fuzz_driver = {
	.name = "fuzz",
	.send_mlme = fuzz_send_mlme,
	.sta_deauth = fuzz_sta_deauth,
	.sta_disassoc = fuzz_sta_disassoc,
	.get_inact_sec = fuzz_get_inact_sec,
};


static struct hostapd_hw_modes * gen_modes(void)
{
	static const int rates[] = {
		10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540
	};
	struct hostapd_hw_modes *mode;

	mode = os_zalloc(sizeof(*mode));
	if (!mode)
		return NULL;

	mode->mode = HOSTAPD_MODE_IEEE80211G;
	mode->num_channels = 1;
	mode->channels = os_zalloc(sizeof(struct hostapd_channel_data));
	mode->num_rates = ARRAY_SIZE(rates);
	mode->rates = os_memdup(rates, sizeof(rates));
	if (!mode->channels || !mode->rates) {
		hostapd_free_hw_features(mode, 1);
		return NULL;
	}
	mode->channels[0].chan = 1;
	mode->channels[0].freq = 2412;

	return mode;
}


static int init_conf(struct arg_ctx *ctx, struct hostapd_config *iconf, u8 conf)
{
	struct hostapd_bss_config *bss = iconf->bss[0];
	struct hostapd_eap_user *user;
	struct sae_password_entry *pw;

	iconf->driver = &fuzz_driver;
	iconf->hw_mode = HOSTAPD_MODE_IEEE80211G;
	iconf->channel = 1;
	/* The default value is random */
	iconf->he_op.he_bss_color = 1;

	os_strlcpy(bss->iface, "fuzz", sizeof(bss->iface));
	bss->ssid.ssid_len = os_strlen(ssid);
	os_memcpy(bss->ssid.ssid, ssid, bss->ssid.ssid_len);
	bss->ssid.ssid_set = 1;
	bss->ssid.short_ssid = ieee80211_crc32(bss->ssid.ssid,
					       bss->ssid.ssid_len);

	switch (conf >> CONF_AKM_SHIFT) {
	case 0:
		ctx->akms[0] = WPA_KEY_MGMT_IEEE8021X_SHA256;
		ctx->akms[1] = WPA_KEY_MGMT_IEEE8021X_SHA256;
		break;
	case 1:
		ctx->akms[0] = WPA_KEY_MGMT_IEEE8021X_SHA256;
		ctx->akms[1] = WPA_KEY_MGMT_IEEE8021X;
		break;
	case 2:
		ctx->akms[0] = WPA_KEY_MGMT_IEEE8021X_SHA384;
		ctx->akms[1] = WPA_KEY_MGMT_IEEE8021X_SHA384;
		break;
	case 3:
		ctx->akms[0] = WPA_KEY_MGMT_IEEE8021X_SHA256;
		ctx->akms[1] = WPA_KEY_MGMT_IEEE8021X_SHA384;
		break;
	}

	bss->wpa = WPA_PROTO_RSN;
	bss->wpa_key_mgmt = ctx->akms[0] | ctx->akms[1];
	bss->rsn_pairwise = WPA_CIPHER_CCMP;
	bss->ieee80211w = conf & CONF_PMF_REQUIRED ?
		MGMT_FRAME_PROTECTION_REQUIRED : MGMT_FRAME_PROTECTION_OPTIONAL;
	bss->assoc_frame_encryption = !(conf & CONF_NO_ENC_ASSOC);
	bss->pmksa_caching_privacy = !!(conf & CONF_PMKSA_PRIVACY);
	bss->known_sta_identification = !!(conf & CONF_KNOWN_STA);

	/* Integrated EAP server with EAP-VENDOR-TEST for all users */
	bss->ieee802_1x = 1;
	bss->eap_server = 1;
	bss->eap_using_authentication_frames = 1;
	user = os_zalloc(sizeof(*user));
	if (!user)
		return -1;
	user->methods[0].vendor = EAP_VENDOR_HOSTAP;
	user->methods[0].method = EAP_VENDOR_TEST_TYPE;
	user->methods[1].vendor = EAP_VENDOR_IETF;
	user->methods[1].method = EAP_TYPE_NONE;
	bss->eap_user = user;

	if (conf & CONF_EPPKE) {
		bss->wpa_key_mgmt |= WPA_KEY_MGMT_SAE_EXT_KEY |
			WPA_KEY_MGMT_EPPKE;
		bss->sae_pwe = SAE_PWE_BOTH;
		bss->eppke_unauth = !!(conf & CONF_EPPKE_UNAUTH);
		pw = os_zalloc(sizeof(*pw));
		if (!pw)
			return -1;
		bss->sae_passwords = pw;
		os_memset(pw->peer_addr, 0xff, ETH_ALEN);
		pw->password = os_strdup(password);
		if (!pw->password)
			return -1;
	}

	hostapd_set_security_params(bss, 1);
	return hostapd_config_check(iconf, 1);
}


/*
 * The parts of hostapd_setup_interface() and hostapd_setup_bss() that are
 * needed to process Authentication and (Re)Association Request frames with the
 * integrated EAP server.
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
	if (!iface->conf || init_conf(ctx, iface->conf, conf) < 0)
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
	hapd->drv_priv = ctx;
	os_memcpy(hapd->own_addr, ap_addr, ETH_ALEN);

	iface->drv_flags = WPA_DRIVER_FLAGS_SAE |
		WPA_DRIVER_FLAGS_DEAUTH_TX_STATUS |
		WPA_DRIVER_FLAGS_FULL_AP_CLIENT_STATE;
	iface->drv_flags2 = WPA_DRIVER_FLAGS2_ASSOCIATION_FRAME_ENCRYPTION |
		WPA_DRIVER_FLAGS2_EPPKE | WPA_DRIVER_FLAGS2_802_1X_AUTH |
		WPA_DRIVER_FLAGS2_PMKSA_PRIVACY;
	iface->hw_features = gen_modes();
	if (!iface->hw_features)
		return -1;
	iface->num_hw_features = 1;
	iface->current_mode = iface->hw_features;
	iface->freq = iface->current_mode->channels[0].freq;

	if (hostapd_prepare_rates(hapd, iface->current_mode))
		return -1;
	hapd->started = 1;
	/* No servers; needed for registering the RADIUS handlers */
	hapd->radius = radius_client_init(hapd, hapd->conf->radius);
	if (!hapd->radius)
		return -1;
	if (hostapd_setup_sae_pt(hapd->conf) < 0 ||
	    authsrv_init(hapd) < 0 ||
	    ieee802_1x_init(hapd))
		return -1;
	hapd->send_eap_req = ieee80211_send_eap_req;
	if (hostapd_setup_wpa(hapd) ||
	    wpa_init_keys(hapd->wpa_auth) < 0)
		return -1;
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


static int peer_pasn_send_mgmt(void *priv, const u8 *data, size_t data_len,
			       int noack, unsigned int freq, unsigned int wait)
{
	struct peer *peer = priv;

	/* The frame is delivered once the PASN initiator has returned */
	wpabuf_free(peer->pasn_tx);
	peer->pasn_tx = wpabuf_alloc_copy(data, data_len);

	return peer->pasn_tx ? 0 : -1;
}


static int init_peers(struct arg_ctx *ctx)
{
	int i;

	for (i = 0; i < NUM_STA; i++) {
		struct peer *peer = &ctx->peers[i];

		peer->addr[0] = 0x02;
		peer->addr[ETH_ALEN - 1] = i + 1;
		peer->pasn = pasn_data_init();
		peer->pmksa = pasn_initiator_pmksa_cache_init();
		if (!peer->pasn || !peer->pmksa)
			return -1;
	}

	return 0;
}


static void deinit_peers(struct arg_ctx *ctx)
{
	int i;

	for (i = 0; i < NUM_STA; i++) {
		struct peer *peer = &ctx->peers[i];

		crypto_ecdh_deinit(peer->ecdh);
		wpabuf_free(peer->ap_pub);
		if (peer->pasn) {
			wpa_pasn_reset(peer->pasn);
			pasn_data_deinit(peer->pasn);
		}
		if (peer->pmksa)
			pasn_initiator_pmksa_cache_deinit(peer->pmksa);
		wpabuf_free(peer->pasn_auth2);
		wpabuf_free(peer->pasn_tx);
		forced_memzero(peer, sizeof(*peer));
	}
}


static void rx_frame(struct arg_ctx *ctx, const struct peer *peer,
		     bool protected, const u8 *data, size_t len)
{
	struct hostapd_frame_info fi;
	struct ieee80211_hdr *hdr;
	u8 *frame;

	/* A copy of the exact size to detect out of bounds reads */
	frame = os_memdup(data, len);
	if (!frame)
		return;

	if (peer && len >= IEEE80211_HDRLEN) {
		hdr = (struct ieee80211_hdr *) frame;
		os_memcpy(hdr->addr1, ap_addr, ETH_ALEN);
		os_memcpy(hdr->addr2, peer->addr, ETH_ALEN);
		os_memcpy(hdr->addr3, ap_addr, ETH_ALEN);
		if (protected)
			hdr->frame_control |= host_to_le16(WLAN_FC_PROTECTED);
		ctx->seq++;
		hdr->seq_ctrl = host_to_le16(ctx->seq << 4);
		ctx->last_rx[peer - ctx->peers] = fuzz_time;
	}

	os_memset(&fi, 0, sizeof(fi));
	fi.freq = ctx->iface->freq;
	fi.ssi_signal = -40;
	wpa_hexdump(MSG_MSGDUMP, "fuzzer - frame", frame, len);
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
	event.tx_status.type = WLAN_FC_GET_TYPE(fc);
	event.tx_status.stype = WLAN_FC_GET_STYPE(fc);
	event.tx_status.dst = hdr->addr1;
	event.tx_status.data = frame.buf;
	event.tx_status.data_len = frame.len;
	event.tx_status.ack = ack;
	event.tx_status.link_id = -1;
	wpa_supplicant_event(ctx->hapd, EVENT_TX_STATUS, &event);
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


static struct wpabuf * auth_frame(u16 alg, u16 transaction, size_t extra_len)
{
	struct wpabuf *buf;
	struct ieee80211_mgmt *mgmt;

	buf = wpabuf_alloc(AUTH_HDR_LEN + extra_len);
	if (!buf)
		return NULL;
	mgmt = wpabuf_put(buf, AUTH_HDR_LEN);
	os_memset(mgmt, 0, AUTH_HDR_LEN);
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_AUTH);
	mgmt->u.auth.auth_alg = host_to_le16(alg);
	mgmt->u.auth.auth_transaction = host_to_le16(transaction);
	mgmt->u.auth.status_code = host_to_le16(WLAN_STATUS_SUCCESS);

	return buf;
}


static void put_rsne(struct wpabuf *buf, struct hostapd_data *hapd, int akm,
		     const u8 *pmkid)
{
	u16 capab = WPA_CAPABILITY_MFPC;
	u8 *len;

	if (hapd->conf->ieee80211w == MGMT_FRAME_PROTECTION_REQUIRED)
		capab |= WPA_CAPABILITY_MFPR;

	wpabuf_put_u8(buf, WLAN_EID_RSN);
	len = wpabuf_put(buf, 1);
	wpabuf_put_le16(buf, RSN_VERSION);
	RSN_SELECTOR_PUT(wpabuf_put(buf, RSN_SELECTOR_LEN),
			 RSN_CIPHER_SUITE_CCMP);
	wpabuf_put_le16(buf, 1);
	RSN_SELECTOR_PUT(wpabuf_put(buf, RSN_SELECTOR_LEN),
			 RSN_CIPHER_SUITE_CCMP);
	wpabuf_put_le16(buf, 1);
	RSN_SELECTOR_PUT(wpabuf_put(buf, RSN_SELECTOR_LEN),
			 wpa_akm_to_suite(akm));
	wpabuf_put_le16(buf, capab);
	if (pmkid) {
		wpabuf_put_le16(buf, 1);
		wpabuf_put_data(buf, pmkid, PMKID_LEN);
	}
	*len = (u8 *) wpabuf_put(buf, 0) - len - 1;
}


static void put_rsnxe(struct wpabuf *buf, u64 capab)
{
	size_t flen = 4;
	size_t i;

	if (capab >> 32)
		flen = 5;
	capab |= flen - 1; /* bit 0-3 = Field length (n - 1) */

	wpabuf_put_u8(buf, WLAN_EID_RSNX);
	wpabuf_put_u8(buf, flen);
	for (i = 0; i < flen; i++)
		wpabuf_put_u8(buf, capab >> (8 * i));
}


static void put_nonce(struct wpabuf *buf, const u8 *nonce)
{
	wpabuf_put_u8(buf, WLAN_EID_EXTENSION);
	wpabuf_put_u8(buf, 1 + WPA_NONCE_LEN);
	wpabuf_put_u8(buf, WLAN_EID_EXT_NONCE);
	wpabuf_put_data(buf, nonce, WPA_NONCE_LEN);
}


static void op_8021x_start(struct arg_ctx *ctx, struct peer *peer,
			   const u8 *data, size_t len)
{
	struct wpabuf *buf, *pub = NULL;
	const struct peer *from = peer;
	const u8 *pmkid = NULL;
	u64 capab = BIT_ULL(WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION) |
		BIT_ULL(WLAN_RSNX_CAPAB_802_1X_IN_AUTH_FRAMES);
	u8 flags = 0;

	if (len > 0) {
		flags = data[0];
		data++;
		len--;
	}

	buf = auth_frame(WLAN_AUTH_802_1X, 1, 300 + len);
	if (!buf)
		return;

	/* The old values from the AP do not match the new exchange */
	wpabuf_free(peer->ap_pub);
	peer->ap_pub = NULL;
	peer->anonce_set = false;
	peer->ap_trans = 0;
	peer->eap_req = false;
	peer->auth_alg = WLAN_AUTH_802_1X;
	peer->akm = ctx->akms[!!(flags & START_SECOND_AKM)];

	if (flags & START_OTHER_STA_PMKID)
		from = &ctx->peers[(peer - ctx->peers + 1) % NUM_STA];
	if ((flags & START_NEXT_PMKID) && from->pmkid_next_set)
		pmkid = from->pmkid_next;
	else if ((flags & START_PMKID) && from->pmkid_set)
		pmkid = from->pmkid;
	peer->cached = pmkid != NULL;
	if (pmkid && from != peer) {
		os_memcpy(peer->pmk, from->pmk, sizeof(peer->pmk));
		peer->pmk_len = from->pmk_len;
	}

	/* Encapsulation Length and EAPOL-Start */
	wpabuf_put_le16(buf, sizeof(struct ieee802_1x_hdr));
	wpabuf_put_u8(buf, EAPOL_VERSION);
	wpabuf_put_u8(buf, IEEE802_1X_TYPE_EAPOL_START);
	wpabuf_put_be16(buf, 0);

	if (flags & START_NO_ENC_ASSOC) {
		wpabuf_put_u8(buf, WLAN_EID_EXTENSION);
		wpabuf_put_u8(buf, 1 + RSN_SELECTOR_LEN);
		wpabuf_put_u8(buf, WLAN_EID_EXT_AKM_SUITE_SELECTOR);
		RSN_SELECTOR_PUT(wpabuf_put(buf, RSN_SELECTOR_LEN),
				 wpa_akm_to_suite(peer->akm));
		goto send;
	}

	crypto_ecdh_deinit(peer->ecdh);
	peer->ecdh = crypto_ecdh_init(19);
	if (!peer->ecdh)
		goto fail;
	pub = crypto_ecdh_get_pubkey(peer->ecdh, 0);
	if (!pub || os_get_random(peer->snonce, WPA_NONCE_LEN) < 0)
		goto fail;
	/* The AP uses the same deterministic values for the ANonce */
	peer->snonce[0] ^= 0x80;

	if (flags & START_PMKSA_PRIVACY)
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_PMKSA_CACHING_PRIVACY);

	put_rsne(buf, ctx->hapd, peer->akm, pmkid);
	put_rsnxe(buf, capab);
	wpabuf_put_u8(buf, WLAN_EID_EXTENSION);
	wpabuf_put_u8(buf, 1 + 2 + wpabuf_len(pub));
	wpabuf_put_u8(buf, WLAN_EID_EXT_OWE_DH_PARAM);
	wpabuf_put_le16(buf, 19);
	wpabuf_put_buf(buf, pub);
	put_nonce(buf, peer->snonce);

send:
	wpabuf_put_data(buf, data, len);
	rx_frame(ctx, peer, false, wpabuf_head(buf), wpabuf_len(buf));
fail:
	wpabuf_free(pub);
	wpabuf_free(buf);
}


static void op_8021x_eap(struct arg_ctx *ctx, struct peer *peer,
			 const u8 *data, size_t len)
{
	static const char identity[] = "user";
	struct wpabuf *buf;
	struct ieee802_1x_hdr *hdr;
	u8 type = RESP_IDENTITY, value;
	size_t start;

	if (len > 0) {
		type = data[0];
		data++;
		len--;
	}

	buf = auth_frame(WLAN_AUTH_802_1X, peer->ap_trans + 1, 50 + len);
	if (!buf)
		return;

	wpabuf_put_le16(buf, 0);
	start = wpabuf_len(buf);
	if (type < RESP_EAPOL) {
		hdr = wpabuf_put(buf, sizeof(*hdr));
		hdr->version = EAPOL_VERSION;
		hdr->type = IEEE802_1X_TYPE_EAP_PACKET;
	}

	switch (type) {
	case RESP_IDENTITY:
		wpabuf_put_u8(buf, EAP_CODE_RESPONSE);
		wpabuf_put_u8(buf, peer->eap_id);
		wpabuf_put_be16(buf, sizeof(struct eap_hdr) + 1 +
				os_strlen(identity));
		wpabuf_put_u8(buf, EAP_TYPE_IDENTITY);
		wpabuf_put_str(buf, identity);
		break;
	case RESP_TEST:
	case RESP_TEST_VALUE:
		value = peer->eap_test_value + 1;
		if (type == RESP_TEST_VALUE && len > 0)
			value = data[0];
		wpabuf_put_u8(buf, EAP_CODE_RESPONSE);
		wpabuf_put_u8(buf, peer->eap_id);
		wpabuf_put_be16(buf, EAP_VENDOR_TEST_HDR_LEN + 1);
		wpabuf_put_u8(buf, EAP_TYPE_EXPANDED);
		wpabuf_put_be24(buf, EAP_VENDOR_HOSTAP);
		wpabuf_put_be32(buf, EAP_VENDOR_TEST_TYPE);
		wpabuf_put_u8(buf, value);
		break;
	default:
		wpabuf_put_data(buf, data, len);
		break;
	}

	if (type < RESP_EAPOL) {
		hdr = (struct ieee802_1x_hdr *) (wpabuf_mhead_u8(buf) + start);
		hdr->length = host_to_be16(wpabuf_len(buf) - start -
					   sizeof(*hdr));
	}
	WPA_PUT_LE16(wpabuf_mhead_u8(buf) + start - 2,
		     wpabuf_len(buf) - start);

	rx_frame(ctx, peer, false, wpabuf_head(buf), wpabuf_len(buf));
	wpabuf_free(buf);
}


/* The PTK of the station for IEEE 802.1X in Authentication frames */
static int peer_derive_ptk(struct peer *peer, struct wpa_ptk *ptk)
{
	struct wpabuf *dhss;
	int ret;

	if (!peer->ecdh || !peer->ap_pub || !peer->anonce_set || !peer->pmk_len)
		return -1;

	dhss = crypto_ecdh_set_peerkey(peer->ecdh, 0,
				       wpabuf_head(peer->ap_pub),
				       wpabuf_len(peer->ap_pub));
	if (!dhss)
		return -1;
	ret = wpa_auth_802_1x_pmk_to_ptk(peer->pmk, peer->pmk_len, peer->addr,
					 ap_addr, peer->snonce, peer->anonce,
					 peer->akm, WPA_CIPHER_CCMP,
					 wpabuf_head(dhss), wpabuf_len(dhss),
					 ptk, 0);
	wpabuf_clear_free(dhss);

	return ret;
}


static void op_assoc(struct arg_ctx *ctx, struct peer *peer,
		     const u8 *data, size_t len)
{
	static const u8 rates[] = {
		WLAN_EID_SUPP_RATES, 8,
		0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24
	};
	struct wpabuf *buf;
	struct ieee80211_mgmt *mgmt;
	struct wpa_ptk ptk;
	u64 capab = 0;
	u8 flags = 0, mic[SHA512_MAC_LEN];
	const u8 *rsne;
	size_t hdr_len;
	int akm = peer->akm;

	if (len > 0) {
		flags = data[0];
		data++;
		len--;
	}

	if (peer->auth_alg == WLAN_AUTH_EPPKE)
		akm = pasn_get_akmp(peer->pasn);
	if (!akm)
		akm = ctx->akms[0];

	hdr_len = IEEE80211_HDRLEN + (flags & ASSOC_REASSOC ?
				      sizeof(mgmt->u.reassoc_req) :
				      sizeof(mgmt->u.assoc_req));
	buf = wpabuf_alloc(hdr_len + 200 + len);
	if (!buf)
		return;
	mgmt = wpabuf_put(buf, hdr_len);
	os_memset(mgmt, 0, hdr_len);
	if (flags & ASSOC_REASSOC) {
		mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
						   WLAN_FC_STYPE_REASSOC_REQ);
		mgmt->u.reassoc_req.capab_info =
			host_to_le16(WLAN_CAPABILITY_ESS);
		mgmt->u.reassoc_req.listen_interval = host_to_le16(1);
		os_memcpy(mgmt->u.reassoc_req.current_ap, ap_addr, ETH_ALEN);
	} else {
		mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
						   WLAN_FC_STYPE_ASSOC_REQ);
		mgmt->u.assoc_req.capab_info =
			host_to_le16(WLAN_CAPABILITY_ESS);
		mgmt->u.assoc_req.listen_interval = host_to_le16(1);
	}

	wpabuf_put_u8(buf, WLAN_EID_SSID);
	wpabuf_put_u8(buf, os_strlen(ssid));
	wpabuf_put_str(buf, ssid);
	wpabuf_put_data(buf, rates, sizeof(rates));

	if (!(flags & ASSOC_NO_ENC_ASSOC))
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION);
	if (flags & ASSOC_PMKSA_PRIVACY)
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_PMKSA_CACHING_PRIVACY);
	if (peer->auth_alg == WLAN_AUTH_EPPKE)
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_KEK_IN_PASN);
	else
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_802_1X_IN_AUTH_FRAMES);
	if (wpa_key_mgmt_sae(akm))
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_SAE_H2E);

	rsne = wpabuf_put(buf, 0);
	put_rsne(buf, ctx->hapd, akm, NULL);
	put_rsnxe(buf, capab);

	if (flags & ASSOC_NONCE) {
		if (os_get_random(peer->assoc_snonce, WPA_NONCE_LEN) < 0)
			goto fail;
		peer->assoc_snonce[0] ^= 0x40;
		peer->assoc_snonce_set = true;
		put_nonce(buf, peer->assoc_snonce);
	} else {
		peer->assoc_snonce_set = false;
	}

	if (peer->auth_alg == WLAN_AUTH_802_1X && !(flags & ASSOC_NO_MIC) &&
	    peer_derive_ptk(peer, &ptk) == 0) {
		/* MIC over the RSNE and RSNXE */
		if (wpa_auth_8021x_mic(akm, RSN_HASH_NOT_SPECIFIED, ptk.kck,
				       ptk.kck_len, ap_addr, peer->addr, rsne,
				       (u8 *) wpabuf_put(buf, 0) - rsne -
				       (flags & ASSOC_NONCE ?
					3 + WPA_NONCE_LEN : 0),
				       NULL, 0, mic) == 0) {
			wpabuf_put_u8(buf, WLAN_EID_MIC);
			wpabuf_put_u8(buf, mic_len(akm));
			wpabuf_put_data(buf, mic, mic_len(akm));
		}
		forced_memzero(&ptk, sizeof(ptk));
	}

	wpabuf_put_data(buf, data, len);
	rx_frame(ctx, peer, !(flags & ASSOC_NOT_PROTECTED), wpabuf_head(buf),
		 wpabuf_len(buf));
fail:
	wpabuf_free(buf);
}


static void op_eppke_1(struct arg_ctx *ctx, struct peer *peer,
		       const u8 *data, size_t len)
{
	int groups[] = { 19, 0 };
	struct hostapd_data *hapd = ctx->hapd;
	struct pasn_data *pasn = peer->pasn;
	const u8 *rsne, *rsnxe;
	const char *pw = password;
	struct wpabuf *frame;
	u64 capab = BIT_ULL(WLAN_RSNX_CAPAB_ASSOC_FRAME_ENCRYPTION) |
		BIT_ULL(WLAN_RSNX_CAPAB_KEK_IN_PASN);
	u8 flags = 0;

	if (len > 0) {
		flags = data[0];
		data++;
		len--;
	}

	rsne = hostapd_wpa_ie(hapd, WLAN_EID_RSN);
	rsnxe = hostapd_wpa_ie(hapd, WLAN_EID_RSNX);
	if (!rsne)
		return;

	wpa_pasn_reset(pasn);
	wpabuf_free(peer->pasn_auth2);
	peer->pasn_auth2 = NULL;
	wpabuf_free(peer->pasn_tx);
	peer->pasn_tx = NULL;
	peer->auth_alg = WLAN_AUTH_EPPKE;

	pasn_register_callbacks(pasn, peer, peer_pasn_send_mgmt, NULL, NULL,
				NULL);
	pasn_set_initiator_pmksa(pasn, peer->pmksa);
	wpabuf_free(pasn->beacon_rsne_rsnxe);
	pasn->beacon_rsne_rsnxe = wpabuf_alloc(2 + rsne[1] +
					       (rsnxe ? 2 + rsnxe[1] : 0));
	if (!pasn->beacon_rsne_rsnxe)
		return;
	wpabuf_put_data(pasn->beacon_rsne_rsnxe, rsne, 2 + rsne[1]);
	if (rsnxe)
		wpabuf_put_data(pasn->beacon_rsne_rsnxe, rsnxe, 2 + rsnxe[1]);

	pasn->derive_kek = true;
	if (flags & EPPKE_PMKSA_PRIVACY)
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_PMKSA_CACHING_PRIVACY);
	if (flags & EPPKE_NO_BASE_AKM) {
		pasn->akmp = WPA_KEY_MGMT_EPPKE;
	} else {
		pasn->akmp = WPA_KEY_MGMT_SAE_EXT_KEY;
		capab |= BIT_ULL(WLAN_RSNX_CAPAB_SAE_H2E);
		if (flags & EPPKE_WRONG_PW)
			pw = "unknown password";
		if (pasn_set_pt(pasn,
				sae_derive_pt(groups, (const u8 *) ssid,
					      os_strlen(ssid), (const u8 *) pw,
					      os_strlen(pw), NULL, 0)) < 0)
			return;
		pasn->sae.state = SAE_NOTHING;
		pasn->sae.send_confirm = 0;
	}
	pasn_set_rsnxe_caps(pasn, capab);
	pasn_disable_kdk_derivation(pasn);
	pasn_set_extra_ies(pasn, data, len);

	pasn->ecdh = crypto_ecdh_init(19);
	if (!pasn->ecdh)
		return;
	pasn->cipher = WPA_CIPHER_CCMP;
	pasn->group = 19;
	pasn->freq = ctx->iface->freq;
	pasn->auth_alg = WLAN_AUTH_EPPKE;
	pasn_set_own_addr(pasn, peer->addr);
	pasn_set_peer_addr(pasn, ap_addr);
	pasn_set_bssid(pasn, ap_addr);

	frame = wpas_pasn_build_auth_1(pasn, NULL, false, true);
	if (!frame)
		return;
	rx_frame(ctx, peer, false, wpabuf_head(frame), wpabuf_len(frame));
	wpabuf_free(frame);
}


static void op_eppke_3(struct arg_ctx *ctx, struct peer *peer)
{
	struct wpa_pasn_params_data params;
	struct wpabuf *auth2, *frame;

	if (!peer->pasn_auth2)
		return;
	auth2 = peer->pasn_auth2;
	peer->pasn_auth2 = NULL;

	wpa_pasn_auth_rx(peer->pasn, wpabuf_head(auth2), wpabuf_len(auth2),
			 &params);
	wpabuf_free(auth2);

	frame = peer->pasn_tx;
	peer->pasn_tx = NULL;
	if (frame)
		rx_frame(ctx, peer, false, wpabuf_head(frame),
			 wpabuf_len(frame));
	wpabuf_free(frame);
}


static void run_record(struct arg_ctx *ctx, u8 op, const u8 *data, size_t len)
{
	struct peer *peer = &ctx->peers[(op >> OP_STA_SHIFT) & OP_STA_MASK];
	unsigned int i;

	switch ((op & OP_MASK) % NUM_OP) {
	case OP_RAW:
		rx_frame(ctx, NULL, false, data, len);
		break;
	case OP_FRAME:
		rx_frame(ctx, peer, op & OP_PROTECTED, data, len);
		break;
	case OP_TX_STATUS:
		if (ctx->num_tx)
			tx_status(ctx, len > 0 && (data[0] & TX_OLDEST) ? 0 :
				  ctx->num_tx - 1, !(op & OP_NO_ACK));
		break;
	case OP_RUN_TIMERS:
		run_timers(run_time_ms[len > 0 ? data[0] & TIME_MASK : 0]);
		break;
	case OP_8021X_START:
		op_8021x_start(ctx, peer, data, len);
		break;
	case OP_8021X_EAP:
		op_8021x_eap(ctx, peer, data, len);
		break;
	case OP_ASSOC:
		op_assoc(ctx, peer, data, len);
		break;
	case OP_EPPKE_1:
		op_eppke_1(ctx, peer, data, len);
		break;
	case OP_EPPKE_3:
		op_eppke_3(ctx, peer);
		break;
	}

	if (!(op & OP_AUTO))
		return;
	/* The EAPOL state machines are run from a timeout */
	run_timers(0);
	/* The TX status handlers may transmit more frames */
	for (i = 0; i < 2 * MAX_TX_FRAMES && ctx->num_tx; i++)
		tx_status(ctx, 0, true);
	run_timers(0);
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct arg_ctx ctx;
	const u8 *pos, *end;
	unsigned int records, i;

	if (size < 1 || size > 10000)
		return 0;

	wpa_fuzzer_set_debug_level();

	rand_state = 1;
	RAND_set_rand_method(&fuzz_rand);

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
	if (eap_server_identity_register() < 0 ||
	    eap_server_vendor_test_register() < 0 ||
	    init_peers(&ctx) < 0 ||
	    init_hapd(&ctx, data[0]) < 0) {
		wpa_printf(MSG_ERROR, "Failed to initialize the BSS");
		goto fail;
	}

	pos = data + 1;
	end = data + size;
	for (records = 0; records < MAX_RECORDS && end - pos >= 3; records++) {
		u8 op = pos[0];
		u16 len = WPA_GET_BE16(&pos[1]);

		pos += 3;
		if (len > end - pos)
			break;
		run_record(&ctx, op, pos, len);
		pos += len;
	}

fail:
	deinit_hapd(&ctx);
	deinit_peers(&ctx);
	eap_server_unregister_methods();
	eloop_destroy();
	os_program_deinit();

	return 0;
}
