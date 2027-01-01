/*
 * Proximity Ranging (USD, PASN) - fuzzer
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: support PASN types with group 20 in addition to group 19
 *	bit 1: secure HE-LTF is supported
 *	bit 2: the 6 GHz band is supported
 *	bit 3: RSTA is the preferred ranging role
 *	bit 4: no ISTA support
 *	bit 5: no RSTA support
 *	bit 6: channel list of a device that supports 40 and 80 MHz channels
 *	bit 7: key configuration to the driver fails
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | payload (len, truncated to the input)
 *
 * op: bits 0-3 operation (modulo 7), bits 4-5 peer index, bit 6 flag
 *	0 = elements from USD; payload: elements; flag: add a DIRA that matches
 *	    the known device identity key
 *	1 = Authentication frame; payload: frame body
 *	2 = the peer starts PASN; payload: see below
 *	3 = the peer replies to the last PASN frame from the local device;
 *	    payload: see below
 *	4 = TX status of the last frame from the local device; flag: no ACK
 *	5 = local operation; payload: enum local_op (1) | arguments
 *	6 = elements from USD from payload[0] other devices; payload: count (1)
 *	    | elements
 *
 * The contents of the later PASN frames is processed only if the MIC is valid
 * and that depends on the ephemeral key of the local device. The peer side of
 * the PASN exchange is therefore run here for ops 2 and 3 with this payload:
 *	ctrl (1) | elements to add into the frame
 * ctrl: bit 0: use the password, bit 1: use the PMK, bit 2: group 20,
 *	bit 3: secure HE-LTF, bit 4: add a DIRA that matches the known device
 *	identity key
 *
 * Authentication frames are given to Proximity Ranging only in the cases where
 * wpa_supplicant would do that: there is a ranging request from the user for
 * the peer and the frame includes a Proximity Ranging element. Timers are
 * registered and canceled, but their handlers are never run; the handlers of
 * the retry and PASN timers are local operations.
 */

/* RAND_set_rand_method() is deprecated in OpenSSL 3.0 */
#define OPENSSL_SUPPRESS_DEPRECATED

#include "utils/includes.h"
#include <openssl/rand.h>

#include "utils/common.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/ieee802_11_common.h"
#include "common/proximity_ranging.h"
#include "common/sae.h"
#include "crypto/sha256.h"
#include "pasn/pasn_common.h"
#include "radius/radius.h"
#include "ap/sta_info.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define FREQ 2437
#define PASSWORD "pr-password"
#define PR_SSID "516F9A010000"

/* These match wpa_supplicant/pr_supplicant.c */
#define MAX_AUTH_RETRIES 3

/* Leave room for the other elements in the 1500 octet buffers of PASN */
#define MAX_PEER_IES 1000

#define CONF_GROUP_20		BIT(0)
#define CONF_SECURE_LTF		BIT(1)
#define CONF_6GHZ		BIT(2)
#define CONF_PREFER_RSTA	BIT(3)
#define CONF_NO_ISTA		BIT(4)
#define CONF_NO_RSTA		BIT(5)
#define CONF_WIDE_CHANNELS	BIT(6)
#define CONF_SET_KEYS_FAIL	BIT(7)

#define OP_MASK			0x0f
#define OP_PEER_SHIFT		4
#define OP_PEER_MASK		0x03
#define OP_FLAG			BIT(6)

#define PASN_CTRL_PASSWORD	BIT(0)
#define PASN_CTRL_PMK		BIT(1)
#define PASN_CTRL_GROUP_20	BIT(2)
#define PASN_CTRL_SECURE_LTF	BIT(3)
#define PASN_CTRL_DIRA		BIT(4)

enum fuzz_op {
	OP_USD,
	OP_AUTH,
	OP_PEER_PASN_START,
	OP_PEER_PASN_REPLY,
	OP_TX_STATUS,
	OP_LOCAL,
	OP_USD_MANY,
	NUM_OPS
};

/*
 * Operations requested by the user of the local device or done by timers.
 * These are not received data; they bring the local device into the states in
 * which frames from the peer are processed further.
 */
enum local_op {
	/*
	 * PR_PASN_START: flags (1) | ranging role (1) | ranging type (1) |
	 * forced frequency index (1) | number of station frequencies (1)
	 * flags: bit 0: PASN responder, bit 1: the radio is busy, bits 2-3:
	 *	authentication mode, bit 4: password, bit 5: PMK
	 */
	LOCAL_START,
	/* The radio work for sending PASN Authentication frame 1 starts */
	LOCAL_RADIO_WORK,
	LOCAL_ABORT,
	LOCAL_RETRY_TIMEOUT,
	LOCAL_PASN_TIMEOUT,
	LOCAL_USD_ELEMS,
	/* bit 0: password */
	LOCAL_SET_OWN_DIK,
	/* bit 0: password, bit 1: PMK */
	LOCAL_ADD_PEER_DIK,
	LOCAL_CLEAR_DIKS,
	LOCAL_FLUSH,
	NUM_LOCAL_OPS
};

static const u8 local_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const u8 peer_addrs[][ETH_ALEN] = {
	{ 0x02, 0x00, 0x00, 0x00, 0x01, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x02, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x03, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x04, 0x00 },
};

static const u8 own_dik[DEVICE_IDENTITY_KEY_LEN] = {
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
};
/* The device identity key and the PMK of an already known peer */
static const u8 known_dik[DEVICE_IDENTITY_KEY_LEN] = {
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
};
static const u8 known_pmk[PMK_LEN] = {
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
	0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33
};

static const int forced_freqs[] = { 0, 2412, 5180, 5955, 1234 };

/* The peer side of a PASN exchange */
struct fuzz_peer {
	struct pasn_data *pasn;
	struct rsn_pmksa_cache_supp *initiator_pmksa;
	struct rsn_pmksa_cache_auth *responder_pmksa;
	struct wpabuf *tx;
};

struct fuzz_ctx {
	struct pr_data *pr;
	u8 conf;
	struct fuzz_peer peer;

	/* The last Authentication frame from the local device */
	struct wpabuf *auth;
	bool auth_status_pending;

	/* Pending radio work for sending PASN Authentication frame 1 */
	bool start_pending;
	/* wpas_pr_pasn_auth_retry_timeout() is registered */
	bool retry_pending;
};

static volatile u8 sink;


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


/*
 * pmksa_cache_auth.o is linked for the PASN responder PMKSA cache. Stubs for
 * the AP functions that are not reached with Proximity Ranging.
 */

/* RADIUS Class attributes exist only for RADIUS authenticated stations */
void radius_free_class(struct radius_class_data *c)
{
}


/* Only called to copy data from or to EAPOL state machines */
int radius_copy_class(struct radius_class_data *dst,
		      const struct radius_class_data *src)
{
	return 0;
}


/* Only called for EAPOL authenticated stations */
int ap_sta_set_vlan(struct hostapd_data *hapd, struct sta_info *sta,
		    const struct vlan_description *vlan_desc)
{
	return 0;
}


/* Read all of the data given to a callback like the real user of it would do */
static void use_data(const void *data, size_t len)
{
	const u8 *pos = data;
	u8 val = 0;

	while (pos && len--)
		val ^= *pos++;
	sink = val;
}


static int pasn_send_mgmt_cb(void *ctx, const u8 *data, size_t data_len,
			     int noack, unsigned int freq, unsigned int wait)
{
	struct fuzz_ctx *fuzz = ctx;

	wpabuf_free(fuzz->auth);
	fuzz->auth = wpabuf_alloc_copy(data, data_len);
	fuzz->auth_status_pending = !!fuzz->auth;
	return 0;
}


static void negotiation_started_cb(void *ctx, const u8 *peer_addr, u8 role,
				   u8 protocol_type)
{
	use_data(peer_addr, ETH_ALEN);
}


static void pasn_result_cb(void *ctx, u8 role, u8 protocol_type, u8 op_class,
			   u8 op_channel, const char *country)
{
	use_data(country, 3);
}


static int set_keys_cb(void *ctx, const u8 *own_addr, const u8 *peer_addr,
		       int cipher, int akmp, struct wpa_ptk *ptk)
{
	struct fuzz_ctx *fuzz = ctx;

	use_data(own_addr, ETH_ALEN);
	use_data(peer_addr, ETH_ALEN);
	use_data(ptk->tk, ptk->tk_len);
	use_data(ptk->ltf_keyseed, ptk->ltf_keyseed_len);
	return fuzz->conf & CONF_SET_KEYS_FAIL ? -1 : 0;
}


static void clear_keys_cb(void *ctx, const u8 *own_addr, const u8 *peer_addr)
{
	use_data(own_addr, ETH_ALEN);
	use_data(peer_addr, ETH_ALEN);
}


/* This follows wpas_pr_ranging_params() */
static void get_ranging_params_cb(void *ctx, const u8 *dev_addr,
				  const u8 *peer_addr, u8 ranging_role,
				  u8 protocol_type, u8 op_class, u8 op_channel,
				  u8 self_format_bw, u8 peer_format_bw)
{
	struct fuzz_ctx *fuzz = ctx;
	const struct oper_class_map *op;

	use_data(dev_addr, ETH_ALEN);
	use_data(peer_addr, ETH_ALEN);
	op = get_oper_class(NULL, op_class);
	if (op)
		use_data(op, sizeof(*op));
	sink ^= op_class_to_bandwidth(op_class);
	sink ^= ieee80211_chan_to_freq(NULL, op_class, op_channel);

	/* wpas_pr_cancel_pasn_timeouts() */
	fuzz->retry_pending = false;
}


static void device_found_cb(void *ctx, const struct pr_device *dev)
{
	use_data(dev->pr_device_addr, ETH_ALEN);
	use_data(dev->pr_caps.device_name,
		 os_strlen(dev->pr_caps.device_name));
	use_data(&dev->edca_caps.channels, sizeof(dev->edca_caps.channels));
	use_data(&dev->ntb_caps.channels, sizeof(dev->ntb_caps.channels));
	if (dev->dik_valid)
		use_data(dev->dik, sizeof(dev->dik));
}


static void add_op_class(struct pr_channels *chan, u8 op_class, u8 first,
			 u8 last, u8 inc)
{
	struct pr_op_class *op;
	unsigned int ch;

	if (chan->op_classes == PR_MAX_OP_CLASSES)
		return;
	op = &chan->op_class[chan->op_classes++];
	op->op_class = op_class;
	for (ch = first; ch <= last; ch += inc) {
		if (op->channels == PR_MAX_OP_CLASS_CHANNELS)
			break;
		op->channel[op->channels++] = ch;
	}
}


/*
 * These are the lists that wpas_pr_setup_edca_channels() and
 * wpas_pr_setup_ntb_channels() build for a device that operates on the 2.4 and
 * 5 GHz bands (and the 6 GHz band).
 */
static void setup_channels(struct fuzz_ctx *fuzz, struct pr_channels *chan)
{
	bool wide = fuzz->conf & CONF_WIDE_CHANNELS;

	add_op_class(chan, 81, 1, 13, 1);
	if (wide) {
		add_op_class(chan, 83, 1, 9, 1);
		add_op_class(chan, 84, 5, 13, 1);
	}
	add_op_class(chan, 115, 36, 48, 4);
	if (wide) {
		add_op_class(chan, 116, 36, 44, 8);
		add_op_class(chan, 117, 40, 48, 8);
		add_op_class(chan, 124, 149, 161, 4);
		add_op_class(chan, 125, 149, 165, 4);
		add_op_class(chan, 126, 149, 157, 8);
		add_op_class(chan, 127, 153, 161, 8);
		add_op_class(chan, 128, 36, 48, 4);
	}
	if (fuzz->conf & CONF_6GHZ) {
		add_op_class(chan, 131, 1, 93, 4);
		if (wide) {
			add_op_class(chan, 132, 1, 89, 8);
			add_op_class(chan, 133, 1, 81, 16);
		}
	}
}


static struct pr_data * init_pr(struct fuzz_ctx *fuzz)
{
	struct pr_config cfg;

	os_memset(&cfg, 0, sizeof(cfg));
	os_memcpy(cfg.dev_addr, local_addr, ETH_ALEN);
	cfg.dev_name = "fuzz";
	cfg.pasn_type = fuzz->conf & CONF_GROUP_20 ? 0xf :
		(PR_PASN_DH19_UNAUTH | PR_PASN_DH19_AUTH);
	cfg.preferred_ranging_role = !!(fuzz->conf & CONF_PREFER_RSTA);
	os_memcpy(cfg.country, "XX\x04", 3);

	cfg.edca_format_and_bw = EDCA_FORMAT_AND_BW_VHT80;
	cfg.edca_ista_support = !(fuzz->conf & CONF_NO_ISTA);
	cfg.edca_rsta_support = !(fuzz->conf & CONF_NO_RSTA);
	cfg.max_tx_antenna = 2;
	cfg.max_rx_antenna = 2;
	cfg.support_6ghz = !!(fuzz->conf & CONF_6GHZ);
	setup_channels(fuzz, &cfg.edca_channels);

	cfg.ntb_format_and_bw = 2;
	cfg.ntb_ista_support = !(fuzz->conf & CONF_NO_ISTA);
	cfg.ntb_rsta_support = !(fuzz->conf & CONF_NO_RSTA);
	cfg.secure_he_ltf = !!(fuzz->conf & CONF_SECURE_LTF);
	cfg.max_tx_ltf_repetations = 1;
	cfg.max_rx_ltf_repetations = 1;
	cfg.max_tx_ltf_total = 1;
	cfg.max_rx_ltf_total = 1;
	cfg.max_rx_sts_le_80 = 1;
	cfg.max_rx_sts_gt_80 = 1;
	cfg.max_tx_sts_le_80 = 1;
	cfg.max_tx_sts_gt_80 = 1;
	setup_channels(fuzz, &cfg.ntb_channels);

	cfg.dik_cipher = DIRA_CIPHER_VERSION_128;
	cfg.dik_len = DEVICE_IDENTITY_KEY_LEN;
	os_memcpy(cfg.dik_data, own_dik, DEVICE_IDENTITY_KEY_LEN);
	cfg.expiration = 24;

	cfg.cb_ctx = fuzz;
	cfg.pasn_send_mgmt = pasn_send_mgmt_cb;
	cfg.negotiation_started = negotiation_started_cb;
	cfg.pasn_result = pasn_result_cb;
	cfg.set_keys = set_keys_cb;
	cfg.clear_keys = clear_keys_cb;
	cfg.get_ranging_params = get_ranging_params_cb;
	cfg.device_found = device_found_cb;

	return pr_init(&cfg);
}


/* A Proximity Ranging element with a DIRA that matches known_dik */
static void add_dira(struct wpabuf *buf, const u8 *addr)
{
	static const u8 nonce[DEVICE_IDENTITY_NONCE_LEN] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
	};
	const u8 *vec[3];
	size_t len[3];
	u8 tag[SHA256_MAC_LEN];

	vec[0] = (const u8 *) "DIR";
	len[0] = DIR_STR_LEN;
	vec[1] = addr;
	len[1] = ETH_ALEN;
	vec[2] = nonce;
	len[2] = sizeof(nonce);
	if (hmac_sha256_vector(known_dik, sizeof(known_dik), 3, vec, len,
			       tag) < 0)
		return;

	wpabuf_put_u8(buf, WLAN_EID_VENDOR_SPECIFIC);
	wpabuf_put_u8(buf, 4 + 3 + 1 + sizeof(nonce) +
		      DEVICE_IDENTITY_TAG_LEN);
	wpabuf_put_be32(buf, PR_IE_VENDOR_TYPE);
	wpabuf_put_u8(buf, PR_ATTR_DEVICE_IDENTITY_RESOLUTION);
	wpabuf_put_le16(buf, 1 + sizeof(nonce) + DEVICE_IDENTITY_TAG_LEN);
	wpabuf_put_u8(buf, DIRA_CIPHER_VERSION_128);
	wpabuf_put_data(buf, nonce, sizeof(nonce));
	wpabuf_put_data(buf, tag, DEVICE_IDENTITY_TAG_LEN);
}


static struct wpabuf * build_ies(const u8 *addr, const u8 *ies, size_t ies_len,
				 bool dira)
{
	struct wpabuf *buf;

	buf = wpabuf_alloc(ies_len + 50);
	if (!buf)
		return NULL;
	wpabuf_put_data(buf, ies, ies_len);
	if (dira)
		add_dira(buf, addr);
	return buf;
}


static void rx_usd(struct fuzz_ctx *fuzz, const u8 *addr, const u8 *ies,
		   size_t ies_len, bool dira)
{
	struct wpabuf *buf;

	buf = build_ies(addr, ies, ies_len, dira);
	if (!buf)
		return;
	pr_process_usd_elems(fuzz->pr, wpabuf_head(buf), wpabuf_len(buf), addr,
			     FREQ);
	wpabuf_free(buf);
}


/* This follows wpas_pr_clear_ranging_params() */
static void clear_session(struct fuzz_ctx *fuzz)
{
	struct pr_data *pr = fuzz->pr;

	if (pr->pr_pasn_params)
		pr_reset_pasn_state(pr, pr->pr_pasn_params->peer_addr);
	else
		pr_reset_pasn_state(pr, NULL);
	os_free(pr->pr_pasn_params);
	pr->pr_pasn_params = NULL;
	pr->ranging_final_received = false;
	pr->auth_retry_count = 0;

	fuzz->start_pending = false;
	fuzz->retry_pending = false;
}


/*
 * This follows wpas_pasn_auth() and wpas_pr_pasn_auth_rx(): the frame is
 * processed only if there is a ranging request for the peer.
 */
static void rx_auth(struct fuzz_ctx *fuzz, const u8 *frame, size_t len)
{
	const struct ieee80211_mgmt *mgmt =
		(const struct ieee80211_mgmt *) frame;
	struct ieee802_11_elems elems;
	struct pr_data *pr = fuzz->pr;
	u16 trans;
	int ret;

	if (len < IEEE80211_HDRLEN + sizeof(mgmt->u.auth) ||
	    le_to_host16(mgmt->u.auth.auth_alg) != WLAN_AUTH_PASN ||
	    ieee802_11_parse_elems(mgmt->u.auth.variable,
				   len - offsetof(struct ieee80211_mgmt,
						  u.auth.variable),
				   &elems, 1) == ParseFailed ||
	    !elems.proximity_ranging || !elems.proximity_ranging_len)
		return;

	if (!pr->pr_pasn_params ||
	    !ether_addr_equal(mgmt->sa, pr->pr_pasn_params->peer_addr) ||
	    !ether_addr_equal(mgmt->da, local_addr))
		return;

	trans = le_to_host16(mgmt->u.auth.auth_transaction);
	if (trans != WLAN_AUTH_TR_SEQ_PASN_AUTH1 &&
	    trans != WLAN_AUTH_TR_SEQ_PASN_AUTH2 &&
	    trans != WLAN_AUTH_TR_SEQ_PASN_AUTH3)
		return;

	sink ^= pr_is_pasn_responder_waiting_m3(pr, mgmt->sa);

	ret = pr_pasn_auth_rx(pr, mgmt, len, FREQ);
	if (ret < 0)
		clear_session(fuzz);
	else if (ret == 1 && trans == WLAN_AUTH_TR_SEQ_PASN_AUTH2)
		fuzz->retry_pending = false;
}


/* payload: Authentication frame body */
static void rx_auth_body(struct fuzz_ctx *fuzz, const u8 *addr, const u8 *body,
			 size_t len)
{
	struct ieee80211_hdr *hdr;
	const u8 *bssid = local_addr;
	u8 *frame;

	/* The address of the responder is used as the BSSID */
	if (len >= 4 && WPA_GET_LE16(body + 2) == WLAN_AUTH_TR_SEQ_PASN_AUTH2)
		bssid = addr;

	/* Exact size buffer to catch reads past the end */
	frame = os_zalloc(IEEE80211_HDRLEN + len);
	if (!frame)
		return;
	hdr = (struct ieee80211_hdr *) frame;
	hdr->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_AUTH);
	os_memcpy(hdr->addr1, local_addr, ETH_ALEN);
	os_memcpy(hdr->addr2, addr, ETH_ALEN);
	os_memcpy(hdr->addr3, bssid, ETH_ALEN);
	os_memcpy(frame + IEEE80211_HDRLEN, body, len);

	rx_auth(fuzz, frame, IEEE80211_HDRLEN + len);
	os_free(frame);
}


static int peer_send_mgmt_cb(void *ctx, const u8 *data, size_t data_len,
			     int noack, unsigned int freq, unsigned int wait)
{
	struct fuzz_peer *peer = ctx;

	wpabuf_free(peer->tx);
	peer->tx = wpabuf_alloc_copy(data, data_len);
	return 0;
}


static void peer_pasn_deinit(struct fuzz_peer *peer)
{
	if (peer->pasn) {
		wpa_pasn_reset(peer->pasn);
		pasn_data_deinit(peer->pasn);
		peer->pasn = NULL;
	}
	if (peer->initiator_pmksa) {
		pasn_initiator_pmksa_cache_deinit(peer->initiator_pmksa);
		peer->initiator_pmksa = NULL;
	}
	if (peer->responder_pmksa) {
		pasn_responder_pmksa_cache_deinit(peer->responder_pmksa);
		peer->responder_pmksa = NULL;
	}
}


/* The parameters match pr_pasn_initialize() */
static int peer_pasn_init(struct fuzz_peer *peer, const u8 *addr,
			  bool initiator, u8 ctrl, const u8 *pmkid)
{
	static const int groups[] = { 20, 19, 0 };
	struct pasn_data *pasn;
	u8 rsnxe[5];
	u32 capab;

	peer_pasn_deinit(peer);
	peer->pasn = pasn_data_init();
	peer->initiator_pmksa = pasn_initiator_pmksa_cache_init();
	peer->responder_pmksa = pasn_responder_pmksa_cache_init();
	if (!peer->pasn || !peer->initiator_pmksa || !peer->responder_pmksa)
		return -1;

	pasn = peer->pasn;
	pasn_set_own_addr(pasn, addr);
	pasn_set_peer_addr(pasn, local_addr);
	pasn_set_bssid(pasn, initiator ? local_addr : addr);
	pasn_set_noauth(pasn, true);
	if (ctrl & PASN_CTRL_GROUP_20) {
		pasn->group = 20;
		pasn->cipher = WPA_CIPHER_GCMP_256;
	} else {
		pasn->group = 19;
		pasn->cipher = WPA_CIPHER_CCMP;
	}
	if (ctrl & PASN_CTRL_SECURE_LTF) {
		pasn->secure_ltf = true;
		pasn_enable_kdk_derivation(pasn);
	}
	pasn->akmp = WPA_KEY_MGMT_PASN;
	pasn->freq = FREQ;
	pasn->pasn_groups = int_array_dup(groups);

	if (ctrl & PASN_CTRL_PASSWORD) {
		pasn->akmp = WPA_KEY_MGMT_SAE;
		pasn_set_pt(pasn, sae_derive_pt(groups, (const u8 *) PR_SSID,
						os_strlen(PR_SSID),
						(const u8 *) PASSWORD,
						os_strlen(PASSWORD), NULL, 0));
	} else if (ctrl & PASN_CTRL_PMK) {
		pasn->akmp = WPA_KEY_MGMT_SAE;
		if (initiator)
			pasn_initiator_pmksa_cache_add(peer->initiator_pmksa,
						       addr, local_addr,
						       known_pmk,
						       sizeof(known_pmk),
						       pmkid, pasn->akmp);
		else
			pasn_responder_pmksa_cache_add(peer->responder_pmksa,
						       addr, local_addr,
						       known_pmk,
						       sizeof(known_pmk),
						       pmkid, pasn->akmp);
	}

	/* This matches pr_pasn_generate_rsnxe() */
	capab = BIT(WLAN_RSNX_CAPAB_KEK_IN_PASN) | 2;
	if (pasn->akmp == WPA_KEY_MGMT_SAE)
		capab |= BIT(WLAN_RSNX_CAPAB_SAE_H2E);
	if (ctrl & PASN_CTRL_SECURE_LTF)
		capab |= BIT(WLAN_RSNX_CAPAB_SECURE_LTF);
	rsnxe[0] = WLAN_EID_RSNX;
	rsnxe[1] = 3;
	WPA_PUT_LE24(&rsnxe[2], capab);
	pasn_set_rsnxe_ie(pasn, rsnxe);

	pasn_set_wpa_key_mgmt(pasn, pasn->akmp);
	pasn_set_rsn_pairwise(pasn, pasn->cipher);
	if (initiator)
		pasn_set_initiator_pmksa(pasn, peer->initiator_pmksa);
	else
		pasn_set_responder_pmksa(pasn, peer->responder_pmksa);
	pasn_register_callbacks(pasn, peer, peer_send_mgmt_cb, NULL, NULL,
				NULL);

	return 0;
}


static void peer_pasn(struct fuzz_ctx *fuzz, const u8 *addr, bool start,
		      const u8 *data, size_t len)
{
	struct fuzz_peer *peer = &fuzz->peer;
	const struct ieee80211_mgmt *mgmt = NULL;
	struct wpa_pasn_params_data params;
	struct ieee802_11_elems elems;
	struct wpa_ie_data rsn_data;
	struct pasn_data *pasn;
	struct wpabuf *tx, *ies;
	u8 pmkid[PMKID_LEN];
	size_t auth_len;
	u8 ctrl;

	if (len < 1)
		return;
	ctrl = data[0];
	data++;
	len--;
	if (len > MAX_PEER_IES)
		len = MAX_PEER_IES;
	ies = build_ies(addr, data, len, ctrl & PASN_CTRL_DIRA);
	if (!ies)
		return;

	if (start) {
		if (os_get_random(pmkid, PMKID_LEN) < 0 ||
		    peer_pasn_init(peer, addr, true, ctrl, pmkid) < 0)
			goto out;
		pasn = peer->pasn;
		pasn_set_extra_ies(pasn, wpabuf_head(ies), wpabuf_len(ies));
		if (!(ctrl & PASN_CTRL_PASSWORD) && (ctrl & PASN_CTRL_PMK))
			wpa_pasn_verify(pasn, pasn->own_addr, pasn->peer_addr,
					pasn->bssid, pasn->akmp, pasn->cipher,
					pasn->group, pasn->freq, NULL, 0,
					NULL, 0, NULL);
		else
			wpas_pasn_start(pasn, pasn->own_addr, pasn->peer_addr,
					pasn->bssid, pasn->akmp, pasn->cipher,
					pasn->group, pasn->freq, NULL, 0,
					NULL, 0, NULL);
	} else if (fuzz->auth) {
		mgmt = wpabuf_head(fuzz->auth);
		auth_len = wpabuf_len(fuzz->auth);
		if (auth_len < offsetof(struct ieee80211_mgmt,
					u.auth.variable) ||
		    !ether_addr_equal(mgmt->da, addr))
			goto out;
		switch (le_to_host16(mgmt->u.auth.auth_transaction)) {
		case WLAN_AUTH_TR_SEQ_PASN_AUTH1:
			/* The PMKID is selected by the initiator */
			os_memset(pmkid, 0, sizeof(pmkid));
			if (ieee802_11_parse_elems(
				    mgmt->u.auth.variable,
				    auth_len - offsetof(struct ieee80211_mgmt,
							u.auth.variable),
				    &elems, 0) != ParseFailed &&
			    elems.rsn_ie &&
			    wpa_parse_wpa_ie_rsn(elems.rsn_ie - 2,
						 elems.rsn_ie_len + 2,
						 &rsn_data) == 0 &&
			    rsn_data.num_pmkid)
				os_memcpy(pmkid, rsn_data.pmkid, PMKID_LEN);
			if (peer_pasn_init(peer, addr, false, ctrl, pmkid) < 0)
				goto out;
			pasn_set_extra_ies(peer->pasn, wpabuf_head(ies),
					   wpabuf_len(ies));
			handle_auth_pasn_1(peer->pasn, addr, local_addr, mgmt,
					   auth_len, false);
			break;
		case WLAN_AUTH_TR_SEQ_PASN_AUTH2:
			if (!peer->pasn)
				break;
			pasn_set_extra_ies(peer->pasn, wpabuf_head(ies),
					   wpabuf_len(ies));
			wpa_pasn_auth_rx(peer->pasn, (const u8 *) mgmt,
					 auth_len, &params);
			break;
		}
	}

	tx = peer->tx;
	peer->tx = NULL;
	if (tx) {
		u8 *frame = os_memdup(wpabuf_head(tx), wpabuf_len(tx));

		if (frame)
			rx_auth(fuzz, frame, wpabuf_len(tx));
		os_free(frame);
		wpabuf_free(tx);
	}
out:
	wpabuf_free(ies);
}


/* This follows wpas_pr_pasn_auth_tx_status() */
static void tx_status(struct fuzz_ctx *fuzz, bool acked)
{
	struct pr_data *pr = fuzz->pr;
	const struct ieee80211_mgmt *mgmt;
	struct wpabuf *frame;
	int ret;

	if (!fuzz->auth || !fuzz->auth_status_pending || !pr->pr_pasn_params)
		return;
	/* Each frame gets one status; a new one may be sent now */
	fuzz->auth_status_pending = false;
	frame = wpabuf_dup(fuzz->auth);
	if (!frame)
		return;
	mgmt = wpabuf_head(frame);
	if (wpabuf_len(frame) < offsetof(struct ieee80211_mgmt,
					 u.auth.variable) ||
	    !ether_addr_equal(mgmt->da, pr->pr_pasn_params->peer_addr)) {
		wpabuf_free(frame);
		return;
	}

	ret = pr_pasn_auth_tx_status(pr, wpabuf_head(frame), wpabuf_len(frame),
				     acked);
	if (ret == 2) {
		fuzz->retry_pending = true;
	} else if (ret == 3) {
		if (pr->auth_retry_count >= MAX_AUTH_RETRIES)
			pr->auth_retry_count = MAX_AUTH_RETRIES + 1;
		else
			pr->auth_retry_count++;
		fuzz->retry_pending = true;
	}
	wpabuf_free(frame);
}


/* This follows wpas_pr_validate_ranging_request() */
static bool valid_request(struct pr_data *pr,
			  const struct pr_pasn_ranging_params *params)
{
	const struct pr_config *cfg = pr->cfg;
	bool ista = params->ranging_role & PR_ISTA_SUPPORT;

	if (!params->ranging_type || !params->ranging_role)
		return false;
	if (params->ranging_type & PR_EDCA_BASED_RANGING) {
		if (ista ? !cfg->edca_ista_support : !cfg->edca_rsta_support)
			return false;
	}
	if (params->ranging_type &
	    (PR_NTB_SECURE_LTF_BASED_RANGING | PR_NTB_OPEN_BASED_RANGING)) {
		if (ista ? !cfg->ntb_ista_support : !cfg->ntb_rsta_support)
			return false;
		if ((params->ranging_type & PR_NTB_SECURE_LTF_BASED_RANGING) &&
		    !cfg->secure_he_ltf)
			return false;
	}
	return true;
}


/* The radio work of wpas_pr_initiate_pasn_auth() starts */
static void start_pasn_auth(struct fuzz_ctx *fuzz)
{
	struct pr_data *pr = fuzz->pr;
	const struct pr_pasn_ranging_params *params = pr->pr_pasn_params;

	fuzz->start_pending = false;
	if (!params)
		return;
	if (pr_initiate_pasn_auth(pr, params->peer_addr, params->freq,
				  params->auth_mode, params->ranging_role,
				  params->ranging_type, params->forced_pr_freq))
		clear_session(fuzz);
}


/* This follows wpas_pr_pasn_trigger() and wpas_pr_initiate_pasn_auth() */
static void local_start(struct fuzz_ctx *fuzz, const u8 *addr, const u8 *arg)
{
	struct pr_data *pr = fuzz->pr;
	struct pr_pasn_ranging_params *params;
	unsigned int i;

	if (pr->pr_pasn_params)
		return;

	params = os_zalloc(sizeof(*params));
	if (!params)
		return;
	params->action = PR_PASN_AND_RANGING;
	os_memcpy(params->peer_addr, addr, ETH_ALEN);
	params->pasn_role = arg[0] & BIT(0) ? PR_ROLE_PASN_RESPONDER :
		PR_ROLE_PASN_INITIATOR;
	params->auth_mode = ((arg[0] >> 2) & 0x3) % 3;
	params->ranging_role = arg[1] & (PR_ISTA_SUPPORT | PR_RSTA_SUPPORT);
	params->ranging_type = arg[2] &
		(PR_EDCA_BASED_RANGING | PR_NTB_SECURE_LTF_BASED_RANGING |
		 PR_NTB_OPEN_BASED_RANGING);
	params->freq = FREQ;
	params->forced_pr_freq = forced_freqs[arg[3] % ARRAY_SIZE(forced_freqs)];
	params->num_sta_freqs = arg[4] % (PR_MAX_STA_FREQS + 1);
	for (i = 0; i < params->num_sta_freqs; i++)
		params->sta_freqs[i] = i == 0 ? 2437 : 5180 + 20 * i;
	if (params->auth_mode != PR_PASN_AUTH_MODE_PASN) {
		if (arg[0] & BIT(4)) {
			os_strlcpy(params->password, PASSWORD,
				   sizeof(params->password));
			params->password_valid = true;
		}
		if (arg[0] & BIT(5)) {
			os_memcpy(params->pmk, known_pmk, sizeof(known_pmk));
			params->pmk_len = sizeof(known_pmk);
		}
	}

	if (!valid_request(pr, params)) {
		os_free(params);
		return;
	}
	pr->pr_pasn_params = params;

	if ((params->pmk_len > 0 || params->password_valid) &&
	    (pr_ensure_oob_peer(pr, addr, FREQ) < 0 ||
	     pr_set_peer_credentials(pr, addr,
				     params->pmk_len ? params->pmk : NULL,
				     params->pmk_len,
				     params->password_valid ?
				     params->password : NULL) < 0)) {
		clear_session(fuzz);
		return;
	}

	if (pr_ensure_oob_peer(pr, addr, FREQ) < 0) {
		clear_session(fuzz);
		return;
	}
	pr_reset_pasn_state(pr, addr);

	/* The responder waits for PASN Authentication frame 1 */
	if (params->pasn_role == PR_ROLE_PASN_RESPONDER)
		return;

	if (arg[0] & BIT(1))
		fuzz->start_pending = true;
	else
		start_pasn_auth(fuzz);
}


static void local_op(struct fuzz_ctx *fuzz, const u8 *addr, const u8 *data,
		     size_t len)
{
	struct pr_data *pr = fuzz->pr;
	u8 arg[5] = { 0, PR_ISTA_SUPPORT, PR_EDCA_BASED_RANGING, 0, 0 };
	struct wpabuf *buf;

	if (len < 1)
		return;
	os_memcpy(arg, data + 1, len - 1 < sizeof(arg) ? len - 1 : sizeof(arg));

	switch (data[0] % NUM_LOCAL_OPS) {
	case LOCAL_START:
		local_start(fuzz, addr, arg);
		break;
	case LOCAL_RADIO_WORK:
		if (fuzz->start_pending)
			start_pasn_auth(fuzz);
		break;
	case LOCAL_ABORT:
		/* wpas_pr_abort_ranging() */
		if (pr->pr_pasn_params)
			clear_session(fuzz);
		break;
	case LOCAL_RETRY_TIMEOUT:
		/* wpas_pr_pasn_auth_retry_timeout() */
		if (!fuzz->retry_pending || !pr->pr_pasn_params)
			break;
		fuzz->retry_pending = false;
		if (pr->auth_retry_count > MAX_AUTH_RETRIES)
			clear_session(fuzz);
		else
			pr_pasn_auth_retransmit(pr,
						pr->pr_pasn_params->peer_addr);
		break;
	case LOCAL_PASN_TIMEOUT:
		/* wpas_pr_pasn_timeout() */
		clear_session(fuzz);
		break;
	case LOCAL_USD_ELEMS:
		buf = pr_prepare_usd_elems(pr, local_addr);
		if (buf)
			use_data(wpabuf_head(buf), wpabuf_len(buf));
		wpabuf_free(buf);
		break;
	case LOCAL_SET_OWN_DIK:
		pr_add_dev_ik(pr, own_dik, arg[0] & BIT(0) ? PASSWORD : NULL,
			      NULL, 0, true);
		break;
	case LOCAL_ADD_PEER_DIK:
		pr_add_dev_ik(pr, known_dik, arg[0] & BIT(0) ? PASSWORD : NULL,
			      arg[0] & BIT(1) ? known_pmk : NULL,
			      sizeof(known_pmk), false);
		break;
	case LOCAL_CLEAR_DIKS:
		pr_clear_dev_iks(pr);
		break;
	case LOCAL_FLUSH:
		pr_flush(pr);
		break;
	}
}


static void run_record(struct fuzz_ctx *fuzz, u8 op, const u8 *data, size_t len)
{
	const u8 *addr = peer_addrs[(op >> OP_PEER_SHIFT) & OP_PEER_MASK];
	bool flag = op & OP_FLAG;
	u8 other[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x01, 0x00, 0x00 };
	unsigned int i;
	u8 *payload;

	/* Copy to an exact size buffer to catch reads past the end */
	payload = os_memdup(data, len);
	if (!payload)
		return;

	switch ((op & OP_MASK) % NUM_OPS) {
	case OP_USD:
		rx_usd(fuzz, addr, payload, len, flag);
		break;
	case OP_AUTH:
		rx_auth_body(fuzz, addr, payload, len);
		break;
	case OP_PEER_PASN_START:
	case OP_PEER_PASN_REPLY:
		peer_pasn(fuzz, addr,
			  (op & OP_MASK) % NUM_OPS == OP_PEER_PASN_START,
			  payload, len);
		break;
	case OP_TX_STATUS:
		tx_status(fuzz, !flag);
		break;
	case OP_LOCAL:
		local_op(fuzz, addr, payload, len);
		break;
	case OP_USD_MANY:
		if (len < 1)
			break;
		for (i = 0; i < payload[0]; i++) {
			other[4] = i;
			rx_usd(fuzz, other, payload + 1, len - 1, false);
		}
		break;
	}

	os_free(payload);
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fuzz_ctx fuzz;
	const u8 *pos, *end;
	unsigned int i;

	wpa_fuzzer_set_debug_level();

	if (size < 1 || size > 10000)
		return 0;

	rand_state = 1;
	RAND_set_rand_method(&fuzz_rand);

	if (os_program_init())
		return 0;
	if (eloop_init()) {
		os_program_deinit();
		return 0;
	}

	/* os_program_init() seeds os_random() from the current time */
	srandom(1);

	pos = data;
	end = data + size;

	os_memset(&fuzz, 0, sizeof(fuzz));
	fuzz.conf = *pos++;
	fuzz.pr = init_pr(&fuzz);
	if (!fuzz.pr)
		goto out;

	for (i = 0; i < MAX_RECORDS && end - pos >= 3; i++) {
		u8 op = pos[0];
		size_t len = WPA_GET_BE16(pos + 1);

		pos += 3;
		if (len > (size_t) (end - pos))
			len = end - pos;
		run_record(&fuzz, op, pos, len);
		pos += len;
	}

	pr_deinit(fuzz.pr);
out:
	peer_pasn_deinit(&fuzz.peer);
	wpabuf_free(fuzz.auth);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
