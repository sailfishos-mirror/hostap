/*
 * hostapd - SAE authentication fuzzer
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bits 0-1: sae_pwe: 0 = hunting-and-pecking, 1 = hash-to-element,
 *		2 = both, 3 = both, with two passwords and sae_track_password
 *	bit 2: PMF required (default is optional)
 *	bit 3: anti-clogging token always required (default is to require it
 *		when there are two open or queued exchanges)
 *	bits 4-5: groups: 0 = default (19), 1 = 19, 20, and 21,
 *		2 = 20 and 21, 3 = default with SAE-EXT-KEY enabled (19 and 20)
 *	bit 6: add a password with a password identifier
 *	bit 7: sae_confirm_immediate
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | data (len)
 *
 * op: bits 0-2 select the operation:
 *	0 = receive data as a frame without any changes
 *	1 = receive data as a frame after having replaced DA, SA, BSSID, and
 *	    Sequence Control
 *	2 = receive a new valid SAE Commit message
 *	3 = receive the previous SAE Commit message from operation 2 with the
 *	    last anti-clogging token that the AP sent to the station, if any
 *	4 = receive a valid SAE Confirm message that is based on the last SAE
 *	    Commit messages from the station (operation 2) and from the AP
 *	5 = receive the previous frame from operation 4 again
 *	6 = process the queued frames
 *	7 = receive the last SAE Commit message from the AP (reflection)
 *     bits 3-4: the transmitting station (not used with operations 0 and 6)
 *     bit 5: leave the frame in the queue (default is to process the queue)
 *     bit 6: use hash-to-element (operation 2); use a token that was sent to
 *	the next station (operation 3)
 *     bit 7: use the first token instead of the last one (operation 3)
 *
 * data for operation 2: optional group index (0-2 = 19-21) and flags:
 *	bit 0: use the password identifier and its password
 *	bit 1: use a password that is not known to the AP
 *	bit 2: use the second password
 *	bit 3: indicate group 19 as rejected (only with hash-to-element)
 *	bit 4: use SAE-EXT-KEY (only with hash-to-element)
 * The rest of the data is added to the end of the frame. In operations 3, 4,
 * and 7, all of the data is added to the end of the frame.
 *
 * The timer for the queue is registered, but the event loop is not run. The
 * queue is processed by calling the timeout handler directly.
 */

/* RAND_set_rand_method() is deprecated in OpenSSL 3.0 */
#define OPENSSL_SUPPRESS_DEPRECATED

#include "utils/includes.h"
#include <openssl/rand.h>

#include "utils/common.h"
#include "utils/crc32.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/ieee802_11_defs.h"
#include "common/sae.h"
#include "ap/hostapd.h"
#include "ap/ieee802_11.h"
#include "ap/sta_info.h"
#include "ap/wpa_auth.h"
#include "ap/wpa_auth_glue.h"
#include "ap/hw_features.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define NUM_STA 4
#define AUTH_HDR_LEN offsetof(struct ieee80211_mgmt, u.auth.variable)

#define CONF_PWE_MASK		0x03
#define CONF_PMF_REQUIRED	BIT(2)
#define CONF_TOKEN		BIT(3)
#define CONF_GROUPS_SHIFT	4
#define CONF_GROUPS_MASK	0x03
#define CONF_PW_ID		BIT(6)
#define CONF_CONFIRM_IMMEDIATE	BIT(7)

#define OP_MASK			0x07
#define OP_STA_SHIFT		3
#define OP_STA_MASK		0x03
#define OP_KEEP_QUEUED		BIT(5)
#define OP_H2E			BIT(6)
#define OP_OTHER_STA_TOKEN	BIT(6)
#define OP_FIRST_TOKEN		BIT(7)

#define COMMIT_PW_ID		BIT(0)
#define COMMIT_WRONG_PW		BIT(1)
#define COMMIT_SECOND_PW	BIT(2)
#define COMMIT_REJECTED_GROUPS	BIT(3)
#define COMMIT_EXT_KEY		BIT(4)

enum fuzz_op {
	OP_RAW,
	OP_FRAME,
	OP_COMMIT,
	OP_COMMIT_RESEND,
	OP_CONFIRM,
	OP_CONFIRM_RESEND,
	OP_PROCESS_QUEUE,
	OP_REFLECT
};

static const char ssid[] = "test-sae";
static const char password[] = "password";
static const char password2[] = "second password";
static const char password_id[] = "id";
static const char password_with_id[] = "password with id";
static const u8 ap_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x03, 0x00 };

const struct wpa_driver_ops *const wpa_drivers[] =
{
	NULL
};

/* A station that knows the password */
struct peer {
	u8 addr[ETH_ALEN];
	struct sae_data sae;
	bool pw_id;
	struct wpabuf *first_token;
	struct wpabuf *token;
	struct wpabuf *ap_commit;
	bool ap_commit_h2e;
	struct wpabuf *confirm;
};

struct arg_ctx {
	struct hapd_interfaces interfaces;
	struct hostapd_iface *iface;
	struct hostapd_data *hapd;
	struct peer peers[NUM_STA];
	u16 seq;
};


/*
 * os_get_random() is deterministic in fuzzing builds, but BN_rand_range(),
 * which is used to select the SAE rand and mask values, uses the OpenSSL random
 * number generator. The values need to differ between the calls to avoid
 * identical AP and station values (reflection) and endless retries.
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


/* Store the values that the station needs from the frames sent by the AP */
static int fuzz_send_mlme(void *priv, const u8 *data, size_t data_len,
			  int noack, unsigned int freq, const u16 *csa_offs,
			  size_t csa_offs_len, int no_encrypt,
			  unsigned int wait, int link_id)
{
	struct arg_ctx *ctx = priv;
	const struct ieee80211_mgmt *mgmt = (const struct ieee80211_mgmt *) data;
	struct peer *peer = NULL;
	const u8 *pos;
	size_t len;
	u16 status;
	int i;

	if (data_len < AUTH_HDR_LEN ||
	    mgmt->frame_control != IEEE80211_FC(WLAN_FC_TYPE_MGMT,
						WLAN_FC_STYPE_AUTH) ||
	    le_to_host16(mgmt->u.auth.auth_alg) != WLAN_AUTH_SAE ||
	    le_to_host16(mgmt->u.auth.auth_transaction) !=
	    WLAN_AUTH_TR_SEQ_SAE_COMMIT)
		return 0;

	for (i = 0; i < NUM_STA; i++) {
		if (ether_addr_equal(mgmt->da, ctx->peers[i].addr))
			peer = &ctx->peers[i];
	}
	if (!peer)
		return 0;

	pos = mgmt->u.auth.variable;
	len = data_len - AUTH_HDR_LEN;
	status = le_to_host16(mgmt->u.auth.status_code);

	if (status == WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQ && len > 2) {
		/* Finite Cyclic Group */
		pos += 2;
		len -= 2;
		if (len > 3 && pos[0] == WLAN_EID_EXTENSION &&
		    pos[2] == WLAN_EID_EXT_ANTI_CLOGGING_TOKEN) {
			pos += 3;
			len -= 3;
		}
		wpa_hexdump(MSG_DEBUG, "fuzzer - token from the AP", pos, len);
		if (!peer->first_token)
			peer->first_token = wpabuf_alloc_copy(pos, len);
		wpabuf_free(peer->token);
		peer->token = wpabuf_alloc_copy(pos, len);
	} else if (status == WLAN_STATUS_SUCCESS ||
		   status == WLAN_STATUS_SAE_HASH_TO_ELEMENT) {
		wpabuf_free(peer->ap_commit);
		peer->ap_commit = wpabuf_alloc_copy(pos, len);
		peer->ap_commit_h2e =
			status == WLAN_STATUS_SAE_HASH_TO_ELEMENT;
	}

	return 0;
}


static const struct wpa_driver_ops fuzz_driver = {
	.name = "fuzz",
	.send_mlme = fuzz_send_mlme,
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


static int add_password(struct hostapd_bss_config *bss, const char *pw,
			const char *id)
{
	struct sae_password_entry *entry;

	entry = os_zalloc(sizeof(*entry));
	if (!entry)
		return -1;
	entry->next = bss->sae_passwords;
	bss->sae_passwords = entry;
	os_memset(entry->peer_addr, 0xff, ETH_ALEN);
	entry->password = os_strdup(pw);
	if (id)
		entry->identifier = os_strdup(id);

	return !entry->password || (id && !entry->identifier) ? -1 : 0;
}


static int init_conf(struct hostapd_config *iconf, u8 conf)
{
	static const int groups_19_20_21[] = { 19, 20, 21, 0 };
	static const int groups_20_21[] = { 20, 21, 0 };
	struct hostapd_bss_config *bss = iconf->bss[0];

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

	bss->wpa = WPA_PROTO_RSN;
	bss->wpa_key_mgmt = WPA_KEY_MGMT_SAE;
	bss->rsn_pairwise = WPA_CIPHER_CCMP;
	bss->ieee80211w = conf & CONF_PMF_REQUIRED ?
		MGMT_FRAME_PROTECTION_REQUIRED : MGMT_FRAME_PROTECTION_OPTIONAL;

	switch (conf & CONF_PWE_MASK) {
	case 0:
		bss->sae_pwe = SAE_PWE_HUNT_AND_PECK;
		break;
	case 1:
		bss->sae_pwe = SAE_PWE_HASH_TO_ELEMENT;
		break;
	case 2:
		bss->sae_pwe = SAE_PWE_BOTH;
		break;
	case 3:
		bss->sae_pwe = SAE_PWE_BOTH;
		bss->sae_track_password = 2;
		if (add_password(bss, password2, NULL) < 0)
			return -1;
		break;
	}

	switch ((conf >> CONF_GROUPS_SHIFT) & CONF_GROUPS_MASK) {
	case 0:
		break;
	case 1:
		bss->sae_groups = os_memdup(groups_19_20_21,
					    sizeof(groups_19_20_21));
		if (!bss->sae_groups)
			return -1;
		break;
	case 2:
		bss->sae_groups = os_memdup(groups_20_21, sizeof(groups_20_21));
		if (!bss->sae_groups)
			return -1;
		break;
	case 3:
		bss->wpa_key_mgmt |= WPA_KEY_MGMT_SAE_EXT_KEY;
		break;
	}

	bss->anti_clogging_threshold = conf & CONF_TOKEN ? 0 : 2;
	bss->sae_confirm_immediate = !!(conf & CONF_CONFIRM_IMMEDIATE);

	/* The last added entry is the first one in the list */
	if (add_password(bss, password, NULL) < 0 ||
	    ((conf & CONF_PW_ID) &&
	     add_password(bss, password_with_id, password_id) < 0))
		return -1;

	hostapd_set_security_params(bss, 1);
	return hostapd_config_check(iconf, 1);
}


/*
 * The parts of hostapd_setup_interface() and hostapd_setup_bss() that are
 * needed to process Authentication frames.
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
	hapd->drv_priv = ctx;
	os_memcpy(hapd->own_addr, ap_addr, ETH_ALEN);

	iface->drv_flags = WPA_DRIVER_FLAGS_SAE |
		WPA_DRIVER_FLAGS_FULL_AP_CLIENT_STATE;
	iface->hw_features = gen_modes();
	if (!iface->hw_features)
		return -1;
	iface->num_hw_features = 1;
	iface->current_mode = iface->hw_features;
	iface->freq = iface->current_mode->channels[0].freq;

	if (hostapd_prepare_rates(hapd, iface->current_mode))
		return -1;
	hapd->started = 1;
	if (hostapd_setup_sae_pt(hapd->conf) < 0 ||
	    hostapd_setup_wpa(hapd) ||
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
}


static void init_peers(struct arg_ctx *ctx)
{
	int i;

	for (i = 0; i < NUM_STA; i++) {
		ctx->peers[i].addr[0] = 0x02;
		ctx->peers[i].addr[ETH_ALEN - 1] = i;
	}
}


static void deinit_peers(struct arg_ctx *ctx)
{
	int i;

	for (i = 0; i < NUM_STA; i++) {
		struct peer *peer = &ctx->peers[i];

		sae_clear_data(&peer->sae);
		wpabuf_free(peer->first_token);
		wpabuf_free(peer->token);
		wpabuf_free(peer->ap_commit);
		wpabuf_free(peer->confirm);
	}
}


static void process_queue(struct arg_ctx *ctx)
{
	while (!dl_list_empty(&ctx->hapd->sae_commit_queue))
		auth_sae_process_commit(ctx->hapd, NULL);
}


static void rx_frame(struct arg_ctx *ctx, const struct peer *peer,
		     const u8 *data, size_t len)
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
		ctx->seq++;
		hdr->seq_ctrl = host_to_le16(ctx->seq << 4);
	}

	os_memset(&fi, 0, sizeof(fi));
	fi.freq = ctx->iface->freq;
	fi.ssi_signal = -40;
	wpa_hexdump(MSG_MSGDUMP, "fuzzer - frame", frame, len);
	ieee802_11_mgmt(ctx->hapd, frame, len, &fi);
	os_free(frame);
}


static void rx_sae(struct arg_ctx *ctx, const struct peer *peer,
		   u16 transaction, u16 status, const struct wpabuf *body,
		   const u8 *extra, size_t extra_len)
{
	struct wpabuf *buf;
	struct ieee80211_mgmt *mgmt;

	buf = wpabuf_alloc(AUTH_HDR_LEN + wpabuf_len(body) + extra_len);
	if (!buf)
		return;

	mgmt = wpabuf_put(buf, AUTH_HDR_LEN);
	mgmt->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					   WLAN_FC_STYPE_AUTH);
	mgmt->u.auth.auth_alg = host_to_le16(WLAN_AUTH_SAE);
	mgmt->u.auth.auth_transaction = host_to_le16(transaction);
	mgmt->u.auth.status_code = host_to_le16(status);
	wpabuf_put_buf(buf, body);
	wpabuf_put_data(buf, extra, extra_len);

	rx_frame(ctx, peer, wpabuf_head(buf), wpabuf_len(buf));
	wpabuf_free(buf);
}


static void send_commit(struct arg_ctx *ctx, struct peer *peer,
			const struct wpabuf *token,
			const u8 *extra, size_t extra_len)
{
	struct wpabuf *buf;

	buf = wpabuf_alloc(SAE_COMMIT_MAX_LEN);
	if (!buf)
		return;

	if (sae_write_commit(&peer->sae, buf, token,
			     peer->pw_id ? (const u8 *) password_id : NULL,
			     peer->pw_id ? os_strlen(password_id) : 0) == 0)
		rx_sae(ctx, peer, WLAN_AUTH_TR_SEQ_SAE_COMMIT,
		       peer->sae.h2e ? WLAN_STATUS_SAE_HASH_TO_ELEMENT :
		       WLAN_STATUS_SUCCESS, buf, extra, extra_len);
	wpabuf_free(buf);
}


static void op_commit(struct arg_ctx *ctx, struct peer *peer, bool h2e,
		      const u8 *data, size_t len)
{
	int groups[] = { 19, 0 };
	int rejected_groups[] = { 19, 0 };
	struct sae_data *sae = &peer->sae;
	const char *pw = password;
	struct sae_pt *pt;
	u8 flags = 0;
	int res;

	if (len > 0) {
		groups[0] = 19 + data[0] % 3;
		data++;
		len--;
	}
	if (len > 0) {
		flags = data[0];
		data++;
		len--;
	}

	peer->pw_id = flags & COMMIT_PW_ID;
	if (flags & COMMIT_WRONG_PW)
		pw = "unknown password";
	else if (peer->pw_id)
		pw = password_with_id;
	else if (flags & COMMIT_SECOND_PW)
		pw = password2;

	/* The old messages from the AP do not match the new values */
	wpabuf_free(peer->ap_commit);
	peer->ap_commit = NULL;

	sae_clear_data(sae);
	if (sae_set_group(sae, groups[0]) < 0)
		return;

	if (h2e) {
		if (flags & COMMIT_EXT_KEY)
			sae->akmp = WPA_KEY_MGMT_SAE_EXT_KEY;
		pt = sae_derive_pt(groups, (const u8 *) ssid, os_strlen(ssid),
				   (const u8 *) pw, os_strlen(pw),
				   peer->pw_id ? (const u8 *) password_id :
				   NULL,
				   peer->pw_id ? os_strlen(password_id) : 0);
		res = sae_prepare_commit_pt(sae, pt, peer->addr, ap_addr,
					    flags & COMMIT_REJECTED_GROUPS ?
					    rejected_groups : NULL, NULL);
		sae_deinit_pt(pt);
	} else {
		res = sae_prepare_commit(peer->addr, ap_addr, (const u8 *) pw,
					 os_strlen(pw), sae);
	}
	if (res < 0) {
		sae_clear_data(sae);
		return;
	}

	send_commit(ctx, peer, NULL, data, len);
}


static void op_confirm(struct arg_ctx *ctx, struct peer *peer,
		       const u8 *data, size_t len)
{
	struct sae_data *sae = &peer->sae;
	const u8 *commit;
	size_t commit_len;

	if (!sae->tmp || !peer->ap_commit ||
	    peer->ap_commit_h2e != sae->h2e)
		return;

	commit = wpabuf_head(peer->ap_commit);
	commit_len = wpabuf_len(peer->ap_commit);
	/* sae_parse_commit() would clear the own values on group change */
	if (commit_len < 2 || WPA_GET_LE16(commit) != sae->group)
		return;

	if (sae_parse_commit(sae, commit, commit_len, NULL, NULL, NULL,
			     sae->h2e, NULL) != WLAN_STATUS_SUCCESS ||
	    sae_process_commit(sae) < 0)
		return;

	wpabuf_free(peer->confirm);
	peer->confirm = wpabuf_alloc(SAE_CONFIRM_MAX_LEN);
	if (!peer->confirm)
		return;
	if (sae_write_confirm(sae, peer->confirm) < 0) {
		wpabuf_free(peer->confirm);
		peer->confirm = NULL;
		return;
	}

	rx_sae(ctx, peer, WLAN_AUTH_TR_SEQ_SAE_CONFIRM, WLAN_STATUS_SUCCESS,
	       peer->confirm, data, len);
}


static void run_record(struct arg_ctx *ctx, u8 op, const u8 *data, size_t len)
{
	unsigned int sta = (op >> OP_STA_SHIFT) & OP_STA_MASK;
	struct peer *peer = &ctx->peers[sta];
	const struct peer *from = peer;

	switch (op & OP_MASK) {
	case OP_RAW:
		rx_frame(ctx, NULL, data, len);
		break;
	case OP_FRAME:
		rx_frame(ctx, peer, data, len);
		break;
	case OP_COMMIT:
		op_commit(ctx, peer, op & OP_H2E, data, len);
		break;
	case OP_COMMIT_RESEND:
		if (op & OP_OTHER_STA_TOKEN)
			from = &ctx->peers[(sta + 1) % NUM_STA];
		if (peer->sae.tmp)
			send_commit(ctx, peer, op & OP_FIRST_TOKEN ?
				    from->first_token : from->token, data, len);
		break;
	case OP_CONFIRM:
		op_confirm(ctx, peer, data, len);
		break;
	case OP_CONFIRM_RESEND:
		if (peer->confirm)
			rx_sae(ctx, peer, WLAN_AUTH_TR_SEQ_SAE_CONFIRM,
			       WLAN_STATUS_SUCCESS, peer->confirm, NULL, 0);
		break;
	case OP_PROCESS_QUEUE:
		process_queue(ctx);
		return;
	case OP_REFLECT:
		if (peer->ap_commit)
			rx_sae(ctx, peer, WLAN_AUTH_TR_SEQ_SAE_COMMIT,
			       peer->ap_commit_h2e ?
			       WLAN_STATUS_SAE_HASH_TO_ELEMENT :
			       WLAN_STATUS_SUCCESS, peer->ap_commit, data, len);
		break;
	}

	if (!(op & OP_KEEP_QUEUED))
		process_queue(ctx);
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct arg_ctx ctx;
	const u8 *pos, *end;
	unsigned int records;

	if (size < 1 || size > 10000)
		return 0;

	wpa_fuzzer_set_debug_level();

	rand_state = 1;
	RAND_set_rand_method(&fuzz_rand);

	if (os_program_init())
		return 0;

	if (eloop_init()) {
		wpa_printf(MSG_ERROR, "Failed to initialize event loop");
		os_program_deinit();
		return 0;
	}

	os_memset(&ctx, 0, sizeof(ctx));
	init_peers(&ctx);
	if (init_hapd(&ctx, data[0]) < 0) {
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
	eloop_destroy();
	os_program_deinit();

	return 0;
}
