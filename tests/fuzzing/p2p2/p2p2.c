/*
 * P2P2 pairing (bootstrapping, PASN, USD) - fuzzer
 * Copyright (c) 2026, Fatih Serdar Çakmak <fscakmak@proton.me>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: support PASN types with group 20 in addition to group 19
 *	bit 1: the local device is the GO of the persistent group
 *	bit 2: room for only three peer entries (default is 100)
 * followed by up to 32 records:
 *	op (1) | len (2, BE) | payload (len, truncated to the input)
 *
 * op: bits 0-3 operation (modulo 10), bits 4-5 peer index, bit 6 flag
 *	0 = scan result; payload: elements; flag: old entry that can expire
 *	1 = Probe Request frame; payload: elements
 *	2 = Action frame; payload: frame body starting from the Category field
 *	3 = elements from USD; payload: elements
 *	4 = Authentication frame; payload: frame body
 *	5 = the peer starts PASN; payload: see below
 *	6 = the peer replies to the last PASN frame from the local device;
 *	    payload: see below
 *	7 = TX status of the last frame from the local device; flag: no ACK;
 *	    payload[0] bit 0: Authentication frame instead of Action frame
 *	8 = local operation; payload: enum local_op (1) | arguments
 *	9 = expire old peers; flag: flush all peers
 *
 * The contents of the later PASN frames is processed only if the MIC is valid
 * and that depends on the ephemeral key of the local device. The peer side of
 * the PASN exchange is therefore run here for ops 5 and 6 with this payload:
 *	ctrl (1) | len (1) | data to encrypt (len) | additional elements
 * ctrl: bit 0: use the password, bit 1: use the cached PMK, bit 2: group 20
 *
 * Timers are registered and canceled, but their handlers are never run.
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/ieee802_11_common.h"
#include "common/sae.h"
#include "crypto/sha256.h"
#include "pasn/pasn_common.h"
#include "p2p/p2p.h"
#include "radius/radius.h"
#include "ap/sta_info.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define FREQ 2412
#define KNOWN_DIK_ID 1
#define PASSWORD "p2p2-password"
#define PAIRING_SSID "516F9A020000"
#define GROUP_SSID "DIRECT-ab"

/* Leave room for the other elements in the 1500 octet buffers of PASN */
#define MAX_PEER_IES 1000

#define CONF_GROUP_20		BIT(0)
#define CONF_GO			BIT(1)
#define CONF_FEW_PEERS		BIT(2)

#define OP_MASK			0x0f
#define OP_PEER_SHIFT		4
#define OP_PEER_MASK		0x03
#define OP_FLAG			BIT(6)

#define PASN_CTRL_PASSWORD	BIT(0)
#define PASN_CTRL_CACHED_PMK	BIT(1)
#define PASN_CTRL_GROUP_20	BIT(2)

enum fuzz_op {
	OP_SCAN_RES,
	OP_PROBE_REQ,
	OP_ACTION,
	OP_USD,
	OP_AUTH,
	OP_PEER_PASN_START,
	OP_PEER_PASN_REPLY,
	OP_TX_STATUS,
	OP_LOCAL,
	OP_EXPIRE,
	NUM_OPS
};

/*
 * Operations requested by the user of the local device. These are not received
 * data; they bring the local device into the states in which frames from the
 * peer are processed further.
 */
enum local_op {
	/* bootstrapping method (2, LE) */
	LOCAL_SET_BOOTSTRAP,
	/* bootstrapping method (2, LE) | GO intent (1) | bit 0: password */
	LOCAL_AUTHORIZE,
	/* like LOCAL_AUTHORIZE; bit 1: provision discovery before PASN */
	LOCAL_CONNECT,
	/* also used for the bootstrapping comeback */
	LOCAL_PROV_DISC,
	LOCAL_INVITE,
	LOCAL_LISTEN,
	LOCAL_FIND,
	LOCAL_STOP_FIND,
	LOCAL_UNAUTHORIZE,
	LOCAL_USD_ELEMS,
	LOCAL_SAE_PASSWORD,
	NUM_LOCAL_OPS
};

static const u8 local_addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const u8 local_iface[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x10 };
static const u8 peer_addrs[][ETH_ALEN] = {
	{ 0x02, 0x00, 0x00, 0x00, 0x01, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x02, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x03, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x04, 0x00 },
};

/* The device identity key and the PMK of an already paired peer */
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
static const u8 known_pmkid[PMKID_LEN] = {
	0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
	0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44
};

/* The peer side of a PASN exchange */
struct fuzz_peer {
	struct pasn_data *pasn;
	struct rsn_pmksa_cache_supp *initiator_pmksa;
	struct rsn_pmksa_cache_auth *responder_pmksa;
	struct wpabuf *tx;
	/* Contents from the record that is being processed */
	const u8 *encr;
	size_t encr_len;
	const u8 *ies;
	size_t ies_len;
};

struct fuzz_ctx {
	struct p2p_data *p2p;
	u8 conf;
	struct fuzz_peer peer;

	/* The last Authentication frame from the local device */
	struct wpabuf *auth;
	bool auth_status_pending;

	/* The last Action frame from the local device */
	bool action_status_pending;
	unsigned int action_freq;
	u8 action_dst[ETH_ALEN];
	u8 action_src[ETH_ALEN];
	u8 action_bssid[ETH_ALEN];

	/* These match struct wpa_supplicant::p2p_pasn_auth_work */
	bool pasn_work;
	bool pasn_verify;

	bool pd_before_pasn;
	bool start_pasn;
	u8 start_pasn_addr[ETH_ALEN];
	int start_pasn_freq;

	u8 new_ssid[SSID_MAX_LEN];
	size_t new_ssid_len;
};

static volatile u8 sink;


/*
 * pmksa_cache_auth.o is linked for the PASN responder PMKSA cache. Stubs for
 * the AP functions that are not reached with P2P.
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


static void use_str(const char *str)
{
	if (str)
		use_data(str, os_strlen(str));
}


static void debug_print_cb(void *ctx, int level, const char *msg)
{
	wpa_printf(level, "P2P: %s", msg);
}


static int p2p_scan_cb(void *ctx, enum p2p_scan_type type, int freq,
		       unsigned int num_req_dev_types, const u8 *req_dev_types,
		       const u8 *dev_id, u16 pw_id, bool include_6ghz)
{
	return 0;
}


static int send_probe_resp_cb(void *ctx, const struct wpabuf *buf,
			      unsigned int freq)
{
	use_data(wpabuf_head(buf), wpabuf_len(buf));
	return 0;
}


static int send_action_cb(void *ctx, unsigned int freq, const u8 *dst,
			  const u8 *src, const u8 *bssid, const u8 *buf,
			  size_t len, unsigned int wait_time, int *scheduled)
{
	struct fuzz_ctx *fuzz = ctx;

	use_data(buf, len);
	fuzz->action_status_pending = true;
	fuzz->action_freq = freq;
	os_memcpy(fuzz->action_dst, dst, ETH_ALEN);
	os_memcpy(fuzz->action_src, src, ETH_ALEN);
	os_memcpy(fuzz->action_bssid, bssid, ETH_ALEN);
	*scheduled = 0;
	return 0;
}


static void send_action_done_cb(void *ctx)
{
	struct fuzz_ctx *fuzz = ctx;

	/* offchannel_send_action_done() drops the pending frame */
	fuzz->action_status_pending = false;
}


static int start_listen_cb(void *ctx, unsigned int freq, unsigned int duration,
			   const struct wpabuf *probe_resp_ie)
{
	if (probe_resp_ie)
		use_data(wpabuf_head(probe_resp_ie), wpabuf_len(probe_resp_ie));
	return 0;
}


static void stop_listen_cb(void *ctx)
{
}


static void dev_found_cb(void *ctx, const u8 *addr,
			 const struct p2p_peer_info *info, int new_device)
{
	use_data(addr, ETH_ALEN);
	use_data(info, sizeof(*info));
	use_str(info->device_name);
	if (info->wfd_subelems)
		use_data(wpabuf_head(info->wfd_subelems),
			 wpabuf_len(info->wfd_subelems));
	if (info->vendor_elems)
		use_data(wpabuf_head(info->vendor_elems),
			 wpabuf_len(info->vendor_elems));
}


static void dev_lost_cb(void *ctx, const u8 *dev_addr)
{
	use_data(dev_addr, ETH_ALEN);
}


static void find_stopped_cb(void *ctx)
{
}


static void go_neg_req_rx_cb(void *ctx, const u8 *src, u16 dev_passwd_id,
			     u8 go_intent)
{
	use_data(src, ETH_ALEN);
}


static void go_neg_completed_cb(void *ctx, struct p2p_go_neg_results *res)
{
	struct fuzz_ctx *fuzz = ctx;

	fuzz->pasn_work = false;
	use_data(res, sizeof(*res));
}


static void set_go_security_config_cb(void *ctx, struct p2p_go_neg_results *res)
{
}


static void prov_disc_req_cb(void *ctx, const u8 *peer, u16 config_methods,
			     const u8 *dev_addr, const u8 *pri_dev_type,
			     const char *dev_name, u16 supp_config_methods,
			     u8 dev_capab, u8 group_capab, const u8 *group_id,
			     size_t group_id_len)
{
	use_data(peer, ETH_ALEN);
	use_data(dev_addr, ETH_ALEN);
	use_data(pri_dev_type, 8);
	use_str(dev_name);
	use_data(group_id, group_id_len);
}


static void prov_disc_resp_cb(void *ctx, const u8 *peer, u16 config_methods)
{
	use_data(peer, ETH_ALEN);
}


static void prov_disc_fail_cb(void *ctx, const u8 *peer,
			      enum p2p_prov_disc_status status, u32 adv_id,
			      const u8 *adv_mac,
			      const char *deferred_session_resp)
{
	use_data(peer, ETH_ALEN);
	use_data(adv_mac, ETH_ALEN);
	use_str(deferred_session_resp);
}


/* This follows wpas_invitation_process() */
static u8 invitation_process_cb(void *ctx, const u8 *sa, const u8 *bssid,
				const u8 *go_dev_addr, const u8 *ssid,
				size_t ssid_len, int *go, u8 *group_bssid,
				int *force_freq, int persistent_group,
				const struct p2p_channels *channels,
				int dev_pw_id, bool p2p2, const u8 **new_ssid,
				size_t *new_ssid_len)
{
	struct fuzz_ctx *fuzz = ctx;

	use_data(bssid, ETH_ALEN);
	use_data(go_dev_addr, ETH_ALEN);
	use_data(ssid, ssid_len);
	use_data(channels, sizeof(*channels));

	if (!persistent_group)
		return P2P_SC_SUCCESS;

	if (p2p2) {
		if (!p2p_get_dik_id(fuzz->p2p, sa))
			return P2P_SC_FAIL_UNKNOWN_GROUP;
		if (fuzz->conf & CONF_GO) {
			p2p_build_ssid(fuzz->p2p, fuzz->new_ssid,
				       &fuzz->new_ssid_len);
			*new_ssid = fuzz->new_ssid;
			*new_ssid_len = fuzz->new_ssid_len;
		} else {
			if (ssid_len > SSID_MAX_LEN)
				return P2P_SC_FAIL_INVALID_PARAMS;
			os_memcpy(fuzz->new_ssid, ssid, ssid_len);
			fuzz->new_ssid_len = ssid_len;
		}
	}

	if (fuzz->conf & CONF_GO) {
		*go = 1;
		os_memcpy(group_bssid, local_iface, ETH_ALEN);
	}

	return P2P_SC_SUCCESS;
}


static void invitation_received_cb(void *ctx, const u8 *sa, const u8 *bssid,
				   const u8 *ssid, size_t ssid_len,
				   const u8 *go_dev_addr, u8 status,
				   int op_freq, const u8 *pmkid, const u8 *pmk,
				   size_t pmk_len)
{
	use_data(sa, ETH_ALEN);
	use_data(bssid, ETH_ALEN);
	use_data(ssid, ssid_len);
	use_data(go_dev_addr, ETH_ALEN);
	use_data(pmk, pmk_len);
	if (pmk_len)
		use_data(pmkid, PMKID_LEN);
}


static void invitation_result_cb(void *ctx, int status, const u8 *new_ssid,
				 size_t new_ssid_len, const u8 *bssid,
				 const struct p2p_channels *channels,
				 const u8 *addr, int freq, int peer_oper_freq,
				 const u8 *pmkid, const u8 *pmk, size_t pmk_len,
				 const u8 *go_dev_addr)
{
	struct fuzz_ctx *fuzz = ctx;

	fuzz->pasn_work = false;
	use_data(new_ssid, new_ssid_len);
	use_data(bssid, ETH_ALEN);
	use_data(channels, channels ? sizeof(*channels) : 0);
	use_data(addr, ETH_ALEN);
	use_data(pmk, pmk_len);
	if (pmk_len)
		use_data(pmkid, PMKID_LEN);
	use_data(go_dev_addr, ETH_ALEN);
}


static void register_bootstrap_comeback_cb(void *ctx, const u8 *addr,
					   u16 comeback_after)
{
	use_data(addr, ETH_ALEN);
}


static void bootstrap_req_rx_cb(void *ctx, const u8 *addr, u16 bootstrap_method)
{
	use_data(addr, ETH_ALEN);
}


/*
 * wpas_bootstrap_rsp_rx() adds a radio work, so PASN authentication starts only
 * after the processing of the received frame has been completed.
 */
static void bootstrap_rsp_rx_cb(void *ctx, const u8 *addr,
				enum p2p_status_code status, int freq,
				u16 bootstrap_method)
{
	struct fuzz_ctx *fuzz = ctx;

	if (status != P2P_SC_SUCCESS || !fuzz->pd_before_pasn)
		return;

	fuzz->pd_before_pasn = false;
	fuzz->pasn_work = false;
	fuzz->start_pasn = true;
	fuzz->start_pasn_freq = freq;
	os_memcpy(fuzz->start_pasn_addr, addr, ETH_ALEN);
}


/* This follows wpas_validate_dira() with a single known device identity key */
static int validate_dira_cb(void *ctx, const u8 *peer_addr,
			    const u8 *dira_nonce, const u8 *dira_tag)
{
	const u8 *addr[3];
	size_t len[3];
	u8 tag[SHA256_MAC_LEN];

	addr[0] = (const u8 *) "DIR";
	len[0] = DIR_STR_LEN;
	addr[1] = peer_addr;
	len[1] = ETH_ALEN;
	addr[2] = dira_nonce;
	len[2] = DEVICE_IDENTITY_NONCE_LEN;

	if (hmac_sha256_vector(known_dik, sizeof(known_dik), 3, addr, len,
			       tag) < 0 ||
	    os_memcmp(tag, dira_tag, DEVICE_IDENTITY_TAG_LEN) != 0)
		return 0;

	return KNOWN_DIK_ID;
}


static int set_pmksa_cb(void *ctx, const u8 *peer_addr, int dik_id)
{
	struct fuzz_ctx *fuzz = ctx;

	if (dik_id != KNOWN_DIK_ID)
		return -1;

	p2p_pasn_pmksa_set_pmk(fuzz->p2p, local_addr, peer_addr, known_pmk,
			       sizeof(known_pmk), known_pmkid);
	return 0;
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


static int prepare_data_element_cb(void *ctx, const u8 *peer_addr)
{
	struct fuzz_ctx *fuzz = ctx;

	return p2p_prepare_data_element(fuzz->p2p, peer_addr);
}


static int parse_data_element_cb(void *ctx, const u8 *data, size_t len)
{
	struct fuzz_ctx *fuzz = ctx;

	return p2p_parse_data_element(fuzz->p2p, data, len);
}


static int pasn_verify_auth2_cb(void *ctx, const u8 *peer_addr)
{
	struct fuzz_ctx *fuzz = ctx;

	return p2p_pasn_verify_auth2(fuzz->p2p, peer_addr);
}


static int pasn_validate_pmkid_cb(void *ctx, const u8 *addr, const u8 *pmkid)
{
	struct fuzz_ctx *fuzz = ctx;

	return p2p_pasn_validate_and_update_pmkid(fuzz->p2p, addr, pmkid);
}


static struct p2p_data * init_p2p(struct fuzz_ctx *fuzz)
{
	static const u8 pri_dev_type[] = {
		0x00, 0x0a, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x05
	};
	struct p2p_config cfg;
	struct p2p_pairing_config *pairing;

	os_memset(&cfg, 0, sizeof(cfg));
	os_memcpy(cfg.country, "XX\x04", 3);
	cfg.reg_class = 81;
	cfg.channel = 1;
	cfg.op_reg_class = 81;
	cfg.op_channel = 6;
	cfg.channels.reg_classes = 1;
	cfg.channels.reg_class[0].reg_class = 81;
	cfg.channels.reg_class[0].channel[0] = 1;
	cfg.channels.reg_class[0].channel[1] = 6;
	cfg.channels.reg_class[0].channel[2] = 11;
	cfg.channels.reg_class[0].channels = 3;
	os_memcpy(cfg.pri_dev_type, pri_dev_type, sizeof(cfg.pri_dev_type));
	os_memcpy(cfg.dev_addr, local_addr, ETH_ALEN);
	cfg.dev_name = "fuzz";
	cfg.config_methods = WPS_CONFIG_PUSHBUTTON | WPS_CONFIG_DISPLAY |
		WPS_CONFIG_KEYPAD;
	cfg.max_peers = fuzz->conf & CONF_FEW_PEERS ? 3 : 100;
	cfg.passphrase_len = 8;
	cfg.comeback_after = 100;

	pairing = &cfg.pairing_config;
	pairing->pairing_capable = true;
	pairing->enable_pairing_setup = true;
	pairing->enable_pairing_cache = true;
	pairing->bootstrap_methods = P2P_PBMA_OPPORTUNISTIC |
		P2P_PBMA_PIN_CODE_DISPLAY | P2P_PBMA_PIN_CODE_KEYPAD |
		P2P_PBMA_PASSPHRASE_DISPLAY | P2P_PBMA_PASSPHRASE_KEYPAD;
	pairing->pasn_type = fuzz->conf & CONF_GROUP_20 ? 0xf : 0x3;
	pairing->dik_cipher = DIRA_CIPHER_VERSION_128;
	pairing->dik_len = DEVICE_IDENTITY_KEY_LEN;
	os_memset(pairing->dik_data, 0x11, pairing->dik_len);

	cfg.cb_ctx = fuzz;
	cfg.debug_print = debug_print_cb;
	cfg.p2p_scan = p2p_scan_cb;
	cfg.send_probe_resp = send_probe_resp_cb;
	cfg.send_action = send_action_cb;
	cfg.send_action_done = send_action_done_cb;
	cfg.start_listen = start_listen_cb;
	cfg.stop_listen = stop_listen_cb;
	cfg.dev_found = dev_found_cb;
	cfg.dev_lost = dev_lost_cb;
	cfg.find_stopped = find_stopped_cb;
	cfg.go_neg_req_rx = go_neg_req_rx_cb;
	cfg.go_neg_completed = go_neg_completed_cb;
	cfg.set_go_security_config = set_go_security_config_cb;
	cfg.prov_disc_req = prov_disc_req_cb;
	cfg.prov_disc_resp = prov_disc_resp_cb;
	cfg.prov_disc_fail = prov_disc_fail_cb;
	cfg.invitation_process = invitation_process_cb;
	cfg.invitation_received = invitation_received_cb;
	cfg.invitation_result = invitation_result_cb;
	cfg.register_bootstrap_comeback = register_bootstrap_comeback_cb;
	cfg.bootstrap_req_rx = bootstrap_req_rx_cb;
	cfg.bootstrap_rsp_rx = bootstrap_rsp_rx_cb;
	cfg.validate_dira = validate_dira_cb;
	cfg.set_pmksa = set_pmksa_cb;
	cfg.pasn_send_mgmt = pasn_send_mgmt_cb;
	cfg.prepare_data_element = prepare_data_element_cb;
	cfg.parse_data_element = parse_data_element_cb;
	cfg.pasn_verify_auth2 = pasn_verify_auth2_cb;
	cfg.pasn_validate_pmkid = pasn_validate_pmkid_cb;

	return p2p_init(&cfg);
}


/*
 * Only the Authentication frames that wpas_pasn_auth() would pass to P2P are
 * given to p2p_pasn_auth_rx().
 */
static void rx_auth(struct fuzz_ctx *fuzz, const u8 *frame, size_t len)
{
	const struct ieee80211_mgmt *mgmt =
		(const struct ieee80211_mgmt *) frame;
	struct ieee802_11_elems elems;

	if (len < IEEE80211_HDRLEN + sizeof(mgmt->u.auth) ||
	    le_to_host16(mgmt->u.auth.auth_alg) != WLAN_AUTH_PASN ||
	    ieee802_11_parse_elems(mgmt->u.auth.variable,
				   len - offsetof(struct ieee80211_mgmt,
						  u.auth.variable),
				   &elems, 1) == ParseFailed ||
	    !elems.p2p2_ie || !elems.p2p2_ie_len)
		return;

	p2p_pasn_auth_rx(fuzz->p2p, mgmt, len, FREQ);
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


static int peer_validate_pmkid_cb(void *ctx, const u8 *addr, const u8 *pmkid)
{
	return 0;
}


/* Called once the keys are known to add the elements from the record */
static int peer_prepare_data_element_cb(void *ctx, const u8 *peer_addr)
{
	struct fuzz_peer *peer = ctx;
	struct wpabuf *buf;
	int ret;

	buf = wpabuf_alloc(peer->ies_len + 300);
	if (!buf)
		return -1;
	wpabuf_put_data(buf, peer->ies, peer->ies_len);
	if (peer->encr_len)
		pasn_add_encrypted_data(peer->pasn, buf, peer->encr,
					peer->encr_len);
	ret = pasn_set_extra_ies(peer->pasn, wpabuf_head(buf), wpabuf_len(buf));
	wpabuf_free(buf);
	return ret;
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


/* The parameters match p2p_pasn_initialize() */
static int peer_pasn_init(struct fuzz_peer *peer, const u8 *addr,
			  bool initiator, u8 ctrl)
{
	static const u8 rsnxe[] = {
		WLAN_EID_RSNX, 3, 2 | BIT(WLAN_RSNX_CAPAB_SAE_H2E), 0,
		BIT(WLAN_RSNX_CAPAB_KEK_IN_PASN - 16)
	};
	static const int groups[] = { 20, 19, 0 };
	struct pasn_data *pasn;
	u8 pmkid[PMKID_LEN];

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
		pasn->kek_len = 32;
	} else {
		pasn->group = 19;
		pasn->cipher = WPA_CIPHER_CCMP;
		pasn->kek_len = 16;
	}
	pasn->derive_kek = true;
	pasn->akmp = WPA_KEY_MGMT_PASN;
	pasn->freq = FREQ;
	pasn->pasn_groups = int_array_dup(groups);
	pasn_set_rsnxe_ie(pasn, rsnxe);

	if (ctrl & PASN_CTRL_PASSWORD) {
		pasn->akmp = WPA_KEY_MGMT_SAE;
		pasn_set_pt(pasn, sae_derive_pt(groups,
						(const u8 *) PAIRING_SSID,
						os_strlen(PAIRING_SSID),
						(const u8 *) PASSWORD,
						os_strlen(PASSWORD), NULL, 0));
	}

	if (ctrl & PASN_CTRL_CACHED_PMK) {
		pasn->akmp = WPA_KEY_MGMT_SAE;
		pasn_initiator_pmksa_cache_add(peer->initiator_pmksa, addr,
					       local_addr, known_pmk,
					       sizeof(known_pmk), known_pmkid,
					       pasn->akmp);
		pasn_responder_pmksa_cache_add(peer->responder_pmksa, addr,
					       local_addr, known_pmk,
					       sizeof(known_pmk), known_pmkid,
					       pasn->akmp);
		if (os_get_random(pmkid, PMKID_LEN) < 0)
			return -1;
		pasn_set_custom_pmkid(pasn, pmkid);
	}

	pasn_set_wpa_key_mgmt(pasn, pasn->akmp);
	pasn_set_rsn_pairwise(pasn, pasn->cipher);
	if (initiator)
		pasn_set_initiator_pmksa(pasn, peer->initiator_pmksa);
	else
		pasn_set_responder_pmksa(pasn, peer->responder_pmksa);
	pasn_register_callbacks(pasn, peer, peer_send_mgmt_cb,
				peer_validate_pmkid_cb, NULL, NULL);
	pasn->prepare_data_element = peer_prepare_data_element_cb;

	return 0;
}


static void peer_pasn(struct fuzz_ctx *fuzz, const u8 *addr, bool start,
		      const u8 *data, size_t len)
{
	struct fuzz_peer *peer = &fuzz->peer;
	const struct ieee80211_mgmt *mgmt = NULL;
	struct wpa_pasn_params_data params;
	struct pasn_data *pasn;
	struct wpabuf *tx;
	u8 ctrl;

	if (len < 2)
		return;
	ctrl = data[0];
	peer->encr_len = data[1];
	data += 2;
	len -= 2;
	if (peer->encr_len > len)
		peer->encr_len = len;
	peer->encr = data;
	peer->ies = data + peer->encr_len;
	peer->ies_len = len - peer->encr_len;
	if (peer->ies_len > MAX_PEER_IES)
		peer->ies_len = MAX_PEER_IES;

	if (start) {
		if (peer_pasn_init(peer, addr, true, ctrl) < 0)
			return;
		pasn = peer->pasn;
		pasn_set_extra_ies(pasn, peer->ies, peer->ies_len);
		if (ctrl & PASN_CTRL_CACHED_PMK)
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
		if (!ether_addr_equal(mgmt->da, addr))
			return;
		switch (le_to_host16(mgmt->u.auth.auth_transaction)) {
		case WLAN_AUTH_TR_SEQ_PASN_AUTH1:
			if (peer_pasn_init(peer, addr, false, ctrl) < 0)
				return;
			handle_auth_pasn_1(peer->pasn, addr, local_addr, mgmt,
					   wpabuf_len(fuzz->auth), false);
			break;
		case WLAN_AUTH_TR_SEQ_PASN_AUTH2:
			if (peer->pasn)
				wpa_pasn_auth_rx(peer->pasn, (const u8 *) mgmt,
						 wpabuf_len(fuzz->auth),
						 &params);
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
}


static void tx_status(struct fuzz_ctx *fuzz, bool auth, bool acked)
{
	if (auth) {
		struct wpabuf *frame;

		/* wpa_supplicant ignores this without a started radio work */
		if (!fuzz->auth_status_pending || !fuzz->pasn_work)
			return;
		/* Each frame gets one status; a new one may be sent now */
		fuzz->auth_status_pending = false;
		frame = wpabuf_dup(fuzz->auth);
		if (!frame)
			return;
		p2p_pasn_auth_tx_status(fuzz->p2p, wpabuf_head(frame),
					wpabuf_len(frame), acked,
					fuzz->pasn_verify);
		wpabuf_free(frame);
	} else if (fuzz->action_status_pending) {
		u8 dst[ETH_ALEN], src[ETH_ALEN], bssid[ETH_ALEN];

		fuzz->action_status_pending = false;
		os_memcpy(dst, fuzz->action_dst, ETH_ALEN);
		os_memcpy(src, fuzz->action_src, ETH_ALEN);
		os_memcpy(bssid, fuzz->action_bssid, ETH_ALEN);
		p2p_send_action_cb(fuzz->p2p, fuzz->action_freq, dst, src,
				   bssid, acked ? P2P_SEND_ACTION_SUCCESS :
				   P2P_SEND_ACTION_NO_ACK);
	}
}


static void start_pasn_auth(struct fuzz_ctx *fuzz, const u8 *addr, int freq)
{
	fuzz->pasn_work = p2p_initiate_pasn_auth(fuzz->p2p, addr, freq) == 0;
	fuzz->pasn_verify = false;
}


static void local_op(struct fuzz_ctx *fuzz, const u8 *addr, const u8 *data,
		     size_t len)
{
	struct p2p_data *p2p = fuzz->p2p;
	u8 arg[4] = { P2P_PBMA_OPPORTUNISTIC, 0, 7, 0 };
	const char *password = NULL;
	struct wpabuf *buf;
	u16 method;
	int intent, freq;
	bool go = fuzz->conf & CONF_GO;

	if (len < 1)
		return;
	os_memcpy(arg, data + 1, len - 1 < sizeof(arg) ? len - 1 : sizeof(arg));
	method = WPA_GET_LE16(arg);
	intent = arg[2] % (P2P_MAX_GO_INTENT + 1);
	if (arg[3] & BIT(0))
		password = PASSWORD;

	switch (data[0] % NUM_LOCAL_OPS) {
	case LOCAL_SET_BOOTSTRAP:
		p2p_set_req_bootstrap_method(p2p, addr, method);
		break;
	case LOCAL_AUTHORIZE:
		p2p_authorize(p2p, addr, WPS_NOT_READY, intent, local_iface, 0,
			      0, NULL, 0, 0, 0, method, password);
		break;
	case LOCAL_CONNECT:
		fuzz->pd_before_pasn = !!(arg[3] & BIT(1));
		if (p2p_connect(p2p, addr, WPS_NOT_READY, intent, local_iface,
				0, 0, NULL, 0, fuzz->pd_before_pasn, 0, 0,
				true, method, password) == 0 &&
		    !fuzz->pd_before_pasn)
			start_pasn_auth(fuzz, addr,
					p2p_get_listen_freq(p2p, addr));
		break;
	case LOCAL_PROV_DISC:
		p2p_prov_disc_req(p2p, addr, NULL, 0, 0, 0, 1);
		break;
	case LOCAL_INVITE:
		/* wpas_p2p_invite() needs a network with the known DIK */
		if (!p2p_get_dik_id(p2p, addr))
			break;
		p2p_stop_find(p2p);
		fuzz->pasn_work = false;
		freq = p2p_get_listen_freq(p2p, addr);
		if (freq == -1)
			break;
		fuzz->pasn_verify = true;
		fuzz->pasn_work = p2p_initiate_pasn_verify(
			p2p, addr, freq,
			go ? P2P_INVITE_ROLE_GO : P2P_INVITE_ROLE_CLIENT,
			go ? local_iface : NULL, (const u8 *) GROUP_SSID,
			os_strlen(GROUP_SSID), 0, go ? NULL : addr, 0) == 0;
		break;
	case LOCAL_LISTEN:
		if (p2p_listen(p2p, 1000) == 0)
			p2p_listen_cb(p2p, FREQ, 1000);
		break;
	case LOCAL_FIND:
		p2p_find(p2p, 0, P2P_FIND_ONLY_SOCIAL, 0, NULL, NULL, 0, 0,
			 NULL, 0, false);
		break;
	case LOCAL_STOP_FIND:
		p2p_stop_find(p2p);
		break;
	case LOCAL_UNAUTHORIZE:
		p2p_unauthorize(p2p, addr);
		break;
	case LOCAL_USD_ELEMS:
		p2p_usd_service_hash(p2p, "org.example.fuzz");
		buf = p2p_usd_elems(p2p);
		if (buf)
			use_data(wpabuf_head(buf), wpabuf_len(buf));
		wpabuf_free(buf);
		break;
	case LOCAL_SAE_PASSWORD:
		p2p_config_sae_password(p2p, PASSWORD);
		break;
	}
}


static void run_record(struct fuzz_ctx *fuzz, u8 op, const u8 *data, size_t len)
{
	const u8 *addr = peer_addrs[(op >> OP_PEER_SHIFT) & OP_PEER_MASK];
	bool flag = op & OP_FLAG;
	struct os_reltime rx_time;
	u8 *payload;

	/* Copy to an exact size buffer to catch reads past the end */
	payload = os_memdup(data, len);
	if (!payload)
		return;

	switch ((op & OP_MASK) % NUM_OPS) {
	case OP_SCAN_RES:
		if (flag)
			os_memset(&rx_time, 0, sizeof(rx_time));
		else
			os_get_reltime(&rx_time);
		p2p_scan_res_handler(fuzz->p2p, addr, FREQ, &rx_time, -30,
				     payload, len);
		p2p_scan_res_handled(fuzz->p2p, 0);
		break;
	case OP_PROBE_REQ:
		p2p_probe_req_rx(fuzz->p2p, addr, broadcast_ether_addr,
				 broadcast_ether_addr, payload, len, FREQ, 0);
		break;
	case OP_ACTION:
		if (len >= 1)
			p2p_rx_action(fuzz->p2p, local_addr, addr, local_addr,
				      payload[0], payload + 1, len - 1, FREQ);
		break;
	case OP_USD:
		p2p_process_usd_elems(fuzz->p2p, payload, len, addr, FREQ);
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
		tx_status(fuzz, len && (payload[0] & BIT(0)), !flag);
		break;
	case OP_LOCAL:
		local_op(fuzz, addr, payload, len);
		break;
	case OP_EXPIRE:
		if (flag)
			p2p_flush(fuzz->p2p);
		else
			p2p_expire_peers(fuzz->p2p);
		break;
	}

	os_free(payload);

	if (fuzz->start_pasn) {
		fuzz->start_pasn = false;
		start_pasn_auth(fuzz, fuzz->start_pasn_addr,
				fuzz->start_pasn_freq);
	}
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fuzz_ctx fuzz;
	const u8 *pos, *end;
	unsigned int i;

	wpa_fuzzer_set_debug_level();

	if (size < 1 || size > 10000)
		return 0;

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
	fuzz.p2p = init_p2p(&fuzz);
	if (!fuzz.p2p)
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

	p2p_deinit(fuzz.p2p);
out:
	peer_pasn_deinit(&fuzz.peer);
	wpabuf_free(fuzz.auth);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
