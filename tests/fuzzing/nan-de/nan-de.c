/*
 * NAN Discovery Engine receive path - fuzzer
 * Copyright (c) 2026
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: role (0 = wpa_supplicant/STA, 1 = hostapd/AP)
 *	bit 1: unsolicited publish (default is solicited)
 *	bit 2: publish with FSD
 *	bit 3: active subscribe (default is passive)
 *	bit 4: RX matching filter and SRF
 *	bit 5: synchronized discovery (STA only)
 *	bit 6: pairing information (PBEA)
 * followed by up to 32 records:
 *	op (1) | peer (1) | len (2, LE) | payload (len, truncated to the input)
 *
 * op: 0 = received SDF, 1 = SDAs proxied in Proxy Meta attributes (STA only),
 *	2 = received Beacon (STA only), 3 = TX status of the last SDF that was
 *	sent (STA only, payload[0] bit 0 = ack), 4 = listen started/ended or TX
 *	wait ended (STA only, payload[0]), 5 = set (6 octets) or clear the
 *	cluster ID (STA only), 6 = local Follow-up transmission
 *	(payload[0] bit 0 = subscribe instance, payload[1] = requestor instance
 *	ID, the rest is SSI) (op modulo 7)
 *
 * peer: bits 0-1 select the peer address, bits 2-3 A3 (NAN Network ID, local
 *	cluster ID, another address, broadcast), bit 4 a weak signal (STA only)
 *
 * The local device has one publish and one subscribe instance for the service
 * name "_test". Timers are registered and canceled, but their handlers are
 * never run.
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "utils/list.h"
#include "common/defs.h"
#include "common/ieee802_11_defs.h"
#include "common/nan_defs.h"
#include "common/nan_de.h"
#include "nan/nan.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define PUBLISH_ID 1
#define SUBSCRIBE_ID 2
#define FREQ NAN_USD_DEFAULT_FREQ

#define CONF_AP			BIT(0)
#define CONF_UNSOLICITED	BIT(1)
#define CONF_FSD		BIT(2)
#define CONF_ACTIVE		BIT(3)
#define CONF_FILTER		BIT(4)
#define CONF_SYNC		BIT(5)
#define CONF_PAIRING		BIT(6)

#define PEER_INDEX_MASK		0x03
#define PEER_A3_SHIFT		2
#define PEER_A3_MASK		0x03
#define PEER_WEAK_SIGNAL	BIT(4)

enum fuzz_op {
	OP_SDF,
	OP_PROXY_SDF,
	OP_BEACON,
	OP_TX_STATUS,
	OP_LISTEN,
	OP_CLUSTER_ID,
	OP_TRANSMIT,
	NUM_OPS
};

static const u8 local_nmi[ETH_ALEN] = { 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
static const u8 peer_addrs[][ETH_ALEN] = {
	{ 0x00, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb },
	{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x01, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x02, 0x00 },
};
static const u8 cluster_id[ETH_ALEN] = { 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x01 };
static const u8 other_a3[ETH_ALEN] = { 0x02, 0x12, 0x34, 0x56, 0x78, 0x9a };
static const u8 broadcast_a3[ETH_ALEN] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};
static const u8 local_nik[NAN_NIK_LEN] = {
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
	0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11
};
static const u8 local_pik[NAN_PIK_LEN] = {
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
	0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22
};

/* The NIK list returned to nan_de.c and the last SDF passed to tx */
struct fuzz_state {
	struct dl_list nik_list;
	struct nan_nik_entry nik;
	struct nan_assoc_nik_entry assoc_nik;
	struct wpabuf *tx;
	unsigned int tx_freq;
	u8 tx_dst[ETH_ALEN];
	u8 tx_src[ETH_ALEN];
	u8 tx_bssid[ETH_ALEN];
	u32 cookie;
};

static volatile u8 sink;


/* Read a buffer passed to a callback so that ASan verifies its bounds */
static void touch(const void *ptr, size_t len)
{
	const u8 *pos = ptr;
	size_t i;

	if (!pos)
		return;
	for (i = 0; i < len; i++)
		sink ^= pos[i];
}


static void touch_str(const char *str)
{
	if (str)
		touch(str, os_strlen(str));
}


static int tx_cb(void *ctx, unsigned int freq, unsigned int wait_time,
		 const u8 *dst, const u8 *src, const u8 *bssid,
		 const struct wpabuf *buf, int handle)
{
	struct fuzz_state *state = ctx;

	wpabuf_free(state->tx);
	state->tx = wpabuf_dup(buf);
	state->tx_freq = freq;
	os_memcpy(state->tx_dst, dst, ETH_ALEN);
	os_memcpy(state->tx_src, src, ETH_ALEN);
	os_memcpy(state->tx_bssid, bssid, ETH_ALEN);
	return 0;
}


static int listen_cb(void *ctx, unsigned int freq, unsigned int duration,
		     const u8 *forced_addr)
{
	return 0;
}


static void discovery_result_cb(void *ctx, struct nan_discovery_result *res)
{
	touch(res->ssi, res->ssi_len);
	touch(res->peer_addr, ETH_ALEN);
	touch(res->pmkid_list, res->pmkid_count * PMKID_LEN);
	touch(res->cipher_suites, res->n_cipher_suites);
	touch(res->orig_addr, ETH_ALEN);
	touch(res->raw_buf, res->raw_buf_len);
	touch_str(res->psi_locale);
	touch_str(res->psi_vendor_name);
	touch_str(res->psi_model_name);
	touch_str(res->psi_pairing_name);
}


static void replied_cb(void *ctx, int publish_id, const u8 *peer_addr,
		       int peer_subscribe_id,
		       enum nan_service_protocol_type srv_proto_type,
		       const u8 *ssi, size_t ssi_len)
{
	touch(peer_addr, ETH_ALEN);
	touch(ssi, ssi_len);
}


static void publish_terminated_cb(void *ctx, int publish_id,
				  enum nan_de_reason reason)
{
}


static void subscribe_terminated_cb(void *ctx, int subscribe_id,
				    enum nan_de_reason reason)
{
}


static void receive_cb(void *ctx, int id, int peer_instance_id,
		       const u8 *ssi, size_t ssi_len,
		       const u8 *peer_addr, const u8 *buf, size_t len)
{
	touch(ssi, ssi_len);
	touch(peer_addr, ETH_ALEN);
	touch(buf, len);
}


static void offload_cancel_publish_cb(void *ctx, int publish_id)
{
}


static void offload_cancel_subscribe_cb(void *ctx, int subscribe_id)
{
}


static void transmit_req_status_cb(void *ctx, u32 cookie, bool ack)
{
}


static void cancel_tx_cb(void *ctx, int handle)
{
}


static void process_usd_elems_cb(void *ctx, const u8 *buf, u16 buf_len,
				 const u8 *peer_addr, unsigned int freq)
{
	touch(buf, buf_len);
	touch(peer_addr, ETH_ALEN);
}


/* wpa_supplicant adds nothing without a schedule or ULW */
static void add_extra_attrs_cb(void *ctx, struct wpabuf *buf)
{
}


/* One SN Tag of the local NIK; nan_de.c frees the returned TLVs */
static int irsa_get_nonce_tag_tlv_cb(void *ctx, u8 *irsa_nonce,
				     u8 **irsa_tag_tlv, u16 *irsa_tag_tlv_len,
				     bool is_publisher)
{
	struct wpabuf *tag;
	u8 *tlv;

	*irsa_tag_tlv = NULL;
	*irsa_tag_tlv_len = 0;
	os_memset(irsa_nonce, 0x33, NAN_NIRA_NONCE_LEN);
	tag = nan_crypto_derive_irsa_tag(local_nik, NAN_NIK_LEN, local_nmi,
					 irsa_nonce);
	if (!tag)
		return -1;
	tlv = os_malloc(2 + NAN_NIRA_TAG_LEN);
	if (!tlv) {
		wpabuf_free(tag);
		return -1;
	}
	tlv[0] = NAN_TAG_TYPE_SN;
	tlv[1] = 1;
	os_memcpy(&tlv[2], wpabuf_head(tag), NAN_NIRA_TAG_LEN);
	wpabuf_free(tag);
	*irsa_tag_tlv = tlv;
	*irsa_tag_tlv_len = 2 + NAN_NIRA_TAG_LEN;
	return 0;
}


static bool resolve_pntag_cb(void *ctx, const u8 *peer_addr, const u8 *nonce,
			     const u8 *tag, u8 *pik)
{
	struct wpabuf *comp;
	bool match;

	comp = nan_crypto_derive_irsa_tag(local_pik, NAN_PIK_LEN, peer_addr,
					  nonce);
	if (!comp)
		return false;
	match = os_memcmp(wpabuf_head(comp), tag, NAN_NIRA_TAG_LEN) == 0;
	wpabuf_free(comp);
	if (match)
		os_memcpy(pik, local_pik, NAN_PIK_LEN);
	return match;
}


/* One RSID for one tag; nan_de.c frees the returned list */
static void rsia_get_rsids_cb(void *ctx, const u8 *service_id,
			      const u8 *irsa_tag_tlv, u16 irsa_tag_tlv_len,
			      u8 *rsid_num, u8 **rsid_list, u8 *rsid_list_len,
			      bool is_unicast, bool *has_zero_rsid)
{
	u8 data[NAN_SERVICE_ID_LEN + NAN_NIRA_TAG_LEN];
	u8 hash[8];
	u8 *list;

	*rsid_num = 0;
	*rsid_list = NULL;
	*rsid_list_len = 0;
	if (has_zero_rsid)
		*has_zero_rsid = false;
	if (!irsa_tag_tlv || irsa_tag_tlv_len < 2 + NAN_NIRA_TAG_LEN)
		return;
	os_memcpy(data, service_id, NAN_SERVICE_ID_LEN);
	os_memcpy(data + NAN_SERVICE_ID_LEN, irsa_tag_tlv + 2,
		  NAN_NIRA_TAG_LEN);
	if (siphash_2_4(local_nik, data, sizeof(data), hash) < 0)
		return;
	list = os_memdup(hash, NAN_RSID_LEN);
	if (!list)
		return;
	*rsid_num = 1;
	*rsid_list = list;
	*rsid_list_len = NAN_RSID_LEN;
}


/* The list stays owned by the caller of nan_de_init() */
static struct dl_list * get_nik_list_cb(void *ctx, u8 tag_type)
{
	struct fuzz_state *state = ctx;

	return &state->nik_list;
}


static bool is_peer_paired_cb(void *ctx, const u8 *addr)
{
	return ether_addr_equal(addr, peer_addrs[0]);
}


static void update_awake_dw_interval_cb(void *ctx, u8 awake_dw_int)
{
}


static struct nan_de * fuzz_de_init(struct fuzz_state *state, bool ap)
{
	struct nan_callbacks cb;

	os_memset(&cb, 0, sizeof(cb));
	cb.ctx = state;

	/* The callbacks of hostapd_nan_usd_init() */
	cb.tx = tx_cb;
	cb.listen = listen_cb;
	cb.discovery_result = discovery_result_cb;
	cb.replied = replied_cb;
	cb.publish_terminated = publish_terminated_cb;
	cb.subscribe_terminated = subscribe_terminated_cb;
	cb.receive = receive_cb;

	/* The additional callbacks of wpas_nan_de_init() */
	if (!ap) {
		cb.offload_cancel_publish = offload_cancel_publish_cb;
		cb.offload_cancel_subscribe = offload_cancel_subscribe_cb;
		cb.transmit_req_status = transmit_req_status_cb;
		cb.cancel_tx = cancel_tx_cb;
		cb.process_p2p_usd_elems = process_usd_elems_cb;
		cb.process_pr_usd_elems = process_usd_elems_cb;
		cb.add_extra_attrs = add_extra_attrs_cb;
		cb.irsa_get_nonce_tag_tlv = irsa_get_nonce_tag_tlv_cb;
		cb.resolve_pntag = resolve_pntag_cb;
		cb.rsia_get_rsids = rsia_get_rsids_cb;
		cb.get_nik_list = get_nik_list_cb;
		cb.is_peer_paired = is_peer_paired_cb;
		cb.update_awake_dw_interval = update_awake_dw_interval_cb;
	}

	return nan_de_init(local_nmi, false, ap, 0, &cb);
}


static void add_services(struct nan_de *de, u8 conf)
{
	struct nan_publish_params pub;
	struct nan_subscribe_params sub;
	static u8 setup_info[] = { 0x00, 0x01, 0x02, 0x03 };
	struct wpabuf *ssi;

	ssi = wpabuf_alloc_copy("ssi", 3);
	if (!ssi)
		return;

	os_memset(&pub, 0, sizeof(pub));
	pub.unsolicited = !!(conf & CONF_UNSOLICITED);
	pub.solicited = !pub.unsolicited;
	pub.fsd = !!(conf & CONF_FSD);
	pub.freq = FREQ;
	pub.sync = !!(conf & CONF_SYNC);

	os_memset(&sub, 0, sizeof(sub));
	sub.active = !!(conf & CONF_ACTIVE);
	sub.freq = FREQ;
	sub.sync = !!(conf & CONF_SYNC);

	if (conf & CONF_FILTER) {
		/* One filter with the value "a" */
		pub.match_filter_rx = "0161";
		sub.match_filter_rx = "0161";
		sub.srf_include = true;
		sub.srf_mac_list = "020000000000";
	}

	if (conf & CONF_PAIRING) {
		pub.pbm = NAN_PBA_METHOD_OPPORTUNISTIC;
		pub.extended_pbm = NAN_PBEA_PKBST_ONE_WAY;
		pub.pairing_setup_info = setup_info;
		pub.pairing_setup_info_len = sizeof(setup_info);
		sub.pbm = NAN_PBA_METHOD_OPPORTUNISTIC;
		sub.extended_pbm = NAN_PBEA_PKBST_ONE_WAY;
		sub.pairing_setup_info = setup_info;
		sub.pairing_setup_info_len = sizeof(setup_info);
	}

	nan_de_publish(de, "_test", NAN_SRV_PROTO_GENERIC, ssi, NULL, &pub,
		       false, NULL);
	nan_de_subscribe(de, "_test", NAN_SRV_PROTO_GENERIC, ssi, NULL, &sub,
			 false, NULL);
	wpabuf_free(ssi);
}


/* The Proxy Meta attribute loop of wpas_nan_de_rx_sdf() */
static void rx_proxy_sdf(struct nan_de *de, const u8 *src, const u8 *a3,
			 const u8 *buf, size_t len, int rssi)
{
	unsigned int skip;

	for (skip = 0; ; skip++) {
		const u8 *proxy_meta =
			nan_de_get_attr(buf, len, NAN_ATTR_PROXY_META, skip);
		const u8 *proxied_addr;
		size_t proxy_meta_len;

		if (!proxy_meta)
			break;

		proxy_meta++;
		proxy_meta_len = WPA_GET_LE16(proxy_meta);
		proxy_meta += 2;

		/* Needs at least space for address plus SDA */
		if (proxy_meta_len < ETH_ALEN + 12)
			continue;

		proxied_addr = proxy_meta;
		proxy_meta += ETH_ALEN;
		proxy_meta_len -= ETH_ALEN;

		nan_de_rx_sdf(de, src, a3, FREQ, proxy_meta, proxy_meta_len,
			      rssi, proxied_addr);
	}
}


/* Report the TX status of the last SDF as a complete Action frame */
static void tx_status(struct nan_de *de, struct fuzz_state *state, bool ack)
{
	struct ieee80211_hdr *hdr;
	size_t len;
	u8 *frame;

	if (!state->tx)
		return;

	len = IEEE80211_HDRLEN + wpabuf_len(state->tx);
	frame = os_zalloc(len);
	if (!frame)
		return;
	hdr = (struct ieee80211_hdr *) frame;
	hdr->frame_control = IEEE80211_FC(WLAN_FC_TYPE_MGMT,
					  WLAN_FC_STYPE_ACTION);
	os_memcpy(hdr->addr1, state->tx_dst, ETH_ALEN);
	os_memcpy(hdr->addr2, state->tx_src, ETH_ALEN);
	os_memcpy(hdr->addr3, state->tx_bssid, ETH_ALEN);
	os_memcpy(frame + IEEE80211_HDRLEN, wpabuf_head(state->tx),
		  wpabuf_len(state->tx));

	nan_de_tx_status(de, state->tx_freq, state->tx_dst, frame, len, ack);
	os_free(frame);
}


/*
 * A Follow-up requested over the control interface. wpa_supplicant passes a
 * cookie to track the TX status (wpas_nan_transmit()) while hostapd does not
 * (hostapd_nan_usd_transmit()).
 */
static void transmit(struct nan_de *de, struct fuzz_state *state, bool ap,
		     const u8 *peer_addr, const u8 *payload, size_t len)
{
	struct wpabuf *ssi = NULL;

	if (len < 2)
		return;
	if (len > 2) {
		ssi = wpabuf_alloc_copy(payload + 2, len - 2);
		if (!ssi)
			return;
	}

	state->cookie++;
	nan_de_transmit(de, (payload[0] & 0x01) ? SUBSCRIBE_ID : PUBLISH_ID,
			ssi, NULL, peer_addr, payload[1], NULL,
			ap ? NULL : &state->cookie, 0);
	wpabuf_free(ssi);
}


static void run_record(struct nan_de *de, struct fuzz_state *state, bool ap,
		       u8 op, u8 peer, const u8 *payload, size_t len)
{
	const u8 *src = peer_addrs[peer & PEER_INDEX_MASK];
	const u8 *a3;
	int rssi;

	switch ((peer >> PEER_A3_SHIFT) & PEER_A3_MASK) {
	case 0:
		a3 = nan_network_id;
		break;
	case 1:
		a3 = cluster_id;
		break;
	case 2:
		a3 = other_a3;
		break;
	default:
		/* The callers always pass the BSSID of the frame */
		a3 = broadcast_a3;
		break;
	}

	/* hostapd_nan_usd_rx_sdf() does not report the signal level */
	rssi = ap ? 0 : ((peer & PEER_WEAK_SIGNAL) ? -90 : -40);

	/* hostapd only delivers SDFs and local transmissions */
	op %= NUM_OPS;
	if (ap && op != OP_SDF && op != OP_TRANSMIT)
		return;

	switch (op) {
	case OP_SDF:
		nan_de_rx_sdf(de, src, a3, FREQ, payload, len, rssi, NULL);
		break;
	case OP_PROXY_SDF:
		rx_proxy_sdf(de, src, a3, payload, len, rssi);
		break;
	case OP_BEACON:
		nan_de_rx_beacon(de, src, a3, payload, len);
		break;
	case OP_TX_STATUS:
		tx_status(de, state, len > 0 && (payload[0] & 0x01));
		break;
	case OP_LISTEN:
		if (!len)
			break;
		switch (payload[0] % 3) {
		case 0:
			nan_de_listen_started(de, FREQ, 100);
			break;
		case 1:
			nan_de_listen_ended(de, FREQ);
			break;
		default:
			nan_de_tx_wait_ended(de);
			break;
		}
		break;
	case OP_CLUSTER_ID:
		nan_de_set_cluster_id(de, len >= ETH_ALEN ? payload : NULL);
		break;
	case OP_TRANSMIT:
		transmit(de, state, ap, src, payload, len);
		break;
	}
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct fuzz_state state;
	struct nan_de *de;
	const u8 *pos, *end;
	unsigned int records;
	u8 conf;
	bool ap;

	if (size < 1 || size > 10000)
		return 0;

	wpa_fuzzer_set_debug_level();

	if (os_program_init())
		return 0;
	if (eloop_init()) {
		os_program_deinit();
		return 0;
	}

	conf = data[0];
	ap = !!(conf & CONF_AP);
	/* hostapd does not have a cluster ID for synchronized services */
	if (ap)
		conf &= ~CONF_SYNC;

	os_memset(&state, 0, sizeof(state));
	dl_list_init(&state.nik_list);
	dl_list_init(&state.nik.associated_nik);
	os_memcpy(state.nik.nik, local_nik, NAN_NIK_LEN);
	os_memcpy(state.assoc_nik.nik, local_nik, NAN_NIK_LEN);
	dl_list_add(&state.nik.associated_nik, &state.assoc_nik.list);
	dl_list_add(&state.nik_list, &state.nik.list);

	de = fuzz_de_init(&state, ap);
	if (!de)
		goto fail;

	/* Synchronized services can be added only with a cluster ID */
	if (conf & CONF_SYNC)
		nan_de_set_cluster_id(de, cluster_id);
	add_services(de, conf);

	pos = data + 1;
	end = data + size;
	for (records = 0; records < MAX_RECORDS && end - pos >= 4; records++) {
		u8 op = pos[0];
		u8 peer = pos[1];
		size_t len = WPA_GET_LE16(&pos[2]);
		u8 *payload;

		pos += 4;
		if (len > (size_t) (end - pos))
			len = end - pos;

		/* A copy of the exact size to detect out of bounds reads */
		payload = os_memdup(pos, len);
		if (!payload)
			break;
		run_record(de, &state, ap, op, peer, payload, len);
		os_free(payload);
		pos += len;
	}

	nan_de_deinit(de);
fail:
	wpabuf_free(state.tx);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
