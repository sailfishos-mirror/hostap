/*
 * NAN receive path - fuzzer
 * Copyright (c) 2026
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Input format:
 *
 * octet 0: configuration bits
 *	bit 0: driver without NDP support (0 = NDP supported)
 *	bit 1: NAN is not started (e.g., USD only)
 *	bit 2: auto accept opportunistic bootstrapping
 *	bit 3: group key support (only with NDP support)
 *	bit 4: peer inactivity can be queried (only with NDP support)
 * followed by up to 32 records:
 *	op (1) | peer (1) | len (2, LE) | payload (len, truncated to the input)
 *
 * op: 0 = received SDF, 1 = received NAF, 2 = received Follow-up, 3 = local
 *	NDP setup, 4 = local unicast transmission (transient peer), 5 = TX
 *	status of the last NAF that was sent (op modulo 6)
 *
 * peer: bits 0-1 select the peer address, bit 2 an A3 that does not match the
 *	cluster ID, bit 3 a protected frame
 *
 * Timers are registered and canceled, but their handlers are never run.
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "common/ieee802_11_defs.h"
#include "common/nan_defs.h"
#include "drivers/driver.h"
#include "nan/nan.h"
#include "radius/radius.h"
#include "ap/sta_info.h"
#include "../fuzzer-common.h"

#define MAX_RECORDS 32
#define PUBLISH_ID 12

#define CONF_NO_NDP		BIT(0)
#define CONF_NOT_STARTED	BIT(1)
#define CONF_AUTO_ACCEPT	BIT(2)
#define CONF_GROUP_KEY		BIT(3)
#define CONF_INACTIVITY		BIT(4)

#define PEER_INDEX_MASK		0x03
#define PEER_OTHER_CLUSTER	BIT(2)
#define PEER_PROTECTED		BIT(3)

enum fuzz_op {
	OP_SDF,
	OP_NAF,
	OP_FOLLOWUP,
	OP_NDP_SETUP,
	OP_TRANSIENT_PEER,
	OP_TX_STATUS,
	NUM_OPS
};

/*
 * The addresses match the two devices of the NAN module tests so that the
 * frames captured from their NDP exchange are accepted by the local device.
 */
static const u8 local_nmi[ETH_ALEN] = { 0x00, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa };
static const u8 resp_ndi[ETH_ALEN] = { 0x00, 0xaa, 0xaa, 0x00, 0x00, 0x00 };
static const u8 init_ndi[ETH_ALEN] = { 0x00, 0xbb, 0xbb, 0xbb, 0x00, 0x00 };
static const u8 peer_addrs[][ETH_ALEN] = {
	{ 0x00, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb },
	/* NDI of the first peer, to reach the NDI to NMI translation */
	{ 0x00, 0xbb, 0xbb, 0xbb, 0x00, 0x00 },
	{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },
	{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 },
};
static const u8 cluster_id[ETH_ALEN] = { 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x01 };
static const u8 other_a3[ETH_ALEN] = { 0x50, 0x6f, 0x9a, 0x01, 0x00, 0x02 };

/* The last values the NAN module passed to the callbacks */
struct fuzz_state {
	struct wpabuf *naf;
	u8 naf_dst[ETH_ALEN];
	u8 naf_src[ETH_ALEN];
	struct nan_ndp_id ndp_id;
};


/*
 * pmksa_cache_auth.o is linked for the PASN responder PMKSA cache. Stubs for
 * the AP functions that are not reached with NAN.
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


static int start_cb(void *ctx, const struct nan_cluster_config *config)
{
	return 0;
}


static void stop_cb(void *ctx)
{
}


static int update_config_cb(void *ctx, const struct nan_cluster_config *config)
{
	return 0;
}


static int send_pasn_cb(void *ctx, const u8 *data, size_t data_len,
			unsigned int freq)
{
	return 0;
}


static int pairing_result_cb(void *ctx, const u8 *peer_addr, int akmp,
			     int cipher, u16 status, struct wpa_ptk *ptk,
			     const u8 *nd_pmk, const char *psi_locale,
			     const char *psi_vendor_name,
			     const char *psi_model_name,
			     const char *psi_pairing_name)
{
	return 0;
}


static int install_nm_tk_cb(void *ctx, const u8 *peer_addr, int cipher,
			    const u8 *tk, size_t tk_len)
{
	return 0;
}


static int update_pairing_credentials_cb(void *ctx, const u8 *nik,
					 size_t nik_len, int cipher_ver,
					 int nik_lifetime, int akmp,
					 const u8 *npk, size_t npk_len)
{
	return 0;
}


static const struct wpabuf * get_npk_akmp_cb(void *ctx, const u8 *peer_nmi,
					     const u8 *nonce, const u8 *tag,
					     int *akmp)
{
	return NULL;
}


static void delete_npk_cb(void *ctx, const u8 *peer_nmi, const u8 *nik)
{
}


static void cm_terminated_cb(void *ctx, const u8 *peer_nmi,
			     enum nan_cm_sa type, const u8 *ndi_i,
			     const u8 *ndi_r, bool locally_generated)
{
}


/* Schedule with a single channel, as used by the NAN module tests */
static void set_schedule(struct nan_schedule *sched, bool ndc, u8 sequence_id)
{
	static const u8 bitmap[] = { 0xfe, 0xff, 0xfe, 0xff };
	static const u8 ndc_id[ETH_ALEN] = {
		0x02, 0x11, 0x22, 0x33, 0x44, 0x55
	};

	os_memset(sched, 0, sizeof(*sched));
	sched->map_ids_bitmap = 0x1;
	sched->sequence_id = sequence_id;
	sched->n_chans = 1;
	sched->chans[0].chan.freq = 5745;
	sched->chans[0].chan.center_freq1 = 5745;
	sched->chans[0].chan.bandwidth = 20;
	sched->chans[0].committed.period = 3;
	sched->chans[0].committed.len = sizeof(bitmap);
	os_memcpy(sched->chans[0].committed.bitmap, bitmap, sizeof(bitmap));

	if (!ndc)
		return;

	sched->ndc.period = 3;
	sched->ndc.len = 1;
	sched->ndc.bitmap[0] = 0xfe;
	os_memcpy(sched->ndc_id, ndc_id, ETH_ALEN);
}


static int get_ndp_schedule_cb(void *ctx, struct nan_ndp_params *params)
{
	set_schedule(&params->sched, true, 3);
	params->sched_valid = true;
	return 0;
}


static void cm_nd_tk_rekeyed_cb(void *ctx, const u8 *peer_nmi, u8 ndp_id,
				const u8 *ndi_i, const u8 *ndi_r)
{
}


static void pkr_updated_cb(void *ctx, const u8 *peer_nmi, const u8 *iik,
			   bool revoked)
{
}


static void pairing_request_cb(void *ctx, const u8 *peer_nmi, u8 csid,
			       u8 instance_id,
			       const struct wpa_ie_data *rsn_data)
{
}


static void ndp_action_notif_cb(void *ctx,
				struct nan_ndp_action_notif_params *params)
{
	struct fuzz_state *state = ctx;

	os_memcpy(&state->ndp_id, &params->ndp_id, sizeof(state->ndp_id));
}


static int ndp_connected_cb(void *ctx, struct nan_ndp_connection_params *params)
{
	return 0;
}


static void ndp_disconnected_cb(void *ctx, struct nan_ndp_id *ndp_id,
				const u8 *local_ndi, const u8 *peer_ndi,
				enum nan_reason reason, bool locally_generated,
				bool remove_sta, bool failure, u8 gtk_id)
{
}


static int send_naf_cb(void *ctx, const u8 *dst, const u8 *src,
		       const u8 *cluster, struct wpabuf *buf)
{
	struct fuzz_state *state = ctx;

	wpabuf_free(state->naf);
	state->naf = wpabuf_dup(buf);
	os_memcpy(state->naf_dst, dst, ETH_ALEN);
	os_memcpy(state->naf_src, src ? src : local_nmi, ETH_ALEN);
	return 0;
}


static int get_chans_cb(void *ctx, u8 map_id, struct nan_channels *chans)
{
	/* The NAN module frees chans->chans */
	chans->chans = os_calloc(2, sizeof(struct nan_channel_info));
	if (!chans->chans)
		return -1;
	chans->n_chans = 2;

	chans->chans[0].op_class = 81;
	chans->chans[0].channel = 6;
	chans->chans[0].pref = 3;

	chans->chans[1].op_class = 126;
	chans->chans[1].channel = 149;
	chans->chans[1].pref = 2;

	return 0;
}


static bool is_valid_publish_id_cb(void *ctx, u8 instance_id, u8 *service_id)
{
	os_memset(service_id, 0xaa, NAN_SERVICE_ID_LEN);
	return true;
}


static int set_peer_schedule_cb(void *ctx, const u8 *nmi_addr, bool new_sta,
				u16 cdw, u8 sequence_id,
				u16 max_channel_switch_time,
				const struct nan_peer_schedule *sched,
				const struct wpabuf *ulw_elems)
{
	return 0;
}


static int set_group_key_cb(void *ctx, enum wpa_alg alg, const u8 *addr,
			    int key_idx, const u8 *seq, const u8 *key,
			    size_t key_len, enum key_flag key_flags)
{
	return 0;
}


static int get_seqnum_cb(void *ctx, int key_idx, u8 *seq, const u8 *ndi_addr)
{
	os_memset(seq, 0, RSN_PN_LEN);
	return 0;
}


static void schedule_changed_cb(void *ctx, const u8 *peer_nmi)
{
}


static void bootstrap_request_cb(void *ctx, const u8 *peer_nmi, u16 pbm,
				 int handle, u8 requestor_instance_id,
				 const char *locale, const char *vendor_name,
				 const char *model_name,
				 const char *pairing_name)
{
}


static void bootstrap_completed_cb(void *ctx, const u8 *peer_nmi, u16 pbm,
				   bool success, u8 reason_code, int handle,
				   u8 requestor_instance_id)
{
}


static int transmit_followup_cb(void *ctx, const u8 *peer_nmi,
				const struct wpabuf *attrs, int handle,
				u8 req_instance_id, unsigned int peer_freq)
{
	return 0;
}


static u16 get_supported_bootstrap_methods_cb(void *ctx, int handle)
{
	return NAN_PBA_METHOD_OPPORTUNISTIC | NAN_PBA_METHOD_PIN_DISPLAY |
		NAN_PBA_METHOD_PASSPHRASE_DISPLAY;
}


static const int * get_cipher_suites_list_cb(void *ctx, int handle)
{
	return NULL;
}


static int get_pbea_info_cb(void *ctx, int handle, u16 *extended_pbm,
			    const u8 **pairing_setup_info,
			    u16 *pairing_setup_info_len)
{
	*extended_pbm = 0;
	*pairing_setup_info = NULL;
	*pairing_setup_info_len = 0;
	return 0;
}


static int get_peer_inactivity_cb(void *ctx, const u8 *local_ndi,
				  const u8 *peer_ndi)
{
	return 0;
}


/*
 * The two callback sets follow wpas_nan_init(): the NDP and bootstrapping
 * callbacks are registered only if the driver supports NDP.
 */
static struct nan_data * init_nan(struct fuzz_state *state, u8 conf)
{
	struct nan_config cfg;

	os_memset(&cfg, 0, sizeof(cfg));
	cfg.cb_ctx = state;
	os_memcpy(cfg.nmi_addr, local_nmi, ETH_ALEN);

	cfg.start = start_cb;
	cfg.stop = stop_cb;
	cfg.update_config = update_config_cb;

	cfg.send_pasn = send_pasn_cb;
	cfg.pairing_result_cb = pairing_result_cb;
	cfg.install_nm_tk = install_nm_tk_cb;
	cfg.update_pairing_credentials = update_pairing_credentials_cb;
	cfg.get_npk_akmp = get_npk_akmp_cb;
	cfg.delete_npk = delete_npk_cb;
	cfg.cm_terminated = cm_terminated_cb;
	cfg.get_ndp_schedule = get_ndp_schedule_cb;
	cfg.cm_nd_tk_rekeyed = cm_nd_tk_rekeyed_cb;
	cfg.pkr_updated = pkr_updated_cb;
	cfg.pairing_request = pairing_request_cb;
	cfg.pairing_cfg.pairing_setup = true;
	cfg.pairing_cfg.npk_caching = true;
	cfg.pairing_cfg.pairing_verification = true;
	cfg.pairing_cfg.cipher_suites = NAN_PAIRING_PASN_128 |
		NAN_PAIRING_PASN_256;

	if (!(conf & CONF_NO_NDP)) {
		cfg.ndp_action_notif = ndp_action_notif_cb;
		cfg.ndp_connected = ndp_connected_cb;
		cfg.ndp_disconnected = ndp_disconnected_cb;
		cfg.send_naf = send_naf_cb;
		cfg.get_chans = get_chans_cb;
		cfg.is_valid_publish_id = is_valid_publish_id_cb;
		cfg.set_peer_schedule = set_peer_schedule_cb;
		cfg.set_group_key = set_group_key_cb;
		cfg.get_seqnum = get_seqnum_cb;
		cfg.schedule_changed = schedule_changed_cb;
		cfg.bootstrap_request = bootstrap_request_cb;
		cfg.bootstrap_completed = bootstrap_completed_cb;
		cfg.transmit_followup = transmit_followup_cb;
		cfg.get_supported_bootstrap_methods =
			get_supported_bootstrap_methods_cb;
		cfg.get_cipher_suites_list = get_cipher_suites_list_cb;
		cfg.get_pbea_info = get_pbea_info_cb;
		if (conf & CONF_INACTIVITY)
			cfg.get_peer_inactivity = get_peer_inactivity_cb;
		if (conf & CONF_GROUP_KEY)
			cfg.security_capab =
				NAN_CS_INFO_CAPA_GTK_SUPP_NO_BIGTK <<
				NAN_CS_INFO_CAPA_GTK_SUPP_POS;
	}

	cfg.dev_capa.cdw_info = 0x9;
	cfg.dev_capa.supported_bands = NAN_DEV_CAPA_SBAND_2G |
		NAN_DEV_CAPA_SBAND_5G;
	cfg.dev_capa.op_mode = NAN_DEV_CAPA_OP_MODE_PHY_MODE;
	cfg.dev_capa.n_antennas = 0x22;
	cfg.dev_capa.channel_switch_time = 10;
	cfg.dev_capa.capa = NAN_DEV_CAPA_NDPE_ATTR_SUPP;

	cfg.supported_bootstrap_methods = NAN_PBA_METHOD_OPPORTUNISTIC |
		NAN_PBA_METHOD_PIN_DISPLAY | NAN_PBA_METHOD_PASSPHRASE_DISPLAY;
	if (conf & CONF_AUTO_ACCEPT)
		cfg.auto_accept_bootstrap_methods =
			NAN_PBA_METHOD_OPPORTUNISTIC;
	cfg.bootstrap_comeback_timeout = 1024;
	os_memset(cfg.nik, 0x11, sizeof(cfg.nik));
	cfg.nik_lifetime = 3600;
	cfg.max_ndl_idle_period = 30;
	cfg.max_ssi_len = 1200;

	return nan_init(&cfg);
}


/* Build a management frame whose buffer has exactly the size of the frame */
static u8 * build_frame(const u8 *da, const u8 *sa, const u8 *a3,
			bool protected, const u8 *body, size_t body_len,
			size_t *len)
{
	struct ieee80211_hdr *hdr;
	u16 fc = IEEE80211_FC(WLAN_FC_TYPE_MGMT, WLAN_FC_STYPE_ACTION);
	u8 *frame;

	frame = os_zalloc(IEEE80211_HDRLEN + body_len);
	if (!frame)
		return NULL;

	if (protected)
		fc |= WLAN_FC_PROTECTED;
	hdr = (struct ieee80211_hdr *) frame;
	hdr->frame_control = host_to_le16(fc);
	os_memcpy(hdr->addr1, da, ETH_ALEN);
	os_memcpy(hdr->addr2, sa, ETH_ALEN);
	os_memcpy(hdr->addr3, a3, ETH_ALEN);
	os_memcpy(frame + IEEE80211_HDRLEN, body, body_len);

	*len = IEEE80211_HDRLEN + body_len;
	return frame;
}


/*
 * payload: NAF subtype (1) | NAN attributes
 *
 * The caller of nan_action_rx() (events.c and wpas_nan_rx_naf()) only passes on
 * Public and Protected Dual of Public Action frames that have the complete
 * vendor specific type and it drops unprotected Protected Transport frames. The
 * header is built here to meet these conditions.
 */
static void rx_naf(struct nan_data *nan, u8 peer, const u8 *a3,
		   const u8 *payload, size_t len)
{
	const u8 *da = local_nmi;
	bool protected = peer & PEER_PROTECTED;
	struct wpabuf *body;
	u8 *frame;
	size_t frame_len;

	if (!protected && len &&
	    payload[0] == NAN_SUBTYPE_PROTECTED_TRANSPORT)
		return;

	/* Frames from an NDI are addressed to the local NDI */
	if ((peer & PEER_INDEX_MASK) == 1)
		da = resp_ndi;

	body = wpabuf_alloc(6 + len);
	if (!body)
		return;
	wpabuf_put_u8(body, protected ? WLAN_ACTION_PROTECTED_DUAL :
		      WLAN_ACTION_PUBLIC);
	wpabuf_put_u8(body, WLAN_PA_VENDOR_SPECIFIC);
	wpabuf_put_be32(body, NAN_NAF_VENDOR_TYPE);
	wpabuf_put_data(body, payload, len);

	frame = build_frame(da, peer_addrs[peer & PEER_INDEX_MASK], a3,
			    protected, wpabuf_head(body), wpabuf_len(body),
			    &frame_len);
	wpabuf_free(body);
	if (!frame)
		return;

	nan_action_rx(nan, (const struct ieee80211_mgmt *) frame, frame_len);
	os_free(frame);
}


/*
 * Local NDP request, response, confirmation, or termination. This is not
 * received data; it brings the local device into the states in which frames
 * from the peer are processed further.
 *
 * payload[0]: bits 0-1 action (enum nan_ndp_action), bits 2-3 cipher suite
 *	(0 = none, 1 = NCS-SK-CCM-128, 2 = NCS-SK-GCM-256), bit 4 reject
 */
static void ndp_setup(struct nan_data *nan, const struct fuzz_state *state,
		      const u8 *addr, u8 ctrl)
{
	static const u8 pmk[PMK_LEN] = {
		1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7,
		1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 5, 6, 7
	};
	struct nan_ndp_params params;

	os_memset(&params, 0, sizeof(params));
	params.type = ctrl & 0x03;
	os_memcpy(params.ndp_id.peer_nmi, addr, ETH_ALEN);
	os_memcpy(params.ndp_id.init_ndi, state->ndp_id.init_ndi, ETH_ALEN);
	params.ndp_id.id = state->ndp_id.id;
	params.qos.min_slots = 12;
	params.qos.max_latency = 3;

	switch ((ctrl >> 2) & 0x03) {
	case 1:
		params.sec.csid = NAN_CS_SK_CCM_128;
		break;
	case 2:
		params.sec.csid = NAN_CS_SK_GCM_256;
		break;
	}
	os_memcpy(params.sec.pmk, pmk, PMK_LEN);

	if (params.type == NAN_NDP_ACTION_REQ) {
		os_memcpy(params.ndp_id.init_ndi, init_ndi, ETH_ALEN);
		params.u.req.publish_inst_id = PUBLISH_ID;
		os_memset(params.u.req.service_id, 0xaa, NAN_SERVICE_ID_LEN);
		set_schedule(&params.sched, false, 2);
		params.sched_valid = true;
	} else if (params.type != NAN_NDP_ACTION_TERM) {
		os_memcpy(params.u.resp.resp_ndi,
			  params.type == NAN_NDP_ACTION_RESP ?
			  resp_ndi : init_ndi, ETH_ALEN);
		if (ctrl & BIT(4)) {
			params.u.resp.status = NAN_NDP_STATUS_REJECTED;
			params.u.resp.reason_code =
				NAN_REASON_UNSPECIFIED_REASON;
		} else {
			params.u.resp.status = NAN_NDP_STATUS_ACCEPTED;
			set_schedule(&params.sched, true, 2);
			params.sched_valid = true;
		}
	}

	nan_handle_ndp_setup(nan, &params);
}


/* Report the TX status of the last NAF that the NAN module sent */
static void tx_status(struct nan_data *nan, struct fuzz_state *state,
		      bool acked)
{
	struct wpabuf *naf = state->naf;
	u8 dst[ETH_ALEN];
	u8 *frame;
	size_t len;

	if (!naf)
		return;
	/* Each frame gets one status; the module may send a new one now */
	state->naf = NULL;
	os_memcpy(dst, state->naf_dst, ETH_ALEN);

	frame = build_frame(dst, state->naf_src, cluster_id, false,
			    wpabuf_head(naf), wpabuf_len(naf), &len);
	wpabuf_free(naf);
	if (!frame)
		return;

	nan_tx_status(nan, dst, frame, len, acked);
	os_free(frame);
}


static void run_record(struct nan_data *nan, struct fuzz_state *state,
		       u8 conf, u8 op, u8 peer, const u8 *data, size_t len)
{
	const u8 *addr = peer_addrs[peer & PEER_INDEX_MASK];
	const u8 *a3 = peer & PEER_OTHER_CLUSTER ? other_a3 : cluster_id;
	bool ndp = !(conf & CONF_NO_NDP);
	u8 *payload;

	/* Copy to an exact size buffer to catch reads past the end */
	payload = os_memdup(data, len);
	if (!payload)
		return;

	switch (op % NUM_OPS) {
	case OP_SDF:
		nan_add_peer(nan, addr, a3, 2437, payload, len);
		break;
	case OP_NAF:
		/* wpas_nan_rx_naf() drops NAFs without NDP support */
		if (ndp)
			rx_naf(nan, peer, a3, payload, len);
		break;
	case OP_FOLLOWUP:
		/* payload: handle (1) | requestor instance ID (1) | attrs */
		if (len >= 2)
			nan_process_followup(nan, addr, payload + 2, len - 2,
					     payload[1], payload[0]);
		break;
	case OP_NDP_SETUP:
		/* wpa_supplicant refuses these without NDP support */
		if (ndp)
			ndp_setup(nan, state, addr, len ? payload[0] : 0);
		break;
	case OP_TRANSIENT_PEER:
		/*
		 * Local unicast transmission (NAN_TRANSMIT, Follow-up), also
		 * without NDP support. Like op 3, this prepares the peer state
		 * in which later frames from the peer are received.
		 */
		nan_setup_transient_peer(nan, addr);
		break;
	case OP_TX_STATUS:
		if (ndp)
			tx_status(nan, state, !(len && (payload[0] & BIT(0))));
		break;
	}

	os_free(payload);
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct nan_cluster_config cluster;
	struct fuzz_state state;
	struct nan_data *nan;
	const u8 *pos, *end;
	unsigned int i;
	u8 conf;

	wpa_fuzzer_set_debug_level();

	if (size < 1 || size > 10000)
		return 0;

	if (os_program_init())
		return 0;
	if (eloop_init()) {
		os_program_deinit();
		return 0;
	}

	pos = data;
	end = data + size;
	conf = *pos++;

	os_memset(&state, 0, sizeof(state));
	nan = init_nan(&state, conf);
	if (!nan)
		goto out;

	if (!(conf & CONF_NOT_STARTED)) {
		os_memset(&cluster, 0, sizeof(cluster));
		cluster.master_pref = 2;
		cluster.dual_band = 1;
		if (nan_start(nan, &cluster) == 0)
			nan_set_cluster_id(nan, cluster_id);
	}

	for (i = 0; i < MAX_RECORDS && end - pos >= 4; i++) {
		u8 op = pos[0];
		u8 peer = pos[1];
		size_t len = WPA_GET_LE16(pos + 2);

		pos += 4;
		if (len > (size_t) (end - pos))
			len = end - pos;
		run_record(nan, &state, conf, op, peer, pos, len);
		pos += len;
	}

	nan_deinit(nan);
out:
	wpabuf_free(state.naf);
	eloop_destroy();
	os_program_deinit();

	return 0;
}
