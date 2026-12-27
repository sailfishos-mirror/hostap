/*
 * wpa_supplicant - NAN
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * Copyright (C) 2025 Intel Corporation
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"

#include "common.h"
#include "utils/eloop.h"
#include "utils/bitfield.h"
#include "common/nan_de.h"
#include "common/ieee802_11_common.h"
#include "ap/hostapd.h"
#include "wpa_supplicant_i.h"
#include "driver_i.h"
#include "nan/nan.h"
#include "config.h"
#include "offchannel.h"
#include "notify.h"
#include "p2p_supplicant.h"
#include "pr_supplicant.h"
#include "nan_supplicant.h"
#include "wpas_idp.h"

#define DEFAULT_NAN_MASTER_PREF 2
#define DEFAULT_NAN_DUAL_BAND   0
#define DEFAULT_NAN_SCAN_PERIOD 60
#define DEFAULT_NAN_SCAN_DWELL_TIME 150
#define DEFAULT_NAN_DISCOVERY_BEACON_INTERVAL 100
#define DEFAULT_NAN_LOW_BAND_FREQUENCY 2437
#define DEFAULT_NAN_HIGH_BAND_FREQUENCY 5745
#define DEFAULT_NAN_RSSI_CLOSE -50
#define DEFAULT_NAN_RSSI_MIDDLE -65

#define NAN_MIN_RSSI_CLOSE  -60
#define NAN_MIN_RSSI_MIDDLE -75

#define NAN_AVAIL_ATTR_MAX_LEN 100

#define DEFAULT_NAN_SUPP_PBM (NAN_PBA_METHOD_OPPORTUNISTIC |      \
			      NAN_PBA_METHOD_PIN_DISPLAY |        \
			      NAN_PBA_METHOD_PASSPHRASE_DISPLAY | \
			      NAN_PBA_METHOD_QR_DISPLAY |         \
			      NAN_PBA_METHOD_NFC_TAG |            \
			      NAN_PBA_METHOD_PIN_KEYPAD |         \
			      NAN_PBA_METHOD_PASSPHRASE_KEYPAD |  \
			      NAN_PBA_METHOD_QR_SCAN |            \
			      NAN_PBA_METHOD_NFC_READER)

#define DEFAULT_NAN_AUTO_ACCEPT_PBM NAN_PBA_METHOD_OPPORTUNISTIC

#define DEFAULT_NAN_BOOTSTRAP_COMEBACK_TIMEOUT 1024

#define WPAS_NAN_PIK_CACHE_SIZE 32

/* Default NAN NIK lifetime in seconds - 12 hours */
#define NAN_NIK_LIFETIME_DEFAULT 43200

/* Default NAN idle period in seconds */
#define DEFAULT_NAN_MAX_NDL_IDLE_PERIOD 25

#ifdef CONFIG_NAN

static int get_center(u8 channel, const u8 *center_channels,
		      unsigned int num_chan, int width)
{
	int span = (width - 20) / 10;
	unsigned int i;

	for (i = 0; i < num_chan; i++) {
		if (channel >= center_channels[i] - span &&
		    channel <= center_channels[i] + span)
			return center_channels[i];
	}

	return 0;
}


static u8 get_center_and_width(int bw, u8 channel, int *width)
{
	static const u8 nan_160mhz_5ghz_chans[] = { 50, 114, 163 };
	static const u8 nan_80mhz_5ghz_chans[] =
		{ 42, 58, 106, 122, 138, 155, 171 };

	switch (bw) {
	case BW20:
		*width = 20;
		return channel;
	case BW40PLUS:
	case BW40MINUS:
		*width = 40;
		return bw == BW40PLUS ? channel + 2 : channel - 2;
	case BW80:
		*width = 80;
		return get_center(channel, nan_80mhz_5ghz_chans,
				  ARRAY_SIZE(nan_80mhz_5ghz_chans), *width);
	case BW160:
		*width = 160;
		return get_center(channel, nan_160mhz_5ghz_chans,
				  ARRAY_SIZE(nan_160mhz_5ghz_chans), *width);
	default:
		return 0;
	}

	return 0;
}


static bool wpas_nan_valid_chan(struct wpa_supplicant *wpa_s,
				enum hostapd_hw_mode mode,
				u8 channel, int bw, u8 op_class, u8 *cf1)
{
	struct hostapd_hw_modes *hw_mode;
	int width, span;
	u8 c, center;

	hw_mode = get_mode(wpa_s->hw.modes, wpa_s->hw.num_modes, mode, false);
	if (!hw_mode)
		return false;

	center = get_center_and_width(bw, channel, &width);
	if (!center)
		return false;

	if (wpa_s->nan_max_bw && width > wpa_s->nan_max_bw)
		return false;

	span = (width - 20) / 10;
	for (c = center - span; c <= center + span; c += 4) {
		int freq = ieee80211_chan_to_freq(NULL, op_class, c);

		if (freq < 0)
			return false;

		if (freq_range_list_includes(&wpa_s->nan_disallowed_freqs,
					     freq))
			return false;

		if (ieee80211_is_dfs(freq, wpa_s->hw.modes,
				     wpa_s->hw.num_modes))
			return false;
	}

	/* Wide channels use center */
	if (width > 40)
		channel = center;

	*cf1 = center;
	return verify_channel(hw_mode, op_class, channel, bw) == ALLOWED;
}


static int wpas_nan_start_cb(void *ctx, const struct nan_cluster_config *config)
{
	struct wpa_supplicant *wpa_s = ctx;

	return wpa_drv_nan_start(wpa_s, config);
}


static int wpas_nan_update_config_cb(void *ctx,
				     const struct nan_cluster_config *config)
{
	struct wpa_supplicant *wpa_s = ctx;

	return wpa_drv_nan_update_config(wpa_s, config);
}


static void clear_sched_config(struct nan_schedule_config *sched_cfg)
{
	int i;

	for (i = 0; i < sched_cfg->num_channels; i++)
		wpabuf_free(sched_cfg->channels[i].time_bitmap);

	wpabuf_free(sched_cfg->avail_attr);
	os_memset(sched_cfg, 0, sizeof(*sched_cfg));
}


/*
 * The channels with the NDC or an Immutable Schedule of an NDL must not be
 * evacuated for concurrent operations, as that would break the NDL. The
 * command replaces the whole set of non-evacuable channels, so build it from
 * all the channels of the local schedule. A new schedule configuration does
 * not have the marking, so this is also called after a local schedule update.
 * While a deferred update is pending, the set cannot be changed, so it is
 * updated once the update is completed.
 */
static void wpas_nan_update_non_evac(struct wpa_supplicant *wpa_s)
{
	int freqs[MAX_NAN_RADIOS * MAX_NUM_NAN_SCHEDULE_CHANNELS];
	bool old[MAX_NAN_RADIOS][MAX_NUM_NAN_SCHEDULE_CHANNELS];
	struct nan_schedule_config conf;
	unsigned int n_freqs = 0, k;
	bool changed = false;
	int i, j, ret;

	if (wpa_s->nan_sched_update.sched.deferred)
		return;

	if (wpa_s->nan_ndc.valid)
		freqs[n_freqs++] = wpa_s->nan_ndc.freq;
	n_freqs += nan_get_immutable_freqs(wpa_s->nan, &freqs[n_freqs],
					   ARRAY_SIZE(freqs) - n_freqs);

	os_memset(&conf, 0, sizeof(conf));
	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		struct nan_schedule_config *sched_cfg = &wpa_s->nan_sched[i];

		for (j = 0; j < sched_cfg->num_channels; j++) {
			struct nan_schedule_channel *chan =
				&sched_cfg->channels[j];
			bool no_evacuate = false;

			for (k = 0; k < n_freqs; k++) {
				if (freqs[k] == chan->freq)
					no_evacuate = true;
			}

			old[i][j] = chan->no_evacuate;
			if (chan->no_evacuate != no_evacuate) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Channel %d MHz no_evacuate=%d",
					   chan->freq, no_evacuate);
				chan->no_evacuate = no_evacuate;
				changed = true;
			}

			if (no_evacuate &&
			    conf.num_channels < MAX_NUM_NAN_SCHEDULE_CHANNELS) {
				conf.channels[conf.num_channels] = *chan;
				conf.channels[conf.num_channels].time_bitmap =
					NULL;
				conf.num_channels++;
			}
		}
	}

	if (!changed)
		return;

	ret = wpa_drv_nan_set_non_evac_channels(wpa_s, &conf);
	if (!ret)
		return;

	wpa_printf(MSG_ERROR, "NAN: Failed to set non-evacuable channels: %d",
		   ret);
	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		for (j = 0; j < wpa_s->nan_sched[i].num_channels; j++)
			wpa_s->nan_sched[i].channels[j].no_evacuate = old[i][j];
	}
}


static void wpas_nan_update_non_evac_timeout(void *eloop_ctx,
					     void *timeout_ctx)
{
	wpas_nan_update_non_evac(eloop_ctx);
}


/*
 * Update the non-evacuable channels once the NAN module has completed the
 * change of its NDLs, e.g., the teardown of a failed NDP setup
 */
static void wpas_nan_schedule_non_evac_update(struct wpa_supplicant *wpa_s)
{
	eloop_cancel_timeout(wpas_nan_update_non_evac_timeout, wpa_s, NULL);
	eloop_register_timeout(0, 0, wpas_nan_update_non_evac_timeout, wpa_s,
			       NULL);
}


/*
 * Whether the NDL with a peer has to use the NDC of wpa_s->nan_ndc: the NDC is
 * established, or an NDL with another peer is set up or being set up with it,
 * e.g., while its NDP setup is still in progress. As the device has a single
 * NDC, that NDC is taken over then.
 */
static bool wpas_nan_ndc_in_use(struct wpa_supplicant *wpa_s,
				const u8 *peer_nmi)
{
	struct nan_time_bitmap tbm;
	u8 ndc_id[ETH_ALEN], map_id;
	int freq;

	if (wpa_s->nan_ndc.valid)
		return true;

	if (nan_get_other_ndl_ndc(wpa_s->nan, peer_nmi, ndc_id, &tbm, &map_id,
				  &freq))
		return false;

	wpa_printf(MSG_DEBUG, "NAN: Use the NDC " MACSTR
		   " of another NDL on %d MHz", MAC2STR(ndc_id), freq);
	os_memcpy(wpa_s->nan_ndc.id, ndc_id, ETH_ALEN);
	wpa_s->nan_ndc.map_id = map_id;
	wpa_s->nan_ndc.freq = freq;
	os_memcpy(&wpa_s->nan_ndc.tbm, &tbm, sizeof(wpa_s->nan_ndc.tbm));
	return true;
}


static void wpas_nan_release_ndc(struct wpa_supplicant *wpa_s)
{
	/* Also drops the state of an NDC that was selected but never used */
	os_memset(&wpa_s->nan_ndc, 0, sizeof(wpa_s->nan_ndc));

	/* Unmark the channel while the schedule is still configured */
	wpas_nan_update_non_evac(wpa_s);
}


static void wpas_nan_sched_update_done_timeout(void *eloop_ctx,
					       void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpas_notify_nan_sched_update_done(wpa_s, true);
}


static void wpas_nan_stop_cb(void *ctx)
{
	struct wpa_supplicant *wpa_s = ctx;
	int i;

	eloop_cancel_timeout(wpas_nan_sched_update_done_timeout, wpa_s, NULL);
	eloop_cancel_timeout(wpas_nan_update_non_evac_timeout, wpa_s, NULL);

	/* A deferred update will never be completed by the driver now */
	clear_sched_config(&wpa_s->nan_sched_update.sched);
	nan_set_sched_update_pending(wpa_s->nan, false);

	wpas_nan_release_ndc(wpa_s);

	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		if (wpa_s->nan_sched[i].num_channels) {
			wpa_drv_nan_config_schedule(wpa_s, i + 1, NULL);
			clear_sched_config(&wpa_s->nan_sched[i]);
		}
	}
	wpa_s->nan_sched_default = false;

	wpa_drv_nan_stop(wpa_s);
	if (wpa_s->nan_de)
		nan_de_set_cluster_id(wpa_s->nan_de, NULL);
	wpas_notify_nan_stopped(wpa_s);
}


/*
 * The driver uses the slot duration and the period of its NAN capabilities,
 * as for the local schedule, so express a time bitmap of the peer with them.
 */
static int wpas_nan_driver_tbm(struct wpa_supplicant *wpa_s,
			       const struct nan_time_bitmap *src,
			       struct nan_time_bitmap *dst)
{
	if (!wpa_s->nan_capa.slot_duration ||
	    !wpa_s->nan_capa.schedule_period) {
		*dst = *src;
		return 0;
	}

	os_memset(dst, 0, sizeof(*dst));
	dst->duration = wpa_s->nan_capa.slot_duration >> 5;
	dst->period = os_ffs(wpa_s->nan_capa.schedule_period) - 7;
	dst->len = wpa_s->nan_capa.schedule_period /
		wpa_s->nan_capa.slot_duration / 8;

	if (src->duration == dst->duration && src->period == dst->period &&
	    src->offset == dst->offset && src->len == dst->len) {
		os_memcpy(dst->bitmap, src->bitmap, src->len);
		return 0;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: Convert peer time bitmap: duration=%u period=%u offset=%u len=%u",
		   src->duration, src->period, src->offset, src->len);
	return nan_tbm_convert(src, dst);
}


static int wpas_nan_set_peer_sched_chan(struct wpa_supplicant *wpa_s,
					const struct nan_peer_schedule *sched,
					int i, int j,
					struct nan_schedule_config *sched_cfg)
{
	const struct nan_map_chan *src_chan = &sched->maps[i].chans[j];
	struct nan_chan_entry chan_entry;
	struct nan_time_bitmap tbm;
	int ch_idx, k;

	if (!src_chan->committed)
		return 0;

	wpa_printf(MSG_DEBUG, "    Channel freq=%u, rx_nss=%u",
		   src_chan->chan.freq, src_chan->rx_nss);
	wpa_hexdump(MSG_DEBUG, "      committed_bitmap",
		    src_chan->tbm.bitmap, src_chan->tbm.len);

	os_memset(&chan_entry, 0, sizeof(chan_entry));
	if (nan_get_chan_entry(&src_chan->chan, &chan_entry)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to get chan entry for freq %d",
			   src_chan->chan.freq);
		return -1;
	}

	os_memset(&tbm, 0, sizeof(tbm));
	if (src_chan->tbm.len) {
		if (wpas_nan_driver_tbm(wpa_s, &src_chan->tbm, &tbm) < 0) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to convert peer time bitmap");
			return -1;
		}

		/*
		 * The driver rejects the schedule if a channel has no slot,
		 * so leave out a channel on which the peer is in none of the
		 * slots in each period of the driver
		 */
		for (k = 0; k < tbm.len && !tbm.bitmap[k]; k++)
			;
		if (k == tbm.len) {
			wpa_printf(MSG_DEBUG,
				   "NAN: No slot of the peer on %u MHz for the driver",
				   src_chan->chan.freq);
			return 1;
		}
	}

	ch_idx = sched_cfg->num_channels;
	sched_cfg->channels[ch_idx].freq = src_chan->chan.freq;
	sched_cfg->channels[ch_idx].center_freq1 = src_chan->chan.center_freq1;
	sched_cfg->channels[ch_idx].center_freq2 = src_chan->chan.center_freq2;
	sched_cfg->channels[ch_idx].bandwidth = src_chan->chan.bandwidth;
	sched_cfg->channels[ch_idx].rx_nss = src_chan->rx_nss;
	os_memcpy(sched_cfg->channels[ch_idx].chan_entry, &chan_entry,
		  sizeof(chan_entry));
	if (tbm.len)
		sched_cfg->channels[ch_idx].time_bitmap =
			wpabuf_alloc_copy(tbm.bitmap, tbm.len);

	sched_cfg->num_channels++;

	return 0;
}


static int wpas_nan_set_peer_schedule_cb(void *ctx, const u8 *nmi_addr,
					 bool new_sta, u16 cdw, u8 sequence_id,
					 u16 max_channel_switch_time,
					 const struct nan_peer_schedule *sched,
					 const struct wpabuf *ulw_elems)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct nan_peer_schedule_config peer_sched;
	bool left_out = false;
	int i, j, ret;

	wpa_printf(MSG_DEBUG, "NAN: Set peer schedule - nmi_addr=" MACSTR
		   " new_sta=%d cdw=%u seq_id=%u max_chan_switch_time=%u",
		   MAC2STR(nmi_addr), new_sta, cdw, sequence_id,
		   max_channel_switch_time);

	if (new_sta) {
		struct hostapd_sta_add_params sta_params;

		wpa_printf(MSG_DEBUG, "NAN: New NMI station");
		os_memset(&sta_params, 0, sizeof(sta_params));
		sta_params.addr = nmi_addr;
		sta_params.flags = WPA_STA_AUTHENTICATED | WPA_STA_ASSOCIATED;
		sta_params.flags_mask = sta_params.flags;
		ret = wpa_drv_sta_add(wpa_s, &sta_params);
		if (ret) {
			wpa_printf(MSG_INFO, "NAN: Failed to add NMI station");
			return ret;
		}
	}

	os_memset(&peer_sched, 0, sizeof(peer_sched));
	if (sched) {
		wpa_printf(MSG_DEBUG, "NAN: Peer schedule info:");
		wpa_printf(MSG_DEBUG, "  n_maps=%u", sched->n_maps);

		for (i = 0; i < sched->n_maps && i < MAX_NUM_NAN_MAPS; i++) {
			struct nan_schedule_config *sched_cfg =
				&peer_sched.maps[peer_sched.n_maps].sched;

			wpa_printf(MSG_DEBUG, "  Map %d: map_id=%u",
				   i, sched->maps[i].map_id);

			sched_cfg->num_channels = 0;

			for (j = 0; j < sched->maps[i].n_chans &&
				     sched_cfg->num_channels <
				     MAX_NUM_NAN_SCHEDULE_CHANNELS; j++) {
				ret = wpas_nan_set_peer_sched_chan(wpa_s, sched,
								   i, j,
								   sched_cfg);
				if (ret < 0)
					goto out;
				if (ret > 0)
					left_out = true;
			}

			/* Only add map if it has channels after filtering */
			if (sched_cfg->num_channels > 0) {
				peer_sched.maps[peer_sched.n_maps].map_id =
					sched->maps[i].map_id;
				peer_sched.n_maps++;
			}
		}

		/* None of the committed slots of the peer can be configured */
		if (left_out && !peer_sched.n_maps) {
			wpa_printf(MSG_INFO,
				   "NAN: No slot of the peer schedule for the driver");
			ret = -1;
			goto out;
		}
	}

	/* Create the station now; counter negotiation supplies its schedule
	 * later. */
	if (!sched && new_sta) {
		ret = 0;
		goto out;
	}

	ret = wpa_drv_nan_config_peer_schedule(wpa_s, nmi_addr,
					       cdw, sequence_id,
					       max_channel_switch_time,
					       ulw_elems, &peer_sched);

	/* Only print an error without returning, so we attempt to remove
	 * the STA if needed (sched == NULL)
	 */
	if (ret)
		wpa_printf(MSG_INFO, "NAN: Failed to configure peer schedule");

	if (!sched && !new_sta) {
		/* TODO: Should we maybe keep that NMI station? */
		wpa_printf(MSG_DEBUG, "NAN: Unpair NMI station before removal");
		nan_pairing_unpair_peer(wpa_s->nan, nmi_addr);

		wpa_printf(MSG_DEBUG, "NAN: Remove NMI station");
		ret = wpa_drv_sta_remove(wpa_s, nmi_addr);
		if (ret)
			wpa_printf(MSG_INFO,
				   "NAN: Failed to remove NMI station");
	}

out:
	/* Free allocated time bitmaps, also of a map that failed */
	for (i = 0; i <= peer_sched.n_maps && i < MAX_NUM_NAN_MAPS; i++) {
		struct nan_schedule_config *sched_cfg =
			&peer_sched.maps[i].sched;

		for (j = 0; j < sched_cfg->num_channels; j++) {
			wpabuf_free(sched_cfg->channels[j].time_bitmap);
			sched_cfg->channels[j].time_bitmap = NULL;
		}
	}

	return ret;
}


static void
wpas_nan_ndp_action_notif_cb(void *ctx,
			     struct nan_ndp_action_notif_params *params)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (params->is_request) {
		wpas_notify_nan_ndp_request(wpa_s, params->ndp_id.peer_nmi,
					    params->ndp_id.init_ndi,
					    params->ndp_id.id,
					    params->publish_inst_id,
					    params->ssi, params->ssi_len,
					    params->csid, params->interface_id);
	} else {
		wpas_notify_nan_ndp_counter_request(wpa_s,
						    params->ndp_id.peer_nmi,
						    params->ndp_id.init_ndi,
						    params->ndp_id.id,
						    params->ssi,
						    params->ssi_len);
	}
}


static int wpas_nan_set_ndi_keys(struct wpa_supplicant *wpa_s,
				  const u8 *ndi_addr,
				  enum nan_cipher_suite_id csid,
				  const u8 *tk, size_t tk_len)
{
	enum wpa_alg alg;
	u8 rsc[6];

	os_memset(rsc, 0, sizeof(rsc));
	switch (csid) {
	case NAN_CS_SK_CCM_128:
	case NAN_CS_PK_PASN_128:
		alg = WPA_ALG_CCMP;
		break;
	case NAN_CS_SK_GCM_256:
	case NAN_CS_PK_PASN_256:
		alg = WPA_ALG_GCMP_256;
		break;
	default:
		wpa_printf(MSG_INFO, "NAN: Unsupported CSID %d for NDI keys",
			   csid);
		return -1;
	}

	return wpa_drv_set_key(wpa_s, -1, alg, ndi_addr, 0, 1, rsc, sizeof(rsc),
			       tk, tk_len, KEY_FLAG_PAIRWISE);
}


static int wpas_nan_remove_ndi_keys(struct wpa_supplicant *wpa_s,
				    const u8 *ndi_addr)
{
	return wpa_drv_set_key(wpa_s, -1, WPA_ALG_NONE, ndi_addr, 0, 0,
			       NULL, 0, NULL, 0, KEY_FLAG_PAIRWISE);
}


static int wpas_nan_remove_ndi_gtk(struct wpa_supplicant *wpa_s, int key_id,
				   const u8 *ndi_addr)
{
	return wpa_drv_set_key(wpa_s, -1, WPA_ALG_NONE, ndi_addr, key_id, 0,
			       NULL, 0, NULL, 0, KEY_FLAG_GROUP);
}


static int wpas_nan_remove_ndi_local_gtk(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s->ndi_gtk.gtk.gtk_len)
		return 0;

	if (wpa_drv_set_key(wpa_s, -1, WPA_ALG_NONE, broadcast_ether_addr,
			    wpa_s->ndi_gtk.id, 0, NULL, 0, NULL, 0,
			    KEY_FLAG_GROUP_TX_DEFAULT)) {
		wpa_printf(MSG_INFO, "NAN: Failed to remove NDI group TX key");
		return -1;
	}

	wpa_s->ndi_gtk.id = 0;
	os_memset(&wpa_s->ndi_gtk, 0, sizeof(wpa_s->ndi_gtk));
	return 0;
}


static struct wpa_supplicant *
wpas_nan_get_ndi_iface(struct wpa_supplicant *wpa_s, const u8 *ndi_addr)
{
	struct wpa_supplicant *ndi_wpa_s;

	for (ndi_wpa_s = wpa_s->global->ifaces; ndi_wpa_s;
	     ndi_wpa_s = ndi_wpa_s->next) {
		if (ndi_wpa_s->nan_data &&
		    ether_addr_equal(ndi_wpa_s->own_addr, ndi_addr))
			return ndi_wpa_s;
	}

	return NULL;
}


static int wpas_nan_configure_nmi_sta_capa(struct wpa_supplicant *wpa_s,
					  const u8 *nmi_addr)
{
	struct hostapd_sta_add_params sta_params;
	const u8 *ie;
	u8 *elems;
	int elems_len;

	elems_len = nan_get_peer_elems(wpa_s->nan, nmi_addr, &elems);
	if (elems_len < 0) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to get peer elems for NMI station");
		return -1;
	}

	os_memset(&sta_params, 0, sizeof(sta_params));
	sta_params.addr = nmi_addr;
	sta_params.set = 1;
	sta_params.flags = WPA_STA_AUTHORIZED;
	sta_params.flags_mask = sta_params.flags;

	ie = get_ie(elems, elems_len, WLAN_EID_HT_CAP);
	if (!ie || ie[1] < sizeof(struct ieee80211_ht_capabilities)) {
		wpa_printf(MSG_INFO,
			   "NAN: No HT capabilities in peer elems for NMI station");
		return -1;
	}

	sta_params.ht_capabilities = (const void *) (ie + 2);
	ie = get_ie(elems, elems_len, WLAN_EID_VHT_CAP);
	if (ie && ie[1] >= sizeof(struct ieee80211_vht_capabilities))
		sta_params.vht_capabilities = (const void *) (ie + 2);

	ie = get_ie_ext(elems, elems_len, WLAN_EID_EXT_HE_CAPABILITIES);
	if (ie && ie[1] >= 1 + IEEE80211_HE_CAPAB_MIN_LEN) {
		sta_params.he_capab = (const void *) (ie + 3);
		sta_params.he_capab_len = ie[1] - 1;
	}

	return wpa_drv_sta_add(wpa_s, &sta_params);
}


static int wpas_nan_csid_to_wpa_alg(enum nan_cipher_suite_id csid,
				    enum wpa_alg *alg)
{
	switch (csid) {
	case NAN_CS_NONE:
		*alg = WPA_ALG_NONE;
		break;
	case NAN_CS_SK_CCM_128:
	case NAN_CS_GTK_CCMP_128:
		*alg = WPA_ALG_CCMP;
		break;
	case NAN_CS_SK_GCM_256:
	case NAN_CS_GTK_GCMP_256:
		*alg = WPA_ALG_GCMP_256;
		break;
	default:
		wpa_printf(MSG_INFO, "NAN: Unsupported CSID %d", csid);
		return -1;
	}

	return 0;
}


static int wpas_nan_set_ndi_group_keys(struct wpa_supplicant *wpa_s,
				       struct nan_ndp_connection_params *params)
{
	enum wpa_alg alg;

	/* Install the local GTK only if not already installed */
	if (!wpa_s->ndi_gtk.id && params->local_gtk && params->local_gtk->id) {
		u8 rsc[RSN_PN_LEN];

		if (wpas_nan_csid_to_wpa_alg(params->local_gtk->csid, &alg)) {
			wpa_printf(MSG_INFO,
				   "NAN: Unsupported CSID %u for local GTK",
				   params->local_gtk->csid);
			return -1;
		}

		os_memset(rsc, 0, sizeof(rsc));
		if (wpa_drv_set_key(wpa_s, -1, alg, broadcast_ether_addr,
				    params->local_gtk->id, 0, rsc, sizeof(rsc),
				    params->local_gtk->gtk.gtk,
				    params->local_gtk->gtk.gtk_len,
				    KEY_FLAG_GROUP_TX_DEFAULT)) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to set local GTK for NDI");
			return -1;
		}

		os_memcpy(&wpa_s->ndi_gtk, params->local_gtk,
			  sizeof(wpa_s->ndi_gtk));
	}

	if (params->peer_gtk && params->peer_gtk->id) {
		if (wpas_nan_csid_to_wpa_alg(params->peer_gtk->csid, &alg)) {
			wpa_printf(MSG_INFO,
				   "NAN: Unsupported CSID %u for peer GTK",
				   params->peer_gtk->csid);
			return -1;
		}

		if (wpa_drv_set_key(wpa_s, -1, alg, params->peer_ndi,
				    params->peer_gtk->id, 0,
				    params->peer_gtk_rsc, RSN_PN_LEN,
				    params->peer_gtk->gtk.gtk,
				    params->peer_gtk->gtk.gtk_len,
				    KEY_FLAG_GROUP_RX)) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to set peer GTK for NDI");
			return -1;
		}
	}

	return 0;
}


static int wpas_nan_add_ndi_sta(struct wpa_supplicant *wpa_s,
				struct nan_ndp_connection_params *params)
{
	u8 tk[WPA_TK_MAX_LEN];
	size_t tk_len;
	enum nan_cipher_suite_id csid;
	struct wpa_supplicant *ndi_wpa_s;
	struct hostapd_sta_add_params sta_params;
	const u8 *peer_nmi = params->ndp_id.peer_nmi;
	const u8 *peer_ndi = params->peer_ndi;

	ndi_wpa_s = wpas_nan_get_ndi_iface(wpa_s, params->local_ndi);
	if (!ndi_wpa_s) {
		wpa_printf(MSG_INFO,
			   "NAN: No NDI interface found for " MACSTR,
			   MAC2STR(params->local_ndi));
		return -1;
	}

	/* HT/VHT capabilities are configured per NMI station only for
	 * the first NDP. After that it is assumed that capablities are not
	 * changing.
	 */
	if (params->first_ndp &&
	    wpas_nan_configure_nmi_sta_capa(wpa_s, peer_nmi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to configure NMI station capabilities");
		return -1;
	}

	if (params->new_ndi_sta) {
		os_memset(&sta_params, 0, sizeof(sta_params));
		sta_params.addr = peer_ndi;
		sta_params.nmi_addr = peer_nmi;
		sta_params.flags = WPA_STA_AUTHENTICATED | WPA_STA_ASSOCIATED;

		/* Set MFP flag early, to prevent races until keys are installed
		 */
		if (params->install_keys)
			sta_params.flags |= WPA_STA_MFP;
		else
			sta_params.flags |= WPA_STA_AUTHORIZED;

		if (wpa_drv_sta_add(ndi_wpa_s, &sta_params)) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to add NDI station for peer "
				   MACSTR, MAC2STR(peer_ndi));
			return -1;
		}
	} else {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDI station already exists for peer " MACSTR,
			   MAC2STR(peer_ndi));
		/* Set MFP flag if keys will be installed (security upgrade) */
		if (params->install_keys &&
		    wpa_drv_sta_set_flags(ndi_wpa_s, peer_ndi, WPA_STA_MFP,
					  WPA_STA_MFP, ~0)) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to set MFP flag for peer "
				   MACSTR, MAC2STR(peer_ndi));
			return -1;
		}
	}

	wpa_printf(MSG_DEBUG, "NAN: NDI station for peer " MACSTR " %s",
		   MAC2STR(peer_ndi),
		   params->new_ndi_sta ? "added" : "already exists");

	if (!params->install_keys) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDI station %s without keys for peer " MACSTR,
			   params->new_ndi_sta ? "added" : "ready",
			   MAC2STR(peer_ndi));
		goto out_success;
	}

	if (nan_peer_get_tk(wpa_s->nan, peer_nmi, peer_ndi, params->local_ndi,
			    tk, &tk_len, &csid)) {
		wpa_printf(MSG_INFO, "NAN: Failed to get TK for NDI station");
		goto remove_sta;
	}

	if (wpas_nan_set_ndi_keys(ndi_wpa_s, peer_ndi, csid, tk, tk_len)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to set NDI keys for peer " MACSTR,
			   MAC2STR(peer_ndi));
		forced_memzero(tk, tk_len);
		goto remove_sta;
	}
	forced_memzero(tk, tk_len);

	if (wpas_nan_set_ndi_group_keys(ndi_wpa_s, params)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to set NDI group keys for peer "
			   MACSTR, MAC2STR(peer_ndi));
		wpas_nan_remove_ndi_keys(ndi_wpa_s, peer_ndi);
		goto remove_sta;
	}

	if (wpa_drv_sta_set_flags(ndi_wpa_s, peer_ndi, WPA_STA_AUTHORIZED,
				  WPA_STA_AUTHORIZED, ~0)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to set authorize for NDI station");
		wpas_nan_remove_ndi_keys(ndi_wpa_s, peer_ndi);
		if (params->peer_gtk)
			wpas_nan_remove_ndi_gtk(ndi_wpa_s, params->peer_gtk->id,
						peer_ndi);
		goto remove_sta;
	}

out_success:
	ndi_wpa_s->nan_ndi_ndp_refcount++;
	wpa_printf(MSG_DEBUG,
		   "NAN: NDP refcount incremented to %u (peer_ndi=" MACSTR
		   " peer_nmi=" MACSTR ")",
		   ndi_wpa_s->nan_ndi_ndp_refcount,
		   MAC2STR(peer_ndi), MAC2STR(peer_nmi));

	/* Set operstate UP only when the first NDP is established on this NDI
	 */
	if (ndi_wpa_s->nan_ndi_ndp_refcount == 1)
		wpa_drv_set_operstate(ndi_wpa_s, 1);

	return 0;

remove_sta:
	/*
	 * Clean up the NDI station if it was newly added for this NDP. For
	 * existing stations, we assume that the caller will tear down other
	 * NDPs with this station on failure as it may be now in some
	 * inconsistent state that is too hard to rollback here.
	 */
	if (params->new_ndi_sta)
		wpa_drv_sta_remove(ndi_wpa_s, params->peer_ndi);
	return -2;
}


static void wpas_nan_remove_ndi_sta(struct wpa_supplicant *wpa_s,
				    const u8 *local_ndi,
				    const u8 *peer_ndi,
				    bool remove_sta, int gtk_id)
{
	struct wpa_supplicant *ndi_wpa_s;

	ndi_wpa_s = wpas_nan_get_ndi_iface(wpa_s, local_ndi);
	if (!ndi_wpa_s) {
		wpa_printf(MSG_INFO,
			   "NAN: No NDI interface found for " MACSTR,
			   MAC2STR(local_ndi));
		return;
	}

	if (!ndi_wpa_s->nan_ndi_ndp_refcount)
		return;

	ndi_wpa_s->nan_ndi_ndp_refcount--;
	wpa_printf(MSG_DEBUG, "NAN: NDP refcount decremented to %u (peer_ndi="
		   MACSTR ")", ndi_wpa_s->nan_ndi_ndp_refcount,
		   MAC2STR(peer_ndi));

	/* Only remove the NDI station if no other NDP is using the same
	 * peer NDI address
	 */
	if (remove_sta) {
		if (wpa_drv_sta_set_flags(ndi_wpa_s, peer_ndi,
					  WPA_STA_AUTHORIZED, 0,
					  ~WPA_STA_AUTHORIZED))
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to clear authorized flag for NDI station");

		wpas_nan_remove_ndi_keys(ndi_wpa_s, peer_ndi);
		if (gtk_id)
			wpas_nan_remove_ndi_gtk(ndi_wpa_s, gtk_id, peer_ndi);
		wpa_drv_sta_remove(ndi_wpa_s, peer_ndi);
	}

	/* Remove the local GTK and set operstate DORMANT only when the last NDP
	 * is removed from this NDI
	 */
	if (!ndi_wpa_s->nan_ndi_ndp_refcount) {
		wpas_nan_remove_ndi_local_gtk(ndi_wpa_s);
		wpa_drv_set_operstate(ndi_wpa_s, 0);
	}
}


static int wpas_nan_ndp_rekey_keys(struct wpa_supplicant *wpa_s,
				   struct nan_ndp_connection_params *params)
{
	struct wpa_supplicant *ndi_wpa_s;
	enum nan_cipher_suite_id csid;
	u8 tk[WPA_TK_MAX_LEN];
	size_t tk_len;
	int ret;

	ndi_wpa_s = wpas_nan_get_ndi_iface(wpa_s, params->local_ndi);
	if (!ndi_wpa_s || !params->install_keys ||
	    nan_peer_get_tk(wpa_s->nan, params->ndp_id.peer_nmi,
			    params->peer_ndi, params->local_ndi, tk, &tk_len,
			    &csid)) {
		wpa_printf(MSG_INFO, "NAN: No new ND-TK for NDI station "
			   MACSTR, MAC2STR(params->peer_ndi));
		return -1;
	}

	/* The NDI station and the NDP continue; replace the pairwise key */
	ret = wpas_nan_set_ndi_keys(ndi_wpa_s, params->peer_ndi, csid, tk,
				    tk_len);
	forced_memzero(tk, tk_len);
	if (ret)
		wpa_printf(MSG_INFO, "NAN: Failed to install new ND-TK for "
			   MACSTR, MAC2STR(params->peer_ndi));
	return ret;
}


/* Build Generic Service Protocol sub-attributes for a Service Info TLV */
static size_t wpas_nan_build_gsp_ssi(u8 trans_proto, u16 trans_port,
				     const char *service_name,
				     u8 *out, size_t out_len)
{
	u8 *p = out;
	u8 *end = out + out_len;

	if (!trans_port && !trans_proto && !service_name)
		return 0;

	if (trans_port && end - p >= 5) {
		*p++ = NAN_GSP_SUBATTR_TRANS_PORT;
		WPA_PUT_LE16(p, 2);
		p += 2;
		WPA_PUT_LE16(p, trans_port);
		p += 2;
	}

	if (trans_proto && end - p >= 4) {
		*p++ = NAN_GSP_SUBATTR_TRANS_PROTO;
		WPA_PUT_LE16(p, 1);
		p += 2;
		*p++ = trans_proto;
	}

	if (service_name) {
		size_t name_len;

		name_len = os_strlen(service_name);
		if (name_len > 255)
			name_len = 255;
		if (name_len > 0 && (size_t) (end - p) >= 3 + name_len) {
			*p++ = NAN_GSP_SUBATTR_SERVICE_NAME;
			WPA_PUT_LE16(p, name_len);
			p += 2;
			os_memcpy(p, service_name, name_len);
			p += name_len;
		}
	}

	return p - out;
}


/* Parse Generic Service Protocol sub-attributes from a Service Info TLV */
static void wpas_nan_parse_gsp_ssi(const u8 *ssi, size_t ssi_len,
				   u8 *trans_proto, u16 *trans_port,
				   char *service_name, size_t service_name_len)
{
	const u8 *pos = ssi;
	const u8 *end = ssi + ssi_len;

	*trans_proto = 0;
	*trans_port = 0;
	if (service_name && service_name_len)
		service_name[0] = '\0';

	while (end - pos >= 3) {
		u8 id = pos[0];
		u16 len = WPA_GET_LE16(pos + 1);

		pos += 3;
		if (len > end - pos)
			break;

		switch (id) {
		case NAN_GSP_SUBATTR_TRANS_PORT:
			if (len == 2)
				*trans_port = WPA_GET_LE16(pos);
			break;
		case NAN_GSP_SUBATTR_TRANS_PROTO:
			if (len == 1)
				*trans_proto = pos[0];
			break;
		case NAN_GSP_SUBATTR_SERVICE_NAME:
			if (service_name && service_name_len > 0) {
				size_t copy = len < service_name_len - 1 ?
					len : service_name_len - 1;

				os_memcpy(service_name, pos, copy);
				service_name[copy] = '\0';
			}
			break;
		}

		pos += len;
	}
}


static int wpas_nan_get_ndc_map_id(struct wpa_supplicant *wpa_s, int freq);

static void wpas_nan_store_peer_ndc(struct wpa_supplicant *wpa_s,
				    const u8 *peer_nmi)
{
	struct nan_peer_schedule peer_sched;
	u8 ndc_id[ETH_ALEN];
	u8 map_id;
	int freq, local_map_id;

	if (wpa_s->nan_ndc.valid) {
		wpa_printf(MSG_DEBUG,
			   "NAN: An NDC is already established. Keep using it");
		return;
	}

	if (nan_peer_get_schedule_info(wpa_s->nan, peer_nmi, &peer_sched))
		return;

	for (map_id = 0; map_id < peer_sched.n_maps; map_id++) {
		if (!peer_sched.maps[map_id].ndc.len)
			continue;

		freq = nan_get_peer_ndc_freq(&peer_sched, map_id);
		if (freq < 0)
			continue;

		local_map_id = wpas_nan_get_ndc_map_id(wpa_s, freq);
		if (local_map_id < 0)
			continue;

		/* Without the ID the NDC can't be proposed to other peers */
		if (nan_peer_get_ndc_id(wpa_s->nan, peer_nmi, ndc_id)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to get established NDC ID");
			return;
		}

		os_memset(&wpa_s->nan_ndc, 0, sizeof(wpa_s->nan_ndc));
		os_memcpy(wpa_s->nan_ndc.id, ndc_id, ETH_ALEN);
		wpa_s->nan_ndc.map_id = local_map_id;
		wpa_s->nan_ndc.freq = freq;
		os_memcpy(&wpa_s->nan_ndc.tbm, &peer_sched.maps[map_id].ndc,
			  sizeof(wpa_s->nan_ndc.tbm));
		wpa_s->nan_ndc.valid = true;

		wpa_printf(MSG_DEBUG,
			   "NAN: Established single NDC: id=" MACSTR
			   " map_id=%u freq=%d MHz",
			   MAC2STR(wpa_s->nan_ndc.id), local_map_id, freq);
		return;
	}

	/*
	 * We may have selected this NDC ourselves, or taken it over from the
	 * NDL of another peer; just confirm it now
	 */
	if (is_zero_ether_addr(wpa_s->nan_ndc.id) ||
	    nan_peer_get_ndc_id(wpa_s->nan, peer_nmi, ndc_id) ||
	    !ether_addr_equal(ndc_id, wpa_s->nan_ndc.id)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: No NDC found for connected peer " MACSTR,
			   MAC2STR(peer_nmi));
		return;
	}

	wpa_s->nan_ndc.valid = true;

	wpa_printf(MSG_DEBUG,
		   "NAN: Established single NDC (locally selected): id="
		   MACSTR " map_id=%u freq=%d MHz",
		   MAC2STR(wpa_s->nan_ndc.id), wpa_s->nan_ndc.map_id,
		   wpa_s->nan_ndc.freq);
}


static int wpas_nan_ndp_connected_cb(void *ctx,
				     struct nan_ndp_connection_params *params)
{
	struct wpa_supplicant *wpa_s = ctx;
	u8 peer_trans_proto = 0;
	u16 peer_trans_port = 0;
	int ret;

	if (params->nd_tk_rekey)
		return wpas_nan_ndp_rekey_keys(wpa_s, params);

	ret = wpas_nan_add_ndi_sta(wpa_s, params);
	if (ret) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to add NDI station for NDP connection");
		return ret;
	}

	/* Report the peer transport parameters from Generic Service Info */
	if (params->ssi_wfa_generic && params->ssi && params->ssi_len > 0)
		wpas_nan_parse_gsp_ssi(params->ssi, params->ssi_len,
				       &peer_trans_proto, &peer_trans_port,
				       NULL, 0);

	wpas_notify_nan_ndp_connected(wpa_s, params->ndp_id.peer_nmi,
				      params->ndp_id.id,
				      params->local_ndi, params->peer_ndi,
				      params->ssi, params->ssi_len,
				      params->interface_id,
				      peer_trans_proto, peer_trans_port);

	wpas_nan_store_peer_ndc(wpa_s, params->ndp_id.peer_nmi);
	wpas_nan_schedule_non_evac_update(wpa_s);

	return 0;
}


static void wpas_nan_ndp_disconnected_cb(void *ctx, struct nan_ndp_id *ndp_id,
					 const u8 *local_ndi,
					 const u8 *peer_ndi,
					 enum nan_reason reason,
					 bool locally_generated,
					 bool remove_sta,
					 bool failure, u8 gtk_id)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_nan_remove_ndi_sta(wpa_s, local_ndi, peer_ndi, remove_sta, gtk_id);
	wpas_notify_nan_ndp_disconnected(wpa_s, ndp_id->peer_nmi,
					 ndp_id->id, local_ndi, peer_ndi,
					 reason, locally_generated, failure);

	if (!nan_has_active_ndp(wpa_s->nan))
		wpas_nan_release_ndc(wpa_s);
	wpas_nan_schedule_non_evac_update(wpa_s);
}


static int wpas_nan_send_naf_cb(void *ctx, const u8 *dst, const u8 *src,
				const u8 *cluster_id, struct wpabuf *buf)
{
	struct wpa_supplicant *wpa_s = ctx;
	const u8 *a2;
	int ret;

	a2 = src ? src : wpa_s->own_addr;

	if (src && !ether_addr_equal(src, wpa_s->own_addr)) {
		wpa_printf(MSG_DEBUG, "NAN: Use NDI interface for sending NAF");

		wpa_s = wpas_nan_get_ndi_iface(wpa_s, src);
		if (!wpa_s) {
			wpa_printf(MSG_DEBUG,
				   "NAN: No NDI interface found for address "
				   MACSTR, MAC2STR(src));
			wpa_s = ctx;
		}
	}

	wpa_printf(MSG_DEBUG, "NAN: Send NAF - dst=" MACSTR " src=" MACSTR
		   " cluster_id=" MACSTR, MAC2STR(dst), MAC2STR(a2),
		   MAC2STR(cluster_id));

	ret = wpa_drv_send_action(wpa_s, 0, 0, dst, a2, cluster_id,
				  wpabuf_head(buf), wpabuf_len(buf), 1);
	if (ret)
		wpa_printf(MSG_DEBUG,
			  "NAN: Failed to send sync Action frame (%d)", ret);
	return ret;
}


static int nan_chan_info_cmp(const void *a, const void *b)
{
	const struct nan_channel_info *chan_a = a;
	const struct nan_channel_info *chan_b = b;
	int ret;

	ret = chan_b->pref - chan_a->pref;
	if (ret)
		return ret;

	return os_memcmp(&chan_a->tbm, &chan_b->tbm, sizeof(chan_a->tbm));
}


static int wpas_nan_get_chans_cb(void *ctx, u8 map_id,
				 struct nan_channels *chans)
{
	struct wpa_supplicant *wpa_s = ctx;
	int *shared_freqs = NULL;
	struct nan_channel_info *chan_list = NULL;
	unsigned int chan_count = 0;
	unsigned int chan_capacity = 0;
	int op;

	wpa_printf(MSG_DEBUG, "NAN: Get channels - map_id=%u", map_id);

	/* Check if override is configured */
	if (wpa_s->nan_override_potential_avail.n_chans > 0) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Using override potential availability (%u channels)",
			   wpa_s->nan_override_potential_avail.n_chans);

		chans->n_chans = wpa_s->nan_override_potential_avail.n_chans;
		chans->chans = os_memdup(
			wpa_s->nan_override_potential_avail.chans,
			wpa_s->nan_override_potential_avail.n_chans *
			sizeof(struct nan_channel_info));
		if (!chans->chans) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to allocate memory for override channels");
			chans->n_chans = 0;
			return -1;
		}

		return 0;
	}

	/* Allocate one extra element so it will be 0 terminated int_array */
	shared_freqs = os_calloc(wpa_s->num_multichan_concurrent + 1,
				 sizeof(int));
	if (!shared_freqs) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to allocate memory for shared freqs");
		goto fail;
	}

	if (get_shared_radio_freqs(wpa_s, shared_freqs,
				   wpa_s->num_multichan_concurrent,
				   false) < 0) {
		wpa_printf(MSG_DEBUG, "NAN: Failed to get shared radio freqs");
		goto fail;
	}

	/* Iterate through global operating classes */
	for (op = 0; global_op_class[op].op_class; op++) {
		const struct oper_class_map *o = &global_op_class[op];
		int c;

		 /* Don't support 80+, 6 GHz, etc. yet */
		if (o->op_class > 129)
			continue;

		/* Iterate through channels in this operating class */
		for (c = o->min_chan; c <= o->max_chan; c += o->inc) {
			int freq;
			u8 center;
			u8 pref;

			/* Don't support 40 MHz channels on 2.4 GHz band */
			if (o->mode == HOSTAPD_MODE_IEEE80211G && o->bw != BW20)
				continue;

			if (!wpas_nan_valid_chan(wpa_s, o->mode, c, o->bw,
						 o->op_class, &center))
				continue;

			freq = ieee80211_chan_to_freq(NULL, o->op_class, c);
			if (freq < 0)
				continue;

			/* Determine preference based on shared frequencies */
			if (int_array_includes(shared_freqs, freq))
				pref = 3;
			else
				pref = 1;

			/* Expand channel list if needed */
			if (chan_count >= chan_capacity) {
				unsigned int new_capacity = chan_capacity ?
					chan_capacity * 2 : 16;
				struct nan_channel_info *new_list;

				new_list = os_realloc_array(
					chan_list, new_capacity,
					sizeof(struct nan_channel_info));
				if (!new_list) {
					wpa_printf(MSG_INFO,
						   "NAN: Failed to expand channel list");
					goto fail;
				}
				chan_list = new_list;
				chan_capacity = new_capacity;
			}

			/* Add channel to list */
			os_memset(&chan_list[chan_count], 0,
				  sizeof(chan_list[chan_count]));
			chan_list[chan_count].op_class = o->op_class;
			chan_list[chan_count].channel =
				o->bw == BW80 || o->bw == BW160 ? center : c;
			chan_list[chan_count].pref = pref;
			chan_count++;
		}
	}

	/* Sort channels by preference (higher preference first) */
	if (chan_count > 1)
		qsort(chan_list, chan_count, sizeof(struct nan_channel_info),
		      nan_chan_info_cmp);

	chans->n_chans = chan_count;
	chans->chans = chan_list;

	os_free(shared_freqs);

	wpa_printf(MSG_DEBUG, "NAN: Get channels completed - found %u channels",
		   chan_count);
	return 0;

fail:
	os_free(shared_freqs);
	os_free(chan_list);
	chans->n_chans = 0;
	chans->chans = NULL;
	return -1;
}


static bool wpas_nan_is_valid_publish_id_cb(void *ctx, u8 instance_id,
					    u8 *service_id)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpa_printf(MSG_DEBUG, "NAN: Check valid publish ID - instance_id=%u",
		   instance_id);

	return nan_de_is_valid_instance_id(wpa_s->nan_de, instance_id, true,
					   service_id);
}


static void wpas_nan_bootstrap_request_cb(void *ctx, const u8 *peer_nmi,
					  u16 pbm, int handle,
					  u8 requestor_instance_id,
					  const char *locale,
					  const char *vendor_name,
					  const char *model_name,
					  const char *pairing_name)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_bootstrap_request(wpa_s, peer_nmi, pbm, handle,
					  requestor_instance_id, locale,
					  vendor_name, model_name,
					  pairing_name);
}


static void wpas_nan_bootstrap_completed_cb(void *ctx, const u8 *peer_nmi,
					    u16 pbm, bool success,
					    u8 reason_code, int handle,
					    u8 requestor_instance_id)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (success)
		wpas_notify_nan_bootstrap_success(wpa_s, peer_nmi, pbm, handle,
						  requestor_instance_id);
	else
		wpas_notify_nan_bootstrap_failure(wpa_s, peer_nmi, pbm,
						  reason_code, handle,
						  requestor_instance_id);
}


static void wpas_nan_schedule_changed_cb(void *ctx, const u8 *peer_nmi)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_schedule_changed(wpa_s, peer_nmi);
}


static void
wpas_nan_schedule_negotiation_done_cb(void *ctx, const u8 *peer_nmi,
				      bool initiator,
				      enum nan_sched_nego_result result,
				      enum nan_reason reason)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_sched_nego_done(wpa_s, peer_nmi, initiator, result,
					reason);

	/* An accepted proposal can change the Immutable Schedules */
	if (result == NAN_SCHED_NEGO_ACCEPTED)
		wpas_nan_schedule_non_evac_update(wpa_s);
}


static int wpas_nan_transmit_followup_cb(void *ctx, const u8 *peer_nmi,
					 const struct wpabuf *attrs, int handle,
					 u8 req_instance_id,
					 unsigned int peer_freq)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s->nan_de)
		return -1;
	wpa_printf(MSG_DEBUG,
		   "NAN: Sending follow-up frame (peer_freq=%u)", peer_freq);

#ifdef CONFIG_NAN
	nan_setup_transient_peer(wpa_s->nan, peer_nmi);
#endif /* CONFIG_NAN */
	return nan_de_transmit(wpa_s->nan_de, handle, NULL, NULL,
			       peer_nmi, req_instance_id, attrs, NULL,
			       peer_freq);
}


static u16 wpas_nan_get_service_bootstrap_methods(void *ctx, int handle)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s->nan_de)
		return 0;

	return nan_de_get_service_bootstrap_methods(wpa_s->nan_de, handle);
}


static const int * wpas_nan_get_service_cipher_suites(void *ctx, int handle)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s->nan_de)
		return NULL;

	return nan_de_get_cipher_suites_list(wpa_s->nan_de, handle);
}


static int wpas_nan_get_pbea_info(void *ctx, int handle, u16 *extended_pbm,
				  const u8 **pairing_setup_info,
				  u16 *pairing_setup_info_len)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s->nan_de)
		return -1;

	return nan_de_get_pbea_info(wpa_s->nan_de, handle, extended_pbm,
				    pairing_setup_info, pairing_setup_info_len);
}


#ifdef CONFIG_PASN

static int wpas_nan_pasn_send_cb(void *ctx, const u8 *data, size_t data_len,
				 unsigned int freq)
{
	struct wpa_supplicant *wpa_s = ctx;

	return wpa_drv_send_mlme(wpa_s, data, data_len, 0, freq, 0);
}


/*
 * wpas_nan_install_nm_tk_cb - Install the NM-TK in the driver
 *
 * Called by the NAN pairing layer before PASN M2 (responder) or M3 (initiator)
 * is transmitted. The PTK is already derived at this point (pasn_derive_keys()
 * has run), so the driver can set up the pairwise key entry before the peer
 * sends protected NAN management frames (e.g., encrypted NIK follow-up). Some
 * firmware require the key to be present before they will accept subsequent
 * NAN management frames from the peer.
 *
 * Non-cluster pairing does not require a driver key entry. The caller decides
 * whether a driver failure is fatal for the current handshake.
 */
static int wpas_nan_install_nm_tk_cb(void *ctx, const u8 *peer_addr,
				     int cipher, const u8 *tk, size_t tk_len)
{
	struct wpa_supplicant *wpa_s = ctx;
	enum wpa_alg alg;
	u8 seq[6];

	if (nan_peer_no_shared_cluster(wpa_s->nan, peer_addr)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Skip NM-TK driver install for peer "
			   MACSTR, MAC2STR(peer_addr));
		return 0;
	}

	/* A NULL tk signals key removal after a failed early install. */
	if (!tk || !tk_len) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Remove NM-TK from the driver for peer " MACSTR,
			   MAC2STR(peer_addr));
		wpa_drv_set_key(wpa_s, -1, WPA_ALG_NONE, peer_addr, 0, 0,
				NULL, 0, NULL, 0, KEY_FLAG_PAIRWISE);
		return 0;
	}

	alg = cipher == WPA_CIPHER_CCMP ? WPA_ALG_CCMP : WPA_ALG_GCMP_256;
	os_memset(seq, 0, sizeof(seq));

	if (wpa_drv_set_key(wpa_s, -1, alg, peer_addr, 0, 1,
			    seq, sizeof(seq), tk, tk_len,
			    KEY_FLAG_PAIRWISE_RX_TX)) {
		wpa_printf(MSG_DEBUG, "NAN: Failed to install NM-TK for peer "
			   MACSTR, MAC2STR(peer_addr));
		return -1;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: NM-TK installed before PASN TX for peer " MACSTR,
		   MAC2STR(peer_addr));
	return 0;
}


static int wpas_nan_pasn_auth_status_cb(void *ctx, const u8 *peer_addr,
					int akmp, int cipher, u16 status,
					struct wpa_ptk *ptk, const u8 *nd_pmk,
					const char *psi_locale,
					const char *psi_vendor_name,
					const char *psi_model_name,
					const char *psi_pairing_name)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (status == WLAN_STATUS_SUCCESS) {
		if (!ptk) {
			wpa_printf(MSG_DEBUG,
				   "NAN: No PTK provided after pairing with peer "
				   MACSTR, MAC2STR(peer_addr));
			return -1;
		}

		if (!nan_peer_nm_tk_installed(wpa_s->nan, peer_addr) &&
		    wpas_nan_install_nm_tk_cb(wpa_s, peer_addr,
					      cipher, ptk->tk,
					      ptk->tk_len) < 0)
			return -1;

		nan_peer_store_pairing_tk(wpa_s->nan, peer_addr,
					  ptk->tk, ptk->tk_len);
		nan_pairing_store_sae_pmkid(wpa_s->nan, peer_addr);
	}

	wpas_notify_nan_pairing_status(wpa_s, peer_addr, akmp, cipher,
				       status, nd_pmk, psi_locale,
				       psi_vendor_name, psi_model_name,
				       psi_pairing_name);

	return 0;
}


static int wpas_nan_update_pairing_credentials_cb(void *ctx, const u8 *nik,
						  size_t nik_len,
						  int cipher_ver,
						  int nik_lifetime, int akmp,
						  const u8 *npk, size_t npk_len)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct wpa_dev_ik *ik;

	if (!nik || cipher_ver != NAN_NIRA_CIPHER_VER_128 ||
	    nik_len != NAN_NIK_LEN || !npk || !npk_len) {
		wpa_printf(MSG_DEBUG, "NAN: Invalid NIK/NPK parameters");
		return -1;
	}

	wpa_hexdump_key(MSG_DEBUG, "NAN: Received NIK", nik, nik_len);
	wpa_printf(MSG_DEBUG, "NAN: NIK lifetime=%d cipher_ver=%d",
		   nik_lifetime, cipher_ver);

	/* Check if an identity with the same NIK already exists */
	for (ik = wpa_s->conf->identity; ik; ik = ik->next) {
		if (nik_len == wpabuf_len(ik->dik) &&
		    os_memcmp(nik, wpabuf_head(ik->dik), nik_len) == 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Remove previous device identity entry for matching NIK");
			wpa_config_remove_identity(wpa_s->conf, ik->id);
			break;
		}
	}

	/* Create a new device identity entry */
	wpa_printf(MSG_DEBUG,
		   "NAN: Create a new device identity entry for NIK");
	ik = wpa_config_add_identity(wpa_s->conf);
	if (!ik) {
		wpa_printf(MSG_INFO, "NAN: Failed to allocate identity");
		return -1;
	}

	/* Store the NIK as the DIK */
	ik->dik = wpabuf_alloc_copy(nik, nik_len);
	if (!ik->dik)
		goto fail;

	/* Store the NPK as the PMK */
	ik->pmk = wpabuf_alloc_copy(npk, npk_len);
	if (!ik->pmk)
		goto fail;

	/* Store cipher version and AKMP */
	ik->dik_cipher = cipher_ver;
	ik->akmp = akmp;

	wpa_printf(MSG_INFO, "NAN: Stored NIK as device identity (id=%d)",
		   ik->id);

	/* Notify control interface about received NIK */
	wpas_notify_nan_nik_received(wpa_s, nik, nik_len, cipher_ver, akmp,
				     npk, npk_len, nik_lifetime, ik->id);

	return ik->id;

fail:
	wpa_printf(MSG_INFO, "NAN: Failed to store NIK as device identity");
	wpa_config_remove_identity(wpa_s->conf, ik->id);
	return -1;
}


const struct wpa_dev_ik *
wpas_nan_find_ik_by_nonce_tag(struct wpa_supplicant *wpa_s, const u8 *peer_nmi,
			      const u8 *nonce, const u8 *tag)
{
	struct wpa_dev_ik *ik;
	struct wpabuf *derived_tag;

	if (!nonce || !tag) {
		wpa_printf(MSG_DEBUG, "NAN: Invalid nonce or tag");
		return NULL;
	}

	wpa_printf(MSG_DEBUG, "NAN: Looking up device identity");
	wpa_hexdump(MSG_DEBUG, "NAN: NIRA nonce", nonce, NAN_NIRA_NONCE_LEN);
	wpa_hexdump(MSG_DEBUG, "NAN: NIRA tag", tag, NAN_NIRA_TAG_LEN);

	/* Iterate over all saved NIKs (stored as device identities) */
	for (ik = wpa_s->conf->identity; ik; ik = ik->next) {
		/* The device identities saved in the interface configuration
		 * are not checked to match NIK length and to have a PMK.
		 * Although other identities are not expected since this is the
		 * NAN management interface, verify that the DIK matches NIK
		 * length, that a PMK is stored, and the stored AKMP is valid
		 * for NAN pairing.
		 */
		if (!ik->dik || wpabuf_len(ik->dik) != NAN_NIK_LEN ||
		    !ik->pmk ||
		    (ik->akmp != WPA_KEY_MGMT_SAE &&
		     ik->akmp != WPA_KEY_MGMT_PASN))
			continue;

		/* Derive tag from this NIK */
		derived_tag =
			nan_crypto_derive_nira_tag(wpabuf_head_u8(ik->dik),
						   NAN_NIK_LEN, peer_nmi,
						   nonce);
		if (!derived_tag)
			continue;

		/* Compare derived tag with received tag */
		if (os_memcmp(wpabuf_head(derived_tag), tag,
			      NAN_NIRA_TAG_LEN) != 0) {
			wpabuf_free(derived_tag);
			continue;
		}

		wpa_printf(MSG_DEBUG,
			   "NAN: NIRA validation succeeded with NIK id=%d",
			   ik->id);
		wpabuf_free(derived_tag);
		return ik;
	}

	return NULL;
}


static const struct wpabuf * wpas_nan_get_npk_akmp_cb(void *ctx,
						      const u8 *peer_nmi,
						      const u8 *nonce,
						      const u8 *tag, int *akmp)
{
	struct wpa_supplicant *wpa_s = ctx;
	const struct wpa_dev_ik *ik;

	if (!akmp) {
		wpa_printf(MSG_DEBUG, "NAN: Invalid akmp pointer");
		return NULL;
	}

	ik = wpas_nan_find_ik_by_nonce_tag(wpa_s, peer_nmi, nonce, tag);
	if (ik) {
		*akmp = ik->akmp;
		wpa_printf(MSG_DEBUG, "NAN: Found NPK for NIK id=%d, akmp=%d",
			   ik->id, *akmp);
		return ik->pmk;
	}

	wpa_printf(MSG_DEBUG, "NAN: No matching NIK found");
	return NULL;
}


static void wpas_nan_delete_npk_cb(void *ctx, const u8 *peer_nmi,
				   const u8 *nik)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct wpa_dev_ik *ik;

	for (ik = wpa_s->conf->identity; ik; ik = ik->next) {
		if (ik->dik && wpabuf_len(ik->dik) == NAN_NIK_LEN &&
		    os_memcmp(wpabuf_head(ik->dik), nik, NAN_NIK_LEN) == 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Remove device identity id=%d of peer "
				   MACSTR, ik->id, MAC2STR(peer_nmi));
			wpa_config_remove_identity(wpa_s->conf, ik->id);
			return;
		}
	}

	wpa_printf(MSG_DEBUG, "NAN: No device identity for peer " MACSTR,
		   MAC2STR(peer_nmi));
}


static void wpas_nan_cm_terminated_cb(void *ctx, const u8 *peer_nmi,
				      enum nan_cm_sa type,
				      const u8 *init_ndi, const u8 *resp_ndi,
				      bool locally_generated)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_cm_terminated(wpa_s, peer_nmi, type, init_ndi,
				      resp_ndi, locally_generated);
}


static int wpas_nan_set_ndp_schedule(struct wpa_supplicant *wpa_s,
				     struct nan_ndp_params *ndp);

static int wpas_nan_get_ndp_schedule_cb(void *ctx,
					struct nan_ndp_params *params)
{
	return wpas_nan_set_ndp_schedule(ctx, params);
}


static void wpas_nan_cm_nd_tk_rekeyed_cb(void *ctx, const u8 *peer_nmi,
					 u8 ndp_id, const u8 *init_ndi,
					 const u8 *resp_ndi)
{
	wpas_notify_nan_cm_nd_tk_rekeyed(ctx, peer_nmi, ndp_id, init_ndi,
					 resp_ndi);
}


static void wpas_nan_pkr_updated_cb(void *ctx, const u8 *peer_nmi,
				    const u8 *iik, bool revoked)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_pkr_update(wpa_s, peer_nmi, iik, revoked);
}


static void
wpas_nan_pasn_pairing_request_cb(void *ctx, const u8 *peer_nmi, u8 csid,
				 u8 instance_id,
				 const struct wpa_ie_data *rsn_data)
{
	struct wpa_supplicant *wpa_s = ctx;
	const struct nan_pairing_cfg *pairing_cfg;
	const u8 *nonce = NULL;
	const u8 *tag = NULL;

	pairing_cfg = nan_peer_get_pairing_cfg(wpa_s->nan, peer_nmi,
					       &nonce, &tag);
	if (!pairing_cfg) {
		wpa_printf(MSG_DEBUG,
			   "NAN: No pairing config found for peer " MACSTR,
			   MAC2STR(peer_nmi));
		return;
	}

	wpas_notify_nan_pairing_request(wpa_s, peer_nmi, csid, instance_id,
					rsn_data->key_mgmt,
					!!rsn_data->num_pmkid,
					nonce, tag);
}

#endif /* CONFIG_PASN */


static int wpas_nan_set_group_key_cb(void *ctx, enum wpa_alg alg,
				     const u8 *addr, int key_idx, const u8 *seq,
				     const u8 *key, size_t key_len,
				     enum key_flag key_flags)
{
	struct wpa_supplicant *wpa_s = ctx;

	return wpa_drv_set_key(wpa_s, -1, alg, addr, key_idx, 0,
			       seq, RSN_PN_LEN, key, key_len, key_flags);
}


static int wpas_nan_get_seqnum_cb(void *ctx, int key_idx, u8 *seq,
				  const u8 *ndi_addr)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (ndi_addr) {
		wpa_s = wpas_nan_get_ndi_iface(wpa_s, ndi_addr);
		if (!wpa_s) {
			wpa_printf(MSG_DEBUG,
				   "NAN: No NDI interface found for address "
				   MACSTR, MAC2STR(ndi_addr));
			return -1;
		}

		/* If the NDI GTK is not installed yet, RSC is 0 */
		if (!wpa_s->ndi_gtk.id) {
			os_memset(seq, 0, WPA_KEY_RSC_LEN);
			return 0;
		}
	}

	return wpa_drv_get_seqnum(wpa_s, NULL, key_idx, seq);
}


static int wpas_nan_get_peer_inactivity(void *ctx, const u8 *local_ndi,
					const u8 *peer_ndi)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpa_s = wpas_nan_get_ndi_iface(wpa_s, local_ndi);
	if (!wpa_s) {
		wpa_printf(MSG_DEBUG,
			   "NAN: No NDI interface found for address " MACSTR,
			   MAC2STR(local_ndi));
		return -1;
	}

	return wpa_drv_get_inact_sec(wpa_s, peer_ndi);
}


/*
 * Wi-Fi Generational Info of the Device Capability Extension attribute
 * (Wi-Fi Aware R5 draft v0.0.16, Table 173, b12-b15) from the NAN PHY
 * capabilities reported by the driver.
 */
static u8 wpas_nan_wifi_gen(struct wpa_supplicant *wpa_s)
{
	if (wpa_s->nan_capa.he_valid)
		return 6;
	if (wpa_s->nan_capa.vht_valid)
		return 5;
	if (wpa_s->nan_capa.ht_capab)
		return 4;
	return 0;
}


/*
 * Connection Management capabilities of the Device Capability Extension
 * attribute (Wi-Fi Aware R5 draft v0.0.16, Table 173) that are supported by
 * the implementation. The procedures are used with paired peers and need
 * NAFs, which can be sent only when the driver supports NDPs.
 */
static u8 wpas_nan_cm_capa(struct wpa_supplicant *wpa_s)
{
#ifdef CONFIG_PASN
	if (wpa_s->nan_capa.drv_flags & WPA_DRIVER_FLAGS_NAN_SUPPORT_NDP)
		return NAN_DEV_CAPA_EXT_INFO_2_CM_MASK;
#endif /* CONFIG_PASN */
	return 0;
}


int wpas_nan_init(struct wpa_supplicant *wpa_s)
{
	struct nan_config nan;
	size_t max_mmpdu_len, followup_overhead;

	if (wpa_s->nan)
		return 0;

	if (!(wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_SUPPORT_NAN)) {
		wpa_printf(MSG_DEBUG, "NAN: NAN is not supported");
		return -1;
	}

	/* Sync config capability is only required for cluster management. */
	if (wpa_s->nan_mgmt &&
	    !(wpa_s->nan_capa.drv_flags &
	      WPA_DRIVER_FLAGS_NAN_SUPPORT_SYNC_CONFIG)) {
		wpa_printf(MSG_DEBUG, "NAN: NAN sync config not supported");
		return -1;
	}

	os_memset(&nan, 0, sizeof(nan));
	nan.cb_ctx = wpa_s;
	os_memcpy(nan.nmi_addr, wpa_s->own_addr, ETH_ALEN);

	nan.start = wpas_nan_start_cb;
	nan.stop = wpas_nan_stop_cb;
	nan.update_config = wpas_nan_update_config_cb;

#ifdef CONFIG_PASN
	/* Pairing callbacks are registered for all interfaces */
	wpa_printf(MSG_DEBUG, "NAN: Pairing support enabled");
	nan.send_pasn = wpas_nan_pasn_send_cb;
	nan.pairing_result_cb = wpas_nan_pasn_auth_status_cb;
	nan.install_nm_tk = wpas_nan_install_nm_tk_cb;
	nan.update_pairing_credentials = wpas_nan_update_pairing_credentials_cb;
	nan.get_npk_akmp = wpas_nan_get_npk_akmp_cb;
	nan.delete_npk = wpas_nan_delete_npk_cb;
	nan.cm_terminated = wpas_nan_cm_terminated_cb;
	nan.get_ndp_schedule = wpas_nan_get_ndp_schedule_cb;
	nan.cm_nd_tk_rekeyed = wpas_nan_cm_nd_tk_rekeyed_cb;
	nan.pkr_updated = wpas_nan_pkr_updated_cb;
	nan.pairing_request = wpas_nan_pasn_pairing_request_cb;
	nan.pairing_cfg.pairing_setup = true;
	nan.pairing_cfg.npk_caching = true;
	nan.pairing_cfg.pairing_verification = true;
	nan.pairing_cfg.cipher_suites = NAN_PAIRING_PASN_128 |
		NAN_PAIRING_PASN_256;
#endif /* CONFIG_PASN */

	/* NDP and bootstrapping enabled */
	if (wpa_s->nan_capa.drv_flags & WPA_DRIVER_FLAGS_NAN_SUPPORT_NDP) {
		wpa_printf(MSG_DEBUG, "NAN: NDP support enabled");

		nan.ndp_action_notif = wpas_nan_ndp_action_notif_cb;
		nan.ndp_connected = wpas_nan_ndp_connected_cb;
		nan.ndp_disconnected = wpas_nan_ndp_disconnected_cb;
		nan.send_naf = wpas_nan_send_naf_cb;
		nan.get_chans = wpas_nan_get_chans_cb;
		nan.is_valid_publish_id = wpas_nan_is_valid_publish_id_cb;
		nan.set_peer_schedule = wpas_nan_set_peer_schedule_cb;
		nan.set_group_key = wpas_nan_set_group_key_cb;
		nan.get_seqnum = wpas_nan_get_seqnum_cb;
		nan.schedule_changed = wpas_nan_schedule_changed_cb;
		nan.schedule_negotiation_done =
			wpas_nan_schedule_negotiation_done_cb;

		wpa_printf(MSG_DEBUG, "NAN: Bootstrap support enabled");
		nan.bootstrap_request = wpas_nan_bootstrap_request_cb;
		nan.bootstrap_completed = wpas_nan_bootstrap_completed_cb;
		nan.transmit_followup = wpas_nan_transmit_followup_cb;
		nan.get_supported_bootstrap_methods =
			wpas_nan_get_service_bootstrap_methods;
		nan.get_cipher_suites_list = wpas_nan_get_service_cipher_suites;
		nan.get_pbea_info = wpas_nan_get_pbea_info;

		if (wpa_s->driver->get_inact_sec)
			nan.get_peer_inactivity = wpas_nan_get_peer_inactivity;
		else
			wpa_printf(MSG_DEBUG,
				   "NAN: Driver does not support getting peer inactivity");

		/*
		 * Set the group security capabilities based on driver support
		 */
		if ((wpa_s->drv_enc & (WPA_DRIVER_CAPA_ENC_CCMP |
				       WPA_DRIVER_CAPA_ENC_GCMP_256)) &&
		    (wpa_s->drv_enc & (WPA_DRIVER_CAPA_ENC_BIP |
				       WPA_DRIVER_CAPA_ENC_BIP_GMAC_256))) {
			/*
			 * By default, use BIP-CMAC-128 cipher suite for
			 * group keys for maximum compatibility.
			 */
			if (!(wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_BIP))
				nan.security_capab |=
					NAN_CS_INFO_CAPA_IGTK_USE_NCS_BIP_GMAC_256;

			/*
			 * By default enable only GTK/IGTK support. Beacon
			 * protection support can be enabled separately
			 */
			nan.security_capab |=
				NAN_CS_INFO_CAPA_GTK_SUPP_NO_BIGTK <<
				NAN_CS_INFO_CAPA_GTK_SUPP_POS;
		}

		wpa_printf(MSG_DEBUG, "NAN: security capabilities=0x%02x",
			   nan.security_capab);
	}

	nan.dev_capa.cdw_info =
		((1 << NAN_CDW_INFO_2G_POS) & NAN_CDW_INFO_2G_MASK) |
		((1 << NAN_CDW_INFO_5G_POS) & NAN_CDW_INFO_5G_MASK);

	/*
	 * Wi-Fi Aware spec v4.0, Table 80 defines the 2.4 GHz and 5 GHz CDW
	 * Override Map ID fields as mandatory without any option to indicate
	 * "applies for all" as in other places in the specification that use
	 * map_ids. At this stage we don't have a local schedule yet, so we will
	 * be referencing non-existent map_id.
	 *
	 * In case of a single radio devices all maps will be using map_id 1,
	 * so we can already configure it. Otherwise, we have no choice but to
	 * leave it unassigned and let this field be updated when the schedule
	 * is configured.
	 *
	 * TODO: Dual radio devices may want to properly query this information
	 * from the driver/device.
	 */
	if (wpa_s->nan_capa.num_radios == 1) {
		nan.dev_capa.cdw_info |= 0x1 << NAN_CDW_INFO_2G_OVERRIDE_POS;
		nan.dev_capa.cdw_info |= 0x1 << NAN_CDW_INFO_5G_OVERRIDE_POS;
	}

	nan.dev_capa.supported_bands = NAN_DEV_CAPA_SBAND_2G;
	if (wpa_s->nan_capa.drv_flags &
	    WPA_DRIVER_FLAGS_NAN_SUPPORT_DUAL_BAND)
		nan.dev_capa.supported_bands |= NAN_DEV_CAPA_SBAND_5G;

	nan.dev_capa.op_mode = wpa_s->nan_capa.op_modes;
	nan.dev_capa.n_antennas = wpa_s->nan_capa.num_antennas;
	nan.dev_capa.channel_switch_time =
		wpa_s->nan_capa.max_channel_switch_time;
	nan.dev_capa.capa = wpa_s->nan_capa.dev_capa;
	nan.dev_capa.capa |= NAN_DEV_CAPA_NDPE_ATTR_SUPP;

	nan.supported_bootstrap_methods = DEFAULT_NAN_SUPP_PBM;
	nan.auto_accept_bootstrap_methods = DEFAULT_NAN_AUTO_ACCEPT_PBM;
	nan.bootstrap_comeback_timeout = DEFAULT_NAN_BOOTSTRAP_COMEBACK_TIMEOUT;

	if (os_get_random(nan.nik, NAN_NIK_LEN) < 0) {
		wpa_printf(MSG_INFO, "NAN: Failed to get random data for NIK");
		return -1;
	}

	nan.nik_lifetime = NAN_NIK_LIFETIME_DEFAULT;
	nan.max_ndl_idle_period = DEFAULT_NAN_MAX_NDL_IDLE_PERIOD;
	nan.wifi_gen = wpas_nan_wifi_gen(wpa_s);
	nan.dev_capa_ext_info_2 = wpas_nan_cm_capa(wpa_s);

	/*
	 * Default maximum Service Specific Info length for SDEA in a unicast
	 * follow-up: the largest MMPDU minus the IEEE 802.11 header, the NAN
	 * SDF header (Category, Action, OUI, OUI Type), and room for other
	 * attributes. Also add some extra room for unknown extensions and
	 * potential vendor specific elements, etc.
	 */
	followup_overhead = IEEE80211_HDRLEN + 7 + 64 + 100;
	max_mmpdu_len = wpa_s->drv_max_mmpdu_len_rx;
	if (max_mmpdu_len <= followup_overhead) {
		/* Maximum MMPDU length is not known, so use a conservative
		 * guess on what is likely to go through. */
		max_mmpdu_len = 1400;
	}
	nan.max_ssi_len = max_mmpdu_len - followup_overhead;

	wpa_s->nan = nan_init(&nan);
	if (!wpa_s->nan) {
		wpa_printf(MSG_INFO, "NAN: Failed to init");
		return -1;
	}

	/* Pairwise identities are kept across NAN restarts */
	if (!wpa_s->nan_pik_cache)
		wpa_s->nan_pik_cache =
			nan_pik_cache_init(WPAS_NAN_PIK_CACHE_SIZE);
	nan_set_pik_cache(wpa_s->nan, wpa_s->nan_pik_cache);

	wpas_nan_release_ndc(wpa_s);

	/* Set the default configuration */
	os_memset(&wpa_s->nan_cluster_config, 0,
		  sizeof(wpa_s->nan_cluster_config));

	wpa_s->nan_cluster_config.master_pref = DEFAULT_NAN_MASTER_PREF;
	wpa_s->nan_cluster_config.dual_band = DEFAULT_NAN_DUAL_BAND;
	os_memset(wpa_s->nan_cluster_config.cluster_id, 0, ETH_ALEN);
	wpa_s->nan_cluster_config.scan_period = DEFAULT_NAN_SCAN_PERIOD;
	wpa_s->nan_cluster_config.scan_dwell_time = DEFAULT_NAN_SCAN_DWELL_TIME;
	wpa_s->nan_cluster_config.discovery_beacon_interval =
		DEFAULT_NAN_DISCOVERY_BEACON_INTERVAL;

	wpa_s->nan_cluster_config.low_band_cfg.frequency =
		DEFAULT_NAN_LOW_BAND_FREQUENCY;
	wpa_s->nan_cluster_config.low_band_cfg.rssi_close =
		DEFAULT_NAN_RSSI_CLOSE;
	wpa_s->nan_cluster_config.low_band_cfg.rssi_middle =
		DEFAULT_NAN_RSSI_MIDDLE;
	wpa_s->nan_cluster_config.low_band_cfg.awake_dw_interval = true;

	wpa_s->nan_cluster_config.high_band_cfg.frequency =
		DEFAULT_NAN_HIGH_BAND_FREQUENCY;
	wpa_s->nan_cluster_config.high_band_cfg.rssi_close =
		DEFAULT_NAN_RSSI_CLOSE;
	wpa_s->nan_cluster_config.high_band_cfg.rssi_middle =
		DEFAULT_NAN_RSSI_MIDDLE;
	wpa_s->nan_cluster_config.high_band_cfg.awake_dw_interval = true;

	/* TODO: Optimize this, so that the notification are enabled only when
	 * needed, i.e., when the DE is configured with unsolicited publish or
	 * active subscribe
	 */
	wpa_s->nan_cluster_config.enable_dw_notif =
		!!(wpa_s->nan_capa.drv_flags &
		   WPA_DRIVER_FLAGS_NAN_SUPPORT_USERSPACE_DE);

	wpa_s->nan_supported_csids = BIT(NAN_CS_SK_CCM_128) |
		BIT(NAN_CS_SK_GCM_256);
#ifdef CONFIG_PASN
	wpa_s->nan_supported_csids |= BIT(NAN_CS_PK_PASN_128) |
		BIT(NAN_CS_PK_PASN_256);
#endif /* CONFIG_PASN */

	return 0;
}


void wpas_nan_deinit(struct wpa_supplicant *wpa_s)
{
	int i;

	if (!wpa_s || !wpa_s->nan)
		return;

	eloop_cancel_timeout(wpas_nan_sched_update_done_timeout, wpa_s, NULL);

	for (i = 0; i < MAX_NAN_RADIOS; i++)
		clear_sched_config(&wpa_s->nan_sched[i]);

	wpas_nan_release_ndc(wpa_s);
	nan_set_pik_cache(wpa_s->nan, NULL);
	nan_deinit(wpa_s->nan);
	/* Also one registered when the NDPs were disconnected above */
	eloop_cancel_timeout(wpas_nan_update_non_evac_timeout, wpa_s, NULL);
	os_free(wpa_s->nan_disallowed_freqs.range);
	os_memset(&wpa_s->nan_disallowed_freqs, 0,
		  sizeof(wpa_s->nan_disallowed_freqs));
	clear_sched_config(&wpa_s->nan_sched_update.sched);
	wpabuf_free(wpa_s->nan_ulw_attr);
	wpa_s->nan_ulw_attr = NULL;

	os_free(wpa_s->nan_override_potential_avail.chans);
	wpa_s->nan_override_potential_avail.chans = NULL;
	wpa_s->nan_override_potential_avail.n_chans = 0;

	wpa_s->nan = NULL;
}


/**
 * wpas_nan_deinit_pik_cache - Free the NAN pairwise identity cache
 * @wpa_s: Interface data
 *
 * Called on interface removal; unlike NAN deinit, which keeps the cache.
 */
void wpas_nan_deinit_pik_cache(struct wpa_supplicant *wpa_s)
{
	nan_pik_cache_deinit(wpa_s->nan_pik_cache);
	wpa_s->nan_pik_cache = NULL;
}


static bool wpas_nan_ready(struct wpa_supplicant *wpa_s)
{
	return wpa_s->nan && wpa_s->nan_de &&
		wpa_s->wpa_state != WPA_INTERFACE_DISABLED;
}


static bool wpas_nan_ndp_allowed(struct wpa_supplicant *wpa_s)
{
	return wpas_nan_ready(wpa_s) &&
		(wpa_s->nan_capa.drv_flags & WPA_DRIVER_FLAGS_NAN_SUPPORT_NDP);
}


/*
 * Instant communication requires advertising the active services in the
 * Discovery Beacons
 */
static struct wpabuf * wpas_nan_set_extra_attrs(struct wpa_supplicant *wpa_s)
{
	struct nan_cluster_config *config = &wpa_s->nan_cluster_config;
	struct wpabuf *attrs;

	config->extra_nan_attrs = NULL;
	config->extra_nan_attrs_len = 0;

	if (!config->instant_comm)
		return NULL;

	attrs = nan_de_get_service_id_attrs(wpa_s->nan_de);
	if (attrs) {
		config->extra_nan_attrs = wpabuf_head(attrs);
		config->extra_nan_attrs_len = wpabuf_len(attrs);
	}

	return attrs;
}


static void wpas_nan_clear_extra_attrs(struct wpa_supplicant *wpa_s,
				       struct wpabuf *attrs)
{
	struct nan_cluster_config *config = &wpa_s->nan_cluster_config;

	config->extra_nan_attrs = NULL;
	config->extra_nan_attrs_len = 0;
	wpabuf_free(attrs);
}


static void wpas_nan_update_conf_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;

	wpas_nan_update_conf(wpa_s);
}


/* Check if a frequency is allowed for NAN social channel operation */
static bool wpas_nan_is_freq_allowed(struct wpa_supplicant *wpa_s, int freq)
{
	int i, j;

	if (!wpa_s->hw.modes)
		return false;

	for (i = 0; i < wpa_s->hw.num_modes; i++) {
		struct hostapd_hw_modes *mode = &wpa_s->hw.modes[i];

		for (j = 0; j < mode->num_channels; j++) {
			struct hostapd_channel_data *chan = &mode->channels[j];

			if (chan->freq == freq &&
			    !(chan->flag & (HOSTAPD_CHAN_DISABLED |
					    HOSTAPD_CHAN_NO_IR |
					    HOSTAPD_CHAN_RADAR |
					    HOSTAPD_CHAN_INDOOR_ONLY)))
				return true;
		}
	}

	return false;
}


static void wpas_nan_adjust_high_band_cfg(struct wpa_supplicant *wpa_s,
					  struct nan_cluster_config *config)
{
	int freq;

	if (!config->dual_band)
		return;

	freq = config->high_band_cfg.frequency;
	if (wpas_nan_is_freq_allowed(wpa_s, freq))
		return;

	wpa_printf(MSG_DEBUG, "NAN: 5 GHz social freq %d is not allowed", freq);
	if (freq != 5745 && wpas_nan_is_freq_allowed(wpa_s, 5745)) {
		wpa_printf(MSG_DEBUG, "NAN: Fallback to 5 GHz freq 5745");
		config->high_band_cfg.frequency = 5745;
	} else if (freq != 5220 && wpas_nan_is_freq_allowed(wpa_s, 5220)) {
		wpa_printf(MSG_DEBUG, "NAN: Fallback to 5 GHz freq 5220");
		config->high_band_cfg.frequency = 5220;
	} else {
		wpa_printf(MSG_DEBUG,
			   "NAN: No allowed 5 GHz social channel found, disabling dual band");
		config->dual_band = 0;
	}
}


/* Join a cluster using current configuration */
int wpas_nan_start(struct wpa_supplicant *wpa_s)
{
	struct nan_cluster_config local_config;
	int ret;
	struct wpabuf *attrs;

	if (!wpas_nan_ready(wpa_s))
		return -1;

	/* The configuration used here supersedes a pending update */
	eloop_cancel_timeout(wpas_nan_update_conf_timeout, wpa_s, NULL);

	attrs = wpas_nan_set_extra_attrs(wpa_s);
	local_config = wpa_s->nan_cluster_config;
	wpas_nan_adjust_high_band_cfg(wpa_s, &local_config);
	ret = nan_start(wpa_s->nan, &local_config);
	wpas_nan_clear_extra_attrs(wpa_s, attrs);

	return ret;
}


int wpas_nan_stop(struct wpa_supplicant *wpa_s)
{
	if (!wpas_nan_ready(wpa_s))
		return -1;

	nan_stop(wpa_s->nan);

	return 0;
}


void wpas_nan_flush(struct wpa_supplicant *wpa_s)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	nan_flush(wpa_s->nan);
}


void wpas_nan_flush_ndps(struct wpa_supplicant *wpa_s)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	nan_flush_ndps(wpa_s->nan);
}


static int wpas_nan_parse_override_potential_avail(struct wpa_supplicant *wpa_s,
						   char *param)
{
	struct nan_channel_info *chans = NULL;
	unsigned int n_chans = 0, capacity = 0;
	char *pos, *end;

	/* Empty string clears the override */
	if (*param == '\0') {
		wpa_printf(MSG_DEBUG,
			   "NAN: Clearing override potential availability");
		goto out;
	}

	/* Parse format: <op_class:0xbitmap:pref[:0xtbm_ctrl:bitmap]>,... */
	pos = param;
	while (pos && *pos) {
		u8 op_class, pref;
		u16 bitmap;
		struct nan_time_bitmap tbm;
		const struct oper_class_map *o = NULL;
		char *field[5], *next, *entry_end;
		unsigned long val;
		int op, idx;
		int n_fields = 0;

		os_memset(&tbm, 0, sizeof(tbm));
		entry_end = os_strchr(pos, ',');
		if (entry_end)
			*entry_end = '\0';

		for (next = pos; next && n_fields < 5; n_fields++) {
			field[n_fields] = next;
			next = os_strchr(next, ':');
			if (next)
				*next++ = '\0';
		}

		if (next || (n_fields != 3 && n_fields != 5) ||
		    field[1][0] != '0' ||
		    (field[1][1] != 'x' && field[1][1] != 'X') ||
		    field[1][2] == '\0') {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid override_potential_availability format at '%s'",
				   pos);
			os_free(chans);
			return -1;
		}

		val = strtoul(field[0], &next, 10);
		if (*next || val > 255)
			goto invalid;
		op_class = val;
		val = strtoul(field[1] + 2, &next, 16);
		if (*next || val > 0xffff)
			goto invalid;
		bitmap = val;
		val = strtoul(field[2], &next, 10);
		if (*next || val > 255)
			goto invalid;
		pref = val;

		if (n_fields == 5) {
			u16 ctrl;
			u32 period;
			size_t hex_len = os_strlen(field[4]);

			if (pref == 0 || field[3][0] != '0' ||
			    (field[3][1] != 'x' && field[3][1] != 'X') ||
			    field[3][2] == '\0' || !hex_len || (hex_len & 1) ||
			    hex_len / 2 > NAN_TIME_BITMAP_MAX_LEN)
				goto invalid;

			val = strtoul(field[3] + 2, &next, 16);
			if (*next || val > 0xffff)
				goto invalid;
			ctrl = val;
			if (ctrl & ~(NAN_TIME_BM_CTRL_BIT_DURATION_MASK |
				     NAN_TIME_BM_CTRL_PERIOD_MASK |
				     NAN_TIME_BM_CTRL_START_OFFSET_MASK))
				goto invalid;

			tbm.duration = BITS(ctrl,
					    NAN_TIME_BM_CTRL_BIT_DURATION_MASK,
					    NAN_TIME_BM_CTRL_BIT_DURATION_POS);
			tbm.period = BITS(ctrl, NAN_TIME_BM_CTRL_PERIOD_MASK,
					  NAN_TIME_BM_CTRL_PERIOD_POS);
			tbm.offset = BITS(ctrl,
					  NAN_TIME_BM_CTRL_START_OFFSET_MASK,
					  NAN_TIME_BM_CTRL_START_OFFSET_POS);
			tbm.len = hex_len / 2;
			if (tbm.duration >
			    NAN_TIME_BM_CTRL_BIT_DURATION_128_TU ||
			    !tbm.period ||
			    hexstr2bin(field[4], tbm.bitmap, tbm.len) < 0)
				goto invalid;

			period = BIT(6 + tbm.period);
			if (tbm.len * 8 * BIT(4 + tbm.duration) > period ||
			    tbm.offset * 16 > period)
				goto invalid;
		}

		if (!op_class || op_class > 129 || pref > 3) {
		invalid:
			wpa_printf(MSG_INFO,
				   "NAN: Invalid values in override_potential_availability");
			os_free(chans);
			return -1;
		}

		/* Find the operating class in global_op_class */
		for (op = 0; global_op_class[op].op_class; op++) {
			if (global_op_class[op].op_class == op_class) {
				o = &global_op_class[op];
				break;
			}
		}

		if (!o) {
			wpa_printf(MSG_INFO,
				   "NAN: Unknown operating class %d in override_potential_availability",
				   op_class);
			os_free(chans);
			return -1;
		}

		/* Iterate through bitmap bits */
		for (idx = 0; idx < 16 && bitmap; idx++) {
			u8 chan, center;

			if (!(bitmap & BIT(idx)))
				continue;

			chan = op_class_idx_to_chan(o, idx);
			if (!chan) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid channel index %d for op_class %d",
					   idx, op_class);
				os_free(chans);
				return -1;
			}

			/*
			 * Validate the channel. For zero preference only
			 * check the very basic validity, but accept
			 * "NOT ALLOWED" channels, as the user might want
			 * to explicitly mark them as unavailable.
			 */
			if (pref && !wpas_nan_valid_chan(wpa_s, o->mode, chan,
							 o->bw, o->op_class,
							 &center)) {
				wpa_printf(MSG_INFO,
					   "NAN: Channel %d (op_class %d) is not a valid NAN channel",
					   chan, op_class);
				os_free(chans);
				return -1;
			}

			if (!pref) {
				int width;

				center = get_center_and_width(o->bw, chan,
							      &width);
				if (!center) {
					wpa_printf(MSG_INFO,
						   "NAN: Invalid channel %d for op_class %d",
						   chan, op_class);
					os_free(chans);
					return -1;
				}
			}

			/* Expand array if needed */
			if (n_chans >= capacity) {
				struct nan_channel_info *new_chans;

				capacity = capacity ? capacity * 2 : 4;
				new_chans = os_realloc_array(chans, capacity,
							     sizeof(*chans));
				if (!new_chans) {
					wpa_printf(MSG_INFO,
						   "NAN: Memory allocation failed");
					os_free(chans);
					return -1;
				}
				chans = new_chans;
			}

			/* Use center for wide channels */
			chans[n_chans].op_class = op_class;
			chans[n_chans].channel = (o->bw == BW80 ||
						  o->bw == BW160) ?
				center : chan;
			chans[n_chans].pref = pref;
			chans[n_chans].tbm = tbm;
			n_chans++;
		}

		/* Move to next entry */
		end = entry_end;
		if (end)
			pos = end + 1;
		else
			break;
	}

	/* Sort channels by preference (higher preference first) */
	if (n_chans > 1)
		qsort(chans, n_chans, sizeof(*chans), nan_chan_info_cmp);

out:
	/* Free previous configuration */
	os_free(wpa_s->nan_override_potential_avail.chans);
	wpa_s->nan_override_potential_avail.chans = chans;
	wpa_s->nan_override_potential_avail.n_chans = n_chans;
	wpa_s->schedule_sequence_id++;

	wpa_printf(MSG_DEBUG,
		   "NAN: Configured %u override potential availability channels",
		   n_chans);
	return 0;
}


/*
 * NAN_SET <name> <0|1> for the local Connection Management capabilities in
 * @cm_capa. Only the capabilities supported by the implementation can be
 * enabled. The change applies to the frames sent and the Connection
 * Management procedures started after the command.
 */
static int wpas_nan_set_cm_capa(struct wpa_supplicant *wpa_s, const char *name,
				const char *param, u8 cm_capa)
{
	int val = atoi(param);

	if (val < 0 || val > 1) {
		wpa_printf(MSG_INFO, "NAN: Invalid value for %s", name);
		return -1;
	}

	if (!wpa_s->nan) {
		wpa_printf(MSG_DEBUG, "NAN: NAN not started, cannot set %s",
			   name);
		return -1;
	}

	if (val) {
		cm_capa &= wpas_nan_cm_capa(wpa_s);
		if (!cm_capa) {
			wpa_printf(MSG_INFO, "NAN: %s not supported", name);
			return -1;
		}
	}

	nan_set_cm_capa(wpa_s->nan, cm_capa, val);
	return 0;
}


/* NAN_SET parameters for the local Connection Management capabilities */
static const struct {
	const char *name;
	u8 capa;
} wpas_nan_cm_capa_params[] = {
	{ "connection_mgmt", NAN_DEV_CAPA_EXT_INFO_2_CM_MASK },
	{ "default_ka", NAN_DEV_CAPA_EXT_INFO_2_CM_DEFAULT_KA },
	{ "deauth_sa_query", NAN_DEV_CAPA_EXT_INFO_2_CM_DEAUTH_SA_QUERY },
	{ "ndtk_rekey", NAN_DEV_CAPA_EXT_INFO_2_CM_NDTK_REKEY },
	{ "termination_notif", NAN_DEV_CAPA_EXT_INFO_2_CM_TERM_NOTIF },
};


/* Connection Management capabilities of a NAN_SET parameter; 0 if none */
static u8 wpas_nan_cm_capa_param(const char *name)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(wpas_nan_cm_capa_params); i++) {
		if (os_strcmp(wpas_nan_cm_capa_params[i].name, name) == 0)
			return wpas_nan_cm_capa_params[i].capa;
	}

	return 0;
}


int wpas_nan_set(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_cluster_config *config = &wpa_s->nan_cluster_config;
	struct nan_data *nan = wpa_s->nan;
	char *param = os_strchr(cmd, ' ');
	u8 cm_capa;

	if (!param)
		return -1;

	*param++ = '\0';

	if (os_strcmp("self_nik", cmd) == 0 ||
	    os_strcmp("peer_nik", cmd) == 0 ||
	    os_strcmp("group_nik", cmd) == 0) {
		char *token, *context = NULL;
		char *tmp = os_strdup(param);
		enum nan_nik_type nik_type;
		bool possessed_nik = false;
		char *pos, *assoc_nik_pos;
		u8 assoc_nik[NAN_NIK_LEN];
		bool has_assoc_nik = false;

		if (!tmp)
			return -1;

		if (os_strcmp("peer_nik", cmd) == 0)
			nik_type = NAN_NIK_TYPE_PEER;
		else if (os_strcmp("self_nik", cmd) == 0)
			nik_type = NAN_NIK_TYPE_SELF;
		else
			nik_type = NAN_NIK_TYPE_GROUP;

		assoc_nik_pos = os_strstr(tmp, " associated_nik ");
		if (assoc_nik_pos) {
			*assoc_nik_pos = '\0';
			assoc_nik_pos += sizeof(" associated_nik ") - 1;

			pos = os_strchr(assoc_nik_pos, ' ');
			if (pos) {
				*pos++ = '\0';
				possessed_nik = !!atoi(pos);
			}

			if (os_strlen(assoc_nik_pos) != NAN_NIK_LEN * 2 ||
			    hexstr2bin(assoc_nik_pos, assoc_nik,
				       NAN_NIK_LEN) < 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Invalid associated_nik item");
				os_free(tmp);
				return -1;
			}
			has_assoc_nik = true;
		} else {
			pos = os_strrchr(tmp, ' ');
			if (pos) {
				*pos++ = '\0';
				possessed_nik = !!atoi(pos);
			}
		}

		for (token = str_token(tmp, ",", &context); token;
		     token = str_token(NULL, ",", &context)) {
			u8 nik[NAN_NIK_LEN];
			int res;

			if (os_strlen(token) != NAN_NIK_LEN * 2 ||
			    hexstr2bin(token, nik, NAN_NIK_LEN) < 0) {
				wpa_printf(MSG_DEBUG, "NAN: Invalid nik item");
				os_free(tmp);
				forced_memzero(assoc_nik, NAN_NIK_LEN);
				return -1;
			}

			res = nan_add_nik(nan, nik, nik_type, possessed_nik);
			if (res < 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Failed to add NIK entry");
				os_free(tmp);
				forced_memzero(nik, NAN_NIK_LEN);
				forced_memzero(assoc_nik, NAN_NIK_LEN);
				return -1;
			}

			if (nik_type == NAN_NIK_TYPE_GROUP && possessed_nik)
				nan_set_gntag_discovery_active(nan, true);

			if (has_assoc_nik && (nik_type == NAN_NIK_TYPE_PEER ||
					      nik_type == NAN_NIK_TYPE_GROUP) &&
			    nan_add_assoc_self_nik(nan, nik_type, nik,
						   assoc_nik) < 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Failed to add associated self NIK entry");
				os_free(tmp);
				forced_memzero(nik, NAN_NIK_LEN);
				forced_memzero(assoc_nik, NAN_NIK_LEN);
				return -1;
			}
			forced_memzero(nik, NAN_NIK_LEN);
		}
		os_free(tmp);
		forced_memzero(assoc_nik, NAN_NIK_LEN);
		return 0;
	}

#define NAN_PARSE_INT(_str, _min, _max)				     \
	if (os_strcmp(#_str, cmd) == 0) {			     \
		int val = atoi(param);                               \
								     \
		if (val < (_min) || val > (_max)) {                  \
			wpa_printf(MSG_INFO,                         \
				   "NAN: Invalid value for " #_str); \
			return -1;                                   \
		}                                                    \
		config->_str = val;                                  \
		return 0;                                            \
	}

#define NAN_PARSE_BAND(_str)						\
	if (os_strcmp(#_str, cmd) == 0) {				\
		int a, b, c, d;						\
									\
		if (sscanf(param, "%d,%d,%d,%d", &a, &b, &c, &d) !=	\
		    4) {						\
			wpa_printf(MSG_DEBUG,				\
				   "NAN: Invalid value for " #_str);	\
			return -1;					\
		}							\
									\
		if (a < NAN_MIN_RSSI_CLOSE ||				\
		    b < NAN_MIN_RSSI_MIDDLE ||				\
		    a <= b) {						\
			wpa_printf(MSG_DEBUG,				\
				   "NAN: Invalid value for " #_str);	\
			return -1;					\
		}							\
		config->_str.rssi_close = a;				\
		config->_str.rssi_middle = b;				\
		config->_str.awake_dw_interval = c;			\
		config->_str.disable_scan = !!d;			\
		return 0;						\
	}

	/* Wi-Fi Aware R5, Section 3.3.3: 1 and 255 are testing-only values. */
#ifdef CONFIG_TESTING_OPTIONS
	NAN_PARSE_INT(master_pref, 1, 255);
#else /* CONFIG_TESTING_OPTIONS */
	NAN_PARSE_INT(master_pref, 2, 254);
#endif /* CONFIG_TESTING_OPTIONS */

	if (os_strcmp("dual_band", cmd) == 0) {
		int val = atoi(param);
		u8 supported_bands;

		if (val < 0 || val > 1) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid value for dual_band");
			return -1;
		}

		config->dual_band = val;

		if (nan) {
			supported_bands = NAN_DEV_CAPA_SBAND_2G;
			if (val &&
			    (wpa_s->nan_capa.drv_flags &
			     WPA_DRIVER_FLAGS_NAN_SUPPORT_DUAL_BAND))
				supported_bands |= NAN_DEV_CAPA_SBAND_5G;
			nan_set_supported_bands(nan, supported_bands);
		}

		return 0;
	}

	NAN_PARSE_INT(scan_period, 0, 0xffff);
	NAN_PARSE_INT(scan_dwell_time, 10, 150);
	if (os_strcmp("discovery_beacon_interval", cmd) == 0) {
		int val = atoi(param);

		/* 0 selects the default interval */
		if (val != 0 && (val < 50 || val > 200)) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid value for discovery_beacon_interval");
			return -1;
		}
		config->discovery_beacon_interval = val;
		return 0;
	}
	NAN_PARSE_INT(instant_comm, 0, 1);

	NAN_PARSE_BAND(low_band_cfg);
	NAN_PARSE_BAND(high_band_cfg);

	if (os_strcmp("cluster_id", cmd) == 0) {
		u8 cluster_id[ETH_ALEN];

		if (hwaddr_aton(param, cluster_id) < 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid cluster ID");
			return -1;
		}

		if (cluster_id[0] != 0x50 || cluster_id[1] != 0x6f ||
		    cluster_id[2] != 0x9a || cluster_id[3] != 0x01) {
			wpa_printf(MSG_DEBUG, "NAN: Invalid cluster ID format");
			return -1;
		}

		os_memcpy(config->cluster_id, cluster_id, ETH_ALEN);
		return 0;
	}

	if (os_strcmp("max_bw", cmd) == 0) {
		wpa_s->nan_max_bw = atoi(param);
		return 0;
	}

	if (os_strcmp("disallowed_freqs", cmd) == 0) {
		if (freq_range_list_parse(&wpa_s->nan_disallowed_freqs,
					  param)) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid disallowed_freqs value");
			return -1;
		}

		return 0;
	}

	if (os_strcmp("override_potential_availability", cmd) == 0)
		return wpas_nan_parse_override_potential_avail(wpa_s, param);

	if (os_strcmp("bootstrap_config", cmd) == 0) {
		u16 supported_methods, auto_accept_methods, comeback_timeout;

		if (sscanf(param, "%hx,%hx,%hu", &supported_methods,
			   &auto_accept_methods, &comeback_timeout) != 3) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid value for boostrap_config");
			return -1;
		}

		return nan_set_bootstrap_configuration(wpa_s->nan,
						       supported_methods,
						       auto_accept_methods,
						       comeback_timeout);
	}

#undef NAN_PARSE_INT
#undef NAN_PARSE_BAND

#ifdef CONFIG_PASN
#define NAN_PARSE_PAIRING_BOOL(_str)                                 \
	if (os_strcmp(#_str, cmd) == 0) {                            \
		int val = atoi(param);                               \
								     \
		if (val != 0 && val != 1) {                          \
			wpa_printf(MSG_INFO,                         \
				   "NAN: Invalid value for " #_str); \
			return -1;                                   \
		}                                                    \
		return nan_pairing_set_##_str(wpa_s->nan, val);      \
	}

#define NAN_PARSE_PAIRING_INT(_str, _mask)                           \
	if (os_strcmp(#_str, cmd) == 0) {                            \
		unsigned int val = atoi(param);                      \
								     \
		if ((val & (_mask)) != val) {                        \
			wpa_printf(MSG_INFO,                         \
				   "NAN: Invalid value for " #_str); \
			return -1;                                   \
		}                                                    \
		return nan_pairing_set_##_str(wpa_s->nan, val);      \
	}

	NAN_PARSE_PAIRING_BOOL(pairing_setup);
	NAN_PARSE_PAIRING_BOOL(npk_caching);
	NAN_PARSE_PAIRING_BOOL(pairing_verification);
	NAN_PARSE_PAIRING_BOOL(pik_caching);
	NAN_PARSE_PAIRING_INT(cipher_suites,
			      NAN_PAIRING_PASN_128 | NAN_PAIRING_PASN_256);
	NAN_PARSE_PAIRING_INT(extended_pkbst_method,
			      NAN_PBEA_PKBST_ONE_WAY | NAN_PBEA_PKBST_MUTUAL);
#undef NAN_PARSE_PAIRING_BOOL
#undef NAN_PARSE_PAIRING_INT

	if (os_strcmp("nik", cmd) == 0) {
		u8 nik[NAN_NIK_LEN];
		int res;

		/* Parse NIK value (hex string) */
		if (hexstr2bin(param, nik, NAN_NIK_LEN) < 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid NIK format");
			return -1;
		}

		res = nan_pairing_set_nik(wpa_s->nan, nik, NAN_NIK_LEN);
		forced_memzero(nik, NAN_NIK_LEN);
		return res;
	}

	if (os_strcmp("nik_lifetime", cmd) == 0) {
		u32 lifetime = atoi(param);

		if (lifetime == 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid NIK lifetime");
			return -1;
		}

		return nan_pairing_set_nik_lifetime(wpa_s->nan, lifetime);
	}

	if (os_strcmp("self_pkr", cmd) == 0) {
		struct wpabuf *blob = wpabuf_parse_bin(param);
		int res;

		if (!blob)
			return -1;
		res = nan_pairing_set_self_pkr(wpa_s->nan, wpabuf_head(blob),
					       wpabuf_len(blob));
		wpabuf_free(blob);
		return res;
	}

	if (os_strcmp("self_isk", cmd) == 0) {
		struct wpabuf *isk = wpabuf_parse_bin(param);
		int res;

		if (!isk)
			return -1;
		res = nan_pairing_set_self_isk(wpa_s->nan, wpabuf_head(isk),
					       wpabuf_len(isk));
		wpabuf_clear_free(isk);
		return res;
	}

	if (os_strcmp("peer_pkr", cmd) == 0) {
		struct wpabuf *blob;
		u8 addr[ETH_ALEN];
		const u8 *peer = NULL;
		int res;

		/* [<peer NMI> ]<PKR blob> */
		if (hwaddr_aton(param, addr) == 0 && param[17] == ' ') {
			peer = addr;
			param += 18;
		}
		blob = wpabuf_parse_bin(param);
		if (!blob)
			return -1;
		res = nan_pairing_set_peer_pkr(wpa_s->nan, peer,
					       wpabuf_head(blob),
					       wpabuf_len(blob));
		wpabuf_free(blob);
		return res;
	}

	if (os_strcmp("generate_self_pkr", cmd) == 0) {
		int res;

		if (atoi(param) != 1)
			return -1;
		res = nan_pairing_generate_self_pkr(wpa_s->nan);
		if (res < 0)
			return res;
		/* Provision the initial PKR for one-time PKBST use. */
		nan_pairing_set_pkr_op_ctrl(wpa_s->nan,
					    NAN_PKR_OP_CTRL_ONE_TIME_USE);
		return 0;
	}
#endif /* CONFIG_PASN */

	if (os_strcmp("mgmt_group_cipher", cmd) == 0) {
		int cipher;

		if (os_strcmp(param, "BIP-CMAC-128") == 0) {
			if (!(wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_BIP)) {
				wpa_printf(MSG_INFO,
					   "NAN: BIP-CMAC-128 not supported by the driver");
				return -1;
			}

			cipher = WPA_CIPHER_AES_128_CMAC;
		} else if (os_strcmp(param, "BIP-GMAC-256") == 0) {
			if (!(wpa_s->drv_enc &
			      WPA_DRIVER_CAPA_ENC_BIP_GMAC_256)) {
				wpa_printf(MSG_INFO,
					   "NAN: BIP-CMAC-256 not supported by the driver");
				return -1;
			}

			cipher = WPA_CIPHER_BIP_GMAC_256;
		} else {
			wpa_printf(MSG_INFO,
				   "NAN: Unsupported mgmt_group_cipher value");
			return -1;
		}

		return nan_set_mgmt_group_cipher(wpa_s->nan, cipher);
	}

	if (os_strcmp("beacon_prot", cmd) == 0) {
		bool val = !!atoi(param);

		if (val && !(wpa_s->nan_capa.drv_flags &
			     WPA_DRIVER_FLAGS_NAN_SUPPORT_BEACON_PROT)) {
			wpa_printf(MSG_INFO,
				   "NAN: Beacon protection not supported by the driver");
			return -1;
		}

		if (nan_set_beacon_prot(wpa_s->nan, val) < 0)
			return -1;

		return 0;
	}

	/*
	 * NAN_SET <connection_mgmt|default_ka|deauth_sa_query|ndtk_rekey|
	 *	    termination_notif> <0|1>
	 *
	 * Enable or disable all the local Connection Management capabilities
	 * (connection_mgmt) or a single one without changing the others.
	 */
	cm_capa = wpas_nan_cm_capa_param(cmd);
	if (cm_capa)
		return wpas_nan_set_cm_capa(wpa_s, cmd, param, cm_capa);

	if (os_strcmp("ndc_in_req", cmd) == 0) {
		wpa_s->nan_ndc_in_req = !!atoi(param);
		return 0;
	}

#ifdef CONFIG_TESTING_OPTIONS
	if (os_strcmp("tx_mcast_follow_up_prot", cmd) == 0) {
		bool val = !!atoi(param);

		if (!wpa_s->nan_de)
			return -1;

		nan_de_set_tx_mcast_follow_up_prot(wpa_s->nan_de, val);
		return 0;
	}

	if (os_strcmp("force_conditional_sched", cmd) == 0) {
		wpa_s->nan_force_conditional_sched = !!atoi(param);
		return 0;
	}

	if (os_strcmp("test_cluster_id", cmd) == 0) {
		u8 cluster_id[ETH_ALEN] = { 0x50, 0x6f, 0x9a, 0x01, 0, 0 };

		if (os_strlen(param) != 4 ||
		    hexstr2bin(param, &cluster_id[4], 2) < 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid cluster ID");
			return -1;
		}

		if (!wpa_s->nan_de)
			return -1;

		nan_de_set_cluster_id(wpa_s->nan_de, cluster_id);
		return 0;
	}

	if (os_strcmp("m4_response", cmd) == 0) {
		enum nan_m4_response response;

		if (!nan) {
			wpa_printf(MSG_INFO,
				   "NAN: NAN not started, cannot set m4_response");
			return -1;
		}
		if (os_strcmp("accept", param) == 0) {
			response = NAN_M4_RESPONSE_ACCEPT;
		} else if (os_strcmp("reject", param) == 0) {
			response = NAN_M4_RESPONSE_REJECT;
		} else if (os_strcmp("badmic", param) == 0) {
			response = NAN_M4_RESPONSE_BADMIC;
		} else {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid m4_response value: %s", param);
			return -1;
		}
		nan_set_m4_response(nan, response);
		return 0;
	}

	if (os_strcmp("avail_period_1024", cmd) == 0) {
		if (!nan) {
			wpa_printf(MSG_INFO,
				   "NAN: NAN not started, cannot set avail_period_1024");
			return -1;
		}
		nan_set_avail_period_1024(nan, !!atoi(param));
		return 0;
	}

	if (os_strcmp("test_ulw", cmd) == 0) {
		/* As if the driver reported the ULWs of the device */
		struct wpabuf *ulw = NULL;

		if (*param) {
			ulw = wpabuf_parse_bin(param);
			if (!ulw)
				return -1;
		}
		wpas_nan_ulw_update(wpa_s, ulw ? wpabuf_head(ulw) : NULL,
				    ulw ? wpabuf_len(ulw) : 0);
		wpabuf_free(ulw);
		return 0;
	}

	if (os_strcmp("pasn_no_dev_capa", cmd) == 0) {
		if (!nan)
			return -1;
		nan_set_pasn_no_dev_capa(nan, !!atoi(param));
		return 0;
	}
#endif /* CONFIG_TESTING_OPTIONS */

	if (os_strcmp("max_ndl_idle_period", cmd) == 0) {
		u16 max_ndl_idle_period = atoi(param) & 0xffff;

		return nan_set_max_ndl_idle_period(wpa_s->nan,
						   max_ndl_idle_period);
	}

	if (os_strcmp("ndpe", cmd) == 0) {
		int val = atoi(param);

		if (val < 0 || val > 1) {
			wpa_printf(MSG_INFO, "NAN: Invalid value for ndpe");
			return -1;
		}

		if (!nan) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NAN not started, cannot set ndpe");
			return -1;
		}

		nan_set_ndpe_support(nan, !!val);

		return 0;
	}

	wpa_printf(MSG_INFO, "NAN: Unknown NAN_SET cmd='%s'", cmd);
	return -1;
}


/*
 * The active services are advertised when instant communication is used
 */
static void wpas_nan_services_changed(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s->nan_cluster_config.instant_comm)
		return;

	/* Coalesce the updates and avoid reentrancy from the DE callbacks */
	eloop_cancel_timeout(wpas_nan_update_conf_timeout, wpa_s, NULL);
	eloop_register_timeout(0, 0, wpas_nan_update_conf_timeout, wpa_s, NULL);
}


int wpas_nan_update_conf(struct wpa_supplicant *wpa_s)
{
	struct nan_cluster_config local_config;
	int ret;
	struct wpabuf *attrs;

	if (!wpas_nan_ready(wpa_s))
		return -1;

	wpa_printf(MSG_DEBUG, "NAN: Update NAN configuration");

	/* An explicit update supersedes a pending one */
	eloop_cancel_timeout(wpas_nan_update_conf_timeout, wpa_s, NULL);

	attrs = wpas_nan_set_extra_attrs(wpa_s);
	local_config = wpa_s->nan_cluster_config;
	wpas_nan_adjust_high_band_cfg(wpa_s, &local_config);
	ret = nan_update_config(wpa_s->nan, &local_config);
	wpas_nan_clear_extra_attrs(wpa_s, attrs);

	return ret;
}


static u8 nan_select_40mhz_channel(u8 chan, u8 *op_class, int *bw)
{
	int op;

	for (op = 0; global_op_class[op].op_class; op++) {
		const struct oper_class_map *o = &global_op_class[op];
		int c;

		/* No support for 40 MHz on 2.4 GHz */
		if (o->mode != HOSTAPD_MODE_IEEE80211A)
			continue;

		/* Currently don't support NAN for 80+, 6 GHz, etc. */
		if (o->op_class > 129)
			continue;

		if (o->bw != BW40MINUS && o->bw != BW40PLUS)
			continue;

		for (c = o->min_chan; c <= o->max_chan; c += o->inc) {
			if (c != chan)
				continue;

			*op_class = o->op_class;
			*bw = o->bw;
			if (o->bw == BW40MINUS)
				return chan - 2;
			else
				return chan + 2;
		}
	}

	return 0;
}


static int wpas_nan_select_channel_params(struct wpa_supplicant *wpa_s,
					  int freq, int *center_freq1,
					  int *center_freq2, int *bandwidth)
{
	u8 chan, op_class, center;
	enum hostapd_hw_mode mode;
	int bw;

	mode = ieee80211_freq_to_channel_ext(freq, 0, CONF_OPER_CHWIDTH_USE_HT,
					     &op_class, &chan);
	if (mode == NUM_HOSTAPD_MODES) {
		wpa_printf(MSG_DEBUG, "NAN: Invalid frequency %d", freq);
		return -1;
	}

	if (!wpas_nan_valid_chan(wpa_s, mode, chan, BW20, op_class, &center)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Channel not valid for NAN (freq = %d)",
			   freq);
		return -1;
	}

	/* On 2.4 GHz use 20 MHz channels */
	if (freq >= 2412 && freq <= 2484)
		goto out;

	/* TODO: Add support for NAN on other bands */
	if (freq < 5180 || freq > 5885) {
		wpa_printf(MSG_DEBUG, "NAN: Unsupported frequency %d", freq);
		return -1;
	}

	if (wpas_nan_valid_chan(wpa_s, mode, chan, BW160, 129, &center)) {
		*center_freq1 = ieee80211_chan_to_freq(NULL, op_class, center);
		*center_freq2 = 0;
		*bandwidth = 160;
		return 0;
	}

	if (wpas_nan_valid_chan(wpa_s, mode, chan, BW80, 128, &center)) {
		*center_freq1 = ieee80211_chan_to_freq(NULL, op_class, center);
		*center_freq2 = 0;
		*bandwidth = 80;
		return 0;
	}

	if (nan_select_40mhz_channel(chan, &op_class, &bw) &&
		wpas_nan_valid_chan(wpa_s, mode, center, bw, op_class,
				    &center)) {
		*center_freq1 = ieee80211_chan_to_freq(NULL, op_class,
						       center);
		*center_freq2 = 0;
		*bandwidth = 40;
		return 0;
	}

out:
	/* Fallback to 20 MHz */
	*center_freq1 = freq;
	*center_freq2 = 0;
	*bandwidth = 20;
	return 0;
}


static void nan_dump_sched_config(const char *title,
				  struct nan_schedule_config *sched_cfg)
{
	int i;

	wpa_printf(MSG_DEBUG, "%s: num_channels=%d", title,
		   sched_cfg->num_channels);
	for (i = 0; i < sched_cfg->num_channels; i++) {
		wpa_printf(MSG_DEBUG,
			   "  Channel %d: freq=%d center_freq1=%d center_freq2=%d bandwidth=%d time_bitmap_len=%zu",
			   i + 1,
			   sched_cfg->channels[i].freq,
			   sched_cfg->channels[i].center_freq1,
			   sched_cfg->channels[i].center_freq2,
			   sched_cfg->channels[i].bandwidth,
			   wpabuf_len(sched_cfg->channels[i].time_bitmap));
	}
}


static void wpas_nan_fill_ndp_schedule(struct wpa_supplicant *wpa_s,
				       struct nan_schedule *sched);

static void wpas_nan_update_local_schedule(struct wpa_supplicant *wpa_s)
{
	struct nan_schedule sched;

	wpas_nan_fill_ndp_schedule(wpa_s, &sched);
	sched.sequence_id = wpa_s->schedule_sequence_id;
	nan_local_sched_update(wpa_s->nan, &sched);
}


/* The configured bitmaps use the slot duration and period of the local capa */
static int wpas_nan_chan_to_tbm(struct wpa_supplicant *wpa_s,
				const struct wpabuf *bitmap,
				struct nan_time_bitmap *tbm)
{
	size_t len = wpabuf_len(bitmap);

	if (len > NAN_TIME_BITMAP_MAX_LEN) {
		wpa_printf(MSG_INFO,
			   "NAN: Time bitmap length %zu exceeds maximum %d",
			   len, NAN_TIME_BITMAP_MAX_LEN);
		return -1;
	}

	os_memset(tbm, 0, sizeof(*tbm));
	tbm->duration = wpa_s->nan_capa.slot_duration >> 5;
	tbm->period = os_ffs(wpa_s->nan_capa.schedule_period) - 7;
	tbm->offset = 0;
	tbm->len = len;
	os_memcpy(tbm->bitmap, wpabuf_head(bitmap), len);

	return 0;
}


/*
 * The NDC is the part of the schedule the connected peers rely on, so it must
 * survive a local schedule update. Only a 3-way renegotiation, which is not
 * supported, could move it.
 */
static bool wpas_nan_sched_covers_ndc(struct wpa_supplicant *wpa_s, u8 map_id,
				      const struct nan_schedule_config *sched)
{
	int i;

	if (!wpa_s->nan_ndc.valid || wpa_s->nan_ndc.map_id != map_id)
		return true;

	for (i = 0; i < sched->num_channels; i++) {
		struct nan_time_bitmap tbm;

		if (sched->channels[i].freq != wpa_s->nan_ndc.freq ||
		    !sched->channels[i].time_bitmap)
			continue;

		if (wpas_nan_chan_to_tbm(wpa_s, sched->channels[i].time_bitmap,
					 &tbm))
			return false;

		return nan_tbm_covers(&tbm, &wpa_s->nan_ndc.tbm);
	}

	return false;
}


/* Fill the channel parameters of a schedule channel from its frequency */
static int wpas_nan_sched_cfg_set_chan(struct wpa_supplicant *wpa_s,
				       struct nan_schedule_channel *chan)
{
	struct nan_sched_chan sched_chan;
	struct nan_chan_entry *chan_entry;

	if (wpas_nan_select_channel_params(wpa_s, chan->freq,
					   &chan->center_freq1,
					   &chan->center_freq2,
					   &chan->bandwidth)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to select channel params for freq %d",
			   chan->freq);
		return -1;
	}

	/* Extract RX NSS from upper nibble of num_antennas */
	chan->rx_nss = (wpa_s->nan_capa.num_antennas >> 4) & 0x0f;

	sched_chan.freq = chan->freq;
	sched_chan.center_freq1 = chan->center_freq1;
	sched_chan.center_freq2 = chan->center_freq2;
	sched_chan.bandwidth = chan->bandwidth;
	chan_entry = (struct nan_chan_entry *) &chan->chan_entry;
	if (nan_get_chan_entry(&sched_chan, chan_entry)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to get channel entry for freq %d",
			   chan->freq);
		return -1;
	}

	return 0;
}


/*
 * Configure the schedule map that is set up in wpa_s->nan_sched_update.sched.
 * With active NDPs, the update is deferred until the driver completes it.
 */
static int wpas_nan_apply_sched_config(struct wpa_supplicant *wpa_s,
				       u8 map_id)
{
	struct nan_schedule_config *sched_cfg = &wpa_s->nan_sched_update.sched;
	struct nan_schedule_config old_sched_cfg;
	struct nan_schedule sched;
	int ret;

	if (!wpas_nan_sched_covers_ndc(wpa_s, map_id, sched_cfg)) {
		wpa_printf(MSG_INFO,
			   "NAN: New schedule for map %u doesn't cover the established NDC",
			   map_id);
		return -1;
	}

	sched_cfg->avail_attr = wpabuf_alloc(NAN_AVAIL_ATTR_MAX_LEN);
	if (!sched_cfg->avail_attr) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to allocate memory for Availability attribute");
		return -1;
	}

	/* Keep previous schedule configuration as we may need to restore it */
	os_memcpy(&old_sched_cfg, &wpa_s->nan_sched[map_id - 1],
		  sizeof(old_sched_cfg));

	os_memcpy(&wpa_s->nan_sched[map_id - 1], sched_cfg, sizeof(*sched_cfg));
	wpas_nan_fill_ndp_schedule(wpa_s, &sched);

	ret = nan_convert_sched_to_avail_attrs(wpa_s->nan,
					       wpa_s->schedule_sequence_id + 1,
					       BIT(map_id),
					       sched.n_chans, sched.chans,
					       sched_cfg->avail_attr,
					       false);

	/* Restore previous schedule configuration */
	os_memcpy(&wpa_s->nan_sched[map_id - 1], &old_sched_cfg,
		  sizeof(old_sched_cfg));
	if (ret < 0) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to convert schedule to Availability Attributes for map_id %d",
			   map_id);
		return -1;
	}

	/* Like the NDC, the Immutable Schedules of the NDLs have to stay */
	if (!nan_sched_keeps_immutable(wpa_s->nan, &sched)) {
		wpa_printf(MSG_INFO,
			   "NAN: New schedule for map %u doesn't keep an Immutable Schedule of an NDL",
			   map_id);
		return -1;
	}

	if (nan_has_active_ndp(wpa_s->nan)) {
		wpa_printf(MSG_DEBUG, "NAN: Set schedule config as deferred");
		sched_cfg->deferred = true;
		wpa_s->nan_sched_update.map_id = map_id;
		nan_set_sched_update_pending(wpa_s->nan, true);
	}

	nan_dump_sched_config("NAN: Set schedule config", sched_cfg);
	ret = wpa_drv_nan_config_schedule(wpa_s, map_id, sched_cfg);
	if (ret < 0) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to configure NAN schedule map_id %d",
			   map_id);
		os_memcpy(&wpa_s->nan_sched[map_id - 1], &old_sched_cfg,
			  sizeof(old_sched_cfg));
		nan_set_sched_update_pending(wpa_s->nan, false);
		return ret;
	}

	if (!sched_cfg->deferred) {
		/* Store the configured schedule */
		wpa_s->schedule_sequence_id++;
		clear_sched_config(&wpa_s->nan_sched[map_id - 1]);
		os_memcpy(&wpa_s->nan_sched[map_id - 1], sched_cfg,
			  sizeof(*sched_cfg));
		os_memset(sched_cfg, 0, sizeof(*sched_cfg));
		wpas_nan_update_local_schedule(wpa_s);
		wpas_nan_update_non_evac(wpa_s);

		/*
		 * Notify about schedule update completion also for the
		 * non-deferred case. For deferred updates the driver will
		 * generate the event. This allows the user to unconditionally
		 * wait for the event after configuring the schedule.
		 */
		eloop_register_timeout(0, 0, wpas_nan_sched_update_done_timeout,
				       wpa_s, NULL);
	}

	return 0;
}


/*
 * Whether the local schedule with another configuration of a map keeps the
 * Immutable Schedules of the NDLs
 */
static bool wpas_nan_map_keeps_immutable(struct wpa_supplicant *wpa_s,
					 u8 map_id,
					 const struct nan_schedule_config *cfg)
{
	struct nan_schedule_config old_cfg;
	struct nan_schedule sched;

	os_memcpy(&old_cfg, &wpa_s->nan_sched[map_id - 1], sizeof(old_cfg));
	os_memcpy(&wpa_s->nan_sched[map_id - 1], cfg, sizeof(*cfg));
	wpas_nan_fill_ndp_schedule(wpa_s, &sched);
	os_memcpy(&wpa_s->nan_sched[map_id - 1], &old_cfg, sizeof(old_cfg));

	return nan_sched_keeps_immutable(wpa_s->nan, &sched);
}


/* Parse format NAN_SCHED_CONFIG_MAP map_id=<id> [freq:bitmap_hex]..
 * If no bitmaps provided - clear the map */
int wpas_nan_sched_config_map(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_schedule_config *sched_cfg = &wpa_s->nan_sched_update.sched;
	char *token, *context = NULL;
	u8 map_id;
	char *pos;
	int *shared_freqs;
	int shared_freqs_count, unused_freqs_count, ret = -1;
	struct bitfield *bf_total;
	unsigned int expected_bitmap_len;
	bool cdw_overwrite_2g = false, cdw_overwrite_5g = false;

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	if (sched_cfg->deferred) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Previous schedule update is still pending");
		return -1;
	}

	if (os_strncmp(cmd, "map_id=", 7) != 0) {
		wpa_printf(MSG_INFO, "NAN: Invalid schedule map format");
		return -1;
	}

	map_id = atoi(cmd + 7);

	if (!map_id || map_id >= MAX_NAN_RADIOS) {
		wpa_printf(MSG_INFO, "NAN: Invalid map_id %d", map_id);
		return -1;
	}

	if (map_id > wpa_s->nan_capa.num_radios) {
		wpa_printf(MSG_INFO,
			   "NAN: map_id %d exceeds number of supported NAN radios %d",
			   map_id, wpa_s->nan_capa.num_radios);
		return -1;
	}

	if (!wpa_s->nan_capa.schedule_period ||
	    !wpa_s->nan_capa.slot_duration) {
		    wpa_printf(MSG_INFO,
			       "NAN: Driver doesn't advertise support for NAN scheduling");
		    return -1;
	}

	expected_bitmap_len = (wpa_s->nan_capa.schedule_period /
			       wpa_s->nan_capa.slot_duration + 7) / 8;

	os_memset(sched_cfg, 0, sizeof(*sched_cfg));

	pos = os_strchr(cmd + 7, ' ');
	if (!pos) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing freq:timebitmap pairs - cleanup schedule");

		if (wpa_s->nan_ndc.valid && wpa_s->nan_ndc.map_id == map_id) {
			wpa_printf(MSG_INFO,
				   "NAN: Cannot clear map %u - it holds the established NDC",
				   map_id);
			return -1;
		}

		if (!wpas_nan_map_keeps_immutable(wpa_s, map_id, sched_cfg)) {
			wpa_printf(MSG_INFO,
				   "NAN: Cannot clear map %u - it holds an Immutable Schedule of an NDL",
				   map_id);
			return -1;
		}

		ret = wpa_drv_nan_config_schedule(wpa_s, map_id, sched_cfg);
		if (!ret) {
			clear_sched_config(&wpa_s->nan_sched[map_id - 1]);
			wpa_s->schedule_sequence_id++;
			wpas_nan_update_local_schedule(wpa_s);
			if (map_id == 1)
				wpa_s->nan_sched_default = false;
		}

		return ret;
	}

	/* Allocate one extra element so it will be 0 terminated int_array */
	shared_freqs = os_calloc(wpa_s->num_multichan_concurrent + 1,
				 sizeof(int));
	if (!shared_freqs) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to allocate memory for shared freqs");
		return -1;
	}

	shared_freqs_count =
		get_shared_radio_freqs(wpa_s, shared_freqs,
				       wpa_s->num_multichan_concurrent,
				       false);

	unused_freqs_count = wpa_s->nan_capa.sched_chans - shared_freqs_count;

	bf_total = bitfield_alloc(wpa_s->nan_capa.schedule_period /
				  wpa_s->nan_capa.slot_duration);
	if (!bf_total) {
		wpa_printf(MSG_INFO,
			  "NAN: Failed to allocate bitfield for total schedule");
		goto out;
	}

	/* Parse freq:timebitmap pairs and optional CDW overwrite flags */
	pos++;
	while ((token = str_token(pos, " ", &context))) {
		if (os_strcmp(token, "cdw_overwrite_low_band") == 0) {
			cdw_overwrite_2g = true;
			continue;
		}
		if (os_strcmp(token, "cdw_overwrite_high_band") == 0) {
			cdw_overwrite_5g = true;
			continue;
		}
		int j, i = sched_cfg->num_channels;
		struct bitfield *bf_chan = NULL;
		char *colon = os_strchr(token, ':');

		if (i >= wpa_s->nan_capa.sched_chans) {
			wpa_printf(MSG_INFO,
				   "NAN: Exceeded max channels per radio %u",
				   wpa_s->nan_capa.sched_chans);
			goto out;
		}

		if (!colon) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid freq:timebitmap format");
			goto out;
		}

		sched_cfg->channels[i].freq = atoi(token);
		if (sched_cfg->channels[i].freq <= 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid frequency %d",
				   sched_cfg->channels[i].freq);
			goto out;
		}

		for (j = 0; j < i; j++) {
			if (sched_cfg->channels[j].freq ==
			    sched_cfg->channels[i].freq) {
				wpa_printf(MSG_INFO,
					   "NAN: Duplicate frequency %d",
					   sched_cfg->channels[i].freq);
				goto out;
			}
		}

		if (wpas_nan_sched_cfg_set_chan(wpa_s,
						&sched_cfg->channels[i]))
			goto out;

		if (!int_array_includes(shared_freqs,
					sched_cfg->channels[i].freq)) {
			if (!unused_freqs_count) {
				wpa_printf(MSG_INFO,
					   "NAN: No unused radio frequency available for freq %d",
					   sched_cfg->channels[i].freq);
				goto out;
			}

			unused_freqs_count--;
		}

		sched_cfg->channels[i].time_bitmap =
			wpabuf_parse_bin(colon + 1);
		if (!sched_cfg->channels[i].time_bitmap) {
			wpa_printf(MSG_INFO, "NAN: Invalid time bitmap");
			goto out;
		}

		sched_cfg->num_channels++;

		if (wpabuf_len(sched_cfg->channels[i].time_bitmap) !=
		    expected_bitmap_len) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid bitmap length (%zu) for period=%d, slot length=%d",
				   wpabuf_len(sched_cfg->channels[i].time_bitmap),
				   wpa_s->nan_capa.schedule_period,
				   wpa_s->nan_capa.slot_duration);
			goto out;
		}

		bf_chan = bitfield_alloc_data(
			wpabuf_head(sched_cfg->channels[i].time_bitmap),
			wpabuf_len(sched_cfg->channels[i].time_bitmap));
		if (!bf_chan) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to allocate bitfield for channel schedule");
			goto out;
		}

		if (bitfield_intersects(bf_total, bf_chan)) {
			wpa_printf(MSG_INFO,
				   "NAN: Overlapping time bitmap detected for freq %d",
				   sched_cfg->channels[i].freq);
			bitfield_free(bf_chan);
			goto out;
		}

		bitfield_union_in_place(bf_total, bf_chan);
		bitfield_free(bf_chan);
	}

	ret = wpas_nan_apply_sched_config(wpa_s, map_id);
	if (ret)
		goto out;

	/* A configured schedule replaces the default one */
	if (map_id == 1)
		wpa_s->nan_sched_default = false;

	/* Update CDW overwrite map_id for the specified band */
	if (cdw_overwrite_2g || cdw_overwrite_5g)
		nan_set_cdw_overwrite(wpa_s->nan,
				      cdw_overwrite_2g ? map_id : -1,
				      cdw_overwrite_5g ? map_id : -1);

out:
	os_free(bf_total);
	os_free(shared_freqs);
	if (ret)
		clear_sched_config(sched_cfg);

	return ret;
}


/*
 * All slots but the ones of the DWs: the 2.4 GHz DW starts every 512 TU
 * interval and the 5 GHz DW starts 128 TUs later (Wi-Fi Aware R5, 3.3).
 */
static struct wpabuf * wpas_nan_default_bitmap(struct wpa_supplicant *wpa_s)
{
	unsigned int slot_duration = wpa_s->nan_capa.slot_duration;
	unsigned int n_slots;
	unsigned int len, tu, slot;
	bool dw_5g = wpa_s->nan_cluster_config.dual_band &&
		(wpa_s->nan_capa.drv_flags &
		 WPA_DRIVER_FLAGS_NAN_SUPPORT_DUAL_BAND);
	struct wpabuf *buf;
	u8 *bitmap;

	if (slot_duration == 0)
		return NULL;
	n_slots = wpa_s->nan_capa.schedule_period / slot_duration;
	len = (n_slots + 7) / 8;
	if (len == 0)
		return NULL;

	buf = wpabuf_alloc(len);
	if (!buf)
		return NULL;

	bitmap = wpabuf_put(buf, len);
	os_memset(bitmap, 0xff, len);
	if (n_slots % 8)
		bitmap[len - 1] = BIT(n_slots % 8) - 1;

	for (tu = 0; tu < wpa_s->nan_capa.schedule_period; tu += 512) {
		slot = tu / slot_duration;
		bitmap[slot / 8] &= ~BIT(slot % 8);

		slot = (tu + 128) / slot_duration;
		if (dw_5g && slot < n_slots)
			bitmap[slot / 8] &= ~BIT(slot % 8);
	}

	return buf;
}


/*
 * Without a configured schedule, NAN uses the channel of another interface on
 * the radio, so that it does not take the radio off that channel: map 1 with
 * the channel in all slots but the ones of the DWs. NAN_SCHED_CONFIG_MAP for
 * map 1 replaces it. The default schedule follows a change of the channel only
 * while no NDP is active.
 */
static void wpas_nan_default_sched(struct wpa_supplicant *wpa_s)
{
	struct nan_schedule_config *sched_cfg = &wpa_s->nan_sched_update.sched;
	struct nan_schedule_channel *chan = &sched_cfg->channels[0];
	int freqs[8], n, i, freq = 0;

	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		if (wpa_s->nan_sched[i].num_channels &&
		    !(i == 0 && wpa_s->nan_sched_default))
			return;
	}

	if (!wpa_s->nan_capa.schedule_period ||
	    !wpa_s->nan_capa.slot_duration || sched_cfg->deferred ||
	    nan_has_active_ndp(wpa_s->nan))
		return;

	n = get_shared_radio_freqs(wpa_s, freqs, ARRAY_SIZE(freqs), false);
	for (i = 0; i < n && !freq; i++) {
		int cf1, cf2, bw;

		if (!wpas_nan_select_channel_params(wpa_s, freqs[i], &cf1, &cf2,
						    &bw))
			freq = freqs[i];
	}

	if (!freq || (wpa_s->nan_sched_default &&
		      wpa_s->nan_sched[0].channels[0].freq == freq))
		return;

	os_memset(sched_cfg, 0, sizeof(*sched_cfg));
	chan->freq = freq;
	chan->time_bitmap = wpas_nan_default_bitmap(wpa_s);
	sched_cfg->num_channels = 1;
	if (!chan->time_bitmap || wpas_nan_sched_cfg_set_chan(wpa_s, chan) ||
	    wpas_nan_apply_sched_config(wpa_s, 1)) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to configure the default schedule on %d MHz",
			   freq);
		clear_sched_config(sched_cfg);
		return;
	}

	wpa_printf(MSG_DEBUG, "NAN: Default schedule on %d MHz", freq);
	wpa_s->nan_sched_default = true;
}


static struct wpabuf * wpas_nan_build_ndp_elems(struct wpa_supplicant *wpa_s)
{
	struct ieee80211_ht_capabilities *ht_cap;
	struct ieee80211_vht_capabilities *vht_cap;
	u8 he_mcs_nss_size = 0, he_ppet_size = 0;
	size_t len;
	struct wpabuf *buf;

	/* Include HT and VHT Capability elements */
	len = 2 + sizeof(struct ieee80211_ht_capabilities);
	if (wpa_s->nan_capa.vht_valid)
		len += 2 + sizeof(struct ieee80211_vht_capabilities);

	if (wpa_s->nan_capa.vht_valid && wpa_s->nan_capa.he_valid) {
		he_mcs_nss_size =
			ieee80211_he_mcs_set_size(
				wpa_s->nan_capa.he_capab.phy_cap);
		he_ppet_size =
			ieee80211_he_ppet_size(
				wpa_s->nan_capa.he_capab.ppet[0],
				wpa_s->nan_capa.he_capab.phy_cap);

		len += 3 + IEEE80211_HE_CAPAB_MIN_LEN + he_mcs_nss_size +
		       he_ppet_size;
	}

	buf = wpabuf_alloc(len);
	if (!buf)
		return NULL;

	wpabuf_put_u8(buf, WLAN_EID_HT_CAP);
	wpabuf_put_u8(buf, sizeof(*ht_cap));
	ht_cap = wpabuf_put(buf, sizeof(*ht_cap));
	ht_cap->ht_capabilities_info = host_to_le16(wpa_s->nan_capa.ht_capab);
	ht_cap->a_mpdu_params = wpa_s->nan_capa.ht_ampdu_params;
	os_memcpy(ht_cap->supported_mcs_set, wpa_s->nan_capa.ht_mcs_set,
		  sizeof(ht_cap->supported_mcs_set));

	if (!wpa_s->nan_capa.vht_valid)
		return buf;

	wpabuf_put_u8(buf, WLAN_EID_VHT_CAP);
	wpabuf_put_u8(buf, sizeof(*vht_cap));
	vht_cap = wpabuf_put(buf, sizeof(*vht_cap));
	vht_cap->vht_capabilities_info =
		host_to_le32(wpa_s->nan_capa.vht_capab);
	os_memcpy(&vht_cap->vht_supported_mcs_set,
		  wpa_s->nan_capa.vht_mcs_set,
		  sizeof(vht_cap->vht_supported_mcs_set));

	if (!wpa_s->nan_capa.he_valid)
		return buf;

	wpabuf_put_u8(buf, WLAN_EID_EXTENSION);
	wpabuf_put_u8(buf, 1 + IEEE80211_HE_CAPAB_MIN_LEN + he_mcs_nss_size +
		      he_ppet_size);
	wpabuf_put_u8(buf, WLAN_EID_EXT_HE_CAPABILITIES);
	wpabuf_put_data(buf, wpa_s->nan_capa.he_capab.mac_cap,
			sizeof(wpa_s->nan_capa.he_capab.mac_cap));
	wpabuf_put_data(buf, wpa_s->nan_capa.he_capab.phy_cap,
			sizeof(wpa_s->nan_capa.he_capab.phy_cap));
	wpabuf_put_data(buf, &wpa_s->nan_capa.he_capab.mcs, he_mcs_nss_size);
	wpabuf_put_data(buf, &wpa_s->nan_capa.he_capab.ppet, he_ppet_size);

	return buf;
}


static int
wpas_nan_fill_ndp_schedule_chan(struct wpa_supplicant *wpa_s,
				struct nan_schedule *sched, int map_id,
				const struct nan_schedule_channel *chan)
{
	struct nan_chan_schedule *chan_sched;
	struct nan_time_bitmap tbm, *dst;

	/* None of these should happen */
	if (!chan->time_bitmap) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing time bitmap for map_id %d freq %d",
			   map_id + 1, chan->freq);
		return -1;
	}

	if (wpas_nan_chan_to_tbm(wpa_s, chan->time_bitmap, &tbm))
		return -1;

	chan_sched = &sched->chans[sched->n_chans++];
	chan_sched->map_id = map_id + 1;
	chan_sched->chan.freq = chan->freq;
	chan_sched->chan.center_freq1 = chan->center_freq1;
	chan_sched->chan.center_freq2 = chan->center_freq2;
	chan_sched->chan.bandwidth = chan->bandwidth;

	dst = &chan_sched->committed;
#ifdef CONFIG_TESTING_OPTIONS
	if (wpa_s->nan_force_conditional_sched) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Using conditional TBM for schedule channel");
		dst = &chan_sched->conditional;
	}
#endif /* CONFIG_TESTING_OPTIONS */

	os_memcpy(dst, &tbm, sizeof(*dst));

	wpa_printf(MSG_DEBUG,
		   "NAN: NDP schedule channel added: map_id=%d freq=%d center_freq1=%d center_freq2=%d bandwidth=%d",
		   chan_sched->map_id,
		   chan_sched->chan.freq,
		   chan_sched->chan.center_freq1,
		   chan_sched->chan.center_freq2,
		   chan_sched->chan.bandwidth);

	return 0;
}


static void wpas_nan_fill_ndp_schedule(struct wpa_supplicant *wpa_s,
				       struct nan_schedule *sched)
{
	int map_id;

	os_memset(sched, 0, sizeof(*sched));

	/* Fill the NAN schedule structure from the schedule config */
	for (map_id = 0; map_id < MAX_NAN_RADIOS; map_id++) {
		int i;
		struct nan_schedule_config *sched_cfg =
			&wpa_s->nan_sched[map_id];

		for (i = 0; i < wpa_s->nan_sched[map_id].num_channels; i++) {
			struct nan_schedule_channel *chan;

			chan = &sched_cfg->channels[i];
			if (wpas_nan_fill_ndp_schedule_chan(wpa_s, sched,
							    map_id, chan)
			    < 0)
				return;
		}
	}

	/* Mark all supported radios - for potential availability */
	sched->map_ids_bitmap = (BIT(wpa_s->nan_capa.num_radios) - 1) << 1;
}


static int wpas_nan_get_ndc_map_id(struct wpa_supplicant *wpa_s, int freq)
{
	int i;

	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		struct nan_schedule_config *sched_cfg = &wpa_s->nan_sched[i];
		int j;

		for (j = 0; j < sched_cfg->num_channels; j++) {
			if (sched_cfg->channels[j].freq == freq) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Found local NDC map_id %d for peer NDC freq %d",
					   i + 1, freq);
				return i + 1;
			}
		}
	}

	return -1;
}


/*
 * The device can be in an NDC if the local channel with the frequency of the
 * NDC has its slots, as the preferred primary channel in the NDC slots has to
 * be the one of the peer (Wi-Fi Aware R5, 6.2.3.3).
 */
static const struct nan_chan_schedule *
wpas_nan_local_ndc_chan(const struct nan_ndp_params *ndp, int freq,
			const struct nan_time_bitmap *ndc)
{
	unsigned int i;

	for (i = 0; i < ndp->sched.n_chans; i++) {
		const struct nan_chan_schedule *chan = &ndp->sched.chans[i];

		if (chan->chan.freq == freq && nan_chan_sched_covers(chan, ndc))
			return chan;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: The NDC is not in the local schedule on %d MHz", freq);
	return NULL;
}


/*
 * Anything the peer could have done differently is reported as a rejection
 * through the response status. -1 is returned only when the confirm cannot
 * be built at all.
 */
static int wpas_nan_select_ndc_copy_peers(struct wpa_supplicant *wpa_s,
					  struct nan_ndp_params *ndp)
{
	struct nan_peer_schedule peer_sched;
	const struct nan_chan_schedule *chan;
	int ret, freq;
	u8 map_id;

	wpa_printf(MSG_DEBUG, "NAN: NDP CONF - use the NDC from peer");
	ret = nan_peer_get_schedule_info(wpa_s->nan, ndp->ndp_id.peer_nmi,
					 &peer_sched);
	if (ret) {
		wpa_printf(MSG_DEBUG, "NAN: Failed to get peer schedule info");
		return -1;
	}

	for (map_id = 0; map_id < peer_sched.n_maps; map_id++) {
		if (!peer_sched.maps[map_id].ndc.len)
			continue;

		freq = nan_get_peer_ndc_freq(&peer_sched, map_id);
		if (freq < 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to get NDC frequency from peer schedule");
			goto reject;
		}

		/*
		 * Must be in the slots of our NDC on its channel, or reject
		 * instead of adopting a second one. An NDC with another ID in
		 * the same slots is accepted (Wi-Fi Aware R5, 6.2.3.2).
		 */
		if (wpas_nan_ndc_in_use(wpa_s, ndp->ndp_id.peer_nmi) &&
		    (freq != wpa_s->nan_ndc.freq ||
		     !nan_tbm_equal(&peer_sched.maps[map_id].ndc,
				    &wpa_s->nan_ndc.tbm))) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Peer's NDC does not match the already established NDC (freq=%d)",
				   wpa_s->nan_ndc.freq);
			goto reject;
		}

		/* The device has to be present in the NDC it confirms */
		chan = wpas_nan_local_ndc_chan(ndp, freq,
					       &peer_sched.maps[map_id].ndc);
		if (!chan)
			goto reject;

		ndp->sched.ndc_map_id = chan->map_id;
		os_memcpy(&ndp->sched.ndc, &peer_sched.maps[map_id].ndc,
			  sizeof(ndp->sched.ndc));
		return 0;
	}

	wpa_printf(MSG_DEBUG, "NAN: No NDC found in peer schedule");

reject:
	ndp->u.resp.status = NAN_NDP_STATUS_REJECTED;
	ndp->u.resp.reason_code = NAN_REASON_NDL_UNACCEPTABLE;
	return 0;
}


static void wpas_nan_select_established_ndc(struct wpa_supplicant *wpa_s,
					    struct nan_ndp_params *ndp)
{
	struct nan_peer_schedule peer_sched;
	int i;

	/* Only a channel advertised for this NDP can carry the NDC */
	for (i = 0; i < ndp->sched.n_chans; i++) {
		if (ndp->sched.chans[i].chan.freq == wpa_s->nan_ndc.freq)
			break;
	}

	if (i == ndp->sched.n_chans) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Established NDC (freq=%d) is not part of this NDP schedule",
			   wpa_s->nan_ndc.freq);

		/* The NDC attribute is optional in a Request */
		if (ndp->type == NAN_NDP_ACTION_REQ)
			return;

		goto reject;
	}

	/*
	 * The NDC has to be in the intersection of the local and the peer
	 * schedules. When building a Response the peer availability is known
	 * from the Request, so an NDC that the peer cannot host is rejected
	 * right away. When sending a Request the peer availability may still
	 * change, so propose the NDC and let the peer counter or reject.
	 */
	if (ndp->type != NAN_NDP_ACTION_REQ &&
	    !nan_peer_get_schedule_info(wpa_s->nan, ndp->ndp_id.peer_nmi,
					&peer_sched) &&
	    nan_peer_sched_conflicts_with_ndc(&peer_sched,
					      wpa_s->nan_ndc.freq,
					      &wpa_s->nan_ndc.tbm)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Peer is not available on the established NDC (freq=%d)",
			   wpa_s->nan_ndc.freq);
		goto reject;
	}

	os_memcpy(&ndp->sched.ndc, &wpa_s->nan_ndc.tbm, sizeof(ndp->sched.ndc));
	ndp->sched.ndc_map_id = ndp->sched.chans[i].map_id;
	os_memcpy(ndp->sched.ndc_id, wpa_s->nan_ndc.id,
		  sizeof(ndp->sched.ndc_id));
	return;

reject:
	ndp->u.resp.status = NAN_NDP_STATUS_REJECTED;
	ndp->u.resp.reason_code = NAN_REASON_NDL_UNACCEPTABLE;
}


/*
 * A responder can join the NDC that the initiator proposed if the initiator is
 * on one channel in all slots of the NDC and the local schedule has the same
 * channel in them, as the preferred primary channel of the responder in the NDC
 * slots has to be the one of the initiator (Wi-Fi Aware R5, 6.2.3.3).
 */
static bool wpas_nan_join_peer_ndc(struct wpa_supplicant *wpa_s,
				   struct nan_ndp_params *ndp)
{
	struct nan_peer_schedule peer_sched;
	const struct nan_chan_schedule *chan;
	const struct nan_map *map = NULL;
	u8 ndc_id[ETH_ALEN];
	unsigned int i;
	int freq;

	if (nan_peer_get_schedule_info(wpa_s->nan, ndp->ndp_id.peer_nmi,
				       &peer_sched) ||
	    nan_peer_get_ndc_id(wpa_s->nan, ndp->ndp_id.peer_nmi, ndc_id))
		return false;

	for (i = 0; i < peer_sched.n_maps; i++) {
		if (peer_sched.maps[i].ndc.len) {
			map = &peer_sched.maps[i];
			break;
		}
	}
	if (!map)
		return false;

	freq = nan_get_peer_ndc_freq(&peer_sched, i);
	if (freq < 0 || nan_peer_map_covers(map, freq, &map->ndc) != 1) {
		wpa_printf(MSG_DEBUG,
			   "NAN: The proposed NDC is not on one channel of the initiator");
		return false;
	}

	chan = wpas_nan_local_ndc_chan(ndp, freq, &map->ndc);
	if (!chan)
		return false;

	os_memcpy(&ndp->sched.ndc, &map->ndc, sizeof(ndp->sched.ndc));
	ndp->sched.ndc_map_id = chan->map_id;
	os_memcpy(ndp->sched.ndc_id, ndc_id, ETH_ALEN);
	wpa_printf(MSG_DEBUG,
		   "NAN: Join the NDC " MACSTR " of the initiator on %d MHz",
		   MAC2STR(ndc_id), freq);
	return true;
}


/* The time bitmap of a local channel with the slots of the local schedule */
static const struct nan_time_bitmap *
wpas_nan_ndc_chan_tbm(struct wpa_supplicant *wpa_s,
		      const struct nan_chan_schedule *chan)
{
#ifdef CONFIG_TESTING_OPTIONS
	if (wpa_s->nan_force_conditional_sched)
		return &chan->conditional;
#endif /* CONFIG_TESTING_OPTIONS */
	return &chan->committed;
}


/*
 * The bit of the default NDC slot of a channel in a local time bitmap, i.e., of
 * the NAN Slot immediately following the 5 GHz DW on channel 149 or 44, or with
 * 16 TU slots, the 2.4 GHz DW on channel 6 (Wi-Fi Aware R5, Table 15). With
 * longer slots, the NAN Slot after the 5 GHz DW is in the slot of the DW.
 * Returns -1 if the channel has none.
 */
static int wpas_nan_default_ndc_bit(struct wpa_supplicant *wpa_s, int freq)
{
	unsigned int slot_duration = wpa_s->nan_capa.slot_duration;

	if (!slot_duration)
		return -1;

	if (freq == 5745 || freq == 5220)
		return 128 / slot_duration + !!(slot_duration == 16);

	if (freq == 2437 && slot_duration == 16)
		return 1;

	return -1;
}


/* Whether a bit of a local time bitmap is a DW slot (with 16 TU slots) */
static bool wpas_nan_dw_slot(struct wpa_supplicant *wpa_s, int bit)
{
	/* The 2.4 GHz and 5 GHz DWs start at TU 0 and 128 of each 512 TUs */
	return wpa_s->nan_capa.slot_duration == 16 &&
		(bit % 32 == 0 || bit % 32 == 8);
}


/*
 * Select the slot of a new NDC in the time bitmaps of the first n_tbms local
 * channels: the default NDC slot of a channel, which is recommended for a new
 * NDC (Wi-Fi Aware R5, 6.2.3.3), or else the first slot that is not in a DW,
 * since an NDC in a DW slot is not usable for data, or the first slot as the
 * last resort. Returns the bit of the slot in the time bitmap of channel
 * *chan_idx, or -1 if there is no slot.
 */
static int wpas_nan_new_ndc_slot(struct wpa_supplicant *wpa_s,
				 const struct nan_schedule *sched,
				 const struct nan_time_bitmap *tbms,
				 int n_tbms, int *chan_idx)
{
	int c, bit, pass;

	for (c = 0; c < n_tbms; c++) {
		bit = wpas_nan_default_ndc_bit(wpa_s,
					       sched->chans[c].chan.freq);
		if (bit >= 0 && bit < tbms[c].len * 8 &&
		    (tbms[c].bitmap[bit / 8] & BIT(bit % 8))) {
			*chan_idx = c;
			return bit;
		}
	}

	for (pass = 0; pass < 2; pass++) {
		for (c = 0; c < n_tbms; c++) {
			for (bit = 0; bit < tbms[c].len * 8; bit++) {
				if (!(tbms[c].bitmap[bit / 8] & BIT(bit % 8)) ||
				    (!pass && wpas_nan_dw_slot(wpa_s, bit)))
					continue;
				*chan_idx = c;
				return bit;
			}
		}
	}

	return -1;
}


static int wpas_nan_select_ndc(struct wpa_supplicant *wpa_s,
			       struct nan_ndp_params *ndp)
{
	struct nan_time_bitmap common[NAN_SCHEDULE_MAX_CHANNELS];
	struct nan_peer_schedule peer_sched;
	int c = 0, bit = -1;

	if (ndp->type == NAN_NDP_ACTION_REQ && !wpa_s->nan_ndc_in_req) {
		/*
		 * The NDC attribute is optional in a Request, so propose the
		 * NDC of the device if there is one and otherwise let the peer
		 * decide, unless configured to always include an NDC in
		 * Request frames.
		 */
		if (wpas_nan_ndc_in_use(wpa_s, ndp->ndp_id.peer_nmi))
			wpas_nan_select_established_ndc(wpa_s, ndp);

		return 0;
	}

	/* For a successful confirm, copy the peer's NDC */
	if (ndp->type == NAN_NDP_ACTION_CONF &&
	    ndp->u.resp.status == NAN_NDP_STATUS_ACCEPTED)
		return wpas_nan_select_ndc_copy_peers(wpa_s, ndp);

	/*
	 * Building a Response: reuse the NDC of the device instead of picking
	 * a new one
	 */
	if (wpas_nan_ndc_in_use(wpa_s, ndp->ndp_id.peer_nmi)) {
		wpas_nan_select_established_ndc(wpa_s, ndp);
		return 0;
	}

	/* Otherwise, join the NDC of the initiator when possible */
	if (ndp->type == NAN_NDP_ACTION_RESP &&
	    wpas_nan_join_peer_ndc(wpa_s, ndp))
		return 0;

	/*
	 * Or create a new NDC. The NDC that a responder selects has to be in
	 * the availability of the initiator (Wi-Fi Aware R5, Table 17), and
	 * the initiator can confirm the NDC of a counter proposal only if it
	 * is present in it, so take a slot in which the initiator is on the
	 * same channel, if there is any.
	 */
	if (!nan_peer_get_schedule_info(wpa_s->nan, ndp->ndp_id.peer_nmi,
					&peer_sched)) {
		for (c = 0; c < ndp->sched.n_chans; c++) {
			const struct nan_chan_schedule *chan =
				&ndp->sched.chans[c];

			common[c] = *wpas_nan_ndc_chan_tbm(wpa_s, chan);
			if (nan_tbm_peer_common(&common[c], &peer_sched,
						chan->chan.freq) < 0)
				os_memset(common[c].bitmap, 0,
					  sizeof(common[c].bitmap));
		}
		bit = wpas_nan_new_ndc_slot(wpa_s, &ndp->sched, common,
					    ndp->sched.n_chans, &c);
	}

	/* Otherwise, take it from the local schedule only */
	if (bit < 0) {
		wpa_printf(MSG_DEBUG,
			   "NAN: No slot common with the peer for a new NDC");
		common[0] = *wpas_nan_ndc_chan_tbm(wpa_s, &ndp->sched.chans[0]);
		bit = wpas_nan_new_ndc_slot(wpa_s, &ndp->sched, common, 1, &c);
	}

	if (bit < 0) {
		wpa_printf(MSG_INFO, "NAN: No slot available for a new NDC");
		return -1;
	}

	os_memcpy(&ndp->sched.ndc, &common[c], sizeof(ndp->sched.ndc));
	os_memset(ndp->sched.ndc.bitmap, 0, sizeof(ndp->sched.ndc.bitmap));
	ndp->sched.ndc.bitmap[bit / 8] = BIT(bit % 8);
	ndp->sched.ndc_map_id = ndp->sched.chans[c].map_id;

	/*
	 * Generate the new NDC's ID now, while we know everything else
	 * about it.
	 */
	if (os_get_random(ndp->sched.ndc_id, sizeof(ndp->sched.ndc_id)) < 0) {
		wpa_printf(MSG_INFO, "NAN: Failed to generate NDC ID");
		return -1;
	}

	/* nan_ndc.valid stays false until the NDP actually connects */
	os_memcpy(wpa_s->nan_ndc.id, ndp->sched.ndc_id, ETH_ALEN);
	wpa_s->nan_ndc.map_id = ndp->sched.ndc_map_id;
	wpa_s->nan_ndc.freq = ndp->sched.chans[c].chan.freq;
	os_memcpy(&wpa_s->nan_ndc.tbm, &ndp->sched.ndc,
		  sizeof(wpa_s->nan_ndc.tbm));

	return 0;
}


static int wpas_nan_set_ndp_schedule(struct wpa_supplicant *wpa_s,
				     struct nan_ndp_params *ndp)
{
	/* Set schedule for request or successful response */
	if (ndp->type != NAN_NDP_ACTION_REQ &&
	    ndp->u.resp.status == NAN_NDP_STATUS_REJECTED)
		return 0;

	wpas_nan_fill_ndp_schedule(wpa_s, &ndp->sched);

	if (!ndp->sched.n_chans) {
		wpa_printf(MSG_DEBUG,
			   "NAN: No channels configured for NDP schedule");
		return -1;
	}

	/* Set sequence ID */
	ndp->sched.sequence_id = wpa_s->schedule_sequence_id;

	/* Add additional elements */
	ndp->sched.elems = wpas_nan_build_ndp_elems(wpa_s);

	/* Mark schedule as valid */
	ndp->sched_valid = true;

	if (wpas_nan_select_ndc(wpa_s, ndp))
		return -1;

	/* NDC selection can still reject; a rejection carries no schedule */
	if (ndp->type != NAN_NDP_ACTION_REQ &&
	    ndp->u.resp.status == NAN_NDP_STATUS_REJECTED)
		ndp->sched_valid = false;

	return 0;
}


static char * wpas_nan_parse_password_hex(const char *hexstr)
{
	size_t len = os_strlen(hexstr);
	size_t pwd_len;
	char *pwd;
	size_t i;

	if (!len || len % 2 != 0) {
		wpa_printf(MSG_INFO, "NAN: Invalid password hex length: %zu",
			   len);
		return NULL;
	}

	pwd_len = len / 2;
	pwd = os_malloc(pwd_len + 1);
	if (!pwd)
		return NULL;

	if (hexstr2bin(hexstr, (u8 *) pwd, pwd_len) < 0) {
		wpa_printf(MSG_INFO, "NAN: Invalid password hex data");
		os_free(pwd);
		return NULL;
	}

	/* Reject passwords containing NULL bytes (except the terminator) */
	for (i = 0; i < pwd_len; i++) {
		if (pwd[i] == '\0') {
			wpa_printf(MSG_DEBUG,
				   "NAN: Decoded password contains embedded NUL byte at offset %zu",
				   i);
			os_free(pwd);
			return NULL;
		}
	}

	pwd[pwd_len] = '\0';
	return pwd;
}


static int wpas_nan_fill_nd_pmk(struct wpa_supplicant *wpa_s,
				struct nan_ndp_params *ndp,
				int handle,
				const u8 *publisher_nmi,
				const char *pwd, const char *pmk)
{
	u8 service_id[NAN_SERVICE_ID_LEN];

	if (ndp->sec.csid < NAN_CS_NONE || ndp->sec.csid >= NAN_CS_MAX) {
		wpa_printf(MSG_INFO, "NAN: Invalid CSID value: %d",
			   ndp->sec.csid);
		return -1;
	}

	/*
	 * Get service ID from the local handle (subscribe on
	 * requester and publish on responder)
	 */
	if (!nan_de_is_valid_instance_id(wpa_s->nan_de, handle,
					 ndp->type == NAN_NDP_ACTION_RESP,
					 service_id)) {
		wpa_printf(MSG_INFO,
			   "NAN: Invalid service instance handle: %d",
			   handle);
		return -1;
	}

	/* Paired peers use the ND-PMK selected in nan_handle_ndp_setup(). */
	if (!pwd && !pmk &&
	    nan_pairing_is_peer_paired(wpa_s->nan, ndp->ndp_id.peer_nmi)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Paired peer, use ND-PMK from pairing");
		return 0;
	}

	/*
	 * For NDP response (publisher side), check if the requested CSID
	 * is supported by the service (including open/NAN_CS_NONE).
	 */
	if (ndp->type == NAN_NDP_ACTION_RESP &&
	    !nan_de_service_supports_csid(wpa_s->nan_de, handle,
					  ndp->sec.csid)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: CSID %d not supported by service",
			   ndp->sec.csid);
		return -1;
	}

	if (ndp->sec.csid == NAN_CS_NONE)
		return 0;

	/* Security parameters are not needed in confirmation */
	if (ndp->type == NAN_NDP_ACTION_CONF)
		return 0;

	if (!(wpa_s->nan_supported_csids & BIT(ndp->sec.csid))) {
		wpa_printf(MSG_INFO, "NAN: Requested CSID %d not supported",
			   ndp->sec.csid);
		return -1;
	}

	if ((!pwd || os_strlen(pwd) == 0) && (!pmk || os_strlen(pmk) == 0)) {
		wpa_printf(MSG_INFO,
			   "NAN: Password/PMK required for CSID %d",
			   ndp->sec.csid);
		return -1;
	}

	if (pmk) {
		if (os_strlen(pmk) != PMK_LEN * 2) {
			wpa_printf(MSG_INFO, "NAN: Invalid PMK length: %zu",
				   os_strlen(pmk));
			return -1;
		}

		if (hexstr2bin(pmk, ndp->sec.pmk, PMK_LEN) < 0) {
			wpa_printf(MSG_INFO, "NAN: Invalid PMK hex data");
			return -1;
		}

		return 0;
	}

	/* Derive PMK from password */
	return nan_crypto_derive_nd_pmk(pwd, service_id, ndp->sec.csid,
					publisher_nmi, ndp->sec.pmk);
}


static int wpas_nan_set_gtk(struct wpa_supplicant *ndi_wpa_s,
			    struct nan_ndp_params *ndp, int gtk_csid)
{
	if (ndi_wpa_s->ndi_gtk.gtk.gtk_len) {
		if (ndi_wpa_s->ndi_gtk.csid != gtk_csid) {
			wpa_printf(MSG_INFO,
				   "NAN: NDI GTK CSID mismatch (expected %d, got %d)",
				   gtk_csid, ndi_wpa_s->ndi_gtk.csid);
			return -1;
		}

		os_memcpy(&ndp->sec.gtk, &ndi_wpa_s->ndi_gtk,
			  sizeof(ndp->sec.gtk));
		return 0;
	}

	ndp->sec.gtk.csid = gtk_csid;
	if (gtk_csid == NAN_CS_GTK_GCMP_256 &&
	    (ndi_wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_GCMP_256)) {
		ndp->sec.gtk.gtk.gtk_len = 32;
	} else if (gtk_csid == NAN_CS_GTK_CCMP_128 &&
		   (ndi_wpa_s->drv_enc & WPA_DRIVER_CAPA_ENC_CCMP)) {
		ndp->sec.gtk.gtk.gtk_len = 16;
	} else {
		wpa_printf(MSG_INFO,
			   "NAN: NDI does not support GTK cipher suites");
		return -1;
	}

	if (os_get_random(ndp->sec.gtk.gtk.gtk, ndp->sec.gtk.gtk.gtk_len) < 0) {
		wpa_printf(MSG_INFO, "NAN: Failed to generate GTK");
		return -1;
	}

	ndp->sec.gtk.id = 1;

	wpa_hexdump_key(MSG_DEBUG, "NAN: Generated new GTK",
			ndp->sec.gtk.gtk.gtk, ndp->sec.gtk.gtk.gtk_len);
	return 0;
}


/* Parse <freq>:<bitmap> of a time bitmap on a local channel */
static int wpas_nan_parse_chan_bitmap(const char *pos, int *freq, u8 *bitmap,
				      size_t *len)
{
	const char *hex = os_strchr(pos, ':');
	size_t hex_len;

	if (!hex)
		return -1;
	hex++;
	hex_len = os_strlen(hex);

	*freq = atoi(pos);
	*len = hex_len / 2;
	if (*freq <= 0 || !*len || hex_len % 2 ||
	    *len > NAN_TIME_BITMAP_MAX_LEN ||
	    hexstr2bin(hex, bitmap, *len) < 0)
		return -1;

	return 0;
}


/*
 * Build a time bitmap on the local channel with the given frequency. The
 * bitmap has the format of the NAN_SCHED_CONFIG_MAP bitmaps, so the time
 * bitmap uses the parameters of the channel.
 */
static const struct nan_chan_schedule *
wpas_nan_chan_tbm(const struct nan_schedule *sched, int freq, const u8 *bitmap,
		  size_t len, struct nan_time_bitmap *tbm)
{
	unsigned int i;

	for (i = 0; i < sched->n_chans; i++) {
		const struct nan_chan_schedule *chan = &sched->chans[i];
		const struct nan_time_bitmap *chan_tbm;

		if (chan->chan.freq != freq)
			continue;

		chan_tbm = chan->committed.len ? &chan->committed :
			&chan->conditional;
		os_memset(tbm, 0, sizeof(*tbm));
		tbm->duration = chan_tbm->duration;
		tbm->period = chan_tbm->period;
		tbm->offset = chan_tbm->offset;
		tbm->len = len;
		os_memcpy(tbm->bitmap, bitmap, len);
		return chan;
	}

	wpa_printf(MSG_INFO, "NAN: No local channel on %d MHz", freq);
	return NULL;
}


/* The Immutable Schedule has to be in the slots of its channel */
static int wpas_nan_set_immutable(struct nan_ndp_params *ndp, int freq,
				  const u8 *bitmap, size_t len)
{
	const struct nan_chan_schedule *chan;

	chan = wpas_nan_chan_tbm(&ndp->sched, freq, bitmap, len,
				 &ndp->sched.immutable);
	if (!chan)
		return -1;

	if (!nan_chan_sched_covers(chan, &ndp->sched.immutable)) {
		wpa_printf(MSG_INFO,
			   "NAN: Immutable Schedule is not in the schedule on %d MHz",
			   freq);
		os_memset(&ndp->sched.immutable, 0,
			  sizeof(ndp->sched.immutable));
		return -1;
	}

	ndp->sched.immutable_map_id = chan->map_id;
	return 0;
}


#ifdef CONFIG_TESTING_OPTIONS

/* Replace the NDC of the schedule */
static int wpas_nan_override_ndc(struct nan_ndp_params *ndp, int freq,
				 const u8 *bitmap, size_t len)
{
	const struct nan_chan_schedule *chan;

	chan = wpas_nan_chan_tbm(&ndp->sched, freq, bitmap, len,
				 &ndp->sched.ndc);
	if (!chan)
		return -1;
	ndp->sched.ndc_map_id = chan->map_id;

	/* The established NDC keeps its ID */
	if (is_zero_ether_addr(ndp->sched.ndc_id) &&
	    os_get_random(ndp->sched.ndc_id, sizeof(ndp->sched.ndc_id)) < 0) {
		wpa_printf(MSG_INFO, "NAN: Failed to generate NDC ID");
		return -1;
	}

	wpa_printf(MSG_DEBUG, "NAN: Override the NDC: freq=%d map_id=%u",
		   freq, chan->map_id);
	return 0;
}


/*
 * Replace the NDC of a Response or of a Confirm. Without an established NDC,
 * the NDC of a Response is a new one, which is selected for the peer.
 */
static int wpas_nan_override_resp_ndc(struct wpa_supplicant *wpa_s,
				      struct nan_ndp_params *ndp, int freq,
				      const u8 *bitmap, size_t len)
{
	bool new_ndc = ndp->type == NAN_NDP_ACTION_RESP &&
		!wpas_nan_ndc_in_use(wpa_s, ndp->ndp_id.peer_nmi);

	if (new_ndc)
		os_memset(ndp->sched.ndc_id, 0, sizeof(ndp->sched.ndc_id));

	if (wpas_nan_override_ndc(ndp, freq, bitmap, len) < 0)
		return -1;

	if (new_ndc) {
		os_memcpy(wpa_s->nan_ndc.id, ndp->sched.ndc_id, ETH_ALEN);
		wpa_s->nan_ndc.map_id = ndp->sched.ndc_map_id;
		wpa_s->nan_ndc.freq = freq;
		os_memcpy(&wpa_s->nan_ndc.tbm, &ndp->sched.ndc,
			  sizeof(wpa_s->nan_ndc.tbm));
	}

	return 0;
}

#endif /* CONFIG_TESTING_OPTIONS */


/* Command format NAN_NDP_REQUEST handle=<id> ndi=<ifname> peer_nmi=<nmi>
   peer_id=<peer_instance_id> ssi=<hexdata> qos=<slots:latency>
   [csid = <cipher_suite> <password=<string>|pwd_hex=<hex>|pmk=<hex>>
   [gtk_csid=<cipher_suite>]] [interface_id=<hex>]
   [immutable=<freq>:<time_bitmap_hex>] */
int wpas_nan_ndp_request(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_ndp_params ndp;
	struct wpabuf *ssi_buf = NULL;
	char *token, *context = NULL;
	char *pos;
	const char *pwd = NULL, *pmk = NULL, *pwd_hex = NULL;
	char *pwd_decoded = NULL;
	int handle = -1;
	int ret = -1;
	u8 *interface_id = NULL;
	struct wpa_supplicant *ndi_wpa_s = NULL;
	int gtk_csid = 0;
	u8 immut_bitmap[NAN_TIME_BITMAP_MAX_LEN];
	size_t immut_len = 0;
	int immut_freq = 0;
#ifdef CONFIG_TESTING_OPTIONS
	u8 ndc_bitmap[NAN_TIME_BITMAP_MAX_LEN];
	size_t ndc_len = 0;
	int ndc_freq = 0;
#endif /* CONFIG_TESTING_OPTIONS */

	os_memset(&ndp, 0, sizeof(ndp));

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	if (wpa_s->nan_sched_update.sched.deferred) {
		wpa_printf(MSG_INFO, "NAN: Local schedule update is pending");
		return -1;
	}

	ndp.type = NAN_NDP_ACTION_REQ;
	ndp.qos.min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	ndp.qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	/* Parse command parameters */
	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid parameter format: %s",
				   token);
			goto fail;
		}
		*pos++ = '\0';

		if (os_strcmp(token, "handle") == 0) {
			handle = atoi(pos);

			/* Get service ID from the local handle */
			if (!nan_de_is_valid_instance_id(wpa_s->nan_de,
							 handle, false,
							 ndp.u.req.service_id))
			{
				wpa_printf(MSG_INFO,
					   "NAN: Invalid subscribe handle: %d",
					   handle);
				goto fail;
			}
		} else if (os_strcmp(token, "ndi") == 0) {
			ndi_wpa_s = wpa_supplicant_get_iface(wpa_s->global,
							     pos);
			if (!ndi_wpa_s) {
				wpa_printf(MSG_INFO,
					   "NAN: NDI interface not found: %s",
					   pos);
				goto fail;
			}

			if (!ndi_wpa_s->nan_data) {
				wpa_printf(MSG_INFO,
					   "NAN: Interface %s is not a NAN data interface",
					   pos);
				goto fail;
			}

			os_memcpy(ndp.ndp_id.init_ndi, ndi_wpa_s->own_addr,
				  ETH_ALEN);
		} else if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, ndp.ndp_id.peer_nmi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid peer NMI address: %s",
					   pos);
				goto fail;
			}

		} else if (os_strcmp(token, "peer_id") == 0) {
			ndp.u.req.publish_inst_id = atoi(pos);
		} else if (os_strcmp(token, "ssi") == 0) {
			ssi_buf = wpabuf_parse_bin(pos);
			if (!ssi_buf) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid SSI data: %s", pos);
				goto fail;
			}

			ndp.ssi_len = wpabuf_len(ssi_buf);
			ndp.ssi = wpabuf_head(ssi_buf);
#ifdef CONFIG_TESTING_OPTIONS
		} else if (os_strcmp(token, "force_legacy_ndp") == 0) {
			ndp.force_legacy_ndp = !!atoi(pos);
		} else if (os_strcmp(token, "ndc") == 0) {
			if (wpas_nan_parse_chan_bitmap(pos, &ndc_freq,
						       ndc_bitmap,
						       &ndc_len) < 0) {
				wpa_printf(MSG_INFO, "NAN: Invalid ndc=%s",
					   pos);
				goto fail;
			}
#endif /* CONFIG_TESTING_OPTIONS */
		} else if (os_strcmp(token, "qos") == 0) {
			if (sscanf(pos, "%hhu:%hu",
				   &ndp.qos.min_slots,
				   &ndp.qos.max_latency) != 2) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid QoS parameter: %s",
					   pos);
				goto fail;
			}
		} else if (os_strcmp(token, "csid") == 0) {
			ndp.sec.csid = atoi(pos);
		} else if (os_strcmp(token, "password") == 0) {
			pwd = pos;
		} else if (os_strcmp(token, "pwd_hex") == 0) {
			pwd_hex = pos;
		} else if (os_strcmp(token, "pmk") == 0) {
			pmk = pos;
		} else if (os_strcmp(token, "interface_id") == 0) {
			os_free(interface_id);
			interface_id =
				os_malloc(NAN_NDPE_TLV_IPV6_LINK_LOCAL_LEN);
			if (!interface_id)
				goto fail;

			if (hexstr2bin(pos, interface_id,
				       NAN_NDPE_TLV_IPV6_LINK_LOCAL_LEN) < 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Invalid interface_id hex data: %s",
					   pos);
				goto fail;
			}

			ndp.interface_id = interface_id;
		} else if (os_strcmp(token, "gtk_csid") == 0) {
			gtk_csid = atoi(pos);
			if (gtk_csid != NAN_CS_GTK_CCMP_128 &&
			    gtk_csid != NAN_CS_GTK_GCMP_256) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid GTK CSID value: %d",
					   gtk_csid);
				goto fail;
			}
		} else if (os_strcmp(token, "immutable") == 0) {
			if (wpas_nan_parse_chan_bitmap(pos, &immut_freq,
						       immut_bitmap,
						       &immut_len) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid immutable=%s", pos);
				goto fail;
			}
		} else {
			wpa_printf(MSG_INFO, "NAN: Unknown parameter: %s",
				   token);
			goto fail;
		}
	}

	/* Validate required parameters */
	if (handle < 0) {
		wpa_printf(MSG_INFO, "NAN: Missing required parameter: handle");
		goto fail;
	}

	if (!ndp.u.req.publish_inst_id) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: peer_id");
		goto fail;
	}

	if (is_zero_ether_addr(ndp.ndp_id.init_ndi)) {
		wpa_printf(MSG_INFO, "NAN: Missing required parameter: ndi");
		goto fail;
	}

	if (is_zero_ether_addr(ndp.ndp_id.peer_nmi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: peer_nmi");
		goto fail;
	}

	if ((pmk && pwd) || (pmk && pwd_hex) || (pwd && pwd_hex)) {
		wpa_printf(MSG_INFO,
			   "NAN: Specify only one of password, pwd_hex, or pmk");
		goto fail;
	}

	if (pwd_hex) {
		pwd_decoded = wpas_nan_parse_password_hex(pwd_hex);
		if (!pwd_decoded)
			goto fail;
	}

	if (wpas_nan_fill_nd_pmk(wpa_s, &ndp, handle, ndp.ndp_id.peer_nmi,
				 pwd_decoded ? pwd_decoded : pwd, pmk) < 0) {
		wpa_printf(MSG_INFO,
			   "NAN: Failed to derive NDP PMK");
		goto fail;
	}

	wpas_nan_default_sched(wpa_s);
	if (wpas_nan_set_ndp_schedule(wpa_s, &ndp)) {
		wpa_printf(MSG_INFO, "NAN: Failed to set NDP schedule");
		goto fail;
	}

	if (immut_len &&
	    wpas_nan_set_immutable(&ndp, immut_freq, immut_bitmap,
				   immut_len) < 0)
		goto fail;

#ifdef CONFIG_TESTING_OPTIONS
	if (ndc_len &&
	    wpas_nan_override_ndc(&ndp, ndc_freq, ndc_bitmap, ndc_len) < 0)
		goto fail;
#endif /* CONFIG_TESTING_OPTIONS */

	if (gtk_csid) {
		if (ndp.sec.csid == NAN_CS_NONE || !ndi_wpa_s) {
			wpa_printf(MSG_INFO,
				   "NAN: GTK CSID specified without a valid NDP CSID");
			goto fail;
		}

		if (wpas_nan_set_gtk(ndi_wpa_s, &ndp, gtk_csid) < 0) {
			wpa_printf(MSG_DEBUG, "NAN: Failed to set NDP GTK");
			goto fail;
		}
	}

	wpa_printf(MSG_DEBUG, "NAN: Requesting NDP with peer " MACSTR
		   " using handle %d", MAC2STR(ndp.ndp_id.peer_nmi),
		   ndp.u.req.publish_inst_id);
	ret = nan_handle_ndp_setup(wpa_s->nan, &ndp);
fail:
	wpabuf_free(ndp.sched.elems);
	wpabuf_free(ssi_buf);
	os_free(interface_id);
	str_clear_free(pwd_decoded);
	forced_memzero(ndp.sec.pmk, sizeof(ndp.sec.pmk));

	return ret;
}


int wpas_nan_ndp_response_set_gtk(struct wpa_supplicant *wpa_s,
				  struct wpa_supplicant *ndi_wpa_s,
				  int handle, struct nan_ndp_params *ndp)
{
	int gtk_csid;

	gtk_csid = nan_ndp_requested_gtk_csid(wpa_s->nan, &ndp->ndp_id);
	if (!gtk_csid) {
		wpa_printf(MSG_DEBUG, "NAN: No GTK requested by peer for NDP");
		return 0;
	}

	if (!nan_de_service_supports_csid(wpa_s->nan_de, handle, gtk_csid)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Cannot set GTK - CSID %d not supported by service",
			   gtk_csid);
		return -1;
	}

	return wpas_nan_set_gtk(ndi_wpa_s, ndp, gtk_csid);
}


/* Command format NAN_NDP_RESPONSE accept|reject peer_nmi=<nmi>
   [reason_code=<reject_reason>]
   [ndi=<ifname> handle=<service_handle> init_ndi=<ndi>
   ndp_id=<id> [ssi=<hexdata>] [qos=<slots:latency>]
   [csid=<csid> <password=<string>|pwd_hex=<hex>|pmk=<hex>>]]
   [trans_proto=<udp|tcp|value>] [trans_port=<port>]
   [interface_id=<hex>] */
int wpas_nan_ndp_response(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_ndp_params ndp;
	struct wpabuf *ssi_buf = NULL;
	char *token, *context = NULL;
	char *pos;
	const char *pwd = NULL, *pmk = NULL, *pwd_hex = NULL;
	char *pwd_decoded = NULL;
	bool force_legacy_ndp = false;
	int handle = -1;
	int ret = -1;
	u8 *interface_id = NULL;
	struct wpa_supplicant *ndi_wpa_s = NULL;
	u8 trans_proto = 0;
	u16 trans_port = 0;
	u8 gsp_ssi[300];
	size_t gsp_ssi_len = 0;
#ifdef CONFIG_TESTING_OPTIONS
	u8 ndc_bitmap[NAN_TIME_BITMAP_MAX_LEN];
	size_t ndc_len = 0;
	int ndc_freq = 0;
#endif /* CONFIG_TESTING_OPTIONS */

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	if (wpa_s->nan_sched_update.sched.deferred) {
		wpa_printf(MSG_INFO, "NAN: Local schedule update is pending");
		return -1;
	}

	os_memset(&ndp, 0, sizeof(ndp));

	ndp.type = NAN_NDP_ACTION_RESP;
	ndp.qos.min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	ndp.qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	/* Parse accept/reject status - the first parameter is mandatory */
	token = str_token(cmd, " ", &context);
	if (!token) {
		wpa_printf(MSG_INFO, "NAN: Missing accept/reject parameter");
		return -1;
	}

	if (os_strcmp(token, "accept") == 0) {
		ndp.u.resp.status = NAN_NDP_STATUS_ACCEPTED;
	} else if (os_strcmp(token, "reject") == 0) {
		ndp.u.resp.status = NAN_NDP_STATUS_REJECTED;
	} else if (os_strcmp(token, "continued") == 0) {
		ndp.u.resp.status = NAN_NDP_STATUS_CONTINUED;
		ndp.force_ndl_continued = true;
	} else {
		wpa_printf(MSG_INFO, "NAN: Invalid accept/reject parameter: %s",
			   token);
		return -1;
	}

	/* Parse optional parameters */
	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid parameter format: %s", token);
			goto fail;
		}
		*pos++ = '\0';

		if (os_strcmp(token, "reason_code") == 0) {
			ndp.u.resp.reason_code = atoi(pos);
		} else if (os_strcmp(token, "ndi") == 0) {
			ndi_wpa_s = wpa_supplicant_get_iface(wpa_s->global,
							     pos);
			if (!ndi_wpa_s) {
				wpa_printf(MSG_INFO,
					   "NAN: NDI interface not found: %s",
					   pos);
				goto fail;
			}

			if (!ndi_wpa_s->nan_data) {
				wpa_printf(MSG_INFO,
					   "NAN: Interface %s is not a NAN data interface",
					   pos);
				goto fail;
			}

			os_memcpy(ndp.u.resp.resp_ndi, ndi_wpa_s->own_addr,
				  ETH_ALEN);
		} else if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, ndp.ndp_id.peer_nmi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid peer NMI address: %s",
					   pos);
				goto fail;
			}
		} else if (os_strcmp(token, "ndp_id") == 0) {
			ndp.ndp_id.id = atoi(pos);
		} else if (os_strcmp(token, "init_ndi") == 0) {
			if (hwaddr_aton(pos, ndp.ndp_id.init_ndi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid initiator NDI address: %s",
					   pos);
				goto fail;
			}
		} else if (os_strcmp(token, "ssi") == 0) {
			ssi_buf = wpabuf_parse_bin(pos);
			if (!ssi_buf) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid SSI data: %s", pos);
				goto fail;
			}

			ndp.ssi_len = wpabuf_len(ssi_buf);
			ndp.ssi = wpabuf_head(ssi_buf);
		} else if (os_strcmp(token, "qos") == 0) {
			if (sscanf(pos, "%hhu:%hu",
				   &ndp.qos.min_slots,
				   &ndp.qos.max_latency) != 2) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid QoS parameter: %s",
					   pos);
				goto fail;
			}
		} else if (os_strcmp(token, "handle") == 0) {
			handle = atoi(pos);
		} else if (os_strcmp(token, "csid") == 0) {
			ndp.sec.csid = atoi(pos);
		} else if (os_strcmp(token, "password") == 0) {
			pwd = pos;
		} else if (os_strcmp(token, "pwd_hex") == 0) {
			pwd_hex = pos;
		} else if (os_strcmp(token, "pmk") == 0) {
			pmk = pos;
#ifdef CONFIG_TESTING_OPTIONS
		} else if (os_strcmp(token, "force_legacy_ndp") == 0) {
			force_legacy_ndp = !!atoi(pos);
		} else if (os_strcmp(token, "ndc") == 0) {
			if (wpas_nan_parse_chan_bitmap(pos, &ndc_freq,
						       ndc_bitmap,
						       &ndc_len) < 0) {
				wpa_printf(MSG_INFO, "NAN: Invalid ndc=%s",
					   pos);
				goto fail;
			}
#endif /* CONFIG_TESTING_OPTIONS */
		} else if (os_strcmp(token, "interface_id") == 0) {
			os_free(interface_id);
			interface_id =
				os_malloc(NAN_NDPE_TLV_IPV6_LINK_LOCAL_LEN);
			if (!interface_id)
				goto fail;

			if (hexstr2bin(pos, interface_id,
				       NAN_NDPE_TLV_IPV6_LINK_LOCAL_LEN) < 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Invalid interface_id hex data: %s",
					   pos);
				goto fail;
			}

			ndp.interface_id = interface_id;
		} else if (os_strcmp(token, "trans_proto") == 0) {
			if (os_strcasecmp(pos, "udp") == 0)
				trans_proto = NAN_TRANSPORT_PROTO_UDP;
			else if (os_strcasecmp(pos, "tcp") == 0)
				trans_proto = NAN_TRANSPORT_PROTO_TCP;
			else
				trans_proto = atoi(pos);
		} else if (os_strcmp(token, "trans_port") == 0) {
			trans_port = atoi(pos);
		} else {
			wpa_printf(MSG_DEBUG, "NAN: Unknown parameter: %s",
				   token);
		}
	}

	/* If we initiated the NDP setup, we are the subscriber */
	if (ether_addr_equal(ndp.u.resp.resp_ndi, ndp.ndp_id.init_ndi))
		ndp.type = NAN_NDP_ACTION_CONF;

	/* Validate required parameters for accept case */
	if (ndp.u.resp.status == NAN_NDP_STATUS_ACCEPTED) {
		const u8 *publisher_nmi;

		if (is_zero_ether_addr(ndp.u.resp.resp_ndi)) {
			wpa_printf(MSG_INFO,
				   "NAN: Missing required parameter for accept: ndi");
			goto fail;
		}

		if (ndp.type == NAN_NDP_ACTION_CONF)
			publisher_nmi = ndp.ndp_id.peer_nmi;
		else
			publisher_nmi = wpa_s->own_addr;

		if (handle < 1) {
			wpa_printf(MSG_INFO,
				   "NAN: Missing required parameter for accept: handle");
			goto fail;
		}

		if ((pmk && pwd) || (pmk && pwd_hex) || (pwd && pwd_hex)) {
			wpa_printf(MSG_INFO,
				   "NAN: Specify only one of password, pwd_hex, or pmk");
			goto fail;
		}

		if (pwd_hex) {
			pwd_decoded = wpas_nan_parse_password_hex(pwd_hex);
			if (!pwd_decoded)
				goto fail;
		}

		if (wpas_nan_fill_nd_pmk(wpa_s, &ndp, handle, publisher_nmi,
					 pwd_decoded ? pwd_decoded : pwd, pmk)
		    < 0) {
			wpa_printf(MSG_INFO, "NAN: Failed to derive NDP PMK");
			goto fail;
		}
	}

	/* Validate common required parameters */
	if (is_zero_ether_addr(ndp.ndp_id.peer_nmi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: peer_nmi");
		goto fail;
	}

	if (is_zero_ether_addr(ndp.ndp_id.init_ndi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: init_ndi");
		goto fail;
	}

	if (!ndp.ndp_id.id) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: ndp_id");
		goto fail;
	}

	if (ndp.type == NAN_NDP_ACTION_RESP &&
	    ndp.u.resp.status != NAN_NDP_STATUS_REJECTED)
		wpas_nan_default_sched(wpa_s);

	/* NDC selection can still reject the response, so decide it first */
	if (wpas_nan_set_ndp_schedule(wpa_s, &ndp) < 0) {
		wpa_printf(MSG_INFO, "NAN: Failed to set NDP schedule");
		goto fail;
	}

#ifdef CONFIG_TESTING_OPTIONS
	if (ndc_len && ndp.u.resp.status != NAN_NDP_STATUS_REJECTED &&
	    wpas_nan_override_resp_ndc(wpa_s, &ndp, ndc_freq, ndc_bitmap,
				       ndc_len) < 0)
		goto fail;
#endif /* CONFIG_TESTING_OPTIONS */

	if (ndp.u.resp.status == NAN_NDP_STATUS_ACCEPTED && ndi_wpa_s &&
	    wpas_nan_ndp_response_set_gtk(wpa_s, ndi_wpa_s, handle, &ndp) < 0) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Failed to set GTK for NDP response");
		goto fail;
	}

	wpa_printf(MSG_DEBUG, "NAN: %s NDP response for peer " MACSTR
		   " ndp_id=%u",
		   ndp.u.resp.status == NAN_NDP_STATUS_ACCEPTED ?
		   "Accepting" : "Rejecting",
		   MAC2STR(ndp.ndp_id.peer_nmi), ndp.ndp_id.id);

	ndp.force_legacy_ndp = force_legacy_ndp;

	/* Advertise transport parameters in a Generic Service Info TLV */
	if (trans_proto || trans_port) {
		gsp_ssi_len = wpas_nan_build_gsp_ssi(trans_proto, trans_port,
			NULL, gsp_ssi, sizeof(gsp_ssi));
		if (gsp_ssi_len > 0 && !ndp.ssi) {
			ndp.ssi = gsp_ssi;
			ndp.ssi_len = gsp_ssi_len;
		}
	}
	ret = nan_handle_ndp_setup(wpa_s->nan, &ndp);
	if (ret < 0)
		wpa_printf(MSG_INFO, "NAN: Failed to handle NDP response");

fail:
	wpabuf_free(ndp.sched.elems);
	wpabuf_free(ssi_buf);
	os_free(interface_id);
	str_clear_free(pwd_decoded);
	forced_memzero(ndp.sec.pmk, sizeof(ndp.sec.pmk));

	return ret;
}


/* Format: NAN_NDP_TERMINATE peer_nmi=<nmi> init_ndi=<ndi> ndp_id=<id> */
int wpas_nan_ndp_terminate(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_ndp_params ndp;
	char *token, *context = NULL;
	char *pos;
#ifdef CONFIG_TESTING_OPTIONS
	bool unprotected = false;
#endif /* CONFIG_TESTING_OPTIONS */

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	os_memset(&ndp, 0, sizeof(ndp));

	ndp.type = NAN_NDP_ACTION_TERM;

	/* Parse command parameters */
	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid parameter format: %s",
				   token);
			return -1;
		}
		*pos++ = '\0';

		if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, ndp.ndp_id.peer_nmi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid peer NMI address: %s",
					   pos);
				return -1;
			}
		} else if (os_strcmp(token, "init_ndi") == 0) {
			if (hwaddr_aton(pos, ndp.ndp_id.init_ndi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid initiator NDI address: %s",
					   pos);
				return -1;
			}
		} else if (os_strcmp(token, "ndp_id") == 0) {
			ndp.ndp_id.id = atoi(pos);
#ifdef CONFIG_TESTING_OPTIONS
		} else if (os_strcmp(token, "unprotected") == 0) {
			unprotected = !!atoi(pos);
#endif /* CONFIG_TESTING_OPTIONS */
		} else {
			wpa_printf(MSG_DEBUG, "NAN: Unknown parameter: %s",
				   token);
		}
	}

	/* Validate required parameters */
	if (is_zero_ether_addr(ndp.ndp_id.peer_nmi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: peer_nmi");
		return -1;
	}

	if (is_zero_ether_addr(ndp.ndp_id.init_ndi)) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: init_ndi");
		return -1;
	}

	if (!ndp.ndp_id.id) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: ndp_id");
		return -1;
	}

#ifdef CONFIG_TESTING_OPTIONS
	/* Only a probe of the peer: the NDP is kept */
	if (unprotected)
		return nan_ndp_send_unprotected_term(wpa_s->nan, &ndp.ndp_id);
#endif /* CONFIG_TESTING_OPTIONS */

	wpa_printf(MSG_DEBUG, "NAN: Terminating NDP with peer " MACSTR
		   " init_ndi=" MACSTR " ndp_id=%u",
		   MAC2STR(ndp.ndp_id.peer_nmi),
		   MAC2STR(ndp.ndp_id.init_ndi), ndp.ndp_id.id);

	return nan_handle_ndp_setup(wpa_s->nan, &ndp);
}


/* Set a time bitmap of the proposal on the local channel with the frequency */
static int wpas_nan_sched_update_tbm(const struct nan_schedule *sched,
				     int freq, const u8 *bitmap, size_t len,
				     struct nan_time_bitmap *tbm, u8 *map_id)
{
	const struct nan_chan_schedule *chan;

	chan = wpas_nan_chan_tbm(sched, freq, bitmap, len, tbm);
	if (!chan)
		return -1;

	*map_id = chan->map_id;
	return 0;
}


/*
 * Format: NAN_SCHED_UPDATE peer_nmi=<nmi> [qos=<slots>:<latency>]
 * [immutable=<freq>:<bitmap_hex>]
 */
int wpas_nan_sched_update(struct wpa_supplicant *wpa_s, char *cmd)
{
	struct nan_sched_nego_params params;
	struct nan_schedule sched;
	char *token, *context = NULL;
	char *pos;
	u8 peer_nmi[ETH_ALEN];
	bool peer_nmi_set = false;
	u8 immut_bitmap[NAN_TIME_BITMAP_MAX_LEN];
	size_t immut_len = 0;
	int immut_freq = 0;
#ifdef CONFIG_TESTING_OPTIONS
	u8 ndc_bitmap[NAN_TIME_BITMAP_MAX_LEN];
	size_t ndc_len = 0;
	int ndc_freq = 0;
#endif /* CONFIG_TESTING_OPTIONS */

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	os_memset(&params, 0, sizeof(params));
	params.qos.min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	params.qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos) {
			wpa_printf(MSG_INFO,
				   "NAN: Invalid parameter format: %s",
				   token);
			return -1;
		}
		*pos++ = '\0';

		if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, peer_nmi) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid peer NMI address: %s",
					   pos);
				return -1;
			}
			peer_nmi_set = true;
		} else if (os_strcmp(token, "qos") == 0) {
			if (sscanf(pos, "%hhu:%hu", &params.qos.min_slots,
				   &params.qos.max_latency) != 2) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid QoS parameter: %s",
					   pos);
				return -1;
			}
		} else if (os_strcmp(token, "immutable") == 0) {
			if (wpas_nan_parse_chan_bitmap(pos, &immut_freq,
						       immut_bitmap,
						       &immut_len) < 0) {
				wpa_printf(MSG_INFO,
					   "NAN: Invalid immutable=%s", pos);
				return -1;
			}
#ifdef CONFIG_TESTING_OPTIONS
		} else if (os_strcmp(token, "ndc") == 0) {
			if (wpas_nan_parse_chan_bitmap(pos, &ndc_freq,
						       ndc_bitmap,
						       &ndc_len) < 0) {
				wpa_printf(MSG_INFO, "NAN: Invalid ndc=%s",
					   pos);
				return -1;
			}
#endif /* CONFIG_TESTING_OPTIONS */
		} else {
			wpa_printf(MSG_INFO, "NAN: Unknown parameter: %s",
				   token);
			return -1;
		}
	}

	if (!peer_nmi_set) {
		wpa_printf(MSG_INFO,
			   "NAN: Missing required parameter: peer_nmi");
		return -1;
	}

	/* The bitmaps use the time bitmap parameters of the local channels */
	wpas_nan_fill_ndp_schedule(wpa_s, &sched);

	if (immut_len &&
	    wpas_nan_sched_update_tbm(&sched, immut_freq, immut_bitmap,
				      immut_len, &params.immutable,
				      &params.immutable_map_id) < 0)
		return -1;

#ifdef CONFIG_TESTING_OPTIONS
	if (ndc_len &&
	    wpas_nan_sched_update_tbm(&sched, ndc_freq, ndc_bitmap, ndc_len,
				      &params.ndc, &params.ndc_map_id) < 0)
		return -1;
#endif /* CONFIG_TESTING_OPTIONS */

	return nan_sched_negotiate(wpa_s->nan, peer_nmi, &params);
}


int wpas_nan_status(struct wpa_supplicant *wpa_s, char *reply,
		    size_t reply_size)
{
	char *pos = reply;
	char *end = reply + reply_size;
	int ret;

	if (!wpas_nan_ready(wpa_s))
		return -1;

	ret = nan_get_status(wpa_s->nan, pos, end - pos);
	if (ret > 0)
		pos += ret;

	ret = nan_de_get_status(wpa_s->nan_de, pos, end - pos);
	if (ret > 0)
		pos += ret;

	pos += wpa_scnprintf(pos, end - pos, "nan_ndc_valid=%d\n",
			     wpa_s->nan_ndc.valid);

	if (wpa_s->nan_ndc.valid) {
		const struct nan_time_bitmap *tbm = &wpa_s->nan_ndc.tbm;

		pos += wpa_scnprintf(pos, end - pos,
				     "nan_ndc_id=" MACSTR "\n"
				     "nan_ndc_freq=%d\n"
				     "nan_ndc_map_id=%u\n"
				     "nan_ndc_tbm_duration=%u\n"
				     "nan_ndc_tbm_period=%u\n"
				     "nan_ndc_tbm_offset=%u\n"
				     "nan_ndc_tbm_bitmap=",
				     MAC2STR(wpa_s->nan_ndc.id),
				     wpa_s->nan_ndc.freq,
				     wpa_s->nan_ndc.map_id,
				     BIT(4 + tbm->duration),
				     tbm->period ? BIT(6 + tbm->period) : 0,
				     16 * tbm->offset);
		pos += wpa_snprintf_hex(pos, end - pos, tbm->bitmap, tbm->len);
		pos += wpa_scnprintf(pos, end - pos, "\n");
	}

	return pos - reply;
}


#ifdef CONFIG_PASN
static int wpas_nan_append_ik_info(char *reply, size_t reply_size,
				   const struct wpa_dev_ik *ik)
{
	char *pos = reply;
	char *end = reply + reply_size;

	pos += wpa_scnprintf(pos, end - pos, "nik_cipher=%d\n", ik->dik_cipher);
	pos += wpa_scnprintf(pos, end - pos, "nik=");
	pos += wpa_snprintf_hex(pos, end - pos, wpabuf_head(ik->dik),
				wpabuf_len(ik->dik));
	pos += wpa_scnprintf(pos, end - pos, "\n");

	if (ik->pmk) {
		pos += wpa_scnprintf(pos, end - pos, "akmp=%s\n",
				     wpa_key_mgmt_txt(ik->akmp, WPA_PROTO_RSN));
		pos += wpa_scnprintf(pos, end - pos, "npk=");
		pos += wpa_snprintf_hex(pos, end - pos, wpabuf_head(ik->pmk),
					wpabuf_len(ik->pmk));
		pos += wpa_scnprintf(pos, end - pos, "\n");
	}

	return pos - reply;
}
#endif /* CONFIG_PASN */


/* Format: NAN_PEER_INFO <addr>
 * <schedule|potential|capa|bootstrap|pairing|cm> [map_id] */
int wpas_nan_peer_info(struct wpa_supplicant *wpa_s, const char *cmd,
		       char *reply, size_t reply_size)
{
	u8 addr[ETH_ALEN];
	const char *pos;
	int ret = 0;

	if (!wpas_nan_ready(wpa_s))
		return -1;

	if (hwaddr_aton(cmd, addr) < 0) {
		wpa_printf(MSG_INFO, "NAN: Invalid peer address: %s", cmd);
		return -1;
	}

	pos = os_strchr(cmd, ' ');
	if (!pos) {
		wpa_printf(MSG_INFO, "NAN: Missing info type parameter");
		return -1;
	}

	if (os_strncmp(pos + 1, "schedule", 8) == 0) {
		struct nan_peer_schedule sched;

		if (nan_peer_get_schedule_info(wpa_s->nan, addr, &sched) < 0) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to get schedule info for peer "
				   MACSTR, MAC2STR(addr));
			return -1;
		}

		ret = nan_peer_dump_sched_to_buf(&sched, reply, reply_size);
	} else if (os_strncmp(pos + 1, "potential", 9) == 0) {
		struct nan_peer_potential_avail pot_avail;

		if (nan_peer_get_pot_avail(wpa_s->nan, addr, &pot_avail) < 0) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to get potential availability for peer "
				   MACSTR, MAC2STR(addr));
			return -1;
		}

		ret = nan_peer_dump_pot_avail_to_buf(&pot_avail, reply,
						     reply_size);
	} else if (os_strncmp(pos + 1, "capa", 4) == 0) {
		int map_id = 0;
		const struct nan_device_capabilities *capa;
		int written = 0;
		const char *m;

		m = os_strchr(pos + 1, ' ');
		if (m)
			map_id = atoi(m + 1);

		capa = nan_peer_get_device_capabilities(wpa_s->nan, addr,
							map_id);
		if (!capa) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to get capabilities for peer "
				   MACSTR, MAC2STR(addr));
			return -1;
		}

		written += wpa_scnprintf(reply + written, reply_size - written,
					 "supported_bands=0x%02x\n",
					 capa->supported_bands);
		written += wpa_scnprintf(reply + written, reply_size - written,
					 "op_modes=0x%04x\n", capa->op_mode);
		written += wpa_scnprintf(reply + written, reply_size - written,
					 "cdw_info=0x%04x\n", capa->cdw_info);
		written += wpa_scnprintf(reply + written, reply_size - written,
					 "n_antennas=%d\n", capa->n_antennas);
		written += wpa_scnprintf(reply + written, reply_size - written,
					 "channel_switch_time=%d\n",
					 capa->channel_switch_time);
		written += wpa_scnprintf(reply + written, reply_size - written,
					 "capabilities=0x%02x\n", capa->capa);

		ret = written;
	} else if (os_strncmp(pos + 1, "bootstrap", 9) == 0) {
		u16 supported_methods;

		if (nan_bootstrap_get_supported_methods(wpa_s->nan, addr,
							&supported_methods) <
		    0) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to get bootstrap methods for peer "
				   MACSTR, MAC2STR(addr));
			return -1;
		}

		ret = wpa_scnprintf(reply, reply_size,
				    "supported_methods=0x%04x\n",
				    supported_methods);
#ifdef CONFIG_PASN
	} else if (os_strncmp(pos + 1, "pairing", 7) == 0) {
		const struct nan_pairing_cfg *pairing_cfg;
		const struct wpa_dev_ik *ik = NULL;
		const u8 *nonce = NULL;
		const u8 *tag = NULL;

		pairing_cfg = nan_peer_get_pairing_cfg(wpa_s->nan, addr,
						       &nonce, &tag);
		if (!pairing_cfg) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to get pairing config for peer "
				   MACSTR, MAC2STR(addr));
			return -1;
		}

		ret = wpa_scnprintf(reply, reply_size,
				    "pairing_setup=%d\n"
				    "npk_caching=%d\n"
				    "pairing_verification=%d\n"
				    "cipher_suites=0x%08x\n",
				    pairing_cfg->pairing_setup,
				    pairing_cfg->npk_caching,
				    pairing_cfg->pairing_verification,
				    pairing_cfg->cipher_suites);

		/* Try to find matching NIK if nonce and tag are available */
		if (nonce && tag)
			ik = wpas_nan_find_ik_by_nonce_tag(wpa_s, addr, nonce,
							   tag);

		if (ik)
			ret += wpas_nan_append_ik_info(reply + ret,
						       reply_size - ret, ik);
#endif /* CONFIG_PASN */
	} else if (os_strncmp(pos + 1, "ndps", 4) == 0) {
		ret = nan_peer_dump_ndps_to_buf(wpa_s->nan, addr, reply,
						reply_size);
		if (ret < 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to get NDPs for peer " MACSTR,
				   MAC2STR(addr));
			return -1;
		}
	} else if (os_strcmp(pos + 1, "cm") == 0) {
		ret = nan_cm_peer_info(wpa_s->nan, addr, reply, reply_size);
	} else {
		wpa_printf(MSG_INFO, "NAN: Unknown info type: %s", pos + 1);
		ret = -1;
	}

	return ret;
}


void wpas_nan_flush_niks(struct wpa_supplicant *wpa_s)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	nan_flush_niks(wpa_s->nan);
}


/*
 * Format: NAN_BOOTSTRAP <peer_nmi> <handle=<id>>
 *     <req_instance_id=<id>> method=<number> [auth]
 */
int wpas_nan_bootstrap_request(struct wpa_supplicant *wpa_s, char *cmd)
{
	char *pos, *token, *context = NULL;
	int handle = 0;
	int req_instance_id = 0;
	u8 peer_nmi[ETH_ALEN];
	u16 bootstrap_method = 0;
	bool auth = false;

	if (wpa_s->nan_sched_update.sched.deferred) {
		wpa_printf(MSG_INFO, "NAN: Local schedule update is pending");
		return -1;
	}

	/* Parse peer address first */
	if (hwaddr_aton(cmd, peer_nmi) < 0)
		return -1;

	if (!wpas_nan_ndp_allowed(wpa_s)) {
		/* Peer has no shared cluster; NDP guard does not apply. */
		if (!nan_peer_no_shared_cluster(wpa_s->nan, peer_nmi)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NAN_BOOTSTRAP: NDP not allowed, rejecting");
			return -1;
		}
		wpa_printf(MSG_DEBUG,
			   "NAN: NAN_BOOTSTRAP: Allowing bootstrap for non-cluster device");
	}

	/* Move past the peer_mac address */
	pos = os_strchr(cmd, ' ');
	if (!pos)
		return -1;
	pos++;

	while ((token = str_token(pos, " ", &context))) {
		if (sscanf(token, "handle=%i", &handle) == 1)
			continue;

		if (sscanf(token, "req_instance_id=%i", &req_instance_id) == 1)
			continue;

		if (os_strncmp(token, "method=", 7) == 0) {
			bootstrap_method = strtol(token + 7, NULL, 0);
			continue;
		}

		if (os_strcmp(token, "auth") == 0) {
			auth = true;
			continue;
		}

		wpa_printf(MSG_INFO,
			   "CTRL: Invalid NAN_BOOTSTRAP parameter: %s",
			   token);
		return -1;
	}

	if (!bootstrap_method) {
		wpa_printf(MSG_INFO, "CTRL: Missing NAN_BOOTSTRAP method");
		return -1;
	}

	if (handle <= 0) {
		wpa_printf(MSG_INFO,
			   "CTRL: Invalid or missing NAN_BOOTSTRAP handle");
		return -1;
	}

	if (is_zero_ether_addr(peer_nmi)) {
		wpa_printf(MSG_INFO,
			   "CTRL: Invalid or missing NAN_BOOTSTRAP address");
		return -1;
	}

	return nan_bootstrap_request(wpa_s->nan, handle, peer_nmi,
				     req_instance_id, bootstrap_method, auth);
}


/* Format: NAN_BOOTSTRAP_RESET <peer_nmi> */
int wpas_nan_bootstrap_reset(struct wpa_supplicant *wpa_s, char *cmd)
{
	u8 peer_nmi[ETH_ALEN];

	if (hwaddr_aton(cmd, peer_nmi) < 0)
		return -1;

	if (!wpas_nan_ndp_allowed(wpa_s)) {
		/* Peer has no shared cluster; NDP guard does not apply. */
		if (!nan_peer_no_shared_cluster(wpa_s->nan, peer_nmi)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NAN_BOOTSTRAP_RESET: NDP not allowed, rejecting");
			return -1;
		}
		wpa_printf(MSG_DEBUG,
			   "NAN: NAN_BOOTSTRAP_RESET: Allowing reset for non-cluster device");
	}

	return nan_bootstrap_peer_reset(wpa_s->nan, peer_nmi);
}


static void wpas_nan_add_conn_capa_attr(struct wpa_supplicant *wpa_s,
					struct wpabuf *buf)
{
	u16 conn_capa = 0;

	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_P2P_CAPABLE)
		conn_capa |= NAN_CONN_CAPA_WIFI_DIRECT;
	if (wpa_s->global->p2p)
		conn_capa |= NAN_CONN_CAPA_P2PS;
	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_TDLS_SUPPORT)
		conn_capa |= NAN_CONN_CAPA_TDLS;
	if (wpa_s->wpa_state == WPA_COMPLETED &&
	    wpa_s->current_ssid &&
	    wpa_s->current_ssid->mode == WPAS_MODE_INFRA)
		conn_capa |= NAN_CONN_CAPA_WLAN_INFRA;
	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_IBSS)
		conn_capa |= NAN_CONN_CAPA_IBSS;
	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_MESH)
		conn_capa |= NAN_CONN_CAPA_MESH;
#ifdef CONFIG_NAN_IDP
	if (wpa_s->global->idp)
		conn_capa |= NAN_CONN_CAPA_IDP;
#endif /* CONFIG_NAN_IDP */
	wpa_printf(MSG_DEBUG,
		   "NAN: Connection capability bitmap=0x%04x", conn_capa);
	nan_add_conn_capa_attr(buf, conn_capa);
}


static void wpas_nan_de_add_extra_attrs(void *ctx, struct wpabuf *buf)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct nan_schedule sched;
	u32 map_ids = (BIT(wpa_s->nan_capa.num_radios) - 1) << 1;
	int i;

	if (wpa_s->nan) {
		nan_add_dev_capa_attr(wpa_s->nan, buf);
		nan_pairing_add_attrs(wpa_s->nan, buf);
		wpas_nan_add_conn_capa_attr(wpa_s, buf);
#ifdef CONFIG_NAN_IDP
		wpas_idp_add_sdf_info_attr(wpa_s, buf);
#endif /* CONFIG_NAN_IDP */
	}

	if (!wpas_nan_ndp_allowed(wpa_s) || !map_ids)
		return;

	wpas_nan_fill_ndp_schedule(wpa_s, &sched);
	nan_convert_sched_to_sdf_avail_attrs(wpa_s->nan,
					     wpa_s->schedule_sequence_id,
					     map_ids, sched.n_chans,
					     sched.chans, buf);

	/* Selected flag is not set in SDFs */
	if (wpa_s->nan_ndc.valid)
		nan_write_ndc_attr(buf, wpa_s->nan_ndc.id,
				   wpa_s->nan_ndc.map_id, &wpa_s->nan_ndc.tbm,
				   false);

	if (!wpa_s->nan_ulw_attr)
		return;

	/* Add ULW attribute only if there are committed availability entries */
	for (i = 0; i < sched.n_chans; i++) {
		if (sched.chans[i].committed.len) {
			wpabuf_put_buf(buf, wpa_s->nan_ulw_attr);
			break;
		}
	}
}


static bool wpas_nan_resolve_pntag(void *ctx, const u8 *peer_addr,
				   const u8 *nonce, const u8 *tag, u8 *pik)
{
	struct wpa_supplicant *wpa_s = ctx;

	return nan_pik_resolve_tag(wpa_s->nan, peer_addr, nonce, tag, pik);
}


static int wpas_irsa_get_nonce_tag_tlv(void *ctx, u8 *irsa_nonce,
				       u8 **irsa_tag_tlv,
				       u16 *irsa_tag_tlv_len, bool is_publisher)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s || !wpa_s->nan)
		return -1;

	return nan_irsa_get_nonce_tag_tlv(wpa_s->nan, irsa_nonce, irsa_tag_tlv,
					  irsa_tag_tlv_len, is_publisher);
}


static void wpas_rsia_get_rsids(void *ctx, const u8 *service_id,
				const u8 *irsa_tag_tlv,
				u16 irsa_tag_tlv_len, u8 *rsid_num,
				u8 **rsid_list, u8 *rsid_list_len,
				bool is_unicast, bool *has_zero_rsid)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s || !wpa_s->nan || !service_id || !rsid_num || !rsid_list ||
	    !rsid_list_len)
		return;

	nan_rsia_get_rsids(wpa_s->nan, service_id, irsa_tag_tlv,
			   irsa_tag_tlv_len, rsid_num, rsid_list,
			   rsid_list_len, is_unicast, has_zero_rsid);
}


void wpas_nan_cluster_join(struct wpa_supplicant *wpa_s,
			   const u8 *cluster_id,
			   bool new_cluster)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	wpas_notify_nan_cluster_join(wpa_s, cluster_id, new_cluster);

	nan_de_set_cluster_id(wpa_s->nan_de, cluster_id);
	nan_set_cluster_id(wpa_s->nan, cluster_id);
}


void wpas_nan_next_dw(struct wpa_supplicant *wpa_s, u32 freq)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	wpa_printf(MSG_DEBUG, "NAN: Next DW notification freq=%d", freq);
	nan_de_dw_trigger(wpa_s->nan_de, freq);
}


void wpas_nan_sched_update_done(struct wpa_supplicant *wpa_s,
				const union wpa_event_data *data)
{
	u8 map_id = wpa_s->nan_sched_update.map_id;
	bool success = data->nan_sched_update_done_info.success;

	if (!wpas_nan_ready(wpa_s))
		return;

	if (!wpa_s->nan_sched_update.sched.deferred) {
		wpa_printf(MSG_DEBUG, "NAN: Schedule update not in progress");
		return;
	}

	nan_set_sched_update_pending(wpa_s->nan, false);
	wpas_notify_nan_sched_update_done(wpa_s, success);

	if (!success) {
		clear_sched_config(&wpa_s->nan_sched_update.sched);
		wpa_printf(MSG_DEBUG, "NAN: Schedule update failed");

		/*
		 * The device may have announced the new schedule with the next
		 * Sequence ID already, so advertise the kept schedule with a
		 * newer one.
		 */
		wpa_s->schedule_sequence_id += 2;
		wpas_nan_update_local_schedule(wpa_s);
		wpas_nan_update_non_evac(wpa_s);
		return;
	}

	clear_sched_config(&wpa_s->nan_sched[map_id - 1]);
	os_memcpy(&wpa_s->nan_sched[map_id - 1],
		  &wpa_s->nan_sched_update.sched,
		  sizeof(wpa_s->nan_sched_update.sched));
	os_memset(&wpa_s->nan_sched_update.sched, 0,
		  sizeof(wpa_s->nan_sched_update.sched));
	wpa_s->schedule_sequence_id++;

	wpas_nan_update_local_schedule(wpa_s);
	wpas_nan_update_non_evac(wpa_s);
}


void wpas_nan_ulw_update(struct wpa_supplicant *wpa_s,
			 const u8 *ulw, size_t ulw_len)
{
	if (!wpas_nan_ready(wpa_s))
		return;

	wpabuf_free(wpa_s->nan_ulw_attr);
	if (ulw && ulw_len) {
		wpa_s->nan_ulw_attr = wpabuf_alloc_copy(ulw, ulw_len);
		if (!wpa_s->nan_ulw_attr) {
			wpa_printf(MSG_INFO,
				   "NAN: Failed to allocate ULW attribute buffer");
			return;
		}

		wpa_hexdump(MSG_DEBUG, "NAN: ULW update", ulw, ulw_len);
	} else {
		wpa_printf(MSG_DEBUG, "NAN: ULW update cleared");
		wpa_s->nan_ulw_attr = NULL;
	}

	/*
	 * SDFs carry the ULWs from now on. NDL peers depend on them, so send
	 * them right away. The peers keep the last ULWs until those end, so
	 * there is nothing to send when they are cleared.
	 */
	nan_send_ulw_update(wpa_s->nan, wpa_s->nan_ulw_attr);
}


void wpas_nan_chan_evacuation(struct wpa_supplicant *wpa_s,
			      const struct nan_chan_evacuation_info *info)
{
	size_t i, j;
	int freq = info->freq;

	if (!wpas_nan_ready(wpa_s))
		return;

	wpa_printf(MSG_DEBUG, "NAN: Channel evacuation notification freq=%d",
		   freq);

	for (i = 0; i < MAX_NAN_RADIOS; i++) {
		struct nan_schedule_config *sched = &wpa_s->nan_sched[i];

		for (j = 0; j < sched->num_channels; j++) {
			if (sched->channels[j].freq != freq)
				continue;

			wpas_notify_nan_chan_evacuation(wpa_s, i + 1, freq);
			break;
		}
	}
}


#ifdef CONFIG_PASN

static int wpas_nan_pasn_update_mfp_sta(struct wpa_supplicant *wpa_s,
					const u8 *nmi_addr, bool mfp)
{
	struct hostapd_sta_add_params params;

	os_memset(&params, 0, sizeof(params));
	params.addr = nmi_addr;
	params.flags = mfp ? WPA_STA_MFP : 0;
	params.flags_mask = WPA_STA_MFP;
	params.set = 1;

	if (wpa_drv_sta_add(wpa_s, &params) < 0) {
		wpa_printf(MSG_INFO, "NAN PASN: Failed to %s MFP for station "
			   MACSTR, mfp ? "set" : "clear", MAC2STR(nmi_addr));
		return -1;
	}

	return 0;
}


/**
 * wpas_nan_pair - Initiate NAN pairing with a peer device
 * @wpa_s: Pointer to wpa_supplicant data structure
 * @peer_addr: MAC address of the peer device to pair with
 * @auth_mode: Authentication mode to use for pairing
 * @cipher: Cipher suite to use for the pairing session
 * @handle: Handle of the service for which pairing is requested
 * @peer_instance_id: Instance ID of the peer service
 * @responder: True if the local device is the responder, false if initiator
 * @password: Password for PASN authentication
 * Returns: 0 on success, -1 on failure
 */
int wpas_nan_pair(struct wpa_supplicant *wpa_s, const u8 *peer_addr,
		  u8 auth_mode, int cipher, int handle, u8 peer_instance_id,
		  bool responder, const char *password,
		  bool auto_nik_exchange)
{
	int ret;
	struct nan_schedule sched;
	bool paired;

	if (nan_peer_no_shared_cluster(wpa_s->nan, peer_addr)) {
		wpa_printf(MSG_DEBUG, "NAN: Non-cluster (USD) pairing path");

		return nan_pairing_initiate_pasn_auth(wpa_s->nan, peer_addr,
						      auth_mode, cipher, handle,
						      peer_instance_id,
						      responder, password,
						      NULL, auto_nik_exchange);
	}

	if (!wpas_nan_ndp_allowed(wpa_s)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDP not allowed for clustered peer - rejecting");
		return -1;
	}

	/* Clustered / NDP-capable path */

	/*
	 * The NM-TK may be installed before PASN start returns (pending M1),
	 * so the NMI station must exist and have MFP set already.
	 */
	if (nan_setup_transient_peer(wpa_s->nan, peer_addr) < 0 ||
	    wpas_nan_pasn_update_mfp_sta(wpa_s, peer_addr, true) < 0)
		return -1;

	paired = wpas_nan_is_peer_paired(wpa_s, peer_addr);
	wpas_nan_fill_ndp_schedule(wpa_s, &sched);
	ret = nan_pairing_initiate_pasn_auth(wpa_s->nan, peer_addr, auth_mode,
					     cipher, handle, peer_instance_id,
					     responder, password, &sched,
					     auto_nik_exchange);
	if (ret) {
		wpa_printf(MSG_INFO,
			   "NAN PASN: Failed to start PASN authentication");
		/* An existing pairing still relies on MFP */
		if (!paired)
			wpas_nan_pasn_update_mfp_sta(wpa_s, peer_addr, false);
	}

	return ret;
}


/*
 * Format: NAN_PAIR <peer_nmi> <handle=<id>>
 *	<peer_instance_id=<id>> <auth=<0|1|2>> <cipher=<CCMP|GCMP-256>>
 *	[responder] [password=<password>|pwd_hex=<hex>]
 *	[auto_nik_exchange=<0|1>]
 */
int wpas_nan_pairing_start(struct wpa_supplicant *wpa_s, char *cmd)
{
	char *token, *context = NULL;
	u8 addr[ETH_ALEN];
	u8 auth_mode = 0;
	u8 peer_instance_id = 0;
	int handle = 0;
	int cipher = WPA_CIPHER_NONE;
	char *password = NULL, *password_hex = NULL;
	char *password_decoded = NULL;
	bool responder = false;
	bool auto_nik_exchange = true;
	char *pos;

	if (wpa_s->nan_sched_update.sched.deferred) {
		wpa_printf(MSG_INFO,
			   "NAN: Local schedule update is pending");
		return -1;
	}

	/* Parse peer address first */
	if (hwaddr_aton(cmd, addr) < 0)
		return -1;

	/* Move past the peer_mac address */
	pos = os_strchr(cmd, ' ');
	if (!pos)
		return -1;
	pos++;

	while ((token = str_token(pos, " ", &context))) {
		if (os_strncmp(token, "auth=", 5) == 0) {
			auth_mode = atoi(token + 5);
			if (auth_mode > 2) {
				wpa_printf(MSG_INFO,
					   "NAN_PAIR: Invalid auth mode: %u",
					   auth_mode);
				return -1;
			}
		} else if (os_strncmp(token, "handle=", 7) == 0) {
			handle = atoi(token + 7);
		} else if (os_strncmp(token, "peer_instance_id=", 17) == 0) {
			peer_instance_id = atoi(token + 17);
		} else if (os_strncmp(token, "cipher=", 7) == 0) {
			if (os_strcmp(token + 7, "CCMP") == 0) {
				cipher = WPA_CIPHER_CCMP;
			} else if (os_strcmp(token + 7, "GCMP-256") == 0) {
				cipher = WPA_CIPHER_GCMP_256;
			} else {
				wpa_printf(MSG_INFO,
					   "NAN_PAIR: Invalid cipher: '%s'",
					   token + 7);
				return -1;
			}
		} else if (os_strncmp(token, "responder", 9) == 0) {
			responder = true;
		} else if (os_strncmp(token, "password=", 9) == 0) {
			password = token + 9;
		} else if (os_strncmp(token, "pwd_hex=", 8) == 0) {
			password_hex = token + 8;
		} else if (os_strncmp(token, "auto_nik_exchange=", 18) == 0) {
			auto_nik_exchange = atoi(token + 18) != 0;
		} else {
			wpa_printf(MSG_INFO,
				   "NAN_PAIR: Invalid parameter: '%s'",
				   token);
			return -1;
		}
	}

	if (handle <= 0) {
		wpa_printf(MSG_INFO, "NAN_PAIR: missing or invalid handle");
		return -1;
	}

	if (!peer_instance_id) {
		wpa_printf(MSG_INFO,
			   "NAN_PAIR: missing or invalid peer_instance_id");
		return -1;
	}

	if (cipher == WPA_CIPHER_NONE) {
		wpa_printf(MSG_INFO, "NAN_PAIR: missing cipher");
		return -1;
	}

	if (password && password_hex) {
		wpa_printf(MSG_DEBUG,
			   "NAN_PAIR: Specify only one of password or pwd_hex");
		return -1;
	}

	if (password_hex) {
		password_decoded = wpas_nan_parse_password_hex(password_hex);
		if (!password_decoded)
			return -1;
	}

	if (wpas_nan_pair(wpa_s, addr, auth_mode, cipher, handle,
			  peer_instance_id, responder,
			  password_decoded ? password_decoded : password,
			  auto_nik_exchange) < 0) {
		str_clear_free(password_decoded);
		wpa_printf(MSG_INFO, "NAN_PAIR: Pairing initiation failed");
		return -1;
	}

	str_clear_free(password_decoded);

	return 0;
}


int wpas_nan_pasn_auth_tx_status(struct wpa_supplicant *wpa_s, const u8 *data,
				 size_t data_len, bool acked)
{
	struct nan_data *nan = wpa_s->nan;

	return nan_pairing_pasn_auth_tx_status(nan, data, data_len, acked);
}


int wpas_nan_pairing_abort(struct wpa_supplicant *wpa_s, const char *cmd)
{
	u8 addr[ETH_ALEN];
	struct nan_data *nan = wpa_s->nan;

	if (!nan) {
		wpa_printf(MSG_INFO, "NAN_PAIR_ABORT: NAN not initialized");
		return -1;
	}

	if (hwaddr_aton(cmd, addr)) {
		wpa_printf(MSG_INFO,
			   "NAN_PAIR_ABORT: Invalid peer address: '%s'", cmd);
		return -1;
	}

	if (nan_pairing_abort(nan, addr) < 0) {
		wpa_printf(MSG_INFO,
			   "NAN_PAIR_ABORT: Abort failed for peer " MACSTR,
			   MAC2STR(addr));
		return -1;
	}

	return 0;
}


/*
 * Format: NAN_SEND_NIK <peer_nmi>
 *
 * Explicitly trigger the deferred NIK follow-up to a peer.
 */
int wpas_nan_send_nik(struct wpa_supplicant *wpa_s, const char *cmd)
{
	u8 addr[ETH_ALEN];

	if (!wpa_s->nan) {
		wpa_printf(MSG_INFO, "NAN_SEND_NIK: NAN not initialized");
		return -1;
	}

	if (hwaddr_aton(cmd, addr) < 0) {
		wpa_printf(MSG_INFO,
			   "NAN_SEND_NIK: Invalid peer address: '%s'", cmd);
		return -1;
	}

	if (nan_send_nik_for_peer(wpa_s->nan, addr) < 0) {
		wpa_printf(MSG_INFO,
			   "NAN_SEND_NIK: Failed to send NIK to " MACSTR,
			   MAC2STR(addr));
		return -1;
	}

	return 0;
}


/*
 * NAN_CM_TERMINATE peer_nmi=<addr> sa=<npksa|nm_tksa|nd_tksa>
 *	[init_ndi=<addr> resp_ndi=<addr>]
 */
int wpas_nan_cm_terminate(struct wpa_supplicant *wpa_s, char *cmd)
{
	u8 peer_nmi[ETH_ALEN], init_ndi[ETH_ALEN], resp_ndi[ETH_ALEN];
	bool has_peer = false, has_init = false, has_resp = false;
	char *token, *context = NULL, *pos;
	int type = -1;

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos)
			goto invalid;
		*pos++ = '\0';

		if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, peer_nmi) < 0)
				goto invalid;
			has_peer = true;
		} else if (os_strcmp(token, "init_ndi") == 0) {
			if (hwaddr_aton(pos, init_ndi) < 0)
				goto invalid;
			has_init = true;
		} else if (os_strcmp(token, "resp_ndi") == 0) {
			if (hwaddr_aton(pos, resp_ndi) < 0)
				goto invalid;
			has_resp = true;
		} else if (os_strcmp(token, "sa") == 0) {
			if (os_strcmp(pos, "npksa") == 0)
				type = NAN_CM_SA_NPKSA;
			else if (os_strcmp(pos, "nm_tksa") == 0)
				type = NAN_CM_SA_NM_TKSA;
			else if (os_strcmp(pos, "nd_tksa") == 0)
				type = NAN_CM_SA_ND_TKSA;
			else
				goto invalid;
		} else {
			goto invalid;
		}
	}

	if (!has_peer || type < 0 ||
	    (type == NAN_CM_SA_ND_TKSA && (!has_init || !has_resp))) {
		wpa_printf(MSG_INFO,
			   "NAN_CM_TERMINATE: Missing required parameter");
		return -1;
	}

	return nan_cm_terminate(wpa_s->nan, peer_nmi, type,
				has_init ? init_ndi : NULL,
				has_resp ? resp_ndi : NULL);

invalid:
	wpa_printf(MSG_INFO, "NAN_CM_TERMINATE: Invalid parameter '%s'",
		   token);
	return -1;
}


/* NAN_CM_DEAUTH peer_nmi=<addr> */
int wpas_nan_cm_deauth(struct wpa_supplicant *wpa_s, const char *cmd)
{
	u8 peer_nmi[ETH_ALEN];
	bool keep_nm_tksa = false;

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	if (os_strncmp(cmd, "peer_nmi=", 9) != 0 ||
	    hwaddr_aton(cmd + 9, peer_nmi) < 0) {
		wpa_printf(MSG_INFO, "NAN_CM_DEAUTH: Invalid peer_nmi");
		return -1;
	}

#ifdef CONFIG_TESTING_OPTIONS
	/* Send the frame but keep the NM-TKSA to test SA Query */
	keep_nm_tksa = os_strstr(cmd, " keep_nm_tksa=1") != NULL;
#endif /* CONFIG_TESTING_OPTIONS */

	return nan_cm_send_deauth(wpa_s->nan, peer_nmi, keep_nm_tksa);
}


/* NAN_CM_REKEY peer_nmi=<addr> init_ndi=<addr> ndp_id=<id> */
int wpas_nan_cm_rekey(struct wpa_supplicant *wpa_s, char *cmd)
{
	u8 peer_nmi[ETH_ALEN], init_ndi[ETH_ALEN];
	bool has_peer = false, has_init = false;
	char *token, *context = NULL, *pos;
	int ndp_id = 0;

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	while ((token = str_token(cmd, " ", &context))) {
		pos = os_strchr(token, '=');
		if (!pos)
			goto invalid;
		*pos++ = '\0';

		if (os_strcmp(token, "peer_nmi") == 0) {
			if (hwaddr_aton(pos, peer_nmi) < 0)
				goto invalid;
			has_peer = true;
		} else if (os_strcmp(token, "init_ndi") == 0) {
			if (hwaddr_aton(pos, init_ndi) < 0)
				goto invalid;
			has_init = true;
		} else if (os_strcmp(token, "ndp_id") == 0) {
			ndp_id = atoi(pos);
			if (ndp_id < 1 || ndp_id > 255)
				goto invalid;
		} else {
			goto invalid;
		}
	}

	if (!has_peer || !has_init || !ndp_id) {
		wpa_printf(MSG_INFO,
			   "NAN_CM_REKEY: Missing required parameter");
		return -1;
	}

	return nan_cm_rekey(wpa_s->nan, peer_nmi, init_ndi, ndp_id);

invalid:
	wpa_printf(MSG_INFO, "NAN_CM_REKEY: Invalid parameter '%s'", token);
	return -1;
}


#ifdef CONFIG_TESTING_OPTIONS

int wpas_nan_get_sae_pairing_tk(struct wpa_supplicant *wpa_s, const char *cmd,
				char *buf, size_t buflen)
{
	u8 peer_nmi[ETH_ALEN];
	u8 tk[WPA_TK_MAX_LEN];
	size_t tk_len = 0;
	int ret;

	if (!wpa_s->nan) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_tk: NAN not initialized");
		return -1;
	}

	if (hwaddr_aton(cmd, peer_nmi)) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_tk: Invalid peer NMI: '%s'",
			   cmd);
		return -1;
	}

	if (nan_peer_get_pairing_tk(wpa_s->nan, peer_nmi, tk, &tk_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_tk: No TK for " MACSTR,
			   MAC2STR(peer_nmi));
		return -1;
	}

	ret = wpa_snprintf_hex(buf, buflen, tk, tk_len);
	forced_memzero(tk, sizeof(tk));
	return ret;
}


int wpas_nan_get_sae_pairing_pmkid(struct wpa_supplicant *wpa_s,
				   const char *cmd, char *buf, size_t buflen)
{
	u8 peer_nmi[ETH_ALEN];
	u8 pmkid[PMKID_LEN];

	if (!wpa_s->nan) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_pmkid: NAN not initialized");
		return -1;
	}

	if (hwaddr_aton(cmd, peer_nmi)) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_pmkid: Invalid peer NMI: '%s'",
			   cmd);
		return -1;
	}

	if (nan_peer_get_pairing_pmkid(wpa_s->nan, peer_nmi, pmkid)) {
		wpa_printf(MSG_DEBUG,
			   "NAN_GET sae_pairing_pmkid: No PMKID for " MACSTR,
			   MAC2STR(peer_nmi));
		return -1;
	}

	return wpa_snprintf_hex(buf, buflen, pmkid, PMKID_LEN);
}

#endif /* CONFIG_TESTING_OPTIONS */


/*
 * NAN_UPDATE_PKR [peer_nmi=<addr>] [generate=1] [send=1]
 *                    [send_revoked=1] [op_ctrl=<n>]
 */
int wpas_nan_update_pkr(struct wpa_supplicant *wpa_s, char *cmd)
{
	char *token, *context = NULL;
	u8 peer_nmi[ETH_ALEN];
	bool has_peer = false;
	bool generate_new = false;
	bool send_new = false;
	bool send_revoked = false;
	int op_ctrl = -1;
	char *tmp;

	if (!wpa_s->nan)
		return -1;

	tmp = os_strdup(cmd ? cmd : "");
	if (!tmp)
		return -1;

	while ((token = str_token(tmp, " ", &context))) {
		if (os_strncmp(token, "peer_nmi=", 9) == 0) {
			if (hwaddr_aton(token + 9, peer_nmi) == 0)
				has_peer = true;
		} else if (os_strcmp(token, "generate=1") == 0) {
			generate_new = true;
		} else if (os_strcmp(token, "send=1") == 0) {
			send_new = true;
		} else if (os_strcmp(token, "send_revoked=1") == 0) {
			send_revoked = true;
		} else if (os_strncmp(token, "op_ctrl=", 8) == 0) {
			op_ctrl = (int) strtoul(token + 8, NULL, 0);
		}
	}
	os_free(tmp);

	return nan_update_pkr(wpa_s->nan, has_peer ? peer_nmi : NULL,
			      generate_new, op_ctrl, send_new,
			      send_revoked);
}


int wpas_nan_get_self_pkr(struct wpa_supplicant *wpa_s, char *buf,
			  size_t buflen)
{
	struct wpabuf *blob;
	int ret;

	if (!wpa_s->nan)
		return -1;

	blob = nan_pairing_get_self_pkr(wpa_s->nan);
	if (!blob)
		return -1;

	ret = wpa_snprintf_hex(buf, buflen, wpabuf_head(blob),
			       wpabuf_len(blob));
	wpabuf_free(blob);
	return ret;
}


int wpas_nan_pasn_auth_rx(struct wpa_supplicant *wpa_s,
			  const struct ieee80211_mgmt *mgmt, size_t len,
			  int freq)
{
	struct nan_data *nan = wpa_s->nan;

	if (!wpas_nan_ready(wpa_s))
		return -1;

	return nan_pairing_auth_rx(nan, mgmt, len, freq);
}

#endif /* CONFIG_PASN */


bool wpas_nan_is_peer_paired(struct wpa_supplicant *wpa_s, const u8 *peer_addr)
{
	if (!wpa_s->nan)
		return false;

	return nan_pairing_is_peer_paired(wpa_s->nan, peer_addr);
}

#endif /* CONFIG_NAN */


static const char *
tx_status_result_txt(enum offchannel_send_action_result result)
{
	switch (result) {
	case OFFCHANNEL_SEND_ACTION_SUCCESS:
		return "success";
	case OFFCHANNEL_SEND_ACTION_NO_ACK:
		return "no-ack";
	case OFFCHANNEL_SEND_ACTION_FAILED:
		return "failed";
	}

	return "?";
}


static void wpas_nan_de_tx_status(struct wpa_supplicant *wpa_s,
				  unsigned int freq, const u8 *dst,
				  const u8 *src, const u8 *bssid,
				  const u8 *data, size_t data_len,
				  enum offchannel_send_action_result result)
{
	if (!wpa_s->nan_de)
		return;

	wpa_printf(MSG_DEBUG, "NAN: TX status A1=" MACSTR " A2=" MACSTR
		   " A3=" MACSTR " freq=%d len=%zu result=%s",
		   MAC2STR(dst), MAC2STR(src), MAC2STR(bssid), freq,
		   data_len, tx_status_result_txt(result));

	nan_de_tx_status(wpa_s->nan_de, freq, dst, data, data_len,
			 result == OFFCHANNEL_SEND_ACTION_SUCCESS);
}


struct wpas_nan_usd_tx_work {
	unsigned int freq;
	unsigned int wait_time;
	u8 dst[ETH_ALEN];
	u8 src[ETH_ALEN];
	u8 bssid[ETH_ALEN];
	struct wpabuf *buf;
	int handle;
};


struct wpas_nan_usd_listen_work {
	unsigned int freq;
	unsigned int duration;
	u8 forced_addr[ETH_ALEN];
	bool forced_addr_set;
	bool tx_during_listen;
};


static void wpas_nan_usd_tx_work_free(struct wpas_nan_usd_tx_work *twork)
{
	if (!twork)
		return;
	wpabuf_free(twork->buf);
	os_free(twork);
}


static void wpas_nan_usd_tx_work_done(struct wpa_supplicant *wpa_s)
{
	struct wpas_nan_usd_tx_work *twork;

	if (!wpa_s->nan_usd_tx_work)
		return;

	twork = wpa_s->nan_usd_tx_work->ctx;
	wpas_nan_usd_tx_work_free(twork);
	radio_work_done(wpa_s->nan_usd_tx_work);
	wpa_s->nan_usd_tx_work = NULL;
}


/*
 * Cancel the started USD TX radio work of a service. Queued work is kept, as it
 * includes the solicited Publish that is queued just before pauseState starts.
 */
static void wpas_nan_de_cancel_tx(void *ctx, int handle)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct wpas_nan_usd_tx_work *twork;

	if (!wpa_s->nan_usd_tx_work)
		return;

	twork = wpa_s->nan_usd_tx_work->ctx;
	if (twork->handle != handle)
		return;

	offchannel_send_action_done(wpa_s);
	wpas_nan_usd_tx_work_done(wpa_s);
}


static int wpas_nan_de_tx_send(struct wpa_supplicant *wpa_s, unsigned int freq,
			       unsigned int wait_time, const u8 *dst,
			       const u8 *src, const u8 *bssid,
			       const struct wpabuf *buf)
{
	wpa_printf(MSG_DEBUG, "NAN: TX NAN SDF A1=" MACSTR " A2=" MACSTR
		   " A3=" MACSTR " freq=%d len=%zu",
		   MAC2STR(dst), MAC2STR(src), MAC2STR(bssid), freq,
		   wpabuf_len(buf));

	return offchannel_send_action(wpa_s, freq, dst, src, bssid,
				      wpabuf_head(buf), wpabuf_len(buf),
				      wait_time, wpas_nan_de_tx_status, 1);
}


static void wpas_nan_usd_start_tx_cb(struct wpa_radio_work *work, int deinit)
{
	struct wpa_supplicant *wpa_s = work->wpa_s;
	struct wpas_nan_usd_tx_work *twork = work->ctx;

	if (deinit) {
		if (work->started) {
			wpa_s->nan_usd_tx_work = NULL;
			offchannel_send_action_done(wpa_s);
		}
		wpas_nan_usd_tx_work_free(twork);
		return;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: Starting nan-usd-tx radio work for handle=%d",
		   twork->handle);
	wpa_s->nan_usd_tx_work = work;

	if (wpas_nan_de_tx_send(wpa_s, twork->freq, twork->wait_time,
				twork->dst, twork->src, twork->bssid,
				twork->buf) < 0)
		wpas_nan_usd_tx_work_done(wpa_s);
}


static int wpas_nan_de_tx(void *ctx, unsigned int freq, unsigned int wait_time,
			  const u8 *dst, const u8 *src, const u8 *bssid,
			  const struct wpabuf *buf, int handle)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct wpas_nan_usd_tx_work *twork;

	if (!freq && !wait_time) {
		int ret;

		wpa_printf(MSG_DEBUG, "NAN: SYNC TX NAN SDF A1=" MACSTR " A2="
			   MACSTR " A3=" MACSTR " len=%zu handle=%d",
			   MAC2STR(dst), MAC2STR(src), MAC2STR(bssid),
			   wpabuf_len(buf), handle);
		ret = wpa_drv_send_action(wpa_s, 0, 0, dst, src, bssid,
					  wpabuf_head(buf), wpabuf_len(buf),
					  1);
		if (ret)
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to send sync action frame (%d)",
				   ret);
		return ret;
	}

	if (wpa_s->nan_usd_tx_work || wpa_s->nan_usd_listen_work) {
		/* Reuse ongoing radio work */
		if (wpa_s->nan_usd_listen_work) {
			struct wpas_nan_usd_listen_work *lwork;

			lwork = wpa_s->nan_usd_listen_work->ctx;
			lwork->tx_during_listen = true;
		}
		return wpas_nan_de_tx_send(wpa_s, freq, wait_time, dst, src,
					   bssid, buf);
	}

	wpa_printf(MSG_DEBUG, "NAN: Add nan-usd-tx radio work for handle=%d",
		   handle);
	twork = os_zalloc(sizeof(*twork));
	if (!twork)
		return -1;
	twork->freq = freq;
	twork->wait_time = wait_time;
	twork->handle = handle;
	os_memcpy(twork->dst, dst, ETH_ALEN);
	os_memcpy(twork->src, src, ETH_ALEN);
	os_memcpy(twork->bssid, bssid, ETH_ALEN);
	twork->buf = wpabuf_dup(buf);
	if (!twork->buf) {
		wpas_nan_usd_tx_work_free(twork);
		return -1;
	}

	if (!radio_add_work(wpa_s, freq, "nan-usd-tx", 0,
			    wpas_nan_usd_start_tx_cb, twork)) {
		wpas_nan_usd_tx_work_free(twork);
		return -1;
	}

	return 0;
}


static void wpas_nan_usd_listen_work_done(struct wpa_supplicant *wpa_s)
{
	struct wpas_nan_usd_listen_work *lwork;

	if (!wpa_s->nan_usd_listen_work)
		return;

	lwork = wpa_s->nan_usd_listen_work->ctx;
	os_free(lwork);
	radio_work_done(wpa_s->nan_usd_listen_work);
	wpa_s->nan_usd_listen_work = NULL;
}


static void wpas_nan_usd_remain_on_channel_timeout(void *eloop_ctx,
						   void *timeout_ctx)
{
	struct wpa_supplicant *wpa_s = eloop_ctx;
	/* freq is passed as a pointer value to avoid needing to dereference a
	 * freed lwork */
	unsigned int freq = (unsigned int) (uintptr_t) timeout_ctx;

	wpas_nan_usd_cancel_remain_on_channel_cb(wpa_s, freq);
}


static void wpas_nan_usd_start_listen_cb(struct wpa_radio_work *work,
					 int deinit)
{
	struct wpa_supplicant *wpa_s = work->wpa_s;
	struct wpas_nan_usd_listen_work *lwork = work->ctx;
	unsigned int duration;

	if (deinit) {
		if (work->started) {
			wpa_s->nan_usd_listen_work = NULL;
			wpa_drv_cancel_remain_on_channel(wpa_s);
		}
		os_free(lwork);
		return;
	}

	wpa_s->nan_usd_listen_work = work;

	duration = lwork->duration;
	if (duration > wpa_s->max_remain_on_chan)
		duration = wpa_s->max_remain_on_chan;
	wpa_printf(MSG_DEBUG, "NAN: Start listen on %u MHz for %u ms",
		   lwork->freq, duration);
	if (wpa_drv_remain_on_channel(wpa_s, lwork->freq, duration,
				      (lwork->forced_addr_set &&
				       (wpa_s->drv_flags2 &
					WPA_DRIVER_FLAGS2_ROC_ADDR_FILTER)) ?
				      lwork->forced_addr : NULL) < 0) {
		unsigned int freq = lwork->freq;

		wpa_printf(MSG_DEBUG,
			   "NAN: Failed to request the driver to remain on channel (%u MHz) for listen",
			   freq);
		eloop_cancel_timeout(wpas_nan_usd_remain_on_channel_timeout,
				     wpa_s, ELOOP_ALL_CTX);
		/* Pass freq as a pointer; lwork will already been freed when
		 * the timeout is executed. */
		eloop_register_timeout(0, 500000,
				       wpas_nan_usd_remain_on_channel_timeout,
				       wpa_s,
				       (void *) (uintptr_t) freq);
		wpas_nan_usd_listen_work_done(wpa_s);
		return;
	}
	wpa_s->in_nan_usd_roc = true;
}


static int wpas_nan_de_listen(void *ctx, unsigned int freq,
			      unsigned int duration, const u8 *forced_addr)
{
	struct wpa_supplicant *wpa_s = ctx;
	struct wpas_nan_usd_listen_work *lwork;

	/* TX and listen phases are mutually exclusive. Release any pending
	 * TX work so the listen ROC can start immediately.
	 */
	if (wpa_s->nan_usd_tx_work) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Releasing pending TX work before listen ROC");
		wpas_nan_usd_tx_work_done(wpa_s);
	}

	lwork = os_zalloc(sizeof(*lwork));
	if (!lwork)
		return -1;
	lwork->freq = freq;
	lwork->duration = duration;
	if (forced_addr) {
		os_memcpy(lwork->forced_addr, forced_addr, ETH_ALEN);
		lwork->forced_addr_set = true;
	}

	if (!radio_add_work(wpa_s, freq, "nan-usd-listen", 0,
			    wpas_nan_usd_start_listen_cb, lwork)) {
		os_free(lwork);
		return -1;
	}

	return 0;
}


static void wpas_nan_de_cancel_listen(void *ctx, unsigned int freq)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (!wpa_s->nan_usd_listen_work &&
	    radio_work_pending(wpa_s, "nan-usd-listen")) {
		/* Not yet started, so there will be no driver event */
		radio_remove_works(wpa_s, "nan-usd-listen", 0);
		nan_de_listen_ended(wpa_s->nan_de, freq);
		return;
	}

	if (!wpa_s->in_nan_usd_roc)
		return;

	/* NAN DE is notified when the driver indicates the end of the
	 * remain-on-channel operation. */
	wpa_drv_cancel_remain_on_channel(wpa_s);
	wpas_nan_usd_listen_work_done(wpa_s);
}


static void
wpas_nan_de_discovery_result(void *ctx, struct nan_discovery_result *res)
{
	struct wpa_supplicant *wpa_s = ctx;
	const u8 *nonce = NULL;
	const u8 *tag = NULL;
	u16 bootstrap_methods = 0;
	bool pairing_setup = false;
	bool npk_caching = false;
	bool pairing_verification = false;

#ifdef CONFIG_NAN
	if (wpa_s->nan && !nan_get_peer(wpa_s->nan, res->peer_addr)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Peer " MACSTR
			   " not in list, adding it on discovery",
			   MAC2STR(res->peer_addr));
		if (res->raw_buf) {
			nan_add_peer(wpa_s->nan, res->peer_addr, NULL, 0,
				     res->raw_buf, res->raw_buf_len);
		} else {
			wpa_printf(MSG_DEBUG,
				   "NAN: No raw buffer to add peer");
		}
	}

	if (wpa_s->nan != NULL) {
		const struct nan_pairing_cfg *pairing_cfg;

		pairing_cfg = nan_peer_get_pairing_cfg(wpa_s->nan,
						       res->peer_addr,
						       &nonce, &tag);
		if (!pairing_cfg) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Pairing config not available for peer "
				   MACSTR, MAC2STR(res->peer_addr));
		} else {
			pairing_setup = pairing_cfg->pairing_setup;
			npk_caching = pairing_cfg->npk_caching;
			pairing_verification =
				pairing_cfg->pairing_verification;
		}

		if (nan_bootstrap_get_supported_methods(
			    wpa_s->nan, res->peer_addr,
			    &bootstrap_methods) < 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to get bootstrap methods for peer "
				   MACSTR, MAC2STR(res->peer_addr));
		}
	}
#endif /* CONFIG_NAN */

	wpas_notify_nan_discovery_result(wpa_s, res,
					 pairing_setup,
					 npk_caching,
					 pairing_verification,
					 bootstrap_methods,
					 nonce, tag);
}


static void wpas_nan_de_replied(void *ctx, int publish_id, const u8 *peer_addr,
				int peer_subscribe_id,
				enum nan_service_protocol_type srv_proto_type,
				const u8 *ssi, size_t ssi_len)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_replied(wpa_s, srv_proto_type, publish_id,
				peer_subscribe_id, peer_addr, ssi, ssi_len);
}


static void wpas_nan_de_publish_terminated(void *ctx, int publish_id,
					   enum nan_de_reason reason)
{
	struct wpa_supplicant *wpa_s = ctx;

#ifdef CONFIG_NAN
	wpas_nan_services_changed(wpa_s);
#endif /* CONFIG_NAN */
	wpas_notify_nan_publish_terminated(wpa_s, publish_id, reason);
}


static void wpas_nan_usd_offload_cancel_publish(void *ctx, int publish_id)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		wpas_drv_nan_cancel_publish(wpa_s, publish_id);
}


static void wpas_nan_de_subscribe_terminated(void *ctx, int subscribe_id,
					     enum nan_de_reason reason)
{
	struct wpa_supplicant *wpa_s = ctx;

#ifdef CONFIG_NAN
	wpas_nan_services_changed(wpa_s);
#endif /* CONFIG_NAN */
	wpas_notify_nan_subscribe_terminated(wpa_s, subscribe_id, reason);
}


static void wpas_nan_usd_offload_cancel_subscribe(void *ctx, int subscribe_id)
{
	struct wpa_supplicant *wpa_s = ctx;

	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		wpas_drv_nan_cancel_subscribe(wpa_s, subscribe_id);
}


static void wpas_nan_de_receive(void *ctx, int id, int peer_instance_id,
				const u8 *ssi, size_t ssi_len,
				const u8 *peer_addr,
				const u8 *buf, size_t len)
{
	struct wpa_supplicant *wpa_s = ctx;

#ifdef CONFIG_NAN
	if (nan_process_followup(wpa_s->nan, peer_addr, buf, len,
				 peer_instance_id, id))
		return;
#endif /* CONFIG_NAN */

	wpas_notify_nan_receive(wpa_s, id, peer_instance_id, peer_addr,
				ssi, ssi_len);
}


static void wpas_nan_de_transmit_req_status(void *ctx, u32 cookie, bool ack)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_notify_nan_transmit_req_status(wpa_s, cookie, ack);
}


#ifdef CONFIG_P2P
static void wpas_nan_process_p2p_usd_elems(void *ctx, const u8 *buf,
					   u16 buf_len, const u8 *peer_addr,
					   unsigned int freq)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_p2p_process_usd_elems(wpa_s, buf, buf_len, peer_addr, freq);
}
#endif /* CONFIG_P2P */


#ifdef CONFIG_PR
static void wpas_nan_process_pr_usd_elems(void *ctx, const u8 *buf, u16 buf_len,
					  const u8 *peer_addr,
					  unsigned int freq)
{
	struct wpa_supplicant *wpa_s = ctx;

	wpas_pr_process_usd_elems(wpa_s, buf, buf_len, peer_addr, freq);
}
#endif /* CONFIG_PR */


#if defined(CONFIG_NAN) && defined(CONFIG_PASN)
static bool wpas_nan_is_peer_paired_cb(void *ctx, const u8 *peer_addr)
{
	struct wpa_supplicant *wpa_s = ctx;

	return wpas_nan_is_peer_paired(wpa_s, peer_addr);
}
#endif /* CONFIG_NAN && CONFIG_PASN */


#ifdef CONFIG_NAN

static struct dl_list * wpas_nan_de_get_nik_list(void *ctx, u8 tag_type)
{
	struct wpa_supplicant *wpa_s = ctx;
	enum nan_nik_type nik_type = (enum nan_nik_type) tag_type;

	if (!wpa_s || !wpa_s->nan)
		return NULL;

	return nan_get_nik_list(wpa_s->nan, nik_type);
}


static void wpas_nan_update_awake_dw_interval_cb(void *ctx, u8 awake_dw_int)
{
	struct wpa_supplicant *wpa_s = ctx;
	u8 n;

	/* Committed DW Info encodes a wakeup every 2^(n-1) DWs */
	if (nan_valid_awake_dw_int(awake_dw_int))
		n = os_ffs(awake_dw_int);
	else
		n = 1;

	if (wpa_s->nan_cluster_config.low_band_cfg.awake_dw_interval == n)
		return;

	wpa_printf(MSG_DEBUG, "NAN: Update Awake DW Interval to %u (n=%u)",
		   awake_dw_int, n);

	/* Only the 2.4 GHz DW follows the services; 5 GHz stays every DW */
	wpa_s->nan_cluster_config.low_band_cfg.awake_dw_interval = n;

	if (wpa_s->nan) {
		/* The 5 GHz DW remains committed for every DW */
		u16 cdw = ((n << NAN_CDW_INFO_2G_POS) & NAN_CDW_INFO_2G_MASK) |
			((1 << NAN_CDW_INFO_5G_POS) & NAN_CDW_INFO_5G_MASK);

		nan_set_cdw_info(wpa_s->nan, cdw);
		nan_update_config(wpa_s->nan, &wpa_s->nan_cluster_config);
	}
}

#endif /* CONFIG_NAN */


int wpas_nan_de_init(struct wpa_supplicant *wpa_s)
{
	struct nan_callbacks cb;
	bool offload = !!(wpa_s->drv_flags2 &
			  WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD);

	os_memset(&cb, 0, sizeof(cb));
	cb.ctx = wpa_s;
	cb.tx = wpas_nan_de_tx;
	cb.listen = wpas_nan_de_listen;
	cb.discovery_result = wpas_nan_de_discovery_result;
	cb.replied = wpas_nan_de_replied;
	cb.publish_terminated = wpas_nan_de_publish_terminated;
	cb.subscribe_terminated = wpas_nan_de_subscribe_terminated;
	cb.offload_cancel_publish = wpas_nan_usd_offload_cancel_publish;
	cb.offload_cancel_subscribe = wpas_nan_usd_offload_cancel_subscribe;
	cb.receive = wpas_nan_de_receive;
	cb.transmit_req_status = wpas_nan_de_transmit_req_status;
	cb.cancel_tx = wpas_nan_de_cancel_tx;
	cb.cancel_listen = wpas_nan_de_cancel_listen;
#ifdef CONFIG_P2P
	cb.process_p2p_usd_elems = wpas_nan_process_p2p_usd_elems;
#endif /* CONFIG_P2P */
#ifdef CONFIG_PR
	cb.process_pr_usd_elems = wpas_nan_process_pr_usd_elems;
#endif /* CONFIG_PR */
#ifdef CONFIG_NAN
	cb.add_extra_attrs = wpas_nan_de_add_extra_attrs;
	cb.irsa_get_nonce_tag_tlv = wpas_irsa_get_nonce_tag_tlv;
	cb.resolve_pntag = wpas_nan_resolve_pntag;
	cb.rsia_get_rsids = wpas_rsia_get_rsids;
	cb.get_nik_list = wpas_nan_de_get_nik_list;
#ifdef CONFIG_PASN
	cb.is_peer_paired = wpas_nan_is_peer_paired_cb;
#endif /* CONFIG_PASN */
	cb.update_awake_dw_interval = wpas_nan_update_awake_dw_interval_cb;
#endif /* CONFIG_NAN */

	wpa_s->nan_de = nan_de_init(wpa_s->own_addr, offload, false,
				    wpa_s->max_remain_on_chan, &cb);
	if (!wpa_s->nan_de)
		return -1;
	return 0;
}


void wpas_nan_de_deinit(struct wpa_supplicant *wpa_s)
{
	eloop_cancel_timeout(wpas_nan_usd_remain_on_channel_timeout,
			     wpa_s, ELOOP_ALL_CTX);
	nan_de_deinit(wpa_s->nan_de);
	wpa_s->nan_de = NULL;
#ifdef CONFIG_NAN
	/*
	 * The service termination callbacks can request a configuration update
	 */
	eloop_cancel_timeout(wpas_nan_update_conf_timeout, wpa_s, NULL);
#endif /* CONFIG_NAN */
}


void wpas_nan_de_rx_sdf(struct wpa_supplicant *wpa_s, const u8 *src,
			const u8 *a3, unsigned int freq,
			const u8 *buf, size_t len, int rssi)
{
	bool store_peer;
	unsigned int skip;

	if (!wpa_s->nan_de)
		return;

	store_peer = nan_de_rx_sdf(wpa_s->nan_de, src, a3, freq, buf,
				   len, rssi, NULL);

#ifdef CONFIG_NAN
	if (wpas_nan_ready(wpa_s) && store_peer)
		nan_add_peer(wpa_s->nan, src, a3, freq, buf, len);
#else /* CONFIG_NAN */
	if (store_peer) {
		/* Avoid compiler warning (unused-but-set-variable) */
	}
#endif /* CONFIG_NAN */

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

		store_peer = nan_de_rx_sdf(wpa_s->nan_de, src, a3,
					   freq, proxy_meta, proxy_meta_len,
					   rssi, proxied_addr);

#ifdef CONFIG_NAN
		/* Only one SDA inside each Proxy Meta Attribute */
		if (wpas_nan_ready(wpa_s) && store_peer)
			nan_add_peer(wpa_s->nan, proxied_addr,
				     a3, freq, proxy_meta, proxy_meta_len);
#endif /* CONFIG_NAN */
	}
}


void wpas_nan_de_flush(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s->nan_de)
		return;
	nan_de_flush(wpa_s->nan_de);
	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		wpas_drv_nan_flush(wpa_s);
}


int wpas_nan_publish(struct wpa_supplicant *wpa_s, const char *service_name,
		     enum nan_service_protocol_type srv_proto_type,
		     const struct wpabuf *ssi,
		     struct nan_publish_params *params, bool p2p)
{
	int publish_id;
	struct wpabuf *elems = NULL;
	const u8 *addr;

	if (!wpa_s->nan_de)
		return -1;

	if (params->proximity_ranging && !params->solicited) {
		wpa_printf(MSG_INFO,
			   "PR unsolicited publish service discovery not allowed");
		return -1;
	}

	addr = wpa_s->own_addr;

#ifdef CONFIG_NAN
	if (params->sync) {
		if (!(wpa_s->nan_capa.drv_flags &
		      WPA_DRIVER_FLAGS_NAN_SUPPORT_USERSPACE_DE)) {
			wpa_printf(MSG_INFO,
				   "NAN: Cannot advertise sync service, driver does not support user space DE");
			return -1;
		}

		if (!wpas_nan_ready(wpa_s)) {
			wpa_printf(MSG_INFO,
				   "NAN: Synchronized support is not enabled");
			return -1;
		}

		if (p2p) {
			wpa_printf(MSG_INFO,
				   "NAN: Sync discovery is not supported for P2P");
			return -1;
		}

		if (params->proximity_ranging) {
			wpa_printf(MSG_INFO,
				   "NAN: Sync discovery is not supported for PR");
			return -1;
		}
	}
#endif /* CONFIG_NAN */

	if (params->orig_id) {
		/* Do not add extra elems automatically here */
	} else if (p2p) {
		elems = wpas_p2p_usd_elems(wpa_s, service_name);
		addr = wpa_s->global->p2p_dev_addr;
	} else if (params->proximity_ranging) {
		const u8 *src = params->forced_addr ?
			params->forced_addr : wpa_s->own_addr;

		elems = wpas_pr_usd_elems(wpa_s, src);
	}

	if (params->forced_addr) {
		if (!(wpa_s->drv_flags & WPA_DRIVER_FLAGS_MGMT_TX_RANDOM_TA)) {
			wpa_printf(MSG_INFO, "NAN: Random TA not allowed");
			return -1;
		}
		addr = params->forced_addr;
	}

	publish_id = nan_de_publish(wpa_s->nan_de, service_name, srv_proto_type,
				    ssi, elems, params, p2p, addr);
	if (publish_id >= 1 && !params->sync &&
	    (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD) &&
	    wpas_drv_nan_publish(wpa_s, addr, publish_id, service_name,
				 nan_de_get_service_id(wpa_s->nan_de,
						       publish_id),
				 srv_proto_type, ssi, elems, params,
				 p2p ? p2p_network_id : nan_network_id) < 0) {
		nan_de_cancel_publish(wpa_s->nan_de, publish_id);
		publish_id = -1;
	}
#ifdef CONFIG_NAN
	if (publish_id >= 1 && params->sync)
		wpas_nan_services_changed(wpa_s);
#endif /* CONFIG_NAN */
#ifdef CONFIG_AP
	if (publish_id >= 1 && wpa_s->ap_iface && wpa_s->ap_iface->bss[0]) {
		wpa_printf(MSG_DEBUG, "NAN: Linking nan_de for AP interface");
		wpa_s->ap_iface->bss[0]->nan_de = wpa_s->nan_de;
	}
#endif /* CONFIG_AP */

	wpabuf_free(elems);
	return publish_id;
}


void wpas_nan_cancel_publish(struct wpa_supplicant *wpa_s, int publish_id)
{
	struct wpa_radio_work *work;

	if (!wpa_s->nan_de)
		return;
	nan_de_cancel_publish(wpa_s->nan_de, publish_id);
	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		wpas_drv_nan_cancel_publish(wpa_s, publish_id);

	work = radio_work_pending(wpa_s, "nan-usd-tx");
	if (work) {
		struct wpas_nan_usd_tx_work *twork = work->ctx;

		wpa_printf(MSG_DEBUG,
			   "NAN: Pending nan-usd-tx radio work for handle=%d when canceling publish_id=%d",
			   twork->handle, publish_id);
		if (twork->handle == publish_id)
			radio_remove_work(wpa_s, work);
	}
}


int wpas_nan_update_publish(struct wpa_supplicant *wpa_s, int publish_id,
			    const struct wpabuf *ssi)
{
	int ret;

	if (!wpa_s->nan_de)
		return -1;
	ret = nan_de_update_publish(wpa_s->nan_de, publish_id, ssi);
	if (ret == 0 && (wpa_s->drv_flags2 &
			 WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD) &&
	    wpas_drv_nan_update_publish(wpa_s, publish_id, ssi) < 0)
		return -1;
	return ret;
}


int wpas_nan_usd_unpause_publish(struct wpa_supplicant *wpa_s, int publish_id,
				 u8 peer_instance_id, const u8 *peer_addr)
{
	if (!wpa_s->nan_de)
		return -1;
	return nan_de_unpause_publish(wpa_s->nan_de, publish_id,
				      peer_instance_id, peer_addr);
}


static int wpas_nan_stop_listen(struct wpa_supplicant *wpa_s, int id)
{
	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		return 0;

	if (nan_de_stop_listen(wpa_s->nan_de, id) < 0)
		return -1;

	if (wpa_s->nan_usd_listen_work) {
		wpa_printf(MSG_DEBUG, "NAN: Stop listen operation");
		wpa_drv_cancel_remain_on_channel(wpa_s);
		wpas_nan_usd_listen_work_done(wpa_s);
	}

	if (wpa_s->nan_usd_tx_work) {
		wpa_printf(MSG_DEBUG, "NAN: Stop TX wait operation");
		offchannel_send_action_done(wpa_s);
		wpas_nan_usd_tx_work_done(wpa_s);
	}

	return 0;
}


int wpas_nan_usd_publish_stop_listen(struct wpa_supplicant *wpa_s,
				     int publish_id)
{
	if (!wpa_s->nan_de)
		return -1;

	wpa_printf(MSG_DEBUG, "NAN: Request to stop listen for publish_id=%d",
		   publish_id);
	return wpas_nan_stop_listen(wpa_s, publish_id);
}


int wpas_nan_subscribe(struct wpa_supplicant *wpa_s,
		       const char *service_name,
		       enum nan_service_protocol_type srv_proto_type,
		       const struct wpabuf *ssi,
		       struct nan_subscribe_params *params, bool p2p)
{
	int subscribe_id;
	struct wpabuf *elems = NULL;
	const u8 *addr;

	if (!wpa_s->nan_de)
		return -1;

	if (params->proximity_ranging && !params->active) {
		wpa_printf(MSG_INFO,
			   "PR passive subscriber service discovery not allowed");
		return -1;
	}

	addr = wpa_s->own_addr;

#ifdef CONFIG_NAN
	if (params->sync) {
		if (!(wpa_s->nan_capa.drv_flags &
		      WPA_DRIVER_FLAGS_NAN_SUPPORT_USERSPACE_DE)) {
			wpa_printf(MSG_INFO,
				   "NAN: Cannot subscribe sync, user space DE is not supported");
			return -1;
		}

		if (!wpas_nan_ready(wpa_s)) {
			wpa_printf(MSG_INFO, "NAN: Not ready (subscribe)");
			return -1;
		}

		if (p2p) {
			wpa_printf(MSG_INFO,
				   "NAN: Sync discovery is not supported for P2P (subscribe)");
			return -1;
		}

		if (params->proximity_ranging) {
			wpa_printf(MSG_INFO,
				   "NAN: Sync discovery is not supported for PR (subscribe)");
			return -1;
		}
	}
#endif /* CONFIG_NAN */

	if (p2p) {
		elems = wpas_p2p_usd_elems(wpa_s, service_name);
		addr = wpa_s->global->p2p_dev_addr;
	} else if (params->proximity_ranging) {
		const u8 *src = params->forced_addr ?
			params->forced_addr : wpa_s->own_addr;

		elems = wpas_pr_usd_elems(wpa_s, src);
	}

	if (params->forced_addr) {
		if (!(wpa_s->drv_flags & WPA_DRIVER_FLAGS_MGMT_TX_RANDOM_TA)) {
			wpa_printf(MSG_INFO, "NAN: Random TA not allowed");
			return -1;
		}
		addr = params->forced_addr;
	}

	subscribe_id = nan_de_subscribe(wpa_s->nan_de, service_name,
					srv_proto_type, ssi, elems, params,
					p2p, addr);
	if (subscribe_id >= 1 && !params->sync &&
	    (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD) &&
	    wpas_drv_nan_subscribe(wpa_s, addr, subscribe_id, service_name,
				   nan_de_get_service_id(wpa_s->nan_de,
							 subscribe_id),
				   srv_proto_type, ssi, elems, params,
				   p2p ? p2p_network_id : nan_network_id) < 0) {
		nan_de_cancel_subscribe(wpa_s->nan_de, subscribe_id);
		subscribe_id = -1;
	}
#ifdef CONFIG_NAN
	if (subscribe_id >= 1 && params->sync)
		wpas_nan_services_changed(wpa_s);
#endif /* CONFIG_NAN */
#ifdef CONFIG_AP
	if (subscribe_id >= 1 && wpa_s->ap_iface && wpa_s->ap_iface->bss[0]) {
		wpa_printf(MSG_DEBUG, "NAN: Linking nan_de for AP interface");
		wpa_s->ap_iface->bss[0]->nan_de = wpa_s->nan_de;
	}
#endif /* CONFIG_AP */

	wpabuf_free(elems);
	return subscribe_id;
}


void wpas_nan_cancel_subscribe(struct wpa_supplicant *wpa_s,
			       int subscribe_id)
{
	struct wpa_radio_work *work;

	if (!wpa_s->nan_de)
		return;
	nan_de_cancel_subscribe(wpa_s->nan_de, subscribe_id);
	if (wpa_s->drv_flags2 & WPA_DRIVER_FLAGS2_NAN_USD_OFFLOAD)
		wpas_drv_nan_cancel_subscribe(wpa_s, subscribe_id);

	work = radio_work_pending(wpa_s, "nan-usd-tx");
	if (work) {
		struct wpas_nan_usd_tx_work *twork = work->ctx;

		wpa_printf(MSG_DEBUG,
			   "NAN: Pending nan-usd-tx radio work for handle=%d when canceling subscribe_id=%d",
			   twork->handle, subscribe_id);
		if (twork->handle == subscribe_id)
			radio_remove_work(wpa_s, work);
	}
}


int wpas_nan_usd_subscribe_stop_listen(struct wpa_supplicant *wpa_s,
				       int subscribe_id)
{
	if (!wpa_s->nan_de)
		return -1;

	wpa_printf(MSG_DEBUG, "NAN: Request to stop listen for subscribe_id=%d",
		   subscribe_id);
	return wpas_nan_stop_listen(wpa_s, subscribe_id);
}


int wpas_nan_transmit(struct wpa_supplicant *wpa_s, int handle,
		      const struct wpabuf *ssi, const struct wpabuf *elems,
		      const u8 *peer_addr, u8 req_instance_id, u32 *cookie)
{
	if (!wpa_s->nan_de)
		return -1;

#ifdef CONFIG_NAN
	nan_setup_transient_peer(wpa_s->nan, peer_addr);
#endif /* CONFIG_NAN */

	return nan_de_transmit(wpa_s->nan_de, handle, ssi, elems, peer_addr,
			       req_instance_id, NULL, cookie, 0);
}


void wpas_nan_usd_remain_on_channel_cb(struct wpa_supplicant *wpa_s,
				       unsigned int freq, unsigned int duration)
{
	bool stale_tx = false;

	if (wpa_s->nan_usd_listen_work) {
		struct wpas_nan_usd_listen_work *lwork;

		/* A frame may have been received and replied to on the channel
		 * before this event for the start of the listen operation got
		 * processed. That TX operation is still in progress and
		 * canceling it would prevent the end of the TX wait from being
		 * reported to NAN DE.
		 */
		lwork = wpa_s->nan_usd_listen_work->ctx;
		stale_tx = !lwork->tx_during_listen;
	}

	wpas_nan_usd_listen_work_done(wpa_s);

	/* Clean up pending offchannel TX state only when present; calling
	 * it unconditionally cancels the current ROC when no TX is in flight.
	 */
	if (stale_tx &&
	    (wpa_s->pending_action_tx || wpa_s->action_tx_wait_time_used))
		offchannel_send_action_done(wpa_s);

	if (wpa_s->nan_de)
		nan_de_listen_started(wpa_s->nan_de, freq, duration);
}


void wpas_nan_usd_cancel_remain_on_channel_cb(struct wpa_supplicant *wpa_s,
					      unsigned int freq)
{
	wpa_s->in_nan_usd_roc = false;

	if (wpa_s->nan_de)
		nan_de_listen_ended(wpa_s->nan_de, freq);
}


void wpas_nan_usd_tx_wait_expire(struct wpa_supplicant *wpa_s)
{
	wpas_nan_usd_tx_work_done(wpa_s);

	if (wpa_s->nan_de)
		nan_de_tx_wait_ended(wpa_s->nan_de);
}


int * wpas_nan_usd_all_freqs(struct wpa_supplicant *wpa_s)
{
	int i, j;
	int *freqs = NULL;

	if (!wpa_s->hw.modes)
		return NULL;

	for (i = 0; i < wpa_s->hw.num_modes; i++) {
		struct hostapd_hw_modes *mode = &wpa_s->hw.modes[i];

		for (j = 0; j < mode->num_channels; j++) {
			struct hostapd_channel_data *chan = &mode->channels[j];

			/* All 20 MHz channels on 2.4 and 5 GHz band */
			if (chan->freq < 2412 || chan->freq > 5900)
				continue;

			/* that allow frames to be transmitted */
			if (chan->flag & (HOSTAPD_CHAN_DISABLED |
					  HOSTAPD_CHAN_NO_IR |
					  HOSTAPD_CHAN_RADAR))
				continue;

			int_array_add_unique(&freqs, chan->freq);
		}
	}

	return freqs;
}


void wpas_nan_usd_state_change_notif(struct wpa_supplicant *wpa_s)
{
	struct wpa_supplicant *ifs;
	unsigned int n_active = 0;
	struct nan_de_cfg cfg;

	if (!wpa_s->radio)
		return;

	os_memset(&cfg, 0, sizeof(cfg));

	dl_list_for_each(ifs, &wpa_s->radio->ifaces, struct wpa_supplicant,
			 radio_list) {
		if (ifs->wpa_state >= WPA_AUTHENTICATING)
			n_active++;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: state change notif: n_active=%u, p2p_in_progress=%u",
		   n_active, wpas_p2p_in_progress(wpa_s));

	if (n_active) {
		cfg.n_max = 3;

		if (!wpas_p2p_in_progress(wpa_s)) {
			/* Limit the USD operation on channel to 100 - 300 TUs
			 * to allow more time for other interfaces.
			 */
			cfg.n_min = 1;
		} else {
			/* Limit the USD operation on channel to 200 - 300 TUs
			 * to allow P2P operation to complete.
			 */
			cfg.n_min = 2;
		}

		/* Each 500 ms suspend USD operation for 300 ms */
		cfg.cycle = 500;
		cfg.suspend = 300;
	}

	dl_list_for_each(ifs, &wpa_s->radio->ifaces, struct wpa_supplicant,
			 radio_list) {
		if (ifs->nan_de)
			nan_de_config(ifs->nan_de, &cfg);
	}
}


#ifdef CONFIG_NAN
static struct wpa_supplicant *
wpas_nan_get_mgmt_iface(struct wpa_supplicant *wpa_s)
{
	struct wpa_supplicant *nmi_wpa_s;

	for (nmi_wpa_s = wpa_s->global->ifaces; nmi_wpa_s;
	     nmi_wpa_s = nmi_wpa_s->next) {
		if (nmi_wpa_s->nan_mgmt)
			return nmi_wpa_s;
	}

	return wpa_s;
}
#endif /* CONFIG_NAN */


int wpas_nan_tx_status(struct wpa_supplicant *wpa_s,
			const u8 *data, size_t data_len, int acked)
{
#ifdef CONFIG_NAN
	const struct ieee80211_mgmt *mgmt =
		(const struct ieee80211_mgmt *) data;

	wpa_s = wpas_nan_get_mgmt_iface(wpa_s);

	if (wpa_s->nan_de)
		nan_de_tx_status(wpa_s->nan_de, 0, mgmt->da, data, data_len,
				 acked);

	if (!wpas_nan_ndp_allowed(wpa_s))
		return -1;

	wpa_printf(MSG_DEBUG, "NAN: TX status for frame len=%zu acked=%u",
		   data_len, acked);

	if (!nan_tx_status(wpa_s->nan, mgmt->da, data, data_len, acked)) {
		wpa_printf(MSG_DEBUG, "NAN: Processed NAF TX status");
		return 0;
	}
#endif /* CONFIG_NAN */

	return -1;
}


#ifdef CONFIG_NAN

void wpas_nan_rx_beacon(struct wpa_supplicant *wpa_s,
			const struct ieee80211_mgmt *mgmt, size_t len)
{
	size_t hdr_len = IEEE80211_HDRLEN + sizeof(mgmt->u.beacon);

	/*
	 * Process services advertised in beacons during Instant
	 * Communication.
	 */
	if (!wpas_nan_ready(wpa_s) ||
	    !wpa_s->nan_cluster_config.instant_comm || len < hdr_len)
		return;

	nan_de_rx_beacon(wpa_s->nan_de, mgmt->sa, mgmt->bssid,
			 mgmt->u.beacon.variable, len - hdr_len);
}


void wpas_nan_rx_naf(struct wpa_supplicant *wpa_s,
		     const struct ieee80211_mgmt *mgmt, size_t len)
{
	if (mgmt->u.action.category == WLAN_ACTION_PROTECTED_DUAL) {
		wpa_printf(MSG_DEBUG, "NAN: RX NAF: ifname=%s: protected",
			   wpa_s->ifname);

		wpa_s = wpas_nan_get_mgmt_iface(wpa_s);

		wpa_printf(MSG_DEBUG, "NAN: RX NAF: Continue processing on %s",
			   wpa_s->ifname);
	}

#ifdef CONFIG_NAN_IDP
	/*
	 * Ahead of the data path check below, because an IDP is not a NAN
	 * data path and a device that carries one need not support them.
	 */
	if (wpas_idp_rx_action(wpa_s, mgmt, len) == 0)
		return;
#endif /* CONFIG_NAN_IDP */

	if (!wpas_nan_ndp_allowed(wpa_s))
		return;

	nan_action_rx(wpa_s->nan, mgmt, len);
}


void wpas_nan_data_interface_removed(struct wpa_supplicant *wpa_s)
{
	struct wpa_supplicant *nan_dev_wpas = wpas_nan_get_mgmt_iface(wpa_s);

	wpa_printf(MSG_DEBUG,
		   "NAN: Data interface removed (%s) - terminate NDPs on "
		   MACSTR, wpa_s->ifname, MAC2STR(wpa_s->own_addr));

	if (nan_dev_wpas)
		nan_terminate_ndi_ndps(nan_dev_wpas->nan, wpa_s->own_addr);
}

#endif /* CONFIG_NAN */
