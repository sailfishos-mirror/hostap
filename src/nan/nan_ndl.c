/*
 * Wi-Fi Aware - NAN Data link
 * Copyright (C) 2025 Intel Corporation
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"
#include "common.h"
#include "utils/bitfield.h"
#include "utils/eloop.h"
#include "common/ieee802_11_common.h"
#include "nan_i.h"


struct ndl_attr_params {
	u8 dialog_token;
	u8 type;
	u8 status;
	u8 reason;
	enum nan_ndl_setup_reason setup_reason;

	u16 max_idle_period;
	bool qos_present;
	u8 min_slots;
	u16 max_latency;

	u8 ndc_id[ETH_ALEN];
	const u8 *ndc_sched;
	u16 ndc_sched_len;

	const u8 *immut_sched; u16 immut_sched_len;
};


static void nan_sched_nego_done(struct nan_data *nan, struct nan_peer *peer,
				enum nan_sched_nego_result result,
				enum nan_reason reason);
static bool nan_ndl_ndc_matches(struct nan_data *nan,
				const struct nan_peer *peer,
				const struct nan_time_bitmap *ndc,
				u8 ndc_map_id, const u8 *ndc_sched,
				size_t ndc_sched_len);


static const char * nan_ndl_state_str(enum nan_ndl_state state)
{
#define C2S(x) case x: return #x;
	switch (state) {
	C2S(NAN_NDL_STATE_NONE)
	C2S(NAN_NDL_STATE_START)
	C2S(NAN_NDL_STATE_REQ_SENT)
	C2S(NAN_NDL_STATE_REQ_RECV)
	C2S(NAN_NDL_STATE_RES_SENT)
	C2S(NAN_NDL_STATE_RES_RECV)
	C2S(NAN_NDL_STATE_CON_SENT)
	C2S(NAN_NDL_STATE_CON_RECV)
	C2S(NAN_NDL_STATE_DONE)
	default:
		return "Invalid NAN NDL state";
	}
}


static void nan_ndl_set_state(struct nan_ndl *ndl, enum nan_ndl_state state)
{
	wpa_printf(MSG_DEBUG, "NAN: NDL: State %s (%u) --> %s (%u)",
		   nan_ndl_state_str(ndl->state), ndl->state,
		   nan_ndl_state_str(state), state);

	ndl->state = state;
}


static void nan_ndl_time_bitmap_print(struct nan_time_bitmap *tbm,
				      const char *type)
{
	if (!tbm->len)
		return;

	wpa_printf(MSG_DEBUG,
		   "channel sched: %s: dur=%u, per=%u, off=%u, len=%u",
		   type, tbm->duration, tbm->period, tbm->offset, tbm->len);

	wpa_printf(MSG_DEBUG, "bitmap[0:3]: 0x%x:0x%x:0x%x:0x%x",
		   tbm->bitmap[0], tbm->bitmap[1],
		   tbm->bitmap[2], tbm->bitmap[3]);
}


static void nan_ndl_chan_sched_print(size_t idx, struct nan_chan_schedule *cs)
{
	wpa_printf(MSG_DEBUG, "NAN: sched: index=%zu, map_id=%u",
		   idx, cs->map_id);

	wpa_printf(MSG_DEBUG,
		   "channel sched: chan: freq=%u, c1=%d, c2=%d, bandwidth=%d",
		   cs->chan.freq, cs->chan.center_freq1, cs->chan.center_freq2,
		   cs->chan.bandwidth);

	nan_ndl_time_bitmap_print(&cs->committed, "committed");
	nan_ndl_time_bitmap_print(&cs->conditional, "conditional");
}


static void nan_ndl_sched_print(struct nan_schedule *sched)
{
	size_t i;

	wpa_printf(MSG_DEBUG,
		   "NAN: sched: map_ids=0x%x, n_chans=%u, seq_id=%u",
		   sched->map_ids_bitmap,
		   sched->n_chans, sched->sequence_id);

	for (i = 0; i < sched->n_chans; i++)
		nan_ndl_chan_sched_print(i, &sched->chans[i]);
}


static void nan_ndl_clear(struct nan_data *nan, struct nan_peer *peer)
{
	struct nan_ndl *ndl = peer->ndl;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Clear info for peer=" MACSTR " state=%s (%u)",
		   MAC2STR(peer->nmi_addr),
		   nan_ndl_state_str(peer->ndl->state), peer->ndl->state);

	nan_clear_peer_schedule(nan, peer);

	os_free(ndl->ndc_sched);
	ndl->ndc_sched = NULL;
	ndl->ndc_sched_len = 0;

	os_free(ndl->immut_sched);
	ndl->immut_sched = NULL;
	ndl->immut_sched_len = 0;

	ndl->dialog_token = 0;
	ndl->max_idle_period = 0;

	os_memset(ndl->ndc_id, 0, sizeof(ndl->ndc_id));
	os_memset(&ndl->local_ndc, 0, sizeof(ndl->local_ndc));
	ndl->local_ndc_map_id = 0;
	os_memset(&ndl->local_immut, 0, sizeof(ndl->local_immut));
	ndl->local_immut_map_id = 0;

	ndl->peer_qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;
	ndl->local_qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	ndl->setup_reason = NAN_NDL_SETUP_REASON_NONE;
}


/*
 * nan_ndl_reset - Reset the NDL state
 *
 * @nan: NAN module context from nan_init()
 * @peer: The peer that requires NDL setup reset
 */
void nan_ndl_reset(struct nan_data *nan, struct nan_peer *peer)
{
	wpa_printf(MSG_DEBUG, "NAN: NDL: Reset state for peer=" MACSTR,
		   MAC2STR(peer->nmi_addr));

	if (!peer->ndl) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Reset: no NDL");
		return;
	}

	/* A schedule update of the NDL cannot complete anymore */
	if (peer->ndl->sched_nego.state != NAN_SCHED_NEGO_IDLE)
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    NAN_REASON_UNSPECIFIED_REASON);

	nan_ndl_clear(nan, peer);

	os_free(peer->ndl);
	peer->ndl = NULL;
}


static struct nan_ndl * nan_ndl_alloc(void)
{
	struct nan_ndl *ndl;

	wpa_printf(MSG_DEBUG, "NAN: NDL: Allocating a new NDL");

	ndl = os_zalloc(sizeof(struct nan_ndl));
	if (!ndl) {
		wpa_printf(MSG_INFO, "NAN: NDL: Failed to allocate NDL");
		return NULL;
	}

	ndl->status = NAN_NDL_STATUS_ACCEPTED;
	ndl->reason = NAN_REASON_RESERVED;

	ndl->local_qos.min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	ndl->local_qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	ndl->peer_qos.min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	ndl->peer_qos.max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;

	nan_ndl_set_state(ndl, NAN_NDL_STATE_NONE);

	return ndl;
}


/*
 * Compare the channels of two committed or conditional availability entries.
 * The entries can use different bandwidths, so compare their control channels.
 */
static bool nan_ndl_avail_same_channel(const struct nan_avail_entry *a,
				       const struct nan_avail_entry *b)
{
	const struct nan_chan_entry *ca, *cb;
	struct nan_sched_chan chan_a, chan_b;

	if (a->band_chan_type != NAN_TYPE_CHANNEL ||
	    b->band_chan_type != NAN_TYPE_CHANNEL ||
	    a->n_band_chan != 1 || b->n_band_chan != 1)
		return false;

	ca = &a->band_chan[0].u.chan;
	cb = &b->band_chan[0].u.chan;
	if (!nan_chan_entry_to_sched_chan(ca, &chan_a) &&
	    !nan_chan_entry_to_sched_chan(cb, &chan_b))
		return chan_a.freq == chan_b.freq;

	return ca->op_class == cb->op_class &&
		ca->chan_bitmap == cb->chan_bitmap &&
		ca->pri_chan_bitmap == cb->pri_chan_bitmap &&
		ca->aux_chan_bitmap == cb->aux_chan_bitmap;
}


/* Whether committed or conditional slots of a map are on two channels */
static bool nan_ndl_peer_avail_overlaps(const struct nan_peer *peer)
{
	const struct nan_avail_entry *a, *b;
	bool overlaps = false;

	dl_list_for_each(a, &peer->info.avail_entries, struct nan_avail_entry,
			 list) {
		struct bitfield *a_bf;

		if (!(a->type & (NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED |
				 NAN_AVAIL_ENTRY_CTRL_TYPE_COND)))
			continue;

		a_bf = nan_tbm_to_bf(&a->tbm);
		if (!a_bf)
			continue;

		dl_list_for_each(b, &peer->info.avail_entries,
				 struct nan_avail_entry, list) {
			struct bitfield *b_bf;

			if (b == a || b->map_id != a->map_id ||
			    !(b->type & (NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED |
					 NAN_AVAIL_ENTRY_CTRL_TYPE_COND)) ||
			    nan_ndl_avail_same_channel(a, b))
				continue;

			b_bf = nan_tbm_to_bf(&b->tbm);
			overlaps = b_bf && bitfield_intersects(a_bf, b_bf) == 1;
			bitfield_free(b_bf);
			if (overlaps)
				break;
		}

		bitfield_free(a_bf);
		if (overlaps) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Peer avail: Slots on two channels in map_id=%u",
				   a->map_id);
			break;
		}
	}

	return overlaps;
}


/*
 * Check that each entry of an NDC or an Immutable Schedule is in the committed
 * or conditional slots of its map. Returns NAN_REASON_RESERVED if it is, or the
 * reason to reject the proposal.
 */
static enum nan_reason nan_ndl_sched_in_avail(const struct nan_peer *peer,
					      const u8 *sched, size_t len)
{
	while (len) {
		const struct nan_sched_entry *entry =
			(const struct nan_sched_entry *) sched;
		size_t entry_len;

		if (len < sizeof(*entry) ||
		    entry->len > NAN_TIME_BITMAP_MAX_LEN ||
		    len < sizeof(*entry) + entry->len)
			return NAN_REASON_INVALID_PARAMETERS;

		entry_len = sizeof(*entry) + entry->len;
		if (!nan_sched_covered_by_avail_entries(
			    &peer->info.avail_entries, sched, entry_len))
			return NAN_REASON_INVALID_AVAILABILITY;

		sched += entry_len;
		len -= entry_len;
	}

	return NAN_REASON_RESERVED;
}


/*
 * A proposal with "invalid NAN availability with overlapping time slots with
 * different channels, NDC outside NAN availability, or Immutable outside NAN
 * availability" is rejected with INVALID_AVAILABILITY (Wi-Fi Aware R5,
 * 6.2.3.3). Returns NAN_REASON_RESERVED if the availability of the peer is
 * valid for the given NDC and Immutable Schedule, or the reason to reject the
 * proposal.
 */
static enum nan_reason nan_ndl_check_peer_avail(const struct nan_peer *peer,
						const u8 *ndc_sched,
						size_t ndc_sched_len,
						const u8 *immut_sched,
						size_t immut_sched_len)
{
	enum nan_reason reason;

	if (nan_ndl_peer_avail_overlaps(peer))
		return NAN_REASON_INVALID_AVAILABILITY;

	reason = nan_ndl_sched_in_avail(peer, immut_sched, immut_sched_len);
	if (reason != NAN_REASON_RESERVED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Peer avail: Immutable is not covered by avail");
		return reason;
	}

	reason = nan_ndl_sched_in_avail(peer, ndc_sched, ndc_sched_len);
	if (reason != NAN_REASON_RESERVED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Peer avail: NDC is not covered by avail");
		return reason;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Peer NDC and immutable are covered by avail");

	return NAN_REASON_RESERVED;
}


bool nan_ndl_validate_peer_avail(const struct nan_peer *peer)
{
	struct nan_ndl *ndl = peer->ndl;
	enum nan_reason reason;

	reason = nan_ndl_check_peer_avail(peer, ndl->ndc_sched,
					  ndl->ndc_sched_len, ndl->immut_sched,
					  ndl->immut_sched_len);
	if (reason == NAN_REASON_RESERVED)
		return true;

	ndl->reason = reason;
	return false;
}


/**
 * enum nan_ndl_ver - Verdict of comparing local availability to given schedule
 * @NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL: The schedule is a subset of the local one
 * @NAN_NDL_VER_SCHED_SUPERSET_OF_LOCAL: The schedule is a superset of the local
 *     one
 * @NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL: The schedule is identical to the local
 * @NAN_NDL_VER_SCHED_NONE: None of the above. This means that there was no
 *     match or an error occurred.
 */
enum nan_ndl_ver {
	NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL,
	NAN_NDL_VER_SCHED_SUPERSET_OF_LOCAL,
	NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL,
	NAN_NDL_VER_SCHED_NONE,
};


/*
 * nan_ndl_match_sched_vs_common - Compare the given schedule to the common
 * availability of the local device and the peer device, comparing channel
 * configuration and bitmap.
 *
 * @avail_entries: Peer availability entries
 * @sched: A byte array with 0 or more &struct nan_sched_entry entries
 * @sched_len: Length of the &sched array
 * @common_bf: Bitfield representing the intersection of local and peer
 *     availability
 * @chan: Channel to match against, or %NULL to match any channel
 *
 * Returns one of enum nan_ndl_ver. In case of on an error
 * NAN_NDL_VER_SCHED_NONE is returned.
 *
 * The function first verifies that the given schedule is covered by the peer
 * availability. Then, the function verifies that the schedule is covered by
 * the common availability between local and peer.
 *
 * The function can (and should be used) to check the schedule constraints of
 * an NDC schedule and/or immutable schedule.
 *
 * Note: In case that &sched is NULL or &sched_len is 0, returns
 * NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL, meaning no constraints.
 */
static enum nan_ndl_ver
nan_ndl_match_sched_vs_common(const struct dl_list *avail_entries,
			      const u8 *sched, size_t sched_len,
			      const struct bitfield *common_bf,
			      const struct nan_sched_chan *chan)
{
	struct dl_list sched_entries;
	struct bitfield *sched_bf;
	u8 map_id;
	enum nan_ndl_ver verdict;
	int ret;
	enum nan_reason reason;

	/* No constraints */
	if (!sched || !sched_len)
		return NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL;

	/* Convert the schedule entries to availability entries  */
	ret = nan_sched_entries_to_avail_entries(&sched_entries,
						 sched, sched_len);
	if (ret)
		return NAN_NDL_VER_SCHED_NONE;

	/* Convert the schedule availability entries to map ID and bitfield */
	sched_bf = nan_sched_to_bf(&sched_entries, &map_id, &reason);
	nan_flush_avail_entries(&sched_entries);

	/*
	 * Now that the schedule is represented as a bitfield and the map ID is
	 * obtained, compare these against the peer availability entries and
	 * channel configuration. A successful match means that the schedule is
	 * covered by the peer availability entries for the given channel.
	 */
	ret = nan_sched_bf_covered_by_avail_entries_and_chan(
		avail_entries, sched_bf, map_id, chan);
	if (ret) {
		int ret2;

		/*
		 * After validating the schedule against the peer availability,
		 * match the peer availability with the local one.
		 */
		ret = bitfield_is_subset(common_bf, sched_bf);
		ret2 = bitfield_is_subset(sched_bf, common_bf);

		if (ret < 0 || ret2 < 0)
			verdict = NAN_NDL_VER_SCHED_NONE;
		else if (ret == 1 && ret2 == 1)
			verdict = NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL;
		else if (ret == 1)
			verdict = NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL;
		else
			verdict = NAN_NDL_VER_SCHED_SUPERSET_OF_LOCAL;
	} else {
		verdict = NAN_NDL_VER_SCHED_NONE;
	}

	bitfield_free(sched_bf);
	return verdict;
}


/* Whether the common schedule of the local device and a peer meets QoS */
static bool nan_ndl_qos_met(const struct nan_qos *qos,
			    const struct bitfield *common_bf)
{
	size_t size, max_latency, i;
	u16 crbs;

	/* No QoS requirements */
	if (qos->min_slots == NAN_QOS_MIN_SLOTS_NO_PREF &&
	    qos->max_latency == NAN_QOS_MAX_LATENCY_NO_PREF) {
		wpa_printf(MSG_DEBUG, "NAN: No QoS requirements");
		return true;
	}

	size = bitfield_size(common_bf);

	/*
	 * The common map covers an entire 8192 period with 16 TU slots. For
	 * minimal time slots need to only consider the first 32 slots
	 */
	for (i = 0, crbs = 0, max_latency = 0; i < size; i++) {
		if (bitfield_is_set(common_bf, i)) {
			if (i < 32)
				crbs++;

			max_latency = 0;
		} else if (qos->max_latency != NAN_QOS_MAX_LATENCY_NO_PREF) {
			max_latency++;
			if (max_latency > qos->max_latency) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Failed to meet max latency");
				return false;
			}
		}
	}

	if (qos->min_slots != NAN_QOS_MIN_SLOTS_NO_PREF &&
	    qos->min_slots > crbs) {
		wpa_printf(MSG_DEBUG, "NAN: Failed to meet min slots");
		return false;
	}

	return true;
}


bool nan_ndl_meets_qos(const struct nan_peer *peer,
		       const struct bitfield *common_bf)
{
	return nan_ndl_qos_met(&peer->ndl->peer_qos, common_bf);
}


/*
 * The NDC attribute carries a time bitmap only. Since the bitmaps of different
 * channels of an availability attribute may not intersect, the channels used
 * by the NDC can be reconstructed from the peer availability. Only a single
 * channel NDC is supported.
 */
static bool nan_ndl_ndc_single_chan(const struct nan_peer *peer)
{
	enum nan_reason reason = NAN_REASON_RESERVED;
	const struct nan_ndl *ndl = peer->ndl;
	const struct nan_avail_entry *ndc_avail = NULL;
	struct nan_avail_entry *avail;
	struct dl_list sched_entries;
	struct bitfield *ndc_bf;
	bool single_chan = true;
	u8 ndc_map_id;

	if (!ndl->ndc_sched || !ndl->ndc_sched_len)
		return true;

	if (nan_sched_entries_to_avail_entries(&sched_entries,
					       ndl->ndc_sched,
					       ndl->ndc_sched_len))
		return false;

	ndc_bf = nan_sched_to_bf(&sched_entries, &ndc_map_id, &reason);
	nan_flush_avail_entries(&sched_entries);
	if (!ndc_bf) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Failed to convert the NDC schedule: reason=%u",
			   reason);
		return false;
	}

	dl_list_for_each(avail, &peer->info.avail_entries,
			 struct nan_avail_entry, list) {
		struct bitfield *avail_bf;

		if (avail->map_id != ndc_map_id ||
		    avail->band_chan_type != NAN_TYPE_CHANNEL ||
		    avail->n_band_chan < 1)
			continue;

		if (avail->type != NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED &&
		    avail->type != NAN_AVAIL_ENTRY_CTRL_TYPE_COND)
			continue;

		avail_bf = nan_tbm_to_bf(&avail->tbm);
		if (!avail_bf) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Failed to convert a peer availability time bitmap");
			bitfield_free(ndc_bf);
			return false;
		}

		/*
		 * A committed and a conditional entry may advertise the same
		 * channel for complementing slots, so the intersecting entries
		 * cannot simply be counted. Compare the channel of each one to
		 * the channel of the first intersecting entry instead, by its
		 * control channel, as the entries may use different bandwidths.
		 */
		if (bitfield_intersects(ndc_bf, avail_bf)) {
			if (!ndc_avail)
				ndc_avail = avail;
			else if (!nan_ndl_avail_same_channel(avail, ndc_avail))
				single_chan = false;
		}

		bitfield_free(avail_bf);

		if (!single_chan)
			break;
	}

	bitfield_free(ndc_bf);

	if (!single_chan)
		wpa_printf(MSG_INFO,
			   "NAN: NDL: NDC spans multiple channels - not supported");

	return single_chan;
}


/* Match each entry of the Immutable Schedule, which can be in any map */
static enum nan_ndl_ver
nan_ndl_match_immut_vs_common(const struct nan_peer *peer, const u8 *sched,
			      size_t len, const struct bitfield *common_bf)
{
	enum nan_ndl_ver verdict = NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL;

	while (len) {
		const struct nan_sched_entry *entry =
			(const struct nan_sched_entry *) sched;
		size_t entry_len;

		if (len < sizeof(*entry) ||
		    len < sizeof(*entry) + entry->len)
			return NAN_NDL_VER_SCHED_NONE;

		entry_len = sizeof(*entry) + entry->len;
		verdict = nan_ndl_match_sched_vs_common(
			&peer->info.avail_entries, sched, entry_len,
			common_bf, NULL);
		if (verdict != NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL &&
		    verdict != NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL)
			break;

		sched += entry_len;
		len -= entry_len;
	}

	return verdict;
}


static enum nan_ndl_status nan_ndl_determine_status(struct nan_data *nan,
						    const struct nan_peer *peer,
						    bool can_counter,
						    enum nan_reason *reason)
{
	struct nan_schedule *sched = &nan->sched;
	struct bitfield *common_bf = NULL, *ndc_bf = NULL, *track_ndc_bf = NULL;
	enum nan_ndl_ver verdict;
	size_t i;
	int ret;

	*reason = NAN_REASON_RESERVED;

	ndc_bf = nan_tbm_to_bf(&sched->ndc);
	if (!ndc_bf) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Failed to build NDC bitfield from schedule");

		*reason = NAN_REASON_UNSPECIFIED_REASON;
		return NAN_NDL_STATUS_REJECTED;
	}

	track_ndc_bf = bitfield_alloc(bitfield_size(ndc_bf));
	if (!track_ndc_bf) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Failed to allocate bitfield for tracking NDC");

		bitfield_free(ndc_bf);
		*reason = NAN_REASON_UNSPECIFIED_REASON;
		return NAN_NDL_STATUS_REJECTED;
	}

	/*
	 * Iterate over all the channels included in the local schedule. For
	 * each channel, convert the committed and conditional slots to a
	 * bitfield object and extract the operating class and channel bitmap.
	 *
	 * Using the operating class and channel bitmap find the peer
	 * availability on that channel and intersect it with the local one:
	 *
	 * - Accumulate the intersection of the NDC bitmap with the bitmap of
	 *   all channels with the same map ID as the NDC, so that whether the
	 *   NDC is covered by the local availability can be verified later.
	 * - Accumulate the intersection of local and peer availability for
	 *   all channels, so that the QoS requirements can be verified later.
	 */
	wpa_printf(MSG_DEBUG, "NAN: NDL: n_chans=%u, ndc_map_id=%u",
		   sched->n_chans, sched->ndc_map_id);

	for (i = 0; i < sched->n_chans; i++) {
		struct bitfield *own_chan_bf = NULL, *peer_chan_bf = NULL;
		u16 cbm, pri_cbm;
		u8 map_id, op_class;

		/* Convert the schedule for the current channel to bitfield */
		ret = nan_convert_chan_sched_to_bf(&sched->chans[i],
						   &own_chan_bf, &map_id,
						   &op_class, &cbm, &pri_cbm);
		if (ret) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Failed to convert chan sched to bitfield");

			*reason = NAN_REASON_UNSPECIFIED_REASON;
			ret = NAN_NDL_STATUS_REJECTED;
			goto out;
		}

		if (sched->ndc_map_id == map_id) {
			struct bitfield *tmp = bitfield_dup(ndc_bf);

			if (tmp) {
				bitfield_intersect_in_place(tmp, own_chan_bf);
				bitfield_union_in_place(track_ndc_bf, tmp);
				bitfield_free(tmp);
			}
		}

		/* Get the peer availability for the current channel */
		peer_chan_bf = nan_avail_entries_to_bf(
			&peer->info.avail_entries,
			op_class, cbm, pri_cbm);
		if (!peer_chan_bf) {
			bitfield_free(own_chan_bf);
			continue;
		}

		ret = bitfield_intersect_in_place(own_chan_bf, peer_chan_bf);
		bitfield_free(peer_chan_bf);
		peer_chan_bf = NULL;

		if (ret < 0) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Failed to intersect own and peer chan bitfields");

			bitfield_free(own_chan_bf);

			*reason = NAN_REASON_INVALID_AVAILABILITY;
			ret = NAN_NDL_STATUS_REJECTED;
			goto out;
		}

		/*
		 * Accumulate schedule common for the local and peer device, so
		 * it can later be used to verify QoS requirements, etc.
		 */
		if (common_bf) {
			ret = bitfield_union_in_place(common_bf, own_chan_bf);
			if (ret) {
				wpa_printf(MSG_DEBUG,
					   "NAN: NDL: Failed to unify own chan bitfields");

				bitfield_free(own_chan_bf);

				*reason = NAN_REASON_UNSPECIFIED_REASON;
				ret = NAN_NDL_STATUS_REJECTED;
				goto out;
			}
		} else {
			common_bf = bitfield_dup(own_chan_bf);
			if (!common_bf) {
				wpa_printf(MSG_DEBUG,
					   "NAN: NDL: Failed to dup own chan bitfield");

				bitfield_free(own_chan_bf);

				*reason = NAN_REASON_UNSPECIFIED_REASON;
				ret = NAN_NDL_STATUS_REJECTED;
				goto out;
			}
		}

		bitfield_free(own_chan_bf);
		own_chan_bf = NULL;
	}

	if (bitfield_is_empty(common_bf)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: No common availability between local and peer");

		*reason = NAN_REASON_INVALID_AVAILABILITY;
		ret = NAN_NDL_STATUS_CONTINUED;
		goto out;
	}

	/*
	 * Verify that the schedule NDC bitmap is covered by the local
	 * availability for the map used for the NDC.
	 */
	if (!bitfield_is_subset(ndc_bf, track_ndc_bf)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: NDC bitmap is not covered by local availability on NDC channel");

		*reason = NAN_REASON_UNSPECIFIED_REASON;
		ret = NAN_NDL_STATUS_REJECTED;
		goto out;
	}

	bitfield_free(ndc_bf);
	ndc_bf = track_ndc_bf;
	track_ndc_bf = NULL;

	/*
	 * In case the peer included an immutable schedule, the immutable
	 * schedule must be covered by the common schedule. If not, reject.
	 */
	verdict = nan_ndl_match_immut_vs_common(peer, peer->ndl->immut_sched,
						peer->ndl->immut_sched_len,
						common_bf);
	if (verdict != NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL &&
	    verdict != NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Schedule does not cover immutable. Reject");

		*reason = NAN_REASON_IMMUTABLE_UNACCEPTABLE;
		ret = NAN_NDL_STATUS_REJECTED;
		goto out;
	}

	/*
	 * Only a single channel NDC is supported. Counter a proposal with
	 * multiple channels, so that the NDC can be moved to a single channel.
	 */
	if (!nan_ndl_ndc_single_chan(peer)) {
		*reason = NAN_REASON_NDL_UNACCEPTABLE;
		ret = NAN_NDL_STATUS_CONTINUED;
		goto out;
	}

	/* Counter an NDC that the peer is not available on */
	if (!bitfield_is_subset(common_bf, ndc_bf)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: NDC is not covered by the common schedule");

		*reason = NAN_REASON_NDL_UNACCEPTABLE;
		ret = NAN_NDL_STATUS_CONTINUED;
		goto out;
	}

	/*
	 * In case the peer included an NDC, check if it is identical to
	 * the locally generated one.
	 *
	 * Note: The list of peer availability entries needs to be iterated
	 * again, as the NDC map ID must also be matched.
	 */
	verdict = nan_ndl_match_sched_vs_common(&peer->info.avail_entries,
						peer->ndl->ndc_sched,
						peer->ndl->ndc_sched_len,
						ndc_bf, NULL);
	if (verdict != NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Response NDC does not match req NDC");

		*reason = NAN_REASON_INVALID_AVAILABILITY;
		ret = NAN_NDL_STATUS_CONTINUED;
		goto out;
	}

	if (nan_ndl_meets_qos(peer, common_bf)) {
		wpa_printf(MSG_DEBUG, "NAN: NDL QoS requirements met. Accept");
		ret = NAN_NDL_STATUS_ACCEPTED;
	} else {
		wpa_printf(MSG_DEBUG, "NAN: NDL QoS requirements not met");
		*reason = NAN_REASON_QOS_UNACCEPTABLE;
		ret = NAN_NDL_STATUS_CONTINUED;
	}

out:
	bitfield_free(common_bf);
	bitfield_free(ndc_bf);
	bitfield_free(track_ndc_bf);

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Response status=%s (%u)",
		   ret == NAN_NDL_STATUS_ACCEPTED ? "ACCEPTED" :
		   ret == NAN_NDL_STATUS_CONTINUED ? "CONTINUED" :
		   "REJECTED",
		   ret);

	if (ret == NAN_NDL_STATUS_CONTINUED && !can_counter) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Cannot counter, change verdict to REJECTED");
		ret = NAN_NDL_STATUS_REJECTED;
	}

	return ret;
}


/*
 * nan_ndl_setup - Handle NDL setup either as an initiator or a responder
 *
 * @nan: NAN module context from nan_init()
 * @peer: The peer for which the NDL is being setup
 * @params: NDP setup request parameters
 * @dialog_token: Dialog token to be used for the NDL setup messages. Should be
 *      used for a new NDL only.
 * Returns: 0 on success, negative on failure.

 * It is possible that an NDL with the peer already exists in which case it
 * would be reused. Otherwise, new NDL establishment will be started.
 */
int nan_ndl_setup(struct nan_data *nan, struct nan_peer *peer,
		  const struct nan_ndp_params *params,
		  u8 dialog_token)
{
	struct nan_ndl *ndl;
	enum nan_reason reason;
	bool ndc_id_changed = false;

	if (!peer->ndl) {
		if (params->type != NAN_NDP_ACTION_REQ) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Invalid action; expecting request");
			return -1;
		}

		peer->ndl = nan_ndl_alloc();
		if (!peer->ndl)
			return -1;

		ndl = peer->ndl;
	} else {
		ndl = peer->ndl;

		ndl->send_naf_on_error = 0;

		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: peer=" MACSTR ". state=%s (%u)",
			   MAC2STR(peer->nmi_addr),
			   nan_ndl_state_str(ndl->state),
			   ndl->state);

		if (ndl->state == NAN_NDL_STATE_DONE) {
			/* No NDL attribute is sent over an established NDL */
			if (params->type == NAN_NDP_ACTION_REQ &&
			    params->sched.immutable.len) {
				wpa_printf(MSG_INFO,
					   "NAN: NDL: Already established - cannot propose an Immutable Schedule");
				return -1;
			}

			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Already established");
			return 0;
		}

		if (!((params->type == NAN_NDP_ACTION_RESP &&
		       ndl->state == NAN_NDL_STATE_REQ_RECV) ||
		      (params->type == NAN_NDP_ACTION_CONF &&
		       ndl->state == NAN_NDL_STATE_RES_RECV))) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Invalid action type=%u, state=%u",
				   params->type, ndl->state);
			return -1;
		}

		if (params->u.resp.status == NAN_NDP_STATUS_REJECTED) {
			reason = params->u.resp.reason_code;
			goto out_fail;
		}
	}

	if (!params->sched_valid) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: no valid schedule");
		reason = NAN_REASON_INVALID_PARAMETERS;
		goto out_fail;
	}

	wpabuf_free(nan->sched.elems);
	os_memcpy(&nan->sched, &params->sched, sizeof(nan->sched));
	nan_ndl_sched_print(&nan->sched);

	/* Copy elems buffer */
	if (params->sched.elems) {
		nan->sched.elems =
			wpabuf_alloc_copy(wpabuf_head(params->sched.elems),
					  wpabuf_len(params->sched.elems));
		if (!nan->sched.elems) {
			reason = NAN_REASON_UNSPECIFIED_REASON;
			goto out_fail;
		}
	}

	nan_ndl_sched_print(&nan->sched);

	/*
	 * A responder that selects an NDC of its own, i.e., a new one or the
	 * one it already participates in, uses the ID of that NDC instead of
	 * the proposed one (Wi-Fi Aware R5, 6.2.3.3). A device may participate
	 * in multiple NDCs (Wi-Fi Aware R5, 6.2.3.2), so an NDC in the same
	 * slots on the same channel as the selected one is accepted with the
	 * proposed ID.
	 */
	if (ndl->state == NAN_NDL_STATE_REQ_RECV &&
	    !is_zero_ether_addr(ndl->ndc_id) &&
	    !is_zero_ether_addr(nan->sched.ndc_id) &&
	    !ether_addr_equal(ndl->ndc_id, nan->sched.ndc_id) &&
	    !nan_ndl_ndc_matches(nan, peer, &nan->sched.ndc,
				 nan->sched.ndc_map_id, ndl->ndc_sched,
				 ndl->ndc_sched_len)) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Use NDC ID " MACSTR
			   " instead of the proposed " MACSTR,
			   MAC2STR(nan->sched.ndc_id), MAC2STR(ndl->ndc_id));
		os_memset(ndl->ndc_id, 0, sizeof(ndl->ndc_id));
		ndc_id_changed = true;
	}

	/* The NDC ID is selected by the caller, not generated here */
	if (is_zero_ether_addr(ndl->ndc_id)) {
		if (!is_zero_ether_addr(nan->sched.ndc_id)) {
			os_memcpy(ndl->ndc_id, nan->sched.ndc_id, ETH_ALEN);
			wpa_printf(MSG_DEBUG, "NAN: NDL: using NDC ID " MACSTR,
				   MAC2STR(ndl->ndc_id));
		} else if (nan->sched.ndc.len) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Missing NDC ID for the NDC");
			reason = NAN_REASON_UNSPECIFIED_REASON;
			goto out_fail;
		}
	}

	os_memcpy(&ndl->local_ndc, &nan->sched.ndc, sizeof(ndl->local_ndc));
	ndl->local_ndc_map_id = nan->sched.ndc_map_id;

	if (params->type == NAN_NDP_ACTION_REQ) {
		os_memcpy(&ndl->local_immut, &nan->sched.immutable,
			  sizeof(ndl->local_immut));
		ndl->local_immut_map_id = nan->sched.immutable_map_id;
	}

	ndl->local_qos.min_slots = params->qos.min_slots;
	ndl->local_qos.max_latency = params->qos.max_latency;

	if (ndl->state == NAN_NDL_STATE_NONE) {
		ndl->dialog_token = dialog_token;
		nan_ndl_set_state(ndl, NAN_NDL_STATE_START);
		ndl->status = NAN_NDL_STATUS_CONTINUED;
	} else {
		ndl->status = nan_ndl_determine_status(nan, peer,
						       ndl->state ==
						       NAN_NDL_STATE_REQ_RECV,
						       &reason);
		if (ndl->status == NAN_NDL_STATUS_REJECTED)
			goto out_fail;

		/* Another NDC than the proposed one is a counter proposal */
		if (ndc_id_changed && ndl->status == NAN_NDL_STATUS_ACCEPTED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: NDC differs from the proposed one. Counter");
			ndl->status = NAN_NDL_STATUS_CONTINUED;
		}
	}

	ndl->setup_reason = NAN_NDL_SETUP_REASON_NDP;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: success: state=%s (%u). Dialog token=%u",
		   nan_ndl_state_str(ndl->state), ndl->state,
		   ndl->dialog_token);

	return 0;

out_fail:
	wpa_printf(MSG_DEBUG, "NAN: NDL: Failed. reason=%u", reason);
	if (ndl->state == NAN_NDL_STATE_REQ_RECV ||
	    ndl->state == NAN_NDL_STATE_RES_RECV) {
		ndl->status = NAN_NDL_STATUS_REJECTED;
		ndl->reason = reason;
		ndl->send_naf_on_error = 1;

		/*
		 * Do not modify the state. Full cleanup will be done on Tx
		 * status handling.
		 */
	} else {
		nan_ndl_clear(nan, peer);
	}

	return -1;
}


/**
 * nan_ndl_setup_failure - Indicate failure during NDL setup
 * @nan: NAN module context from nan_init()
 * @peer: NAN peer
 * @reason: Failure reason
 * @reset_state: Reset the NDL state if true.
 */
void nan_ndl_setup_failure(struct nan_data *nan, struct nan_peer *peer,
			   enum nan_reason reason, bool reset_state)
{
	struct nan_ndl *ndl = peer->ndl;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Setup failure: peer " MACSTR
		   ". state=%s (%u). reason=%u",
		   MAC2STR(peer->nmi_addr), nan_ndl_state_str(ndl->state),
		   ndl->state, reason);

	if (reset_state) {
		nan_ndl_reset(nan, peer);
	} else {
		ndl->status = NAN_NDL_STATUS_REJECTED;
		ndl->reason = reason;
	}
}


static int nan_ndl_parse_ndc_attr(const struct ieee80211_ndc *ndc_attr,
				  u16 ndc_attr_len, u8 *ndc_id,
				  const u8 **ndc_schedule,
				  u16 *ndc_schedule_len)
{
	u16 ext_ndc_len;

	/* Consider only the selected NDC */
	if (!(ndc_attr->ctrl & NAN_NDC_CTRL_SELECTED))
		return -1;

	if (ndc_attr_len < sizeof(*ndc_attr))
		return -1;
	ext_ndc_len = ndc_attr_len - sizeof(*ndc_attr);

	if (ext_ndc_len <= sizeof(struct nan_sched_entry)) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Request with invalid len=%u",
			   ndc_attr_len);
		return -1;
	}

	os_memcpy(ndc_id, ndc_attr->ndc_id, sizeof(ndc_attr->ndc_id));
	*ndc_schedule_len = ext_ndc_len;
	*ndc_schedule = (const u8 *) (ndc_attr + 1);

	wpa_printf(MSG_DEBUG, "NAN: NDL: ndc_id=" MACSTR " schedule_len=%u",
		   MAC2STR(ndc_id), *ndc_schedule_len);
	return 0;
}


static int nan_ndl_parse_qos_attr(const struct ieee80211_nan_qos *qos_attr,
				  u16 qos_attr_len,
				  u8 *min_slots, u16 *max_latency)
{
	*min_slots = qos_attr->min_slots;
	*max_latency = le_to_host16(qos_attr->max_latency);

	wpa_printf(MSG_DEBUG, "NAN: QoS attr: min_slots=%u, max_latency=%u",
		   *min_slots, *max_latency);
	return 0;
}


static int nan_ndl_attr_handle_req(struct nan_data *nan, struct nan_peer *peer,
				   const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl;
	int ret;

	wpa_printf(MSG_DEBUG, "NAN: NDL: Handle request");

	if (peer->ndl) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Request while another establishment is ongoing");
		return -1;
	}

	if (params->status != NAN_NDL_STATUS_CONTINUED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Request with invalid status=%u",
			   params->status);
		return -1;
	}

	peer->ndl = nan_ndl_alloc();
	if (!peer->ndl)
		return -1;

	ndl = peer->ndl;

	ndl->status = NAN_NDL_STATUS_CONTINUED;

	ndl->dialog_token = params->dialog_token;
	ndl->max_idle_period = params->max_idle_period;
	ndl->setup_reason = params->setup_reason;

	if (!is_zero_ether_addr(params->ndc_id)) {
		os_memcpy(ndl->ndc_id, params->ndc_id, sizeof(ndl->ndc_id));

		if (params->ndc_sched && params->ndc_sched_len) {
			os_free(ndl->ndc_sched);
			ndl->ndc_sched_len = 0;

			ndl->ndc_sched = os_memdup(params->ndc_sched,
						   params->ndc_sched_len);
			if (!ndl->ndc_sched) {
				wpa_printf(MSG_INFO,
					   "NAN: NDL: Failed to copy NDC schedule");
				goto fail;
			}

			ndl->ndc_sched_len = params->ndc_sched_len;
		}
	}

	ndl->peer_qos.min_slots = params->min_slots;
	ndl->peer_qos.max_latency = params->max_latency;

	if (params->immut_sched && params->immut_sched_len) {
		ndl->immut_sched = os_memdup(params->immut_sched,
					     params->immut_sched_len);
		if (!ndl->immut_sched) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Failed to copy immutable schedule");
			goto fail;
		}
		ndl->immut_sched_len = params->immut_sched_len;
	}

	ret = nan_ndl_validate_peer_avail(peer);
	if (!ret) {
		ndl->status = NAN_NDL_STATUS_REJECTED;
		ndl->send_naf_on_error = 1;
	}

	nan_ndl_set_state(ndl, NAN_NDL_STATE_REQ_RECV);

	wpa_printf(MSG_DEBUG, "NAN: NDL: Handle request done");
	return 0;

fail:
	nan_ndl_reset(nan, peer);
	return -1;
}


/*
 * The NDC attribute only carries a time bitmap, so the channel it refers to is
 * the one the availability entries advertise for its slots. Find the channel
 * of a local schedule hosting the slots of a time bitmap of a map, e.g., of the
 * NDC that was proposed to the peer.
 */
static const struct nan_chan_schedule *
nan_ndl_sched_chan(const struct nan_schedule *sched,
		   const struct nan_time_bitmap *tbm, u8 tbm_map_id)
{
	const struct nan_chan_schedule *chan = NULL;
	struct bitfield *tbm_bf;
	u8 i;

	tbm_bf = nan_tbm_to_bf(tbm);
	if (!tbm_bf)
		return NULL;

	for (i = 0; !chan && i < sched->n_chans; i++) {
		struct bitfield *chan_bf = NULL;
		u8 j;

		if (sched->chans[i].map_id != tbm_map_id)
			continue;

		/*
		 * The slots cannot be split across channels, but a channel can
		 * have several entries in the map, e.g., with different
		 * bandwidths, so use the slots of all of them.
		 */
		for (j = 0; j < sched->n_chans; j++) {
			struct bitfield *bf;
			u16 cbm, pri_cbm;
			u8 map_id, op_class;

			if (sched->chans[j].map_id != tbm_map_id ||
			    sched->chans[j].chan.freq !=
			    sched->chans[i].chan.freq ||
			    nan_convert_chan_sched_to_bf(&sched->chans[j], &bf,
							 &map_id, &op_class,
							 &cbm, &pri_cbm))
				continue;

			if (!chan_bf) {
				chan_bf = bf;
			} else {
				bitfield_union_in_place(chan_bf, bf);
				bitfield_free(bf);
			}
		}

		if (chan_bf && bitfield_is_subset(chan_bf, tbm_bf) == 1)
			chan = &sched->chans[i];

		bitfield_free(chan_bf);
	}

	bitfield_free(tbm_bf);

	return chan;
}


static const struct nan_chan_schedule *
nan_ndl_local_chan(struct nan_data *nan, const struct nan_time_bitmap *tbm,
		   u8 tbm_map_id)
{
	return nan_ndl_sched_chan(&nan->sched, tbm, tbm_map_id);
}


/*
 * Whether an NDC schedule of the peer has the slots of a local NDC, and is on
 * the local channel of those slots
 */
static bool nan_ndl_ndc_matches(struct nan_data *nan,
				const struct nan_peer *peer,
				const struct nan_time_bitmap *ndc,
				u8 ndc_map_id, const u8 *ndc_sched,
				size_t ndc_sched_len)
{
	struct bitfield *peer_bf, *local_bf = NULL;
	const struct nan_chan_schedule *chan;
	struct dl_list sched_entries;
	enum nan_reason reason;
	bool match = false;
	u8 peer_map_id;

	if (!ndc_sched || !ndc_sched_len) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: No NDC schedule in the frame");
		return false;
	}

	if (nan_sched_entries_to_avail_entries(&sched_entries, ndc_sched,
					       ndc_sched_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Failed to parse the NDC schedule");
		return false;
	}

	peer_bf = nan_sched_to_bf(&sched_entries, &peer_map_id, &reason);
	nan_flush_avail_entries(&sched_entries);
	if (!peer_bf) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Failed to convert the NDC schedule");
		return false;
	}

	local_bf = nan_tbm_to_bf(ndc);
	if (!local_bf)
		goto out;

	if (bitfield_is_subset(local_bf, peer_bf) != 1 ||
	    bitfield_is_subset(peer_bf, local_bf) != 1)
		goto out;

	chan = nan_ndl_local_chan(nan, ndc, ndc_map_id);
	if (!chan)
		goto out;

	match = nan_sched_bf_covered_by_avail_entries_and_chan(
		&peer->info.avail_entries, peer_bf, peer_map_id, &chan->chan);
out:
	bitfield_free(local_bf);
	bitfield_free(peer_bf);

	return match;
}


/*
 * Table 16 in the Wi-Fi Aware Specification v4.0 only lets the responder pick
 * the NDC when the request carried none, and Table 18 requires the NDC in a
 * Confirm to be the one proposed in the Response. Both cases compare against
 * the NDC that was last transmitted to the peer.
 */
static bool nan_ndl_ndc_matches_proposed(struct nan_data *nan,
					 struct nan_peer *peer,
					 const u8 *ndc_sched,
					 size_t ndc_sched_len)
{
	const struct nan_ndl *ndl = peer->ndl;

	/*
	 * The NDC attribute is optional in a Request, so an initiator that
	 * proposed nothing leaves the selection to the peer
	 */
	if (!ndl->local_ndc.len)
		return true;

	return nan_ndl_ndc_matches(nan, peer, &ndl->local_ndc,
				   ndl->local_ndc_map_id, ndc_sched,
				   ndc_sched_len);
}


/*
 * Find the NDC that the peer selected in the local schedule: a local channel
 * that has the NDC slots, on which the peer is in them as well
 */
static int nan_ndl_peer_ndc_local(struct nan_data *nan, struct nan_peer *peer,
				  const u8 *ndc_sched, size_t ndc_sched_len,
				  struct nan_time_bitmap *ndc, u8 *ndc_map_id)
{
	struct nan_avail_entry *entry;
	struct dl_list entries;
	int ret = -1;
	u8 i;

	if (!ndc_sched || !ndc_sched_len ||
	    nan_sched_entries_to_avail_entries(&entries, ndc_sched,
					       ndc_sched_len))
		return -1;

	entry = dl_list_first(&entries, struct nan_avail_entry, list);
	for (i = 0; entry && i < nan->sched.n_chans; i++) {
		u8 map_id = nan->sched.chans[i].map_id;

		if (nan_ndl_ndc_matches(nan, peer, &entry->tbm, map_id,
					ndc_sched, ndc_sched_len)) {
			os_memcpy(ndc, &entry->tbm, sizeof(*ndc));
			*ndc_map_id = map_id;
			ret = 0;
			break;
		}
	}

	nan_flush_avail_entries(&entries);
	return ret;
}


static int nan_ndl_attr_handle_resp(struct nan_data *nan, struct nan_peer *peer,
				    const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl = peer->ndl;
	int ret;

	wpa_printf(MSG_DEBUG, "NAN: NDL: Handle response");

	if (!ndl) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Unexpected response");
		return -1;
	}

	if (ndl->state != NAN_NDL_STATE_REQ_SENT) {
		if (ndl->state != NAN_NDL_STATE_START) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Response while state=%s (%u)",
				   nan_ndl_state_str(ndl->state), ndl->state);
			return -1;
		}

		/*
		 * Due to races with the driver, it is possible that the
		 * response is received before an ACK is indicated. Allow the
		 * processing of the attribute, and if all parameters are OK,
		 * fast forward the state machine below.
		 */
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Response received before Tx status");
	}

	ndl->send_naf_on_error = 0;
	ndl->status = params->status;
	nan_ndl_set_state(ndl, NAN_NDL_STATE_RES_RECV);

	if (ndl->dialog_token != params->dialog_token) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Resp: Invalid dialog token (%u != %u)",
			   ndl->dialog_token, params->dialog_token);
		return -1;
	}

	if (params->status != NAN_NDL_STATUS_CONTINUED &&
	    params->status != NAN_NDL_STATUS_ACCEPTED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Resp: Rejected. status=%u, reason=%u",
			   params->status, params->reason);

		ndl->reason = params->reason;
		ndl->status = NAN_NDL_STATUS_REJECTED;
		return 0;
	}

	if (is_zero_ether_addr(params->ndc_id)) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Response without NDC");
		return -1;
	}

	if (os_memcmp(ndl->ndc_id, params->ndc_id, sizeof(ndl->ndc_id)) != 0) {
		if (params->status == NAN_NDL_STATUS_ACCEPTED &&
		    ndl->local_ndc.len) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Resp: NDC ID differs from the proposed one");
			return -1;
		}

		wpa_printf(MSG_DEBUG, "NAN: NDL: Resp: ndc_id changed");
		os_memcpy(ndl->ndc_id, params->ndc_id, sizeof(ndl->ndc_id));
	}

	if (params->status == NAN_NDL_STATUS_ACCEPTED &&
	    !nan_ndl_ndc_matches_proposed(nan, peer, params->ndc_sched,
					  params->ndc_sched_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Resp: NDC differs from the proposed one");
		return -1;
	}

	/*
	 * Without a proposed NDC, the responder selects one in the initial
	 * proposal (Wi-Fi Aware R5, Table 17), i.e., the initiator is there
	 * on the channel of the responder. Reject another NDC in the Confirm,
	 * which follows also an accepted NDL, as the NDPs initiated by the
	 * device require a Confirm.
	 */
	if (params->status == NAN_NDL_STATUS_ACCEPTED && !ndl->local_ndc.len) {
		struct nan_time_bitmap ndc;
		u8 ndc_map_id;

		if (nan_ndl_peer_ndc_local(nan, peer, params->ndc_sched,
					   params->ndc_sched_len, &ndc,
					   &ndc_map_id)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Resp: NDC is not common to both devices");
			ndl->status = NAN_NDL_STATUS_REJECTED;
			ndl->reason = NAN_REASON_NDL_UNACCEPTABLE;
			ndl->send_naf_on_error = 1;
			return 0;
		}
	}

	ndl->max_idle_period = params->max_idle_period;
	ndl->peer_qos.min_slots = params->min_slots;
	ndl->peer_qos.max_latency = params->max_latency;

	if (params->ndc_sched && params->ndc_sched_len) {
		os_free(ndl->ndc_sched);
		ndl->ndc_sched_len = 0;

		ndl->ndc_sched = os_memdup(params->ndc_sched,
					   params->ndc_sched_len);
		if (!ndl->ndc_sched) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Resp: Failed to allocate NDC schedule");
			ret = -1;
			goto fail;
		}

		ndl->ndc_sched_len = params->ndc_sched_len;
	}

	if (params->immut_sched && params->immut_sched_len) {
		if (params->status == NAN_NDL_STATUS_ACCEPTED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Resp: Immutable not allowed with status == accept");
			return -1;
		}

		os_free(ndl->immut_sched);
		ndl->immut_sched_len = 0;
		ndl->immut_sched = os_memdup(params->immut_sched,
					     params->immut_sched_len);
		if (!ndl->immut_sched) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Resp: fail allocate immutable schedule");
			ret = -1;
			goto fail;
		}
		ndl->immut_sched_len = params->immut_sched_len;
	}

	ret = nan_ndl_validate_peer_avail(peer);
	if (!ret)
		goto fail;

	wpa_printf(MSG_DEBUG, "NAN: NDL: Resp: status=%u", params->status);

	ndl->status = params->status;
	if (params->status == NAN_NDL_STATUS_ACCEPTED)
		nan_ndl_set_state(ndl, NAN_NDL_STATE_DONE);

	return 0;

fail:
	nan_ndl_clear(nan, peer);
	ndl->status = NAN_NDL_STATUS_REJECTED;
	ndl->reason = NAN_REASON_RESOURCE_LIMITATION;
	ndl->send_naf_on_error = 1;
	return ret;
}


static int nan_ndl_attr_handle_conf(struct nan_data *nan, struct nan_peer *peer,
				    const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl = peer->ndl;
	int ret;

	if (!ndl) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Confirm without an NDL");
		return -1;
	}

	if (ndl->state != NAN_NDL_STATE_RES_SENT) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm while not expecting one");

		if (ndl->state != NAN_NDL_STATE_REQ_RECV ||
		    ndl->status != NAN_NDL_STATUS_CONTINUED)
			return -1;

		/*
		 * Due to races with the driver, it is possible that the
		 * response is received before an ACK is indicated. Allow the
		 * processing of the attribute, and if all parameters are OK,
		 * fast forward the state machine below.
		 */
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm received before Tx status");
	}

	ndl->send_naf_on_error = 0;
	ndl->status = params->status;
	nan_ndl_set_state(ndl, NAN_NDL_STATE_CON_RECV);

	if (params->status != NAN_NDL_STATUS_ACCEPTED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm was not accepted. status=%u, reason=%u",
			   params->status, params->reason);
		ndl->status = NAN_NDL_STATUS_REJECTED;
		ndl->reason = params->reason;
		return 0;
	}

	if (ndl->dialog_token != params->dialog_token) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm with invalid dialog token (%u != %u)",
			   ndl->dialog_token, params->dialog_token);
		return -1;
	}

	if (os_memcmp(ndl->ndc_id, params->ndc_id, sizeof(ndl->ndc_id)) != 0) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm: NDC ID differs from the proposed one");
		return -1;
	}

	if (!nan_ndl_ndc_matches_proposed(nan, peer, params->ndc_sched,
					  params->ndc_sched_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Confirm: NDC differs from the proposed one");
		return -1;
	}

	ndl->max_idle_period = params->max_idle_period;
	ndl->peer_qos.min_slots = params->min_slots;
	ndl->peer_qos.max_latency = params->max_latency;

	if (params->ndc_sched && params->ndc_sched_len) {
		os_free(ndl->ndc_sched);
		ndl->ndc_sched_len = 0;

		ndl->ndc_sched = os_memdup(params->ndc_sched,
					   params->ndc_sched_len);
		if (!ndl->ndc_sched) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Failed to allocate NDC schedule");
			ret = -1;
			goto fail;
		}
		ndl->ndc_sched_len = params->ndc_sched_len;
	}

	/* TODO: validate that the immutable schedule is covered by the local
	 * device committed availability.
	 */
	if (params->immut_sched && params->immut_sched_len) {
		os_free(ndl->immut_sched);
		ndl->immut_sched_len = 0;

		ndl->immut_sched = os_memdup(params->immut_sched,
					     params->immut_sched_len);
		if (!ndl->immut_sched) {
			wpa_printf(MSG_INFO,
				   "NAN: NDL: Failed to allocate immutable schedule");
			ret = -1;
			goto fail;
		}
		ndl->immut_sched_len = params->immut_sched_len;
	}

	ret = nan_ndl_validate_peer_avail(peer);
	if (!ret)
		goto fail;

	nan_ndl_set_state(ndl, NAN_NDL_STATE_DONE);
	return 0;

fail:
	ndl->reason = NAN_REASON_RESOURCE_LIMITATION;
	ndl->send_naf_on_error = 1;
	return ret;
}


/*
 * nan_ndl_parse_ndl_attr - Parse the NDL attribute of a NAF
 *
 * @msg: Parsed NAN Action frame with an NDL attribute
 * @params: On return, holds the parsed parameters. The schedules point to the
 *     frame.
 * Returns: 0 on success, negative on failure to parse the attributes.
 *
 * The NDC and QoS attributes indicated in the NDL attribute are parsed as well.
 */
static int nan_ndl_parse_ndl_attr(struct nan_msg *msg,
				  struct ndl_attr_params *params)
{
	const struct ieee80211_ndl *ndl_attr;
	const u8 *ndl_attr_ext;
	u16 ndl_attr_len, ndl_attr_ext_len;
	u16 control;
	u8 ctrl_setup_reason;
	u8 ndc_ok;
	int ret;

	os_memset(params, 0, sizeof(*params));

	ndl_attr = (const struct ieee80211_ndl *) msg->attrs.ndl;
	ndl_attr_len = msg->attrs.ndl_len;
	if (ndl_attr_len < sizeof(struct ieee80211_ndl))
		return -1;

	ndl_attr_ext = (const u8 *) (ndl_attr + 1);
	ndl_attr_ext_len = ndl_attr_len - sizeof(struct ieee80211_ndl);

	params->type = BITS(ndl_attr->type_and_status, NAN_NDL_TYPE_MASK,
			    NAN_NDL_TYPE_POS);

	params->status = BITS(ndl_attr->type_and_status, NAN_NDL_STATUS_MASK,
			      NAN_NDL_STATUS_POS);
	params->reason = ndl_attr->reason_code;
	control = le_to_host16(ndl_attr->ctrl);

	params->dialog_token = ndl_attr->dialog_token;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: dialog=%u, type=0x%x, status=0x%x, ctrl=0x%x",
		   params->dialog_token, params->type, params->status,
		   control);

	if (control & NAN_NDL_CTRL_PEER_ID_PRESENT) {
		if (ndl_attr_ext_len < 1) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Request with invalid len=%u, control=0x%x",
				   ndl_attr_len, control);
			return -1;
		}

		/*
		 * Peer ID is no longer used. It is considered as reserved in
		 * Wi-Fi Aware Specification v4.0, Table 105 (NDL attribute
		 * format). Just skip it.
		 */
		ndl_attr_ext++;
		ndl_attr_ext_len--;
	}

	if (control & NAN_NDL_CTRL_MAX_IDLE_PERIOD_PRESENT) {
		if (ndl_attr_ext_len < 2) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Request with invalid len=%u, control=0x%x",
				   ndl_attr_len, control);
			return -1;
		}

		params->max_idle_period = WPA_GET_LE16(ndl_attr_ext);
		ndl_attr_ext += 2;
		ndl_attr_ext_len -= 2;

		wpa_printf(MSG_DEBUG, "NAN: NDL: max_idle_period=%u",
			   params->max_idle_period);
	}

	ndc_ok = 1;
	if (control & NAN_NDL_CTRL_NDC_ATTR_PRESENT) {
		struct nan_attrs_entry *n;

		ret = -1;
		dl_list_for_each(n, &msg->attrs.ndc, struct nan_attrs_entry,
				 list) {
			ret = nan_ndl_parse_ndc_attr(
				(const struct ieee80211_ndc *) n->ptr,
				n->len, params->ndc_id,
				&params->ndc_sched, &params->ndc_sched_len);
			if (!ret)
				break;
		}

		if (ret)
			ndc_ok = 0;
	} else if (params->type == NAN_NDL_TYPE_RESPONSE) {
		ndc_ok = 0;
	}

	if (!ndc_ok && params->status != NAN_NDL_STATUS_REJECTED) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Missing valid selected NDC");
		return -1;
	}

	params->min_slots = NAN_QOS_MIN_SLOTS_NO_PREF;
	params->max_latency = NAN_QOS_MAX_LATENCY_NO_PREF;
	if (control & NAN_NDL_CTRL_NDL_QOS_ATTR_PRESENT) {
		if (!msg->attrs.ndl_qos) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL QoS attribute not present but control flag is set");
			return -1;
		}
		ret = nan_ndl_parse_qos_attr(
			(const struct ieee80211_nan_qos *) msg->attrs.ndl_qos,
			msg->attrs.ndl_qos_len, &params->min_slots,
			&params->max_latency);
		if (ret)
			return ret;
		params->qos_present = true;
	}

	if (control & NAN_NDL_CTRL_IMMUT_SCHED_PRESENT) {
		if (ndl_attr_ext_len <= sizeof(struct nan_sched_entry)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Request with invalid len=%u, control=0x%x",
				ndl_attr_len, control);
			return -1;
		}

		params->immut_sched = ndl_attr_ext;
		params->immut_sched_len = ndl_attr_ext_len;
	}

	ctrl_setup_reason = BITS(control, NAN_NDL_CTRL_NDL_SETUP_REASON_MASK,
				 NAN_NDL_CTRL_NDL_SETUP_REASON_POS);
	if (ctrl_setup_reason == NAN_NDL_CTRL_NDL_SETUP_REASON_NDP) {
		params->setup_reason = NAN_NDL_SETUP_REASON_NDP;
	} else {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Unknown setup reason. Assume NDP");
		params->setup_reason = NAN_NDL_SETUP_REASON_NDP;
	}

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: max_idle_period=%u, immutable len=%u",
		   params->max_idle_period, params->immut_sched_len);

	return 0;
}


/*
 * nan_ndl_handle_ndl_attr - Handle NDL attribute and update local state
 *
 * @nan: NAN module context from nan_init()
 * @peer: The peer from which the original message was received
 * @msg: Parsed NAN Action frame
 * Returns: 0 on success, negative on failure to parse the attributes etc.
 *
 * As part of the NDL attribute handling, the function also parses NDC and QoS
 * attributes.
 */
int nan_ndl_handle_ndl_attr(struct nan_data *nan, struct nan_peer *peer,
			    struct nan_msg *msg)
{
	struct ndl_attr_params params;
	int ret;

	if (!msg || !peer)
		return -1;

	/*
	 * It is possible that we receive a confirm NAF before the TX status
	 * of the previous NAF was processed. If NDL was accepted, the confirm
	 * would not include the NDL attribute, thus fast forward to state
	 * "done" here.
	 */
	if (msg->oui_subtype == NAN_SUBTYPE_DATA_PATH_CONFIRM &&
	    peer->ndl &&
	    peer->ndl->state == NAN_NDL_STATE_REQ_RECV &&
	    peer->ndl->status == NAN_NDL_STATUS_ACCEPTED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL is accepted - fast forward to state done");
		nan_ndl_set_state(peer->ndl, NAN_NDL_STATE_DONE);
	}

	if (peer->ndl && peer->ndl->state == NAN_NDL_STATE_DONE) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: NDL already done");
		return 0;
	}

	if (!msg->attrs.ndl)
		return 0;

	if (peer->ndl)
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: curr: state=%s (%d), status=%d",
			   nan_ndl_state_str(peer->ndl->state),
			   peer->ndl->state, peer->ndl->status);
	else
		wpa_printf(MSG_DEBUG, "NAN: NDL: NDL does not exist");

	ret = nan_ndl_parse_ndl_attr(msg, &params);
	if (ret)
		return ret;

	if (params.type == NAN_NDL_TYPE_REQUEST &&
	    msg->oui_subtype == NAN_SUBTYPE_DATA_PATH_REQUEST)
		return nan_ndl_attr_handle_req(nan, peer, &params);
	if (params.type == NAN_NDL_TYPE_RESPONSE &&
	    msg->oui_subtype == NAN_SUBTYPE_DATA_PATH_RESPONSE)
		return nan_ndl_attr_handle_resp(nan, peer, &params);
	if (params.type == NAN_NDL_TYPE_CONFIRM &&
	    msg->oui_subtype == NAN_SUBTYPE_DATA_PATH_CONFIRM)
		return nan_ndl_attr_handle_conf(nan, peer, &params);

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Type %u does not match NAF subtype %u",
		   params.type, msg->oui_subtype);
	return -1;
}


/**
 * nan_ndl_add_avail_attrs - Add availability attributes
 * @nan: NAN module context from nan_init()
 * @peer: NAN peer for NDL establishment
 * @buf: Frame buffer to which the attribute would be added
 * Returns: 0 on success, negative on failure
 *
 * An availability attribute is added for each map (identified by map ID) in the
 * NDL schedule. Each attribute holds an availability entry for committed slots
 * and an availability entry for conditional slots.
 */
int nan_ndl_add_avail_attrs(struct nan_data *nan, const struct nan_peer *peer,
			    struct wpabuf *buf)
{
	struct nan_schedule *sched;
	u8 type_for_conditional = NAN_AVAIL_ENTRY_CTRL_TYPE_COND;

	if (!peer || !peer->ndl)
		return -1;

	sched = &nan->sched;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Add Avail attribute. state=%s, status=%u",
		   nan_ndl_state_str(peer->ndl->state), peer->ndl->status);

	if (sched->n_chans < 1) {
		if (peer->ndl->status == NAN_NDL_STATUS_REJECTED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Rejected. Not adding availability attributes");
			return 0;
		}

		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Cannot build availability without channels");
		return -1;
	}

	/* In case the NDL exchange was complete successfully, consider the
	 * conditional entries as committed, as this is expected by the spec.
	 */
	if (peer->ndl->status == NAN_NDL_STATUS_ACCEPTED) {
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Add conditional entry as committed");
		type_for_conditional = NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED;
	}

	return nan_add_avail_attrs(nan, sched->sequence_id,
				   sched->map_ids_bitmap,
				   type_for_conditional,
				   sched->n_chans, sched->chans, buf, true,
				   false);
}


/* Write a Schedule Entry (Wi-Fi Aware R5, Table 125) */
static void nan_put_sched_entry(struct wpabuf *buf, u8 map_id,
				const struct nan_time_bitmap *tbm)
{
	u16 ctrl;

	wpabuf_put_u8(buf, map_id);

	ctrl = tbm->duration << NAN_TIME_BM_CTRL_BIT_DURATION_POS;
	ctrl |= tbm->period << NAN_TIME_BM_CTRL_PERIOD_POS;
	ctrl |= tbm->offset << NAN_TIME_BM_CTRL_START_OFFSET_POS;
	wpabuf_put_le16(buf, ctrl);

	wpabuf_put_u8(buf, tbm->len);
	wpabuf_put_data(buf, tbm->bitmap, tbm->len);
}


static bool nan_ndl_qos_present(const struct nan_qos *qos)
{
	return qos->min_slots != NAN_QOS_MIN_SLOTS_NO_PREF ||
		qos->max_latency != NAN_QOS_MAX_LATENCY_NO_PREF;
}


/* Write an NDL QoS attribute (Wi-Fi Aware R5, Table 129) */
static void nan_ndl_write_qos_attr(struct wpabuf *buf,
				   const struct nan_qos *qos)
{
	wpabuf_put_u8(buf, NAN_ATTR_NDL_QOS);
	wpabuf_put_le16(buf, sizeof(struct ieee80211_nan_qos));
	wpabuf_put_u8(buf, qos->min_slots);
	wpabuf_put_le16(buf, qos->max_latency);
}


/*
 * Write an NDL attribute (Wi-Fi Aware R5, Table 126). The Max Idle Period
 * field and the Immutable Schedule, if @immut is not empty, are added to the
 * given NDL Control field.
 */
static void nan_ndl_write_ndl_attr(struct nan_data *nan, struct wpabuf *buf,
				   u8 dialog_token, u8 type, u8 status,
				   u8 reason, u8 ndl_ctrl,
				   const struct nan_time_bitmap *immut,
				   u8 immut_map_id)
{
	u8 *len_ptr;

	if (nan->cfg->max_ndl_idle_period) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: max idle period=%u",
			   nan->cfg->max_ndl_idle_period);

		ndl_ctrl |= NAN_NDL_CTRL_MAX_IDLE_PERIOD_PRESENT;
	}

	if (immut && immut->len)
		ndl_ctrl |= NAN_NDL_CTRL_IMMUT_SCHED_PRESENT;

	wpabuf_put_u8(buf, NAN_ATTR_NDL);
	len_ptr = wpabuf_put(buf, 2);

	wpabuf_put_u8(buf, dialog_token);
	wpabuf_put_u8(buf, type | (status << NAN_NDL_STATUS_POS));
	wpabuf_put_u8(buf, reason);
	wpabuf_put_u8(buf, ndl_ctrl);

	if (nan->cfg->max_ndl_idle_period)
		wpabuf_put_le16(buf, nan->cfg->max_ndl_idle_period);

	if (ndl_ctrl & NAN_NDL_CTRL_IMMUT_SCHED_PRESENT)
		nan_put_sched_entry(buf, immut_map_id, immut);

	WPA_PUT_LE16(len_ptr, (u8 *) wpabuf_put(buf, 0) - len_ptr - 2);
}


/**
 * nan_ndl_add_ndl_attr - Add NDL attribute to frame
 * @nan: NAN module context from nan_init()
 * @peer: NAN peer for NDL establishment
 * @buf: Frame buffer to which the attribute would be added
 * Returns: 0 on success, negative on failure.
 */
int nan_ndl_add_ndl_attr(struct nan_data *nan, const struct nan_peer *peer,
			 struct wpabuf *buf)
{
	struct nan_ndl *ndl;
	struct nan_schedule *sched = &nan->sched;
	const struct nan_time_bitmap *immut = NULL;
	u8 ndl_ctrl = 0;
	u8 type;

	if (!peer || !peer->ndl)
		return -1;

	ndl = peer->ndl;

	wpa_printf(MSG_DEBUG, "NAN: Add NDL attribute. state=%s, status=%u",
		   nan_ndl_state_str(ndl->state), ndl->status);

	switch (ndl->state) {
	case NAN_NDL_STATE_NONE:
	case NAN_NDL_STATE_REQ_SENT:
	case NAN_NDL_STATE_RES_SENT:
	case NAN_NDL_STATE_CON_SENT:
	default:
		return -1;
	case NAN_NDL_STATE_START:
		type = NAN_NDL_TYPE_REQUEST;
		if (sched->ndc.len)
			ndl_ctrl |= NAN_NDL_CTRL_NDC_ATTR_PRESENT;
		immut = &ndl->local_immut;
		break;
	case NAN_NDL_STATE_REQ_RECV:
		type = NAN_NDL_TYPE_RESPONSE;
		if (sched->ndc.len &&
		    ndl->status != NAN_NDL_STATUS_REJECTED)
			ndl_ctrl |= NAN_NDL_CTRL_NDC_ATTR_PRESENT;
		break;
	case NAN_NDL_STATE_RES_RECV:
		type = NAN_NDL_TYPE_CONFIRM;
		if (sched->ndc.len &&
		    ndl->status != NAN_NDL_STATUS_REJECTED)
			ndl_ctrl |= NAN_NDL_CTRL_NDC_ATTR_PRESENT;
		break;
	case NAN_NDL_STATE_DONE:
		wpa_printf(MSG_DEBUG,
			   "NAN: NDL: Done. Not adding NDL attribute");
		return 0;
	}

	/* QoS attribute is going to be added */
	if (nan_ndl_qos_present(&ndl->local_qos))
		ndl_ctrl |= NAN_NDL_CTRL_NDL_QOS_ATTR_PRESENT;

	nan_ndl_write_ndl_attr(nan, buf, ndl->dialog_token, type, ndl->status,
			       ndl->reason, ndl_ctrl, immut,
			       ndl->local_immut_map_id);

	return 0;
}


/**
 * nan_write_ndc_attr - Write an NDC attribute to a frame
 * @buf: Frame buffer to which the attribute would be added
 * @ndc_id: The NDC ID
 * @map_id: The NDC map ID
 * @ndc: The NDC time bitmap
 * @selected: Whether to set the Selected NDC flag
 */
void nan_write_ndc_attr(struct wpabuf *buf, const u8 *ndc_id,
			u8 map_id, const struct nan_time_bitmap *ndc,
			bool selected)
{
	wpabuf_put_u8(buf, NAN_ATTR_NDC);
	wpabuf_put_le16(buf, sizeof(struct ieee80211_ndc) +
			sizeof(struct nan_sched_entry) + ndc->len);

	wpabuf_put_data(buf, ndc_id, ETH_ALEN);
	wpabuf_put_u8(buf, selected ? NAN_NDC_CTRL_SELECTED : 0);

	nan_put_sched_entry(buf, map_id, ndc);
}


/**
 * nan_ndl_add_ndc_attr - Add NDC attribute to frame
 * @nan: NAN module context from nan_init()
 * @peer: NAN peer for NDL establishment
 * @buf: Frame buffer to which the attribute would be added
 * Returns: 0 on success, negative on failure.
 */
int nan_ndl_add_ndc_attr(struct nan_data *nan, const struct nan_peer *peer,
			 struct wpabuf *buf)
{
	struct nan_ndl *ndl;
	struct nan_schedule *sched = &nan->sched;

	if (!peer || !peer->ndl)
		return -1;

	ndl = peer->ndl;

	if (ndl->state != NAN_NDL_STATE_START &&
	    ndl->state != NAN_NDL_STATE_REQ_RECV &&
	    ndl->state != NAN_NDL_STATE_RES_RECV)
		return 0;

	wpa_printf(MSG_DEBUG, "NAN: Add NDC attribute. state=%s, status=%u",
		   nan_ndl_state_str(ndl->state), ndl->status);

	/* NDC attribute is optional in case of reject */
	if (ndl->status == NAN_NDL_STATUS_REJECTED)
		return 0;

	/*
	 * NDC attribute for NDP Request is optional. In all other cases it is
	 * mandatory
	 */
	if (!sched->ndc.len) {
		if (ndl->state != NAN_NDL_STATE_START) {
			wpa_printf(MSG_DEBUG, "NAN: NDL: No NDC to add");
			return -1;
		}

		return 0;
	}

	if (is_zero_ether_addr(ndl->ndc_id)) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: No NDC ID for the NDC");
		return -1;
	}

	nan_write_ndc_attr(buf, ndl->ndc_id, sched->ndc_map_id, &sched->ndc,
			   true);

	return 0;
}


/**
 * nan_ndl_add_qos_attr - Add QOS attribute to frame
 * @peer: NAN peer for NDL establishment
 * @buf: Frame buffer to which the attribute would be added
 * Returns: 0 on success, negative on failure.
 */
int nan_ndl_add_qos_attr(const struct nan_peer *peer,
			 struct wpabuf *buf)
{
	struct nan_ndl *ndl;

	if (!peer || !peer->ndl)
		return -1;

	ndl = peer->ndl;

	wpa_printf(MSG_DEBUG, "NAN: Add QoS attribute. state=%s, status=%u",
		   nan_ndl_state_str(ndl->state), ndl->status);

	switch (ndl->state) {
	case NAN_NDL_STATE_START:
	case NAN_NDL_STATE_REQ_RECV:
	case NAN_NDL_STATE_RES_RECV:
		break;
	case NAN_NDL_STATE_NONE:
	case NAN_NDL_STATE_REQ_SENT:
	case NAN_NDL_STATE_RES_SENT:
	case NAN_NDL_STATE_CON_SENT:
	case NAN_NDL_STATE_CON_RECV:
	case NAN_NDL_STATE_DONE:
	default:
		return 0;
	}

	if (nan_ndl_qos_present(&ndl->local_qos))
		nan_ndl_write_qos_attr(buf, &ndl->local_qos);

	return 0;
}


/**
 * nan_ndl_naf_sent - Indicate a NAF has been sent
 * @peer: The peer with whom the NDL is being setup
 * @subtype: The NAN OUI subtype
 *
 * A notification indicating to the NDL state machine that a NAF was sent, so
 * the NDL state machine can update its state.
 *
 * In case the NDL setup negotiation is successfully done, the final schedule
 * is applied and the NDL is active. If the negotiation is done and failed, the
 * NDL state is reset.
 */
int nan_ndl_naf_sent(struct nan_peer *peer, enum nan_subtype subtype)
{
	struct nan_ndl *ndl;

	if (!peer || !peer->ndl)
		return -1;

	ndl = peer->ndl;

	if (ndl->state == NAN_NDL_STATE_DONE)
		return 0;

	wpa_printf(MSG_DEBUG,
		   "NAN: NDL: Tx done with peer=" MACSTR " state=%s, status=%u",
		   MAC2STR(peer->nmi_addr), nan_ndl_state_str(ndl->state),
		   ndl->status);

	/* Note: Due to races between the Tx status and Rx path, it is possible
	 * that the Tx status is received after the peer response was already
	 * processed (which can result with another frame being sent). In such a
	 * case the logic above fast-forwards the state, and the transitions
	 * here need to take this into consideration.
	 */
	switch (ndl->state) {
	case NAN_NDL_STATE_START:
		if (subtype != NAN_SUBTYPE_DATA_PATH_REQUEST)
			return 0;
		if (ndl->status != NAN_NDL_STATUS_CONTINUED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Tx sent: invalid continue status");
			return -1;
		}
		nan_ndl_set_state(ndl, NAN_NDL_STATE_REQ_SENT);
		return 0;
	case NAN_NDL_STATE_REQ_RECV:
		if (subtype != NAN_SUBTYPE_DATA_PATH_RESPONSE)
			return 0;
		if (ndl->status == NAN_NDL_STATUS_CONTINUED) {
			nan_ndl_set_state(ndl, NAN_NDL_STATE_RES_SENT);
			return 0;
		}
		break;
	case NAN_NDL_STATE_RES_RECV:
		if (subtype != NAN_SUBTYPE_DATA_PATH_CONFIRM)
			return 0;
		if (ndl->status == NAN_NDL_STATUS_CONTINUED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: NDL: Tx sent: invalid continue status");
			return -1;
		}
		break;
	case NAN_NDL_STATE_CON_RECV:
	case NAN_NDL_STATE_REQ_SENT:
	case NAN_NDL_STATE_RES_SENT:
	case NAN_NDL_STATE_CON_SENT:
	case NAN_NDL_STATE_DONE:
	default:
		wpa_printf(MSG_DEBUG, "NAN: NDL: Tx sent: unexpected state %d",
			   ndl->state);
		return 0;
	}

	if (ndl->status == NAN_NDL_STATUS_ACCEPTED) {
		wpa_printf(MSG_DEBUG, "NAN: NDL: Schedule setup success");
		nan_ndl_set_state(ndl, NAN_NDL_STATE_DONE);
		return 0;
	}

	/* NDL is rejected and NAF already sent. Higher layer is expected to
	 * handle it.
	 */
	return 0;
}


/*
 * nan_ndl_add_elem_container_attr - Add NAN element container attribute
 *
 * @nan: NAN module context from nan_init()
 * @peer: The peer with whom the NDL is being setup
 * @buf: wpabuf to which the attribute is added
 */
void nan_ndl_add_elem_container_attr(const struct nan_data *nan,
				     const struct nan_peer *peer,
				     struct wpabuf *buf)
{
	const struct nan_ndl *ndl;

	if (!peer || !peer->ndl || !nan->sched.elems)
		return;

	ndl = peer->ndl;

	wpa_printf(MSG_DEBUG, "NAN: Add element container. state=%s, status=%u",
		   nan_ndl_state_str(ndl->state), ndl->status);

	if (peer->ndl->status == NAN_NDL_STATUS_REJECTED)
		return;

	/* Element container is expected only in NDP request/response */
	if (ndl->state != NAN_NDL_STATE_START &&
	    ndl->state != NAN_NDL_STATE_REQ_RECV)
		return;

	wpabuf_put_u8(buf, NAN_ATTR_ELEM_CONTAINER);
	wpabuf_put_le16(buf, 1 + wpabuf_len(nan->sched.elems));
	wpabuf_put_u8(buf, 0);
	wpabuf_put_buf(buf, nan->sched.elems);
}


/**
 * nan_get_other_ndl_ndc - Get the NDC of the NDL of another peer
 * @nan: NAN module context from nan_init()
 * @addr: NMI address of the peer whose NDL is not considered
 * @ndc_id: Buffer for the NDC ID
 * @ndc: Buffer for the NDC schedule in the local schedule
 * @map_id: Buffer for the local map ID of the NDC
 * @freq: Buffer for the frequency of the local channel of the NDC
 * Returns: 0 if the NDL of another peer is set up or is being set up with an
 *	NDC, -1 otherwise
 *
 * The device has a single NDC, so this is the NDC for an NDL with the peer.
 */
int nan_get_other_ndl_ndc(struct nan_data *nan, const u8 *addr, u8 *ndc_id,
			  struct nan_time_bitmap *ndc, u8 *map_id, int *freq)
{
	struct nan_peer *peer;

	if (!nan)
		return -1;

	dl_list_for_each(peer, &nan->peer_list, struct nan_peer, list) {
		struct nan_ndl *ndl = peer->ndl;
		const struct nan_chan_schedule *chan;

		if (ether_addr_equal(peer->nmi_addr, addr) || !ndl ||
		    ndl->state == NAN_NDL_STATE_NONE ||
		    ndl->status == NAN_NDL_STATUS_REJECTED ||
		    is_zero_ether_addr(ndl->ndc_id))
			continue;

		/*
		 * The NDC that the peer selected, in a counter proposal or
		 * without a proposed NDC, or else the NDC proposed to the
		 * peer, but not one proposed in a Request that was not
		 * answered yet
		 */
		if (ndl->state == NAN_NDL_STATE_RES_RECV ||
		    !ndl->local_ndc.len) {
			if (ndl->state == NAN_NDL_STATE_REQ_RECV ||
			    nan_ndl_peer_ndc_local(nan, peer, ndl->ndc_sched,
						   ndl->ndc_sched_len, ndc,
						   map_id))
				continue;
		} else {
			os_memcpy(ndc, &ndl->local_ndc, sizeof(*ndc));
			*map_id = ndl->local_ndc_map_id;
		}

		chan = nan_ndl_local_chan(nan, ndc, *map_id);
		if (!chan)
			continue;

		os_memcpy(ndc_id, ndl->ndc_id, ETH_ALEN);
		*freq = chan->chan.freq;
		return 0;
	}

	return -1;
}


/* Add the channels of a local map, or of all maps, that are in the slots */
static void nan_ndl_add_slot_freqs(struct nan_data *nan,
				   const struct bitfield *slots, int map_id,
				   int *freqs, unsigned int max_freqs,
				   unsigned int *n_freqs)
{
	u8 i;

	for (i = 0; i < nan->sched.n_chans && *n_freqs < max_freqs; i++) {
		int freq = nan->sched.chans[i].chan.freq;
		struct bitfield *chan_bf;
		u16 cbm, pri_cbm;
		u8 chan_map_id, op_class;
		bool used;
		unsigned int k;

		if ((map_id >= 0 && nan->sched.chans[i].map_id != map_id) ||
		    nan_convert_chan_sched_to_bf(&nan->sched.chans[i], &chan_bf,
						 &chan_map_id, &op_class, &cbm,
						 &pri_cbm))
			continue;

		used = bitfield_intersects(chan_bf, slots) == 1;
		bitfield_free(chan_bf);

		for (k = 0; used && k < *n_freqs; k++) {
			if (freqs[k] == freq)
				used = false;
		}
		if (used)
			freqs[(*n_freqs)++] = freq;
	}
}


/**
 * nan_get_immutable_freqs - Get the local channels of Immutable Schedules
 * @nan: NAN module context from nan_init()
 * @freqs: Buffer for the frequencies
 * @max_freqs: Number of entries in @freqs
 * Returns: Number of frequencies stored in @freqs
 *
 * Returns the channels of the local schedule in the slots of the Immutable
 * Schedules, of the peer or of the local device, of the NDLs with an
 * established NDP. These NDL CRBs stay on their channels, as the preferred
 * primary channel of the device in an accepted Immutable Schedule is the one
 * of the peer (Wi-Fi Aware R5, 6.2.3.3).
 */
unsigned int nan_get_immutable_freqs(struct nan_data *nan, int *freqs,
				     unsigned int max_freqs)
{
	struct nan_peer *peer;
	unsigned int n_freqs = 0;

	if (!nan)
		return 0;

	dl_list_for_each(peer, &nan->peer_list, struct nan_peer, list) {
		const struct nan_ndl *ndl = peer->ndl;
		struct bitfield *bf;
		const u8 *sched;
		size_t len;

		if (!ndl || ndl->state != NAN_NDL_STATE_DONE ||
		    dl_list_empty(&peer->ndps))
			continue;

		sched = ndl->immut_sched;
		len = ndl->immut_sched_len;
		while (len >= sizeof(struct nan_sched_entry)) {
			const struct nan_sched_entry *entry =
				(const struct nan_sched_entry *) sched;
			size_t entry_len = sizeof(*entry) + entry->len;
			struct dl_list entries;
			enum nan_reason reason;
			u8 map_id;

			if (len < entry_len ||
			    nan_sched_entries_to_avail_entries(&entries, sched,
							       entry_len))
				break;

			/* The map of the peer does not refer to a local map */
			bf = nan_sched_to_bf(&entries, &map_id, &reason);
			nan_flush_avail_entries(&entries);
			if (bf)
				nan_ndl_add_slot_freqs(nan, bf, -1, freqs,
						       max_freqs, &n_freqs);
			bitfield_free(bf);

			sched += entry_len;
			len -= entry_len;
		}

		if (!ndl->local_immut.len)
			continue;

		bf = nan_tbm_to_bf(&ndl->local_immut);
		if (bf)
			nan_ndl_add_slot_freqs(nan, bf, ndl->local_immut_map_id,
					       freqs, max_freqs, &n_freqs);
		bitfield_free(bf);
	}

	return n_freqs;
}


/* Whether the Immutable Schedule of the peer is common with a local schedule */
static bool nan_ndl_peer_immut_in_sched(struct nan_peer *peer,
					const struct nan_schedule *sched)
{
	const struct nan_ndl *ndl = peer->ndl;
	struct bitfield *common_bf;
	enum nan_ndl_ver verdict = NAN_NDL_VER_SCHED_NONE;

	common_bf = nan_peer_schedule_intersection(peer, sched);
	if (common_bf)
		verdict = nan_ndl_match_immut_vs_common(peer, ndl->immut_sched,
							ndl->immut_sched_len,
							common_bf);
	bitfield_free(common_bf);

	return verdict == NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL ||
		verdict == NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL;
}


/* The channel of a local schedule with the local Immutable Schedule, or 0 */
static int nan_ndl_local_immut_freq(const struct nan_ndl *ndl,
				    const struct nan_schedule *sched)
{
	const struct nan_chan_schedule *chan;

	chan = nan_ndl_sched_chan(sched, &ndl->local_immut,
				  ndl->local_immut_map_id);
	return chan ? chan->chan.freq : 0;
}


/*
 * Whether a new local schedule drops an Immutable Schedule of an NDL, of the
 * peer or of the local device, that the current local schedule keeps
 */
static bool nan_ndl_sched_drops_immut(struct nan_data *nan,
				      struct nan_peer *peer,
				      const struct nan_schedule *sched)
{
	const struct nan_ndl *ndl = peer->ndl;
	int freq;

	if (ndl->immut_sched_len &&
	    nan_ndl_peer_immut_in_sched(peer, &nan->sched) &&
	    !nan_ndl_peer_immut_in_sched(peer, sched))
		return true;

	if (!ndl->local_immut.len)
		return false;

	freq = nan_ndl_local_immut_freq(ndl, &nan->sched);
	return freq && nan_ndl_local_immut_freq(ndl, sched) != freq;
}


/**
 * nan_sched_keeps_immutable - Check a new local schedule against the NDLs
 * @nan: NAN module context from nan_init()
 * @sched: New local schedule
 * Returns: false if @sched drops the slots of an Immutable Schedule of an NDL
 *	with an NDP that the current local schedule has, true otherwise
 *
 * "The NAN Device shall ensure the new NDL schedules contain sufficient NDL
 * CRBs to meet the requirements of the existing NDLs" (Wi-Fi Aware R5, 6.2.3,
 * NDL Schedule Update). So the slots of the Immutable Schedule of the peer
 * have to remain in the slots that @sched and the peer have on the same
 * channel, and the slots of the local Immutable Schedule on their channel.
 */
bool nan_sched_keeps_immutable(struct nan_data *nan,
			       const struct nan_schedule *sched)
{
	struct nan_peer *peer;

	if (!nan || !sched)
		return true;

	dl_list_for_each(peer, &nan->peer_list, struct nan_peer, list) {
		if (!peer->ndl || peer->ndl->state != NAN_NDL_STATE_DONE ||
		    peer->ndl->status != NAN_NDL_STATUS_ACCEPTED ||
		    (dl_list_empty(&peer->ndps) && !peer->ndp_setup.ndp))
			continue;

		if (nan_ndl_sched_drops_immut(nan, peer, sched)) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Schedule drops an Immutable Schedule of the NDL with "
				   MACSTR, MAC2STR(peer->nmi_addr));
			return false;
		}
	}

	return true;
}


/*
 * NDL Schedule Setup Handshake over an established NDL
 *
 * "A NAN Device may also use the NDL Schedule Setup Handshake to update the
 * NDL Schedule with a peer NAN Device", with Schedule NAFs and the rules of
 * the NDL schedule setup (Wi-Fi Aware R5, 6.2.3, NDL Schedule Update). The
 * local schedule is not changed by the handshake, and the NDL stays in its
 * NDC, as the device has a single NDC.
 *
 * The NAFs are transmitted when the peer is available. A local timeout while
 * the peer completes the handshake would leave the devices with different NDL
 * requirements, so the handshake waits as long as an NDP setup waits for the
 * Response to its Request.
 */

static void nan_sched_nego_timeout(void *eloop_ctx, void *timeout_ctx);


static void nan_sched_nego_report(struct nan_data *nan, struct nan_peer *peer,
				  bool initiator,
				  enum nan_sched_nego_result result,
				  enum nan_reason reason)
{
	wpa_printf(MSG_DEBUG,
		   "NAN: Schedule negotiation with " MACSTR
		   " done: initiator=%d result=%d reason=%u",
		   MAC2STR(peer->nmi_addr), initiator, result, reason);

	if (nan->cfg->schedule_negotiation_done)
		nan->cfg->schedule_negotiation_done(nan->cfg->cb_ctx,
						    peer->nmi_addr, initiator,
						    result, reason);
}


static void nan_sched_nego_done(struct nan_data *nan, struct nan_peer *peer,
				enum nan_sched_nego_result result,
				enum nan_reason reason)
{
	struct nan_sched_nego *nego = &peer->ndl->sched_nego;
	bool initiator = nego->initiator;

	eloop_cancel_timeout(nan_sched_nego_timeout, nan, peer);
	os_free(nego->peer_immut);
	os_memset(nego, 0, sizeof(*nego));

	nan_sched_nego_report(nan, peer, initiator, result, reason);
}


static void nan_sched_nego_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct nan_data *nan = eloop_ctx;
	struct nan_peer *peer = timeout_ctx;

	if (!peer->ndl || peer->ndl->sched_nego.state == NAN_SCHED_NEGO_IDLE)
		return;

	wpa_printf(MSG_DEBUG, "NAN: Schedule negotiation with " MACSTR
		   " timed out", MAC2STR(peer->nmi_addr));
	nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_TIMEOUT,
			    NAN_REASON_RESERVED);
	nan_peer_sched_nego_ended(nan, peer);
}


/* The NDL takes the QoS requirements and Immutable Schedules of the proposal */
static void nan_sched_nego_apply(struct nan_peer *peer)
{
	struct nan_ndl *ndl = peer->ndl;
	struct nan_sched_nego *nego = &ndl->sched_nego;

	wpa_printf(MSG_DEBUG,
		   "NAN: Apply the NDL schedule proposal with " MACSTR,
		   MAC2STR(peer->nmi_addr));

	/*
	 * The proposal of the initiator replaces its QoS requirements and
	 * Immutable Schedule. The responder replaces its own only with those
	 * of its Response.
	 */
	if (nego->initiator) {
		ndl->local_qos = nego->local_qos;
		os_memcpy(&ndl->local_immut, &nego->local_immut,
			  sizeof(ndl->local_immut));
		ndl->local_immut_map_id = nego->local_immut_map_id;
	}

	if (!nego->initiator || nego->peer_qos_present)
		ndl->peer_qos = nego->peer_qos;

	if (!nego->initiator || nego->peer_immut) {
		os_free(ndl->immut_sched);
		ndl->immut_sched = nego->peer_immut;
		ndl->immut_sched_len = nego->peer_immut_len;
		nego->peer_immut = NULL;
		nego->peer_immut_len = 0;
	}
}


/* Whether the peer is available in slots of a local map on their channel */
static bool nan_ndl_peer_avail_covers(struct nan_data *nan,
				      struct nan_peer *peer,
				      const struct nan_time_bitmap *tbm,
				      u8 map_id)
{
	const struct nan_chan_schedule *chan;
	struct bitfield *bf, *chan_bf = NULL, *peer_bf = NULL;
	u16 cbm, pri_cbm;
	u8 chan_map_id, op_class;
	bool covers = false;

	chan = nan_ndl_local_chan(nan, tbm, map_id);
	bf = nan_tbm_to_bf(tbm);
	if (!chan || !bf ||
	    nan_convert_chan_sched_to_bf(chan, &chan_bf, &chan_map_id,
					 &op_class, &cbm, &pri_cbm))
		goto out;

	peer_bf = nan_avail_entries_to_bf(&peer->info.avail_entries,
					  op_class, cbm, pri_cbm);
	covers = peer_bf && bitfield_is_subset(peer_bf, bf) == 1;
out:
	bitfield_free(peer_bf);
	bitfield_free(chan_bf);
	bitfield_free(bf);
	return covers;
}


/*
 * The NDC of the NDL in the local schedule is the NDC that was proposed to the
 * peer. When the peer selected the NDC instead, find the local map with the
 * channel of the NDC.
 */
static int nan_sched_nego_init_ndc(struct nan_data *nan, struct nan_peer *peer)
{
	struct nan_ndl *ndl = peer->ndl;

	if (ndl->local_ndc.len)
		return 0;

	if (nan_ndl_peer_ndc_local(nan, peer, ndl->ndc_sched,
				   ndl->ndc_sched_len, &ndl->local_ndc,
				   &ndl->local_ndc_map_id)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: The NDC of the NDL is not in the local schedule");
		return -1;
	}

	return 0;
}


/*
 * Send a Schedule NAF with the NAN Availability of the local schedule. A
 * Request has the proposal of the local device. An accepted or a counter
 * Response and an accepted Confirm have the NDC of the NDL.
 */
static int nan_sched_nego_send(struct nan_data *nan, struct nan_peer *peer,
			       enum nan_subtype subtype, u8 dialog_token,
			       enum nan_ndl_status status,
			       enum nan_reason reason)
{
	struct nan_ndl *ndl = peer->ndl;
	struct nan_sched_nego *nego = &ndl->sched_nego;
	const struct nan_time_bitmap *ndc = NULL, *immut = NULL;
	const struct nan_qos *qos = NULL;
	u8 type, ndl_ctrl = 0, ndc_map_id = 0;
	struct wpabuf *attrs;
	int ret;

	if (subtype == NAN_SUBTYPE_SCHEDULE_REQUEST) {
		type = NAN_NDL_TYPE_REQUEST;
		ndc = &nego->ndc;
		ndc_map_id = nego->ndc_map_id;
		qos = &nego->local_qos;
		immut = &nego->local_immut;
	} else {
		if (subtype == NAN_SUBTYPE_SCHEDULE_RESPONSE)
			type = NAN_NDL_TYPE_RESPONSE;
		else
			type = NAN_NDL_TYPE_CONFIRM;

		if (status != NAN_NDL_STATUS_REJECTED) {
			ndc = &ndl->local_ndc;
			ndc_map_id = ndl->local_ndc_map_id;
		}
	}

	attrs = wpabuf_alloc(256);
	if (!attrs)
		return -1;

	if (ndc && ndc->len) {
		ndl_ctrl |= NAN_NDL_CTRL_NDC_ATTR_PRESENT;
		nan_write_ndc_attr(attrs, ndl->ndc_id, ndc_map_id, ndc, true);
	}

	if (qos && nan_ndl_qos_present(qos)) {
		ndl_ctrl |= NAN_NDL_CTRL_NDL_QOS_ATTR_PRESENT;
		nan_ndl_write_qos_attr(attrs, qos);
	}

	nan_ndl_write_ndl_attr(nan, attrs, dialog_token, type, status, reason,
			       ndl_ctrl, immut, nego->local_immut_map_id);

	ret = nan_action_send_frame(nan, peer, subtype, false, attrs);
	wpabuf_free(attrs);
	return ret;
}


/*
 * Decide on the proposal of a Schedule Request (Wi-Fi Aware R5, 6.2.3.3). The
 * local schedule is not changed, so a proposal that the schedules do not meet
 * is rejected, and a different NDC is countered with the NDC of the NDL.
 */
static enum nan_ndl_status
nan_sched_nego_eval(struct nan_data *nan, struct nan_peer *peer,
		    const struct ndl_attr_params *params,
		    enum nan_reason *reason)
{
	struct nan_ndl *ndl = peer->ndl;
	enum nan_ndl_status status = NAN_NDL_STATUS_REJECTED;
	struct bitfield *common_bf;
	enum nan_ndl_ver verdict;

	*reason = nan_ndl_check_peer_avail(peer, params->ndc_sched,
					   params->ndc_sched_len,
					   params->immut_sched,
					   params->immut_sched_len);
	if (*reason != NAN_REASON_RESERVED)
		return NAN_NDL_STATUS_REJECTED;

	common_bf = nan_peer_schedule_intersection(peer, &nan->sched);
	if (!common_bf || nan_sched_nego_init_ndc(nan, peer)) {
		*reason = NAN_REASON_NDL_UNACCEPTABLE;
		goto out;
	}

	verdict = nan_ndl_match_immut_vs_common(peer, params->immut_sched,
						params->immut_sched_len,
						common_bf);
	if (verdict != NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL &&
	    verdict != NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL) {
		*reason = NAN_REASON_IMMUTABLE_UNACCEPTABLE;
		goto out;
	}

	if (!nan_ndl_qos_met(&ndl->sched_nego.peer_qos, common_bf)) {
		*reason = NAN_REASON_QOS_UNACCEPTABLE;
		goto out;
	}

	/* The initiator has to be available for the NDC of the NDL */
	if (!nan_ndl_peer_avail_covers(nan, peer, &ndl->local_ndc,
				       ndl->local_ndc_map_id)) {
		*reason = NAN_REASON_NDL_UNACCEPTABLE;
		goto out;
	}

	if (!params->ndc_sched ||
	    (ether_addr_equal(params->ndc_id, ndl->ndc_id) &&
	     nan_ndl_ndc_matches(nan, peer, &ndl->local_ndc,
				 ndl->local_ndc_map_id, params->ndc_sched,
				 params->ndc_sched_len)))
		status = NAN_NDL_STATUS_ACCEPTED;
	else
		status = NAN_NDL_STATUS_CONTINUED;
out:
	bitfield_free(common_bf);
	return status;
}


static int nan_sched_nego_rx_req(struct nan_data *nan, struct nan_peer *peer,
				 struct nan_msg *msg,
				 const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl = peer->ndl;
	struct nan_sched_nego *nego = &ndl->sched_nego;
	enum nan_reason reason = NAN_REASON_RESERVED;
	enum nan_ndl_status status;

	/*
	 * As the responder of the handshake in progress, a Request with its
	 * dialog token is a retransmission of the Request that is being
	 * answered. A rejection would have the same dialog token, so its TX
	 * status could be taken as that of the Response, and the peer could
	 * take it as the result of the handshake.
	 */
	if (nego->state != NAN_SCHED_NEGO_IDLE && !nego->initiator &&
	    params->dialog_token == nego->dialog_token) {
		wpa_printf(MSG_DEBUG, "NAN: Repeated Schedule Request from "
			   MACSTR " - ignore", MAC2STR(peer->nmi_addr));
		return 0;
	}

	if (ndl->state != NAN_NDL_STATE_DONE)
		reason = NAN_REASON_NDL_UNACCEPTABLE;
	else if (nego->state != NAN_SCHED_NEGO_IDLE || peer->ndp_setup.ndp ||
		 nan->sched_update_pending)
		reason = NAN_REASON_RESOURCE_LIMITATION;
	else if (params->type != NAN_NDL_TYPE_REQUEST ||
		 params->status != NAN_NDL_STATUS_CONTINUED ||
		 dl_list_empty(&msg->attrs.avail))
		reason = NAN_REASON_INVALID_PARAMETERS;

	if (reason != NAN_REASON_RESERVED) {
		/*
		 * Keep the state of a handshake that is in progress. It
		 * reports its own result, so do not report this rejection,
		 * which would look like the result of that handshake.
		 */
		if (nan_sched_nego_send(nan, peer,
					NAN_SUBTYPE_SCHEDULE_RESPONSE,
					params->dialog_token,
					NAN_NDL_STATUS_REJECTED, reason))
			wpa_printf(MSG_DEBUG,
				   "NAN: Failed to send Schedule Response");
		if (nego->state == NAN_SCHED_NEGO_IDLE)
			nan_sched_nego_report(nan, peer, false,
					      NAN_SCHED_NEGO_REJECTED, reason);
		else
			wpa_printf(MSG_DEBUG,
				   "NAN: Reject Schedule Request from " MACSTR
				   " during another handshake",
				   MAC2STR(peer->nmi_addr));
		return 0;
	}

	nego->dialog_token = params->dialog_token;
	nego->peer_qos.min_slots = params->min_slots;
	nego->peer_qos.max_latency = params->max_latency;
	if (params->immut_sched_len) {
		nego->peer_immut = os_memdup(params->immut_sched,
					     params->immut_sched_len);
		if (!nego->peer_immut) {
			nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
					    NAN_REASON_UNSPECIFIED_REASON);
			return -1;
		}
		nego->peer_immut_len = params->immut_sched_len;
	}

	status = nan_sched_nego_eval(nan, peer, params, &reason);
	wpa_printf(MSG_DEBUG,
		   "NAN: Schedule Request from " MACSTR ": status=%u reason=%u",
		   MAC2STR(peer->nmi_addr), status, reason);

	if (nan_sched_nego_send(nan, peer, NAN_SUBTYPE_SCHEDULE_RESPONSE,
				nego->dialog_token, status, reason)) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    NAN_REASON_UNSPECIFIED_REASON);
		return -1;
	}

	if (status == NAN_NDL_STATUS_REJECTED) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED, reason);
		return 0;
	}

	/* The proposal is applied once the peer has received an acceptance */
	nego->status = status;
	nego->state = NAN_SCHED_NEGO_RES_SENT;
	eloop_register_timeout(NAN_NDP_SETUP_TIMEOUT_LONG, 0,
			       nan_sched_nego_timeout, nan, peer);
	return 0;
}


/*
 * Check the Compliant or the Counter Proposal of a Schedule Response (Wi-Fi
 * Aware R5, Tables 17 and 18): the NDC of the NDL, the Immutable Schedule of
 * the local device in the availability of the peer on its channel, and the
 * QoS requirements of both devices and the Immutable Schedule of a counter
 * proposal met by the common schedule.
 */
static enum nan_reason
nan_sched_nego_check_resp(struct nan_data *nan, struct nan_peer *peer,
			  const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl = peer->ndl;
	struct nan_sched_nego *nego = &ndl->sched_nego;
	struct bitfield *common_bf;
	enum nan_ndl_ver verdict;
	enum nan_reason reason;

	if (params->status == NAN_NDL_STATUS_ACCEPTED &&
	    params->immut_sched_len)
		return NAN_REASON_INVALID_PARAMETERS;

	reason = nan_ndl_check_peer_avail(peer, params->ndc_sched,
					  params->ndc_sched_len,
					  params->immut_sched,
					  params->immut_sched_len);
	if (reason != NAN_REASON_RESERVED)
		return reason;

	if (!ether_addr_equal(params->ndc_id, ndl->ndc_id) ||
	    !nan_ndl_ndc_matches(nan, peer, &ndl->local_ndc,
				 ndl->local_ndc_map_id, params->ndc_sched,
				 params->ndc_sched_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Schedule Response without the NDC of the NDL");
		return NAN_REASON_NDL_UNACCEPTABLE;
	}

	if (nego->local_immut.len &&
	    !nan_ndl_peer_avail_covers(nan, peer, &nego->local_immut,
				       nego->local_immut_map_id))
		return NAN_REASON_IMMUTABLE_UNACCEPTABLE;

	common_bf = nan_peer_schedule_intersection(peer, &nan->sched);
	if (!common_bf)
		return NAN_REASON_NDL_UNACCEPTABLE;

	verdict = nan_ndl_match_immut_vs_common(peer, params->immut_sched,
						params->immut_sched_len,
						common_bf);
	if (verdict != NAN_NDL_VER_SCHED_IDENTICAL_OF_LOCAL &&
	    verdict != NAN_NDL_VER_SCHED_SUBSET_OF_LOCAL)
		reason = NAN_REASON_IMMUTABLE_UNACCEPTABLE;
	else if (!nan_ndl_qos_met(&nego->local_qos, common_bf) ||
		 !nan_ndl_qos_met(&nego->peer_qos, common_bf))
		reason = NAN_REASON_QOS_UNACCEPTABLE;

	bitfield_free(common_bf);
	return reason;
}


static int nan_sched_nego_rx_resp(struct nan_data *nan, struct nan_peer *peer,
				  const struct ndl_attr_params *params)
{
	struct nan_sched_nego *nego = &peer->ndl->sched_nego;
	enum nan_ndl_status status;
	enum nan_reason reason;

	/* The Response can be received before the TX status of the Request */
	if (nego->state != NAN_SCHED_NEGO_REQ_SENT ||
	    params->type != NAN_NDL_TYPE_RESPONSE ||
	    params->dialog_token != nego->dialog_token) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Unexpected Schedule Response - ignore");
		return 0;
	}

	if (params->status != NAN_NDL_STATUS_ACCEPTED &&
	    params->status != NAN_NDL_STATUS_CONTINUED) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    params->reason);
		return 0;
	}

	nego->peer_qos_present = params->qos_present;
	nego->peer_qos.min_slots = params->min_slots;
	nego->peer_qos.max_latency = params->max_latency;
	if (params->immut_sched_len) {
		nego->peer_immut = os_memdup(params->immut_sched,
					     params->immut_sched_len);
		if (!nego->peer_immut) {
			nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
					    NAN_REASON_UNSPECIFIED_REASON);
			return -1;
		}
		nego->peer_immut_len = params->immut_sched_len;
	}

	reason = nan_sched_nego_check_resp(nan, peer, params);
	wpa_printf(MSG_DEBUG, "NAN: Schedule Response from " MACSTR
		   ": status=%u reason=%u",
		   MAC2STR(peer->nmi_addr), params->status, reason);

	/*
	 * The Compliant Proposal takes effect without a Confirm. The responder
	 * completed the handshake when it sent it and the initiator cannot
	 * reject it (Wi-Fi Aware R5, 6.2.3.3), so terminate the NDL instead of
	 * keeping it with requirements different from those of the peer.
	 */
	if (params->status == NAN_NDL_STATUS_ACCEPTED) {
		if (reason != NAN_REASON_RESERVED) {
			wpa_printf(MSG_DEBUG,
				   "NAN: Compliant Schedule Response not acceptable - terminate the NDL with "
				   MACSTR, MAC2STR(peer->nmi_addr));
			/* Report first: terminating the NDPs frees the NDL */
			nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
					    reason);
			nan_peer_disconnect_all_ndps(nan, peer);
			return 0;
		}

		nan_sched_nego_apply(peer);
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_ACCEPTED,
				    NAN_REASON_RESERVED);
		return 0;
	}

	status = reason == NAN_REASON_RESERVED ? NAN_NDL_STATUS_ACCEPTED :
		NAN_NDL_STATUS_REJECTED;
	if (nan_sched_nego_send(nan, peer, NAN_SUBTYPE_SCHEDULE_CONFIRM,
				nego->dialog_token, status, reason)) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    NAN_REASON_UNSPECIFIED_REASON);
		return -1;
	}

	if (status == NAN_NDL_STATUS_REJECTED) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED, reason);
		return 0;
	}

	/* The counter proposal is applied once the peer has the Confirm */
	nego->state = NAN_SCHED_NEGO_CON_SENT;
	eloop_cancel_timeout(nan_sched_nego_timeout, nan, peer);
	eloop_register_timeout(NAN_NDP_SETUP_TIMEOUT_LONG, 0,
			       nan_sched_nego_timeout, nan, peer);
	return 0;
}


static int nan_sched_nego_rx_conf(struct nan_data *nan, struct nan_peer *peer,
				  const struct ndl_attr_params *params)
{
	struct nan_ndl *ndl = peer->ndl;
	struct nan_sched_nego *nego = &ndl->sched_nego;

	/* The Confirm can be received before the TX status of the Response */
	if ((nego->state != NAN_SCHED_NEGO_CON_WAIT &&
	     (nego->state != NAN_SCHED_NEGO_RES_SENT ||
	      nego->status != NAN_NDL_STATUS_CONTINUED)) ||
	    params->type != NAN_NDL_TYPE_CONFIRM ||
	    params->dialog_token != nego->dialog_token) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Unexpected Schedule Confirm - ignore");
		return 0;
	}

	if (params->status != NAN_NDL_STATUS_ACCEPTED) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    params->reason);
		return 0;
	}

	/* The NDC of the counter proposal, i.e., of the NDL (Table 19) */
	if (!ether_addr_equal(params->ndc_id, ndl->ndc_id) ||
	    !nan_ndl_ndc_matches(nan, peer, &ndl->local_ndc,
				 ndl->local_ndc_map_id, params->ndc_sched,
				 params->ndc_sched_len)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Schedule Confirm without the NDC of the NDL");
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_REJECTED,
				    NAN_REASON_NDL_UNACCEPTABLE);
		return 0;
	}

	nan_sched_nego_apply(peer);
	nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_ACCEPTED,
			    NAN_REASON_RESERVED);
	return 0;
}


/**
 * nan_sched_nego_rx - Handle a Schedule Request, Response or Confirm
 * @nan: NAN module context from nan_init()
 * @peer: The peer that sent the NAF
 * @msg: Parsed NAN Action frame
 * Returns: 0 on success, negative on failure
 */
int nan_sched_nego_rx(struct nan_data *nan, struct nan_peer *peer,
		      struct nan_msg *msg)
{
	struct ndl_attr_params params;

	/* Without an NDL, no Schedule Response can be built */
	if (!peer->ndl) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Schedule NAF from a peer without an NDL - ignore");
		return 0;
	}

	if (!msg->attrs.ndl || nan_ndl_parse_ndl_attr(msg, &params)) {
		wpa_printf(MSG_DEBUG,
			   "NAN: Schedule NAF without a valid NDL attribute");
		return -1;
	}

	switch (msg->oui_subtype) {
	case NAN_SUBTYPE_SCHEDULE_REQUEST:
		return nan_sched_nego_rx_req(nan, peer, msg, &params);
	case NAN_SUBTYPE_SCHEDULE_RESPONSE:
		return nan_sched_nego_rx_resp(nan, peer, &params);
	default:
		return nan_sched_nego_rx_conf(nan, peer, &params);
	}
}


/* The dialog token of the NDL attribute of a Schedule NAF */
static int nan_sched_nego_dialog_token(const struct ieee80211_mgmt *mgmt,
				       size_t len)
{
	struct nan_msg msg;
	int dialog_token = -1;

	if (nan_parse_naf(mgmt, len, &msg))
		return -1;

	if (msg.attrs.ndl &&
	    msg.attrs.ndl_len >= sizeof(struct ieee80211_ndl)) {
		const struct ieee80211_ndl *ndl =
			(const struct ieee80211_ndl *) msg.attrs.ndl;

		dialog_token = ndl->dialog_token;
	}

	nan_attrs_clear(&msg.attrs);
	return dialog_token;
}


/**
 * nan_sched_nego_tx_status - Handle the TX status of a Schedule NAF
 * @nan: NAN module context from nan_init()
 * @peer: The peer to which the NAF was sent
 * @mgmt: The transmitted NAF
 * @len: Length of @mgmt in octets
 * @acked: Whether the peer acknowledged the NAF
 */
void nan_sched_nego_tx_status(struct nan_data *nan, struct nan_peer *peer,
			      const struct ieee80211_mgmt *mgmt, size_t len,
			      bool acked)
{
	struct nan_sched_nego *nego;
	u8 subtype;

	if (!peer->ndl)
		return;

	nego = &peer->ndl->sched_nego;
	switch (nego->state) {
	case NAN_SCHED_NEGO_REQ_SENT:
		subtype = NAN_SUBTYPE_SCHEDULE_REQUEST;
		break;
	case NAN_SCHED_NEGO_CON_SENT:
		subtype = NAN_SUBTYPE_SCHEDULE_CONFIRM;
		break;
	case NAN_SCHED_NEGO_RES_SENT:
		subtype = NAN_SUBTYPE_SCHEDULE_RESPONSE;
		break;
	default:
		return;
	}

	/* The NAF of the handshake, not, e.g., a rejection of another one */
	if (mgmt->u.action.u.naf.subtype != subtype ||
	    nan_sched_nego_dialog_token(mgmt, len) != nego->dialog_token)
		return;

	if (!acked) {
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_TIMEOUT,
				    NAN_REASON_RESERVED);
		nan_peer_sched_nego_ended(nan, peer);
		return;
	}

	eloop_cancel_timeout(nan_sched_nego_timeout, nan, peer);

	if (nego->state == NAN_SCHED_NEGO_REQ_SENT) {
		/* Wait for the Response */
		eloop_register_timeout(NAN_NDP_SETUP_TIMEOUT_LONG, 0,
				       nan_sched_nego_timeout, nan, peer);
		return;
	}

	if (nego->state == NAN_SCHED_NEGO_CON_SENT ||
	    nego->status == NAN_NDL_STATUS_ACCEPTED) {
		nan_sched_nego_apply(peer);
		nan_sched_nego_done(nan, peer, NAN_SCHED_NEGO_ACCEPTED,
				    NAN_REASON_RESERVED);
		nan_peer_sched_nego_ended(nan, peer);
		return;
	}

	/* Wait for the Confirm of the counter proposal */
	nego->state = NAN_SCHED_NEGO_CON_WAIT;
	eloop_register_timeout(NAN_NDP_SETUP_TIMEOUT_LONG, 0,
			       nan_sched_nego_timeout, nan, peer);
}


/**
 * nan_sched_negotiate - Update the NDL schedule with an NDL Schedule Setup
 * Handshake
 * @nan: NAN module context from nan_init()
 * @peer_nmi: NMI address of a peer with an established NDL
 * @params: The proposal, with the local schedule as it is
 * Returns: 0 if the Schedule Request was sent, negative on failure
 *
 * The result is reported with the schedule_negotiation_done() callback.
 */
int nan_sched_negotiate(struct nan_data *nan, const u8 *peer_nmi,
			const struct nan_sched_nego_params *params)
{
	struct nan_sched_nego *nego;
	struct nan_peer *peer;
	struct nan_ndl *ndl;

	if (!nan || !params)
		return -1;

	peer = nan_get_peer(nan, peer_nmi);
	if (!peer || !peer->ndl || peer->ndl->state != NAN_NDL_STATE_DONE) {
		wpa_printf(MSG_INFO, "NAN: No established NDL with " MACSTR,
			   MAC2STR(peer_nmi));
		return -1;
	}

	ndl = peer->ndl;
	nego = &ndl->sched_nego;
	if (nego->state != NAN_SCHED_NEGO_IDLE || peer->ndp_setup.ndp ||
	    nan->sched_update_pending) {
		wpa_printf(MSG_INFO,
			   "NAN: Schedule setup with " MACSTR " in progress",
			   MAC2STR(peer_nmi));
		return -1;
	}

	if (nan_sched_nego_init_ndc(nan, peer))
		return -1;

	if ((params->immutable.len &&
	     !nan_ndl_local_chan(nan, &params->immutable,
				 params->immutable_map_id)) ||
	    (params->ndc.len &&
	     !nan_ndl_local_chan(nan, &params->ndc, params->ndc_map_id))) {
		wpa_printf(MSG_INFO,
			   "NAN: The proposal is not in the local schedule");
		return -1;
	}

	nego->initiator = true;
	nego->dialog_token = nan_get_next_dialog_token(nan);
	nego->local_qos = params->qos;
	os_memcpy(&nego->local_immut, &params->immutable,
		  sizeof(nego->local_immut));
	nego->local_immut_map_id = params->immutable_map_id;
	if (params->ndc.len) {
		os_memcpy(&nego->ndc, &params->ndc, sizeof(nego->ndc));
		nego->ndc_map_id = params->ndc_map_id;
	} else {
		os_memcpy(&nego->ndc, &ndl->local_ndc, sizeof(nego->ndc));
		nego->ndc_map_id = ndl->local_ndc_map_id;
	}

	if (nan_sched_nego_send(nan, peer, NAN_SUBTYPE_SCHEDULE_REQUEST,
				nego->dialog_token, NAN_NDL_STATUS_CONTINUED,
				NAN_REASON_RESERVED)) {
		os_memset(nego, 0, sizeof(*nego));
		return -1;
	}

	nego->state = NAN_SCHED_NEGO_REQ_SENT;
	eloop_register_timeout(NAN_NDP_SETUP_TIMEOUT_LONG, 0,
			       nan_sched_nego_timeout, nan, peer);
	return 0;
}
