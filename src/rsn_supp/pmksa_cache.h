/*
 * wpa_supplicant - WPA2/RSN PMKSA cache functions
 * Copyright (c) 2003-2009, 2011-2012, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef PMKSA_CACHE_SUPP_H
#define PMKSA_CACHE_SUPP_H

/**
 * struct rsn_pmksa_cache_entry_supp - PMKSA cache entry on Supplicant
 */
struct rsn_pmksa_cache_entry_supp {
	struct rsn_pmksa_cache_entry_supp *next;
	u8 pmkid[PMKID_LEN];
	u8 pmk[PMK_LEN_MAX];
	size_t pmk_len;
	u8 kck[WPA_KCK_MAX_LEN];
	size_t kck_len;
	os_time_t expiration;
	int akmp; /* WPA_KEY_MGMT_* */
	u8 aa[ETH_ALEN];
	u8 spa[ETH_ALEN];

	/*
	 * If FILS Cache Identifier is included (fils_cache_id_set), this PMKSA
	 * cache entry is applicable to all BSSs (any BSSID/aa[]) that
	 * advertise the same FILS Cache Identifier within the same ESS.
	 */
	u8 fils_cache_id[2];
	unsigned int fils_cache_id_set:1;
	unsigned int dpp_pfs:1;

	os_time_t reauth_time;

	/**
	 * network_ctx - Network configuration context
	 *
	 * This field is only used to match PMKSA cache entries to a specific
	 * network configuration (e.g., a specific SSID and security policy).
	 * This can be a pointer to the configuration entry, but PMKSA caching
	 * code does not dereference the value and this could be any kind of
	 * identifier.
	 */
	void *network_ctx;
	int opportunistic;
	bool external;

	/**
	 * This field is used to avoid duplicate pmksa_cache_reauth() calls for
	 * every 10 minutes during the periodic expiration check of the current
	 * PMKSA for SAE.
	 */
	bool sae_reauth_scheduled;
	u16 auth_alg;

	/**
	 * pmksa_caching_privacy - PMKSA caching privacy used with the AP
	 *
	 * This is set when PMKSA caching privacy (IEEE Std 802.11bi-2026,
	 * 12.16.7) was negotiated with the AP in the last association using
	 * this entry, i.e., the PMKID of this entry has been anonymized and is
	 * not bound to the MAC address that was used.
	 */
	bool pmksa_caching_privacy;
};

struct rsn_pmksa_cache_supp;

enum pmksa_free_reason {
	PMKSA_FREE,
	PMKSA_REPLACE,
	PMKSA_EXPIRE,
};

struct rsn_pmksa_cache_supp *
pmksa_cache_init(void (*free_cb)(struct rsn_pmksa_cache_entry_supp *entry,
				 void *ctx, enum pmksa_free_reason reason),
		 bool (*is_current_cb)(struct rsn_pmksa_cache_entry_supp *entry,
				       void *ctx),
		 void (*notify_cb)(struct rsn_pmksa_cache_entry_supp *entry,
				   void *ctx),
		 void *ctx, struct wpa_sm *sm);
void pmksa_cache_deinit(struct rsn_pmksa_cache_supp *pmksa);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_get(struct rsn_pmksa_cache_supp *pmksa, const u8 *aa, const u8 *spa,
		const u8 *pmkid, const void *network_ctx, int akmp);
int pmksa_cache_list(struct rsn_pmksa_cache_supp *pmksa, char *buf, size_t len);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_head(struct rsn_pmksa_cache_supp *pmksa);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_add(struct rsn_pmksa_cache_supp *pmksa,
		const u8 *pmk, size_t pmk_len,
		const u8 *pmkid, const u8 *kck, size_t kck_len,
		const u8 *aa, const u8 *spa, void *network_ctx, int akmp,
		const u8 *cache_id, u16 auth_alg, enum rsn_hash_alg hash);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_add_entry(struct rsn_pmksa_cache_supp *pmksa,
		      struct rsn_pmksa_cache_entry_supp *entry);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_clone_entry(struct rsn_pmksa_cache_supp *pmksa,
			const struct rsn_pmksa_cache_entry_supp *old_entry,
			const u8 *aa);
void pmksa_cache_derive_pmkid(const struct rsn_pmksa_cache_entry_supp *entry,
			      const u8 *aa, const u8 *spa, u8 *pmkid,
			      enum rsn_hash_alg hash);
struct rsn_pmksa_cache_entry_supp * pmksa_cache_get_current(struct wpa_sm *sm);
void pmksa_cache_clear_current(struct wpa_sm *sm);
int pmksa_cache_set_current(struct wpa_sm *sm, const u8 *pmkid,
			    const u8 *bssid, void *network_ctx,
			    int try_opportunistic, const u8 *fils_cache_id,
			    int akmp, bool associated);
struct rsn_pmksa_cache_entry_supp *
pmksa_cache_get_opportunistic(struct rsn_pmksa_cache_supp *pmksa,
			      void *network_ctx, const u8 *aa, int akmp);
void pmksa_cache_flush(struct rsn_pmksa_cache_supp *pmksa, void *network_ctx,
		       const u8 *pmk, size_t pmk_len, bool external_only,
		       const u8 *addr);
void pmksa_cache_update_spa(struct rsn_pmksa_cache_supp *pmksa,
			    void *network_ctx,
			    const u8 *spa, bool flush_others);
void pmksa_cache_remove(struct rsn_pmksa_cache_supp *pmksa,
			struct rsn_pmksa_cache_entry_supp *entry);
void pmksa_cache_update_pmkid(struct rsn_pmksa_cache_supp *pmksa,
			      struct rsn_pmksa_cache_entry_supp *entry,
			      const u8 *pmkid);
void pmksa_cache_reconfig(struct rsn_pmksa_cache_supp *pmksa);

#endif /* PMKSA_CACHE_SUPP_H */
