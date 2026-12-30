/*
 * hostapd - PMKSA cache for IEEE 802.11i RSN
 * Copyright (c) 2004-2008, 2012, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef PMKSA_CACHE_AUTH_H
#define PMKSA_CACHE_AUTH_H

#include "radius/radius.h"

/**
 * struct rsn_pmksa_cache_entry_auth - PMKSA cache entry on Authenticator
 */
struct rsn_pmksa_cache_entry_auth {
	struct rsn_pmksa_cache_entry_auth *next, *hnext;
	u8 pmkid[PMKID_LEN];
	u8 pmk[PMK_LEN_MAX];
	size_t pmk_len;
	u8 kck[WPA_KCK_MAX_LEN];
	size_t kck_len;
	os_time_t expiration;
	int akmp; /* WPA_KEY_MGMT_* */
	u8 spa[ETH_ALEN];

	u8 *dpp_pkhash; /* SHA256_MAC_LEN octet hash value of DPP Connector
			 * public key */
	u8 *identity;
	size_t identity_len;
	struct wpabuf *cui;
	struct radius_class_data radius_class;
	u8 eap_type_authsrv;
	struct vlan_description *vlan_desc;
	int sae_vlan_id;
	int opportunistic;

	u64 acct_multi_session_id;

	/*
	 * The entry was added before the Supplicant address was known. It can
	 * be matched by PMKID alone and is then bound to the Supplicant address
	 * that referenced the entry by the PMKID.
	 */
	bool pmkid_only;
#ifdef CONFIG_IEEE80211BE
	/**
	 * This field is used to identify whether the entry is from ml_pmksa or
	 * pmksa.
	 */
	bool is_ml;
#endif /* CONFIG_IEEE80211BE */
};

struct rsn_pmksa_cache_auth;
struct radius_das_attrs;

struct rsn_pmksa_cache_auth *
pmksa_cache_auth_init(void (*free_cb)(struct rsn_pmksa_cache_entry_auth *entry,
				      void *ctx), void *ctx);
void pmksa_cache_auth_deinit(struct rsn_pmksa_cache_auth *pmksa);
void pmksa_cache_auth_set_ctx(struct rsn_pmksa_cache_auth *cache, void *ctx);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_auth_get(struct rsn_pmksa_cache_auth *pmksa,
		     const u8 *spa, const u8 *pmkid);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_auth_get_pmkid_only(struct rsn_pmksa_cache_auth *pmksa,
				const u8 *spa, const u8 *pmkid);
struct rsn_pmksa_cache_entry_auth * pmksa_cache_get_okc(
	struct rsn_pmksa_cache_auth *pmksa, const u8 *spa, const u8 *aa,
	const u8 *pmkid);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_auth_add(struct rsn_pmksa_cache_auth *pmksa,
		     const u8 *pmk, size_t pmk_len, const u8 *pmkid,
		     const u8 *kck, size_t kck_len,
		     const u8 *aa, const u8 *spa, int session_timeout,
		     struct eapol_state_machine *eapol, int akmp,
		     enum rsn_hash_alg hash);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_auth_create_entry(const u8 *pmk, size_t pmk_len, const u8 *pmkid,
			      const u8 *kck, size_t kck_len, const u8 *aa,
			      const u8 *spa, int session_timeout,
			      struct eapol_state_machine *eapol, int akmp,
			      enum rsn_hash_alg hash);
int pmksa_cache_auth_add_entry(struct rsn_pmksa_cache_auth *pmksa,
			       struct rsn_pmksa_cache_entry_auth *entry);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_add_okc(struct rsn_pmksa_cache_auth *pmksa,
		    const struct rsn_pmksa_cache_entry_auth *old_entry,
		    const u8 *aa, const u8 *pmkid);
void pmksa_cache_to_eapol_data(struct hostapd_data *hapd,
			       struct rsn_pmksa_cache_entry_auth *entry,
			       struct eapol_state_machine *eapol);
void pmksa_cache_free_entry(struct rsn_pmksa_cache_auth *pmksa,
			    struct rsn_pmksa_cache_entry_auth *entry);
int pmksa_cache_auth_radius_das_disconnect(struct rsn_pmksa_cache_auth *pmksa,
					   struct radius_das_attrs *attr);
int pmksa_cache_auth_list(struct rsn_pmksa_cache_auth *pmksa, char *buf,
			  size_t len, int *index);
void pmksa_cache_auth_flush(struct rsn_pmksa_cache_auth *pmksa);
int pmksa_cache_auth_list_mesh(struct rsn_pmksa_cache_auth *pmksa,
			       const u8 *addr, char *buf, size_t len);
void pmksa_cache_from_eapol_data(struct rsn_pmksa_cache_entry_auth *entry,
				 struct eapol_state_machine *eapol);
struct rsn_pmksa_cache_entry_auth *
pmksa_cache_auth_clone_entry(const struct rsn_pmksa_cache_entry_auth *entry,
			     struct eapol_state_machine *eapol);

#endif /* PMKSA_CACHE_AUTH_H */
