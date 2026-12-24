/*
 * RADIUS authentication server
 * Copyright (c) 2005-2009, 2011-2019, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"
#include <net/if.h>
#ifdef CONFIG_RADIUS_TLS
#include <fcntl.h>
#include <netinet/tcp.h>
#endif /* CONFIG_RADIUS_TLS */
#ifdef CONFIG_SQLITE
#include <sqlite3.h>
#endif /* CONFIG_SQLITE */

#include "common.h"
#include "common/ieee802_11_defs.h"
#include "radius.h"
#include "eloop.h"
#include "eap_server/eap.h"
#include "crypto/tls.h"
#include "radius_server.h"

/**
 * RADIUS_SESSION_TIMEOUT - Session timeout in seconds
 */
#define RADIUS_SESSION_TIMEOUT 60

/**
 * RADIUS_SESSION_MAINTAIN - Completed session expiration timeout in seconds
 */
#define RADIUS_SESSION_MAINTAIN 5

/**
 * RADIUS_MAX_SESSION - Maximum number of active sessions
 */
#define RADIUS_MAX_SESSION 1000

#ifdef CONFIG_RADIUS_TLS

/**
 * RADIUS_TLS_MAX_CONN - Maximum number of concurrent RADIUS/TLS connections
 */
#define RADIUS_TLS_MAX_CONN 256

/**
 * RADIUS_TLS_HANDSHAKE_TIMEOUT - Maximum time for TLS handshake in seconds
 */
#define RADIUS_TLS_HANDSHAKE_TIMEOUT 10

/**
 * RADIUS_TLS_SHARED_SECRET - Fixed shared secret for RADIUS/TLS (RFC 6614, 2.3)
 */
#define RADIUS_TLS_SHARED_SECRET "radsec"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif /* MSG_NOSIGNAL */

#endif /* CONFIG_RADIUS_TLS */

static const struct eapol_callbacks radius_server_eapol_cb;

struct radius_client;
struct radius_server_data;
struct radius_server_tls_conn;

/**
 * struct radius_server_counters - RADIUS server statistics counters
 */
struct radius_server_counters {
	u32 access_requests;
	u32 invalid_requests;
	u32 dup_access_requests;
	u32 access_accepts;
	u32 access_rejects;
	u32 access_challenges;
	u32 malformed_access_requests;
	u32 bad_authenticators;
	u32 packets_dropped;
	u32 unknown_types;

	u32 acct_requests;
	u32 invalid_acct_requests;
	u32 acct_responses;
	u32 malformed_acct_requests;
	u32 acct_bad_authenticators;
	u32 unknown_acct_types;
};

/**
 * struct radius_server_src - Source of a received RADIUS message
 *
 * This includes the information that is needed to protect and send a response.
 */
struct radius_server_src {
	struct radius_client *client;
	const u8 *shared_secret;
	size_t shared_secret_len;

	int sock; /* Socket for sending the response */
	union {
		struct sockaddr_storage ss;
		struct sockaddr_in sin;
#ifdef CONFIG_IPV6
		struct sockaddr_in6 sin6;
#endif /* CONFIG_IPV6 */
	} addr;
	socklen_t addrlen;
	char addr_txt[50];
	int port;

#ifdef CONFIG_RADIUS_TLS
	/* RADIUS/TLS connection or %NULL if RADIUS/UDP is used */
	struct radius_server_tls_conn *tls_conn;
#endif /* CONFIG_RADIUS_TLS */
};

/**
 * struct radius_session - Internal RADIUS server data for a session
 */
struct radius_session {
	struct radius_session *next;
	struct radius_client *client;
	struct radius_server_data *server;
	unsigned int sess_id;
	struct eap_sm *eap;
	struct eap_eapol_interface *eap_if;
	char *username; /* from User-Name attribute */
	char *nas_ip;
	u8 mac_addr[ETH_ALEN]; /* from Calling-Station-Id attribute */

	struct radius_msg *last_msg;
	struct radius_server_src last_msg_src; /* valid if last_msg is set */
	int last_from_port;
	u8 last_identifier;
	struct radius_msg *last_reply;
	u8 last_authenticator[16];

	unsigned int macacl:1;
	unsigned int t_c_filtering:1;

	struct hostapd_radius_attr *accept_attr;

	u32 t_c_timestamp; /* Last read T&C timestamp from user DB */
};

/**
 * struct radius_client - Internal RADIUS server data for a client
 */
struct radius_client {
	struct radius_client *next;
	struct in_addr addr;
	struct in_addr mask;
#ifdef CONFIG_IPV6
	struct in6_addr addr6;
	struct in6_addr mask6;
#endif /* CONFIG_IPV6 */
	char *shared_secret;
	int shared_secret_len;
	struct radius_session *sessions;
	struct radius_server_counters counters;

	u8 next_dac_identifier;
	struct radius_msg *pending_dac_coa_req;
	u8 pending_dac_coa_id;
	u8 pending_dac_coa_addr[ETH_ALEN];
	struct radius_msg *pending_dac_disconnect_req;
	u8 pending_dac_disconnect_id;
	u8 pending_dac_disconnect_addr[ETH_ALEN];
};

#ifdef CONFIG_RADIUS_TLS
/**
 * struct radius_server_tls_conn - RADIUS/TLS connection from a client
 */
struct radius_server_tls_conn {
	struct dl_list list; /* struct radius_server_data::tls_conns */
	struct radius_server_data *data;
	struct radius_server_src src;
	struct tls_connection *tls;
	bool established; /* TLS handshake completed */
	bool closing; /* waiting for radius_server_tls_close_timeout() */
	struct wpabuf *rx; /* decrypted data not yet processed */
	struct wpabuf *tx; /* encrypted data waiting for room in the socket */
};
#endif /* CONFIG_RADIUS_TLS */

/**
 * struct radius_server_data - Internal RADIUS server data
 */
struct radius_server_data {
	/**
	 * auth_sock - Socket for RADIUS authentication messages
	 */
	int auth_sock;

	/**
	 * acct_sock - Socket for RADIUS accounting messages
	 */
	int acct_sock;

#ifdef CONFIG_RADIUS_TLS
	/**
	 * tls_sock - Listening socket for RADIUS/TLS connections
	 */
	int tls_sock;

	/**
	 * tls_ctx - TLS context for RADIUS/TLS connections
	 */
	void *tls_ctx;

	/**
	 * tls_conns - Open RADIUS/TLS connections
	 */
	struct dl_list tls_conns; /* struct radius_server_tls_conn */
#endif /* CONFIG_RADIUS_TLS */

	/**
	 * clients - List of authorized RADIUS clients
	 */
	struct radius_client *clients;

	/**
	 * next_sess_id - Next session identifier
	 */
	unsigned int next_sess_id;

	/**
	 * conf_ctx - Context pointer for callbacks
	 *
	 * This is used as the ctx argument in get_eap_user() and acct_req_cb()
	 * calls.
	 */
	void *conf_ctx;

	/**
	 * num_sess - Number of active sessions
	 */
	int num_sess;

	const char *erp_domain;

	struct dl_list erp_keys; /* struct eap_server_erp_key */

	/**
	 * ipv6 - Whether to enable IPv6 support in the RADIUS server
	 */
	int ipv6;

	/**
	 * start_time - Timestamp of server start
	 */
	struct os_reltime start_time;

	/**
	 * counters - Statistics counters for server operations
	 *
	 * These counters are the sum over all clients.
	 */
	struct radius_server_counters counters;

	/**
	 * get_eap_user - Callback for fetching EAP user information
	 * @ctx: Context data from conf_ctx
	 * @identity: User identity
	 * @identity_len: identity buffer length in octets
	 * @phase2: Whether this is for Phase 2 identity
	 * @user: Data structure for filling in the user information
	 * Returns: 0 on success, -1 on failure
	 *
	 * This is used to fetch information from user database. The callback
	 * will fill in information about allowed EAP methods and the user
	 * password. The password field will be an allocated copy of the
	 * password data and RADIUS server will free it after use.
	 */
	int (*get_eap_user)(void *ctx, const u8 *identity, size_t identity_len,
			    int phase2, struct eap_user *user);

	/**
	 * acct_req_cb - Callback for processing received RADIUS accounting
	 * requests
	 * @ctx: Context data from conf_ctx
	 * @msg: Received RADIUS accounting request
	 * @status_type: Status type from the message (parsed Acct-Status-Type
	 * attribute)
	 * Returns: 0 on success, -1 on failure
	 *
	 * This can be used to log accounting information into file, database,
	 * syslog server, etc.
	 * Callback should not modify the message.
	 * If 0 is returned, response is automatically created. Otherwise,
	 * no response is created.
	 *
	 * acct_req_cb can be set to null to omit any custom processing of
	 * account requests. Statistics counters will be incremented in any
	 * case.
	 */
	int (*acct_req_cb)(void *ctx, struct radius_msg *msg, u32 status_type);

	/**
	 * eap_req_id_text - Optional data for EAP-Request/Identity
	 *
	 * This can be used to configure an optional, displayable message that
	 * will be sent in EAP-Request/Identity. This string can contain an
	 * ASCII-0 character (nul) to separate network infromation per RFC
	 * 4284. The actual string length is explicit provided in
	 * eap_req_id_text_len since nul character will not be used as a string
	 * terminator.
	 */
	char *eap_req_id_text;

	/**
	 * eap_req_id_text_len - Length of eap_req_id_text buffer in octets
	 */
	size_t eap_req_id_text_len;

#ifdef CONFIG_RADIUS_TEST
	char *dump_msk_file;
#endif /* CONFIG_RADIUS_TEST */

	char *t_c_server_url;

#ifdef CONFIG_SQLITE
	sqlite3 *db;
#endif /* CONFIG_SQLITE */

	const struct eap_config *eap_cfg;
};


#define RADIUS_DEBUG(args...) \
wpa_printf(MSG_DEBUG, "RADIUS SRV: " args)
#define RADIUS_ERROR(args...) \
wpa_printf(MSG_ERROR, "RADIUS SRV: " args)
#define RADIUS_DUMP(args...) \
wpa_hexdump(MSG_MSGDUMP, "RADIUS SRV: " args)
#define RADIUS_DUMP_ASCII(args...) \
wpa_hexdump_ascii(MSG_MSGDUMP, "RADIUS SRV: " args)


static void radius_server_session_timeout(void *eloop_ctx, void *timeout_ctx);
static void radius_server_session_remove_timeout(void *eloop_ctx,
						 void *timeout_ctx);

void srv_log(struct radius_session *sess, const char *fmt, ...)
PRINTF_FORMAT(2, 3);

void srv_log(struct radius_session *sess, const char *fmt, ...)
{
	va_list ap;
	char *buf;
	int buflen;

	va_start(ap, fmt);
	buflen = vsnprintf(NULL, 0, fmt, ap) + 1;
	va_end(ap);

	buf = os_malloc(buflen);
	if (buf == NULL)
		return;
	va_start(ap, fmt);
	vsnprintf(buf, buflen, fmt, ap);
	va_end(ap);

	RADIUS_DEBUG("[0x%x %s] %s", sess->sess_id, sess->nas_ip, buf);

#ifdef CONFIG_SQLITE
	if (sess->server->db) {
		char *sql;
		sql = sqlite3_mprintf("INSERT INTO authlog"
				      "(timestamp,session,nas_ip,username,note)"
				      " VALUES ("
				      "strftime('%%Y-%%m-%%d %%H:%%M:%%f',"
				      "'now'),%u,%Q,%Q,%Q)",
				      sess->sess_id, sess->nas_ip,
				      sess->username, buf);
		if (sql) {
			if (sqlite3_exec(sess->server->db, sql, NULL, NULL,
					 NULL) != SQLITE_OK) {
				RADIUS_ERROR("Failed to add authlog entry into sqlite database: %s",
					     sqlite3_errmsg(sess->server->db));
			}
			sqlite3_free(sql);
		}
	}
#endif /* CONFIG_SQLITE */

	os_free(buf);
}


static struct radius_client *
radius_server_get_client(struct radius_server_data *data, struct in_addr *addr,
			 int ipv6)
{
	struct radius_client *client = data->clients;

	while (client) {
#ifdef CONFIG_IPV6
		if (ipv6) {
			struct in6_addr *addr6;
			int i;

			addr6 = (struct in6_addr *) addr;
			for (i = 0; i < 16; i++) {
				if ((addr6->s6_addr[i] &
				     client->mask6.s6_addr[i]) !=
				    (client->addr6.s6_addr[i] &
				     client->mask6.s6_addr[i])) {
					i = 17;
					break;
				}
			}
			if (i == 16) {
				break;
			}
		}
#endif /* CONFIG_IPV6 */
		if (!ipv6 && (client->addr.s_addr & client->mask.s_addr) ==
		    (addr->s_addr & client->mask.s_addr)) {
			break;
		}

		client = client->next;
	}

	return client;
}


static struct radius_session *
radius_server_get_session(struct radius_client *client, unsigned int sess_id)
{
	struct radius_session *sess = client->sessions;

	while (sess) {
		if (sess->sess_id == sess_id) {
			break;
		}
		sess = sess->next;
	}

	return sess;
}


static void radius_server_free_attr(struct hostapd_radius_attr *attr)
{
	struct hostapd_radius_attr *prev;

	while (attr) {
		prev = attr;
		attr = attr->next;
		wpabuf_free(prev->val);
		os_free(prev);
	}
}


static int radius_server_copy_attr(struct hostapd_radius_attr **dst,
				   const struct hostapd_radius_attr *src)
{
	struct hostapd_radius_attr *attr;

	for (; src; src = src->next) {
		attr = os_zalloc(sizeof(*attr));
		if (!attr)
			return -1;
		*dst = attr;
		dst = &attr->next;
		attr->type = src->type;
		attr->val = wpabuf_dup(src->val);
		if (!attr->val)
			return -1;
	}

	return 0;
}


static void radius_server_session_free(struct radius_server_data *data,
				       struct radius_session *sess)
{
	eloop_cancel_timeout(radius_server_session_timeout, data, sess);
	eloop_cancel_timeout(radius_server_session_remove_timeout, data, sess);
	eap_server_sm_deinit(sess->eap);
	radius_msg_free(sess->last_msg);
	radius_msg_free(sess->last_reply);
	os_free(sess->username);
	os_free(sess->nas_ip);
	radius_server_free_attr(sess->accept_attr);
	os_free(sess);
	if (data)
		data->num_sess--;
}


static void radius_server_session_remove(struct radius_server_data *data,
					 struct radius_session *sess)
{
	struct radius_client *client = sess->client;
	struct radius_session *session, *prev;

	eloop_cancel_timeout(radius_server_session_remove_timeout, data, sess);

	prev = NULL;
	session = client->sessions;
	while (session) {
		if (session == sess) {
			if (prev == NULL) {
				client->sessions = sess->next;
			} else {
				prev->next = sess->next;
			}
			radius_server_session_free(data, sess);
			break;
		}
		prev = session;
		session = session->next;
	}
}


static void radius_server_session_remove_timeout(void *eloop_ctx,
						 void *timeout_ctx)
{
	struct radius_server_data *data = eloop_ctx;
	struct radius_session *sess = timeout_ctx;
	RADIUS_DEBUG("Removing completed session 0x%x", sess->sess_id);
	radius_server_session_remove(data, sess);
}


static void radius_server_session_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct radius_server_data *data = eloop_ctx;
	struct radius_session *sess = timeout_ctx;

	RADIUS_DEBUG("Timing out authentication session 0x%x", sess->sess_id);
	radius_server_session_remove(data, sess);
}


static struct radius_session *
radius_server_new_session(struct radius_server_data *data,
			  struct radius_client *client)
{
	struct radius_session *sess;

	if (data->num_sess >= RADIUS_MAX_SESSION) {
		RADIUS_DEBUG("Maximum number of existing session - no room "
			     "for a new session");
		return NULL;
	}

	sess = os_zalloc(sizeof(*sess));
	if (sess == NULL)
		return NULL;

	sess->server = data;
	sess->client = client;
	sess->sess_id = data->next_sess_id++;
	sess->next = client->sessions;
	client->sessions = sess;
	eloop_register_timeout(RADIUS_SESSION_TIMEOUT, 0,
			       radius_server_session_timeout, data, sess);
	data->num_sess++;
	return sess;
}


#ifdef CONFIG_TESTING_OPTIONS
static void radius_server_testing_options_tls(struct radius_session *sess,
					      const char *tls,
					      struct eap_session_data *eap_conf)
{
	int test = atoi(tls);

	switch (test) {
	case 1:
		srv_log(sess, "TLS test - break VerifyData");
		eap_conf->tls_test_flags = TLS_BREAK_VERIFY_DATA;
		break;
	case 2:
		srv_log(sess, "TLS test - break ServerKeyExchange ServerParams hash");
		eap_conf->tls_test_flags = TLS_BREAK_SRV_KEY_X_HASH;
		break;
	case 3:
		srv_log(sess, "TLS test - break ServerKeyExchange ServerParams Signature");
		eap_conf->tls_test_flags = TLS_BREAK_SRV_KEY_X_SIGNATURE;
		break;
	case 4:
		srv_log(sess, "TLS test - RSA-DHE using a short 511-bit prime");
		eap_conf->tls_test_flags = TLS_DHE_PRIME_511B;
		break;
	case 5:
		srv_log(sess, "TLS test - RSA-DHE using a short 767-bit prime");
		eap_conf->tls_test_flags = TLS_DHE_PRIME_767B;
		break;
	case 6:
		srv_log(sess, "TLS test - RSA-DHE using a bogus 15 \"prime\"");
		eap_conf->tls_test_flags = TLS_DHE_PRIME_15;
		break;
	case 7:
		srv_log(sess, "TLS test - RSA-DHE using a short 58-bit prime in long container");
		eap_conf->tls_test_flags = TLS_DHE_PRIME_58B;
		break;
	case 8:
		srv_log(sess, "TLS test - RSA-DHE using a non-prime");
		eap_conf->tls_test_flags = TLS_DHE_NON_PRIME;
		break;
	default:
		srv_log(sess, "Unrecognized TLS test");
		break;
	}
}
#endif /* CONFIG_TESTING_OPTIONS */

static void radius_server_testing_options(struct radius_session *sess,
					  struct eap_session_data *eap_conf)
{
#ifdef CONFIG_TESTING_OPTIONS
	const char *pos;

	pos = os_strstr(sess->username, "@test-");
	if (pos == NULL)
		return;
	pos += 6;
	if (os_strncmp(pos, "tls-", 4) == 0)
		radius_server_testing_options_tls(sess, pos + 4, eap_conf);
	else
		srv_log(sess, "Unrecognized test: %s", pos);
#endif /* CONFIG_TESTING_OPTIONS */
}


#ifdef CONFIG_ERP
static struct eap_server_erp_key *
radius_server_erp_find_key(struct radius_server_data *data, const char *keyname)
{
	struct eap_server_erp_key *erp;

	dl_list_for_each(erp, &data->erp_keys, struct eap_server_erp_key,
			 list) {
		if (os_strcmp(erp->keyname_nai, keyname) == 0)
			return erp;
	}

	return NULL;
}
#endif /* CONFIG_ERP */


static struct radius_session *
radius_server_get_new_session(struct radius_server_data *data,
			      struct radius_client *client,
			      struct radius_msg *msg, const char *from_addr)
{
	u8 *user, *id;
	size_t user_len, id_len;
	int res;
	struct radius_session *sess;
	struct eap_session_data eap_sess;
	struct eap_user *tmp;

	RADIUS_DEBUG("Creating a new session");

	if (radius_msg_get_attr_ptr(msg, RADIUS_ATTR_USER_NAME, &user,
				    &user_len, NULL) < 0) {
		RADIUS_DEBUG("Could not get User-Name");
		return NULL;
	}
	RADIUS_DUMP_ASCII("User-Name", user, user_len);

	tmp = os_zalloc(sizeof(*tmp));
	if (!tmp)
		return NULL;

	res = data->get_eap_user(data->conf_ctx, user, user_len, 0, tmp);
#ifdef CONFIG_ERP
	if (res != 0 && data->eap_cfg->erp) {
		char *username;

		username = os_zalloc(user_len + 1);
		if (username) {
			os_memcpy(username, user, user_len);
			if (radius_server_erp_find_key(data, username))
				res = 0;
			os_free(username);
		}
	}
#endif /* CONFIG_ERP */
	if (res != 0) {
		RADIUS_DEBUG("User-Name not found from user database");
		eap_user_free(tmp);
		return NULL;
	}

	RADIUS_DEBUG("Matching user entry found");
	sess = radius_server_new_session(data, client);
	if (sess == NULL) {
		RADIUS_DEBUG("Failed to create a new session");
		eap_user_free(tmp);
		return NULL;
	}
	/* The user entry is freed on configuration reload, so need to have a
	 * copy of the attributes for the duration of the session. */
	res = radius_server_copy_attr(&sess->accept_attr, tmp->accept_attr);
	sess->macacl = tmp->macacl;
	eap_user_free(tmp);
	if (res < 0) {
		radius_server_session_remove(data, sess);
		return NULL;
	}

	sess->username = os_malloc(user_len * 4 + 1);
	if (sess->username == NULL) {
		radius_server_session_remove(data, sess);
		return NULL;
	}
	printf_encode(sess->username, user_len * 4 + 1, user, user_len);

	sess->nas_ip = os_strdup(from_addr);
	if (sess->nas_ip == NULL) {
		radius_server_session_remove(data, sess);
		return NULL;
	}

	if (radius_msg_get_attr_ptr(msg, RADIUS_ATTR_CALLING_STATION_ID, &id,
				    &id_len, NULL) == 0) {
		char buf[3 * ETH_ALEN];

		os_memset(buf, 0, sizeof(buf));
		if (id_len >= sizeof(buf))
			id_len = sizeof(buf) - 1;
		os_memcpy(buf, id, id_len);
		if (hwaddr_aton2(buf, sess->mac_addr) < 0)
			os_memset(sess->mac_addr, 0, ETH_ALEN);
		else
			RADIUS_DEBUG("Calling-Station-Id: " MACSTR,
				     MAC2STR(sess->mac_addr));
	}

	srv_log(sess, "New session created");

	os_memset(&eap_sess, 0, sizeof(eap_sess));
	radius_server_testing_options(sess, &eap_sess);
	sess->eap = eap_server_sm_init(sess, &radius_server_eapol_cb,
				       data->eap_cfg, &eap_sess);
	if (sess->eap == NULL) {
		RADIUS_DEBUG("Failed to initialize EAP state machine for the "
			     "new session");
		radius_server_session_remove(data, sess);
		return NULL;
	}
	sess->eap_if = eap_get_interface(sess->eap);
	sess->eap_if->eapRestart = true;
	sess->eap_if->portEnabled = true;

	RADIUS_DEBUG("New session 0x%x initialized", sess->sess_id);

	return sess;
}


#ifdef CONFIG_HS20
static void radius_srv_hs20_t_c_pending(struct radius_session *sess)
{
#ifdef CONFIG_SQLITE
	char *sql;
	char addr[3 * ETH_ALEN], *id_str;
	const u8 *id;
	size_t id_len;

	if (!sess->server->db || !sess->eap ||
	    is_zero_ether_addr(sess->mac_addr))
		return;

	os_snprintf(addr, sizeof(addr), MACSTR, MAC2STR(sess->mac_addr));

	id = eap_get_identity(sess->eap, &id_len);
	if (!id)
		return;
	id_str = os_malloc(id_len + 1);
	if (!id_str)
		return;
	os_memcpy(id_str, id, id_len);
	id_str[id_len] = '\0';

	sql = sqlite3_mprintf("INSERT OR REPLACE INTO pending_tc (mac_addr,identity) VALUES (%Q,%Q)",
			      addr, id_str);
	os_free(id_str);
	if (!sql)
		return;

	if (sqlite3_exec(sess->server->db, sql, NULL, NULL, NULL) !=
	    SQLITE_OK) {
		RADIUS_ERROR("Failed to add pending_tc entry into sqlite database: %s",
			     sqlite3_errmsg(sess->server->db));
	}
	sqlite3_free(sql);
#endif /* CONFIG_SQLITE */
}
#endif /* CONFIG_HS20 */


static void radius_server_add_session(struct radius_session *sess)
{
#ifdef CONFIG_SQLITE
	char *sql;
	char addr_txt[ETH_ALEN * 3];
	struct os_time now;

	if (!sess->server->db)
		return;


	os_snprintf(addr_txt, sizeof(addr_txt), MACSTR,
		    MAC2STR(sess->mac_addr));

	os_get_time(&now);
	sql = sqlite3_mprintf("INSERT OR REPLACE INTO current_sessions(mac_addr,identity,start_time,nas,hs20_t_c_filtering) VALUES (%Q,%Q,%d,%Q,%u)",
			      addr_txt, sess->username, now.sec,
			      sess->nas_ip, sess->t_c_filtering);
	if (sql) {
			if (sqlite3_exec(sess->server->db, sql, NULL, NULL,
					 NULL) != SQLITE_OK) {
				RADIUS_ERROR("Failed to add current_sessions entry into sqlite database: %s",
					     sqlite3_errmsg(sess->server->db));
			}
			sqlite3_free(sql);
	}
#endif /* CONFIG_SQLITE */
}


static void db_update_last_msk(struct radius_session *sess, const char *msk)
{
#ifdef CONFIG_RADIUS_TEST
#ifdef CONFIG_SQLITE
	char *sql = NULL;
	char *id_str = NULL;
	const u8 *id;
	size_t id_len;
	const char *serial_num;

	if (!sess->server->db)
		return;

	serial_num = eap_get_serial_num(sess->eap);
	if (serial_num) {
		id_len = 5 + os_strlen(serial_num) + 1;
		id_str = os_malloc(id_len);
		if (!id_str)
			return;
		os_snprintf(id_str, id_len, "cert-%s", serial_num);
	} else {
		id = eap_get_identity(sess->eap, &id_len);
		if (!id)
			return;
		id_str = os_malloc(id_len + 1);
		if (!id_str)
			return;
		os_memcpy(id_str, id, id_len);
		id_str[id_len] = '\0';
	}

	sql = sqlite3_mprintf("UPDATE users SET last_msk=%Q WHERE identity=%Q",
			      msk, id_str);
	os_free(id_str);
	if (!sql)
		return;

	if (sqlite3_exec(sess->server->db, sql, NULL, NULL, NULL) !=
	    SQLITE_OK) {
		RADIUS_DEBUG("Failed to update last_msk: %s",
			     sqlite3_errmsg(sess->server->db));
	}
	sqlite3_free(sql);
#endif /* CONFIG_SQLITE */
#endif /* CONFIG_RADIUS_TEST */
}


#ifdef CONFIG_RADIUS_TLS
static int radius_server_tls_send(struct radius_server_tls_conn *conn,
				  const struct wpabuf *buf);
static void
radius_server_tls_schedule_close(struct radius_server_tls_conn *conn);
#endif /* CONFIG_RADIUS_TLS */


static int radius_server_send(const struct radius_server_src *src,
			      struct radius_msg *msg)
{
	struct wpabuf *buf = radius_msg_get_buf(msg);

#ifdef CONFIG_RADIUS_TLS
	if (src->tls_conn)
		return radius_server_tls_send(src->tls_conn, buf);
#endif /* CONFIG_RADIUS_TLS */

	if (sendto(src->sock, wpabuf_head(buf), wpabuf_len(buf), 0,
		   (const struct sockaddr *) &src->addr, src->addrlen) < 0) {
		wpa_printf(MSG_INFO, "sendto[RADIUS SRV]: %s", strerror(errno));
		return -1;
	}

	return 0;
}


/*
 * RFC 6613, 2.6.4: A connection needs to be closed when a message that would be
 * silently discarded with RADIUS/UDP due to failed validation is received.
 */
static void radius_server_invalid_msg(const struct radius_server_src *src)
{
#ifdef CONFIG_RADIUS_TLS
	if (src->tls_conn)
		radius_server_tls_schedule_close(src->tls_conn);
#endif /* CONFIG_RADIUS_TLS */
}


static struct radius_msg *
radius_server_encapsulate_eap(struct radius_server_data *data,
			      const struct radius_server_src *src,
			      struct radius_session *sess,
			      struct radius_msg *request)
{
	struct radius_msg *msg;
	int code;
	unsigned int sess_id;
	struct radius_hdr *hdr = radius_msg_get_hdr(request);
	u16 reason = WLAN_REASON_IEEE_802_1X_AUTH_FAILED;

	if (sess->eap_if->eapFail) {
		sess->eap_if->eapFail = false;
		code = RADIUS_CODE_ACCESS_REJECT;
	} else if (sess->eap_if->eapSuccess) {
		sess->eap_if->eapSuccess = false;
		code = RADIUS_CODE_ACCESS_ACCEPT;
	} else {
		sess->eap_if->eapReq = false;
		code = RADIUS_CODE_ACCESS_CHALLENGE;
	}

	msg = radius_msg_new(code, hdr->identifier);
	if (msg == NULL) {
		RADIUS_DEBUG("Failed to allocate reply message");
		return NULL;
	}

	if (!radius_msg_add_msg_auth(msg)) {
		radius_msg_free(msg);
		return NULL;
	}

	sess_id = htonl(sess->sess_id);
	if (code == RADIUS_CODE_ACCESS_CHALLENGE &&
	    !radius_msg_add_attr(msg, RADIUS_ATTR_STATE,
				 (u8 *) &sess_id, sizeof(sess_id))) {
		RADIUS_DEBUG("Failed to add State attribute");
	}

	if (sess->eap_if->eapReqData &&
	    !radius_msg_add_eap(msg, wpabuf_head(sess->eap_if->eapReqData),
				wpabuf_len(sess->eap_if->eapReqData))) {
		RADIUS_DEBUG("Failed to add EAP-Message attribute");
	}

	if (code == RADIUS_CODE_ACCESS_ACCEPT && sess->eap_if->eapKeyData) {
		int len;
#ifdef CONFIG_RADIUS_TEST
		char buf[2 * 64 + 1];

		len = sess->eap_if->eapKeyDataLen;
		if (len > 64)
			len = 64;
		len = wpa_snprintf_hex(buf, sizeof(buf),
				       sess->eap_if->eapKeyData, len);
		buf[len] = '\0';

		if (data->dump_msk_file) {
			FILE *f;

			f = fopen(data->dump_msk_file, "a");
			if (f) {
				len = sess->eap_if->eapKeyDataLen;
				if (len > 64)
					len = 64;
				len = wpa_snprintf_hex(
					buf, sizeof(buf),
					sess->eap_if->eapKeyData, len);
				buf[len] = '\0';
				fprintf(f, "%s\n", buf);
				fclose(f);
			}
		}

		db_update_last_msk(sess, buf);
#endif /* CONFIG_RADIUS_TEST */
		if (sess->eap_if->eapKeyDataLen > 64) {
			len = 32;
		} else {
			len = sess->eap_if->eapKeyDataLen / 2;
		}
		if (!radius_msg_add_mppe_keys(msg, hdr->authenticator,
					      src->shared_secret,
					      src->shared_secret_len,
					      sess->eap_if->eapKeyData + len,
					      len, sess->eap_if->eapKeyData,
					      len)) {
			RADIUS_DEBUG("Failed to add MPPE key attributes");
		}

		if (sess->eap_if->eapSessionId &&
		    !radius_msg_add_attr(msg, RADIUS_ATTR_EAP_KEY_NAME,
					 sess->eap_if->eapSessionId,
					 sess->eap_if->eapSessionIdLen)) {
			RADIUS_DEBUG("Failed to add EAP-Key-Name attribute");
		}
	}

#ifdef CONFIG_HS20
	if (code == RADIUS_CODE_ACCESS_ACCEPT && sess->t_c_filtering) {
		u8 buf[4] = { 0x01, 0x00, 0x00, 0x00 }; /* E=1 */
		const char *url = data->t_c_server_url, *pos;
		char *url2, *end2, *pos2;
		size_t url_len;

		if (!radius_msg_add_wfa(
			    msg, RADIUS_VENDOR_ATTR_WFA_HS20_T_C_FILTERING,
			    buf, sizeof(buf))) {
			RADIUS_DEBUG("Failed to add WFA-HS20-T-C-Filtering");
			radius_msg_free(msg);
			return NULL;
		}

		if (!url) {
			RADIUS_DEBUG("No t_c_server_url configured");
			radius_msg_free(msg);
			return NULL;
		}

		pos = os_strstr(url, "@1@");
		if (!pos) {
			RADIUS_DEBUG("No @1@ macro in t_c_server_url");
			radius_msg_free(msg);
			return NULL;
		}

		url_len = os_strlen(url) + ETH_ALEN * 3 - 1 - 3;
		url2 = os_malloc(url_len + 1);
		if (!url2) {
			RADIUS_DEBUG("Failed to allocate room for T&C Server URL");
			os_free(url2);
			radius_msg_free(msg);
			return NULL;
		}
		pos2 = url2;
		end2 = url2 + url_len + 1;
		os_memcpy(pos2, url, pos - url);
		pos2 += pos - url;
		os_snprintf(pos2, end2 - pos2, MACSTR, MAC2STR(sess->mac_addr));
		pos2 += ETH_ALEN * 3 - 1;
		os_memcpy(pos2, pos + 3, os_strlen(pos + 3));
		if (!radius_msg_add_wfa(msg,
					RADIUS_VENDOR_ATTR_WFA_HS20_T_C_URL,
					(const u8 *) url2, url_len)) {
			RADIUS_DEBUG("Failed to add WFA-HS20-T-C-URL");
			os_free(url2);
			radius_msg_free(msg);
			return NULL;
		}
		os_free(url2);

		radius_srv_hs20_t_c_pending(sess);
	}
#endif /* CONFIG_HS20 */

	if (radius_msg_copy_attr(msg, request, RADIUS_ATTR_PROXY_STATE) < 0) {
		RADIUS_DEBUG("Failed to copy Proxy-State attribute(s)");
		radius_msg_free(msg);
		return NULL;
	}

	if (code == RADIUS_CODE_ACCESS_ACCEPT) {
		struct hostapd_radius_attr *attr;
		for (attr = sess->accept_attr; attr; attr = attr->next) {
			if (!radius_msg_add_attr(msg, attr->type,
						 wpabuf_head(attr->val),
						 wpabuf_len(attr->val))) {
				wpa_printf(MSG_ERROR, "Could not add RADIUS attribute");
				radius_msg_free(msg);
				return NULL;
			}
		}
	}

	if (code == RADIUS_CODE_ACCESS_REJECT) {
		if (!radius_msg_add_attr_int32(msg,
					       RADIUS_ATTR_WLAN_REASON_CODE,
					       reason)) {
			RADIUS_DEBUG("Failed to add WLAN-Reason-Code attribute");
			radius_msg_free(msg);
			return NULL;
		}
	}

	if (radius_msg_finish_srv(msg, src->shared_secret,
				  src->shared_secret_len,
				  hdr->authenticator) < 0) {
		RADIUS_DEBUG("Failed to add Message-Authenticator attribute");
		radius_msg_free(msg);
		return NULL;
	}

	if (code == RADIUS_CODE_ACCESS_ACCEPT)
		radius_server_add_session(sess);

	return msg;
}


static struct radius_msg *
radius_server_macacl(struct radius_server_data *data,
		     const struct radius_server_src *src,
		     struct radius_session *sess,
		     struct radius_msg *request)
{
	struct radius_msg *msg;
	int code;
	struct radius_hdr *hdr = radius_msg_get_hdr(request);
	u8 *pw;
	size_t pw_len;

	code = RADIUS_CODE_ACCESS_ACCEPT;

	if (radius_msg_get_attr_ptr(request, RADIUS_ATTR_USER_PASSWORD, &pw,
				    &pw_len, NULL) < 0) {
		RADIUS_DEBUG("Could not get User-Password");
		code = RADIUS_CODE_ACCESS_REJECT;
	} else {
		int res;
		struct eap_user tmp;

		os_memset(&tmp, 0, sizeof(tmp));
		res = data->get_eap_user(data->conf_ctx, (u8 *) sess->username,
					 os_strlen(sess->username), 0, &tmp);
		if (res || !tmp.macacl || tmp.password == NULL) {
			RADIUS_DEBUG("No MAC ACL user entry");
			bin_clear_free(tmp.password, tmp.password_len);
			code = RADIUS_CODE_ACCESS_REJECT;
		} else {
			u8 buf[128];
			res = radius_user_password_hide(
				request, tmp.password, tmp.password_len,
				src->shared_secret, src->shared_secret_len,
				buf, sizeof(buf));
			bin_clear_free(tmp.password, tmp.password_len);

			if (res < 0 || pw_len != (size_t) res ||
			    os_memcmp_const(pw, buf, res) != 0) {
				RADIUS_DEBUG("Incorrect User-Password");
				code = RADIUS_CODE_ACCESS_REJECT;
			}
		}
	}

	msg = radius_msg_new(code, hdr->identifier);
	if (msg == NULL) {
		RADIUS_DEBUG("Failed to allocate reply message");
		return NULL;
	}

	if (!radius_msg_add_msg_auth(msg)) {
		radius_msg_free(msg);
		return NULL;
	}

	if (radius_msg_copy_attr(msg, request, RADIUS_ATTR_PROXY_STATE) < 0) {
		RADIUS_DEBUG("Failed to copy Proxy-State attribute(s)");
		radius_msg_free(msg);
		return NULL;
	}

	if (code == RADIUS_CODE_ACCESS_ACCEPT) {
		struct hostapd_radius_attr *attr;
		for (attr = sess->accept_attr; attr; attr = attr->next) {
			if (!radius_msg_add_attr(msg, attr->type,
						 wpabuf_head(attr->val),
						 wpabuf_len(attr->val))) {
				wpa_printf(MSG_ERROR, "Could not add RADIUS attribute");
				radius_msg_free(msg);
				return NULL;
			}
		}
	}

	if (radius_msg_finish_srv(msg, src->shared_secret,
				  src->shared_secret_len,
				  hdr->authenticator) < 0) {
		RADIUS_DEBUG("Failed to add Message-Authenticator attribute");
		radius_msg_free(msg);
		return NULL;
	}

	return msg;
}


static int radius_server_reject(struct radius_server_data *data,
				const struct radius_server_src *src,
				struct radius_msg *request)
{
	struct radius_msg *msg;
	int ret;
	struct eap_hdr eapfail;
	struct radius_hdr *hdr = radius_msg_get_hdr(request);

	RADIUS_DEBUG("Reject invalid request from %s:%d",
		     src->addr_txt, src->port);

	msg = radius_msg_new(RADIUS_CODE_ACCESS_REJECT, hdr->identifier);
	if (msg == NULL) {
		return -1;
	}

	if (!radius_msg_add_msg_auth(msg)) {
		radius_msg_free(msg);
		return -1;
	}

	os_memset(&eapfail, 0, sizeof(eapfail));
	eapfail.code = EAP_CODE_FAILURE;
	eapfail.identifier = 0;
	eapfail.length = host_to_be16(sizeof(eapfail));

	if (!radius_msg_add_eap(msg, (u8 *) &eapfail, sizeof(eapfail))) {
		RADIUS_DEBUG("Failed to add EAP-Message attribute");
	}

	if (radius_msg_copy_attr(msg, request, RADIUS_ATTR_PROXY_STATE) < 0) {
		RADIUS_DEBUG("Failed to copy Proxy-State attribute(s)");
		radius_msg_free(msg);
		return -1;
	}

	if (radius_msg_finish_srv(msg, src->shared_secret,
				  src->shared_secret_len,
				  hdr->authenticator) <
	    0) {
		RADIUS_DEBUG("Failed to add Message-Authenticator attribute");
		radius_msg_free(msg);
		return -1;
	}

	if (wpa_debug_level <= MSG_MSGDUMP) {
		radius_msg_dump(msg);
	}

	data->counters.access_rejects++;
	src->client->counters.access_rejects++;
	ret = radius_server_send(src, msg);

	radius_msg_free(msg);

	return ret;
}


static void radius_server_hs20_t_c_check(struct radius_session *sess,
					 struct radius_msg *msg)
{
#ifdef CONFIG_HS20
	u8 *buf, *pos, *end, type, sublen, *timestamp = NULL;
	size_t len;

	buf = NULL;
	for (;;) {
		if (radius_msg_get_attr_ptr(msg, RADIUS_ATTR_VENDOR_SPECIFIC,
					    &buf, &len, buf) < 0)
			break;
		if (len < 6)
			continue;
		pos = buf;
		end = buf + len;
		if (WPA_GET_BE32(pos) != RADIUS_VENDOR_ID_WFA)
			continue;
		pos += 4;

		type = *pos++;
		sublen = *pos++;
		if (sublen < 2)
			continue; /* invalid length */
		sublen -= 2; /* skip header */
		if (pos + sublen > end)
			continue; /* invalid WFA VSA */

		if (type == RADIUS_VENDOR_ATTR_WFA_HS20_TIMESTAMP &&
		    sublen >= 4) {
			timestamp = pos;
			break;
		}
	}

	if (!timestamp)
		return;
	RADIUS_DEBUG("HS20-Timestamp: %u", WPA_GET_BE32(timestamp));
	if (sess->t_c_timestamp != WPA_GET_BE32(timestamp)) {
		RADIUS_DEBUG("Last read T&C timestamp does not match HS20-Timestamp --> require filtering");
		sess->t_c_filtering = 1;
	}
#endif /* CONFIG_HS20 */
}


static int radius_server_request(struct radius_server_data *data,
				 struct radius_msg *msg,
				 const struct radius_server_src *src,
				 struct radius_session *force_sess)
{
	struct radius_client *client = src->client;
	struct wpabuf *eap = NULL;
	int res, state_included = 0;
	u8 statebuf[4];
	unsigned int state;
	struct radius_session *sess;
	struct radius_msg *reply;
	int is_complete = 0;
	bool new_sess = false;

	if (force_sess)
		sess = force_sess;
	else {
		res = radius_msg_get_attr(msg, RADIUS_ATTR_STATE, statebuf,
					  sizeof(statebuf));
		state_included = res >= 0;
		if (res == sizeof(statebuf)) {
			state = WPA_GET_BE32(statebuf);
			sess = radius_server_get_session(client, state);
		} else {
			sess = NULL;
		}
	}

	if (sess) {
		RADIUS_DEBUG("Request for session 0x%x", sess->sess_id);
	} else if (state_included) {
		RADIUS_DEBUG("State attribute included but no session found");
		radius_server_reject(data, src, msg);
		return -1;
	} else {
		sess = radius_server_get_new_session(data, client, msg,
						     src->addr_txt);
		if (sess == NULL) {
			RADIUS_DEBUG("Could not create a new session");
			radius_server_reject(data, src, msg);
			return -1;
		}
		new_sess = true;
	}

	if (sess->last_from_port == src->port &&
	    sess->last_identifier == radius_msg_get_hdr(msg)->identifier &&
	    os_memcmp(sess->last_authenticator,
		      radius_msg_get_hdr(msg)->authenticator, 16) == 0) {
		RADIUS_DEBUG("Duplicate message from %s", src->addr_txt);
		data->counters.dup_access_requests++;
		client->counters.dup_access_requests++;

		if (sess->last_reply) {
			radius_server_send(src, sess->last_reply);
			return 0;
		}

		RADIUS_DEBUG("No previous reply available for duplicate "
			     "message");
		return -1;
	}

	eap = radius_msg_get_eap(msg);
	if (eap == NULL && sess->macacl) {
		reply = radius_server_macacl(data, src, sess, msg);
		if (!reply) {
			if (new_sess)
				radius_server_session_remove(data, sess);
			return -1;
		}
		goto send_reply;
	}
	if (eap == NULL) {
		RADIUS_DEBUG("No EAP-Message in RADIUS packet from %s",
			     src->addr_txt);
		data->counters.packets_dropped++;
		client->counters.packets_dropped++;
		if (new_sess)
			radius_server_session_remove(data, sess);
		return -1;
	}

	RADIUS_DUMP("Received EAP data", wpabuf_head(eap), wpabuf_len(eap));

	/* FIX: if Code is Request, Success, or Failure, send Access-Reject;
	 * RFC3579 Sect. 2.6.2.
	 * Include EAP-Response/Nak with no preferred method if
	 * code == request.
	 * If code is not 1-4, discard the packet silently.
	 * Or is this already done by the EAP state machine? */

	wpabuf_free(sess->eap_if->eapRespData);
	sess->eap_if->eapRespData = eap;
	sess->eap_if->eapResp = true;
	eap_server_sm_step(sess->eap);

	if ((sess->eap_if->eapReq || sess->eap_if->eapSuccess ||
	     sess->eap_if->eapFail) && sess->eap_if->eapReqData) {
		RADIUS_DUMP("EAP data from the state machine",
			    wpabuf_head(sess->eap_if->eapReqData),
			    wpabuf_len(sess->eap_if->eapReqData));
	} else if (sess->eap_if->eapFail) {
		RADIUS_DEBUG("No EAP data from the state machine, but eapFail "
			     "set");
	} else if (eap_sm_method_pending(sess->eap)) {
		radius_msg_free(sess->last_msg);
		sess->last_msg = msg;
		if (force_sess == sess) {
			/* This is the case where radius_server_eap_pending_cb()
			 * request a message to be processed again. The src
			 * argument is already from the sess, so do not try to
			 * make a new copy of it. */
			return -2;
		}
		sess->last_from_port = src->port;
		sess->last_msg_src = *src;
		return -2;
	} else {
		RADIUS_DEBUG("No EAP data from the state machine - ignore this"
			     " Access-Request silently (assuming it was a "
			     "duplicate)");
		data->counters.packets_dropped++;
		client->counters.packets_dropped++;
		return -1;
	}

	if (sess->eap_if->eapSuccess || sess->eap_if->eapFail)
		is_complete = 1;
	if (sess->eap_if->eapFail) {
		srv_log(sess, "EAP authentication failed");
		db_update_last_msk(sess, "FAIL");
	} else if (sess->eap_if->eapSuccess) {
		srv_log(sess, "EAP authentication succeeded");
	}

	if (sess->eap_if->eapSuccess)
		radius_server_hs20_t_c_check(sess, msg);

	reply = radius_server_encapsulate_eap(data, src, sess, msg);

send_reply:
	if (reply) {
		struct radius_hdr *hdr;

		RADIUS_DEBUG("Reply to %s:%d", src->addr_txt, src->port);
		if (wpa_debug_level <= MSG_MSGDUMP) {
			radius_msg_dump(reply);
		}

		switch (radius_msg_get_hdr(reply)->code) {
		case RADIUS_CODE_ACCESS_ACCEPT:
			srv_log(sess, "Sending Access-Accept");
			data->counters.access_accepts++;
			client->counters.access_accepts++;
			break;
		case RADIUS_CODE_ACCESS_REJECT:
			srv_log(sess, "Sending Access-Reject");
			data->counters.access_rejects++;
			client->counters.access_rejects++;
			break;
		case RADIUS_CODE_ACCESS_CHALLENGE:
			data->counters.access_challenges++;
			client->counters.access_challenges++;
			break;
		}
		radius_server_send(src, reply);
		radius_msg_free(sess->last_reply);
		sess->last_reply = reply;
		sess->last_from_port = src->port;
		hdr = radius_msg_get_hdr(msg);
		sess->last_identifier = hdr->identifier;
		os_memcpy(sess->last_authenticator, hdr->authenticator, 16);
	} else {
		data->counters.packets_dropped++;
		client->counters.packets_dropped++;
	}

	if (new_sess && !eap) {
		/* MAC ACL uses a single message exchange without the State
		 * attribute, so there is no use for this session anymore. */
		radius_server_session_remove(data, sess);
		return 0;
	}

	if (is_complete) {
		RADIUS_DEBUG("Removing completed session 0x%x after timeout",
			     sess->sess_id);
		eloop_cancel_timeout(radius_server_session_remove_timeout,
				     data, sess);
		eloop_register_timeout(RADIUS_SESSION_MAINTAIN, 0,
				       radius_server_session_remove_timeout,
				       data, sess);
	}

	return 0;
}


static void
radius_server_receive_disconnect_resp(struct radius_server_data *data,
				      struct radius_client *client,
				      struct radius_msg *msg, int ack)
{
	struct radius_hdr *hdr;

	if (!client->pending_dac_disconnect_req) {
		RADIUS_DEBUG("Ignore unexpected Disconnect response");
		radius_msg_free(msg);
		return;
	}

	hdr = radius_msg_get_hdr(msg);
	if (hdr->identifier != client->pending_dac_disconnect_id) {
		RADIUS_DEBUG("Ignore unexpected Disconnect response with unexpected identifier %u (expected %u)",
			     hdr->identifier,
			     client->pending_dac_disconnect_id);
		radius_msg_free(msg);
		return;
	}

	if (radius_msg_verify(msg, (const u8 *) client->shared_secret,
			      client->shared_secret_len,
			      client->pending_dac_disconnect_req, 0)) {
		RADIUS_DEBUG("Ignore Disconnect response with invalid authenticator");
		radius_msg_free(msg);
		return;
	}

	RADIUS_DEBUG("Disconnect-%s received for " MACSTR,
		     ack ? "ACK" : "NAK",
		     MAC2STR(client->pending_dac_disconnect_addr));

	radius_msg_free(msg);
	radius_msg_free(client->pending_dac_disconnect_req);
	client->pending_dac_disconnect_req = NULL;
}


static void radius_server_receive_coa_resp(struct radius_server_data *data,
					   struct radius_client *client,
					   struct radius_msg *msg, int ack)
{
	struct radius_hdr *hdr;
#ifdef CONFIG_SQLITE
	char addrtxt[3 * ETH_ALEN];
	char *sql;
	int res;
#endif /* CONFIG_SQLITE */

	if (!client->pending_dac_coa_req) {
		RADIUS_DEBUG("Ignore unexpected CoA response");
		radius_msg_free(msg);
		return;
	}

	hdr = radius_msg_get_hdr(msg);
	if (hdr->identifier != client->pending_dac_coa_id) {
		RADIUS_DEBUG("Ignore unexpected CoA response with unexpected identifier %u (expected %u)",
			     hdr->identifier,
			     client->pending_dac_coa_id);
		radius_msg_free(msg);
		return;
	}

	if (radius_msg_verify(msg, (const u8 *) client->shared_secret,
			      client->shared_secret_len,
			      client->pending_dac_coa_req, 0)) {
		RADIUS_DEBUG("Ignore CoA response with invalid authenticator");
		radius_msg_free(msg);
		return;
	}

	RADIUS_DEBUG("CoA-%s received for " MACSTR,
		     ack ? "ACK" : "NAK",
		     MAC2STR(client->pending_dac_coa_addr));

	radius_msg_free(msg);
	radius_msg_free(client->pending_dac_coa_req);
	client->pending_dac_coa_req = NULL;

#ifdef CONFIG_SQLITE
	if (!data->db)
		return;

	os_snprintf(addrtxt, sizeof(addrtxt), MACSTR,
		    MAC2STR(client->pending_dac_coa_addr));

	if (ack) {
		sql = sqlite3_mprintf("UPDATE current_sessions SET hs20_t_c_filtering=0, waiting_coa_ack=0, coa_ack_received=1 WHERE mac_addr=%Q",
				      addrtxt);
	} else {
		sql = sqlite3_mprintf("UPDATE current_sessions SET waiting_coa_ack=0 WHERE mac_addr=%Q",
				      addrtxt);
	}
	if (!sql)
		return;

	res = sqlite3_exec(data->db, sql, NULL, NULL, NULL);
	sqlite3_free(sql);
	if (res != SQLITE_OK) {
		RADIUS_ERROR("Failed to update current_sessions entry: %s",
			     sqlite3_errmsg(data->db));
		return;
	}
#endif /* CONFIG_SQLITE */
}


static void
radius_server_receive_access_req(struct radius_server_data *data,
				 const struct radius_server_src *src,
				 struct radius_msg *msg)
{
	struct radius_client *client = src->client;

	data->counters.access_requests++;
	client->counters.access_requests++;

	if (radius_msg_verify_msg_auth(msg, src->shared_secret,
				       src->shared_secret_len, NULL)) {
		RADIUS_DEBUG("Invalid Message-Authenticator from %s",
			     src->addr_txt);
		data->counters.bad_authenticators++;
		client->counters.bad_authenticators++;
		radius_server_invalid_msg(src);
		goto fail;
	}

	if (radius_server_request(data, msg, src, NULL) == -2)
		return; /* msg was stored with the session */

fail:
	radius_msg_free(msg);
}


static void radius_server_set_src(struct radius_server_data *data,
				  struct radius_server_src *src)
{
	struct radius_client *client = NULL;

#ifdef CONFIG_IPV6
	if (data->ipv6) {
		if (inet_ntop(AF_INET6, &src->addr.sin6.sin6_addr,
			      src->addr_txt, sizeof(src->addr_txt)) == NULL)
			src->addr_txt[0] = '\0';
		src->port = ntohs(src->addr.sin6.sin6_port);
		client = radius_server_get_client(
			data, (struct in_addr *) &src->addr.sin6.sin6_addr, 1);
	}
#endif /* CONFIG_IPV6 */

	if (!data->ipv6) {
		os_strlcpy(src->addr_txt, inet_ntoa(src->addr.sin.sin_addr),
			   sizeof(src->addr_txt));
		src->port = ntohs(src->addr.sin.sin_port);
		client = radius_server_get_client(data, &src->addr.sin.sin_addr,
						  0);
	}

	src->client = client;
	if (client) {
		src->shared_secret = (const u8 *) client->shared_secret;
		src->shared_secret_len = client->shared_secret_len;
	}
}


static int radius_server_receive_udp(struct radius_server_data *data, int sock,
				     u8 *buf, size_t buflen,
				     struct radius_server_src *src)
{
	int len;

	os_memset(src, 0, sizeof(*src));
	src->sock = sock;
	src->addrlen = sizeof(src->addr);
	len = recvfrom(sock, buf, buflen, 0, (struct sockaddr *) &src->addr,
		       &src->addrlen);
	if (len < 0) {
		wpa_printf(MSG_INFO, "recvfrom[radius_server]: %s",
			   strerror(errno));
		return -1;
	}

	radius_server_set_src(data, src);
	RADIUS_DEBUG("Received %d bytes from %s:%d",
		     len, src->addr_txt, src->port);
	RADIUS_DUMP("Received data", buf, len);

	return len;
}


/* Process a received message and free it (unless stored with the session) */
static void radius_server_process_auth(struct radius_server_data *data,
				       const struct radius_server_src *src,
				       struct radius_msg *msg)
{
	struct radius_client *client = src->client;

	switch (radius_msg_get_hdr(msg)->code) {
	case RADIUS_CODE_ACCESS_REQUEST:
		radius_server_receive_access_req(data, src, msg);
		break;
	case RADIUS_CODE_DISCONNECT_ACK:
		radius_server_receive_disconnect_resp(data, client, msg, 1);
		break;
	case RADIUS_CODE_DISCONNECT_NAK:
		radius_server_receive_disconnect_resp(data, client, msg, 0);
		break;
	case RADIUS_CODE_COA_ACK:
		radius_server_receive_coa_resp(data, client, msg, 1);
		break;
	case RADIUS_CODE_COA_NAK:
		radius_server_receive_coa_resp(data, client, msg, 0);
		break;
	default:
		RADIUS_DEBUG("Unexpected RADIUS code %d",
			     radius_msg_get_hdr(msg)->code);
		data->counters.unknown_types++;
		client->counters.unknown_types++;
		radius_msg_free(msg);
		break;
	}
}


static void radius_server_receive_auth(int sock, void *eloop_ctx,
				       void *sock_ctx)
{
	struct radius_server_data *data = eloop_ctx;
	u8 *buf;
	struct radius_server_src src;
	int len;
	struct radius_msg *msg;

	buf = os_malloc(RADIUS_MAX_MSG_LEN);
	if (!buf)
		return;

	len = radius_server_receive_udp(data, sock, buf, RADIUS_MAX_MSG_LEN,
					&src);
	if (len < 0)
		goto out;

	if (!src.client) {
		RADIUS_DEBUG("Unknown client %s - packet ignored",
			     src.addr_txt);
		data->counters.invalid_requests++;
		goto out;
	}

	msg = radius_msg_parse(buf, len);
	if (!msg) {
		RADIUS_DEBUG("Parsing incoming RADIUS frame failed");
		data->counters.malformed_access_requests++;
		src.client->counters.malformed_access_requests++;
		goto out;
	}

	if (wpa_debug_level <= MSG_MSGDUMP)
		radius_msg_dump(msg);

	radius_server_process_auth(data, &src, msg);

out:
	os_free(buf);
}


/* Process a received message and free it */
static void radius_server_process_acct(struct radius_server_data *data,
				       const struct radius_server_src *src,
				       struct radius_msg *msg)
{
	struct radius_client *client = src->client;
	struct radius_msg *resp = NULL;
	struct radius_hdr *hdr;
	u32 status_type;

	if (radius_msg_get_hdr(msg)->code != RADIUS_CODE_ACCOUNTING_REQUEST) {
		RADIUS_DEBUG("Unexpected RADIUS code %d",
			     radius_msg_get_hdr(msg)->code);
		data->counters.unknown_acct_types++;
		client->counters.unknown_acct_types++;
		goto fail;
	}

	data->counters.acct_requests++;
	client->counters.acct_requests++;

	if (radius_msg_verify_acct_req(msg, src->shared_secret,
				       src->shared_secret_len)) {
		RADIUS_DEBUG("Invalid Authenticator from %s",
			     src->addr_txt);
		data->counters.acct_bad_authenticators++;
		client->counters.acct_bad_authenticators++;
		radius_server_invalid_msg(src);
		goto fail;
	}

	/* Parse Acct-Status-Type from Accounting-Request */
	if (radius_msg_get_attr_int32(msg, RADIUS_ATTR_ACCT_STATUS_TYPE,
				      &status_type) != 0) {
		RADIUS_DEBUG("Unable to parse Acct-Status-Type from %s",
			     src->addr_txt);
		goto fail;
	}

	/* Process accounting information by configured callback */
	if (data->acct_req_cb &&
	    data->acct_req_cb(data->conf_ctx, msg, status_type) != 0) {
		RADIUS_DEBUG("Accounting request callback returned non-zero code indicating processing failure (from %s)",
			     src->addr_txt);
		goto fail;
	}

	hdr = radius_msg_get_hdr(msg);

	resp = radius_msg_new(RADIUS_CODE_ACCOUNTING_RESPONSE, hdr->identifier);
	if (resp == NULL)
		goto fail;

	if (radius_msg_copy_attr(resp, msg, RADIUS_ATTR_PROXY_STATE) < 0) {
		RADIUS_DEBUG("Failed to copy Proxy-State attribute(s)");
		goto fail;
	}

	if (radius_msg_finish_acct_resp(resp, src->shared_secret,
					src->shared_secret_len,
					hdr->authenticator) < 0) {
		RADIUS_ERROR("Failed to add Message-Authenticator attribute");
		goto fail;
	}

	RADIUS_DEBUG("Reply to %s:%d", src->addr_txt, src->port);
	if (wpa_debug_level <= MSG_MSGDUMP) {
		radius_msg_dump(resp);
	}
	data->counters.acct_responses++;
	client->counters.acct_responses++;
	radius_server_send(src, resp);

fail:
	radius_msg_free(resp);
	radius_msg_free(msg);
}


static void radius_server_receive_acct(int sock, void *eloop_ctx,
				       void *sock_ctx)
{
	struct radius_server_data *data = eloop_ctx;
	u8 *buf;
	struct radius_server_src src;
	int len;
	struct radius_msg *msg;

	buf = os_malloc(RADIUS_MAX_MSG_LEN);
	if (!buf)
		return;

	len = radius_server_receive_udp(data, sock, buf, RADIUS_MAX_MSG_LEN,
					&src);
	if (len < 0)
		goto out;

	if (!src.client) {
		RADIUS_DEBUG("Unknown client %s - packet ignored",
			     src.addr_txt);
		data->counters.invalid_acct_requests++;
		goto out;
	}

	msg = radius_msg_parse(buf, len);
	if (!msg) {
		RADIUS_DEBUG("Parsing incoming RADIUS frame failed");
		data->counters.malformed_acct_requests++;
		src.client->counters.malformed_acct_requests++;
		goto out;
	}

	if (wpa_debug_level <= MSG_MSGDUMP)
		radius_msg_dump(msg);

	radius_server_process_acct(data, &src, msg);

out:
	os_free(buf);
}


static int radius_server_disable_pmtu_discovery(int s)
{
	int r = -1;
#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DONT)
	/* Turn off Path MTU discovery on IPv4/UDP sockets. */
	int action = IP_PMTUDISC_DONT;
	r = setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &action,
		       sizeof(action));
	if (r == -1)
		wpa_printf(MSG_ERROR, "Failed to set IP_MTU_DISCOVER: "
			   "%s", strerror(errno));
#endif
	return r;
}


static void radius_server_reuse_addr(int s)
{
	int on = 1;

	/* Allow the server to be restarted without having to wait for the old
	 * TCP connections to time out. */
	if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
		wpa_printf(MSG_DEBUG, "RADIUS: setsockopt(SO_REUSEADDR): %s",
			   strerror(errno));
}


static int radius_server_open_socket(int type, int port)
{
	int s;
	struct sockaddr_in addr;

	s = socket(PF_INET, type, 0);
	if (s < 0) {
		wpa_printf(MSG_INFO, "RADIUS: socket: %s", strerror(errno));
		return -1;
	}

	if (type == SOCK_DGRAM)
		radius_server_disable_pmtu_discovery(s);
	else
		radius_server_reuse_addr(s);

	os_memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(port);
	if (bind(s, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		wpa_printf(MSG_INFO, "RADIUS: bind: %s", strerror(errno));
		close(s);
		return -1;
	}

	return s;
}


#ifdef CONFIG_IPV6
static int radius_server_open_socket6(int type, int port)
{
	int s;
	struct sockaddr_in6 addr;

	s = socket(PF_INET6, type, 0);
	if (s < 0) {
		wpa_printf(MSG_INFO, "RADIUS: socket[IPv6]: %s",
			   strerror(errno));
		return -1;
	}

	if (type == SOCK_STREAM)
		radius_server_reuse_addr(s);

	os_memset(&addr, 0, sizeof(addr));
	addr.sin6_family = AF_INET6;
	os_memcpy(&addr.sin6_addr, &in6addr_any, sizeof(in6addr_any));
	addr.sin6_port = htons(port);
	if (bind(s, (struct sockaddr *) &addr, sizeof(addr)) < 0) {
		wpa_printf(MSG_INFO, "RADIUS: bind: %s", strerror(errno));
		close(s);
		return -1;
	}

	return s;
}
#endif /* CONFIG_IPV6 */


#ifdef CONFIG_RADIUS_TLS

static void radius_server_tls_receive(int sock, void *eloop_ctx,
				      void *sock_ctx);
static void radius_server_tls_handshake_timeout(void *eloop_ctx,
						void *timeout_ctx);
static void radius_server_tls_close_timeout(void *eloop_ctx, void *timeout_ctx);


static void radius_server_tls_event_cb(void *ctx, enum tls_event ev,
				       union tls_event_data *data)
{
	switch (ev) {
	case TLS_CERT_CHAIN_FAILURE:
		wpa_printf(MSG_INFO,
			   "RADIUS SRV: TLS client certificate chain failure: reason=%d depth=%d subject='%s' err='%s'",
			   data->cert_fail.reason, data->cert_fail.depth,
			   data->cert_fail.subject, data->cert_fail.reason_txt);
		break;
	case TLS_PEER_CERTIFICATE:
		RADIUS_DEBUG("TLS client certificate: depth=%d subject='%s'",
			     data->peer_cert.depth, data->peer_cert.subject);
		break;
	case TLS_ALERT:
		RADIUS_DEBUG("%s TLS alert: %s",
			     data->alert.is_local ? "Local" : "Remote",
			     data->alert.description);
		break;
	default:
		break;
	}
}


/* Close a connection and free conn */
static void radius_server_tls_close(struct radius_server_tls_conn *conn)
{
	struct radius_server_data *data = conn->data;
	struct radius_session *sess;

	RADIUS_DEBUG("Close TLS connection from %s:%d",
		     conn->src.addr_txt, conn->src.port);

	eloop_cancel_timeout(radius_server_tls_handshake_timeout, conn, NULL);
	eloop_cancel_timeout(radius_server_tls_close_timeout, conn, NULL);
	eloop_unregister_sock(conn->src.sock, conn->tx ? EVENT_TYPE_WRITE :
			      EVENT_TYPE_READ);
	close(conn->src.sock);

	/* Drop requests that are waiting for pending EAP processing since there
	 * is no connection for sending the response anymore. */
	for (sess = conn->src.client->sessions; sess; sess = sess->next) {
		if (sess->last_msg && sess->last_msg_src.tls_conn == conn) {
			radius_msg_free(sess->last_msg);
			sess->last_msg = NULL;
		}
	}

	tls_connection_deinit(data->tls_ctx, conn->tls);
	wpabuf_clear_free(conn->rx);
	wpabuf_free(conn->tx);
	dl_list_del(&conn->list);
	os_free(conn);
}


static void radius_server_tls_close_timeout(void *eloop_ctx, void *timeout_ctx)
{
	radius_server_tls_close(eloop_ctx);
}


/*
 * Close a connection from the event loop. This is used when the callers might
 * still be using conn.
 */
static void
radius_server_tls_schedule_close(struct radius_server_tls_conn *conn)
{
	if (conn->closing)
		return;
	conn->closing = true;
	eloop_register_timeout(0, 0, radius_server_tls_close_timeout, conn,
			       NULL);
}


static void radius_server_tls_handshake_timeout(void *eloop_ctx,
						void *timeout_ctx)
{
	struct radius_server_tls_conn *conn = eloop_ctx;

	RADIUS_DEBUG("TLS handshake with %s:%d timed out",
		     conn->src.addr_txt, conn->src.port);
	radius_server_tls_close(conn);
}


static void radius_server_tls_write_ready(int sock, void *eloop_ctx,
					  void *sock_ctx)
{
	struct radius_server_tls_conn *conn = eloop_ctx;
	ssize_t res;

	res = send(sock, wpabuf_head(conn->tx), wpabuf_len(conn->tx),
		   MSG_NOSIGNAL);
	if (res < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;
		wpa_printf(MSG_INFO, "RADIUS SRV: send[TLS]: %s",
			   strerror(errno));
		radius_server_tls_close(conn);
		return;
	}

	if ((size_t) res < wpabuf_len(conn->tx)) {
		os_memmove(wpabuf_mhead(conn->tx),
			   wpabuf_head_u8(conn->tx) + res,
			   wpabuf_len(conn->tx) - res);
		conn->tx->used -= res;
		return;
	}

	/* Everything was sent - continue receiving messages */
	eloop_unregister_sock(sock, EVENT_TYPE_WRITE);
	wpabuf_free(conn->tx);
	conn->tx = NULL;
	if (eloop_register_read_sock(sock, radius_server_tls_receive, conn,
				     NULL))
		radius_server_tls_close(conn);
}


/* Send already encrypted data (or TLS handshake messages) */
static int radius_server_tls_send_raw(struct radius_server_tls_conn *conn,
				      const struct wpabuf *buf)
{
	const u8 *pos = wpabuf_head(buf);
	size_t left = wpabuf_len(buf);
	ssize_t res;

	if (conn->closing)
		return -1;

	if (conn->tx) {
		if (wpabuf_resize(&conn->tx, left))
			goto fail;
		wpabuf_put_data(conn->tx, pos, left);
		return 0;
	}

	if (!left)
		return 0;

	res = send(conn->src.sock, pos, left, MSG_NOSIGNAL);
	if (res < 0) {
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
			wpa_printf(MSG_INFO, "RADIUS SRV: send[TLS]: %s",
				   strerror(errno));
			goto fail;
		}
		res = 0;
	}
	pos += res;
	left -= res;
	if (!left)
		return 0;

	/* Do not receive more messages before the pending data has been sent
	 * to avoid unlimited buffering if the client does not read it. */
	RADIUS_DEBUG("%zu bytes of TLS data waiting to be sent to %s:%d",
		     left, conn->src.addr_txt, conn->src.port);
	conn->tx = wpabuf_alloc_copy(pos, left);
	if (!conn->tx)
		goto fail;
	eloop_unregister_read_sock(conn->src.sock);
	if (eloop_register_sock(conn->src.sock, EVENT_TYPE_WRITE,
				radius_server_tls_write_ready, conn, NULL))
		goto fail;

	return 0;

fail:
	radius_server_tls_schedule_close(conn);
	return -1;
}


static int radius_server_tls_send(struct radius_server_tls_conn *conn,
				  const struct wpabuf *buf)
{
	struct wpabuf *out;
	int res;

	if (conn->closing)
		return -1;

	out = tls_connection_encrypt(conn->data->tls_ctx, conn->tls, buf);
	if (!out) {
		wpa_printf(MSG_INFO,
			   "RADIUS SRV: Failed to encrypt RADIUS message (TLS)");
		radius_server_tls_schedule_close(conn);
		return -1;
	}

	res = radius_server_tls_send_raw(conn, out);
	wpabuf_free(out);
	return res;
}


static int radius_server_tls_handshake(struct radius_server_tls_conn *conn,
				       const struct wpabuf *in,
				       struct wpabuf **appl_data)
{
	struct radius_server_data *data = conn->data;
	struct wpabuf *out;
	int res;

	out = tls_connection_server_handshake(data->tls_ctx, conn->tls, in,
					      appl_data);
	if (!out) {
		RADIUS_DEBUG("Could not generate TLS handshake data");
		return -1;
	}

	/* This includes the possible TLS alert in failure cases */
	res = radius_server_tls_send_raw(conn, out);
	wpabuf_free(out);
	if (res < 0)
		return -1;

	if (tls_connection_get_failed(data->tls_ctx, conn->tls)) {
		wpa_printf(MSG_INFO,
			   "RADIUS SRV: TLS handshake with %s:%d failed",
			   conn->src.addr_txt, conn->src.port);
		return -1;
	}

	if (tls_connection_established(data->tls_ctx, conn->tls)) {
		RADIUS_DEBUG("TLS connection with %s:%d established",
			     conn->src.addr_txt, conn->src.port);
		conn->established = true;
		eloop_cancel_timeout(radius_server_tls_handshake_timeout, conn,
				     NULL);
	}

	return 0;
}


static int radius_server_tls_process_msg(struct radius_server_tls_conn *conn,
					 const u8 *buf, size_t len)
{
	struct radius_server_data *data = conn->data;
	struct radius_client *client = conn->src.client;
	struct radius_msg *msg;
	bool acct = buf[0] == RADIUS_CODE_ACCOUNTING_REQUEST;

	RADIUS_DEBUG("Received %zu byte message from %s:%d (TLS)",
		     len, conn->src.addr_txt, conn->src.port);
	RADIUS_DUMP("Received data", buf, len);

	msg = radius_msg_parse(buf, len);
	if (!msg) {
		RADIUS_DEBUG("Parsing incoming RADIUS frame failed");
		if (acct) {
			data->counters.malformed_acct_requests++;
			client->counters.malformed_acct_requests++;
		} else {
			data->counters.malformed_access_requests++;
			client->counters.malformed_access_requests++;
		}
		return -1;
	}

	if (wpa_debug_level <= MSG_MSGDUMP)
		radius_msg_dump(msg);

	if (acct)
		radius_server_process_acct(data, &conn->src, msg);
	else
		radius_server_process_auth(data, &conn->src, msg);

	return 0;
}


/*
 * RADIUS/TLS is a byte stream: a decrypted chunk can hold several RADIUS
 * messages or part of one. Collect it and process every complete message,
 * framed by its Length field.
 */
static int radius_server_tls_process(struct radius_server_tls_conn *conn,
				     const struct wpabuf *plain)
{
	const u8 *pos;
	size_t left, len;

	if (wpabuf_resize(&conn->rx, wpabuf_len(plain)))
		return -1;
	wpabuf_put_buf(conn->rx, plain);

	pos = wpabuf_head(conn->rx);
	left = wpabuf_len(conn->rx);
	while (left >= sizeof(struct radius_hdr) && !conn->closing) {
		len = WPA_GET_BE16(pos + 2);
		if (len < sizeof(struct radius_hdr) ||
		    len > RADIUS_MAX_MSG_LEN) {
			wpa_printf(MSG_INFO,
				   "RADIUS SRV: Invalid message length %zu from %s:%d (TLS)",
				   len, conn->src.addr_txt, conn->src.port);
			return -1;
		}
		if (left < len)
			break; /* wait for the rest of the message */
		if (radius_server_tls_process_msg(conn, pos, len) < 0)
			return -1;
		pos += len;
		left -= len;
	}

	os_memmove(wpabuf_mhead(conn->rx), pos, left);
	conn->rx->used = left;

	return 0;
}


static void radius_server_tls_receive(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct radius_server_tls_conn *conn = eloop_ctx;
	struct wpabuf *in, *plain = NULL;
	u8 buf[RADIUS_MAX_MSG_LEN];
	ssize_t len;

	if (conn->closing)
		return;

	len = recv(sock, buf, sizeof(buf), 0);
	if (len < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return;
		wpa_printf(MSG_INFO, "RADIUS SRV: recv[TLS]: %s",
			   strerror(errno));
		goto fail;
	}
	if (len == 0) {
		RADIUS_DEBUG("TLS connection closed by %s:%d",
			     conn->src.addr_txt, conn->src.port);
		goto fail;
	}

	in = wpabuf_alloc_copy(buf, len);
	if (!in)
		goto fail;

	if (!conn->established) {
		if (radius_server_tls_handshake(conn, in, &plain) < 0) {
			wpabuf_free(in);
			goto fail;
		}
	} else {
		plain = tls_connection_decrypt(conn->data->tls_ctx, conn->tls,
					       in);
		if (!plain) {
			wpa_printf(MSG_INFO,
				   "RADIUS SRV: Failed to decrypt TLS data from %s:%d",
				   conn->src.addr_txt, conn->src.port);
			wpabuf_free(in);
			goto fail;
		}
	}
	wpabuf_free(in);

	if (plain && radius_server_tls_process(conn, plain) < 0)
		goto fail;
	wpabuf_clear_free(plain);
	return;

fail:
	wpabuf_clear_free(plain);
	radius_server_tls_close(conn);
}


static void radius_server_tls_accept(int sock, void *eloop_ctx, void *sock_ctx)
{
	struct radius_server_data *data = eloop_ctx;
	struct radius_server_tls_conn *conn;
	unsigned int flags = TLS_CONN_DISABLE_TLSv1_0 |
		TLS_CONN_DISABLE_TLSv1_1;
	int s, on = 1;

	conn = os_zalloc(sizeof(*conn));
	if (!conn)
		return;
	conn->data = data;
	conn->src.addrlen = sizeof(conn->src.addr);
	s = accept(sock, (struct sockaddr *) &conn->src.addr,
		   &conn->src.addrlen);
	if (s < 0) {
		wpa_printf(MSG_INFO, "RADIUS SRV: accept[TLS]: %s",
			   strerror(errno));
		os_free(conn);
		return;
	}
	conn->src.sock = s;
	conn->src.tls_conn = conn;
	radius_server_set_src(data, &conn->src);
	conn->src.shared_secret = (const u8 *) RADIUS_TLS_SHARED_SECRET;
	conn->src.shared_secret_len = os_strlen(RADIUS_TLS_SHARED_SECRET);
	RADIUS_DEBUG("New TLS connection from %s:%d",
		     conn->src.addr_txt, conn->src.port);

	if (!conn->src.client) {
		RADIUS_DEBUG("Unknown client %s - connection rejected",
			     conn->src.addr_txt);
		goto fail;
	}

	if (dl_list_len(&data->tls_conns) >= RADIUS_TLS_MAX_CONN) {
		wpa_printf(MSG_INFO,
			   "RADIUS SRV: Too many TLS connections - reject connection from %s",
			   conn->src.addr_txt);
		goto fail;
	}

	if (fcntl(s, F_SETFL, O_NONBLOCK) != 0) {
		wpa_printf(MSG_INFO, "RADIUS SRV: fcntl(O_NONBLOCK): %s",
			   strerror(errno));
		goto fail;
	}

	/* Detect clients that disappear without closing the connection and
	 * send the (short) responses without delay. */
	if (setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) < 0 ||
	    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)) < 0)
		RADIUS_DEBUG("Could not set TCP socket options: %s",
			     strerror(errno));

	conn->tls = tls_connection_init(data->tls_ctx);
	if (!conn->tls ||
	    tls_connection_set_verify(data->tls_ctx, conn->tls, 1, flags,
				      NULL, 0)) {
		wpa_printf(MSG_INFO,
			   "RADIUS SRV: Failed to initialize TLS connection");
		goto fail;
	}

	if (eloop_register_read_sock(s, radius_server_tls_receive, conn, NULL))
		goto fail;
	eloop_register_timeout(RADIUS_TLS_HANDSHAKE_TIMEOUT, 0,
			       radius_server_tls_handshake_timeout, conn, NULL);
	dl_list_add(&data->tls_conns, &conn->list);
	return;

fail:
	if (conn->tls)
		tls_connection_deinit(data->tls_ctx, conn->tls);
	close(s);
	os_free(conn);
}


static void radius_server_tls_deinit(struct radius_server_data *data)
{
	struct radius_server_tls_conn *conn, *prev;

	if (data->tls_sock >= 0) {
		eloop_unregister_read_sock(data->tls_sock);
		close(data->tls_sock);
	}

	dl_list_for_each_safe(conn, prev, &data->tls_conns,
			      struct radius_server_tls_conn, list)
		radius_server_tls_close(conn);

	if (data->tls_ctx)
		tls_deinit(data->tls_ctx);
}

#endif /* CONFIG_RADIUS_TLS */


static int radius_server_tls_init(struct radius_server_data *data,
				  const struct radius_server_conf *conf)
{
#ifdef CONFIG_RADIUS_TLS
	struct tls_config tls_conf;
	struct tls_connection_params params;

	/* The client certificate is what authenticates the client, so do not
	 * allow the server to be started without a trust root. */
	if (!conf->tls_ca_cert || !conf->tls_server_cert ||
	    !conf->tls_private_key) {
		wpa_printf(MSG_ERROR,
			   "RADIUS/TLS server requires CA certificate, server certificate, and private key to be configured");
		return -1;
	}

	os_memset(&tls_conf, 0, sizeof(tls_conf));
	tls_conf.event_cb = radius_server_tls_event_cb;
	tls_conf.cb_ctx = data;
	data->tls_ctx = tls_init(&tls_conf);
	if (!data->tls_ctx) {
		wpa_printf(MSG_ERROR, "Failed to initialize TLS for RADIUS");
		return -1;
	}

	os_memset(&params, 0, sizeof(params));
	params.ca_cert = conf->tls_ca_cert;
	params.client_cert = conf->tls_server_cert;
	params.private_key = conf->tls_private_key;
	params.private_key_passwd = conf->tls_private_key_passwd;
	params.check_cert_subject = conf->tls_check_cert_subject;
	params.flags = TLS_CONN_DISABLE_TLSv1_0 | TLS_CONN_DISABLE_TLSv1_1;
	if (tls_global_set_params(data->tls_ctx, &params)) {
		wpa_printf(MSG_ERROR,
			   "Failed to set TLS parameters for RADIUS/TLS server");
		return -1;
	}

#ifdef CONFIG_IPV6
	if (conf->ipv6)
		data->tls_sock = radius_server_open_socket6(SOCK_STREAM,
							    conf->tls_port);
	else
#endif /* CONFIG_IPV6 */
	data->tls_sock = radius_server_open_socket(SOCK_STREAM, conf->tls_port);
	if (data->tls_sock < 0 ||
	    fcntl(data->tls_sock, F_SETFL, O_NONBLOCK) != 0 ||
	    listen(data->tls_sock, 16) < 0 ||
	    eloop_register_read_sock(data->tls_sock, radius_server_tls_accept,
				     data, NULL)) {
		wpa_printf(MSG_ERROR,
			   "Failed to open TCP socket for RADIUS/TLS server");
		return -1;
	}

	return 0;
#else /* CONFIG_RADIUS_TLS */
	wpa_printf(MSG_ERROR, "RADIUS server compiled without TLS support");
	return -1;
#endif /* CONFIG_RADIUS_TLS */
}


static void radius_server_free_sessions(struct radius_server_data *data,
					struct radius_session *sessions)
{
	struct radius_session *session, *prev;

	session = sessions;
	while (session) {
		prev = session;
		session = session->next;
		radius_server_session_free(data, prev);
	}
}


static void radius_server_free_clients(struct radius_server_data *data,
				       struct radius_client *clients)
{
	struct radius_client *client, *prev;

	client = clients;
	while (client) {
		prev = client;
		client = client->next;

		radius_server_free_sessions(data, prev->sessions);
		os_free(prev->shared_secret);
		radius_msg_free(prev->pending_dac_coa_req);
		radius_msg_free(prev->pending_dac_disconnect_req);
		os_free(prev);
	}
}


static struct radius_client *
radius_server_read_clients(const char *client_file, int ipv6)
{
	FILE *f;
	const int buf_size = 1024;
	char *buf, *pos;
	struct radius_client *clients, *tail, *entry;
	int line = 0, mask, failed = 0, i;
	struct in_addr addr;
#ifdef CONFIG_IPV6
	struct in6_addr addr6;
#endif /* CONFIG_IPV6 */
	unsigned int val;

	f = fopen(client_file, "r");
	if (f == NULL) {
		RADIUS_ERROR("Could not open client file '%s'", client_file);
		return NULL;
	}

	buf = os_malloc(buf_size);
	if (buf == NULL) {
		fclose(f);
		return NULL;
	}

	clients = tail = NULL;
	while (fgets(buf, buf_size, f)) {
		/* Configuration file format:
		 * 192.168.1.0/24 secret
		 * 192.168.1.2 secret
		 * fe80::211:22ff:fe33:4455/64 secretipv6
		 */
		line++;
		buf[buf_size - 1] = '\0';
		pos = buf;
		while (*pos != '\0' && *pos != '\n')
			pos++;
		if (*pos == '\n')
			*pos = '\0';
		if (*buf == '\0' || *buf == '#')
			continue;

		pos = buf;
		while ((*pos >= '0' && *pos <= '9') || *pos == '.' ||
		       (*pos >= 'a' && *pos <= 'f') || *pos == ':' ||
		       (*pos >= 'A' && *pos <= 'F')) {
			pos++;
		}

		if (*pos == '\0') {
			failed = 1;
			break;
		}

		if (*pos == '/') {
			char *end;
			*pos++ = '\0';
			mask = strtol(pos, &end, 10);
			if ((pos == end) ||
			    (mask < 0 || mask > (ipv6 ? 128 : 32))) {
				failed = 1;
				break;
			}
			pos = end;
		} else {
			mask = ipv6 ? 128 : 32;
			*pos++ = '\0';
		}

		if (!ipv6 && inet_aton(buf, &addr) == 0) {
			failed = 1;
			break;
		}
#ifdef CONFIG_IPV6
		if (ipv6 && inet_pton(AF_INET6, buf, &addr6) <= 0) {
			if (inet_pton(AF_INET, buf, &addr) <= 0) {
				failed = 1;
				break;
			}
			/* Convert IPv4 address to IPv6 */
			if (mask <= 32)
				mask += (128 - 32);
			os_memset(addr6.s6_addr, 0, 10);
			addr6.s6_addr[10] = 0xff;
			addr6.s6_addr[11] = 0xff;
			os_memcpy(addr6.s6_addr + 12, (char *) &addr.s_addr,
				  4);
		}
#endif /* CONFIG_IPV6 */

		while (*pos == ' ' || *pos == '\t') {
			pos++;
		}

		if (*pos == '\0') {
			failed = 1;
			break;
		}

		entry = os_zalloc(sizeof(*entry));
		if (entry == NULL) {
			failed = 1;
			break;
		}
		entry->shared_secret = os_strdup(pos);
		if (entry->shared_secret == NULL) {
			failed = 1;
			os_free(entry);
			break;
		}
		entry->shared_secret_len = os_strlen(entry->shared_secret);
		if (!ipv6) {
			entry->addr.s_addr = addr.s_addr;
			val = 0;
			for (i = 0; i < mask; i++)
				val |= 1U << (31 - i);
			entry->mask.s_addr = htonl(val);
		}
#ifdef CONFIG_IPV6
		if (ipv6) {
			int offset = mask / 8;

			os_memcpy(entry->addr6.s6_addr, addr6.s6_addr, 16);
			os_memset(entry->mask6.s6_addr, 0xff, offset);
			val = 0;
			for (i = 0; i < (mask % 8); i++)
				val |= 1 << (7 - i);
			if (offset < 16)
				entry->mask6.s6_addr[offset] = val;
		}
#endif /* CONFIG_IPV6 */

		if (tail == NULL) {
			clients = tail = entry;
		} else {
			tail->next = entry;
			tail = entry;
		}
	}

	if (failed) {
		RADIUS_ERROR("Invalid line %d in '%s'", line, client_file);
		radius_server_free_clients(NULL, clients);
		clients = NULL;
	}

	os_free(buf);
	fclose(f);

	return clients;
}


/**
 * radius_server_init - Initialize RADIUS server
 * @conf: Configuration for the RADIUS server
 * Returns: Pointer to private RADIUS server context or %NULL on failure
 *
 * This initializes a RADIUS server instance and returns a context pointer that
 * will be used in other calls to the RADIUS server module. The server can be
 * deinitialize by calling radius_server_deinit().
 */
struct radius_server_data *
radius_server_init(struct radius_server_conf *conf)
{
	struct radius_server_data *data;

#ifndef CONFIG_IPV6
	if (conf->ipv6) {
		wpa_printf(MSG_ERROR, "RADIUS server compiled without IPv6 support");
		return NULL;
	}
#endif /* CONFIG_IPV6 */

	data = os_zalloc(sizeof(*data));
	if (data == NULL)
		return NULL;

	data->eap_cfg = conf->eap_cfg;
	data->auth_sock = -1;
	data->acct_sock = -1;
#ifdef CONFIG_RADIUS_TLS
	data->tls_sock = -1;
	dl_list_init(&data->tls_conns);
#endif /* CONFIG_RADIUS_TLS */
	dl_list_init(&data->erp_keys);
	os_get_reltime(&data->start_time);
	data->conf_ctx = conf->conf_ctx;
	conf->eap_cfg->backend_auth = true;
	conf->eap_cfg->eap_server = 1;
	data->ipv6 = conf->ipv6;
	data->get_eap_user = conf->get_eap_user;
	data->acct_req_cb = conf->acct_req_cb;
	if (conf->eap_req_id_text) {
		data->eap_req_id_text = os_malloc(conf->eap_req_id_text_len);
		if (!data->eap_req_id_text)
			goto fail;
		os_memcpy(data->eap_req_id_text, conf->eap_req_id_text,
			  conf->eap_req_id_text_len);
		data->eap_req_id_text_len = conf->eap_req_id_text_len;
	}
	data->erp_domain = conf->erp_domain;

	if (conf->t_c_server_url) {
		data->t_c_server_url = os_strdup(conf->t_c_server_url);
		if (!data->t_c_server_url)
			goto fail;
	}

#ifdef CONFIG_SQLITE
	if (conf->sqlite_file) {
		if (sqlite3_open(conf->sqlite_file, &data->db)) {
			RADIUS_ERROR("Could not open SQLite file '%s'",
				     conf->sqlite_file);
			goto fail;
		}
	}
#endif /* CONFIG_SQLITE */

#ifdef CONFIG_RADIUS_TEST
	if (conf->dump_msk_file)
		data->dump_msk_file = os_strdup(conf->dump_msk_file);
#endif /* CONFIG_RADIUS_TEST */

	data->clients = radius_server_read_clients(conf->client_file,
						   conf->ipv6);
	if (data->clients == NULL) {
		wpa_printf(MSG_ERROR, "No RADIUS clients configured");
		goto fail;
	}

	/* RADIUS/UDP authentication can be disabled if RADIUS/TLS is used */
	if (conf->auth_port || !conf->tls_port) {
#ifdef CONFIG_IPV6
		if (conf->ipv6)
			data->auth_sock = radius_server_open_socket6(
				SOCK_DGRAM, conf->auth_port);
		else
#endif /* CONFIG_IPV6 */
		data->auth_sock = radius_server_open_socket(SOCK_DGRAM,
							    conf->auth_port);
		if (data->auth_sock < 0) {
			wpa_printf(MSG_ERROR,
				   "Failed to open UDP socket for RADIUS authentication server");
			goto fail;
		}
		if (eloop_register_read_sock(data->auth_sock,
					     radius_server_receive_auth,
					     data, NULL))
			goto fail;
	}

	if (conf->acct_port) {
#ifdef CONFIG_IPV6
		if (conf->ipv6)
			data->acct_sock = radius_server_open_socket6(
				SOCK_DGRAM, conf->acct_port);
		else
#endif /* CONFIG_IPV6 */
		data->acct_sock = radius_server_open_socket(SOCK_DGRAM,
							    conf->acct_port);
		if (data->acct_sock < 0) {
			wpa_printf(MSG_ERROR, "Failed to open UDP socket for RADIUS accounting server");
			goto fail;
		}
		if (eloop_register_read_sock(data->acct_sock,
					     radius_server_receive_acct,
					     data, NULL))
			goto fail;
	} else {
		data->acct_sock = -1;
	}

	if (conf->tls_port && radius_server_tls_init(data, conf) < 0)
		goto fail;

	return data;
fail:
	radius_server_deinit(data);
	return NULL;
}


/**
 * radius_server_erp_flush - Flush all ERP keys
 * @data: RADIUS server context from radius_server_init()
 */
void radius_server_erp_flush(struct radius_server_data *data)
{
	struct eap_server_erp_key *erp;

	if (data == NULL)
		return;
	while ((erp = dl_list_first(&data->erp_keys, struct eap_server_erp_key,
				    list)) != NULL) {
		dl_list_del(&erp->list);
		bin_clear_free(erp, sizeof(*erp));
	}
}


/**
 * radius_server_deinit - Deinitialize RADIUS server
 * @data: RADIUS server context from radius_server_init()
 */
void radius_server_deinit(struct radius_server_data *data)
{
	if (data == NULL)
		return;

	if (data->auth_sock >= 0) {
		eloop_unregister_read_sock(data->auth_sock);
		close(data->auth_sock);
	}

	if (data->acct_sock >= 0) {
		eloop_unregister_read_sock(data->acct_sock);
		close(data->acct_sock);
	}

#ifdef CONFIG_RADIUS_TLS
	radius_server_tls_deinit(data);
#endif /* CONFIG_RADIUS_TLS */

	radius_server_free_clients(data, data->clients);

	os_free(data->eap_req_id_text);
#ifdef CONFIG_RADIUS_TEST
	os_free(data->dump_msk_file);
#endif /* CONFIG_RADIUS_TEST */
	os_free(data->t_c_server_url);

#ifdef CONFIG_SQLITE
	if (data->db)
		sqlite3_close(data->db);
#endif /* CONFIG_SQLITE */

	radius_server_erp_flush(data);

	os_free(data);
}


/**
 * radius_server_get_mib - Get RADIUS server MIB information
 * @data: RADIUS server context from radius_server_init()
 * @buf: Buffer for returning the MIB data in text format
 * @buflen: buf length in octets
 * Returns: Number of octets written into buf
 */
int radius_server_get_mib(struct radius_server_data *data, char *buf,
			  size_t buflen)
{
	int ret, uptime;
	unsigned int idx;
	char *end, *pos;
	struct os_reltime now;
	struct radius_client *cli;

	/* RFC 2619 - RADIUS Authentication Server MIB */

	if (data == NULL || buflen == 0)
		return 0;

	pos = buf;
	end = buf + buflen;

	os_get_reltime(&now);
	uptime = (now.sec - data->start_time.sec) * 100 +
		((now.usec - data->start_time.usec) / 10000) % 100;
	ret = os_snprintf(pos, end - pos,
			  "RADIUS-AUTH-SERVER-MIB\n"
			  "radiusAuthServIdent=hostapd\n"
			  "radiusAuthServUpTime=%d\n"
			  "radiusAuthServResetTime=0\n"
			  "radiusAuthServConfigReset=4\n",
			  uptime);
	if (os_snprintf_error(end - pos, ret)) {
		*pos = '\0';
		return pos - buf;
	}
	pos += ret;

	ret = os_snprintf(pos, end - pos,
			  "radiusAuthServTotalAccessRequests=%u\n"
			  "radiusAuthServTotalInvalidRequests=%u\n"
			  "radiusAuthServTotalDupAccessRequests=%u\n"
			  "radiusAuthServTotalAccessAccepts=%u\n"
			  "radiusAuthServTotalAccessRejects=%u\n"
			  "radiusAuthServTotalAccessChallenges=%u\n"
			  "radiusAuthServTotalMalformedAccessRequests=%u\n"
			  "radiusAuthServTotalBadAuthenticators=%u\n"
			  "radiusAuthServTotalPacketsDropped=%u\n"
			  "radiusAuthServTotalUnknownTypes=%u\n"
			  "radiusAccServTotalRequests=%u\n"
			  "radiusAccServTotalInvalidRequests=%u\n"
			  "radiusAccServTotalResponses=%u\n"
			  "radiusAccServTotalMalformedRequests=%u\n"
			  "radiusAccServTotalBadAuthenticators=%u\n"
			  "radiusAccServTotalUnknownTypes=%u\n",
			  data->counters.access_requests,
			  data->counters.invalid_requests,
			  data->counters.dup_access_requests,
			  data->counters.access_accepts,
			  data->counters.access_rejects,
			  data->counters.access_challenges,
			  data->counters.malformed_access_requests,
			  data->counters.bad_authenticators,
			  data->counters.packets_dropped,
			  data->counters.unknown_types,
			  data->counters.acct_requests,
			  data->counters.invalid_acct_requests,
			  data->counters.acct_responses,
			  data->counters.malformed_acct_requests,
			  data->counters.acct_bad_authenticators,
			  data->counters.unknown_acct_types);
	if (os_snprintf_error(end - pos, ret)) {
		*pos = '\0';
		return pos - buf;
	}
	pos += ret;

	for (cli = data->clients, idx = 0; cli; cli = cli->next, idx++) {
		char abuf[50], mbuf[50];
#ifdef CONFIG_IPV6
		if (data->ipv6) {
			if (inet_ntop(AF_INET6, &cli->addr6, abuf,
				      sizeof(abuf)) == NULL)
				abuf[0] = '\0';
			if (inet_ntop(AF_INET6, &cli->mask6, mbuf,
				      sizeof(mbuf)) == NULL)
				mbuf[0] = '\0';
		}
#endif /* CONFIG_IPV6 */
		if (!data->ipv6) {
			os_strlcpy(abuf, inet_ntoa(cli->addr), sizeof(abuf));
			os_strlcpy(mbuf, inet_ntoa(cli->mask), sizeof(mbuf));
		}

		ret = os_snprintf(pos, end - pos,
				  "radiusAuthClientIndex=%u\n"
				  "radiusAuthClientAddress=%s/%s\n"
				  "radiusAuthServAccessRequests=%u\n"
				  "radiusAuthServDupAccessRequests=%u\n"
				  "radiusAuthServAccessAccepts=%u\n"
				  "radiusAuthServAccessRejects=%u\n"
				  "radiusAuthServAccessChallenges=%u\n"
				  "radiusAuthServMalformedAccessRequests=%u\n"
				  "radiusAuthServBadAuthenticators=%u\n"
				  "radiusAuthServPacketsDropped=%u\n"
				  "radiusAuthServUnknownTypes=%u\n"
				  "radiusAccServTotalRequests=%u\n"
				  "radiusAccServTotalInvalidRequests=%u\n"
				  "radiusAccServTotalResponses=%u\n"
				  "radiusAccServTotalMalformedRequests=%u\n"
				  "radiusAccServTotalBadAuthenticators=%u\n"
				  "radiusAccServTotalUnknownTypes=%u\n",
				  idx,
				  abuf, mbuf,
				  cli->counters.access_requests,
				  cli->counters.dup_access_requests,
				  cli->counters.access_accepts,
				  cli->counters.access_rejects,
				  cli->counters.access_challenges,
				  cli->counters.malformed_access_requests,
				  cli->counters.bad_authenticators,
				  cli->counters.packets_dropped,
				  cli->counters.unknown_types,
				  cli->counters.acct_requests,
				  cli->counters.invalid_acct_requests,
				  cli->counters.acct_responses,
				  cli->counters.malformed_acct_requests,
				  cli->counters.acct_bad_authenticators,
				  cli->counters.unknown_acct_types);
		if (os_snprintf_error(end - pos, ret)) {
			*pos = '\0';
			return pos - buf;
		}
		pos += ret;
	}

	return pos - buf;
}


static int radius_server_get_eap_user(void *ctx, const u8 *identity,
				      size_t identity_len, int phase2,
				      struct eap_user *user)
{
	struct radius_session *sess = ctx;
	struct radius_server_data *data = sess->server;
	int ret;

	ret = data->get_eap_user(data->conf_ctx, identity, identity_len,
				 phase2, user);
	if (ret == 0 && user) {
		radius_server_free_attr(sess->accept_attr);
		sess->accept_attr = NULL;
		if (radius_server_copy_attr(&sess->accept_attr,
					    user->accept_attr) < 0)
			return -1;
		sess->macacl = user->macacl;
		sess->t_c_timestamp = user->t_c_timestamp;
	}

	if (ret) {
		RADIUS_DEBUG("%s: User-Name not found from user database",
			     __func__);
	}

	return ret;
}


static const char * radius_server_get_eap_req_id_text(void *ctx, size_t *len)
{
	struct radius_session *sess = ctx;
	struct radius_server_data *data = sess->server;
	*len = data->eap_req_id_text_len;
	return data->eap_req_id_text;
}


static void radius_server_log_msg(void *ctx, const char *msg)
{
	struct radius_session *sess = ctx;
	srv_log(sess, "EAP: %s", msg);
}


#ifdef CONFIG_ERP

static const char * radius_server_get_erp_domain(void *ctx)
{
	struct radius_session *sess = ctx;
	struct radius_server_data *data = sess->server;

	return data->erp_domain;
}


static struct eap_server_erp_key *
radius_server_erp_get_key(void *ctx, const char *keyname)
{
	struct radius_session *sess = ctx;
	struct radius_server_data *data = sess->server;

	return radius_server_erp_find_key(data, keyname);
}


static int radius_server_erp_add_key(void *ctx, struct eap_server_erp_key *erp)
{
	struct radius_session *sess = ctx;
	struct radius_server_data *data = sess->server;

	dl_list_add(&data->erp_keys, &erp->list);
	return 0;
}

#endif /* CONFIG_ERP */


static const struct eapol_callbacks radius_server_eapol_cb =
{
	.get_eap_user = radius_server_get_eap_user,
	.get_eap_req_id_text = radius_server_get_eap_req_id_text,
	.log_msg = radius_server_log_msg,
#ifdef CONFIG_ERP
	.get_erp_send_reauth_start = NULL,
	.get_erp_domain = radius_server_get_erp_domain,
	.erp_get_key = radius_server_erp_get_key,
	.erp_add_key = radius_server_erp_add_key,
#endif /* CONFIG_ERP */
};


/**
 * radius_server_eap_pending_cb - Pending EAP data notification
 * @data: RADIUS server context from radius_server_init()
 * @ctx: Pending EAP context pointer
 *
 * This function is used to notify EAP server module that a pending operation
 * has been completed and processing of the EAP session can proceed.
 */
void radius_server_eap_pending_cb(struct radius_server_data *data, void *ctx)
{
	struct radius_client *cli;
	struct radius_session *s, *sess = NULL;
	struct radius_msg *msg;

	if (data == NULL)
		return;

	for (cli = data->clients; cli; cli = cli->next) {
		for (s = cli->sessions; s; s = s->next) {
			if (s->eap == ctx && s->last_msg) {
				sess = s;
				break;
			}
		}
		if (sess)
			break;
	}

	if (sess == NULL) {
		RADIUS_DEBUG("No session matched callback ctx");
		return;
	}

	msg = sess->last_msg;
	sess->last_msg = NULL;
	eap_sm_pending_cb(sess->eap);
	if (radius_server_request(data, msg, &sess->last_msg_src, sess) == -2)
		return; /* msg was stored with the session */

	radius_msg_free(msg);
}


#ifdef CONFIG_SQLITE

struct db_session_fields {
	char *identity;
	char *nas;
	int hs20_t_c_filtering;
	int waiting_coa_ack;
	int coa_ack_received;
};


static int get_db_session_fields(void *ctx, int argc, char *argv[], char *col[])
{
	struct db_session_fields *fields = ctx;
	int i;

	for (i = 0; i < argc; i++) {
		if (!argv[i])
			continue;

		RADIUS_DEBUG("Session DB: %s=%s", col[i], argv[i]);

		if (os_strcmp(col[i], "identity") == 0) {
			os_free(fields->identity);
			fields->identity = os_strdup(argv[i]);
		} else if (os_strcmp(col[i], "nas") == 0) {
			os_free(fields->nas);
			fields->nas = os_strdup(argv[i]);
		} else if (os_strcmp(col[i], "hs20_t_c_filtering") == 0) {
			fields->hs20_t_c_filtering = atoi(argv[i]);
		} else if (os_strcmp(col[i], "waiting_coa_ack") == 0) {
			fields->waiting_coa_ack = atoi(argv[i]);
		} else if (os_strcmp(col[i], "coa_ack_received") == 0) {
			fields->coa_ack_received = atoi(argv[i]);
		}
	}

	return 0;
}


static void free_db_session_fields(struct db_session_fields *fields)
{
	os_free(fields->identity);
	fields->identity = NULL;
	os_free(fields->nas);
	fields->nas = NULL;
}

#endif /* CONFIG_SQLITE */


int radius_server_dac_request(struct radius_server_data *data, const char *req)
{
#ifdef CONFIG_SQLITE
	char *sql;
	int res;
	int disconnect;
	const char *pos = req;
	u8 addr[ETH_ALEN];
	char addrtxt[3 * ETH_ALEN];
	int t_c_clear = 0;
	struct db_session_fields fields;
	struct sockaddr_in das;
#ifdef CONFIG_IPV6
	struct sockaddr_in6 das6;
#endif /* CONFIG_IPV6 */
	struct sockaddr *das_addr = NULL;
	socklen_t das_addr_len = 0;
	struct radius_client *client = NULL;
	struct radius_msg *msg;
	struct wpabuf *buf;
	u8 identifier;
	struct os_time now;

	if (!data)
		return -1;

	/* req: <disconnect|coa> <MAC Address> [t_c_clear] */

	if (os_strncmp(pos, "disconnect ", 11) == 0) {
		disconnect = 1;
		pos += 11;
	} else if (os_strncmp(req, "coa ", 4) == 0) {
		disconnect = 0;
		pos += 4;
	} else {
		return -1;
	}

	if (hwaddr_aton(pos, addr))
		return -1;
	pos = os_strchr(pos, ' ');
	if (pos) {
		if (os_strstr(pos, "t_c_clear"))
			t_c_clear = 1;
	}

	if (!disconnect && !t_c_clear) {
		RADIUS_ERROR("DAC request for CoA without any authorization change");
		return -1;
	}

	if (!data->db) {
		RADIUS_ERROR("SQLite database not in use");
		return -1;
	}

	if (data->auth_sock < 0) {
		RADIUS_ERROR("No RADIUS/UDP socket available for DAC");
		return -1;
	}

	os_snprintf(addrtxt, sizeof(addrtxt), MACSTR, MAC2STR(addr));

	sql = sqlite3_mprintf("SELECT * FROM current_sessions WHERE mac_addr=%Q",
			      addrtxt);
	if (!sql)
		return -1;

	os_memset(&fields, 0, sizeof(fields));
	res = sqlite3_exec(data->db, sql, get_db_session_fields, &fields, NULL);
	sqlite3_free(sql);
	if (res != SQLITE_OK) {
		RADIUS_ERROR("Failed to find matching current_sessions entry from sqlite database: %s",
			     sqlite3_errmsg(data->db));
		free_db_session_fields(&fields);
		return -1;
	}

	if (!fields.nas) {
		RADIUS_ERROR("No NAS information found from current_sessions");
		free_db_session_fields(&fields);
		return -1;
	}

	if (data->ipv6) {
#ifdef CONFIG_IPV6
		os_memset(&das6, 0, sizeof(das6));
		das6.sin6_family = AF_INET6;
		das6.sin6_port = htons(3799);
		if (inet_pton(AF_INET6, fields.nas, &das6.sin6_addr) == 1) {
			das_addr = (struct sockaddr *) &das6;
			das_addr_len = sizeof(das6);
			client = radius_server_get_client(
				data, (struct in_addr *) &das6.sin6_addr, 1);
		}
#endif /* CONFIG_IPV6 */
	} else {
		os_memset(&das, 0, sizeof(das));
		das.sin_family = AF_INET;
		das.sin_port = htons(3799);
		if (inet_aton(fields.nas, &das.sin_addr)) {
			das_addr = (struct sockaddr *) &das;
			das_addr_len = sizeof(das);
			client = radius_server_get_client(data, &das.sin_addr,
							  0);
		}
	}

	if (!das_addr)
		RADIUS_ERROR("Invalid NAS address in current_sessions: %s",
			     fields.nas);
	free_db_session_fields(&fields);
	if (!das_addr)
		return -1;

	if (!client) {
		RADIUS_ERROR("No NAS information available to protect the packet");
		return -1;
	}

	identifier = client->next_dac_identifier++;

	msg = radius_msg_new(disconnect ? RADIUS_CODE_DISCONNECT_REQUEST :
			     RADIUS_CODE_COA_REQUEST, identifier);
	if (!msg)
		return -1;

	os_snprintf(addrtxt, sizeof(addrtxt), RADIUS_802_1X_ADDR_FORMAT,
		    MAC2STR(addr));
	if (!radius_msg_add_attr(msg, RADIUS_ATTR_CALLING_STATION_ID,
				 (u8 *) addrtxt, os_strlen(addrtxt))) {
		RADIUS_ERROR("Could not add Calling-Station-Id");
		radius_msg_free(msg);
		return -1;
	}

	if (!disconnect && t_c_clear) {
		u8 val[4] = { 0x00, 0x00, 0x00, 0x00 }; /* E=0 */

		if (!radius_msg_add_wfa(
			    msg, RADIUS_VENDOR_ATTR_WFA_HS20_T_C_FILTERING,
			    val, sizeof(val))) {
			RADIUS_DEBUG("Failed to add WFA-HS20-T-C-Filtering");
			radius_msg_free(msg);
			return -1;
		}
	}

	os_get_time(&now);
	if (!radius_msg_add_attr_int32(msg, RADIUS_ATTR_EVENT_TIMESTAMP,
				       now.sec)) {
		RADIUS_ERROR("Failed to add Event-Timestamp attribute");
		radius_msg_free(msg);
		return -1;
	}

	if (radius_msg_finish_acct(msg, (u8 *) client->shared_secret,
				   client->shared_secret_len) < 0) {
		RADIUS_ERROR("Failed to add Message-Authenticator attribute");
		radius_msg_free(msg);
		return -1;
	}

	if (wpa_debug_level <= MSG_MSGDUMP)
		radius_msg_dump(msg);

	buf = radius_msg_get_buf(msg);
	if (sendto(data->auth_sock, wpabuf_head(buf), wpabuf_len(buf), 0,
		   das_addr, das_addr_len) < 0) {
		RADIUS_ERROR("Failed to send packet - sendto: %s",
			     strerror(errno));
		radius_msg_free(msg);
		return -1;
	}

	if (disconnect) {
		radius_msg_free(client->pending_dac_disconnect_req);
		client->pending_dac_disconnect_req = msg;
		client->pending_dac_disconnect_id = identifier;
		os_memcpy(client->pending_dac_disconnect_addr, addr, ETH_ALEN);
	} else {
		radius_msg_free(client->pending_dac_coa_req);
		client->pending_dac_coa_req = msg;
		client->pending_dac_coa_id = identifier;
		os_memcpy(client->pending_dac_coa_addr, addr, ETH_ALEN);
	}

	return 0;
#else /* CONFIG_SQLITE */
	return -1;
#endif /* CONFIG_SQLITE */
}
