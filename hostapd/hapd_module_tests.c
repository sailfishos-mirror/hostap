/*
 * hostapd module tests
 * Copyright (c) 2014, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "utils/includes.h"

#include "utils/common.h"
#include "utils/module_tests.h"
#include "radius/radius.h"
#include "radius/radius_client.h"


#ifndef CONFIG_NO_RADIUS
static int radius_client_get_id_tests(void)
{
	struct hostapd_radius_servers conf;
	struct hostapd_radius_server serv;
	struct radius_client_data *radius;
	struct radius_msg *msg;
	u8 secret[] = "secret";
	const u8 addr[ETH_ALEN] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
	u8 ids[3];
	char buf[2000];
	unsigned int i, j;
	int ret = -1;

	wpa_printf(MSG_INFO, "radius_client_get_id() tests");

	os_memset(&serv, 0, sizeof(serv));
	if (hostapd_parse_ip_addr("127.0.0.1", &serv.addr) < 0)
		return -1;
	serv.port = 1;
	serv.shared_secret = secret;
	serv.shared_secret_len = os_strlen((char *) secret);

	os_memset(&conf, 0, sizeof(conf));
	conf.auth_servers = conf.auth_server = &serv;
	conf.num_auth_servers = 1;

	radius = radius_client_init(NULL, &conf);
	if (!radius)
		return -1;

	for (i = 0; i < ARRAY_SIZE(ids); i++) {
		ids[i] = radius_client_get_id(radius);
		msg = radius_msg_new(RADIUS_CODE_ACCESS_REQUEST, ids[i]);
		if (!msg)
			goto fail;
		if (radius_client_send(radius, msg, RADIUS_AUTH, addr) < 0) {
			radius_msg_free(msg);
			goto fail;
		}
	}

	/* Identifiers of pending requests are not handed out again and the
	 * pending requests remain queued. */
	for (i = 0; i < 2 * 256; i++) {
		u8 id = radius_client_get_id(radius);

		for (j = 0; j < ARRAY_SIZE(ids); j++) {
			if (id == ids[j]) {
				wpa_printf(MSG_INFO,
					   "radius_client_get_id() returned pending id %u",
					   id);
				goto fail;
			}
		}
	}

	if (radius_client_get_mib(radius, buf, sizeof(buf)) < 0 ||
	    !os_strstr(buf, "radiusAuthClientPendingRequests=3\n")) {
		wpa_printf(MSG_INFO,
			   "radius_client_get_id() removed pending requests");
		goto fail;
	}

	ret = 0;
fail:
	radius_client_deinit(radius);
	return ret;
}
#endif /* CONFIG_NO_RADIUS */


int hapd_module_tests(void)
{
	wpa_printf(MSG_INFO, "hostapd module tests");
#ifndef CONFIG_NO_RADIUS
	if (radius_client_get_id_tests() < 0)
		return -1;
#endif /* CONFIG_NO_RADIUS */
	return 0;
}
