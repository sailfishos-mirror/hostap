/*
 * NAN attribute parsing - fuzzer
 * Copyright (c) 2026
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "common/ieee802_11_defs.h"
#include "nan/nan_i.h"
#include "../fuzzer-common.h"


static volatile u8 sink;


/*
 * Every range the parser returns has to point into the input buffer. Read all
 * of its octets so that ASan notices if it does not.
 */
static void check_range(const u8 *data, size_t size, const u8 *ptr, size_t len)
{
	size_t i;

	if (!ptr) {
		if (len)
			abort();
		return;
	}

	if (ptr < data || ptr > data + size ||
	    len > (size_t) (data + size - ptr))
		abort();

	for (i = 0; i < len; i++)
		sink ^= ptr[i];
}


static void check_list(const u8 *data, size_t size, struct dl_list *list)
{
	struct nan_attrs_entry *entry;

	dl_list_for_each(entry, list, struct nan_attrs_entry, list)
		check_range(data, size, entry->ptr, entry->len);
}


int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct nan_attrs attrs;

	wpa_fuzzer_set_debug_level();

	if (size > 10000)
		return 0;

	/* The parser releases its allocations itself on failure */
	if (nan_parse_attrs(data, size, &attrs))
		return 0;

	check_list(data, size, &attrs.serv_desc_ext);
	check_list(data, size, &attrs.avail);
	check_list(data, size, &attrs.ndc);
	check_list(data, size, &attrs.ulw);
	check_list(data, size, &attrs.dev_capa);
	check_list(data, size, &attrs.element_container);

	check_range(data, size, attrs.ndp, attrs.ndp_len);
	check_range(data, size, attrs.ndl, attrs.ndl_len);
	check_range(data, size, attrs.ndl_qos, attrs.ndl_qos_len);
	check_range(data, size, attrs.cipher_suite_info,
		    attrs.cipher_suite_info_len);
	check_range(data, size, attrs.sec_ctxt_info, attrs.sec_ctxt_info_len);
	check_range(data, size, attrs.shared_key_desc,
		    attrs.shared_key_desc_len);
	check_range(data, size, attrs.dev_capa_ext, attrs.dev_capa_ext_len);
	check_range(data, size, attrs.npba, attrs.npba_len);
	check_range(data, size, attrs.pbea, attrs.pbea_len);
	check_range(data, size, attrs.nira, attrs.nira_len);
	check_range(data, size, attrs.irsa, attrs.irsa_len);
	check_range(data, size, attrs.rsia, attrs.rsia_len);
	check_range(data, size, attrs.rka, attrs.rka_len);
	check_range(data, size, attrs.ndpe, attrs.ndpe_len);

	nan_attrs_clear(&attrs);

	return 0;
}
