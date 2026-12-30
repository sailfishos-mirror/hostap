/*
 * External password backend for PKCS#11 tokens
 * Copyright (c) 2026, Angelo Compagnucci <angelo.compagnucci@gmail.com>
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 *
 * Passwords are data objects (CKO_DATA) on a PKCS#11 token. The object label
 * (CKA_LABEL) is the password name and the object value (CKA_VALUE) is the
 * password. Objects stored by the backend are private token objects.
 *
 * The backend parameter is a PKCS#11 URI (RFC 7512) that selects the token. The
 * scheme "pkcs11:" is also the backend name, so it is given only once:
 *
 * ext_password_backend=pkcs11:token=wifi?pin-source=file:/etc/pin
 *
 * p11-kit parses the URI and loads the PKCS#11 modules. If the URI has
 * module-path, only that module is loaded. With CONFIG_TLS_ENGINE_TRUSTED_PATH
 * it must pass os_lib_path_trusted(). Otherwise the modules registered in the
 * p11-kit configuration are used, or only the one named by module-name. The
 * first token that matches the module, slot and token attributes is used. The
 * user PIN comes from pin-value or from the first line of the pin-source file,
 * not from both.
 */

#include "includes.h"
#ifdef CONFIG_TLS_ENGINE_TRUSTED_PATH
#include <limits.h>
#endif /* CONFIG_TLS_ENGINE_TRUSTED_PATH */
#include <p11-kit/p11-kit.h>
#include <p11-kit/uri.h>

#include "utils/common.h"
#include "ext_password_i.h"


#define PKCS11_FIND_OBJECTS 8
#define PKCS11_MAX_PASSWORD_LEN 4096


struct ext_password_pkcs11_data {
	CK_FUNCTION_LIST **modules; /* NULL terminated */
	int registered; /* modules of the p11-kit configuration */
	P11KitUri *uri;
	const char *pin_file; /* path from pin-source, or NULL */
	bool pin_refused; /* do not use the PIN again */
};


/* A login is done only when the URI has a PIN */
static bool has_pin(struct ext_password_pkcs11_data *data)
{
	return p11_kit_uri_get_pin_value(data->uri) || data->pin_file;
}


static void ext_password_pkcs11_deinit(void *ctx)
{
	struct ext_password_pkcs11_data *data = ctx;

	if (data->modules && data->registered) {
		p11_kit_modules_release(data->modules);
	} else if (data->modules) {
		p11_kit_module_release(data->modules[0]);
		os_free(data->modules);
	}
	p11_kit_uri_free(data->uri);
	os_free(data);
}


/* Load the module named by module-path, as a NULL terminated list */
static CK_FUNCTION_LIST ** load_module(const char *path)
{
	CK_FUNCTION_LIST **modules;
#ifdef CONFIG_TLS_ENGINE_TRUSTED_PATH
	char real_path[PATH_MAX];

	if (os_lib_path_trusted(path, real_path) < 0) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Cannot load %s: not a trusted path",
			   path);
		return NULL;
	}
	path = real_path;
#endif /* CONFIG_TLS_ENGINE_TRUSTED_PATH */

	modules = os_calloc(2, sizeof(*modules));
	if (!modules)
		return NULL;

	modules[0] = p11_kit_module_load(path, 0);
	if (!modules[0]) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: Cannot load %s: %s",
			   path, p11_kit_message());
		os_free(modules);
		return NULL;
	}

	wpa_printf(MSG_DEBUG, "EXT PW PKCS11: Loaded %s", path);
	return modules;
}


/**
 * ext_password_pkcs11_init - Initialize the PKCS#11 password backend
 * @params: PKCS#11 URI of the token
 * Returns: Pointer to the initialized backend or %NULL on failure
 */
static void * ext_password_pkcs11_init(const char *params)
{
	struct ext_password_pkcs11_data *data;
	const char *path;
	char *uri = NULL;
	size_t len = 0;
	int res;

	if (!params)
		params = "";

	data = os_zalloc(sizeof(*data));
	if (!data)
		return NULL;
	data->uri = p11_kit_uri_new();
	if (!data->uri)
		goto fail;

	/* "pkcs11:" was taken as the backend name, so add it back */
	if (!str_starts(params, "pkcs11:")) {
		len = 7 + os_strlen(params) + 1;
		uri = os_malloc(len);
		if (!uri)
			goto fail;
		os_snprintf(uri, len, "pkcs11:%s", params);
		params = uri;
	}

	res = p11_kit_uri_parse(params,
				P11_KIT_URI_FOR_MODULE_WITH_VERSION |
				P11_KIT_URI_FOR_SLOT | P11_KIT_URI_FOR_TOKEN,
				data->uri);
	/* The URI may hold the PIN */
	bin_clear_free(uri, len);
	if (res != P11_KIT_URI_OK) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: Invalid PKCS#11 URI: %s",
			   p11_kit_uri_message(res));
		goto fail;
	}
	if (p11_kit_uri_any_unrecognized(data->uri)) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Unsupported attribute in the PKCS#11 URI");
		goto fail;
	}

	/* Refuse a URI with both PIN attributes (RFC 7512, 2.3) */
	if (p11_kit_uri_get_pin_value(data->uri) &&
	    p11_kit_uri_get_pin_source(data->uri)) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: pin-value and pin-source cannot be used together");
		goto fail;
	}

	data->pin_file = p11_kit_uri_get_pin_source(data->uri);
	if (data->pin_file) {
		if (str_starts(data->pin_file, "file:"))
			data->pin_file += 5;
		if (data->pin_file[0] != '/') {
			wpa_printf(MSG_ERROR,
				   "EXT PW PKCS11: pin-source must be file:<path> or <path>, with an absolute path");
			goto fail;
		}
	}

	path = p11_kit_uri_get_module_path(data->uri);
	if (path) {
		data->modules = load_module(path);
	} else {
		data->modules = p11_kit_modules_load(NULL, 0);
		data->registered = 1;
		if (data->modules && !data->modules[0])
			wpa_printf(MSG_INFO,
				   "EXT PW PKCS11: No PKCS#11 module registered with p11-kit");
	}
	if (!data->modules) {
		if (!path)
			wpa_printf(MSG_ERROR,
				   "EXT PW PKCS11: Cannot load the PKCS#11 modules: %s",
				   p11_kit_message());
		goto fail;
	}

	if (!has_pin(data))
		wpa_printf(MSG_WARNING,
			   "EXT PW PKCS11: No pin-value or pin-source in the PKCS#11 URI - only public objects can be read");

	return data;

fail:
	ext_password_pkcs11_deinit(data);
	return NULL;
}


/* Check if the module matches module-name */
static bool module_name_match(struct ext_password_pkcs11_data *data,
			      CK_FUNCTION_LIST *module)
{
	const char *wanted = p11_kit_uri_get_module_name(data->uri);
	char *name;
	bool match;

	if (!wanted)
		return true;

	name = p11_kit_module_get_name(module);
	match = name && os_strcmp(name, wanted) == 0;
	free(name);

	return match;
}


/* Check if the initialized module matches the library attributes */
static bool module_info_match(struct ext_password_pkcs11_data *data,
			      CK_FUNCTION_LIST *module)
{
	CK_INFO info;

	return module->C_GetInfo(&info) == CKR_OK &&
		p11_kit_uri_match_module_info(data->uri, &info);
}


/*
 * Find the first module and slot with a token that matches the URI. The module
 * is left initialized.
 *
 * Modules are initialized only while they are used. The OpenSSL PKCS#11 engine
 * can use the same module directly, and finalizing the module ends its use for
 * the whole process. The process can also fork after the backend is created,
 * and a module needs a new initialization then.
 */
static int find_token(struct ext_password_pkcs11_data *data,
		      CK_FUNCTION_LIST **module, CK_SLOT_ID *slot)
{
	CK_SLOT_ID slot_id = p11_kit_uri_get_slot_id(data->uri);
	CK_FUNCTION_LIST **m;

	for (m = data->modules; *m; m++) {
		CK_SLOT_ID *slots;
		CK_ULONG count = 0, i;
		CK_RV rv;

		if (!module_name_match(data, *m))
			continue;
		rv = p11_kit_module_initialize(*m);
		if (rv != CKR_OK) {
			wpa_printf(data->registered ? MSG_DEBUG : MSG_ERROR,
				   "EXT PW PKCS11: Cannot initialize a module: %s",
				   p11_kit_strerror(rv));
			continue;
		}

		if (!module_info_match(data, *m) ||
		    (*m)->C_GetSlotList(CK_TRUE, NULL, &count) != CKR_OK ||
		    count == 0) {
			p11_kit_module_finalize(*m);
			continue;
		}

		slots = os_calloc(count, sizeof(*slots));
		if (!slots) {
			p11_kit_module_finalize(*m);
			return -1;
		}
		if ((*m)->C_GetSlotList(CK_TRUE, slots, &count) != CKR_OK)
			count = 0;

		for (i = 0; i < count; i++) {
			CK_SLOT_INFO slot_info;
			CK_TOKEN_INFO token_info;

			if (slot_id != (CK_SLOT_ID) -1 && slot_id != slots[i])
				continue;
			if ((*m)->C_GetSlotInfo(slots[i], &slot_info) !=
			    CKR_OK ||
			    !p11_kit_uri_match_slot_info(data->uri,
							 &slot_info) ||
			    (*m)->C_GetTokenInfo(slots[i], &token_info) !=
			    CKR_OK ||
			    !p11_kit_uri_match_token_info(data->uri,
							  &token_info))
				continue;
			*module = *m;
			*slot = slots[i];
			os_free(slots);
			return 0;
		}
		os_free(slots);
		p11_kit_module_finalize(*m);
	}

	wpa_printf(MSG_ERROR, "EXT PW PKCS11: No token matches the PKCS#11 URI");
	return -1;
}


/* Get the PIN from pin-value or the first line of the pin-source file */
static char * get_pin(struct ext_password_pkcs11_data *data)
{
	const char *value = p11_kit_uri_get_pin_value(data->uri);
	char *buf, *pin;
	size_t len;

	if (value)
		return os_strdup(value);

	buf = os_readfile(data->pin_file, &len);
	if (!buf) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: Cannot read PIN from %s",
			   data->pin_file);
		return NULL;
	}
	pin = dup_binstr(buf, len);
	bin_clear_free(buf, len);
	if (!pin)
		return NULL;
	pin[strcspn(pin, "\r\n")] = '\0';
	return pin;
}


static void close_session(CK_FUNCTION_LIST *module, CK_SESSION_HANDLE session)
{
	module->C_CloseSession(session);
	p11_kit_module_finalize(module);
}


/* Check if the login failed because of the PIN */
static bool is_pin_error(CK_RV rv)
{
	return rv == CKR_PIN_INCORRECT || rv == CKR_PIN_INVALID ||
		rv == CKR_PIN_LEN_RANGE || rv == CKR_PIN_EXPIRED ||
		rv == CKR_PIN_LOCKED;
}


static int open_session(struct ext_password_pkcs11_data *data, bool rw,
			CK_FUNCTION_LIST **module, CK_SESSION_HANDLE *session)
{
	CK_SLOT_ID slot;
	char *pin;
	CK_RV rv;

	if (data->pin_refused) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Not using the PIN again, because the token refused it");
		return -1;
	}

	if (find_token(data, module, &slot) < 0)
		return -1;

	rv = (*module)->C_OpenSession(slot, CKF_SERIAL_SESSION |
				      (rw ? CKF_RW_SESSION : 0),
				      NULL, NULL, session);
	if (rv != CKR_OK) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: C_OpenSession failed: %s",
			   p11_kit_strerror(rv));
		p11_kit_module_finalize(*module);
		return -1;
	}

	if (!has_pin(data))
		return 0;

	pin = get_pin(data);
	if (!pin)
		goto fail;
	if (!pin[0]) {
		/* Do not waste a login attempt */
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: The PIN is empty");
		os_free(pin);
		goto fail;
	}
	/* All sessions of the module share the login state, so do not log
	 * out here. */
	rv = (*module)->C_Login(*session, CKU_USER, (CK_UTF8CHAR_PTR) pin,
				os_strlen(pin));
	str_clear_free(pin);
	if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: C_Login failed: %s",
			   p11_kit_strerror(rv));
		/* A token can lock after a few logins with a wrong PIN, and a
		 * connection is tried again automatically. */
		data->pin_refused = is_pin_error(rv);
		goto fail;
	}
	return 0;

fail:
	close_session(*module, *session);
	return -1;
}


/*
 * Find all data objects with the label name. With private_only, leave out the
 * public ones. The caller frees objects.
 */
static int find_objects(CK_FUNCTION_LIST *module, CK_SESSION_HANDLE session,
			const char *name, bool private_only,
			CK_OBJECT_HANDLE **objects, size_t *count)
{
	CK_OBJECT_CLASS class = CKO_DATA;
	CK_BBOOL ck_true = CK_TRUE;
	CK_ATTRIBUTE templ[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_LABEL, (void *) name, os_strlen(name) },
		{ CKA_PRIVATE, &ck_true, sizeof(ck_true) },
	};
	CK_ULONG found;
	CK_RV rv;

	*objects = NULL;
	*count = 0;

	rv = module->C_FindObjectsInit(session, templ, private_only ? 3 : 2);
	if (rv != CKR_OK) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: C_FindObjectsInit failed: %s",
			   p11_kit_strerror(rv));
		return -1;
	}
	do {
		CK_OBJECT_HANDLE *n;

		n = os_realloc_array(*objects, *count + PKCS11_FIND_OBJECTS,
				     sizeof(*n));
		if (!n) {
			rv = CKR_HOST_MEMORY;
			break;
		}
		*objects = n;
		found = 0;
		rv = module->C_FindObjects(session, *objects + *count,
					   PKCS11_FIND_OBJECTS, &found);
		if (rv == CKR_OK)
			*count += found;
	} while (rv == CKR_OK && found > 0);
	module->C_FindObjectsFinal(session);
	if (rv != CKR_OK) {
		wpa_printf(MSG_ERROR, "EXT PW PKCS11: C_FindObjects failed: %s",
			   p11_kit_strerror(rv));
		os_free(*objects);
		*objects = NULL;
		return -1;
	}
	return 0;
}


/**
 * ext_password_pkcs11_get - Read a password from the PKCS#11 token
 * @ctx: The PKCS#11 password backend
 * @name: CKA_LABEL of the data object holding the password
 * Returns: Buffer containing the password or %NULL if not found
 *
 * With a PIN, only private objects are used. Anyone who can write to the token
 * can create a public object, also without the PIN. More than one object with
 * the same label is an error, because nothing tells which one is right.
 */
static struct wpabuf * ext_password_pkcs11_get(void *ctx, const char *name)
{
	struct ext_password_pkcs11_data *data = ctx;
	struct wpabuf *pw = NULL;
	CK_FUNCTION_LIST *module;
	CK_SESSION_HANDLE session;
	CK_OBJECT_HANDLE *objects = NULL;
	CK_ATTRIBUTE value = { CKA_VALUE, NULL, 0 };
	size_t count;
	CK_RV rv;

	wpa_printf(MSG_DEBUG, "EXT PW PKCS11: get(%s)", name);

	if (open_session(data, false, &module, &session) < 0)
		return NULL;

	if (find_objects(module, session, name, has_pin(data), &objects,
			 &count) < 0)
		goto out;
	if (count == 0) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Password for '%s' was not found",
			   name);
		goto out;
	}
	if (count > 1) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: More than one object for '%s'",
			   name);
		goto out;
	}

	rv = module->C_GetAttributeValue(session, objects[0], &value, 1);
	if (rv != CKR_OK || value.ulValueLen == CK_UNAVAILABLE_INFORMATION) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Cannot read password '%s': %s",
			   name, p11_kit_strerror(rv));
		goto out;
	}
	if (value.ulValueLen > PKCS11_MAX_PASSWORD_LEN) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Password '%s' is too long", name);
		goto out;
	}

	pw = ext_password_alloc(value.ulValueLen);
	if (!pw)
		goto out;
	value.pValue = wpabuf_put(pw, value.ulValueLen);
	rv = module->C_GetAttributeValue(session, objects[0], &value, 1);
	if (rv != CKR_OK || value.ulValueLen != wpabuf_len(pw)) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Cannot read password '%s': %s",
			   name, p11_kit_strerror(rv));
		ext_password_free(pw);
		pw = NULL;
	}

out:
	os_free(objects);
	close_session(module, session);
	return pw;
}


/**
 * ext_password_pkcs11_set - Store a password on the PKCS#11 token
 * @ctx: The PKCS#11 password backend
 * @name: CKA_LABEL of the data object holding the password
 * @pw: Password to store
 * Returns: 0 on success, -1 on failure
 *
 * Create a new private object, then destroy the old private objects with the
 * same label. Public objects are left alone, because they are not used when
 * there is a PIN. Without a PIN the new object could only be public, so nothing
 * is stored.
 *
 * CKA_VALUE is not updated in place, because SoftHSM and OP-TEE refuse it,
 * and tpm2-pkcs11 accepts it but loses the value.
 */
static int ext_password_pkcs11_set(void *ctx, const char *name,
				   const struct wpabuf *pw)
{
	struct ext_password_pkcs11_data *data = ctx;
	CK_OBJECT_HANDLE *objects = NULL, object;
	CK_FUNCTION_LIST *module;
	CK_SESSION_HANDLE session;
	CK_OBJECT_CLASS class = CKO_DATA;
	CK_BBOOL ck_true = CK_TRUE;
	CK_ATTRIBUTE templ[] = {
		{ CKA_CLASS, &class, sizeof(class) },
		{ CKA_TOKEN, &ck_true, sizeof(ck_true) },
		{ CKA_PRIVATE, &ck_true, sizeof(ck_true) },
		{ CKA_LABEL, (void *) name, os_strlen(name) },
		{ CKA_VALUE, (void *) wpabuf_head(pw), wpabuf_len(pw) },
	};
	size_t count, i;
	int ret = -1;
	CK_RV rv;

	wpa_printf(MSG_DEBUG, "EXT PW PKCS11: set(%s)", name);

	if (!has_pin(data)) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Cannot store password '%s' without a PIN",
			   name);
		return -1;
	}

	if (open_session(data, true, &module, &session) < 0)
		return -1;

	if (find_objects(module, session, name, true, &objects, &count) < 0)
		goto out;

	rv = module->C_CreateObject(session, templ, ARRAY_SIZE(templ), &object);
	if (rv != CKR_OK) {
		wpa_printf(MSG_ERROR,
			   "EXT PW PKCS11: Cannot store password '%s': %s",
			   name, p11_kit_strerror(rv));
		goto out;
	}

	for (i = 0; i < count; i++) {
		rv = module->C_DestroyObject(session, objects[i]);
		if (rv != CKR_OK) {
			wpa_printf(MSG_ERROR,
				   "EXT PW PKCS11: Cannot remove an old '%s': %s",
				   name, p11_kit_strerror(rv));
			/* Keep the old password if it is still complete, but
			 * never leave the label without any password */
			if (i == 0 &&
			    module->C_DestroyObject(session, object) != CKR_OK)
				wpa_printf(MSG_ERROR,
					   "EXT PW PKCS11: Cannot remove the new '%s'",
					   name);
			goto out;
		}
	}
	ret = 0;

out:
	os_free(objects);
	close_session(module, session);
	return ret;
}


const struct ext_password_backend ext_password_pkcs11 = {
	.name = "pkcs11",
	.init = ext_password_pkcs11_init,
	.deinit = ext_password_pkcs11_deinit,
	.get = ext_password_pkcs11_get,
	.set = ext_password_pkcs11_set,
};
