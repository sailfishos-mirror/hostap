ALL=nan-rx
include ../rules.include

CFLAGS += -DCONFIG_NAN
CFLAGS += -DCONFIG_PASN
CFLAGS += -DCONFIG_SAE
CFLAGS += -DCONFIG_SHA256
CFLAGS += -DCONFIG_SHA384
CFLAGS += -DCONFIG_ECC
CFLAGS += -DCONFIG_IEEE80211R
CFLAGS += -DCONFIG_PTKSA_CACHE

OBJS += $(SRC)/ap/comeback_token.o
OBJS += $(SRC)/ap/pmksa_cache_auth.o
OBJS += $(SRC)/common/dragonfly.o
OBJS += $(SRC)/common/ieee802_11_common.o
OBJS += $(SRC)/common/nan_de.o
OBJS += $(SRC)/common/sae.o
OBJS += $(SRC)/common/wpa_common.o
OBJS += $(SRC)/crypto/crypto_openssl.o
OBJS += $(SRC)/crypto/dh_groups.o
OBJS += $(SRC)/crypto/sha1-prf.o
OBJS += $(SRC)/crypto/sha256-kdf.o
OBJS += $(SRC)/crypto/sha256-prf.o
OBJS += $(SRC)/crypto/sha384-kdf.o
OBJS += $(SRC)/crypto/sha384-prf.o
OBJS += $(SRC)/nan/nan.o
OBJS += $(SRC)/nan/nan_bootstrap.o
OBJS += $(SRC)/nan/nan_cm.o
OBJS += $(SRC)/nan/nan_crypto.o
OBJS += $(SRC)/nan/nan_ndl.o
OBJS += $(SRC)/nan/nan_ndp.o
OBJS += $(SRC)/nan/nan_pairing.o
OBJS += $(SRC)/nan/nan_sec.o
OBJS += $(SRC)/nan/nan_util.o
OBJS += $(SRC)/pasn/pasn_common.o
OBJS += $(SRC)/pasn/pasn_initiator.o
OBJS += $(SRC)/pasn/pasn_responder.o
OBJS += $(SRC)/rsn_supp/pmksa_cache.o
OBJS += $(SRC)/rsn_supp/wpa_ie.o
OBJS += $(SRC)/utils/bitfield.o
OBJS += $(SRC)/utils/common.o
OBJS += $(SRC)/utils/crc32.o
OBJS += $(SRC)/utils/eloop.o
OBJS += $(SRC)/utils/os_unix.o
OBJS += $(SRC)/utils/wpa_debug.o
OBJS += $(SRC)/utils/wpabuf.o

OBJS += nan-rx.o

LIBS += -lcrypto

_OBJS_VAR := OBJS
include ../../../src/objs.mk

nan-rx: $(OBJS)
	$(LDO) $(LDFLAGS) -o $@ $^ $(LIBS)

clean: common-clean
	rm -f nan-rx *~ *.o *.d ../*~ ../*.o ../*.d

test: nan-rx
	@for i in corpus/*; do ./nan-rx $$i || exit 1; done
