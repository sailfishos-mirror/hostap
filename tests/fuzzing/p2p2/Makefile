ALL=p2p2
include ../rules.include

CFLAGS += -DCONFIG_P2P
CFLAGS += -DCONFIG_WPS
CFLAGS += -DCONFIG_WIFI_DISPLAY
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
OBJS += $(SRC)/common/gas.o
OBJS += $(SRC)/common/ieee802_11_common.o
OBJS += $(SRC)/common/sae.o
OBJS += $(SRC)/common/wpa_common.o
OBJS += $(SRC)/crypto/crypto_openssl.o
OBJS += $(SRC)/crypto/dh_groups.o
OBJS += $(SRC)/crypto/sha1-prf.o
OBJS += $(SRC)/crypto/sha256-kdf.o
OBJS += $(SRC)/crypto/sha256-prf.o
OBJS += $(SRC)/crypto/sha384-kdf.o
OBJS += $(SRC)/crypto/sha384-prf.o
OBJS += $(SRC)/p2p/p2p.o
OBJS += $(SRC)/p2p/p2p_build.o
OBJS += $(SRC)/p2p/p2p_dev_disc.o
OBJS += $(SRC)/p2p/p2p_go_neg.o
OBJS += $(SRC)/p2p/p2p_group.o
OBJS += $(SRC)/p2p/p2p_invitation.o
OBJS += $(SRC)/p2p/p2p_parse.o
OBJS += $(SRC)/p2p/p2p_pd.o
OBJS += $(SRC)/p2p/p2p_sd.o
OBJS += $(SRC)/p2p/p2p_utils.o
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
OBJS += $(SRC)/wps/wps_attr_build.o
OBJS += $(SRC)/wps/wps_attr_parse.o
OBJS += $(SRC)/wps/wps_common.o
OBJS += $(SRC)/wps/wps_dev_attr.o

OBJS += p2p2.o

LIBS += -lcrypto

_OBJS_VAR := OBJS
include ../../../src/objs.mk

p2p2: $(OBJS)
	$(LDO) $(LDFLAGS) -o $@ $^ $(LIBS)

clean: common-clean
	rm -f p2p2 *~ *.o *.d ../*~ ../*.o ../*.d

test: p2p2
	@for i in corpus/*; do ./p2p2 $$i || exit 1; done
