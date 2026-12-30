ALL=ap-sae
include ../rules.include

# src/ap/Makefile does not enable SAE. FUZZ_CFLAGS is exported to the library
# builds, so all libraries of this target get these. The libraries are built
# separately for each target, i.e., this does not change the other targets.
FUZZ_CFLAGS += -DCONFIG_SAE
FUZZ_CFLAGS += -DCONFIG_ECC
FUZZ_CFLAGS += -DCONFIG_SHA256
FUZZ_CFLAGS += -DCONFIG_SHA384
FUZZ_CFLAGS += -DCONFIG_SHA512

# struct hostapd_data, struct sta_info, etc. depend on the build options, so
# these need to match src/ap/Makefile to use the same layout as libap.a.
CFLAGS += -DHOSTAPD
CFLAGS += -DNEED_AP_MLME
CFLAGS += -DCONFIG_ETH_P_OUI
CFLAGS += -DCONFIG_HS20
CFLAGS += -DCONFIG_INTERWORKING
CFLAGS += -DCONFIG_IEEE80211AC
CFLAGS += -DCONFIG_IEEE80211AX
CFLAGS += -DCONFIG_IEEE80211BE
CFLAGS += -DCONFIG_IEEE80211BN
CFLAGS += -DCONFIG_IEEE80211R
CFLAGS += -DCONFIG_IEEE80211R_AP
CFLAGS += -DCONFIG_WPS
CFLAGS += -DCONFIG_PROXYARP
CFLAGS += -DCONFIG_IPV6
CFLAGS += -DCONFIG_AIRTIME_POLICY
CFLAGS += -DCONFIG_ROBUST_AV

# The internal crypto implementation does not support ECC. libcrypto.a is used
# only for the functions that crypto_openssl.o does not provide.
OBJS += $(SRC)/crypto/crypto_openssl.o
OBJS += $(SRC)/crypto/tls_none.o
OBJS += $(SRC)/common/dragonfly.o
OBJS += $(SRC)/ap/comeback_token.o
OBJS += $(SRC)/drivers/driver_common.o

LIBS += $(SRC)/common/libcommon.a
LIBS += $(SRC)/crypto/libcrypto.a
LIBS += $(SRC)/wps/libwps.a
LIBS += $(SRC)/eap_server/libeap_server.a
LIBS += $(SRC)/eap_common/libeap_common.a
LIBS += $(SRC)/l2_packet/libl2_packet.a
LIBS += $(SRC)/ap/libap.a
LIBS += $(SRC)/eapol_auth/libeapol_auth.a
LIBS += $(SRC)/radius/libradius.a
LIBS += $(SRC)/utils/libutils.a

ELIBS += $(SRC)/crypto/libcrypto.a

OBJS += ap-sae.o

_OBJS_VAR := OBJS
include ../../../src/objs.mk

_OBJS_VAR := LIBS
include ../../../src/objs.mk

_OBJS_VAR := ELIBS
include ../../../src/objs.mk

ap-sae: $(OBJS) $(LIBS)
	$(LDO) $(LDFLAGS) -o $@ $^ $(LIBS) $(ELIBS) -lcrypto

clean: common-clean
	rm -f ap-sae *~ *.o *.d ../*~ ../*.o ../*.d

test: ap-sae
	@for i in corpus/*; do ./ap-sae $$i || exit 1; done
