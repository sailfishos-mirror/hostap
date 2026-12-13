ALL=nan-attrs
include ../rules.include

CFLAGS += -DCONFIG_NAN
CFLAGS += -DCONFIG_PASN
CFLAGS += -DCONFIG_SHA256
CFLAGS += -DCONFIG_SHA384
CFLAGS += -DCONFIG_ECC

OBJS += $(SRC)/common/ieee802_11_common.o
OBJS += $(SRC)/crypto/crypto_openssl.o
OBJS += $(SRC)/crypto/sha256-kdf.o
OBJS += $(SRC)/crypto/sha256-prf.o
OBJS += $(SRC)/crypto/sha384-prf.o
OBJS += $(SRC)/nan/nan_crypto.o
OBJS += $(SRC)/nan/nan_util.o
OBJS += $(SRC)/utils/bitfield.o
OBJS += $(SRC)/utils/common.o
OBJS += $(SRC)/utils/os_unix.o
OBJS += $(SRC)/utils/wpa_debug.o
OBJS += $(SRC)/utils/wpabuf.o

OBJS += nan-attrs.o

LIBS += -lcrypto

_OBJS_VAR := OBJS
include ../../../src/objs.mk

nan-attrs: $(OBJS)
	$(LDO) $(LDFLAGS) -o $@ $^ $(LIBS)

clean: common-clean
	rm -f nan-attrs *~ *.o *.d ../*~ ../*.o ../*.d

test: nan-attrs
	@for i in corpus/*; do ./nan-attrs $$i || exit 1; done
