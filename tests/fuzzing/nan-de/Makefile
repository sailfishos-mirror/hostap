ALL=nan-de
include ../rules.include

CFLAGS += -DCONFIG_NAN_USD
CFLAGS += -DCONFIG_SHA256
CFLAGS += -DCONFIG_SHA384
CFLAGS += -DCONFIG_ECC

OBJS += $(SRC)/common/ieee802_11_common.o
OBJS += $(SRC)/common/nan_de.o
OBJS += $(SRC)/crypto/crypto_openssl.o
OBJS += $(SRC)/crypto/sha256-kdf.o
OBJS += $(SRC)/crypto/sha256-prf.o
OBJS += $(SRC)/crypto/sha384-kdf.o
OBJS += $(SRC)/crypto/sha384-prf.o
OBJS += $(SRC)/nan/nan_crypto.o
OBJS += $(SRC)/utils/bitfield.o
OBJS += $(SRC)/utils/common.o
OBJS += $(SRC)/utils/crc32.o
OBJS += $(SRC)/utils/eloop.o
OBJS += $(SRC)/utils/os_unix.o
OBJS += $(SRC)/utils/wpa_debug.o
OBJS += $(SRC)/utils/wpabuf.o

OBJS += nan-de.o

LIBS += -lcrypto

_OBJS_VAR := OBJS
include ../../../src/objs.mk

nan-de: $(OBJS)
	$(LDO) $(LDFLAGS) -o $@ $^ $(LIBS)

clean: common-clean
	rm -f nan-de *~ *.o *.d ../*~ ../*.o ../*.d

test: nan-de
	@for i in corpus/*; do ./nan-de $$i || exit 1; done
