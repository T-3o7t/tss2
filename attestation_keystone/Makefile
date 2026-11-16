CC      = gcc
CFLAGS  = -Wall -Wextra -O2
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

# Keystone の SM・enclave の署名(SHA3-512 を使う Ed25519 の変種)の検証コード。
# OpenSSL の Ed25519 では検証できないので同梱している(third_party/keystone-crypto)
KC      = third_party/keystone-crypto
KC_OBJ  = $(KC)/fe.o $(KC)/ge.o $(KC)/sc.o $(KC)/verify.o $(KC)/sha3.o

VF_OBJ  = vf_main.o xfer.o ekcert.o eventlog.o report.o common.o flow.o \
          verifier.o makecred.o keycheck.o tv_keystone.o

all: verifier measure-keystone

# WSL で動かす Verifier
verifier: $(VF_OBJ) $(KC_OBJ)
	$(CC) -o $@ $^ $(VFLIBS)

tv_keystone.o: tv_keystone.c *.h
	$(CC) $(CFLAGS) -I$(KC) -c $< -o $@

%.o: %.c *.h
	$(CC) $(CFLAGS) -c $< -o $@

$(KC)/%.o: $(KC)/%.c
	$(CC) -O2 -I$(KC) -c $< -o $@

# enclave の測定値(Reference Value)をビルド成果物から計算するツール
measure-keystone: tools/measure_keystone.c $(KC)/sha3.o
	$(CC) $(CFLAGS) -I$(KC) -o $@ $^

.PHONY: clean
clean:
	rm -f *.o $(KC)/*.o verifier measure-keystone
