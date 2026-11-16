CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -Ita/include
TPMLIBS = -ltss2-tctildr -ltss2-esys -ltss2-rc -ltss2-mu
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

# Attester(ゲスト)と Verifier の両方で使う。OpenSSL を使わない
ATT_SRC = att_main.c attester.c xfer.c report.c common.c keycheck.c sha256.c
VF_OBJ  = vf_main.o xfer.o ekcert.o eventlog.o report.o common.o flow.o \
          verifier.o makecred.o keycheck.o tv_optee.o

all: verifier

# WSL で動かす Verifier
verifier: $(VF_OBJ)
	$(CC) -o $@ $^ $(VFLIBS)

%.o: %.c *.h ta/include/*.h
	$(CC) $(CFLAGS) -c $< -o $@

# QEMU ゲスト(OP-TEE)で動かす Attester。build-optee.sh が
#   make attester-guest GUEST_CC=riscv64-linux-gcc SYSROOT=... OUT=build
# で呼ぶ(ホスト用の .o と混ざらないよう、.o を作らずに1回でビルドする)
GUEST_CC ?= riscv64-linux-gcc
SYSROOT  ?=
OUT      ?= build
attester-guest: $(ATT_SRC) tee_optee.c *.h ta/include/*.h
	mkdir -p $(OUT)
	$(GUEST_CC) $(CFLAGS) $(if $(SYSROOT),--sysroot=$(SYSROOT)) \
		-o $(OUT)/attester $(ATT_SRC) tee_optee.c $(TPMLIBS) -lteec

# WSL で swtpm と組み合わせて確かめるための Attester(TEE は偽物)
attester-fake: $(ATT_SRC) tee_fake.c *.h ta/include/*.h
	$(CC) $(CFLAGS) -o $@ $(ATT_SRC) tee_fake.c $(TPMLIBS) -lcrypto

.PHONY: clean run attester-guest
clean:
	rm -f *.o verifier attester-fake

# 使い捨ての swtpm 1台と偽の TEE で、4ステップを順に実行する
run: verifier attester-fake
	./run-fake-swtpm.sh
