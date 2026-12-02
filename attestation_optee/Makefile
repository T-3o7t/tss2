# ソースの置き場所
#   common/    Attester と Verifier の両方で使う(OpenSSL を使わない)
#   attester/  QEMU ゲストで動かす Attester と、TEE の口(tee_backend.h)の実装
#   verifier/  WSL で動かす Verifier と、TEE のレポートの検証(tee_verify.h)の実装
#   ta/        OP-TEE の TA(build-optee.sh が TA devkit でビルドする)
# WSL 用の実行ファイルは bin/、.o は build/obj/ に作る
# -I を変えたら compile_flags.txt(nvim の clangd がヘッダを探すのに使う)も合わせる
CC      = gcc
INC     = -Icommon -Iattester -Iverifier -Ita/include
CFLAGS  = -Wall -Wextra -O2 $(INC)
TPMLIBS = -ltss2-tctildr -ltss2-esys -ltss2-rc -ltss2-mu
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

ATT_SRC = $(addprefix common/,common.c xfer.c report.c keycheck.c sha256.c) \
          attester/att_main.c attester/attester.c
VF_SRC  = $(addprefix common/,common.c xfer.c report.c keycheck.c) \
          $(addprefix verifier/,vf_main.c verifier.c makecred.c ekcert.c \
                                eventlog.c flow.c tv_optee.c)
OBJDIR  = build/obj
VF_OBJ  = $(patsubst %.c,$(OBJDIR)/%.o,$(VF_SRC))
HDRS    = $(wildcard common/*.h attester/*.h verifier/*.h ta/include/*.h)

all: bin/verifier

# WSL で動かす Verifier
bin/verifier: $(VF_OBJ)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(VFLIBS)

$(OBJDIR)/%.o: %.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

# QEMU ゲスト(OP-TEE)で動かす Attester。build-optee.sh が
#   make attester-guest GUEST_CC=riscv64-linux-gcc SYSROOT=... OUT=build
# で呼ぶ(ホスト用の .o と混ざらないよう、.o を作らずに1回でビルドする)
GUEST_CC ?= riscv64-linux-gcc
SYSROOT  ?=
OUT      ?= build
attester-guest: $(ATT_SRC) attester/tee_optee.c $(HDRS)
	mkdir -p $(OUT)
	$(GUEST_CC) $(CFLAGS) $(if $(SYSROOT),--sysroot=$(SYSROOT)) \
		-o $(OUT)/attester $(ATT_SRC) attester/tee_optee.c $(TPMLIBS) -lteec

# WSL で swtpm と組み合わせて確かめるための Attester(TEE は偽物)
bin/attester-fake: $(ATT_SRC) attester/tee_fake.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -o $@ $(ATT_SRC) attester/tee_fake.c $(TPMLIBS) -lcrypto

.PHONY: all clean run attester-guest
clean:
	rm -rf $(OBJDIR) bin

# 使い捨ての swtpm 1台と偽の TEE で、4ステップを順に実行する
run: bin/verifier bin/attester-fake
	./run-fake-swtpm.sh
