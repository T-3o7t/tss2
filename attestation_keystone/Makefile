# ソースの置き場所
#   common/    Attester・enclave・Verifier で使う(OpenSSL を使わない)
#   attester/  QEMU ゲストで動かす Attester と、TEE の口(tee_backend.h)の実装
#   verifier/  WSL で動かす Verifier と、TEE のレポートの検証(tee_verify.h)の実装
#   eapp/      enclave(build-keystone.sh が keystone の examples としてビルドする)
#   tools/     enclave の測定値を計算するツール
# Attester と enclave は CMakeLists.txt でビルドする(build-keystone.sh)。
# WSL 用の実行ファイルは bin/、.o は build/obj/ に作る
# -I を変えたら compile_flags.txt(nvim の clangd がヘッダを探すのに使う)も合わせる
CC      = gcc
INC     = -Icommon -Iattester -Iverifier
CFLAGS  = -Wall -Wextra -O2 $(INC)
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

# Keystone の SM・enclave の署名(SHA3-512 を使う Ed25519 の変種)の検証コード。
# OpenSSL の Ed25519 では検証できないので同梱している(third_party/keystone-crypto)
KC      = third_party/keystone-crypto
KC_SRC  = $(addprefix $(KC)/,fe.c ge.c sc.c verify.c sha3.c)

VF_SRC  = $(addprefix common/,common.c xfer.c report.c keycheck.c) \
          $(addprefix verifier/,vf_main.c verifier.c makecred.c ekcert.c \
                                eventlog.c flow.c tv_keystone.c)
OBJDIR  = build/obj
VF_OBJ  = $(patsubst %.c,$(OBJDIR)/%.o,$(VF_SRC))
KC_OBJ  = $(patsubst %.c,$(OBJDIR)/%.o,$(KC_SRC))
HDRS    = $(wildcard common/*.h attester/*.h verifier/*.h)

all: bin/verifier bin/measure-keystone

# WSL で動かす Verifier
bin/verifier: $(VF_OBJ) $(KC_OBJ)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(VFLIBS)

$(OBJDIR)/verifier/tv_keystone.o: verifier/tv_keystone.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -I$(KC) -c $< -o $@

$(OBJDIR)/$(KC)/%.o: $(KC)/%.c
	@mkdir -p $(@D)
	$(CC) -O2 -I$(KC) -c $< -o $@

$(OBJDIR)/%.o: %.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

# enclave の測定値(Reference Value)をビルド成果物から計算するツール
bin/measure-keystone: tools/measure_keystone.c $(OBJDIR)/$(KC)/sha3.o
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -I$(KC) -o $@ $^

.PHONY: all clean
clean:
	rm -rf $(OBJDIR) bin
