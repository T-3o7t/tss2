# ソースの置き場所
#   common/    Attester と Verifier の両方で使う(ファイルの受け渡し、結果の表示)
#   attester/  TPM のある実機で動かす Attester
#   verifier/  Verifier。Attester も EK・AK の検査と Quote の作成に
#              verifier.c・makecred.c・flow.c・ekcert.c を使う
# 実行ファイルは bin/、.o は build/obj/ に作る
# -I を変えたら compile_flags.txt(nvim の clangd がヘッダを探すのに使う)も合わせる
# run-p550.sh は Makefile・common/・attester/・verifier/ を P550 に送り、
# P550 の上で make bin/attester を実行する
CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -I/usr/include/tss2 -Icommon -Iattester -Iverifier
TPMLIBS = -ltss2-tctildr -ltss2-esys -ltss2-rc -ltss2-mu -lcrypto
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

OBJDIR  = build/obj
SHARED  = common/report.c common/xfer.c verifier/flow.c verifier/verifier.c \
          verifier/makecred.c verifier/ekcert.c
ATT_SRC = attester/att_main.c attester/attester.c $(SHARED)
VF_SRC  = verifier/vf_main.c verifier/eventlog.c $(SHARED)
HDRS    = $(wildcard common/*.h attester/*.h verifier/*.h)

all: bin/attester bin/verifier

# 実機(TPM あり)で動かす Attester
bin/attester: $(patsubst %.c,$(OBJDIR)/%.o,$(ATT_SRC))
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(TPMLIBS)

# TPM の無いマシンでも動く Verifier
bin/verifier: $(patsubst %.c,$(OBJDIR)/%.o,$(VF_SRC))
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(VFLIBS)

$(OBJDIR)/%.o: %.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

.PHONY: all clean run
clean:
	rm -rf build bin

# 使い捨ての swtpm 1台で4ステップを順に実行する
run: bin/attester bin/verifier
	./run-split-swtpm.sh
