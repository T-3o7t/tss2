# ソースの置き場所
#   attest_flow.c  Attester と Verifier を1つのプログラムで順に動かす本体
#   attester/      TPM を操作する側(EK・AK、ActivateCredential、Quote)
#   verifier/      確かめる側(MakeCredential、Quote の検証)
# 実行ファイルは bin/、.o は build/obj/ に作る
# -I を変えたら compile_flags.txt(nvim の clangd がヘッダを探すのに使う)も合わせる
CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -I/usr/include/tss2 -Iattester -Iverifier
LDFLAGS = -ltss2-tctildr -ltss2-esys -ltss2-rc -ltss2-mu -lcrypto

SRCS    = attest_flow.c attester/attester.c verifier/verifier.c verifier/makecred.c
OBJDIR  = build/obj
OBJS    = $(patsubst %.c,$(OBJDIR)/%.o,$(SRCS))
HDRS    = $(wildcard attester/*.h verifier/*.h)

all: bin/attest_flow

bin/attest_flow: $(OBJS)
	@mkdir -p $(@D)
	$(CC) -o $@ $^ $(LDFLAGS)

$(OBJDIR)/%.o: %.c $(HDRS)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

.PHONY: all clean run
clean:
	rm -rf build bin

# 使い捨ての swtpm を立ち上げて実行する
run: bin/attest_flow
	./run-swtpm.sh
