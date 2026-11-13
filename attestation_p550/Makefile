CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -I/usr/include/tss2
TPMLIBS = -ltss2-tctildr -ltss2-esys -ltss2-rc -ltss2-mu -lcrypto
# Verifier は TPM に触らないので、tss2-mu・tss2-rc と OpenSSL だけでよい
VFLIBS  = -ltss2-rc -ltss2-mu -lcrypto

COMMON  = report.o flow.o verifier.o makecred.o

all: attester verifier

# 実機(TPM あり)で動かす Attester
attester: att_main.o attester.o xfer.o ekcert.o $(COMMON)
	$(CC) -o $@ $^ $(TPMLIBS)

# TPM の無いマシンでも動く Verifier
verifier: vf_main.o xfer.o ekcert.o eventlog.o $(COMMON)
	$(CC) -o $@ $^ $(VFLIBS)

%.o: %.c *.h
	$(CC) $(CFLAGS) -c $< -o $@

.PHONY: clean
clean:
	rm -f *.o attester verifier

# 使い捨ての swtpm 1台で4ステップを順に実行する
.PHONY: run
run: attester verifier
	./run-split-swtpm.sh
