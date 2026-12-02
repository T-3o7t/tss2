# tss2-attest TA — OP-TEE の TA devkit(ta_dev_kit.mk)でビルドする。
# ../build-optee.sh が、このディレクトリと ../common/tee.h をビルド用の場所に
# コピーしてから
#   make CROSS_COMPILE=riscv64-linux- TA_DEV_KIT_DIR=<export-ta_rv64> O=out
# を実行する。
CFG_TEE_TA_LOG_LEVEL ?= 2

# TA の UUID(include/tee_attest_ta.h と同じ)
BINARY = 6c40fc2e-cc46-49b4-a9e6-76764a116057

-include $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk

ifeq ($(wildcard $(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk), )
clean:
	@echo 'Note: $$(TA_DEV_KIT_DIR)/mk/ta_dev_kit.mk not found, cannot clean TA'
endif
