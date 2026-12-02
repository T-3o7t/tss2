/* user_ta_header_defines.h — tss2-attest TA のヘッダ定義(TA devkit の決まり) */
#ifndef USER_TA_HEADER_DEFINES_H
#define USER_TA_HEADER_DEFINES_H

#include <tee_attest_ta.h>

#define TA_UUID TEE_ATTEST_TA_UUID
#define TA_FLAGS 0
#define TA_STACK_SIZE (8 * 1024)
#define TA_DATA_SIZE (32 * 1024)
#define TA_VERSION "1.0"
#define TA_DESCRIPTION "tss2-attest TA (TPM credential in TEE + attestation PTA report)"

#endif
