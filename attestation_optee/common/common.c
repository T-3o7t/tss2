/*
 * common.c — common.h を参照。
 */
#include <string.h>

#include "common.h"

void make_selection(TPML_PCR_SELECTION *sel)
{
    memset(sel, 0, sizeof(*sel));
    sel->count = 1;
    sel->pcrSelections[0].hash = TPM2_ALG_SHA256;
    sel->pcrSelections[0].sizeofSelect = 3;
    sel->pcrSelections[0].pcrSelect[0] = 0xFF; /* PCR0〜7 */
    sel->pcrSelections[0].pcrSelect[2] = 0x01; /* PCR16 */
}
