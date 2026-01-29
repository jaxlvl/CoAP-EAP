#include "eap-edhoc.h"
#include "include.h"
#include <stdio.h>
#include <stdlib.h>


// Implementación temporal para que compile con EAP-PSK
// TODO: Implementar EAP-EDHOC real

struct data_edhoc* initMethodEap_edhoc(void)
{
    printf("[EAP-EDHOC] initMethodEap_edhoc() - NOT IMPLEMENTED\n");
    return NULL;
}

uint8_t check_edhoc(const uint8_t *eapReqData)
{
    (void)eapReqData;  // Evitar warning de parámetro no usado
    return FALSE;
}

void process_edhoc(struct data_edhoc *data, const uint8_t *eapReqData,
                    uint8_t *methodState, uint8_t *decision)
{
    (void)data;
    (void)eapReqData;

    printf("[EAP-EDHOC] process_edhoc() - NOT IMPLEMENTED\n");
    *methodState = DONE;
    *decision = FAIL;
}

void buildResp_edhoc(struct data_edhoc *data, uint8_t *eapRespData, uint8_t reqId)
{
    (void)data;
    (void)eapRespData;
    (void)reqId;

    printf("[EAP-EDHOC] buildResp_edhoc() - NOT IMPLEMENTED\n");
}