#ifndef EAP_EDHOC_H
#define EAP_EDHOC_H

#include <stdint.h>
#include "include.h"
#include "edhoc_internal.h"

#define EDHOC_FLAG_S 0x20

#define EAP_EDHOC_LABEL_MSK        4
#define EAP_EDHOC_LABEL_EMSK       5
#define EAP_EDHOC_LABEL_METHOD_ID  6


struct data_edhoc {
    enum { EDHOC_START, EDHOC_MSG1, EDHOC_MSG3, EDHOC_SUCCESS, EDHOC_FAILURE } state;
    
    // Contexto uEDHOC
    struct edhoc_initiator_context c_i;
    struct cred_array cred_r_array;
    struct runtime_context rc;
    
    // Claves derivadas
    struct byte_array PRK_out;         // 32 bytes
    struct byte_array PRK_exporter;    // 32 bytes
    struct byte_array c_r;             // Connection ID remoto
    struct byte_array msk;
    
    // Buffers para evitar heap
    uint8_t prk_out_buf[32];
    uint8_t prk_exporter_buf[32];
    uint8_t c_r_buf[C_R_SIZE];

    uint8_t x_buf[32]; // clave privada efímera
    uint8_t g_x_buf[32]; // clave pública DH efímera
    
    // MSK derivada (64 bytes)
    uint8_t msk_buf[MSK_LENGTH];
};

// Inicializa el método EAP-EDHOC
struct data_edhoc* initMethodEap_edhoc(void);

// Verifica si el mensaje es EAP-EDHOC válido
uint8_t check_edhoc(const uint8_t *eapReqData);

// Procesa un mensaje EAP-EDHOC recibido
void process_edhoc(struct data_edhoc *data, const uint8_t *eapReqData, 
                    uint8_t *methodState, uint8_t *decision);

// Construye la respuesta EAP-EDHOC
void buildResp_edhoc(struct data_edhoc *data, uint8_t *eapRespData, uint8_t reqId);

#endif // EAP_EDHOC_H