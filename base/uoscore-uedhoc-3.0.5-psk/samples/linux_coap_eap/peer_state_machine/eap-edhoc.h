#ifndef EAP_EDHOC_H
#define EAP_EDHOC_H

#include <stdint.h>

// Estructura de datos para sesión EDHOC
struct data_edhoc {
    uint8_t state;           // Estado interno EDHOC
    uint8_t msg_count;       // Contador de mensajes
    // TODO: Añadir campos necesarios EDHOC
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