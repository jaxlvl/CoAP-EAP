/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

//code Initiator

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

extern "C" {
//#include "oscore.h"
#include "edhoc.h"
#include "sock.h"
#include "eap-peer.h"
}
#include "cantcoap.h"
#include <COAP_EAP_ERROR.h>


#define USE_IPV4
#define MAXLINE 1024
static char COAP_EAP_URI[] = ".well-known/coap-eap";


//código de opción de acuerdo con RFC
#define COAP_OPTION_NO_RESPONSE 258
#define DEBUG_ERROR_STRINGS

#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERR] (%d)\n", err)
#endif


/**
 * @brief Contexto de sesión CoAP-EAP para el Initiator (EAP peer)
 */
struct coap_eap_session {
    // Socket (conectado al Responder)
    int sockfd;
    
    // Contadores locales para mensajes que iniciamos
    uint16_t local_mid;
    uint32_t local_token;
    
    // Contexto de respuesta - para inicializarlo al recibir respuesta
	bool ready;              // ¿Hay respuesta pendiente?
	uint16_t mid;            // MID del mensaje recibido (para ACK)
	uint32_t token;          // Token del mensaje recibido (para ACK)
	uint8_t token_len;       // Longitud del token
    
    //URIs dinámicas
    char next_uri[64];           // URI para próximo mensaje (/a/eap/N)
    uint32_t msg_counter;        // Contador de mensajes: 1, 2, 3...

	bool eap_completed;
};



/**
 * @brief	Initializes sockets and context for CoAP client.
 * @param sockfd pointer to fileDescriptor of socket
 * @param coap_eap_session sesion
 * @retval	coap_eap error code
 */
static enum coap_eap_err start_coap_initiator(coap_eap_session * session)
{

	if (!session) {
        return coap_eap_invalid_param;
    }

	// Limpiar toda la estructura
    memset(session, 0, sizeof(coap_eap_session));

	int err;
#ifdef USE_IPV4
	struct sockaddr_in servaddr;
	const char IPV4_SERVADDR[] = { "127.0.0.1" };
	err = sock_init(SOCK_CLIENT, IPV4_SERVADDR, IPv4, &servaddr,
			sizeof(servaddr), &session->sockfd);
	if (err < 0) {
		printf("error during socket initialization (error code: %d)",
		       err);
		return coap_eap_internal_error;
	}
#endif
#ifdef USE_IPV6
	struct sockaddr_in6 servaddr;
	const char IPV6_SERVADDR[] = { "::1" };
	err = sock_init(SOCK_CLIENT, IPV6_SERVADDR, IPv6, &servaddr,
			sizeof(servaddr), &session->sockfd);
	if (err < 0) {
		printf("error during socket initialization (error code: %d)",
		       err);
		return coap_eap_internal_error;
	}
#endif

	// Inicializar contadores
    session->local_mid = 69;
    session->local_token = 1;
    session->msg_counter = 1;

	// Primera URI
    snprintf(session->next_uri, sizeof(session->next_uri), "/a/eap/%u", session->msg_counter);
    
    // Respuesta no está lista
    session->ready = false;

	session->eap_completed=false;

	return coap_eap_ok;
}

void update_uri_session(coap_eap_session *session){
	snprintf(session->next_uri, sizeof(session->next_uri), "/a/eap/%u", session->msg_counter);
}


/**
 * @brief	Envía un mensaje CoAP-EAP
 * @param	sock descriptor del socket
 * @param	data datos a enviar
 * @param	coap_type tipo de mensaje CoAP (CON, ACK, etc.)
 * @param	coap_code código CoAP (POST, CHANGED, etc.)
 * @param	mid message ID a usar (para ACKs debe coincidir con el recibido)
 * @param	token puntero al token a usar. Puede ser NULL si no se quiere utilizar token
 * @param	location_path cadena para la opción location_path. Si no quiere utilizarse ha de ser NULL
 * @param	add_no_response boolean para añadir la opción No-Response.
 * @retval	código de error CoAP-EAP
 */
enum coap_eap_err tx(void *sock, struct byte_array *data, CoapPDU::Type coapType, 
		CoapPDU::Code coapCode, uint16_t mid, uint32_t *token, uint8_t* location_path, char *uri, bool add_no_response, bool isCoaoEAP)
{

	if (!sock || !data) {
		return coap_eap_invalid_param;
	}
	/*construct a CoAP packet*/

	CoapPDU *pdu = new CoapPDU();
	pdu->reset();
	pdu->setVersion(1);
	pdu->setType(coapType);
	pdu->setCode(coapCode);
	pdu->setMessageID(mid);
	if(isCoaoEAP) pdu->setContentFormat((CoapPDU::ContentFormat)269);  // application/coap-eap

	if(token!=NULL){
		if (pdu->setToken((uint8_t *)token,  sizeof(*token))!=0){
			delete pdu;
			return coap_eap_token_invalid;
		}
	} else { pdu->setTokenLength(0); }
	
	if (uri != NULL) {
		if (pdu->setURI(uri, strlen(uri)) != 0) {
			delete pdu;
			return coap_eap_uri_invalid;
		}
	}
	
	if(location_path!=NULL){
		if (pdu->addOption(CoapPDU::COAP_OPTION_LOCATION_PATH, 
				(uint16_t)strlen((char*)location_path), location_path) != 0) {
			delete pdu;
			return coap_eap_location_path_invalid;
		}
	}

	if (add_no_response) {
		if (pdu->addOption(COAP_OPTION_NO_RESPONSE, 0, NULL) != 0) {
			delete pdu;
			return coap_eap_missing_no_response_option;
		}
	}

	if (pdu->setPayload(data->ptr, data->len) != 0) {
		delete pdu;
		return coap_eap_invalid_payload;
	}


	printf("Enviado PDU CoAP:\n\n");
	pdu->printHuman();
	int sent = send(*(int *)sock, pdu->getPDUPointer(), pdu->getPDULength(), 0);

	delete pdu;

	if (sent < 0) return coap_eap_internal_error; 
	return coap_eap_ok;
}


/**
 * @brief Envía el mensaje Trigger 0 con payload
 * @param session Sesión CoAP-EAP
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_trigger(coap_eap_session *session)
{
	if (!session) {
		return coap_eap_invalid_param;
	}

	printf("\n--- Enviando Trigger 0 ---\n");
	printf("Payload: %s\n", session->next_uri);

	byte_array payload;
	payload.ptr = (uint8_t *)session->next_uri;
	payload.len = strlen(session->next_uri);

	enum coap_eap_err err = tx(&session->sockfd, &payload, 
	                           CoapPDU::COAP_NON_CONFIRMABLE,
	                           CoapPDU::COAP_POST,
	                           session->local_mid,
	                           &session->local_token,
	                           NULL,                // No Location-Path en trigger
	                           COAP_EAP_URI,        // URI: .well-known/coap-eap
	                           true,				// Con No-Response
							   false);              //no cont-type application/coap-eap

	if (err == ok) {
		session->local_mid++;       // aunque no haría falta ahora, así aseguramos distinto para una vez autenticado
	}

	return err;
}


/**
 * @brief Envía el mensaje n
 * @param session Sesión CoAP-EAP
 * @param data Payload mensaje coap
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_n(coap_eap_session *session, byte_array * data)
{
	if (!session->ready){
		perror("[Error] Estado sin actualizar");
		return coap_eap_internal_error;
	}
	if (!session || !data) {
		return coap_eap_invalid_param;
	}

	printf("\n--- Enviando ACK %d ---\n", session->msg_counter);
	printf("Payload: %.*s\n", data->len, data->ptr); 

	session->msg_counter++;     // Siguiente mensaje será /a/eap/2
	update_uri_session(session);

	enum coap_eap_err err = tx(&session->sockfd, data, 
	                           CoapPDU::COAP_ACKNOWLEDGEMENT,
	                           CoapPDU::COAP_CREATED,
	                           session->mid,
	                           &session->token,
	                           (uint8_t*)session->next_uri,    // Location-Path
	                           NULL,        				// No URI
	                           false,						// Sin	No-Response
							   true);		                // con cont-type coap-eap
	
	if (err == ok) {
		session->local_mid++;       // aunque no haría falta, así aseguramos distinto para una vez autenticado
		session->ready=false;
	}

	return err;
}

/**
 * @brief Envía el mensaje n
 * @param session Sesión CoAP-EAP
 * @param data Payload mensaje coap
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_changed(coap_eap_session *session, byte_array *data)
{
	if (!session->ready){
		perror("[Error] Estado sin actualizar");
		return coap_eap_internal_error;
	}
	if (!session) {
		return coap_eap_invalid_param;
	}

	printf("\n--- Enviando msg Changed ---\n");

	enum coap_eap_err err = tx(&session->sockfd, data, 
	                           CoapPDU::COAP_ACKNOWLEDGEMENT,
	                           CoapPDU::COAP_CHANGED,
	                           session->mid,
	                           &session->token,
	                           NULL,                // No Location-Path
	                           NULL,        		// no URI
	                           false,				// Sin No-Response
							   false);              //sin cont-type coap-eap

	if (err == ok) {
		session->ready=false;
	}

	return err;
}

/**
 * @brief Recibe un mensaje CoAP-EAP y prepara automáticamente el contexto de respuesta
 * @param session Sesión CoAP-EAP
 * @param data Buffer para almacenar el payload recibido
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err rx(coap_eap_session *session, struct byte_array *data)
{
	int b_read = 0;
	char buffer[MAXLINE]; //buffer temp para recivir PDU
	CoapPDU *recvPDU;
	/* receive */
	b_read = recv(session->sockfd, (char *)buffer, MAXLINE, 0);
	if (b_read < 0) {
		return coap_eap_recv_failed;
	}

	if (b_read == 0) {
		return coap_eap_endpoint_no_response;
	}

	recvPDU = new CoapPDU((uint8_t *)buffer, b_read);

	if (!recvPDU->validate()) {
		delete recvPDU;
		return coap_eap_pdu_invalid;
	}

	printf("###### PDU recibida:\n");
	recvPDU->printHuman();
	printf("######\n");

	CoapPDU::Code code_recv = recvPDU->getCode();

	if (code_recv != CoapPDU::COAP_POST) {

		printf("[ERROR] Request CoAP inesperado: 0.%02d (esperado POST)\n", 
			(code_recv & 0x1F));
		delete recvPDU;
		return coap_eap_code_invalid;
	}

	//con lenToken distinguiremos entre mensajes con token o sin token
	session->mid = recvPDU->getMessageID();
	session->token_len = recvPDU->getTokenLength();
	if ( session->token_len > 0 ){
		memcpy(&session->token, recvPDU->getTokenPointer(), session->token_len);
	}

	uint32_t payload_len = recvPDU->getPayloadLength();

	if (data->len >= payload_len) {
		memcpy(data->ptr, recvPDU->getPayloadPointer(), payload_len);
		data->len = payload_len;
	} else {
		delete recvPDU;
		return coap_eap_buffer_too_small;
	}

	session->ready=true; //marcamos que hemos actualizado el contexto

	delete recvPDU;
	return coap_eap_ok;
}

int main()
{
	/*
	 * Ex. CoAP-EAP.
	 */

	printf("==== Initiator ====\n");

	enum coap_eap_err err;
	coap_eap_session session;

	err = start_coap_initiator(&session);
	if ( err != ok){
		LOG_ERROR(err);
		return -1;
	}

	eapRestart = TRUE;
	eap_peer_sm_step(NULL); //paso inicial sin mensaje
	printf("[EAP] State machine inicializada\n");

	//buffers 
	uint8_t tx_buffer[MAXLINE];
	uint8_t rx_buffer[MAXLINE];

	byte_array txdata = { 0, tx_buffer }; //
	byte_array rxdata = { sizeof(rx_buffer), rx_buffer };

	printf("==== INICIANDO INTERCAMBIO CoAP-EAP ====\n");

	err = tx_trigger(&session);

	if (err!=ok) {
		perror("Error enviando mensaje CoAP\n");
		LOG_ERROR(err);
		return -1;
	}

	while (!session.eap_completed){
		rxdata.len = sizeof(rx_buffer);
		err = rx(&session, &rxdata);

		if(err != coap_eap_ok || rxdata.len <= 0) {
			perror("Error: Al recibir la respuesta\n");
			LOG_ERROR(err);
			return -1;
		}

		printf("Mensaje recibido\n");
		eapReq = TRUE;
		eap_peer_sm_step(rxdata.ptr);

		if (eapSuccess || eapFail) {
            printf("\n==== EAP-%s ====\n", eapSuccess ? "SUCCESS" : "FAILURE");
			if (eapKeyAvailable) {
				printf("MSK disponible!\n");
			}
			txdata.len = 0;
			tx_changed(&session, &txdata);
			session.eap_completed = true;
			continue;
       }

		if (eapResp){
			printf("Respuesta preparada\n");

			uint16_t resp_len = NTOHS(((struct eap_msg*) eapRespData)->length);
			txdata.ptr = eapRespData;
			txdata.len = resp_len;

			err = tx_n(&session, &txdata);
			eapResp = FALSE;

			if(err==coap_eap_ok) printf("Mensaje enviado correctamente!\n");
		}
	}
	

	

	/*
	for(int i = 1 ; i < 5; i++){

		printf("Esperando mensaje %d\n", i);

		rxdata.len = sizeof(rx_buffer); //establecemos el tamaño del buffer de recep al max
		err = rx(&session, &rxdata);

		if ( err != ok ) {
			perror("Error: No se pudo recibir respuesta\n");
			LOG_ERROR(err);
			break;
		}

		if(rxdata.len > 0){
			printf("Payload recibido (%d bytes): %.*s\n", rxdata.len, rxdata.len, rxdata.ptr);
		} else {
			printf("Payload vacío\n");
		}
		
		sprintf((char *)tx_buffer, "Ack mensaje %d", i);
		txdata.len = strlen((char *)tx_buffer);
        
		if(i!=4){
			//Envío mensaje ACK
			err = tx_n(&session, &txdata);

			if ( err != ok) {
				perror("Error: No se pudo enviar ACK con piggyback\n");
				LOG_ERROR(err);
				break;
			}
		} else {
			//envío change
			//Envío mensaje ACK
			err = tx_changed(&session, &txdata);

			if ( err != ok) {
				perror("Error: No se pudo enviar mensaje Changed\n");
				LOG_ERROR(err);
				break;
			}
		}
		

		sleep(1);
	}

	printf("==== FIN INTERCAMBIO CoAP-EAP ====\n");
	*/
	close(session.sockfd);
	return 0;
}