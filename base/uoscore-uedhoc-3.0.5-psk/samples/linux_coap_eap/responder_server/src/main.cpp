/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

//code responder

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
//#include <byte_array.h>

extern "C" {
//#include "oscore.h"
#include "edhoc.h"
#include "sock.h"
#include "utils/includes.h"
#include "utils/common.h"
#include "eap_common/eap_defs.h"
}
#include "cantcoap.h"
#include <COAP_EAP_ERROR.h>

#define USE_IPV4
#define MAXLINE 1024

// Estado intercambio 
static uint16_t mid = 123;
static uint32_t token = 200;
static uint32_t msg_counter = 1;
static char next_uri[64] = {0};
static bool trigger_received = false;

#ifdef USE_IPV6
struct sockaddr_in6 client_addr;
#endif
#ifdef USE_IPV4
struct sockaddr_in client_addr;
#endif

socklen_t client_addr_len;

#define DEBUG_ERROR_STRINGS

#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERR] (%d)\n", err)
#endif


/**
 * @brief	Initializes socket for CoAP server.
 * @param	sockfd pointer to fileDescriptor of socket
 * @retval	coap_eap error code
 */
static enum coap_eap_err start_coap_responder(int *sockfd)
{
	int err;
#ifdef USE_IPV4
	struct sockaddr_in servaddr;
	client_addr_len = sizeof(client_addr);
	memset(&client_addr, 0, sizeof(client_addr));
	const char IPV4_SERVADDR[] = { "127.0.0.1" };
	err = sock_init(SOCK_SERVER, IPV4_SERVADDR, IPv4, &servaddr,
			sizeof(servaddr), sockfd);
	if (err < 0) {
		printf("error during socket initialization (error code: %d)",
		       err);
		return coap_eap_internal_error;
	}
#endif
#ifdef USE_IPV6
	struct sockaddr_in6 servaddr;
	//struct sockaddr_in6 client_addr;
	client_addr_len = sizeof(client_addr);
	memset(&client_addr, 0, sizeof(client_addr));
	const char IPV6_SERVADDR[] = { "::1" };
	err = sock_init(SOCK_SERVER, IPV6_SERVADDR, IPv6, &servaddr,
			sizeof(servaddr), sockfd);
	if (err < 0) {
		printf("error during socket initialization (error code: %d)",
		       err);
		return coap_eap_internal_error;
	}
#endif

	return coap_eap_ok;
}

/**
 * @brief	Extrae el valor de Location-Path de un PDU CoAP (HATEOAS - RFC 9820)
 * @param	recvPDU PDU CoAP recibido y validado
 * @param	next_uri buffer donde almacenar el URI extraído
 * @param	size tamaño del buffer
 * @retval	Código coap-eap err
 */
static enum coap_eap_err extract_location_path(CoapPDU *recvPDU, char *next_uri, size_t size)
{
	// Obtener todas las opciones del PDU
	CoapPDU::CoapOption *options = recvPDU->getOptions();
	int numOptions = recvPDU->getNumOptions();
	
	// Buscar la opción Location-Path (número 8)
	for (int i = 0; i < numOptions; i++) {
		if (options[i].optionNumber == CoapPDU::COAP_OPTION_LOCATION_PATH) {
			size_t copy_len = (options[i].optionValueLength < size - 1) ? 
			                   options[i].optionValueLength : size - 1;
			memcpy(next_uri, options[i].optionValuePointer, copy_len);
			next_uri[copy_len] = '\0';
			
			printf("Location-Path extraído: %s\n", next_uri);
			return coap_eap_ok;
		}
	}
	
	return coap_eap_location_path_missing;
}


/**
 * @brief	Envía un mensaje CoAP-EAP
 * @param	sock descriptor del socket
 * @param	data datos a enviar
 * @param	coap_type tipo de mensaje CoAP (CON, ACK, etc.)
 * @param	coap_code código CoAP (POST, CHANGED, etc.)
 * @param	mid message ID a usar
 * @param	token puntero al token (NULL si no hay token)
 * @param	uri URI del recurso (para futuro HATEOAS)
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err tx(void *sock, struct byte_array *data, CoapPDU::Type coapType, 
       CoapPDU::Code coapCode, uint16_t mid, uint32_t *token, char *uri)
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
	pdu->setContentFormat((CoapPDU::ContentFormat)269);  // application/coap-eap
	if(token != NULL) {
		if (pdu->setToken((uint8_t *)token,  sizeof(*token))!=0){
			delete pdu;
			return coap_eap_token_invalid;
		}
	} else { pdu->setTokenLength(0); }
	pdu->setMessageID(mid);
	
	if (uri != NULL) {
		if (pdu->setURI(uri, strlen(uri)) != 0) {
			delete pdu;
			return coap_eap_uri_invalid;
		}
	}
	
	if (pdu->setPayload(data->ptr, data->len) != 0) {
		delete pdu;
		return coap_eap_invalid_payload;
	}

	printf("Enviado PDU CoAP:\n\n");
	pdu->printHuman();
	
	int sent = sendto(*(int *)sock, pdu->getPDUPointer(), pdu->getPDULength(), 0,
	                  (struct sockaddr *)&client_addr, client_addr_len);
	
	delete pdu;
	
	return sent < 0 ? coap_eap_send_failed: coap_eap_ok;
}


/**
 * @brief Envía mensaje POST al Initiator
 * @param sock Descriptor del socket
 * @param data Payload del mensaje
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_n(void *sock, struct byte_array *data)
{
	if (!trigger_received) {
		printf("[ERROR] No se puede enviar sin haber recibido Trigger 0\n");
		return coap_eap_trigger_invalid;
	}

	printf("\n--- Enviando POST (Mensaje %u) a %s ---\n", msg_counter, next_uri);
	
	enum coap_eap_err err = tx(sock, data, 
	                            CoapPDU::COAP_CONFIRMABLE,
	                            CoapPDU::COAP_POST,
	                            mid,
	                            &token,
	                            next_uri);

	return err;
}

/**
 * @brief Envía mensaje Success al Initiator
 * @param sock Descriptor del socket
 * @param data Payload del mensaje
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_success(void *sock, struct byte_array *data)
{
	if (!trigger_received) {
		printf("[ERROR] No se puede enviar sin haber recibido Trigger 0\n");
		return coap_eap_trigger_invalid;
	}

	printf("\n--- Enviando Success a %s ---\n", next_uri);
	
	enum coap_eap_err err = tx(sock, data, 
	                            CoapPDU::COAP_CONFIRMABLE,
	                            CoapPDU::COAP_POST,
	                            mid,
	                            &token,
	                            next_uri);
	
	return err;
}


/**
  * @brief Recibe un mensaje CoAP-EAP 
 * @param sock Descriptor del socket
 * @param data Buffer donde almacenar el payload recibido
 * @param r_id Puntero para MID (puede ser NULL)
 * @param r_token Puntero para token (puede ser NULL)
 * @param r_lenToken Puntero para longitud token (puede ser NULL)
 * @param next_uri Puntero para Location-Path (puede ser NULL)
 * @param size_uri_buff Tamaño buffer URI
 * @param code_recv Puntero para código CoAP recibido (puede ser NULL)
 * @param type_recv Puntero para tipo CoAP recibido (puede ser NULL)
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err rx(void *sock, struct byte_array *data, uint16_t *r_id, 
       uint32_t *r_token, uint8_t *r_lenToken, char *next_uri, 
	   size_t size_uri_buff, CoapPDU::Code *code_recv,CoapPDU::Type *type_recv)
{
	int b_read = 0;
	char buffer[MAXLINE]; //buffer temp para recibir PDU
	CoapPDU *recvPDU;
	
	// Preparar para recibir desde cualquier cliente 
	client_addr_len = sizeof(client_addr);
	memset(&client_addr, 0, sizeof(client_addr));
	
	/* receive */
	b_read = recvfrom(*(int *)sock, (char *)buffer, MAXLINE, 0,
	             (struct sockaddr *)&client_addr, &client_addr_len);
	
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

	printf("###### PDU recivida:\n");
	recvPDU->printHuman();
	printf("######\n");

	// Extraer información del mensaje
	if (r_id!=NULL){
		*r_id = recvPDU->getMessageID();
	}
	
	if (r_token != NULL && r_lenToken != NULL){
		*r_token = 0; //para evitar valores basura
	*r_lenToken = recvPDU->getTokenLength();
	
	if (*r_lenToken > 0) {
		memcpy(r_token, recvPDU->getTokenPointer(), *r_lenToken);
	}
	}

	
	// Extraer Location-Path
    if (next_uri != NULL ) {
		int location_result = extract_location_path(recvPDU, next_uri, size_uri_buff);
		if (location_result != 0) {
			printf("Advertencia: No se encontró Location-Path\n");
		}
	} 

	/* Copiar payload */
	uint32_t payload_len = recvPDU->getPayloadLength();

	if (data->len >= payload_len) {
		memcpy(data->ptr, recvPDU->getPayloadPointer(), payload_len);
		data->len = payload_len;
	} else {
		delete recvPDU;
		return coap_eap_buffer_too_small;
	}

	if (code_recv!=NULL) {
		*code_recv = recvPDU->getCode();
	}
	if (type_recv!=NULL){
		*type_recv = recvPDU->getType();
	}

	delete recvPDU;
	return coap_eap_ok;
}

/**
 * @brief	Recibe trigger CoAP-EAP
 * @param	sock descriptor del socket
 * @param	data buffer donde almacenar el payload recibido
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err rx_trigger(void *sock, struct byte_array *data)
{
	printf("--- Esperando Trigger 0 del Initiator... ---\n");
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;
	//como será no-response y NON, no necesitamos su id ni token
	enum coap_eap_err err = rx(sock, data, NULL, NULL, NULL, NULL, 0, &code_recv, &type_recv);

	if (code_recv != CoapPDU::COAP_POST){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_NON_CONFIRMABLE){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok && data->len > 0) {
		printf("Trigger 0 recibido (%d bytes): %.*s\n", 
		       data->len, data->len, data->ptr);
		trigger_received = true;

		// Validar que el payload cabe en el buffer
		if (data->len >= sizeof(next_uri)) {
			printf("[ERROR] URI demasiado larga\n");
			return coap_eap_uri_invalid;
		}
		
		// Copiar URI del payload a next_uri
		snprintf(next_uri, sizeof(next_uri), "%.*s", data->len, data->ptr);
		
	} else { perror("[Error] recv trigger"); }

	return err;
}

/**
 * @brief	Recibe un mensaje CoAP-EAP
 * @param	sock descriptor del socket
 * @param	data buffer donde almacenar el payload recibido
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err rx_ack_n(void *sock, struct byte_array *data)
{
	printf("--- Esperando ACK nº %d del Initiator... ---\n", msg_counter);

	uint16_t r_id = 0;
	uint32_t r_token = 0;
	uint8_t r_lenToken = 0;
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;

	enum coap_eap_err err = rx(sock, data, 
							  &r_id, &r_token, 
							  &r_lenToken, next_uri, 
							  sizeof(next_uri),
							  &code_recv,
							  &type_recv);

	if (code_recv != CoapPDU::COAP_CREATED){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_ACKNOWLEDGEMENT){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok && data->len > 0) {
		if (r_id != mid) {
			printf("[ERROR] MID no coincide. Esperado: %u, Recibido: %u\n",
			       mid, r_id);
			return coap_eap_mid_mismatch;
		}
		
		if (r_token != token) {
			printf("[ERROR] Token no coincide. Esperado: %u, Recibido: %u\n",
			       token , r_token);
			return coap_eap_token_mismatch;
		} 
		token++; 
		mid++;
	} else { perror("[Error] recv trigger"); }
	msg_counter++;
	return err;
}

/**
 * @brief	Recibe mensaje Changed de initiator
 * @param	sock descriptor del socket
 * @param	data buffer donde almacenar el payload recibido
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err rx_changed(void *sock, struct byte_array *data)
{
	printf("--- Esperando Changed del Initiator... ---\n");

	uint16_t r_id = 0;
	uint32_t r_token = 0;
	uint8_t r_lenToken = 0;
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;

	enum coap_eap_err err = rx(sock, data, 
							  &r_id, &r_token, 
							  &r_lenToken, NULL, //no se espera location path en el change 
							  0,
							  &code_recv,
							  &type_recv);

	if (code_recv != CoapPDU::COAP_CHANGED){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_ACKNOWLEDGEMENT){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok && data->len > 0) {
		if (r_id != mid) {
			printf("[ERROR] MID no coincide. Esperado: %u, Recibido: %u\n",
			       mid, r_id);
			return coap_eap_mid_mismatch;
		}
		
		if (r_token != token) {
			printf("[ERROR] Token no coincide. Esperado: %u, Recibido: %u\n",
			       token , r_token);
			return coap_eap_token_mismatch;
		}
		
		token++; 
		mid++;
		
	} else { perror("[Error] recv Changed"); }

	return err;
}

static size_t build_eap_request_identity(uint8_t *buf, uint8_t identifier)
{
	struct eap_hdr *eap = (struct eap_hdr *)buf;
	eap->code = EAP_CODE_REQUEST;           // 1
	eap->identifier = identifier;            // Secuencial
	eap->length = htons(5);                  // 4 header + 1 type

	buf[sizeof(struct eap_hdr)] = EAP_TYPE_IDENTITY;  // Type = 1

	return 5;  // Total: 5 bytes
}


int main()
{
	/*
	 *  
	 * Ex. CoAP-EAP
	 * 
	 */

	 printf("==== Responder ====\n");
	
	
	int sockfd;
	enum coap_eap_err err = start_coap_responder(&sockfd);

	if ( err != coap_eap_ok){
		LOG_ERROR(err);
		return -1;
	}

	//buffers 
	uint8_t tx_buffer[MAXLINE];
	uint8_t rx_buffer[MAXLINE];

	byte_array txdata = { 0, tx_buffer };
	byte_array rxdata = { sizeof(rx_buffer), rx_buffer };

	rxdata.len = sizeof(rx_buffer);
	err = rx_trigger(&sockfd, &rxdata);

	
	if (err != coap_eap_ok) {
		perror("Error: Recibiendo Trigger 0\n");
		LOG_ERROR(err);
		return -1;
	}

	printf("Enviando EAP-Req/Id");
	uint8_t eap_id = 1;  // Identificador inicial
	txdata.len = build_eap_request_identity(tx_buffer, eap_id);
	err = tx_n(&sockfd, &txdata);
	if (err == coap_eap_ok) printf("Enviado correctamente");
	err = rx_ack_n(&sockfd, &rxdata);

	/*
	printf("\n==== INICIANDO INTERCAMBIO CoAP-EAP ====\n");

	for(int i = 1; i < 5 ; i++){
		
		sprintf((char *)tx_buffer, "Mensaje %d", msg_counter);
		txdata.len = strlen((char *)tx_buffer);
		
		if (i==4) {
			sprintf((char *)tx_buffer, "SUCCESS");
			txdata.len = strlen((char *)tx_buffer);
			err = tx_success(&sockfd, &txdata);
		} else {
			err = tx_n(&sockfd, &txdata);
		}

		if ( err != coap_eap_ok) { 
			perror("Error: No se pudo enviar mensaje\n");
			LOG_ERROR(err);
			break;
		}

		rxdata.len = sizeof(rx_buffer);

		if (i==4) {
			err = rx_changed(&sockfd, &rxdata);
		} else {
			err = rx_ack_n(&sockfd, &rxdata);
		}
				
		if (err != 0) {
			perror("Error recibiendo respuesta\n");
			LOG_ERROR(err);
			break;
		}


		if (rxdata.len > 0) {
			printf("Payload recibido (%d bytes): %.*s\n", 
			       rxdata.len, rxdata.len, rxdata.ptr);
		} else {
			printf("ACK recibido (sin payload)\n");
		}

		sleep(1);
	}
	printf("\n==== FIN INTERCAMBIO CoAP-EAP ====\n");
	*/
	close(sockfd);
	return 0;
}
