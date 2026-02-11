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


extern "C" {
#include "oscore.h"
#include "edhoc.h"
#include "sock.h"
#include "utils/includes.h"
#include "utils/common.h"
#include "eap_common/eap_defs.h"
#include "eap_common/eap_common.h"

#include "radius/radius.h"
#include "radius/radius_client.h"
#include "utils/wpabuf.h"
#include "utils/eloop.h"
#include "common/crypto_wrapper.h"
}
#include "cantcoap.h"
#include <COAP_EAP_ERROR.h>

#define USE_IPV4
#define MAXLINE 1024

struct context c_auth;

/**
 * @brief Contexto de sesión CoAP-EAP para el Responder (EAP authenticator)
 */
struct auth_session {
    // Estado CoAP
    int sockfd;
    uint16_t mid;
    uint32_t token;
    uint32_t msg_counter;
    char next_uri[64];
    bool trigger_received;

	uint8_t eap_id;
    
    // RADIUS
    struct hostapd_radius_servers *radius_conf;
    u8 radius_identifier;
    struct radius_msg *last_recv_radius;
    struct in_addr own_ip_addr;
    u8 peer_mac_addr[6];
    int radius_access_accept_received;
    int radius_access_reject_received;
	u8 msk[64];        // PMK_LEN = 32, pero MSK puede ser 64
    size_t msk_len;

	//OSCORE
	uint8_t rid_c;
	uint8_t rid_i;
	bool is_oscore_init;

	//CoAP-EAP
	bool eap_completed;
};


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
* @brief Inicializa la estructura de sesión con valores por defecto
* @param session Puntero a la estructura de sesión a inicializar
* @param sockfd Descriptor del socket ya creado
*/
void init_session(struct auth_session *session, int sockfd)
{
	if (!session) {
		return;
	}

	// Limpiar toda la estructura
	memset(session, 0, sizeof(struct auth_session));

	// Campos CoAP
	session->sockfd = sockfd;
	session->mid = 123;                    
	session->token = 200;                  
	session->msg_counter = 1;              
	session->trigger_received = false;

	// URI inicial (siguiente mensaje será /a/eap/1)
	snprintf(session->next_uri, sizeof(session->next_uri),
			"/a/eap/%u", session->msg_counter);

	session->eap_id=1;

	// Campos RADIUS
	session->radius_conf = NULL;           // Se inicializa en init_radius()
	session->radius_identifier = 0;        // Se asigna dinámicamente
	session->last_recv_radius = NULL;

	// IP propia del NAS
	inet_aton("192.168.56.101", &session->own_ip_addr);

	// Flags de resultado RADIUS
	session->radius_access_accept_received = 0;
	session->radius_access_reject_received = 0;

	session->msk_len = 0;
	memset(session->msk, 0, sizeof(session->msk));

	session->rid_c = 0x14;
	session->eap_completed = false;
}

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
       CoapPDU::Code coapCode, uint16_t mid, uint32_t *token, char *uri, struct context *c = NULL)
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
	
	if(data->len > 0){
		if (pdu->setPayload(data->ptr, data->len) != 0) {
			delete pdu;
			return coap_eap_invalid_payload;
		}
	}
	
	
	int sent;
	if(c!=NULL){
		uint8_t buf_oscore[512];
       	uint32_t buf_oscore_len = sizeof(buf_oscore);

		enum err oscore_err = coap2oscore(pdu->getPDUPointer(), pdu->getPDULength(),
								buf_oscore, &buf_oscore_len, c );
		
		
		if(oscore_err!=ok) {
			printf("[OSCORE] Error coap2oscore ha fallado\n");
			delete pdu;
			return coap_eap_internal_error;
		}
		sent = sendto(*(int *)sock, buf_oscore, buf_oscore_len, 0,
                     (struct sockaddr *)&client_addr, client_addr_len);
		printf("[OSCORe] Mensaje OSCORE enviado\n");
	} else {
		printf("Enviando PDU CoAP\n");
		pdu->printHuman();
		sent = sendto(*(int *)sock, pdu->getPDUPointer(), pdu->getPDULength(), 0,
						(struct sockaddr *)&client_addr, client_addr_len);
		
	}
	delete pdu;

	return sent < 0 ? coap_eap_send_failed: coap_eap_ok;
}


/**
 * @brief Envía mensaje POST al Initiator
 * @param sock Descriptor del socket
 * @param data Payload del mensaje
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_n(struct auth_session *session,struct byte_array *data)
{
	if (!session->trigger_received) {
		printf("[ERROR] No se puede enviar sin haber recibido Trigger 0\n");
		return coap_eap_trigger_invalid;
	}

	printf("\n--- Enviando POST (Mensaje %u) a %s ---\n", session->msg_counter, session->next_uri);
	
	enum coap_eap_err err = tx(&session->sockfd, data, 
	                            CoapPDU::COAP_CONFIRMABLE,
	                            CoapPDU::COAP_POST,
	                            session->mid,
	                            &session->token,
	                            session->next_uri);

	return err;
}

/**
 * @brief Envía mensaje Success al Initiator
 * @param sock Descriptor del socket
 * @param data Payload del mensaje
 * @retval Código de error CoAP-EAP
 */
enum coap_eap_err tx_success_oscore(struct auth_session *session,struct byte_array *data)
{
	if (!session->trigger_received) {
		printf("[ERROR] No se puede enviar sin haber recibido Trigger 0\n");
		return coap_eap_trigger_invalid;
	}

	printf("\n--- Enviando Success a %s ---\n", session->next_uri);
	
	enum coap_eap_err err = tx(&session->sockfd, data, 
	                            CoapPDU::COAP_CONFIRMABLE,
	                            CoapPDU::COAP_POST,
	                            session->mid,
	                            &session->token,
	                            session->next_uri,
								&c_auth);
	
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
	   size_t size_uri_buff, CoapPDU::Code *code_recv,CoapPDU::Type *type_recv, struct context *c = NULL)
{
	int b_read = 0;
	uint8_t buffer[MAXLINE]; //buffer temp para recibir PDU
	CoapPDU *recvPDU;
	uint8_t coap_buf[MAXLINE];
	uint32_t coap_len = sizeof(coap_buf);
	
	// Preparar para recibir desde cualquier cliente 
	client_addr_len = sizeof(client_addr);
	memset(&client_addr, 0, sizeof(client_addr));
	
	/* receive */
	b_read = recvfrom(*(int *)sock, (char *)buffer, MAXLINE, 0,
	             (struct sockaddr *)&client_addr, &client_addr_len);
	
	if (b_read < 0) { return coap_eap_recv_failed; }
	
	if (b_read == 0) { return coap_eap_endpoint_no_response; }

	uint8_t *pdu_ptr = buffer;
    uint32_t pdu_len = b_read;
	
	if(c!=NULL){
		enum err oscore_err = oscore2coap((uint8_t *)buffer, b_read, coap_buf, &coap_len, c);
           	if (oscore_err != ok) {
				printf("[OSCORE] Error oscore2coap\n");
				return coap_eap_internal_error;
		   	}
		   	printf("[OSCORE] Mensaje Oscore recibido y desencriptado");
		   	pdu_ptr = coap_buf;
			pdu_len = coap_len;
	}

	recvPDU = new CoapPDU(pdu_ptr, pdu_len);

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
enum coap_eap_err rx_trigger(struct auth_session *session,struct byte_array *data)
{
	printf("--- Esperando Trigger 0 del Initiator... ---\n");
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;
	//como será no-response y NON, no necesitamos su id ni token
	enum coap_eap_err err = rx(&session->sockfd, data, NULL, NULL, NULL, NULL, 0, &code_recv, &type_recv);

	if (code_recv != CoapPDU::COAP_POST){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_NON_CONFIRMABLE){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok && data->len > 0) {
		printf("Trigger 0 recibido (%d bytes): %.*s\n", 
		       data->len, data->len, data->ptr);
		session->trigger_received = true;

		// Validar que el payload cabe en el buffer
		if (data->len >= sizeof(session->next_uri)) {
			printf("[ERROR] URI demasiado larga\n");
			return coap_eap_uri_invalid;
		}
		
		// Copiar URI del payload a next_uri
		snprintf(session->next_uri, sizeof(session->next_uri), "%.*s", data->len, data->ptr);
		
	} else { perror("[Error] recv trigger"); }

	return err;
}

/**
 * @brief	Recibe un mensaje CoAP-EAP
 * @param	sock descriptor del socket
 * @param	data buffer donde almacenar el payload recibido
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err rx_ack_n(struct auth_session *session ,struct byte_array *data)
{
	printf("--- Esperando ACK nº %d del Initiator... ---\n", session->msg_counter);

	uint16_t r_id = 0;
	uint32_t r_token = 0;
	uint8_t r_lenToken = 0;
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;

	enum coap_eap_err err = rx(&session->sockfd, data, 
							  &r_id, &r_token, 
							  &r_lenToken, session->next_uri, 
							  sizeof(session->next_uri),
							  &code_recv,
							  &type_recv);

	if (code_recv != CoapPDU::COAP_CREATED){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_ACKNOWLEDGEMENT){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok && data->len > 0) {
		if (r_id != session->mid) {
			printf("[ERROR] MID no coincide. Esperado: %u, Recibido: %u\n",
			       session->mid, r_id);
			return coap_eap_mid_mismatch;
		}
		
		if (r_token != session->token) {
			printf("[ERROR] Token no coincide. Esperado: %u, Recibido: %u\n",
			       session->token , r_token);
			return coap_eap_token_mismatch;
		} 
		session->token++; 
		session->mid++;
	} else { perror("[Error] recv trigger"); }
	session->msg_counter++;
	return err;
}

/**
 * @brief	Recibe mensaje Changed de initiator
 * @param	sock descriptor del socket
 * @param	data buffer donde almacenar el payload recibido
 * @retval	Código de error CoAP-EAP
 */
enum coap_eap_err rx_changed(struct auth_session *session ,struct byte_array *data)
{
	printf("--- Esperando Changed del Initiator... ---\n");

	uint16_t r_id = 0;
	uint32_t r_token = 0;
	uint8_t r_lenToken = 0;
	CoapPDU::Code code_recv;
	CoapPDU::Type type_recv;

	enum coap_eap_err err = rx(&session->sockfd, data, 
							  &r_id, &r_token, 
							  &r_lenToken, NULL, //no se espera location path en el change 
							  0,
							  &code_recv,
							  &type_recv,
							  &c_auth);
	

	if (code_recv != CoapPDU::COAP_CHANGED){
		return coap_eap_code_invalid;
	}
	if (type_recv != CoapPDU::COAP_ACKNOWLEDGEMENT){
		return coap_eap_bad_request;
	}

	if (err == coap_eap_ok) {
		if (r_id != session->mid) {
			printf("[ERROR] MID no coincide. Esperado: %u, Recibido: %u\n",
			       session->mid, r_id);
			return coap_eap_mid_mismatch;
		}
		
		if (r_token != session->token) {
			printf("[ERROR] Token no coincide. Esperado: %u, Recibido: %u\n",
			       session->token , r_token);
			return coap_eap_token_mismatch;
		}
		
		session->token++; 
		session->mid++;
		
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

struct radius_client_data *init_radius(struct auth_session *session)
{
    struct hostapd_radius_servers *conf;
    conf = (hostapd_radius_servers*)os_zalloc(sizeof(*conf));
    
    conf->num_auth_servers = 1;
    conf->auth_servers = (hostapd_radius_server*)os_zalloc(
        sizeof(struct hostapd_radius_server));
    
    struct hostapd_radius_server *srv = &conf->auth_servers[0];
    srv->addr.af = AF_INET;
    inet_aton("192.168.56.102", &srv->addr.u.v4);
    srv->port = 1812;
    
    const char *secret = "c04p-34p";
    srv->shared_secret = (u8*)os_strdup(secret);
    srv->shared_secret_len = strlen(secret);
    
    conf->auth_server = srv;
    conf->msg_dumps = 1;
    session->radius_conf = conf;
    
    if (eloop_init()) return NULL;
    
    return radius_client_init(NULL, conf);
}

/**
 * @brief Extrae y procesa MSK de Access-Accept
 * @note El MSK se usará para derivar claves OSCORE
 */
static void extract_msk(struct radius_msg *msg, struct radius_msg *req,
                        const u8 *shared_secret, size_t shared_secret_len,
                        struct auth_session *session)
{
    struct radius_ms_mppe_keys *keys;
    keys = radius_msg_get_ms_keys(msg, req, shared_secret, shared_secret_len);
    if (keys) {

		// Reconstruir MSK: send_key (32B) || recv_key (32B) = 64B
        memcpy(session->msk, keys->recv, 32);
        memcpy(session->msk + 32, keys->send, 32);
        session->msk_len = 64;

        printf("[RADIUS] MSK extraído (%zu bytes)\n", 
               keys->send_len + keys->recv_len);
        os_free(keys->send);
        os_free(keys->recv);
        os_free(keys);
    }
}

/**
 * @brief Extrae payload EAP de mensaje RADIUS y lo reenvía al Initiator
 * @return coap_eap_ok si OK, código de error si falla
 */
static enum coap_eap_err forward_eap_to_initiator(struct radius_msg *msg, 
                                                   struct auth_session *session)
{
    struct wpabuf *eap = radius_msg_get_eap(msg);
    if (!eap) {
        printf("[WARN] Mensaje RADIUS sin payload EAP\n");
        return coap_eap_invalid_payload;
    }
    
    byte_array txdata = {
        .len = wpabuf_len(eap),
        .ptr = (uint8_t*)wpabuf_head(eap)
    };
    
    printf("[RADIUS→CoAP] Reenviando paquete EAP (%zu bytes)\n", txdata.len);
    enum coap_eap_err err;
	if(session->is_oscore_init){
		err = tx_success_oscore(session, &txdata);
	} else {
		tx_n(session, &txdata);
	}
    wpabuf_free(eap);
    
    return err;
}


/**
 * @brief Callback invocado cuando llega una respuesta RADIUS
 * @return RADIUS_RX_QUEUED si OK, RADIUS_RX_INVALID_AUTHENTICATOR si falla
 */
static RadiusRxResult
receive_radius(struct radius_msg *msg, struct radius_msg *req,
               const u8 *shared_secret, size_t shared_secret_len,
               void *data)
{
    struct auth_session *session = (auth_session*)data;
    struct radius_hdr *hdr = radius_msg_get_hdr(msg);
    
    // Verificar autenticidad
    if (radius_msg_verify(msg, shared_secret, shared_secret_len, req, 1)) {
        printf("[ERROR] RADIUS authenticator inválido\n");
        return RADIUS_RX_INVALID_AUTHENTICATOR;
    }
    
    // Guardar mensaje para referencia (ej: copiar State)
    radius_msg_free(session->last_recv_radius);
    session->last_recv_radius = msg;
    
    // Procesar según tipo de respuesta
    switch (hdr->code) {
        case RADIUS_CODE_ACCESS_ACCEPT:
            printf("[RADIUS] Access-Accept recibido\n");
            session->radius_access_accept_received = 1;
            extract_msk(msg, req, shared_secret, shared_secret_len, session);
            break;
            
        case RADIUS_CODE_ACCESS_REJECT:
            printf("[RADIUS] Access-Reject recibido\n");
            session->radius_access_reject_received = 1;
            break;
            
        case RADIUS_CODE_ACCESS_CHALLENGE:
            printf("[RADIUS] Access-Challenge recibido\n");
			eloop_terminate();
            break;
    }
    
    // Terminar loop si autenticación completada
    if (hdr->code == RADIUS_CODE_ACCESS_ACCEPT ||
        hdr->code == RADIUS_CODE_ACCESS_REJECT) {
        eloop_terminate();
    }
    
    return RADIUS_RX_QUEUED;
}


/**
 * @brief Construye mensaje RADIUS Access-Request con atributos NAS
 * @return Mensaje RADIUS listo para añadir EAP, o NULL si error
 */
static struct radius_msg *build_access_request(struct auth_session *session,
                                                struct radius_client_data *radius)
{
    session->radius_identifier = radius_client_get_id(radius);
    
    struct radius_msg *msg = radius_msg_new(RADIUS_CODE_ACCESS_REQUEST,
                                           session->radius_identifier);
    if (!msg) return NULL;
    
    radius_msg_make_authenticator(msg);
    
    // NAS-IP-Address (RFC 2865)
    radius_msg_add_attr(msg, RADIUS_ATTR_NAS_IP_ADDRESS,
                       (u8*)&session->own_ip_addr, 4);
    
    // Calling-Station-Id: IP del peer (de la global client_addr)
    char peer_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &client_addr.sin_addr, peer_ip, sizeof(peer_ip));
    radius_msg_add_attr(msg, RADIUS_ATTR_CALLING_STATION_ID,
                       (u8*)peer_ip, strlen(peer_ip));
    
    // Atributos de contexto
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_FRAMED_MTU, 1400);
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_NAS_PORT_TYPE, 
                              RADIUS_NAS_PORT_TYPE_IEEE_802_11);
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_SERVICE_TYPE,
                              RADIUS_SERVICE_TYPE_FRAMED);
    
    return msg;
}


/**
 * @brief Encapsula paquete EAP en RADIUS Access-Request y lo envía
 * @return 0 si OK, -1 si error
 */
int send_eap_to_radius(const u8 *eap_data, size_t eap_len,
                       struct auth_session *session,
                       struct radius_client_data *radius)
{
    // Construir mensaje RADIUS con atributos NAS
    struct radius_msg *msg = build_access_request(session, radius);
    if (!msg) {
        printf("[ERROR] No se pudo crear mensaje RADIUS\n");
        return -1;
    }
    
    // Añadir payload EAP
    if (!radius_msg_add_eap(msg, eap_data, eap_len)) {
        printf("[ERROR] No se pudo añadir EAP a RADIUS\n");
        radius_msg_free(msg);
        return -1;
    }
    
    // Copiar State si existe (mantiene contexto multi-round)
    if (session->last_recv_radius) {
        struct radius_hdr *last_hdr = radius_msg_get_hdr(session->last_recv_radius);
        if (last_hdr->code == RADIUS_CODE_ACCESS_CHALLENGE) {
            radius_msg_copy_attr(msg, session->last_recv_radius, RADIUS_ATTR_STATE);
        }
    }
    
    printf("[CoAP→RADIUS] Enviando Access-Request (ID=%d, EAP=%zu bytes)\n",
           session->radius_identifier, eap_len);
    
    // Enviar (mensaje se libera automáticamente)
    if (radius_client_send(radius, msg, RADIUS_AUTH, session->peer_mac_addr) < 0) {
        printf("[ERROR] Fallo al enviar RADIUS\n");
        return -1;
    }
    
    return 0;
}


int main()
{
	/*
	 *
	 * Ex. CoAP-EAP
	 * 
	 */

	 printf("==== Responder CoAP-EAP + RADIUS ====\n");
	
	
	int sockfd;
	auth_session session;
	struct eap_hdr *eap_header;
	uint16_t eap_length;

	enum coap_eap_err err = start_coap_responder(&sockfd);
	
	if ( err != coap_eap_ok){
		LOG_ERROR(err);
		return -1;
	}

	init_session(&session, sockfd);

	struct radius_client_data *radius = init_radius(&session);
    if (!radius) {
        printf("[ERROR] Fallo al inicializar cliente RADIUS\n");
        close(sockfd);
        return -1;
    }

	// Registrar callback para respuestas RADIUS
    radius_client_register(radius, RADIUS_AUTH, receive_radius, &session);

	//buffers coap
	uint8_t tx_buffer[MAXLINE];
	uint8_t rx_buffer[MAXLINE];

	byte_array txdata = { 0, tx_buffer };
	byte_array rxdata = { sizeof(rx_buffer), rx_buffer };
	rxdata.len = sizeof(rx_buffer);

	//recib trigger
	err = rx_trigger(&session ,&rxdata);
	
	if (err != coap_eap_ok) {
		perror("Error: Recibiendo Trigger 0\n");
		LOG_ERROR(err);
		return -1;
	}

	// Enviar EAP-Request/Identity
    
	printf("\nEnviando EAP-Request/Identity...\n");
	txdata.len = build_eap_request_identity(tx_buffer, session.eap_id);

	//concatenamos binario CBOR con RID-C directamente.
	uint8_t cbor_rid_c[] = { 0xA1, 0x02, 0x41, session.rid_c };
	memcpy(tx_buffer + txdata.len, cbor_rid_c, sizeof(cbor_rid_c));
	txdata.len += sizeof(cbor_rid_c);

	err = tx_n(&session, &txdata);
	if (err != coap_eap_ok) {
		LOG_ERROR(err);
		return -1;
	}

	//reenvío coap-eap/RADIUS
	printf("\n=== Iniciando loop RADIUS ===\n");
	while (!session.eap_completed) {
		// Recibir respuesta EAP del Initiator
		rxdata.len = sizeof(rx_buffer);
		err = rx_ack_n(&session, &rxdata);
		if (err != coap_eap_ok) {
			printf("[ERROR] Fallo al recibir ACK\n");
			break;
		}

		eap_header = (struct eap_hdr*)rxdata.ptr;
		if (eap_header->code == EAP_CODE_RESPONSE){
			uint8_t eap_type = rxdata.ptr[sizeof(struct eap_hdr)];
			if(eap_type == EAP_TYPE_IDENTITY){
				// El CBOR viene después del header (4 bytes) + type (1 byte)
				uint8_t *cbor_data = rxdata.ptr + ntohs(eap_header->length);
				session.rid_i = cbor_data[3];
				printf("Recibido RID-I: 0x%02x\n", session.rid_i);
			}
		}

		eap_length = ntohs(eap_header->length);
		// Encapsular y enviar a RADIUS
		send_eap_to_radius(rxdata.ptr, eap_length, &session, radius);

		// Esperar respuesta RADIUS (eloop_run bloquea hasta recibir)
		eloop_run();

		// Verificar resultado
		if (session.radius_access_accept_received) {
			byte_array msk = { session.msk_len, session.msk };
			uint8_t master_secret_buf[16];
			uint8_t master_salt_buf[8];
			byte_array master_secret = { 16, master_secret_buf };
			byte_array master_salt = { 8, master_salt_buf };

			// Cipher suite: CBOR array [0] || CBOR array [0]
			uint8_t cs_cbor[] = { 0x81, 0x00, 0x81, 0x00 };  

			// Info para Master Secret
			int len = sizeof(cs_cbor) + 29;
			uint8_t info_ms[len];  // CS + texto
			memcpy(info_ms, cs_cbor, sizeof(cs_cbor));
			memcpy(info_ms + sizeof(cs_cbor), "COAP-EAP OSCORE MASTER SECRET", 29);
			byte_array i_ms = { sizeof(info_ms), info_ms };

			// Info para Master Salt  
			len = sizeof(cs_cbor) + 27;
			uint8_t info_salt[len];
			memcpy(info_salt, cs_cbor, sizeof(cs_cbor));
			memcpy(info_salt + sizeof(cs_cbor), "COAP-EAP OSCORE MASTER SALT", 27);
			byte_array i_salt = { sizeof(info_salt), info_salt };
			
			
			if (hkdf_expand(SHA_256, &msk, &i_ms, &master_secret) != ok || 
				hkdf_expand(SHA_256, &msk, &i_salt, &master_salt) != ok){
					printf("Error expandiendo claves");
					return -1;
			}
			
			printf("\nAUTENTICACIÓN EXITOSA\n");

			struct oscore_init_params p = {
				/*master_secret*/
				master_secret,         // MSK[0..15]
				/*sender_id */
				{ 1, &session.rid_i },
				/*recipient_id*/
				{ 1, &session.rid_c },
				/*id_context*/
				{ 0, NULL },
				/*master_salt*/
				master_salt,
				/*aead_alg*/
				OSCORE_AES_CCM_16_64_128,
				/*hkdf*/
				OSCORE_SHA_256,
				/*fresh_master_secret_salt*/
				true,
			};

			enum err oscore_err = oscore_context_init(&p, &c_auth);

			if (oscore_err != ok) {
				printf("[ERROR] Fallo al inicializar OSCORE (code: %d)\n", oscore_err);
				break;
			}
			printf("[OSCORE] Contexto inicializado correctamente\n");
			session.is_oscore_init = true;
			session.eap_completed = true;

		}
		if (session.radius_access_reject_received) {
			printf("\nAUTENTICACIÓN RECHAZADA\n");
			session.eap_completed = true;
		}
		// Reenviar EAP al Initiator
    	forward_eap_to_initiator(session.last_recv_radius, &session);
		
	}

	//Esperando changed CoAP
	rxdata.len = sizeof(rx_buffer);
	err = rx_changed(&session, &rxdata);
	if (err != coap_eap_ok) {
		LOG_ERROR(err);
		return -1;
	}
	printf("Changed recivido!");
    
	//limpiar
    radius_client_deinit(radius);
    eloop_destroy();
    if (session.radius_conf) {
        if (session.radius_conf->auth_servers) {
            os_free(session.radius_conf->auth_servers->shared_secret);
            os_free(session.radius_conf->auth_servers);
        }
        os_free(session.radius_conf);
    }
    radius_msg_free(session.last_recv_radius);
    close(sockfd);
    
    printf("==== Responder finalizado ====\n");
    return (session.radius_access_accept_received) ? 0 : -1;

}
