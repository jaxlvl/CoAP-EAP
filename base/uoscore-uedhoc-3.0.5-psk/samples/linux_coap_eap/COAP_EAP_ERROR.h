#ifndef COAP_EAP_ERROR_H
#define COAP_EAP_ERROR_H

#include <stdint.h>

//#define DEBUG_ERROR_STRINGS

enum coap_eap_err {

	coap_eap_ok = 0,

	// ERRORES BÁSICOS (1-9)
	coap_eap_buffer_too_small = 1,        // Buffer insuficiente
	coap_eap_invalid_param = 2,           // Parámetro NULL o inválido
	coap_eap_not_implemented = 3,         // Funcionalidad no implementada
	coap_eap_internal_error = 4,          // Error interno genérico

	// ERRORES DE PDU CoAP (100-109)
	coap_eap_pdu_invalid = 100,           // PDU CoAP mal formado
	coap_eap_code_invalid = 101,          // Código CoAP desconocido/inesperado
	coap_eap_method_wrong = 102,          // Método incorrecto (esperado POST)
	coap_eap_mid_mismatch = 103,          // MID no coincide
	
	// ERRORES DE TOKEN Y SEGURIDAD (110-119)
	coap_eap_token_mismatch = 110,        // Token no coincide (posible ataque)
	coap_eap_token_missing = 111,         // Token esperado pero no recibido
	coap_eap_token_invalid = 112,         // Token con formato inválido

	// ERRORES DE OPCIONES CoAP (120-129)
	coap_eap_location_path_missing = 120, // Falta Location-Path en respuesta
	coap_eap_location_path_invalid = 121, // Location-Path mal formado
	coap_eap_uri_invalid = 122,           // URI mal formado
	coap_eap_missing_no_response_option = 123,   // Falta opción No-Response en trigger

	// ERRORES DE PAYLOAD Y MTU (130-139)
	coap_eap_invalid_payload = 130,       // Payload corrupto o inválido
	coap_eap_payload_too_large = 131,     // Payload > 1024 bytes (RFC 9820)
	coap_eap_payload_empty = 132,         // Payload vacío cuando se esperaba datos

	// ERRORES DE CBOR / NEGOCIACIÓN CS (140-149)
	coap_eap_cbor_invalid = 140,          // CBOR malformado o inválido
	coap_eap_cs_invalid = 141,            // CS-I no está en CS-C ofrecido

	// ERRORES DE CONEXIÓN (200-209)
	coap_eap_connection_failed = 200,     // No se pudo establecer conexión
	coap_eap_connection_closed = 201,     // Conexión cerrada inesperadamente
	coap_eap_endpoint_no_response = 202,  // Endpoint no responde (timeout)
	coap_eap_send_failed = 203,           // Error al enviar (send() failed)
	coap_eap_recv_failed = 204,           // Error al recibir (recv() failed)

	// ERRORES DE TRIGGER (210-219)
	coap_eap_trigger_invalid = 210,       // Trigger mal formado
	coap_eap_trigger_duplicate = 211,     // Trigger duplicado (descartar)
	coap_eap_trigger_no_uri = 212,        // Trigger sin URI en payload

	// CÓDIGOS CoAP 4.xx - CLIENT ERROR (400-419)
	// Mapeo directo desde códigos CoAP recibidos
	coap_eap_bad_request = 400,           // 4.00 Bad Request
	coap_eap_unauthorized = 401,          // 4.01 Unauthorized
	coap_eap_not_found = 404,             // 4.04 Not Found
	coap_eap_method_not_allowed = 405,    // 4.05 Method Not Allowed
	coap_eap_request_too_large = 413,     // 4.13 Request Entity Too Large

	// CÓDIGOS CoAP 5.xx - SERVER ERROR (500-509)
	// Mapeo directo desde códigos CoAP recibidos
	coap_eap_internal_server_error = 500, // 5.00 Internal Server Error
	coap_eap_not_implemented_server = 501,// 5.01 Not Implemented
	coap_eap_service_unavailable = 503,   // 5.03 Service Unavailable
};



/**
 * @brief Convierte error CoAP-EAP a código de respuesta CoAP
 * @param err Código de error interno
 * @return Código CoAP (formato: 0x80 = 4.00, 0x81 = 4.01, etc.)
 * @note Útil para el Authenticator al enviar respuestas de error
 */
static inline uint8_t coap_eap_error_to_coap_code(enum coap_eap_err err) {
	switch(err) {
		// 4.00 Bad Request
		case coap_eap_pdu_invalid:
		case coap_eap_invalid_payload:
		case coap_eap_trigger_invalid:
			return 0x80;  // 4.00
		
		// 4.01 Unauthorized
		case coap_eap_unauthorized:
		case coap_eap_token_mismatch:
			return 0x81;  // 4.01
		
		// 4.04 Not Found
		case coap_eap_not_found:
			return 0x84;  // 4.04
		
		// 4.05 Method Not Allowed
		case coap_eap_method_wrong:
		case coap_eap_method_not_allowed:
			return 0x85;  // 4.05
		
		// 4.13 Request Entity Too Large
		case coap_eap_payload_too_large:
		case coap_eap_request_too_large:
			return 0x8D;  // 4.13
		
		// 5.00 Internal Server Error (default)
		default:
			return 0xA0;  // 5.00
	}
}

/**
 * @brief Obtiene descripción legible de un error (SOLO PARA DEBUG)
 * @param err Código de error
 * @return String con descripción 
 * @note Compilar con -DDEBUG_ERROR_STRINGS para incluir esta función
 */
#ifdef DEBUG_ERROR_STRINGS
static inline const char* coap_eap_error_to_string(enum coap_eap_err err) {
	switch(err) {
		case coap_eap_ok: 
			return "OK";
		case coap_eap_buffer_too_small: 
			return "Buffer too small";
		case coap_eap_invalid_param: 
			return "Invalid parameter";
		case coap_eap_not_implemented: 
			return "Not implemented";
		case coap_eap_internal_error: 
			return "Internal error";
			
		case coap_eap_pdu_invalid: 
			return "Invalid CoAP PDU";
		case coap_eap_code_invalid: 
			return "Invalid CoAP code";
		case coap_eap_method_wrong: 
			return "Wrong CoAP method";
		case coap_eap_mid_mismatch: 
			return "MID mismatch";
			
		case coap_eap_token_mismatch: 
			return "Token mismatch";
		case coap_eap_token_missing: 
			return "Token missing";
		case coap_eap_token_invalid: 
			return "Invalid token";
			
		case coap_eap_location_path_missing: 
			return "Missing Location-Path";
		case coap_eap_location_path_invalid: 
			return "Invalid Location-Path";
		case coap_eap_uri_invalid: 
			return "Invalid URI";
		case coap_eap_missing_no_response_option: 
			return "Missing No-Response option";
			
		case coap_eap_invalid_payload: 
			return "Invalid payload";
		case coap_eap_payload_too_large: 
			return "Payload too large";
		case coap_eap_payload_empty: 
			return "Empty payload";

		case coap_eap_cbor_invalid:
			return "Invalid CBOR data";
		case coap_eap_cs_invalid:
			return "Invalid cipher suite selection";
			
		case coap_eap_connection_failed: 
			return "Connection failed";
		case coap_eap_connection_closed: 
			return "Connection closed";
		case coap_eap_endpoint_no_response: 
			return "Endpoint no response";
		case coap_eap_send_failed: 
			return "Send failed";
		case coap_eap_recv_failed: 
			return "Receive failed";
			
		case coap_eap_trigger_invalid: 
			return "Invalid trigger";
		case coap_eap_trigger_duplicate: 
			return "Duplicate trigger";
		case coap_eap_trigger_no_uri: 
			return "Trigger without URI";
			
		case coap_eap_bad_request: 
			return "4.00 Bad Request";
		case coap_eap_unauthorized: 
			return "4.01 Unauthorized";
		case coap_eap_not_found: 
			return "4.04 Not Found";
		case coap_eap_method_not_allowed: 
			return "4.05 Method Not Allowed";
		case coap_eap_request_too_large: 
			return "4.13 Request Too Large";
			
		case coap_eap_internal_server_error: 
			return "5.00 Internal Server Error";
		case coap_eap_not_implemented_server: 
			return "5.01 Not Implemented";
		case coap_eap_service_unavailable: 
			return "5.03 Service Unavailable";
			
		default: 
			return "Unknown CoAP-EAP error";
	}
}
#endif

#endif /* COAP_EAP_ERROR_H */
