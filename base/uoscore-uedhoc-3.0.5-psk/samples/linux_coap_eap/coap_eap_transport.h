/*
 * CoAP-EAP Transport Layer (RFC 9820)
 * Shared CoAP PDU construction, sending, and receiving.
 */

#ifndef COAP_EAP_TRANSPORT_H
#define COAP_EAP_TRANSPORT_H

#include "cantcoap.h"
#include "COAP_EAP_ERROR.h"

extern "C" {
#include "oscore.h"
}

#include <sys/socket.h>
#include <stdint.h>

#define COAP_EAP_MAXLINE          1024
#define COAP_EAP_CONTENT_FORMAT   269   // application/coap-eap
#define COAP_EAP_NO_RESPONSE_OPT  258   // No-Response option (RFC 7967)
#define COAP_EAP_URI_WELLKNOWN    ".well-known/coap-eap"

/**
 * @brief Parsed CoAP message (output of receive)
 */
struct coap_msg {
    uint16_t mid;
    uint32_t token;
    uint8_t  token_len;
    CoapPDU::Code code;
    CoapPDU::Type type;
    char location_path[64];
    bool has_location_path;
};

/**
 * @brief Options for building a CoAP PDU to send
 */
struct coap_tx_opts {
    CoapPDU::Type type;
    CoapPDU::Code code;
    uint16_t mid;
    uint32_t *token;          // NULL = no token
    char *uri;                // NULL = no URI-Path
    uint8_t *location_path;   // NULL = no Location-Path
    bool no_response;         // Add No-Response option
    bool content_coap_eap;    // Set Content-Format to application/coap-eap (269)
};

/**
 * @brief Send a CoAP-EAP PDU (with optional OSCORE protection)
 *
 * For connected sockets (initiator/client): pass dest_addr = NULL, addr_len = 0.
 * For unconnected sockets (responder/server): pass dest_addr and addr_len.
 *
 * @param sockfd      Socket file descriptor
 * @param data        Payload to send (len=0 for empty payload)
 * @param opts        PDU construction options
 * @param dest_addr   Destination address (NULL for connected sockets)
 * @param addr_len    Size of dest_addr (0 for connected sockets)
 * @param oscore_ctx  OSCORE context (NULL to send unprotected)
 * @return coap_eap error code
 */
enum coap_eap_err coap_eap_send(int sockfd, struct byte_array *data,
                                const struct coap_tx_opts *opts,
                                struct sockaddr *dest_addr, socklen_t addr_len,
                                struct context *oscore_ctx);

/**
 * @brief Receive and parse a CoAP-EAP PDU (with optional OSCORE decryption)
 *
 * For connected sockets (initiator/client): pass src_addr = NULL, addr_len = NULL.
 * For unconnected sockets (responder/server): pass src_addr and addr_len to
 * capture the sender's address.
 *
 * @param sockfd      Socket file descriptor
 * @param data        Buffer to store received payload (set .len to capacity before call)
 * @param msg         Output: parsed CoAP message metadata
 * @param src_addr    Output: sender address (NULL for connected sockets)
 * @param addr_len    In/out: size of src_addr buffer / actual size
 * @param oscore_ctx  OSCORE context (NULL if not protected)
 * @return coap_eap error code
 */
enum coap_eap_err coap_eap_recv(int sockfd, struct byte_array *data,
                                struct coap_msg *msg,
                                struct sockaddr *src_addr, socklen_t *addr_len,
                                struct context *oscore_ctx);

#endif /* COAP_EAP_TRANSPORT_H */