/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

// CoAP-EAP Authenticator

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
}
#include "coap_eap_transport.h"
#include "coap_eap_oscore.h"
#include "radius_bridge.h"

#define USE_IPV4
//#define DEBUG_ERROR_STRINGS

#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERR] (%d)\n", err)
#endif

/**
 * @brief Authenticator session context
 */
struct authenticator_session {
    int sockfd;

    // CoAP state
    uint16_t mid;
    uint32_t token;
    uint32_t msg_counter;
    char next_uri[64];
    bool trigger_received;
    uint8_t eap_id;

    // Client address (captured from trigger)
    struct sockaddr_in client_addr;
    socklen_t client_addr_len;

    // OSCORE
    uint8_t rid_local;      // Our Recipient ID (sent as RID-C)
    uint8_t rid_remote;     // Peer's Recipient ID (received as RID-I)
    bool is_oscore_init;
    struct context oscore_ctx;

    // RADIUS
    struct radius_session radius;

    bool eap_completed;
};

/**
 * @brief Initialize socket for CoAP server
 */
static enum coap_eap_err start_coap_authenticator(int *sockfd)
{
    int err;
#ifdef USE_IPV4
    struct sockaddr_in servaddr;
    const char IPV4_SERVADDR[] = { "10.0.0.4" };
    err = sock_init(SOCK_SERVER, IPV4_SERVADDR, IPv4, &servaddr,
                    sizeof(servaddr), sockfd);
#endif
#ifdef USE_IPV6
    struct sockaddr_in6 servaddr;
    const char IPV6_SERVADDR[] = { "::1" };
    err = sock_init(SOCK_SERVER, IPV6_SERVADDR, IPv6, &servaddr,
                    sizeof(servaddr), sockfd);
#endif
    if (err < 0) {
        printf("[ERROR] Socket init failed (code: %d)\n", err);
        return coap_eap_internal_error;
    }
    return coap_eap_ok;
}

/**
 * @brief Initialize the authenticator session
 */
static void authenticator_init_session(struct authenticator_session *s, int sockfd)
{
    memset(s, 0, sizeof(struct authenticator_session));
    s->sockfd = sockfd;
    s->mid = 123;
    s->token = 200;
    s->msg_counter = 1;
    s->eap_id = 1;
    s->rid_local = 0x14;
    snprintf(s->next_uri, sizeof(s->next_uri), "/a/eap/%u", s->msg_counter);
}

/**
 * @brief Send a CON POST with EAP data to the Peer
 */
static enum coap_eap_err tx_post(struct authenticator_session *s,
                                  struct byte_array *data,
                                  struct context *oscore_ctx)
{
    if (!s->trigger_received) {
        printf("[ERROR] Cannot send before receiving Trigger 0\n");
        return coap_eap_trigger_invalid;
    }

    printf("\n--- Sending POST (msg %u) to %s ---\n",
           s->msg_counter, s->next_uri);

    struct coap_tx_opts opts = {
        .type = CoapPDU::COAP_CONFIRMABLE,
        .code = CoapPDU::COAP_POST,
        .mid  = s->mid,
        .token = &s->token,
        .uri   = s->next_uri,
        .location_path = NULL,
        .no_response = false,
        .content_coap_eap = true,
    };

    return coap_eap_send(s->sockfd, data, &opts,
                          (struct sockaddr *)&s->client_addr,
                          s->client_addr_len, oscore_ctx);
}

/**
 * @brief Receive Trigger 0 (NON POST)
 */
static enum coap_eap_err rx_trigger(struct authenticator_session *s,
                                     struct byte_array *data)
{
    printf("--- Waiting for Trigger 0 ---\n");

    struct coap_msg msg;
    s->client_addr_len = sizeof(s->client_addr);
    memset(&s->client_addr, 0, s->client_addr_len);

    enum coap_eap_err err = coap_eap_recv(s->sockfd, data, &msg,
                                           (struct sockaddr *)&s->client_addr,
                                           &s->client_addr_len, NULL);
    if (err != coap_eap_ok) return err;

    if (msg.code != CoapPDU::COAP_POST) return coap_eap_code_invalid;
    if (msg.type != CoapPDU::COAP_NON_CONFIRMABLE) return coap_eap_bad_request;

    if (data->len > 0 && data->len < sizeof(s->next_uri)) {
        snprintf(s->next_uri, sizeof(s->next_uri), "%.*s", data->len, data->ptr);
        s->trigger_received = true;
        // Save peer address for RADIUS
        memcpy(&s->radius.peer_addr, &s->client_addr, sizeof(s->client_addr));
        printf("Trigger 0 received (%u bytes): %s\n", data->len, s->next_uri);
    } else {
        return coap_eap_uri_invalid;
    }

    return coap_eap_ok;
}

/**
 * @brief Receive ACK n (2.01 Created) from initiator, validate MID/token
 */
static enum coap_eap_err rx_ack_n(struct authenticator_session *s,
                                   struct byte_array *data)
{
    printf("--- Waiting for ACK %u ---\n", s->msg_counter);

    struct coap_msg msg;

    enum coap_eap_err err = coap_eap_recv(s->sockfd, data, &msg,
                                           (struct sockaddr *)&s->client_addr,
                                           &s->client_addr_len, NULL);
    if (err != coap_eap_ok) return err;

    if (msg.code != CoapPDU::COAP_CREATED) return coap_eap_code_invalid;
    if (msg.type != CoapPDU::COAP_ACKNOWLEDGEMENT) return coap_eap_bad_request;

    if (msg.mid != s->mid) {
        printf("[ERROR] MID mismatch. Expected: %u, Received: %u\n",
               s->mid, msg.mid);
        return coap_eap_mid_mismatch;
    }

    if (msg.token != s->token) {
        printf("[ERROR] Token mismatch. Expected: %u, Received: %u\n",
               s->token, msg.token);
        return coap_eap_token_mismatch;
    }

    // Update HATEOAS URI from Location-Path
    if (msg.has_location_path) {
        snprintf(s->next_uri, sizeof(s->next_uri), "%s", msg.location_path);
    }

    s->token++;
    s->mid++;
    s->msg_counter++;

    return coap_eap_ok;
}

/**
 * @brief Receive Changed ACK (2.04 Changed, OSCORE protected if available)
 */
static enum coap_eap_err rx_changed(struct authenticator_session *s,
                                     struct byte_array *data)
{
    printf("--- Waiting for Changed ---\n");

    struct coap_msg msg;
    s->client_addr_len = sizeof(s->client_addr);

    struct context *ctx = s->is_oscore_init ? &s->oscore_ctx : NULL;
    enum coap_eap_err err = coap_eap_recv(s->sockfd, data, &msg,
                                           (struct sockaddr *)&s->client_addr,
                                           &s->client_addr_len, ctx);
    if (err != coap_eap_ok) return err;

    if (msg.code != CoapPDU::COAP_CHANGED) return coap_eap_code_invalid;
    if (msg.type != CoapPDU::COAP_ACKNOWLEDGEMENT) return coap_eap_bad_request;

    if (msg.mid != s->mid) {
        printf("[ERROR] MID mismatch. Expected: %u, Received: %u\n",
               s->mid, msg.mid);
        return coap_eap_mid_mismatch;
    }

    if (msg.token != s->token) {
        printf("[ERROR] Token mismatch. Expected: %u, Received: %u\n",
               s->token, msg.token);
        return coap_eap_token_mismatch;
    }

    s->token++;
    s->mid++;

    return coap_eap_ok;
}

/**
  * @brief Receive 4.01 Unauthorized ACK from peer (on EAP failure)
  */
 static enum coap_eap_err rx_unauthorized(struct authenticator_session *s,
                                           struct byte_array *data)
 {
     printf("--- Waiting for 4.01 Unauthorized ---\n");

     struct coap_msg msg;
     s->client_addr_len = sizeof(s->client_addr);

     enum coap_eap_err err = coap_eap_recv(s->sockfd, data, &msg,
                                            (struct sockaddr *)&s->client_addr,
                                            &s->client_addr_len, NULL);
     if (err != coap_eap_ok) return err;

     if (msg.code != CoapPDU::COAP_UNAUTHORIZED) return coap_eap_code_invalid;
     if (msg.type != CoapPDU::COAP_ACKNOWLEDGEMENT) return coap_eap_bad_request;

     if (msg.mid != s->mid) {
         printf("[ERROR] MID mismatch. Expected: %u, Received: %u\n",
                s->mid, msg.mid);
         return coap_eap_mid_mismatch;
     }

     if (msg.token != s->token) {
         printf("[ERROR] Token mismatch. Expected: %u, Received: %u\n",
                s->token, msg.token);
         return coap_eap_token_mismatch;
     }

     s->token++;
     s->mid++;

     return coap_eap_ok;
 }



/**
 * @brief Build EAP-Request/Identity packet
 */
static size_t build_eap_request_identity(uint8_t *buf, uint8_t identifier)
{
    struct eap_hdr *eap = (struct eap_hdr *)buf;
    eap->code = EAP_CODE_REQUEST;
    eap->identifier = identifier;
    eap->length = htons(5);     // 4 header + 1 type
    buf[sizeof(struct eap_hdr)] = EAP_TYPE_IDENTITY;
    return 5;
}

/**
 * @brief Forward EAP from RADIUS to initiator via CoAP
 */
static enum coap_eap_err forward_eap_to_peer(struct authenticator_session *s)
{
    uint8_t eap_buf[COAP_EAP_MAXLINE];
    uint32_t eap_len = sizeof(eap_buf);

    enum coap_eap_err err = radius_get_eap(&s->radius, eap_buf, &eap_len);
    if (err != coap_eap_ok) return err;

    byte_array txdata = { .len = eap_len, .ptr = eap_buf };

    printf("[RADIUS->CoAP] Forwarding EAP (%u bytes)\n", eap_len);

    return s->is_oscore_init ? tx_post(s, &txdata, &s->oscore_ctx) : tx_post(s, &txdata, NULL);
}

int main()
{
    printf("==== EAP Authenticator ====\n");

    enum coap_eap_err err;
    struct authenticator_session session;
    int sockfd;

    // initialization
    err = start_coap_authenticator(&sockfd);
    if (err != coap_eap_ok) {
        LOG_ERROR(err);
        return -1;
    }

    authenticator_init_session(&session, sockfd);

    err = radius_init(&session.radius,
                              "192.168.56.101",   // NAS IP
                              "192.168.56.102",   // RADIUS server
                              "c04p-34p");        // shared secret
    if (err != coap_eap_ok) {
        printf("[ERROR] RADIUS init failed\n");
        close(sockfd);
        return -1;
    }
    radius_register(&session.radius);

    // Buffers
    uint8_t tx_buffer[COAP_EAP_MAXLINE];
    uint8_t rx_buffer[COAP_EAP_MAXLINE];
    byte_array txdata = { 0, tx_buffer };
    byte_array rxdata = { sizeof(rx_buffer), rx_buffer };

    // Receive Trigger 0
    err = rx_trigger(&session, &rxdata);
    if (err != coap_eap_ok) {
        printf("[ERROR] Receiving Trigger 0\n");
        LOG_ERROR(err);
        radius_cleanup(&session.radius);
        close(sockfd);
        return -1;
    }

    // Send EAP-Request/Identity with RID-C
    printf("\nSending EAP-Request/Identity...\n");
    txdata.len = build_eap_request_identity(tx_buffer, session.eap_id);
    uint8_t cbor_rid_c[] = { 0xA1, 0x02, 0x41, session.rid_local };
    memcpy(tx_buffer + txdata.len, cbor_rid_c, sizeof(cbor_rid_c));
    txdata.len += sizeof(cbor_rid_c);

    err = tx_post(&session, &txdata, NULL);
    if (err != coap_eap_ok) {
        LOG_ERROR(err);
        radius_cleanup(&session.radius);
        close(sockfd);
        return -1;
    }

    struct eap_hdr *eap_header;
    uint16_t eap_length;
    
    printf("\n=== Starting RADIUS relay ===\n");
    while (!session.eap_completed) {
        // Receive EAP response from Peer
        rxdata.len = sizeof(rx_buffer);
        err = rx_ack_n(&session, &rxdata);
        if (err != coap_eap_ok) {
            printf("[ERROR] Receiving ACK\n");
            radius_cleanup(&session.radius);
            close(sockfd);
            return -1;
        }

        // Extract RID-I from CBOR in EAP-Response/Identity
        eap_header = (struct eap_hdr *)rxdata.ptr;
        eap_length = ntohs(eap_header->length);

        if (eap_header->code == EAP_CODE_RESPONSE) {
            uint8_t eap_type = rxdata.ptr[sizeof(struct eap_hdr)];
            if (eap_type == EAP_TYPE_IDENTITY) {
                uint8_t *cbor_data = rxdata.ptr + eap_length;
                if (cbor_data[0] == 0xA1 && cbor_data[1] == 0x03 &&
                    cbor_data[2] == 0x41) {
                    session.rid_remote = cbor_data[3];
                    printf("Received RID-I: 0x%02x\n", session.rid_remote);
                }
            }
        }

        // Forward EAP to RADIUS
        if (radius_send_eap(&session.radius, rxdata.ptr, eap_length)){
            radius_cleanup(&session.radius);
            close(sockfd);
            return -1;
        }

        // Wait for RADIUS response
        eloop_run();

        // Handle Access-Accept: derive OSCORE
        if (session.radius.access_accept_received) {
            printf("\nAUTHENTICATION SUCCESSFUL\n");

            err = coap_eap_derive_oscore(session.radius.msk,
                                          session.radius.msk_len,
                                          &session.rid_local,
                                          &session.rid_remote,
                                          &session.oscore_ctx);
            if (err != coap_eap_ok) {
                LOG_ERROR(err);
                radius_cleanup(&session.radius);
                close(sockfd);
                return -1;
            }
            session.is_oscore_init = true;
            session.eap_completed = true;
        }

        if (session.radius.access_reject_received) {
            printf("\nAUTHENTICATION REJECTED\n");
            session.eap_completed = true;
        }

        // Forward EAP from RADIUS to initiator
        forward_eap_to_peer(&session);
    }

    rxdata.len = sizeof(rx_buffer);
    //Receive Changed
    if (session.radius.access_accept_received){
        err = rx_changed(&session, &rxdata);
        if (err != coap_eap_ok) {
            LOG_ERROR(err);
            radius_cleanup(&session.radius);
            close(sockfd);
            return -1;
        }
        printf("Changed received!\n");
    } else {
        err = rx_unauthorized(&session, &rxdata);
        if (err != coap_eap_ok) {
            LOG_ERROR(err);
            radius_cleanup(&session.radius);
            close(sockfd);
            return -1;
        }
        printf("Unauthorized received.\n");
    }
    
    //Cleanup
    radius_cleanup(&session.radius);
    close(sockfd);

    printf("==== Responder finished ====\n");
    return (session.radius.access_reject_received) ? -1 : 0;
}
