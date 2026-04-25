/*
   Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
   file at the top-level directory of this distribution.

   Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
   http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
   <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
   option. This file may not be copied, modified, or distributed
   except according to those terms.
*/

// CoAP-EAP - EAP Peer

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

extern "C" {
#include "oscore.h"
#include "edhoc.h"
#include "sock.h"
#include "eap-peer.h"
}
#include "coap_eap_transport.h"
#include "coap_eap_oscore.h"

#define USE_IPV4

static const char *COAP_EAP_URI = COAP_EAP_URI_WELLKNOWN;

#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERR] (%d)\n", err)
#endif

/**
 * @brief EAP peer session context
 */
struct peer_session {
    int sockfd;

    // Counters for messages we originate
    uint16_t local_mid;
    uint32_t local_token;

    // HATEOAS state
    char next_uri[64];
    uint32_t msg_counter;

    // OSCORE
    uint8_t rid_local;      // Our Recipient ID (sent as RID-I)
    uint8_t rid_remote;     // Peer's Recipient ID (received as RID-C)
    bool is_oscore_init;
    struct context oscore_ctx;

    bool eap_completed;
};

/**
 * @brief Initialize the peer session and socket
 */
static enum coap_eap_err peer_init(struct peer_session *s)
{
    if (!s) return coap_eap_invalid_param;

    memset(s, 0, sizeof(struct peer_session));

    int err;
#ifdef USE_IPV4
    struct sockaddr_in servaddr;
    const char IPV4_SERVADDR[] = { "10.0.0.4" };
    err = sock_init(SOCK_CLIENT, IPV4_SERVADDR, IPv4, &servaddr,
                    sizeof(servaddr), &s->sockfd);
#endif
#ifdef USE_IPV6
    struct sockaddr_in6 servaddr;
    const char IPV6_SERVADDR[] = { "::1" };
    err = sock_init(SOCK_CLIENT, IPV6_SERVADDR, IPv6, &servaddr,
                    sizeof(servaddr), &s->sockfd);
#endif
    if (err < 0) {
        printf("[ERROR] Socket init failed (code: %d)\n", err);
        return coap_eap_internal_error;
    }

    s->local_mid = 69;
    s->local_token = 1;
    s->msg_counter = 1;
    s->rid_local = 0x28;
    snprintf(s->next_uri, sizeof(s->next_uri), "/a/eap/%u", s->msg_counter);

    return coap_eap_ok;
}

static void update_uri(struct peer_session *s)
{
    snprintf(s->next_uri, sizeof(s->next_uri), "/a/eap/%u", s->msg_counter);
}

/**
 * @brief Send Trigger 0 (NON POST to .well-known/coap-eap)
 */
static enum coap_eap_err tx_trigger(struct peer_session *s)
{
    if (!s) return coap_eap_invalid_param;

    printf("\n--- Sending Trigger 0 ---\n");

    byte_array payload = {
        .len = (uint32_t)strlen(s->next_uri),
        .ptr = (uint8_t *)s->next_uri
    };

    struct coap_tx_opts opts = {
        .type = CoapPDU::COAP_NON_CONFIRMABLE,
        .code = CoapPDU::COAP_POST,
        .mid  = s->local_mid,
        .token = &s->local_token,
        .uri   = (char *)COAP_EAP_URI,
        .location_path = NULL,
        .no_response = true,
        .content_coap_eap = false,
    };

    enum coap_eap_err err = coap_eap_send(s->sockfd, &payload, &opts,
                                           NULL, 0, NULL);
    if (err == coap_eap_ok) {
        s->local_mid++;
    }
    return err;
}

/**
 * @brief Send ACK with EAP response (2.01 Created + Location-Path)
 */
static enum coap_eap_err tx_ack(struct peer_session *s,
                                 struct byte_array *data,
                                 const struct coap_msg *recv_msg)
{
    if (!s || !data || !recv_msg) return coap_eap_invalid_param;

    printf("\n--- Sending ACK %u ---\n", s->msg_counter);

    s->msg_counter++;
    update_uri(s);

    struct coap_tx_opts opts = {
        .type = CoapPDU::COAP_ACKNOWLEDGEMENT,
        .code = CoapPDU::COAP_CREATED,
        .mid  = recv_msg->mid,
        .token = (uint32_t *)&recv_msg->token,
        .uri   = NULL,
        .location_path = (uint8_t *)s->next_uri,
        .no_response = false,
        .content_coap_eap = true,
    };

    enum coap_eap_err err = coap_eap_send(s->sockfd, data, &opts,
                                           NULL, 0, NULL);
    if (err == coap_eap_ok) {
        s->local_mid++;
    }
    return err;
}

/**
 * @brief Send Changed ACK (2.04 Changed, OSCORE protected if available)
 */
static enum coap_eap_err tx_changed(struct peer_session *s,
                                     struct byte_array *data,
                                     const struct coap_msg *recv_msg)
{
    if (!s || !recv_msg) return coap_eap_invalid_param;

    printf("\n--- Sending Changed ---\n");

    struct coap_tx_opts opts = {
        .type = CoapPDU::COAP_ACKNOWLEDGEMENT,
        .code = CoapPDU::COAP_CHANGED,
        .mid  = recv_msg->mid,
        .token = (uint32_t *)&recv_msg->token,
        .uri   = NULL,
        .location_path = NULL,
        .no_response = false,
        .content_coap_eap = false,
    };

    return s->is_oscore_init ? coap_eap_send(s->sockfd, data, &opts, NULL, 0, &s->oscore_ctx)
                : coap_eap_send(s->sockfd, data, &opts, NULL, 0, NULL);
    
}

/**
 * @brief Send Unauthorized (4.01 UNAUTHORIZED)
 */
static enum coap_eap_err tx_unauthorized(struct peer_session *s,
                                     const struct coap_msg *recv_msg)
{
    if (!s || !recv_msg) return coap_eap_invalid_param;

    printf("\n--- Sending 4.01 Unauthorized ---\n");

    struct coap_tx_opts opts = {
        .type = CoapPDU::COAP_ACKNOWLEDGEMENT,
        .code = CoapPDU::COAP_UNAUTHORIZED, // 4.01
        .mid  = recv_msg->mid,
        .token = (uint32_t *)&recv_msg->token,
        .uri   = NULL,
        .location_path = NULL,
        .no_response = false,
        .content_coap_eap = false,
    };

    return coap_eap_send(s->sockfd, NULL, &opts, NULL, 0, NULL);
    
}



/**
 * @brief Receive a CoAP POST from the authenticator
 */
static enum coap_eap_err peer_recv(struct peer_session *s,
                                         struct byte_array *data,
                                         struct coap_msg *msg)
{
    struct context *ctx = s->is_oscore_init ? &s->oscore_ctx : NULL;

    enum coap_eap_err err = coap_eap_recv(s->sockfd, data, msg,
                                           NULL, NULL, ctx);
    if (err != coap_eap_ok) return err;

    if (msg->code != CoapPDU::COAP_POST) {
        printf("[ERROR] Unexpected CoAP code: 0.%02d (expected POST)\n",
               msg->code & 0x1F);
        return coap_eap_code_invalid;
    }

    return coap_eap_ok;
}

int main()
{
    printf("==== peer (EAP Peer) ====\n");

    enum coap_eap_err err;
    struct peer_session session;
    struct coap_msg recv_msg;

    err = peer_init(&session);
    if (err != coap_eap_ok) {
        LOG_ERROR(err);
        return -1;
    }

    // Initialize EAP peer state machine
    eapRestart = TRUE;
    eap_peer_sm_step(NULL);
    printf("[EAP] State machine initialized\n");

    // Buffers
    uint8_t tx_buffer[COAP_EAP_MAXLINE];
    uint8_t rx_buffer[COAP_EAP_MAXLINE];
    byte_array txdata = { 0, tx_buffer };
    byte_array rxdata = { sizeof(rx_buffer), rx_buffer };

    printf("==== Starting CoAP-EAP exchange ====\n");

    err = tx_trigger(&session);
    if (err != coap_eap_ok) {
        printf("[ERROR] Sending Trigger 0\n");
        LOG_ERROR(err);
        close(session.sockfd);
        return -1;
    }

    while (!session.eap_completed) {
        
        // Receive message from authenticator
        rxdata.len = sizeof(rx_buffer);
        err = peer_recv(&session, &rxdata, &recv_msg);
        if (err != coap_eap_ok) {
            printf("[ERROR] Receiving message\n");
            LOG_ERROR(err);
            break;
        }

        // Extract RID-C from CBOR appended to EAP-Request/Identity
        if (rxdata.len > 5) {
            struct eap_msg *eap = (struct eap_msg *)rxdata.ptr;
            if (eap->code == REQUEST_CODE && eap->method == IDENTITY) {
                uint8_t *cbor_data = rxdata.ptr + NTOHS(eap->length);
                if (cbor_data[0] == 0xA1 && cbor_data[1] == 0x02 &&
                    cbor_data[2] == 0x41) {
                    session.rid_remote = cbor_data[3];
                    printf("Received RID-C: 0x%02x\n", session.rid_remote);
                }
            }
        }

        // Feed to EAP state machine
        eapReq = TRUE;
        eap_peer_sm_step(rxdata.ptr);

        // EAP completed: send Changed (OSCORE-protected if available)
        if (eapSuccess || eapFail) {
            printf("\n==== EAP-%s ====\n", eapSuccess ? "SUCCESS" : "FAILURE");
            txdata.len = 0;
            err = eapSuccess ? tx_changed(&session, &txdata, &recv_msg)
                             : tx_unauthorized(&session, &recv_msg);
            if (err != coap_eap_ok) {
                LOG_ERROR(err);
                close(session.sockfd);
                return -1;
            }
             
            session.eap_completed = true;
            continue;
        }

        // EAP response ready: send ACK with EAP payload
        if (eapResp) {
            uint16_t resp_len = NTOHS(((struct eap_msg *)eapRespData)->length);
            txdata.ptr = eapRespData;
            txdata.len = resp_len;

            // Append RID-I CBOR to EAP-Response/Identity
            struct eap_msg *eap = (struct eap_msg *)txdata.ptr;
            if (eap->method == IDENTITY && eap->code == RESPONSE_CODE) {
                uint8_t cbor_rid_i[] = { 0xA1, 0x03, 0x41, session.rid_local };
                memcpy(txdata.ptr + txdata.len, cbor_rid_i, sizeof(cbor_rid_i));
                txdata.len += sizeof(cbor_rid_i);
            }

            err = tx_ack(&session, &txdata, &recv_msg);
            eapResp = FALSE;

            if (err != coap_eap_ok) LOG_ERROR(err);
        }
        // Derive OSCORE context once MSK is available
        if (eapKeyAvailable && !session.is_oscore_init) {
            err = coap_eap_derive_oscore(msk_key, 64,
                                          &session.rid_local, &session.rid_remote,
                                          &session.oscore_ctx);
            if (err != coap_eap_ok) {
                LOG_ERROR(err);
                break;
            }
            session.is_oscore_init = true;
        }
    }

    close(session.sockfd);
    return session.eap_completed ? 0 : -1;
}
