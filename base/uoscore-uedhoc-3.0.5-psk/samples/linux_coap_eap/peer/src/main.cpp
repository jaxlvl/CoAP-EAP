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
#include "coap_eap_cbor.h"

#define USE_IPV4

static const char *COAP_EAP_URI = COAP_EAP_URI_WELLKNOWN;

#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(coap_eap_err) \
    printf("[ERR] (%d)\n", err)
#endif

/* ------------------------------------------------------------------ */
/* Cipher Suite negotiation (RFC 9820 Section 6.1)                     */
/* ------------------------------------------------------------------ */

/** Cipher suites supported by the peer, in order of preference.
 *  By default only the mandatory-to-implement suite (0).
 *  To support more suites, just expand this array. */
static const uint32_t PEER_SUPPORTED_CS[] = { 0 };
#define PEER_SUPPORTED_CS_COUNT \
    (sizeof(PEER_SUPPORTED_CS) / sizeof(PEER_SUPPORTED_CS[0]))

/**
 * @brief Select the cipher suite to use based on what the authenticator
 *        offered.
 *
 * Strategy: scan PEER_SUPPORTED_CS in declared order and return the first
 * entry that is present in cs_offered. PEER_SUPPORTED_CS is the peer's
 * preference order, so the first match is the chosen suite.
 *
 * @param cs_offered        Array of CS IDs from the authenticator.
 * @param cs_offered_count  Length of @p cs_offered.
 * @return                  The chosen CS ID, or UINT32_MAX if there is no
 *                          intersection (caller should treat as "use default 0"
 *                          with a warning, not as a fatal error).
 */
static uint32_t select_cipher_suite(const uint32_t *cs_offered,
                                    size_t cs_offered_count)
{
    if (!cs_offered || cs_offered_count == 0) {
        return 0;
    }

    for (size_t i = 0; i < PEER_SUPPORTED_CS_COUNT; i++) {
        for (size_t j = 0; j < cs_offered_count; j++) {
            if (PEER_SUPPORTED_CS[i] == cs_offered[j]) {
                return PEER_SUPPORTED_CS[i];
            }
        }
    }
    return UINT32_MAX;
}

/* ------------------------------------------------------------------ */
/* Peer session                                                        */
/* ------------------------------------------------------------------ */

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

    // Cipher suite negotiation
    uint32_t cs_selected;   // Negotiated cipher suite (0 = default)
    bool rid_c_received;    // true if RID-C was extracted from CBOR
    bool cs_negotiated;     // true if auth sent CS-C (peer must respond with CS-I)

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
        .content_coap_eap = true,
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

        // Extract CoAP-EAP_Info from CBOR appended to EAP-Request/Identity
        if (rxdata.len > 5) {
            struct eap_msg *eap = (struct eap_msg *)rxdata.ptr;
            uint16_t eap_len = ntohs(eap->length);
            if (eap->code == REQUEST_CODE && eap->method == IDENTITY &&
                rxdata.len > eap_len) {
                uint8_t *cbor_data = rxdata.ptr + eap_len;
                size_t cbor_len = rxdata.len - eap_len;
                struct coap_eap_info info;
                if (coap_eap_parse_info(cbor_data, cbor_len, &info)) {
                    if (info.rid_c && info.rid_c_len > 0) {
                        session.rid_remote = info.rid_c[0];
                        session.rid_c_received = true;
                        printf("Received RID-C: 0x%02x\n", session.rid_remote);
                    }
                    if (info.cs_count > 0) {
                        /* RFC 9820 Section 6.1: auth sent CS-C.
                         * The peer MUST respond with CS-I. */
                        session.cs_selected = select_cipher_suite(
                            info.cs_data, info.cs_count);
                        if (session.cs_selected == UINT32_MAX) {
                            /* Defensive: auth MUST offer 0. If it doesn't,
                             * assume 0 + warning (don't abort). */
                            printf("[WARN] No CS intersection (auth may be "
                                   "non-compliant); using default 0\n");
                            session.cs_selected = 0;
                        }
                        session.cs_negotiated = true;
                        printf("Negotiated CS: %u (from %zu offered)\n",
                               session.cs_selected, info.cs_count);
                    } else {
                        /* RFC 9820 Section 6.1: auth did NOT send CS-C
                         * -> default 0. Peer does NOT send CS-I. */
                        session.cs_selected = 0;
                        session.cs_negotiated = false;
                        printf("No CS-C offered; using default 0 "
                               "(no CS-I sent)\n");
                    }
                } else {
                    /* Malformed CBOR: ABORT. Cannot trust RID-C. */
                    err = coap_eap_cbor_invalid;
                    LOG_ERROR(err);
                    close(session.sockfd);
                    return -1;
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
            uint16_t resp_len = ntohs(((struct eap_msg *)eapRespData)->length);
            txdata.ptr = eapRespData;
            txdata.len = resp_len;

            // Append CoAP-EAP_Info CBOR to EAP-Response/Identity
            struct eap_msg *eap = (struct eap_msg *)txdata.ptr;
            if (eap->method == IDENTITY && eap->code == RESPONSE_CODE) {
                uint32_t cs_selection[1] = { session.cs_selected };
                uint8_t cbor_buf[COAP_EAP_CBOR_MAX_INFO_LEN];
                size_t cbor_len = coap_eap_build_info(
                    cbor_buf, sizeof(cbor_buf),
                    session.cs_negotiated ? cs_selection : NULL,
                    session.cs_negotiated ? 1              : 0,
                    NULL, 0,                                // RID-C: absent
                    &session.rid_local, 1,                  // RID-I
                    0);                                     // Lifetime: omit
                if (cbor_len > 0) {
                    memcpy(txdata.ptr + txdata.len, cbor_buf, cbor_len);
                    txdata.len += cbor_len;
                }
            }

            err = tx_ack(&session, &txdata, &recv_msg);
            eapResp = FALSE;

            if (err != coap_eap_ok) LOG_ERROR(err);
        }
        // Derive OSCORE context once MSK is available
        if (eapKeyAvailable && !session.is_oscore_init) {
            err = coap_eap_derive_oscore(msk_key, 64,
                                          &session.rid_local, &session.rid_remote,
                                          session.cs_selected,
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
