/*
 * CoAP-EAP Transport Layer implementation
 */

#include "coap_eap_transport.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/**
 * @brief Extract Location-Path option from a parsed CoAP PDU
 */
static enum coap_eap_err extract_location_path(CoapPDU *pdu, char *out, size_t size)
{
    //get all PDU options
    CoapPDU::CoapOption *options = pdu->getOptions();
    int n = pdu->getNumOptions();

    //search Location-Path
    for (int i = 0; i < n; i++) {
        if (options[i].optionNumber == CoapPDU::COAP_OPTION_LOCATION_PATH) {
            size_t copy_len = (options[i].optionValueLength < size - 1)
                                  ? options[i].optionValueLength
                                  : size - 1;
            memcpy(out, options[i].optionValuePointer, copy_len);
            out[copy_len] = '\0';
            return coap_eap_ok;
        }
    }
    return coap_eap_location_path_missing;
}


enum coap_eap_err coap_eap_send(int sockfd, struct byte_array *data,
                                const struct coap_tx_opts *opts,
                                struct sockaddr *dest_addr, socklen_t addr_len,
                                struct context *oscore_ctx)
{
    if (!opts) {
        return coap_eap_invalid_param;
    }

    CoapPDU *pdu = new CoapPDU();
    pdu->reset();
    pdu->setVersion(1);
    pdu->setType(opts->type);
    pdu->setCode(opts->code);
    pdu->setMessageID(opts->mid);

    if (opts->content_coap_eap) {
        pdu->setContentFormat((CoapPDU::ContentFormat)COAP_EAP_CONTENT_FORMAT);
    }

    if (opts->token != NULL) {
        if (pdu->setToken((uint8_t *)opts->token, sizeof(opts->token)) != 0) {
            delete pdu;
            return coap_eap_token_invalid;
        }
    } else {
        pdu->setTokenLength(0);
    }

    if (opts->uri != NULL) {
        if (pdu->setURI(opts->uri, strlen(opts->uri)) != 0) {
            delete pdu;
            return coap_eap_uri_invalid;
        }
    }

    if (opts->location_path != NULL) {
        if (pdu->addOption(CoapPDU::COAP_OPTION_LOCATION_PATH,
                           (uint16_t)strlen((char *)opts->location_path),
                           opts->location_path) != 0) {
            delete pdu;
            return coap_eap_location_path_invalid;
        }
    }

    if (opts->no_response) {
        if (pdu->addOption(COAP_EAP_NO_RESPONSE_OPT, 0, NULL) != 0) {
            delete pdu;
            return coap_eap_missing_no_response_option;
        }
    }

    // Empty payload is valid (len == 0), just don't set it
    if (data != NULL && data->len > 0) {
        if (pdu->setPayload(data->ptr, data->len) != 0) {
            delete pdu;
            return coap_eap_invalid_payload;
        }
    }

    int sent;

    if (oscore_ctx != NULL) {
        uint8_t buf_oscore[COAP_EAP_MAXLINE];
        uint32_t buf_oscore_len = sizeof(buf_oscore);

        enum err oe = coap2oscore(pdu->getPDUPointer(), pdu->getPDULength(),
                                  buf_oscore, &buf_oscore_len, oscore_ctx);
        if (oe != ok) {
            printf("[OSCORE] coap2oscore failed\n");
            delete pdu;
            return coap_eap_internal_error;
        }

        if (dest_addr != NULL) {
            sent = sendto(sockfd, buf_oscore, buf_oscore_len, 0,
                          dest_addr, addr_len);
        } else {
            sent = send(sockfd, buf_oscore, buf_oscore_len, 0);
        }
        printf("[OSCORE] Protected message sent\n");

    } else {
        printf("Sending CoAP PDU\n");
        pdu->printHuman();

        if (dest_addr != NULL) {
            sent = sendto(sockfd, pdu->getPDUPointer(), pdu->getPDULength(), 0,
                          dest_addr, addr_len);
        } else {
            sent = send(sockfd, pdu->getPDUPointer(), pdu->getPDULength(), 0);
        }
    }

    delete pdu;
    return (sent < 0) ? coap_eap_send_failed : coap_eap_ok;
}



enum coap_eap_err coap_eap_recv(int sockfd, struct byte_array *data,
                                struct coap_msg *msg,
                                struct sockaddr *src_addr, socklen_t *addr_len,
                                struct context *oscore_ctx)
{
    if (!data || !msg) {
        return coap_eap_invalid_param;
    }

    uint8_t buffer[COAP_EAP_MAXLINE];
    int b_read;

    // OSCORE decryption if context provided
    uint8_t coap_buf[COAP_EAP_MAXLINE];
    uint32_t coap_len = sizeof(coap_buf);

    if (src_addr != NULL && addr_len != NULL) {
        b_read = recvfrom(sockfd, (char *)buffer, COAP_EAP_MAXLINE, 0,
                          src_addr, addr_len);
    } else {
        b_read = recv(sockfd, (char *)buffer, COAP_EAP_MAXLINE, 0);
    }

    if (b_read < 0) return coap_eap_recv_failed;
    if (b_read == 0) return coap_eap_endpoint_no_response;

    
    uint8_t *pdu_ptr = buffer;
    uint32_t pdu_len = (uint32_t)b_read;

    if (oscore_ctx != NULL) {
        enum err oe = oscore2coap(buffer, b_read, coap_buf, &coap_len, oscore_ctx);
        if (oe != ok) {
            printf("[OSCORE] oscore2coap failed\n");
            return coap_eap_internal_error;
        }
        printf("[OSCORE] Protected message received and decrypted\n");
        pdu_ptr = coap_buf;
        pdu_len = coap_len;
    }

    CoapPDU *recvPDU = new CoapPDU(pdu_ptr, pdu_len);

    if (!recvPDU->validate()) {
        delete recvPDU;
        return coap_eap_pdu_invalid;
    }

    printf("###### Received PDU:\n");
    recvPDU->printHuman();
    printf("######\n");

    // Fill parsed message struct
    msg->mid = recvPDU->getMessageID();
    msg->code = recvPDU->getCode();
    msg->type = recvPDU->getType();
    msg->token_len = recvPDU->getTokenLength();
    msg->token = 0;
    if (msg->token_len > 0) {
        memcpy(&msg->token, recvPDU->getTokenPointer(), msg->token_len);
    }

    // Extract Location-Path if present
    msg->has_location_path = false;
    if (extract_location_path(recvPDU, msg->location_path,
                              sizeof(msg->location_path)) == coap_eap_ok) {
        msg->has_location_path = true;
    }

    // Copy payload
    uint32_t payload_len = recvPDU->getPayloadLength();
    if (data->len >= payload_len) {
        memcpy(data->ptr, recvPDU->getPayloadPointer(), payload_len);
        data->len = payload_len;
    } else {
        delete recvPDU;
        return coap_eap_buffer_too_small;
    }

    delete recvPDU;
    return coap_eap_ok;
}
