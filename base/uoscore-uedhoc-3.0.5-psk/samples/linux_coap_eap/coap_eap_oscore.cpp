/*
 * CoAP-EAP OSCORE Key Derivation implementation
 */

#include "coap_eap_oscore.h"
#include <stdio.h>
#include <string.h>

// Cipher suite encoding: CBOR array [0] || CBOR array [0]
static const uint8_t CS_CBOR[] = { 0x81, 0x00, 0x81, 0x00 };

#define MS_LABEL "COAP-EAP OSCORE MASTER SECRET"
#define MS_LABEL_LEN 29

#define SALT_LABEL "COAP-EAP OSCORE MASTER SALT"
#define SALT_LABEL_LEN 27

enum coap_eap_err coap_eap_derive_oscore(const uint8_t *msk, size_t msk_len,
                                          const uint8_t *local_rid, const uint8_t *remote_rid,
                                          struct context *oscore_ctx)
{
    if (!msk || !oscore_ctx || !local_rid || !remote_rid || msk_len == 0) {
        return coap_eap_invalid_param;
    }

    byte_array ba_msk = { (uint32_t)msk_len, (uint8_t *)msk };

    // Derive Master Secret (16 bytes)
    uint8_t master_secret_buf[16];
    byte_array master_secret = { 16, master_secret_buf };
    int cs_cbor_len = sizeof(CS_CBOR);

    uint8_t info_ms[cs_cbor_len + MS_LABEL_LEN];
    memcpy(info_ms, CS_CBOR, cs_cbor_len);
    memcpy(info_ms + cs_cbor_len, MS_LABEL, MS_LABEL_LEN);
    byte_array i_ms = { (uint32_t)sizeof(info_ms), info_ms };

    if (hkdf_expand(SHA_256, &ba_msk, &i_ms, &master_secret) != ok) {
        printf("[OSCORE] HKDF-Expand failed for Master Secret\n");
        return coap_eap_internal_error;
    }

    // Derive Master Salt (8 bytes)
    uint8_t master_salt_buf[8];
    byte_array master_salt = { 8, master_salt_buf };

    uint8_t info_salt[cs_cbor_len + SALT_LABEL_LEN];
    memcpy(info_salt, CS_CBOR, cs_cbor_len);
    memcpy(info_salt + cs_cbor_len, SALT_LABEL, SALT_LABEL_LEN);
    byte_array i_salt = { (uint32_t)sizeof(info_salt), info_salt };

    if (hkdf_expand(SHA_256, &ba_msk, &i_salt, &master_salt) != ok) {
        printf("[OSCORE] HKDF-Expand failed for Master Salt\n");
        return coap_eap_internal_error;
    }

    // Initialize OSCORE context
    struct oscore_init_params p = {
        master_secret,
        {1, (uint8_t *)local_rid},
        {1, (uint8_t *)remote_rid},
        { 0, NULL }, //id_context
        master_salt,
        OSCORE_AES_CCM_16_64_128, //aead_alg
        OSCORE_SHA_256, //hkdf
        true, //fresh_master_secret_salt
    };

    enum err oe = oscore_context_init(&p, oscore_ctx);
    if (oe != ok) {
        printf("[OSCORE] Context initialization failed (code: %d)\n", oe);
        return coap_eap_internal_error;
    }

    printf("[OSCORE] Context initialized successfully\n");
    return coap_eap_ok;
}
