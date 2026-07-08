/*
 * CoAP-EAP OSCORE Key Derivation implementation
 */

#include "coap_eap_oscore.h"
#include <stdio.h>
#include <string.h>

// CBOR encoding of CS = CS-C || CS-I.
// For the default case (cs=0): [0] || [0] = 0x81 0x00 0x81 0x00
// For future cs values: [cs] || [cs]
static const uint8_t CS_CBOR_DEFAULT[] = { 0x81, 0x00, 0x81, 0x00 };

#define MS_LABEL "COAP-EAP OSCORE MASTER SECRET"
#define MS_LABEL_LEN 29

#define SALT_LABEL "COAP-EAP OSCORE MASTER SALT"
#define SALT_LABEL_LEN 27

/**
 * @brief Build the CS CBOR bytes and select algorithms for a given
 *        cipher suite.
 *
 * CS = CBOR([cs_selected]) || CBOR([cs_selected])
 *
 * @param cs_selected  Cipher suite ID (0-4 from RFC 9820 Section 9.1).
 * @param cs_cbor_out  Output: pointer to static CS CBOR bytes.
 * @param cs_len_out   Output: length of cs_cbor_out.
 * @param aead_out     Output: AEAD algorithm constant.
 * @param hash_out     Output: hash algorithm constant.
 * @return             coap_eap_ok on success, coap_eap_cs_invalid if
 *                     the cipher suite is not supported.
 */
static enum coap_eap_err select_cs_params(uint32_t cs_selected,
                                           const uint8_t **cs_cbor_out,
                                           size_t *cs_len_out,
                                           enum AEAD_algorithm *aead_out,
                                           enum hkdf *hash_out)
{
    switch (cs_selected) {
    case 0:
        /* AES-CCM-16-64-128, SHA-256 (mandatory to implement) */
        *cs_cbor_out = CS_CBOR_DEFAULT;
        *cs_len_out  = sizeof(CS_CBOR_DEFAULT);
        *aead_out    = OSCORE_AES_CCM_16_64_128;
        *hash_out    = OSCORE_SHA_256;
        return coap_eap_ok;

    /* Future cipher suites (RFC 9820 Section 9.1):
     *
     * case 1:  A128GCM, SHA-256
     *     *cs_cbor_out = CS_CBOR_A128GCM;
     *     *cs_len_out  = sizeof(CS_CBOR_A128GCM);
     *     *aead_out    = OSCORE_AES_GCM_128;   // if available
     *     *hash_out    = OSCORE_SHA_256;
     *     return coap_eap_ok;
     *
     * case 2:  A256GCM, SHA-384
     * case 3:  ChaCha20/Poly1305, SHA-256
     * case 4:  ChaCha20/Poly1305, SHAKE256
     */

    default:
        printf("[OSCORE] Unsupported cipher suite: %u (only 0 is "
               "currently available)\n", cs_selected);
        return coap_eap_cs_invalid;
    }
}

enum coap_eap_err coap_eap_derive_oscore(const uint8_t *msk, size_t msk_len,
                                          const uint8_t *local_rid, const uint8_t *remote_rid,
                                          uint32_t cs_selected,
                                          struct context *oscore_ctx)
{
    if (!msk || !oscore_ctx || !local_rid || !remote_rid || msk_len == 0) {
        return coap_eap_invalid_param;
    }

    /* Select CS parameters based on negotiated cipher suite */
    const uint8_t *cs_cbor;
    size_t cs_cbor_len;
    enum AEAD_algorithm aead;
    enum hkdf hash;

    enum coap_eap_err cs_err = select_cs_params(cs_selected, &cs_cbor,
                                                 &cs_cbor_len, &aead, &hash);
    if (cs_err != coap_eap_ok) {
        return cs_err;
    }

    byte_array ba_msk = { (uint32_t)msk_len, (uint8_t *)msk };

    /* Derive Master Secret (16 bytes) */
    uint8_t master_secret_buf[16];
    byte_array master_secret = { 16, master_secret_buf };

    uint8_t info_ms[cs_cbor_len + MS_LABEL_LEN];
    memcpy(info_ms, cs_cbor, cs_cbor_len);
    memcpy(info_ms + cs_cbor_len, MS_LABEL, MS_LABEL_LEN);
    byte_array i_ms = { (uint32_t)sizeof(info_ms), info_ms };

    if (hkdf_expand(SHA_256, &ba_msk, &i_ms, &master_secret) != ok) {
        printf("[OSCORE] HKDF-Expand failed for Master Secret\n");
        return coap_eap_internal_error;
    }

    /* Derive Master Salt (8 bytes) */
    uint8_t master_salt_buf[8];
    byte_array master_salt = { 8, master_salt_buf };

    uint8_t info_salt[cs_cbor_len + SALT_LABEL_LEN];
    memcpy(info_salt, cs_cbor, cs_cbor_len);
    memcpy(info_salt + cs_cbor_len, SALT_LABEL, SALT_LABEL_LEN);
    byte_array i_salt = { (uint32_t)sizeof(info_salt), info_salt };

    if (hkdf_expand(SHA_256, &ba_msk, &i_salt, &master_salt) != ok) {
        printf("[OSCORE] HKDF-Expand failed for Master Salt\n");
        return coap_eap_internal_error;
    }

    /* Initialize OSCORE context */
    struct oscore_init_params p = {
        master_secret,
        {1, (uint8_t *)local_rid},
        {1, (uint8_t *)remote_rid},
        { 0, NULL }, /* id_context */
        master_salt,
        aead,
        hash,
        true, /* fresh_master_secret_salt */
    };

    enum err oe = oscore_context_init(&p, oscore_ctx);
    if (oe != ok) {
        printf("[OSCORE] Context initialization failed (code: %d)\n", oe);
        return coap_eap_internal_error;
    }

    printf("[OSCORE] Context initialized successfully (CS=%u)\n", cs_selected);

    /* Dump OSCORE Master Secret + Master Salt in hex for Wireshark UAT.
    * Both sides derive identical values (same MSK, same derivation). */
    printf("OSCORE MS   = ");
    for (size_t i = 0; i < oscore_ctx->cc.master_secret.len; i++)
        printf("%02x", oscore_ctx->cc.master_secret.ptr[i]);
    printf("\nOSCORE SALT = ");
    for (size_t i = 0; i < oscore_ctx->cc.master_salt.len; i++)
        printf("%02x", oscore_ctx->cc.master_salt.ptr[i]);
    printf("\n");

    return coap_eap_ok;
}
