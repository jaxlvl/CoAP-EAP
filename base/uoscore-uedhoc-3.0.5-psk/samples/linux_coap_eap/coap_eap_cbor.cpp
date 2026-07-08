/*
 * CoAP-EAP CBOR Module implementation.
 *
 * Uses the zcbor library (already compiled and linked in the project)
 * to encode/decode the CoAP-EAP_Info CBOR map.
 */

#include "coap_eap_cbor.h"

extern "C" {
#include "zcbor_encode.h"
#include "zcbor_decode.h"
#include "zcbor_common.h"
}

#include <string.h>   /* memset */
#include <stdio.h>    /* fprintf, stderr */

/* Debug logging: enable with -DCOAP_EAP_CBOR_DEBUG in the build */
#ifdef COAP_EAP_CBOR_DEBUG
#define CBOR_LOG(...) fprintf(stderr, __VA_ARGS__)
#else
#define CBOR_LOG(...) ((void)0)
#endif

/* ------------------------------------------------------------------ */
/* Encoding                                                             */
/* ------------------------------------------------------------------ */

/**
 * @brief Count how many fields will be present in the map.
 */
static size_t count_map_fields(const uint32_t *cs, size_t cs_count,
                               const uint8_t *rid_c, size_t rid_c_len,
                               const uint8_t *rid_i, size_t rid_i_len,
                               uint32_t lifetime)
{
    size_t count = 0;
    if (cs && cs_count > 0) count++;
    if (rid_c && rid_c_len > 0) count++;
    if (rid_i && rid_i_len > 0) count++;
    if (lifetime > 0) count++;
    return count;
}


size_t coap_eap_build_info(uint8_t *buf, size_t buf_size,
                           const uint32_t *cs, size_t cs_count,
                           const uint8_t *rid_c, size_t rid_c_len,
                           const uint8_t *rid_i, size_t rid_i_len,
                           uint32_t lifetime)
{
    if (!buf || buf_size == 0) return 0;

    size_t field_count = count_map_fields(cs, cs_count,
                                          rid_c, rid_c_len,
                                          rid_i, rid_i_len,
                                          lifetime);
    if (field_count == 0) return 0;

    /* Initialize zcbor encoding state.
     * 4 backups: enough for map (1) + list (1) + margin (2). */
    ZCBOR_STATE_E(state, 4, buf, buf_size, 1);

    bool ok = true;

    /* Open the CBOR map (definite-length thanks to ZCBOR_CANONICAL). */
    ok = zcbor_map_start_encode(state, field_count);

    /* Key 1: Cipher Suites (array of unsigned integers) */
    if (ok && cs && cs_count > 0) {
        ok = zcbor_uint32_put(state, 1);
        ok = ok && zcbor_list_start_encode(state, cs_count);
        for (size_t i = 0; ok && i < cs_count; i++) {
            ok = zcbor_uint32_put(state, cs[i]);
        }
        ok = ok && zcbor_list_end_encode(state, cs_count);
    }

    /* Key 2: RID-C (byte string) */
    if (ok && rid_c && rid_c_len > 0) {
        ok = zcbor_uint32_put(state, 2);
        ok = ok && zcbor_bstr_encode_ptr(state, (const char *)rid_c, rid_c_len);
    }

    /* Key 3: RID-I (byte string) */
    if (ok && rid_i && rid_i_len > 0) {
        ok = zcbor_uint32_put(state, 3);
        ok = ok && zcbor_bstr_encode_ptr(state, (const char *)rid_i, rid_i_len);
    }

    /* Key 4: Session-Lifetime (unsigned integer) */
    if (ok && lifetime > 0) {
        ok = zcbor_uint32_put(state, 4);
        ok = ok && zcbor_uint32_put(state, lifetime);
    }

    /* Close the CBOR map. */
    ok = ok && zcbor_map_end_encode(state, field_count);

    if (!ok) {
        CBOR_LOG("[CBOR] Encoding failed\n");
        return 0;
    }

    size_t encoded_len = state->payload - buf;
    CBOR_LOG("[CBOR] Encoded %zu bytes\n", encoded_len);
    return encoded_len;
}

/* ------------------------------------------------------------------ */
/* Decoding                                                             */
/* ------------------------------------------------------------------ */

bool coap_eap_parse_info(const uint8_t *cbor_data, size_t cbor_len,
                         struct coap_eap_info *info)
{
    if (!cbor_data || !info || cbor_len == 0) return false;

    memset(info, 0, sizeof(struct coap_eap_info));

    /* 4 backups: map + nested lists.
     * n_flags=0: we iterate sequentially, no unordered map search. */
    ZCBOR_STATE_D(state, 4, cbor_data, cbor_len, 1, 0);

    bool ok = true;

    ok = zcbor_map_start_decode(state);
    if (!ok) {
        CBOR_LOG("[CBOR] Not a CBOR map\n");
        return false;
    }

    while (ok) {
        uint32_t key = 0;
        ok = zcbor_uint32_decode(state, &key);
        if (!ok) break;  /* End of map or error */

        switch (key) {
        case 1: {
            /* Cipher Suites: array of unsigned integers.
             * Store into the struct's cs_storage (no static aliasing). */
            ok = zcbor_list_start_decode(state);
            if (!ok) break;

            size_t cs_idx = 0;
            while (ok && cs_idx < COAP_EAP_CBOR_MAX_CIPHER_SUITES) {
                ok = zcbor_uint32_decode(state, &info->cs_storage[cs_idx]);
                if (!ok) break;
                cs_idx++;
            }

            ok = zcbor_list_end_decode(state);

            if (ok && cs_idx > 0) {
                info->cs_data = info->cs_storage;
                info->cs_count = cs_idx;
            }
            break;
        }

        case 2: {
            /* RID-C: byte string */
            struct zcbor_string bstr;
            ok = zcbor_bstr_decode(state, &bstr);
            if (ok) {
                info->rid_c = bstr.value;
                info->rid_c_len = bstr.len;
            }
            break;
        }

        case 3: {
            /* RID-I: byte string */
            struct zcbor_string bstr;
            ok = zcbor_bstr_decode(state, &bstr);
            if (ok) {
                info->rid_i = bstr.value;
                info->rid_i_len = bstr.len;
            }
            break;
        }

        case 4: {
            /* Session-Lifetime: unsigned integer */
            ok = zcbor_uint32_decode(state, &info->lifetime);
            break;
        }

        default:
            /* Unknown key: skip the value using zcbor_any_skip,
             * which handles all CBOR major types correctly. */
            CBOR_LOG("[CBOR] Unknown key %u, skipping\n", key);
            if (!zcbor_any_skip(state, NULL)) {
                CBOR_LOG("[CBOR] Cannot skip unknown key %u value\n", key);
                ok = false;
            }
            break;
        }
    }

    /* End of map. The loop may have ended with ok=false (end of map
     * detected by zcbor_uint32_decode returning false). That's expected.
     * zcbor_map_end_decode verifies the close. */
    bool map_ok = zcbor_map_end_decode(state);

    if (!map_ok) {
        CBOR_LOG("[CBOR] Map decoding failed (elements remaining or overflow)\n");
        return false;
    }

    CBOR_LOG("[CBOR] Parsed: cs=%zu, rid_c=%zuB, rid_i=%zuB, lifetime=%u\n",
             info->cs_count, info->rid_c_len, info->rid_i_len, info->lifetime);
    return true;
}
