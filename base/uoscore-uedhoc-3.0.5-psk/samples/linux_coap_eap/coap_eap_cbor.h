/*
 * CoAP-EAP CBOR Module (RFC 9820 Section 5)
 *
 * Builds and parses the CoAP-EAP_Info CBOR map using the zcbor library.
 * Shared between EAP Peer and EAP Authenticator.
 *
 * CoAP-EAP_Info = {
 *     ? 1 : [+ int],   ; Cipher Suites (RFC 9820 Section 9.1)
 *     ? 2 : bstr,      ; RID-C (Recipient ID of Authenticator)
 *     ? 3 : bstr,      ; RID-I (Recipient ID of Peer)
 *     ? 4 : uint       ; Session-Lifetime (seconds)
 * }
 *
 * Semantics (RFC 9820 Section 6.1):
 *   - Field 1 in a request (Auth -> Peer)  = LIST of proposed suites
 *   - Field 1 in a response (Peer -> Auth) = ONE-element array = selection
 */

#ifndef COAP_EAP_CBOR_H
#define COAP_EAP_CBOR_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */

/** Maximum number of cipher suites that can be encoded/decoded */
#define COAP_EAP_CBOR_MAX_CIPHER_SUITES  10

/** Maximum size in bytes of a single RID (Recipient ID) */
#define COAP_EAP_CBOR_MAX_RID_LEN        32

/** Maximum total size of an encoded CoAP-EAP_Info CBOR map */
#define COAP_EAP_CBOR_MAX_INFO_LEN       256

/* ------------------------------------------------------------------ */
/* Data structures                                                      */
/* ------------------------------------------------------------------ */

/**
 * @brief Parsed contents of a CoAP-EAP_Info CBOR map.
 *
 * All fields are optional (as per RFC 9820 Section 5).
 *
 * Cipher suites are stored in the internal cs_storage array; cs_data points
 * to it after a successful parse. This makes each coap_eap_info instance
 * self-contained: multiple instances do not alias, and the struct is
 * trivially copyable / movable.
 *
 * RID-C and RID-I are byte strings whose content lives inside the original
 * CBOR buffer. Do not free them; they are valid as long as that buffer
 * is valid.
 */
struct coap_eap_info {
    /* Internal storage for cipher suite values. */
    uint32_t         cs_storage[COAP_EAP_CBOR_MAX_CIPHER_SUITES];

    /* Cipher Suites: array of unsigned integers (RFC 9820 Section 9.1).
     * Points to cs_storage after a successful parse. NULL / 0 if absent. */
    const uint32_t  *cs_data;
    size_t           cs_count;

    /* RID-C: Recipient ID of the EAP Authenticator (byte string).
     * Points into the original CBOR buffer. NULL / 0 if absent. */
    const uint8_t   *rid_c;
    size_t           rid_c_len;

    /* RID-I: Recipient ID of the EAP Peer (byte string).
     * NULL / 0 if absent. */
    const uint8_t   *rid_i;
    size_t           rid_i_len;

    /* Session-Lifetime: unsigned integer (seconds).
     * 0 if not present. */
    uint32_t         lifetime;
};

/* ------------------------------------------------------------------ */
/* Encoding                                                             */
/* ------------------------------------------------------------------ */

/**
 * @brief Build a CoAP-EAP_Info CBOR map into a buffer.
 *
 * All pointer parameters except @p buf may be NULL / 0 to omit that field.
 *
 * @param buf        Output buffer for the CBOR-encoded data.
 * @param buf_size   Capacity of @p buf in bytes.
 * @param cs         Array of cipher suite IDs (NULL to omit key 1).
 * @param cs_count   Number of entries in @p cs (0 to omit key 1).
 * @param rid_c      RID-C byte string (NULL to omit key 2).
 * @param rid_c_len  Length of @p rid_c.
 * @param rid_i      RID-I byte string (NULL to omit key 3).
 * @param rid_i_len  Length of @p rid_i.
 * @param lifetime   Session-Lifetime (0 to omit key 4).
 * @return           Number of CBOR bytes written to @p buf, or 0 on error.
 *
 * @note If every field is omitted, the function returns 0 and writes nothing.
 *       Callers should not treat 0 as a hard error: it means "nothing to send".
 */
size_t coap_eap_build_info(uint8_t *buf, size_t buf_size,
                           const uint32_t *cs, size_t cs_count,
                           const uint8_t *rid_c, size_t rid_c_len,
                           const uint8_t *rid_i, size_t rid_i_len,
                           uint32_t lifetime);

/* ------------------------------------------------------------------ */
/* Decoding                                                             */
/* ------------------------------------------------------------------ */

/**
 * @brief Parse a CoAP-EAP_Info CBOR map from a buffer.
 *
 * All fields in the CBOR map are optional. If a field is absent in the CBOR,
 * the corresponding output field is set to NULL / 0.
 *
 * @p info must be a valid, uninitialised or zero-initialised struct. The
 * function does not assume prior state but will not free anything.
 *
 * @param cbor_data  Pointer to the start of the CBOR map.
 * @param cbor_len   Length of @p cbor_data in bytes.
 * @param info       Output: parsed CoAP-EAP_Info fields.
 * @return           true on success, false if the CBOR is malformed.
 *
 * @note Unknown keys are skipped using zcbor_any_skip (handles all CBOR
 *       major types: uint, nint, bstr, tstr, array, map, tag, float).
 *       This complies with the RFC 9820 rule that unknown CoAP-EAP_Info
 *       keys MUST be ignored.
 */
bool coap_eap_parse_info(const uint8_t *cbor_data, size_t cbor_len,
                         struct coap_eap_info *info);

#ifdef __cplusplus
}
#endif

#endif /* COAP_EAP_CBOR_H */
