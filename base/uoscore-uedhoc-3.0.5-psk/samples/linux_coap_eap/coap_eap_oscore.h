/*
 * CoAP-EAP OSCORE Key Derivation (RFC 9820 Section 6)
 * Derives OSCORE security context from EAP MSK.
 */

#include "COAP_EAP_ERROR.h"

extern "C" {
#include "oscore.h"
#include "common/crypto_wrapper.h"
}


/**
 * @brief Derive OSCORE security context from MSK
 *
 * Performs HKDF-Expand to derive Master Secret (16B) and Master Salt (8B)
 * from the MSK, then initializes the OSCORE context.
 *
 * The info labels are:
 *   Master Secret: CS || "COAP-EAP OSCORE MASTER SECRET"
 *   Master Salt:   CS || "COAP-EAP OSCORE MASTER SALT"
 *   where CS = CBOR([cs_selected]) || CBOR([cs_selected])
 *
 * Currently only cs_selected = 0 is supported (AES-CCM-16-64-128, SHA-256).
 * To add a new cipher suite, extend the switch inside the implementation.
 *
 * @param msk           MSK key material (64 bytes)
 * @param msk_len       Length of MSK
 * @param local_rid     Local RID (Sender ID for outbound messages)
 * @param remote_rid    Remote RID (Recipient ID for inbound messages)
 * @param cs_selected   Negotiated cipher suite ID (0 = AES-CCM-16-64-128)
 * @param oscore_ctx    Output: initialized OSCORE context
 * @return coap_eap error code
 */
enum coap_eap_err coap_eap_derive_oscore(const uint8_t *msk, size_t msk_len,
                                          const uint8_t *local_rid, const uint8_t *remote_rid,
                                          uint32_t cs_selected,
                                          struct context *oscore_ctx);
