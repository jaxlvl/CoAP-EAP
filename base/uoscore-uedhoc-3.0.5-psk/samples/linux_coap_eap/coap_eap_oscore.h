/*
 * CoAP-EAP OSCORE Key Derivation (RFC 9820 §6)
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
 *   where CS = CBOR [0] || CBOR [0] = { 0x81, 0x00, 0x81, 0x00 }
 *
 * @param msk           MSK key material (64 bytes)
 * @param msk_len       Length of MSK
 * @param local_rid     Local RID (Sender ID for outbound messages)
 * @param remote_rid    Remote RID (Recipient ID for inbound messages)
 * @param oscore_ctx    Output: initialized OSCORE context
 * @return coap_eap error code
 */
enum coap_eap_err coap_eap_derive_oscore(const uint8_t *msk, size_t msk_len,
                                          const uint8_t *local_rid, const uint8_t *remote_rid,
                                          struct context *oscore_ctx);

