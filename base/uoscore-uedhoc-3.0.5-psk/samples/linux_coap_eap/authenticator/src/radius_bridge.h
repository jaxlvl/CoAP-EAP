/*
 * RADIUS Bridge for CoAP-EAP Responder
 * Encapsulates all RADIUS client interaction.
 */

#ifndef RADIUS_BRIDGE_H
#define RADIUS_BRIDGE_H

#include "COAP_EAP_ERROR.h"
#include <netinet/in.h>
#include <stddef.h>

extern "C" {
#include "utils/includes.h"
#include "utils/common.h"
#include "radius/radius.h"
#include "radius/radius_client.h"
#include "utils/wpabuf.h"
#include "utils/eloop.h"
}

/**
 * @brief RADIUS session state for the authenticator
 */
struct radius_session {
    struct hostapd_radius_servers *conf;
    struct radius_client_data *client;
    u8 identifier;
    struct radius_msg *last_recv;
    struct in_addr own_ip_addr;
    struct sockaddr_in peer_addr;    // Peer's address (from CoAP trigger)

    int access_accept_received;
    int access_reject_received;

    u8 msk[64];
    size_t msk_len;
};

/**
 * @brief Initialize RADIUS client and session
 * @param rs        Output: RADIUS session state
 * @param nas_ip    NAS IP address string (e.g. "192.168.56.101")
 * @param radius_ip RADIUS server IP string (e.g. "192.168.56.102")
 * @param secret    RADIUS shared secret
 * @return coap_eap error code
 */
enum coap_eap_err radius_init(struct radius_session *rs,
                                      const char *nas_ip,
                                      const char *radius_ip,
                                      const char *secret);

/**
 * @brief Register the receive callback for RADIUS responses
 * @param rs  RADIUS session
 */
void radius_register(struct radius_session *rs);

/**
 * @brief Encapsulate EAP data in RADIUS Access-Request and send
 * @param rs        RADIUS session
 * @param eap_data  EAP packet data
 * @param eap_len   Length of EAP data
 * @return 0 on success, -1 on error
 */
int radius_send_eap(struct radius_session *rs,
                            const uint8_t *eap_data, size_t eap_len);

/**
 * @brief Extract EAP payload from last received RADIUS message
 * @param rs    RADIUS session
 * @param buf   Output buffer for EAP data
 * @param len   In: buffer capacity. Out: actual EAP data length
 * @return coap_eap error code
 */
enum coap_eap_err radius_get_eap(struct radius_session *rs,
                                         uint8_t *buf, uint32_t *len);

/**
 * @brief Clean up RADIUS session resources
 * @param rs  RADIUS session
 */
void radius_cleanup(struct radius_session *rs);

#endif /* RADIUS_BRIDGE_H */
