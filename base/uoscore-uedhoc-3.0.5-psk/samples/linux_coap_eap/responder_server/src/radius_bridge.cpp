/*
 * RADIUS Bridge implementation for CoAP-EAP Responder
 */

#include "radius_bridge.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Extract MSK from MS-MPPE keys in Access-Accept
 */
static void extract_msk_from_radius(struct radius_msg *msg,
                                     struct radius_msg *req,
                                     const u8 *shared_secret,
                                     size_t shared_secret_len,
                                     struct radius_session *rs)
{
    struct radius_ms_mppe_keys *keys;
    keys = radius_msg_get_ms_keys(msg, req, shared_secret, shared_secret_len);
    if (keys) {
        // Reconstruct MSK: recv_key (32B) || send_key (32B) = 64B
        memcpy(rs->msk, keys->recv, 32);
        memcpy(rs->msk + 32, keys->send, 32);
        rs->msk_len = 64;

        printf("[RADIUS] MSK extracted (%zu bytes)\n",
               keys->send_len + keys->recv_len);
        os_free(keys->send);
        os_free(keys->recv);
        os_free(keys);
    }
}

/**
 * @brief Callback invoked when a RADIUS response arrives
 */
static RadiusRxResult
radius_receive_cb(struct radius_msg *msg, struct radius_msg *req,
                  const u8 *shared_secret, size_t shared_secret_len,
                  void *data)
{
    struct radius_session *rs = (struct radius_session *)data;
    struct radius_hdr *hdr = radius_msg_get_hdr(msg);

    // verify auth
    if (radius_msg_verify(msg, shared_secret, shared_secret_len, req, 1)) {
        printf("[RADIUS] Invalid authenticator\n");
        return RADIUS_RX_INVALID_AUTHENTICATOR;
    }

    // Save message for reference (e.g., copy State)
    radius_msg_free(rs->last_recv);
    rs->last_recv = msg;

    // proc. type resp
    switch (hdr->code) {
    case RADIUS_CODE_ACCESS_ACCEPT:
        printf("[RADIUS] Access-Accept received\n");
        rs->access_accept_received = 1;
        extract_msk_from_radius(msg, req, shared_secret, shared_secret_len, rs);
        break;

    case RADIUS_CODE_ACCESS_REJECT:
        printf("[RADIUS] Access-Reject received\n");
        rs->access_reject_received = 1;
        break;

    case RADIUS_CODE_ACCESS_CHALLENGE:
        printf("[RADIUS] Access-Challenge received\n");
        eloop_terminate();
        break;
    }

    // End loop if authentication completed
    if (hdr->code == RADIUS_CODE_ACCESS_ACCEPT ||
        hdr->code == RADIUS_CODE_ACCESS_REJECT) {
        eloop_terminate();
    }

    return RADIUS_RX_QUEUED;
}



enum coap_eap_err radius_init(struct radius_session *rs,
                                      const char *nas_ip,
                                      const char *radius_ip,
                                      const char *secret)
{
    if (!rs || !nas_ip || !radius_ip || !secret) {
        return coap_eap_invalid_param;
    }

    memset(rs, 0, sizeof(struct radius_session));

    inet_aton(nas_ip, &rs->own_ip_addr);

    struct hostapd_radius_servers *conf;
    conf = (struct hostapd_radius_servers *)os_zalloc(sizeof(*conf));
    if (!conf) return coap_eap_internal_error;

    conf->num_auth_servers = 1;
    conf->auth_servers = (struct hostapd_radius_server *)os_zalloc(
        sizeof(struct hostapd_radius_server));
    if (!conf->auth_servers) {
        os_free(conf);
        return coap_eap_internal_error;
    }

    struct hostapd_radius_server *srv = &conf->auth_servers[0];
    srv->addr.af = AF_INET;
    inet_aton(radius_ip, &srv->addr.u.v4);
    srv->port = 1812;
    srv->shared_secret = (u8 *)os_strdup(secret);
    srv->shared_secret_len = strlen(secret);

    conf->auth_server = srv;
    conf->msg_dumps = 1;
    rs->conf = conf;

    if (eloop_init()) {
        os_free(conf->auth_servers->shared_secret);
        os_free(conf->auth_servers);
        os_free(conf);
        return coap_eap_internal_error;
    }

    rs->client = radius_client_init(NULL, conf);
    if (!rs->client) {
        eloop_destroy();
        os_free(conf->auth_servers->shared_secret);
        os_free(conf->auth_servers);
        os_free(conf);
        return coap_eap_internal_error;
    }

    return coap_eap_ok;
}

void radius_register(struct radius_session *rs)
{
    radius_client_register(rs->client, RADIUS_AUTH, radius_receive_cb, rs);
}

/**
 * @brief Build RADIUS Access-Request with NAS attributes
 */
static struct radius_msg *build_access_request(struct radius_session *rs)
{
    rs->identifier = radius_client_get_id(rs->client);

    struct radius_msg *msg = radius_msg_new(RADIUS_CODE_ACCESS_REQUEST,
                                            rs->identifier);
    if (!msg) return NULL;

    radius_msg_make_authenticator(msg);

    // NAS-IP-Address (RFC 2865)
    radius_msg_add_attr(msg, RADIUS_ATTR_NAS_IP_ADDRESS,
                        (u8 *)&rs->own_ip_addr, 4);

    // Calling-Station-Id: peer IP
    char peer_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &rs->peer_addr.sin_addr, peer_ip, sizeof(peer_ip));
    radius_msg_add_attr(msg, RADIUS_ATTR_CALLING_STATION_ID,
                        (u8 *)peer_ip, strlen(peer_ip));

    //context atrib.
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_FRAMED_MTU, 1400);
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_NAS_PORT_TYPE,
                              RADIUS_NAS_PORT_TYPE_IEEE_802_11);
    radius_msg_add_attr_int32(msg, RADIUS_ATTR_SERVICE_TYPE,
                              RADIUS_SERVICE_TYPE_FRAMED);

    return msg;
}

int radius_send_eap(struct radius_session *rs,
                            const uint8_t *eap_data, size_t eap_len)
{
    struct radius_msg *msg = build_access_request(rs);
    if (!msg) {
        printf("[RADIUS] Failed to create Access-Request\n");
        return -1;
    }

    if (!radius_msg_add_eap(msg, eap_data, eap_len)) {
        printf("[RADIUS] Failed to add EAP to RADIUS\n");
        radius_msg_free(msg);
        return -1;
    }

    // Copy State attribute if present (multi-round context)
    if (rs->last_recv) {
        struct radius_hdr *last_hdr = radius_msg_get_hdr(rs->last_recv);
        if (last_hdr->code == RADIUS_CODE_ACCESS_CHALLENGE) {
            radius_msg_copy_attr(msg, rs->last_recv, RADIUS_ATTR_STATE);
        }
    }

    printf("[CoAP->RADIUS] Sending Access-Request (ID=%d, EAP=%zu bytes)\n",
           rs->identifier, eap_len);

    // Peer MAC address placeholder (not used in CoAP-EAP, but required by API)
    u8 peer_mac[6] = {0};
    if (radius_client_send(rs->client, msg, RADIUS_AUTH, peer_mac) < 0) {
        printf("[RADIUS] Send failed\n");
        return -1;
    }

    return 0;
}

enum coap_eap_err radius_get_eap(struct radius_session *rs,
                                         uint8_t *buf, uint32_t *len)
{
    if (!rs->last_recv) {
        return coap_eap_invalid_payload;
    }

    struct wpabuf *eap = radius_msg_get_eap(rs->last_recv);
    if (!eap) {
        printf("[RADIUS] No EAP payload in RADIUS message\n");
        return coap_eap_invalid_payload;
    }

    size_t eap_len = wpabuf_len(eap);
    if (*len < eap_len) {
        wpabuf_free(eap);
        return coap_eap_buffer_too_small;
    }

    memcpy(buf, wpabuf_head(eap), eap_len);
    *len = (uint32_t)eap_len;
    wpabuf_free(eap);

    return coap_eap_ok;
}

void radius_cleanup(struct radius_session *rs)
{
    if (rs->client) {
        radius_client_deinit(rs->client);
        rs->client = NULL;
    }
    eloop_destroy();

    if (rs->conf) {
        if (rs->conf->auth_servers) {
            os_free(rs->conf->auth_servers->shared_secret);
            os_free(rs->conf->auth_servers);
        }
        os_free(rs->conf);
        rs->conf = NULL;
    }

    radius_msg_free(rs->last_recv);
    rs->last_recv = NULL;
}
