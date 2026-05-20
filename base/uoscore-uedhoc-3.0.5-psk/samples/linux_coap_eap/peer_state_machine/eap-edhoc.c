#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "eap-peer.h"
#include "eap-edhoc.h"
#include "edhoc_test_vectors_p256_v16.h"


#define reqMethod ((struct eap_msg *)eapReqData)->method
#define reqCode ((struct eap_msg *)eapReqData)->code
#define reqLength ((struct eap_msg *)eapReqData)->length

/* Selección del test vector: cambiar para usar otro método.
 *   TV 1-4: method 0 (Signature / Signature)
 *   TV 5-6: method 3 (Static DH / Static DH)
 *   TV 7:   method 4 (PSK / PSK)
 */
#define TEST_VECTOR_NUM 1

static void eap_edhoc_peer_cred_gen(struct data_edhoc *data)
{
    uint8_t vec_num = TEST_VECTOR_NUM - 1;
    struct edhoc_initiator_context *c_i = &data->c_i;
    static struct other_party_cred cred_r;
    memset(&cred_r, 0, sizeof(cred_r));

    // --- Campos comunes a todos los métodos ---
    c_i->c_i.len      = test_vectors[vec_num].c_i_len;
    c_i->c_i.ptr      = (uint8_t *)test_vectors[vec_num].c_i;
    c_i->method        = (enum method_type)*test_vectors[vec_num].method;
    c_i->suites_i.len  = test_vectors[vec_num].SUITES_I_len;
    c_i->suites_i.ptr  = (uint8_t *)test_vectors[vec_num].SUITES_I;
    c_i->cred_i.len    = test_vectors[vec_num].cred_i_len;
    c_i->cred_i.ptr    = (uint8_t *)test_vectors[vec_num].cred_i;
    c_i->ead_1.len     = test_vectors[vec_num].ead_1_len;
    c_i->ead_1.ptr     = (uint8_t *)test_vectors[vec_num].ead_1;
    c_i->ead_3.len     = test_vectors[vec_num].ead_3_len;
    c_i->ead_3.ptr     = (uint8_t *)test_vectors[vec_num].ead_3;

    cred_r.cred.len = test_vectors[vec_num].cred_r_len;
    cred_r.cred.ptr = (uint8_t *)test_vectors[vec_num].cred_r;

    // --- Campos específicos según el método de autenticación ---
    switch (c_i->method) {
    case INITIATOR_SK_RESPONDER_SK:   /* method 0 */
    case INITIATOR_SK_RESPONDER_SDHK: /* method 1 */
        // Initiator se autentica con firma
        c_i->id_cred_i.len = test_vectors[vec_num].id_cred_i_len;
        c_i->id_cred_i.ptr = (uint8_t *)test_vectors[vec_num].id_cred_i;
        c_i->sk_i.len      = test_vectors[vec_num].sk_i_raw_len;
        c_i->sk_i.ptr      = (uint8_t *)test_vectors[vec_num].sk_i_raw;
        c_i->pk_i.len      = test_vectors[vec_num].pk_i_raw_len;
        c_i->pk_i.ptr      = (uint8_t *)test_vectors[vec_num].pk_i_raw;
        // Responder: pk para verificar firma, o g para static DH
        cred_r.id_cred.len = test_vectors[vec_num].id_cred_r_len;
        cred_r.id_cred.ptr = (uint8_t *)test_vectors[vec_num].id_cred_r;
        cred_r.pk.len      = test_vectors[vec_num].pk_r_raw_len;
        cred_r.pk.ptr      = (uint8_t *)test_vectors[vec_num].pk_r_raw;
        cred_r.g.len       = test_vectors[vec_num].g_r_raw_len;
        cred_r.g.ptr       = (uint8_t *)test_vectors[vec_num].g_r_raw;
        cred_r.ca.len      = test_vectors[vec_num].ca_r_len;
        cred_r.ca.ptr      = (uint8_t *)test_vectors[vec_num].ca_r;
        cred_r.ca_pk.len   = test_vectors[vec_num].ca_r_pk_len;
        cred_r.ca_pk.ptr   = (uint8_t *)test_vectors[vec_num].ca_r_pk;
        break;

    case INITIATOR_SDHK_RESPONDER_SK:   /* method 2 */
    case INITIATOR_SDHK_RESPONDER_SDHK: /* method 3 */
        // Initiator se autentica con static DH
        c_i->id_cred_i.len = test_vectors[vec_num].id_cred_i_len;
        c_i->id_cred_i.ptr = (uint8_t *)test_vectors[vec_num].id_cred_i;
        c_i->g_i.len       = test_vectors[vec_num].g_i_raw_len;
        c_i->g_i.ptr       = (uint8_t *)test_vectors[vec_num].g_i_raw;
        c_i->i.len         = test_vectors[vec_num].i_raw_len;
        c_i->i.ptr         = (uint8_t *)test_vectors[vec_num].i_raw;
        // Responder: pk para verificar firma, o g para static DH
        cred_r.id_cred.len = test_vectors[vec_num].id_cred_r_len;
        cred_r.id_cred.ptr = (uint8_t *)test_vectors[vec_num].id_cred_r;
        cred_r.pk.len      = test_vectors[vec_num].pk_r_raw_len;
        cred_r.pk.ptr      = (uint8_t *)test_vectors[vec_num].pk_r_raw;
        cred_r.g.len       = test_vectors[vec_num].g_r_raw_len;
        cred_r.g.ptr       = (uint8_t *)test_vectors[vec_num].g_r_raw;
        cred_r.ca.len      = test_vectors[vec_num].ca_r_len;
        cred_r.ca.ptr      = (uint8_t *)test_vectors[vec_num].ca_r;
        cred_r.ca_pk.len   = test_vectors[vec_num].ca_r_pk_len;
        cred_r.ca_pk.ptr   = (uint8_t *)test_vectors[vec_num].ca_r_pk;
        break;

    case INITIATOR_PSK_RESPONDER_PSK: /* method 4 */
        c_i->id_cred_psk.len = test_vectors[vec_num].id_cred_psk_len;
        c_i->id_cred_psk.ptr = (uint8_t *)test_vectors[vec_num].id_cred_psk;
        break;
    }

    data->cred_r_array.len = 1;
    data->cred_r_array.ptr = &cred_r;

    // --- Generación de claves efímeras ECDH (P256) ---
    // El seed debería ser aleatorio (/dev/urandom), aquí usamos uno fijo para test.
    uint32_t seed = 1234;
    struct byte_array x_random  = { 32, data->x_buf };
    struct byte_array gx_random = { 32, data->g_x_buf };

    ephemeral_dh_key_gen(P256, seed, &x_random, &gx_random);

    c_i->g_x.ptr = data->g_x_buf;
    c_i->g_x.len = gx_random.len;
    c_i->x.ptr   = data->x_buf;
    c_i->x.len   = x_random.len;
}


struct data_edhoc* initMethodEap_edhoc(void)
{
    static struct data_edhoc data;
    memset(&data, 0 , sizeof(data));

    //inicializamos runtimecontext
    runtime_context_init(&data.rc);

    data.state = EDHOC_START;
    
    //inicializamos byte_arrays
    data.PRK_out.ptr = data.prk_out_buf;
    data.PRK_out.len = 32;
    data.PRK_exporter.ptr = data.prk_exporter_buf;
    data.PRK_exporter.len = 32;
    data.c_r.ptr = data.c_r_buf;
    data.c_r.len = C_R_SIZE;
    data.msk.ptr = data.msk_buf;
    data.msk.len = MSK_LENGTH;

    //inicializamos contexto edhoc inint
    eap_edhoc_peer_cred_gen(&data);
    printf("[EAP-EDHOC] initMethodEap_edhoc: Inicializado con éxito\n");

    return &data;
}

uint8_t check_edhoc(const uint8_t *eapReqData) {
    
    return (reqMethod == EAP_EDHOC) ? TRUE : FALSE;
}



void process_edhoc(struct data_edhoc *data, const uint8_t *eapReqData,
                    uint8_t *methodState, uint8_t *decision)
{
    uint16_t edhoc_len = NTOHS(((struct eap_msg *)eapReqData)->length) - 6; //sin flag
    const uint8_t * edhoc_data = eapReqData + 6; //después de headers y flags
    uint8_t flags = eapReqData[5];//flags
    enum err edhoc_err;

    switch (data->state){
        case EDHOC_START:
            if(flags & EDHOC_FLAG_S){
                edhoc_err = msg1_gen(&data->c_i, &data->rc);
                if (edhoc_err == ok){
                    printf("[EAP-EDHOC] msg1 generado");
                    *methodState = MAY_CONT;
                    *decision = FAIL; 
                    data->state = EDHOC_MSG1;
                } else {
                    printf("[ERROR EAP-EDHOC] error con msg1_gen (err=%d)\n", edhoc_err);
                    *methodState = DONE;
                    *decision = FAIL;
                    data->state = EDHOC_FAILURE;
                    return;
                }
            } else {
                printf("[ERROR EAP-EDHOC] Se esperaba flag S activo\n");
                *methodState = DONE;
                *decision = FAIL;
                data->state = EDHOC_FAILURE;
                return;
            }
            break;
        case EDHOC_MSG1: //recib msg2
            if(edhoc_len == 0){
                printf("[ERROR EAP-EDHOC] msg2 vacío");
                *methodState = DONE;
                *decision=FAIL;
                data->state= EDHOC_FAILURE;
                return;
            }

            if (edhoc_len > sizeof(data->rc.msg_buf)) {
                printf("[ERROR EAP-EDHOC] message_2 demasiado grande (%u > %lu)\n", edhoc_len, sizeof(data->rc.msg_buf));
                *methodState = DONE;
                *decision = FAIL;
                data->state = EDHOC_FAILURE;
                return;
            }

            memcpy(data->rc.msg.ptr, edhoc_data, edhoc_len);
            data->rc.msg.len = edhoc_len;

            printf("[EAP-EDHOC] message_2 recibido (%u bytes)\n", edhoc_len);
            print_array(data->rc.msg.ptr, data->rc.msg.len);

            edhoc_err = msg3_gen(&data->c_i, &data->rc, &data->cred_r_array, &data->c_r, &data->PRK_out);
            if (edhoc_err != ok){
                printf("[ERROR EAP-EDHOC] error con msg3_gen (err=%d)\n", edhoc_err);
                *methodState = DONE;
                *decision = FAIL;
                data->state = EDHOC_FAILURE;
                return;
            }
            printf("[EAP-EDHOC] message_3 generated (%u bytes)\n",
               data->rc.msg.len);
            print_array(data->rc.msg.ptr, data->rc.msg.len);

            data->state = EDHOC_MSG3;
            *methodState = MAY_CONT;
            *decision = COND_SUCC;
            break;

        case EDHOC_MSG3: //recib msg 4
            if(edhoc_len == 0){
                printf("[ERROR EAP-EDHOC] msg4 vacío");
                *methodState = DONE;
                *decision=FAIL;
                data->state= EDHOC_FAILURE;
                return;
            }

            if(edhoc_len > sizeof(data->rc.msg_buf)){
                printf("[ERROR EAP-EDHOC] message_2 demasiado grande (%u > %lu)\n", edhoc_len, sizeof(data->rc.msg_buf));
                *methodState = DONE;
                *decision = FAIL;
                data->state = EDHOC_FAILURE;
            }

            memcpy(data->rc.msg.ptr, edhoc_data, edhoc_len);
            data->rc.msg.len = edhoc_len;

            printf("[EAP-EDHOC] message_4 recibido (%u bytes)\n", edhoc_len);
            print_array(data->rc.msg.ptr, data->rc.msg.len);

            edhoc_err = msg4_process(&data->rc);
            if (edhoc_err != ok){
                printf("[ERROR EAP-EDHOC] error procesando msg4 (err=%d)\n", edhoc_err);
                *methodState = DONE;
                *decision = FAIL;
                data->state = EDHOC_FAILURE;
                return;
            }

            prk_out2exporter(SHA_256, &data->PRK_out, &data->PRK_exporter);
            edhoc_exporter(SHA_256, (enum export_label)EAP_EDHOC_LABEL_MSK, &data->PRK_exporter, &data->msk);

            memcpy(msk_key, data->msk.ptr, data->msk.len);
            eapKeyAvailable = TRUE;
            data->state = EDHOC_SUCCESS;
            *methodState = DONE;
            *decision = COND_SUCC;
            break;

        default:
            printf("[EAP-EDHOC] ERROR: Unexpected state %d\n", data->state);
            *methodState = DONE;
            *decision = FAIL;
            break;

    }
    
}

void buildResp_edhoc(struct data_edhoc *data, uint8_t *eapRespData, uint8_t reqId)
{
    struct eap_msg *resp = (struct eap_msg *)eapRespData;
    uint16_t total_len;

    resp->code = RESPONSE_CODE;
    resp->id = reqId;
    resp->method = EAP_EDHOC;
    

    switch(data->state){
        case EDHOC_MSG1:
        case EDHOC_MSG3:
            eapRespData[5] = 0x00;
            memcpy(eapRespData + 6, data->rc.msg.ptr, data->rc.msg.len);
            total_len = (uint16_t)(6 + data->rc.msg.len);
            break;

        case EDHOC_SUCCESS:
            eapRespData[5] = 0x00;
            total_len = 6;
            break;

        default:
            total_len = 5;
            printf("[EAP-EDHOC] buildResp: error state\n");
            break;
    }
    resp->length = HTONS(total_len);

}