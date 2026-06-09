# peer_state_machine

Máquina de estados EAP del Peer. Implementación basada en una versión simplificada del modelo descrito en el [RFC 4137](https://datatracker.ietf.org/doc/html/rfc4137), adecuada para microcontroladores y dispositivos con recursos limitados. El código original proviene del proyecto OpenPANA de Pedro Moreno Sánchez (Universidad de Murcia).

Este módulo se compila estáticamente en el binario `peer/`. No tiene un `main()` propio y se invoca desde el bucle principal del Peer mediante `eap_peer_sm_step()`.

## Interfaz

Expuesta por `eap-peer.h`:

```c
void eap_peer_sm_step(const uint8_t *msg);
```

`msg` apunta al buffer con el mensaje EAP recibido (cabecera EAP de 4 bytes más el campo `Type` y los datos del método). La función modifica un conjunto de variables globales que el bucle principal consulta tras cada llamada:

| Variable | Tipo | Significado |
|---|---|---|
| `eapRestart` | `uint8_t` | Solicita el reinicio de la máquina de estados. El binario Peer la pone a `TRUE` antes de la primera llamada. |
| `eapReq` | `uint8_t` | Indica que hay un mensaje EAP disponible para procesar. |
| `eapRespData` | `uint8_t[EAP_MSG_LEN]` | Buffer con la respuesta EAP construida por la máquina de estados. |
| `eapResp` | `uint8_t` | La máquina ha generado una respuesta lista para enviar. |
| `eapKeyAvailable` | `uint8_t` | El método ha exportado la MSK (64 bytes en `msk_key`). |
| `eapSuccess` / `eapFail` | `uint8_t` | Resultado final del método. |
| `selectedMethod` | `uint8_t` | Método EAP negociado (`EAP_PSK` o `EAP_EDHOC`). |
| `methodState` / `decision` | `uint8_t` | Estado y decisión del método según el RFC 4137. |
| `lastId` | `uint8_t` | Último identificador EAP procesado. |

## Estados

La máquina de estados implementa un subconjunto del diagrama del RFC 4137:

- **IDLE → RECEIVED**: al recibir un nuevo Request con identificador distinto al último procesado.
- **RECEIVED → GET_METHOD**: si aún no hay método seleccionado y el Request no es de Identity.
- **GET_METHOD → METHOD**: una vez seleccionado el método (EAP-PSK o EAP-EDHOC).
- **METHOD**: ejecuta una ronda del método negociado.
- **SEND_RESPONSE**: emite la respuesta construida por el método.
- **SUCCESS / FAILURE**: resultado final del intercambio.

En el estado `_METHOD` el flujo se bifurca según `selectedMethod`. Para EAP-EDHOC, cada ronda del método consiste en verificar el tipo (`check_edhoc`), procesar el mensaje recibido (`process_edhoc`) y construir la respuesta (`buildResp_edhoc`).

## Métodos implementados

### EAP-PSK (`eap-psk.c`)

Método de autenticación basado en clave precompartida, tomado del proyecto OpenPANA. Se incluye por compatibilidad y para facilitar pruebas, ya que el servidor FreeRADIUS lo soporta de forma nativa. Se selecciona descomentando la línea `initMethodEap_psk()` en `eap-peer.c` y comentando la inicialización de EAP-EDHOC.

### EAP-EDHOC (`eap-edhoc.c`)

Método que combina EAP con el protocolo EDHOC (RFC 9528). Soporta los métodos de autenticación EDHOC 0, 3 y 4 definidos en el RFC 9528, seleccionables mediante la macro `TEST_VECTOR_NUM`:

| Valor | Método EDHOC | Autenticación del Peer | Autenticación del Responder |
|---|---|---|---|
| 1 a 4 | 0 | Firma | Firma |
| 5 y 6 | 3 | Static DH | Static DH |
| 7 | 4 | PSK | PSK |

El flujo sigue el borrador `draft-eap-edhoc` del grupo EMU del IETF:

1. Recepción del primer Request con flag `S` (Start) activo.
2. Generación de `message_1` mediante `msg1_gen()`.
3. Recepción de `message_2` y generación de `message_3` mediante `msg3_gen()`.
4. Recepción de `message_4` y verificación mediante `msg4_process()`.
5. Derivación de la MSK: `PRK_out` → `PRK_exporter` (vía `prk_out2exporter`) → MSK (vía `edhoc_exporter` con la etiqueta `EAP_EDHOC_LABEL_MSK = 4`).

Tras la derivación, la variable global `eapKeyAvailable` se activa y la MSK queda en `msk_key`. En ese momento la decisión del método se fija en `COND_SUCC`, por lo que el éxito se confirma cuando se recibe el `EAP-Success` (que viaja protegido con OSCORE).

### Estructura de `data_edhoc`

La estructura `data_edhoc` (declarada en `eap-edhoc.h`) centraliza el estado del método:

- `state`: estado actual del flujo EDHOC (`EDHOC_START`, `EDHOC_MSG1`, `EDHOC_MSG3`, `EDHOC_SUCCESS`, `EDHOC_FAILURE`).
- `c_i`: contexto de *initiator* de uEDHOC.
- `cred_r_array`: array con la credencial del Responder, generada en `eap_edhoc_peer_cred_gen()` a partir de los vectores de prueba.
- `rc`: contexto de ejecución de uEDHOC, donde se almacena el último mensaje generado o recibido.
- `PRK_out`, `PRK_exporter`, `c_r`, `msk`: claves y materiales derivados, con buffers estáticos para evitar el uso del heap.
- `x_buf`, `g_x_buf`: clave privada y pública efímeras ECDH, generadas con semilla fija (`1234`) para reproducibilidad de las pruebas.

## Ficheros auxiliares

| Fichero | Función |
|---|---|
| `include.h` | Tipos, constantes y macros comunes. Define los códigos EAP, los tipos de método y las macros `HTONS`/`NTOHS`. |
| `eax.c` / `eax.h` | Implementación del modo EAX para EAP-PSK. |
| `own-aes.c` / `own-aes.h` | Implementación interna de AES. |
| `random.c` / `random.h` | Generador de números aleatorios. |

## Compilación

Este módulo no se compila de forma independiente. Sus ficheros se incluyen en la variable `C_SOURCES` del `Makefile` del Peer:

```makefile
C_SOURCES += $(wildcard $(EAP_SM_PATH)/*.c)
```

donde `EAP_SM_PATH = ../peer_state_machine`.
