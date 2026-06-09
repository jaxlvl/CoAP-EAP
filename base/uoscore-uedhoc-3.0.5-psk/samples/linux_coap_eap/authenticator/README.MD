# Authenticator

Binario del EAP Authenticator de la arquitectura CoAP-EAP. Ocupa la posición central de la arquitectura desplegada y actúa como nexo de unión entre el segmento CoAP, que lo conecta con el Peer, y el enlace RADIUS que lo comunica con el servidor AAA.

## Responsabilidad

La funcionalidad del Authenticator se limita a:

1. Recibir el *Trigger 0* del Peer.
2. Generar el primer mensaje EAP (`EAP-Request/Identity`), incluyendo el objeto CBOR con su `RID-C` (`0x14`).
3. Reenviar el resto de mensajes EAP entre el Peer y el servidor RADIUS, sin interpretarlos.
4. Extraer la MSK del *Access-Accept* y derivar el contexto OSCORE.
5. Proteger con OSCORE el POST que transporta el `EAP-Success` hacia el Peer, o reenviar el `EAP-Failure` en claro si la autenticación falla.
6. Esperar la confirmación final del Peer (`2.04 Changed` con OSCORE, o `4.01 Unauthorized` en claro).

## Estructura del código

`src/main.cpp` contiene la lógica del Authenticator organizada como sigue:

| Función | Responsabilidad |
|---|---|
| `start_coap_authenticator()` | Crea el socket UDP que escucha en `10.0.0.4:5683`. |
| `authenticator_init_session()` | Inicializa el estado de la sesión: MID inicial (`123`), token (`200`), contador HATEOAS y RID-C (`0x14`). |
| `rx_trigger()` | Recibe el POST NON del Peer, extrae la URI del primer recurso y guarda la dirección del Peer para el *relay* RADIUS. |
| `tx_post()` | Envía un POST CON al Peer. Usa el contexto OSCORE si está inicializado. |
| `rx_ack_n()` | Recibe un ACK 2.01 del Peer, valida MID y token, y avanza la URI HATEOAS a partir de `Location-Path`. Si el payload es un `EAP-Response/Identity`, extrae el `RID-I` del objeto CBOR. |
| `rx_changed()` | Recibe el 2.04 final, protegido con OSCORE si la autenticación tuvo éxito. |
| `rx_unauthorized()` | Recibe el 4.01 final cuando la autenticación ha fallado. |
| `build_eap_request_identity()` | Construye manualmente el primer paquete EAP. Es el único mensaje EAP que el Authenticator genera por sí mismo. |
| `forward_eap_to_peer()` | Toma el último EAP recibido del servidor RADIUS y lo reenvía al Peer. |
| `main()` | Bucle de *relay* entre CoAP y RADIUS: cada ACK del Peer desencadena un `Access-Request`, y la respuesta del servidor se reenvía como POST. |

`src/radius_bridge.{h,cpp}` encapsula toda la interacción con la pila RADIUS de hostapd:

| Función | Responsabilidad |
|---|---|
| `radius_init()` | Inicializa la configuración del cliente RADIUS y el bucle de eventos `eloop`. |
| `radius_register()` | Registra el callback de recepción de respuestas RADIUS. |
| `radius_send_eap()` | Construye un *Access-Request* con los atributos NAS estándar y el EAP como payload, y lo envía. |
| `radius_get_eap()` | Extrae el payload EAP del último mensaje RADIUS recibido. |
| `radius_cleanup()` | Libera los recursos de la sesión. |
| `extract_msk_from_radius()` (estática) | Reconstruye la MSK de 64 bytes a partir de los atributos `MS-MPPE-Recv-Key` y `MS-MPPE-Send-Key` del *Access-Accept*. |
| `radius_receive_cb()` (estática) | Callback invocado por `eloop` ante cada respuesta RADIUS. Distingue entre *Access-Accept*, *Access-Reject* y *Access-Challenge*. |

## Integración con hostapd

El Authenticator reutiliza los siguientes componentes de hostapd 2.11-dev:

- Cliente RADIUS (`radius/radius_client.c`, `radius/radius.c`).
- Bucle de eventos (`utils/eloop.c`).
- Criptografía interna (`crypto/aes-internal*.c`, `crypto/aes-omac1.c`, `crypto/aes-eax.c`, `crypto/sha1-*.c`, `crypto/md5-*.c`, `crypto/des-internal.c`, `crypto/ms_funcs.c`).
- EAP común y de servidor (`eap_common/eap_common.c`, `eap_common/eap_psk_common.c`, `eap_server/eap_server*.c`).
- Funciones comunes (`utils/common.c`, `utils/wpabuf.c`, `utils/wpa_debug.c`, `utils/os_unix.c`, `utils/ip_addr.c`).

El método EAP-EDHOC se ha retirado de esta copia de hostapd (de ahí el sufijo `_NO_EAP-EDHOC`), ya que la integración con el Authenticator se realiza a través de FreeRADIUS.

Para evitar conflictos de símbolos con la biblioteca `uoscore-uedhoc`, varios ficheros de hostapd se renombran en el `Makefile` antes de la compilación:

- `compact25519/src/c25519/sha512.c` → `_sha512.c`
- `tinycrypt/lib/source/sha256.c` → `tc_sha256.c`
- `hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/sha1.c` → `hostap_sha1.c`
- `hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/md5.c` → `hostap_md5.c`

## Compilación

```bash
make            # compila libuoscore-uedhoc y enlaza el binario
./build/authenticator
```

Los defines críticos del Makefile son:

- `-DEAP_SERVER -DEAP_SERVER_PSK -DEAP_SERVER_IDENTITY`
- `-DCONFIG_INTERNAL_AES -DCONFIG_CRYPTO_INTERNAL`
- `-DLINUX_SOCKETS -DDEBUG_PRINT`

## Configuración de red

- Interfaz CoAP: `10.0.0.4:5683` (definido en `src/main.cpp`).
- NAS-IP para RADIUS: `192.168.56.101`.
- Servidor RADIUS: `192.168.56.102:1812`.
- Secreto compartido: `c04p-34p`. Debe coincidir con el definido en `base/freeRADIUS/freeradius-server-3.2.3/raddb/clients.conf` para el cliente `coap_eap_h1`.
