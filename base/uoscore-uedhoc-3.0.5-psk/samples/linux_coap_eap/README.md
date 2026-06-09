# CoAP-EAP

Implementacion del protocolo CoAP-EAP definido en el [RFC 9820](https://datatracker.ietf.org/doc/html/rfc9820) sobre la biblioteca [uOSCORE-uEDHOC](https://github.com/eriptic/uoscore-uedhoc) v3.0.5.

Este directorio contiene la prueba de concepto de la arquitectura CoAP-EAP desarrollada como Trabajo de Fin de Grado en la Universidad de Murcia. Incluye los dos binarios principales (Peer y Authenticator), la maquina de estados EAP del Peer, los modulos compartidos y los componentes extraidos de hostapd necesarios para la integracion con un servidor RADIUS.

## Contenido

| Directorio / fichero | Descripcion |
|---|---|
| `peer/` | Binario del EAP Peer. Inicia el intercambio y ejecuta la maquina de estados EAP. |
| `authenticator/` | Binario del EAP Authenticator. Realiza el *relay* entre CoAP y RADIUS. |
| `peer_state_machine/` | Maquina de estados EAP del Peer basada en una version simplificada del RFC 4137. Incluye los metodos EAP-PSK y EAP-EDHOC. |
| `hostap_2_11_dev_NO_EAP-EDHOC/` | Fuentes de hostapd 2.11-dev con el metodo EAP-EDHOC retirado. Se compilan estaticamente en el Authenticator. |
| `coap_eap_transport.{h,cpp}` | Capa de abstraccion sobre la biblioteca cantcoap. AIsla a Peer y Authenticator de los detalles de construccion de PDUs CoAP y de la integracion con OSCORE. |
| `coap_eap_oscore.{h,cpp}` | Derivacion del contexto de seguridad OSCORE a partir de la MSK exportada por el metodo EAP, segun la seccion 6 del RFC 9820. |
| `COAP_EAP_ERROR.h` | Enumerado de errores comunes a toda la implementacion y traductor a codigos de respuesta CoAP. |

## Arquitectura

La prueba de concepto implementa los tres elementos de la arquitectura CoAP-EAP en modo *Pass-Through*:

- **EAP Peer** (`peer/`): actua como cliente CoAP unicamente para enviar el *Trigger 0* al recurso `.well-known/coap-eap` del Authenticator. Tras recibirlo, invierte su rol y opera como servidor CoAP hasta el final del intercambio.
- **EAP Authenticator** (`authenticator/`): tras el *Trigger 0*, opera como cliente CoAP frente al Peer. Mantiene dos conexiones simultaneas: CoAP hacia el Peer y RADIUS hacia el servidor AAA, y se limita a desencapsular los mensajes EAP entre ambos segmentos.
- **EAP Server** (FreeRADIUS, fuera de este directorio): ejecuta el metodo EAP. Tras una autenticacion satisfactoria, exporta la MSK en los atributos `MS-MPPE-Recv-Key` y `MS-MPPE-Send-Key` del *Access-Accept*.

El Authenticator y el Peer intercambian los Recipient IDs (`RID-C` y `RID-I`) durante la fase de identidad, codificados como mapas CBOR segun el RFC 9820. Una vez completada la autenticacion, ambos derivan el contexto OSCORE mediante `coap_eap_derive_oscore()` y los mensajes del cierre del intercambio (paso 7 y 8) se protegen con OSCORE.

![Flujo de la arquitectura completa CoAP-EAP + RADIUS](../../../../docs/images/flujo-arquitectura-completa.png)

## Flujo del intercambio

1. El Peer envia un POST NON a `.well-known/coap-eap` con la URI del primer recurso (`/a/eap/1`) en el payload y la opcion `No-Response` para evitar acuse de recibo.
2. El Authenticator envia un POST CON a `/a/eap/1` con el `EAP-Request/Identity` y, a continuacion, el objeto CBOR `{ 2: h'0x14' }` con su `RID-C`.
3. El Peer responde con un ACK 2.01 que contiene el `EAP-Response/Identity` y el objeto CBOR `{ 3: h'0x28' }` con su `RID-I`, e indica la nueva URI `/a/eap/2` en la opcion `Location-Path`.
4. Los pasos 3 a 6 repiten el patron para los mensajes del metodo EAP. La URI se avanza recurso a recurso siguiendo el principio HATEOAS.
5. Si el metodo termina con exito, el Authenticator deriva el contexto OSCORE y envia al Peer un POST con `EAP-Success` protegido con OSCORE.
6. El Peer deriva el contexto OSCORE, procesa el mensaje protegido y responde con un ACK 2.04 `Changed` tambien protegido con OSCORE, que sirve como confirmacion de claves.
7. Si el metodo termina con `EAP-Failure`, el Authenticator reenvia el mensaje en claro y el Peer responde con un ACK 4.01 `Unauthorized`.

![Diagrama de secuencia del intercambio CoAP-EAP](../../../../docs/images/coap-eap-flow.png)

## Compilacion

Cada binario se compila invocando `make` en su directorio. La biblioteca estatica `libuoscore-uedhoc` se compila automaticamente como dependencia.

```bash
cd peer
make                # compila libuoscore-uedhoc y enlaza peer
./build/peer

cd ../authenticator
make                # compila libuoscore-uedhoc y enlaza authenticator
./build/authenticator
```

Las opciones de compilacion (motor criptografico, EDHOC suites, etc.) se controlan desde `../makefile_config.mk`.

## Configuracion de red

Los valores de red de la PoC (direcciones IP, puertos) estan codificados en los `main.cpp` de cada binario:

- Peer: `10.0.0.4:5683` (Authenticator) como destino CoAP.
- Authenticator: `10.0.0.4:5683` para CoAP y `192.168.56.102:1812` para FreeRADIUS.
- Secreto compartido RADIUS: `c04p-34p` (definido en `authenticator/src/main.cpp` y en `base/freeRADIUS/freeradius-server-3.2.3/raddb/clients.conf`).

Estos valores deben modificarse de forma coordinada si se despliega la PoC sobre una topologia distinta.

## Seleccion del metodo EAP

El metodo activo se determina por el servidor FreeRADIUS (`default_eap_type` en `raddb/mods-available/eap`) y debe coincidir con la inicializacion en `peer_state_machine/eap-peer.c`. Para conmutar entre EAP-PSK y EAP-EDHOC, ademas de cambiar la configuracion de FreeRADIUS, hay que editar la linea correspondiente en `eap_peer_sm_step()`:

```c
//initMethodEap_psk();
if (edhoc_data == NULL)
    edhoc_data = initMethodEap_edhoc();
```

En el caso de EAP-EDHOC, el vector de prueba empleado por el Peer se selecciona con la macro `TEST_VECTOR_NUM` en `peer_state_machine/eap-edhoc.c`:

- `1` a `4`: metodo 0 (*Signature / Signature*).
- `5` y `6`: metodo 3 (*Static DH / Static DH*).
- `7`: metodo 4 (*PSK / PSK*).

## Disector de Wireshark

El protocolo CoAP-EAP no es interpretado de forma nativa por Wireshark. Para inspeccionar las capturas en detalle se distribuye un disector en Lua en el repositorio independiente [jaxlvl/coap-eap-wireshark-dissector](https://github.com/jaxlvl/coap-eap-wireshark-dissector), que reconoce el `Content-Format` 269, descompone el paquete EAP y extrae los campos del objeto CBOR `CoAP-EAP_Info`.

## Dependencias externas

- `cantcoap` (submodulo en `../externals/cantcoap/`): construccion y parseo de PDUs CoAP.
- `zcbor` (submodulo en `../externals/zcbor/`): codificacion y decodificacion CBOR.
- `compact25519` y/o `tinycrypt`/`mbedtls` (submodulos en `../externals/`): primitivas criptograficas, seleccionadas via `makefile_config.mk`.
- Componentes de hostapd en `hostap_2_11_dev_NO_EAP-EDHOC/`: cliente RADIUS (`radius/`), bucle de eventos (`utils/eloop.c`), funciones comunes (`utils/common.c`, `utils/wpabuf.c`), criptografia interna (`crypto/`) y EAP comun/servidor (`eap_common/`, `eap_server/`).

## Modulos compartidos

Las tres secciones siguientes documentan los modulos compartidos por el Peer y el Authenticator: la capa de abstraccion CoAP, la derivacion del contexto OSCORE y la gestion uniforme de errores.

### coap_eap_transport

Capa de abstraccion sobre CoAP. Encapsula la construccion, el envio y la recepcion de PDUs CoAP, aislandolos de los detalles de la biblioteca `cantcoap` y de la integracion con OSCORE.

#### Estructuras

```c
struct coap_msg {
    uint16_t     mid;
    uint32_t     token;
    uint8_t      token_len;
    CoapPDU::Code code;
    CoapPDU::Type type;
    char         location_path[64];
    bool         has_location_path;
};
```

Resultado de la recepcion de un mensaje. Reune los metadatos que la capa superior necesita para procesarlo.

```c
struct coap_tx_opts {
    CoapPDU::Type  type;
    CoapPDU::Code  code;
    uint16_t       mid;
    uint32_t      *token;
    char          *uri;
    uint8_t       *location_path;
    bool           no_response;
    bool           content_coap_eap;
};
```

Parametros de construccion de un PDU saliente. Los punteros nulos indican que la opcion correspondiente no se anyadira.

#### Funciones

```c
enum coap_eap_err coap_eap_send(int sockfd, struct byte_array *data,
                                const struct coap_tx_opts *opts,
                                struct sockaddr *dest_addr, socklen_t addr_len,
                                struct context *oscore_ctx);

enum coap_eap_err coap_eap_recv(int sockfd, struct byte_array *data,
                                struct coap_msg *msg,
                                struct sockaddr *src_addr, socklen_t *addr_len,
                                struct context *oscore_ctx);
```

Ambas funciones admiten un contexto OSCORE opcional. Si se proporciona:

- `coap_eap_send()` invoca `coap2oscore()` sobre el PDU CoAP ya construido antes de entregarlo al socket.
- `coap_eap_recv()` invoca `oscore2coap()` sobre los bytes recibidos antes de parsearlos con `cantcoap`.

El modulo diferencia entre sockets conectados (Peer, que utiliza `send`/`recv`) y sockets no conectados (Authenticator, que utiliza `sendto`/`recvfrom`). En el primer caso se pasan `dest_addr = NULL`, `addr_len = 0` y `src_addr = NULL`, `addr_len = NULL`.

#### Constantes

| Constante | Valor | Significado |
|---|---|---|
| `COAP_EAP_MAXLINE` | 1024 | Tamanyo maximo de payload. Coincide con el MTU minimo que EAP requiere (RFC 3748, seccion 3.1). |
| `COAP_EAP_CONTENT_FORMAT` | 269 | Identificador de `application/coap-eap` registrado por la IANA. |
| `COAP_EAP_NO_RESPONSE_OPT` | 258 | Numero de opcion CoAP `No-Response` (RFC 7967). |
| `COAP_EAP_URI_WELLKNOWN` | `.well-known/coap-eap` | Recurso al que el Peer envia el *Trigger 0*. |

#### Integracion con la PoC

El modulo se compila como un `.cpp` adicional en los `Makefile` de `peer/` y `authenticator/`:

```makefile
CPP_SOURCES += ../coap_eap_transport.cpp
```

Gracias a este nivel de abstraccion, sustituir `cantcoap` por otra biblioteca CoAP (por ejemplo, `libcoap` de Zephyr para una migracion a microcontrolador) requiere modificar unicamente este fichero.

### coap_eap_oscore

Modulo de derivacion del contexto de seguridad OSCORE a partir de la MSK exportada por el metodo EAP. Implementa el procedimiento descrito en la seccion 6 del [RFC 9820](https://datatracker.ietf.org/doc/html/rfc9820).

#### Funcion

```c
enum coap_eap_err coap_eap_derive_oscore(const uint8_t *msk, size_t msk_len,
                                          const uint8_t *local_rid,
                                          const uint8_t *remote_rid,
                                          struct context *oscore_ctx);
```

Recibe la MSK y su longitud, punteros a los Recipient IDs local y remoto, y un puntero al contexto OSCORE de salida. Devuelve un codigo del enumerado `coap_eap_err`.

#### Procedimiento

1. Se construye el bloque de informacion comun a ambas derivaciones concatenando la codificacion CBOR de la suite criptografica con la etiqueta ASCII fija:

   - `Master Secret = HKDF-Expand(MSK, CS || "COAP-EAP OSCORE MASTER SECRET", 16)`
   - `Master Salt   = HKDF-Expand(MSK, CS || "COAP-EAP OSCORE MASTER SALT", 8)`

   `CS` se codifica como la concatenacion de los arrays CBOR `CS-C` y `CS-I` intercambiados durante la fase de identidad. Si la negociacion se omite, se asume la suite 0, cuya codificacion CBOR es `{ 0x81, 0x00, 0x81, 0x00 }`.

2. Se inicializa la estructura `oscore_init_params` de `uOSCORE-uEDHOC` con los algoritmos `AES-CCM-16-64-128` (AEAD) y `SHA-256` (HKDF), y se activa el flag `fresh_master_secret_salt = true` para indicar que el material ya es el resultado de una expansion previa sobre la MSK (se omite la fase HKDF-Extract).

3. Se invoca `oscore_context_init()`, que genera internamente las claves de emisor y receptor y el *Common IV*.

La eleccion de incluir `CS` en la derivacion previene ataques de *downgrade*: si un atacante modificase los valores negociados, los contextos OSCORE resultantes en cada extremo serian distintos y la verificacion de los mensajes protegidos fallaria.

#### Uso en la PoC

La PoC no implementa la negociacion dinamica de suites criptograficas, por lo que `CS` se codifica estaticamente como suite 0. Tanto el Peer como el Authenticator llaman a `coap_eap_derive_oscore()` tras completarse el metodo EAP:

- En el **Peer**, la llamada se realiza cuando la maquina de estados activa `eapKeyAvailable`, antes de descifrar el `EAP-Success` protegido con OSCORE.
- En el **Authenticator**, la llamada se realiza al recibir un *Access-Accept* y antes de enviar el `EAP-Success` al Peer.

La funcion se compila como un `.cpp` adicional en los `Makefile` de `peer/` y `authenticator/`.

### COAP_EAP_ERROR

Enumerado de errores comunes a toda la implementacion CoAP-EAP y funciones auxiliares para su traduccion a codigos de respuesta CoAP y a descripciones legibles en depuracion.

#### Bloques de codigos

El enumerado `coap_eap_err` agrupa los codigos en rangos segun la capa del protocolo en la que se originan:

| Rango | Bloque | Ejemplos |
|---|---|---|
| 0 | Exito | `coap_eap_ok` |
| 1-9 | Errores basicos | `coap_eap_buffer_too_small`, `coap_eap_invalid_param`, `coap_eap_internal_error` |
| 100-109 | PDU CoAP | `coap_eap_pdu_invalid`, `coap_eap_code_invalid`, `coap_eap_method_wrong`, `coap_eap_mid_mismatch` |
| 110-119 | Token y seguridad | `coap_eap_token_mismatch`, `coap_eap_token_missing`, `coap_eap_token_invalid` |
| 120-129 | Opciones CoAP | `coap_eap_location_path_missing`, `coap_eap_uri_invalid`, `coap_eap_missing_no_response_option` |
| 130-139 | Payload y MTU | `coap_eap_invalid_payload`, `coap_eap_payload_too_large`, `coap_eap_payload_empty` |
| 200-209 | Conexion | `coap_eap_connection_failed`, `coap_eap_endpoint_no_response`, `coap_eap_send_failed` |
| 210-219 | Trigger | `coap_eap_trigger_invalid`, `coap_eap_trigger_duplicate`, `coap_eap_trigger_no_uri` |
| 400-503 | Replicacion de codigos CoAP 4.xx y 5.xx recibidos | `coap_eap_unauthorized`, `coap_eap_not_found`, `coap_eap_request_too_large`, `coap_eap_internal_server_error` |

#### Funciones auxiliares

```c
static inline uint8_t coap_eap_error_to_coap_code(enum coap_eap_err err);
```

Convierte un codigo `coap_eap_err` en su codigo de respuesta CoAP equivalente (formato `0xXX`, donde `0x80` = `4.00`, `0x81` = `4.01`, `0x84` = `4.04`, `0x85` = `4.05`, `0x8D` = `4.13`, `0xA0` = `5.00`). Pensada para que el Authenticator pueda responder con un codigo CoAP coherente ante un error interno.

```c
#ifdef DEBUG_ERROR_STRINGS
static inline const char* coap_eap_error_to_string(enum coap_eap_err err);
#endif
```

Devuelve una descripcion legible del error. Solo se compila si se define `DEBUG_ERROR_STRINGS`, con el fin de no incrementar el tamanyo del binario en produccion.

#### Uso en la PoC

Cada binario define una macro `LOG_ERROR(err)` que, en modo depuracion, imprime el nombre del error y, en modo normal, imprime unicamente su codigo numerico:

```c
#ifdef DEBUG_ERROR_STRINGS
  #define LOG_ERROR(err) \
    printf("[ERROR]: %s (code: %d)\n", coap_eap_error_to_string(err), err)
#else
  #define LOG_ERROR(err) \
    printf("[ERR] (%d)\n", err)
#endif
```

Los codigos 400-503 no se generan internamente, sino que se reservan para mapear las respuestas CoAP de error que la entidad remota pueda enviar. Esto permite que el bucle principal distinga entre un fallo local y un error reportado por la otra parte sin ambiguedad.
