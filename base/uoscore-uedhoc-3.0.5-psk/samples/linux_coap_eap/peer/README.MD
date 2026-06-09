# Peer

Binario del EAP Peer de la arquitectura CoAP-EAP. Representa el dispositivo IoT que inicia el proceso de autenticación ante el Authenticator y, tras una autenticación satisfactoria, comparte con él un contexto de seguridad OSCORE.

## Rol en la arquitectura

Durante el intercambio el Peer adopta dos roles CoAP:

1. Como **cliente CoAP**, envía el *Trigger 0* (POST NON al recurso `.well-known/coap-eap` con la URI del primer recurso en el payload y la opción `No-Response`).
2. Inmediatamente después, invierte el rol y opera como **servidor CoAP**, respondiendo a los POST CON del Authenticator con mensajes ACK.

El Peer nunca interpreta los mensajes EAP: se los entrega a la máquina de estados (`peer_state_machine/`) a través de la variable global `eapReq` y de la función `eap_peer_sm_step()`. La máquina de estados gestiona las transiciones del método y vuelca la respuesta sobre `eapRespData`, que el bucle principal envía a continuación.

## Estructura del código

`src/main.cpp` contiene la lógica del Peer organizada en las siguientes funciones:

| Función | Responsabilidad |
|---|---|
| `peer_init()` | Crea el socket UDP conectado a `10.0.0.4:5683` y fija los valores iniciales de MID, token, contador HATEOAS y RID-I (`0x28`). |
| `tx_trigger()` | Envía el *Trigger 0* como POST NON. |
| `peer_recv()` | Espera un POST del Authenticator. Si el contexto OSCORE ya está inicializado, lo usa para descifrar. |
| `tx_ack()` | Envía un ACK 2.01 con la respuesta EAP como payload, indicando la nueva URI en `Location-Path`. Si la respuesta es `EAP-Response/Identity`, anexa el objeto CBOR `{ 3: h'0x28' }` con el `RID-I`. |
| `tx_changed()` | Envía el ACK 2.04 final, protegido con OSCORE si el contexto ya se ha derivado. |
| `tx_unauthorized()` | Envía el ACK 4.01 cuando el método termina con `EAP-Failure`. |
| `main()` | Bucle principal: Trigger, recepción, avance de la máquina de estados, derivación del contexto OSCORE en cuanto la MSK está disponible (`eapKeyAvailable`), envío del mensaje final. |

## Derivación de OSCORE

Tras la última respuesta del método EAP, la máquina de estados hace `eapKeyAvailable = TRUE` y la MSK de 64 bytes queda en `msk_key`. En la siguiente iteración del bucle principal se llama a `coap_eap_derive_oscore()` con la MSK, el RID-I local y el RID-C recibido durante el intercambio de identidad. El contexto OSCORE resultante se almacena en `session.oscore_ctx` y se utiliza para cifrar el ACK 2.04 `Changed` final y para descifrar el POST con `EAP-Success` enviado por el Authenticator.

Esta derivación anticipada es necesaria porque, según el RFC 9820, el mensaje que transporta el `EAP-Success` viaja protegido con OSCORE, por lo que sin la MSK no podría procesarse.

## Compilación

```bash
make            # compila libuoscore-uedhoc y enlaza el binario
./build/peer
```

Las opciones de compilación se controlan desde `../makefile_config.mk`. El motor criptográfico se selecciona con la variable `CRYPTO_ENGINE` (puede combinar `TINYCRYPT`, `MBEDTLS` y `COMPACT25519`).

## Dependencias

- Biblioteca estática `libuoscore-uedhoc` en `../build/`.
- Módulos compartidos en el directorio padre: `coap_eap_transport.cpp`, `coap_eap_oscore.cpp`, `COAP_EAP_ERROR.h`.
- Biblioteca `cantcoap` en `../externals/cantcoap/`.
- Máquina de estados EAP en `../peer_state_machine/`.
