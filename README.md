# CoAP-EAP

Implementación de la arquitectura CoAP-EAP descrita en el [RFC 9820](https://datatracker.ietf.org/doc/html/rfc9820) para la autenticación de dispositivos IoT mediante EAP sobre CoAP, con derivación de un contexto de seguridad OSCORE a partir del material criptográfico exportado por el método EAP.

Este repositorio contiene el código y los ficheros de configuración desarrollados como Trabajo de Fin de Grado en el Grado en Ingeniería Informática de la Universidad de Murcia, bajo la tutela del Departamento de Ingeniería de la Información y las Comunicaciones.

## Descripción

CoAP-EAP es un protocolo de nivel de aplicación definido en el RFC 9820 que utiliza CoAP como capa de transporte inferior (EAP lower layer) para mensajes EAP, en lugar de las capas tradicionales (IEEE 802.1X, PPP o PANA). El protocolo emplea el principio HATEOAS para mantener la naturaleza *lock-step* de EAP sobre la arquitectura sin estado de CoAP y, tras una autenticación satisfactoria, deriva un contexto OSCORE entre Peer y Authenticator.

La prueba de concepto incluida en este repositorio implementa los tres elementos de la arquitectura en modo *Pass-Through*:

- **EAP Peer**: dispositivo IoT que inicia el proceso de autenticación.
- **EAP Authenticator**: gestiona el acceso a la red y reenvía los mensajes EAP entre el Peer y el servidor AAA.
- **EAP Server**: servidor RADIUS que ejecuta el método de autenticación.

![Arquitectura CoAP-EAP](docs/images/arquitectura-coap-eap.png)

Como método de autenticación se integra EAP-EDHOC, definido en un borrador del grupo EMU del IETF, que combina EAP con el protocolo ligero de intercambio de claves EDHOC (RFC 9528).

## Características

- Implementación completa de Peer y Authenticator en C/C++ sobre la biblioteca [uOSCORE-uEDHOC](https://github.com/eriptic/uoscore-uedhoc) v3.0.5.
- Máquina de estados EAP del Peer basada en una versión simplificada del modelo descrito en el RFC 4137.
- Integración del cliente RADIUS en el Authenticator mediante componentes extraídos de hostapd 2.11-dev.
- Soporte del método EAP-EDHOC (métodos de autenticación EDHOC 0, 3 y 4 con curvas P-256).
- Soporte de EAP-PSK como método alternativo.
- Servidor AAA sobre FreeRADIUS 3.2.3 con el módulo `rlm_eap_edhoc`.
- Despliegue completo mediante Docker Compose, con dos redes aisladas: una para el tráfico CoAP y otra para el tráfico RADIUS.
- Disector de Wireshark en Lua para la inspección de mensajes CoAP-EAP y del objeto CBOR `CoAP-EAP_Info` definido en el RFC 9820, distribuido en [jaxlvl/coap-eap-wireshark-dissector](https://github.com/jaxlvl/coap-eap-wireshark-dissector).

## Estructura del repositorio

```
.
├── Dockerfile                       Imagen Debian 12-slim para Peer y Authenticator
├── Dockerfile.freeradius            Imagen Ubuntu 22.04 para FreeRADIUS
├── docker-compose.yml               Topología de red y arranque de los contenedores
├── up.sh / down.sh                  Scripts de utilidad para Docker Compose
├── base/
│   ├── uoscore-uedhoc-3.0.5-psk/    Biblioteca uOSCORE-uEDHOC (fork con PSK)
│   │   └── samples/linux_coap_eap/  Implementación de la PoC
│   │       ├── coap_eap_transport.{h,cpp}   Capa de abstracción CoAP
│   │       ├── coap_eap_oscore.{h,cpp}      Derivación del contexto OSCORE
│   │       ├── COAP_EAP_ERROR.h             Códigos de error comunes
│   │       ├── peer/                Binario del EAP Peer
│   │       ├── authenticator/       Binario del EAP Authenticator
│   │       ├── peer_state_machine/  Máquina de estados EAP del Peer
│   │       └── hostap_2_11_dev_NO_EAP-EDHOC/  Fuentes de hostapd sin EAP-EDHOC
│   └── freeRADIUS/                  FreeRADIUS 3.2.3 con módulo EAP-EDHOC
└── trazas/                          Capturas de tráfico para validación
```

## Despliegue rápido

Requisitos: Docker Engine 24+ y Docker Compose v2.

```bash
# Construir y arrancar los contenedores
./up.sh

# Detener y eliminar los contenedores
./down.sh
```

El script `up.sh` levanta tres contenedores:

| Contenedor | Dirección IP | Red |
|---|---|---|
| peer | 10.0.0.21 | coap_net |
| authenticator | 10.0.0.4 (CoAP) / 192.168.56.101 (RADIUS) | coap_net / aaa_net |
| freeradius | 192.168.56.102 | aaa_net |

![Topología del despliegue](docs/images/despliegue.png)

El orden de arranque y la compilación de cada componente se describen en detalle en el manual de instalación.

## Compilación

Cada binario se compila desde su propio directorio. La biblioteca estática `libuoscore-uedhoc` se compila automáticamente al invocar `make` en los directorios `peer/` y `authenticator/`.

```bash
# Peer
docker exec -it coap-eap-peer-1 /bin/bash
cd samples/linux_coap_eap/peer
make
./build/peer

# Authenticator
docker exec -it coap-eap-authenticator-1 /bin/bash
cd samples/linux_coap_eap/authenticator
make
./build/authenticator

# FreeRADIUS
docker exec -it coap-eap-freeradius-1 /bin/bash
cd freeradius-server-3.2.3
./up-radius.sh
```

## Validación

Las trazas de captura Wireshark obtenidas durante la validación del intercambio se encuentran en `trazas/`. Para inspeccionar el tráfico se recomienda cargar el [disector Lua](https://github.com/jaxlvl/coap-eap-wireshark-dissector) en la sesión de Wireshark, ya que el protocolo CoAP-EAP no es interpretado de forma nativa.

## Documentación adicional

La documentación técnica detallada de la arquitectura, el diseño, la implementación y la validación se encuentra en la memoria del TFG. Los apartados principales son:

- Diseño de la solución y flujo del intercambio CoAP-EAP.
- Descripción de los módulos compartidos y de la integración con FreeRADIUS.
- Detalles de la implementación del método EAP-EDHOC.
- Anexos con el manual de instalación y los códigos de error definidos.

## Estado del proyecto

El repositorio contiene una prueba de concepto reproducible. Como trabajo futuro se plantea la migración a C estricto, la integración con `libcoap` para despliegues sobre microcontroladores, la negociación dinámica de suites criptográficas y el seguimiento de la estandarización definitiva de EAP-EDHOC.

## Licencia

El código de `uoscore-uedhoc-3.0.5-psk` se distribuye bajo Apache-2.0 / MIT. La máquina de estados EAP del Peer es código del proyecto OpenPANA de Pedro Moreno Sánchez (Universidad de Murcia) bajo GPLv3. Los componentes extraídos de hostapd se distribuyen bajo BSD. El resto del código de la PoC sigue las mismas condiciones que la biblioteca en la que se integra.
