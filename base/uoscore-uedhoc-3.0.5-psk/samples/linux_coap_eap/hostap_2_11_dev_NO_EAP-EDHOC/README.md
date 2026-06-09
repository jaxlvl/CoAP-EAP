# hostap_2_11_dev_NO_EAP-EDHOC

Copia modificada del repositorio [hostapd](https://w1.fi/hostapd/) versión 2.11-dev, con el método EAP-EDHOC retirado. Se compila estáticamente en el binario `authenticator/` para reutilizar el cliente RADIUS, el bucle de eventos `eloop`, las primitivas criptográficas internas y la infraestructura común de EAP.

## Por qué una copia local

El Authenticator necesita las funciones de cliente RADIUS de hostapd para encapsular y desencapsular los mensajes EAP como *Access-Request* y *Access-Challenge*/*Access-Accept*/*Access-Reject* frente a FreeRADIUS. Vincular dinámicamente contra la versión de sistema de hostapd no es viable porque:

- El API de hostapd evoluciona entre versiones y rompería la PoC en cualquier cambio.
- Algunas funciones internas (`eloop`, `wpabuf`, `crypto/*`) no se exponen como biblioteca compartida.
- La integración se realiza a nivel de fuentes, lo que permite limitar la compilación a los componentes estrictamente necesarios.

El sufijo `NO_EAP-EDHOC` en el nombre del directorio indica que se ha eliminado cualquier rastro de EAP-EDHOC de esta copia, evitando conflictos con la implementación del método EAP-EDHOC que reside en el servidor FreeRADIUS y en la máquina de estados del Peer.

## Componentes utilizados

Únicamente se compilan los siguientes subconjuntos de hostapd:

- `radius/radius.c`, `radius/radius_client.c`: cliente RADIUS.
- `utils/eloop.c`: bucle de eventos asíncrono.
- `utils/common.c`, `utils/wpabuf.c`, `utils/wpa_debug.c`, `utils/os_unix.c`, `utils/ip_addr.c`: utilidades comunes.
- `crypto/aes-internal.c`, `crypto/aes-internal-enc.c`, `crypto/aes-encblock.c`: implementación interna de AES.
- `crypto/aes-omac1.c`, `crypto/aes-eax.c`, `crypto/aes-ctr.c`: modos AES empleados por EAP-PSK.
- `crypto/random.c`, `crypto/sha1.c`, `crypto/sha1-internal.c`, `crypto/sha1-prf.c`: SHA-1 y PRNG (necesarios para RADIUS y EAP-PSK).
- `crypto/md5.c`, `crypto/md5-internal.c`, `crypto/md4-internal.c`: MD5 (Message-Authenticator, Response-Authenticator).
- `crypto/des-internal.c`, `crypto/ms_funcs.c`, `crypto/rc4.c`: DES y MS-MPPE (extracción de la MSK del *Access-Accept*).
- `eap_common/eap_common.c`, `eap_common/eap_psk_common.c`: helpers comunes de EAP.
- `eap_server/eap_server.c`, `eap_server/eap_server_methods.c`, `eap_server/eap_server_psk.c`, `eap_server/eap_server_identity.c`: servidor EAP genérico y métodos EAP-PSK/EAP-Identity.

## Renombrado de ficheros

Para evitar colisiones de símbolos con la biblioteca `uoscore-uedhoc` y sus submódulos, el `Makefile` del Authenticator renombra temporalmente algunos ficheros antes de la compilación:

- `externals/compact25519/src/c25519/sha512.c` → `_sha512.c`
- `externals/tinycrypt/lib/source/sha256.c` → `tc_sha256.c`
- `src/crypto/sha1.c` → `hostap_sha1.c`
- `src/crypto/md5.c` → `hostap_md5.c`

Los renombrados se deshacen implícitamente al limpiar la compilación con `make clean`.

## Defines de compilación

El `Makefile` del Authenticator define los siguientes símbolos para activar las funcionalidades requeridas de hostapd:

- `-DEAP_SERVER -DEAP_SERVER_PSK -DEAP_SERVER_IDENTITY`: activa el servidor EAP con soporte para PSK e Identity.
- `-DCONFIG_INTERNAL_AES -DCONFIG_CRYPTO_INTERNAL`: utiliza las implementaciones internas de AES y criptografía en lugar de enlazar contra OpenSSL del sistema.
- `-DLINUX_SOCKETS -DDEBUG_PRINT`: sockets BSD para Linux y activación de trazas.

## Notas

Esta copia no incluye `wpa_supplicant/`, `hostapd/` ni los drivers Wi-Fi, ya que la PoC no utiliza IEEE 802.11: el segmento CoAP se simula mediante UDP sobre sockets de Linux.
