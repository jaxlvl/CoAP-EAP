# FreeRADIUS

Servidor AAA utilizado en la prueba de concepto. Despliega [FreeRADIUS](https://www.freeradius.org/) versión 3.2.3 con un módulo EAP-EDHOC (`rlm_eap_edhoc`) integrado, que actúa como *Responder* EDHOC frente al *Initiator* del Peer.

## Estructura

```
freeRADIUS/
├── freeradius-server-3.2.3/        Fuentes de FreeRADIUS
│   ├── up-radius.sh                Script de compilación, instalación y arranque
│   ├── clean-radius.sh             Script de desinstalación y limpieza
│   ├── raddb/
│   │   ├── clients.conf            Registro del Authenticator como cliente RADIUS
│   │   └── mods-available/eap      Configuración de EAP (default_eap_type = EDHOC)
│   └── src/modules/rlm_eap/types/rlm_eap_edhoc/
│       ├── rlm_eap_edhoc.c         Implementación del método EAP-EDHOC
│       └── eap_edhoc.h             Cabecera del módulo
├── uoscore-uedhoc/                 Biblioteca uOSCORE-uEDHOC enlazada por rlm_eap_edhoc
├── demoCA_P256/                    Certificados de prueba P-256 usados por rlm_eap_edhoc
├── demoCA_Ed25519/                 Certificados de prueba Ed25519 (no utilizados por defecto)
└── openssl.cnf                     Configuración de OpenSSL para generación de certificados
```

## Arranque

```bash
# Dentro del contenedor coap-eap-freeradius-1
cd freeradius-server-3.2.3
./up-radius.sh
```

El script ejecuta en secuencia:

1. `./configure` — detecta dependencias del sistema y genera los Makefiles.
2. `make` — compila FreeRADIUS y el módulo `rlm_eap_edhoc`.
3. `make install` — instala binarios y ficheros de configuración en `/usr/local/`.
4. `radiusd -X` — arranca el servidor en modo depuración, mostrando por consola todos los mensajes RADIUS intercambiados con el Authenticator y la exportación de la MSK.

La primera compilación puede tardar varios minutos.

Para desinstalar y limpiar la compilación:

```bash
./clean-radius.sh    # make uninstall + make clean + make distclean
```

## Configuración de EAP

`raddb/mods-available/eap` declara el método EAP-EDHOC como tipo por defecto:

```
default_eap_type = EDHOC

EDHOC {
}
```

Para conmutar a EAP-PSK, basta con cambiar `default_eap_type = psk` y, en el Peer, modificar la inicialización de la máquina de estados en `peer_state_machine/eap-peer.c` para llamar a `initMethodEap_psk()` en lugar de `initMethodEap_edhoc()`.

## Cliente RADIUS

En `raddb/clients.conf` se ha añadido el cliente `coap_eap_h1`, que identifica al Authenticator:

```
client coap_eap_h1 {
    ipaddr = 192.168.56.101
    secret = c04p-34p
}
```

El secreto `c04p-34p` debe coincidir con el pasado a `radius_init()` en el binario del Authenticator. Cualquier cambio en este valor debe replicarse en `authenticator/src/main.cpp`.

## Módulo EAP-EDHOC (`rlm_eap_edhoc`)

El módulo `rlm_eap_edhoc` se ha integrado como un método EAP estándar de FreeRADIUS. Su papel es el de *Responder* EDHOC, mientras que el Peer actúa como *Initiator*.

Internamente, el módulo recorre los estados `MSG1_recv`, `MSG2_send`, `MSG3_recv` y `MSG4_send`, invocando las funciones simétricas de la biblioteca `uoscore-uedhoc`. Al concluir el intercambio con éxito, exporta la MSK a través de los atributos `MS-MPPE-Recv-Key` y `MS-MPPE-Send-Key` del *Access-Accept*, con el mismo formato que EAP-PSK, lo que permite que el Authenticator (`radius_bridge.cpp`) la extraiga de forma transparente con independencia del método EAP utilizado.

### Correcciones aplicadas durante la integración

Durante las pruebas se detectaron y corrigieron valores de retorno incorrectos en las rutas de error del módulo. El código seguía la convención Unix de devolver `-1` ante cualquier fallo, pero FreeRADIUS evalúa los códigos de retorno de sus módulos EAP de forma inversa: únicamente `return 0` activa la ruta de fallo y dispara la generación de `EAP-Failure`. Como consecuencia, los errores en el módulo provocaban que el Peer recibiese un mensaje EAP con código sin inicializar `0x00`, en lugar del código `0x04` correspondiente a `EAP-Failure`. La corrección consistió en sustituir todos los `return -1` de las rutas de error por `return 0`.

## Certificados

`demoCA_P256/` contiene una pequeña CA y los certificados asociados sobre la curva P-256, utilizados por el módulo `rlm_eap_edhoc` para verificar firmas EDHOC con el método 0. `demoCA_Ed25519/` contiene el equivalente sobre Ed25519, no utilizado por la configuración por defecto. `openssl.cnf` define la configuración de OpenSSL para regenerar estos certificados si es necesario.
