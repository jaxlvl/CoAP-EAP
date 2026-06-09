# Trazas

Capturas de red en formato pcap utilizadas para validar la prueba de concepto CoAP-EAP. Cada fichero se ha obtenido con `tcpdump` ejecutandose en el Authenticator, de modo que registra tanto el intercambio CoAP con el Peer como las tramas RADIUS con el servidor FreeRADIUS.

## Contenido

| Fichero | Tamanyo | Descripcion |
|---|---|---|
| `CoAP-EAP-eapEdhoc-m0-memoria.pcap` | 4,5 KB | Intercambio completo con exito usando el metodo EAP-EDHOC, modo de autenticacion 0 (firma / firma) con curva P-256. Captura de referencia incluida en la memoria del TFG. |
| `eap-fail.pcap` | 1,8 KB | Intercambio que termina con `EAP-Failure` desde el servidor. Permite verificar la ruta de error del Authenticator (reenvio en claro al Peer) y la respuesta `4.01 Unauthorized` del Peer. |

## Inspeccion con Wireshark

El protocolo CoAP-EAP no se interpreta de forma nativa. Para examinar los mensajes EAP transportados y los campos del objeto CBOR `CoAP-EAP_Info` se recomienda cargar el disector en Lua disponible en [jaxlvl/coap-eap-wireshark-dissector](https://github.com/jaxlvl/coap-eap-wireshark-dissector).

Tras cargarlo, la columna *Info* de cada paquete muestra la etiqueta *CoAP-EAP* junto con la informacion de CoAP nativa, y el arbol del paquete incluye los campos EAP y CBOR desglosados. La siguiente captura corresponde al intercambio completo con el disector cargado:

![Intercambio CoAP-EAP con disector](../docs/images/coap-eap-con-disector.png)

Y la siguiente muestra como el disector desglosa el paquete EAP y extrae el campo `RID-I` del objeto CBOR `CoAP-EAP_Info`:

![Desglose EAP y CBOR con disector](../docs/images/data-cbor-con-disector.png)

Para la traza de fallo (`eap-fail.pcap`), el Authenticator reenvia el `EAP-Failure` en claro y el Peer responde con un ACK 4.01 Unauthorized:

![Cierre con EAP-Failure y 4.01 Unauthorized](../docs/images/failure.png)

## Capturas antiguas

El subdirectorio `viejas/` contiene capturas intermedias obtenidas durante el desarrollo (incluyendo `coap_eap.lua`, versiones tempranas del disector) que se conservan por referencia pero no se distribuyen en este repositorio al estar excluido por `.gitignore`.
