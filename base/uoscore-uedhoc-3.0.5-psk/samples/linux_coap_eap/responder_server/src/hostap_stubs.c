/*
    * hostap_stubs.c - Stubs para dependencias de hostap no utilizadas
    * 
    * hostap está diseñado para funcionar con un event loop (eloop) que
    * gestiona sockets asíncronamente. En CoAP-EAP usamos un modelo
    * síncrono, por lo que estas funciones no son necesarias.
    * 
    * El pool de entropía de random.c funciona correctamente sin estas
    * funciones - simplemente no recolecta entropía adicional de /dev/random.
    */

#include "includes.h"
#include "common.h"

/*
    * eloop_register_read_sock - Registrar socket para lectura asíncrona
    * 
    * En hostap completo, esto registra /dev/random para leer entropía
    * adicional cuando está disponible. No es crítico para la seguridad
    * ya que random.c también usa /dev/urandom directamente.
    */
int eloop_register_read_sock(int sock, void (*handler)(int sock, void *eloop_ctx, void *sock_ctx),
                                void *eloop_data, void *user_data)
{
    /* No implementado - el pool de entropía funciona sin esto */
    return 0;
}

/*
    * eloop_unregister_read_sock - Desregistrar socket
    */
void eloop_unregister_read_sock(int sock)
{
    /* No implementado */
}
