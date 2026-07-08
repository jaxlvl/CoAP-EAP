# Copyright (c) 2021 Fraunhofer AISEC. See the COPYRIGHT
# file at the top-level directory of this distribution.

# Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
# http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
# <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your
# option. This file may not be copied, modified, or distributed
# except according to those terms.

# in order to rebuild the uoscore-uedhoc.a and server application call: 
# make oscore_edhoc; make

include ../../../makefile_config.mk

# toolchain
CXX ?= g++
CC ?= gcc
SZ ?= size
MAKE ?= make

# target
TARGET = authenticator

# build path
BUILD_DIR = build


# libusocore-uedhoc path
USOCORE_UEDHOC_PATH = ../../../
USOCORE_UEDHOC_BUILD_PATH = $(USOCORE_UEDHOC_PATH)build
HOSTAP_PATH = ../hostap_2_11_dev_NO_EAP-EDHOC/src

ifeq ($(ARCH_32_ONLY), 1)
# build for 32 bit x68 
# export the varible so that it is availbale in the uoscore-uedhoc Makefile 
ARCH = -m32
export ARCH
endif

# debug build?
DEBUG = 1

# optimization
OPT = -Og

# CPP sources
CPP_SOURCES += src/main.cpp
CPP_SOURCES += ../../../externals/cantcoap/cantcoap.cpp
CPP_SOURCES += ../coap_eap_transport.cpp
CPP_SOURCES += ../coap_eap_oscore.cpp
CPP_SOURCES += ../coap_eap_cbor.cpp
CPP_SOURCES += src/radius_bridge.cpp

# C sources 
# rename files avaible with the same name in diferent libraries
# todo clean up this
$(shell mv ../../../externals/compact25519/src/c25519/sha512.c ../../../externals/compact25519/src/c25519/_sha512.c )
$(shell mv ../../../externals/tinycrypt/lib/source/sha256.c ../../../externals/tinycrypt/lib/source/tc_sha256.c )
$(shell mv ../hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/sha1.c ../hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/hostap_sha1.c  )
$(shell mv ../hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/md5.c ../hostap_2_11_dev_NO_EAP-EDHOC/src/crypto/hostap_md5.c  )

C_SOURCES += src/_entropy.c
C_SOURCES += $(wildcard ../../common/*.c)
C_SOURCES += $(wildcard ../../../externals/zcbor/src/*.c)
C_SOURCES += $(wildcard ../../../test_vectors/*.c)

# === HOSTAP SOURCES ===
# Utils
C_SOURCES += $(HOSTAP_PATH)/utils/common.c
C_SOURCES += $(HOSTAP_PATH)/utils/wpa_debug.c
C_SOURCES += $(HOSTAP_PATH)/utils/wpabuf.c
C_SOURCES += $(HOSTAP_PATH)/utils/os_unix.c

# Crypto (implementación interna AES para EAP-PSK)
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-internal.c
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-internal-enc.c
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-omac1.c
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-eax.c
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-ctr.c
C_SOURCES += $(HOSTAP_PATH)/crypto/aes-encblock.c
C_SOURCES += $(HOSTAP_PATH)/crypto/random.c
# SHA1 (requerido por random.c)
C_SOURCES += $(HOSTAP_PATH)/crypto/hostap_sha1.c
C_SOURCES += $(HOSTAP_PATH)/crypto/sha1-internal.c
C_SOURCES += $(HOSTAP_PATH)/crypto/sha1-prf.c 

# EAP Common
C_SOURCES += $(HOSTAP_PATH)/eap_common/eap_common.c
C_SOURCES += $(HOSTAP_PATH)/eap_common/eap_psk_common.c

# EAP Server
C_SOURCES += $(HOSTAP_PATH)/eap_server/eap_server.c
C_SOURCES += $(HOSTAP_PATH)/eap_server/eap_server_methods.c
C_SOURCES += $(HOSTAP_PATH)/eap_server/eap_server_psk.c
C_SOURCES += $(HOSTAP_PATH)/eap_server/eap_server_identity.c

# === RADIUS CLIENT (para integración con FreeRADIUS) ===
C_SOURCES += $(HOSTAP_PATH)/radius/radius.c
C_SOURCES += $(HOSTAP_PATH)/radius/radius_client.c
C_SOURCES += $(HOSTAP_PATH)/utils/eloop.c
C_SOURCES += $(HOSTAP_PATH)/utils/ip_addr.c

# MD5 para RADIUS (Message-Authenticator, Response-Authenticator)
C_SOURCES += $(HOSTAP_PATH)/crypto/hostap_md5.c
C_SOURCES += $(HOSTAP_PATH)/crypto/md5-internal.c
C_SOURCES += $(HOSTAP_PATH)/crypto/md4-internal.c

# DES para MS-MPPE keys (extracción de MSK desde Access-Accept)
C_SOURCES += $(HOSTAP_PATH)/crypto/des-internal.c
C_SOURCES += $(HOSTAP_PATH)/crypto/ms_funcs.c

C_SOURCES += $(HOSTAP_PATH)/crypto/rc4.c




# === HOSTAP SOURCES ===

# Crypto engine dependent source files
ifeq ($(findstring COMPACT25519,$(CRYPTO_ENGINE)),COMPACT25519) 
C_SOURCES += $(wildcard ../../../externals/compact25519/src/c25519/*.c)
C_SOURCES += $(wildcard ../../../externals/compact25519/src/*.c)
endif

ifeq ($(findstring TINYCRYPT,$(CRYPTO_ENGINE)),TINYCRYPT)
C_SOURCES += $(wildcard ../../../externals/tinycrypt/lib/source/*.c)
endif
 
ifeq ($(findstring MBEDTLS,$(CRYPTO_ENGINE)),MBEDTLS)
C_SOURCES += $(wildcard ../../../externals/mbedtls/library/*.c)
endif

# C_SOURCES += $(wildcard ../../../externals/tinycrypt/lib/source/*.c)

# C includes
C_INCLUDES += -I../../../inc/ 
C_INCLUDES += -I../../common/
C_INCLUDES += -I../../../test_vectors/ 
C_INCLUDES += -I../../../externals/cantcoap/ 
C_INCLUDES += -I../../../externals/zcbor/include
C_INCLUDES += -I../../../samples/linux_coap_eap/ #include para COAP_EAP_ERROR.h e interfaces coap-eap 

# === HOSTAP INCLUDES ===
C_INCLUDES += -I$(HOSTAP_PATH)
C_INCLUDES += -I$(HOSTAP_PATH)/utils
C_INCLUDES += -I$(HOSTAP_PATH)/crypto
C_INCLUDES += -I$(HOSTAP_PATH)/eap_common
C_INCLUDES += -I$(HOSTAP_PATH)/eap_server
C_INCLUDES += -I$(HOSTAP_PATH)/common

# Radius
C_INCLUDES += -I$(HOSTAP_PATH)/radius

# Crypto engine dependent includes
ifeq ($(findstring COMPACT25519,$(CRYPTO_ENGINE)),COMPACT25519) 
C_INCLUDES += -I../../../externals/compact25519/src/c25519/ 
C_INCLUDES += -I../../../externals/compact25519/src/ 
endif

ifeq ($(findstring TINYCRYPT,$(CRYPTO_ENGINE)),TINYCRYPT)
C_INCLUDES += -I../../../externals/tinycrypt/lib/include
endif
 
ifeq ($(findstring MBEDTLS,$(CRYPTO_ENGINE)),MBEDTLS)
C_INCLUDES += -I../../../externals/mbedtls/library 
C_INCLUDES += -I../../../externals/mbedtls/include 
C_INCLUDES += -I../../../externals/mbedtls/include/mbedtls 
C_INCLUDES += -I../../../externals/mbedtls/include/psa 
endif

# C defines
# make PRINT_ARRAY macro usable in the main file
C_DEFS += -DDEBUG_PRINT
C_DEFS += -DLINUX_SOCKETS

# === HOSTAP DEFINES ===
C_DEFS += -DEAP_SERVER
C_DEFS += -DEAP_SERVER_PSK
C_DEFS += -DEAP_SERVER_IDENTITY
C_DEFS += -DCONFIG_INTERNAL_AES
#C_DEFS += -DOS_NO_C_LIB_DEFINES
C_DEFS += -DCONFIG_CRYPTO_INTERNAL

# Linked libraries
LD_LIBRARY_PATH += -L$(USOCORE_UEDHOC_BUILD_PATH)

LDFLAGS += $(LD_LIBRARY_PATH)
LDFLAGS += -luoscore-uedhoc
LDFLAGS += $(ARCH) 
##########################################
# CFLAGS
##########################################
#general c flags
CFLAGS +=  $(ARCH) $(C_DEFS) $(C_INCLUDES) $(OPT) -Wall
CXXFLAGS +=  $(ARCH) $(C_DEFS) $(C_INCLUDES) $(OPT)

# have dubug information
ifeq ($(DEBUG), 1)
CFLAGS += -g -gdwarf-2
CXXFLAGS += -Wall -g
endif

# Generate dependency information
CFLAGS += -MMD -MP -MF"$(@:%.o=%.d)"
CXXFLAGS += -MMD -MP -MF"$(@:%.o=%.d)" 

# required for gddl-gen library
CFLAGS += -DZCBOR_CANONICAL 
CXXFLAGS += -DZCBOR_CANONICAL



# use AddressSanitizer to find memory bugs
# comment this out for better speed
#CFLAGS += -fsanitize=address -fno-omit-frame-pointer
#CXXFLAGS += -fsanitize=address -fno-omit-frame-pointer
#LDFLAGS += -fsanitize=address -static-libasan

###########################################
# default action: build all
###########################################
#list of objects from c files
OBJECTS = $(addprefix $(BUILD_DIR)/,$(notdir $(C_SOURCES:.c=.o)))
vpath %.c $(sort $(dir $(C_SOURCES)))

# list of objects from c++ file
OBJECTS += $(addprefix $(BUILD_DIR)/,$(notdir $(CPP_SOURCES:.cpp=.o)))
vpath %.cpp $(sort $(dir $(CPP_SOURCES)))

USOCORE_UEDHOC_OBJ = $(wildcard $(USOCORE_UEDHOC_PATH)/*.o) 



$(BUILD_DIR)/%.o: %.cpp Makefile | $(BUILD_DIR) 
	$(CXX) -c $(CXXFLAGS) $< -o $@

$(BUILD_DIR)/%.o: %.c Makefile | $(BUILD_DIR) 
	$(CC) -c $(CFLAGS) -Wa,-a,-ad,-alms=$(BUILD_DIR)/$(notdir $(<:.c=.lst)) $< -o $@

$(BUILD_DIR)/$(TARGET): $(OBJECTS) Makefile $(USOCORE_UEDHOC_PATH)/Makefile $(USOCORE_UEDHOC_OBJ)
	$(MAKE) -C $(USOCORE_UEDHOC_PATH)
	$(CXX) $(OBJECTS)  $(LDFLAGS) -o $@
	$(SZ) $@

$(BUILD_DIR):
	mkdir $@



oscore_edhoc:
	$(MAKE) -C $(USOCORE_UEDHOC_PATH)

clean_oscore_edhoc:
	$(MAKE) -C $(USOCORE_UEDHOC_PATH) clean

clean:
	-rm -fR $(BUILD_DIR)
	$(MAKE) -C $(USOCORE_UEDHOC_PATH) clean

#######################################
# dependencies
#######################################
-include $(wildcard $(BUILD_DIR)/*.d)
