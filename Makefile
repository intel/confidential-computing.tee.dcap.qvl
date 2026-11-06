#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# Make interface for building QvlCore and QvlToken into a consumer such as DCAP.
# The targets and the variables a caller passes are described under "Build" in README.md.
#
# These targets don't use the CMake build: they compile with the Make rules carried over from DCAP,
# so the binaries stay identical to what DCAP built itself. Turning them into a thin wrapper around
# CMake is left to a follow-up.

QVL_ROOT := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))

OUT_DIR ?= $(QVL_ROOT)/Build
override OUT_DIR := $(abspath $(OUT_DIR))
OBJ_DIR := $(OUT_DIR)/obj
GEN_DIR := $(OUT_DIR)/gen

ENGINE_DIR  := $(QVL_ROOT)/Src
ATT_LIB     := $(ENGINE_DIR)/AttestationLibrary
ATT_PARSERS := $(ENGINE_DIR)/AttestationParsers
ATT_COMMONS := $(ENGINE_DIR)/AttestationCommons
CORE_DIR    := $(QVL_ROOT)/qvl_core
TOKEN_DIR   := $(QVL_ROOT)/qvl_token

.DELETE_ON_ERROR:
.PHONY: all qvl_core_untrusted qvl_token_untrusted qvl_core_trusted qvl_token_trusted qvl_core_servtd \
        qvl_include_dirs clean FORCE

all: qvl_core_untrusted qvl_token_untrusted qvl_core_trusted qvl_token_trusted

# --- Sources -------------------------------------------------------------------

LIB_SRCS    := $(sort $(wildcard $(ATT_LIB)/src/*.cpp) $(wildcard $(ATT_LIB)/src/*/*.cpp) \
                      $(wildcard $(ATT_LIB)/src/*/*/*.cpp) $(wildcard $(ATT_COMMONS)/src/Utils/*.cpp))
PARSER_SRCS := $(sort $(wildcard $(ATT_PARSERS)/src/*.cpp) $(wildcard $(ATT_PARSERS)/src/*/*.cpp))
CORE_SRCS   := $(CORE_DIR)/qve_logic.cpp $(CORE_DIR)/qvl_core.cpp $(CORE_DIR)/qvl_utils.cpp
SERVTD_SRCS := $(CORE_SRCS) $(CORE_DIR)/qvl_core_servtd.cpp
TOKEN_SRCS  := $(TOKEN_DIR)/qvl_token.cpp $(TOKEN_DIR)/qvl_token_utils.cpp
EC_KEY_SRC  := $(TOKEN_DIR)/ec_key.cpp

objs = $(patsubst $(QVL_ROOT)/%.cpp,$(OBJ_DIR)/$(1)/%.o,$(2))

# --- Include paths -------------------------------------------------------------

JWT_CPP_DIR := $(ENGINE_DIR)/ThirdParty/jwt-cpp
ifeq ($(origin JWT_CPP_INC_PATH),undefined)
JWT_CPP_INC_PATH := $(OUT_DIR)/jwt-cpp/include
JWT_CPP_DEP      := $(JWT_CPP_INC_PATH)/jwt-cpp/jwt.h
endif

# GEN_DIR before AttestationLibrary/src, where a CMake build leaves its own, possibly stale, Version/Version.h.
LIB_INC    := -I$(ATT_COMMONS)/include -I$(ATT_COMMONS)/include/Utils -I$(ATT_LIB)/include -I$(GEN_DIR) \
              -I$(ATT_LIB)/src -I$(ATT_PARSERS)/include -I$(ENGINE_DIR)/ThirdParty/rapidjson/include
PARSER_INC := -I$(ATT_COMMONS)/include -I$(ATT_COMMONS)/include/Utils -I$(ENGINE_DIR) -I$(ATT_PARSERS)/include \
              -I$(ATT_PARSERS)/src -I$(ATT_LIB)/include -isystem$(ENGINE_DIR)/ThirdParty/rapidjson/include
CORE_INC   := -I$(CORE_DIR) -I$(CORE_DIR)/include -I$(TOKEN_DIR) -I$(TOKEN_DIR)/include
JWT_INC    := -isystem$(JWT_CPP_INC_PATH)

VERSION_H       := $(GEN_DIR)/Version/Version.h
ATT_LIB_VERSION := $(shell sed -n 's/^set(VERSION "\(.*\)")$$/\1/p' $(ATT_LIB)/CMakeLists.txt)

# QvlCore's and QvlToken's public headers, and the engine API header qvl_core.h uses.
INCLUDE_DIRS := $(CORE_DIR)/include $(TOKEN_DIR)/include $(ATT_LIB)/include

# --- Default flags, for a standalone build --------------------------------------

DEBUG               ?= 0
SGX_SDK             ?= /opt/intel/sgxsdk
SGXSSL_PACKAGE_PATH ?= /opt/intel/sgxssl
OPENSSL_INCLUDE_DIR ?=

ifeq ($(DEBUG),1)
DEFAULT_OPT_FLAGS := -O0 -ggdb -DDEBUG -UNDEBUG
else
DEFAULT_OPT_FLAGS := -O2 -D_FORTIFY_SOURCE=2 -UDEBUG -DNDEBUG
endif
# CET instrumentation (-fcf-protection) and the LVI mitigation in MITIGATION_CFLAGS don't mix.
DEFAULT_CXXFLAGS := -m64 $(DEFAULT_OPT_FLAGS) -std=c++17 -ffunction-sections -fdata-sections \
                    -fstack-protector-strong -fstack-clash-protection $(if $(MITIGATION_CFLAGS),,-fcf-protection) \
                    -D_GLIBCXX_ASSERTIONS -Wall -Wextra -Wnon-virtual-dtor
DEFAULT_ENCLAVE_CXXFLAGS := -ffreestanding -nostdinc -nostdinc++ -fvisibility=hidden -fno-strict-overflow \
                            -fno-delete-null-pointer-checks $(MITIGATION_CFLAGS) \
                            -DSGX_TRUSTED -DSGX_JWT -DPICOJSON_USE_LOCALE=0

SERVTD_SDK_SRC = $(or $(SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH),$(error qvl_core_servtd needs \
                 SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH, the SGX SDK source tree built for servtd_attest))

qvl_core_untrusted qvl_token_untrusted: SGX_COMMON_CXXFLAGS ?= $(DEFAULT_CXXFLAGS) -g -fPIC -USGX_TRUSTED

qvl_core_trusted qvl_token_trusted qvl_core_servtd: SGX_COMMON_CXXFLAGS ?= $(DEFAULT_CXXFLAGS)
qvl_core_trusted qvl_token_trusted: ENCLAVE_CXXFLAGS ?= $(DEFAULT_ENCLAVE_CXXFLAGS) -fpie -fpic
qvl_core_servtd: ENCLAVE_CXXFLAGS ?= $(DEFAULT_ENCLAVE_CXXFLAGS) -fPIC

# Include paths of the Intel(R) SGX SDK and of OpenSSL or Intel(R) SGX SSL, per flavour.
# A consumer passes the locations.
untrusted_SDK_INC = -I$(SGX_SDK)/include $(if $(OPENSSL_INCLUDE_DIR),-I$(OPENSSL_INCLUDE_DIR))
trusted_SDK_INC   = -I$(SGX_SDK)/include -I$(SGX_SDK)/include/tlibc -I$(SGX_SDK)/include/libcxx \
                    -isystem$(SGXSSL_PACKAGE_PATH)/include
servtd_SDK_INC    = -I$(SERVTD_SDK_SRC)/common/inc -I$(SERVTD_SDK_SRC)/common/inc/tlibc \
                    -I$(SERVTD_SDK_SRC)/sdk/tlibcxx/include -isystem$(SGXSSL_PACKAGE_PATH)/include

# --- Objects -------------------------------------------------------------------

untrusted_FLAGS = $(SGX_COMMON_CXXFLAGS)
trusted_FLAGS   = $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS)
servtd_FLAGS    = -DSERVTD_ATTEST $(SGX_COMMON_CXXFLAGS) $(ENCLAVE_CXXFLAGS)

U_LIB_OBJS    := $(call objs,untrusted,$(LIB_SRCS))
U_PARSER_OBJS := $(call objs,untrusted,$(PARSER_SRCS))
U_CORE_OBJS   := $(call objs,untrusted,$(CORE_SRCS))
U_TOKEN_OBJS  := $(call objs,untrusted,$(TOKEN_SRCS))

T_LIB_OBJS    := $(call objs,trusted,$(LIB_SRCS))
T_PARSER_OBJS := $(call objs,trusted,$(PARSER_SRCS))
T_CORE_OBJS   := $(call objs,trusted,$(CORE_SRCS))
T_TOKEN_OBJS  := $(call objs,trusted,$(TOKEN_SRCS))
T_EC_KEY_OBJ  := $(call objs,trusted,$(EC_KEY_SRC))

S_LIB_OBJS    := $(call objs,servtd,$(LIB_SRCS))
S_PARSER_OBJS := $(call objs,servtd,$(PARSER_SRCS))
S_CORE_OBJS   := $(call objs,servtd,$(SERVTD_SRCS))

$(U_LIB_OBJS):    OBJ_CXXFLAGS = $(untrusted_FLAGS) $(untrusted_SDK_INC) $(LIB_INC)
$(U_PARSER_OBJS): OBJ_CXXFLAGS = $(untrusted_FLAGS) $(untrusted_SDK_INC) $(PARSER_INC)
$(U_CORE_OBJS):   OBJ_CXXFLAGS = $(untrusted_FLAGS) $(untrusted_SDK_INC) $(CORE_INC) $(LIB_INC)
$(U_TOKEN_OBJS):  OBJ_CXXFLAGS = $(untrusted_FLAGS) $(untrusted_SDK_INC) $(CORE_INC) $(LIB_INC) $(JWT_INC)

$(T_LIB_OBJS):    OBJ_CXXFLAGS = $(trusted_FLAGS) $(trusted_SDK_INC) $(LIB_INC)
$(T_PARSER_OBJS): OBJ_CXXFLAGS = $(trusted_FLAGS) $(trusted_SDK_INC) $(PARSER_INC)
$(T_CORE_OBJS):   OBJ_CXXFLAGS = $(trusted_FLAGS) $(trusted_SDK_INC) $(CORE_INC) $(LIB_INC) -I$(ENGINE_DIR)
$(T_TOKEN_OBJS):  OBJ_CXXFLAGS = $(trusted_FLAGS) $(trusted_SDK_INC) $(CORE_INC) $(LIB_INC) $(JWT_INC) -I$(ENGINE_DIR)
# Without SGX_COMMON_CXXFLAGS, as the QvE build has always compiled it.
$(T_EC_KEY_OBJ):  OBJ_CXXFLAGS = $(ENCLAVE_CXXFLAGS) $(trusted_SDK_INC) $(CORE_INC) $(LIB_INC) $(JWT_INC)

$(S_LIB_OBJS):    OBJ_CXXFLAGS = $(servtd_FLAGS) $(servtd_SDK_INC) $(LIB_INC)
$(S_PARSER_OBJS): OBJ_CXXFLAGS = $(servtd_FLAGS) $(servtd_SDK_INC) $(PARSER_INC)
$(S_CORE_OBJS):   OBJ_CXXFLAGS = $(servtd_FLAGS) $(servtd_SDK_INC) $(CORE_INC) $(LIB_INC) -I$(ENGINE_DIR)

$(U_TOKEN_OBJS) $(T_TOKEN_OBJS) $(T_EC_KEY_OBJ): | jwt_cpp_check

.PHONY: jwt_cpp_check
jwt_cpp_check: | $(JWT_CPP_DEP)
	@grep -qs SGX_JWT $(JWT_CPP_INC_PATH)/jwt-cpp/jwt.h || { echo "error: $(JWT_CPP_INC_PATH)/jwt-cpp/jwt.h" \
		"is missing or not patched with Src/ThirdParty/jwt-cpp-sgx.patch" >&2; exit 1; }

ALL_OBJS := $(U_LIB_OBJS) $(U_PARSER_OBJS) $(U_CORE_OBJS) $(U_TOKEN_OBJS) \
            $(T_LIB_OBJS) $(T_PARSER_OBJS) $(T_CORE_OBJS) $(T_TOKEN_OBJS) $(T_EC_KEY_OBJ) \
            $(S_LIB_OBJS) $(S_PARSER_OBJS) $(S_CORE_OBJS)
-include $(ALL_OBJS:.o=.d)

# Rewritten only when the flavour's compiler, flags or include paths change, which rebuilds its objects.
FLAGS_SIG = $(CXX) $($*_FLAGS) $($*_SDK_INC) $(JWT_CPP_INC_PATH) $(LIB_INC) $(PARSER_INC) $(CORE_INC)
$(addsuffix /.flags,$(addprefix $(OBJ_DIR)/,untrusted trusted servtd)): $(OBJ_DIR)/%/.flags: FORCE
	@mkdir -p $(@D)
	@printf '%s\n' '$(subst ','\'',$(FLAGS_SIG))' | cmp -s - $@ || printf '%s\n' '$(subst ','\'',$(FLAGS_SIG))' > $@

define compile_cxx
@mkdir -p $(@D)
@$(CXX) $(OBJ_CXXFLAGS) -MD -MP -c $< -o $@
@echo "CXX  <=  $<"
endef

$(OBJ_DIR)/untrusted/%.o: $(QVL_ROOT)/%.cpp $(OBJ_DIR)/untrusted/.flags | $(VERSION_H)
	$(compile_cxx)

$(OBJ_DIR)/trusted/%.o: $(QVL_ROOT)/%.cpp $(OBJ_DIR)/trusted/.flags | $(VERSION_H)
	$(compile_cxx)

$(OBJ_DIR)/servtd/%.o: $(QVL_ROOT)/%.cpp $(OBJ_DIR)/servtd/.flags | $(VERSION_H)
	$(compile_cxx)

# What AttestationLibrary/CMakeLists.txt generates with configure_file() in a CMake build.
$(VERSION_H): $(ATT_LIB)/templates/Version.h.in $(ATT_LIB)/CMakeLists.txt
	@mkdir -p $(@D)
	@sed 's/@VERSION@/$(ATT_LIB_VERSION)/' $< > $@
	@echo "GEN  =>  $@"

ifdef JWT_CPP_DEP
# Patched like Src/ThirdParty/CMakeLists.txt does, into a copy; the submodule stays pristine.
# The directories too: their timestamps change when a header is added or removed.
$(JWT_CPP_DEP): $(JWT_CPP_DIR)/include/jwt-cpp/jwt.h $(shell find $(JWT_CPP_DIR)/include 2>/dev/null) \
               $(ENGINE_DIR)/ThirdParty/jwt-cpp-sgx.patch
	@rm -rf $(OUT_DIR)/jwt-cpp
	@mkdir -p $(OUT_DIR)/jwt-cpp
	@cp -R $(JWT_CPP_DIR)/include $(OUT_DIR)/jwt-cpp/
	@patch -s -p1 -d $(OUT_DIR)/jwt-cpp -i $(ENGINE_DIR)/ThirdParty/jwt-cpp-sgx.patch
	@echo "GEN  =>  $(OUT_DIR)/jwt-cpp"

$(JWT_CPP_DIR)/include/jwt-cpp/jwt.h:
	$(error jwt-cpp submodule missing, run: git submodule update --init Src/ThirdParty/jwt-cpp)
endif

# --- Archives ------------------------------------------------------------------

U_CORE_LIB  := $(OUT_DIR)/libqvl_core_untrusted.a
U_TOKEN_LIB := $(OUT_DIR)/libqvl_token_untrusted.a
T_CORE_LIB  := $(OUT_DIR)/libqvl_core_trusted.a
T_TOKEN_LIB := $(OUT_DIR)/libqvl_token_trusted.a
S_CORE_LIB  := $(OUT_DIR)/libqvl_core_servtd.a

# Quick append rather than replace: JsonParser.o is in both AttestationLibrary and AttestationParsers.
define archive
@rm -f $@
@$(AR) qcsD $@ $^
@echo "AR   =>  $@"
endef

$(U_CORE_LIB): $(U_CORE_OBJS) $(U_LIB_OBJS) $(U_PARSER_OBJS)
	$(archive)

$(U_TOKEN_LIB): $(U_TOKEN_OBJS)
	$(archive)

$(T_CORE_LIB): $(T_CORE_OBJS) $(T_LIB_OBJS) $(T_PARSER_OBJS)
	$(archive)

$(T_TOKEN_LIB): $(T_TOKEN_OBJS) $(T_EC_KEY_OBJ)
	$(archive)

$(S_CORE_LIB): $(S_CORE_OBJS) $(S_LIB_OBJS) $(S_PARSER_OBJS)
	$(archive)

# --- Targets -------------------------------------------------------------------

qvl_core_untrusted: $(U_CORE_LIB)

qvl_token_untrusted: qvl_core_untrusted $(U_TOKEN_LIB)

qvl_core_trusted: $(T_CORE_LIB)

qvl_token_trusted: qvl_core_trusted $(T_TOKEN_LIB)

qvl_core_servtd: $(S_CORE_LIB)

qvl_include_dirs:
	@echo $(INCLUDE_DIRS)

clean:
	@rm -rf $(OBJ_DIR) $(GEN_DIR) $(OUT_DIR)/jwt-cpp $(U_CORE_LIB) $(U_TOKEN_LIB) $(T_CORE_LIB) $(T_TOKEN_LIB) $(S_CORE_LIB)
