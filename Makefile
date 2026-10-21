#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

# Passthrough from Make to QVL's CMake build.
#
# Consumers (DCAP among them) drive the build through these targets rather than
# globbing Src/ and compiling QVL's sources with their own rules. The layered
# components are off by default, so a bare `make` here builds stock QVL exactly
# as `Src/release` always did.

BUILD_TYPE ?= Release
BUILD_TYPE_LOWER := $(shell echo $(BUILD_TYPE) | tr '[:upper:]' '[:lower:]')

SRC_DIR   := Src
BUILD_DIR ?= $(SRC_DIR)/cmake-build-$(BUILD_TYPE_LOWER)

# Where CMake drops the archives and shared objects. Src/CMakeLists.txt derives
# this from its own source dir, so it is fixed relative to Src/, not BUILD_DIR.
OUT_LIB_DIR := $(SRC_DIR)/Build/$(BUILD_TYPE)/out/lib
DIST_DIR    := $(SRC_DIR)/Build/$(BUILD_TYPE)/dist

PARALLEL ?= $(shell nproc 2>/dev/null || echo 4)

# Defaults chosen so the stock build is unchanged: the layered components and the
# enclave flavour are opt-in, everything else keeps the value Src/CMakeLists.txt
# and Src/release already use. Consumers that want a lean build (DCAP does) pass
# BUILD_TESTS=OFF BUILD_ATTESTATION_APP=OFF explicitly.
BUILD_QVL_CORE        ?= OFF
BUILD_QVL_TOKEN       ?= OFF
BUILD_ENCLAVE         ?= OFF
BUILD_TESTS           ?= ON
BUILD_ATTESTATION_APP ?= ON
BUILD_DOCS            ?= OFF
BUILD_LOGS            ?= OFF

CMAKE_ARGS := \
	-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
	-DBUILD_QVL_CORE=$(BUILD_QVL_CORE) \
	-DBUILD_QVL_TOKEN=$(BUILD_QVL_TOKEN) \
	-DBUILD_ENCLAVE=$(BUILD_ENCLAVE) \
	-DBUILD_TESTS=$(BUILD_TESTS) \
	-DBUILD_ATTESTATION_APP=$(BUILD_ATTESTATION_APP) \
	-DBUILD_DOCS=$(BUILD_DOCS) \
	-DBUILD_LOGS=$(BUILD_LOGS)

# Only forwarded when set, so the CMake defaults stay authoritative otherwise.
ifdef SGX_SDK
CMAKE_ARGS += -DSGX_SDK=$(SGX_SDK)
endif
ifdef SGX_OPENSSL
CMAKE_ARGS += -DSGX_OPENSSL=$(SGX_OPENSSL)
endif

CMAKE_EXTRA_ARGS ?=
CMAKE_ARGS += $(CMAKE_EXTRA_ARGS)

.PHONY: all build configure install clean \
        qvl-core qvl-token qvl-core-enclave qvl-token-enclave \
        attestation-library attestation-parsers test libdir

all: build

# Re-run every time: the option values are Make variables, so a stale cache would
# silently keep the previous configuration.
configure:
	@cmake -S $(SRC_DIR) -B $(BUILD_DIR) $(CMAKE_ARGS)

build: configure
	@cmake --build $(BUILD_DIR) --parallel $(PARALLEL)

install: build
	@cmake --install $(BUILD_DIR) $(if $(PREFIX),--prefix $(PREFIX))

# Component targets. Each builds the static and shared flavour; the enclave
# flavours are separate because they only exist when BUILD_ENCLAVE is on.
qvl-core: configure
	@cmake --build $(BUILD_DIR) --target QvlCore QvlCoreStatic --parallel $(PARALLEL)

qvl-token: configure
	@cmake --build $(BUILD_DIR) --target QvlToken QvlTokenStatic --parallel $(PARALLEL)

qvl-core-enclave: configure
	@cmake --build $(BUILD_DIR) --target QvlCoreStaticEnclave --parallel $(PARALLEL)

qvl-token-enclave: configure
	@cmake --build $(BUILD_DIR) --target QvlTokenStaticEnclave --parallel $(PARALLEL)

attestation-library: configure
	@cmake --build $(BUILD_DIR) --target AttestationLibrary AttestationLibraryStatic --parallel $(PARALLEL)

attestation-parsers: configure
	@cmake --build $(BUILD_DIR) --target AttestationParsers AttestationParsersStatic --parallel $(PARALLEL)

test: configure
	@cmake --build $(BUILD_DIR) --parallel $(PARALLEL)
	@ctest --test-dir $(BUILD_DIR) --output-on-failure

# So a consumer's Makefile can locate the artefacts without hardcoding the layout.
libdir:
	@echo $(abspath $(OUT_LIB_DIR))

clean:
	@rm -rf $(BUILD_DIR) $(SRC_DIR)/Build $(SRC_DIR)/cmake-build-debug $(SRC_DIR)/cmake-build-release
