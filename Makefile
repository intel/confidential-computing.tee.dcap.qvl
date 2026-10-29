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
# QvlCore/QvlToken get one tree per flavour, so the two flavours can be built in parallel.
UNTRUSTED_BUILD_DIR ?= $(SRC_DIR)/cmake-build-$(BUILD_TYPE_LOWER)-untrusted
TRUSTED_BUILD_DIR   ?= $(SRC_DIR)/cmake-build-$(BUILD_TYPE_LOWER)-trusted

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

# WERROR=0: don't turn compiler warnings into errors (drops the blanket -Werror),
# e.g. for a distribution build with a newer compiler. Default 1 keeps the strict
# behavior. Forwarded to the WERROR option in Src/CMakeLists.txt. See README.md.
WERROR      ?= 1
ifneq ($(words $(WERROR))-$(filter-out 0 1,$(WERROR)),1-)
  $(error WERROR must be 0 or 1, got '$(WERROR)')
endif

CMAKE_ARGS := \
	-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
	-DWERROR=$(WERROR) \
	-DBUILD_QVL_CORE=$(BUILD_QVL_CORE) \
	-DBUILD_QVL_TOKEN=$(BUILD_QVL_TOKEN) \
	-DBUILD_ENCLAVE=$(BUILD_ENCLAVE) \
	-DBUILD_TESTS=$(BUILD_TESTS) \
	-DBUILD_ATTESTATION_APP=$(BUILD_ATTESTATION_APP) \
	-DBUILD_DOCS=$(BUILD_DOCS) \
	-DBUILD_LOGS=$(BUILD_LOGS)

# Only forwarded when set, so the CMake defaults stay authoritative otherwise.
SGX_ARGS :=
ifdef SGX_SDK
SGX_ARGS += -DSGX_SDK=$(SGX_SDK)
endif
ifdef SGX_OPENSSL
SGX_ARGS += -DSGX_OPENSSL=$(SGX_OPENSSL)
endif

CMAKE_EXTRA_ARGS ?=
CMAKE_ARGS += $(SGX_ARGS) $(CMAKE_EXTRA_ARGS)

# Each flavour tree is configured once with every component on, QvlToken included (so it
# needs the jwt-cpp submodule and patch), and every flavour target then builds from it.
# BUILD_LOGS and BUILD_DOCS still apply to the untrusted side: they change what the
# libraries contain or need extra tools. Enclaves support neither.
QVL_CORE_BUILD_ROOT  := qvl_core/Build
QVL_TOKEN_BUILD_ROOT := qvl_token/Build
FLAVOUR_CMAKE_ARGS := \
	-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
	-DWERROR=$(WERROR) \
	-DBUILD_QVL_CORE=ON \
	-DBUILD_QVL_TOKEN=ON \
	-DQVL_CORE_OUT_DIR=$(abspath $(QVL_CORE_BUILD_ROOT)/$(BUILD_TYPE)) \
	-DQVL_TOKEN_OUT_DIR=$(abspath $(QVL_TOKEN_BUILD_ROOT)/$(BUILD_TYPE)) \
	$(SGX_ARGS) $(CMAKE_EXTRA_ARGS)

.PHONY: all build configure install clean \
        configure-untrusted configure-trusted untrusted trusted \
        qvl-core qvl-token qvl-core-trusted qvl-token-trusted qvl-core-servtd-attest \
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

# Builds within one tree are chained, never concurrent: two cmake --build runs in one
# tree compile the same shared prerequisites at once and corrupt each other's output.
# Outputs: <component>/Build/$(BUILD_TYPE)/{untrusted,trusted}.
configure-untrusted:
	@cmake -S $(SRC_DIR) -B $(UNTRUSTED_BUILD_DIR) $(FLAVOUR_CMAKE_ARGS) -DBUILD_ENCLAVE=OFF \
		-DBUILD_TESTS=ON -DBUILD_ATTESTATION_APP=ON -DBUILD_DOCS=$(BUILD_DOCS) -DBUILD_LOGS=$(BUILD_LOGS) \
		-DQVL_OUT_DIR=$(abspath $(SRC_DIR)/Build/$(BUILD_TYPE)/untrusted)

configure-trusted:
	@cmake -S $(SRC_DIR) -B $(TRUSTED_BUILD_DIR) $(FLAVOUR_CMAKE_ARGS) -DBUILD_ENCLAVE=ON \
		-DBUILD_TESTS=OFF -DBUILD_ATTESTATION_APP=OFF -DBUILD_DOCS=OFF -DBUILD_LOGS=OFF \
		-DQVL_OUT_DIR=$(abspath $(SRC_DIR)/Build/$(BUILD_TYPE)/trusted)

qvl-core: configure-untrusted
	@cmake --build $(UNTRUSTED_BUILD_DIR) --target QvlCore QvlCoreStatic --parallel $(PARALLEL)

qvl-token: qvl-core
	@cmake --build $(UNTRUSTED_BUILD_DIR) --target QvlToken QvlTokenStatic --parallel $(PARALLEL)

qvl-core-trusted: configure-trusted
	@cmake --build $(TRUSTED_BUILD_DIR) --target QvlCoreStaticEnclave --parallel $(PARALLEL)

qvl-token-trusted: qvl-core-trusted
	@cmake --build $(TRUSTED_BUILD_DIR) --target QvlTokenStaticEnclave --parallel $(PARALLEL)

# Service TD flavour of QvlCore, used instead of qvl-core-trusted; shares the trusted tree.
qvl-core-servtd-attest: qvl-token-trusted
	@cmake --build $(TRUSTED_BUILD_DIR) --target QvlCoreStaticServtdAttest --parallel $(PARALLEL)

untrusted: qvl-token

trusted: qvl-token-trusted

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
	@rm -rf $(BUILD_DIR) $(UNTRUSTED_BUILD_DIR) $(TRUSTED_BUILD_DIR) $(SRC_DIR)/Build $(SRC_DIR)/cmake-build-debug* $(SRC_DIR)/cmake-build-release* \
		$(QVL_CORE_BUILD_ROOT) $(QVL_TOKEN_BUILD_ROOT)
