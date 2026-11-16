# QvlCore (`qvl_core/`)

QvlCore is the quote verification API of QVL: it verifies an Intel&reg; SGX or Intel&reg; TDX quote against caller-supplied collateral and reports the result, the collateral expiration status and the supplemental data.
It is layer L2 of this repository, on top of the [engine](../Src/README.md) and below [QvlToken](../qvl_token/README.md), which adds the attestation token pathway.
See the [repository README](../README.md) for the overall layout, the dependencies and the build interface.

## How it works

1. The caller passes the quote, its collateral (PCK certificate chain, revocation lists, TCB information, and the Quoting Enclave identity with its issuer chain) and the root public key it trusts.
2. QvlCore has the engine parse the quote and the collateral, verify the certificate chains and signatures up to that root key, and match the platform and Quoting Enclave against the TCB levels.
3. It returns a `sgx_ql_qv_result_t` verdict and, on request, the supplemental data, including the TCB status details, collateral dates, advisory IDs and platform identifiers.

QvlCore pins no trust anchor: the root public key is a required parameter, because everything else is checked against it.
The collateral comes from the [Intel&reg; Provisioning Certification Service (PCS)](https://api.portal.trustedservices.intel.com/), directly or through a caching service.

## What is in here

- `qvl_core.cpp` - the public entrypoints and the supplemental data.
- `qve_logic.cpp` - collateral dates and TCB level matching, which feed the result and the supplemental data.
- `qvl_core_servtd.cpp` - the Service TD entrypoint: it verifies a TDX quote and fills the result structure declared in [`qvl_core_servtd.h`](include/qvl_core_servtd.h); built only in the [Service TD flavour](#flavours).
- `qvl_utils.cpp` - helpers shared with QvlToken.
- `qvl_core_internal.h`, `qve_logic.h`, `qvl_utils.h`, `qvl_verify_details.h`, `qvl_compat_mem_s.h` - internal headers; QvlToken uses some of them, nothing outside QVL may.
- `test/` - the unit tests, with mocks of the engine objects.

## Public interface

The public headers are in [`include/`](include):

| Header | Contents |
| --- | --- |
| [`qvl_core.h`](include/qvl_core.h) | Quote and collateral verification, the supplemental data queries, and TCB and platform helpers; it includes the engine API header `SgxEcdsaAttestation/QuoteVerification.h` and common attestation types from the Intel&reg; SGX SDK headers |
| [`qvl_core_servtd.h`](include/qvl_core_servtd.h) | The Service TD entrypoint and the result structure it fills; Service TD flavour only, used on top of `qvl_core.h` |
| [`qvl_common_defs.h`](include/qvl_common_defs.h) | Definitions shared by QvlCore, QvlToken and their callers, such as the evidence and report types |
| [`qvl_intel_root_pub_key.h`](include/qvl_intel_root_pub_key.h) | Intel&reg; SGX Root CA public keys a caller can anchor on |

Consumers such as Intel&reg; DCAP compile against these headers only, so a change under `include/` is a change of the consumer-facing interface; the Service TD result structure is also read by offset by Service TD callers.

## Flavours

| Flavour | CMake target | Make interface archive | Notes |
| --- | --- | --- | --- |
| Untrusted | `QvlCore`, `QvlCoreStatic` | `libqvl_core_untrusted.a` | Host libraries |
| Trusted | `QvlCoreStaticEnclave` | `libqvl_core_trusted.a` | Enclaves; compiled with `SGX_TRUSTED` against Intel&reg; SGX SSL |
| Service TD | `QvlCoreStaticServtdAttest` | `libqvl_core_servtd.a` | Adds `qvl_core_servtd.cpp`; compiled with `SGX_TRUSTED` and `SERVTD_ATTEST` |

CMake builds QvlCore when `BUILD_QVL_CORE` is on, and the trusted and Service TD targets when `BUILD_ENCLAVE` is on as well; see [`Src/README.md`](../Src/README.md).
The [Make interface](../README.md#build) builds the same sources into the archives the consumers link.
QvlCore also builds on Windows, from the Visual Studio projects in [`win/`](win).

## Tests

`QvlCore_UT`, in [`test/`](test), uses GoogleTest and GoogleMock and builds on Linux with `BUILD_TESTS` and `BUILD_QVL_CORE`, for example `./runUT -DBUILD_QVL_CORE=ON` in `Src`.
On Windows, the tests build from [`win/QvlCore_test`](win/QvlCore_test).

## Consumers

[Intel&reg; DCAP](https://github.com/intel/confidential-computing.tee.dcap) builds QvlCore through the Make interface, from its [`QuoteVerification/verification/QVL`](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/verification) submodule:

- the [Quote Verification Enclave (QvE)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/ae/QvE) links the trusted flavour;
- the untrusted quote verification library `libsgx_dcap_quoteverify`, through [`qvl_wrapper`](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/verification/qvl_wrapper), links the untrusted flavour; bindings built on that library, such as the [Rust crate](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/dcap_quoteverify/sgx-dcap-quoteverify-rs), reach QvlCore through it;
- the [Service TD attestation library](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/servtd) `libservtd_attest.a` links the Service TD flavour; it is used, for example, by [MigTD](https://github.com/intel/MigTD).

QvlCore's verification result is also what [QvlToken](../qvl_token/README.md) encodes for appraisal.
