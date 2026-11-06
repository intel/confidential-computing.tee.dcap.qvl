Intel&reg; Data Center Attestation Primitives:<br> Quote Verification Library (Intel&reg; DCAP QVL)
================================================================================

Introduction
-------
The Quote Verification Library verifies Intel&reg; Software Guard Extensions (Intel&reg; SGX) and Intel&reg; Trust Domain Extensions (Intel&reg; TDX) *quotes* against Intel-issued collateral, and reports the resulting TCB status.

QVL does not fetch collateral and does not depend on a particular host runtime.
The caller passes in the PCK certificate chain, revocation lists, TCB information and the Quoting Enclave identity.
Only the engine API accepts a call without the Quoting Enclave identity; QvlCore and QvlToken require it, with its issuer chain.
The same sources build both an untrusted host library and the trusted library linked into the [Quote Verification Enclave (QvE)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/ae/QvE).

> [!NOTE]
> ### :jigsaw: QvlCore and QvlToken now live here
>
> Starting with release 1.28, the _QvlCore_ and _QvlToken_ sources are part of this repository, which [:octocat: confidential-computing.tee.dcap](https://github.com/intel/confidential-computing.tee.dcap) consumes as its `QuoteVerification/QVL` submodule.[^moved]
> Up to release 1.27, this code was part of the Quote Verification Enclave sources, [`qve.cpp`](https://github.com/intel/confidential-computing.tee.dcap/blob/DCAP_1.27/ae/QvE/qve/qve.cpp) and [`qve_logic.cpp`](https://github.com/intel/confidential-computing.tee.dcap/blob/DCAP_1.27/ae/QvE/qve/qve_logic.cpp).
> Its history came along, so `git log --follow` and `git blame` reach back past the move.

[^moved]: Only the location of the sources changed; the packages, installers and download locations of Intel&reg; DCAP are not affected.

**Related Projects**

[Intel&reg; DCAP](https://github.com/intel/confidential-computing.tee.dcap) builds these sources into the [Quote Verification Enclave (QvE)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/ae/QvE) (`libsgx_qve.signed.so`) and into the untrusted quote verification library (`libsgx_dcap_quoteverify.so`).
Collateral is retrieved by the DCAP [Quote Provider Library (QPL)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteGeneration/qpl), typically from a [Provisioning Certificate Caching Service (PCCS)](https://github.com/intel/confidential-computing.tee.dcap.pccs).
The [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal) evaluates the verification result against appraisal policies.

Layout
-------
Three layers (L1, L2, L3), lowest first:

| Layer | Directory | Contents |
| :---: | --- | --- |
| L1 | [`Src/`](Src) &nbsp;🔗&nbsp; [`qvl_engine/`](qvl_engine) | Verification engine: attestation library, collateral parsers, sample app |
| L2 | [`qvl_core/`](qvl_core) | QvlCore: the quote verification API, without the attestation token pathway |
| L3 | [`qvl_token/`](qvl_token) | QvlToken: the attestation token pathway, layered on QvlCore |

QvlCore and QvlToken expose C linkage and avoid C++ constructs in their public headers, so they can be included from C and C++ alike.
Their public headers are in `qvl_core/include` and `qvl_token/include`; the headers next to the sources are internal.

> [!IMPORTANT]
> The engine's sources are temporarily kept in `Src/` to preserve source layout compatibility with existing callers.
> A `qvl_engine` symlink to `Src/` is provided, so callers can move to the new layout already.[^symlink]
> In a future release, `Src/` will be renamed to `qvl_engine/`.

[^symlink]: On Windows, Git checks the symlink out as a link only with `core.symlinks` enabled and Developer Mode on; otherwise it appears as a plain file containing `Src`.

Dependencies
-------
* OpenSSL, or [Intel&reg; SGX SSL](https://github.com/intel/intel-sgx-ssl) for trusted builds
* [RapidJSON](https://github.com/Tencent/rapidjson) - JSON parsing and emission
* [jwt-cpp](https://github.com/Thalhammer/jwt-cpp) - JWT handling, QvlToken only; a submodule, patched at build time with `patch`
* [Intel&reg; SGX SDK](https://github.com/intel/confidential-computing.sgx.sdk) - trusted builds; untrusted builds need only its headers, also shipped as `libsgx-headers`

Build
-------
The [`Makefile`](Makefile) at the repository root is the build interface for consumers such as Intel&reg; DCAP.
It builds each component in the flavour the consumer links it into, as a static archive:

| Target | Archive | Contains | Linked into |
| --- | --- | --- | --- |
| `qvl_core_untrusted` | `libqvl_core_untrusted.a` | QvlCore and the engine | A host library, such as `libsgx_dcap_quoteverify.so` |
| `qvl_core_trusted` | `libqvl_core_trusted.a` | QvlCore and the engine | An enclave, such as the QvE |
| `qvl_core_servtd` | `libqvl_core_servtd.a` | QvlCore with its Service TD part, and the engine | The Service TD attestation library (`libservtd_attest.a`) |
| `qvl_token_untrusted` | `libqvl_token_untrusted.a` | QvlToken only | A host library, together with `libqvl_core_untrusted.a` |
| `qvl_token_trusted` | `libqvl_token_trusted.a` | QvlToken only | An enclave, together with `libqvl_core_trusted.a` |

No engine library is linked separately.
QvlToken builds on QvlCore: a `qvl_token_*` target also builds the `qvl_core_*` archive of its flavour, and on the link line the QvlToken archive goes first.
`make` with no target builds the untrusted and trusted flavours.
`make -s --no-print-directory qvl_include_dirs` prints the public include directories: `qvl_core/include`, `qvl_token/include` and the engine API directory `qvl_core.h` uses.

#### Build prerequisites

1. Untrusted flavour: the Intel&reg; SGX headers, from the SDK or `libsgx-headers`, and OpenSSL.
2. Trusted flavour: the Intel&reg; SGX SDK and Intel&reg; SGX SSL.
3. Service TD flavour: the Intel&reg; SGX SDK source tree, built with `make servtd_attest`, and Intel&reg; SGX SSL built for the Service TD.
4. QvlToken: `patch` and the jwt-cpp submodule, unless `JWT_CPP_INC_PATH` points at an already patched copy. The build stops if the jwt-cpp headers it uses are not patched.

   ```bash
   git submodule update --init Src/ThirdParty/jwt-cpp
   ```

#### Variables

A consumer passes its own compiler flags and where the Intel&reg; SGX SDK and OpenSSL or Intel&reg; SGX SSL are.
QVL derives the include paths from those locations, adds its own, and `-DSERVTD_ATTEST` for the Service TD flavour.
The flags apply to whichever flavour is built, so build one flavour per `make` call when passing them.
Without them, each flavour uses defaults that are enough for a standalone build.

| Variable | Description | Default |
| --- | --- | :---: |
| `OUT_DIR` | Where the archives go; objects go to `$(OUT_DIR)/obj/<flavour>` | `Build` |
| `SGX_COMMON_CXXFLAGS` | Compiler flags for every flavour | Per flavour |
| `ENCLAVE_CXXFLAGS` | Additional compiler flags for the trusted and Service TD flavours | Per flavour |
| `JWT_CPP_INC_PATH` | jwt-cpp `include` directory, already patched with [`jwt-cpp-sgx.patch`](Src/ThirdParty/jwt-cpp-sgx.patch) | A patched copy in `OUT_DIR` |
| `DEBUG` | `1` for an unoptimized debug build; default flags only | `0` |
| `MITIGATION_CFLAGS` | LVI mitigation flags for the trusted and Service TD flavours; default flags only | Empty |
| `SGX_SDK` | Intel&reg; SGX SDK installation, or the `libsgx-headers` prefix for the untrusted flavour | `/opt/intel/sgxsdk` |
| `OPENSSL_INCLUDE_DIR` | OpenSSL include directory for the untrusted flavour | The compiler's |
| `SGXSSL_PACKAGE_PATH` | Intel&reg; SGX SSL package, for the trusted and Service TD flavours | `/opt/intel/sgxssl` |
| `SERVTD_ATTEST_LINUX_TRUNK_ROOT_PATH` | Intel&reg; SGX SDK source tree, for the Service TD flavour | None |

For example, a standalone build:

```bash
make -j SGX_SDK=/opt/intel/sgxsdk SGXSSL_PACKAGE_PATH=/opt/intel/sgxssl
```

QvlCore also has MSBuild projects for its trusted and untrusted flavours under [`qvl_core/win/`](qvl_core/win).

The unit tests of QvlCore and QvlToken, in `qvl_core/test` and `qvl_token/test`, build with the engine's CMake build as `QvlCore_UT` and `QvlToken_UT` when `BUILD_TESTS` is on together with `BUILD_QVL_CORE` and `BUILD_QVL_TOKEN`, for example `./runUT -DBUILD_QVL_TOKEN=ON` in `Src`.
On Windows, QvlCore's tests build from [`qvl_core/win/QvlCore_test`](qvl_core/win/QvlCore_test).

See [`Src/README.md`](Src/README.md) for the engine's CMake options, requirements, tests, code coverage and the Windows build.
