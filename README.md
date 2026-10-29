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
The [`Makefile`](Makefile) at the repository root drives the CMake build of all three layers.

#### Engine

`make` builds the engine, its tests and the sample app; `make test` also runs the tests.
Libraries are written to `Src/Build/<BUILD_TYPE>/out/lib`, which `make libdir` prints.

#### QvlCore and QvlToken

Each component is built in an untrusted and a trusted flavour.
The two flavours use separate CMake build trees, so they can be built in parallel.

| Target | Builds |
| --- | --- |
| `make untrusted` | QvlCore and QvlToken, shared and static |
| `make trusted` | QvlCore and QvlToken, static, for linking into an enclave |
| `make qvl-core` / `make qvl-token` | One component of the untrusted flavour |
| `make qvl-core-trusted` / `make qvl-token-trusted` | One component of the trusted flavour |

Libraries are written to `<component>/Build/<BUILD_TYPE>/untrusted` and `<component>/Build/<BUILD_TYPE>/trusted`.
The engine libraries they link against go to `Src/Build/<BUILD_TYPE>/untrusted/lib` and `Src/Build/<BUILD_TYPE>/trusted/lib`.

The untrusted flavour needs the Intel&reg; SGX headers, from `libsgx-headers` or the SDK.
The trusted flavour needs the Intel&reg; SGX SDK and Intel&reg; SGX SSL.
Both flavours configure QvlToken, so they also need `patch` and the jwt-cpp submodule:

```bash
git submodule update --init Src/ThirdParty/jwt-cpp
```

#### Variables

| Variable | Description | Default |
| --- | --- | :---: |
| `BUILD_TYPE` | `Release` or `Debug` | `Release` |
| `BUILD_TESTS` | Build the engine's unit and integration tests; engine build only | `ON` |
| `BUILD_ATTESTATION_APP` | Build the sample app; engine build only | `ON` |
| `BUILD_LOGS` | Logging in the untrusted libraries | `OFF` |
| `BUILD_DOCS` | Doxygen documentation; needs doxygen | `OFF` |
| `WERROR` | `1` builds with `-Werror`; `0` keeps warnings as warnings, e.g. for a distribution build with a newer compiler | `1` |
| `SGX_SDK` | Intel&reg; SGX SDK installation. Untrusted builds also find `libsgx-headers` on the system include path | `/opt/intel/sgxsdk` |
| `SGX_OPENSSL` | Intel&reg; SGX SSL installation; trusted builds only | `/opt/intel/sgxssl` |

For example:

```bash
make -j SGX_SDK=/opt/intel/sgxsdk SGX_OPENSSL=/opt/intel/sgxssl untrusted trusted
```

QvlCore also has MSBuild projects for its trusted and untrusted flavours under [`qvl_core/win/`](qvl_core/win).

See [`Src/README.md`](Src/README.md) for the engine's CMake options, requirements, tests, code coverage and the Windows build.
