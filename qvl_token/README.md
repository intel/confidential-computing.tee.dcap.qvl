# QvlToken (`qvl_token/`)

QvlToken is the attestation token pathway of QVL: it verifies a quote with [QvlCore](../qvl_core/README.md) and returns the result as a Quote Verification Result Token (QVT), a JSON Web Token (JWT).
It is layer L3 of this repository and the input of appraisal, where a [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal) policy evaluation decides whether the result is acceptable.
See the [repository README](../README.md) for the overall layout, the dependencies and the build interface.

QvlToken is Linux only and has no Service TD flavour.

## How it works

1. The caller passes the quote, its collateral, the root public key it trusts, the verification time, and optionally user data and a freshness nonce.
2. If user data is given, its SHA-384 hash must match the report data in the quote.
3. QvlToken runs the same verification as `qvl_core_verify_quote` and encodes the result, the supplemental data and the collateral as JSON.
4. It returns the JSON as the `qvl_result` claim of a JWT, in a buffer it allocates.

<details><summary>Layout of the <code>qvl_result</code> claim</summary>

The `qvl_result` claim is a string holding a serialized JSON object, which itself has a `qvl_result` array.
The array holds one entry per verified element: the platform TCB, plus the enclave identity for an Intel&reg; SGX quote, or the Quoting Enclave identity and the TD identity for an Intel&reg; TDX quote.
Each of these entries carries an `environment` (the entry's class ID and description, from [`qvl_common_defs.h`](../qvl_core/include/qvl_common_defs.h)), a `measurement` (such as the TCB status, TCB date and advisory IDs) and an `audit` section (the request ID, the verification date and, if given, the caller's nonce as `caller_nonce`).
The array also holds objects without these sections: the SHA-384 hash of the quote (`quote_hash`, `algo`) and, if given, the `user_data`.

</details>

How the token is signed depends on the flavour:

- trusted: signed with ES384 by a P-384 key generated for each token, whose public key is carried as a JWK in the `jwk` header; on request, the QvE also returns an Intel&reg; SGX report of its own over the token;
- untrusted: not signed (`alg` is `none`).

The token and the API that returns it, `tee_verify_quote_qvt`, are described in the [Intel&reg; DCAP Appraisal Engine Developer Guide](https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_DCAP_Appraisal_Engine_Developer_Guide_for_Linux.pdf).

## What is in here

- `qvl_token.cpp` - the public entrypoint, the JSON entries and the JWT.
- `qvl_token_utils.cpp` - encoding helpers.
- `ec_key.cpp` - generation of the per-token P-384 key and its JWK, used by the trusted flavour.
- `qvl_token_internal.h`, `qvl_token_utils.h`, `ec_key.h` - internal headers.
- `test/` - the unit tests.

## Public interface

The public header is [`include/qvl_token.h`](include/qvl_token.h), which declares the verification entrypoint that returns a QVT.
Consumers such as Intel&reg; DCAP compile against this header and those of [QvlCore](../qvl_core/README.md#public-interface) only, so a change under `include/` is a change of the consumer-facing interface.
If FIPS compliance is required, the caller loads the OpenSSL FIPS provider; QvlToken does not.

## Flavours

| Flavour | CMake target | Make interface archive | Notes |
| --- | --- | --- | --- |
| Untrusted | `QvlToken`, `QvlTokenStatic` | `libqvl_token_untrusted.a` | Host libraries; unsigned token |
| Trusted | `QvlTokenStaticEnclave` | `libqvl_token_trusted.a` | Enclaves; compiled with `SGX_TRUSTED`; signed token |

Each archive is linked together with the QvlCore archive of the same flavour; see the [build interface](../README.md#build).
CMake builds QvlToken when `BUILD_QVL_TOKEN` is on, which also turns on `BUILD_QVL_CORE`, and the trusted target when `BUILD_ENCLAVE` is on as well; see [`Src/README.md`](../Src/README.md).
QvlToken uses [jwt-cpp](https://github.com/Thalhammer/jwt-cpp), which the build patches with [`jwt-cpp-sgx.patch`](../Src/ThirdParty/jwt-cpp-sgx.patch); see [Build prerequisites](../README.md#build-prerequisites).

## Tests

`QvlToken_UT`, in [`test/`](test), uses GoogleTest and builds with `BUILD_TESTS` and `BUILD_QVL_TOKEN`, for example `./runUT -DBUILD_QVL_TOKEN=ON` in `Src`.

## Consumers

- The [Quote Verification Enclave (QvE)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/ae/QvE) of [Intel&reg; DCAP](https://github.com/intel/confidential-computing.tee.dcap) links the trusted flavour and returns the signed token.
- The DCAP quote verification library `libsgx_dcap_quoteverify`, through [`qvl_wrapper`](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/verification/qvl_wrapper), links the untrusted flavour; its `tee_verify_quote_qvt` returns the token from either flavour, depending on whether the verification runs in the QvE.
- The [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal), reached through DCAP's [`appraisal`](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/appraisal) components, takes the token and evaluates its `qvl_result` against appraisal policies; the [Quote Appraisal Sample](https://github.com/intel/confidential-computing.tee.dcap/tree/main/SampleCode/QuoteAppraisalSample) shows the flow end to end.
