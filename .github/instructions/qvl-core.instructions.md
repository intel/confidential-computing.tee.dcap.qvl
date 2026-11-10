---
description: "Guidance for QvlCore (qvl_core/): the quote verification API, its verdict and supplemental data, and its trusted and Service TD flavours."
applyTo: "qvl_core/**/*.{c,cc,cpp,cxx,h,hpp}"
---
# QvlCore guidance (L2, `qvl_core`)

QvlCore is the quote verification API that Intel® DCAP's consumers call: the QvE, the host library `libsgx_dcap_quoteverify` and the Service TD attestation library.
[`qvl_core/README.md`](../../qvl_core/README.md) describes what it does, its public interface, flavours and consumers; this file adds what a reviewer should check.

## Inputs cross a trust boundary

- The collateral arrives as a structure of caller-supplied pointers and sizes.
  Validate each pointer and size pair, and don't assume that string collateral is terminated where its size says.
- In the trusted flavour the original caller is the untrusted host; the enclave's entry points, in DCAP, are responsible for copying the inputs into the enclave, and QvlCore must still validate everything it reads.
- Use bounded copies sized from both the destination and the source; a size taken from the input never bounds a copy on its own.

## Byte layouts shared with other code

- QvlCore and QvlToken read quote bytes through the Intel® SGX SDK's packed quote and report structures, by cast and `offsetof`.
  Check the quote's size, version and body type before any such access, and take each offset from the structure that matches the declared type.
- The engine serializes its collateral information into a byte buffer that QvlCore deserializes, field by field, into a packed structure of its own.
  The engine's serializer and QvlCore's structure and deserializer are one layout on two sides of the engine's C API, with an id and version at its head: they change together, field order and sizes included, and the buffer size stays checked on both sides.
- The rules for packing, fixed-size fields and SDK-owned types in [public-headers.instructions.md](public-headers.instructions.md#layout-and-packing) apply to these internal layouts too.

## The root key is the caller's choice

QvlCore pins no trust anchor: the root public key is a required parameter.
Don't introduce a default, a fallback or an implicit preference between the keys `qvl_intel_root_pub_key.h` offers; in particular, a pre-production key must never become acceptable without the caller asking for it.

## The verdict is the product

- The verification result, the collateral expiration status and the supplemental data are what every DCAP caller sees, and their meaning is specified in the quote verification API documents linked under [Documentation](../../README.md#documentation).
  A change to how they are derived is a behaviour change for all consumers; expect the PR to say so and to test it.
- The supplemental data layout comes from the Intel® SGX SDK headers; see [public-headers.instructions.md](public-headers.instructions.md) before changing what is written there.
- QvlToken encodes the same result, so a change here usually changes the token as well; check that its tests still assert the right thing.

## Flavour-specific code

- The Service TD entry point and the code under `SERVTD_ATTEST` compile only into the Service TD flavour, which nothing in this repository links or runs.
  Review it with extra care, and keep the layout it fills fixed.
- Shared files carry `SGX_TRUSTED` and `SERVTD_ATTEST` branches; a change in one branch usually needs a matching look at the others.
- The internal headers next to the sources are shared with QvlToken only; nothing outside this repository may include them, so don't move declarations a consumer needs into them.
