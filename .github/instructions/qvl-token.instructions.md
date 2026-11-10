---
description: "Guidance for QvlToken (qvl_token/): the Quote Verification Result Token (QVT), its claims and how it is signed."
applyTo: "qvl_token/**/*.{c,cc,cpp,cxx,h,hpp}"
---
# QvlToken guidance (L3, `qvl_token`)

QvlToken encodes QvlCore's result as a Quote Verification Result Token (QVT), a JWT that appraisal policies are evaluated against.
[`qvl_token/README.md`](../../qvl_token/README.md) describes the claims, how each flavour signs the token, the public interface and the consumers; this file adds what a reviewer should check.

## What the signature does and does not prove

How the token is signed is described in the README's [How it works](../../qvl_token/README.md#how-it-works).
For review, the consequences are:

- The trusted-flavour signature uses a key generated for that token, so it gives integrity of the token, not the identity of its producer; that identity comes from the Intel® SGX report the QvE can return over the token.
  Code, comments and docs must not claim more, and a change must not make a consumer more likely to trust the token on its signature alone.
- The untrusted-flavour token is not signed, and nothing should treat it as if it were.
- Call out any change to the key generation, the algorithm or the header that carries the public key in the pull request.

## The claims are an interface

- The claims and their JSON structure are read by the [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal) and by appraisal policies written outside this repository, and are specified in the Appraisal Engine Developer Guide (see [Documentation](../../README.md#documentation)).
  A renamed, removed or re-typed claim breaks them; an added one should be specified too.
- The token's values must match what QvlCore reports for the same quote and collateral; QvlToken encodes the result, it does not re-decide it.
- The caller's user data must still be checked against the quote's report data before it is emitted, and the nonce must still be carried through unchanged.
- QvlToken reads that report data, and other quote fields, through the Intel® SGX SDK's packed quote and report structures; the rules in [qvl-core.instructions.md](qvl-core.instructions.md#byte-layouts-shared-with-other-code) apply.

## Trusted constraints

- Only the trusted flavour signs the token, so only it uses the EC key code; keep that code off the untrusted path.
- jwt-cpp is built with a patch that disables what the enclave cannot support; a change that needs a disabled feature in trusted code does not build there, even if the host build is green.
