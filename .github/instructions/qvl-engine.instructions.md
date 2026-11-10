---
description: "Security-minded guidance for the QVL engine (qvl_engine, currently Src/): parsing of quotes and collateral, certificate and signature verification, and TCB evaluation."
applyTo: "Src/**/*.{c,cc,cpp,cxx,h,hpp},qvl_engine/**/*.{c,cc,cpp,cxx,h,hpp}"
---
# Engine guidance (L1, `qvl_engine`)

The engine parses the quote and the collateral and decides whether they verify.
A defect here does not crash a program: it returns the wrong verdict to a relying party that acts on it.
Review with that consequence in mind.
[`Src/README.md`](../../Src/README.md) describes the components; the engine currently lives in `Src/` and is due to be renamed `qvl_engine/`.

## Everything except the root key is untrusted

The caller's root public key is the trust anchor; the quote, the certificates, the revocation lists, the TCB information and the identities are attacker-controlled until they chain up to it, in every flavour, the host library included.

- Validate every length, offset and count taken from the input before using it, including the sizes nested inside the quote's certification data, and guard the arithmetic that combines them against overflow.
- Bound every loop and every recursion over external data, including nesting in JSON and ASN.1.
- Reject malformed input rather than repairing it, and do not accept a structure version or type the code does not fully check.
- The engine parses quotes field by field, each read checked against the bytes left, rather than by casting the buffer to a packed structure.
  Keep it that way: a cast over untrusted bytes skips those checks and ties the result to the compiler's packing; see [public-headers.instructions.md](public-headers.instructions.md#layout-and-packing) for structures that genuinely are a byte layout.
- The signatures over TCB information and identities are checked against the serialization of the signed object that the collateral format defines, not against the text as received.
  Changing how that representation is produced changes which collateral verifies; expect a reference to the format and tests with collateral as the service issues it.
- Check every result of the cryptographic library, and release its objects on every path.

## Fail closed

- An error, an unknown value or a missing field must never end as a better status than the evidence supports; when several checks produce statuses, the combined status must not be better than any of them.
- A change to how TCB levels are matched, how statuses are ranked, or what counts as expired changes verdicts for every consumer.
  Expect it to cite the specification it follows (see the [Documentation](../../README.md#documentation) links) and to come with tests for both the accepting and the rejecting side.
- Collateral validity is checked against a time the caller supplies, because trusted code has no trustworthy clock.
  Don't add a direct clock read to code that the trusted or Service TD flavour compiles.

## The same code runs in three flavours

Almost all of the engine is compiled into the untrusted, trusted and Service TD flavours (see [build.instructions.md](build.instructions.md)).

- Code reachable from `SGX_TRUSTED` is limited to what the Intel® SGX SDK's trusted libraries and Intel® SGX SSL provide: no files, sockets, process environment or host clock.
- Code gated on `SGX_TRUSTED` or `SERVTD_ATTEST` is compiled, but not run, by the GitHub Actions checks on a pull request; review it as if those checks cannot catch a mistake.
- Keep the flavours behaving the same unless a difference is deliberate and commented.

## The sample application and its test enclave

`AttestationApp` and its test enclave are a sample and a test harness, not part of what consumers link.
Hold them to a lower bar, but remember that sample code gets copied: it should not demonstrate an unsafe pattern.
