---
name: code-review
description: Review guidance for the Intel(R) DCAP Quote Verification Library (QVL) — the three build flavours and which one a change reaches, hostile input in quotes and collateral, what moves the QvE measurement, the interfaces consumers build against, and what is noise. Use when reviewing a pull request in this repository.
---

# Reviewing the Intel(R) DCAP Quote Verification Library

This repository verifies Intel(R) SGX and Intel(R) TDX quotes against collateral and reports a verdict, supplemental data and, optionally, a signed token.
Reviews here are weighted toward **correctness of the verdict** and **not breaking a consumer's build**, in that order; much of the second is outside what the GitHub Actions checks on a pull request cover.

Start from [CONTRIBUTING.md](../../../CONTRIBUTING.md) and [security.md](../../../security.md), plus the repo-wide guidance in `.github/copilot-instructions.md` and `.github/instructions/*.instructions.md`.
Then open the README of each layer the change touches: [the engine](../../../Src/README.md), [QvlCore](../../../qvl_core/README.md), [QvlToken](../../../qvl_token/README.md), and the [repository README](../../../README.md) for the layout, the build interface and the specifications.
The READMEs describe the code; this skill says how to judge a change to it.
If this skill contradicts the code or a README, trust them, and say in the review that the skill is stale.

## What is here, and what deliberately is not

Intel(R) DCAP consumes this repository as its `QuoteVerification/verification/QVL` submodule.

- **Here**: the engine (L1, `qvl_engine`, currently in `Src/`), QvlCore (L2), QvlToken (L3), their public headers, the root `Makefile` that consumers build through, and the Visual Studio projects.
- **In DCAP**: everything that binds QVL to its host: the enclave entry points and configuration of the Quote Verification Enclave (QvE), `qvl_wrapper` behind `libsgx_dcap_quoteverify`, the Service TD attestation library, signing and packaging.

A change that needs a new enclave entry point, a new DCAP-side symbol or a different link line is not complete in this repository alone.
Say so, and ask for the DCAP change to be linked.

QvlCore and QvlToken were moved here from DCAP with their history, so `git log --follow` and `git blame` reach back past the move; use them before calling old code accidental.

## Three flavours — establish which one you are in first

The same sources are **used** in three places rather than split between them, so review against the strictest flavour a line can reach.

| Flavour | Built with | Review posture |
| --- | --- | --- |
| **Untrusted** | default | Runs in a relying party's process and still parses attacker-controlled input; a defect returns a wrong verdict to whoever trusts it. |
| **Trusted** | `SGX_TRUSTED`, against the Intel(R) SGX SDK trusted libraries and Intel(R) SGX SSL | Runs inside the QvE. Every input crossed the enclave boundary; no files, sockets or trustworthy clock. |
| **Service TD** | `SGX_TRUSTED` and `SERVTD_ATTEST` | Runs inside a Service TD, such as MigTD's. QvlCore and the engine only; a fixed output layout read by offset. |

Check which flavours a file is compiled into (see [build.instructions.md](../../instructions/build.instructions.md)) and which branches of `SGX_TRUSTED` / `SERVTD_ATTEST` a change sits in before judging it.
A change in one branch of such a conditional usually needs a look at the others.

## Hostile input: parsers and verification

Quotes, certificates, revocation lists, TCB information and identities are attacker-controlled until they chain up to the caller's root key, in every flavour.
The detailed checklist is in [qvl-engine.instructions.md](../../instructions/qvl-engine.instructions.md); the points that most often matter:

- every length, offset and count from the input is validated before use, with overflow-safe arithmetic;
- every loop and recursion over input is bounded;
- malformed input is rejected, not repaired, and no error path ends in a better status than the evidence supports;
- the caller's root key stays the only trust anchor: no defaults, fallbacks or implicit preference between known keys.

## Changes to trusted code move the QvE measurement

DCAP builds the QvE from these sources, and Intel signs it.
Any change to what the trusted flavour compiles changes the QvE's measurement (`MRENCLAVE`) once DCAP picks it up.

- That is legitimate, but say so in the pull request description, so that the release can account for it.
- The measurement also depends on how the consumer builds it, so do not treat a changed measurement as evidence of a defect, or an unchanged one as evidence that trusted behaviour is unchanged.
- The same holds for the Service TD flavour, which becomes part of the Service TD's image.

## Vendored dependencies are pinned deliberately

The engine's `ThirdParty/` directory holds vendored code, submodules, patches and the configuration of the dependency manager; the README's Dependencies section says which is which.

- A dependency compiled into the trusted flavour sits on the verification path; review a bump as a code change.
- jwt-cpp is patched for the enclave; a bump has to keep the patch applying and keep the features it disables out of trusted code.
- RapidJSON and jwt-cpp are also used by the Quote Appraisal Library, which is linked into the same host library: update them in step with it, because a divergent copy still links but silently violates the one-definition rule.
- Test-only and build-only dependencies don't reach consumers; hold them to a lower bar.

## Compatibility limits

- The public headers are consumed by code this repository does not build: QvlCore, QvlToken and the engine's verification API are a C ABI, while the engine's parser API is C++ and is judged as a C++ library interface; see [public-headers.instructions.md](../../instructions/public-headers.instructions.md).
- **Byte layouts are contracts even when no signature changes.**
  Treat any change to a structure under `#pragma pack`, to a `pack` push/pop pair, to a field's type or order, or to how a type taken from the Intel(R) SGX SDK headers is used as a compatibility change.
  That covers the Service TD supplemental data its callers read by offset, the collateral information the engine serializes for QvlCore, and the SDK's quote and report structures read over quote bytes; see [Layout and packing](../../instructions/public-headers.instructions.md#layout-and-packing).
- QVL builds against whichever SDK headers the consumer supplies: a type, field or constant from newer SDK headers raises everyone's minimum, and a locally redefined SDK type drifts silently.
- The root `Makefile` is an interface too: target names, the variables a caller passes, archive names and contents, and the include directories it reports; see [The consumer contract](../../instructions/build.instructions.md#the-consumer-contract).
  "Nothing in this repository uses it" is not enough to remove or rename any of them.
- The Windows projects are DCAP's Windows build interface; see [windows.instructions.md](../../instructions/windows.instructions.md).
- For a change to any of these, ask for the consumer impact to be called out, and for a link to the change in the consuming repository if there is one; otherwise, note that maintainers need to coordinate it.
  An intentional break must be called out explicitly; where the author has already documented it, say so and move on.
- Trusted and Service TD code is limited to what the Intel(R) SGX SDK's trusted libraries and Intel(R) SGX SSL provide, whatever the language standard allows.

## Tests

See [tests.instructions.md](../../instructions/tests.instructions.md).

- Recommend tests for a code change, and be specific about what they should assert.
- A change to verification semantics needs both an accepting and a rejecting case; a parsing fix needs the input that triggered it.
- The GitHub Actions checks on a pull request compile the trusted and Service TD flavours without linking or running them, run CodeQL on the untrusted flavour only, and don't build the Visual Studio projects.
  For a change in those paths, say in the review what the checks did not cover, so that maintainers can validate it; ask the author only about testing they mention.
- Build-system changes are the exception: the bar there is that every flavour still builds.

## Do not spend review budget on

- Style nits in a file that is already internally consistent, or in vendored third-party code.
- The C-like style of older engine code, unless the change is a refactor of it.
- Restating what the makefiles, the READMEs or this guidance already say.
- Re-reporting a finding the author has already answered with evidence, unless you can point at a specific error in that evidence.

## Severity

Reserve **High** for a defect that changes a verdict, a TCB status, the supplemental data or a QVT claim; a memory-safety or validation defect in parsing quotes or collateral, in any flavour; a break of a public C ABI or of the C++ parser API, including a layout or packing change to a structure shared across a boundary, the Make interface or the Windows build interface; or a hardening or mitigation flag silently lost in one flavour.
Build hygiene, naming and comment wording are **Low**.

If you suspect a genuine vulnerability, do not describe it in detail in a public review comment — follow [security.md](../../../security.md).
