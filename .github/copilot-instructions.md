# Intel® DCAP Quote Verification Library (QVL) — Copilot instructions

These notes orient automated assistance and code review for this repository.
They are **guidance, not gates**: favor them, but use judgment, and never block a contribution solely because a suggestion here isn't met.

The READMEs describe what the code is; these notes add only what a reviewer needs on top.
If anything here contradicts the code or a README, trust the code and the README, and point out the stale guidance in your review.

## What this repository is

The Intel® DCAP Quote Verification Library (QVL) verifies Intel® SGX and Intel® TDX quotes against Intel-issued collateral and reports the resulting TCB status.
A defect here rarely crashes anything: it returns a wrong verdict to a relying party that trusts it.
See [README.md](../README.md) for the overview, the layout and the build interface, and [CONTRIBUTING.md](../CONTRIBUTING.md) for contribution rules.

It has three layers, lowest first; each layer's README is the reference for it:

- **L1, the engine** ([README](../Src/README.md)): the attestation library, the collateral parsers, shared utilities and a sample application.
  It is called `qvl_engine` and currently lives in `Src/`; a `qvl_engine` symlink already points there, and `Src/` is due to be renamed.
- **L2, QvlCore** ([README](../qvl_core/README.md)): the quote verification API, returning a verdict and supplemental data.
- **L3, QvlToken** ([README](../qvl_token/README.md)): wraps the QvlCore result in a Quote Verification Result Token (QVT), a JWT.

QvlCore and QvlToken were moved here from [Intel® DCAP](https://github.com/intel/confidential-computing.tee.dcap), which consumes this repository as its `QuoteVerification/verification/QVL` submodule; their history came along.

## How a verification flows through

The README's [How it fits together](../README.md#how-it-fits-together) has the diagram and how applications reach QVL; for review, the flow is:

1. **Input**: the caller passes a quote, its verification collateral (PCK certificate chain, revocation lists, TCB information, Quoting Enclave identity) and the root public key it trusts.
   The libraries here take the collateral as input and do no I/O of their own; Intel® issues it through the Provisioning Certification Service, and DCAP's Quote Provider Library typically retrieves it through a caching service.
   All of it is untrusted input.
2. **Checks**: the engine parses the quote and the collateral, verifies the certificate chains, revocation and signatures up to that root key, and matches the platform and the Quoting Enclave against the TCB levels.
3. **Output**: QvlCore returns a verdict, the collateral expiration status and optional supplemental data; QvlToken can encode the same result as a QVT.
4. **Consumers**: DCAP builds the same sources in three flavours: into the [Quote Verification Enclave (QvE)](https://github.com/intel/confidential-computing.tee.dcap/tree/main/ae/QvE), into the host library `libsgx_dcap_quoteverify` through [`qvl_wrapper`](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/verification/qvl_wrapper), and into the [Service TD attestation library](https://github.com/intel/confidential-computing.tee.dcap/tree/main/QuoteVerification/servtd) used by [MigTD](https://github.com/intel/MigTD).
   The [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal) evaluates the QVT against appraisal policies.

The verdict semantics are specified in the quote verification API documents linked under [Documentation](../README.md#documentation); check behavioural changes against them.

## Repository layout

The [Layout](../README.md#layout) and [Public headers](../README.md#public-headers) sections of the README are the map.
For review, the boundaries that matter are:

- the public headers under each layer's `include/` directory, which consumers compile against;
- the root `Makefile`, the build interface consumers link through;
- the trusted and Service TD flavours, selected by `SGX_TRUSTED` and `SERVTD_ATTEST`, which run inside an enclave or a TD;
- vendored and fetched third-party code under the engine's `ThirdParty/` directory.

## Building and testing

Consumers build QVL through the root `Makefile`, the **Make interface**, one target per layer and flavour; see [Build](../README.md#build).
Development, the unit tests and the sample application use CMake; the READMEs describe how to build and run them.
Visual Studio projects next to the sources build the engine and QvlCore on Windows.

The GitHub Actions checks on a pull request build the three Make flavours, run the unit tests and the sample application on Linux without SGX hardware, and run CodeQL on the untrusted flavour.

Build conventions are in [build.instructions.md](instructions/build.instructions.md), tests in [tests.instructions.md](instructions/tests.instructions.md), and Windows in [windows.instructions.md](instructions/windows.instructions.md).

## Contribution conventions

Follow [CONTRIBUTING.md](../CONTRIBUTING.md).
In short:

- A PR should have a **single clear purpose**; keep commits small and atomic, and squash fixups so merged history stays clean.
- **Every commit must be signed off** (DCO): `Signed-off-by: Name <email>`, i.e. `git commit -s`, with a known identity.
- Match the **existing style** of the file you're editing, and keep the license/copyright header intact on every source file.
  When you touch a file whose header still carries the full license text, consider migrating it to the short `SPDX-License-Identifier: BSD-3-Clause` form that newer files use, and keep the copyright line accurate.
- Explain anything non-obvious in comments, the commit message or the PR description.
- **Follow responsible disclosure for security issues.**
  This is a widely deployed security component, so a vulnerability landing unscrutinised would put downstream users at risk: don't describe a suspected vulnerability in a public issue or PR; follow [security.md](../security.md).

For deeper or repository‑specific guidance, you may also consult any Git branch named `README*/*` in this repository (if present) and a component's own `README.md`.

## Code review

Keep automated review constructive and welcoming to new contributors.
Frame findings as suggestions with a brief rationale, prioritize correctness of the verdict and security, and avoid nitpicking style that already matches surrounding code.
The [code-review skill](skills/code-review/SKILL.md) holds the detailed review guidance; beyond that:

- **Security first.** Quotes and collateral are attacker-controlled in every flavour, the host library included: hold parsing, bounds checking and failure handling to a high bar, and fail closed.
- **Mind backward compatibility.** The public headers and the Make interface are external interfaces and should stay compatible: the C headers (QvlCore, QvlToken, the engine's verification API) as a C ABI, the engine's C++ parser API as a C++ library interface, and the Make interface for consumers' builds.
  A change to either is a change to a consumer's build: ask for the consumer impact to be called out, and for a link to the change in the consuming repository (usually DCAP) if there is one; otherwise, note that maintainers need to coordinate it.
  An intentional break must be called out; if the PR already explains and analyses it, move on.
- **Suggest modern improvements, don't insist.** Much of the engine predates modern C++; proposing safer constructs is welcome, especially during refactors, but the author may reasonably decline.
  Anything reachable from the trusted or Service TD flavour is limited to what the Intel® SGX SDK's trusted libraries and Intel® SGX SSL provide.
- **Internally modern, externally C.** Prefer modern, memory-safe C++ inside; QvlCore and QvlToken expose C linkage and no C++ constructs in their public headers.
  The engine's parser API is the one public C++ interface; don't add another without a reason.
