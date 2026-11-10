---
description: "Conventions for the QVL builds: the consumer-facing build contract, the three flavours, compiler flags, and pinned dependencies."
applyTo: "**/Makefile,**/CMakeLists.txt,**/*.cmake,.gitmodules,Src/ThirdParty/**,qvl_engine/ThirdParty/**,Src/README.md,qvl_engine/README.md"
---
# Build system guidance

The README's [Build](../../README.md#build) section and the layer READMEs describe the targets, variables and options; this file covers what a reviewer of a build change should know on top.
The build files are the source of truth: if this file disagrees with them, trust them and say this file is stale.

## The consumer contract

Consumers such as Intel® DCAP build QVL through the root `Makefile`, the **Make interface**, and on Windows through the Visual Studio projects.
They rely on the contract, not on the tool behind it: the target names, the variables a caller passes, the archive names and what each archive contains, and the include directories reported.

- A change to the flags, sources or contents behind that contract changes shipped binaries; it is not build hygiene.
- A fix has to reach the build that consumers use; a fix that lands only in a development build does not reach them.
- Changes that bring the builds closer together, or move one onto another tool, are welcome as long as the contract holds.

## Each layer owns its build

The engine, QvlCore and QvlToken each own their sources, build options and tests.
Don't add QvlCore or QvlToken options to the engine's build files or README.
Some of today's layout predates this split; don't extend it, and don't ask unrelated changes to fix it.

## Three flavours from one source set

The engine and QvlCore compile into every flavour; QvlToken has no Service TD flavour.

| Flavour | Selected by | Runs |
| --- | --- | --- |
| untrusted | default; `SGX_TRUSTED` undefined | in a host process |
| trusted | `SGX_TRUSTED` | inside an enclave, such as the QvE |
| Service TD | `SGX_TRUSTED` and `SERVTD_ATTEST` | inside a Service TD |

- A flag added to one flavour only silently changes what that library is; ask whether it should apply to the others.
- When a source is added, removed or moved, check that every build and flavour still compiles exactly the intended set; a source meant for one flavour stays out of the others.
- The trusted and Service TD flavours compile against the Intel® SGX SDK's trusted C and C++ libraries and Intel® SGX SSL, not the host's.

## Default flags are not the shipped flags

The Make interface's compiler flags are **defaults** for a standalone build; a consumer passes its own and replaces them.
So a hardening flag added to the defaults does not by itself reach a consumer's binaries, and one removed from them may still be passed by the consumer; do not claim either way about what a consumer ships.

`MITIGATION_CFLAGS` adds the LVI mitigation to the trusted and Service TD defaults, and drops CET instrumentation (`-fcf-protection`) from the defaults because the two don't mix.
Keep that coupling when touching either.

## Intentional choices are commented

The Makefile explains its non-obvious choices in comments; a change that undoes one should say why.

## Dependencies are pinned deliberately

Vendored and fetched dependencies, and the patches carried for them, are pinned.
Most of them are compiled into the trusted flavour and sit on the verification path, so a bump is a code change to review as such, not a routine update.

- A patch carried for a dependency must still apply after a bump, and still do what it is there for.
- RapidJSON and jwt-cpp are header-only and are also used by the [Quote Appraisal Library (QAL)](https://github.com/intel/confidential-computing.tee.dcap.qal), which is linked into the same host library; update them in step with QAL.
  A divergent copy still links, but silently violates the one-definition rule.
- Test-only and build-only dependencies (the test framework, the dependency manager) don't reach consumers' archives.

## Preferences

- Keep variables a consumer may need to set overridable (`?=`), and derived ones immediate (`:=`).
- Declare phony targets in `.PHONY`.
