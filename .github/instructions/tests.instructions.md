---
description: "Guidance for QVL's tests and test data: unit and integration tests, the sample collateral, and what the public checks can and cannot prove."
applyTo: "**/test/**,**/tests/**,**/sampleData/**"
---
# Test guidance

Tests use GoogleTest and GoogleMock.
The READMEs say where they live and how to build and run them; the build files are the source of truth if the two disagree.

## What a change should come with

- A behaviour change needs a test that would have failed before it; be specific about what that test should assert rather than asking for one in the abstract.
- A change to verification semantics needs both sides: input that must still be accepted, and input that must now be rejected, with the expected status.
- A parsing fix needs the malformed input that triggered it as a test case.
- Build-system changes are the exception: the bar there is that every flavour still builds.

## Test data

- Quotes, certificates, revocation lists and identities in test and sample data must not carry identifiers of a real platform.
  Prefer data the tests generate with their common test utilities over data captured from a machine.
- Collateral has a validity window.
  Tests should verify at a fixed time rather than the current one, so that they don't start failing when the data expires; a test that fails only because its data expired is a data problem, not a regression.
- Regenerated data should say how it was produced, so it can be produced again.

## What the pull request checks show

The GitHub Actions checks on a pull request build all three Make flavours and, on Linux without SGX hardware, run the unit tests and the sample application on the untrusted flavour.

- For the trusted and Service TD flavours they show only that the code compiles into an archive: they don't link it into an enclave or a TD, or run it, so an unresolved symbol or a runtime fault there can pass them.
- CodeQL analyses only the untrusted flavour, so it doesn't see code under `SGX_TRUSTED` or `SERVTD_ATTEST`.
- They don't build the Visual Studio projects.

When a change reaches one of those paths, say in the review what the checks did not cover, so that maintainers can validate it; ask the author only about testing they mention.
