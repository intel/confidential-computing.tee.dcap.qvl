---
description: "Rules for the public interfaces of QVL: the C headers of QvlCore, QvlToken and the engine's verification API, and the engine's C++ parser API."
applyTo: "qvl_core/include/**,qvl_token/include/**,Src/AttestationLibrary/include/**,Src/AttestationParsers/include/**,qvl_engine/AttestationLibrary/include/**,qvl_engine/AttestationParsers/include/**"
---
# Public header guidance

The headers under each layer's `include/` directory are external interfaces, consumed by callers this repository does not control, chiefly Intel® DCAP.
Treat them as a published contract.
The README's [Public headers](../../README.md#public-headers) section lists them, and each layer's README describes its own; the directories printed by `make qvl_include_dirs` are the core of the contract.

## Two kinds of public interface

- **C interfaces**: QvlCore, QvlToken and the engine's verification API.
  These are a C ABI, and most of this file is about them.
- **The engine's C++ parser API**: classes in a C++ namespace, using standard library types and exceptions.
  It has no C linkage and no C-ABI promise, so judge it as a C++ library interface, not by the C rules below.
  Its consumers, such as DCAP's PCK certificate selection tool, compile against it as C++: a change to a class, a signature, an exception type or an inline member breaks their build, and changing a class layout also breaks binary compatibility for anyone linking a library built separately.

## C interfaces

- Function declarations sit inside `extern "C"` blocks guarded for C++ compilers, and every type is C-compatible: no C++ types, templates, exceptions or anything whose layout depends on the compiler or standard library.
- QvlCore and QvlToken report failure through a `quote3_error_t` return value, whose codes are defined in the Intel® SGX SDK headers.
  Use an existing code with the right meaning; do not invent a value.
- Many shared types (the collateral, the verification result, the supplemental data) are defined in the Intel® SGX SDK headers, not here.
  QvlCore fills the supplemental data in that layout and reports its version, so a change to what it writes there has to keep to the layout and bump the version when the meaning changes.
- The Service TD supplemental-data layout is read by offset by its callers; treat every field and its position as fixed.
- Ownership is documented on each entry point: who allocates an output buffer, and how the caller releases it.
  Changing how an existing output is allocated is a break even when the signature stays the same.

## Layout and packing

Structures whose bytes cross a boundary are declared under `#pragma pack(push, 1)`: here, the Service TD supplemental data, which callers read by offset; in the Intel® SGX SDK headers, the quote and report structures.
Their layout is a binary contract even when no function signature changes.

- Never change the packing of an existing structure, and never reorder, resize, insert or remove a field.
  A structure that carries a version the reader checks can grow at its end, together with a version bump; one without a version, such as the Service TD supplemental data, cannot change at all.
- Every `#pragma pack(push, …)` has its `#pragma pack(pop)` in the same header, with no `#include` in between; packing that leaks out of a header silently changes every structure after it, a consumer's own included.
- Fields of a fixed-layout structure need the same size on every platform it is used on: no `long`, `size_t`, `bool`, enums or pointers.
  The existing `time_t` fields assume a 64-bit `time_t`; don't add more.
- Keep the `static_assert` on the size of each fixed-layout structure, and add one for any new one.
- A field of a packed structure may be unaligned: copy it out instead of passing a pointer or reference to it to code that assumes natural alignment.

## Types owned by the Intel® SGX SDK

The headers take the error codes, the collateral, the verification result, the quote and report structures and the supplemental data from the Intel® SGX SDK headers (or the `libsgx-headers` package, for the untrusted flavour).

- Include those headers; never copy or redefine an SDK type here, because a local copy drifts from the SDK's silently.
- Where a header has to repeat a constant that another header also defines, it repeats the identical value, so that a mismatch fails as a macro redefinition instead of a silent difference.
- The consumer chooses the SDK version: QVL builds against whatever SDK or `libsgx-headers` it is given.
  A type, field or constant that only newer SDK headers provide raises the minimum for every consumer; call it out in the pull request, and make an older SDK fail with a clear message rather than an obscure compile error.
- A packed structure here that embeds an SDK type changes layout when the SDK's type does; the size assertions are what catch that, so don't remove them.
- The same applies to other external definitions a public header relies on, such as the RapidJSON types the parser header forward-declares: a dependency bump can change them under the interface.

## Backward compatibility

For both kinds, existing symbols, signatures, structure and class layouts, and error codes or exception types should stay stable.
Prefer adding a new entry point over changing an existing one.
An intentional break must be called out explicitly in the pull request so reviewers can weigh the downstream impact; if it already is, move on.

A change here is a change to a consumer's build: ask for the consumer impact to be called out, and for a link to the change in the consuming repository if there is one.
Otherwise, note that maintainers need to coordinate it; a missing link is not a finding against the contributor.

## Headers must compile cleanly for consumers

A consumer may compile the C headers as C or as C++, and the parser header at a newer C++ standard than this repository targets, with its own warning set, inside an enclave or a TD.
Keep them self-contained, free of non-standard extensions and host-only includes, and tolerant of being included first in a translation unit.
