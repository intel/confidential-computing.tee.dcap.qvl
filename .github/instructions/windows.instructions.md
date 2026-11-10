---
description: "Guidance for QVL's Visual Studio projects: the Windows build that Intel DCAP uses, its parity with the Make interface, and its path properties."
applyTo: "**/*.vcxproj,**/*.vcxproj.filters,**/*.props"
---
# Windows build guidance

The Visual Studio projects next to the sources build the engine and QvlCore, trusted and untrusted, on Windows; Intel® DCAP builds them for its Windows packages.
They are to Windows what the root `Makefile` is to Linux: a build interface for a consumer.
QvlToken and the Service TD flavour have no Windows build.
The CMake build for development and tests also runs on Windows; see [`Src/README.md`](../../Src/README.md#windows).

## The pull request checks don't build them

The GitHub Actions checks on a pull request don't build these projects, so review a project change by reading it.
For a change that adds, removes or renames a source, or changes flags or platform-specific code, check that the projects were updated, and say in the review that the checks did not build them, so that maintainers can validate it.

## Keep them in step with the other builds

- The projects list their sources explicitly.
  A source added, removed or moved in a layer needs the same change in each affected project and its `.filters` file, per flavour, matching what the Make interface compiles.
- Each flavour's preprocessor definitions must match the Linux build's, notably `SGX_TRUSTED` for the trusted projects.
- Language standard, warning level and hardening options should stay consistent across the projects of one flavour.

## Paths come from properties

- The projects take their locations from the shared paths property sheet at the repository root, where every property is overridable, so a consumer can build them from its own tree without editing them.
  Use those properties; don't hard-code a relative path into a project.
- They compile against Intel® DCAP headers, found through an overridable property that the consuming build sets; keep it overridable, and don't make a change depend on its default.
- A wrong path does not fail on its own: a missing include directory is skipped, and a header of the same name elsewhere, such as in the Intel® SGX SDK, is used instead.
  Check that a changed path still resolves to the directory it is meant to.
- Prefer the path properties to literal paths, and never refer to the engine through the `qvl_engine` symlink: on Windows it may be checked out as a plain file.
  A path still spelled out literally has to change with any move of the directory it names.
