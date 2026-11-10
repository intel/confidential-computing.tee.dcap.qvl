---
description: "Format for the Pull request overview that automated review produces for any change in this repository."
applyTo: "**"
---
# Pull request overview format

When you produce a **Pull request overview** for a change in this repository, follow this structure exactly:

- Start with the fixed heading `## Pull request overview`.
- The **first sentence** of the first paragraph is a commit‑title‑worthy summary: maximally informative, ideally ≤ 50 characters (soft-max 72).
  Continue the same paragraph with your usual informative sentences.
- Then a `**Changes:**` section as a hyphen‑bulleted list, written like a commit description: minimize churn, focus on what matters, aim for ~72 characters per line (wrapping a bullet onto the next line is fine).
  It should be copy‑pasteable into a commit message.
- Then a horizontal rule `---` (or a new heading, whichever reads better), after which you have free rein for the usual richer overview — detailed change descriptions and what was and wasn't reviewed.
  Don't repeat the section above verbatim, but you may add more fidelity.

## Worth surfacing in the overview

If the change touches any of these, say so explicitly — they are the things a reviewer of this repository most often needs to know:

- A change reachable from the **trusted** (`SGX_TRUSTED`) or **Service TD** (`SERVTD_ATTEST`) flavour, which runs inside an enclave or a TD and which the GitHub Actions checks on a pull request only compile.
- A change to a **public header** or to the root **Make interface** (targets, caller variables, archive names, include directories), including a structure layout, `#pragma pack`, or a type or constant taken from the Intel® SGX SDK headers; say what it means for consumers, and link the change in the consuming repository if there is one.
- A change to **verification semantics**: a verdict, a TCB status, the supplemental data, or the claims in the QVT.
- A **dependency** bump, or a change to vendored third-party code or the `jwt-cpp` patch.
- A source file added, removed or renamed in one build (Make interface, CMake, Visual Studio projects) but not in the others.
