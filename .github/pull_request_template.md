<!-- Thanks for contributing to the Intel® DCAP Quote Verification Library! Fill in each section, replacing its guidance. -->
<!-- Give the PR a concise, imperative title above — e.g. "Fix X", "Add Y". -->

## Description
<!-- Explain *what* and *why*. This repo squash-merges by default — adopt a style you'd use for the commit message:
        Use imperative mood, e.g. "Reject TCB info past its nextUpdate" rather than "This PR fixes…" (and wrap overly long lines).
        State the motivating use-case, and why you chose this approach over alternatives.
        For a bug fix, give the root cause, not just the symptom.
        Put reviewer-only notes that shouldn't land in the commit message under a `### Details` sub-heading. -->


## Type of change
<!-- Copy the one that applies from the `|`-separated list below:
        Bug fix | Feature | Breaking (behavior/API/ABI/verification result) | Refactor/docs/tests/build | Other (describe)
        If Breaking, also fill *Backward compatibility* under Impact. -->


## Testing
<!-- How did you verify the changes introduced by this PR?
        Note which flavors you built: untrusted, trusted and/or Service TD (`make` targets, see README.md).
        They build against different runtimes (OpenSSL vs. Intel(R) SGX SSL), so one passing does not imply the others.
        Unit tests: `./runUT` in `qvl_engine` (add `-DBUILD_QVL_TOKEN=ON` for QvlCore and QvlToken). For a change in verification
        behavior, say which quotes and collateral you verified and what results you got.
        "Covered by CI" is fine for trivial changes — name the job.
        Nothing to verify (e.g. a docs-only change)? Say so — a short "n/a: docs only" is enough. -->


## Impact
<!-- Replace each guidance comment below with one short line, or `n/a` where it doesn't apply. -->

- **Backward compatibility:**
   <!-- Note any break + migration needs, especially for: verification results and supplemental data (and its version),
           the public C interface and error codes, the token format, and MRENCLAVE (trusted code changes move the QvE's). -->

- **Security:**
   <!-- Note any effect on the trust boundary, parsing of untrusted quotes or collateral, certificate chain / CRL /
           signature checks, or TCB evaluation. Do NOT include exploit detail in a public PR; follow security.md -->

- **Dependencies / docs:**
   <!-- Note any: submodule, Hunter package or vendored dependency added/updated (name, version, license);
           a DCAP change this needs (link it under Related issues / PRs); README or instructions updated;
           one-line release note for a major change. -->


## Related issues / PRs
<!-- Link with GitHub keywords so issues auto-close on merge: Fixes #123, Refs #789.
        Linking other relevant issues/PRs will help the design converge faster, especially for a large
        or breaking change; reference to a prior discussion on the Intel SGX community forum helps too. -->
- `n/a`


## Checklist
<!-- Change `[ ]` to `[x]` for each item as you complete it (you can also tick them after opening the PR). -->

- [ ] I filled in the template above :point_up: — real input in the sections that apply, `n/a` where they don't.
- [ ] PR is focused on one thing; commits are atomic and signed off (`git commit -s`), per `CONTRIBUTING.md`.
- [ ] Tests and docs are added/updated for the change (or noted `n/a` under *Impact*).
- [ ] I built the change and verified it works locally, or explained in *Testing* why CI alone is sufficient.
