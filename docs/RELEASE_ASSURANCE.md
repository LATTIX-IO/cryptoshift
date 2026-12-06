# Cryptoshift Release Assurance

The initial FOSS-456 increment establishes an independently reviewable, provenance-attested **release candidate**, not a public release. The crate and repository remain unpublished. No existing GitHub workflow holds a crates.io credential or performs a registry upload, and `publish = false` remains mandatory.

## Release Boundary

A candidate and a published crate are different authorization states. The manual [release candidate workflow](../.github/workflows/release-candidate.yml) may construct an archive, build an SPDX software bill of materials (SBOM), record source content identities, generate unsigned local provenance metadata, and request a **separate GitHub-signed artifact attestation**. This does not authorize a versioned tag, GitHub Release, registry mutation, cryptographic migration, or production use.

## Non-Negotiable Preconditions

The manual workflow accepts an explicit full 40-character protected-main commit, an exact Cargo workspace version and a boolean confirmation. It must:

1. Run only on the original `LATTIX-IO/cryptoshift` repository's `refs/heads/main`, via `workflow_dispatch`. It cannot start on a push, pull request or scheduled job.
2. Verify the actual Git checkout matches the caller-provided commit and Cargo manifest version. Reject short SHAs and mismatched versions.
3. The isolated **governance job** fetches active main ruleset `24680955` using a repository-scoped, short-lived GitHub App installation token with Administration(write) permission. GitHub requires ruleset write access to return bypass actors, so read access cannot verify that the list is empty. The job runs only after approval in the `release-governance` Environment; the App private key must be stored only as a secret in that Environment. Require explicit branch target `refs/heads/main`, no excluded branch patterns, and an **explicitly visible empty** bypass-actor list (missing metadata blocks qualification). This administrative credential must never enter the package/dependency build or OIDC attestation jobs. Require strict, independent `Rust checks`, `Rust 1.85 MSRV`, `Supply chain and SemVer`, `Windows Rust stable conformance` and `Windows Rust 1.85.0 conformance`, each bound to the GitHub Actions app, along with signed commits, linear history, no force-push/deletion, squash-only merges and resolved review threads.
4. Enumerate **all** GitHub Actions check-runs for the exact commit (bounded paginated API response using `filter=all`, never the default `filter=latest`), selecting the latest job by increasing check-run **ID**, not completion timestamp. Require each of the five contexts to be from the official Actions app, bound to the exact commit and repository, and completed successfully. Truncated/missing API data or a newer failed, queued or in-progress run fails closed; an older green run cannot override it.
5. Verify the `publish = false` crate guard remains in place. The workflow contains no registry credentials or publishing action.
6. Execute the FOSS-454 actual-archive offline consumer, then construct a bounded and content-addressed candidate from the generated `.crate`.

FOSS-509 has updated active ruleset `24680955` to require all five checks above with strict up-to-date behavior, GitHub Actions origin, and no bypass actors. The workflow still fails closed if any required context is missing or incorrectly sourced. Its isolated governance job uses the `release-governance` GitHub Environment, which requires repository-owner approval, applies only to protected branches, and disallows admin bypass. Configure `CRYPTOSHIFT_RULESET_AUDIT_APP_CLIENT_ID` as a repository variable and `CRYPTOSHIFT_RULESET_AUDIT_APP_PRIVATE_KEY` only as a secret in this protected environment. Do not provision this Administration(write) App key as a repository- or organization-wide secret. Install the App only on `LATTIX-IO/cryptoshift` and grant it Administration:write on that repository; the pinned first-party `actions/create-github-app-token` action mints a short-lived, repository-scoped token with that permission and automatically revokes it after the isolated governance job. If the App, installation permission or bypass-actor visibility is missing, **qualification fails closed**. No administrative credential is passed to the package-build or attestation job.

The environment currently requires an explicit approval from the repository admin. Self-review prevention is disabled because only one direct administrator is currently available, so that admin can approve a workflow run they initiated; this is a manual owner gate, not separation of duties. Add an eligible second reviewer and enable the environment's prevent-self-review setting before treating the approval as independent.

## Artifacts and Provenance

An eligible manual run creates these files in `dist/release-candidate/`:

| Artifact | Meaning |
| --- | --- |
| `cryptoshift-<version>.crate` | Source package built from exactly the verified Cargo workspace. |
| `sbom.spdx.json` | SPDX 2.3 package inventory based on Cargo.lock with original registry checksums. Known crates.io registry identifiers map to valid archive download URLs (unrecognized sources are `NOASSERTION`); license fields remain `NOASSERTION` until independently supported by package metadata and `cargo deny`. This is not a license certification. |
| `provenance-unsigned.json` | Unsigned in-toto Statement/SLSA v1-shaped metadata containing pinned source and file SHA-256 material descriptors under `buildDefinition.resolvedDependencies` (not an invalid `materials` field). **Unsigned** metadata is not a source attestation or signed provenance. |
| `CHANGELOG.md` | Reviewed, exact-version draft release notes. |

The **unprivileged candidate job** runs only *after* the independent governance job passes all source/ruleset/check-run gates. It packages the crate, rechecks the exact source SHA and version, then uploads evidence with a pinned artifact action and finite retention. It has `contents:read` and `checks:read` only: **no OIDC or attestation write privilege is present while executing package/dependency build scripts**. A separately isolated **attestation job** depends on successful candidate qualification, downloads the exact candidate with a pinned action, verifies the original job's SHA-256 against the downloaded crate and unsigned provenance subject, and only then invokes pinned `actions/attest-build-provenance` with scoped OIDC and attestation permissions. The attestation job does not check out or execute repository build code.

The SHA-256 identifies bytes; it is not a signature. Validate the GitHub attestation separately and verify the artifact digest locally before trusting the candidate. The workflow's pinned GitHub Actions check-runs and attestation still do not certify external Cryptomap/Cryptopolicy wire compatibility, runtime peer negotiation, PKI authority or safe execution.

## Reproduce and Test

```sh
python3 scripts/release_safety.py --with-cargo
python3 -m unittest discover -s scripts -p "test_release_candidate.py" -v
python3 -m unittest scripts.test_package_consumer_check -v
python3 scripts/package_consumer_check.py
```

The locally generated SLSA v1-shaped predicate uses a stable URI for its builder ID and remains **unsigned**; only the isolated GitHub attest job can issue an authenticated artifact attestation. The complete five-job exact-head CI remains mandatory; the last command runs an external Cargo client offline, twice, against a real packaged archive. The release-candidate generator is deliberately not invoked from ordinary pull-request CI with registry or signing permissions.

For an authorized main-branch candidate, enter `expected_commit`, `version`, and `confirm_candidate=true` under Actions > Cryptoshift release candidate evidence. The workflow refuses to start a candidate when the branch/ruleset/check-state gate is not satisfied. After success, use the GitHub CLI to independently verify the uploaded subject attestation against `LATTIX-IO/cryptoshift` and the exact commit.

## Publication Hold and Handoff

Candidate preparation does not constitute authorization to publish. Before an actual first crates.io release, separately complete:

- Independent approval of the release version and release notes, the owned registry namespace, API compatibility and any known v1 limitations.
- Verified MSRV, Linux/Windows conformance and fresh-package consumer acceptance at the same exact source commit, dependency security and license scans, and human-reviewed SPDX and provenance artifacts.
- Correct FOSS-509 repository rules, an administratively protected publishing environment, scoped one-use registry credentials, and approval by the authorized release owner.
- A **new reviewed, deliberately authorized publishing change** that removes the literal `publish = false` guard only after the above controls are active. Review the effects on `scripts/release_safety.py` rather than suppressing its checks.
- Independent post-publication verification of the crates.io artifact, version/tag identity and GitHub Release evidence.

Until then, **no registry publish, no release tag, and no public artifact claim** is permitted. Separate local actions and protected environment administration remain release prerequisites, not implicit completed work.
