# Public alpha release workflow

Day-to-day development is on Forgejo `jojo/dirlark`. GitHub [`romeroj1/dirlark`](https://github.com/romeroj1/dirlark) is the **publish mirror**: scrubbed source, tags, and draft pre-releases only. Agents never tag, push the public tip, create releases, or hold Apple credentials. The maintainer does those steps.

## Current flow (Forgejo → scrubbed public tip → draft → local sign)

```
Forgejo main
    → tools/release_prepare_public.py (strip .forgejo/**, strip lab Reviewed-on trailers)
    → Forgejo public-main + GitHub main
    → annotated tag v0.1.0-alpha.N
    → local macOS build + GitHub draft pre-release
    → tools/release_sign_local.py (Developer ID + notarize)
    → python3 tools/release_sign_local.py <tag> --publish
```

### 1. Prepare release notes on Forgejo `main`

Merge the usual PR that adds `docs/releases/<version>.md` and a `## <version>` entry in `CHANGELOG.md`. Working tree must be clean. Tag shape is only `v0.1.0-alpha.N` (`tools/release_package.version`).

### 2. Scrub and verify (`tools/release_prepare_public.py`)

From a clean checkout that has `origin/main` fetched:

```
python3 tools/release_prepare_public.py v0.1.0-alpha.N --dry-run
python3 tools/release_prepare_public.py v0.1.0-alpha.N --answer-yes   # maintainer only
```

`--dry-run` (safe default for agents) clones `origin/main` into a temporary directory, rewrites that clone with `git filter-branch` so that:

- every `.forgejo/**` path is removed from history (`git rm -rf --cached --ignore-unmatch .forgejo`);
- commit messages lose `Reviewed-on:` lines that name the lab domain, while the PR title, body, and noreply trailers stay;

then runs `python3 tools/public_ci.py guard` and `python3 tools/public_ci.py secrets` **without** `DIRLARK_ALLOW_FORGEJO_CI`, and fails if the lab domain or the internal CI node name remain in the scrubbed tree or commit messages. It does not push, tag, build, or open a draft.

`--answer-yes` (maintainer) does the scrub, then:

1. Force-with-lease pushes the scrubbed tip to Forgejo `origin/public-main` and GitHub `github/main`.
2. Creates an annotated tag `v0.1.0-alpha.N` with the GitHub noreply committer identity (`Johann Romero <3598542+romeroj1@users.noreply.github.com>`) and pushes that tag to `github` and `origin`.
3. Builds the macOS archive (`RELEASE_TAG=<tag> RELEASE_PLATFORM=macos python3 tools/release_workflow.py build`), writes combined `SHA256SUMS` under `release-out/`, and opens a GitHub **draft** pre-release (`gh release create … --verify-tag --draft --prerelease --latest=false`).
4. Prints the exact final command for the maintainer:

```
python3 tools/release_sign_local.py v0.1.0-alpha.N --publish
```

Windows and Linux archives are outside this macOS-local prepare path (same as recent macOS-only alphas). Add them later only when a reviewed native build for that platform exists.

### 3. Sign, notarize, publish

Follow [releases/signing.md](releases/signing.md). Prefer the one-command driver:

```
python3 tools/release_sign_local.py v0.1.0-alpha.N
python3 tools/release_sign_local.py v0.1.0-alpha.N --publish
```

Publishing stays a separate, explicit decision after the draft assets and notes are verified. See also [release-candidate.md](release-candidate.md).

### What must never land on GitHub

- `.forgejo/` (lab Actions, runner labels, internal image pins)
- `Reviewed-on:` trailers that name the lab Forgejo host
- Lab hostnames, private IPs, personal home paths, or other private identifiers (`tools/public_guard.py`, optional out-of-repo `DIRLARK_GUARD_EXTRA`)

Canonical Forgejo `main` keeps `.forgejo/` for in-house Check. Only the scrubbed `public-main` / GitHub `main` line is public.

## Historical context (retired GitHub Actions draft workflow)

Earlier alphas used a tag-triggered GitHub Actions workflow under `.github/workflows/release.yml` (JSON-form YAML). That path is **retired**: the public repository no longer carries `.github/workflows/`, and day-to-day CI is Forgejo Check. Git history still has the old definition if it is ever needed for archaeology.

For reference, that workflow was tag-only (`v*`), draft-only, and matrix-built Windows x64 (MSVC, static CRT), macOS-15 arm64, and Ubuntu 24.04 x64. Build jobs used `contents:read`, disabled persisted credentials, pinned actions by full commit SHA, and wrote per-platform archives plus `BUILD-<target>.json` and `SHA256SUMS-<target>`. A separate publish job with `contents:write` validated the three platform sets and called `gh release create` with `--verify-tag --draft --prerelease --latest=false`. No stored repository secrets, no automatic public publish, no tag creation inside the workflow. Pin provenance at retirement included `actions/checkout` v5.1.0 (`fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09`), `actions/upload-artifact` v7.0.2 (`cf430e030ddbb5b0abf93d22962f4752f3646cd9`), and `actions/download-artifact` v8.0.2 (`9000827ccba6bdab643e8b6fd33ac0654aef8333`).

`tools/release_draft.py` and the `draft` step of `tools/release_workflow.py` still encode that CI collector contract for tests; the current maintainer path does not invoke them.

Official references for the old draft semantics: [workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions), [release draft/prerelease API](https://docs.github.com/en/rest/releases/releases#create-a-release), [hosted runner architecture](https://docs.github.com/en/actions/reference/runners/github-hosted-runners). Signing and notarization were always absent from CI; from alpha.4 the maintainer Developer-ID signs the macOS zip locally per [releases/signing.md](releases/signing.md). Never advise disabling OS protections.
