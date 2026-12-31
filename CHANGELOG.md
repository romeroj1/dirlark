# Changelog

## 0.1.0-alpha.19 - prepared

UI reliability release fixing the **View certificate** button and right-click context menus in the Entry inspector, and relocating the updater notice pill to the bottom status bar. See [alpha.19 notes](docs/releases/0.1.0-alpha.19.md) for release limits and signing status.

- Entry inspector (`#78`): always render the **View certificate** button (no hover flicker) and enable `Sense::click()` on certificate, attribute name, and credential rows so right-click context menus open reliably.
- Status bar (`#79`): move the updater notice pill into the bottom status bar with compact labels so top-bar controls stay anchored and unclipped at `920×600`.

## 0.1.0-alpha.18 - prepared

Large-directory performance and release-script UX release: defaults tree/unsorted browsing to RFC 2696 Forward paging, adds first-page VLV limit fallback (`rc=3`/`4`/`11`/`51`), bounds cancel cleanup with connection recycle, switches quick-search away from `subany` full scans, and improves `release_prepare_public.py` / `release_sign_local.py` ergonomics. See [alpha.18 notes](docs/releases/0.1.0-alpha.18.md) for release limits and signing status.

- Large-directory performance (`#76`): Forward paging default for tree/unsorted queries, automatic VLV → Forward fallback on first-page server limits, 500 ms bounded abandon/finish cleanup with connection recycle, `hasSubordinates` + `smart_filter` exact/prefix rewrite, and `PageCache`-generation row caching.
- Release script UX (`#75`): auto-fetch published tags into the calling checkout in `release_prepare_public.py` and clean up failed pre-check work dirs in `release_sign_local.py`.

## 0.1.0-alpha.17 - prepared

Adds Tools → Directory Report & cross-tab replication parity, full workbench settings export/import (`dirlark.settings` v1 with local `.json` file I/O), and scrubbed public release preparation tooling. See [alpha.17 notes](docs/releases/0.1.0-alpha.17.md) for release limits and signing status.

- Directory Report (`Cmd/Ctrl+4`): RootDSE/TLS health, `contextCSN`/SID lag, `cn=Monitor` LMDB storage (`KB`/`MB`/`GB`) & counters, `cn=config` indexes/limits/redacted `olcSyncRepl` topology, bounded OneLevel OU counts, `ppolicy` defaults, Markdown export, and side-by-side cross-tab parity (#71).
- Full Settings Export/Import: export/import workbench preferences alongside profiles, saved searches, and bookmarks with local `.json` file I/O, scrollable JSON editor, and strict credential omission (#70).
- Added `tools/release_prepare_public.py` for scrubbed public release preparation (#69).

## 0.1.0-alpha.16 - prepared

Major feature and UI/UX release implementing Directory Studio parity (entry lifecycle, schema browser, batch ops, entry/subtree diff, LDIF/DSML v2, ACL viewer, multi-connection tabs, main-pane search results table, unified Save export modal) plus Dependabot updates (#48–#52). See [alpha.16 notes](docs/releases/0.1.0-alpha.16.md) for release limits and signing status.

- Entry & DIT lifecycle: `ModDn` rename/move, guided New Entry templates, Copy/Subtree Copy, value-level edits, and password hash helper (`SSHA`/`Argon2id`/`PBKDF2`).
- Search & workbench UI: main-pane search results table with sticky headers, full-row selection, context menu, framed Saved searches, structural LDAP filter diagnosis, and unified `Save export` modal.
- Workbench tools: RFC 4512 Schema browser + export, value viewers (X.509/images/timestamps), ACL viewer, Batch Modify/Delete, Entry/Subtree Diff, Profile JSON I/O, multi-connection tabs, LDAP controls, LDIF validator, DSML v2, and Operation/Search/Modification log tabs.
- Bumped `tokio`, `rustls`, `muda`, `tar`, and `eframe` (#48–#52).

## 0.1.0-alpha.15 - prepared

macOS-only cut: fixes swallowed pointer clicks on sidebar tree/recent/search rows and adds `signing.toml` fallback to `tools/sign_notarize_macos.py`. See [alpha.15 notes](docs/releases/0.1.0-alpha.15.md) for release limits and signing status.

- Fixed `pill_row` hover child swallowing pointer clicks over sidebar row labels and added a headless pointer-click test (#45).
- Added `~/.config/dirlark/signing.toml` fallback to `tools/sign_notarize_macos.py` (#46).

## 0.1.0-alpha.14 - prepared

Command-first UI workbench overhaul (`Browse | Search` sidebar, `Cmd/Ctrl+K` palette, centered modals, inline Entry editing, full-width Operation log drawer, and updated Phosphor icons). See [alpha.14 notes](docs/releases/0.1.0-alpha.14.md) for release limits and signing status.

- Command-first UI workbench overhaul, `Browse | Search` sidebar, clean Entry inspector with `Table | LDIF` toggle, full-width Operation log & Draft drawers, and regenerated Phosphor icon subset (#43).
- Bumped `rcgen` from `0.14.10` to `0.14.12` (#41).

## 0.1.0-alpha.13 - prepared

macOS-only cut: if Restart cannot write `/Applications`, still open the staged update so the new build can self-promote. See [alpha.13 notes](docs/releases/0.1.0-alpha.13.md).

- Fall back to staged launch when Applications install fails on Restart.

## 0.1.0-alpha.12 - prepared

macOS-only cut: elevate with an administrator password prompt when `/Applications/DIRLARK.app` is not writable. See [alpha.12 notes](docs/releases/0.1.0-alpha.12.md) for release limits and signing status.

- On permission failure installing into `/Applications`, retry via `osascript` administrator privileges and restore ownership to the current user.

## 0.1.0-alpha.11 - prepared

macOS-only cut: Check for Updates selects the highest newer semver, not the first GitHub API hit. See [alpha.11 notes](docs/releases/0.1.0-alpha.11.md) for release limits and signing status.

- From older alphas (for example 7), offer the newest available release directly instead of an intermediate tag.

## 0.1.0-alpha.10 - prepared

macOS-only cut: promote a staged launch into `/Applications` so Dock/Finder stay on the new build after upgrades from older Restart paths. See [alpha.10 notes](docs/releases/0.1.0-alpha.10.md) for release limits and signing status.

- When launched from `Application Support/dirlark/versions`, copy into `/Applications` and relaunch (#59).

## 0.1.0-alpha.9 - prepared

macOS Restart installs into `/Applications`, updater staging/AppleDouble fixes, and GitHub as publish mirror only. See [alpha.9 notes](docs/releases/0.1.0-alpha.9.md) for release limits and signing status.

- Restart copies the staged `DIRLARK.app` into `/Applications` before relaunch so Dock/Finder stay on the new build (#57).
- Replace leftover stage directories on Retry; skip AppleDouble/`__MACOSX` zip members when staging; refuse AppleDouble in signed packaging (#56).
- Remove GitHub Actions workflows; day-to-day CI stays on the canonical forge, with GitHub used only for public releases.

## 0.1.0-alpha.8 - prepared

Connected sidebar row wrapping so collapsed Connection chrome does not overflow Disconnect / settings controls. See [alpha.8 notes](docs/releases/0.1.0-alpha.8.md) for release limits and signing status.

- Wrap connected Connection identity/TLS cues; put Disconnect and Connection settings on their own right-aligned row; stack Directory "Rows per page" label above its control (#33).

## 0.1.0-alpha.7 - published 2026-12-11 UTC

Check for Updates menu and header status pill, connected sidebar layout, rustls/eframe upgrades, and dependency bumps. See [alpha.7 notes](docs/releases/0.1.0-alpha.7.md) for release limits and signing status.

- Added macOS **Check for Updates...** menu and About trigger wired to the in-app updater, with a compact header status pill for Checking / Available / Downloading / Ready / Failed / Up to date. Staged Ready updates are preserved across re-checks; Available / Downloading / Ready pills stay visible until acted on (#30).
- Hostname-check-skipped trust uses warning tone; status messages use explicit Info / Warning / Error severity; discard draft is two-step; UI symbols route through Phosphor icons (#30).
- Collapsed Connection panel while connected so the Directory tree uses remaining sidebar height (#27).
- Migrated TLS to `rustls` 0.23.48 with `aws-lc-rs` (#28).
- Bumped `eframe` / egui to 0.38.0 with Windows pin and API updates (#29).
- Bumped `flate2` to 1.1.11 (#22), `dbus-secret-service-keyring-store` to 1.1.0 (#23), and `zip` to 9.9.0 (#24).

## 0.1.0-alpha.6 - prepared

Replica TLS hostname bypass option, in-app update checker foundation, and dependency security updates. See [alpha.6 notes](docs/releases/0.1.0-alpha.6.md) for release limits and signing status.

- Added optional `tls_skip_hostname_verification` checkbox in connection profiles to allow connecting to directory replicas or IP endpoints presenting generic SAN certificates. Hostname bypass strictly requires a non-empty user CA bundle; public root CAs are prohibited for this mode. Chain validity and cryptographic signatures remain mandatory (Issue #18).
- Added an in-app background update engine and status pill for update notifications, release asset staging, and seamless in-place application restart (Issue #19).
- Upgraded `url` to 2.5.9 resolving `RUSTSEC-2026-0592`, alongside open Dependabot dependency updates.

## 0.1.0-alpha.5 - published 2026-10-27 UTC

Display-only TLS connection evidence, a native credential-store self-test and a Tokio dependency update. See [alpha.5 notes](docs/releases/0.1.0-alpha.5.md) for release limits and signing status.

- Added a display-only TLS security panel showing the negotiated TLS version (1.2 or 1.3) and peer-certificate evidence, with PEM export. The panel does not display the cipher suite. TLS verification remains mandatory; the panel does not validate or change trust.
- Added `dirlark --keychain-selftest`, a headless create/read/delete probe that creates and deletes one uniquely named temporary record in the native credential store (no window, no directory, no existing credential read). `examples/keyring_smoke` now shares its code.
- Updated Tokio from 1.53.3 to 1.54.1.
- Added `tools/release_sign_local.py`, a maintainer-only command to sign and notarize the macOS archive in a draft, verify it, replace draft assets with rollback on failure, and leave publishing as a separate decision.
- Updated pinned GitHub artifact actions to upload-artifact v7.0.2 and download-artifact v8.0.2. Public development also gained a safety guard, CODEOWNERS and Dependabot Signed-off-by trailer support.

## 0.1.0-alpha.4 - published 2026-10-21 UTC

Security update, credential-safety fix, icons and optional macOS Developer ID signing. Windows and Linux archives stay unsigned; whether a macOS download is signed is stated only by the release notes' signing-status line for that archive.

- Security: `rustls-webpki` 0.103.15 -> 0.103.16 (RUSTSEC-2026-0382, distrusted emSign intermediates); the alpha.3 source locked 0.103.15 and no alpha.3 download was ever published (public `main` keeps 0.103.15 until alpha.4).
- A password (typed, remembered or saved) with a blank Bind DN no longer connects (it silently bound anonymously); anonymous connect without a password is unchanged. Bind-on-the-wire tests added.
- Non-secret ppolicy operational attributes (`pwdChangedTime`, `pwdPolicySubentry`, `pwdAccountLockedTime`, `pwdFailureTime`, `pwdReset`) are displayed; `userPassword`, `pwdHistory` and other credential-like attributes stay hidden.
- Application icon (macOS, Windows, Linux, window/dock) and an open-licensed UI icon set (Phosphor Icons, MIT) with tree icons by object class, tab/toolbar icons and compact Copy icons with tooltips and accessible names.
- macOS Developer ID signing and notarization tooling (`tools/sign_notarize_macos.py`, run locally by the maintainer; CI is unchanged).
- Polish: Rows per page range hint, zero-rows wildcard hint, explicit plain-`ldap://` refusal text, connection form scroll reset on profile switch.

See [alpha.4 notes](docs/releases/0.1.0-alpha.4.md) and [signing process](docs/releases/signing.md).

## 0.1.0-alpha.3 - prepared, unreleased

Usability, credential-management, diagnostics and packaging fixes following manual macOS testing of alpha.2 (never published). Still unsigned and not Developer-ID signed or notarized.

- System clipboard (`arboard` via `eframe`) enabled on macOS, Linux and Windows so copy/paste works across applications, plus Enter-to-connect in endpoint, base DN, bind DN and password fields.
- Saved-password indicator and explicit **Forget** button backed by OS keychain probing and verified deletion on the stored profile identity, optional keychain cleanup on profile delete, persistent Dark/Light theme selection, and Save profile kept available while connected.
- Actionable TLS certificate/hostname/CA error messages, human-readable LDAP result-code explanations, preserved hand-edited search filters, clearer LDIF preview/import errors, `~` path expansion and Finder/Explorer path hints, and a **Copy log** button.
- Scrollable unclipped About window, UTC-normalized `YYYY-MM-DD HH:MM:SS UTC` certificate validity timestamps, and `--remap-path-prefix` stripping of local build paths from packaged binaries.

See [alpha.3 notes](docs/releases/0.1.0-alpha.3.md).

## 0.1.0-alpha.2 - prepared, unreleased

Packaging fix only; no application changes since alpha.1 (never published).

- macOS: the app bundle now gets an ad-hoc seal covering Info.plist and resources, verified again after zip and extraction. alpha.1 downloads were reported by Gatekeeper as "damaged". Still not Developer-ID signed or notarized.

See [alpha.2 notes](docs/releases/0.1.0-alpha.2.md).

## 0.1.0-alpha.1 - prepared, unreleased

First public pre-release candidate of DIRLARK, an original Rust/egui LDAP browser/editor inspired by Apache Directory Studio.

- Verified LDAPS, anonymous/simple bind, saved server profiles and explicit native credential-store opt-in.
- Lazy, virtualized tree/results with bounded paging, cancellation, server-limit warnings and optional sort/VLV.
- Smart/raw search, schema browsing, entry inspection/editing, preview-before-Apply and LDIF import/export.
- Credential fields masked in display/copy/preview and omitted from exports unless explicitly opted in.
- Local display-only certificate decoding/counts, individually copyable values and resizable attribute pane.
- Dark/light themes, visible tree selection/loading/empty states and About/build identity.

See [alpha release notes](docs/releases/0.1.0-alpha.1.md) for platform limits and [candidate checklist](docs/release-candidate.md). This entry is not evidence that a tag or release exists.
