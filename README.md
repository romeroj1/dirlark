<p align="center"><img src="docs/banner.svg" alt="DIRLARK — a native directory workbench" width="900"></p>

[![CI](https://github.com/romeroj1/dirlark/actions/workflows/ci.yml/badge.svg)](https://github.com/romeroj1/dirlark/actions/workflows/ci.yml)
![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)
![Rust 1.97.1](https://img.shields.io/badge/Rust-1.97.1-orange)

DIRLARK is a native Rust LDAP browser/editor for macOS, Linux and Windows. Browse lazily, search with bounded paging, inspect and edit entries, preview changes, import/export LDIF and browse schema. Public certificate attributes have a local, display-only viewer. This is an early development snapshot; the alpha.4 macOS archive is Developer ID signed and notarized, while Windows and Linux releases are unsigned. The alpha.5 macOS signing status is stated in its release notes. No installer is provided.

**AI disclosure:** AI coding agents wrote the code, tests and documentation under Johann's direction. He tried the tool and chose what to keep. Support is best-effort with no promises unless stated; read the code before depending on it.

Inspired by Apache Directory Studio; not affiliated with or endorsed by the Apache Software Foundation. This is original Rust code: no Apache/Eclipse implementation, icons or branding are included. See [NOTICE](NOTICE) and [provenance](docs/provenance.md).

## Pre-release downloads and installation

The **0.1.0-alpha.13** release is being prepared (Restart falls back to the staged app when `/Applications` is not writable). Once approved and published, its pre-release downloads and SHA256SUMS will be on [GitHub Releases](https://github.com/romeroj1/dirlark/releases). No installer or DMG is provided; updating a root-owned `/Applications` copy may prompt for credentials once. [Alpha.13 notes and limitations](docs/releases/0.1.0-alpha.13.md) · [Changelog](CHANGELOG.md).

| Platform | Planned download | Runtime evidence / limits |
|---|---|---|
| Windows x64 | ZIP, native MSVC build | Earlier no-GPU VM: anonymous verified LDAPS and certificate viewer confirmed; real-GPU/high-DPI/Credential Manager untested |
| macOS arm64 | ZIP containing DIRLARK.app | Earlier Apple Silicon runtime confirmed; broader Keychain/managed-Mac flows untested |
| Linux x86_64 | tar.gz | CI headless rendering/private Secret Service roundtrip; full interactive desktop flows untested |
| Intel macOS | None | Not built/tested; excluded |

Download the matching archive **and SHA256SUMS from the same release**. Before extracting, macOS: `shasum -a 256 <archive.zip>`; Linux: `sha256sum <archive.tar.gz>`; Windows PowerShell: `Get-FileHash <archive.zip> -Algorithm SHA256`. Compare the complete digest to that archive's manifest line. On macOS/Linux, `shasum -a 256 -c SHA256SUMS` / `sha256sum -c SHA256SUMS` verifies all listed files when downloaded. Hashes detect changed downloads, not a trusted publisher signature.

- Windows: extract the ZIP and run dirlark.exe as a standard user. DirectX 12 hardware or WARP is required; `--software-rendering` selects WARP. SmartScreen/Smart App Control or company policy may block this unsigned application. Only use a permitted per-file exception after verifying the source/hash; ask your administrator if blocked. Never disable protections.
- macOS arm64: extract the ZIP with Finder, Archive Utility or `ditto -x -k <archive.zip> <destination>`; plain `unzip` may add AppleDouble `._` files that make `codesign --strict` fail. Copy DIRLARK.app to a user-writable Applications folder, then open. A release is Developer-ID signed and notarized only if its release notes say so ([signing process](docs/releases/signing.md)); earlier alphas and any archive whose own notes do not say so are unsigned. **Verify a signed app** before opening it: `codesign --verify --deep --strict -vv DIRLARK.app` (no errors), `codesign -dvv DIRLARK.app 2>&1 | grep -E 'Authority|TeamIdentifier|flags'` (Authority `Developer ID Application`, hardened `runtime` flag, Team ID `4WH9YXBKP7`, the only Team ID of official releases; the signed archive's release notes repeat it. Any other value means do not run the app), `spctl --assess --type execute -vv DIRLARK.app` (`accepted`, `source=Notarized Developer ID`) and `xcrun stapler validate DIRLARK.app`. If any of these fails, do not run the app. For an unsigned bundle, Gatekeeper blocks first launch of an unapproved bundle (and macOS security policy may also terminate `DIRLARK.app/Contents/MacOS/dirlark --version` from Terminal with `SIGKILL` / exit 137 before the app is approved). If permitted after verifying the source/hash, use System Settings → Privacy & Security → Open Anyway for this app, then launch or run `--version`. Managed policy may prohibit it; never disable Gatekeeper or remove quarantine globally. [Apple guidance](https://support.apple.com/en-us/102445).
- Linux x86_64: extract and run `./dirlark`. This is not an AppImage; a compatible glibc and system OpenGL/EGL, X11/Wayland/xkbcommon and D-Bus libraries are required. BUILD.json records the build target/compiler. Missing/locked Secret Service must not cause plaintext password storage.

Uninstall by removing the extracted directory/app. Profiles and native OS credential records remain separate user data; remove only your own DIRLARK records explicitly through OS settings if desired. Public builds use a separate profile/keychain namespace from internal builds. About and `--version` show identity; BUILD.json records exact public source provenance. `DEPENDENCIES.json` and `third-party/` are generated from the complete locked `Cargo.lock` across all supported target platforms, so platform-specific crates (such as Linux X11/Wayland/D-Bus or Windows system bindings) appear in the licence bundle on every platform by design. Password persistence is experimental on untested platforms; leave it unchecked for session-only use. The in-app updater checks GitHub releases and downloads only after an explicit click. It verifies SHA256SUMS before staging, but does not verify publisher signatures, Authenticode or macOS notarization before relaunch.

## Build and run

Install [Rust through rustup](https://rustup.rs/) using its documented installation method. The repository pins Rust 1.97.1 and Cargo.lock. Linux needs a compiler, pkg-config, D-Bus development libraries and the X11/Wayland/OpenGL development stack; the public CI helper documents the Ubuntu package list. macOS needs Xcode Command Line Tools. Windows uses the MSVC Rust toolchain and Visual Studio C++ Build Tools/Windows SDK.

```text
cargo build --locked
cargo run --locked
cargo run --locked -- --version
```

macOS/Linux use OpenGL 2.0+; Windows uses DirectX 12 with hardware or WARP software rendering. On a GPU-less Windows VM, use `cargo run --locked -- --software-rendering`. A stripped-down Windows installation may need the Windows Graphics Tools optional feature for DX12 WARP. Windows startup errors use a native dialog and fixed, non-secret diagnostics in `%LOCALAPPDATA%/Dirlark/startup.log`. No diagnostic data is uploaded.

## Connect and authenticate

Enter an authorized server such as `ldaps://directory.example.org:636` and a base such as `dc=example,dc=org`. Leave bind DN and password blank for anonymous access if the server permits it. Simple bind requires an explicit nonempty password. Use the system trust store or select your CA bundle. Certificate chain, validity and TLS signature checks are always required. Hostname verification is on by default; a profile can opt to skip only hostname matching for a trusted replica/IP connection, but this requires an explicit CA bundle and uses only that bundle's roots (system/public roots are excluded). Since names are not checked, a CA in the selected bundle could issue a certificate for a different endpoint; select a tightly controlled CA and use only for a replica you trust. There is no full certificate-verification bypass, plaintext LDAP or StartTLS downgrade. Directory access, server limits and permissions remain the server administrator's policy.

After connecting, use the lock beside the TLS status to inspect the server-sent certificate chain, protocol, trust source, validity, names and fingerprints. The panel is display-only: it never changes trust or verification. A leaf certificate expiring in fewer than 30 days is shown in amber; failed certificate verification is shown in red with a fixed reason. The chain can be saved as PEM.

Profiles store non-secret connection settings only. **Save password in OS keychain** is explicit opt-in: macOS Keychain, Windows Credential Manager or Linux Secret Service. If the service is unavailable, credentials stay session-only; there is no plaintext fallback. Credentials are scoped to profile ID, endpoint and bind DN. The public build uses the separate profile scope `Dirlark-Public` and keychain service `io.github.romeroj1.dirlark`, and does not automatically load private-build profiles or credentials. Do not transfer sensitive profile data into bug reports.

The application can also run the native credential-store probe headlessly: `dirlark --keychain-selftest` prints `PASS` or `FAIL` and exits 0 or 1 without opening a window or contacting a directory. It creates one uniquely named record and removes it, never reads an existing credential and never prints a value. Release tooling runs it against a freshly signed build.

## Entry and DIT changes

- **New Entry…** is available from the tree context menu, Entry actions, and the command palette. Select a parent, enter the RDN attribute/value, and choose objectClass names from loaded schema or type them manually. Load schema to populate inherited MUST/MAY fields; additional fields can be entered manually. The RDN value is escaped automatically. Client schema metadata is guidance; the server remains authoritative.
- **Rename / Move…** stages a ModifyDN with source and destination DNs, the destination parent, and the delete-old-RDN flag. Review the before/after DN and explicitly confirm the rename before applying. A server-side move may include descendants. The source snapshot is checked again before writing.
- **Duplicate / Copy Entry…** stages an Add at a new DN. **Copy Subtree…** first reads a complete bounded snapshot: at most 250 entries, 16 MiB total, and 2 MiB per entry. Oversized, cancelled, referred, or incomplete reads stage nothing. Additions are ordered parent-first and still require review and Apply. Credential and operational attributes are always excluded, including when credential LDIF export is enabled. DN-valued references retain their original values; this is not a reference-rewriting or cross-connection migration tool.
- In the Entry table, **+ Value**, **Edit value**, and **Delete value** stage precise operations. Editing a multi-valued attribute deletes the selected old value and adds its replacement; siblings are untouched. A single-valued edit uses Replace. Binary values open as base64. Read-only/credential values cannot be edited or copied through these actions. Conflicting full-attribute drafts must be reviewed first.
- LDIF import supports add, modify, delete, moddn, and modrdn. Rename records require newrdn and deleteoldrdn (0 or 1), with optional newsuperior. URL values and controls remain rejected; files are limited to 16 MiB and 250 records. Imported renames load source snapshots before preview. The review dialog can copy change records as LDIF and exports canonical moddn records; optimistic snapshots are not serialized into LDIF.

No lifecycle action writes directly. Drafts flow through the shared preview and explicit Apply. Optimistic checks reload the original entry before applying; they are not a server transaction. Multi-entry applies can partially succeed and stop at the first error. Existing draft operations must be applied or discarded before starting another lifecycle operation. LDAPS verification, Root DSE write protection, and bounded lazy browsing remain unchanged.

## Search and inspection tools

- Search Options in the sidebar let you choose requested attributes and alias dereferencing (Never, InSearching, FindingBase, Always). Results show DN plus those attributes; an empty attribute list defaults to cn. Wildcards expand returned cached attributes, with a maximum of 256 displayed/exported columns. Credential columns stay masked. CSV export includes only cached rows, joins multi-valued cells, encodes binary values as base64, and escapes spreadsheet formulas. Export asks for a new local file path and never overwrites existing files.
- Saved searches and DN bookmarks belong to the selected saved connection profile in profiles.json. Save, load, or delete query definitions; loading a definition does not run it until you click Search. Bookmark the selected DN, click a bookmark to load it, or remove it. Definitions and DNs may contain sensitive directory information; credential filters cannot be saved. Connection passwords remain exclusively in the opt-in OS keychain.
- The Entry table shows bounded hex, JPEG/PNG previews, human-readable GeneralizedTime, and clickable DN values. DN links load the target through the existing entry-read path; pending writes must be applied or discarded first. Certificate values retain their separate display-only viewer. Image previews reject oversized dimensions before decoding.
- The Schema browser parses loaded ObjectClasses (SUP/MUST/MAY), AttributeTypes (syntax/single-value), Syntaxes, and MatchingRules. Export .schema or schema LDIF writes loaded objectClass and attributeType definitions. Syntax and matching-rule definitions remain visible in the browser; these export formats do not include them.
- The bottom Operation Log drawer includes Search Log and Modification Log tabs with Copy. These bounded session logs record search-page outcomes and applied writes, including the successful prefix of a partially failed batch. Credential values and credential filters are masked; raw server errors are excluded from structured logs. Logs clear when the connection data is reset and are never uploaded.
- Referrals default to Reject. Ignore explicitly drops referrals without opening another connection and marks paged results incomplete. When a referred response omits continuation controls, continuation closes. Referral following is unsupported. Write snapshots and subtree-copy preparation always reject referrals and do not dereference aliases, regardless of search settings.

## Safety and limits

- Changes require preview and explicit Apply; destructive LDIF changes require an additional confirmation. Review the target DN before writing.
- Credential attributes are masked for display/copy/preview and excluded from LDIF export by default. Including them requires a named, warned opt-in. Exported data can still be sensitive.
- Searches and tree children are lazy, paged and bounded, with cancellation and cache eviction. Page sizes are 25–500; server limits can be lower. Unsorted forward paging is the default; a nonempty server sort attribute explicitly opts a search into Sort/VLV when supported. Tree loads use subordinate booleans instead of child counts. Quick search uses exact matches for fewer than three characters and prefixes otherwise; explicit LDAP filters remain available. See [large-directory behavior](docs/large-directories.md).
- [Certificate parsing](docs/certificates.md) does not validate signatures, trust chains, revocation or hostnames. It does not fetch AIA/CRL/OCSP URLs.
- Password buffers use best-effort zeroization; LDAP/OS libraries can retain copies beyond the application's control.
- **Tools → Directory Report** (`Cmd/Ctrl+4`, also in the command palette) collects a read-only snapshot from the active authenticated connection. It includes RootDSE identity, captured certificate expiry, replication CSNs per context/SID, LMDB estimates, indexes, sanitized replication topology, monitor counters, top-level OU counts, configured default password policies, controls/extensions and server limits. Select another connected tab to compare snapshots, filter sections or differences, and copy or save Markdown. LDAP ACL denials and unsupported sections remain visible without failing the whole report.
- Reports use explicit attribute allowlists, never follow referrals or aliases, and issue no writes. Queries are limited to five seconds, 256 entries and 512 KiB; the entire collection has a 30-second / 2 MiB budget. At most eight naming contexts and eight configured default policies are queried. OU queries use OneLevel scope with a 100-container limit; counts describe immediate children, not subtree totals. Missing counts remain unknown. LMDB byte estimates assume 4 KiB pages and warn at 75%/90% used/max. Matching-SID CSN timestamp deltas can include clock skew; equal CSNs do not establish content equality. Config and monitor attributes may be hidden even when their containing entries are visible. Schema counts describe the tab's existing cache. Report files and clipboard text can contain directory names and operational metadata; export them only to an appropriate destination.
- No telemetry, analytics or crash upload. Tagged builds check GitHub Releases once at startup and then daily for a newer DIRLARK version; the request reveals the user's IP address and app version to GitHub, and sends no profile, LDAP, credential or directory data. Checking is read-only. An update is downloaded only after the user clicks its status pill, verified against the release's SHA256SUMS, and staged under the user's application data directory. Restarting into the staged version requires a second click. A checksum verifies transfer consistency; it is not a trusted publisher signature. Continue to follow the release notes and verify the platform signature/notarization where provided. Application directory connections remain user-initiated.

## Check and contribute

```text
cargo install --locked cargo-audit --version 0.22.2
cargo install --locked cargo-deny --version 0.20.2
python3 tools/public_ci.py install-gitleaks
make check
```

On Windows, invoke `python tools/public_ci.py check` if Make/python3 is unavailable. Public CI runs the same native gate on Linux, macOS and Windows; the corrected public snapshot passed all three hosted native gates (Windows, macOS and Linux). These checks do not establish interactive hardware or credential-store coverage; release candidates require their own checks. See [validation scope](docs/validation.md), [CONTRIBUTING](CONTRIBUTING.md), [Code of Conduct](CODE_OF_CONDUCT.md) and [SECURITY](SECURITY.md). Report bugs with synthetic data only.

More: [design and security invariants](docs/design.md), [platform support](docs/platforms.md), [large directories](docs/large-directories.md), [interface notes](docs/ux.md), [validation scope](docs/validation.md), [contributing](CONTRIBUTING.md).

Licensed under [Apache-2.0](LICENSE). Dependencies and Contributor Covenant retain their own licenses and attribution.
