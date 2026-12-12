//! Background release discovery and checksum-verified update staging.
use futures_util::StreamExt;
use serde::Deserialize;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::Command,
    sync::mpsc,
    time::Duration,
};

const API: &str = "https://api.github.com/repos/romeroj1/dirlark/releases?per_page=10";
const MAX_ARCHIVE: usize = 150 * 1024 * 1024;
const MAX_EXPANDED: u64 = 500 * 1024 * 1024;
const MAX_ENTRIES: usize = 20_000;
const MAX_EXECUTABLE: u64 = 150 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Checking,
    Current,
    Available {
        version: String,
        archive_url: String,
        sums_url: String,
        asset_name: String,
    },
    Downloading {
        version: String,
    },
    Ready {
        version: String,
        update: StagedUpdate,
    },
    Failed(String),
}

impl State {
    /// Short status line for the Check for Updates dialog / menu feedback.
    pub fn status_line(&self) -> String {
        match self {
            Self::Checking => "Checking for updates…".into(),
            Self::Current => "You're up to date.".into(),
            Self::Available { version, .. } => format!("Update {version} is available."),
            Self::Downloading { version } => format!("Downloading update {version}…"),
            Self::Ready { version, .. } => format!("Update {version} is ready. Restart to apply."),
            Self::Failed(message) => message.clone(),
        }
    }
}

enum CommandMessage {
    CheckNow,
    Download,
    Restart(StagedUpdate),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedUpdate {
    launch_path: PathBuf,
    executable_path: PathBuf,
    executable_sha256: [u8; 32],
}

impl StagedUpdate {
    /// Test-only placeholder; paths are not validated for launch.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            launch_path: PathBuf::from("/tmp/dirlark-staged-test"),
            executable_path: PathBuf::from("/tmp/dirlark-staged-test/dirlark"),
            executable_sha256: [0; 32],
        }
    }
}

pub struct Updater {
    commands: tokio::sync::mpsc::UnboundedSender<CommandMessage>,
    states: mpsc::Receiver<State>,
    state: State,
    /// False for `idle()` (dev / smoke); true after `start()` for stamped releases.
    enabled: bool,
}

#[derive(Deserialize)]
struct Release {
    draft: bool,
    prerelease: bool,
    tag_name: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

impl Updater {
    pub fn idle() -> Self {
        let (_tx, rx) = mpsc::channel();
        let (commands, _commands_rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            commands,
            states: rx,
            state: State::Current,
            enabled: false,
        }
    }
    pub fn start(ctx: eframe::egui::Context) -> Self {
        let (command_tx, command_rx) = tokio::sync::mpsc::unbounded_channel();
        let (state_tx, state_rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("dirlark-updater".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(runtime) = runtime {
                    runtime.block_on(run(command_rx, state_tx, ctx));
                }
            })
            .ok();
        Self {
            commands: command_tx,
            states: state_rx,
            state: State::Checking,
            enabled: true,
        }
    }

    pub fn state(&self) -> &State {
        &self.state
    }
    /// True when this updater can talk to GitHub (started for stamped release builds).
    pub fn enabled(&self) -> bool {
        self.enabled
    }
    /// Trigger an immediate GitHub release check (menu / UI "Check for Updates…").
    pub fn check_now(&self) {
        if self.enabled {
            let _ = self.commands.send(CommandMessage::CheckNow);
        }
    }
    pub fn download(&self) {
        let _ = self.commands.send(CommandMessage::Download);
    }
    pub fn restart(&self, update: StagedUpdate) {
        let _ = self.commands.send(CommandMessage::Restart(update));
    }
    pub fn poll(&mut self) {
        while let Ok(state) = self.states.try_recv() {
            self.state = state;
        }
    }
}

pub fn release_build_enabled() -> bool {
    let build = crate::build_info::current();
    release_identity_enabled(build.version, build.commit)
}

fn release_identity_enabled(version: &str, commit: &str) -> bool {
    commit != "dev" && semver::Version::parse(version).is_ok()
}

async fn run(
    mut commands: tokio::sync::mpsc::UnboundedReceiver<CommandMessage>,
    states: mpsc::Sender<State>,
    ctx: eframe::egui::Context,
) {
    let client = match reqwest::Client::builder()
        .user_agent(format!("DIRLARK/{}", crate::build_info::current().version))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || !trusted_redirect_url(attempt.url()) {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .build()
    {
        Ok(client) => client,
        Err(_) => {
            send_state(
                &states,
                &ctx,
                State::Failed("Update service unavailable".into()),
            );
            return;
        }
    };
    let mut available: Option<(String, String, String, String)> = None;
    let mut staged: Option<(String, StagedUpdate)> = None;
    let mut downloading_version: Option<String> = None;
    let mut check = tokio::time::interval(Duration::from_secs(60 * 60 * 24));
    loop {
        tokio::select! {
            _ = check.tick() => {
                // A staged Ready update must stay restartable across background polls.
                if let Some(state) = ready_if_staged(&staged) {
                    send_state(&states, &ctx, state);
                    continue;
                }
                match latest_release(&client).await {
                    Ok(Some(found)) => {
                        available = Some(found.clone());
                        send_state(&states, &ctx, State::Available { version: found.0, archive_url: found.1, sums_url: found.2, asset_name: found.3 });
                    }
                    Ok(None) => { available = None; send_state(&states, &ctx, State::Current); }
                    Err(_) => send_state(&states, &ctx, State::Failed("Could not check for updates".into())),
                }
            }
            message = commands.recv() => match message {
                Some(CommandMessage::CheckNow) => {
                    match apply_check_now(&staged, downloading_version.as_deref()) {
                        CheckNowAction::Emit(state) => {
                            send_state(&states, &ctx, state);
                            continue;
                        }
                        CheckNowAction::StartNetworkCheck => {
                            send_state(&states, &ctx, State::Checking);
                            match latest_release(&client).await {
                                Ok(Some(found)) => {
                                    available = Some(found.clone());
                                    send_state(&states, &ctx, State::Available { version: found.0, archive_url: found.1, sums_url: found.2, asset_name: found.3 });
                                }
                                Ok(None) => {
                                    available = None;
                                    send_state(&states, &ctx, State::Current);
                                }
                                Err(_) => send_state(&states, &ctx, State::Failed("Could not check for updates".into())),
                            }
                        }
                    }
                }
                Some(CommandMessage::Download) => if let Some(found) = available.clone() {
                    let version = found.0.clone();
                    downloading_version = Some(version.clone());
                    send_state(&states, &ctx, State::Downloading { version: version.clone() });
                    // Keep the command loop responsive so CheckNow can re-affirm Downloading
                    // instead of being deferred until staging finishes (and then racing Ready).
                    let stage = stage_release(&client, &found);
                    tokio::pin!(stage);
                    let staged_result = loop {
                        tokio::select! {
                            result = &mut stage => break result,
                            message = commands.recv() => match message {
                                Some(CommandMessage::CheckNow) => {
                                    match apply_check_now(&staged, downloading_version.as_deref()) {
                                        CheckNowAction::Emit(state) => {
                                            send_state(&states, &ctx, state);
                                        }
                                        CheckNowAction::StartNetworkCheck => {
                                            // downloading_version is set; apply_check_now must not choose this.
                                            send_state(
                                                &states,
                                                &ctx,
                                                State::Downloading { version: version.clone() },
                                            );
                                        }
                                    }
                                }
                                Some(CommandMessage::Download) | Some(CommandMessage::Restart(_)) => {}
                                None => return,
                            }
                        }
                    };
                    downloading_version = None;
                    match staged_result {
                        Ok(update) => {
                            staged = Some((version.clone(), update.clone()));
                            send_state(&states, &ctx, State::Ready { version, update });
                        }
                        Err(_) => {
                            send_state(&states, &ctx, State::Failed("Update could not be verified or staged".into()));
                        }
                    }
                },
                Some(CommandMessage::Restart(update)) => {
                    // Relaunch only after an explicit user click on the ready pill.
                    match spawn_ready(&update) {
                        Ok(()) => std::process::exit(0),
                        Err(message) => {
                            staged = None;
                            send_state(&states, &ctx, State::Failed(message));
                        }
                    }
                }
                None => return,
            }
        }
    }
}

/// When an update is already staged, CheckNow / background poll must keep Ready.
fn ready_if_staged(staged: &Option<(String, StagedUpdate)>) -> Option<State> {
    staged.as_ref().map(|(version, update)| State::Ready {
        version: version.clone(),
        update: update.clone(),
    })
}

/// Result of the CheckNow handler before any network call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CheckNowAction {
    /// Re-emit an existing progressive state (Ready or Downloading); do not start Checking.
    Emit(State),
    /// Clear to Checking and query GitHub Releases.
    StartNetworkCheck,
}

/// CheckNow handler decision used by the updater worker (and unit tests).
///
/// - Staged Ready wins: never drop a verified payload for a fresh check.
/// - In-progress Downloading is preserved: do not jump to Checking mid-download.
/// - Otherwise proceed to a network check.
fn apply_check_now(
    staged: &Option<(String, StagedUpdate)>,
    downloading_version: Option<&str>,
) -> CheckNowAction {
    if let Some(state) = ready_if_staged(staged) {
        return CheckNowAction::Emit(state);
    }
    if let Some(version) = downloading_version {
        return CheckNowAction::Emit(State::Downloading {
            version: version.to_owned(),
        });
    }
    CheckNowAction::StartNetworkCheck
}

fn send_state(states: &mpsc::Sender<State>, ctx: &eframe::egui::Context, state: State) {
    let _ = states.send(state);
    ctx.request_repaint();
}

async fn latest_release(
    client: &reqwest::Client,
) -> Result<Option<(String, String, String, String)>, ()> {
    let current = semver::Version::parse(crate::build_info::current().version).map_err(|_| ())?;
    let response = client
        .get(API)
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?;
    let releases: Vec<Release> = response.json().await.map_err(|_| ())?;
    select_latest_release(&current, &releases)
}

/// Prefer the highest semver newer than `current`, not the first hit in GitHub's
/// created_at ordering (which can offer alpha.9 before alpha.10).
fn select_latest_release(
    current: &semver::Version,
    releases: &[Release],
) -> Result<Option<(String, String, String, String)>, ()> {
    let mut best: Option<(semver::Version, String, String, String, String)> = None;
    for release in releases.iter().filter(|r| !r.draft) {
        let tag = release
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&release.tag_name);
        let Ok(version) = semver::Version::parse(tag) else {
            continue;
        };
        if version <= *current || !release_channel_allows(current, release.prerelease) {
            continue;
        }
        if best
            .as_ref()
            .is_some_and(|(best_ver, ..)| version <= *best_ver)
        {
            continue;
        }
        let Some(archive_name) = platform_archive(&release.tag_name) else {
            continue;
        };
        let archive = release.assets.iter().find(|a| a.name == archive_name);
        let sums = release.assets.iter().find(|a| a.name == "SHA256SUMS");
        let (Some(archive), Some(sums)) = (archive, sums) else {
            continue;
        };
        trusted_release_asset(
            &archive.browser_download_url,
            &release.tag_name,
            &archive.name,
        )?;
        trusted_release_asset(&sums.browser_download_url, &release.tag_name, &sums.name)?;
        best = Some((
            version,
            release.tag_name.clone(),
            archive.browser_download_url.clone(),
            sums.browser_download_url.clone(),
            archive.name.clone(),
        ));
    }
    Ok(best.map(|(_, tag, archive, sums, name)| (tag, archive, sums, name)))
}

fn release_channel_allows(current: &semver::Version, release_is_prerelease: bool) -> bool {
    !current.pre.is_empty() || !release_is_prerelease
}

fn trusted_release_asset(value: &str, tag: &str, asset_name: &str) -> Result<(), ()> {
    let url = url::Url::parse(value).map_err(|_| ())?;
    if safe_component(tag).is_ok()
        && !asset_name.is_empty()
        && !asset_name.contains('/')
        && !asset_name.contains('\\')
        && asset_name != "."
        && asset_name != ".."
        && url.scheme() == "https"
        && url.host_str() == Some("github.com")
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
        && url.query().is_none()
        && url.fragment().is_none()
    {
        let segments: Vec<_> = url.path_segments().ok_or(())?.collect();
        if segments.as_slice()
            == [
                "romeroj1", "dirlark", "releases", "download", tag, asset_name,
            ]
        {
            Ok(())
        } else {
            Err(())
        }
    } else {
        Err(())
    }
}

fn trusted_redirect_url(url: &url::Url) -> bool {
    const ALLOWED_HOSTS: &[&str] = &[
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    ];
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|host| ALLOWED_HOSTS.contains(&host))
        && url.username().is_empty()
        && url.password().is_none()
        && url.port_or_known_default() == Some(443)
}

fn platform_archive(tag: &str) -> Option<String> {
    // Release assets are named dirlark-<semver>-<target>, without a leading 'v'.
    // GitHub tag_name often includes 'v' (v0.1.0-alpha.7); keep that 'v' only for
    // /releases/download/<tag>/<asset> URL checks via trusted_release_asset.
    let version = tag.strip_prefix('v').unwrap_or(tag);
    let target = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "aarch64-apple-darwin.zip"
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc.zip"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu.tar.gz"
    } else {
        return None;
    };
    Some(format!("dirlark-{version}-{target}"))
}

async fn read_bounded(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, ()> {
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Err(());
    }
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ())?;
        if bytes.len().saturating_add(chunk.len()) > cap {
            return Err(());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn stage_release(
    client: &reqwest::Client,
    release: &(String, String, String, String),
) -> Result<StagedUpdate, ()> {
    let archive_response = client
        .get(&release.1)
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?;
    let archive = read_bounded(archive_response, MAX_ARCHIVE).await?;
    let sums_response = client
        .get(&release.2)
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?;
    let sums = read_bounded(sums_response, 64 * 1024).await?;
    let sums = std::str::from_utf8(&sums).map_err(|_| ())?;
    let expected = checksum_for(sums, &release.3).ok_or(())?;
    let actual = ring::digest::digest(&ring::digest::SHA256, &archive);
    let actual = actual
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
        return Err(());
    }

    let root = versions_root()?;
    let version_dir = root.join(safe_component(&release.0)?);
    fs::create_dir_all(&root).map_err(|_| ())?;
    // A prior failed or interrupted stage can leave this directory behind. create_dir
    // alone then fails forever on Retry; always replace the version slot.
    prepare_version_dir(&version_dir)?;
    let result = if release.3.ends_with(".zip") {
        extract_zip(&archive, &version_dir)
    } else {
        extract_tar_gz(&archive, &version_dir)
    };
    let executables = match result {
        Ok(executables) => executables,
        Err(()) => {
            let _ = fs::remove_dir_all(&version_dir);
            return Err(());
        }
    };
    let executable_name = if cfg!(target_os = "windows") {
        "dirlark.exe"
    } else {
        "dirlark"
    };
    let Some(executable) = executables
        .into_iter()
        .find(|p| p.file_name().is_some_and(|n| n == executable_name))
    else {
        let _ = fs::remove_dir_all(&version_dir);
        return Err(());
    };
    let executable_sha256 = match sha256_file(&executable) {
        Ok(digest) => digest,
        Err(()) => {
            let _ = fs::remove_dir_all(&version_dir);
            return Err(());
        }
    };
    #[cfg(target_os = "macos")]
    let Some(launch_path) = executable
        .ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "DIRLARK.app"))
        .map(Path::to_path_buf)
    else {
        let _ = fs::remove_dir_all(&version_dir);
        return Err(());
    };
    #[cfg(not(target_os = "macos"))]
    let launch_path = executable.clone();
    Ok(StagedUpdate {
        launch_path,
        executable_path: executable,
        executable_sha256,
    })
}

fn versions_root() -> Result<PathBuf, ()> {
    Ok(directories::ProjectDirs::from("", "", "dirlark")
        .ok_or(())?
        .data_dir()
        .join("versions"))
}

/// Ensure `version_dir` exists and is empty. Removes any leftover tree from a
/// previous attempt (including cases where `DIRLARK.app` was moved aside and
/// docs/third-party debris remained).
fn prepare_version_dir(version_dir: &Path) -> Result<(), ()> {
    if version_dir.exists() {
        fs::remove_dir_all(version_dir).map_err(|_| ())?;
    }
    fs::create_dir(version_dir).map_err(|_| ())
}

fn sha256_file(path: &Path) -> Result<[u8; 32], ()> {
    let mut file = File::open(path).map_err(|_| ())?;
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer).map_err(|_| ())?;
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64).ok_or(())?;
        if total > MAX_EXECUTABLE {
            return Err(());
        }
        context.update(&buffer[..read]);
    }
    context.finish().as_ref().try_into().map_err(|_| ())
}

fn validate_staged_paths(root: &Path, update: &StagedUpdate) -> Result<(PathBuf, PathBuf), ()> {
    let root = fs::canonicalize(root).map_err(|_| ())?;
    let launch = fs::canonicalize(&update.launch_path).map_err(|_| ())?;
    let executable = fs::canonicalize(&update.executable_path).map_err(|_| ())?;
    if !launch.starts_with(&root) || !executable.starts_with(&root) || !executable.is_file() {
        return Err(());
    }
    #[cfg(target_os = "macos")]
    if !launch.is_dir()
        || launch.file_name().is_none_or(|name| name != "DIRLARK.app")
        || !executable.starts_with(&launch)
        || executable.file_name().is_none_or(|name| name != "dirlark")
    {
        return Err(());
    }
    #[cfg(not(target_os = "macos"))]
    if launch != executable
        || executable.file_name().is_none_or(|name| {
            name != if cfg!(target_os = "windows") {
                "dirlark.exe"
            } else {
                "dirlark"
            }
        })
    {
        return Err(());
    }
    Ok((launch, executable))
}

#[allow(dead_code)]
fn staged_binary_matches(path: &Path, expected: &[u8; 32]) -> bool {
    sha256_file(path).is_ok_and(|actual| constant_time_eq(&actual, expected))
}

fn checksum_for(manifest: &str, filename: &str) -> Option<String> {
    manifest.lines().find_map(|line| {
        let (hash, name) = line.split_once("  ")?;
        (name == filename && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}
fn safe_component(value: &str) -> Result<&str, ()> {
    let version = value.strip_prefix('v').unwrap_or(value);
    if value.is_empty() || value.len() > 80 || semver::Version::parse(version).is_err() {
        Err(())
    } else {
        Ok(value)
    }
}
fn safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && !path
            .to_string_lossy()
            .chars()
            .any(|ch| ch == '\\' || ch == ':')
        && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// macOS `ditto -c -k` zips often embed AppleDouble (`._*`) and `__MACOSX`.
/// Extracting those into a signed `.app` adds unsealed files and Gatekeeper
/// reports the app as damaged. Skip them; real payload entries stay intact.
fn is_apple_metadata(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => {
            let name = name.to_string_lossy();
            name == "__MACOSX" || name.starts_with("._")
        }
        _ => false,
    })
}

fn extract_zip(bytes: &[u8], root: &Path) -> Result<Vec<PathBuf>, ()> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|_| ())?;
    if archive.len() > MAX_ENTRIES {
        return Err(());
    }
    archive.validate_header_consistency().map_err(|_| ())?;
    let mut total = 0u64;
    let mut executables = Vec::new();
    for index in 0..archive.len() {
        let mut member = archive.by_index(index).map_err(|_| ())?;
        let relative = member.enclosed_name().ok_or(())?.to_path_buf();
        let member_name = member.name().map_err(|_| ())?;
        if !safe_relative(&relative) || member_name.contains('\\') {
            return Err(());
        }
        if is_apple_metadata(&relative) {
            continue;
        }
        if member
            .unix_mode()
            .is_some_and(|mode| !matches!(mode & 0o170000, 0 | 0o100000 | 0o040000))
        {
            return Err(());
        }
        total = total.checked_add(member.size()).ok_or(())?;
        if total > MAX_EXPANDED {
            return Err(());
        }
        let destination = root.join(relative);
        if member.is_dir() {
            fs::create_dir_all(&destination).map_err(|_| ())?;
            continue;
        }
        let parent = destination.parent().ok_or(())?;
        fs::create_dir_all(parent).map_err(|_| ())?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
            .map_err(|_| ())?;
        std::io::copy(&mut member, &mut file).map_err(|_| ())?;
        file.flush().map_err(|_| ())?;
        if member.unix_mode().is_some_and(|mode| mode & 0o111 != 0) {
            set_executable(&destination)?;
        }
        if destination
            .file_name()
            .is_some_and(|n| n == "dirlark" || n == "dirlark.exe")
        {
            executables.push(destination);
        }
    }
    Ok(executables)
}

fn extract_tar_gz(bytes: &[u8], root: &Path) -> Result<Vec<PathBuf>, ()> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let entries = archive.entries().map_err(|_| ())?;
    let mut total = 0u64;
    let mut count = 0usize;
    let mut executables = Vec::new();
    for entry in entries {
        let mut entry = entry.map_err(|_| ())?;
        count += 1;
        if count > MAX_ENTRIES {
            return Err(());
        }
        let relative = entry.path().map_err(|_| ())?.into_owned();
        if !safe_relative(&relative)
            || !(entry.header().entry_type().is_file() || entry.header().entry_type().is_dir())
        {
            return Err(());
        }
        if is_apple_metadata(&relative) {
            continue;
        }
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(root.join(relative)).map_err(|_| ())?;
            continue;
        }
        let size = entry.header().size().map_err(|_| ())?;
        total = total.checked_add(size).ok_or(())?;
        if total > MAX_EXPANDED {
            return Err(());
        }
        let destination = root.join(relative);
        fs::create_dir_all(destination.parent().ok_or(())?).map_err(|_| ())?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
            .map_err(|_| ())?;
        std::io::copy(&mut entry, &mut file).map_err(|_| ())?;
        if entry.header().mode().unwrap_or(0) & 0o111 != 0 {
            set_executable(&destination)?;
        }
        if destination
            .file_name()
            .is_some_and(|n| n == "dirlark" || n == "dirlark.exe")
        {
            executables.push(destination);
        }
    }
    Ok(executables)
}

fn set_executable(_path: &Path) -> Result<(), ()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = fs::metadata(_path).map_err(|_| ())?.permissions();
        p.set_mode(p.mode() | 0o100);
        fs::set_permissions(_path, p).map_err(|_| ())?;
    }
    Ok(())
}

pub fn spawn_ready(update: &StagedUpdate) -> Result<(), String> {
    let root = versions_root().map_err(|_| "Could not locate staged update".to_owned())?;
    let (launch, executable) = validate_staged_paths(&root, update)
        .map_err(|_| "Staged update path is no longer valid".to_owned())?;
    if !staged_binary_matches(&executable, &update.executable_sha256) {
        return Err("Staged update executable changed after verification".into());
    }
    #[cfg(target_os = "macos")]
    {
        // Prefer /Applications so Dock / Spotlight / Finder reopen the new build.
        // If this running build cannot write Applications (admin-owned install without
        // elevation support), still open the staged copy so a newer build can
        // self-promote (including an admin-password retry).
        let open_path = match install_app_bundle(&launch, &applications_dirlark_app()) {
            Ok(installed) => {
                let installed_exe = installed.join("Contents/MacOS/dirlark");
                if !staged_binary_matches(&installed_exe, &update.executable_sha256) {
                    return Err("Installed update executable changed during copy".into());
                }
                installed
            }
            Err(_) => launch,
        };
        Command::new("/usr/bin/open")
            .arg("-n")
            .arg(&open_path)
            .spawn()
            .map(|_| ())
            .map_err(|_| "Could not start update".into())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Command::new(launch)
            .spawn()
            .map(|_| ())
            .map_err(|_| "Could not start staged update".into())
    }
}

#[cfg(target_os = "macos")]
fn applications_dirlark_app() -> PathBuf {
    PathBuf::from("/Applications/DIRLARK.app")
}

/// If this process was started from a staged update under Application Support
/// (old builds' Restart only `open`s that copy), promote it into `/Applications`
/// and relaunch from there so Dock/Spotlight stay on the new version.
///
/// Returns `Some(ExitCode)` when this process should exit after spawning the
/// installed app. Returns `None` when no promotion is needed.
#[cfg(target_os = "macos")]
pub fn promote_staged_launch_if_needed() -> Option<std::process::ExitCode> {
    let exe = std::env::current_exe().ok()?;
    let staged_app = staged_app_bundle_from_exe(&exe)?;
    let dest = applications_dirlark_app();
    let dest_exe = dest.join("Contents/MacOS/dirlark");
    if dest_exe.is_file() {
        let same = fs::read(&exe)
            .ok()
            .zip(fs::read(&dest_exe).ok())
            .is_some_and(|(a, b)| a == b);
        if same {
            return None;
        }
    }
    install_app_bundle(&staged_app, &dest).ok()?;
    Command::new("/usr/bin/open")
        .arg("-n")
        .arg(&dest)
        .spawn()
        .ok()?;
    Some(std::process::ExitCode::SUCCESS)
}

#[cfg(target_os = "macos")]
fn staged_app_bundle_from_exe(exe: &Path) -> Option<PathBuf> {
    // .../Application Support/dirlark/versions/<tag>/.../DIRLARK.app/Contents/MacOS/dirlark
    let versions = versions_root().ok()?;
    if !exe.starts_with(&versions) {
        return None;
    }
    exe.ancestors()
        .find(|path| path.file_name().is_some_and(|name| name == "DIRLARK.app"))
        .map(Path::to_path_buf)
}

/// Copy a verified staged `.app` onto `dest_app` (normally `/Applications/DIRLARK.app`).
/// Uses an adjacent temp name, swaps, then removes the previous bundle.
///
/// When the destination is `/Applications/DIRLARK.app` and the user-level copy
/// fails (admin-owned install), retries via `osascript` with administrator
/// privileges so macOS shows the password dialog, then `chown`s the app back to
/// the current user so later updates do not need elevation.
#[cfg(target_os = "macos")]
fn install_app_bundle(staged_app: &Path, dest_app: &Path) -> Result<PathBuf, String> {
    match install_app_bundle_user(staged_app, dest_app) {
        Ok(path) => Ok(path),
        Err(user_err) if dest_app == applications_dirlark_app() => {
            install_app_bundle_elevated(staged_app, dest_app).map_err(|elevated_err| {
                format!(
                    "{user_err} macOS may prompt for an administrator password to replace /Applications/DIRLARK.app. ({elevated_err})"
                )
            })?;
            Ok(dest_app.to_path_buf())
        }
        Err(user_err) => Err(user_err),
    }
}

#[cfg(target_os = "macos")]
fn install_app_bundle_user(staged_app: &Path, dest_app: &Path) -> Result<PathBuf, String> {
    if staged_app
        .file_name()
        .is_none_or(|name| name != "DIRLARK.app")
    {
        return Err("Staged update is not DIRLARK.app".into());
    }
    let parent = dest_app
        .parent()
        .ok_or_else(|| "Install destination has no parent directory".to_owned())?;
    if !parent.is_dir() {
        return Err(format!(
            "Install destination parent missing: {}",
            parent.display()
        ));
    }
    let staging = parent.join("DIRLARK.app.dirlark-update");
    let previous = parent.join("DIRLARK.app.dirlark-previous");
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::remove_dir_all(&previous);

    let status = Command::new("/usr/bin/ditto")
        .args(["--norsrc", "--noextattr"])
        .arg(staged_app)
        .arg(&staging)
        .status()
        .map_err(|_| "Could not copy update into Applications".to_owned())?;
    if !status.success() {
        let _ = fs::remove_dir_all(&staging);
        return Err("Could not copy update into Applications".into());
    }

    if dest_app.exists() && fs::rename(dest_app, &previous).is_err() {
        let _ = fs::remove_dir_all(&staging);
        return Err("Could not move the previous DIRLARK.app aside".into());
    }
    if fs::rename(&staging, dest_app).is_err() {
        let _ = fs::remove_dir_all(&staging);
        if previous.exists() {
            let _ = fs::rename(&previous, dest_app);
        }
        return Err("Could not install update into Applications".into());
    }
    let _ = fs::remove_dir_all(&previous);
    // Drop download quarantine if macOS attached it during copy.
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(dest_app)
        .status();
    Ok(dest_app.to_path_buf())
}

#[cfg(target_os = "macos")]
fn command_stdout_u32(program: &str, args: &[&str]) -> Result<u32, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|_| format!("Could not run {program}"))?;
    if !output.status.success() {
        return Err(format!("{program} failed"));
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .map_err(|_| format!("Could not parse {program} output"))
}

#[cfg(target_os = "macos")]
fn sh_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

#[cfg(target_os = "macos")]
fn applescript_string_literal(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(target_os = "macos")]
fn install_app_bundle_elevated(staged_app: &Path, dest_app: &Path) -> Result<(), String> {
    if dest_app != Path::new("/Applications/DIRLARK.app") {
        return Err("Elevated install is only allowed for /Applications/DIRLARK.app".into());
    }
    let versions = versions_root().map_err(|_| "Could not locate staged update".to_owned())?;
    if !staged_app.starts_with(&versions)
        || staged_app
            .file_name()
            .is_none_or(|name| name != "DIRLARK.app")
    {
        return Err("Elevated install source must be a staged DIRLARK.app".into());
    }
    let staged = staged_app
        .to_str()
        .ok_or_else(|| "Staged path is not valid UTF-8".to_owned())?;
    let dest = "/Applications/DIRLARK.app";
    let staging = "/Applications/DIRLARK.app.dirlark-update";
    let previous = "/Applications/DIRLARK.app.dirlark-previous";
    let uid = command_stdout_u32("/usr/bin/id", &["-u"])?;
    let gid = command_stdout_u32("/usr/bin/id", &["-g"])?;
    let shell = format!(
        "/bin/rm -rf {staging} {previous} && \
         /usr/bin/ditto --norsrc --noextattr {staged} {staging} && \
         if [ -e {dest} ]; then /bin/mv {dest} {previous}; fi && \
         /bin/mv {staging} {dest} && \
         /bin/rm -rf {previous} && \
         /usr/sbin/chown -R {uid}:{gid} {dest} && \
         /usr/bin/xattr -dr com.apple.quarantine {dest} || true",
        staged = sh_single_quote(staged),
        dest = sh_single_quote(dest),
        staging = sh_single_quote(staging),
        previous = sh_single_quote(previous),
    );
    let apple = format!(
        "do shell script {} with administrator privileges",
        applescript_string_literal(&shell)
    );
    let output = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&apple)
        .output()
        .map_err(|_| "Could not request administrator privileges".to_owned())?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("User canceled") || stderr.contains("-128") {
            return Err("Administrator password prompt was canceled".into());
        }
        return Err(format!(
            "Administrator install failed: {}",
            stderr.trim().chars().take(200).collect::<String>()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn checksum_requires_exact_filename_and_digest_shape() {
        assert_eq!(
            checksum_for(&format!("{}  app.zip\n", "a".repeat(64)), "app.zip"),
            Some("a".repeat(64))
        );
        assert_eq!(
            checksum_for(&format!("{}  other.zip\n", "a".repeat(64)), "app.zip"),
            None
        );
        assert_eq!(checksum_for("short  app.zip\n", "app.zip"), None);
    }
    #[test]
    fn rejects_unsafe_version_and_archive_paths() {
        assert!(safe_component("v0.1.0-alpha.6").is_ok());
        assert!(safe_component("../escape").is_err());
        assert!(!safe_relative(Path::new("../escape")));
        assert!(!safe_relative(Path::new("/absolute")));
        assert!(safe_relative(Path::new("release/dirlark")));
    }
    #[test]
    fn release_asset_requires_exact_repository_tag_and_asset_path() {
        let url =
            "https://github.com/romeroj1/dirlark/releases/download/v0.1.0-alpha.6/dirlark.zip";
        assert!(trusted_release_asset(url, "v0.1.0-alpha.6", "dirlark.zip").is_ok());
        for (url, tag, asset) in [
            (
                "http://github.com/romeroj1/dirlark/releases/download/v1.0.0/app.zip",
                "v1.0.0",
                "app.zip",
            ),
            (
                "https://github.com/attacker/dirlark/releases/download/v1.0.0/app.zip",
                "v1.0.0",
                "app.zip",
            ),
            (
                "https://github.com/romeroj1/dirlark/releases/download/v1.0.0/other.zip",
                "v1.0.0",
                "app.zip",
            ),
            (
                "https://github.com/romeroj1/dirlark/releases/download/v1.0.0/app.zip?x=1",
                "v1.0.0",
                "app.zip",
            ),
            (
                "https://github.com/romeroj1/dirlark/releases/download/v1.0.0/extra/app.zip",
                "v1.0.0",
                "app.zip",
            ),
        ] {
            assert!(trusted_release_asset(url, tag, asset).is_err(), "{url}");
        }
    }

    #[test]
    fn platform_archive_strips_leading_v_from_asset_name() {
        let Some(from_v_tag) = platform_archive("v0.1.0-alpha.7") else {
            // Unsupported host triples skip packaging; nothing to assert.
            return;
        };
        let from_plain = platform_archive("0.1.0-alpha.7").expect("same target as v-prefixed tag");
        assert_eq!(from_v_tag, from_plain);
        assert!(
            from_v_tag.starts_with("dirlark-0.1.0-alpha.7-"),
            "asset must use semver without leading v: {from_v_tag}"
        );
        assert!(
            !from_v_tag.starts_with("dirlark-v"),
            "asset must not keep tag v-prefix: {from_v_tag}"
        );
        assert!(
            !from_v_tag.contains("dirlark-v0.1.0-alpha.7"),
            "regression: v leaked into asset name: {from_v_tag}"
        );
    }

    #[test]
    fn trusted_release_asset_keeps_v_in_download_tag_with_unprefixed_archive() {
        let Some(asset) = platform_archive("v0.1.0-alpha.7") else {
            return;
        };
        let tag = "v0.1.0-alpha.7";
        let url = format!("https://github.com/romeroj1/dirlark/releases/download/{tag}/{asset}");
        assert!(
            trusted_release_asset(&url, tag, &asset).is_ok(),
            "URL tag keeps v; asset name does not: {url}"
        );
        // Mismatch: a v-prefixed asset name must not validate against the real URL/asset.
        let wrong_asset = if asset.contains("apple-darwin") {
            "dirlark-v0.1.0-alpha.7-aarch64-apple-darwin.zip"
        } else if asset.contains("windows") {
            "dirlark-v0.1.0-alpha.7-x86_64-pc-windows-msvc.zip"
        } else {
            "dirlark-v0.1.0-alpha.7-x86_64-unknown-linux-gnu.tar.gz"
        };
        assert_ne!(asset, wrong_asset);
        assert!(trusted_release_asset(&url, tag, wrong_asset).is_err());
        let wrong_url =
            format!("https://github.com/romeroj1/dirlark/releases/download/{tag}/{wrong_asset}");
        assert!(trusted_release_asset(&wrong_url, tag, &asset).is_err());
        // Tag without v in the URL path must not match a v-prefixed tag argument.
        let unprefixed_tag_url =
            format!("https://github.com/romeroj1/dirlark/releases/download/0.1.0-alpha.7/{asset}");
        assert!(trusted_release_asset(&unprefixed_tag_url, tag, &asset).is_err());
    }

    #[test]
    fn redirects_allow_only_https_github_asset_hosts() {
        for host in [
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "github-releases.githubusercontent.com",
        ] {
            assert!(trusted_redirect_url(
                &url::Url::parse(&format!("https://{host}/asset")).unwrap()
            ));
        }
        for value in [
            "http://github.com/asset",
            "https://github.com.evil.test/asset",
            "https://attacker.test/asset",
            "https://user@github.com/asset",
            "https://github.com:444/asset",
        ] {
            assert!(
                !trusted_redirect_url(&url::Url::parse(value).unwrap()),
                "{value}"
            );
        }
    }

    #[test]
    fn status_line_covers_each_updater_state() {
        assert_eq!(State::Checking.status_line(), "Checking for updates…");
        assert_eq!(State::Current.status_line(), "You're up to date.");
        assert_eq!(
            State::Available {
                version: "v1.2.3".into(),
                archive_url: String::new(),
                sums_url: String::new(),
                asset_name: String::new(),
            }
            .status_line(),
            "Update v1.2.3 is available."
        );
        assert_eq!(
            State::Downloading {
                version: "v1.2.3".into()
            }
            .status_line(),
            "Downloading update v1.2.3…"
        );
        assert!(State::Failed("boom".into()).status_line().contains("boom"));
    }

    #[test]
    fn prerelease_channel_policy_and_release_build_gate() {
        let stable = semver::Version::parse("1.2.0").unwrap();
        let alpha = semver::Version::parse("1.2.0-alpha.1").unwrap();
        assert!(!release_channel_allows(&stable, true));
        assert!(release_channel_allows(&stable, false));
        assert!(release_channel_allows(&alpha, true));
        assert!(release_channel_allows(&alpha, false));
        assert!(release_identity_enabled("1.2.0", "abc123"));
        assert!(!release_identity_enabled("1.2.0", "dev"));
        assert!(!release_identity_enabled("unknown", "abc123"));
    }

    #[test]
    fn select_latest_release_picks_highest_semver_not_first_api_hit() {
        fn asset(name: &str, tag: &str) -> Asset {
            Asset {
                name: name.into(),
                browser_download_url: format!(
                    "https://github.com/romeroj1/dirlark/releases/download/{tag}/{name}"
                ),
            }
        }
        fn release(tag: &str, prerelease: bool) -> Release {
            let archive = platform_archive(tag).unwrap();
            Release {
                draft: false,
                prerelease,
                tag_name: tag.into(),
                assets: vec![asset(&archive, tag), asset("SHA256SUMS", tag)],
            }
        }
        // GitHub often returns by created_at, not semver — 9 before 10.
        let releases = vec![
            release("v0.1.0-alpha.9", true),
            release("v0.1.0-alpha.8", true),
            release("v0.1.0-alpha.10", true),
            release("v0.1.0-alpha.7", true),
        ];
        let current = semver::Version::parse("0.1.0-alpha.7").unwrap();
        let found = select_latest_release(&current, &releases).unwrap().unwrap();
        assert_eq!(found.0, "v0.1.0-alpha.10");
        assert!(found.3.contains("alpha.10"));
        let on_nine = semver::Version::parse("0.1.0-alpha.9").unwrap();
        let found = select_latest_release(&on_nine, &releases).unwrap().unwrap();
        assert_eq!(found.0, "v0.1.0-alpha.10");
    }

    #[test]
    fn apple_metadata_zip_entries_are_skipped() {
        assert!(is_apple_metadata(Path::new(
            "dirlark-0.1.0/DIRLARK.app/Contents/MacOS/._dirlark"
        )));
        assert!(is_apple_metadata(Path::new("dirlark-0.1.0/._DIRLARK.app")));
        assert!(is_apple_metadata(Path::new("__MACOSX/dirlark-0.1.0/._foo")));
        assert!(!is_apple_metadata(Path::new(
            "dirlark-0.1.0/DIRLARK.app/Contents/MacOS/dirlark"
        )));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn staged_app_bundle_from_exe_requires_versions_prefix() {
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("other/DIRLARK.app/Contents/MacOS/dirlark");
        fs::create_dir_all(outside.parent().unwrap()).unwrap();
        fs::write(&outside, b"x").unwrap();
        assert!(staged_app_bundle_from_exe(&outside).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn shell_and_applescript_quoting_round_trips_common_paths() {
        assert_eq!(
            sh_single_quote("/Applications/DIRLARK.app"),
            "'/Applications/DIRLARK.app'"
        );
        assert_eq!(sh_single_quote("/tmp/it's"), "'/tmp/it'\"'\"'s'");
        let lit = applescript_string_literal(r#"do shell script "hi""#);
        assert!(lit.starts_with('"') && lit.ends_with('"'));
        assert!(lit.contains(r#"\""#));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn install_app_bundle_replaces_destination_atomically() {
        let temp = tempfile::tempdir().unwrap();
        let staged = temp.path().join("staged/DIRLARK.app");
        let dest = temp.path().join("Applications/DIRLARK.app");
        fs::create_dir_all(staged.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(dest.join("Contents/MacOS")).unwrap();
        fs::write(staged.join("Contents/MacOS/dirlark"), b"new-binary").unwrap();
        fs::write(dest.join("Contents/MacOS/dirlark"), b"old-binary").unwrap();
        let installed = install_app_bundle(&staged, &dest).unwrap();
        assert_eq!(installed, dest);
        assert_eq!(
            fs::read(dest.join("Contents/MacOS/dirlark")).unwrap(),
            b"new-binary"
        );
        assert!(
            !temp
                .path()
                .join("Applications/DIRLARK.app.dirlark-update")
                .exists()
        );
        assert!(
            !temp
                .path()
                .join("Applications/DIRLARK.app.dirlark-previous")
                .exists()
        );
    }

    #[test]
    fn prepare_version_dir_replaces_leftover_stage_debris() {
        let temp = tempfile::tempdir().unwrap();
        let version_dir = temp.path().join("v0.1.0-alpha.8");
        fs::create_dir_all(version_dir.join("third-party")).unwrap();
        fs::write(version_dir.join("README.md"), b"leftover").unwrap();
        fs::write(version_dir.join("._DIRLARK.app"), b"appledouble").unwrap();
        prepare_version_dir(&version_dir).unwrap();
        assert!(version_dir.is_dir());
        assert!(fs::read_dir(&version_dir).unwrap().next().is_none());
        // Second call must also succeed (idempotent replace).
        fs::write(version_dir.join("stale"), b"x").unwrap();
        prepare_version_dir(&version_dir).unwrap();
        assert!(fs::read_dir(&version_dir).unwrap().next().is_none());
    }

    #[test]
    fn staged_update_paths_and_executable_digest_are_revalidated() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("versions");
        let version_dir = root.join("v1.2.3");
        fs::create_dir_all(&version_dir).unwrap();
        #[cfg(target_os = "macos")]
        let (launch_path, executable) = {
            let app = version_dir.join("DIRLARK.app");
            let executable = app.join("Contents/MacOS/dirlark");
            fs::create_dir_all(executable.parent().unwrap()).unwrap();
            (app, executable)
        };
        #[cfg(not(target_os = "macos"))]
        let executable = version_dir.join(if cfg!(target_os = "windows") {
            "dirlark.exe"
        } else {
            "dirlark"
        });
        fs::write(&executable, b"verified executable").unwrap();
        let update = StagedUpdate {
            launch_path: {
                #[cfg(target_os = "macos")]
                {
                    launch_path
                }
                #[cfg(not(target_os = "macos"))]
                {
                    executable.clone()
                }
            },
            executable_path: executable.clone(),
            executable_sha256: sha256_file(&executable).unwrap(),
        };
        assert!(validate_staged_paths(&root, &update).is_ok());
        assert!(staged_binary_matches(
            &executable,
            &update.executable_sha256
        ));
        let outside = temp.path().join("outside");
        fs::write(&outside, b"outside").unwrap();
        let escaped = StagedUpdate {
            launch_path: outside.clone(),
            executable_path: outside.clone(),
            executable_sha256: sha256_file(&outside).unwrap(),
        };
        assert!(validate_staged_paths(&root, &escaped).is_err());
        fs::write(&executable, b"tampered executable").unwrap();
        assert!(!staged_binary_matches(
            &executable,
            &update.executable_sha256
        ));
    }

    #[test]
    fn check_now_preserves_already_staged_ready_update() {
        let update = StagedUpdate::for_test();
        let staged = Some(("1.2.3".into(), update.clone()));
        // Exercise the same decision the CheckNow handler arm uses (not only ready_if_staged).
        match apply_check_now(&staged, None) {
            CheckNowAction::Emit(State::Ready {
                version,
                update: kept,
            }) => {
                assert_eq!(version, "1.2.3");
                assert_eq!(kept, update);
            }
            other => panic!("expected Emit(Ready), got {other:?}"),
        }
        // Staged Ready also wins when a download flag is somehow still set.
        match apply_check_now(&staged, Some("1.2.3")) {
            CheckNowAction::Emit(State::Ready { version, .. }) => {
                assert_eq!(version, "1.2.3");
            }
            other => panic!("expected Emit(Ready) over Downloading, got {other:?}"),
        }
        // Without a staged payload, the handler proceeds to Checking + network.
        assert_eq!(
            apply_check_now(&None, None),
            CheckNowAction::StartNetworkCheck
        );
    }

    #[test]
    fn check_now_during_download_keeps_downloading_not_checking() {
        assert_eq!(
            apply_check_now(&None, Some("1.2.3")),
            CheckNowAction::Emit(State::Downloading {
                version: "1.2.3".into(),
            })
        );
        // Must not start a network check that would replace Downloading with Checking.
        assert!(!matches!(
            apply_check_now(&None, Some("1.2.3")),
            CheckNowAction::StartNetworkCheck
        ));
        // After download finishes without staging (failed path clears downloading_version),
        // CheckNow is free to query again.
        assert_eq!(
            apply_check_now(&None, None),
            CheckNowAction::StartNetworkCheck
        );
    }

    #[test]
    fn check_now_emit_states_match_pill_progressive_contract() {
        // Emit targets that the header pill always shows and never dismisses.
        for state in [
            State::Downloading {
                version: "1.0.0".into(),
            },
            State::Ready {
                version: "1.0.0".into(),
                update: StagedUpdate::for_test(),
            },
        ] {
            assert!(
                matches!(
                    state,
                    State::Downloading { .. } | State::Ready { .. } | State::Available { .. }
                ),
                "{state:?}"
            );
        }
        let downloading = apply_check_now(&None, Some("1.0.0"));
        assert!(matches!(
            downloading,
            CheckNowAction::Emit(State::Downloading { .. })
        ));
        let ready = apply_check_now(&Some(("1.0.0".into(), StagedUpdate::for_test())), None);
        assert!(matches!(ready, CheckNowAction::Emit(State::Ready { .. })));
    }
}
