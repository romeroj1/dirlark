mod about;
mod audit_view;
mod batch_modal;
mod certificate_view;
mod command_palette;
mod connection_tabs;
mod diff_modal;
mod draft_drawer;
mod entry_dialog;
mod entry_view;
#[cfg(debug_assertions)]
pub mod evidence;
mod icons;
mod ldif_modal;
mod output;
mod profile_io;
mod report_modal;
mod saved_items;
mod schema_modal;
mod shortcuts;
mod shortcuts_modal;
mod sidebar_view;
mod theme;
mod value_view;
#[cfg(test)]
use crate::model::{equality_filter, valid_attribute};
use crate::{
    directory::{Request, Response, Worker},
    ldif::{self, AttributeChange, Change},
    model::{CREDENTIAL_ATTRIBUTES, Entry, Profile, credential_attribute, smart_filter},
    page_cache::{Key, PageCache},
    paging::{Cursor, Mode, Query},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use eframe::egui;
use std::{
    collections::{BTreeSet, VecDeque},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

fn one_line(value: &str) -> String {
    value
        .chars()
        .take(160)
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '\u{fffd}'
            } else {
                ch
            }
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecurityTone {
    Verified,
    Expiring,
    Failed,
    /// Hostname matching was explicitly skipped; chain/validity checks still apply.
    HostnameSkipped,
}
fn security_tone(failed: bool, seconds_left: Option<i64>, hostname_skipped: bool) -> SecurityTone {
    if failed {
        SecurityTone::Failed
    } else if hostname_skipped {
        SecurityTone::HostnameSkipped
    } else if seconds_left.is_some_and(|seconds| seconds < 30 * 86_400) {
        SecurityTone::Expiring
    } else {
        SecurityTone::Verified
    }
}

#[derive(Default)]
struct RowCache {
    generation: Option<(uuid::Uuid, u64)>,
    roots: Vec<String>,
    browse: Arc<Vec<sidebar_view::Row>>,
    search: Arc<Vec<Entry>>,
    columns: Arc<Vec<String>>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum StatusSeverity {
    #[default]
    Info,
    Warning,
    Error,
}
impl StatusSeverity {
    fn color(self, ui: &egui::Ui) -> egui::Color32 {
        let p = theme::colors(ui);
        match self {
            Self::Info => p.text,
            Self::Warning => p.warning,
            Self::Error => p.error,
        }
    }
    fn icon(self) -> icons::Icon {
        match self {
            Self::Info => icons::Icon::Info,
            Self::Warning => icons::Icon::Warning,
            Self::Error => icons::Icon::Error,
        }
    }
    fn prefix(self) -> &'static str {
        match self {
            Self::Info => "",
            Self::Warning => "Warning · ",
            Self::Error => "Error · ",
        }
    }
}

struct LogEntry {
    time: String,
    severity: StatusSeverity,
    message: String,
}

fn format_log_time() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Wall-clock HH:MM:SS from epoch seconds (UTC). Avoids a chrono dependency.
    let hours = (secs / 3600) % 24;
    let mins = (secs / 60) % 60;
    let secs = secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

fn current_certificate_failure(
    capture: &crate::tls_observer::Capture,
    now: i64,
) -> Option<&'static str> {
    capture.failure.or_else(|| {
        let leaf = capture.chain.first()?;
        if crate::certificates::seconds_until_validity(leaf, now).is_some_and(|seconds| seconds > 0)
        {
            Some("Not yet valid")
        } else if crate::certificates::seconds_until_expiry(leaf, now)
            .is_some_and(|seconds| seconds < 0)
        {
            Some("Expired")
        } else {
            None
        }
    })
}
fn pem_chain(chain: &[Vec<u8>]) -> String {
    let mut pem = String::new();
    for der in chain.iter().take(10).filter(|der| der.len() <= 64 * 1024) {
        let encoded = STANDARD.encode(der);
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).unwrap_or(""));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

pub struct Workspace {
    #[cfg(debug_assertions)]
    evidence_readonly: bool,
    worker: Worker,
    updater: crate::updater::Updater,
    generation: u64,
    busy: bool,
    connected: bool,
    appearance: egui::ThemePreference,
    about_open: bool,
    palette_open: bool,
    palette_focus_query: bool,
    palette_query: String,
    palette_selection: usize,
    schema_modal_open: bool,
    entry_dialog: Option<entry_dialog::Dialog>,
    pending_entry_action: Option<(entry_dialog::Kind, String, bool)>,
    draft_read_cancel: Option<Arc<AtomicBool>>,
    shortcuts_modal_open: bool,
    ldif_modal_open: bool,
    operation_log_open: bool,
    audit_tab: usize,
    show_search_results_in_main: bool,
    audit: crate::audit_log::AuditLog,
    logging_search: Option<Query>,
    saved_search_name: String,
    export_dialog: Option<saved_items::ExportDialog>,
    parsed_schema: crate::schema_parser::Schema,
    draft_drawer_open: bool,
    /// Show updater feedback in the header pill (menu check or in-pill retry).
    update_feedback: bool,
    /// User dismissed the quiet "up to date" / disabled pill until the next check.
    update_pill_dismissed: bool,
    /// Two-step confirm for discarding a pending write draft.
    discard_draft_armed: bool,
    include_credentials: bool,
    profiles: Vec<Profile>,
    profile: Profile,
    path: Option<PathBuf>,
    password: Zeroizing<String>,
    remember: bool,
    connecting_saves_or_uses_keychain: bool,
    credential_locked_notice: Option<String>,
    confirm_delete_profile: bool,
    delete_profile_credential: bool,
    credential_storage: Result<(), String>,
    roots: Vec<String>,
    tree_focus_requested: Option<usize>,
    pages: PageCache,
    row_cache: RowCache,
    release: Vec<Cursor>,
    active_page: Option<(Key, Arc<AtomicBool>)>,
    page_size: u16,
    sort: String,
    ordering_rule: String,
    #[cfg(test)]
    seek_position: u32,
    selected: Option<Entry>,
    pending_read: Option<String>,
    certificate_viewer: Option<certificate_view::Viewer>,
    tls_capture: Option<crate::tls_observer::Capture>,
    tls_panel_open: bool,
    /// When connected, connection fields stay collapsed so the Directory tree
    /// can use the full left-sidebar height. Expand to edit/save the profile.
    connection_details_open: bool,
    connection_popover_open: bool,
    tls_selected: usize,
    tls_pem_path: String,
    tls_pem_path_focused: bool,
    base: String,
    filter: String,
    attrs: String,
    scope: usize,
    query_details: bool,
    quick_search: String,
    last_quick_filter: String,
    #[cfg(test)]
    builder_attr: String,
    #[cfg(test)]
    builder_value: String,
    tab: usize,
    attribute: String,
    value: String,
    /// Kept for LDIF draft helpers and profile reset paths.
    #[allow(dead_code)]
    binary: bool,
    /// Kept for LDIF draft helpers and profile reset paths.
    #[allow(dead_code)]
    remove_attribute: bool,
    pending: Vec<Change>,
    expected: Option<Entry>,
    /// Batch optimistic snapshots keyed by DN (from `batch::PlannedChange`).
    expected_entries: Vec<Entry>,
    preview: bool,
    destructive_confirmed: bool,
    batch_modal: Option<batch_modal::State>,
    report_modal: Option<report_modal::State>,
    diff_modal: Option<diff_modal::State>,
    profile_io_modal: Option<profile_io::State>,
    /// Parked connection tabs (active session stays on `Workspace` fields).
    connection_tabs: Vec<connection_tabs::ParkedSession>,
    active_tab_id: uuid::Uuid,
    transfer: String,
    /// Last offline LDIF validation diagnostics (shown in LDIF modal).
    ldif_diagnostics: Vec<crate::ldif_validate::Diagnostic>,
    file: String,
    schema: Vec<Entry>,
    schema_filter: String,
    status: String,
    status_severity: StatusSeverity,
    logs: VecDeque<LogEntry>,
    smoke: Option<crate::smoke::SmokeCapture>,
    connection_screen_visible: bool,
    reset_connection_scroll: bool,
    /// Prototype 1 Rex-style sidebar chrome (Browse|Search, pills, filter).
    sidebar: sidebar_view::State,
    /// Prototype 1 clean Entry inspector chrome (Table|LDIF, inline edit).
    entry_inspector: entry_view::State,
    #[cfg(test)]
    rendered_rows: (usize, usize),
}
impl Workspace {
    fn open_palette(&mut self) {
        self.palette_open = true;
        self.palette_query.clear();
        self.palette_selection = 0;
        self.palette_focus_query = true;
    }

    fn run_palette_command(&mut self, ctx: &egui::Context, command: command_palette::Command) {
        match command {
            command_palette::Command::NewEntry => self.open_entry_dialog(
                entry_dialog::Kind::New,
                self.selected
                    .as_ref()
                    .map(|e| e.dn.clone())
                    .unwrap_or_else(|| self.base.clone()),
                false,
            ),
            command_palette::Command::RenameEntry => {
                if let Some(entry) = &self.selected {
                    self.open_entry_dialog(entry_dialog::Kind::Rename, entry.dn.clone(), false);
                }
            }
            command_palette::Command::CopyEntry => {
                if let Some(entry) = &self.selected {
                    self.open_entry_dialog(entry_dialog::Kind::Copy, entry.dn.clone(), false);
                }
            }
            command_palette::Command::Browse => {
                self.sidebar.collapsed = false;
                self.sidebar.set_mode(sidebar_view::SidebarMode::Browse);
                self.tab = 0;
            }
            command_palette::Command::Search => {
                self.sidebar.collapsed = false;
                self.sidebar.set_mode(sidebar_view::SidebarMode::Search);
                self.tab = 0;
            }
            command_palette::Command::DirectoryReport => self.open_report(),
            command_palette::Command::Schema => self.schema_modal_open = true,
            command_palette::Command::Ldif => self.ldif_modal_open = true,
            command_palette::Command::Batch => self.open_batch_modal(),
            command_palette::Command::Compare => self.open_diff_modal(),
            command_palette::Command::ImportProfiles => self.open_profile_import(),
            command_palette::Command::ExportProfiles => self.open_profile_export(),
            command_palette::Command::Connection => {
                self.connection_popover_open = true;
            }
            command_palette::Command::Draft => {
                self.draft_drawer_open = !self.draft_drawer_open;
            }
            command_palette::Command::OperationLog => {
                self.operation_log_open = !self.operation_log_open;
            }
            command_palette::Command::Theme => {
                self.appearance = if self.appearance == egui::ThemePreference::Dark {
                    egui::ThemePreference::Light
                } else {
                    egui::ThemePreference::Dark
                };
                ctx.set_theme(self.appearance);
                if let Some(path) = &self.path {
                    let _ = crate::profiles::save_with_theme(
                        path,
                        &self.profiles,
                        theme_name(self.appearance).as_deref(),
                    );
                }
            }
            command_palette::Command::About => self.about_open = true,
        }
    }

    #[allow(deprecated)]
    fn command_palette_window(&mut self, ctx: &egui::Context) {
        if !self.palette_open {
            return;
        }
        let mut chosen = None;
        let mut chosen_dn = None;
        egui::Modal::new(egui::Id::unique("command-palette")).show(ctx, |ui| {
            ui.set_width(ctx.content_rect().width().min(600.0));
            let response = ui.add(
                egui::TextEdit::singleline(&mut self.palette_query)
                    .hint_text("Type a command or jump to a cached DN…")
                    .desired_width(f32::INFINITY),
            );
            if self.palette_focus_query {
                response.request_focus();
                self.palette_focus_query = false;
            }
            let query = self.palette_query.trim();
            let command_query = query.strip_prefix('>').unwrap_or(query).trim();
            let mut matches: Vec<_> = command_palette::COMMANDS
                .iter()
                .filter_map(|entry| {
                    command_palette::fuzzy_score(command_query, entry.label)
                        .map(|score| (entry.command, entry.label, entry.shortcut, score))
                })
                .collect();
            matches.sort_by_key(|(_, _, _, score)| std::cmp::Reverse(*score));
            let mut destinations = Vec::new();
            if !query.is_empty() && !query.starts_with('>') {
                if let Some(entry) = &self.selected {
                    destinations.push(entry.dn.clone());
                }
                for key in self.pages.keys() {
                    for (_, entry) in self.pages.entries(key) {
                        destinations.push(entry.dn.clone());
                    }
                }
                destinations.sort();
                destinations.dedup();
                destinations.retain(|dn| {
                    dn.to_ascii_lowercase()
                        .contains(&query.to_ascii_lowercase())
                });
            }
            if query.starts_with('/') {
                ui.label("Filter query · open Search and enter the filter to run it.");
                if ui
                    .button(format!(
                        "Search filter {}",
                        query.trim_start_matches('/').trim()
                    ))
                    .clicked()
                {
                    self.sidebar.collapsed = false;
                    self.sidebar.set_mode(sidebar_view::SidebarMode::Search);
                    self.tab = 0;
                    self.quick_search = query.trim_start_matches('/').trim().to_owned();
                    self.filter = self.quick_search.clone();
                    self.query_details = true;
                    chosen = Some(None);
                }
            } else {
                let shown_commands: Vec<_> = matches.iter().take(10).cloned().collect();
                let shown_dns: Vec<_> = destinations.iter().take(8).cloned().collect();
                let visible_len = shown_commands.len() + shown_dns.len();
                if visible_len > 0 {
                    self.palette_selection = self.palette_selection.min(visible_len - 1);
                } else {
                    self.palette_selection = 0;
                }
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        for (index, (command, name, shortcut, _)) in
                            shown_commands.iter().enumerate()
                        {
                            let shortcut_label = shortcut
                                .map(|s| ui.ctx().format_shortcut(&s))
                                .unwrap_or_default();
                            let label = if shortcut_label.is_empty() {
                                (*name).to_string()
                            } else {
                                format!("{name}    {shortcut_label}")
                            };
                            if ui
                                .selectable_label(self.palette_selection == index, label)
                                .clicked()
                            {
                                chosen = Some(Some(*command));
                            }
                        }
                        for (offset, dn) in shown_dns.iter().enumerate() {
                            let index = shown_commands.len() + offset;
                            if ui
                                .selectable_label(
                                    self.palette_selection == index,
                                    egui::RichText::new(dn).monospace(),
                                )
                                .clicked()
                            {
                                chosen_dn = Some(dn.clone());
                            }
                        }
                    });
                if ui.input(|i| i.key_pressed(egui::Key::Enter)) && visible_len > 0 {
                    let index = self.palette_selection.min(visible_len - 1);
                    if index < shown_commands.len() {
                        chosen = Some(Some(shown_commands[index].0));
                    } else if let Some(dn) = shown_dns.get(index - shown_commands.len()) {
                        chosen_dn = Some(dn.clone());
                    }
                }
            }
            ui.separator();
            ui.small("Up / Down navigate · Enter run · Esc close");
        });
        if let Some(dn) = chosen_dn {
            self.palette_open = false;
            let cached = self.pages.keys().find_map(|key| {
                self.pages
                    .entries(key)
                    .into_iter()
                    .find_map(|(_, entry)| (entry.dn == dn).then(|| entry.clone()))
            });
            if let Some(entry) = cached {
                self.selected = Some(entry);
                self.tab = 0;
            } else {
                self.send(Request::Read(dn));
            }
        }
        if let Some(action) = chosen {
            self.palette_open = false;
            match action {
                Some(command) => self.run_palette_command(ctx, command),
                None => {
                    let query = self.palette_query.to_ascii_lowercase();
                    let target = self
                        .selected
                        .as_ref()
                        .map(|entry| entry.dn.clone())
                        .filter(|dn| dn.to_ascii_lowercase().contains(&query))
                        .or_else(|| {
                            self.pages.keys().find_map(|key| {
                                self.pages
                                    .entries(key)
                                    .into_iter()
                                    .map(|(_, e)| e.dn.clone())
                                    .find(|dn| dn.to_ascii_lowercase().contains(&query))
                            })
                        });
                    if let Some(dn) = target {
                        let cached = self.pages.keys().find_map(|key| {
                            self.pages
                                .entries(key)
                                .into_iter()
                                .find_map(|(_, entry)| (entry.dn == dn).then(|| entry.clone()))
                        });
                        if let Some(entry) = cached {
                            self.selected = Some(entry);
                            self.tab = 0;
                        } else {
                            self.send(Request::Read(dn));
                        }
                    }
                }
            }
        }
    }
    fn clear_tls_for_profile_edit(
        &mut self,
        old_endpoint: &str,
        old_ca_bundle: &str,
        old_skip_hostname: bool,
    ) {
        if self.profile.endpoint != old_endpoint
            || self.profile.ca_bundle != old_ca_bundle
            || self.profile.tls_skip_hostname_verification != old_skip_hostname
        {
            self.tls_capture = None;
            self.tls_panel_open = false;
        }
    }
    pub fn new(cc: &eframe::CreationContext<'_>, smoke: bool) -> Self {
        let path = directories::ProjectDirs::from("io.github", "romeroj1", "Dirlark-Public")
            .map(|p| p.config_dir().join("profiles.json"));
        let mut app = Self::from_path(cc.egui_ctx.clone(), path, None, smoke);
        if !smoke && crate::updater::release_build_enabled() {
            app.updater = crate::updater::Updater::start(cc.egui_ctx.clone());
        }
        #[cfg(target_os = "macos")]
        if !smoke {
            crate::macos_app_menu::install();
        }
        if cfg!(target_os = "linux") {
            app.send(Request::CredentialStatus);
        }
        app
    }
    fn from_path(
        ctx: egui::Context,
        path: Option<PathBuf>,
        legacy: Option<PathBuf>,
        smoke: bool,
    ) -> Self {
        icons::install_font(&ctx);
        theme::install(&ctx);
        let loaded = path
            .as_ref()
            .map(|p| crate::profiles::load_config_with_legacy(p, legacy.as_deref()))
            .unwrap_or_else(|| Err("No local config directory available".into()));
        let status = loaded
            .as_ref()
            .err()
            .cloned()
            .unwrap_or_else(|| "Choose a profile and connect over verified LDAPS".into());
        let path = if loaded.is_err() { None } else { path };
        let config = loaded.unwrap_or_default();
        let appearance = match config.theme.as_deref() {
            Some("dark") => {
                ctx.set_theme(egui::ThemePreference::Dark);
                egui::ThemePreference::Dark
            }
            Some("light") => {
                ctx.set_theme(egui::ThemePreference::Light);
                egui::ThemePreference::Light
            }
            _ => ctx.options(|o| o.theme_preference),
        };
        let mut profiles = config.profiles;
        let mut flags_changed = false;
        let mut locked_notice: Option<String> = None;
        if !smoke {
            for p in &mut profiles {
                if p.bind_dn.is_empty() {
                    if p.password_saved {
                        p.password_saved = false;
                        flags_changed = true;
                    }
                    continue;
                }
                match crate::profiles::probe_saved_password(p) {
                    crate::profiles::SavedCredentialState::Present => {
                        if !p.password_saved {
                            p.password_saved = true;
                            flags_changed = true;
                        }
                    }
                    crate::profiles::SavedCredentialState::Missing => {
                        if p.password_saved {
                            p.password_saved = false;
                            flags_changed = true;
                        }
                    }
                    crate::profiles::SavedCredentialState::LockedOrDenied(msg) => {
                        if !p.password_saved {
                            p.password_saved = true;
                            flags_changed = true;
                        }
                        if locked_notice.is_none() {
                            locked_notice = Some(msg.to_string());
                        }
                    }
                    crate::profiles::SavedCredentialState::StoreUnavailable(_) => {}
                }
            }
            if flags_changed
                && let Some(p) = path.as_ref()
                && p.try_exists().unwrap_or(false)
            {
                let _ = crate::profiles::save_with_theme(p, &profiles, config.theme.as_deref());
            }
        }
        let profile = profiles.first().cloned().unwrap_or_default();
        let remember = !profile.bind_dn.is_empty() && profile.password_saved;
        let mut logs = VecDeque::new();
        let status_severity = if locked_notice.is_some() {
            StatusSeverity::Warning
        } else {
            StatusSeverity::Info
        };
        let status = if let Some(msg) = &locked_notice {
            logs.push_back(LogEntry {
                time: format_log_time(),
                severity: StatusSeverity::Warning,
                message: msg.clone(),
            });
            msg.clone()
        } else {
            status
        };
        Self {
            #[cfg(debug_assertions)]
            evidence_readonly: false,
            worker: Worker::start(ctx),
            updater: crate::updater::Updater::idle(),
            generation: 0,
            busy: false,
            connected: false,
            appearance,
            about_open: false,
            palette_open: false,
            palette_focus_query: false,
            palette_query: String::new(),
            palette_selection: 0,
            schema_modal_open: false,
            entry_dialog: None,
            pending_entry_action: None,
            draft_read_cancel: None,
            shortcuts_modal_open: false,
            ldif_modal_open: false,
            operation_log_open: false,
            audit_tab: 0,
            show_search_results_in_main: false,
            audit: Default::default(),
            logging_search: None,
            saved_search_name: String::new(),
            export_dialog: None,
            parsed_schema: Default::default(),
            draft_drawer_open: false,
            update_feedback: false,
            update_pill_dismissed: false,
            discard_draft_armed: false,
            include_credentials: false,
            profiles,
            base: profile.base_dn.clone(),
            profile,
            path,
            password: Zeroizing::new(String::new()),
            remember,
            connecting_saves_or_uses_keychain: false,
            credential_locked_notice: locked_notice,
            confirm_delete_profile: false,
            delete_profile_credential: true,
            credential_storage: Ok(()),
            roots: vec![],
            tree_focus_requested: None,
            pages: PageCache::default(),
            row_cache: RowCache::default(),
            release: vec![],
            active_page: None,
            page_size: 100,
            sort: String::new(),
            ordering_rule: String::new(),
            #[cfg(test)]
            seek_position: 1,
            selected: None,
            pending_read: None,
            certificate_viewer: None,
            tls_capture: None,
            tls_panel_open: false,
            connection_details_open: false,
            connection_popover_open: false,
            tls_selected: 0,
            tls_pem_path: String::new(),
            tls_pem_path_focused: false,
            filter: "(objectClass=*)".into(),
            attrs: "cn".into(),
            scope: 2,
            query_details: false,
            quick_search: String::new(),
            last_quick_filter: String::new(),
            #[cfg(test)]
            builder_attr: "cn".into(),
            #[cfg(test)]
            builder_value: String::new(),
            tab: 0,
            attribute: String::new(),
            value: String::new(),
            binary: false,
            remove_attribute: false,
            pending: vec![],
            expected: None,
            expected_entries: vec![],
            preview: false,
            destructive_confirmed: false,
            batch_modal: None,
            report_modal: None,
            diff_modal: None,
            profile_io_modal: None,
            connection_tabs: Vec::new(),
            active_tab_id: uuid::Uuid::new_v4(),
            transfer: String::new(),
            ldif_diagnostics: Vec::new(),
            file: String::new(),
            schema: vec![],
            schema_filter: String::new(),
            status,
            status_severity,
            logs,
            smoke: smoke.then(crate::smoke::SmokeCapture::new),
            connection_screen_visible: false,
            reset_connection_scroll: false,
            sidebar: sidebar_view::State::default(),
            entry_inspector: entry_view::State::default(),
            #[cfg(test)]
            rendered_rows: (0, 0),
        }
    }
    fn note(&mut self, message: String) {
        self.note_sev(StatusSeverity::Info, message);
    }
    fn warn(&mut self, message: String) {
        self.note_sev(StatusSeverity::Warning, message);
    }
    fn fail(&mut self, message: String) {
        self.note_sev(StatusSeverity::Error, message);
    }
    fn note_sev(&mut self, severity: StatusSeverity, message: String) {
        self.status_severity = severity;
        self.status = message.clone();
        self.logs.push_back(LogEntry {
            time: format_log_time(),
            severity,
            message,
        });
        while self.logs.len() > 100 {
            self.logs.pop_front();
        }
    }

    fn any_overlay_open(&self) -> bool {
        self.export_dialog.is_some()
            || self.entry_dialog.is_some()
            || self.palette_open
            || self.connection_popover_open
            || self.schema_modal_open
            || self.ldif_modal_open
            || self.shortcuts_modal_open
            || self.about_open
            || self.certificate_viewer.is_some()
            || self.preview
            || self.tls_panel_open
            || self.report_modal.is_some()
            || self.batch_modal.is_some()
            || self.diff_modal.is_some()
            || self.profile_io_modal.is_some()
    }

    /// Close the topmost overlay. Returns true when Esc was consumed.
    fn close_top_overlay(&mut self) -> bool {
        if self.report_modal.take().is_some() {
            return true;
        }
        if self.export_dialog.take().is_some() {
            return true;
        }
        if self.entry_dialog.take().is_some() {
            return true;
        }
        if self.about_open {
            self.about_open = false;
            return true;
        }
        if self.certificate_viewer.is_some() {
            self.certificate_viewer = None;
            return true;
        }
        if self.preview {
            self.preview = false;
            self.destructive_confirmed = false;
            return true;
        }
        if self.shortcuts_modal_open {
            self.shortcuts_modal_open = false;
            return true;
        }
        if self.ldif_modal_open {
            self.ldif_modal_open = false;
            return true;
        }
        if self.schema_modal_open {
            self.schema_modal_open = false;
            return true;
        }
        if self.palette_open {
            self.palette_open = false;
            return true;
        }
        if self.connection_popover_open {
            self.connection_popover_open = false;
            return true;
        }
        if self.tls_panel_open {
            self.tls_panel_open = false;
            return true;
        }
        false
    }

    fn attr_change_name(change: &AttributeChange) -> &str {
        match change {
            AttributeChange::Add(name, _)
            | AttributeChange::Replace(name, _)
            | AttributeChange::Delete(name, _) => name,
        }
    }

    fn stage_change(&mut self, change: Change) -> bool {
        let dn = change.dn().to_string();
        if self.pending.is_empty() {
            self.pending = vec![change];
            self.expected = self.selected.clone().filter(|entry| entry.dn == dn);
            self.expected_entries.clear();
            self.preview = false;
            self.draft_drawer_open = true;
            self.destructive_confirmed = false;
            return true;
        }
        if self.pending.iter().any(|pending| pending.dn() != dn) {
            self.warn("Apply or discard the current draft first".into());
            return false;
        }
        if !matches!(&change, Change::Modify { .. })
            || self
                .pending
                .iter()
                .any(|c| !matches!(c, Change::Modify { .. }))
        {
            self.warn("Apply or discard the existing entry operation first".into());
            return false;
        }
        match change {
            Change::Modify {
                dn: change_dn,
                changes: new_changes,
            } => {
                if let Some(Change::Modify { changes, .. }) = self.pending.iter_mut().find(
                    |pending| matches!(pending, Change::Modify { dn, .. } if *dn == change_dn),
                ) {
                    let mut merged = changes.clone();
                    for new_change in new_changes {
                        let name = Self::attr_change_name(&new_change);
                        let full = matches!(&new_change, AttributeChange::Replace(..))
                            || matches!(&new_change, AttributeChange::Delete(_, values) if values.is_empty());
                        if full {
                            merged.retain(|old| !Self::attr_change_name(old).eq_ignore_ascii_case(name));
                        } else if merged.iter().any(|old| Self::attr_change_name(old).eq_ignore_ascii_case(name)
                            && (matches!(old, AttributeChange::Replace(..)) || matches!(old, AttributeChange::Delete(_, values) if values.is_empty())))
                            || merged.contains(&new_change) {
                            self.warn("Attribute has a conflicting staged operation; review it before editing again".into());
                            return false;
                        }
                        merged.push(new_change);
                    }
                    *changes = merged;
                } else {
                    self.pending.push(Change::Modify {
                        dn: change_dn,
                        changes: new_changes,
                    });
                }
            }
            other => {
                self.pending = vec![other];
            }
        }
        self.preview = false;
        self.draft_drawer_open = true;
        self.destructive_confirmed = false;
        true
    }
    fn send(&mut self, request: Request) {
        #[cfg(debug_assertions)]
        if self.evidence_readonly {
            self.warn("Read-only visual fixture: no operations dispatched".into());
            return;
        }
        if let Request::Apply { changes, .. } = &request
            && changes
                .iter()
                .any(|c| matches!(c, Change::Delete(_) | Change::ModDn { .. }))
            && !self.destructive_confirmed
        {
            self.fail("Explicitly confirm delete or rename operations before applying".into());
            return;
        }
        if matches!(request, Request::Read(_)) && !self.pending.is_empty() {
            self.warn("Discard the write preview before opening another entry".into());
            return;
        }
        if self.busy {
            self.warn("Wait for the current operation".into());
            return;
        }
        let reading = if let Request::Read(dn) = &request {
            Some(dn.clone())
        } else {
            None
        };
        match self.worker.sender.try_send((self.generation, request)) {
            Ok(()) => {
                self.busy = true;
                self.pending_read = reading;
            }
            Err(_) => self.fail("Background worker unavailable or queue full".into()),
        }
    }
    fn cancel_page(&mut self) {
        if let Some(token) = self.draft_read_cancel.take() {
            token.store(true, Ordering::Release);
            self.generation += 1;
            self.busy = false;
            self.warn("Draft preparation cancelled; nothing was staged".into());
        }
        if let Some((key, token)) = self.active_page.take() {
            token.store(true, Ordering::Release);
            self.finish_search_log(0, crate::audit_log::LogOutcome::Cancelled);
            // Abandon can invalidate a forward cookie; never retry it after cancellation.
            self.pages.remove(&key);
            self.generation += 1;
            self.busy = false;
            self.warn("Search cancelled; restart the query to continue".into());
        }
    }
    fn page_request(
        &mut self,
        key: Key,
        query: Query,
        size: u16,
        cursor: Option<Cursor>,
        seek: Option<u32>,
        reset: bool,
    ) {
        if self.busy {
            return;
        }
        if reset && let Some(cursor) = self.pages.remove(&key) {
            self.release.push(cursor);
        }
        let token = Arc::new(AtomicBool::new(false));
        let release = std::mem::take(&mut self.release);
        let log_query = (key == Key::Search).then(|| query.clone());
        self.send(Request::Page {
            key: key.clone(),
            query,
            size,
            cursor: cursor.map(Box::new),
            seek,
            reset,
            cancelled: token.clone(),
            release,
        });
        if self.busy {
            self.logging_search = log_query;
            self.active_page = Some((key, token));
        }
    }
    fn more(&mut self, key: Key, seek: Option<u32>) {
        if let Some(cached) = self.pages.get(&key) {
            let (query, size, cursor) = (cached.query.clone(), cached.size, cached.next.clone());
            self.page_request(key, query, size, cursor, seek, seek.is_some());
        }
    }
    fn load_children(&mut self, dn: String) {
        self.page_request(
            Key::Children(dn.clone()),
            Query {
                base: dn,
                scope: 1,
                filter: "(objectClass=*)".into(),
                attrs: vec!["hasSubordinates".into(), "objectClass".into()],
                sort: String::new(),
                ordering_rule: String::new(),
                policy: self.profile.request_policy,
            },
            self.page_size,
            None,
            None,
            true,
        );
    }
    fn clear_data(&mut self) {
        self.report_modal = None;
        if let Some(token) = self.draft_read_cancel.take() {
            token.store(true, Ordering::Release);
        }
        self.entry_dialog = None;
        self.pending_entry_action = None;
        if let Some((_, token)) = self.active_page.take() {
            token.store(true, Ordering::Release);
        }
        self.release.clear();
        self.roots.clear();
        self.tree_focus_requested = None;
        self.pages.clear();
        self.selected = None;
        self.pending_read = None;
        self.certificate_viewer = None;
        self.schema.clear();
        self.parsed_schema = Default::default();
        self.export_dialog = None;
        self.audit.clear();
        self.logging_search = None;
        self.pending.clear();
        self.expected = None;
        self.expected_entries.clear();
        self.transfer.clear();
        self.include_credentials = false;
        self.preview = false;
        self.destructive_confirmed = false;
        self.discard_draft_armed = false;
        self.connected = false;
        self.tls_capture = None;
        self.tls_panel_open = false;
    }
    fn poll(&mut self) {
        if !self.release.is_empty() && !self.busy {
            let release = std::mem::take(&mut self.release);
            if let Err(std::sync::mpsc::TrySendError::Full((_, Request::CloseCursors(cursors)))) =
                self.worker
                    .sender
                    .try_send((self.generation, Request::CloseCursors(release)))
            {
                self.release = cursors;
            }
        }
        while let Ok((generation, response)) = self.worker.receiver.try_recv() {
            self.accept_response(generation, response);
        }
    }
    fn mark_connection_reset(&mut self) {
        self.connected = false;
        self.pages.clear();
        self.release.clear();
        self.pending_read = None;
        self.report_modal = None;
        self.connection_details_open = true;
    }
    fn accept_response(&mut self, generation: u64, response: Response) {
        let (response, reset) = match response {
            Response::ConnectionReset(original) => {
                let original = match *original {
                    Response::Error(error) => {
                        Response::Error(format!("{error}. {}", crate::directory::CONNECTION_RESET))
                    }
                    other => other,
                };
                (original, true)
            }
            other => (other, false),
        };
        if generation != self.generation {
            // A cancelled request may finish later. Do not interrupt an explicit reconnect.
            if reset && generation < self.generation && !self.busy {
                self.mark_connection_reset();
                self.warn(crate::directory::CONNECTION_RESET.into());
            }
            return;
        }
        if reset {
            self.mark_connection_reset();
        }
        if matches!(response, Response::Closed) {
            return;
        }
        self.busy = false;
        let active = self.active_page.take();
        match response {
            Response::ConnectionReset(_) => {
                unreachable!("connection reset envelopes are unwrapped above")
            }
            Response::CredentialStatus(status) => {
                if let Err(message) = &status {
                    self.remember = false;
                    self.warn(message.clone());
                }
                self.credential_storage = status;
            }
            Response::Connected(roots, capture) => {
                self.tls_capture = Some(capture);
                self.connected = true;
                self.connection_popover_open = false;
                self.connection_details_open = false;
                if self.base.trim().is_empty()
                    && let Some(first) = roots.first()
                {
                    self.base = first.clone();
                }
                self.roots = roots;
                let used_or_saved_keychain = self.connecting_saves_or_uses_keychain
                    || (!self.profile.bind_dn.is_empty()
                        && self.password.is_empty()
                        && matches!(
                            crate::profiles::probe_saved_password(&self.profile),
                            crate::profiles::SavedCredentialState::Present
                                | crate::profiles::SavedCredentialState::LockedOrDenied(_)
                        ));
                if used_or_saved_keychain && !self.profile.bind_dn.is_empty() {
                    self.profile.password_saved = true;
                    self.remember = true;
                    self.credential_locked_notice = None;
                    if let Some(saved) = self.profiles.iter_mut().find(|p| {
                        p.id == self.profile.id
                            && p.endpoint == self.profile.endpoint
                            && p.bind_dn == self.profile.bind_dn
                    }) {
                        saved.password_saved = true;
                        if let Some(path) = &self.path {
                            let _ = crate::profiles::save_with_theme(
                                path,
                                &self.profiles,
                                theme_name(self.appearance).as_deref(),
                            );
                        }
                    }
                }
                self.connecting_saves_or_uses_keychain = false;
                if self.profile.tls_skip_hostname_verification {
                    self.warn(
                        "Connected · TLS certificate verified; hostname check skipped".into(),
                    );
                } else {
                    self.note("Connected · TLS certificate and hostname verified".into());
                }
            }
            Response::ConnectFailed(message, capture) => {
                self.connecting_saves_or_uses_keychain = false;
                self.tls_panel_open = capture.failure.is_some();
                self.tls_capture = Some(capture);
                self.fail(message);
            }
            Response::Disconnected => {
                self.clear_data();
                self.note("Disconnected".into());
            }
            Response::Closed => {}
            Response::Page(key, query, size, page, reset) => {
                let count = page.entries.len();
                self.finish_search_log(count, crate::audit_log::LogOutcome::Ok);
                let mode = page.mode;
                let total = page.total;
                let has_more = page.next.is_some();
                let warning = page.warning.clone();
                self.release
                    .extend(self.pages.insert(key.clone(), query, size, *page, reset));
                let cached_rows = self.pages.entries(&key).len();
                let evicted = self.pages.get(&key).is_some_and(|q| q.evicted);
                if let Some(warning) = warning {
                    self.warn(warning);
                } else {
                    self.note(if has_more {
                        format!(
                            "Fetched {count} rows ({cached_rows} cached) · {mode:?}{}{}",
                            total
                                .map(|n| format!(" · server VLV count {n}"))
                                .unwrap_or_default(),
                            if evicted {
                                " · earlier pages evicted"
                            } else {
                                ""
                            }
                        )
                    } else {
                        format!(
                            "End of results · {cached_rows} rows ({count} in final page) · {mode:?}{}{}",
                            total
                                .map(|n| format!(" · server VLV count {n}"))
                                .unwrap_or_default(),
                            if evicted {
                                " · earlier pages evicted"
                            } else {
                                ""
                            }
                        )
                    });
                }
            }
            Response::Read(entry) => {
                self.pending_read = None;
                self.certificate_viewer = None;
                if self.base.trim().is_empty() && !entry.dn.is_empty() {
                    self.base = entry.dn.clone();
                }
                self.selected = Some(entry);
                self.attribute.clear();
                self.value.clear();
                self.pending.clear();
                self.preview = false;
                self.tab = 0;
                self.note("Entry loaded".into());
                if let Some((kind, dn, subtree)) = self.pending_entry_action.take()
                    && self.selected.as_ref().is_some_and(|e| e.dn == dn)
                {
                    self.open_entry_dialog(kind, dn, subtree);
                }
            }
            Response::CopyStaged(changes) | Response::ChangesPrepared(changes) => {
                self.draft_read_cancel = None;
                if !self.pending.is_empty() {
                    self.warn(
                        "Draft was not staged: apply or discard the existing draft first".into(),
                    );
                } else {
                    self.pending = changes;
                    self.expected = None;
                    self.expected_entries.clear();
                    self.preview = true;
                    self.destructive_confirmed = false;
                }
            }
            Response::BatchPrepared {
                changes,
                expected_entries,
            } => {
                self.draft_read_cancel = None;
                if !self.pending.is_empty() {
                    self.warn(
                        "Draft was not staged: apply or discard the existing draft first".into(),
                    );
                } else {
                    self.pending = changes;
                    self.expected = None;
                    self.expected_entries = expected_entries;
                    self.preview = true;
                    self.destructive_confirmed = false;
                    self.draft_drawer_open = true;
                    self.note(format!(
                        "Staged batch with {} full-entry snapshot(s) for optimistic apply",
                        self.expected_entries.len()
                    ));
                }
            }
            Response::Schema(entries) => {
                self.parsed_schema = crate::schema_parser::Schema::parse(&entries);
                self.schema = entries;
                if let Some(dialog) = &mut self.entry_dialog {
                    dialog.set_schema(&self.schema);
                }
                self.note("Schema loaded".into());
            }
            Response::Applied(count) => {
                for change in self.pending.iter().take(count) {
                    self.audit
                        .push_modification(change, crate::audit_log::LogOutcome::Ok);
                }
                for change in &self.pending {
                    if let Change::ModDn {
                        dn,
                        new_rdn,
                        new_superior,
                        ..
                    } = change
                        && let Some(selected) = &mut self.selected
                        && selected.dn == *dn
                        && let Ok(target) = crate::dn::renamed(dn, new_rdn, new_superior.as_deref())
                    {
                        selected.dn = target;
                    }
                }
                self.pages.clear();
                let deleted = self.selected.as_ref().is_some_and(|e| {
                    self.pending
                        .iter()
                        .any(|c| matches!(c,Change::Delete(dn) if dn==&e.dn))
                });
                if deleted {
                    self.selected = None;
                    self.pages.clear();
                }
                self.pending.clear();
                self.expected = None;
                self.expected_entries.clear();
                self.preview = false;
                self.note(format!(
                    "Applied {count} records; reload to inspect server values"
                ));
                if let Some(e) = &self.selected {
                    self.send(Request::Read(e.dn.clone()));
                }
            }
            Response::Saved => {
                self.note("Profile settings saved; no passwords written to config".into())
            }
            Response::PasswordForgotten { id, removed } => {
                if self.profile.id == id {
                    self.profile.password_saved = false;
                    self.remember = false;
                    self.credential_locked_notice = None;
                }
                for p in &mut self.profiles {
                    if p.id == id {
                        p.password_saved = false;
                    }
                }
                self.note(
                    if removed {
                        "Saved password removed from OS keychain"
                    } else {
                        "Nothing to forget: no saved password was found in the OS keychain"
                    }
                    .into(),
                );
            }
            Response::ProfileDeleted {
                id,
                removed_credential,
            } => {
                self.profiles.retain(|p| p.id != id);
                self.confirm_delete_profile = false;
                if self.profile.id == id {
                    let next = self.profiles.first().cloned().unwrap_or_default();
                    self.select_profile(next);
                }
                self.note(
                    if removed_credential {
                        "Profile deleted and saved password removed from OS keychain"
                    } else {
                        "Profile deleted"
                    }
                    .into(),
                );
            }
            Response::ApplyFailed { applied, error } => {
                for change in self.pending.iter().take(applied) {
                    self.audit
                        .push_modification(change, crate::audit_log::LogOutcome::Ok);
                }
                if let Some(failed) = self.pending.get(applied) {
                    self.audit.push_modification(
                        failed,
                        crate::audit_log::LogOutcome::Error("Write failed".into()),
                    );
                }
                self.pages.clear();
                self.preview = false;
                self.destructive_confirmed = false;
                self.fail(error);
            }
            Response::Error(message) => {
                self.finish_search_log(
                    0,
                    crate::audit_log::LogOutcome::Error("Search failed".into()),
                );
                self.draft_read_cancel = None;
                self.pending_entry_action = None;
                self.connecting_saves_or_uses_keychain = false;
                if message.contains("not found in the OS keychain") {
                    self.profile.password_saved = false;
                    self.remember = false;
                    self.credential_locked_notice = None;
                    if let Some(saved) = self.profiles.iter_mut().find(|p| p.id == self.profile.id)
                    {
                        saved.password_saved = false;
                        if let Some(path) = &self.path {
                            let _ = crate::profiles::save_with_theme(
                                path,
                                &self.profiles,
                                theme_name(self.appearance).as_deref(),
                            );
                        }
                    }
                } else if message.contains("access denied or keychain locked") {
                    self.credential_locked_notice = Some(message.clone());
                }
                if let Some((key, _)) = active {
                    self.pages.invalidate(
                        &key,
                        format!("{message}. Continuation closed; restart to continue"),
                    );
                }
                self.fail(message);
            }
        }
    }
    fn finish_search_log(&mut self, count: usize, outcome: crate::audit_log::LogOutcome) {
        if let Some(query) = self.logging_search.take() {
            self.audit.push_search(
                query.base,
                ["Base", "One", "Subtree"][usize::from(query.scope.min(2))],
                query.filter,
                count,
                outcome,
            );
        }
    }
    fn saved_profile(&self) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == self.profile.id)
    }
    fn credential_target_profile(&self) -> Profile {
        self.saved_profile()
            .cloned()
            .unwrap_or_else(|| self.profile.clone())
    }
    fn select_profile(&mut self, mut profile: Profile) {
        self.tls_capture = None;
        self.tls_panel_open = false;
        self.credential_locked_notice = None;
        if self.smoke.is_none() && !profile.bind_dn.is_empty() {
            match crate::profiles::probe_saved_password(&profile) {
                crate::profiles::SavedCredentialState::Present => {
                    profile.password_saved = true;
                }
                crate::profiles::SavedCredentialState::Missing => {
                    profile.password_saved = false;
                }
                crate::profiles::SavedCredentialState::LockedOrDenied(msg) => {
                    profile.password_saved = true;
                    self.credential_locked_notice = Some(msg.to_string());
                    self.warn(msg.into());
                }
                crate::profiles::SavedCredentialState::StoreUnavailable(_) => {}
            }
            if let Some(saved) = self.profiles.iter_mut().find(|p| {
                p.id == profile.id && p.endpoint == profile.endpoint && p.bind_dn == profile.bind_dn
            }) && saved.password_saved != profile.password_saved
            {
                saved.password_saved = profile.password_saved;
                if let Some(path) = &self.path
                    && path.try_exists().unwrap_or(false)
                {
                    let _ = crate::profiles::save_with_theme(
                        path,
                        &self.profiles,
                        theme_name(self.appearance).as_deref(),
                    );
                }
            }
        } else if profile.bind_dn.is_empty() {
            profile.password_saved = false;
        }
        self.remember = !profile.bind_dn.is_empty()
            && profile.password_saved
            && self.credential_storage.is_ok();
        self.base = profile.base_dn.clone();
        self.profile = profile;
        self.password = Zeroizing::new(String::new());
        self.confirm_delete_profile = false;
        self.delete_profile_credential = true;
        self.reset_connection_scroll = true;
    }
    fn connect(&mut self) {
        if self.connected || self.busy {
            return;
        }
        if self.profile.bind_dn.trim().is_empty()
            && (!self.password.is_empty() || self.remember || self.profile.password_saved)
        {
            self.fail(crate::directory::BLANK_BIND_DN_WITH_PASSWORD.into());
            return;
        }
        self.generation += 1;
        self.clear_data();
        self.tls_capture = None;
        self.tls_panel_open = false;
        self.base = self.profile.base_dn.clone();
        self.connecting_saves_or_uses_keychain =
            !self.profile.bind_dn.is_empty() && (self.remember || self.password.is_empty());
        let password = std::mem::replace(&mut self.password, Zeroizing::new(String::new()));
        self.send(Request::Connect(
            self.profile.clone(),
            password,
            self.remember,
        ));
    }
    fn disconnect(&mut self) {
        self.report_modal = None;
        if !self.connected || self.busy {
            return;
        }
        self.generation += 1;
        self.clear_data();
        self.password = Zeroizing::new(String::new());
        self.send(Request::Disconnect);
    }
    fn save_profile(&mut self) {
        if let Err(e) = self.profile.validate() {
            self.fail(e);
        } else if let Some(path) = self.path.clone() {
            if self.smoke.is_none() {
                if self.profile.bind_dn.is_empty() {
                    self.profile.password_saved = false;
                } else {
                    match crate::profiles::probe_saved_password(&self.profile) {
                        crate::profiles::SavedCredentialState::Present
                        | crate::profiles::SavedCredentialState::LockedOrDenied(_) => {
                            self.profile.password_saved = true;
                        }
                        crate::profiles::SavedCredentialState::Missing => {
                            self.profile.password_saved = false;
                        }
                        crate::profiles::SavedCredentialState::StoreUnavailable(_) => {}
                    }
                }
            }
            let mut profiles = self.profiles.clone();
            profiles.retain(|p| p.id != self.profile.id);
            profiles.push(self.profile.clone());
            self.send(Request::SaveProfiles(
                path,
                profiles.clone(),
                theme_name(self.appearance),
            ));
            self.profiles = profiles;
        } else {
            self.fail("Profile file unavailable; original data is preserved".into());
        }
    }
    fn forget_password(&mut self) {
        if self.busy {
            return;
        }
        let target = self.credential_target_profile();
        let mut profiles = self.profiles.clone();
        for p in &mut profiles {
            if p.id == target.id {
                p.password_saved = false;
            }
        }
        let save = self
            .path
            .clone()
            .map(|path| (path, profiles, theme_name(self.appearance)));
        self.send(Request::ForgetPassword(target, save));
    }
    fn delete_profile(&mut self, remove_credential: bool) {
        if self.connected || self.busy {
            return;
        }
        let target = self.credential_target_profile();
        let mut profiles = self.profiles.clone();
        profiles.retain(|p| p.id != target.id);
        let save = self
            .path
            .clone()
            .map(|path| (path, profiles, theme_name(self.appearance)));
        self.send(Request::DeleteProfile {
            profile: target,
            remove_credential: remove_credential && self.credential_storage.is_ok(),
            save,
        });
    }
    fn has_unsaved_profile_edits(&self) -> bool {
        match self.profiles.iter().find(|p| p.id == self.profile.id) {
            Some(saved) => saved != &self.profile,
            None => {
                self.profile
                    != Profile {
                        id: self.profile.id,
                        ..Profile::default()
                    }
            }
        }
    }
    fn connection_fields(&mut self, ui: &mut egui::Ui) {
        ui.add_enabled_ui(!self.connected && !self.busy, |ui| {
            policy_controls(ui, &mut self.profile.request_policy)
        });
        // Enter in a connection field submits, like a login form. Profile name is excluded.
        let mut submit = false;
        let mut forget = false;
        let prev_endpoint = self.profile.endpoint.clone();
        let prev_bind_dn = self.profile.bind_dn.clone();
        let prev_ca_bundle = self.profile.ca_bundle.clone();
        let prev_skip_hostname = self.profile.tls_skip_hostname_verification;
        ui.add_enabled_ui(!self.busy, |ui| {
            field(ui, "Profile name", &mut self.profile.name);
        });
        let target = self.credential_target_profile();
        let has_saved_password = (!target.bind_dn.is_empty() && target.password_saved)
            || (!self.profile.bind_dn.is_empty() && self.profile.password_saved);
        ui.add_enabled_ui(!self.connected && !self.busy, |ui| {
            let mut fields = vec![field_response(
                ui,
                "LDAPS endpoint",
                &mut self.profile.endpoint,
            )];
            fields.push(field_response(
                ui,
                "Base DN (blank discovers roots)",
                &mut self.profile.base_dn,
            ));
            fields.push(field_response(
                ui,
                "Bind DN (blank = anonymous)",
                &mut self.profile.bind_dn,
            ));
            if (self.profile.endpoint != prev_endpoint || self.profile.bind_dn != prev_bind_dn)
                && self.profile.bind_dn.is_empty()
            {
                self.remember = false;
            }
            let form_uses_saved_password = !self.profile.bind_dn.is_empty()
                && ((target.password_saved
                    && self.profile.endpoint == target.endpoint
                    && self.profile.bind_dn == target.bind_dn)
                    || (self.saved_profile().is_none() && self.profile.password_saved));
            let password_label = if form_uses_saved_password {
                "Password (saved password will be used)"
            } else {
                "Password (blank uses saved credential)"
            };
            let label = ui.label(
                egui::RichText::new(password_label)
                    .small()
                    .color(theme::colors(ui).muted),
            );
            fields.push(
                ui.add(
                    egui::TextEdit::singleline(&mut *self.password)
                        .id(egui::Id::unique("connection-password"))
                        .password(true)
                        .hint_text(if form_uses_saved_password {
                            "Saved password will be used"
                        } else {
                            ""
                        })
                        .desired_width(f32::INFINITY),
                )
                .labelled_by(label.id),
            );
            submit = fields.iter().any(|response| {
                response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter))
            });
            ui.add_enabled_ui(self.credential_storage.is_ok(), |ui| {
                ui.checkbox(&mut self.remember, "Save password in OS keychain");
            });
        });
        ui.horizontal_wrapped(|ui| {
            if has_saved_password {
                let indicator = if self.credential_locked_notice.is_some() {
                    icons::Icon::KeychainSaved
                        .text("Password saved in keychain (unavailable: locked or access denied)")
                } else {
                    icons::Icon::KeychainSaved.text("Password saved in keychain")
                };
                ui.label(
                    egui::RichText::new(indicator)
                        .small()
                        .color(theme::colors(ui).accent)
                        .strong(),
                );
                if ui
                    .add_enabled(
                        !self.busy && self.credential_storage.is_ok(),
                        egui::Button::new("Forget saved password"),
                    )
                    .clicked()
                {
                    forget = true;
                }
            } else {
                ui.label(
                    egui::RichText::new(icons::Icon::KeychainEmpty.text("No saved password"))
                        .small()
                        .color(theme::colors(ui).muted),
                );
            }
        });
        ui.add_enabled_ui(!self.connected && !self.busy, |ui| {
            if let Err(message) = &self.credential_storage {
                ui.scope(|ui| {
                    theme::note(
                        ui,
                        "Session-only password",
                        "OS keychain unavailable. Use a session password. No plaintext fallback.",
                        true,
                    );
                })
                .response
                .on_hover_text(message);
            }
            ui.collapsing("TLS trust · CA bundle", |ui| {
                field_with_hint(
                    ui,
                    "CA bundle PEM path",
                    "Full path or ~/… (for example ~/certs/ca.pem)",
                    &mut self.profile.ca_bundle,
                );
            });
            ui.checkbox(
                &mut self.profile.tls_skip_hostname_verification,
                "Allow hostname mismatch (skip hostname verification)",
            )
            .on_hover_text("Useful for direct replica/IP connections. Requires a CA bundle; system trust roots will not be used while this is enabled.");
            if self.profile.tls_skip_hostname_verification {
                theme::note(ui, "Hostname verification relaxed", "Requires an explicit CA bundle. Only certificates chaining to that bundle are accepted; system/public roots are excluded. Hostname matching is skipped, so use only for a replica you trust.", true);
            }
            ui.label(
                egui::RichText::new(if self.profile.tls_skip_hostname_verification {
                    "Selected CA bundle only. Chain, validity and TLS signature checks remain mandatory."
                } else {
                    "System roots + selected CA. Certificate-chain verification remains mandatory."
                })
                    .small()
                    .color(theme::colors(ui).muted),
            );
        });
        self.clear_tls_for_profile_edit(&prev_endpoint, &prev_ca_bundle, prev_skip_hostname);
        if forget {
            self.forget_password();
        } else if submit {
            self.connect();
        }
    }
    fn connected_status_bar(&mut self, ui: &mut egui::Ui) {
        // Single status line via security_lock (Connected · TLS / warning / failure).
        ui.horizontal_wrapped(|ui| {
            self.security_lock(ui);
        });
        self.connection_screen_visible = true;
    }

    fn connection_modal(&mut self, ctx: &egui::Context) {
        if !self.connection_popover_open {
            return;
        }
        let mut open = self.connection_popover_open;
        let response = egui::Modal::new(egui::Id::unique("connection-modal")).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.horizontal(|ui| {
                ui.heading("Connection");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Close").clicked() {
                        open = false;
                    }
                });
            });
            ui.separator();
            self.profile_form(ui);
        });
        if response.should_close() {
            open = false;
        }
        self.connection_popover_open = open;
    }

    fn profile_form(&mut self, ui: &mut egui::Ui) {
        let mut choice = None;
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!self.connected && !self.busy, |ui| {
                egui::ComboBox::from_id_salt("saved-servers")
                    .width((ui.available_width() - 65.0).max(100.0))
                    .selected_text(&self.profile.name)
                    .show_ui(ui, |ui| {
                        for p in &self.profiles {
                            if ui
                                .selectable_label(p.id == self.profile.id, &p.name)
                                .clicked()
                            {
                                choice = Some(p.clone());
                            }
                        }
                    })
                    .response
                    .on_hover_text(if self.connected {
                        "Disconnect before switching profile."
                    } else {
                        "Saved server profiles."
                    });
                if ui
                    .button("New")
                    .on_hover_text(if self.connected {
                        "Disconnect before creating a new profile"
                    } else {
                        "New server profile"
                    })
                    .clicked()
                {
                    choice = Some(Profile::default());
                }
            });
        });
        if let Some(p) = choice {
            self.select_profile(p);
        }

        if self.connected {
            self.connected_status_bar(ui);
            egui::Grid::new("connection-details")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.small("Endpoint");
                    ui.add(
                        egui::Label::new(egui::RichText::new(&self.profile.endpoint).monospace())
                            .truncate(),
                    );
                    ui.end_row();
                    ui.small("Identity");
                    let identity = if self.profile.bind_dn.is_empty() {
                        "Anonymous"
                    } else {
                        self.profile.bind_dn.as_str()
                    };
                    ui.add(egui::Label::new(identity).truncate());
                    ui.end_row();
                    ui.small("Base DN");
                    ui.add(egui::Label::new(&self.profile.base_dn).truncate());
                    ui.end_row();
                });
            if self.has_unsaved_profile_edits() {
                ui.small("Unsaved profile edits — click Save to keep changes across restarts.");
            }
            ui.separator();
            ui.horizontal(|ui| {
                let is_saved_profile = self.profiles.iter().any(|p| p.id == self.profile.id);
                if is_saved_profile
                    && ui
                        .add_enabled(!self.busy, egui::Button::new("Delete"))
                        .clicked()
                {
                    self.confirm_delete_profile = true;
                    self.delete_profile_credential = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if icons::button(ui, icons::Icon::Disconnect, "Disconnect", !self.busy)
                        .clicked()
                    {
                        self.disconnect();
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Save"))
                        .clicked()
                    {
                        self.save_profile();
                    }
                });
            });
        } else {
            let heading = ui.label(egui::RichText::new("Sign in").strong());
            self.connection_screen_visible = ui.is_rect_visible(heading.rect);
            if self
                .tls_capture
                .as_ref()
                .is_some_and(|c| c.failure.is_some())
            {
                ui.horizontal(|ui| {
                    ui.colored_label(
                        theme::colors(ui).error,
                        "Connection refused · TLS verification failed",
                    );
                    self.security_lock(ui);
                });
            }
            let mut area = egui::ScrollArea::vertical()
                .id_salt("connection-fields")
                .max_height(360.0);
            if self.reset_connection_scroll {
                area = area.vertical_scroll_offset(0.0);
            }
            area.show(ui, |ui| self.connection_fields(ui));
            self.reset_connection_scroll = false;
            ui.add_space(4.0);
            if self.has_unsaved_profile_edits() {
                ui.small("Unsaved profile edits — click Save to keep changes across restarts.");
            }
            let is_saved_profile = self.profiles.iter().any(|p| p.id == self.profile.id);
            ui.horizontal(|ui| {
                if is_saved_profile
                    && ui
                        .add_enabled(!self.busy, egui::Button::new("Delete"))
                        .clicked()
                {
                    self.confirm_delete_profile = true;
                    self.delete_profile_credential = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let connect =
                        theme::primary(ui, &icons::Icon::Connect.text("Connect"), !self.busy);
                    connect.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Button, !self.busy, "Connect")
                    });
                    self.connection_screen_visible &= ui.is_rect_visible(connect.rect);
                    if connect.clicked() {
                        self.connect();
                    }
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("Save"))
                        .clicked()
                    {
                        self.save_profile();
                    }
                });
            });
        }
        let is_saved_profile = self.profiles.iter().any(|p| p.id == self.profile.id);
        if self.confirm_delete_profile && is_saved_profile {
            ui.add_space(4.0);
            let has_target_bind_dn = !self.credential_target_profile().bind_dn.is_empty();
            ui.add_enabled_ui(!self.busy, |ui| {
                if has_target_bind_dn && self.credential_storage.is_ok() {
                    ui.checkbox(
                        &mut self.delete_profile_credential,
                        "Also remove saved password from OS keychain",
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Confirm delete profile").clicked() {
                        self.delete_profile(self.delete_profile_credential);
                    }
                    if ui.button("Cancel").clicked() {
                        self.confirm_delete_profile = false;
                    }
                });
            });
        }
    }
    fn proto1_sidebar(&mut self, ui: &mut egui::Ui) {
        let mut actions = Vec::new();
        if !sidebar_view::paint_chrome(ui, &mut self.sidebar, &mut actions) {
            for action in actions {
                self.apply_sidebar_action(action);
            }
            return;
        }
        // Saved searches sit under Browse|Search and above Filter / Search options.
        if self.sidebar.mode == sidebar_view::SidebarMode::Search {
            egui::Panel::top("proto1-saved-items")
                .resizable(false)
                .show_separator_line(true)
                .frame(egui::Frame::NONE)
                .show(ui, |ui| {
                    egui::Frame::new()
                        .stroke(theme::panel_stroke(ui))
                        .corner_radius(6.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            self.saved_items(ui);
                        });
                    ui.add_space(6.0);
                });
        }

        self.refresh_row_cache();
        let browse_rows = self.row_cache.browse.clone();
        let search_result_count = self.row_cache.search.len();
        let search_has_more = self
            .pages
            .get(&Key::Search)
            .is_some_and(|q| q.next.is_some());
        let search_warning = self.pages.get(&Key::Search).and_then(|q| q.warning.clone());
        let filter_error = sidebar_view::validate_filter(&self.filter).err();
        let selected_dn = self
            .pending_read
            .as_deref()
            .or_else(|| self.selected.as_ref().map(|e| e.dn.as_str()));
        let mut painted_browse = 0usize;
        let overlay_open = self.any_overlay_open();
        {
            let data = sidebar_view::Data {
                busy: self.busy,
                connected: self.connected,
                selected_dn,
                browse_rows: &browse_rows,
                search_filter: &mut self.filter,
                search_base: &mut self.base,
                search_scope: &mut self.scope,
                page_size: &mut self.page_size,
                search_attrs: &mut self.attrs,
                request_policy: &mut self.profile.request_policy,
                search_result_count,
                search_has_more,
                search_warning: search_warning.as_deref(),
                filter_error: filter_error.as_ref().map(|err| err.user_message.as_str()),
                overlay_open,
                painted_browse: Some(&mut painted_browse),
            };
            sidebar_view::paint_body(ui, &mut self.sidebar, data, &mut actions);
        }
        #[cfg(test)]
        {
            self.rendered_rows.1 += painted_browse;
        }
        let _ = painted_browse;
        for action in actions {
            self.apply_sidebar_action(action);
        }
    }
    fn refresh_row_cache(&mut self) {
        let generation = (self.active_tab_id, self.pages.generation());
        if self.row_cache.generation != Some(generation) || self.row_cache.roots != self.roots {
            let search: Vec<Entry> = self
                .pages
                .entries(&Key::Search)
                .into_iter()
                .map(|(_, e)| e.clone())
                .collect();
            self.row_cache = RowCache {
                generation: Some(generation),
                roots: self.roots.clone(),
                browse: Arc::new(self.sidebar_browse_rows()),
                columns: Arc::new(self.cached_search_columns(&search)),
                search: Arc::new(search),
            };
        }
    }
    fn sidebar_browse_rows(&self) -> Vec<sidebar_view::Row> {
        let mut rows = Vec::new();
        for row in tree_rows(&self.roots, &self.pages) {
            match row.kind {
                TreeKind::Node(dn, count) => {
                    let expanded = self.pages.contains(&Key::Children(dn.clone()));
                    rows.push(sidebar_view::Row {
                        id: dn.clone(),
                        label: rdn_label(&dn).to_string(),
                        depth: row.depth,
                        icon: row.icon,
                        expandable: row.expandable,
                        expanded,
                        child_hint: count,
                    });
                }
                TreeKind::More(parent) => {
                    rows.push(sidebar_view::Row {
                        id: format!("more:{parent}"),
                        label: "Load more children…".into(),
                        depth: row.depth,
                        icon: icons::Icon::Other,
                        expandable: false,
                        expanded: false,
                        child_hint: None,
                    });
                }
                TreeKind::Notice(message) => {
                    rows.push(sidebar_view::Row {
                        id: format!("notice:{}:{message}", row.depth),
                        label: message,
                        depth: row.depth,
                        icon: icons::Icon::Info,
                        expandable: false,
                        expanded: false,
                        child_hint: None,
                    });
                }
            }
        }
        rows
    }
    fn apply_sidebar_action(&mut self, action: sidebar_view::Action) {
        match action {
            sidebar_view::Action::ToggleCollapse => {}
            sidebar_view::Action::OpenCommands => self.open_palette(),
            sidebar_view::Action::NewEntry => self.open_entry_dialog(
                entry_dialog::Kind::New,
                self.selected
                    .as_ref()
                    .map(|e| e.dn.clone())
                    .unwrap_or_else(|| self.base.clone()),
                false,
            ),
            sidebar_view::Action::NewChild(dn) => {
                self.open_entry_dialog(entry_dialog::Kind::New, dn, false)
            }
            sidebar_view::Action::Rename(dn) => {
                self.open_entry_dialog(entry_dialog::Kind::Rename, dn, false)
            }
            sidebar_view::Action::Duplicate(dn) => {
                self.open_entry_dialog(entry_dialog::Kind::Copy, dn, false)
            }
            sidebar_view::Action::CopySubtree(dn) => {
                self.open_entry_dialog(entry_dialog::Kind::Copy, dn, true)
            }
            sidebar_view::Action::ImportLdif => {
                self.ldif_modal_open = true;
            }
            sidebar_view::Action::ExportSubtree => {
                self.ldif_modal_open = true;
                self.note("Use LDIF export for the selected entry or search results".into());
            }
            sidebar_view::Action::Select(id) => {
                if let Some(parent) = id.strip_prefix("more:") {
                    self.more(Key::Children(parent.to_string()), None);
                } else if id.starts_with("notice:") {
                    // informational row
                } else {
                    let icon = self
                        .sidebar_browse_rows()
                        .into_iter()
                        .find(|row| row.id == id)
                        .map(|row| row.icon)
                        .unwrap_or_else(|| icons::node_icon(&[], &id));
                    self.sidebar.remember(&id, icon);
                    self.entry_inspector.cancel_edit();
                    self.show_search_results_in_main = false;
                    self.send(Request::Read(id));
                    self.tab = 0;
                }
            }
            sidebar_view::Action::ToggleExpand(dn) => {
                if self.pages.contains(&Key::Children(dn.clone())) {
                    if let Some(cursor) = self.pages.remove(&Key::Children(dn)) {
                        self.release.push(cursor);
                    }
                } else {
                    self.load_children(dn);
                }
            }
            sidebar_view::Action::RunSearch => match sidebar_view::validate_filter(&self.filter) {
                Ok(()) => {
                    self.tab = 0;
                    self.run_search();
                }
                Err(err) => self.fail(err.log_detail),
            },
            sidebar_view::Action::LoadMoreSearch => self.more(Key::Search, None),
            sidebar_view::Action::FocusFilter => {}
        }
    }
    fn security_lock(&mut self, ui: &mut egui::Ui) {
        let capture = self.tls_capture.as_ref();
        let now = x509_parser::time::ASN1Time::now().timestamp();
        let failure = capture.and_then(|capture| current_certificate_failure(capture, now));
        let seconds = capture
            .and_then(|c| c.chain.first())
            .and_then(|der| crate::certificates::seconds_until_expiry(der, now));
        let days = seconds.map(|seconds| (seconds / 86_400).max(0));
        let hostname_skipped = self.profile.tls_skip_hostname_verification;
        let label = if let Some(reason) =
            failure.filter(|_| capture.is_some_and(|capture| capture.failure.is_some()))
        {
            format!("TLS refused · {reason}")
        } else if let Some(reason) = failure {
            format!("Certificate {}", reason.to_ascii_lowercase())
        } else if let Some(days) = days.filter(|d| *d < 30) {
            format!("Connected · expires in {days} days")
        } else if hostname_skipped {
            "Connected · hostname not checked".into()
        } else {
            "Connected · TLS verified".into()
        };
        let tone = security_tone(failure.is_some(), seconds, hostname_skipped);
        let color = match tone {
            SecurityTone::Failed => theme::colors(ui).error,
            SecurityTone::Expiring | SecurityTone::HostnameSkipped => theme::colors(ui).warning,
            SecurityTone::Verified => theme::colors(ui).accent,
        };
        let icon = match tone {
            SecurityTone::Failed => icons::Icon::Error,
            SecurityTone::Expiring | SecurityTone::HostnameSkipped => icons::Icon::Warning,
            SecurityTone::Verified => icons::Icon::TlsVerified,
        };
        if ui
            .button(egui::RichText::new(icon.text(&label)).color(color))
            .on_hover_text("Connection security details")
            .clicked()
        {
            self.tls_panel_open = !self.tls_panel_open;
        }
    }
    fn tls_panel(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && !self.tls_pem_path_focused {
            self.tls_panel_open = false;
        }
        if !self.tls_panel_open {
            return;
        }
        let Some(capture) = self.tls_capture.clone() else {
            self.tls_panel_open = false;
            return;
        };
        let now = x509_parser::time::ASN1Time::now().timestamp();
        let failure = current_certificate_failure(&capture, now);
        let mut open = true;
        let hostname_skipped = self.profile.tls_skip_hostname_verification;
        egui::Window::new("Connection security").open(&mut open).default_width(470.0).resizable(true).show(ctx, |ui| {
            egui::ScrollArea::vertical().max_height((ctx.content_rect().height() - 120.0).max(220.0)).show(ui, |ui| {
            let p = theme::colors(ui);
            if let Some(reason) = failure.filter(|_| capture.failure.is_some()) {
                ui.label(egui::RichText::new(icons::Icon::Error.text(&format!("Connection refused · {reason}"))).strong().color(p.error));
            } else if let Some(reason) = failure {
                ui.label(egui::RichText::new(icons::Icon::Error.text(&format!("Certificate {}", reason.to_ascii_lowercase()))).strong().color(p.error));
            } else if capture.chain.is_empty() {
                ui.label(egui::RichText::new("No TLS certificate captured").size(16.0).strong());
            } else {
                let seconds = capture.chain.first().and_then(|der| crate::certificates::seconds_until_expiry(der, now));
                let tone = security_tone(false, seconds, hostname_skipped);
                match tone {
                    SecurityTone::Expiring => {
                        let days = seconds.map(|seconds| (seconds / 86_400).max(0)).unwrap_or(0);
                        ui.label(egui::RichText::new(icons::Icon::Warning.text(&format!("Connection verified · certificate expires in {days} days"))).strong().color(p.warning));
                    }
                    SecurityTone::HostnameSkipped => {
                        ui.label(egui::RichText::new(icons::Icon::Warning.text("Connected · hostname not checked")).strong().color(p.warning));
                    }
                    _ => {
                        ui.label(egui::RichText::new(icons::Icon::TlsVerified.text("Connection verified")).size(16.0).strong().color(p.accent));
                    }
                }
            }
            ui.add_space(6.0);
            let host = one_line(&capture.endpoint_host);
            let host_result = if failure.is_some() {
                "mismatch or unverified"
            } else if capture.chain.is_empty() {
                "not verified"
            } else if hostname_skipped {
                "not checked (hostname verification skipped)"
            } else {
                "matches certificate"
            };
            output::show(ui, "Protocol", capture.protocol.unwrap_or("Negotiated TLS"));
            output::show(ui, "Hostname", &format!("{host} · {host_result}"));
            output::show(ui, "Trust", &one_line(&capture.trust_source));
            ui.separator();
            ui.label(egui::RichText::new("Certificate chain sent by server").strong());
            if capture.chain.is_empty() { ui.label("No certificate was received."); }
            for (index, der) in capture.chain.iter().take(10).enumerate() {
                let parts = crate::certificates::inspect(der, crate::certificates::Kind::Certificate, x509_parser::time::ASN1Time::now().timestamp());
                let label = parts.as_ref().ok().and_then(|p| p.first()).and_then(|p| p.certificate.as_ref().ok()).and_then(|c| c.fields.iter().find(|(k,_)| k == "Subject").map(|(_,v)| v.clone())).unwrap_or_else(|| format!("Certificate {} · malformed", index + 1));
                if ui.selectable_label(self.tls_selected == index, format!("{}{}", if index == 0 { "Server certificate · " } else { "Certificate · " }, one_line(&label))).clicked() { self.tls_selected = index; }
            }
            if let Some(der) = capture.chain.get(self.tls_selected.min(capture.chain.len().saturating_sub(1))) {
                if let Ok(parts) = crate::certificates::inspect(der, crate::certificates::Kind::Certificate, x509_parser::time::ASN1Time::now().timestamp()) {
                    if let Some(Ok(cert)) = parts.first().map(|p| &p.certificate) {
                        for (name,value) in &cert.fields { output::show(ui, name, value); }
                        ui.horizontal_wrapped(|ui| {
                            if let Some((_,sha)) = cert.fields.iter().find(|(k,_)| k == "SHA-256 fingerprint") && ui.button("Copy SHA-256").clicked() { ui.ctx().copy_text(sha.clone()); }
                            if ui.button("Open in certificate viewer").clicked() { self.certificate_viewer = certificate_view::Viewer::from_der(der); }
                        });
                    }
                } else { ui.label("Certificate could not be decoded safely."); }
            }
            ui.horizontal(|ui| {
                ui.label("Save chain as PEM");
                self.tls_pem_path_focused = ui.text_edit_singleline(&mut self.tls_pem_path).has_focus();
                if ui.add_enabled(!capture.chain.is_empty(), egui::Button::new("Save…")).clicked() { self.save_tls_chain(&capture.chain); }
            });
            ui.label("Display only. Trust and hostname verification remain mandatory; this panel never changes trust.");
            });
        });
        self.tls_panel_open = open;
    }
    fn save_tls_chain(&mut self, chain: &[Vec<u8>]) {
        use std::io::Write;
        if chain.is_empty() {
            self.fail("No server certificate was captured; nothing to save".into());
            return;
        }
        let path = match crate::model::expand_local_path(&self.tls_pem_path) {
            Ok(path) => path,
            Err(msg) => {
                self.fail(msg);
                return;
            }
        };
        let pem = pem_chain(chain);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let result = options.open(&path).and_then(|mut file| {
            if let Err(error) = file.write_all(pem.as_bytes()) {
                drop(file);
                let _ = std::fs::remove_file(&path);
                return Err(error);
            }
            Ok(())
        });
        match result {
            Ok(()) => self.note("Server-sent certificate chain saved as PEM".into()),
            Err(_) => self.fail("Could not save PEM chain; choose a new writable file path".into()),
        }
    }
    fn entry_view(&mut self, ui: &mut egui::Ui) {
        let actions = {
            let data = entry_view::Data {
                busy: self.busy,
                connected: self.connected,
                anonymous: self.profile.bind_dn.is_empty(),
                entry: self.selected.as_ref(),
                pending_read: self.pending_read.as_deref(),
                include_credentials: self.include_credentials,
            };
            entry_view::show(ui, &mut self.entry_inspector, data)
        };
        let ctx = ui.ctx().clone();
        for action in actions {
            self.apply_entry_action(&ctx, action);
        }
    }
    fn apply_entry_action(&mut self, ctx: &egui::Context, action: entry_view::Action) {
        match action {
            entry_view::Action::NewEntry => self.open_entry_dialog(
                entry_dialog::Kind::New,
                self.selected
                    .as_ref()
                    .map(|e| e.dn.clone())
                    .unwrap_or_else(|| self.base.clone()),
                false,
            ),
            entry_view::Action::Rename => {
                if let Some(entry) = &self.selected {
                    self.open_entry_dialog(entry_dialog::Kind::Rename, entry.dn.clone(), false);
                }
            }
            entry_view::Action::Duplicate => {
                if let Some(entry) = &self.selected {
                    self.open_entry_dialog(entry_dialog::Kind::Copy, entry.dn.clone(), false);
                }
            }
            entry_view::Action::Reload => {
                if let Some(entry) = self.selected.clone() {
                    self.pending.clear();
                    self.expected = None;
                    self.expected_entries.clear();
                    self.preview = false;
                    self.discard_draft_armed = false;
                    self.entry_inspector.cancel_edit();
                    self.send(Request::Read(entry.dn));
                }
            }
            entry_view::Action::CopyLdif(text) => {
                ctx.copy_text(text);
                self.note("Copied entry LDIF".into());
            }
            entry_view::Action::CopyText(text) => ctx.copy_text(text),
            entry_view::Action::Stage(change) => {
                let _ = self.stage_change(change);
            }
            entry_view::Action::DeleteEntry => {
                if let Some(entry) = self.selected.clone() {
                    if !self.pending.is_empty()
                        && self.pending.iter().any(|change| change.dn() != entry.dn)
                    {
                        self.warn("Apply or discard the current draft first".into());
                    } else {
                        self.pending = vec![Change::Delete(entry.dn.clone())];
                        self.expected = Some(entry);
                        self.expected_entries.clear();
                        self.preview = false;
                        self.draft_drawer_open = true;
                        self.destructive_confirmed = false;
                    }
                }
            }
            entry_view::Action::OpenCertificate { attribute, index } => {
                if let Some(entry) = &self.selected {
                    self.certificate_viewer =
                        certificate_view::Viewer::new(entry, &attribute, index);
                }
            }
            entry_view::Action::SelectDn(dn) => {
                self.sidebar.remember(&dn, icons::node_icon(&[], &dn));
                self.entry_inspector.cancel_edit();
                self.send(Request::Read(dn));
            }
            entry_view::Action::OpenConnection => {
                self.connection_popover_open = true;
            }
            entry_view::Action::Fail(message) => self.fail(message),
        }
    }
    fn filter_is_unmodified_or_generated(&self) -> bool {
        self.filter.trim().is_empty()
            || self.filter == "(objectClass=*)"
            || (!self.last_quick_filter.is_empty() && self.filter == self.last_quick_filter)
    }
    #[cfg(test)]
    fn sync_quick_search_filter(&mut self) {
        if self.filter_is_unmodified_or_generated()
            && let Ok(filter) = smart_filter(&self.quick_search)
        {
            self.last_quick_filter = filter.clone();
            self.filter = filter;
        }
    }
    #[cfg(test)]
    fn apply_quick_search_filter(&mut self) -> bool {
        match smart_filter(&self.quick_search) {
            Ok(filter) => {
                self.last_quick_filter = filter.clone();
                self.filter = filter;
                true
            }
            Err(message) => {
                self.fail(message);
                false
            }
        }
    }
    fn search_results_main(&mut self, ui: &mut egui::Ui) {
        const ROW_H: f32 = 26.0;
        const CELL_PAD: f32 = 8.0;

        let palette = theme::colors(ui);
        self.refresh_row_cache();
        let rows = self.row_cache.search.clone();
        let columns = self.row_cache.columns.clone();
        let cached = self.pages.get(&Key::Search);
        let has_more = cached.is_some_and(|q| q.next.is_some());
        let warning = cached.and_then(|q| q.warning.clone());
        let summary = cached.map(|q| {
            let mode_label = match q.mode {
                Mode::Forward => "Forward",
                Mode::Vlv => "VLV",
                Mode::Limited => "Server-limited",
            };
            format!(
                "{} · {} rows{}{}",
                mode_label,
                rows.len(),
                q.total
                    .map(|n| format!(" · server VLV {n}"))
                    .unwrap_or_default(),
                if q.next.is_none() && q.warning.is_none() {
                    " · all loaded"
                } else {
                    ""
                }
            )
        });

        let mut load_more = false;
        let mut export_csv = false;
        let mut open_batch = false;
        let mut inspect_selected = false;
        egui::Sides::new().shrink_left().show(
            ui,
            |ui| {
                ui.vertical(|ui| {
                    ui.heading("Search results");
                    if let Some(summary) = &summary {
                        ui.add(
                            egui::Label::new(egui::RichText::new(summary).color(palette.muted))
                                .truncate(),
                        );
                    }
                });
            },
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if has_more
                        && ui
                            .add_enabled(!self.busy, egui::Button::new("Load more…"))
                            .clicked()
                    {
                        load_more = true;
                    }
                    if ui
                        .add_enabled(!rows.is_empty(), egui::Button::new("Export CSV…"))
                        .clicked()
                    {
                        export_csv = true;
                    }
                    if ui
                        .add_enabled(
                            self.connected && !self.busy && !rows.is_empty(),
                            egui::Button::new("Batch Modify / Delete…"),
                        )
                        .clicked()
                    {
                        open_batch = true;
                    }
                    if let Some(selected) = &self.selected
                        && ui
                            .add_enabled(!self.busy, egui::Button::new("Inspect selected"))
                            .on_hover_text(&selected.dn)
                            .clicked()
                    {
                        inspect_selected = true;
                    }
                });
            },
        );
        if load_more {
            self.more(Key::Search, None);
        }
        if export_csv {
            self.export_cached_csv();
        }
        if open_batch {
            self.open_batch_modal();
        }
        if inspect_selected {
            self.show_search_results_in_main = false;
        }
        if let Some(warning) = warning {
            theme::note(ui, "Results incomplete", &warning, true);
        }
        ui.separator();

        if rows.is_empty() {
            ui.label(egui::RichText::new("No entries matched this search.").color(palette.muted));
            return;
        }

        // Keyboard nav for the main results table (replaces dead sidebar list keys).
        if !self.busy
            && !sidebar_view::list_keys_blocked(
                ui.ctx().egui_wants_keyboard_input(),
                self.any_overlay_open(),
            )
        {
            let selected_idx = self
                .selected
                .as_ref()
                .and_then(|s| rows.iter().position(|e| e.dn == s.dn));
            let key = ui.input_mut(|i| {
                [egui::Key::ArrowUp, egui::Key::ArrowDown, egui::Key::Enter]
                    .into_iter()
                    .find(|key| i.consume_key(egui::Modifiers::NONE, *key))
            });
            match key {
                Some(egui::Key::ArrowDown) => {
                    let next = sidebar_view::neighbor_index(selected_idx, rows.len(), 1);
                    self.selected = Some(rows[next].clone());
                }
                Some(egui::Key::ArrowUp) => {
                    let next = sidebar_view::neighbor_index(selected_idx, rows.len(), -1);
                    self.selected = Some(rows[next].clone());
                }
                Some(egui::Key::Enter) => {
                    if let Some(entry) = self.selected.as_ref() {
                        let dn = entry.dn.clone();
                        self.show_search_results_in_main = false;
                        self.entry_inspector.cancel_edit();
                        self.send(Request::Read(dn));
                        return;
                    }
                }
                _ => {}
            }
        }

        let mut select_dn: Option<String> = None;
        let mut inspect_dn: Option<String> = None;
        let mut bookmark_dn: Option<String> = None;
        let mut rename_dn: Option<String> = None;
        let mut duplicate_dn: Option<String> = None;
        let mut copy_text: Option<String> = None;

        let avail_w = ui.available_width().max(320.0);
        let widths = search_column_widths(avail_w, &columns);
        let total_width: f32 = widths.iter().sum();

        egui::ScrollArea::horizontal()
            .id_salt("main-search-results-h")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // Sticky header (outside vertical scroll).
                let header_width = total_width.max(ui.available_width());
                let (header_rect, _) =
                    ui.allocate_exact_size(egui::vec2(header_width, ROW_H), egui::Sense::hover());
                ui.painter().rect_filled(header_rect, 0.0, palette.surface);
                let font_id = egui::TextStyle::Body.resolve(ui.style());
                let mut x = header_rect.left();
                for (col, &w) in columns.iter().zip(widths.iter()) {
                    let cell = egui::Rect::from_min_size(
                        egui::pos2(x, header_rect.top()),
                        egui::vec2(w, ROW_H),
                    );
                    let max_w = (w - 2.0 * CELL_PAD).max(8.0);
                    let mut job = egui::text::LayoutJob::simple_singleline(
                        col.clone(),
                        font_id.clone(),
                        palette.muted,
                    );
                    job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
                    let galley = ui.fonts_mut(|f| f.layout_job(job));
                    let text_pos = egui::pos2(
                        cell.left() + CELL_PAD,
                        cell.center().y - galley.size().y * 0.5,
                    );
                    ui.painter()
                        .with_clip_rect(cell)
                        .galley(text_pos, galley, palette.muted);
                    x += w;
                }
                ui.painter().hline(
                    header_rect.x_range(),
                    header_rect.bottom() - 0.5,
                    egui::Stroke::new(1.0, palette.border),
                );

                egui::ScrollArea::vertical()
                    .id_salt("main-search-results-v")
                    .auto_shrink([false, false])
                    .show_rows(ui, ROW_H, rows.len(), |ui, visible| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        for row_idx in visible {
                            let entry = &rows[row_idx];
                            let is_selected =
                                self.selected.as_ref().is_some_and(|s| s.dn == entry.dn);
                            let row_width = total_width.max(ui.available_width());
                            let (row_rect, row_resp) = ui.allocate_exact_size(
                                egui::vec2(row_width, ROW_H),
                                egui::Sense::click(),
                            );
                            let hovered = row_resp.hovered() || ui.rect_contains_pointer(row_rect);
                            let fill = if is_selected {
                                palette.selection
                            } else if hovered {
                                palette.selection.gamma_multiply(0.45)
                            } else if row_idx % 2 == 1 {
                                palette.surface
                            } else {
                                egui::Color32::TRANSPARENT
                            };
                            ui.painter().rect_filled(row_rect, 0.0, fill);

                            let pointer = row_resp
                                .interact_pointer_pos()
                                .or_else(|| row_resp.hover_pos());
                            let mut hover_col = 0usize;
                            if let Some(pos) = pointer {
                                let mut cx = row_rect.left();
                                for (cidx, &w) in widths.iter().enumerate() {
                                    if pos.x >= cx && pos.x < cx + w {
                                        hover_col = cidx;
                                        break;
                                    }
                                    cx += w;
                                }
                            }
                            let cell_value = columns
                                .get(hover_col)
                                .map(|col| crate::export::display_cell(entry, col))
                                .unwrap_or_default();

                            let mut tooltip: Option<String> = None;
                            let mut cx = row_rect.left();
                            for (col, &w) in columns.iter().zip(widths.iter()) {
                                let cell = egui::Rect::from_min_size(
                                    egui::pos2(cx, row_rect.top()),
                                    egui::vec2(w, ROW_H),
                                );
                                let text = crate::export::display_cell(entry, col);
                                let max_w = (w - 2.0 * CELL_PAD).max(8.0);
                                let mut job = egui::text::LayoutJob::simple_singleline(
                                    text.clone(),
                                    font_id.clone(),
                                    palette.text,
                                );
                                job.wrap = egui::text::TextWrapping::truncate_at_width(max_w);
                                let galley = ui.fonts_mut(|f| f.layout_job(job));
                                let elided = galley.elided;
                                let text_pos = egui::pos2(
                                    cell.left() + CELL_PAD,
                                    cell.center().y - galley.size().y * 0.5,
                                );
                                ui.painter().with_clip_rect(cell).galley(
                                    text_pos,
                                    galley,
                                    palette.text,
                                );
                                if tooltip.is_none()
                                    && !text.is_empty()
                                    && elided
                                    && pointer.is_some_and(|pos| cell.contains(pos))
                                {
                                    tooltip = Some(text);
                                }
                                cx += w;
                            }
                            if let Some(text) = tooltip {
                                row_resp.clone().on_hover_text(text);
                            }

                            row_resp.context_menu(|ui| {
                                if ui
                                    .add_enabled(!self.busy, egui::Button::new("Inspect entry"))
                                    .clicked()
                                {
                                    inspect_dn = Some(entry.dn.clone());
                                    ui.close();
                                }
                                if ui.button("Copy DN").clicked() {
                                    copy_text = Some(entry.dn.clone());
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(
                                        !cell_value.is_empty(),
                                        egui::Button::new("Copy cell value"),
                                    )
                                    .clicked()
                                {
                                    copy_text = Some(cell_value.clone());
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(!self.busy, egui::Button::new("Bookmark DN"))
                                    .clicked()
                                {
                                    bookmark_dn = Some(entry.dn.clone());
                                    ui.close();
                                }
                                ui.separator();
                                if ui
                                    .add_enabled(
                                        self.connected && !self.busy,
                                        egui::Button::new("Rename / Move…"),
                                    )
                                    .clicked()
                                {
                                    rename_dn = Some(entry.dn.clone());
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(
                                        self.connected && !self.busy,
                                        egui::Button::new("Duplicate…"),
                                    )
                                    .clicked()
                                {
                                    duplicate_dn = Some(entry.dn.clone());
                                    ui.close();
                                }
                            });

                            if !self.busy {
                                if row_resp.double_clicked() {
                                    inspect_dn = Some(entry.dn.clone());
                                } else if row_resp.clicked() {
                                    select_dn = Some(entry.dn.clone());
                                }
                            }
                        }
                    });
            });

        if let Some(text) = copy_text {
            ui.ctx().copy_text(text);
        }
        if let Some(dn) = bookmark_dn {
            self.add_bookmark(dn);
        }
        if let Some(dn) = rename_dn {
            self.open_entry_dialog(entry_dialog::Kind::Rename, dn, false);
        }
        if let Some(dn) = duplicate_dn {
            self.open_entry_dialog(entry_dialog::Kind::Copy, dn, false);
        }
        if let Some(dn) = select_dn
            && let Some(entry) = rows.iter().find(|e| e.dn == dn)
        {
            let icon = icons::node_icon(&entry.values("objectClass"), &entry.dn);
            self.sidebar.remember(&dn, icon);
            self.selected = Some(entry.clone());
        }
        if let Some(dn) = inspect_dn {
            self.show_search_results_in_main = false;
            self.entry_inspector.cancel_edit();
            self.send(Request::Read(dn));
        }
    }
    fn run_search(&mut self) {
        if !self.connected || self.busy {
            return;
        }
        if !self.quick_search.trim().is_empty() && self.filter_is_unmodified_or_generated() {
            match smart_filter(&self.quick_search) {
                Ok(filter) => {
                    self.last_quick_filter = filter.clone();
                    self.filter = filter;
                }
                Err(message) => {
                    self.fail(message);
                    return;
                }
            }
        }
        if self.base.trim().is_empty() {
            if let Some(selected) = &self.selected
                && !selected.dn.is_empty()
            {
                self.base = selected.dn.clone();
            } else if let Some(first) = self.roots.first()
                && !first.is_empty()
            {
                self.base = first.clone();
            }
        }
        if self.base.trim().is_empty() {
            self.fail(
                "Cannot run search: choose a search base DN first (for example a naming context from the directory tree)"
                    .into(),
            );
            return;
        }
        let trimmed_filter = self.filter.trim();
        let query = Query {
            base: self.base.trim().to_string(),
            scope: self.scope as u8,
            filter: if trimmed_filter.is_empty() {
                "(objectClass=*)".into()
            } else {
                trimmed_filter.to_string()
            },
            attrs: self
                .attrs
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            sort: self.sort.clone(),
            ordering_rule: self.ordering_rule.clone(),
            policy: self.profile.request_policy,
        };
        let mut query = query;
        if query.attrs.is_empty() {
            query.attrs.push("cn".into());
        }
        self.show_search_results_in_main = true;
        self.page_request(Key::Search, query, self.page_size, None, None, true);
    }
    #[cfg(test)]
    fn search_controls(&mut self, ui: &mut egui::Ui, run: bool) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Quick search · plain text (uid/cn/mail) or (LDAP filter)");
            let input = ui.add(
                egui::TextEdit::singleline(&mut self.quick_search)
                    .hint_text("Plain text (alice) or (uid=alice*)")
                    .desired_width(260.0),
            );
            if input.changed() {
                self.sync_quick_search_filter();
            }
            let enter_pressed = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (ui.button("Use smart filter").clicked() || enter_pressed)
                && self.apply_quick_search_filter()
                && enter_pressed
                && self.connected
                && !self.busy
            {
                self.run_search();
            }
        });
        if ui.available_width() > 640.0 {
            ui.columns(2, |columns| {
                field_with_hint(
                    &mut columns[0],
                    "Search base DN",
                    "dc=example,dc=org",
                    &mut self.base,
                );
                field(&mut columns[1], "LDAP filter", &mut self.filter);
            });
        } else {
            field_with_hint(ui, "Search base DN", "dc=example,dc=org", &mut self.base);
            field(ui, "LDAP filter", &mut self.filter);
        }
        ui.collapsing(
            "Advanced · attributes, filter builder and server sorting",
            |ui| {
                field(ui, "Attributes (comma separated)", &mut self.attrs);
                ui.collapsing("Build an equality or presence filter", |ui| {
                    field(ui, "Attribute", &mut self.builder_attr);
                    field(ui, "Exact value", &mut self.builder_value);
                    ui.horizontal(|ui| {
                        if ui.button("Use equality").clicked() {
                            match equality_filter(&self.builder_attr, &self.builder_value) {
                                Ok(f) => self.filter = f,
                                Err(e) => self.fail(e),
                            }
                        }
                        if ui.button("Use presence").clicked()
                            && valid_attribute(&self.builder_attr)
                        {
                            self.filter = format!("({}=*)", self.builder_attr);
                        }
                    });
                });
                field(ui, "Server sort attribute (VLV, opt-in)", &mut self.sort);
                ui.small("Leave sort blank for unsorted forward paging. Server sorting may scan the full candidate set.");
                field(
                    ui,
                    "Ordering rule OID (optional, VLV)",
                    &mut self.ordering_rule,
                );
            },
        );
        ui.horizontal_wrapped(|ui| {
            ui.small("Scope");
            for (index, name) in ["Base", "Children", "Subtree"].iter().enumerate() {
                ui.radio_value(&mut self.scope, index, *name);
            }
            ui.add_space(8.0);
            ui.small("Rows per page (25-500)");
            ui.add(egui::DragValue::new(&mut self.page_size).range(25..=500));
            if run && run_search_button(ui, self.connected && !self.busy).clicked() {
                self.run_search();
            }
        });
    }
    #[cfg(test)]
    fn search_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Search directory");
        let compact = ui.ctx().content_rect().height() < 600.0;
        if compact {
            ui.horizontal_wrapped(|ui| {
                ui.toggle_value(&mut self.query_details, "Edit query");
                if run_search_button(ui, self.connected && !self.busy).clicked() {
                    self.run_search();
                }
            });
            if self.query_details {
                egui::ScrollArea::vertical()
                    .id_salt("compact-query")
                    .max_height((ui.available_height() * 0.45).max(80.0))
                    .show(ui, |ui| self.search_controls(ui, false));
            } else {
                ui.add(egui::Label::new(egui::RichText::new(&self.filter).monospace()).truncate())
                    .on_hover_text(format!("Base: {}\nFilter: {}", self.base, self.filter));
            }
        } else {
            self.search_controls(ui, true);
        }
        let cached = self.pages.get(&Key::Search);
        let completed = cached.is_some();
        let has_more = cached.is_some_and(|q| q.next.is_some());
        let vlv = cached.is_some_and(|q| q.mode == Mode::Vlv);
        if let Some(q) = cached {
            ui.label(format!(
                "{} · {} cached rows{}{}",
                page_mode(q.mode),
                self.pages.entry_count(&Key::Search),
                q.total
                    .map(|n| format!(" · server VLV count {n}"))
                    .unwrap_or_default(),
                if q.next.is_none() && q.warning.is_none() {
                    " · all results loaded"
                } else {
                    ""
                }
            ));
            if q.evicted {
                ui.label("Earlier pages evicted to keep memory bounded. Use VLV position or restart a forward-only query to revisit them.");
            }
            if let Some(warning) = &q.warning {
                theme::note(ui, "Results incomplete", warning, true);
            }
        }
        if vlv {
            ui.horizontal(|ui| {
                ui.add_enabled(
                    vlv,
                    egui::DragValue::new(&mut self.seek_position)
                        .range(1..=i32::MAX as u32)
                        .prefix("VLV position "),
                );
                if ui
                    .add_enabled(vlv && !self.busy, egui::Button::new("Go to position"))
                    .clicked()
                {
                    self.more(Key::Search, Some(self.seek_position));
                }
            });
        }
        if !compact {
            ui.small("Only requested pages are fetched. The total is unknown unless the server supplies it. Form edits apply on Run search.");
        }
        ui.horizontal(|ui| {
            let width = (ui.available_width() * 0.72).max(100.0);
            ui.allocate_ui_with_layout(
                egui::vec2(width, 20.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(width);
                    ui.strong("Distinguished name");
                },
            );
            ui.add(egui::Label::new(egui::RichText::new("Common name").strong()).truncate())
                .on_hover_text("Common name · shown if cn was requested");
        });
        let entries = self.pages.entries(&Key::Search);
        if entries.is_empty() {
            ui.add_space(18.0);
            ui.strong(if completed {
                "No matching entries"
            } else {
                "Ready when you are"
            });
            ui.label(if completed{"Check the base, scope and filter, or confirm that this identity has search access. Quick search matches literal text (an asterisk is not a wildcard); use the LDAP filter box for wildcards such as (uid=td00*). A zero-row page does not prove the directory is empty."}else{"Define a base and filter, then Run search. No subtree is downloaded in advance."});
        }
        let mut open = None;
        let mut load_more = false;
        let mut touched = vec![];
        ui.scope(|ui| {
            ui.spacing_mut().interact_size.y = 24.0;
            ui.spacing_mut().button_padding.y = 2.0;
            ui.spacing_mut().item_spacing.y = 2.0;
            egui::ScrollArea::vertical()
                .id_salt("paged-results")
                .show_rows(
                    ui,
                    24.0,
                    entries.len() + usize::from(has_more),
                    |ui, visible| {
                        for index in visible {
                            #[cfg(test)]
                            {
                                self.rendered_rows.0 += 1;
                            }
                            if let Some((offset, entry)) = entries.get(index) {
                                touched.push(*offset);
                                ui.horizontal(|ui| {
                                    let width = (ui.available_width() * 0.72).max(100.0);
                                    let response = ui
                                        .add_sized(
                                            [width, 24.0],
                                            egui::Button::selectable(
                                                self.selected
                                                    .as_ref()
                                                    .is_some_and(|e| e.dn == entry.dn),
                                                "",
                                            )
                                            .left_text(egui::RichText::new(&entry.dn).monospace())
                                            .truncate(),
                                        )
                                        .on_hover_text(&entry.dn);
                                    if response.clicked() {
                                        open = Some(entry.dn.clone());
                                    }
                                    response.context_menu(|ui| {
                                        if icons::button(
                                            ui,
                                            icons::Icon::Copy,
                                            "Copy distinguished name",
                                            true,
                                        )
                                        .clicked()
                                        {
                                            ui.ctx().copy_text(entry.dn.clone());
                                            ui.close();
                                        }
                                    });
                                    let common_name = entry
                                        .attrs
                                        .iter()
                                        .find(|(name, _)| name.eq_ignore_ascii_case("cn"))
                                        .and_then(|(_, v)| v.first())
                                        .map(|v| std::str::from_utf8(v).unwrap_or("[binary]"))
                                        .unwrap_or("—");
                                    ui.add(egui::Label::new(common_name).truncate())
                                        .on_hover_text(common_name);
                                });
                            } else if ui
                                .add_enabled(
                                    !self.busy,
                                    egui::Button::new("Load more results…")
                                        .min_size(egui::vec2(0.0, 24.0)),
                                )
                                .clicked()
                            {
                                load_more = true;
                            }
                        }
                    },
                );
        });
        for offset in touched {
            self.pages.touch(&Key::Search, offset);
        }
        if let Some(dn) = open {
            self.send(Request::Read(dn));
        }
        if load_more {
            self.more(Key::Search, None);
        }
    }
    fn schema_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("Schema definitions");
        if ui
            .add_enabled(
                self.connected && !self.busy,
                egui::Button::new("Discover and load schema"),
            )
            .clicked()
        {
            self.send(Request::Schema(self.base.clone()));
        }
        ui.horizontal(|ui| {
            for (label, ldif) in [("Export .schema…", false), ("Export schema LDIF…", true)] {
                if ui
                    .add_enabled(!self.schema.is_empty(), egui::Button::new(label))
                    .clicked()
                {
                    let definitions = self
                        .schema
                        .iter()
                        .map(crate::schema_export::collect_defs)
                        .collect::<Result<Vec<_>, _>>();
                    match definitions {
                        Ok(definitions) => {
                            let definitions = definitions.into_iter().flatten().collect::<Vec<_>>();
                            let object_count = definitions.len();
                            let (text, format_label, suggested_name) = if ldif {
                                (
                                    crate::schema_export::export_schema_ldif(
                                        &definitions,
                                        &self.schema[0].dn,
                                    ),
                                    "Schema LDIF",
                                    "dirlark-schema.ldif",
                                )
                            } else {
                                (
                                    crate::schema_export::export_openldap_schema(&definitions),
                                    "OpenLDAP schema",
                                    "dirlark-schema.schema",
                                )
                            };
                            let bytes = text.len();
                            self.schema_modal_open = false;
                            self.export_dialog = Some(saved_items::ExportDialog::new(
                                text,
                                format_label,
                                suggested_name,
                                format!(
                                    "{format_label} · {object_count} definition(s) · {bytes} byte(s)"
                                ),
                            ));
                        }
                        Err(message) => self.fail(message),
                    }
                }
            }
        });
        field(ui, "Find definition", &mut self.schema_filter);
        schema_modal::structured(ui, &self.parsed_schema, &self.schema_filter);
    }

    fn stage_import(&mut self) {
        self.destructive_confirmed = false;
        if !self.pending.is_empty() {
            self.warn("Apply or discard the current draft before importing".into());
            return;
        }
        match ldif::parse(&self.transfer) {
            Ok(changes) if !changes.is_empty() && changes.len() <= ldif::MAX_RECORDS => {
                if changes.iter().any(|c| matches!(c, Change::ModDn { .. })) {
                    let cancelled = Arc::new(AtomicBool::new(false));
                    self.send(Request::PrepareChanges {
                        changes,
                        cancelled: cancelled.clone(),
                    });
                    if self.busy {
                        self.draft_read_cancel = Some(cancelled);
                    }
                    return;
                }
                self.pending = changes;
                self.expected = None;
                self.expected_entries.clear();
                self.preview = true;
                self.destructive_confirmed = false;
            }
            Ok(_) => self.fail("Import requires 1 to 250 records; split larger imports".into()),
            Err(e) => self.fail(e),
        }
    }
    fn set_credential_export(&mut self, include: bool) {
        if self.include_credentials && !include {
            self.transfer.clear();
            self.note(
                "Sensitive export disabled; draft cleared. Export again to create a safe draft."
                    .into(),
            );
        }
        self.include_credentials = include;
    }
    fn export_entries(&self, entries: &[Entry]) -> String {
        ldif::export_with_credentials(entries, self.include_credentials)
    }
    fn load_ldif_file(&mut self) {
        let path = match crate::model::expand_local_path(&self.file) {
            Ok(path) => path,
            Err(message) => {
                self.fail(message);
                return;
            }
        };
        let meta = match std::fs::metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.fail(
                    "Cannot read LDIF file: file not found; check the path (for example ~/Downloads/entries.ldif)"
                        .into(),
                );
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.fail("Cannot read LDIF file: permission denied".into());
                return;
            }
            Err(_) => {
                self.fail("Cannot read LDIF file; check the file path and permissions".into());
                return;
            }
        };
        if meta.is_dir() {
            self.fail("Cannot read LDIF file: path is a directory, not a file".into());
            return;
        }
        if meta.len() > 16 * 1024 * 1024 {
            self.fail("Cannot read LDIF file: file exceeds the 16 MiB maximum".into());
            return;
        }
        match std::fs::read_to_string(&path) {
            Ok(s) => {
                self.transfer = s;
                self.pending.clear();
                self.preview = false;
                self.note("LDIF file loaded into draft".into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                self.fail("Cannot read LDIF file: file is not valid UTF-8".into());
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                self.fail("Cannot read LDIF file: permission denied".into());
            }
            Err(_) => self.fail("Cannot read LDIF file (UTF-8, maximum 16 MiB)".into()),
        }
    }
    /// Direct path write used by unit tests; the LDIF modal routes through [`Self::open_transfer_export_dialog`].
    #[cfg(test)]
    fn save_ldif_file(&mut self) {
        let path = match crate::model::expand_local_path(&self.file) {
            Ok(path) => path,
            Err(message) => {
                self.fail(message);
                return;
            }
        };
        match saved_items::write_export(&path, &self.transfer) {
            Ok(()) => self.note("LDIF saved to new file".into()),
            Err(message) => self.fail(message),
        }
    }
    fn transfer_view(&mut self, ui: &mut egui::Ui) {
        ui.heading("LDIF / DSML transfer");
        ui.label("Search export includes only currently cached rows; unfetched or evicted pages are excluded.");
        ui.label("Paste LDIF or DSML v2 batchRequest content. Preview performs no LDAP writes.");
        let mut include = self.include_credentials;
        ui.checkbox(
            &mut include,
            "Include credential attributes in exports (sensitive)",
        )
        .on_hover_text(CREDENTIAL_ATTRIBUTES.join(", "));
        self.set_credential_export(include);
        if self.include_credentials {
            theme::note(
                ui,
                "Sensitive export enabled",
                "Exported LDIF/DSML can include password hashes and directory key material. Keep it private. The attribute inspector and write preview still hide these values.",
                true,
            );
        }
        field_with_hint(
            ui,
            "Local LDIF/DSML file path",
            "Full path or ~/… (for example ~/Downloads/export.ldif)",
            &mut self.file,
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button("Load file").clicked() {
                self.load_ldif_file();
            }
            if ui.button("Export selected entry (LDIF)").clicked()
                && let Some(e) = &self.selected
            {
                self.transfer = self.export_entries(std::slice::from_ref(e));
                self.ldif_diagnostics.clear();
            }
            if ui.button("Export cached search rows (LDIF)").clicked() {
                self.transfer = self.export_entries(
                    &self
                        .pages
                        .entries(&Key::Search)
                        .into_iter()
                        .map(|(_, e)| e.clone())
                        .collect::<Vec<_>>(),
                );
                self.ldif_diagnostics.clear();
            }
            if ui.button("Export selected entry (DSML)").clicked() {
                self.export_selected_dsml();
            }
            if ui.button("Export cached search rows (DSML)").clicked() {
                self.export_search_dsml();
            }
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.transfer)
                .code_editor()
                .desired_rows(16)
                .desired_width(f32::INFINITY),
        );
        ui.horizontal_wrapped(|ui| {
            if ui.button("Validate LDIF").clicked() {
                self.validate_transfer_ldif();
            }
            if ui.button("Format LDIF").clicked() {
                self.format_transfer_ldif();
            }
            if ui.button("Import DSML to preview").clicked() {
                self.stage_dsml_import();
            }
            if ui.button("Save draft as new file").clicked() {
                self.open_transfer_export_dialog();
            }
            if ui.button("Preview import (LDIF)").clicked() {
                self.stage_import();
            }
        });
        if !self.ldif_diagnostics.is_empty() {
            ui.separator();
            ui.label(egui::RichText::new("Validation report").strong());
            egui::ScrollArea::vertical()
                .id_salt("ldif-diagnostics")
                .max_height(160.0)
                .show(ui, |ui| {
                    for d in &self.ldif_diagnostics {
                        let severity = match d.severity {
                            crate::ldif_validate::Severity::Error => "error",
                            crate::ldif_validate::Severity::Warning => "warning",
                            crate::ldif_validate::Severity::Info => "info",
                        };
                        let where_ = match (&d.record_index, &d.dn) {
                            (Some(i), Some(dn)) => format!("record {i} · {dn}"),
                            (Some(i), None) => format!("record {i}"),
                            (None, Some(dn)) => dn.clone(),
                            (None, None) => String::new(),
                        };
                        let line = if where_.is_empty() {
                            format!("[{severity}] {}", d.message)
                        } else {
                            format!("[{severity}] {where_}: {}", d.message)
                        };
                        match d.severity {
                            crate::ldif_validate::Severity::Error => {
                                ui.colored_label(theme::colors(ui).error, line);
                            }
                            crate::ldif_validate::Severity::Warning => {
                                ui.colored_label(theme::colors(ui).warning, line);
                            }
                            crate::ldif_validate::Severity::Info => {
                                ui.label(line);
                            }
                        }
                    }
                });
        }
    }

    fn validate_transfer_ldif(&mut self) {
        let report = crate::ldif_validate::validate(&self.transfer);
        let ok = report.ok();
        let count = report.diagnostics.len();
        self.ldif_diagnostics = report.diagnostics;
        if ok {
            self.note(format!("LDIF validation passed ({count} diagnostic(s))"));
        } else {
            self.warn(format!(
                "LDIF validation found errors ({count} diagnostic(s))"
            ));
        }
    }

    fn format_transfer_ldif(&mut self) {
        let report = crate::ldif_validate::validate(&self.transfer);
        match report.changes {
            Some(changes) if !changes.is_empty() => {
                self.transfer =
                    crate::ldif_validate::format_ldif(&changes, self.include_credentials);
                self.ldif_diagnostics = report.diagnostics;
                self.note("LDIF formatted (credentials masked unless export is enabled)".into());
            }
            Some(_) => {
                self.ldif_diagnostics = report.diagnostics;
                self.fail("Nothing to format; paste LDIF change records first".into());
            }
            None => {
                self.ldif_diagnostics = report.diagnostics;
                self.fail("Cannot format invalid LDIF; fix validation errors first".into());
            }
        }
    }

    fn stage_dsml_import(&mut self) {
        self.destructive_confirmed = false;
        if !self.pending.is_empty() {
            self.warn("Apply or discard the current draft before importing".into());
            return;
        }
        match crate::dsml::parse_batch_request(&self.transfer) {
            Ok(requests) => match crate::dsml::to_ldif_changes(&requests) {
                Ok(changes) if !changes.is_empty() && changes.len() <= ldif::MAX_RECORDS => {
                    if changes.iter().any(|c| matches!(c, Change::ModDn { .. })) {
                        let cancelled = Arc::new(AtomicBool::new(false));
                        self.send(Request::PrepareChanges {
                            changes,
                            cancelled: cancelled.clone(),
                        });
                        if self.busy {
                            self.draft_read_cancel = Some(cancelled);
                        }
                        return;
                    }
                    self.pending = changes;
                    self.expected = None;
                    self.expected_entries.clear();
                    self.preview = true;
                    self.destructive_confirmed = false;
                    self.ldif_diagnostics.clear();
                    self.note("DSML import staged for preview".into());
                }
                Ok(_) => self.fail(
                    "DSML import requires 1 to 250 convertible records; split larger imports"
                        .into(),
                ),
                Err(e) => self.fail(e),
            },
            Err(e) => self.fail(e),
        }
    }

    fn export_selected_dsml(&mut self) {
        let Some(entry) = &self.selected else {
            self.warn("Select an entry before exporting DSML".into());
            return;
        };
        match crate::dsml::export_search_entries(
            std::slice::from_ref(entry),
            self.include_credentials,
        ) {
            Ok(xml) => {
                self.transfer = xml;
                self.ldif_diagnostics.clear();
                self.note("Exported selected entry as DSML searchResponse".into());
            }
            Err(e) => self.fail(e),
        }
    }

    fn export_search_dsml(&mut self) {
        let entries: Vec<_> = self
            .pages
            .entries(&Key::Search)
            .into_iter()
            .map(|(_, e)| e.clone())
            .collect();
        if entries.is_empty() {
            self.warn("No cached search rows to export".into());
            return;
        }
        match crate::dsml::export_search_entries(&entries, self.include_credentials) {
            Ok(xml) => {
                self.transfer = xml;
                self.ldif_diagnostics.clear();
                self.note(format!(
                    "Exported {} cached search row(s) as DSML",
                    entries.len()
                ));
            }
            Err(e) => self.fail(e),
        }
    }
    fn open_entry_dialog(&mut self, kind: entry_dialog::Kind, dn: String, subtree: bool) {
        if !self.connected || self.busy || !self.pending.is_empty() {
            self.warn(
                "Connect and apply or discard the existing draft before starting an entry action"
                    .into(),
            );
            return;
        }
        if kind == entry_dialog::Kind::New {
            self.entry_dialog = Some(entry_dialog::Dialog::new(dn, &self.schema));
        } else if let Some(entry) = self.selected.as_ref().filter(|e| e.dn == dn) {
            match entry_dialog::Dialog::existing(kind, entry.clone(), subtree, &self.schema) {
                Ok(dialog) => self.entry_dialog = Some(dialog),
                Err(error) => self.fail(error),
            }
        } else {
            self.send(Request::Read(dn.clone()));
            if self.busy {
                self.pending_entry_action = Some((kind, dn, subtree));
            }
        }
    }
    fn entry_lifecycle_window(&mut self, ctx: &egui::Context) {
        let action = self
            .entry_dialog
            .as_mut()
            .and_then(|d| d.show(ctx, self.busy));
        match action {
            Some(entry_dialog::Action::Close) => self.entry_dialog = None,
            Some(entry_dialog::Action::LoadSchema) => self.send(Request::Schema(self.base.clone())),
            Some(entry_dialog::Action::Stage(changes, expected)) => {
                if !self.pending.is_empty() {
                    self.warn("Apply or discard the current draft first".into());
                    return;
                }
                self.pending = changes;
                self.expected = expected;
                self.expected_entries.clear();
                self.preview = true;
                self.destructive_confirmed = false;
                self.entry_dialog = None;
            }
            Some(entry_dialog::Action::CopySubtree { source, target }) => {
                let cancelled = Arc::new(AtomicBool::new(false));
                self.send(Request::CopySubtree {
                    source,
                    target,
                    cancelled: cancelled.clone(),
                });
                if self.busy {
                    self.draft_read_cancel = Some(cancelled);
                    self.entry_dialog = None;
                }
            }
            None => {}
        }
    }
    fn preview_window(&mut self, ctx: &egui::Context) {
        if !self.preview {
            return;
        }
        let response = egui::Modal::new(egui::Id::unique("write-review")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 72.0).clamp(240.0, 660.0));
            ui.heading("Review directory writes");
            ui.label(egui::RichText::new(&self.profile.name).strong());
            ui.add(egui::Label::new(egui::RichText::new(&self.profile.endpoint).monospace()).wrap());
            ui.label("Preview performs no writes. Apply sends the operations below. Multi-record imports can partially succeed and stop at the first failure.");
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("review-operations")
                .max_height((ctx.content_rect().height() * 0.45).max(90.0))
                .show(ui, |ui| {
                    for change in &self.pending {
                        ui.add_space(6.0);
                        match change {
                            Change::Add(entry) => {
                                ui.strong("ADD entry");
                                ui.label(&entry.dn);
                                ui.code(ldif::export(std::slice::from_ref(entry)));
                            }
                            Change::Delete(dn) => {
                                ui.colored_label(theme::colors(ui).error, "DELETE entry");
                                ui.add(egui::Label::new(egui::RichText::new(dn).monospace()).wrap());
                            }
                            Change::ModDn { dn, new_rdn, delete_old_rdn, new_superior, .. } => {
                                ui.strong("RENAME / MOVE entry");
                                ui.label(format!("Before: {dn}"));
                                match crate::dn::renamed(dn, new_rdn, new_superior.as_deref()) {
                                    Ok(target) => { ui.label(format!("After: {target}")); }
                                    Err(error) => { ui.colored_label(theme::colors(ui).error, error); }
                                }
                                ui.label(format!("Delete old RDN value: {delete_old_rdn}"));
                                ui.small("Server-side rename/move may include descendants.");
                            }
                            Change::Modify { dn, changes } => {
                                ui.strong("MODIFY entry");
                                ui.add(egui::Label::new(egui::RichText::new(dn).monospace()).wrap());
                                let before_entry = self.expected.as_ref().filter(|e| e.dn.eq_ignore_ascii_case(dn)).or_else(|| {
                                    self.expected_entries.iter().find(|e| e.dn.eq_ignore_ascii_case(dn))
                                });
                                for change in changes {
                                    let (operation, name, values) = match change {
                                        AttributeChange::Add(a, v) => ("Add", a, v),
                                        AttributeChange::Replace(a, v) => ("Replace", a, v),
                                        AttributeChange::Delete(a, v) => ("Delete values (empty means entire attribute)", a, v),
                                    };
                                    ui.label(egui::RichText::new(format!("{operation} {name}")).strong());
                                    let before = before_entry.and_then(|e| {
                                        e.attrs.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, v)| v)
                                    });
                                    ui.columns(2, |columns| {
                                        if before_entry.is_none() && !self.expected_entries.is_empty() {
                                            columns[0].small("Before · snapshot unavailable for this DN");
                                        } else if before_entry.is_none() && self.expected.is_none() {
                                            columns[0].small("Before · no baseline snapshot");
                                        } else {
                                            columns[0].small(format!("Before · {} values", before.map_or(0, Vec::len)));
                                            if let Some(before) = before {
                                                for value in before {
                                                    columns[0].add(egui::Label::new(egui::RichText::new(attribute_display(name, value)).monospace()).wrap());
                                                }
                                            }
                                        }
                                        columns[1].small(format!("Values to {} · {} values", operation, values.len()));
                                        for value in values {
                                            columns[1].add(egui::Label::new(egui::RichText::new(attribute_display(name, value)).monospace()).wrap());
                                        }
                                    });
                                }
                            }
                        }
                        ui.add_space(8.0);
                        ui.separator();
                    }
                });
            let deletes = self.pending.iter().filter(|c| matches!(c, Change::Delete(_) | Change::ModDn { .. })).count();
            let tree_delete_pending = self.profile.request_policy.tree_delete
                && self.pending.iter().any(|c| matches!(c, Change::Delete(_)));
            if deletes > 0 {
                if tree_delete_pending {
                    theme::note(
                        ui,
                        "TreeDelete is enabled for this connection",
                        "Each Delete may remove the target entry and its entire subtree. Confirm the exact DN before applying.",
                        true,
                    );
                    ui.checkbox(
                        &mut self.destructive_confirmed,
                        format!(
                            "I explicitly confirm {deletes} delete / rename operations (TreeDelete may remove subtrees)"
                        ),
                    );
                } else {
                    theme::note(ui, "Delete / rename affects directory entries", "Confirm the exact target before applying. This action is sent to the directory server.", true);
                    ui.checkbox(&mut self.destructive_confirmed, format!("I explicitly confirm {deletes} delete / rename operations"));
                }
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("Copy changes as LDIF").clicked() {
                    match ldif::format_changes(&self.pending) {
                        Ok(text) => ctx.copy_text(text),
                        Err(error) => self.fail(error),
                    }
                }
                if theme::primary(ui, "Apply reviewed writes", self.connected && !self.busy && !self.pending.is_empty() && (deletes == 0 || self.destructive_confirmed)).clicked() {
                    self.send(Request::Apply {
                        changes: self.pending.clone(),
                        expected: self.expected.clone(),
                        expected_entries: self.expected_entries.clone(),
                        policy: self.profile.request_policy,
                    });
                }
                if ui.button("Discard preview").clicked() {
                    self.pending.clear();
                    self.expected = None;
                    self.expected_entries.clear();
                    self.preview = false;
                    self.destructive_confirmed = false;
                }
                if ui.button("Close · keep draft").clicked() {
                    self.preview = false;
                    self.destructive_confirmed = false;
                }
            });
        });
        if response.should_close() {
            self.destructive_confirmed = false;
            self.preview = false;
        }
    }
}
enum TreeKind {
    Node(String, Option<u64>),
    More(String),
    Notice(String),
}
struct TreeRow {
    expandable: bool,
    depth: usize,
    kind: TreeKind,
    #[allow(dead_code)]
    source: Option<(Key, u32)>,
    icon: icons::Icon,
}
#[cfg(test)]
fn tree_neighbor(rows: &[TreeRow], index: usize, key: egui::Key) -> Option<usize> {
    match key {
        egui::Key::ArrowUp => (0..index)
            .rev()
            .find(|i| matches!(rows[*i].kind, TreeKind::Node(..))),
        egui::Key::ArrowDown => {
            (index + 1..rows.len()).find(|i| matches!(rows[*i].kind, TreeKind::Node(..)))
        }
        egui::Key::ArrowLeft => (0..index).rev().find(|i| {
            rows[*i].depth < rows[index].depth && matches!(rows[*i].kind, TreeKind::Node(..))
        }),
        _ => None,
    }
}
#[cfg(test)]
fn run_search_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    let response = theme::primary(ui, &icons::Icon::Search.text("Run search"), enabled);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, "Run search"));
    response
}
fn tree_rows(roots: &[String], cache: &PageCache) -> Vec<TreeRow> {
    fn children(
        dn: &str,
        depth: usize,
        cache: &PageCache,
        seen: &mut BTreeSet<String>,
        rows: &mut Vec<TreeRow>,
    ) {
        if depth >= 24 || !seen.insert(dn.to_string()) {
            return;
        }
        let key = Key::Children(dn.to_string());
        let Some(query) = cache.get(&key) else {
            return;
        };
        if query.evicted {
            rows.push(TreeRow {
                expandable: true,
                depth: depth + 1,
                kind: TreeKind::Notice(
                    "Earlier children evicted · collapse/reload to revisit".into(),
                ),
                source: None,
                icon: icons::Icon::Other,
            });
        }
        for (offset, entry) in cache.entries(&key) {
            let count = cache
                .get(&Key::Children(entry.dn.clone()))
                .and_then(|q| q.total)
                .map(u64::from);
            let expandable = !entry
                .values("hasSubordinates")
                .iter()
                .any(|value| value.eq_ignore_ascii_case("FALSE"));
            rows.push(TreeRow {
                depth: depth + 1,
                kind: TreeKind::Node(entry.dn.clone(), count),
                expandable,
                source: Some((key.clone(), offset)),
                icon: icons::node_icon(&entry.values("objectClass"), &entry.dn),
            });
            children(&entry.dn, depth + 1, cache, seen, rows);
        }
        if cache.entries(&key).is_empty() && query.next.is_none() && query.warning.is_none() {
            rows.push(TreeRow {
                expandable: true,
                depth: depth + 1,
                kind: TreeKind::Notice("No child entries".into()),
                source: None,
                icon: icons::Icon::Other,
            });
        }
        if let Some(message) = &query.warning {
            rows.push(TreeRow {
                expandable: true,
                depth: depth + 1,
                kind: TreeKind::Notice(message.clone()),
                source: None,
                icon: icons::Icon::Other,
            });
        }
        if query.next.is_some() {
            rows.push(TreeRow {
                expandable: true,
                depth: depth + 1,
                kind: TreeKind::More(dn.to_string()),
                source: None,
                icon: icons::Icon::Other,
            });
        }
    }
    let mut rows = vec![];
    let mut seen = BTreeSet::new();
    for root in roots {
        rows.push(TreeRow {
            expandable: true,
            depth: 0,
            kind: TreeKind::Node(
                root.clone(),
                cache
                    .get(&Key::Children(root.clone()))
                    .and_then(|q| q.total)
                    .map(u64::from),
            ),
            source: None,
            icon: icons::node_icon(&[], root),
        });
        children(root, 0, cache, &mut seen, &mut rows);
    }
    rows
}
/// Proportional column widths that fill `avail_w`, with a wider weight for `dn`.
fn search_column_widths(avail_w: f32, columns: &[String]) -> Vec<f32> {
    if columns.is_empty() {
        return vec![avail_w.max(160.0)];
    }
    let weights: Vec<f32> = columns
        .iter()
        .map(|c| {
            if c.eq_ignore_ascii_case("dn") {
                1.75
            } else {
                1.0
            }
        })
        .collect();
    let sum: f32 = weights.iter().sum::<f32>().max(0.001);
    let mut widths: Vec<f32> = weights.iter().map(|w| avail_w * w / sum).collect();
    let mins: Vec<f32> = columns
        .iter()
        .map(|c| {
            if c.eq_ignore_ascii_case("dn") {
                200.0
            } else {
                96.0
            }
        })
        .collect();
    for (width, min) in widths.iter_mut().zip(mins.iter()) {
        *width = (*width).max(*min);
    }
    let total: f32 = widths.iter().sum();
    if total > avail_w && total > 0.0 {
        let scale = avail_w / total;
        for width in &mut widths {
            *width *= scale;
        }
    }
    widths
}

pub(super) fn policy_controls(ui: &mut egui::Ui, policy: &mut crate::controls::RequestPolicy) {
    use crate::controls::{AliasDerefPolicy as Alias, ReferralPolicy as Referrals};
    // Two aligned columns so each label stays glued to its ComboBox (no wrap orphan).
    const COMBO_WIDTH: f32 = 128.0;
    egui::Grid::new("policy-alias-referral")
        .num_columns(2)
        .spacing([20.0, 4.0])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Aliases");
                egui::ComboBox::from_id_salt("alias-deref")
                    .width(COMBO_WIDTH)
                    .selected_text(policy.alias_deref.label())
                    .show_ui(ui, |ui| {
                        for (value, label) in [
                            (Alias::Never, "Never"),
                            (Alias::Searching, "InSearching"),
                            (Alias::Finding, "FindingBase"),
                            (Alias::Always, "Always"),
                        ] {
                            ui.selectable_value(&mut policy.alias_deref, value, label);
                        }
                    });
            });
            ui.horizontal(|ui| {
                ui.label("Referrals");
                egui::ComboBox::from_id_salt("referral-policy")
                    .width(COMBO_WIDTH)
                    .selected_text(policy.referral.label())
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut policy.referral, Referrals::Reject, "Reject");
                        ui.selectable_value(
                            &mut policy.referral,
                            Referrals::Ignore,
                            "Ignore (incomplete results)",
                        );
                    });
            });
            ui.end_row();
        });
}

pub(super) fn admin_control_toggles(
    ui: &mut egui::Ui,
    policy: &mut crate::controls::RequestPolicy,
) {
    ui.label(
        egui::RichText::new("LDAP request controls")
            .small()
            .color(theme::colors(ui).muted),
    );
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut policy.manage_dsa_it, "ManageDsaIT")
            .on_hover_text("Treat referrals/aliases as ordinary entries (RFC 3296)");
        ui.checkbox(&mut policy.subentries, "Subentries")
            .on_hover_text("Return LDAP subentries instead of normal entries (RFC 3672)");
        ui.checkbox(&mut policy.password_policy, "PasswordPolicy")
            .on_hover_text(
                "Attach password-policy request control on bind, add, and modify (not delete/moddn)",
            );
        ui.checkbox(&mut policy.permissive_modify, "PermissiveModify")
            .on_hover_text("Ignore no-op add/delete of attribute values on modify only (AD)");
        ui.checkbox(&mut policy.tree_delete, "TreeDelete")
            .on_hover_text(
                "Destructive: attach Tree Delete on Delete only — removes the entry and its entire subtree (AD)",
            );
    });
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String) {
    field_response(ui, label, value);
}
fn field_with_hint(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String) {
    let label_response = ui.label(
        egui::RichText::new(label)
            .small()
            .color(theme::colors(ui).muted),
    );
    let id = match label {
        "LDAP filter" => egui::Id::unique("query-filter"),
        "LDAPS endpoint" => egui::Id::unique("connection-endpoint"),
        _ => ui.make_persistent_id(("field", label)),
    };
    ui.add(
        egui::TextEdit::singleline(value)
            .id(id)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label_response.id);
}
fn field_response(ui: &mut egui::Ui, label: &str, value: &mut String) -> egui::Response {
    let label_response = ui.label(
        egui::RichText::new(label)
            .small()
            .color(theme::colors(ui).muted),
    );
    let id = match label {
        "LDAP filter" => egui::Id::unique("query-filter"),
        "LDAPS endpoint" => egui::Id::unique("connection-endpoint"),
        _ => ui.make_persistent_id(("field", label)),
    };
    ui.add(
        egui::TextEdit::singleline(value)
            .id(id)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(label_response.id)
}
fn rdn_label(dn: &str) -> &str {
    let mut escaped = false;
    for (index, c) in dn.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == ',' {
            return &dn[..index];
        }
    }
    dn
}
#[cfg(test)]
fn page_mode(mode: Mode) -> &'static str {
    match mode {
        Mode::Forward => "Forward pages · total unknown",
        Mode::Vlv => "Sorted windows",
        Mode::Limited => "Server-limited results",
    }
}
fn attribute_display(name: &str, bytes: &[u8]) -> String {
    if credential_attribute(name) {
        "[credential value hidden]".into()
    } else {
        display(bytes)
    }
}
fn display(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec())
        .unwrap_or_else(|_| format!("base64: {}", STANDARD.encode(bytes)))
}

/// Whether the updater header pill should render for this state machine snapshot.
fn update_pill_visible(
    enabled: bool,
    state: &crate::updater::State,
    feedback: bool,
    dismissed: bool,
) -> bool {
    if !enabled {
        return feedback && !dismissed;
    }
    match state {
        // Actionable / in-progress states ignore dismiss so Download/Restart stay reachable.
        crate::updater::State::Available { .. }
        | crate::updater::State::Downloading { .. }
        | crate::updater::State::Ready { .. } => true,
        crate::updater::State::Checking | crate::updater::State::Failed(_) => !dismissed,
        crate::updater::State::Current => feedback && !dismissed,
    }
}

/// Quiet Current / Failed / disabled notices may be dismissed; Available and Ready may not.
fn update_pill_dismissible(state: &crate::updater::State) -> bool {
    !matches!(
        state,
        crate::updater::State::Available { .. }
            | crate::updater::State::Downloading { .. }
            | crate::updater::State::Ready { .. }
    )
}

/// Two-step discard clicks while a pending write draft exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiscardClick {
    Discard,
    Confirm,
    Keep,
}
/// Returns `(armed, should_clear_pending)` after one discard-control click.
fn apply_discard_draft(armed: bool, pending_len: usize, click: DiscardClick) -> (bool, bool) {
    if pending_len == 0 {
        return (false, false);
    }
    match click {
        DiscardClick::Discard if !armed => (true, false),
        DiscardClick::Confirm if armed => (false, true),
        DiscardClick::Keep => (false, false),
        _ => (armed, false),
    }
}
fn theme_name(preference: egui::ThemePreference) -> Option<String> {
    match preference {
        egui::ThemePreference::Dark => Some("dark".into()),
        egui::ThemePreference::Light => Some("light".into()),
        egui::ThemePreference::System => None,
    }
}
impl Workspace {
    fn shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && self.close_top_overlay() {
            ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
            return;
        }

        let overlay = self.any_overlay_open();
        let wants_text = ctx.egui_wants_keyboard_input();
        let editing_entry = self.entry_inspector.inline.is_some() || self.entry_inspector.adding;

        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::COMMAND_PALETTE)) {
            self.open_palette();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::OPERATION_LOG)) {
            self.operation_log_open = !self.operation_log_open;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::DRAFT)) {
            self.draft_drawer_open = !self.draft_drawer_open;
        }

        if self.palette_open {
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowDown)) {
                self.palette_selection = self.palette_selection.saturating_add(1);
            }
            if ctx.input(|i| i.key_pressed(egui::Key::ArrowUp)) {
                self.palette_selection = self.palette_selection.saturating_sub(1);
            }
            return;
        }

        if overlay {
            return;
        }

        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::FOCUS_FILTER)) {
            self.sidebar.collapsed = false;
            if self.sidebar.mode == sidebar_view::SidebarMode::Search {
                self.sidebar.focus_search_filter = true;
            } else {
                self.sidebar.focus_filter = true;
            }
        }
        if !wants_text && ctx.input(|i| i.key_pressed(egui::Key::Slash)) {
            self.sidebar.collapsed = false;
            if self.sidebar.mode == sidebar_view::SidebarMode::Search {
                self.sidebar.focus_search_filter = true;
            } else {
                self.sidebar.focus_filter = true;
            }
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::SIDEBAR)) {
            self.sidebar.toggle_collapsed();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::CONNECTION)) {
            self.connection_popover_open = true;
            if !self.connected && !self.busy {
                ctx.memory_mut(|m| m.request_focus(egui::Id::unique("connection-endpoint")));
            }
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::BROWSE)) {
            self.sidebar.collapsed = false;
            self.sidebar.set_mode(sidebar_view::SidebarMode::Browse);
            self.tab = 0;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::SEARCH)) {
            self.sidebar.collapsed = false;
            self.sidebar.set_mode(sidebar_view::SidebarMode::Search);
            self.tab = 0;
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::DIRECTORY_REPORT)) {
            self.open_report();
        }
        if ctx.input_mut(|i| i.consume_shortcut(&shortcuts::SCHEMA)) {
            self.schema_modal_open = true;
        }
        if !editing_entry && ctx.input_mut(|i| i.consume_shortcut(&shortcuts::STAGE_OR_SEARCH)) {
            let search_here =
                self.connected && self.sidebar.mode == sidebar_view::SidebarMode::Search;
            if search_here {
                self.run_search();
            } else if !self.connected {
                self.connect();
            }
        }
        if !wants_text && !overlay {
            if ctx.input(|i| i.key_pressed(egui::Key::V)) {
                self.entry_inspector.toggle_view();
            }
            if ctx.input(|i| i.key_pressed(egui::Key::A))
                && self.entry_inspector.view == entry_view::ViewMode::Table
            {
                self.entry_inspector.adding = true;
                self.entry_inspector.inline = None;
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Questionmark)) {
                self.shortcuts_modal_open = true;
            }
        }
        if !overlay
            && (self.active_page.is_some() || self.draft_read_cancel.is_some())
            && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.cancel_page();
        }
    }
    fn request_update_check(&mut self) {
        self.update_feedback = true;
        self.update_pill_dismissed = false;
        if self.updater.enabled() {
            self.updater.check_now();
        }
    }
    /// Compact updater notice in the bottom status bar.
    fn updater_pill(&mut self, ui: &mut egui::Ui) {
        let enabled = self.updater.enabled();
        let state = self.updater.state().clone();
        let show = update_pill_visible(
            enabled,
            &state,
            self.update_feedback,
            self.update_pill_dismissed,
        );
        if !show {
            return;
        }
        let dismissible = update_pill_dismissible(&state);
        let p = theme::colors(ui);
        let (stroke, icon, label, busy) = if !enabled {
            (
                p.border,
                icons::Icon::Info,
                "Release build only".to_owned(),
                false,
            )
        } else {
            match &state {
                crate::updater::State::Checking => {
                    (p.accent, icons::Icon::Info, "Checking…".to_owned(), true)
                }
                crate::updater::State::Current => (
                    p.border,
                    icons::Icon::TlsVerified,
                    "Up to date".to_owned(),
                    false,
                ),
                crate::updater::State::Available { version, .. } => (
                    p.accent,
                    icons::Icon::Info,
                    format!("Update {version}"),
                    false,
                ),
                crate::updater::State::Downloading { .. } => {
                    (p.accent, icons::Icon::Info, "Downloading…".to_owned(), true)
                }
                crate::updater::State::Ready { version, .. } => (
                    p.accent,
                    icons::Icon::TlsVerified,
                    format!("Restart {version}"),
                    false,
                ),
                crate::updater::State::Failed(message) => {
                    let short = one_line(message);
                    let short = if short.chars().count() > 28 {
                        format!("{}…", short.chars().take(27).collect::<String>())
                    } else {
                        short
                    };
                    (p.error, icons::Icon::Error, short, false)
                }
            }
        };
        egui::Frame::new()
            .fill(p.selection)
            .stroke(egui::Stroke::new(1.0, stroke))
            .corner_radius(12)
            .inner_margin(egui::Margin::symmetric(8, 3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if busy {
                        ui.spinner();
                    } else {
                        ui.label(
                            egui::RichText::new(icon.glyph().to_string())
                                .color(stroke)
                                .size(13.0),
                        );
                    }
                    ui.label(egui::RichText::new(&label).small().color(p.text))
                        .on_hover_text(if enabled {
                            state.status_line()
                        } else {
                            "Automatic updates run only in stamped release builds (About shows a release version and commit)."
                                .into()
                        });
                    if enabled {
                        match &state {
                            crate::updater::State::Available { .. } => {
                                if ui.small_button("Download").clicked() {
                                    self.updater.download();
                                }
                            }
                            crate::updater::State::Ready { update, .. } => {
                                if ui.small_button("Restart").clicked() {
                                    self.updater.restart(update.clone());
                                }
                            }
                            crate::updater::State::Failed(_) | crate::updater::State::Current
                                if ui.small_button("Retry").clicked() =>
                            {
                                self.update_pill_dismissed = false;
                                self.update_feedback = true;
                                self.updater.check_now();
                            }
                            _ => {}
                        }
                    }
                    // Available / Downloading / Ready stay visible until acted on.
                    if dismissible
                        && ui
                            .small_button("×")
                            .on_hover_text("Dismiss update notice")
                            .clicked()
                    {
                        self.update_pill_dismissed = true;
                        self.update_feedback = false;
                    }
                });
            });
    }
    fn render(&mut self, ui: &mut egui::Ui) {
        self.poll();
        self.updater.poll();
        #[cfg(target_os = "macos")]
        if crate::macos_app_menu::take_check_for_updates() {
            self.request_update_check();
        }
        let ctx = ui.ctx().clone();
        self.shortcuts(&ctx);
        let palette = theme::colors(ui);
        egui::Panel::top("app-heading")
            .frame(
                egui::Frame::new()
                    .fill(palette.surface)
                    .stroke(theme::panel_stroke(ui))
                    .inner_margin(egui::Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                self.connection_tab_bar(ui, &ctx);
                // Non-overlapping two-zone heading: left primary chrome, right utilities.
                // Reserve a fixed utility zone independently of update notifications.
                let available = ui.available_width();
                let right_budget = 300.0_f32.min(available * 0.42).max(200.0);
                let left_width =
                    (available - right_budget - ui.spacing().item_spacing.x).max(200.0);
                let row_height = ui.spacing().interact_size.y.max(28.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_width, row_height),
                        egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
                        |ui| {
                            ui.label(egui::RichText::new("DIRLARK").size(21.0).strong());
                            if ctx.content_rect().width() > 700.0 {
                                ui.label(
                                    egui::RichText::new("Directory workbench").color(palette.muted),
                                );
                            } else if ctx.content_rect().width() > 480.0 {
                                ui.label(egui::RichText::new("Workbench").color(palette.muted));
                            }
                            let connection_label = if self.connected {
                                if self.profile.tls_skip_hostname_verification {
                                    format!(
                                        "{}  {} · hostname check skipped",
                                        icons::Icon::Warning.glyph(),
                                        self.profile.name
                                    )
                                } else {
                                    format!(
                                        "{}  {} · TLS verified",
                                        icons::Icon::TlsVerified.glyph(),
                                        self.profile.name
                                    )
                                }
                            } else {
                                icons::Icon::Connect.text("Connect")
                            };
                            if ui
                                .add(egui::Button::new(&connection_label))
                                .on_hover_text("Connection and TLS settings")
                                .clicked()
                            {
                                self.connection_popover_open = !self.connection_popover_open;
                            }
                            if ui
                                .button(format!(
                                    "Command  {}",
                                    ctx.format_shortcut(&shortcuts::COMMAND_PALETTE)
                                ))
                                .clicked()
                            {
                                self.open_palette();
                            }
                            if ui
                                .button(format!(
                                    "Draft · {}  {}",
                                    self.pending.len(),
                                    ctx.format_shortcut(&shortcuts::DRAFT)
                                ))
                                .clicked()
                            {
                                self.draft_drawer_open = !self.draft_drawer_open;
                            }
                            ui.menu_button(icons::Icon::CaretDown.text("Tools"), |ui| {
                                if ui
                                    .button(format!(
                                        "{}  {}",
                                        icons::Icon::Schema.text("Schema"),
                                        ctx.format_shortcut(&shortcuts::SCHEMA)
                                    ))
                                    .clicked()
                                {
                                    self.schema_modal_open = true;
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(
                                        self.connected && !self.busy,
                                        egui::Button::new("Batch…"),
                                    )
                                    .on_hover_text("Batch modify / delete from Search Results")
                                    .clicked()
                                {
                                    self.open_batch_modal();
                                    ui.close();
                                }
                                if ui
                                    .add_enabled(
                                        self.connected && !self.busy,
                                        egui::Button::new("Directory Report…"),
                                    )
                                    .clicked()
                                {
                                    self.open_report();
                                    ui.close();
                                }
                                if ui
                                    .button("Compare…")
                                    .on_hover_text("Compare two entries (credentials masked)")
                                    .clicked()
                                {
                                    self.open_diff_modal();
                                    ui.close();
                                }
                            });
                        },
                    );
                    ui.allocate_ui_with_layout(
                        egui::vec2(right_budget, row_height),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if icons::button(ui, icons::Icon::Info, "About", true).clicked() {
                                self.about_open = true;
                            }
                            ui.menu_button(icons::Icon::CaretDown.text("Profiles"), |ui| {
                                if ui
                                    .button("Import settings…")
                                    .on_hover_text(
                                        "Load settings JSON (profiles + preferences; no passwords)",
                                    )
                                    .clicked()
                                {
                                    self.open_profile_import();
                                    ui.close();
                                }
                                if ui
                                    .button("Export settings…")
                                    .on_hover_text(
                                        "Export profiles and workbench preferences (no passwords)",
                                    )
                                    .clicked()
                                {
                                    self.open_profile_export();
                                    ui.close();
                                }
                            });
                            let previous = self.appearance;
                            egui::ComboBox::from_id_salt("appearance")
                                .width(88.0)
                                .selected_text(match self.appearance {
                                    egui::ThemePreference::System => "System",
                                    egui::ThemePreference::Dark => "Dark",
                                    egui::ThemePreference::Light => "Light",
                                })
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.appearance,
                                        egui::ThemePreference::System,
                                        "System",
                                    );
                                    ui.selectable_value(
                                        &mut self.appearance,
                                        egui::ThemePreference::Dark,
                                        "Dark",
                                    );
                                    ui.selectable_value(
                                        &mut self.appearance,
                                        egui::ThemePreference::Light,
                                        "Light",
                                    );
                                });
                            if previous != self.appearance {
                                ctx.set_theme(self.appearance);
                                if let Some(path) = &self.path {
                                    let _ = crate::profiles::save_with_theme(
                                        path,
                                        &self.profiles,
                                        theme_name(self.appearance).as_deref(),
                                    );
                                }
                            }
                            if ui.button("?").on_hover_text("Keyboard shortcuts").clicked() {
                                self.shortcuts_modal_open = true;
                            }
                        },
                    );
                });
            });
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(palette.surface)
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.busy {
                        ui.spinner();
                    }
                    let severity = self.status_severity;
                    let status_text = format!(
                        "{}  {}{}",
                        severity.icon().glyph(),
                        severity.prefix(),
                        self.status
                    );
                    let color = severity.color(ui);
                    ui.label(egui::RichText::new(&status_text).color(color))
                        .on_hover_text(&self.status);
                    let (active_log_label, active_log_count) = match self.audit_tab {
                        1 => ("Search log", self.audit.searches().count()),
                        2 => ("Modification log", self.audit.modifications().count()),
                        _ => ("Operation log", self.logs.len()),
                    };
                    ui.small(format!("{active_log_count} entries"));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .selectable_label(
                                self.operation_log_open,
                                format!(
                                    "{active_log_label}  {}",
                                    ctx.format_shortcut(&shortcuts::OPERATION_LOG)
                                ),
                            )
                            .clicked()
                        {
                            self.operation_log_open = !self.operation_log_open;
                        }
                        if icons::button(ui, icons::Icon::Copy, "Copy", active_log_count > 0)
                            .clicked()
                        {
                            let copied = match self.audit_tab {
                                1 => audit_view::format_log(&self.audit, true),
                                2 => audit_view::format_log(&self.audit, false),
                                _ => self
                                    .logs
                                    .iter()
                                    .map(|entry| {
                                        format!(
                                            "{} {}{}",
                                            entry.time,
                                            entry.severity.prefix(),
                                            entry.message
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            };
                            ui.ctx().copy_text(copied);
                        }
                        if (self.active_page.is_some() || self.draft_read_cancel.is_some())
                            && ui.button("Cancel read").clicked()
                        {
                            self.cancel_page();
                        }
                        self.updater_pill(ui);
                    });
                });
            });
        if self.operation_log_open {
            egui::Panel::bottom("oplog")
                .resizable(true)
                .default_size(210.0)
                .min_size(120.0)
                .frame(
                    egui::Frame::new()
                        .fill(palette.surface)
                        .inner_margin(egui::Margin::symmetric(12, 8)),
                )
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.audit_tab, 0, "Operation Log");
                        ui.selectable_value(&mut self.audit_tab, 1, "Search Log");
                        ui.selectable_value(&mut self.audit_tab, 2, "Modification Log");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Close").clicked() {
                                self.operation_log_open = false;
                            }
                        });
                    });
                    if self.audit_tab != 0 {
                        audit_view::show(ui, &self.audit, self.audit_tab == 1);
                        return;
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("operation-log-drawer")
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for entry in &self.logs {
                                let line = format!(
                                    "{}  {}{}",
                                    entry.time,
                                    entry.severity.prefix(),
                                    entry.message
                                );
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(line)
                                            .monospace()
                                            .color(entry.severity.color(ui)),
                                    )
                                    .selectable(true),
                                );
                            }
                        });
                });
        }
        if self.draft_drawer_open {
            egui::Panel::right("draft")
                .default_size(320.0)
                .min_size(260.0)
                .resizable(true)
                .frame(
                    egui::Frame::new()
                        .fill(palette.surface)
                        .stroke(theme::panel_stroke(ui))
                        .inner_margin(egui::Margin::symmetric(14, 12)),
                )
                .show(ui, |ui| {
                    let actions = draft_drawer::show(
                        ui,
                        draft_drawer::Data {
                            pending: &self.pending,
                            expected: self.expected.as_ref(),
                            profile_name: &self.profile.name,
                            discard_armed: self.discard_draft_armed,
                            attribute_display,
                        },
                    );
                    for action in actions {
                        match action {
                            draft_drawer::Action::Close => {
                                self.draft_drawer_open = false;
                                self.discard_draft_armed = false;
                            }
                            draft_drawer::Action::ReviewApply => {
                                self.preview = true;
                                self.discard_draft_armed = false;
                            }
                            draft_drawer::Action::Discard => {
                                let (armed, clear) = apply_discard_draft(
                                    self.discard_draft_armed,
                                    self.pending.len(),
                                    DiscardClick::Discard,
                                );
                                self.discard_draft_armed = armed;
                                if clear {
                                    self.pending.clear();
                                    self.expected = None;
                                    self.expected_entries.clear();
                                    self.destructive_confirmed = false;
                                }
                            }
                            draft_drawer::Action::ConfirmDiscard => {
                                let (armed, clear) = apply_discard_draft(
                                    self.discard_draft_armed,
                                    self.pending.len(),
                                    DiscardClick::Confirm,
                                );
                                self.discard_draft_armed = armed;
                                if clear {
                                    self.pending.clear();
                                    self.expected = None;
                                    self.expected_entries.clear();
                                    self.destructive_confirmed = false;
                                }
                            }
                            draft_drawer::Action::KeepDraft => {
                                let (armed, _) = apply_discard_draft(
                                    self.discard_draft_armed,
                                    self.pending.len(),
                                    DiscardClick::Keep,
                                );
                                self.discard_draft_armed = armed;
                            }
                        }
                    }
                });
        }
        let sidebar_width = if self.sidebar.collapsed {
            52.0
        } else {
            300.0_f32.min(ctx.content_rect().width() * 0.38)
        };
        egui::Panel::left("directory-sidebar")
            .default_size(sidebar_width)
            .min_size(if self.sidebar.collapsed { 44.0 } else { 180.0 })
            .max_size(if self.sidebar.collapsed {
                64.0
            } else {
                (ctx.content_rect().width() * 0.45).max(180.0)
            })
            .resizable(!self.sidebar.collapsed)
            .frame(
                egui::Frame::new()
                    .fill(palette.surface)
                    .stroke(theme::panel_stroke(ui))
                    .inner_margin(14),
            )
            .show(ui, |ui| self.proto1_sidebar(ui));
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(palette.background).inner_margin(18))
            .show(ui, |ui| {
                if self.sidebar.mode == sidebar_view::SidebarMode::Search
                    && self.show_search_results_in_main
                    && self.pages.get(&Key::Search).is_some()
                {
                    self.search_results_main(ui);
                } else {
                    if self.sidebar.mode == sidebar_view::SidebarMode::Search
                        && self.pages.get(&Key::Search).is_some()
                    {
                        let result_count = self.pages.entry_count(&Key::Search);
                        let entry_label = self
                            .selected
                            .as_ref()
                            .map(|e| rdn_label(&e.dn))
                            .unwrap_or("Entry");
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if ui
                                .add(egui::Button::selectable(
                                    false,
                                    format!("Search results ({result_count})"),
                                ))
                                .on_hover_text("Back to search results")
                                .clicked()
                            {
                                self.show_search_results_in_main = true;
                            }
                            ui.label(
                                egui::RichText::new("›")
                                    .color(theme::colors(ui).muted)
                                    .strong(),
                            );
                            ui.label(egui::RichText::new(format!("Entry: {entry_label}")).strong());
                        });
                        ui.add_space(4.0);
                        ui.separator();
                    }
                    self.entry_view(ui);
                }
            });
        self.preview_window(&ctx);
        self.report_window(&ctx);
        self.batch_modal_window(&ctx);
        self.diff_modal_window(&ctx);
        self.profile_io_window(&ctx);
        self.command_palette_window(&ctx);
        self.entry_lifecycle_window(&ctx);
        self.connection_modal(&ctx);
        if self.schema_modal_open {
            let mut open = self.schema_modal_open;
            schema_modal::show(&ctx, &mut open, |ui| self.schema_view(ui));
            self.schema_modal_open = open;
        }
        self.export_window(&ctx);
        if self.ldif_modal_open {
            let mut open = self.ldif_modal_open;
            ldif_modal::show(&ctx, &mut open, |ui| self.transfer_view(ui));
            self.ldif_modal_open = open;
        }
        {
            let mut open = self.shortcuts_modal_open;
            shortcuts_modal::show(&ctx, &mut open);
            self.shortcuts_modal_open = open;
        }
        self.tls_panel(&ctx);
        if let Some(viewer) = &mut self.certificate_viewer
            && !viewer.show(&ctx, self.selected.as_ref())
        {
            self.certificate_viewer = None;
        }
        if self.about_open {
            let about = about::show(&ctx);
            self.about_open = about.open;
            if about.check_updates {
                self.request_update_check();
            }
        }
        let capture_ready = !self.busy;
        #[cfg(debug_assertions)]
        let capture_ready = capture_ready || self.evidence_readonly;
        if let Some(smoke) = &mut self.smoke {
            smoke.tick(
                &ctx,
                capture_ready,
                self.connection_screen_visible,
                self.credential_storage.is_ok(),
            );
        }
    }
}
impl eframe::App for Workspace {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}

#[cfg(test)]
const DEFAULT_ATTRIBUTES_HEIGHT: f32 = 360.0;

// Keep both panes usable on short viewports. Desired size survives entry changes.
#[cfg(test)]
fn split_height(desired: f32, available: f32) -> f32 {
    let min = 100.0_f32.min((available * 0.4).max(24.0));
    let max = (available - 120.0).max(min);
    desired.clamp(min, max)
}
#[cfg(test)]
fn attributes_splitter(ui: &mut egui::Ui, desired: &mut f32, available: f32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 12.0),
        egui::Sense::click_and_drag(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Slider,
            ui.is_enabled(),
            "Resize entry attributes",
        )
    });
    let response = response
        .on_hover_text("Drag to resize attributes · Up/Down when focused · double-click to reset");
    if response.drag_started() {
        response.request_focus();
    }
    if response.dragged() {
        *desired = split_height(*desired + response.drag_delta().y, available);
    }
    if response.has_focus() {
        ui.input(|i| {
            if i.key_pressed(egui::Key::ArrowUp) {
                *desired -= 16.0;
            }
            if i.key_pressed(egui::Key::ArrowDown) {
                *desired += 16.0;
            }
            if i.key_pressed(egui::Key::Home) {
                *desired = 0.0;
            }
            if i.key_pressed(egui::Key::End) {
                *desired = available;
            }
        });
        *desired = split_height(*desired, available);
    }
    if response.double_clicked() {
        *desired = DEFAULT_ATTRIBUTES_HEIGHT;
    }
    if response.hovered() || response.dragged() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
    }
    let color = if response.has_focus() || response.hovered() {
        theme::colors(ui).accent
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke.color
    };
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        egui::Stroke::new(1.0, color),
    );
    ui.painter().rect_filled(
        egui::Rect::from_center_size(rect.center(), egui::vec2(42.0, 3.0)),
        2.0,
        color,
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_sidebar_renders_dynamic_columns_masks_values_and_virtualizes_results() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.connected = true;
        w.sidebar.set_mode(sidebar_view::SidebarMode::Search);
        let mut query = fixture_query();
        query.attrs = vec!["mail".into(), "userPassword".into()];
        let mut page = fixture_page(1);
        for (index, entry) in page.entries.iter_mut().enumerate() {
            entry
                .attrs
                .insert("mail".into(), vec![format!("mail-{index}").into_bytes()]);
            entry.attrs.insert(
                "userPassword".into(),
                vec![b"synthetic-render-hidden".to_vec()],
            );
        }
        w.pages.insert(Key::Search, query, 500, page, true);
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(700.0, 650.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| w.search_results_main(ui));
            },
        );
        output.textures_delta.clear();
        let mut text = String::new();
        for shape in &output.shapes {
            rendered_text(&shape.shape, &mut text);
        }
        assert!(text.contains("mail"));
        assert!(text.contains("[credential hidden]"));
        assert!(!text.contains("synthetic-render-hidden"));
        assert!(!text.contains("mail-499"));
    }

    #[test]
    fn saved_searches_and_bookmarks_persist_per_profile_and_preserve_connection_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let first = Profile::default();
        let second = Profile::default();
        crate::profiles::save(&path, &[first.clone(), second.clone()]).unwrap();
        let mut w = workspace(path.clone());
        w.profile = first.clone();
        w.profile.endpoint = "ldaps://edited.example.org:636".into();
        w.saved_search_name = "People".into();
        w.base = "dc=example,dc=org".into();
        w.filter = "(objectClass=person)".into();
        w.attrs = "cn,mail".into();
        w.scope = 1;
        w.profile.request_policy.alias_deref = crate::controls::AliasDerefPolicy::Finding;
        assert!(w.save_current_search());
        assert!(
            w.saved_search_name.is_empty(),
            "save_current_search clears the name field after success"
        );
        assert!(w.add_bookmark("cn=Example,dc=example,dc=org".into()));
        let config = crate::profiles::load_config(&path).unwrap();
        assert_eq!(config.profiles[0].saved_searches.len(), 1);
        assert_eq!(config.profiles[0].bookmarks.len(), 1);
        assert_eq!(config.profiles[0].endpoint, first.endpoint);
        assert!(config.profiles[1].saved_searches.is_empty());
        assert!(config.profiles[1].bookmarks.is_empty());
        w.filter = "(cn=other)".into();
        w.quick_search = "stale quick filter".into();
        w.apply_saved_search(0);
        assert_eq!(w.filter, "(objectClass=person)");
        assert_eq!(w.attrs, "cn,mail");
        assert_eq!(w.scope, 1);
        assert!(w.quick_search.is_empty());
        assert!(!w.busy); // Applying a saved definition does not issue a search or write.
        w.profile.saved_searches.clear();
        w.profile.bookmarks.clear();
        assert!(w.persist_saved_items());
        let restored = workspace(path);
        assert!(restored.profile.saved_searches.is_empty());
        assert!(restored.profile.bookmarks.is_empty());
        w.filter = "(userPassword=synthetic-only)".into();
        assert!(!w.save_current_search());
    }

    #[test]
    fn structured_search_and_write_outcomes_record_success_failure_and_cancel() {
        use crate::audit_log::LogOutcome;
        let mut w = Workspace::from_path(egui::Context::default(), None, None, true);
        w.logging_search = Some(fixture_query());
        w.accept_response(
            w.generation,
            Response::Page(
                Key::Search,
                fixture_query(),
                100,
                Box::new(fixture_page(1)),
                true,
            ),
        );
        assert_eq!(w.audit.searches().last().unwrap().count, 500);
        w.logging_search = Some(fixture_query());
        w.active_page = Some((Key::Search, Arc::new(AtomicBool::new(false))));
        w.cancel_page();
        assert_eq!(
            w.audit.searches().last().unwrap().status,
            LogOutcome::Cancelled
        );
        let count = w.audit.search_len();
        w.accept_response(w.generation - 1, Response::Error("late result".into()));
        assert_eq!(w.audit.search_len(), count);
        w.logging_search = Some(fixture_query());
        w.accept_response(w.generation, Response::Error("synthetic failure".into()));
        assert!(matches!(
            w.audit.searches().last().unwrap().status,
            LogOutcome::Error(_)
        ));
        let dn = "cn=Example,dc=example,dc=org";
        let writes = vec![
            Change::Add(Entry {
                dn: dn.into(),
                ..Default::default()
            }),
            Change::Modify {
                dn: dn.into(),
                changes: vec![AttributeChange::Replace(
                    "userPassword".into(),
                    vec![b"synthetic-only-credential".to_vec()],
                )],
            },
            Change::Delete(dn.into()),
            Change::ModDn {
                dn: dn.into(),
                new_rdn: "cn=Renamed".into(),
                delete_old_rdn: true,
                new_superior: None,
                expected: None,
            },
        ];
        w.pending = writes.clone();
        w.accept_response(w.generation, Response::Applied(4));
        assert_eq!(w.audit.modification_len(), 4);
        assert!(
            w.audit
                .modifications()
                .all(|entry| entry.outcome == LogOutcome::Ok)
        );
        assert!(!w.audit.format_ldif().contains("synthetic-only-credential"));
        w.pending = writes;
        w.accept_response(
            w.generation,
            Response::ApplyFailed {
                applied: 1,
                error: "synthetic-only-credential".into(),
            },
        );
        assert_eq!(w.audit.modification_len(), 6); // One success, one failed; unattempted writes omitted.
        assert!(matches!(
            w.audit.modifications().last().unwrap().outcome,
            LogOutcome::Error(_)
        ));
        assert!(!w.audit.format_plain().contains("synthetic-only-credential"));
    }

    #[test]
    fn live_search_columns_csv_and_new_file_exports_share_masked_data() {
        let mut w = Workspace::from_path(egui::Context::default(), None, None, true);
        let mut query = fixture_query();
        query.attrs = vec!["mail".into(), "userPassword".into()];
        let mut page = fixture_page(1);
        page.entries.truncate(1);
        page.entries[0]
            .attrs
            .insert("mail".into(), vec![b"=formula".to_vec()]);
        page.entries[0]
            .attrs
            .insert("userPassword".into(), vec![b"synthetic-hidden".to_vec()]);
        w.pages.insert(Key::Search, query, 25, page, true);
        w.attrs = "cn".into(); // Editing the next query must not relabel cached results.
        w.export_cached_csv();
        let dialog = w.export_dialog.take().unwrap();
        assert_eq!(dialog.format_label, "CSV");
        assert!(dialog.path.contains("dirlark-search.csv"));
        assert!(dialog.summary.contains("credentials masked"));
        let csv = dialog.text;
        assert!(csv.starts_with("dn,mail,userPassword\r\n"));
        assert!(csv.contains("'=formula"));
        assert!(csv.contains("[credential hidden]"));
        assert!(!csv.contains("synthetic-hidden"));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("export.csv");
        saved_items::write_export(&path, &csv).unwrap();
        let again = saved_items::write_export(&path, "replacement").unwrap_err();
        assert!(again.contains("already exists"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), csv);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn loaded_schema_is_parsed_and_dn_link_navigation_loads_target() {
        let mut w = Workspace::from_path(egui::Context::default(), None, None, true);
        let entry = Entry { dn: "cn=schema".into(), attrs: [
            ("objectClasses".into(), vec![b"( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY description )".to_vec()]),
            ("attributeTypes".into(), vec![b"( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )".to_vec()]),
        ].into() };
        w.accept_response(w.generation, Response::Schema(vec![entry]));
        assert_eq!(w.parsed_schema.object_classes[0].must, ["sn", "cn"]);
        assert!(w.parsed_schema.attribute_types[0].single_value);
        let ctx = egui::Context::default();
        w.apply_entry_action(
            &ctx,
            entry_view::Action::SelectDn("cn=Target,dc=example,dc=org".into()),
        );
        assert_eq!(
            w.pending_read.as_deref(),
            Some("cn=Target,dc=example,dc=org")
        );
        assert!(w.busy);
    }

    #[test]
    fn full_attribute_drafts_reject_value_edits_without_mutating_pending() {
        let dn = "cn=Fixture,dc=example,dc=org";
        for full in [
            AttributeChange::Replace("member".into(), vec![b"cn=A,dc=example,dc=org".to_vec()]),
            AttributeChange::Delete("member".into(), Vec::new()),
        ] {
            let mut w = Workspace::from_path(egui::Context::default(), None, None, false);
            w.selected = Some(Entry {
                dn: dn.into(),
                ..Default::default()
            });
            assert!(w.stage_change(Change::Modify {
                dn: dn.into(),
                changes: vec![full]
            }));
            let pending = w.pending.clone();
            let expected = w.expected.clone();
            for value_change in [
                AttributeChange::Add("MEMBER".into(), vec![b"cn=B,dc=example,dc=org".to_vec()]),
                AttributeChange::Delete("member".into(), vec![b"cn=A,dc=example,dc=org".to_vec()]),
            ] {
                assert!(!w.stage_change(Change::Modify {
                    dn: dn.into(),
                    changes: vec![value_change]
                }));
                assert!(w.pending == pending);
                assert!(w.expected == expected);
                assert_eq!(w.status_severity, StatusSeverity::Warning);
                assert!(w.status.contains("conflicting staged operation"));
            }
        }
    }

    #[test]
    fn value_drafts_accumulate_without_losing_other_values() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx, None, None, false);
        let dn = "cn=Fixture,dc=example,dc=org";
        w.selected = Some(Entry {
            dn: dn.into(),
            ..Default::default()
        });
        assert!(w.stage_change(Change::Modify {
            dn: dn.into(),
            changes: vec![AttributeChange::Add(
                "member".into(),
                vec![b"cn=A,dc=example,dc=org".to_vec()]
            )]
        }));
        assert!(w.stage_change(Change::Modify {
            dn: dn.into(),
            changes: vec![AttributeChange::Add(
                "member".into(),
                vec![b"cn=B,dc=example,dc=org".to_vec()]
            )]
        }));
        let Change::Modify { changes, .. } = &w.pending[0] else {
            panic!()
        };
        assert_eq!(changes.len(), 2);
        assert!(w.expected.as_ref().is_some_and(|entry| entry.dn == dn));
        assert!(!w.preview);
        assert!(w.draft_drawer_open);
    }

    #[test]
    fn security_panel_expiry_threshold_uses_exact_timestamps_and_injected_clock() {
        let now = rcgen::date_time_ymd(2026, 1, 3).unix_timestamp();
        let cert = |month, day| {
            let mut params =
                rcgen::CertificateParams::new(vec!["directory.example.org".into()]).unwrap();
            params.not_before = rcgen::date_time_ymd(2025, 1, 1);
            params.not_after = rcgen::date_time_ymd(2026, month, day);
            params
                .self_signed(&rcgen::KeyPair::generate().unwrap())
                .unwrap()
                .der()
                .to_vec()
        };
        let seconds29 = crate::certificates::seconds_until_expiry(&cert(2, 1), now);
        assert_eq!(seconds29, Some(29 * 86_400));
        assert_eq!(
            security_tone(false, seconds29, false),
            SecurityTone::Expiring
        );
        let seconds31 = crate::certificates::seconds_until_expiry(&cert(2, 3), now);
        assert_eq!(seconds31, Some(31 * 86_400));
        assert_eq!(
            security_tone(false, seconds31, false),
            SecurityTone::Verified
        );
        assert_eq!(
            security_tone(false, Some(30 * 86_400 - 1), false),
            SecurityTone::Expiring
        );
        assert_eq!(
            security_tone(false, Some(30 * 86_400), false),
            SecurityTone::Verified
        );
        assert_eq!(
            security_tone(true, Some(29 * 86_400), false),
            SecurityTone::Failed
        );
        assert_eq!(
            security_tone(false, Some(90 * 86_400), true),
            SecurityTone::HostnameSkipped
        );
        assert_eq!(
            security_tone(true, Some(90 * 86_400), true),
            SecurityTone::Failed
        );
        let make_window = |start: (i32, u8, u8), end: (i32, u8, u8)| {
            let mut params =
                rcgen::CertificateParams::new(vec!["directory.example.org".into()]).unwrap();
            params.not_before = rcgen::date_time_ymd(start.0, start.1, start.2);
            params.not_after = rcgen::date_time_ymd(end.0, end.1, end.2);
            params
                .self_signed(&rcgen::KeyPair::generate().unwrap())
                .unwrap()
                .der()
                .to_vec()
        };
        let expired = make_window((2024, 1, 1), (2025, 1, 1));
        let future = make_window((2027, 1, 1), (2028, 1, 1));
        for (der, expected) in [(expired, "Expired"), (future, "Not yet valid")] {
            let capture = crate::tls_observer::Capture {
                chain: vec![der],
                ..Default::default()
            };
            assert_eq!(current_certificate_failure(&capture, now), Some(expected));
            assert_eq!(
                security_tone(
                    current_certificate_failure(&capture, now).is_some(),
                    None,
                    false
                ),
                SecurityTone::Failed
            );
        }
    }
    #[test]
    fn hostile_endpoint_labels_are_one_line_and_preserve_ipv6_host() {
        assert_eq!(
            crate::directory::capture_host("ldaps://[2001:db8::1]:636"),
            "[2001:db8::1]"
        );
        assert_eq!(
            one_line("a\u{200e}b\u{2028}c\u{061c}d"),
            "a\u{fffd}b\u{fffd}c\u{fffd}d"
        );
    }
    #[test]
    fn connect_failed_response_stores_fixed_security_capture_and_resets_keychain_state() {
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        workspace.connecting_saves_or_uses_keychain = true;
        workspace.accept_response(
            workspace.generation,
            Response::ConnectFailed(
                "TLS certificate hostname mismatch".into(),
                crate::tls_observer::Capture {
                    chain: vec![vec![0x30, 0]],
                    failure: Some("Hostname mismatch"),
                    protocol: Some("TLS 1.3"),
                    endpoint_host: "directory.example.org".into(),
                    trust_source: "system trust store".into(),
                },
            ),
        );
        assert!(!workspace.connecting_saves_or_uses_keychain);
        assert!(workspace.tls_panel_open);
        assert_eq!(
            workspace.tls_capture.as_ref().unwrap().failure,
            Some("Hostname mismatch")
        );
        assert_eq!(workspace.status, "TLS certificate hostname mismatch");

        workspace.connecting_saves_or_uses_keychain = true;
        workspace.accept_response(
            workspace.generation,
            Response::ConnectFailed("Connection timed out".into(), Default::default()),
        );
        assert!(!workspace.connecting_saves_or_uses_keychain);
        assert!(!workspace.tls_panel_open);
    }
    #[test]
    fn security_capture_is_cleared_on_profile_switch_and_disconnect() {
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        workspace.tls_capture = Some(crate::tls_observer::Capture {
            chain: vec![vec![0x30, 0]],
            failure: None,
            protocol: Some("TLS 1.3"),
            endpoint_host: "a.example.test".into(),
            trust_source: "system trust store".into(),
        });
        workspace.tls_panel_open = true;
        workspace.select_profile(Profile {
            name: "Second profile".into(),
            endpoint: "ldaps://b.example.test:636".into(),
            ..Profile::default()
        });
        assert!(workspace.tls_capture.is_none());
        assert!(!workspace.tls_panel_open);

        workspace.tls_capture = Some(crate::tls_observer::Capture {
            chain: vec![vec![0x30, 0]],
            endpoint_host: "b.example.test".into(),
            trust_source: "system trust store".into(),
            ..Default::default()
        });
        workspace.tls_panel_open = true;
        workspace.accept_response(workspace.generation, Response::Disconnected);
        assert!(workspace.tls_capture.is_none());
        assert!(!workspace.tls_panel_open);
    }
    #[test]
    fn endpoint_or_ca_bundle_edit_clears_captured_peer_details() {
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        workspace.profile.endpoint = "ldaps://a.example.test:636".into();
        workspace.profile.ca_bundle = "/tmp/ca-a.pem".into();
        workspace.tls_capture = Some(crate::tls_observer::Capture {
            chain: vec![vec![0x30, 0]],
            endpoint_host: "a.example.test".into(),
            trust_source: "system trust store + CA bundle · ca-a.pem".into(),
            ..Default::default()
        });
        workspace.tls_panel_open = true;
        workspace.profile.endpoint = "ldaps://b.example.test:636".into();
        workspace.clear_tls_for_profile_edit("ldaps://a.example.test:636", "/tmp/ca-a.pem", false);
        assert!(workspace.tls_capture.is_none());
        assert!(!workspace.tls_panel_open);

        workspace.tls_capture = Some(crate::tls_observer::Capture::default());
        workspace.tls_panel_open = true;
        workspace.profile.ca_bundle = "/tmp/ca-b.pem".into();
        workspace.clear_tls_for_profile_edit("ldaps://b.example.test:636", "/tmp/ca-a.pem", false);
        assert!(workspace.tls_capture.is_none());
        assert!(!workspace.tls_panel_open);

        workspace.tls_capture = Some(crate::tls_observer::Capture::default());
        workspace.tls_panel_open = true;
        workspace.profile.tls_skip_hostname_verification = true;
        workspace.clear_tls_for_profile_edit("ldaps://b.example.test:636", "/tmp/ca-b.pem", false);
        assert!(workspace.tls_capture.is_none());
        assert!(!workspace.tls_panel_open);
    }
    #[test]
    fn pem_export_round_trips_captured_der_and_caps_the_chain() {
        let chain = (0..12).map(|n| vec![n as u8; 32]).collect::<Vec<_>>();
        let pem = pem_chain(&chain);
        assert_eq!(pem.matches("BEGIN CERTIFICATE").count(), 10);
        let first_body = pem
            .lines()
            .skip(1)
            .take_while(|line| !line.starts_with("-----END"))
            .collect::<String>();
        assert_eq!(STANDARD.decode(first_body).unwrap(), chain[0]);
        assert!(!pem.contains(&STANDARD.encode(&chain[10])));
    }
    #[test]
    fn empty_and_pending_details_never_show_the_previous_entry() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, false);
        for credentials_only in [false, true] {
            w.profile.bind_dn = if credentials_only {
                "cn=reader,dc=example,dc=test".into()
            } else {
                String::new()
            };
            w.selected = Some(Entry {
                dn: "ou=Empty,dc=example,dc=test".into(),
                attrs: if credentials_only {
                    [("userPassword".into(), vec![b"synthetic-hidden".to_vec()])].into()
                } else {
                    Default::default()
                },
            });
            let mut painted = String::new();
            for _ in 0..2 {
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(1280.0, 900.0),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        egui::CentralPanel::default().show(ui, |ui| w.entry_view(ui));
                    },
                );
                painted.clear();
                for shape in &out.shapes {
                    rendered_text(&shape.shape, &mut painted);
                }
                out.textures_delta.clear();
            }
            assert!(painted.contains("No readable attributes"));
            assert!(painted.contains(if credentials_only {
                "current directory identity"
            } else {
                "Anonymous access"
            }));
            assert!(!painted.contains("No certificates"));
            assert!(!painted.contains("synthetic-hidden"));
        }
        w.pending_read = Some("ou=Loading,dc=example,dc=test".into());
        w.busy = true;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| w.entry_view(ui));
        });
        let mut painted = String::new();
        for shape in &out.shapes {
            rendered_text(&shape.shape, &mut painted);
        }
        out.textures_delta.clear();
        assert!(painted.contains("Loading entry attributes"));
        assert!(!painted.contains("ou=Empty"));
        w.accept_response(
            w.generation,
            Response::Read(Entry {
                dn: "ou=Loading,dc=example,dc=test".into(),
                attrs: Default::default(),
            }),
        );
        assert!(w.pending_read.is_none());
    }
    #[test]
    fn splitter_pointer_and_keyboard_resize_with_bounds_and_reset() {
        let ctx = egui::Context::default();
        let mut height = 260.0;
        let mut time = 0.0;
        let mut frame = |events: Vec<egui::Event>, focus: bool, height: &mut f32| {
            time += 0.05;
            let mut response = None;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        let r = attributes_splitter(ui, height, 600.0);
                        if focus {
                            r.request_focus();
                        }
                        response = Some(r);
                    });
                },
            );
            output.textures_delta.clear();
            response.unwrap()
        };
        let r = frame(vec![], true, &mut height);
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Default::default(),
        };
        frame(vec![key(egui::Key::ArrowDown)], false, &mut height);
        assert_eq!(height, 276.0);
        frame(vec![key(egui::Key::End)], false, &mut height);
        assert_eq!(height, 480.0);
        frame(vec![key(egui::Key::Home)], false, &mut height);
        assert_eq!(height, 100.0);
        let pos = r.rect.center();
        let pointer = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(
            vec![egui::Event::PointerMoved(pos), pointer(pos, true)],
            false,
            &mut height,
        );
        let moved = pos + egui::vec2(0.0, 35.0);
        frame(vec![egui::Event::PointerMoved(moved)], false, &mut height);
        assert!(height > 100.0);
        frame(vec![pointer(moved, false)], false, &mut height);
        // Two ordinary clicks on the handle reset to the default height.
        for _ in 0..2 {
            frame(
                vec![egui::Event::PointerMoved(pos), pointer(pos, true)],
                false,
                &mut height,
            );
            frame(vec![pointer(pos, false)], false, &mut height);
        }
        assert_eq!(height, DEFAULT_ATTRIBUTES_HEIGHT);
        for available in [80.0, 150.0, 400.0, 900.0] {
            let h = split_height(10000.0, available);
            assert!(h.is_finite() && h > 0.0 && h < available);
        }
    }
    #[test]
    fn certificate_counts_render_and_reload_clears_the_open_viewer() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, false);
        let entry = Entry {
            dn: "cn=synthetic".into(),
            attrs: [
                (
                    "userCertificate;binary".into(),
                    vec![vec![0x30, 0], vec![0x30, 0]],
                ),
                ("USERCERTIFICATE;lang-en".into(), vec![vec![0x30, 0]]),
            ]
            .into(),
        };
        w.selected = Some(entry.clone());
        let mut painted = String::new();
        for _ in 0..3 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1280.0, 900.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w.entry_view(ui));
                },
            );
            painted.clear();
            for clipped in &out.shapes {
                rendered_text(&clipped.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        // Attribute names must not collapse into a one-character-wide grid column.
        fn name_width(shape: &egui::epaint::Shape) -> Option<f32> {
            match shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == "userCertificate;binary" => {
                    Some(t.galley.size().x)
                }
                egui::epaint::Shape::Vec(v) => v.iter().find_map(name_width),
                _ => None,
            }
        }
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 900.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| w.entry_view(ui));
            },
        );
        assert!(
            output
                .shapes
                .iter()
                .find_map(|s| name_width(&s.shape))
                .unwrap()
                > 120.0
        );
        output.textures_delta.clear();
        assert!(painted.contains("Certs: 3"));
        assert!(painted.contains("Value 2 of 2"));
        w.certificate_viewer = certificate_view::Viewer::new(&entry, "userCertificate;binary", 0);
        key(&ctx, &mut w, egui::Key::Escape, Default::default());
        assert!(w.certificate_viewer.is_none());
        w.certificate_viewer = certificate_view::Viewer::new(&entry, "userCertificate;binary", 0);
        w.accept_response(0, Response::Read(entry));
        assert!(w.certificate_viewer.is_none());
    }
    fn workspace(path: PathBuf) -> Workspace {
        Workspace::from_path(egui::Context::default(), Some(path), None, false)
    }
    fn key(ctx: &egui::Context, w: &mut Workspace, key: egui::Key, modifiers: egui::Modifiers) {
        let mut output = ctx.run_ui(
            egui::RawInput {
                events: vec![egui::Event::Key {
                    key,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers,
                }],
                ..Default::default()
            },
            |_ui| w.shortcuts(ctx),
        );
        output.textures_delta.clear();
    }
    fn connection_frame(ctx: &egui::Context, w: &mut Workspace, events: Vec<egui::Event>) {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(900.0, 700.0),
                )),
                events,
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| w.connection_fields(ui));
            },
        );
        out.textures_delta.clear();
    }
    fn enter() -> Vec<egui::Event> {
        [true, false]
            .into_iter()
            .map(|pressed| egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            })
            .collect()
    }
    #[test]
    fn enter_in_the_password_field_connects_but_enter_elsewhere_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(
            ctx.clone(),
            Some(dir.path().join("profiles.json")),
            None,
            false,
        );
        w.profile.endpoint = "ldaps://localhost:636".into();
        w.profile.bind_dn = "uid=test,dc=example".into();
        connection_frame(&ctx, &mut w, vec![]);
        // No field focused: Enter must not connect.
        let before = w.generation;
        connection_frame(&ctx, &mut w, enter());
        assert_eq!(w.generation, before, "Enter with nothing focused connected");
        // Focus the password field, paste, press Enter.
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique("connection-password")));
        connection_frame(&ctx, &mut w, vec![]);
        connection_frame(
            &ctx,
            &mut w,
            vec![egui::Event::Paste("synthetic-secret".into())],
        );
        assert_eq!(&*w.password, "synthetic-secret");
        connection_frame(&ctx, &mut w, enter());
        assert_eq!(
            w.generation,
            before + 1,
            "Enter in the password field did not connect"
        );
        assert!(w.busy);
        // Pressing Enter again while busy must not double-submit.
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique("connection-password")));
        connection_frame(&ctx, &mut w, vec![]);
        connection_frame(&ctx, &mut w, enter());
        assert_eq!(
            w.generation,
            before + 1,
            "Enter while busy double-submitted"
        );
        // Enter in the endpoint field also connects when idle.
        w.busy = false;
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique("connection-endpoint")));
        connection_frame(&ctx, &mut w, vec![]);
        connection_frame(&ctx, &mut w, enter());
        assert_eq!(
            w.generation,
            before + 2,
            "Enter in the endpoint field did not connect"
        );
    }
    #[test]
    fn blank_bind_dn_with_password_does_not_connect_but_anonymous_does() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.profile.endpoint = "ldaps://localhost:636".into();
        w.profile.bind_dn.clear();
        w.password = Zeroizing::new("synthetic-secret".into());
        let before = w.generation;
        w.connect();
        assert_eq!(
            w.generation, before,
            "password with blank Bind DN connected"
        );
        assert!(!w.busy);
        assert_eq!(
            w.logs.back().map(|entry| entry.message.as_str()),
            Some(crate::directory::BLANK_BIND_DN_WITH_PASSWORD)
        );
        // A saved password that would be used is refused the same way.
        w.password = Zeroizing::new(String::new());
        w.profile.password_saved = true;
        w.connect();
        assert_eq!(w.generation, before);
        // Anonymous connect (blank Bind DN, no password) is unchanged.
        w.profile.password_saved = false;
        w.connect();
        assert_eq!(w.generation, before + 1);
        assert!(w.busy);
    }
    #[test]
    fn switching_profile_resets_the_connection_form_scroll() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        assert!(!w.reset_connection_scroll);
        w.select_profile(Profile::default());
        assert!(w.reset_connection_scroll);
    }
    #[test]
    fn keyboard_navigation_never_applies_a_pending_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        let ctx = egui::Context::default();
        // Proto-1: Cmd+2 opens Search in the sidebar; Entry stays the main pane.
        key(&ctx, &mut w, egui::Key::Num2, egui::Modifiers::COMMAND);
        assert_eq!(w.sidebar.mode, sidebar_view::SidebarMode::Search);
        assert_eq!(w.tab, 0);
        // Cmd+4 must not switch to an LDIF tab (LDIF is a modal now).
        key(&ctx, &mut w, egui::Key::Num4, egui::Modifiers::COMMAND);
        assert_eq!(w.tab, 0);
        assert!(!w.ldif_modal_open);
        w.pending.push(Change::Delete("cn=Test".into()));
        w.preview = true;
        w.connected = true;
        key(&ctx, &mut w, egui::Key::Enter, egui::Modifiers::COMMAND);
        assert!(!w.busy);
        assert!(!w.destructive_confirmed);
        assert!(w.worker.receiver.try_recv().is_err());
        w.preview = false;
        let token = Arc::new(AtomicBool::new(false));
        w.active_page = Some((Key::Search, token.clone()));
        key(&ctx, &mut w, egui::Key::Escape, egui::Modifiers::NONE);
        assert!(token.load(Ordering::Acquire));
    }

    #[test]
    fn draft_stage_merges_same_dn_and_blocks_different_dn() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.selected = Some(Entry {
            dn: "uid=a,dc=example,dc=org".into(),
            attrs: [("cn".into(), vec![b"Alice".to_vec()])].into(),
        });
        assert!(w.stage_change(Change::Modify {
            dn: "uid=a,dc=example,dc=org".into(),
            changes: vec![AttributeChange::Replace(
                "description".into(),
                vec![b"one".to_vec()],
            )],
        }));
        assert_eq!(w.pending.len(), 1);
        assert!(w.stage_change(Change::Modify {
            dn: "uid=a,dc=example,dc=org".into(),
            changes: vec![AttributeChange::Replace(
                "sn".into(),
                vec![b"Example".to_vec()],
            )],
        }));
        match &w.pending[0] {
            Change::Modify { changes, .. } => {
                assert_eq!(changes.len(), 2);
                assert!(
                    changes
                        .iter()
                        .any(|c| Workspace::attr_change_name(c) == "description")
                );
                assert!(
                    changes
                        .iter()
                        .any(|c| Workspace::attr_change_name(c) == "sn")
                );
            }
            other => panic!("expected Modify, got other change for {}", other.dn()),
        }
        assert_eq!(
            w.expected.as_ref().map(|e| e.dn.as_str()),
            Some("uid=a,dc=example,dc=org")
        );
        assert!(!w.stage_change(Change::Modify {
            dn: "uid=b,dc=example,dc=org".into(),
            changes: vec![AttributeChange::Replace("cn".into(), vec![b"Bob".to_vec()],)],
        }));
        assert_eq!(w.pending.len(), 1);
        assert!(w.status.contains("Apply or discard"));
    }
    #[test]
    fn credential_values_are_hidden_in_inspection_and_modify_preview() {
        for name in CREDENTIAL_ATTRIBUTES
            .iter()
            .copied()
            .chain(["otherPASSWORD", "UnicodePwd;binary"])
        {
            assert_eq!(
                attribute_display(name, b"must-not-display"),
                "[credential value hidden]"
            );
        }
        assert_eq!(attribute_display("cn", b"Visible"), "Visible");
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        assert!(!w.include_credentials);
        w.include_credentials = true;
        w.clear_data();
        assert!(!w.include_credentials);
    }
    #[test]
    fn tree_navigation_skips_sentinels_and_finds_parent_without_fetching() {
        let rows = vec![
            TreeRow {
                expandable: true,
                depth: 0,
                kind: TreeKind::Node("dc=test".into(), None),
                source: None,
                icon: icons::Icon::Other,
            },
            TreeRow {
                expandable: true,
                depth: 1,
                kind: TreeKind::Node("ou=A,dc=test".into(), None),
                source: None,
                icon: icons::Icon::Other,
            },
            TreeRow {
                expandable: true,
                depth: 1,
                kind: TreeKind::More("dc=test".into()),
                source: None,
                icon: icons::Icon::Other,
            },
            TreeRow {
                expandable: true,
                depth: 1,
                kind: TreeKind::Node("ou=B,dc=test".into(), None),
                source: None,
                icon: icons::Icon::Other,
            },
        ];
        assert_eq!(tree_neighbor(&rows, 1, egui::Key::ArrowDown), Some(3));
        assert_eq!(tree_neighbor(&rows, 3, egui::Key::ArrowUp), Some(1));
        assert_eq!(tree_neighbor(&rows, 3, egui::Key::ArrowLeft), Some(0));
        assert_eq!(tree_neighbor(&rows, 0, egui::Key::ArrowUp), None);
    }
    #[test]
    fn credential_export_is_explicit_and_resets_buffer_and_connection_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        let entry = Entry {
            dn: "cn=Example,dc=test".into(),
            attrs: [
                ("cn".into(), vec![b"Example".to_vec()]),
                ("unicodePwd;binary".into(), vec![b"private sample".to_vec()]),
            ]
            .into(),
        };
        assert!(!w.include_credentials);
        assert!(
            !w.export_entries(std::slice::from_ref(&entry))
                .contains("private sample")
        );
        w.set_credential_export(true);
        w.transfer = w.export_entries(std::slice::from_ref(&entry));
        assert!(w.transfer.contains("private sample"));
        assert!(w.transfer.contains("WARNING"));
        w.set_credential_export(false);
        assert!(w.transfer.is_empty());
        assert!(!w.include_credentials);
        w.set_credential_export(true);
        w.transfer = w.export_entries(&[entry]);
        w.accept_response(0, Response::Disconnected);
        assert!(!w.include_credentials && w.transfer.is_empty());
        assert!(
            w.logs
                .iter()
                .all(|entry| !entry.message.contains("private sample"))
        );
    }
    fn rendered_text(shape: &egui::epaint::Shape, output: &mut String) {
        match shape {
            egui::epaint::Shape::Text(text) => output.push_str(text.galley.text()),
            egui::epaint::Shape::Vec(shapes) => {
                for shape in shapes {
                    rendered_text(shape, output);
                }
            }
            _ => {}
        }
    }
    #[test]
    fn inspection_and_write_preview_never_render_credential_values() {
        for name in CREDENTIAL_ATTRIBUTES.iter().copied().chain([
            "CustomPASSWORD",
            "UnicodePwd;binary",
            "CustomSECRET;binary",
        ]) {
            assert_eq!(
                attribute_display(name, b"private sample"),
                "[credential value hidden]"
            );
            let ctx = egui::Context::default();
            let dir = tempfile::tempdir().unwrap();
            let mut w = workspace(dir.path().join("profiles.json"));
            let entry = Entry {
                dn: "cn=Example,dc=test".into(),
                attrs: [(name.into(), vec![b"private sample".to_vec()])].into(),
            };
            w.selected = Some(entry.clone());
            w.expected = Some(entry);
            w.pending = vec![Change::Modify {
                dn: "cn=Example,dc=test".into(),
                changes: vec![AttributeChange::Replace(
                    name.into(),
                    vec![b"private sample".to_vec()],
                )],
            }];
            w.preview = true;
            // Settle the real widgets; inspect paint text and clipboard commands, not only the helper.
            for _ in 0..2 {
                let mut frame = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(1200.0, 900.0),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        egui::CentralPanel::default().show(ui, |ui| w.entry_view(ui));
                        w.preview_window(&ctx);
                    },
                );
                let mut text = String::new();
                for clipped in &frame.shapes {
                    rendered_text(&clipped.shape, &mut text);
                }
                assert!(
                    !text.contains("private sample"),
                    "credential rendered for {name}"
                );
                assert!(text.contains("[credential value hidden]"));
                assert!(
                    !format!("{:?}", frame.platform_output.commands).contains("private sample")
                );
                frame.textures_delta.clear();
            }
            assert!(
                w.logs
                    .iter()
                    .all(|entry| !entry.message.contains("private sample"))
            );
            assert!(w.worker.receiver.try_recv().is_err());
        }
        assert_eq!(attribute_display("cn", b"Example"), "Example");
    }
    #[test]
    fn import_preview_does_not_dispatch_writes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connected = true;
        w.transfer = "dn: cn=Test,dc=example\ncn: Test\nobjectClass: person\nsn: Test\n".into();
        w.stage_import();
        assert!(w.preview);
        assert_eq!(w.pending.len(), 1);
        assert!(!w.busy);
        assert!(w.worker.receiver.try_recv().is_err());
    }
    #[test]
    fn failure_preserves_draft_and_stale_result_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.generation = 2;
        w.transfer = "dn: cn=Test,dc=example\ncn: Test\n".into();
        w.stage_import();
        w.busy = true;
        w.accept_response(2, Response::Error("write denied".into()));
        assert!(w.preview);
        assert_eq!(w.pending.len(), 1);
        assert!(!w.busy);
        w.accept_response(
            1,
            Response::Connected(vec!["dc=stale".into()], Default::default()),
        );
        assert!(!w.connected);
        assert!(w.roots.is_empty());
    }
    #[test]
    fn corrupt_profile_file_cannot_be_overwritten_by_ui() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        std::fs::write(&path, "invalid").unwrap();
        let w = workspace(path.clone());
        assert!(w.path.is_none());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "invalid");
    }
    #[test]
    fn disconnect_clears_directory_data() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connected = true;
        w.roots.push("dc=example".into());
        w.transfer = "directory data".into();

        w.pending.push(Change::Delete("cn=Test".into()));
        w.accept_response(0, Response::Disconnected);
        assert!(!w.connected);
        assert!(
            w.roots.is_empty()
                && w.pages.usage() == (0, 0)
                && w.transfer.is_empty()
                && w.pending.is_empty()
        );
    }
    #[test]
    fn destructive_import_requires_fresh_explicit_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connected = true;
        w.transfer = "dn: cn=Test,dc=example\nchangetype: delete\n".into();
        w.destructive_confirmed = true;
        w.stage_import();
        assert!(!w.destructive_confirmed);
        w.send(Request::Apply {
            changes: w.pending.clone(),
            expected: None,
            expected_entries: vec![],
            policy: w.profile.request_policy,
        });
        assert!(!w.busy);
        assert!(w.status.contains("Explicitly confirm"));
        assert!(w.worker.receiver.try_recv().is_err());
        w.destructive_confirmed = true;
        w.stage_import();
        assert!(!w.destructive_confirmed);
    }
    #[test]
    fn unavailable_credential_service_disables_saving_and_explains_session_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.remember = true;
        w.accept_response(
            0,
            Response::CredentialStatus(Err(crate::profiles::CREDENTIALS_UNAVAILABLE.into())),
        );
        assert!(!w.remember);
        assert!(w.credential_storage.is_err());
        assert!(w.status.contains("Credentials cannot be saved"));
        assert!(w.status.contains("no plaintext fallback"));
        assert!(!w.connected);
        assert!(w.path.is_some());
    }
    fn fixture_page(offset: u32) -> crate::paging::Page {
        crate::paging::Page {
            entries: (offset..offset + 500)
                .map(|n| Entry {
                    dn: format!("cn=Person{n},dc=scale"),
                    attrs: Default::default(),
                })
                .collect(),
            next: None,
            offset,
            total: Some(1_000_000),
            mode: Mode::Vlv,
            warning: None,
        }
    }
    fn fixture_query() -> Query {
        Query {
            base: "dc=scale".into(),
            scope: 2,
            filter: "(objectClass=*)".into(),
            attrs: vec![],
            sort: "cn".into(),
            ordering_rule: String::new(),
            policy: Default::default(),
        }
    }
    #[test]
    fn virtual_scroll_renders_only_visible_search_and_tree_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.roots = vec!["dc=scale".into()];
        for offset in (1..=4000).step_by(500) {
            w.pages.insert(
                Key::Search,
                fixture_query(),
                500,
                fixture_page(offset),
                false,
            );
            w.pages.insert(
                Key::Children("dc=scale".into()),
                fixture_query(),
                500,
                fixture_page(offset),
                false,
            );
        }
        let ctx = egui::Context::default();
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 900.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::Panel::left("tree-test")
                    .default_size(300.0)
                    .show(ui, |ui| w.proto1_sidebar(ui));
                egui::CentralPanel::default().show(ui, |ui| w.search_view(ui));
            },
        );
        output.textures_delta.clear();
        assert!(
            w.rendered_rows.0 > 0 && w.rendered_rows.0 < 100,
            "search rendered {} rows",
            w.rendered_rows.0
        );
        assert!(
            w.rendered_rows.1 > 0 && w.rendered_rows.1 < 100,
            "tree rendered {} rows",
            w.rendered_rows.1
        );
        assert_eq!(w.pages.entries(&Key::Search).len(), 4000);
    }
    #[test]
    fn cancelling_search_invalidates_cursor_and_discards_late_page() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.generation = 7;
        let token = Arc::new(AtomicBool::new(false));
        w.active_page = Some((Key::Search, token.clone()));
        w.busy = true;
        w.cancel_page();
        assert!(token.load(Ordering::Acquire));
        assert!(!w.busy);
        w.accept_response(
            7,
            Response::Page(
                Key::Search,
                fixture_query(),
                500,
                Box::new(fixture_page(1)),
                true,
            ),
        );
        assert!(!w.pages.contains(&Key::Search));
        assert!(w.status.contains("cancelled"));
    }
    #[test]
    fn repeated_tree_dns_do_not_expand_exponentially() {
        let mut cache = PageCache::default();
        let mut page = fixture_page(1);
        for entry in &mut page.entries {
            entry.dn = "dc=scale".into();
        }
        cache.insert(
            Key::Children("dc=scale".into()),
            fixture_query(),
            500,
            page,
            false,
        );
        assert_eq!(tree_rows(&["dc=scale".into()], &cache).len(), 501);
    }
    #[test]
    fn page_failure_closes_continuation_but_preserves_bounded_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        let mut page = fixture_page(1);
        page.next = Some(Cursor {
            connection: uuid::Uuid::nil(),
            query: fixture_query(),
            mode: Mode::Forward,
            cookie: vec![1],
            offset: 501,
            total: None,
        });
        w.pages
            .insert(Key::Search, fixture_query(), 500, page, true);
        w.active_page = Some((Key::Search, Arc::new(AtomicBool::new(false))));
        w.busy = true;
        w.accept_response(
            0,
            Response::Error("Server administrative limit reached".into()),
        );
        let cached = w.pages.get(&Key::Search).unwrap();
        assert!(cached.next.is_none());
        assert!(
            cached
                .warning
                .as_ref()
                .unwrap()
                .contains("Continuation closed")
        );
        assert_eq!(w.pages.entries(&Key::Search).len(), 500);
    }
    fn wait_for_worker(w: &mut Workspace) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while w.busy && std::time::Instant::now() < deadline {
            w.poll();
            if w.busy {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
        assert!(!w.busy, "worker did not complete in time");
    }
    #[test]
    fn connect_collapses_connection_details_for_directory_height() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connection_details_open = true;
        w.connection_popover_open = true;
        w.accept_response(
            0,
            Response::Connected(vec!["dc=example,dc=org".into()], Default::default()),
        );
        assert!(w.connected);
        assert!(
            !w.connection_details_open,
            "connecting must collapse connection details so the Directory tree can use the sidebar"
        );
        assert!(
            !w.connection_popover_open,
            "successful connect must close the Connection modal back to the top-bar pill"
        );
    }
    #[test]
    fn saved_password_indicator_forget_delete_and_connected_save_profile() {
        crate::profiles::credential_status().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let profile = Profile {
            name: "myldap".into(),
            endpoint: "ldaps://directory.example.org:636".into(),
            base_dn: "dc=example,dc=org".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            ca_bundle: String::new(),
            password_saved: true,
            ..Profile::default()
        };
        crate::profiles::credential(&profile)
            .unwrap()
            .set_password("synthetic-keychain-secret")
            .unwrap();
        crate::profiles::save_with_theme(&path, std::slice::from_ref(&profile), Some("dark"))
            .unwrap();
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), Some(path.clone()), None, false);
        assert_eq!(w.appearance, egui::ThemePreference::Dark);
        assert!(w.profile.password_saved);
        assert!(w.remember);
        // Render profile_form when disconnected: saved-password indicator and Forget button must render.
        let mut painted = String::new();
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w.profile_form(ui));
                },
            );
            painted.clear();
            for s in &out.shapes {
                rendered_text(&s.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        assert!(painted.contains("Password saved in keychain"));
        assert!(painted.contains("Forget saved password"));
        assert!(painted.contains("Password (saved password will be used)"));
        assert!(painted.contains("Delete"));
        // While connected with settings collapsed, Save profile stays reachable; the
        // directory sidebar is rendered independently from this connection popover.
        w.connected = true;
        w.connection_details_open = false;
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w.profile_form(ui));
                },
            );
            painted.clear();
            for s in &out.shapes {
                rendered_text(&s.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        assert!(
            painted.contains("Save"),
            "Save must remain visible while connected"
        );
        assert!(
            painted.contains("TLS verified")
                || painted.contains("Hostname check skipped")
                || painted.contains("hostname not checked")
                || painted.contains("Connected"),
            "connected modal must show TLS status via security_lock"
        );
        assert!(
            painted.contains("Disconnect"),
            "connected modal must offer Disconnect"
        );
        assert!(!painted.contains("Directory"));
        assert!(
            !painted.contains("Connection refused"),
            "full connection form heading path must stay collapsed while connected"
        );
        w.connected = false;
        w.connection_details_open = false;
        // Forget saved password deletes the keychain entry and clears password_saved on disk.
        w.forget_password();
        wait_for_worker(&mut w);
        assert!(!w.profile.password_saved);
        assert!(!w.remember);
        assert_eq!(w.status, "Saved password removed from OS keychain");
        assert!(
            crate::profiles::saved_password(&w.profile)
                .unwrap_err()
                .contains("No saved password available")
        );
        assert!(!crate::profiles::load(&path).unwrap()[0].password_saved);
        // Re-save a keychain password and test Delete profile with keychain removal.
        crate::profiles::credential(&w.profile)
            .unwrap()
            .set_password("second-secret")
            .unwrap();
        w.profile.password_saved = true;
        w.delete_profile(true);
        wait_for_worker(&mut w);
        assert!(w.profiles.is_empty());
        assert!(crate::profiles::load(&path).unwrap().is_empty());
        assert!(crate::profiles::saved_password(&profile).is_err());
    }
    #[test]
    fn existing_keychain_entry_without_flag_sets_saved_indicator_on_load_and_connect() {
        crate::profiles::credential_status().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        // Profile on disk has password_saved = false (simulating pre-alpha.3 profiles.json),
        // while the OS keychain already holds a password for this profile.
        let profile = Profile {
            name: "existing-keychain".into(),
            endpoint: "ldaps://directory.example.org:636".into(),
            base_dn: "dc=example,dc=org".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            ca_bundle: String::new(),
            password_saved: false,
            ..Profile::default()
        };
        let entry = crate::profiles::credential(&profile).unwrap();
        entry.set_password("existing-secret").unwrap();
        crate::profiles::save(&path, std::slice::from_ref(&profile)).unwrap();

        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), Some(path.clone()), None, false);
        assert!(
            w.profile.password_saved,
            "existing keychain entry must set password_saved on profile load"
        );
        assert!(w.remember);
        assert!(crate::profiles::load(&path).unwrap()[0].password_saved);

        let mut painted = String::new();
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w.profile_form(ui));
                },
            );
            painted.clear();
            for s in &out.shapes {
                rendered_text(&s.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        assert!(painted.contains("Password saved in keychain"));
        assert!(painted.contains("Forget saved password"));

        // Also verify blank-password connect when password_saved and remember start false in memory.
        w.profile.password_saved = false;
        w.profiles[0].password_saved = false;
        w.remember = false;
        w.password.clear();
        w.connecting_saves_or_uses_keychain =
            !w.profile.bind_dn.is_empty() && (w.remember || w.password.is_empty());
        w.busy = true;
        w.accept_response(
            0,
            Response::Connected(vec!["dc=example,dc=org".into()], Default::default()),
        );
        assert!(w.profile.password_saved);
        assert!(w.remember);
        assert!(crate::profiles::load(&path).unwrap()[0].password_saved);

        // Locked/denied keychain entry on load reports saved but unavailable with a clear message.
        let mock: &keyring::mock::Cred = entry.as_any().downcast_ref().unwrap();
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        let mut locked_profile = profile.clone();
        locked_profile.password_saved = false;
        crate::profiles::save(&path, std::slice::from_ref(&locked_profile)).unwrap();
        let mut w_locked = Workspace::from_path(ctx.clone(), Some(path.clone()), None, false);
        assert!(w_locked.profile.password_saved);
        assert!(w_locked.status.contains("locked or access was denied"));
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w_locked.profile_form(ui));
                },
            );
            painted.clear();
            for s in &out.shapes {
                rendered_text(&s.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        assert!(
            painted.contains("Password saved in keychain (unavailable: locked or access denied)")
        );
        assert!(painted.contains("Forget saved password"));
        let _ = crate::profiles::delete_saved_password(&profile);
    }
    #[test]
    fn edited_endpoint_or_bind_dn_still_forgets_and_deletes_saved_profile_credential() {
        crate::profiles::credential_status().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let saved = Profile {
            name: "prod".into(),
            endpoint: "ldaps://prod.example.org:636".into(),
            base_dn: "dc=example,dc=org".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            ca_bundle: String::new(),
            password_saved: true,
            ..Profile::default()
        };
        crate::profiles::credential(&saved)
            .unwrap()
            .set_password("prod-secret")
            .unwrap();
        crate::profiles::save(&path, std::slice::from_ref(&saved)).unwrap();

        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), Some(path.clone()), None, false);
        // Edit endpoint and bind_dn in the form WITHOUT clicking Save profile.
        w.profile.endpoint = "ldaps://edited.example.org:636".into();
        w.profile.bind_dn = "uid=bob,dc=example,dc=org".into();
        let edited_copy = w.profile.clone();
        crate::profiles::credential(&edited_copy)
            .unwrap()
            .set_password("other-secret")
            .unwrap();

        // Forget must still remain visible in the UI and target the SAVED profile's key.
        let mut painted = String::new();
        for _ in 0..2 {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 700.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| w.profile_form(ui));
                },
            );
            painted.clear();
            for s in &out.shapes {
                rendered_text(&s.shape, &mut painted);
            }
            out.textures_delta.clear();
        }
        assert!(painted.contains("Forget saved password"));

        w.forget_password();
        wait_for_worker(&mut w);
        assert_eq!(w.status, "Saved password removed from OS keychain");
        // A later blank-password connect on the original saved profile must NOT still find prod-secret.
        let mut unflagged_saved = saved.clone();
        unflagged_saved.password_saved = false;
        assert_eq!(
            crate::profiles::saved_password(&unflagged_saved).unwrap_err(),
            "No saved password available; enter one to connect"
        );
        // Unrelated credential under edited_copy was not touched.
        assert_eq!(
            crate::profiles::saved_password(&edited_copy).unwrap(),
            "other-secret"
        );
        // Forgetting again when the entry is already absent reports "Nothing to forget".
        w.forget_password();
        wait_for_worker(&mut w);
        assert!(w.status.contains("Nothing to forget"));

        // Re-save prod-secret on the saved profile, keep edited form values, and test Delete profile.
        crate::profiles::credential(&saved)
            .unwrap()
            .set_password("prod-secret-2")
            .unwrap();
        w.profiles[0].password_saved = true;
        w.delete_profile(true);
        wait_for_worker(&mut w);
        assert!(w.profiles.is_empty());
        assert!(crate::profiles::saved_password(&unflagged_saved).is_err());
        let _ = crate::profiles::delete_saved_password(&edited_copy);
    }
    #[test]
    fn keychain_delete_failure_surfaces_error_and_preserves_saved_state() {
        crate::profiles::credential_status().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let saved = Profile {
            name: "locked-delete".into(),
            endpoint: "ldaps://locked.example.org:636".into(),
            base_dn: "dc=example,dc=org".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            ca_bundle: String::new(),
            password_saved: true,
            ..Profile::default()
        };
        let entry = crate::profiles::credential(&saved).unwrap();
        entry.set_password("cannot-delete-yet").unwrap();
        crate::profiles::save(&path, std::slice::from_ref(&saved)).unwrap();

        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx, Some(path.clone()), None, false);

        // Inject a failure on delete_credential during Forget password.
        let mock: &keyring::mock::Cred = entry.as_any().downcast_ref().unwrap();
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        w.forget_password();
        wait_for_worker(&mut w);
        assert!(
            w.status
                .contains("Could not remove the saved password from the OS keychain"),
            "status was: {}",
            w.status
        );
        assert!(w.profile.password_saved);
        assert!(w.profiles[0].password_saved);
        assert!(crate::profiles::load(&path).unwrap()[0].password_saved);

        // Inject a failure on delete_credential during Delete profile.
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        w.delete_profile(true);
        wait_for_worker(&mut w);
        assert!(
            w.status
                .contains("Could not remove the saved password from the OS keychain")
        );
        assert_eq!(w.profiles.len(), 1);
        assert_eq!(crate::profiles::load(&path).unwrap().len(), 1);

        // Once the error clears, Forget succeeds and removes the secret.
        w.forget_password();
        wait_for_worker(&mut w);
        assert!(!w.profile.password_saved);
        assert!(crate::profiles::saved_password(&saved).is_err());
    }
    #[test]
    fn search_defaults_base_dn_applies_quick_search_and_reports_end_of_results() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        assert_eq!(w.scope, 2, "search scope must default to Subtree");
        // Connected with no discovered roots and empty base DN: run_search refuses cleanly without dispatching.
        w.accept_response(
            w.generation,
            Response::Connected(vec![], Default::default()),
        );
        assert!(w.base.is_empty());
        w.run_search();
        assert!(!w.busy);
        assert!(w.status.contains("choose a search base DN"));
        // Connected with a discovered naming context populates base DN automatically when blank.
        w.accept_response(
            w.generation,
            Response::Connected(vec!["dc=example,dc=org".into()], Default::default()),
        );
        assert_eq!(w.base, "dc=example,dc=org");
        // Typing in quick_search and calling run_search applies smart_filter automatically.
        w.quick_search = "alice".into();
        w.run_search();
        assert_eq!(
            w.filter, "(|(uid=alice*)(cn=alice*)(mail=alice*))",
            "run_search must apply quick_search when filter is still default"
        );
        assert!(w.busy);
        // Final page (next = None) reports End of results.
        w.busy = false;
        w.accept_response(
            w.generation,
            Response::Page(
                Key::Search,
                fixture_query(),
                500,
                Box::new(fixture_page(1)),
                true,
            ),
        );
        assert!(
            w.status.starts_with("End of results · 500 rows"),
            "unexpected final page status: {}",
            w.status
        );
    }
    #[test]
    fn quick_search_preserves_hand_edited_filter_until_use_smart_filter() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.accept_response(
            w.generation,
            Response::Connected(vec!["dc=example,dc=org".into()], Default::default()),
        );
        // When filter is still default or matches the last generated filter, typing in quick_search updates it.
        w.quick_search = "al".into();
        w.sync_quick_search_filter();
        assert_eq!(w.filter, "(|(uid=al)(cn=al)(mail=al))");
        w.quick_search = "alice".into();
        w.sync_quick_search_filter();
        assert_eq!(w.filter, "(|(uid=alice*)(cn=alice*)(mail=alice*))");

        // User hand-edits the LDAP filter field.
        w.filter = "(&(objectClass=person)(uid=alice))".into();
        // Subsequent keystrokes in quick_search or running search must NOT overwrite the hand-edited filter.
        w.quick_search = "bob".into();
        w.sync_quick_search_filter();
        assert_eq!(
            w.filter, "(&(objectClass=person)(uid=alice))",
            "hand-edited LDAP filter must not be overwritten by quick_search keystrokes"
        );
        w.run_search();
        assert_eq!(
            w.filter, "(&(objectClass=person)(uid=alice))",
            "run_search must preserve hand-edited LDAP filter"
        );
        w.busy = false;

        // Explicitly clicking "Use smart filter" replaces the filter and re-couples quick_search.
        assert!(w.apply_quick_search_filter());
        assert_eq!(w.filter, "(|(uid=bob*)(cn=bob*)(mail=bob*))");
        w.quick_search = "carol".into();
        w.sync_quick_search_filter();
        assert_eq!(w.filter, "(|(uid=carol*)(cn=carol*)(mail=carol*))");
    }
    #[test]
    fn ldif_file_load_and_save_report_specific_errors_and_create_0600_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.transfer = "dn: cn=Alice,dc=example\ncn: Alice\n".into();
        // Empty path
        w.file.clear();
        w.load_ldif_file();
        assert!(w.status.contains("enter a file path"));
        w.save_ldif_file();
        assert!(w.status.contains("enter a file path"));
        // Missing file on load
        w.file = dir.path().join("missing.ldif").to_str().unwrap().into();
        w.load_ldif_file();
        assert!(w.status.contains("file not found"));
        // Directory path on load
        w.file = dir.path().to_str().unwrap().into();
        w.load_ldif_file();
        assert!(w.status.contains("path is a directory"));
        // Missing parent directory on save
        w.file = dir
            .path()
            .join("no-such-folder")
            .join("out.ldif")
            .to_str()
            .unwrap()
            .into();
        w.save_ldif_file();
        assert!(w.status.contains("parent folder does not exist"));
        // Save new file succeeds and sets 0600 on Unix; second save refuses to overwrite.
        let target = dir.path().join("exported.ldif");
        w.file = target.to_str().unwrap().into();
        w.save_ldif_file();
        assert_eq!(w.status, "LDIF saved to new file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        w.save_ldif_file();
        assert!(w.status.contains("file already exists"));
        // Load saved file back into transfer draft.
        w.transfer.clear();
        w.load_ldif_file();
        assert!(w.transfer.contains("cn: Alice"));
        assert_eq!(w.status, "LDIF file loaded into draft");
    }
    #[test]
    fn ldap_code_descriptions_cover_common_rfc4511_errors() {
        for (rc, expected) in [
            (32, "noSuchObject"),
            (34, "invalidDNSyntax"),
            (49, "invalidCredentials"),
            (50, "insufficientAccessRights"),
            (53, "unwillingToPerform"),
            (65, "objectClassViolation"),
            (68, "entryAlreadyExists"),
        ] {
            assert!(
                crate::directory::ldap_code_description(rc).contains(expected),
                "rc {rc} missing {expected}"
            );
        }
    }

    #[test]
    fn update_pill_state_machine_keeps_available_and_ready_visible() {
        let available = crate::updater::State::Available {
            version: "1.2.3".into(),
            archive_url: String::new(),
            sums_url: String::new(),
            asset_name: String::new(),
        };
        let ready = crate::updater::State::Ready {
            version: "1.2.3".into(),
            update: crate::updater::StagedUpdate::for_test(),
        };
        let downloading = crate::updater::State::Downloading {
            version: "1.2.3".into(),
        };
        assert!(update_pill_visible(true, &available, false, true));
        assert!(update_pill_visible(true, &ready, false, true));
        assert!(update_pill_visible(true, &downloading, false, true));
        // CheckNow during Downloading must keep a consistent progressive pill (not hide / not Checking).
        assert!(update_pill_visible(true, &downloading, true, false));
        assert!(!update_pill_dismissible(&available));
        assert!(!update_pill_dismissible(&ready));
        assert!(!update_pill_dismissible(&downloading));
        assert!(!matches!(
            &downloading,
            crate::updater::State::Checking | crate::updater::State::Current
        ));
        assert!(update_pill_dismissible(&crate::updater::State::Current));
        assert!(update_pill_dismissible(&crate::updater::State::Failed(
            "boom".into()
        )));
        assert!(update_pill_dismissible(&crate::updater::State::Checking));
        assert!(!update_pill_visible(
            true,
            &crate::updater::State::Current,
            false,
            false
        ));
        assert!(update_pill_visible(
            true,
            &crate::updater::State::Current,
            true,
            false
        ));
        assert!(!update_pill_visible(
            true,
            &crate::updater::State::Current,
            true,
            true
        ));
        assert!(!update_pill_visible(
            true,
            &crate::updater::State::Failed("x".into()),
            true,
            true
        ));
        assert!(update_pill_visible(
            false,
            &crate::updater::State::Current,
            true,
            false
        ));
        assert!(!update_pill_visible(
            false,
            &crate::updater::State::Current,
            true,
            true
        ));
    }

    #[test]
    fn discard_draft_requires_two_steps_before_clearing() {
        assert_eq!(
            apply_discard_draft(false, 3, DiscardClick::Discard),
            (true, false)
        );
        assert_eq!(
            apply_discard_draft(true, 3, DiscardClick::Confirm),
            (false, true)
        );
        assert_eq!(
            apply_discard_draft(true, 3, DiscardClick::Keep),
            (false, false)
        );
        assert_eq!(
            apply_discard_draft(false, 3, DiscardClick::Confirm),
            (false, false)
        );
        assert_eq!(
            apply_discard_draft(false, 0, DiscardClick::Discard),
            (false, false)
        );
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        workspace.pending = vec![crate::ldif::Change::Delete("cn=a,dc=x".into())];
        assert!(!workspace.discard_draft_armed);
        let (armed, clear) = apply_discard_draft(
            workspace.discard_draft_armed,
            workspace.pending.len(),
            DiscardClick::Discard,
        );
        workspace.discard_draft_armed = armed;
        assert!(workspace.discard_draft_armed);
        assert!(!clear);
        assert_eq!(workspace.pending.len(), 1);
        let (armed, clear) = apply_discard_draft(
            workspace.discard_draft_armed,
            workspace.pending.len(),
            DiscardClick::Confirm,
        );
        workspace.discard_draft_armed = armed;
        if clear {
            workspace.pending.clear();
        }
        assert!(workspace.pending.is_empty());
        assert!(!workspace.discard_draft_armed);
    }

    #[test]
    fn status_severity_mapping_sets_icon_prefix_and_note_helpers() {
        assert_eq!(StatusSeverity::Info.prefix(), "");
        assert_eq!(StatusSeverity::Warning.prefix(), "Warning · ");
        assert_eq!(StatusSeverity::Error.prefix(), "Error · ");
        assert_eq!(StatusSeverity::Info.icon(), icons::Icon::Info);
        assert_eq!(StatusSeverity::Warning.icon(), icons::Icon::Warning);
        assert_eq!(StatusSeverity::Error.icon(), icons::Icon::Error);
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        workspace.note("ok".into());
        assert_eq!(workspace.status_severity, StatusSeverity::Info);
        assert_eq!(workspace.status, "ok");
        workspace.warn("careful".into());
        assert_eq!(workspace.status_severity, StatusSeverity::Warning);
        assert_eq!(workspace.status, "careful");
        workspace.fail("broke".into());
        assert_eq!(workspace.status_severity, StatusSeverity::Error);
        assert_eq!(workspace.status, "broke");
    }

    #[test]
    fn request_update_check_is_reachable_from_about_result_path() {
        // Cross-platform About trigger must call request_update_check (fixes Linux/Windows dead_code).
        let mut workspace = Workspace::from_path(egui::Context::default(), None, None, false);
        assert!(!workspace.update_feedback);
        workspace.request_update_check();
        assert!(workspace.update_feedback);
        assert!(!workspace.update_pill_dismissed);
        assert!(!workspace.updater.enabled());
    }

    #[test]
    fn batch_ops_stage_delete_plan_into_preview_with_expected_entries() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx, None, None, false);
        w.connected = true;
        let mut a = Entry {
            dn: "cn=a,dc=example".into(),
            ..Default::default()
        };
        a.attrs.insert("cn".into(), vec![b"a".to_vec()]);
        let mut b = Entry {
            dn: "cn=b,dc=example".into(),
            ..Default::default()
        };
        b.attrs.insert("cn".into(), vec![b"b".to_vec()]);
        let mut page = fixture_page(1);
        page.entries = vec![a, b];
        page.mode = Mode::Forward;
        page.total = None;
        page.offset = 1;
        let mut query = fixture_query();
        query.attrs = vec!["cn".into()];
        w.pages.insert(Key::Search, query, 100, page, true);
        w.open_batch_modal();
        let mut state = w.batch_modal.take().expect("batch modal");
        assert!(state.plan.as_ref().is_some_and(|p| p.len() == 2));
        let plan = state.plan.take().unwrap();
        w.expected_entries = plan
            .items
            .iter()
            .filter_map(|i| i.expected.clone())
            .collect();
        w.pending = plan.items.into_iter().map(|i| i.change).collect();
        w.preview = true;
        assert_eq!(w.pending.len(), 2);
        assert_eq!(w.expected_entries.len(), 2);
        assert!(w.preview);
        assert!(matches!(w.pending[0], Change::Delete(_)));
    }

    #[test]
    fn profile_json_export_import_ui_keeps_zero_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let profile = Profile {
            password_saved: true,
            saved_searches: vec![crate::model::SavedSearch {
                name: "q".into(),
                base: "dc=example".into(),
                filter: "(uid=*)".into(),
                attrs: "cn".into(),
                scope: 2,
                policy: Default::default(),
            }],
            ..Profile::default()
        };
        crate::profiles::save(&path, std::slice::from_ref(&profile)).unwrap();
        let mut w = workspace(path);
        assert!(!w.profiles.is_empty());
        w.profiles[0].password_saved = true;
        w.open_profile_export();
        let state = w.profile_io_modal.as_ref().unwrap();
        assert!(state.text.contains("dirlark.settings"));
        assert!(state.text.contains("\"preferences\""));
        assert!(!state.text.to_ascii_lowercase().contains("\"password\":"));
        assert!(
            state.text.contains("\"password_saved\": false")
                || state.text.contains("\"password_saved\":false")
        );
        let imported = crate::profiles::import_settings_json(&state.text).unwrap();
        assert!(imported.passwords_omitted);
        assert!(imported.preferences.is_some());
        assert!(!imported.profiles[0].password_saved);
        assert_eq!(imported.profiles[0].saved_searches.len(), 1);
    }

    #[test]
    fn ldif_validate_and_format_surface_diagnostics() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.transfer = "dn: cn=broken\nchangetype: add\n".into();
        w.validate_transfer_ldif();
        assert!(!w.ldif_diagnostics.is_empty());
        assert!(
            w.ldif_diagnostics
                .iter()
                .any(|d| d.severity == crate::ldif_validate::Severity::Error)
        );
        w.transfer = "dn: cn=ok,dc=example\nchangetype: add\nobjectClass: top\ncn: ok\n".into();
        w.format_transfer_ldif();
        assert!(w.transfer.contains("version: 1"));
        assert!(w.transfer.contains("changetype: add"));
        assert!(
            w.ldif_diagnostics
                .iter()
                .any(|d| d.severity == crate::ldif_validate::Severity::Info)
        );
    }

    #[test]
    fn dsml_import_stages_preview_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connected = true;
        w.transfer = r#"<?xml version="1.0"?>
<batchRequest xmlns="urn:oasis:names:tc:DSML:2:0:core">
  <addRequest dn="cn=from-dsml,dc=example">
    <attr name="objectClass"><value>top</value></attr>
    <attr name="cn"><value>from-dsml</value></attr>
  </addRequest>
</batchRequest>"#
            .into();
        w.stage_dsml_import();
        assert!(w.preview);
        assert_eq!(w.pending.len(), 1);
        assert!(matches!(w.pending[0], Change::Add(_)));
        assert!(w.worker.receiver.try_recv().is_err());
    }

    #[test]
    fn request_policy_admin_controls_round_trip_on_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let mut profile = Profile::default();
        profile.request_policy.manage_dsa_it = true;
        profile.request_policy.tree_delete = true;
        profile.request_policy.subentries = true;
        crate::profiles::save(&path, std::slice::from_ref(&profile)).unwrap();
        let loaded = crate::profiles::load(&path).unwrap();
        assert!(loaded[0].request_policy.manage_dsa_it);
        assert!(loaded[0].request_policy.tree_delete);
        assert!(loaded[0].request_policy.subentries);
        assert_eq!(loaded[0].request_policy.admin_kinds().len(), 3);
    }

    #[test]
    fn multi_connection_tab_switch_preserves_parked_session() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, false);
        w.connected = true;
        w.profile.name = "Alpha".into();
        w.selected = Some(Entry {
            dn: "cn=alpha,dc=example".into(),
            ..Default::default()
        });
        w.pending = vec![Change::Delete("cn=alpha,dc=example".into())];
        let alpha_id = w.active_tab_id;
        w.open_new_connection_tab(&ctx);
        assert_eq!(w.connection_tabs.len(), 1);
        assert!(!w.connected);
        assert!(w.pending.is_empty());
        assert!(w.selected.is_none());
        assert_eq!(w.connection_tabs[0].id, alpha_id);
        assert!(w.connection_tabs[0].connected);
        assert_eq!(
            w.connection_tabs[0]
                .selected
                .as_ref()
                .map(|e| e.dn.as_str()),
            Some("cn=alpha,dc=example")
        );
        w.profile.name = "Beta".into();
        w.switch_to_parked_tab(0);
        assert!(w.connected);
        assert_eq!(w.profile.name, "Alpha");
        assert_eq!(
            w.selected.as_ref().map(|e| e.dn.as_str()),
            Some("cn=alpha,dc=example")
        );
        assert_eq!(w.pending.len(), 1);
        assert_eq!(w.connection_tabs.len(), 1);
        assert_eq!(w.connection_tabs[0].profile.name, "Beta");
    }

    #[test]
    fn entry_diff_masks_credentials_in_compare_text() {
        let left = {
            let mut e = Entry {
                dn: "cn=u,dc=example".into(),
                ..Default::default()
            };
            e.attrs
                .insert("userPassword".into(), vec![b"{SSHA}one".to_vec()]);
            e.attrs.insert("description".into(), vec![b"old".to_vec()]);
            e
        };
        let right = {
            let mut e = Entry {
                dn: "cn=u,dc=example".into(),
                ..Default::default()
            };
            e.attrs
                .insert("userPassword".into(), vec![b"{SSHA}two".to_vec()]);
            e.attrs.insert("description".into(), vec![b"new".to_vec()]);
            e
        };
        let diff = crate::diff::diff_entries(&left, &right, false);
        let text = crate::diff::format_entry_diff(&diff);
        assert!(text.contains(crate::diff::REDACTED));
        assert!(!text.contains("{SSHA}one"));
        assert!(!text.contains("{SSHA}two"));
        assert!(text.contains("M description:"));
    }

    #[test]
    fn review_new_tab_does_not_inherit_other_tab_exports_or_opt_in() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.profile.name = "Alpha".into();
        w.transfer = "dn: cn=Alpha,dc=example,dc=org\nuserPassword: synthetic-alpha-only\n".into();
        w.include_credentials = true;
        w.export_dialog = Some(saved_items::ExportDialog::new(
            "alpha-only-data".to_string(),
            "CSV",
            "alpha.csv",
            "CSV · test fixture",
        ));
        w.audit.push_search(
            "dc=alpha,dc=example,dc=org",
            "Subtree",
            "(cn=*)",
            1,
            crate::audit_log::LogOutcome::Ok,
        );
        w.open_new_connection_tab(&ctx);
        assert!(
            w.transfer.is_empty()
                && !w.include_credentials
                && w.export_dialog.is_none()
                && w.audit.search_len() == 0,
            "new tab inherited LDIF={}, credential opt-in={}, pending export={}, search audit count={}",
            !w.transfer.is_empty(),
            w.include_credentials,
            w.export_dialog.is_some(),
            w.audit.search_len()
        );
    }

    #[test]
    fn review_tab_restore_restores_export_and_audit_owner() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.profile.name = "Alpha".into();
        w.transfer = "alpha-only-data".into();
        w.audit.push_search(
            "dc=alpha,dc=example,dc=org",
            "Subtree",
            "(cn=*)",
            1,
            crate::audit_log::LogOutcome::Ok,
        );
        w.open_new_connection_tab(&ctx);
        w.profile.name = "Beta".into();
        w.transfer = "beta-only-data".into();
        w.audit.clear();
        w.audit.push_search(
            "dc=beta,dc=example,dc=org",
            "Subtree",
            "(cn=*)",
            1,
            crate::audit_log::LogOutcome::Ok,
        );
        w.switch_to_parked_tab(0);
        assert_eq!(w.profile.name, "Alpha");
        let audit = w.audit.format_plain();
        assert!(
            w.transfer == "alpha-only-data"
                && audit.contains("dc=alpha")
                && !audit.contains("dc=beta"),
            "Alpha restored with transfer={} and audit={audit}",
            w.transfer
        );
    }

    #[test]
    fn review_new_tab_clears_other_connection_certificate_viewer() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.certificate_viewer = certificate_view::Viewer::from_der(&[0x30, 0x00]);
        assert!(w.certificate_viewer.is_some());
        w.open_new_connection_tab(&ctx);
        assert!(
            w.certificate_viewer.is_none(),
            "standalone server-certificate viewer survived into the new tab"
        );
    }

    fn batch_frame(
        ctx: &egui::Context,
        w: &mut Workspace,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 1200.0),
                )),
                events,
                ..Default::default()
            },
            |_ui| w.batch_modal_window(ctx),
        );
        output.textures_delta.clear();
        output
    }

    fn review_label_pos(shape: &egui::epaint::Shape, label: &str) -> Option<egui::Pos2> {
        match shape {
            egui::epaint::Shape::Text(t) if t.galley.text() == label => {
                Some(t.pos + egui::vec2(5.0, 5.0))
            }
            egui::epaint::Shape::Vec(shapes) => shapes
                .iter()
                .find_map(|shape| review_label_pos(shape, label)),
            _ => None,
        }
    }

    #[test]
    fn review_modify_mode_cannot_stage_the_previous_delete_plan() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.connected = true;
        let entry = Entry {
            dn: "cn=Target,dc=example,dc=org".into(),
            attrs: [("cn".into(), vec![b"Target".to_vec()])].into(),
        };
        let query = Query {
            base: "dc=example,dc=org".into(),
            scope: 2,
            filter: "(cn=*)".into(),
            attrs: vec!["cn".into()],
            sort: "cn".into(),
            ordering_rule: String::new(),
            policy: Default::default(),
        };
        let page = crate::paging::Page {
            entries: vec![entry],
            next: None,
            offset: 1,
            total: None,
            mode: crate::paging::Mode::Limited,
            warning: None,
        };
        w.pages.insert(Key::Search, query, 25, page, true);
        w.open_batch_modal();
        for label in ["Modify attribute(s)", "Stage for preview"] {
            let mut pos = None;
            for _ in 0..3 {
                let output = batch_frame(&ctx, &mut w, Vec::new());
                pos = output
                    .shapes
                    .iter()
                    .find_map(|shape| review_label_pos(&shape.shape, label))
                    .or(pos);
            }
            let pos = pos.expect("batch control rendered");
            for pressed in [true, false] {
                batch_frame(
                    &ctx,
                    &mut w,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            pressed,
                            button: egui::PointerButton::Primary,
                            modifiers: Default::default(),
                        },
                    ],
                );
            }
        }
        assert!(
            w.pending.is_empty() || matches!(w.pending[0], Change::Modify { .. }),
            "Selecting Modify and Stage produced a Delete draft from the stale default plan"
        );
    }

    #[test]
    fn review_batch_preview_uses_per_dn_before_values() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        let dn = "cn=Target,dc=example,dc=org";
        w.connected = true;
        w.preview = true;
        w.pending = vec![Change::Modify {
            dn: dn.into(),
            changes: vec![AttributeChange::Replace(
                "description".into(),
                vec![b"new-batch-value".to_vec()],
            )],
        }];
        w.expected_entries = vec![Entry {
            dn: dn.into(),
            attrs: [("description".into(), vec![b"old-batch-value".to_vec()])].into(),
        }];
        let mut found = false;
        for _ in 0..3 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 1200.0),
                    )),
                    ..Default::default()
                },
                |_ui| w.preview_window(&ctx),
            );
            output.textures_delta.clear();
            found |= output
                .shapes
                .iter()
                .any(|shape| review_label_pos(&shape.shape, "old-batch-value").is_some());
        }
        assert!(
            found,
            "batch preview reports Before 0 values and omits the known per-DN old value"
        );
    }

    fn import_frame(
        ctx: &egui::Context,
        w: &mut Workspace,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 1200.0),
                )),
                events,
                ..Default::default()
            },
            |_ui| w.profile_io_window(ctx),
        );
        output.textures_delta.clear();
        output
    }

    #[test]
    fn review_import_does_not_relabel_a_live_connection_as_a_different_endpoint() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.connected = true;
        w.profile.name = "Alpha".into();
        w.profile.endpoint = "ldaps://alpha.example.org:636".into();
        w.profiles = vec![w.profile.clone()];
        w.selected = Some(Entry {
            dn: "cn=Alpha,dc=example,dc=org".into(),
            ..Default::default()
        });
        let original_endpoint = w.profile.endpoint.clone();
        let mut incoming = w.profile.clone();
        incoming.name = "Beta".into();
        incoming.endpoint = "ldaps://beta.example.org:636".into();
        let text = crate::profiles::export_profiles_json(&[incoming], false).unwrap();
        w.profile_io_modal = Some(profile_io::State {
            mode: profile_io::Mode::Import,
            text,
            ..Default::default()
        });
        let mut pos = None;
        for _ in 0..3 {
            let output = import_frame(&ctx, &mut w, Vec::new());
            pos = output
                .shapes
                .iter()
                .find_map(|s| review_label_pos(&s.shape, "Import into workspace"))
                .or(pos);
        }
        let pos = pos.expect("Import button rendered");
        for pressed in [true, false] {
            import_frame(
                &ctx,
                &mut w,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        pressed,
                        button: egui::PointerButton::Primary,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
        assert!(
            w.profile_io_modal
                .as_ref()
                .unwrap()
                .status
                .as_ref()
                .is_some_and(|s| s.contains("Imported")),
            "Import must actually execute"
        );
        assert!(w.connected);
        assert_eq!(
            w.profile.endpoint, original_endpoint,
            "live worker and selection remain Alpha, but the UI reports Beta"
        );
    }

    #[test]
    fn review_parked_compare_must_not_fall_back_to_current_connection() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.selected = Some(Entry {
            dn: "cn=Other,dc=example,dc=org".into(),
            ..Default::default()
        });
        w.open_new_connection_tab(&ctx);
        w.selected = Some(Entry {
            dn: "cn=Target,dc=example,dc=org".into(),
            ..Default::default()
        });
        assert!(
            w.resolve_entry_for_diff("cn=Target,dc=example,dc=org", true)
                .is_none(),
            "parked source fell back to the active entry, so Compare can compare the active entry with itself"
        );
    }

    fn collect_text_rects(shape: &egui::epaint::Shape, out: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::epaint::Shape::Text(t) => {
                let text = t.galley.text().to_string();
                if !text.trim().is_empty() {
                    // Wrapped horizontal labels can share an origin with leading indentation.
                    // Measure painted glyphs rather than the galley’s reserved layout space.
                    out.push((text, t.visual_bounding_rect()));
                }
            }
            egui::epaint::Shape::Vec(shapes) => {
                for shape in shapes {
                    collect_text_rects(shape, out);
                }
            }
            _ => {}
        }
    }

    fn assert_no_pairwise_overlap(rects: &[(String, egui::Rect)], labels: &[&str], where_: &str) {
        let selected: Vec<_> = rects
            .iter()
            .filter(|(text, _)| labels.iter().any(|needle| text.contains(needle)))
            .collect();
        for i in 0..selected.len() {
            for j in (i + 1)..selected.len() {
                let (a_label, a_rect) = selected[i];
                let (b_label, b_rect) = selected[j];
                if a_label == b_label {
                    continue;
                }
                // Ignore tiny floating-point edge touches; require a real area intersection.
                let overlap = a_rect.intersect(*b_rect);
                assert!(
                    overlap.width() <= 0.5 || overlap.height() <= 0.5,
                    "{where_}: overlapping chrome text {:?} @ {:?} vs {:?} @ {:?} (overlap {:?})",
                    a_label,
                    a_rect,
                    b_label,
                    b_rect,
                    overlap
                );
            }
        }
    }

    fn paint_shell_at(size: egui::Vec2) -> Vec<(String, egui::Rect)> {
        let ctx = egui::Context::default();
        icons::install_font(&ctx);
        theme::install(&ctx);
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.selected = Some(Entry {
            dn: "cn=Pilot,dc=example,dc=org".into(),
            attrs: [("cn".into(), vec![b"Pilot".to_vec()])].into(),
        });
        let mut rects = Vec::new();
        for _ in 0..2 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| w.render(ui),
            );
            output.textures_delta.clear();
            rects.clear();
            for shape in &output.shapes {
                collect_text_rects(&shape.shape, &mut rects);
            }
        }
        rects
    }

    #[test]
    fn ux_top_bar_and_entry_toolbar_have_zero_text_overlap_at_1200x800() {
        let rects = paint_shell_at(egui::vec2(1200.0, 800.0));
        assert!(
            rects.iter().any(|(t, _)| t.contains("DIRLARK")),
            "heading missing: {rects:?}"
        );
        assert_no_pairwise_overlap(
            &rects,
            &[
                "DIRLARK",
                "Connect",
                "Command",
                "Draft ·",
                "Tools",
                "Profiles",
                "About",
                "Table",
                "LDIF",
                "Delete entry",
                "Reload",
            ],
            "1200x800",
        );
    }

    #[test]
    fn ux_top_bar_and_entry_toolbar_have_zero_text_overlap_at_920x600() {
        let rects = paint_shell_at(egui::vec2(920.0, 600.0));
        assert!(
            rects.iter().any(|(t, _)| t.contains("DIRLARK")),
            "heading missing at min size: {rects:?}"
        );
        assert_no_pairwise_overlap(
            &rects,
            &[
                "DIRLARK",
                "Connect",
                "Command",
                "Draft ·",
                "Tools",
                "Profiles",
                "About",
                "Table",
                "LDIF",
                "Delete entry",
                "Reload",
            ],
            "920x600",
        );
    }

    #[test]
    fn ux_update_notice_stays_in_status_bar_without_overlap_at_920x600() {
        for cancel_visible in [false, true] {
            let ctx = egui::Context::default();
            icons::install_font(&ctx);
            theme::install(&ctx);
            let mut w = Workspace::from_path(ctx.clone(), None, None, true);
            w.request_update_check();
            assert!(!w.updater.enabled()); // Synthetic notice only; no network check.
            if cancel_visible {
                w.draft_read_cancel = Some(Arc::new(AtomicBool::new(false)));
            }
            let mut rects = Vec::new();
            let mut panels = None;
            for _ in 0..2 {
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(920.0, 600.0),
                        )),
                        ..Default::default()
                    },
                    |ui| {
                        let heading_id = ui.scope_id().with_salt(egui::IdSalt::new("app-heading"));
                        let status_id = ui.scope_id().with_salt(egui::IdSalt::new("status"));
                        w.render(ui);
                        panels = Some((
                            egui::containers::panel::PanelState::load(&ctx, heading_id)
                                .unwrap()
                                .outer_rect,
                            egui::containers::panel::PanelState::load(&ctx, status_id)
                                .unwrap()
                                .outer_rect,
                        ));
                    },
                );
                output.textures_delta.clear();
                rects.clear();
                for shape in &output.shapes {
                    collect_text_rects(&shape.shape, &mut rects);
                }
            }
            let (heading, status) = panels.unwrap();
            for needle in ["About", "Profiles", "System", "?"] {
                let (_, rect) = rects
                    .iter()
                    .find(|(label, _)| label.trim().ends_with(needle))
                    .expect("heading utility visible");
                assert!(
                    heading.expand(0.5).contains_rect(*rect),
                    "heading utility clipped: {needle}"
                );
            }
            for needle in ["Operation log", "Copy"] {
                let (_, rect) = rects
                    .iter()
                    .find(|(label, _)| label.contains(needle))
                    .expect("status action visible");
                assert!(
                    status.expand(0.5).contains_rect(*rect),
                    "status action clipped: {needle}"
                );
            }
            let (label, pill) = rects
                .iter()
                .find(|(label, _)| label == "Release build only")
                .expect("update notice visible");
            assert!(
                status.contains_rect(*pill),
                "pill must be inside status bar: {label} {pill:?} {status:?}"
            );
            assert!(
                !heading.intersects(*pill),
                "notice must not consume heading space"
            );
            for (name, panel) in [("app-heading", heading), ("status", status)] {
                let texts: Vec<_> = rects
                    .iter()
                    .filter(|(_, rect)| panel.contains(rect.center()))
                    .cloned()
                    .collect();
                let labels: Vec<_> = texts.iter().map(|(label, _)| label.as_str()).collect();
                assert_no_pairwise_overlap(&texts, &labels, name);
                for (label, rect) in &texts {
                    assert!(
                        panel.expand(0.5).contains_rect(*rect),
                        "{name}: clipped {label:?} {rect:?}"
                    );
                }
            }
            assert_eq!(
                rects.iter().any(|(t, _)| t == "Cancel read"),
                cancel_visible
            );
        }
    }

    #[test]
    fn ux_top_bar_labels_have_no_missing_glyphs() {
        // Johann live finding: Tools/Profiles used an unbundled ▾ (U+25BE) that rendered as [].
        // Labels must use plain text or a Phosphor-bundled caret — never the black triangle.
        let rects = paint_shell_at(egui::vec2(1200.0, 800.0));
        let top_bar_needles = [
            "DIRLARK", "Connect", "Command", "Draft", "Tools", "Profiles", "About",
        ];
        for needle in top_bar_needles {
            assert!(
                rects.iter().any(|(t, _)| t.contains(needle)),
                "top-bar label missing from painted shell: {needle} (rects={rects:?})"
            );
        }
        let forbidden = ['▾', '▼', '\u{FFFD}'];
        let offenders: Vec<_> = rects
            .iter()
            .filter(|(text, _)| {
                top_bar_needles.iter().any(|needle| text.contains(needle))
                    && text.chars().any(|c| forbidden.contains(&c))
            })
            .map(|(text, _)| text.clone())
            .collect();
        assert!(
            offenders.is_empty(),
            "top-bar labels contain unbundled/missing glyphs: {offenders:?}"
        );
        // Tools / Profiles should use the Phosphor CaretDown private-use glyph when icon+label.
        let caret = icons::Icon::CaretDown.glyph();
        let tools_ok = rects
            .iter()
            .any(|(t, _)| (t.contains("Tools") && t.contains(caret)) || t.trim() == "Tools");
        let profiles_ok = rects
            .iter()
            .any(|(t, _)| (t.contains("Profiles") && t.contains(caret)) || t.trim() == "Profiles");
        assert!(
            tools_ok && profiles_ok,
            "Tools/Profiles must be plain labels or Phosphor CaretDown+label; got {rects:?}"
        );
    }

    #[test]
    fn ux_empty_state_offers_connect_cta_when_disconnected() {
        let ctx = egui::Context::default();
        icons::install_font(&ctx);
        theme::install(&ctx);
        let mut w = Workspace::from_path(ctx.clone(), None, None, true);
        w.connected = false;
        w.selected = None;
        let mut labels = String::new();
        for _ in 0..2 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1200.0, 800.0),
                    )),
                    ..Default::default()
                },
                |ui| w.render(ui),
            );
            output.textures_delta.clear();
            labels.clear();
            for shape in &output.shapes {
                rendered_text(&shape.shape, &mut labels);
            }
        }
        assert!(
            labels.contains("Connect…") || labels.contains("Connect..."),
            "empty-state Connect CTA missing: {labels}"
        );
    }
    #[test]
    fn child_requests_preserve_policy_and_avoid_counting_or_sorting() {
        let ctx = egui::Context::default();
        let mut w = Workspace::from_path(ctx, None, None, true);
        let (sender, requests) = std::sync::mpsc::sync_channel(4);
        let (_, receiver) = std::sync::mpsc::sync_channel(4);
        w.worker = Worker { sender, receiver };
        w.connected = true;
        w.sort = "cn".into();
        w.profile.request_policy.alias_deref = crate::controls::AliasDerefPolicy::Always;
        w.load_children("dc=example,dc=org".into());
        let (_, request) = requests.try_recv().unwrap();
        let Request::Page { query, .. } = request else {
            panic!("expected page request");
        };
        assert_eq!(query.attrs, ["hasSubordinates", "objectClass"]);
        assert_eq!(query.scope, 1);
        assert!(query.sort.is_empty());
        assert!(query.ordering_rule.is_empty());
        assert_eq!(query.policy, w.profile.request_policy);
    }
    #[test]
    fn rendered_rows_reuse_allocations_until_page_content_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.roots = vec!["dc=scale".into()];
        w.pages
            .insert(Key::Search, fixture_query(), 500, fixture_page(1), true);
        w.refresh_row_cache();
        let search = w.row_cache.search.clone();
        let browse = w.row_cache.browse.clone();
        w.pages.touch(&Key::Search, 1);
        w.refresh_row_cache();
        assert!(Arc::ptr_eq(&search, &w.row_cache.search));
        assert!(Arc::ptr_eq(&browse, &w.row_cache.browse));
        w.pages.clear();
        w.refresh_row_cache();
        assert!(w.row_cache.search.is_empty());
        assert!(!Arc::ptr_eq(&search, &w.row_cache.search));
        let old = w.row_cache.browse.clone();
        w.active_tab_id = uuid::Uuid::new_v4();
        w.refresh_row_cache();
        assert!(!Arc::ptr_eq(&old, &w.row_cache.browse));
    }
    #[test]
    fn child_expandability_uses_boolean_and_keeps_missing_values_expandable() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.roots = vec!["dc=scale".into()];
        let mut page = fixture_page(1);
        page.entries.truncate(3);
        page.entries[0]
            .attrs
            .insert("hasSubordinates".into(), vec![b"FALSE".to_vec()]);
        page.entries[1]
            .attrs
            .insert("hasSubordinates".into(), vec![b"TRUE".to_vec()]);
        let dns: Vec<_> = page.entries.iter().map(|e| e.dn.clone()).collect();
        w.pages.insert(
            Key::Children("dc=scale".into()),
            fixture_query(),
            500,
            page,
            true,
        );
        let rows = w.sidebar_browse_rows();
        assert!(!rows.iter().find(|r| r.id == dns[0]).unwrap().expandable);
        assert!(rows.iter().find(|r| r.id == dns[1]).unwrap().expandable);
        assert!(rows.iter().find(|r| r.id == dns[2]).unwrap().expandable);
    }
    #[test]
    fn cleanup_connection_loss_handles_cancel_generations_and_preserves_partial_writes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = workspace(dir.path().join("profiles.json"));
        w.connected = true;
        w.generation = 2;
        w.accept_response(
            1,
            Response::ConnectionReset(Box::new(Response::Error("Search cancelled".into()))),
        );
        assert!(!w.connected);
        assert!(w.status.contains("reconnect"));
        w.connected = true;
        w.busy = true;
        w.accept_response(
            1,
            Response::ConnectionReset(Box::new(Response::Error("Search cancelled".into()))),
        );
        assert!(
            w.connected && w.busy,
            "stale cancellation must not interrupt a reconnect"
        );
        w.accept_response(
            2,
            Response::ConnectionReset(Box::new(Response::ApplyFailed {
                applied: 1,
                error: "Read failed".into(),
            })),
        );
        assert!(!w.connected && !w.busy);
        assert_eq!(w.status, "Read failed");
    }
}
