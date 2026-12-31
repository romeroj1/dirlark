//! Rex-style sidebar for Prototype 1: icon header, Browse|Search mode, pill tree/results,
//! and a bottom-pinned filter. Self-contained so the shell branch can own top bar / drawers.
use super::{icons, theme};
use eframe::egui;
use std::collections::BTreeSet;

/// Sidebar browse vs search content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SidebarMode {
    #[default]
    Browse,
    Search,
}

/// Tree hierarchy vs flat list of visible nodes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ListLayout {
    #[default]
    Tree,
    Flat,
}

/// Mutable chrome owned by the sidebar submodule.
#[derive(Clone, Debug)]
pub struct State {
    pub collapsed: bool,
    pub mode: SidebarMode,
    pub layout: ListLayout,
    /// Bottom-pinned tree filter (`/`).
    pub tree_filter: String,
    /// Recent DNs with the icon captured at select time (most recent first).
    pub recent: Vec<(String, icons::Icon)>,
    /// Keyboard focus index into the currently painted selectable rows.
    pub focus_index: Option<usize>,
    pub focus_filter: bool,
    pub focus_search_filter: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            collapsed: false,
            mode: SidebarMode::Browse,
            layout: ListLayout::Tree,
            tree_filter: String::new(),
            recent: Vec::new(),
            focus_index: None,
            focus_filter: false,
            focus_search_filter: false,
        }
    }
}

impl State {
    pub fn remember(&mut self, dn: &str, icon: icons::Icon) {
        push_recent(&mut self.recent, dn, icon, MAX_RECENT);
    }

    pub fn set_mode(&mut self, mode: SidebarMode) {
        if self.mode != mode {
            self.mode = mode;
            self.focus_index = None;
        }
    }

    pub fn toggle_collapsed(&mut self) {
        self.collapsed = !self.collapsed;
    }

    pub fn toggle_layout(&mut self) {
        self.layout = match self.layout {
            ListLayout::Tree => ListLayout::Flat,
            ListLayout::Flat => ListLayout::Tree,
        };
        self.focus_index = None;
    }
}

const MAX_RECENT: usize = 12;

/// One selectable row the sidebar can paint and navigate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub label: String,
    pub depth: usize,
    pub icon: icons::Icon,
    pub expandable: bool,
    pub expanded: bool,
    pub child_hint: Option<u64>,
}

/// Actions the host Workspace applies after a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    ToggleCollapse,
    OpenCommands,
    NewEntry,
    NewChild(String),
    Rename(String),
    Duplicate(String),
    CopySubtree(String),
    ImportLdif,
    ExportSubtree,
    Select(String),
    ToggleExpand(String),
    RunSearch,
    LoadMoreSearch,
    FocusFilter,
}

/// Read-only inputs for one paint.
pub struct Data<'a> {
    pub busy: bool,
    pub connected: bool,
    pub selected_dn: Option<&'a str>,
    pub browse_rows: &'a [Row],
    pub search_filter: &'a mut String,
    pub search_base: &'a mut String,
    pub search_scope: &'a mut usize,
    pub page_size: &'a mut u16,
    /// Comma-separated search attributes (table columns).
    pub search_attrs: &'a mut String,
    /// Alias / referral / admin request controls for the next search.
    pub request_policy: &'a mut crate::controls::RequestPolicy,
    pub search_result_count: usize,
    pub search_has_more: bool,
    pub search_warning: Option<&'a str>,
    pub filter_error: Option<&'a str>,
    /// True when palette / connection / schema / LDIF / shortcuts / about / cert / write review is open.
    pub overlay_open: bool,
    /// Counter of browse rows actually painted this frame (tests assert virtualization).
    pub painted_browse: Option<&'a mut usize>,
}

/// Scope labels shared with the host search path (base / one / subtree).
pub const SCOPE_LABELS: [&str; 3] = ["Base", "One", "Subtree"];

/// Preset chips shown in Search mode.
pub const SEARCH_PRESETS: [(&str, &str); 4] = [
    ("People", "(objectClass=inetOrgPerson)"),
    ("Groups", "(objectClass=groupOfNames)"),
    ("All", "(objectClass=*)"),
    ("OUs", "(objectClass=organizationalUnit)"),
];

/// Collapsed rail or browse footer + header/`Browse | Search` chrome.
/// Host may paint saved-searches chrome next, then call [`paint_body`].
pub fn paint_chrome(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) -> bool {
    if state.collapsed {
        ui.vertical_centered(|ui| {
            if icons::compact(ui, icons::Icon::Sidebar, "Expand sidebar (Cmd/Ctrl+B)").clicked() {
                state.collapsed = false;
                actions.push(Action::ToggleCollapse);
            }
        });
        return false;
    }

    if state.mode == SidebarMode::Browse {
        egui::Panel::bottom("proto1-sidebar-footer")
            .resizable(false)
            .show_separator_line(true)
            .show(ui, |ui| footer(ui, state, actions));
    }

    egui::Panel::top("proto1-sidebar-chrome")
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::NONE)
        .show(ui, |ui| {
            header(ui, state, actions);
            ui.add_space(6.0);
            mode_toggle(ui, state);
            ui.add_space(6.0);
        });
    true
}

/// Browse or Search body under the chrome (and any host chrome such as saved items).
pub fn paint_body(
    ui: &mut egui::Ui,
    state: &mut State,
    mut data: Data<'_>,
    actions: &mut Vec<Action>,
) {
    egui::CentralPanel::default()
        .frame(egui::Frame::NONE)
        .show(ui, |ui| match state.mode {
            SidebarMode::Browse => browse_body(ui, state, &mut data, actions),
            SidebarMode::Search => search_body(ui, state, &mut data, actions),
        });
}

/// Paint the Rex sidebar end-to-end (tests / callers with no mid-chrome).
#[cfg(test)]
pub fn show(ui: &mut egui::Ui, state: &mut State, data: Data<'_>) -> Vec<Action> {
    let mut actions = Vec::new();
    if paint_chrome(ui, state, &mut actions) {
        paint_body(ui, state, data, &mut actions);
    }
    actions
}

fn header(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if icons::compact(ui, icons::Icon::Sidebar, "Collapse sidebar (Cmd/Ctrl+B)").clicked() {
            state.collapsed = true;
            actions.push(Action::ToggleCollapse);
        }
        let layout_tip = match state.layout {
            ListLayout::Tree => "Flat list view",
            ListLayout::Flat => "Tree view",
        };
        if icons::compact(ui, icons::Icon::ListBullets, layout_tip).clicked() {
            state.toggle_layout();
        }
        if icons::compact(ui, icons::Icon::Command, "Commands (Cmd/Ctrl+K)").clicked() {
            actions.push(Action::OpenCommands);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.menu_button(
                egui::RichText::new(icons::Icon::Plus.glyph().to_string())
                    .strong()
                    .size(16.0),
                |ui| {
                    if ui.button("New entry…").clicked() {
                        actions.push(Action::NewEntry);
                        ui.close();
                    }
                    if ui.button("Import LDIF / DSML…").clicked() {
                        actions.push(Action::ImportLdif);
                        ui.close();
                    }
                    if ui.button("Export subtree…").clicked() {
                        actions.push(Action::ExportSubtree);
                        ui.close();
                    }
                },
            )
            .response
            .on_hover_text("New / import / export…");
        });
    });
}

fn mode_toggle(ui: &mut egui::Ui, state: &mut State) {
    let browse = state.mode == SidebarMode::Browse;
    let search = state.mode == SidebarMode::Search;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        let width = (ui.available_width() / 2.0).max(60.0);
        let browse_resp = ui.add_sized([width, 26.0], egui::Button::selectable(browse, "Browse"));
        if browse_resp
            .on_hover_text("Directory tree (Cmd/Ctrl+1)")
            .clicked()
        {
            state.set_mode(SidebarMode::Browse);
        }
        let search_resp = ui.add_sized([width, 26.0], egui::Button::selectable(search, "Search"));
        if search_resp
            .on_hover_text("Search in sidebar (Cmd/Ctrl+2)")
            .clicked()
        {
            state.set_mode(SidebarMode::Search);
        }
    });
}

fn browse_body(
    ui: &mut egui::Ui,
    state: &mut State,
    data: &mut Data<'_>,
    actions: &mut Vec<Action>,
) {
    let filter = state.tree_filter.trim().to_ascii_lowercase();
    let mut rows: std::borrow::Cow<'_, [Row]> = if filter.is_empty() {
        std::borrow::Cow::Borrowed(data.browse_rows)
    } else {
        std::borrow::Cow::Owned(
            data.browse_rows
                .iter()
                .filter(|row| row_matches(row, &filter))
                .cloned()
                .collect(),
        )
    };
    if state.layout == ListLayout::Flat {
        rows = std::borrow::Cow::Owned(flatten_rows(&rows));
    }

    let selected = data.selected_dn.map(str::to_string);
    handle_list_keys(ui, state, &rows, data.overlay_open, actions);

    if !state.recent.is_empty() && filter.is_empty() {
        egui::CollapsingHeader::new(
            egui::RichText::new("Recent")
                .small()
                .color(theme::colors(ui).muted),
        )
        .default_open(true)
        .show(ui, |ui| {
            for (dn, icon) in state.recent.iter().take(4) {
                let label = rdn_label(dn).to_string();
                let is_selected = selected.as_deref() == Some(dn.as_str());
                let response = pill_row(
                    ui,
                    &Row {
                        id: dn.clone(),
                        label,
                        depth: 0,
                        icon: *icon,
                        expandable: false,
                        expanded: false,
                        child_hint: None,
                    },
                    PillOpts {
                        selected: is_selected,
                        focused: false,
                        show_tree: false,
                        busy: data.busy,
                    },
                );
                if response.row.clicked() {
                    actions.push(Action::Select(dn.clone()));
                }
            }
        });
        ui.add_space(4.0);
    }

    ui.label(
        egui::RichText::new("Directory")
            .small()
            .color(theme::colors(ui).muted),
    );

    if rows.is_empty() {
        ui.small(if data.connected {
            "No matching entries. Clear the filter or expand a branch."
        } else {
            "Connect to discover naming contexts."
        });
        return;
    }

    let row_height = 26.0;
    let total = rows.len();
    egui::ScrollArea::vertical()
        .id_salt("proto1-sidebar-browse")
        .auto_shrink([false, false])
        .show_rows(ui, row_height, total, |ui, range| {
            for index in range {
                if let Some(counter) = data.painted_browse.as_deref_mut() {
                    *counter += 1;
                }
                paint_browse_row(ui, state, data, &rows, index, &selected, actions);
            }
        });
}

fn paint_browse_row(
    ui: &mut egui::Ui,
    state: &mut State,
    data: &Data<'_>,
    rows: &[Row],
    index: usize,
    selected: &Option<String>,
    actions: &mut Vec<Action>,
) {
    let row = &rows[index];
    let is_selected = selected.as_deref() == Some(row.id.as_str());
    let focused = state.focus_index == Some(index);
    let show_tree = state.layout == ListLayout::Tree;
    let response = pill_row(
        ui,
        row,
        PillOpts {
            selected: is_selected,
            focused,
            show_tree,
            busy: data.busy,
        },
    );
    response.row.context_menu(|ui| {
        ui.add_enabled_ui(
            !data.busy
                && data.connected
                && !row.id.starts_with("notice:")
                && !row.id.starts_with("more:"),
            |ui| {
                for (label, action) in [
                    ("New Entry...", Action::NewChild(row.id.clone())),
                    ("Rename / Move...", Action::Rename(row.id.clone())),
                    (
                        "Duplicate / Copy Entry...",
                        Action::Duplicate(row.id.clone()),
                    ),
                    ("Copy Subtree...", Action::CopySubtree(row.id.clone())),
                ] {
                    if ui.button(label).clicked() {
                        actions.push(action);
                        ui.close();
                    }
                }
            },
        );
    });
    if response.caret_clicked {
        actions.push(Action::ToggleExpand(row.id.clone()));
    } else if response.row.clicked() {
        state.focus_index = Some(index);
        actions.push(Action::Select(row.id.clone()));
    }
}

fn search_body(
    ui: &mut egui::Ui,
    state: &mut State,
    data: &mut Data<'_>,
    actions: &mut Vec<Action>,
) {
    egui::ScrollArea::vertical()
        .id_salt("proto1-sidebar-search")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            search_body_inner(ui, state, data, actions);
        });
}

fn search_body_inner(
    ui: &mut egui::Ui,
    state: &mut State,
    data: &mut Data<'_>,
    actions: &mut Vec<Action>,
) {
    ui.label(
        egui::RichText::new("LDAP filter")
            .small()
            .color(theme::colors(ui).muted),
    );
    let filter_invalid = data.filter_error.is_some();
    let filter_response = ui
        .scope(|ui| {
            if filter_invalid {
                let error = theme::colors(ui).error;
                let stroke = egui::Stroke::new(1.0, error);
                ui.visuals_mut().widgets.inactive.bg_stroke = stroke;
                ui.visuals_mut().widgets.hovered.bg_stroke = stroke;
                ui.visuals_mut().widgets.active.bg_stroke = stroke;
                ui.visuals_mut().widgets.open.bg_stroke = stroke;
            }
            ui.add(
                egui::TextEdit::singleline(data.search_filter)
                    .id_salt("proto1-search-filter")
                    .hint_text("(objectClass=*)")
                    .desired_width(f32::INFINITY),
            )
        })
        .inner;
    if state.focus_search_filter {
        filter_response.request_focus();
        state.focus_search_filter = false;
    }
    if filter_response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        actions.push(Action::RunSearch);
    }
    if let Some(err) = data.filter_error {
        ui.colored_label(theme::colors(ui).error, egui::RichText::new(err).small());
    }

    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("Scope")
                .small()
                .color(theme::colors(ui).muted),
        );
        egui::ComboBox::from_id_salt("proto1-search-scope")
            .selected_text(
                SCOPE_LABELS
                    .get(*data.search_scope)
                    .copied()
                    .unwrap_or("Subtree"),
            )
            .show_ui(ui, |ui| {
                for (index, label) in SCOPE_LABELS.iter().enumerate() {
                    ui.selectable_value(data.search_scope, index, *label);
                }
            });
        let search_enabled = data.connected && !data.busy && data.filter_error.is_none();
        let mut search_response =
            theme::primary(ui, &icons::Icon::Search.text("Search"), search_enabled);
        if let Some(err) = data.filter_error {
            search_response = search_response.on_disabled_hover_text(err);
        }
        if search_response.clicked() {
            actions.push(Action::RunSearch);
        }
    });

    ui.horizontal_wrapped(|ui| {
        for (label, filter) in SEARCH_PRESETS {
            if ui
                .add(egui::Button::selectable(
                    data.search_filter.as_str() == filter,
                    label,
                ))
                .clicked()
            {
                *data.search_filter = filter.to_string();
            }
        }
    });

    egui::CollapsingHeader::new("Search options")
        .default_open(false)
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new("Attributes (comma separated; empty = cn)")
                    .small()
                    .color(theme::colors(ui).muted),
            );
            ui.add(
                egui::TextEdit::singleline(data.search_attrs)
                    .hint_text("cn,mail,uid")
                    .desired_width(f32::INFINITY),
            );
            ui.label(
                egui::RichText::new("Base DN")
                    .small()
                    .color(theme::colors(ui).muted),
            );
            ui.add(
                egui::TextEdit::singleline(data.search_base)
                    .hint_text("dc=example,dc=org")
                    .desired_width(f32::INFINITY),
            );
            page_size_row(ui, data.page_size, data.busy);
            super::policy_controls(ui, data.request_policy);
            super::admin_control_toggles(ui, data.request_policy);
        });

    if let Some(warning) = data.search_warning {
        ui.small(warning);
    }

    // Keyboard Up/Down/Enter for search results lives in `search_results_main`
    // (main pane). Do not drive an invisible focus list here.

    if data.search_result_count != 0 {
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.small(
                egui::RichText::new(format!(
                    "{} result{} shown in main pane",
                    data.search_result_count,
                    if data.search_result_count == 1 {
                        ""
                    } else {
                        "s"
                    }
                ))
                .color(theme::colors(ui).muted),
            );
            if data.search_has_more
                && ui
                    .add_enabled(!data.busy, egui::Button::new("Load more…"))
                    .clicked()
            {
                actions.push(Action::LoadMoreSearch);
            }
        });
    }
}

fn footer(ui: &mut egui::Ui, state: &mut State, actions: &mut Vec<Action>) {
    // Right-to-left: utility icons claim width first, then the filter fills the rest.
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        if icons::compact(ui, icons::Icon::CollapseAll, "Tree layout").clicked() {
            state.layout = ListLayout::Tree;
        }
        if icons::compact(ui, icons::Icon::ExpandAll, "Flat list layout").clicked() {
            state.layout = ListLayout::Flat;
        }
        let response = ui.add(
            egui::TextEdit::singleline(&mut state.tree_filter)
                .id(egui::Id::unique("proto1-sidebar-filter"))
                .hint_text("/ filter tree")
                .desired_width(ui.available_width().max(60.0)),
        );
        if state.focus_filter {
            response.request_focus();
            state.focus_filter = false;
        }
        if response.gained_focus() {
            actions.push(Action::FocusFilter);
        }
    });
}

/// Optional page-size control kept near the directory list for host wiring.
pub fn page_size_row(ui: &mut egui::Ui, page_size: &mut u16, busy: bool) {
    ui.vertical(|ui| {
        ui.small("Rows per page (25-500)");
        ui.add_enabled(!busy, egui::DragValue::new(page_size).range(25..=500));
    });
}

const ROW_HEIGHT: f32 = 24.0;
const DEPTH_STEP: f32 = 12.0;
const CARET_SLOT: f32 = 18.0;

struct PillOpts {
    selected: bool,
    focused: bool,
    show_tree: bool,
    busy: bool,
}

struct PillResponse {
    row: egui::Response,
    caret_clicked: bool,
}

/// Full-width left-aligned row: fixed indent + caret slot, then icon + label.
/// Avoids `Button` (which centers its galley when stretched to full width).
///
/// The caret lives in a small child `Ui` only. Icon+label are painted so no
/// overlapping `Sense::hover` widget covers the row and swallows `clicked()`.
fn pill_row(ui: &mut egui::Ui, row: &Row, opts: PillOpts) -> PillResponse {
    let p = theme::colors(ui);
    let width = ui.available_width().max(40.0);
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width, ROW_HEIGHT), egui::Sense::click());

    // Visual hover for the whole pill, including the caret slot on top.
    let hovered = ui.rect_contains_pointer(rect);
    let fill = if opts.selected {
        p.selection
    } else if hovered {
        p.selection.gamma_multiply(0.45)
    } else {
        egui::Color32::TRANSPARENT
    };
    let stroke = egui::Stroke::new(
        if opts.focused || opts.selected || hovered {
            1.0
        } else {
            0.0
        },
        if opts.focused {
            p.accent
        } else if opts.selected {
            p.border
        } else {
            p.border.gamma_multiply(0.6)
        },
    );
    ui.painter()
        .rect(rect, 8.0, fill, stroke, egui::StrokeKind::Inside);

    let text = if let Some(n) = row.child_hint {
        format!("{} · {n}", row.label)
    } else {
        row.label.clone()
    };
    let label = row.icon.text(&text);

    let mut caret_clicked = false;
    let mut cursor_x = rect.left() + 4.0;
    if opts.show_tree {
        cursor_x += row.depth as f32 * DEPTH_STEP;
        if row.expandable {
            let caret = if row.expanded {
                icons::Icon::CaretDown
            } else {
                icons::Icon::CaretRight
            };
            let caret_rect = egui::Rect::from_min_size(
                egui::pos2(cursor_x, rect.top()),
                egui::vec2(CARET_SLOT, ROW_HEIGHT),
            );
            let mut caret_ui = ui.new_child(
                egui::UiBuilder::new()
                    .max_rect(caret_rect)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
            );
            let caret_response = caret_ui.add_enabled(
                !opts.busy,
                egui::Button::new(caret.glyph().to_string())
                    .frame(false)
                    .min_size(egui::vec2(CARET_SLOT, ROW_HEIGHT)),
            );
            if caret_response.clicked() {
                caret_clicked = true;
            }
            cursor_x += CARET_SLOT;
        } else {
            cursor_x += CARET_SLOT;
        }
    }

    let font_id = egui::TextStyle::Body.resolve(ui.style());
    let galley = ui.painter().layout_no_wrap(label, font_id, p.text);
    let text_pos = egui::pos2(cursor_x, rect.center().y - galley.size().y * 0.5);
    ui.painter().galley(text_pos, galley, p.text);

    PillResponse {
        row: response.on_hover_text(&row.id),
        caret_clicked,
    }
}

/// Whether list navigation keys should be ignored (text field or overlay active).
pub fn list_keys_blocked(egui_wants_keyboard: bool, overlay_open: bool) -> bool {
    egui_wants_keyboard || overlay_open
}

fn handle_list_keys(
    ui: &mut egui::Ui,
    state: &mut State,
    rows: &[Row],
    overlay_open: bool,
    actions: &mut Vec<Action>,
) {
    if rows.is_empty() {
        return;
    }
    if list_keys_blocked(ui.ctx().egui_wants_keyboard_input(), overlay_open) {
        return;
    }
    let key = ui.input_mut(|i| {
        [
            egui::Key::ArrowUp,
            egui::Key::ArrowDown,
            egui::Key::ArrowLeft,
            egui::Key::ArrowRight,
            egui::Key::J,
            egui::Key::K,
            egui::Key::Enter,
        ]
        .into_iter()
        .find(|key| i.consume_key(egui::Modifiers::NONE, *key))
    });
    match key {
        Some(egui::Key::ArrowDown | egui::Key::J) => {
            let next = neighbor_index(state.focus_index, rows.len(), 1);
            state.focus_index = Some(next);
        }
        Some(egui::Key::ArrowUp | egui::Key::K) => {
            let next = neighbor_index(state.focus_index, rows.len(), -1);
            state.focus_index = Some(next);
        }
        Some(egui::Key::ArrowRight) => {
            if let Some(index) = state.focus_index
                && let Some(row) = rows.get(index)
            {
                if row.expandable && !row.expanded {
                    actions.push(Action::ToggleExpand(row.id.clone()));
                } else if let Some(child) = first_child_index(rows, index) {
                    state.focus_index = Some(child);
                }
            }
        }
        Some(egui::Key::ArrowLeft) => {
            if let Some(index) = state.focus_index
                && let Some(row) = rows.get(index)
            {
                if row.expandable && row.expanded {
                    actions.push(Action::ToggleExpand(row.id.clone()));
                } else if let Some(parent) = parent_index(rows, index) {
                    state.focus_index = Some(parent);
                }
            }
        }
        Some(egui::Key::Enter) => {
            if let Some(index) = state.focus_index
                && let Some(row) = rows.get(index)
            {
                actions.push(Action::Select(row.id.clone()));
            }
        }
        _ => {}
    }
}

fn first_child_index(rows: &[Row], index: usize) -> Option<usize> {
    let depth = rows.get(index)?.depth;
    rows.get(index + 1)
        .filter(|row| row.depth > depth)
        .map(|_| index + 1)
}

fn parent_index(rows: &[Row], index: usize) -> Option<usize> {
    let depth = rows.get(index)?.depth;
    (0..index).rev().find(|&i| rows[i].depth < depth)
}

/// Move focus by `delta` (−1 / +1), wrapping within `len`.
pub fn neighbor_index(current: Option<usize>, len: usize, delta: i32) -> usize {
    if len == 0 {
        return 0;
    }
    let start = current.unwrap_or(if delta > 0 { usize::MAX } else { 0 });
    if delta > 0 {
        if start == usize::MAX {
            0
        } else {
            (start + 1) % len
        }
    } else if start == 0 || start == usize::MAX {
        len - 1
    } else {
        start - 1
    }
}

/// Case-insensitive substring match on label or full DN id.
pub fn row_matches(row: &Row, filter_lower: &str) -> bool {
    if filter_lower.is_empty() {
        return true;
    }
    row.label.to_ascii_lowercase().contains(filter_lower)
        || row.id.to_ascii_lowercase().contains(filter_lower)
}

/// Flat layout: depth zero, stable order, unique ids.
pub fn flatten_rows(rows: &[Row]) -> Vec<Row> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for row in rows {
        if seen.insert(row.id.clone()) {
            let mut flat = row.clone();
            flat.depth = 0;
            out.push(flat);
        }
    }
    out
}

pub fn push_recent(
    recent: &mut Vec<(String, icons::Icon)>,
    dn: &str,
    icon: icons::Icon,
    max: usize,
) {
    if dn.is_empty() {
        return;
    }
    recent.retain(|(existing, _)| existing != dn);
    recent.insert(0, (dn.to_string(), icon));
    recent.truncate(max);
}

pub fn rdn_label(dn: &str) -> &str {
    dn.split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(dn)
}

/// Friendly inline message plus Operation-log detail for an invalid LDAP filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterError {
    /// Shown under the LDAP filter field.
    pub user_message: String,
    /// Written to the Operation log when Search / Save is attempted while invalid.
    pub log_detail: String,
}

impl FilterError {
    fn new(user_message: impl Into<String>, log_detail: impl Into<String>) -> Self {
        Self {
            user_message: user_message.into(),
            log_detail: log_detail.into(),
        }
    }
}

/// Validate a filter string for the sidebar Search mode.
/// Empty is allowed (drafting); non-empty filters must satisfy [`crate::model::bounded_filter`].
pub fn validate_filter(filter: &str) -> Result<(), FilterError> {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    diagnose_filter(trimmed)
}

/// Structural diagnosis matching [`crate::model::bounded_filter`] rules.
fn diagnose_filter(filter: &str) -> Result<(), FilterError> {
    let bytes = filter.as_bytes();
    if bytes.contains(&0) {
        return Err(FilterError::new(
            "Remove null bytes from the filter.",
            "filter contains NUL byte",
        ));
    }
    if bytes.len() > 4096 {
        return Err(FilterError::new(
            "Shorten the filter to 4 KiB or less.",
            format!("filter length {} exceeds 4096 bytes", bytes.len()),
        ));
    }
    if bytes[0] != b'(' {
        return Err(FilterError::new(
            "Wrap the filter in parentheses, e.g. (cn=alice) or (|(cn=a)(uid=b)).",
            "filter does not start with '('",
        ));
    }

    let mut depth = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if i + 2 >= bytes.len()
                    || !bytes[i + 1].is_ascii_hexdigit()
                    || !bytes[i + 2].is_ascii_hexdigit()
                {
                    return Err(FilterError::new(
                        "Use a valid hex escape after \\, e.g. \\2a for *.",
                        format!("invalid \\xx escape at byte {i}"),
                    ));
                }
                i += 2;
            }
            b'(' => {
                depth += 1;
                if depth > 24 {
                    return Err(FilterError::new(
                        "Simplify the filter; nesting is limited to 24 levels.",
                        format!("filter nesting depth exceeds 24 at byte {i}"),
                    ));
                }
            }
            b')' => {
                if depth == 0 {
                    return Err(FilterError::new(
                        "Remove the extra closing parenthesis.",
                        format!("extra ')' at byte {i}"),
                    ));
                }
                depth -= 1;
                if depth == 0 && i + 1 != bytes.len() {
                    return Err(FilterError::new(
                        "Combine multiple filters with (&...) or (|...), e.g. (&(a=1)(b=2)).",
                        format!("adjacent filter content after byte {i}"),
                    ));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err(FilterError::new(
            "Close all parentheses in the filter.",
            format!("unclosed '(' ({depth} level(s) still open)"),
        ));
    }
    // Mirrors bounded_filter: only accept when the walk succeeds.
    if crate::model::bounded_filter(filter) {
        Ok(())
    } else {
        Err(FilterError::new(
            "Use a single framed LDAP filter.",
            "filter failed bounded_filter checks",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, label: &str, depth: usize) -> Row {
        Row {
            id: id.into(),
            label: label.into(),
            depth,
            icon: icons::Icon::Other,
            expandable: false,
            expanded: false,
            child_hint: None,
        }
    }

    #[test]
    fn recent_list_dedupes_and_caps() {
        let mut recent = Vec::new();
        push_recent(
            &mut recent,
            "uid=a,dc=example,dc=org",
            icons::Icon::Person,
            3,
        );
        push_recent(
            &mut recent,
            "uid=b,dc=example,dc=org",
            icons::Icon::Person,
            3,
        );
        push_recent(
            &mut recent,
            "uid=a,dc=example,dc=org",
            icons::Icon::Person,
            3,
        );
        push_recent(
            &mut recent,
            "uid=c,dc=example,dc=org",
            icons::Icon::Person,
            3,
        );
        push_recent(
            &mut recent,
            "uid=d,dc=example,dc=org",
            icons::Icon::Person,
            3,
        );
        assert_eq!(
            recent.iter().map(|(dn, _)| dn.as_str()).collect::<Vec<_>>(),
            vec![
                "uid=d,dc=example,dc=org",
                "uid=c,dc=example,dc=org",
                "uid=a,dc=example,dc=org",
            ]
        );
    }

    #[test]
    fn filter_matches_label_or_dn() {
        let people = row("ou=People,dc=example,dc=org", "ou=People", 1);
        assert!(row_matches(&people, ""));
        assert!(row_matches(&people, "people"));
        assert!(row_matches(&people, "dc=example"));
        assert!(!row_matches(&people, "groups"));
    }

    #[test]
    fn flatten_zeros_depth_and_dedupes() {
        let rows = vec![
            row("dc=example,dc=org", "dc=example", 0),
            row("ou=People,dc=example,dc=org", "ou=People", 1),
            row("ou=People,dc=example,dc=org", "ou=People", 2),
        ];
        let flat = flatten_rows(&rows);
        assert_eq!(flat.len(), 2);
        assert!(flat.iter().all(|r| r.depth == 0));
    }

    #[test]
    fn neighbor_wraps_with_j_k_semantics() {
        assert_eq!(neighbor_index(None, 3, 1), 0);
        assert_eq!(neighbor_index(Some(0), 3, 1), 1);
        assert_eq!(neighbor_index(Some(2), 3, 1), 0);
        assert_eq!(neighbor_index(Some(0), 3, -1), 2);
        assert_eq!(neighbor_index(None, 3, -1), 2);
    }

    #[test]
    fn filter_validation_accepts_balanced_ldap() {
        assert!(validate_filter("").is_ok());
        assert!(validate_filter("(objectClass=*)").is_ok());
        assert!(validate_filter("(|(cn=a)(uid=b))").is_ok());
        assert!(validate_filter("(cn=a").is_err());
        assert!(validate_filter("cn=a").is_err());
        assert!(validate_filter(")(cn=a)(").is_err());
    }

    #[test]
    fn filter_validation_aligns_with_bounded_filter() {
        for filter in [
            "(uid=johann.romero)",
            "(&(objectClass=inetOrgPerson)(sn=Romero))",
        ] {
            assert!(
                validate_filter(filter).is_ok(),
                "validate_filter rejected {filter}"
            );
            assert!(
                crate::model::bounded_filter(filter),
                "bounded_filter rejected {filter}"
            );
        }
        assert!(validate_filter("(a=1)(b=2)").is_err());
        assert!(!crate::model::bounded_filter("(a=1)(b=2)"));
        assert!(validate_filter("(cn=\\zz)").is_err());
        assert!(!crate::model::bounded_filter("(cn=\\zz)"));
        assert!(validate_filter(&format!("(cn={})", "a".repeat(4096))).is_err());
    }

    #[test]
    fn filter_diagnosis_reports_structural_cases() {
        let missing = validate_filter("cn=alice").expect_err("missing parens");
        assert!(
            missing.user_message.contains("parentheses"),
            "{}",
            missing.user_message
        );
        assert!(missing.log_detail.contains("start"));

        let or_plain = validate_filter("a or b").expect_err("plain or");
        assert!(or_plain.user_message.contains("parentheses"));

        let adjacent = validate_filter("(a=1)(b=2)").expect_err("adjacent");
        assert!(
            adjacent.user_message.contains("Combine"),
            "{}",
            adjacent.user_message
        );
        assert!(adjacent.log_detail.contains("adjacent"));

        let adjacent_or = validate_filter("(uid=x) or (sn=y)").expect_err("adjacent or");
        assert!(
            adjacent_or.user_message.contains("Combine"),
            "{}",
            adjacent_or.user_message
        );

        let unclosed = validate_filter("(cn=a").expect_err("unclosed");
        assert!(
            unclosed.user_message.contains("Close all parentheses"),
            "{}",
            unclosed.user_message
        );

        let bad_escape = validate_filter("(cn=\\zz)").expect_err("bad escape");
        assert!(
            bad_escape.user_message.contains("hex escape"),
            "{}",
            bad_escape.user_message
        );
        assert!(bad_escape.log_detail.contains("escape"));

        let oversized = validate_filter(&format!("(cn={})", "a".repeat(4096))).expect_err("size");
        assert!(
            oversized.user_message.contains("4 KiB"),
            "{}",
            oversized.user_message
        );

        let with_nul = validate_filter("(cn=a\0b)").expect_err("nul");
        assert!(
            with_nul.user_message.contains("null"),
            "{}",
            with_nul.user_message
        );

        assert!(validate_filter("(objectClass=*)").is_ok());
        assert!(validate_filter("(&(a=1)(b=2))").is_ok());
    }

    #[test]
    fn overlay_open_blocks_list_key_consume() {
        assert!(list_keys_blocked(false, true));
        assert!(list_keys_blocked(true, false));
        assert!(list_keys_blocked(true, true));
        assert!(!list_keys_blocked(false, false));
    }

    #[test]
    fn mode_switch_clears_focus() {
        let mut state = State {
            focus_index: Some(2),
            ..Default::default()
        };
        state.set_mode(SidebarMode::Search);
        assert_eq!(state.mode, SidebarMode::Search);
        assert!(state.focus_index.is_none());
        state.focus_index = Some(0);
        state.set_mode(SidebarMode::Search);
        assert_eq!(state.focus_index, Some(0));
    }

    #[test]
    fn rdn_label_takes_first_component() {
        assert_eq!(
            rdn_label("uid=alice,ou=People,dc=example,dc=org"),
            "uid=alice"
        );
        assert_eq!(rdn_label("dc=example"), "dc=example");
        assert_eq!(rdn_label(""), "");
    }

    #[test]
    fn tree_parent_and_first_child() {
        let rows = vec![
            row("dc=example,dc=org", "dc=example", 0),
            row("ou=People,dc=example,dc=org", "ou=People", 1),
            row("uid=a,ou=People,dc=example,dc=org", "uid=a", 2),
            row("ou=Groups,dc=example,dc=org", "ou=Groups", 1),
        ];
        assert_eq!(first_child_index(&rows, 0), Some(1));
        assert_eq!(first_child_index(&rows, 1), Some(2));
        assert_eq!(first_child_index(&rows, 2), None);
        assert_eq!(parent_index(&rows, 2), Some(1));
        assert_eq!(parent_index(&rows, 1), Some(0));
        assert_eq!(parent_index(&rows, 0), None);
    }

    fn find_text_pos(shapes: &[egui::epaint::ClippedShape], needle: &str) -> Option<egui::Pos2> {
        fn walk(shape: &egui::epaint::Shape, needle: &str) -> Option<egui::Pos2> {
            match shape {
                egui::epaint::Shape::Text(t) if t.galley.text().contains(needle) => {
                    Some(t.pos + egui::vec2(4.0, 4.0))
                }
                egui::epaint::Shape::Vec(v) => v.iter().find_map(|s| walk(s, needle)),
                _ => None,
            }
        }
        shapes.iter().find_map(|s| walk(&s.shape, needle))
    }

    fn find_exact_text_pos(
        shapes: &[egui::epaint::ClippedShape],
        exact: &str,
    ) -> Option<egui::Pos2> {
        fn walk(shape: &egui::epaint::Shape, exact: &str) -> Option<egui::Pos2> {
            match shape {
                egui::epaint::Shape::Text(t) if t.galley.text() == exact => {
                    Some(t.pos + egui::vec2(4.0, 4.0))
                }
                egui::epaint::Shape::Vec(v) => v.iter().find_map(|s| walk(s, exact)),
                _ => None,
            }
        }
        shapes.iter().find_map(|s| walk(&s.shape, exact))
    }

    fn screen_input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(420.0, 720.0),
            )),
            events,
            ..Default::default()
        }
    }

    fn paint_sidebar(
        ctx: &egui::Context,
        events: Vec<egui::Event>,
        state: &mut State,
        browse_rows: &[Row],
    ) -> (Vec<Action>, egui::FullOutput) {
        let mut search_filter = String::new();
        let mut search_base = String::new();
        let mut search_scope = 2usize;
        let mut page_size = 50u16;
        let mut search_attrs = String::new();
        let mut request_policy = crate::controls::RequestPolicy::default();
        let mut actions = Vec::new();
        let out = ctx.run_ui(screen_input(events), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                actions = show(
                    ui,
                    state,
                    Data {
                        busy: false,
                        connected: true,
                        selected_dn: None,
                        browse_rows,
                        search_filter: &mut search_filter,
                        search_base: &mut search_base,
                        search_scope: &mut search_scope,
                        page_size: &mut page_size,
                        search_attrs: &mut search_attrs,
                        request_policy: &mut request_policy,
                        search_result_count: 0,
                        search_has_more: false,
                        search_warning: None,
                        filter_error: None,
                        overlay_open: false,
                        painted_browse: None,
                    },
                );
            });
        });
        (actions, out)
    }

    fn click_events(pos: egui::Pos2, pressed: bool) -> Vec<egui::Event> {
        vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            },
        ]
    }

    #[test]
    fn pill_row_label_click_selects_and_caret_toggles_expand() {
        let ctx = egui::Context::default();
        icons::install_font(&ctx);
        let mut warm = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |_| {});
        });
        warm.textures_delta.clear();

        let browse_rows = [Row {
            id: "ou=People,dc=example,dc=org".into(),
            label: "ou=People".into(),
            depth: 0,
            icon: icons::Icon::Ou,
            expandable: true,
            expanded: false,
            child_hint: Some(3),
        }];
        let mut state = State::default();

        let mut label_pos = None;
        let mut caret_pos = None;
        for _ in 0..3 {
            let (_actions, mut out) = paint_sidebar(&ctx, vec![], &mut state, &browse_rows);
            label_pos = find_text_pos(&out.shapes, "ou=People").or(label_pos);
            caret_pos =
                find_exact_text_pos(&out.shapes, &icons::Icon::CaretRight.glyph().to_string())
                    .or(caret_pos);
            out.textures_delta.clear();
        }
        let label_pos = label_pos.expect("pill label/icon text rendered");
        let caret_pos = caret_pos.expect("expand caret rendered");

        let mut select_actions = Vec::new();
        for pressed in [true, false] {
            let (actions, mut out) = paint_sidebar(
                &ctx,
                click_events(label_pos, pressed),
                &mut state,
                &browse_rows,
            );
            select_actions = actions;
            out.textures_delta.clear();
        }
        assert!(
            select_actions
                .iter()
                .any(|a| a == &Action::Select("ou=People,dc=example,dc=org".into())),
            "clicking the label/icon area must emit Select, got {select_actions:?}"
        );

        let mut expand_actions = Vec::new();
        for pressed in [true, false] {
            let (actions, mut out) = paint_sidebar(
                &ctx,
                click_events(caret_pos, pressed),
                &mut state,
                &browse_rows,
            );
            expand_actions = actions;
            out.textures_delta.clear();
        }
        assert!(
            expand_actions
                .iter()
                .any(|a| a == &Action::ToggleExpand("ou=People,dc=example,dc=org".into())),
            "clicking the caret must emit ToggleExpand, got {expand_actions:?}"
        );
    }
}
