//! Rex-style sidebar for Prototype 1: icon header, Browse|Search mode, pill tree/results,
//! and a bottom-pinned filter. Self-contained so the shell branch can own top bar / drawers.
use super::{icons, theme};
use crate::model::Entry;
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
    pub search_results: &'a [Entry],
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

/// Paint the Rex sidebar. Returns host actions to apply after the frame.
pub fn show(ui: &mut egui::Ui, state: &mut State, mut data: Data<'_>) -> Vec<Action> {
    let mut actions = Vec::new();
    if state.collapsed {
        ui.vertical_centered(|ui| {
            if icons::compact(ui, icons::Icon::Sidebar, "Expand sidebar (Cmd/Ctrl+B)").clicked() {
                state.collapsed = false;
                actions.push(Action::ToggleCollapse);
            }
        });
        return actions;
    }

    egui::Panel::bottom("proto1-sidebar-footer")
        .resizable(false)
        .show_separator_line(true)
        .show(ui, |ui| footer(ui, state, &mut actions));

    egui::CentralPanel::default()
        .frame(egui::Frame::NONE)
        .show(ui, |ui| {
            header(ui, state, &mut actions);
            ui.add_space(6.0);
            mode_toggle(ui, state);
            ui.add_space(6.0);

            match state.mode {
                SidebarMode::Browse => browse_body(ui, state, &mut data, &mut actions),
                SidebarMode::Search => search_body(ui, state, &mut data, &mut actions),
            }
        });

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
                    if ui.button("Import LDIF…").clicked() {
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
    let mut rows: Vec<Row> = data
        .browse_rows
        .iter()
        .filter(|row| row_matches(row, &filter))
        .cloned()
        .collect();
    if state.layout == ListLayout::Flat {
        rows = flatten_rows(&rows);
    }

    let selected = data.selected_dn.map(str::to_string);
    handle_list_keys(ui, state, &rows, data.overlay_open, actions);

    if !state.recent.is_empty() && filter.is_empty() {
        ui.label(
            egui::RichText::new("Recent")
                .small()
                .color(theme::colors(ui).muted),
        );
        for (dn, icon) in state.recent.iter().take(6) {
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
    ui.label(
        egui::RichText::new("LDAP filter")
            .small()
            .color(theme::colors(ui).muted),
    );
    let filter_response = ui.add(
        egui::TextEdit::singleline(data.search_filter)
            .id_salt("proto1-search-filter")
            .hint_text("(objectClass=*)")
            .desired_width(f32::INFINITY),
    );
    if state.focus_search_filter {
        filter_response.request_focus();
        state.focus_search_filter = false;
    }
    if filter_response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
        actions.push(Action::RunSearch);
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
        if theme::primary(
            ui,
            &icons::Icon::Search.text("Search"),
            data.connected && !data.busy,
        )
        .clicked()
        {
            actions.push(Action::RunSearch);
        }
    });

    ui.horizontal_wrapped(|ui| {
        for (label, filter) in SEARCH_PRESETS {
            if ui.small_button(label).clicked() {
                *data.search_filter = filter.to_string();
            }
        }
    });

    egui::CollapsingHeader::new("Options")
        .default_open(false)
        .show(ui, |ui| {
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
        });

    if let Some(err) = data.filter_error {
        ui.colored_label(theme::colors(ui).error, err);
    }

    if let Some(warning) = data.search_warning {
        ui.small(warning);
    }

    let results: Vec<Row> = data
        .search_results
        .iter()
        .map(|entry| Row {
            id: entry.dn.clone(),
            label: rdn_label(&entry.dn).to_string(),
            depth: 0,
            icon: icons::node_icon(&entry.values("objectClass"), &entry.dn),
            expandable: false,
            expanded: false,
            child_hint: None,
        })
        .collect();

    handle_list_keys(ui, state, &results, data.overlay_open, actions);

    egui::ScrollArea::vertical()
        .id_salt("proto1-sidebar-search")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if results.is_empty() {
                ui.small("Run a search to list matching entries here.");
                return;
            }
            for (index, row) in results.iter().enumerate() {
                let is_selected = data.selected_dn == Some(row.id.as_str());
                let focused = state.focus_index == Some(index);
                let response = pill_row(
                    ui,
                    row,
                    PillOpts {
                        selected: is_selected,
                        focused,
                        show_tree: false,
                        busy: data.busy,
                    },
                );
                if response.row.clicked() {
                    state.focus_index = Some(index);
                    actions.push(Action::Select(row.id.clone()));
                }
            }
            if data.search_has_more
                && ui
                    .add_enabled(!data.busy, egui::Button::new("Load more…"))
                    .clicked()
            {
                actions.push(Action::LoadMoreSearch);
            }
        });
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

/// Validate a filter string for the sidebar Search mode (empty is allowed; unbalanced parens fail).
pub fn validate_filter(filter: &str) -> Result<(), String> {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let mut depth = 0i32;
    for ch in trimmed.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err("Unbalanced filter parentheses".into());
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("Unbalanced filter parentheses".into());
    }
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return Err("LDAP filter must be wrapped in parentheses".into());
    }
    Ok(())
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
                        search_results: &[],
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
