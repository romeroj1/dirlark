//! macOS application menu with an explicit Check for Updates... item.
//!
//! Replaces winit's default app menu via `muda` (safe API; no `unsafe` in this crate).
//! Menu item clicks are polled through [`take_check_for_updates`].
//!
//! Menu handles are main-thread only (`Rc`), so they live in a `thread_local`.

use muda::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu};
use std::cell::RefCell;

const CHECK_FOR_UPDATES_ID: &str = "dirlark.check-for-updates";

struct InstalledMenu {
    // Keep menu graph alive for the process lifetime on the UI thread.
    _menu: Menu,
    _app: Submenu,
    _check: MenuItem,
    _keepers: Vec<PredefinedMenuItem>,
}

thread_local! {
    static MENU: RefCell<Option<InstalledMenu>> = const { RefCell::new(None) };
}

/// Install (once per UI thread) the DIRLARK application menu including Check for Updates...
pub fn install() {
    MENU.with(|slot| {
        if slot.borrow().is_some() {
            return;
        }
        let menu = Menu::new();
        let app = Submenu::new("DIRLARK", true);
        let check = MenuItem::with_id(CHECK_FOR_UPDATES_ID, "Check for Updates...", true, None);
        let about = PredefinedMenuItem::about(Some("About DIRLARK"), None);
        let sep1 = PredefinedMenuItem::separator();
        let sep2 = PredefinedMenuItem::separator();
        let services = PredefinedMenuItem::services(None);
        let sep3 = PredefinedMenuItem::separator();
        let hide = PredefinedMenuItem::hide(None);
        let hide_others = PredefinedMenuItem::hide_others(None);
        let show_all = PredefinedMenuItem::show_all(None);
        let sep4 = PredefinedMenuItem::separator();
        let quit = PredefinedMenuItem::quit(None);
        let _ = app.append_items(&[
            &about,
            &sep1,
            &check,
            &sep2,
            &services,
            &sep3,
            &hide,
            &hide_others,
            &show_all,
            &sep4,
            &quit,
        ]);
        let _ = menu.append(&app);
        menu.init_for_nsapp();
        *slot.borrow_mut() = Some(InstalledMenu {
            _menu: menu,
            _app: app,
            _check: check,
            _keepers: vec![
                about,
                sep1,
                sep2,
                services,
                sep3,
                hide,
                hide_others,
                show_all,
                sep4,
                quit,
            ],
        });
    });
}

/// Drain pending menu events; returns true if Check for Updates... was chosen.
pub fn take_check_for_updates() -> bool {
    let want = MenuId::new(CHECK_FOR_UPDATES_ID);
    let mut hit = false;
    while let Ok(event) = MenuEvent::receiver().try_recv() {
        if event.id == want {
            hit = true;
        }
    }
    hit
}
