#![windows_subsystem = "windows"]
mod actions;
mod catalog;
mod cleanup;
mod dialogs;
mod icons;
mod locale;
mod preferences;
mod shortcuts;
mod store;
use catalog::App;
use icons::{Icon, IconLoader};
use preferences::{Preferences, DEFAULT_WIDTHS};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    mem::{size_of, zeroed},
    ptr::{null, null_mut},
    sync::mpsc::{channel, Receiver},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::DwmSetWindowAttribute, Gdi::*},
    System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    UI::{
        Controls::{Dialogs::*, SetWindowTheme, WM_MOUSELEAVE},
        Input::KeyboardAndMouse::*,
        WindowsAndMessaging::*,
    },
};
// Windows themes popup menus separately from the non-client area.
// Resolve optional UXTheme functions only on Windows 10 1903+.
unsafe fn menu_theme(dark: bool) {
    let build = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_value::<String, _>("CurrentBuildNumber"))
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or_default();
    if build < 18362 {
        return;
    }
    let module = GetModuleHandleW(wide("uxtheme.dll").as_ptr());
    if module.is_null() {
        return;
    }
    if let (Some(mode), Some(flush)) = (
        GetProcAddress(module, 135usize as _),
        GetProcAddress(module, 136usize as _),
    ) {
        let set: unsafe extern "system" fn(i32) -> i32 = std::mem::transmute(mode);
        let flush: unsafe extern "system" fn() = std::mem::transmute(flush);
        set(if dark { 2 } else { 3 });
        flush();
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn rgb(v: u32) -> u32 {
    v * 0x010101
}
fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}
fn message(h: HWND, s: &str, flags: u32) -> i32 {
    dialogs::message(h, "Saturn Uninstaller", s, flags)
}
fn confirm(h: HWND, s: &str) -> bool {
    message(h, s, MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES
}
const ROW: i32 = 24;
const TOOLBAR_HEIGHT: i32 = 32;
const HEAD: i32 = TOOLBAR_HEIGHT + 25;
const STATUS_HEIGHT: i32 = 20;
const MAIN_WINDOW_STYLE: u32 = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
const WINDOW_WIDTH: i32 = 570;
const WINDOW_HEIGHT: i32 = 674;
const SEARCH_BUTTON_WIDTH: i32 = 30;
const LANG: &str = include_str!("lang.tsv");
const MENUS: [usize; 4] = [1, 4, 18, 28];
const HOVER_TIMER: usize = 2;
const CATALOG_ANIMATION_TIMER: usize = 3;
const CATALOG_ROW_DELAY: Duration = Duration::from_millis(12);
const CATALOG_ROW_DURATION: Duration = Duration::from_millis(155);
const CATALOG_ANIMATED_ROWS: usize = 15;
const PROGRAM_ICON: u16 = 101;

fn catalog_row_motion(elapsed: Duration, row: usize) -> (i32, f32) {
    let delay = CATALOG_ROW_DELAY * row.min(CATALOG_ANIMATED_ROWS - 1) as u32;
    let progress =
        (elapsed.saturating_sub(delay).as_secs_f32() / CATALOG_ROW_DURATION.as_secs_f32()).min(1.0);
    let remaining = (1.0 - progress).powi(3);
    (-(14.0 * remaining).round() as i32, 1.0 - remaining)
}

const HOVER_DURATION: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hover {
    Row(usize),
    Menu(usize),
    Search,
}

fn search_pill(width: i32) -> RECT {
    rect(width - 194, 5, width - 10, 27)
}

fn search_field(width: i32) -> RECT {
    let pill = search_pill(width);
    rect(
        pill.left + 25,
        pill.top + 3,
        pill.right - 24,
        pill.bottom - 2,
    )
}

fn search_bg(dark: bool) -> u32 {
    if dark {
        44
    } else {
        235
    }
}

unsafe fn draw_search_glyph(dc: HDC, x: i32, y: i32, color: u32) {
    let pen = CreatePen(PS_SOLID, 1, rgb(color));
    let previous_pen = SelectObject(dc, pen);
    let previous_brush = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
    Ellipse(dc, x - 6, y - 5, x + 4, y + 5);
    MoveToEx(dc, x + 2, y + 3, null_mut());
    LineTo(dc, x + 7, y + 8);
    SelectObject(dc, previous_brush);
    SelectObject(dc, previous_pen);
    DeleteObject(pen);
}
unsafe fn draw_clear_glyph(dc: HDC, x: i32, y: i32, color: u32) {
    let pen = CreatePen(PS_SOLID, 1, rgb(color));
    let previous = SelectObject(dc, pen);
    MoveToEx(dc, x - 3, y - 3, null_mut());
    LineTo(dc, x + 4, y + 4);
    MoveToEx(dc, x + 3, y - 3, null_mut());
    LineTo(dc, x - 4, y + 4);
    SelectObject(dc, previous);
    DeleteObject(pen);
}

#[derive(Default)]
struct PaintBuffer {
    dc: HDC,
    bitmap: HBITMAP,
    original: HGDIOBJ,
    width: i32,
    height: i32,
}

impl PaintBuffer {
    unsafe fn for_paint(&mut self, target: HDC, width: i32, height: i32) -> HDC {
        if self.dc.is_null() {
            self.dc = CreateCompatibleDC(target);
            if self.dc.is_null() {
                return target;
            }
        }
        if width > self.width || height > self.height {
            let width = width.max(self.width);
            let height = height.max(self.height);
            let bitmap = CreateCompatibleBitmap(target, width, height);
            if bitmap.is_null() {
                return target;
            }
            let previous = SelectObject(self.dc, bitmap);
            if self.bitmap.is_null() {
                self.original = previous;
            } else {
                DeleteObject(self.bitmap);
            }
            self.bitmap = bitmap;
            self.width = width;
            self.height = height;
        }
        self.dc
    }
}

impl Drop for PaintBuffer {
    fn drop(&mut self) {
        unsafe {
            if !self.bitmap.is_null() {
                SelectObject(self.dc, self.original);
                DeleteObject(self.bitmap);
            }
            if !self.dc.is_null() {
                DeleteDC(self.dc);
            }
        }
    }
}

struct Ui {
    h: HWND,
    edit: HWND,
    font: HFONT,
    menu_widths: [i32; 4],
    apps: Vec<App>,
    rows: Vec<usize>,
    selected: Vec<usize>,
    icon_keys: Vec<Option<String>>,
    icon_cache: HashMap<String, Icon>,
    icon_results: [Option<Receiver<(String, Icon)>>; 2],
    search_names: Vec<String>,
    buffer: PaintBuffer,
    hover: Option<Hover>,
    previous_hover: Option<Hover>,
    hover_started: Instant,
    catalog_animation: Option<Instant>,
    tracking_mouse: bool,
    offset: usize,
    sort: usize,
    asc: bool,
    store: bool,
    displayed_store: bool,
    theme: usize,
    dark: bool,
    lang: usize,
    loads: [Option<Receiver<Result<Vec<App>, String>>>; 2],
    catalogs: [Option<Vec<App>>; 2],
    sizes: Option<SizeScan>,
    job: Option<Receiver<InstallerResult>>,
    pending: Option<(App, bool)>,
    widths: [i32; 2],
    position: Option<[i32; 2]>,
    drag: usize,
    anchor: usize,
    query: String,
    search_open: bool,
    previous_run: u64,
}
struct InstallerResult {
    outcome: Result<actions::UninstallOutcome, String>,
    scope: Option<cleanup::InstallScope>,
}
struct SizeScan {
    results: Receiver<(usize, u64)>,
    stop: Arc<AtomicBool>,
}

impl Drop for SizeScan {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}
fn icon_key(app: &App) -> Option<String> {
    if !app.package.is_empty() {
        return Some(format!(
            "package:{}:{}:{}:{}",
            app.package, app.aumid, app.location, app.logo
        ));
    }
    (!app.icon.is_empty()).then(|| app.icon.clone())
}
fn menu_items(group: usize, store: bool) -> &'static [usize] {
    match group {
        1 => &[2, 0, 3],
        4 if store => &[5, 0, 15, 14, 17],
        4 => &[5, 6, 0, 7, 9, 0, 11, 12, 16, 13, 17],
        18 => &[19, 20, 0, 21, 22, 0, 23, 27],
        28 => &[29, 30],
        _ => &[],
    }
}
impl Ui {
    fn t(&self, n: usize) -> &'static str {
        locale::word(self.lang, n)
    }
    fn client(&self) -> RECT {
        unsafe {
            let mut r = zeroed();
            GetClientRect(self.h, &mut r);
            r
        }
    }
    fn visible(&self) -> usize {
        ((self.client().bottom - HEAD - STATUS_HEIGHT) / ROW).max(1) as usize
    }
    unsafe fn position_search(&self, width: i32) {
        let box_rect = search_field(width);
        MoveWindow(
            self.edit,
            box_rect.left,
            box_rect.top,
            box_rect.right - box_rect.left,
            box_rect.bottom - box_rect.top,
            1,
        );
    }

    unsafe fn show_search(&mut self, open: bool) {
        self.search_open = open;
        if open {
            self.position_search(self.client().right);
            ShowWindow(self.edit, SW_SHOW);
            SetFocus(self.edit);
        } else {
            ShowWindow(self.edit, SW_HIDE);
            if !self.query.is_empty() {
                SetWindowTextW(self.edit, wide("").as_ptr());
                self.query.clear();
                self.update();
            }
            SetFocus(self.h);
        }
        self.redraw();
    }
    unsafe fn search_hint(&self) {
        let label = if self.lang == 0 {
            "Search apps"
        } else {
            self.t(34)
        };
        SendMessageW(self.edit, 0x1501, 1, wide(label).as_ptr() as _);
    }
    fn redraw(&self) {
        unsafe {
            InvalidateRect(self.h, null(), 0);
        }
    }
    fn update(&mut self) {
        let q = self.query.to_lowercase();
        self.rows = (0..self.apps.len())
            .filter(|&i| self.search_names[i].contains(&q))
            .collect();
        self.rows.sort_by(|&left, &right| {
            let (a, b) = (&self.apps[left], &self.apps[right]);
            let cmp = match self.sort {
                1 => a.size.cmp(&b.size),
                2 => a.date.cmp(&b.date),
                _ => self.search_names[left].cmp(&self.search_names[right]),
            };
            if self.asc {
                cmp
            } else {
                cmp.reverse()
            }
        });
        self.selected.clear();
        self.anchor = 0;
        self.offset = 0;
        self.hover = None;
        self.previous_hover = None;
        if let Some(&i) = self.rows.first() {
            self.selected.push(i)
        }
        self.redraw();
    }
    fn loading(&self) -> bool {
        self.loads[self.store as usize].is_some()
    }

    fn request_catalog(&mut self, store: bool) {
        let slot = store as usize;
        if self.loads[slot].is_some() {
            return;
        }
        let (send, receive) = channel();
        self.loads[slot] = Some(receive);
        std::thread::spawn(move || {
            let _ = send.send(if store {
                catalog::store()
            } else {
                Ok(catalog::desktop())
            });
        });
    }

    fn refresh(&mut self) {
        if self.job.is_none() {
            self.request_catalog(self.store);
            self.redraw();
        }
    }

    fn start_icons(&mut self, slot: usize, apps: &[App]) {
        let mut keys = HashSet::new();
        let todo: Vec<_> = apps
            .iter()
            .filter_map(|app| {
                let key = icon_key(app)?;
                if self.icon_cache.contains_key(&key) || !keys.insert(key.clone()) {
                    return None;
                }
                Some((key, app.clone()))
            })
            .collect();
        if todo.is_empty() {
            return;
        }
        let (send, receive) = channel();
        self.icon_results[slot] = Some(receive);
        std::thread::spawn(move || {
            let loader = IconLoader::new();
            for (key, app) in todo {
                if let Some(icon) = loader.load(&app) {
                    if send.send((key, icon)).is_err() {
                        break;
                    }
                }
            }
        });
    }

    fn show_catalog(&mut self, slot: usize) {
        let Some(apps) = &self.catalogs[slot] else {
            return;
        };
        let animate = self.apps.is_empty() || self.displayed_store != (slot != 0);
        self.apps = apps.clone();
        self.displayed_store = slot != 0;
        self.search_names = self
            .apps
            .iter()
            .map(|app| app.name.to_lowercase())
            .collect();
        self.icon_keys = self.apps.iter().map(icon_key).collect();
        let store = self.displayed_store;
        let apps = self.apps.clone();
        let (send, receive) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        self.sizes = Some(SizeScan {
            results: receive,
            stop: Arc::clone(&stop),
        });
        std::thread::spawn(move || {
            if store {
                for (i, app) in apps.iter().enumerate() {
                    if app.size == 0 {
                        let Some(bytes) = catalog::package_bytes(app, &stop) else {
                            break;
                        };
                        if send.send((i, bytes)).is_err() {
                            break;
                        }
                    }
                }
            } else {
                for job in catalog::desktop_size_jobs(&apps) {
                    let Some(bytes) = job.measure(&stop) else {
                        break;
                    };
                    if send.send((job.index, bytes)).is_err() {
                        break;
                    }
                }
            }
        });
        self.update();
        if animate && !self.rows.is_empty() {
            self.catalog_animation = Some(Instant::now());
            unsafe { SetTimer(self.h, CATALOG_ANIMATION_TIMER, 15, None) };
        }
    }

    fn finish_catalog_animation(&mut self) {
        if self.catalog_animation.take().is_some() {
            unsafe { KillTimer(self.h, CATALOG_ANIMATION_TIMER) };
            self.redraw();
        }
    }

    fn poll(&mut self) {
        for slot in 0..2 {
            if let Some(result) =
                self.loads[slot]
                    .as_ref()
                    .and_then(|receive| match receive.try_recv() {
                        Ok(result) => Some(result),
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            Some(Err("Application inventory scan ended early.".into()))
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => None,
                    })
            {
                self.loads[slot] = None;
                match result {
                    Ok(apps) => {
                        self.start_icons(slot, &apps);
                        self.catalogs[slot] = Some(apps);
                        if slot == self.store as usize {
                            self.show_catalog(slot);
                        }
                    }
                    Err(error) if slot == self.store as usize => {
                        self.store = self.displayed_store;
                        message(self.h, &error, MB_ICONERROR);
                        self.redraw();
                    }
                    Err(_) => (),
                }
            }
        }
        let mut images_changed = false;
        for rx in self.icon_results.iter().flatten() {
            for (key, icon) in rx.try_iter() {
                images_changed = true;
                self.icon_cache.insert(key, icon);
            }
        }
        if images_changed {
            self.redraw();
        }
        if let Some(scan) = &self.sizes {
            let mut changed = false;
            for (i, size) in scan.results.try_iter() {
                self.apps[i].size = size;
                if let Some(apps) = &mut self.catalogs[self.displayed_store as usize] {
                    if let Some(cached) = apps.get_mut(i) {
                        let displayed = &self.apps[i];
                        if cached.package == displayed.package
                            && cached.key == displayed.key
                            && cached.user == displayed.user
                            && cached.wow == displayed.wow
                            && cached.msi_sid == displayed.msi_sid
                            && cached.location == displayed.location
                        {
                            cached.size = size;
                        }
                    }
                }
                changed = true
            }
            if changed {
                if self.sort == 1 {
                    self.rows.sort_by_key(|&i| self.apps[i].size);
                    if !self.asc {
                        self.rows.reverse()
                    }
                    self.anchor = self
                        .selected
                        .first()
                        .and_then(|i| self.rows.iter().position(|v| v == i))
                        .unwrap_or(0);
                }
                self.redraw()
            }
        }
        let job_result = self.job.as_ref().map(Receiver::try_recv);
        if matches!(
            job_result,
            Some(Err(std::sync::mpsc::TryRecvError::Disconnected))
        ) {
            self.job = None;
            self.pending = None;
            message(
                self.h,
                "The uninstaller stopped before reporting a result.",
                MB_ICONERROR,
            );
            self.refresh();
        }
        if let Some(Ok(result)) = job_result {
            self.job = None;
            if let Some((app, modify)) = self.pending.take() {
                use actions::UninstallOutcome::*;
                match result.outcome {
                    Err(error) if !modify && app.package.is_empty() && app.current() => {
                        let prompt = format!(
                            "{}\n\n{}\n\n{}",
                            app.name,
                            error,
                            locale::description(locale::Text::UninstallFailed)
                        );
                        if confirm(self.h, &prompt) {
                            self.cleanup(&app, result.scope, true);
                        }
                    }
                    Err(error) => {
                        message(self.h, &error, MB_ICONERROR);
                    }
                    Ok(Completed)
                        if !modify && app.package.is_empty() && app.registration_absent() =>
                    {
                        self.cleanup(&app, result.scope, false)
                    }
                    Ok(StoreRemoved {
                        family_absent: Ok(true),
                    }) => self.cleanup(&app, None, false),
                    Ok(StoreRemoved {
                        family_absent: Err(error),
                    }) => {
                        message(
                            self.h,
                            &format!("The package was removed. Windows could not verify whether its family is still registered.\n\n{error}"),
                            MB_ICONWARNING,
                        );
                    }
                    Ok(RestartRequired) => {
                        message(
                            self.h,
                            "Restart Windows to complete the installer changes.",
                            MB_ICONINFORMATION,
                        );
                    }
                    Ok(WindowsRemovalRequired) => {
                        if confirm(
                            self.h,
                            "Microsoft Edge refused command-line removal (code 532).\n\nOpen Windows Apps settings to use the Windows uninstall option?",
                        ) {
                            if let Err(error) = actions::open("ms-settings:appsfeatures") {
                                message(self.h, &error, MB_ICONERROR);
                            }
                        }
                    }
                    Ok(
                        Completed
                        | Cancelled
                        | RestartInitiated
                        | StoreRemoved {
                            family_absent: Ok(false),
                        },
                    ) => (),
                }
            }
            self.refresh()
        }
    }
    fn cleanup(&self, app: &App, scope: Option<cleanup::InstallScope>, force: bool) {
        cleanup::show(self.h, app, &self.apps, self.dark, scope, force);
    }
    fn remove(&self, app: &App) {
        if confirm(
            self.h,
            &format!(
                "{}\n\n{}\n{}",
                locale::text(locale::Text::RemoveEntry),
                app.name,
                app.registry()
            ),
        ) {
            if let Err(e) = app.remove_entry() {
                message(
                    self.h,
                    &format!(
                        "{}\n\n{e}",
                        locale::description(locale::Text::RemoveEntryFailed)
                    ),
                    MB_ICONERROR,
                );
            }
        }
    }
    unsafe fn theme(&mut self) {
        self.dark = match self.theme {
            25 => false,
            26 => true,
            _ => {
                winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
                    .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
                    .and_then(|k| k.get_value::<u32, _>("AppsUseLightTheme"))
                    .unwrap_or(1)
                    == 0
            }
        };
        let flag = self.dark as u32;
        DARK_EDIT.set(self.dark);
        dialogs::use_dark_theme(self.dark);
        menu_theme(self.dark);
        DwmSetWindowAttribute(self.h, 20, &flag as *const _ as _, 4);
        SetWindowTheme(
            self.h,
            wide(if self.dark {
                "DarkMode_Explorer"
            } else {
                "Explorer"
            })
            .as_ptr(),
            null(),
        );
        InvalidateRect(self.edit, null(), 1);
        self.redraw()
    }
    unsafe fn popup(&mut self, group: usize, x: i32, y: i32) {
        let menu = CreatePopupMenu();
        let add = |m: HMENU, id: usize, label: &str, flags: u32| {
            AppendMenuW(m, flags, id, wide(label).as_ptr());
        };
        let selected = self.selected.first().map(|&i| &self.apps[i]);
        let many = self.selected.len() > 1;
        let ids = menu_items(group, self.store);
        for &id in ids {
            if id == 0 {
                add(menu, 0, "", MF_SEPARATOR);
                continue;
            }
            let mut flags = 0;
            if (self.job.is_some() && matches!(id, 19..=21)) || (self.loading() && id == 2) {
                flags |= MF_GRAYED;
            }
            if group == 4
                && (self.loading()
                    || self.job.is_some()
                    || selected.is_none()
                    || many && !matches!(id, 7 | 9))
            {
                flags |= MF_GRAYED
            }
            if let Some(app) = selected {
                if match id {
                    6 => app.modify.is_empty(),
                    12 | 15 => app.location.is_empty(),
                    16 => app.source.is_empty(),
                    13 => !app.site.starts_with("https://") && !app.site.starts_with("http://"),
                    _ => false,
                } {
                    flags |= MF_GRAYED
                }
            }
            if (id == 19 && !self.store) || (id == 20 && self.store) {
                flags |= MF_CHECKED
            }
            if matches!(id, 23 | 27 | 17) {
                let sub = CreatePopupMenu();
                if id == 23 {
                    for n in 24..=26 {
                        add(
                            sub,
                            n,
                            self.t(n),
                            if self.theme == n { MF_CHECKED } else { 0 },
                        );
                    }
                }
                if id == 27 {
                    for (n, row) in locale::rows().iter().enumerate() {
                        add(
                            sub,
                            n + 200,
                            row[0],
                            if n == self.lang { MF_CHECKED } else { 0 },
                        );
                    }
                }
                if id == 17 {
                    if let Some(a) = selected {
                        add(sub, 17, &a.name.replace('&', "&&"), 0);
                        if !a.publisher.is_empty() {
                            add(sub, 117, &a.publisher.replace('&', "&&"), 0);
                        }
                    }
                }
                add(menu, sub as usize, self.t(id), flags | MF_POPUP);
            } else {
                let label = self.t(if many && matches!(id, 7 | 9) {
                    id + 1
                } else {
                    id
                });
                let key = match id {
                    2 => "\tCtrl+S",
                    5 => "\tEnter",
                    7 => "\tShift+Del",
                    9 => "\tDel",
                    21 => "\tF5",
                    _ => "",
                };
                add(menu, id, &format!("{label}{key}"), flags);
            }
        }
        let mut p = POINT { x, y };
        ClientToScreen(self.h, &mut p);
        let id = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            p.x,
            p.y,
            0,
            self.h,
            null(),
        ) as usize;
        DestroyMenu(menu);
        if id != 0 {
            PostMessageW(self.h, WM_APP + 1, id, 0);
        }
    }
    unsafe fn action(&mut self, id: usize) {
        match id {
            2 if !self.loading() => {
                let mut buf = [0u16; 1024];
                let filter = wide(&format!(
                    "{} (*.html)\0*.html\0{} (*.*)\0*.*\0",
                    locale::text(locale::Text::HtmlFiles),
                    locale::text(locale::Text::AllFiles),
                ));
                let ext = wide("html");
                let mut of: OPENFILENAMEW = zeroed();
                of.lStructSize = size_of::<OPENFILENAMEW>() as u32;
                of.hwndOwner = self.h;
                of.lpstrFilter = filter.as_ptr();
                of.nFilterIndex = 1;
                of.lpstrFile = buf.as_mut_ptr();
                of.nMaxFile = 1024;
                of.lpstrDefExt = ext.as_ptr();
                of.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
                if GetSaveFileNameW(&mut of) != 0 {
                    let path =
                        String::from_utf16_lossy(&buf[..buf.iter().position(|&n| n == 0).unwrap()]);
                    if let Err(e) = catalog::export(
                        std::path::Path::new(&path),
                        &self.rows.iter().map(|&i| &self.apps[i]).collect::<Vec<_>>(),
                    ) {
                        message(self.h, &e.to_string(), MB_ICONERROR);
                    }
                }
            }
            3 => {
                PostMessageW(self.h, WM_CLOSE, 0, 0);
            }
            19 | 20 if self.job.is_none() => {
                let store = id == 20;
                if store == self.store {
                    return;
                }
                self.store = store;
                self.query.clear();
                SetWindowTextW(self.edit, wide("").as_ptr());
                let slot = store as usize;
                if self.catalogs[slot].is_some() {
                    self.show_catalog(slot);
                } else {
                    self.request_catalog(store);
                    self.redraw();
                }
            }
            21 => self.refresh(),
            22 => {
                self.widths = DEFAULT_WIDTHS;
                self.redraw()
            }
            24..=26 => {
                self.theme = id;
                self.theme()
            }
            29 => {
                let title = locale::text(locale::Text::About)
                    .replace("Geek Uninstaller", "Saturn Uninstaller")
                    .replace("GeekUninstaller", "Saturn Uninstaller");
                dialogs::message(
                    self.h,
                    &title,
                    concat!(
                        "Saturn Uninstaller ",
                        env!("CARGO_PKG_VERSION"),
                        "\nWindows application manager · Rust"
                    ),
                    MB_ICONINFORMATION,
                );
            }
            30 => {
                if let Err(error) =
                    actions::open("https://github.com/sloppatore/saturn-uninstaller")
                {
                    message(self.h, &error, MB_ICONERROR);
                }
            }
            200..=299 if id - 200 < locale::rows().len() => {
                self.lang = id - 200;
                locale::select(self.lang);
                self.measure_menus();
                self.search_hint();
                self.redraw()
            }
            _ if !self.selected.is_empty() && self.job.is_none() && !self.loading() => {
                let app = self.apps[self.selected[0]].clone();
                if self.selected.len() > 1 && !matches!(id, 7 | 9) {
                    return;
                }
                match id {
                    5 | 6 => {
                        let modify = id == 6;
                        if modify && app.modify.is_empty() {
                            return;
                        }
                        if !confirm(
                            self.h,
                            &format!(
                                "{}\n\n{}?",
                                app.name,
                                self.t(id).replace('&', "").trim_end_matches(['.', '…'])
                            ),
                        ) {
                            return;
                        }
                        let (tx, rx) = channel();
                        self.pending = Some((app.clone(), modify));
                        self.job = Some(rx);
                        let inventory = if !modify && app.package.is_empty() {
                            self.apps.clone()
                        } else {
                            Vec::new()
                        };
                        std::thread::spawn(move || {
                            let scope = if inventory.is_empty() {
                                None
                            } else {
                                cleanup::InstallScope::from_inventory(&app, &inventory)
                            };
                            let outcome = actions::uninstall(&app, modify);
                            let _ = tx.send(InstallerResult { outcome, scope });
                        });
                        self.redraw()
                    }
                    7 | 9 if !self.store => {
                        for &i in &self.selected {
                            let a = &self.apps[i];
                            if id == 9 {
                                self.remove(a);
                            } else if confirm(
                                self.h,
                                &format!(
                                    "{}\n\n{}",
                                    a.name,
                                    locale::text(locale::Text::ForceRemoval)
                                ),
                            ) {
                                self.cleanup(a, None, true);
                            }
                        }
                        self.refresh()
                    }
                    11..=17 | 117 => {
                        if let Err(e) = actions::browse(&app, id) {
                            message(self.h, &e, MB_ICONERROR);
                        }
                    }
                    _ => (),
                }
            }
            _ => (),
        }
    }

    fn columns(&self, w: i32) -> [i32; 3] {
        [
            w - 17 - self.widths[0] - self.widths[1],
            w - 17 - self.widths[1],
            w - 17,
        ]
    }
    fn choose(&mut self, n: usize, ctrl: bool, shift: bool) {
        if n >= self.rows.len() {
            return;
        }
        let i = self.rows[n];
        if !ctrl {
            self.selected.clear()
        }
        if shift {
            self.selected = self.rows[n.min(self.anchor)..=n.max(self.anchor)].to_vec()
        } else {
            self.anchor = n;
            if self.selected.contains(&i) {
                self.selected.retain(|&j| j != i)
            } else {
                self.selected.push(i)
            }
        }
        if n < self.offset {
            self.offset = n
        } else if n >= self.offset + self.visible() {
            self.offset = n + 1 - self.visible()
        }
        self.redraw()
    }
    unsafe fn click(&mut self, x: i32, y: i32, right: bool) {
        let r = self.client();
        let c = self.columns(r.right);
        if y < TOOLBAR_HEIGHT {
            let pill = search_pill(r.right);
            if !right && x >= r.right - SEARCH_BUTTON_WIDTH {
                self.show_search(!self.search_open);
                return;
            }
            if !right && self.search_open && x >= pill.left && x < pill.right {
                self.show_search(true);
                return;
            }
            let mut pos = 6;
            for (id, width) in MENUS.into_iter().zip(self.menu_widths) {
                let end = pos + width;
                if x < end {
                    self.popup(id, pos, TOOLBAR_HEIGHT);
                    break;
                }
                pos = end
            }
        } else if y < HEAD {
            if let Some(i) = c[..2].iter().position(|v| (x - v).abs() < 4) {
                self.drag = i + 1;
                SetCapture(self.h);
                return;
            }
            let col = if x < c[0] {
                0
            } else if x < c[1] {
                1
            } else {
                2
            };
            self.asc = if col == self.sort {
                !self.asc
            } else {
                col == 0
            };
            self.sort = col;
            let selection = std::mem::take(&mut self.selected);
            self.update();
            self.selected = selection;
            if let Some(first) = self.selected.first() {
                self.anchor = self.rows.iter().position(|i| i == first).unwrap_or(0);
                self.offset = (self.anchor / self.visible() * self.visible())
                    .min(self.rows.len().saturating_sub(self.visible()));
            }
        } else if y < r.bottom - STATUS_HEIGHT {
            if x >= c[2] {
                self.drag = 3;
                SetCapture(self.h);
                self.motion(x, y);
                return;
            }
            let n = self.offset + ((y - HEAD) / ROW) as usize;
            if n >= self.rows.len() {
                return;
            }
            if !right || !self.selected.contains(&self.rows[n]) {
                self.choose(
                    n,
                    GetKeyState(VK_CONTROL as _) < 0,
                    GetKeyState(VK_SHIFT as _) < 0,
                )
            }
            if right {
                self.popup(4, x, y)
            }
        } else if y >= r.bottom - 20 && x > r.right - 155 {
            self.action(if self.store { 19 } else { 20 })
        }
    }
    fn motion(&mut self, x: i32, y: i32) {
        let r = self.client();
        if self.drag == 0 {
            if !self.tracking_mouse {
                let mut event = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: self.h,
                    dwHoverTime: 0,
                };
                self.tracking_mouse = unsafe { TrackMouseEvent(&mut event) != 0 };
            }
            let hover = if y < TOOLBAR_HEIGHT && x >= r.right - SEARCH_BUTTON_WIDTH {
                Some(Hover::Search)
            } else if y < TOOLBAR_HEIGHT && x >= 6 {
                let mut right = 6;
                MENUS
                    .into_iter()
                    .zip(self.menu_widths)
                    .find(|&(_, width)| {
                        right += width;
                        x < right
                    })
                    .map(|(id, _)| Hover::Menu(id))
            } else if (HEAD..r.bottom - STATUS_HEIGHT).contains(&y) && x < r.right - 17 {
                self.rows
                    .get(self.offset + ((y - HEAD) / ROW) as usize)
                    .copied()
                    .map(Hover::Row)
            } else {
                None
            };
            self.set_hover(hover);
            return;
        }
        match self.drag {
            1 => {
                self.widths[0] = (r.right - 17 - self.widths[1] - x)
                    .clamp(48, (r.right - 117 - self.widths[1]).max(48))
            }
            2 => {
                self.widths[1] =
                    (r.right - 17 - x).clamp(64, (r.right - 117 - self.widths[0]).max(64))
            }
            3 => {
                let range = self.rows.len().saturating_sub(self.visible());
                let track = (r.bottom - STATUS_HEIGHT - HEAD).max(1);
                let thumb = self.thumb(track);
                self.offset = range * (y - HEAD - thumb / 2).clamp(0, track - thumb) as usize
                    / (track - thumb).max(1) as usize
            }
            _ => return,
        }
        self.redraw()
    }
    fn set_hover(&mut self, hover: Option<Hover>) {
        if hover == self.hover {
            return;
        }
        self.previous_hover = self.hover;
        self.hover = hover;
        let mut animate: BOOL = 1;
        unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                &mut animate as *mut _ as _,
                0,
            );
            if animate != 0 {
                SetTimer(self.h, HOVER_TIMER, 16, None);
            }
        }
        self.hover_started = if animate != 0 {
            Instant::now()
        } else {
            Instant::now() - HOVER_DURATION
        };
        self.redraw();
    }

    fn shade(&self, target: Hover, base: u32, amount: u32) -> u32 {
        let fraction =
            (self.hover_started.elapsed().as_secs_f32() / HOVER_DURATION.as_secs_f32()).min(1.0);
        let ease = 1.0 - (1.0 - fraction).powi(2);
        let opacity = if self.hover == Some(target) {
            ease
        } else if self.previous_hover == Some(target) {
            1.0 - ease
        } else {
            0.0
        };
        let delta = (amount as f32 * opacity).round() as u32;
        if self.dark {
            base + delta
        } else {
            base.saturating_sub(delta)
        }
    }
    fn thumb(&self, h: i32) -> i32 {
        (h * self.visible() as i32 / self.rows.len().max(1) as i32)
            .max(22)
            .min(h)
    }
    unsafe fn measure_menus(&mut self) {
        let dc = GetDC(self.h);
        let old = SelectObject(dc, self.font);
        self.menu_widths = MENUS.map(|id| {
            let mut r = zeroed();
            DrawTextW(
                dc,
                wide(self.t(id)).as_ptr(),
                -1,
                &mut r,
                DT_CALCRECT | DT_HIDEPREFIX,
            );
            r.right + 17
        });
        SelectObject(dc, old);
        ReleaseDC(self.h, dc);
    }
    unsafe fn paint(&mut self) {
        let mut ps = zeroed();
        let dest = BeginPaint(self.h, &mut ps);
        let r = self.client();
        let (w, h) = (r.right, r.bottom);
        if w <= 0 || h <= 90 {
            EndPaint(self.h, &ps);
            return;
        }
        let dc = self.buffer.for_paint(dest, w, h);
        let prev = SelectObject(dc, self.font);
        SetBkMode(dc, TRANSPARENT as _);
        let (bg, alt, fg, line, sel) = if self.dark {
            (33, 40, 239, 60, 106)
        } else {
            (255, 246, 20, 215, 202)
        };
        let brush = GetStockObject(DC_BRUSH) as HBRUSH;
        let fill = |r: RECT, v| {
            SetDCBrushColor(dc, rgb(v));
            FillRect(dc, &r, brush);
        };
        let colored_label = |mut r: RECT, s: &str, f, color| {
            SetTextColor(dc, color);
            DrawTextW(
                dc,
                wide(s).as_ptr(),
                -1,
                &mut r,
                DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | f,
            );
        };
        let label = |r: RECT, s: &str, f: u32| colored_label(r, s, f, rgb(fg));
        fill(r, bg);
        let mut x = 6;
        for (id, width) in MENUS.into_iter().zip(self.menu_widths) {
            let end = x + width;
            let hover = self.shade(Hover::Menu(id), bg, 15);
            if hover != bg {
                fill(rect(x, 1, end, 23), hover);
            }
            label(
                rect(x, 0, end, TOOLBAR_HEIGHT),
                &self.t(id).replace('&', ""),
                DT_CENTER,
            );
            x = end
        }
        let hover = self.shade(Hover::Search, bg, 15);
        let pill = search_pill(w);
        let previous_pen = SelectObject(dc, GetStockObject(NULL_PEN));
        let previous_brush = SelectObject(dc, brush);
        let mute = if self.dark { 175 } else { 73 };
        if self.search_open {
            SetDCBrushColor(dc, rgb(search_bg(self.dark)));
            RoundRect(dc, pill.left, pill.top, pill.right, pill.bottom, 18, 18);
            draw_search_glyph(dc, pill.left + 13, 15, mute);
            draw_clear_glyph(dc, pill.right - 11, 16, if hover != bg { fg } else { mute });
        } else {
            if hover != bg {
                SetDCBrushColor(dc, rgb(hover));
                RoundRect(dc, w - SEARCH_BUTTON_WIDTH - 2, 5, w - 8, 27, 12, 12);
            }
            draw_search_glyph(dc, w - SEARCH_BUTTON_WIDTH / 2 - 4, 15, mute);
        }
        SelectObject(dc, previous_brush);
        SelectObject(dc, previous_pen);
        let c = self.columns(w);
        fill(rect(0, TOOLBAR_HEIGHT, w, HEAD), alt);
        for i in 0..3 {
            let left = if i == 0 { 16 } else { c[i - 1] };
            label(
                rect(left, TOOLBAR_HEIGHT + 1, c[i], HEAD),
                self.t(31 + i),
                if i == 0 { 0 } else { DT_CENTER },
            );
            fill(rect(c[i], TOOLBAR_HEIGHT + 2, c[i] + 1, HEAD), line);
            if self.sort == i {
                let mid = (left + c[i]) / 2;
                for j in 0..4 {
                    let y = TOOLBAR_HEIGHT + 1 + if self.asc { j } else { 3 - j };
                    fill(rect(mid - j, y, mid + j + 1, y + 1), fg)
                }
            }
        }
        let bottom = h - STATUS_HEIGHT;
        if self.rows.is_empty() {
            label(
                rect(0, HEAD, w, bottom),
                if self.store && !self.loading() && self.query.is_empty() {
                    locale::text(locale::Text::NoStoreApps)
                } else {
                    self.t(if self.loading() { 35 } else { 36 })
                },
                DT_CENTER,
            );
        } else {
            let elapsed = self.catalog_animation.map(|start| start.elapsed());
            for (j, &i) in self
                .rows
                .iter()
                .skip(self.offset)
                .take(self.visible() + 1)
                .enumerate()
            {
                let y = HEAD + ROW * j as i32;
                let b = (y + ROW).min(bottom);
                if b <= y {
                    break;
                }
                let a = &self.apps[i];
                fill(
                    rect(0, y, c[2], b),
                    if self.selected.contains(&i) {
                        sel
                    } else {
                        self.shade(Hover::Row(i), if j % 2 == 1 { alt } else { bg }, 10)
                    },
                );
                let clip = SaveDC(dc);
                let (dy, opacity) = elapsed.map_or((0, 1.0), |time| catalog_row_motion(time, j));
                if clip != 0 {
                    IntersectClipRect(dc, 0, y, c[2], b);
                }
                let position = y + dy;
                let icon = self.icon_keys[i]
                    .as_ref()
                    .and_then(|key| self.icon_cache.get(key))
                    .map_or_else(|| LoadIconW(null_mut(), IDI_APPLICATION), Icon::handle);
                if opacity > 0.1 {
                    DrawIconEx(dc, 20, position + 4, icon, 16, 16, 0, null_mut(), DI_NORMAL);
                }
                let name_color = if catalog::recently_changed(a, self.previous_run) {
                    if self.dark {
                        0x80caff
                    } else {
                        0x773889
                    }
                } else {
                    rgb(fg)
                };
                let row_base = if self.selected.contains(&i) {
                    sel
                } else if j % 2 == 1 {
                    alt
                } else {
                    bg
                };
                let blend = |color: u32| -> u32 {
                    let channel = |shift| {
                        let source = ((color >> shift) & 255u32) as f32;
                        (row_base as f32 + (source - row_base as f32) * opacity).round() as u32
                    };
                    channel(0) | (channel(8) << 8) | (channel(16) << 16)
                };
                colored_label(
                    rect(43, position, c[0] - 4, position + ROW),
                    &a.name,
                    0,
                    blend(name_color),
                );
                colored_label(
                    rect(c[0], position, c[1] - 5, position + ROW),
                    &catalog::size(a.size),
                    DT_RIGHT,
                    blend(rgb(fg)),
                );
                colored_label(
                    rect(c[1], position, c[2], position + ROW),
                    &catalog::date(&a.date),
                    DT_CENTER,
                    blend(rgb(fg)),
                );
                if clip != 0 {
                    RestoreDC(dc, clip);
                }
            }
            if self.rows.len() > self.visible() {
                let track = bottom - HEAD;
                let thumb = self.thumb(track);
                let y = HEAD
                    + (track - thumb) * self.offset as i32
                        / (self.rows.len() - self.visible()) as i32;
                fill(rect(w - 14, y, w - 3, y + thumb), 126)
            }
        }
        fill(rect(0, bottom, w, h), bg);
        let total = self.rows.iter().map(|&i| self.apps[i].size).sum();
        let status = if self.job.is_some() || self.loading() {
            self.t(35).into()
        } else {
            self.t(37)
                .replace("%d", &self.rows.len().to_string())
                .replace(
                    "%s",
                    &if total == 0 {
                        "—".into()
                    } else {
                        catalog::size(total)
                    },
                )
        };
        let status = if self.lang == 0 && self.rows.len() == 1 {
            status.replace("1 programs", "1 program")
        } else {
            status
        };
        label(rect(6, h - 20, w - 156, h), &status, 0);
        label(
            rect(w - 155, h - 20, w - 5, h),
            self.t(if self.store { 20 } else { 19 }),
            DT_RIGHT,
        );
        if dc != dest {
            let dirty = ps.rcPaint;
            BitBlt(
                dest,
                dirty.left,
                dirty.top,
                dirty.right - dirty.left,
                dirty.bottom - dirty.top,
                dc,
                dirty.left,
                dirty.top,
                SRCCOPY,
            );
        }
        SelectObject(dc, prev);
        EndPaint(self.h, &ps);
    }
}

#[derive(Clone, Copy)]
struct CaptionDrag {
    window: HWND,
    origin: POINT,
    cursor: POINT,
}

thread_local! {
    static STATE:std::cell::RefCell<Option<Ui>>=const{std::cell::RefCell::new(None)};
    static CAPTION_DRAG:Cell<Option<CaptionDrag>>=const{Cell::new(None)};
    static DARK_EDIT:Cell<bool>=const{Cell::new(false)};
}

unsafe fn move_caption(h: HWND, message: u32, hit: WPARAM) -> bool {
    if message == WM_NCLBUTTONDOWN && hit == HTCAPTION as usize && IsZoomed(h) == 0 {
        let mut full: BOOL = 1;
        if SystemParametersInfoW(SPI_GETDRAGFULLWINDOWS, 0, &mut full as *mut _ as _, 0) == 0
            || full != 0
        {
            return false;
        }
        let mut cursor = zeroed();
        let mut window = zeroed();
        if GetCursorPos(&mut cursor) == 0 || GetWindowRect(h, &mut window) == 0 {
            return false;
        }
        CAPTION_DRAG.set(Some(CaptionDrag {
            window: h,
            origin: POINT {
                x: window.left,
                y: window.top,
            },
            cursor,
        }));
        SetCapture(h);
        return true;
    }
    let Some(drag) = CAPTION_DRAG.get() else {
        return false;
    };
    if h != drag.window {
        return false;
    }
    match message {
        WM_MOUSEMOVE => {
            let mut cursor = zeroed();
            if GetCursorPos(&mut cursor) != 0 {
                let x = drag.origin.x + cursor.x - drag.cursor.x;
                let y = drag.origin.y + cursor.y - drag.cursor.y;
                SetWindowPos(
                    h,
                    null_mut(),
                    x,
                    y,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
        WM_LBUTTONUP | WM_CANCELMODE => {
            CAPTION_DRAG.set(None);
            ReleaseCapture();
        }
        WM_CAPTURECHANGED => {
            CAPTION_DRAG.set(None);
        }
        _ => return false,
    }
    true
}

unsafe extern "system" fn proc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if move_caption(h, msg, w) {
        return 0;
    }
    if msg == WM_DESTROY {
        STATE.with(|state| {
            if let Ok(state) = state.try_borrow() {
                if let Some(ui) = state.as_ref() {
                    let settings = Preferences {
                        theme: ui.theme,
                        language: ui.lang,
                        sort: ui.sort,
                        ascending: ui.asc,
                        widths: ui.widths,
                        position: window_position(h).or(ui.position),
                        previous_run: ui.previous_run,
                    };
                    let _ = settings.save(ui.catalogs[0].is_some());
                }
            }
        });
        PostQuitMessage(0);
        return 0;
    }
    if msg == WM_SYSCOMMAND && matches!(w as u32 & 0xfff0, SC_SIZE | SC_MAXIMIZE) {
        return 0;
    }
    if msg == WM_CTLCOLOREDIT {
        // An edit can repaint during ShowWindow or SetFocus, while Ui is borrowed.
        let dark = DARK_EDIT.get();
        let dc = w as HDC;
        SetTextColor(dc, rgb(if dark { 240 } else { 16 }));
        SetBkColor(dc, rgb(search_bg(dark)));
        SetDCBrushColor(dc, rgb(search_bg(dark)));
        return GetStockObject(DC_BRUSH) as _;
    }
    let x = l as i16 as i32;
    let y = (l >> 16) as i16 as i32;
    STATE
        .with(|cell| {
            let Ok(mut state) = cell.try_borrow_mut() else {
                return None;
            };
            let u = state.as_mut()?;
            match msg {
                WM_PAINT => u.paint(),
                WM_ERASEBKGND => return Some(1),
                WM_MOVE => {
                    if let Some(position) = window_position(h) {
                        u.position = Some(position);
                    }
                }
                WM_SIZE if w != SIZE_MINIMIZED as usize => {
                    u.position_search(x);
                    u.offset = u.offset.min(u.rows.len().saturating_sub(u.visible()));
                    u.redraw()
                }
                WM_TIMER if w == HOVER_TIMER => {
                    if u.hover_started.elapsed() >= HOVER_DURATION {
                        KillTimer(h, HOVER_TIMER);
                        u.previous_hover = None;
                    }
                    u.redraw();
                }
                WM_TIMER if w == CATALOG_ANIMATION_TIMER => {
                    if u.catalog_animation.is_some_and(|start| {
                        start.elapsed()
                            >= CATALOG_ROW_DURATION
                                + CATALOG_ROW_DELAY * (CATALOG_ANIMATED_ROWS - 1) as u32
                    }) {
                        u.finish_catalog_animation();
                    } else {
                        u.redraw();
                    }
                }
                WM_TIMER => u.poll(),
                WM_COMMAND if (w >> 16) == EN_CHANGE as usize => {
                    u.finish_catalog_animation();
                    let mut buf = [0; 512];
                    let n = GetWindowTextW(u.edit, buf.as_mut_ptr(), 512);
                    u.query = String::from_utf16_lossy(&buf[..n as usize]);
                    u.update()
                }
                WM_LBUTTONDOWN | WM_RBUTTONDOWN => {
                    u.finish_catalog_animation();
                    SetFocus(h);
                    u.click(x, y, msg == WM_RBUTTONDOWN);
                    u.redraw()
                }
                WM_MOUSEMOVE => u.motion(x, y),
                WM_MOUSELEAVE => {
                    u.tracking_mouse = false;
                    u.set_hover(None);
                }
                WM_LBUTTONUP => {
                    u.drag = 0;
                    ReleaseCapture();
                }
                WM_CAPTURECHANGED => u.drag = 0,
                WM_LBUTTONDBLCLK
                    if y >= HEAD
                        && y < u.client().bottom - STATUS_HEIGHT
                        && x < u.client().right - 17
                        && u.offset + (((y - HEAD) / ROW) as usize) < u.rows.len() =>
                {
                    u.action(5)
                }
                WM_MOUSEWHEEL => {
                    u.finish_catalog_animation();
                    let delta = (w >> 16) as i16 as isize;
                    u.offset = u
                        .offset
                        .saturating_add_signed(-delta / 40)
                        .min(u.rows.len().saturating_sub(u.visible()));
                    u.redraw()
                }
                WM_CHAR if w >= 32 => {
                    u.show_search(true);
                    PostMessageW(u.edit, WM_CHAR, w, l);
                }
                m if m == WM_APP + 1 => u.action(w),
                WM_SETTINGCHANGE if u.theme == 24 => u.theme(),
                _ => return None,
            }
            Some(0)
        })
        .unwrap_or_else(|| DefWindowProcW(h, msg, w, l))
}
unsafe fn key(msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN {
        return false;
    }
    if msg.wParam == VK_ESCAPE as usize {
        if let Some(drag) = CAPTION_DRAG.take() {
            ReleaseCapture();
            SetWindowPos(
                drag.window,
                null_mut(),
                drag.origin.x,
                drag.origin.y,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            return true;
        }
    }
    STATE.with(|cell| {
        let Ok(mut state) = cell.try_borrow_mut() else {
            return false;
        };
        let Some(u) = state.as_mut() else {
            return false;
        };
        let shift = GetKeyState(VK_SHIFT as _) < 0;
        let ctrl = GetKeyState(VK_CONTROL as _) < 0;
        let key = msg.wParam as u16;
        if msg.message == WM_SYSKEYDOWN && !(key == VK_F10 && shift) {
            let mut x = 6;
            for (id, width) in MENUS.into_iter().zip(u.menu_widths) {
                if u.t(id)
                    .split_once('&')
                    .and_then(|(_, s)| s.chars().next())
                    .is_some_and(|c| c.to_ascii_uppercase() as u16 == key)
                {
                    u.popup(id, x, TOOLBAR_HEIGHT);
                    return true;
                }
                x += width;
            }
            return false;
        }
        let id = match key {
            VK_APPS | VK_F10 if (key == VK_APPS || shift) && GetFocus() != u.edit => {
                let y = HEAD + ROW * (u.anchor.saturating_sub(u.offset) as i32 + 1);
                u.popup(4, 44, y.min(u.client().bottom - STATUS_HEIGHT));
                return true;
            }
            65 if ctrl && GetFocus() != u.edit => {
                u.selected.clone_from(&u.rows);
                u.redraw();
                return true;
            }
            VK_F5 => 21,
            VK_TAB if ctrl => {
                if u.store {
                    19
                } else {
                    20
                }
            }
            70 if ctrl => {
                u.show_search(true);
                return true;
            }
            VK_RETURN => 5,
            VK_DELETE if GetFocus() != u.edit => {
                if shift {
                    7
                } else {
                    9
                }
            }
            83 if ctrl => 2,
            VK_ESCAPE => {
                u.show_search(false);
                return true;
            }
            VK_UP | VK_DOWN | VK_NEXT | VK_PRIOR | VK_HOME | VK_END
                if GetFocus() != u.edit || !matches!(key, VK_HOME | VK_END) =>
            {
                let n = match key {
                    VK_HOME => 0,
                    VK_END => usize::MAX,
                    VK_UP => u.anchor.saturating_sub(1),
                    VK_DOWN => u.anchor + 1,
                    VK_NEXT => u.anchor + u.visible(),
                    _ => u.anchor.saturating_sub(u.visible()),
                };
                u.choose(n.min(u.rows.len().saturating_sub(1)), false, shift);
                return true;
            }
            _ => return false,
        };
        PostMessageW(u.h, WM_APP + 1, id, 0);
        true
    })
}
fn window_position(window: HWND) -> Option<[i32; 2]> {
    let mut bounds = rect(0, 0, 0, 0);
    unsafe {
        (IsIconic(window) == 0 && GetWindowRect(window, &mut bounds) != 0)
            .then_some([bounds.left, bounds.top])
    }
}

fn visible_window_origin(position: Option<[i32; 2]>) -> [i32; 2] {
    position
        .filter(|&[x, y]| {
            let caption = rect(x, y, x.saturating_add(WINDOW_WIDTH), y.saturating_add(32));
            unsafe {
                let monitor = MonitorFromRect(&caption, MONITOR_DEFAULTTONULL);
                let mut info: MONITORINFO = zeroed();
                info.cbSize = size_of::<MONITORINFO>() as u32;
                !monitor.is_null()
                    && GetMonitorInfoW(monitor, &mut info) != 0
                    && info
                        .rcWork
                        .right
                        .min(caption.right)
                        .saturating_sub(info.rcWork.left.max(x))
                        >= 120
                    && info
                        .rcWork
                        .bottom
                        .min(caption.bottom)
                        .saturating_sub(info.rcWork.top.max(y))
                        >= 20
            }
        })
        .unwrap_or([CW_USEDEFAULT; 2])
}

fn main() {
    match actions::require_elevation() {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            message(null_mut(), &error.to_string(), MB_ICONERROR);
            return;
        }
    }
    unsafe {
        SetProcessDPIAware();
        let settings = Preferences::load();
        let [x, y] = visible_window_origin(settings.position);
        locale::select(settings.language);
        let instance = GetModuleHandleW(null());
        let class = wide("SaturnUninstallerMain");
        let mut wc: WNDCLASSW = zeroed();
        wc.style = CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = Some(proc);
        wc.hInstance = instance;
        wc.lpszClassName = class.as_ptr();
        wc.hCursor = LoadCursorW(null_mut(), IDC_ARROW);
        wc.hIcon = LoadIconW(instance, PROGRAM_ICON as usize as _);
        RegisterClassW(&wc);
        let h = CreateWindowExW(
            0,
            class.as_ptr(),
            wide(concat!("Saturn Uninstaller ", env!("CARGO_PKG_VERSION"))).as_ptr(),
            MAIN_WINDOW_STYLE,
            x,
            y,
            WINDOW_WIDTH,
            WINDOW_HEIGHT,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        if h.is_null() {
            return;
        }
        let icon_small = LoadImageW(
            instance,
            PROGRAM_ICON as usize as _,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_SHARED,
        );
        if !icon_small.is_null() {
            SendMessageW(h, WM_SETICON, ICON_SMALL as _, icon_small as _);
        }
        let edit = CreateWindowExW(
            0,
            wide("EDIT").as_ptr(),
            null(),
            WS_CHILD | ES_AUTOHSCROLL as u32,
            0,
            0,
            1,
            1,
            h,
            null_mut(),
            instance,
            null(),
        );
        let font = CreateFontW(
            -13,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        );
        SendMessageW(edit, WM_SETFONT, font as _, 1);
        let mut client = rect(0, 0, 0, 0);
        GetClientRect(h, &mut client);
        let column_space = (client.right - 117).max(112);
        let size_width = settings.widths[0].min(column_space - 64);
        let date_width = settings.widths[1].min(column_space - size_width);
        let mut ui = Ui {
            h,
            edit,
            font,
            menu_widths: [0; 4],
            apps: vec![],
            rows: vec![],
            selected: vec![],
            icon_keys: vec![],
            icon_cache: HashMap::new(),
            icon_results: [None, None],
            search_names: Vec::new(),
            buffer: PaintBuffer::default(),
            hover: None,
            previous_hover: None,
            hover_started: Instant::now(),
            catalog_animation: None,
            tracking_mouse: false,
            offset: 0,
            sort: settings.sort,
            asc: settings.ascending,
            store: false,
            displayed_store: false,
            theme: settings.theme,
            dark: false,
            lang: settings.language,
            loads: [None, None],
            catalogs: [None, None],
            sizes: None,
            job: None,
            pending: None,
            widths: [size_width, date_width],
            position: window_position(h),
            drag: 0,
            anchor: 0,
            query: String::new(),
            search_open: false,
            previous_run: settings.previous_run,
        };
        ui.measure_menus();
        ui.theme();
        ui.search_hint();
        ui.position_search(ui.client().right);
        ui.refresh();
        ui.request_catalog(true);
        STATE.with(|s| *s.borrow_mut() = Some(ui));
        SetTimer(h, 1, 40, None);
        ShowWindow(h, SW_SHOW);
        let mut msg = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if !key(&msg) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

#[cfg(test)]
mod tests;
