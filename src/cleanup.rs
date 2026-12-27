use super::*;
use crate::catalog::{current_user_sid, packed_product_code, MSI_MACHINE_SID, MSI_USER_DATA};
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use windows_sys::Win32::UI::Controls::*;
use winreg::{enums::*, RegKey, RegValue};
#[path = "store_cleanup.rs"]
mod store_cleanup;

type KeySnapshot = Vec<(String, u64)>;
const MSI_USER_REGISTRATION: &str = r"Software\Microsoft\Installer";

#[derive(Clone, Debug)]
enum Trace {
    Folder {
        path: PathBuf,
        canonical: PathBuf,
        data_root: Option<PathBuf>,
        default_checked: bool,
    },
    Shortcut(shortcuts::Shortcut),
    Key {
        user: bool,
        view: u32,
        path: String,
        snapshot: Arc<KeySnapshot>,
        default_checked: bool,
    },
    Value {
        user: bool,
        view: u32,
        path: String,
        name: String,
        expected: Arc<RegValue>,
    },
    Registration,
}

fn stamp(key: &RegKey) -> io::Result<u64> {
    let time = key.query_info()?.last_write_time;
    Ok((u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime))
}

fn checked_key(root: &RegKey, path: &str, view: u32) -> io::Result<RegKey> {
    if path.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid registry path.",
        ));
    }
    let key = root.open_subkey_with_options_flags(path, REG_OPTION_OPEN_LINK, KEY_READ | view)?;
    if key
        .get_raw_value("SymbolicLinkValue")
        .is_ok_and(|value| value.vtype == REG_LINK)
    {
        return Err(io::Error::other(
            "The registry path contains a symbolic link.",
        ));
    }
    Ok(key)
}

fn key_snapshot(root: &RegKey, view: u32) -> io::Result<KeySnapshot> {
    let mut snapshot = vec![(String::new(), stamp(root)?)];
    let mut pending = root.enum_keys().collect::<io::Result<Vec<_>>>()?;
    while let Some(path) = pending.pop() {
        let key = checked_key(root, &path, view)?;
        for name in key.enum_keys() {
            pending.push(format!(r"{path}\{}", name?));
        }
        snapshot.push((path, stamp(&key)?));
    }
    snapshot.sort_unstable();
    Ok(snapshot)
}

fn push_key_trace(traces: &mut Vec<Trace>, key: &RegKey, user: bool, view: u32, path: String) {
    if let Ok(snapshot) = key_snapshot(key, view) {
        traces.push(Trace::Key {
            user,
            view,
            path,
            snapshot: Arc::new(snapshot),
            default_checked: true,
        });
    }
}

fn hive(user: bool) -> RegKey {
    RegKey::predef(if user {
        HKEY_CURRENT_USER
    } else {
        HKEY_LOCAL_MACHINE
    })
}

fn local_directory(path: &Path) -> Option<PathBuf> {
    if path.to_str()?.as_bytes().get(1) != Some(&b':')
        || !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let metadata = path.symlink_metadata().ok()?;
    if !metadata.is_dir() || metadata.file_attributes() & 0x400 != 0 {
        return None;
    }
    path.canonicalize().ok()
}

fn documents_folder() -> Option<PathBuf> {
    actions::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Documents)
}

fn allowed_folder(path: &Path) -> bool {
    let Some(leaf) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    ![
        "windows",
        "microsoft",
        "common files",
        "programs",
        "packages",
        "temp",
        "desktop",
        "start menu",
        "users",
        "system",
        "application data",
        "programdata",
        "steamapps",
        "common",
        "installer",
        "windowsapps",
    ]
    .iter()
    .any(|name| leaf.eq_ignore_ascii_case(name))
}

fn data_folder_within(root: &Path, path: &Path, canonical: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let depth = relative.components().count();
    if !(1..=2).contains(&depth)
        || !allowed_folder(path)
        || path.parent().and_then(local_directory).as_deref() != canonical.parent()
    {
        return false;
    }
    let Some(root) = local_directory(root) else {
        return false;
    };
    canonical
        .strip_prefix(root)
        .is_ok_and(|relative| relative.components().count() == depth)
}

fn is_app_directory(path: &Path) -> bool {
    let Some(canonical) = local_directory(path) else {
        return false;
    };
    if !allowed_folder(path) {
        return false;
    }
    [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramData",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .filter_map(|root| local_directory(Path::new(&root)))
    .any(|base| canonical != base && canonical.starts_with(base))
        || documents_folder()
            .and_then(|root| local_directory(&root))
            .is_some_and(|root| canonical.parent() == Some(root.as_path()))
}

fn contains_path(root: &Path, path: &Path) -> bool {
    // Cleanup candidates are Windows DOS paths or their canonical equivalents.
    let root = root
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase();
    let path = path.to_string_lossy().to_lowercase();
    path == root
        || path
            .strip_prefix(&root)
            .is_some_and(|tail| tail.starts_with(['\\', '/']))
}

fn same_desktop_entry(app: &App, other: &App) -> bool {
    other.package.is_empty()
        && app.user == other.user
        && app.wow == other.wow
        && app.msi_sid == other.msi_sid
        && app.key.eq_ignore_ascii_case(&other.key)
}

fn shared_installation(app: &App, apps: &[App], canonical: &Path) -> bool {
    apps.iter().any(|other| {
        !same_desktop_entry(app, other)
            && local_directory(Path::new(&other.location)).is_some_and(|other| {
                contains_path(canonical, &other) || contains_path(&other, canonical)
            })
    })
}

fn verified_installation_identity(app: &App, path: &Path, canonical: &Path) -> bool {
    if !app.declared_location {
        let Some(leaf) = path.file_name().and_then(|name| name.to_str()) else {
            return false;
        };
        let leaf = catalog::name_key(leaf);
        if leaf.chars().count() < 4
            || ![
                Some(app.name.as_str()),
                catalog::versionless_name(app),
                Some(app.key.as_str()),
            ]
            .into_iter()
            .flatten()
            .any(|name| catalog::name_key(name) == leaf)
        {
            return false;
        }
    }
    catalog::executable_parents(app)
        .into_iter()
        .flatten()
        .filter_map(local_directory)
        .any(|parent| contains_path(canonical, &parent))
}

fn owned_location(app: &App, apps: &[App]) -> Option<PathBuf> {
    let path = PathBuf::from(&app.location);
    let canonical = local_directory(&path)?;
    if !is_app_directory(&path) || !verified_installation_identity(app, &path, &canonical) {
        return None;
    }
    (!shared_installation(app, apps, &canonical)).then_some(path)
}

pub struct InstallScope {
    path: PathBuf,
    canonical: PathBuf,
}

impl InstallScope {
    pub fn from_inventory(app: &App, apps: &[App]) -> Option<Self> {
        let path = owned_location(app, apps)?;
        let canonical = local_directory(&path)?;
        Some(Self { path, canonical })
    }

    fn contains_registry_path(&self, candidate: &Path) -> bool {
        if !candidate.is_absolute()
            || candidate.to_str().and_then(|path| path.as_bytes().get(1)) != Some(&b':')
            || candidate
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return false;
        }
        let Some(parent) = self.path.parent() else {
            return false;
        };
        for ancestor in candidate.ancestors() {
            match ancestor.canonicalize() {
                Ok(canonical) => {
                    if contains_path(&self.canonical, &canonical) {
                        return true;
                    }
                    return contains_path(&self.path, candidate)
                        && contains_path(parent, ancestor)
                        && contains_path(ancestor, parent)
                        && self.canonical.parent().is_some_and(|expected| {
                            contains_path(expected, &canonical)
                                && contains_path(&canonical, expected)
                        });
                }
                Err(error)
                    if error.kind() == io::ErrorKind::NotFound
                        && contains_path(&self.path, ancestor) =>
                {
                    ()
                }
                Err(_) => return false,
            }
        }
        false
    }

    fn matches_registry_value(&self, text: &str) -> bool {
        let text = text.trim().trim_start_matches('@');
        if text.is_empty() || text.contains([';', '\0', '\r', '\n']) {
            return false;
        }
        let target = match actions::split_command(text) {
            Ok((launcher, arguments)) if system_dll_launcher(launcher) => {
                let Some(module) = dll_module_argument(arguments) else {
                    return false;
                };
                module
            }
            Ok((path, _)) => path,
            Err(_) => text,
        };
        let target = target
            .rsplit_once(',')
            .filter(|(_, index)| index.trim().parse::<i32>().is_ok())
            .map_or(target, |(path, _)| path)
            .trim()
            .trim_matches('"');
        let target = Path::new(target);
        // Avoid resolving unrelated paths found in the registry.
        contains_path(&self.path, target) && self.contains_registry_path(target)
    }
}

fn system_dll_launcher(path: &str) -> bool {
    if path.eq_ignore_ascii_case("rundll32") || path.eq_ignore_ascii_case("rundll32.exe") {
        return true;
    }
    if path
        .rsplit(['\\', '/'])
        .next()
        .is_none_or(|name| !name.eq_ignore_ascii_case("rundll32.exe"))
    {
        return false;
    }
    let path = catalog::expand_environment(path).unwrap_or_else(|| path.to_owned());
    let Some(windows) = std::env::var_os("SystemRoot").map(PathBuf::from) else {
        return false;
    };
    ["System32", "SysWOW64"].iter().any(|folder| {
        windows
            .join(folder)
            .join("rundll32.exe")
            .to_string_lossy()
            .eq_ignore_ascii_case(&path)
    })
}

fn dll_module_argument(arguments: &str) -> Option<&str> {
    let (module, entry) = if let Some(quoted) = arguments.strip_prefix('"') {
        let (module, entry) = quoted.split_once('"')?;
        (module, entry.trim_start().strip_prefix(',')?)
    } else {
        arguments.split_once(',')?
    };
    let export = entry.split_ascii_whitespace().next()?;
    if export.contains([',', '"']) {
        return None;
    }
    Some(module.trim())
}

fn allowed_component(component: &str) -> bool {
    component.trim().len() >= 3
        && !component.contains(['\\', '/', '\0'])
        && !component.ends_with(['.', ' '])
        && ![
            "microsoft",
            "windows",
            "classes",
            "clients",
            "policies",
            "registeredapplications",
            "wow6432node",
        ]
        .iter()
        .any(|common| component.eq_ignore_ascii_case(common))
}

fn registry_names<'a>(app: &'a App, apps: &[App]) -> Vec<&'a str> {
    let mut names: Vec<&str> = Vec::new();
    for candidate in [app.name.as_str(), app.key.as_str()] {
        if allowed_component(candidate)
            && !names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(candidate))
            && !apps.iter().any(|other| {
                !same_desktop_entry(app, other)
                    && (other.name.eq_ignore_ascii_case(candidate)
                        || other.key.eq_ignore_ascii_case(candidate))
            })
        {
            names.push(candidate);
        }
    }
    names
}

fn add_key(traces: &mut Vec<Trace>, user: bool, view: u32, path: String) {
    if let Ok(key) = checked_key(&hive(user), &path, view) {
        push_key_trace(traces, &key, user, view, path);
    }
}

const REGISTRY_VIEWS: [(bool, u32); 3] = [
    (true, KEY_WOW64_64KEY),
    (false, KEY_WOW64_64KEY),
    (false, KEY_WOW64_32KEY),
];

fn skip_software_branch(relative: &str) -> bool {
    const SKIP: &[&str] = &[
        r"Microsoft\Windows\CurrentVersion\SideBySide",
        r"Microsoft\Fusion",
        r"Microsoft\Windows\CurrentVersion\Installer",
        r"Microsoft\Installer",
        r"Microsoft\Windows\CurrentVersion\App Paths",
        r"Microsoft\.NETFramework",
        r"Microsoft\Windows\CurrentVersion\Component Based Servicing",
        "Classes",
        "Wow6432Node",
        r"Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    SKIP.iter()
        .any(|branch| relative.eq_ignore_ascii_case(branch))
}

struct SoftwareScan<'a> {
    root_path: &'a str,
    products: &'a [&'a str],
    scope: Option<&'a InstallScope>,
    user: bool,
    view: u32,
    stop: &'a AtomicBool,
}

impl SoftwareScan<'_> {
    fn collect(&self, root: &RegKey, traces: &mut Vec<Trace>) {
        let mut pending = vec![(
            String::new(),
            root.enum_keys().flatten().collect::<Vec<_>>().into_iter(),
        )];
        while let Some((parent, children)) = pending.last_mut() {
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let Some(name) = children.next() else {
                pending.pop();
                continue;
            };
            let relative = if parent.is_empty() {
                name.clone()
            } else {
                format!(r"{parent}\{name}")
            };
            if skip_software_branch(&relative) {
                continue;
            }
            let Ok(key) = checked_key(root, &relative, self.view) else {
                continue;
            };
            let path = format!(r"{}\{relative}", self.root_path);
            if self
                .products
                .iter()
                .any(|product| name.eq_ignore_ascii_case(product))
            {
                push_key_trace(traces, &key, self.user, self.view, path);
                continue;
            }
            if let Some(scope) = self.scope {
                for (name, value) in key.enum_values().flatten() {
                    if self.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    if value.vtype != REG_SZ {
                        continue;
                    }
                    let Ok(text) = <String as winreg::types::FromRegValue>::from_reg_value(&value)
                    else {
                        continue;
                    };
                    if scope.matches_registry_value(&text) {
                        traces.push(Trace::Value {
                            user: self.user,
                            view: self.view,
                            path: path.clone(),
                            name,
                            expected: Arc::new(value),
                        });
                    }
                }
            }
            pending.push((
                relative,
                key.enum_keys().flatten().collect::<Vec<_>>().into_iter(),
            ));
        }
    }
}

fn partial_registry_name(product: &str, name: &str) -> bool {
    allowed_component(name) && catalog::partial_data_name(product, &catalog::data_name(name))
}

fn partial_registry_path(
    root: &RegKey,
    product: &str,
    view: u32,
    stop: &AtomicBool,
) -> Option<String> {
    let normalized = catalog::data_name(product);
    let mut matched = None;
    let parents = (0..3).find_map(|_| {
        let before = stamp(root).ok()?;
        let names = root.enum_keys().collect::<io::Result<Vec<_>>>().ok()?;
        (stamp(root).ok()? == before).then_some(names)
    })?;
    for parent in parents {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        if skip_software_branch(&parent)
            || !partial_registry_name(&normalized, &parent)
            || (parent.eq_ignore_ascii_case("Origin") && product.contains("Origins"))
        {
            continue;
        }
        let Ok(branch) = checked_key(root, &parent, view) else {
            continue;
        };
        let Ok(info) = branch.query_info() else {
            continue;
        };
        if info.sub_keys == 0 {
            if matched.replace(parent).is_some() {
                return None;
            }
            continue;
        }
        let mut child_match = false;
        for child in branch.enum_keys().flatten() {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            if !partial_registry_name(&normalized, &child) {
                continue;
            }
            let path = format!(r"{parent}\{child}");
            if !skip_software_branch(&path) && checked_key(&branch, &child, view).is_ok() {
                child_match = true;
                if matched.replace(path).is_some() {
                    return None;
                }
            }
        }
        if !child_match && info.values != 0 && matched.replace(parent).is_some() {
            return None;
        }
    }
    matched
}

fn add_registry_path_candidate(
    traces: &mut Vec<Trace>,
    root: &RegKey,
    app: &App,
    other_names: &[String],
    (user, view): (bool, u32),
    stop: &AtomicBool,
) {
    let Some(relative) = partial_registry_path(root, &app.name, view, stop) else {
        return;
    };
    let leaf = relative.rsplit('\\').next().unwrap_or(&relative);
    let path = format!(r"Software\{relative}");
    if other_names
        .iter()
        .any(|name| partial_registry_name(name, leaf))
        || traces.iter().any(|trace| {
            matches!(trace,
                Trace::Key { user: u, view: v, path: candidate, .. }
                | Trace::Value { user: u, view: v, path: candidate, .. }
                if *u == user && *v == view && (registry_path_contains(&path, candidate)
                    || registry_path_contains(candidate, &path)))
        })
    {
        return;
    }
    if let Ok(key) = checked_key(root, &relative, view) {
        if let Ok(snapshot) = key_snapshot(&key, view) {
            if snapshot.iter().any(|(path, _)| {
                path.split('\\').any(|part| {
                    other_names
                        .iter()
                        .any(|name| partial_registry_name(name, part))
                })
            }) {
                return;
            }
            traces.push(Trace::Key {
                user,
                view,
                path,
                snapshot: Arc::new(snapshot),
                default_checked: false,
            });
        }
    }
}

fn competing_data_names(app: &App, apps: &[App]) -> Vec<String> {
    apps.iter()
        .filter(|other| !same_desktop_entry(app, other))
        .flat_map(|other| [Some(other.name.as_str()), catalog::versionless_name(other)])
        .flatten()
        .map(catalog::data_name)
        .collect()
}

fn registry_path_contains(parent: &str, path: &str) -> bool {
    let parent = parent.to_lowercase();
    let path = path.to_lowercase();
    path == parent
        || path
            .strip_prefix(&parent)
            .is_some_and(|tail| tail.starts_with('\\'))
}

fn scan(
    app: &App,
    apps: &[App],
    before_uninstall: Option<InstallScope>,
    forced_msi_context: Option<&str>,
    stop: &AtomicBool,
) -> Vec<Trace> {
    if !app.package.is_empty() {
        return store_cleanup::scan(app, stop);
    }
    let location = InstallScope::from_inventory(app, apps);
    let products = registry_names(app, apps);
    let unique_title = products.contains(&app.name.as_str());
    let other_names = if unique_title {
        competing_data_names(app, apps)
    } else {
        Vec::new()
    };
    let mut folders = if unique_title {
        actions::candidates(app)
    } else {
        Vec::new()
    };
    folders.extend(location.iter().map(|scope| scope.path.clone()));
    folders.retain(|candidate| {
        if !is_app_directory(candidate) {
            return false;
        }
        let Some(canonical) = local_directory(candidate) else {
            return false;
        };
        !shared_installation(app, apps, &canonical)
    });
    folders.sort_by_key(|path| path.to_string_lossy().to_lowercase());
    folders.dedup_by(|a, b| {
        a.to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy())
    });
    let mut traces: Vec<_> = folders
        .into_iter()
        .filter_map(|path| {
            let canonical = local_directory(&path)?;
            Some(Trace::Folder {
                path,
                canonical,
                data_root: None,
                default_checked: true,
            })
        })
        .collect();
    if unique_title {
        add_data_folders(
            &mut traces,
            app,
            apps,
            &other_names,
            catalog::desktop_data_roots(),
            location.is_some() || before_uninstall.is_some(),
            stop,
        );
    }
    let scope = before_uninstall.or(location);
    if !products.is_empty() || scope.is_some() {
        traces.extend(std::thread::scope(|threads| {
            let workers = REGISTRY_VIEWS.map(|(user, view)| {
                let products = &products;
                let scope = scope.as_ref();
                let other_names = &other_names;
                threads.spawn(move || {
                    let mut traces = Vec::new();
                    if !stop.load(Ordering::Relaxed) {
                        if let Ok(root) =
                            hive(user).open_subkey_with_flags("Software", KEY_READ | view)
                        {
                            SoftwareScan {
                                root_path: "Software",
                                products,
                                scope,
                                user,
                                view,
                                stop,
                            }
                            .collect(&root, &mut traces);
                            if unique_title {
                                add_registry_path_candidate(
                                    &mut traces,
                                    &root,
                                    app,
                                    other_names,
                                    (user, view),
                                    stop,
                                );
                            }
                        }
                    }
                    traces
                })
            });
            workers
                .into_iter()
                .flat_map(|worker| worker.join().expect("Registry scan worker failed"))
                .collect::<Vec<_>>()
        }));
    }
    if let Some(scope) = scope.as_ref().filter(|_| !stop.load(Ordering::Relaxed)) {
        add_app_paths(&mut traces, scope);
        add_installer_folders(&mut traces, scope);
    }
    if !stop.load(Ordering::Relaxed) {
        add_msi_traces(&mut traces, app, forced_msi_context, stop);
        let msi = app.windows_installer && packed_product_code(&app.key).is_some();
        if scope.is_some() || msi {
            let links = shortcuts::find(stop, |target| match target {
                shortcuts::Target::File(path) => scope.as_ref().is_some_and(|scope| {
                    contains_path(&scope.path, path) && scope.contains_registry_path(path)
                }),
                shortcuts::Target::Msi(product) => msi && product.eq_ignore_ascii_case(&app.key),
            });
            traces.extend(links.into_iter().map(Trace::Shortcut));
        }
    }
    let registration = app.path();
    let existing = traces.iter().position(|trace| {
        matches!(trace, Trace::Key { user, view, path, .. }
            if *user == app.user && *view == app.view() && path.eq_ignore_ascii_case(&registration))
    });
    if let Some(index) = existing {
        // An MSI catalog entry can itself be the Installer UserData product key.
        // Keep it available for the registration checks on earlier traces.
        let trace = traces.remove(index);
        traces.push(trace);
    } else if app.current() {
        traces.push(Trace::Registration);
    }
    traces
}

fn add_data_folders(
    traces: &mut Vec<Trace>,
    app: &App,
    apps: &[App],
    other_names: &[String],
    roots: impl IntoIterator<Item = PathBuf>,
    known_installation: bool,
    stop: &AtomicBool,
) {
    if !catalog::name_component(&app.name) {
        return;
    }
    for root in roots {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(path) = catalog::data_folder(&root, &[&app.name], &|leaf| {
            !other_names
                .iter()
                .any(|name| catalog::partial_data_name(name, leaf))
        }) else {
            continue;
        };
        let Some(canonical) = local_directory(&path) else {
            continue;
        };
        if !data_folder_within(&root, &path, &canonical)
            || shared_installation(app, apps, &canonical)
            || traces.iter().any(|trace| {
                matches!(trace, Trace::Folder { canonical: existing, .. }
                    if contains_path(existing, &canonical) || contains_path(&canonical, existing))
            })
        {
            continue;
        }
        traces.push(Trace::Folder {
            default_checked: known_installation && path == root.join(&app.name),
            path,
            canonical,
            data_root: Some(root),
        });
    }
}

fn add_app_paths(traces: &mut Vec<Trace>, scope: &InstallScope) {
    const APP_PATHS: &str = r"Software\Microsoft\Windows\CurrentVersion\App Paths";
    for (user, view) in REGISTRY_VIEWS {
        let Ok(root) = hive(user).open_subkey_with_flags(APP_PATHS, KEY_READ | view) else {
            continue;
        };
        for name in root.enum_keys().flatten() {
            if !allowed_component(&name) {
                continue;
            }
            let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | view) else {
                continue;
            };
            let Ok(target) = key.get_value::<String, _>("") else {
                continue;
            };
            let target = catalog::expand_environment(&target).unwrap_or(target);
            if scope.contains_registry_path(Path::new(target.trim_matches('"'))) {
                add_key(traces, user, view, format!(r"{APP_PATHS}\{name}"));
            }
        }
    }
}

fn add_installer_folders(traces: &mut Vec<Trace>, scope: &InstallScope) {
    const FOLDERS: &str = r"Software\Microsoft\Windows\CurrentVersion\Installer\Folders";
    let Ok(key) = hive(false).open_subkey_with_flags(FOLDERS, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    for (name, value) in key.enum_values().flatten() {
        if scope.contains_registry_path(Path::new(&name)) {
            traces.push(Trace::Value {
                user: false,
                view: KEY_WOW64_64KEY,
                path: FOLDERS.into(),
                name,
                expected: Arc::new(value),
            });
        }
    }
}

fn collect_msi_product(
    traces: &mut Vec<Trace>,
    user_data: &RegKey,
    base: &str,
    product: &str,
    stop: &AtomicBool,
) {
    if let Ok(components) = checked_key(user_data, "Components", KEY_WOW64_64KEY) {
        for component in components.enum_keys().flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if component.len() != 32 || !component.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                continue;
            }
            let value = checked_key(&components, &component, KEY_WOW64_64KEY)
                .and_then(|key| key.get_raw_value(product));
            if let Ok(value) = value {
                traces.push(Trace::Value {
                    user: false,
                    view: KEY_WOW64_64KEY,
                    path: format!(r"{base}\Components\{component}"),
                    name: product.to_owned(),
                    expected: Arc::new(value),
                });
            }
        }
    }
    // Keep the product registration available while its component values are reviewed.
    let product_path = format!(r"Products\{product}");
    if let Ok(key) = checked_key(user_data, &product_path, KEY_WOW64_64KEY) {
        push_key_trace(
            traces,
            &key,
            false,
            KEY_WOW64_64KEY,
            format!(r"{base}\{product_path}"),
        );
    }
}

fn msi_context_registered(code: &str, sid: &str) -> io::Result<bool> {
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiEnumProductsExW, MSIINSTALLCONTEXT_MACHINE, MSIINSTALLCONTEXT_USERMANAGED,
        MSIINSTALLCONTEXT_USERUNMANAGED,
    };
    let code = wide(code);
    let user = wide(sid);
    let (context, user_sid) = if sid == MSI_MACHINE_SID {
        (MSIINSTALLCONTEXT_MACHINE, null())
    } else {
        (
            MSIINSTALLCONTEXT_USERMANAGED | MSIINSTALLCONTEXT_USERUNMANAGED,
            user.as_ptr(),
        )
    };
    let result = unsafe {
        MsiEnumProductsExW(
            code.as_ptr(),
            user_sid,
            context as u32,
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    match result {
        ERROR_SUCCESS => Ok(true),
        ERROR_NO_MORE_ITEMS => Ok(false),
        error => Err(io::Error::from_raw_os_error(error as i32)),
    }
}

fn registration_paths_absent(root: &RegKey, paths: &[&str]) -> bool {
    paths.iter().all(|path| {
        [KEY_WOW64_64KEY, KEY_WOW64_32KEY].into_iter().all(|view| {
            root.open_subkey_with_flags(path, KEY_READ | view)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        })
    })
}

fn stale_msi_context(code: &str, product: &str, sid: &str) -> bool {
    if !matches!(msi_context_registered(code, sid), Ok(false)) {
        return false;
    }
    let uninstall = format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{code}");
    let classes = format!(r"Software\Classes\Installer\Products\{product}");
    if sid == MSI_MACHINE_SID {
        return registration_paths_absent(&hive(false), &[&uninstall, &classes]);
    }
    // Windows Installer can omit an unmanaged advertisement for another user.
    // A readable profile hive gives us a separate check for that registration.
    let Ok(profile) = checked_key(&RegKey::predef(HKEY_USERS), sid, KEY_WOW64_64KEY) else {
        return false;
    };
    let advertised = format!(r"Software\Microsoft\Installer\Products\{product}");
    registration_paths_absent(&profile, &[&uninstall, &classes, &advertised])
}

fn selected_msi_context(app: &App) -> Option<String> {
    if !app.windows_installer || catalog::msi_product_groups(&app.key).is_none() {
        return None;
    }
    let user = current_user_sid()?;
    // An Apps & Features key in HKLM can represent a per-user MSI.
    let machine = msi_context_registered(&app.key, MSI_MACHINE_SID).ok()?;
    let per_user = msi_context_registered(&app.key, &user).ok()?;
    match (machine, per_user) {
        (true, false) => Some(MSI_MACHINE_SID.to_owned()),
        (false, true) => Some(user),
        _ => None,
    }
}

fn collect_msi_contexts(
    traces: &mut Vec<Trace>,
    installer: &RegKey,
    product: &str,
    stop: &AtomicBool,
    eligible: impl Fn(&str) -> bool,
) {
    for sid in installer.enum_keys().flatten() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Some(parts) = sid.strip_prefix("S-1-") else {
            continue;
        };
        if !parts.split('-').all(|number| number.parse::<u64>().is_ok()) || !eligible(&sid) {
            continue;
        }
        if let Ok(context) = checked_key(installer, &sid, KEY_WOW64_64KEY) {
            let base = format!(r"{MSI_USER_DATA}\{sid}");
            collect_msi_product(traces, &context, &base, product, stop);
        }
    }
}

fn add_msi_traces(
    traces: &mut Vec<Trace>,
    app: &App,
    forced_context: Option<&str>,
    stop: &AtomicBool,
) {
    if !app.windows_installer {
        return;
    }
    let Some(product) = packed_product_code(&app.key) else {
        return;
    };
    if let Ok(root) = checked_key(&hive(false), MSI_USER_DATA, KEY_WOW64_64KEY) {
        collect_msi_contexts(traces, &root, &product, stop, |sid| {
            forced_context == Some(sid) || stale_msi_context(&app.key, &product, sid)
        });
    }
    if stop.load(Ordering::Relaxed) {
        return;
    }
    if let Some(user) = current_user_sid() {
        if forced_context == Some(user.as_str()) || stale_msi_context(&app.key, &product, &user) {
            // Products represents the live registration, so remove it after Features.
            for branch in ["Features", "Products"] {
                let path = format!(r"{MSI_USER_REGISTRATION}\{branch}\{product}");
                add_key(traces, true, KEY_WOW64_64KEY, path);
            }
        }
    }
}

fn recheck_msi_context(
    app: &App,
    user: bool,
    path: &str,
    forced_context: Option<&str>,
) -> Result<(), String> {
    let advertised_product = user
        .then(|| path.strip_prefix(MSI_USER_REGISTRATION))
        .flatten()
        .and_then(|tail| {
            tail.strip_prefix(r"\Products\")
                .or_else(|| tail.strip_prefix(r"\Features\"))
        });
    let owner;
    let sid = if let Some((sid, _)) = path
        .strip_prefix(MSI_USER_DATA)
        .and_then(|path| path.strip_prefix('\\'))
        .and_then(|path| path.split_once('\\'))
    {
        sid
    } else if advertised_product.is_some() {
        owner = current_user_sid().ok_or("Could not verify the current Windows user.")?;
        &owner
    } else {
        return Ok(());
    };
    let Some(product) = packed_product_code(&app.key) else {
        return Err("The Windows Installer product code is invalid.".into());
    };
    if advertised_product.is_some_and(|registered| !registered.eq_ignore_ascii_case(&product)) {
        return Err("The Windows Installer registry entry belongs to another product.".into());
    }
    if (forced_context == Some(sid)
        && app.current()
        && selected_msi_context(app).as_deref() == Some(sid))
        || stale_msi_context(&app.key, &product, sid)
    {
        Ok(())
    } else {
        Err("The Windows Installer context changed or could not be verified.".into())
    }
}

fn registry_label(user: bool, view: u32, path: &str) -> String {
    let hive_name = if user {
        "HKEY_CURRENT_USER"
    } else {
        "HKEY_LOCAL_MACHINE"
    };
    let path = if !user && view == KEY_WOW64_32KEY {
        path.replacen("Software", r"Software\WOW6432Node", 1)
    } else {
        path.to_owned()
    };
    format!(r"{hive_name}\{path}")
}

fn remove_value(key: &RegKey, name: &str, expected: &RegValue) -> Result<(), String> {
    match key.get_raw_value(name) {
        Ok(actual) if actual == *expected => absent_is_success(key.delete_value(name)),
        Ok(_) => Err("The registry value changed during review.".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn absent_is_success(result: io::Result<()>) -> Result<(), String> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

fn remove_reviewed_keys(
    root: &RegKey,
    path: &str,
    view: u32,
    snapshot: &KeySnapshot,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut keys = snapshot
        .iter()
        .map(|(relative, _)| {
            if relative.is_empty() {
                path.to_owned()
            } else {
                format!(r"{path}\{relative}")
            }
        })
        .collect::<Vec<_>>();
    keys.sort_by_key(|key| std::cmp::Reverse(key.matches('\\').count()));
    let mut failed = HashSet::new();
    let mut errors = Vec::new();
    for key in keys {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some((parent, name)) = key.rsplit_once('\\') else {
            return Err("Invalid registry path.".into());
        };
        if failed.contains(&key) {
            failed.insert(parent.to_owned());
            continue;
        }
        // A nonrecursive delete refuses descendants added after review.
        let result = root
            .open_subkey_with_flags(parent, KEY_READ | KEY_WRITE | view)
            .and_then(|parent| parent.delete_subkey(name));
        if let Err(error) = absent_is_success(result) {
            failed.insert(parent.to_owned());
            errors.push(format!("{key}\n{error}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n"))
    }
}

impl Trace {
    fn absent(&self, app: &App) -> io::Result<bool> {
        fn missing<T>(result: io::Result<T>) -> io::Result<bool> {
            match result {
                Ok(_) => Ok(false),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
                Err(error) => Err(error),
            }
        }
        match self {
            Self::Folder { path, .. } => missing(path.symlink_metadata()),
            Self::Shortcut(link) => missing(link.path.symlink_metadata()),
            Self::Registration => Ok(app.registration_absent()),
            Self::Key {
                user, view, path, ..
            } => missing(checked_key(&hive(*user), path, *view)),
            Self::Value {
                user,
                view,
                path,
                name,
                ..
            } => match checked_key(&hive(*user), path, *view) {
                Ok(key) => missing(key.get_raw_value(name)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
                Err(error) => Err(error),
            },
        }
    }

    fn file_system(&self) -> bool {
        matches!(self, Self::Folder { .. } | Self::Shortcut(_))
    }

    fn checked_by_default(&self) -> bool {
        match self {
            Self::Folder {
                default_checked, ..
            }
            | Self::Key {
                default_checked, ..
            } => *default_checked,
            _ => true,
        }
    }

    fn label(&self, app: &App) -> String {
        match self {
            Self::Folder { path, .. } => path.display().to_string(),
            Self::Shortcut(link) => link.path.display().to_string(),
            Self::Registration => app.registry(),
            Self::Key {
                user, view, path, ..
            } => registry_label(*user, *view, path),
            Self::Value {
                user,
                view,
                path,
                name,
                ..
            } => format!(
                "{} · {}",
                registry_label(*user, *view, path),
                if name.is_empty() { "(Default)" } else { name }
            ),
        }
    }

    fn remove(&self, app: &App, forced_msi_context: Option<&str>, stop: &AtomicBool) -> Removal {
        if let Self::Folder {
            path,
            canonical,
            data_root,
            ..
        } = self
        {
            if matches!(path.symlink_metadata(), Err(error) if error.kind() == io::ErrorKind::NotFound)
            {
                return Removal::default();
            }
            let inside = match data_root {
                Some(root) => {
                    data_folder_within(root, path, canonical)
                        && catalog::data_folder(root, &[&app.name], &|_| true).as_ref()
                            == Some(path)
                }
                None => is_app_directory(path),
            };
            if !inside || local_directory(path).as_deref() != Some(canonical) {
                return Removal::failed("The directory changed during review.");
            }
            return remove_files(path, stop, |entry| {
                if app.package.is_empty() {
                    defer_removal(entry)
                } else {
                    Err(io::Error::other("Close the app or restart Windows and retry cleanup. This package folder may be reused after a reinstall."))
                }
            });
        }
        let result = match self {
            Self::Shortcut(link) => link.remove().map_err(|error| error.to_string()),
            _ => self.remove_registry(app, forced_msi_context, stop),
        };
        match result {
            Ok(()) => Removal::default(),
            Err(error) => Removal::failed(error),
        }
    }

    fn remove_registry(
        &self,
        app: &App,
        forced_msi_context: Option<&str>,
        stop: &AtomicBool,
    ) -> Result<(), String> {
        match self {
            Self::Folder { .. } | Self::Shortcut(_) => {
                unreachable!("File system handled before registry removal")
            }
            Self::Registration => app.remove_entry().map_err(|e| e.to_string()),
            Self::Value {
                user,
                view,
                path,
                name,
                expected,
            } => {
                recheck_msi_context(app, *user, path, forced_msi_context)?;
                let key = match hive(*user)
                    .open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_SET_VALUE | view)
                {
                    Ok(key) => key,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(error) => return Err(error.to_string()),
                };
                remove_value(&key, name, expected)
            }
            Self::Key {
                user,
                view,
                path,
                snapshot: expected,
                default_checked,
            } => {
                recheck_msi_context(app, *user, path, forced_msi_context)?;
                let root = hive(*user);
                let key = match checked_key(&root, path, *view) {
                    Ok(key) => key,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(error) => return Err(error.to_string()),
                };
                if !default_checked {
                    let software =
                        checked_key(&root, "Software", *view).map_err(|error| error.to_string())?;
                    let relative =
                        partial_registry_path(&software, &app.name, *view, &AtomicBool::new(false));
                    if relative
                        .as_ref()
                        .map(|name| format!(r"Software\{name}"))
                        .as_ref()
                        != Some(path)
                    {
                        return Err("The registry match changed during review.".into());
                    }
                }
                let current = key_snapshot(&key, *view).map_err(|e| e.to_string())?;
                if current != **expected {
                    return Err("The registry key changed during review.".into());
                }
                remove_reviewed_keys(&root, path, *view, expected, stop)
            }
        }
    }
}

#[derive(Default)]
struct Removal {
    scheduled: usize,
    errors: Vec<String>,
}

impl Removal {
    fn failed(error: impl Into<String>) -> Self {
        Self {
            scheduled: 0,
            errors: vec![error.into()],
        }
    }
}

fn defer_removal(path: &Path) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    if unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn remove_files(
    root: &Path,
    stop: &AtomicBool,
    defer: impl Fn(&Path) -> io::Result<()>,
) -> Removal {
    let canonical_root = match root.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Removal::default(),
        Err(error) => return Removal::failed(error.to_string()),
    };
    let mut result = Removal::default();
    let mut work = vec![(root.to_owned(), false)];
    let mut deferred_children = HashSet::new();
    let mut failed_children = HashSet::new();
    while let Some((path, children_visited)) = work.pop() {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let parent = path.parent().unwrap_or(root);
        let operation = (|| {
            if path != root && !contains_path(&canonical_root, &parent.canonicalize()?) {
                return Err(io::Error::other(
                    "The path now points outside the selected folder.",
                ));
            }
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.file_attributes() & 0x400 != 0 {
                return Err(io::Error::other("Skipped a junction or symbolic link."));
            }
            if metadata.is_dir() && !children_visited {
                let mut children = Vec::new();
                for entry in fs::read_dir(&path)? {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(false);
                    }
                    children.push((entry?.path(), false));
                }
                work.push((path.clone(), true));
                work.extend(children);
                return Ok(false);
            }
            if !metadata.is_dir() && metadata.file_attributes() & 1 != 0 {
                use windows_sys::Win32::Storage::FileSystem::{
                    SetFileAttributesW, FILE_ATTRIBUTE_NORMAL,
                };
                let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
                if unsafe { SetFileAttributesW(name.as_ptr(), FILE_ATTRIBUTE_NORMAL) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            let removed = if metadata.is_dir() {
                fs::remove_dir(&path)
            } else {
                fs::remove_file(&path)
            };
            match removed {
                Ok(()) => Ok(false),
                Err(error)
                    if !failed_children.contains(&path)
                        && (matches!(error.raw_os_error(), Some(5 | 32 | 33))
                            || (error.raw_os_error() == Some(145)
                                && deferred_children.contains(&path))) =>
                {
                    defer(&path).map(|()| true).map_err(|schedule_error| {
                        io::Error::other(format!(
                            "{error} Could not schedule removal: {schedule_error}"
                        ))
                    })
                }
                Err(error) => Err(error),
            }
        })();
        match operation {
            Ok(true) => {
                result.scheduled += 1;
                deferred_children.insert(parent.to_owned());
            }
            Ok(false) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => {
                failed_children.insert(parent.to_owned());
                result.errors.push(format!("{}\n{error}", path.display()));
            }
        }
    }
    result
}

const TREE: i32 = 0x472;
const BAR: i32 = 0x476;
const STATUS: i32 = 0x480;
const DETAIL: i32 = 0x481;
const FINISH: i32 = 3;
const TIMER: usize = 1;
const USER_DATA: i32 = (2 * size_of::<isize>()) as i32;

#[repr(align(4))]
struct Template(Vec<u32>);

fn dialog_template() -> Template {
    let mut words = Vec::new();
    fn word(words: &mut Vec<u16>, value: u16) {
        words.push(value);
    }
    fn dword(words: &mut Vec<u16>, value: u32) {
        words.extend([value as u16, (value >> 16) as u16]);
    }
    fn string(words: &mut Vec<u16>, value: &str) {
        words.extend(wide(value));
    }
    words.extend([1, 0xffff]);
    dword(&mut words, 0);
    dword(&mut words, WS_EX_DLGMODALFRAME);
    dword(
        &mut words,
        WS_POPUP
            | WS_CAPTION
            | WS_SYSMENU
            | WS_CLIPCHILDREN
            | DS_CENTER as u32
            | DS_SETFONT as u32
            | DS_FIXEDSYS as u32,
    );
    words.extend([6, 0, 0, 480, 292, 0, 0]);
    string(&mut words, "Scanning");
    words.extend([9, 400, 0x0100]);
    string(&mut words, "Segoe UI");
    let mut item = |style, bounds: [u16; 4], id, class: &str, title: &str| {
        if words.len() % 2 != 0 {
            word(&mut words, 0);
        }
        dword(&mut words, 0);
        dword(&mut words, 0);
        dword(&mut words, style);
        words.extend(bounds);
        dword(&mut words, id);
        string(&mut words, class);
        string(&mut words, title);
        word(&mut words, 0);
    };
    item(
        WS_CHILD
            | WS_VISIBLE
            | WS_TABSTOP
            | (TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT | TVS_SHOWSELALWAYS) as u32,
        [12, 36, 456, 184],
        TREE as u32,
        "SysTreeView32",
        "",
    );
    item(
        WS_CHILD,
        [12, 12, 456, 20],
        BAR as u32,
        "msctls_progress32",
        "",
    );
    item(
        WS_CHILD | WS_VISIBLE | 0x80, // SS_NOPREFIX: paths may contain ampersands.
        [12, 12, 456, 20],
        STATUS as u32,
        "Static",
        "",
    );
    item(
        WS_CHILD
            | WS_VISIBLE
            | WS_TABSTOP
            | WS_VSCROLL
            | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        [12, 228, 456, 29],
        DETAIL as u32,
        "Edit",
        "Select an item to read or copy its full path.",
    );
    item(
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
        [338, 264, 62, 18],
        FINISH as u32,
        "Button",
        locale::text(locale::Text::Finish),
    );
    item(
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
        [406, 264, 62, 18],
        IDCANCEL as u32,
        "Button",
        locale::text(locale::Text::Cancel),
    );
    if words.len() % 2 != 0 {
        word(&mut words, 0);
    }
    Template(
        words
            .chunks_exact(2)
            .map(|w| u32::from(w[0]) | (u32::from(w[1]) << 16))
            .collect(),
    )
}

enum Update {
    Processed {
        label: String,
        result: Removal,
    },
    Done {
        remaining: Vec<Trace>,
        verification_errors: Vec<String>,
    },
}

fn verify_traces(app: &App, traces: Vec<Trace>) -> Update {
    let mut remaining = Vec::new();
    let mut verification_errors = Vec::new();
    for trace in traces {
        match trace.absent(app) {
            Ok(true) => (),
            Ok(false) => remaining.push(trace),
            Err(error) => {
                verification_errors.push(format!("Could not verify {}\n{error}", trace.label(app)));
                remaining.push(trace);
            }
        }
    }
    Update::Done {
        remaining,
        verification_errors,
    }
}

struct Review {
    app: App,
    forced_msi_context: Option<String>,
    traces: Vec<Trace>,
    entries: Vec<(HTREEITEM, HTREEITEM)>,
    scan_result: Option<Receiver<Vec<Trace>>>,
    updates: Option<Receiver<Update>>,
    stop: Arc<AtomicBool>,
    errors: Vec<String>,
    progress: usize,
    scheduled: usize,
    requested: usize,
    complete: bool,
}

struct ReviewDialog {
    state: RefCell<Review>,
    dark: bool,
    brush: HBRUSH,
}

unsafe fn insert(tree: HWND, parent: HTREEITEM, label: &str, checked: bool) -> HTREEITEM {
    let mut name = wide(label);
    let item = TVITEMW {
        mask: TVIF_TEXT | TVIF_STATE,
        pszText: name.as_mut_ptr(),
        stateMask: TVIS_STATEIMAGEMASK,
        state: if checked { 0x2000 } else { 0x1000 },
        ..zeroed()
    };
    let insert = TVINSERTSTRUCTW {
        hParent: parent,
        hInsertAfter: TVI_LAST,
        Anonymous: TVINSERTSTRUCTW_0 { item },
    };
    let handle = SendMessageW(tree, TVM_INSERTITEMW, 0, &insert as *const _ as _) as HTREEITEM;
    if handle != 0 as HTREEITEM {
        let state = TVITEMW {
            mask: TVIF_STATE,
            hItem: handle,
            state: item.state,
            stateMask: TVIS_STATEIMAGEMASK,
            ..zeroed()
        };
        SendMessageW(tree, TVM_SETITEMW, 0, &state as *const _ as _);
    }
    handle
}

unsafe fn checked(tree: HWND, hitem: HTREEITEM) -> bool {
    let mut item = TVITEMW {
        mask: TVIF_STATE,
        hItem: hitem,
        stateMask: TVIS_STATEIMAGEMASK,
        ..zeroed()
    };
    SendMessageW(tree, TVM_GETITEMW, 0, &mut item as *mut _ as _) != 0
        && item.state & TVIS_STATEIMAGEMASK == 0x2000
}

unsafe fn set_text(h: HWND, text: &str) {
    SetWindowTextW(h, wide(text).as_ptr());
}

unsafe fn populate_tree(tree: HWND, review: &mut Review) {
    SendMessageW(tree, WM_SETREDRAW, 0, 0);
    SendMessageW(tree, TVM_DELETEITEM, 0, TVI_ROOT as _);
    let count = review
        .traces
        .iter()
        .filter(|trace| trace.file_system())
        .count();
    let registry = review.traces.len() - count;
    let file_group = if count == 0 {
        0 as HTREEITEM
    } else {
        insert(
            tree,
            TVI_ROOT,
            &locale::count(locale::Text::FileSystemCount, count),
            true,
        )
    };
    let registry_group = if registry == 0 {
        0 as HTREEITEM
    } else {
        insert(
            tree,
            TVI_ROOT,
            &locale::count(locale::Text::RegistryCount, registry),
            true,
        )
    };
    let mut display = review
        .traces
        .iter()
        .enumerate()
        .map(|(index, trace)| (index, trace.label(&review.app)))
        .collect::<Vec<_>>();
    display.sort_by_cached_key(|(index, label)| {
        (!review.traces[*index].file_system(), label.to_lowercase())
    });
    let mut entries = vec![(0 as HTREEITEM, 0 as HTREEITEM); review.traces.len()];
    for (index, label) in display {
        let trace = &review.traces[index];
        let parent = if trace.file_system() {
            file_group
        } else {
            registry_group
        };
        entries[index] = (
            parent,
            insert(tree, parent, &label, trace.checked_by_default()),
        );
    }
    review.entries = entries;
    for group in [file_group, registry_group] {
        if group != 0 as HTREEITEM {
            SendMessageW(tree, TVM_EXPAND, TVE_EXPAND as _, group as _);
        }
    }
    let first = if file_group != 0 as HTREEITEM {
        file_group
    } else {
        registry_group
    };
    if first != 0 as HTREEITEM {
        SendMessageW(tree, TVM_SELECTITEM, TVGN_FIRSTVISIBLE as _, first as _);
    }
    // Rebuilding a TreeView does not clear its previous horizontal position.
    // Always return to the group/checkbox column after a scan or verification.
    SendMessageW(tree, WM_HSCROLL, SB_LEFT as _, 0);
    SendMessageW(tree, WM_SETREDRAW, 1, 0);
    InvalidateRect(tree, null(), 1);
}

fn completion_status(review: &Review) -> String {
    let remaining = review.traces.len();
    let mut status = if review.stop.load(Ordering::Relaxed) {
        format!("Removal interrupted. {remaining} reviewed items remain.")
    } else if review.errors.is_empty()
        && remaining == 0
        && review.progress == review.requested
        && review.scheduled == 0
    {
        locale::text(locale::Text::AllRemoved).to_owned()
    } else if !review.errors.is_empty() {
        format!("Some items could not be removed. {remaining} reviewed items remain.")
    } else {
        format!("{remaining} reviewed items remain.")
    };
    if review.scheduled > 0 {
        status.push_str(&format!(
            " {} {} pending restart.",
            review.scheduled,
            if review.scheduled == 1 {
                "path"
            } else {
                "paths"
            }
        ));
    }
    status
}

unsafe extern "system" fn review_proc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> isize {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        review_message(h, msg, w, l)
    })) {
        Ok(result) => result,
        Err(_) => {
            let ptr = GetWindowLongPtrW(h, USER_DATA) as *const ReviewDialog;
            if let Some(dialog) = ptr.as_ref() {
                if let Ok(mut review) = dialog.state.try_borrow_mut() {
                    review.stop.store(true, Ordering::Relaxed);
                    review.errors.push("The cleanup window stopped after an internal error. Refresh the list before trying again.".into());
                }
            }
            EndDialog(h, -2);
            1
        }
    }
}

unsafe fn review_message(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> isize {
    if msg == WM_INITDIALOG {
        SetWindowLongPtrW(h, USER_DATA, l);
    }
    let ptr = GetWindowLongPtrW(h, USER_DATA) as *const ReviewDialog;
    let Some(dialog) = ptr.as_ref() else { return 0 };
    // These messages can arrive synchronously while updating controls. They must
    // never depend on borrowing the mutable scan/removal state.
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(h, USER_DATA, 0);
        return 0;
    }
    if dialog.dark && matches!(msg, WM_CTLCOLORDLG | WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT) {
        SetTextColor(w as HDC, rgb(239));
        SetBkColor(w as HDC, rgb(33));
        return dialog.brush as _;
    }
    if msg == WM_DRAWITEM && l != 0 {
        dialogs::draw_button(dialog.dark, &*(l as *const DRAWITEMSTRUCT));
        return 1;
    }
    if dialog.dark && msg == WM_NOTIFY && l != 0 {
        let source = (*(l as *const NMHDR)).hwndFrom;
        let code = (*(l as *const NMHDR)).code;
        if source == GetDlgItem(h, TREE) && code == NM_CUSTOMDRAW {
            let draw = &mut *(l as *mut NMTVCUSTOMDRAW);
            if draw.nmcd.dwDrawStage == CDDS_PREPAINT {
                SetWindowLongPtrW(
                    h,
                    DWLP_MSGRESULT as _,
                    (CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT) as _,
                );
                return 1;
            }
            if draw.nmcd.dwDrawStage == CDDS_POSTPAINT {
                let mut bounds = zeroed();
                GetClientRect(source, &mut bounds);
                let border = CreateSolidBrush(rgb(55));
                FrameRect(draw.nmcd.hdc, &bounds, border);
                DeleteObject(border);
                SetWindowLongPtrW(h, DWLP_MSGRESULT as _, CDRF_DODEFAULT as _);
                return 1;
            }
            if draw.nmcd.dwDrawStage == CDDS_ITEMPREPAINT {
                draw.clrTextBk = rgb(33);
                draw.clrText = rgb(239);
                SetBkColor(draw.nmcd.hdc, rgb(33));
                SetTextColor(draw.nmcd.hdc, rgb(239));
                SetWindowLongPtrW(h, DWLP_MSGRESULT as _, CDRF_NEWFONT as _);
                return 1;
            }
        }
    }
    let Ok(mut review) = dialog.state.try_borrow_mut() else {
        return 0;
    };
    match msg {
        WM_INITDIALOG => {
            let tree = GetDlgItem(h, TREE);
            let font = SendMessageW(h, WM_GETFONT, 0, 0);
            // TreeView font/row metrics must follow this dialog, rather than a
            // process default or a font left selected by a themed paint pass.
            SendMessageW(tree, WM_SETFONT, font as _, 0);
            SendMessageW(GetDlgItem(h, DETAIL), WM_SETFONT, font as _, 0);
            let mut row = rect(0, 0, 0, 14);
            MapDialogRect(h, &mut row);
            SendMessageW(tree, TVM_SETITEMHEIGHT, row.bottom as _, 0);
            let style = GetWindowLongW(tree, GWL_STYLE);
            SetWindowLongW(tree, GWL_STYLE, style | TVS_CHECKBOXES as i32);
            SendMessageW(
                tree,
                TVM_SETEXTENDEDSTYLE,
                TVS_EX_DOUBLEBUFFER as _,
                TVS_EX_DOUBLEBUFFER as _,
            );
            if dialog.dark {
                let dark = 1u32;
                DwmSetWindowAttribute(h, 20, &dark as *const _ as _, 4);
                // Keep native dark scrollbars, with explicit custom-draw colors
                // for labels so the theme cannot introduce light rectangles.
                SetWindowTheme(tree, wide("DarkMode_Explorer").as_ptr(), null());
                SetWindowTheme(
                    GetDlgItem(h, DETAIL),
                    wide("DarkMode_Explorer").as_ptr(),
                    null(),
                );
                SetWindowLongW(
                    tree,
                    GWL_EXSTYLE,
                    GetWindowLongW(tree, GWL_EXSTYLE) & !(WS_EX_CLIENTEDGE as i32),
                );
                SetWindowLongW(
                    tree,
                    GWL_STYLE,
                    GetWindowLongW(tree, GWL_STYLE) & !(WS_BORDER as i32),
                );
                SetWindowPos(
                    tree,
                    null_mut(),
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
                SendMessageW(tree, TVM_SETBKCOLOR, 0, rgb(33) as _);
                SendMessageW(tree, TVM_SETTEXTCOLOR, 0, rgb(239) as _);
                SendMessageW(tree, TVM_SETLINECOLOR, 0, rgb(65) as _);
            }
            set_text(h, &review.app.name);
            EnableWindow(tree, 0);
            set_text(GetDlgItem(h, STATUS), locale::text(locale::Text::Scanning));
            EnableWindow(GetDlgItem(h, FINISH), 0);
            SetTimer(h, TIMER, 80, None);
            1
        }
        WM_NOTIFY if l != 0 && review.scan_result.is_none() && review.updates.is_none() => {
            let header = &*(l as *const NMHDR);
            let tree = GetDlgItem(h, TREE);
            if header.hwndFrom != tree {
                return 0;
            }
            if header.code == TVN_SELCHANGEDW {
                let notification = &*(l as *const NMTREEVIEWW);
                let text = review
                    .entries
                    .iter()
                    .position(|&(_, item)| item == notification.itemNew.hItem)
                    .map(|index| review.traces[index].label(&review.app))
                    .unwrap_or_else(|| "Select an item to read or copy its full path.".into());
                set_text(GetDlgItem(h, DETAIL), &text);
                return 1;
            }
            if header.code != NM_RCLICK as u32 {
                return 0;
            }
            let mut cursor = zeroed();
            GetCursorPos(&mut cursor);
            let mut hit = TVHITTESTINFO {
                pt: cursor,
                ..zeroed()
            };
            ScreenToClient(tree, &mut hit.pt);
            let item = SendMessageW(tree, TVM_HITTEST, 0, &mut hit as *mut _ as _) as HTREEITEM;
            let Some(index) = review.entries.iter().position(|&(_, entry)| entry == item) else {
                return 0;
            };
            SendMessageW(tree, TVM_SELECTITEM, TVGN_CARET as _, item as _);
            let menu = CreatePopupMenu();
            AppendMenuW(
                menu,
                MF_STRING,
                1,
                wide(locale::text(locale::Text::Browse)).as_ptr(),
            );
            let clicked = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_RIGHTBUTTON,
                cursor.x,
                cursor.y,
                0,
                h,
                null(),
            );
            DestroyMenu(menu);
            if clicked == 1 {
                let result = match &review.traces[index] {
                    Trace::Folder { path, .. } => actions::open(&path.to_string_lossy()),
                    Trace::Shortcut(link) => match link.path.parent() {
                        Some(folder) => actions::open(&folder.to_string_lossy()),
                        None => Err("Shortcut folder not found.".into()),
                    },
                    Trace::Value {
                        user, view, path, ..
                    } => actions::show_registry(&registry_label(*user, *view, path)),
                    trace => actions::show_registry(&trace.label(&review.app)),
                };
                if let Err(error) = result {
                    message(h, &error, MB_ICONERROR);
                }
            }
            1
        }
        WM_COMMAND
            if w as u16 as i32 == FINISH
                && review.scan_result.is_none()
                && review.updates.is_none()
                && !review.complete =>
        {
            let tree = GetDlgItem(h, TREE);
            let selected: Vec<_> = review
                .traces
                .iter()
                .zip(&review.entries)
                .filter(|(_, (parent, item))| checked(tree, *parent) && checked(tree, *item))
                .map(|(trace, _)| trace.clone())
                .collect();
            if selected.is_empty() {
                return 1;
            }
            let app = review.app.clone();
            let reviewed_traces = review.traces.clone();
            let forced_msi_context = review.forced_msi_context.clone();
            let stop = Arc::clone(&review.stop);
            let (send, recv) = channel();
            review.requested = selected.len();
            review.updates = Some(recv);
            EnableWindow(tree, 0);
            EnableWindow(GetDlgItem(h, FINISH), 0);
            ShowWindow(GetDlgItem(h, STATUS), SW_HIDE);
            set_text(h, locale::text(locale::Text::DeletingTraces));
            let bar = GetDlgItem(h, BAR);
            SendMessageW(bar, PBM_SETRANGE32, 0, review.requested as _);
            ShowWindow(bar, SW_SHOW);
            SetTimer(h, TIMER, 80, None);
            std::thread::spawn(move || {
                if !app.package.is_empty() {
                    if let Err(error) = store_removal_allowed(&app, &selected) {
                        let _ = send.send(Update::Processed {
                            label: app.name.clone(),
                            result: Removal::failed(error),
                        });
                        let _ = send.send(verify_traces(&app, reviewed_traces));
                        return;
                    }
                }
                for trace in selected {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let result = trace.remove(&app, forced_msi_context.as_deref(), &stop);
                    if send
                        .send(Update::Processed {
                            label: trace.label(&app),
                            result,
                        })
                        .is_err()
                    {
                        return;
                    }
                }
                let _ = send.send(verify_traces(&app, reviewed_traces));
            });
            1
        }
        WM_TIMER if w == TIMER => {
            if let Some(receiver) = &review.scan_result {
                match receiver.try_recv() {
                    Ok(traces) => {
                        KillTimer(h, TIMER);
                        review.scan_result = None;
                        review.traces = traces;
                        let status = GetDlgItem(h, STATUS);
                        if review.traces.is_empty() {
                            set_text(status, locale::text(locale::Text::NoTraces));
                            ShowWindow(GetDlgItem(h, FINISH), SW_HIDE);
                            set_text(GetDlgItem(h, IDCANCEL), locale::text(locale::Text::Close));
                        } else {
                            set_text(status, locale::text(locale::Text::TracesFound));
                            set_text(
                                GetDlgItem(h, DETAIL),
                                "Select an item to read or copy its full path.",
                            );
                            populate_tree(GetDlgItem(h, TREE), &mut review);
                            EnableWindow(GetDlgItem(h, TREE), 1);
                            SetFocus(GetDlgItem(h, TREE));
                            EnableWindow(GetDlgItem(h, FINISH), 1);
                        }
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        KillTimer(h, TIMER);
                        review.scan_result = None;
                        set_text(GetDlgItem(h, STATUS), "Could not scan for leftover traces.");
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => (),
                }
                return 1;
            }
            let Some(receiver) = review.updates.as_ref() else {
                return 1;
            };
            let mut updates = Vec::new();
            let disconnected = loop {
                match receiver.try_recv() {
                    Ok(update) => updates.push(update),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break false,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break true,
                }
            };
            let mut done = false;
            for update in updates {
                match update {
                    Update::Processed { label, result } => {
                        review.progress += 1;
                        review.scheduled += result.scheduled;
                        if !result.errors.is_empty() {
                            review
                                .errors
                                .push(format!("{label}\n{}", result.errors.join("\n")));
                        }
                    }
                    Update::Done {
                        remaining,
                        verification_errors,
                    } => {
                        review.traces = remaining;
                        review.errors.extend(verification_errors);
                        done = true;
                        break;
                    }
                }
            }
            SendMessageW(GetDlgItem(h, BAR), PBM_SETPOS, review.progress, 0);
            if disconnected && !done {
                review
                    .errors
                    .push("Cleanup stopped before reporting a result.".into());
                done = true;
            }
            if done {
                KillTimer(h, TIMER);
                review.updates = None;
                review.complete = true;
                set_text(h, &review.app.name);
                ShowWindow(GetDlgItem(h, BAR), SW_HIDE);
                ShowWindow(GetDlgItem(h, STATUS), SW_SHOW);
                set_text(GetDlgItem(h, STATUS), &completion_status(&review));
                set_text(
                    GetDlgItem(h, DETAIL),
                    if review.traces.is_empty() {
                        "No reviewed items remain."
                    } else {
                        "Select an item to read or copy its full path."
                    },
                );
                EnableWindow(GetDlgItem(h, TREE), 1);
                populate_tree(GetDlgItem(h, TREE), &mut review);
                ShowWindow(GetDlgItem(h, FINISH), SW_HIDE);
                set_text(GetDlgItem(h, IDCANCEL), locale::text(locale::Text::Close));
                EnableWindow(GetDlgItem(h, IDCANCEL), 1);
            }
            1
        }
        WM_CLOSE | WM_COMMAND if msg == WM_CLOSE || w as u16 as i32 == IDCANCEL => {
            if review.updates.is_none()
                && !review.complete
                && !review.traces.is_empty()
                && !confirm(h, &locale::description(locale::Text::CancelReview))
            {
                return 1;
            }
            review.stop.store(true, Ordering::Relaxed);
            if review.updates.is_some() {
                set_text(h, locale::text(locale::Text::StoppingRemoval));
                EnableWindow(GetDlgItem(h, IDCANCEL), 0);
            } else {
                EndDialog(h, 0);
            }
            1
        }
        _ => 0,
    }
}

fn store_removal_allowed(app: &App, selected: &[Trace]) -> Result<(), String> {
    let identity = store::Identity::from_app(app).ok_or("Incomplete Store package identity.")?;
    if !identity.can_clean()? {
        return Err(
            "The Store package family is installed again. The cleanup review is out of date."
                .into(),
        );
    }
    if selected
        .iter()
        .any(|trace| matches!(trace, Trace::Key { user: false, .. }))
        && !identity.all_users_absent()?
    {
        return Err("The Store package family is registered for another Windows user.".into());
    }
    Ok(())
}

pub fn show(
    owner: HWND,
    app: &App,
    apps: &[App],
    dark: bool,
    before_uninstall: Option<InstallScope>,
    force_removal: bool,
) {
    let (send, scan_result) = channel();
    let entry = app.clone();
    let inventory = apps.to_vec();
    let stop = Arc::new(AtomicBool::new(false));
    let scanner_stop = Arc::clone(&stop);
    let forced_msi_context = if force_removal && app.current() {
        selected_msi_context(app)
    } else {
        None
    };
    let scan_context = forced_msi_context.clone();
    std::thread::spawn(move || {
        let _ = send.send(scan(
            &entry,
            &inventory,
            before_uninstall,
            scan_context.as_deref(),
            &scanner_stop,
        ));
    });
    unsafe {
        InitCommonControlsEx(&INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_TREEVIEW_CLASSES | ICC_PROGRESS_CLASS,
        });
        let template = dialog_template();
        let review = ReviewDialog {
            state: RefCell::new(Review {
                app: app.clone(),
                forced_msi_context,
                traces: Vec::new(),
                entries: Vec::new(),
                scan_result: Some(scan_result),
                updates: None,
                stop,
                errors: Vec::new(),
                progress: 0,
                scheduled: 0,
                requested: 0,
                complete: false,
            }),
            dark,
            brush: if dark {
                CreateSolidBrush(rgb(33))
            } else {
                null_mut()
            },
        };
        let result = DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.0.as_ptr() as _,
            owner,
            Some(review_proc),
            &review as *const _ as _,
        );
        if !review.brush.is_null() {
            DeleteObject(review.brush);
        }
        let review = review.state.into_inner();
        if result == -1 {
            message(owner, "Could not open the leftover review.", MB_ICONERROR);
        }
        if !review.errors.is_empty() {
            message(owner, &review.errors.join("\n\n"), MB_ICONERROR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{current_user_sid, packed_product_code, MSI_MACHINE_SID, MSI_USER_DATA};

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn already_removed_registry_targets_do_not_turn_into_cleanup_errors() {
        let software = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("SaturnRemovalMissingProbe{}", std::process::id());
        let (key, disposition) = software
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&software, name.clone());
        key.set_value("Reference", &"fixture only").unwrap();
        let path = format!(r"Software\{name}");
        let value = Trace::Value {
            user: true,
            view: KEY_WOW64_64KEY,
            path: path.clone(),
            name: "Reference".into(),
            expected: Arc::new(key.get_raw_value("Reference").unwrap()),
        };
        let tree = Trace::Key {
            user: true,
            view: KEY_WOW64_64KEY,
            path,
            snapshot: Arc::new(key_snapshot(&key, KEY_WOW64_64KEY).unwrap()),
            default_checked: true,
        };
        drop(key);
        software.delete_subkey(&name).unwrap();
        let app = App::default();
        let stop = AtomicBool::new(false);
        assert!(
            value.remove(&app, None, &stop).errors.is_empty(),
            "An already absent parent must be successful, as in Geek 0x442c33"
        );
        assert!(
            tree.remove(&app, None, &stop).errors.is_empty(),
            "An already absent key must be successful"
        );
        assert!(
            matches!(verify_traces(&app, vec![value, tree]), Update::Done { remaining, verification_errors }
            if remaining.is_empty() && verification_errors.is_empty())
        );
    }

    #[test]
    fn already_removed_directory_does_not_turn_into_a_cleanup_error() {
        let path =
            std::env::temp_dir().join(format!("SaturnMissingDirectoryProbe{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        let trace = Trace::Folder {
            canonical: path.canonicalize().unwrap(),
            path: path.clone(),
            data_root: None,
            default_checked: true,
        };
        fs::remove_dir(&path).unwrap();
        let result = trace.remove(&App::default(), None, &AtomicBool::new(false));
        assert!(
            result.errors.is_empty(),
            "A reviewed directory that is already absent is not a removal failure"
        );
        assert_eq!(result.scheduled, 0);
    }

    #[test]
    fn readonly_fixture_is_removed_without_queuing_a_restart() {
        let directory =
            std::env::temp_dir().join(format!("SaturnReadOnlyProbe{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let file = directory.join("readonly.txt");
        fs::write(&file, "owned fixture").unwrap();
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        let result = remove_files(&directory, &AtomicBool::new(false), |_| {
            panic!("A read-only fixture should be removed immediately")
        });
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.scheduled, 0);
        assert!(!directory.exists());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn reviewed_registry_tree_obeys_stop_and_preserves_unreviewed_children() {
        let software = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("SaturnKeyOrderProbe{}", std::process::id());
        let (key, disposition) = software
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&software, name.clone());
        key.create_subkey_with_options_flags(r"Parent\Child", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        key.create_subkey_with_options_flags("Sibling", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        let snapshot = key_snapshot(&key, KEY_WOW64_64KEY).unwrap();
        let path = format!(r"Software\{name}");
        let root = hive(true);
        remove_reviewed_keys(
            &root,
            &path,
            KEY_WOW64_64KEY,
            &snapshot,
            &AtomicBool::new(true),
        )
        .unwrap();
        assert!(key.open_subkey(r"Parent\Child").is_ok());
        key.create_subkey_with_options_flags(
            r"Parent\NewChild",
            REG_OPTION_VOLATILE,
            KEY_ALL_ACCESS,
        )
        .unwrap();
        assert!(remove_reviewed_keys(
            &root,
            &path,
            KEY_WOW64_64KEY,
            &snapshot,
            &AtomicBool::new(false)
        )
        .is_err());
        assert!(key.open_subkey(r"Parent\NewChild").is_ok());
        assert!(
            key.open_subkey("Sibling").is_err(),
            "A failure must not stop sibling cleanup"
        );
        let refreshed = key_snapshot(&key, KEY_WOW64_64KEY).unwrap();
        drop(key);
        remove_reviewed_keys(
            &root,
            &path,
            KEY_WOW64_64KEY,
            &refreshed,
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(software.open_subkey(&name).is_err());
    }

    #[test]
    fn verification_keeps_present_files_and_rejects_an_invalid_registry_check() {
        let directory =
            std::env::temp_dir().join(format!("Saturn Uninstaller-verify-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        struct OwnedDirectory(PathBuf);
        impl Drop for OwnedDirectory {
            fn drop(&mut self) {
                let _ = fs::remove_dir(&self.0);
            }
        }
        let _owned = OwnedDirectory(directory.clone());
        let trace = Trace::Folder {
            path: directory.clone(),
            canonical: directory.canonicalize().unwrap(),
            data_root: None,
            default_checked: true,
        };
        let app = App::default();
        let Update::Done {
            remaining,
            verification_errors,
        } = verify_traces(&app, vec![trace.clone()])
        else {
            panic!("Missing verification result")
        };
        assert_eq!(remaining.len(), 1);
        assert!(verification_errors.is_empty());
        fs::remove_dir(&directory).unwrap();
        let Update::Done {
            remaining,
            verification_errors,
        } = verify_traces(&app, vec![trace])
        else {
            panic!("Missing verification result")
        };
        assert!(remaining.is_empty());
        assert!(verification_errors.is_empty());
        let invalid = Trace::Key {
            user: true,
            view: KEY_WOW64_64KEY,
            path: "invalid\0path".into(),
            snapshot: Arc::new(Vec::new()),
            default_checked: true,
        };
        let Update::Done {
            remaining,
            verification_errors,
        } = verify_traces(&app, vec![invalid])
        else {
            panic!("Missing verification result")
        };
        assert_eq!(remaining.len(), 1);
        assert_eq!(verification_errors.len(), 1);
    }

    #[test]
    fn interrupted_review_resets_scroll_and_keeps_complete_paths_readable() {
        unsafe {
            InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_TREEVIEW_CLASSES | ICC_PROGRESS_CLASS,
            });
            let traces = (0..80).map(|index| Trace::Key {
                user: false,
                view: KEY_WOW64_64KEY,
                path: format!(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Saturn UI Fixture {index:02}\Long path for display regression only\{{12345678-ABCD-EFAB-CDEF-123456789012}}\Settings & Preferences"),
                snapshot: Arc::new(Vec::new()),
                default_checked: true,
            }).collect::<Vec<_>>();
            let (send, receive) = channel();
            let dialog = ReviewDialog {
                state: RefCell::new(Review {
                    app: App {
                        name: "Saturn Uninstaller - display test".into(),
                        ..App::default()
                    },
                    forced_msi_context: None,
                    traces: Vec::new(),
                    entries: Vec::new(),
                    scan_result: Some(receive),
                    updates: None,
                    stop: Arc::new(AtomicBool::new(false)),
                    errors: Vec::new(),
                    progress: 0,
                    scheduled: 0,
                    requested: 0,
                    complete: false,
                }),
                dark: true,
                brush: CreateSolidBrush(rgb(33)),
            };
            let template = dialog_template();
            let window = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.0.as_ptr() as _,
                null_mut(),
                Some(review_proc),
                &dialog as *const _ as _,
            );
            assert!(!window.is_null());
            assert_eq!(
                GetWindowLongW(window, GWL_STYLE) as u32 & WS_THICKFRAME,
                0,
                "A fixed review layout must not allow shrinking its controls out of view"
            );
            struct Window(HWND, HBRUSH);
            impl Drop for Window {
                fn drop(&mut self) {
                    unsafe {
                        DestroyWindow(self.0);
                        DeleteObject(self.1);
                    }
                }
            }
            let _window = Window(window, dialog.brush);
            send.send(traces.clone()).unwrap();
            SendMessageW(window, WM_TIMER, TIMER, 0);
            let tree = GetDlgItem(window, TREE);
            let font = SendMessageW(tree, WM_GETFONT, 0, 0);
            assert_eq!(font, SendMessageW(window, WM_GETFONT, 0, 0));
            let dc = GetDC(tree);
            let previous = SelectObject(dc, font as _);
            let mut metrics: TEXTMETRICW = zeroed();
            assert_ne!(GetTextMetricsW(dc, &mut metrics), 0);
            SelectObject(dc, previous);
            ReleaseDC(tree, dc);
            assert!(SendMessageW(tree, TVM_GETITEMHEIGHT, 0, 0) >= (metrics.tmHeight + 4) as isize);
            SendMessageW(tree, WM_HSCROLL, SB_RIGHT as _, 0);
            assert!(
                GetScrollPos(tree, SB_HORZ) > 0,
                "Long paths need horizontal scrolling"
            );
            let (updates, receiver) = channel();
            {
                let mut state = dialog.state.borrow_mut();
                state.requested = 80;
                state.stop.store(true, Ordering::Relaxed);
                state.updates = Some(receiver);
            }
            updates
                .send(Update::Processed {
                    label: "Simulated result; no files or registry keys were accessed".into(),
                    result: Removal {
                        scheduled: 2,
                        errors: Vec::new(),
                    },
                })
                .unwrap();
            updates
                .send(Update::Done {
                    remaining: traces.clone(),
                    verification_errors: Vec::new(),
                })
                .unwrap();
            SendMessageW(window, WM_TIMER, TIMER, 0);
            assert_eq!(
                GetScrollPos(tree, SB_HORZ),
                0,
                "Completion must reveal group names and checkboxes"
            );
            let first = SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0);
            assert_eq!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_ROOT as _, 0)
            );
            SendMessageW(tree, WM_VSCROLL, SB_BOTTOM as _, 0);
            assert_ne!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0)
            );
            SendMessageW(tree, WM_VSCROLL, SB_TOP as _, 0);
            let entry = dialog.state.borrow().entries[0].1;
            SendMessageW(tree, TVM_SELECTITEM, TVGN_CARET as _, entry as _);
            let detail = GetDlgItem(window, DETAIL);
            let mut text = vec![0u16; GetWindowTextLengthW(detail) as usize + 1];
            let length = GetWindowTextW(detail, text.as_mut_ptr(), text.len() as i32);
            assert_eq!(
                String::from_utf16_lossy(&text[..length as usize]),
                traces[0].label(&App::default())
            );
            assert_eq!(
                GetWindowLongW(detail, GWL_STYLE) as u32 & ES_READONLY as u32,
                ES_READONLY as u32
            );
            let mut status = [0u16; 256];
            let length = GetWindowTextW(
                GetDlgItem(window, STATUS),
                status.as_mut_ptr(),
                status.len() as i32,
            );
            assert_eq!(
                String::from_utf16_lossy(&status[..length as usize]),
                "Removal interrupted. 80 reviewed items remain. 2 paths pending restart."
            );
            let dc = GetDC(detail);
            assert_eq!(
                SendMessageW(window, WM_CTLCOLORSTATIC, dc as _, detail as _),
                dialog.brush as _
            );
            assert_eq!(GetBkColor(dc), rgb(33));
            ReleaseDC(detail, dc);
        }
    }

    #[test]
    fn cleanup_dialog_reentrant_paint_and_completion_use_native_controls() {
        unsafe {
            InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_TREEVIEW_CLASSES | ICC_PROGRESS_CLASS,
            });
            let (send, receive) = channel();
            let dialog = ReviewDialog {
                state: RefCell::new(Review {
                    app: App {
                        name: "Cleanup window regression fixture".into(),
                        ..App::default()
                    },
                    forced_msi_context: None,
                    traces: Vec::new(),
                    entries: Vec::new(),
                    scan_result: Some(receive),
                    updates: None,
                    stop: Arc::new(AtomicBool::new(false)),
                    errors: Vec::new(),
                    progress: 0,
                    scheduled: 0,
                    requested: 0,
                    complete: false,
                }),
                dark: true,
                brush: CreateSolidBrush(rgb(33)),
            };
            let template = dialog_template();
            let window = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.0.as_ptr() as _,
                null_mut(),
                Some(review_proc),
                &dialog as *const _ as _,
            );
            struct NativeWindow(HWND, HBRUSH);
            impl Drop for NativeWindow {
                fn drop(&mut self) {
                    unsafe {
                        DestroyWindow(self.0);
                        DeleteObject(self.1);
                    }
                }
            }
            let owned = NativeWindow(window, dialog.brush);
            assert!(!window.is_null(), "{}", std::io::Error::last_os_error());
            send.send((0..17).map(|_| Trace::Registration).collect())
                .unwrap();
            SendMessageW(window, WM_TIMER, TIMER, 0);
            assert_eq!(dialog.state.borrow().entries.len(), 17);
            assert_ne!(IsWindowEnabled(GetDlgItem(window, FINISH)), 0);
            let tree = GetDlgItem(window, TREE);
            assert_ne!(
                IsWindowEnabled(tree),
                0,
                "Ready traces must accept user input"
            );
            let first = SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0);
            assert_eq!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_ROOT as _, 0)
            );
            SendMessageW(tree, WM_VSCROLL, SB_BOTTOM as _, 0);
            assert_ne!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0),
                "The scrollbar must reach the bottom"
            );
            SendMessageW(tree, WM_VSCROLL, SB_TOP as _, 0);
            SendMessageW(
                tree,
                WM_MOUSEWHEEL,
                ((-120i16 as u16 as usize) << 16) as _,
                0,
            );
            assert_ne!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0),
                "Mouse wheel must scroll the trace list"
            );
            SendMessageW(tree, WM_VSCROLL, SB_TOP as _, 0);
            SendMessageW(tree, WM_KEYDOWN, VK_END as _, 0);
            assert_ne!(
                first,
                SendMessageW(tree, TVM_GETNEXTITEM, TVGN_FIRSTVISIBLE as _, 0),
                "Keyboard must reach the last trace"
            );
            SendMessageW(tree, WM_VSCROLL, SB_TOP as _, 0);
            let status = GetDlgItem(window, STATUS);
            let dc = GetDC(status);
            {
                let _updating = dialog.state.borrow_mut();
                // Native controls request colors synchronously during SetWindowText,
                // tree insertion and EnableWindow, while the review is already borrowed.
                assert_eq!(
                    SendMessageW(window, WM_CTLCOLORSTATIC, dc as _, status as _),
                    dialog.brush as _
                );
                assert_eq!(GetBkColor(dc), rgb(33));
                assert_eq!(GetTextColor(dc), rgb(239));
                assert_eq!(
                    SendMessageW(window, WM_CTLCOLORDLG, dc as _, window as _),
                    dialog.brush as _
                );
                SendMessageW(window, WM_TIMER, TIMER, 0);
                let mut draw: NMTVCUSTOMDRAW = zeroed();
                draw.nmcd.hdr.hwndFrom = GetDlgItem(window, TREE);
                draw.nmcd.hdr.code = NM_CUSTOMDRAW;
                draw.nmcd.dwDrawStage = CDDS_PREPAINT;
                assert_eq!(
                    SendMessageW(window, WM_NOTIFY, 0, &mut draw as *mut _ as _),
                    (CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT) as _
                );
                draw.nmcd.dwDrawStage = CDDS_ITEMPREPAINT;
                draw.nmcd.hdc = dc;
                SendMessageW(window, WM_NOTIFY, 0, &mut draw as *mut _ as _);
                assert_eq!(draw.clrTextBk, rgb(33));
                assert_eq!(draw.clrText, rgb(239));
            }
            ReleaseDC(status, dc);
            let (updates, receiver) = channel();
            {
                let mut state = dialog.state.borrow_mut();
                state.requested = 17;
                state.updates = Some(receiver);
            }
            for _ in 0..17 {
                updates
                    .send(Update::Processed {
                        label: "fixture only".into(),
                        result: Removal::default(),
                    })
                    .unwrap();
            }
            updates
                .send(Update::Done {
                    remaining: Vec::new(),
                    verification_errors: Vec::new(),
                })
                .unwrap();
            SendMessageW(window, WM_TIMER, TIMER, 0);
            assert!(dialog.state.borrow().complete);
            assert_eq!(dialog.state.borrow().progress, 17);
            assert!(dialog.state.borrow().errors.is_empty());
            assert!(dialog.state.borrow().entries.is_empty());
            assert_eq!(
                SendMessageW(GetDlgItem(window, TREE), TVM_GETCOUNT, 0, 0),
                0
            );
            assert_eq!(
                GetWindowLongW(GetDlgItem(window, FINISH), GWL_STYLE) as u32 & WS_VISIBLE,
                0
            );
            drop(owned);
        }
    }

    struct TestKey<'a>(&'a RegKey, String);
    impl Drop for TestKey<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_subkey_all(&self.1);
        }
    }

    #[test]
    fn msi_product_code_is_packed_with_exact_guid_shape() {
        assert_eq!(
            packed_product_code("{01234567-89ab-cdef-0123-456789abcdef}").as_deref(),
            Some("76543210BA98FEDC1032547698BADCFE")
        );
        for invalid in [
            "01234567-89ab-cdef-0123-456789abcdef",
            "{01234567-89ab-cdeg-0123-456789abcdef}",
            "{012345678-9ab-cdef-0123-456789abcdef}",
            "{program}",
        ] {
            assert!(packed_product_code(invalid).is_none());
        }
        assert!(current_user_sid().is_some_and(|sid| sid.starts_with("S-1-")));
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn msi_traces_preserve_other_products_in_shared_components() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let fixture = format!("Saturn Uninstaller-msi-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&fixture, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&root, fixture);
        let product = "76543210BA98FEDC1032547698BADCFE";
        let other = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let component = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
        let add = |path: &str| {
            key.create_subkey_with_options_flags(path, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
                .unwrap()
                .0
        };
        add(&format!(r"Products\{product}"));
        add(&format!(r"Products\{other}"));
        let shared = add(&format!(r"Components\{component}"));
        shared.set_value(product, &"owner.exe").unwrap();
        shared.set_value(other, &"shared.exe").unwrap();
        let mut traces = Vec::new();
        collect_msi_product(
            &mut traces,
            &key,
            "Fixture",
            product,
            &AtomicBool::new(false),
        );
        assert_eq!(traces.len(), 2, "{traces:?}");
        let Trace::Value { name, expected, .. } = &traces[0] else {
            panic!("Missing product specific value");
        };
        assert_eq!(name, product);
        remove_value(&shared, name, expected).unwrap();
        assert_eq!(shared.get_value::<String, _>(other).unwrap(), "shared.exe");
        assert!(key.open_subkey(format!(r"Products\{other}")).is_ok());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile MSI fixture"]
    fn msi_scan_reviews_only_eligible_contexts_for_the_exact_product() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let fixture = format!("Saturn Uninstaller-msi-context-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&fixture, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&root, fixture);
        let product = "76543210BA98FEDC1032547698BADCFE";
        let other_profile = "S-1-5-21-555-555-555-1001";
        let protected_profile = "S-1-5-21-555-555-555-1002";
        for sid in [
            MSI_MACHINE_SID,
            other_profile,
            protected_profile,
            "not-a-sid",
        ] {
            let path = format!(r"{sid}\Products\{product}");
            key.create_subkey_with_options_flags(&path, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
                .unwrap();
        }
        let mut traces = Vec::new();
        let stop = AtomicBool::new(false);
        collect_msi_contexts(&mut traces, &key, product, &stop, |sid| {
            sid != protected_profile
        });
        assert_eq!(traces.len(), 2, "{traces:?}");
        for sid in [MSI_MACHINE_SID, other_profile] {
            assert!(traces.iter().any(|trace| {
                matches!(trace, Trace::Key { path, .. }
                    if path == &format!(r"{MSI_USER_DATA}\{sid}\Products\{product}"))
            }));
        }
        stop.store(true, Ordering::Relaxed);
        collect_msi_contexts(&mut traces, &key, product, &stop, |_| {
            panic!("Scan was cancelled")
        });
        assert_eq!(traces.len(), 2);
    }

    #[test]
    fn native_msi_check_distinguishes_a_missing_product_from_an_invalid_request() {
        assert_eq!(
            msi_context_registered("{3C0F5A18-BE76-4A3F-BD11-5E0373D093A3}", MSI_MACHINE_SID)
                .unwrap(),
            false
        );
        assert!(msi_context_registered("missing-product", MSI_MACHINE_SID).is_err());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn registry_path_candidate_preserves_sibling_products() {
        let view = KEY_WOW64_64KEY;
        let software = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE | view)
            .unwrap();
        let fixture = format!("CanaryRegistryPathProbe{}", std::process::id());
        let (vendor, disposition) = software
            .create_subkey_with_options_flags(&fixture, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&software, fixture.clone());
        for child in ["Suite Words", "Other Application"] {
            vendor
                .create_subkey_with_options_flags(child, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
                .unwrap()
                .0
                .set_value("Fixture", &"local test data")
                .unwrap();
        }
        let app = App {
            name: format!("{fixture} Suite Words 2"),
            ..App::default()
        };
        let stop = AtomicBool::new(false);
        assert_eq!(
            partial_registry_path(&software, &app.name, view, &stop),
            Some(format!(r"{fixture}\Suite Words"))
        );
        let mut traces = Vec::new();
        add_registry_path_candidate(&mut traces, &software, &app, &[], (true, view), &stop);
        assert_eq!(traces.len(), 1);
        let trace = &traces[0];
        assert!(!trace.checked_by_default());
        assert!(trace
            .label(&app)
            .ends_with(&format!(r"\{fixture}\Suite Words")));
        vendor
            .create_subkey_with_options_flags("Suite Words 2", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(!trace.remove(&app, None, &stop).errors.is_empty());
        assert!(vendor.open_subkey("Suite Words").is_ok());
        vendor.delete_subkey("Suite Words 2").unwrap();
        assert!(trace.remove(&app, None, &stop).errors.is_empty());
        assert!(vendor.open_subkey("Suite Words").is_err());
        assert!(vendor.open_subkey("Other Application").is_ok());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn registry_fallback_reviews_empty_keys_and_parent_settings() {
        let view = KEY_WOW64_64KEY;
        let software = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE | view)
            .unwrap();
        let fixture = format!("CanaryRegistrySettingsProbe{}", std::process::id());
        let (vendor, disposition) = software
            .create_subkey_with_options_flags(&fixture, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&software, fixture.clone());
        let app = App {
            name: format!("{fixture} Desktop"),
            ..App::default()
        };
        let stop = AtomicBool::new(false);
        let collect = |other_names: &[String]| {
            let mut traces = Vec::new();
            add_registry_path_candidate(
                &mut traces,
                &software,
                &app,
                other_names,
                (true, view),
                &stop,
            );
            traces
        };
        let empty = collect(&[]);
        assert_eq!(empty.len(), 1);
        assert!(!empty[0].checked_by_default());
        let settings = vendor
            .create_subkey_with_options_flags("Preferences", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap()
            .0;
        settings.set_value("Theme", &"Dark").unwrap();
        assert!(collect(&[]).is_empty());
        assert!(!empty[0].remove(&app, None, &stop).errors.is_empty());

        vendor.set_value("Installed", &1u32).unwrap();
        let parent = collect(&[]);
        assert_eq!(parent.len(), 1);
        assert!(!parent[0].checked_by_default());
        assert!(parent[0].label(&app).ends_with(&fixture));
        vendor
            .create_subkey_with_options_flags(
                "Unrelated Product",
                REG_OPTION_VOLATILE,
                KEY_ALL_ACCESS,
            )
            .unwrap();
        assert!(collect(&[catalog::data_name("Unrelated Product")]).is_empty());
        assert!(!parent[0].remove(&app, None, &stop).errors.is_empty());
        assert!(vendor.open_subkey("Preferences").is_ok());
        vendor.delete_subkey("Unrelated Product").unwrap();

        let fresh = collect(&[]);
        assert_eq!(fresh.len(), 1);
        assert!(fresh[0].remove(&app, None, &stop).errors.is_empty());
        assert!(software.open_subkey(&fixture).is_err());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn software_scan_finds_nested_program_keys_and_values_without_shared_branches() {
        let parent =
            std::env::temp_dir().join(format!("saturn-uninstaller-scan-{}", std::process::id()));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("Example Product");
        fs::create_dir(&path).unwrap();
        let scope = InstallScope {
            canonical: path.canonicalize().unwrap(),
            path,
        };
        let target = scope.path.join("example.exe");
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("Saturn Uninstaller-scan-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&root, name);
        let add = |path: &str| {
            key.create_subkey_with_options_flags(path, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
                .unwrap()
                .0
        };
        add(r"Publisher\Example Product")
            .set_value("Preference", &"keep for review")
            .unwrap();
        add(r"Publisher\ExampleProductSetup")
            .set_value("Preference", &"registered under a different name")
            .unwrap();
        add(r"Publisher\ExampleProductSetup Helper");
        let tools = add(r"Publisher\Tools");
        let dll = scope.path.join("extensions,main.dll");
        tools
            .set_value("Launcher", &format!("\"{}\" --launch", target.display()))
            .unwrap();
        tools
            .set_value(
                "DllLauncher",
                &format!("rundll32 \"{}\",Open", dll.display()),
            )
            .unwrap();
        tools
            .set_value(
                "UnrelatedDllLauncher",
                &format!(r#"C:\Other\rundll32.exe "{}",Open"#, dll.display()),
            )
            .unwrap();
        tools
            .set_value(
                "Neighbor",
                &parent
                    .join("Example Product Other")
                    .join("main.exe")
                    .to_string_lossy()
                    .to_string(),
            )
            .unwrap();
        tools
            .set_value("SharedList", &format!("{};C:\\Windows", target.display()))
            .unwrap();
        add(r"Classes\Example Product")
            .set_value("Launcher", &target.to_string_lossy().to_string())
            .unwrap();
        fs::remove_dir(&scope.path).unwrap();
        let mut traces = Vec::new();
        let stop = AtomicBool::new(false);
        let app = App {
            name: "Example Product".into(),
            key: "ExampleProductSetup".into(),
            ..App::default()
        };
        let products = registry_names(&app, std::slice::from_ref(&app));
        let scan = SoftwareScan {
            root_path: "Software",
            products: &products,
            scope: Some(&scope),
            user: true,
            view: KEY_WOW64_64KEY,
            stop: &stop,
        };
        scan.collect(&key, &mut traces);
        fs::remove_dir(&parent).unwrap();
        assert_eq!(traces.len(), 4, "{traces:?}");
        assert!(traces.iter().any(|trace|matches!(trace,Trace::Key{path,..} if path==r"Software\Publisher\Example Product")));
        assert!(traces.iter().any(|trace|matches!(trace,Trace::Key{path,..} if path==r"Software\Publisher\ExampleProductSetup")));
        assert!(traces.iter().any(|trace|matches!(trace,Trace::Value{path,name,..} if path==r"Software\Publisher\Tools" && name=="Launcher")));
        assert!(traces.iter().any(|trace|matches!(trace,Trace::Value{path,name,..} if path==r"Software\Publisher\Tools" && name=="DllLauncher")));
        let other = App {
            name: "ExampleProductSetup".into(),
            key: "OtherProduct".into(),
            ..App::default()
        };
        let products = registry_names(&app, &[app.clone(), other]);
        assert_eq!(products, ["Example Product"]);
        stop.store(true, Ordering::Relaxed);
        let mut cancelled = Vec::new();
        scan.collect(&key, &mut cancelled);
        assert!(cancelled.is_empty());
    }

    #[test]
    fn recognizes_dangling_registry_paths_after_install_directory_is_removed() {
        let parent = std::env::temp_dir().join(format!(
            "saturn-uninstaller-registry-path-{}",
            std::process::id()
        ));
        fs::create_dir(&parent).unwrap();
        let path = parent.join("Program");
        fs::create_dir(&path).unwrap();
        let scope = InstallScope {
            canonical: path.canonicalize().unwrap(),
            path,
        };
        assert!(scope.contains_registry_path(&scope.path.join("bin").join("main.exe")));
        fs::remove_dir(&scope.path).unwrap();
        let stale = scope.contains_registry_path(&scope.path.join("bin").join("main.exe"));
        let sibling = scope.contains_registry_path(&parent.join("Program Shared").join("main.exe"));
        let parent_escape = scope.contains_registry_path(&scope.path.join("..").join("other.exe"));
        fs::remove_dir(&parent).unwrap();
        assert!(stale);
        assert!(!sibling);
        assert!(!parent_escape);
    }

    #[test]
    fn inferred_installation_requires_a_product_name_and_an_existing_executable() {
        let fixture = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-inferred-{}",
            std::process::id()
        ));
        fs::create_dir(&fixture).unwrap();
        let install = fixture.join("Example-Tool");
        fs::create_dir(&install).unwrap();
        let uninstall = fixture.join("uninstall.exe");
        let executable = install.join("launch.exe");
        fs::write(&uninstall, []).unwrap();
        fs::write(&executable, []).unwrap();
        let canonical = install.canonicalize().unwrap();
        let mut app = App {
            name: "Example Tool v 2.4".into(),
            version: "2.4".into(),
            command: format!("\"{}\"", uninstall.display()),
            icon: format!("\"{}\",0", executable.display()),
            ..App::default()
        };
        assert!(verified_installation_identity(&app, &install, &canonical));
        app.name = "Unrelated Product".into();
        assert!(!verified_installation_identity(&app, &install, &canonical));
        app.declared_location = true;
        assert!(verified_installation_identity(&app, &install, &canonical));
        fs::remove_file(executable).unwrap();
        assert!(!verified_installation_identity(&app, &install, &canonical));
        fs::remove_file(uninstall).unwrap();
        fs::remove_dir(install).unwrap();
        fs::remove_dir(fixture).unwrap();
    }

    #[test]
    fn document_data_reviews_a_nested_product_without_deleting_its_siblings() {
        let documents = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-documents-{}",
            std::process::id()
        ));
        fs::create_dir(&documents).unwrap();
        let parent = documents.join("Example");
        let target = parent.join("Product Suite");
        let sibling = parent.join("Other App");
        let duplicate = documents.join("Example Product Suite Backup");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir(&sibling).unwrap();
        let app = App {
            name: "Example Product Suite".into(),
            ..App::default()
        };
        let stop = AtomicBool::new(false);
        let mut traces = Vec::new();
        add_data_folders(
            &mut traces,
            &app,
            &[],
            &[],
            [documents.clone()],
            true,
            &stop,
        );
        assert_eq!(traces.len(), 1);
        let trace = &traces[0];
        assert_eq!(trace.label(&app), target.to_string_lossy());
        assert!(!trace.checked_by_default());

        fs::create_dir(&duplicate).unwrap();
        assert!(!trace.remove(&app, None, &stop).errors.is_empty());
        assert!(target.is_dir());
        fs::remove_dir(&duplicate).unwrap();

        let removed = trace.remove(&app, None, &stop);
        assert!(removed.errors.is_empty(), "{:?}", removed.errors);
        assert_eq!(removed.scheduled, 0);
        assert!(!target.exists());
        assert!(sibling.is_dir());
        fs::remove_dir(sibling).unwrap();
        fs::remove_dir(parent).unwrap();
        fs::remove_dir(&documents).unwrap();
    }

    #[test]
    fn cleanup_rejects_shared_and_nested_names() {
        for name in [r"foo\bar", "Microsoft", "Classes", "Settings.", ""] {
            assert!(!allowed_component(name), "{name:?}");
        }
        assert!(allowed_component("Example Application"));
        let root = Path::new(r"C:\Program Files\Example");
        assert!(contains_path(
            root,
            Path::new(r"C:\PROGRAM FILES\example\bin")
        ));
        assert!(!contains_path(
            root,
            Path::new(r"C:\Program Files\Example Updater")
        ));
    }

    #[test]
    fn template_has_extended_dialog_header_and_control_count() {
        let template = dialog_template();
        assert_eq!(template.0[0], 0xffff0001);
        assert_eq!(template.0[4] & 0xffff, 6);
        assert_eq!(template.0.as_ptr() as usize % 4, 0);
    }

    #[test]
    fn native_review_loads_selectable_trace_and_displays_completion() {
        unsafe {
            InitCommonControlsEx(&INITCOMMONCONTROLSEX {
                dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_TREEVIEW_CLASSES | ICC_PROGRESS_CLASS,
            });
            let (send, recv) = channel();
            send.send(vec![
                Trace::Registration,
                Trace::Folder {
                    path: PathBuf::from(r"C:\Fixture\Vendor\Data"),
                    canonical: PathBuf::from(r"C:\Fixture\Vendor\Data"),
                    data_root: Some(PathBuf::from(r"C:\Fixture")),
                    default_checked: false,
                },
            ])
            .unwrap();
            let review = RefCell::new(Review {
                app: App {
                    name: "Saturn Uninstaller Test Fixture".into(),
                    key: "TestFixture".into(),
                    ..App::default()
                },
                forced_msi_context: None,
                traces: Vec::new(),
                entries: Vec::new(),
                scan_result: Some(recv),
                updates: None,
                stop: Arc::new(AtomicBool::new(false)),
                errors: Vec::new(),
                progress: 0,
                scheduled: 0,
                requested: 0,
                complete: false,
            });
            let context = ReviewDialog {
                state: review,
                dark: false,
                brush: null_mut(),
            };
            let review = &context.state;
            let template = dialog_template();
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.0.as_ptr() as _,
                null_mut(),
                Some(review_proc),
                &context as *const _ as _,
            );
            assert!(!h.is_null(), "{}", io::Error::last_os_error());
            struct TestDialog(HWND);
            impl Drop for TestDialog {
                fn drop(&mut self) {
                    unsafe {
                        DestroyWindow(self.0);
                    }
                }
            }
            let _dialog = TestDialog(h);
            SendMessageW(h, WM_TIMER, TIMER, 0);
            let tree = GetDlgItem(h, TREE);
            assert_eq!(review.borrow().entries.len(), 2);
            let (group, entry) = review.borrow().entries[0];
            assert!(checked(tree, group) && checked(tree, entry));
            let (group, entry) = review.borrow().entries[1];
            assert!(checked(tree, group) && !checked(tree, entry));
            let (send, recv) = channel();
            send.send(Update::Processed {
                label: "FakeTrace".into(),
                result: Removal {
                    scheduled: 1,
                    errors: vec![],
                },
            })
            .unwrap();
            send.send(Update::Done {
                remaining: review.borrow().traces.clone(),
                verification_errors: Vec::new(),
            })
            .unwrap();
            review.borrow_mut().updates = Some(recv);
            SendMessageW(h, WM_TIMER, TIMER, 0);
            assert!(review.borrow().complete);
            let mut status = [0u16; 128];
            let len = GetWindowTextW(GetDlgItem(h, STATUS), status.as_mut_ptr(), 128) as usize;
            assert_eq!(
                String::from_utf16_lossy(&status[..len]),
                "2 reviewed items remain. 1 path pending restart."
            );
        }
    }

    #[test]
    fn locked_files_are_deferred_before_their_parent() {
        use std::os::windows::fs::OpenOptionsExt;
        let root =
            std::env::temp_dir().join(format!("Saturn Uninstaller-files-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let locked = root.join("locked.txt");
        let free = root.join("free.txt");
        fs::write(&free, "temporary").unwrap();
        let hold = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let queue = RefCell::new(Vec::new());
        let stop = AtomicBool::new(true);
        let stopped = remove_files(&root, &stop, |_| panic!("cancelled removal was scheduled"));
        assert!(stopped.errors.is_empty());
        assert!(free.exists());
        stop.store(false, Ordering::Relaxed);
        let result = remove_files(&root, &stop, |path| {
            queue.borrow_mut().push(path.to_owned());
            Ok(())
        });
        let free_removed = !free.exists();
        drop(hold);
        fs::remove_file(&locked).unwrap();
        fs::remove_dir(&root).unwrap();
        assert!(free_removed);
        assert!(result.errors.is_empty(), "{:?}", result.errors);
        assert_eq!(result.scheduled, 2);
        assert_eq!(queue.into_inner(), [locked, root]);
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn refuses_to_remove_a_reviewed_key_when_a_nested_key_changes() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("Saturn Uninstaller-tree-test-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&root, name.clone());
        let (branch, _) = key
            .create_subkey_with_options_flags("Preferences", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        let path = format!(r"Software\{name}");
        let mut traces = Vec::new();
        add_key(&mut traces, true, KEY_WOW64_64KEY, path.clone());
        let [reviewed] = traces.as_slice() else {
            panic!("expected exactly one registry trace");
        };
        branch
            .create_subkey_with_options_flags("NewData", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(reviewed
            .remove_registry(&App::default(), None, &AtomicBool::new(false))
            .is_err());
        assert!(branch.open_subkey("NewData").is_ok());
        drop(branch);
        drop(key);
        traces.clear();
        add_key(&mut traces, true, KEY_WOW64_64KEY, path);
        traces[0]
            .remove_registry(&App::default(), None, &AtomicBool::new(false))
            .unwrap();
        assert!(root.open_subkey(&name).is_err());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn delete_only_the_reviewed_registry_value() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("Saturn Uninstaller-test-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let _owned = TestKey(&root, name);
        key.set_value("target", &"original").unwrap();
        key.set_value("neighbor", &"keep").unwrap();
        let expected = key.get_raw_value("target").unwrap();
        key.set_value("target", &"changed").unwrap();
        assert!(remove_value(&key, "target", &expected).is_err());
        assert_eq!(key.get_value::<String, _>("target").unwrap(), "changed");
        let updated = key.get_raw_value("target").unwrap();
        remove_value(&key, "target", &updated).unwrap();
        remove_value(&key, "target", &updated).unwrap();
        assert_eq!(key.get_value::<String, _>("neighbor").unwrap(), "keep");
    }
}
