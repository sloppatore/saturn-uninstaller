use super::*;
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
const MSI_USER_DATA: &str = r"Software\Microsoft\Windows\CurrentVersion\Installer\UserData";
const MSI_MACHINE_SID: &str = "S-1-5-18";

#[derive(Clone, Debug)]
enum Trace {
    Folder {
        path: PathBuf,
        canonical: PathBuf,
    },
    Shortcut(shortcuts::Shortcut),
    Key {
        user: bool,
        view: u32,
        path: String,
        snapshot: Arc<KeySnapshot>,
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

fn document_data_folder(documents: &Path, product: &str) -> Option<PathBuf> {
    if !catalog::name_component(product) {
        return None;
    }
    let path = documents.join(product);
    let base = local_directory(documents)?;
    let canonical = local_directory(&path)?;
    (canonical.parent() == Some(base.as_path())).then_some(path)
}

fn is_app_directory(path: &Path) -> bool {
    let Some(canonical) = local_directory(path) else {
        return false;
    };
    let Some(leaf) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if [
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
    {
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
        && app.key.eq_ignore_ascii_case(&other.key)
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
    let shared = apps.iter().any(|other| {
        !same_desktop_entry(app, other)
            && local_directory(Path::new(&other.location)).is_some_and(|other| {
                contains_path(&canonical, &other) || contains_path(&other, &canonical)
            })
    });
    (!shared).then_some(path)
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

fn scan(
    app: &App,
    apps: &[App],
    before_uninstall: Option<InstallScope>,
    stop: &AtomicBool,
) -> Vec<Trace> {
    if !app.package.is_empty() {
        return store_cleanup::scan(app, stop);
    }
    let location = InstallScope::from_inventory(app, apps);
    let products = registry_names(app, apps);
    let mut folders = actions::candidates(app);
    folders.extend(location.iter().map(|scope| scope.path.clone()));
    if (location.is_some() || before_uninstall.is_some()) && products.contains(&app.name.as_str()) {
        if let Some(path) =
            documents_folder().and_then(|documents| document_data_folder(&documents, &app.name))
        {
            folders.push(path);
        }
    }
    folders.retain(|candidate| {
        if !is_app_directory(candidate) {
            return false;
        }
        let Some(canonical) = local_directory(candidate) else {
            return false;
        };
        !apps.iter().any(|other| {
            !same_desktop_entry(app, other)
                && local_directory(Path::new(&other.location)).is_some_and(|other| {
                    contains_path(&canonical, &other) || contains_path(&other, &canonical)
                })
        })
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
            Some(Trace::Folder { path, canonical })
        })
        .collect();
    let scope = before_uninstall.or(location);
    if !products.is_empty() || scope.is_some() {
        for (user, view) in REGISTRY_VIEWS {
            if stop.load(Ordering::Relaxed) {
                return traces;
            }
            if let Ok(root) = hive(user).open_subkey_with_flags("Software", KEY_READ | view) {
                SoftwareScan {
                    root_path: "Software",
                    products: &products,
                    scope: scope.as_ref(),
                    user,
                    view,
                    stop,
                }
                .collect(&root, &mut traces);
            }
        }
    }
    if let Some(scope) = scope.as_ref().filter(|_| !stop.load(Ordering::Relaxed)) {
        add_app_paths(&mut traces, scope);
        add_installer_folders(&mut traces, scope);
    }
    if !stop.load(Ordering::Relaxed) {
        add_msi_traces(&mut traces, app, stop);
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
    if app.current() {
        traces.push(Trace::Registration);
    }
    traces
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

fn packed_product_code(product: &str) -> Option<String> {
    let groups = catalog::msi_product_groups(product)?;
    let mut packed = String::with_capacity(32);
    for group in &groups[..3] {
        packed.extend(group.chars().rev());
    }
    for group in &groups[3..] {
        for pair in group.as_bytes().chunks_exact(2) {
            packed.push(char::from(pair[1]));
            packed.push(char::from(pair[0]));
        }
    }
    packed.make_ascii_uppercase();
    Some(packed)
}

fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::{
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY,
            TOKEN_USER,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut bytes = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut bytes);
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        let valid = bytes >= size_of::<TOKEN_USER>() as u32
            && GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            ) != 0;
        CloseHandle(token);
        if !valid {
            return None;
        }
        let mut sid = null_mut();
        if ConvertSidToStringSidW((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut sid) == 0 {
            return None;
        }
        let mut len = 0;
        while *sid.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(sid, len));
        LocalFree(sid.cast());
        Some(text)
    }
}

fn collect_msi_product(
    traces: &mut Vec<Trace>,
    user_data: &RegKey,
    base: &str,
    product: &str,
    stop: &AtomicBool,
) {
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
    let Ok(components) = checked_key(user_data, "Components", KEY_WOW64_64KEY) else {
        return;
    };
    for component in components.enum_keys().flatten() {
        if stop.load(Ordering::Relaxed) {
            break;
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

fn msi_context_has_no_product(code: &str, sid: &str) -> bool {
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
    result == ERROR_NO_MORE_ITEMS
}

fn registration_paths_absent(root: &RegKey, paths: &[&str]) -> bool {
    paths.iter().all(|path| {
        [KEY_WOW64_64KEY, KEY_WOW64_32KEY].into_iter().all(|view| {
            root.open_subkey_with_flags(path, KEY_READ | view)
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        })
    })
}

fn secondary_msi_context_clear(code: &str, product: &str, sid: &str) -> bool {
    if !msi_context_has_no_product(code, sid) {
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

fn selected_msi_context<'a>(app: &App, current_user: Option<&'a str>) -> Option<&'a str> {
    if app.user {
        current_user
    } else {
        Some(MSI_MACHINE_SID)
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

fn add_msi_traces(traces: &mut Vec<Trace>, app: &App, stop: &AtomicBool) {
    if !app.windows_installer {
        return;
    }
    let Some(product) = packed_product_code(&app.key) else {
        return;
    };
    let user = current_user_sid();
    let Some(selected) = selected_msi_context(app, user.as_deref()) else {
        return;
    };
    if let Ok(root) = checked_key(&hive(false), MSI_USER_DATA, KEY_WOW64_64KEY) {
        collect_msi_contexts(traces, &root, &product, stop, |sid| {
            sid == selected || secondary_msi_context_clear(&app.key, &product, sid)
        });
    }
}

fn recheck_msi_context(app: &App, path: &str) -> Result<(), String> {
    let Some((sid, _)) = path
        .strip_prefix(MSI_USER_DATA)
        .and_then(|path| path.strip_prefix('\\'))
        .and_then(|path| path.split_once('\\'))
    else {
        return Ok(());
    };
    let Some(product) = packed_product_code(&app.key) else {
        return Err("The Windows Installer product code is invalid.".into());
    };
    let user = current_user_sid();
    if selected_msi_context(app, user.as_deref()) == Some(sid)
        || secondary_msi_context_clear(&app.key, &product, sid)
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
        Ok(actual) if actual == *expected => {
            key.delete_value(name).map_err(|error| error.to_string())
        }
        Ok(_) => Err("The registry value changed during review.".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

impl Trace {
    fn file_system(&self) -> bool {
        matches!(self, Self::Folder { .. } | Self::Shortcut(_))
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
            } => format!("{} · {}", registry_label(*user, *view, path), name),
        }
    }

    fn remove(&self, app: &App, stop: &AtomicBool) -> Removal {
        if let Self::Folder { path, canonical } = self {
            if !is_app_directory(path) || local_directory(path).as_deref() != Some(canonical) {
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
            _ => self.remove_registry(app),
        };
        match result {
            Ok(()) => Removal::default(),
            Err(error) => Removal::failed(error),
        }
    }

    fn remove_registry(&self, app: &App) -> Result<(), String> {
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
                recheck_msi_context(app, path)?;
                let key = hive(*user)
                    .open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_SET_VALUE | view)
                    .map_err(|error| error.to_string())?;
                remove_value(&key, name, expected)
            }
            Self::Key {
                user,
                view,
                path,
                snapshot: expected,
            } => {
                recheck_msi_context(app, path)?;
                let root = hive(*user);
                let key = checked_key(&root, path, *view).map_err(|e| e.to_string())?;
                let current = key_snapshot(&key, *view).map_err(|e| e.to_string())?;
                if current != **expected {
                    return Err("The registry key changed during review.".into());
                }
                let (parent, name) = path.rsplit_once('\\').ok_or("Invalid registry path.")?;
                root.open_subkey_with_flags(parent, KEY_READ | KEY_WRITE | view)
                    .and_then(|key| key.delete_subkey_all(name))
                    .map_err(|e| e.to_string())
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
    dword(&mut words, 0x02cc0048 | WS_POPUP | DS_CENTER as u32);
    words.extend([5, 0, 0, 320, 153, 0, 0]);
    string(&mut words, "Scanning");
    words.extend([8, 400, 0x0100]);
    string(&mut words, "MS Shell Dlg");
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
        0x58818007,
        [5, 26, 310, 103],
        TREE as u32,
        "SysTreeView32",
        "",
    );
    item(
        WS_CHILD,
        [5, 7, 310, 13],
        BAR as u32,
        "msctls_progress32",
        "",
    );
    item(
        WS_CHILD | WS_VISIBLE,
        [5, 8, 310, 12],
        STATUS as u32,
        "Static",
        "",
    );
    item(
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
        [211, 133, 50, 14],
        FINISH as u32,
        "Button",
        locale::text(locale::Text::Finish),
    );
    item(
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
        [265, 133, 50, 14],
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
    Processed { label: String, result: Removal },
    Done,
}

struct Review {
    app: App,
    traces: Vec<Trace>,
    entries: Vec<(HTREEITEM, HTREEITEM)>,
    scan_result: Option<Receiver<Vec<Trace>>>,
    updates: Option<Receiver<Update>>,
    stop: Arc<AtomicBool>,
    errors: Vec<String>,
    progress: usize,
    scheduled: usize,
    requested: usize,
    dark: bool,
    brush: HBRUSH,
    complete: bool,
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
    let mut entries = Vec::with_capacity(review.traces.len());
    for trace in &review.traces {
        let parent = if trace.file_system() {
            file_group
        } else {
            registry_group
        };
        entries.push((
            parent,
            insert(tree, parent, &trace.label(&review.app), true),
        ));
    }
    review.entries = entries;
    for group in [file_group, registry_group] {
        if group != 0 as HTREEITEM {
            SendMessageW(tree, TVM_EXPAND, TVE_EXPAND as _, group as _);
        }
    }
}

unsafe extern "system" fn review_proc(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> isize {
    if msg == WM_INITDIALOG {
        SetWindowLongPtrW(h, USER_DATA, l);
    }
    let ptr = GetWindowLongPtrW(h, USER_DATA) as *const RefCell<Review>;
    let Some(state) = ptr.as_ref() else { return 0 };
    let Ok(mut review) = state.try_borrow_mut() else {
        return 0;
    };
    match msg {
        WM_INITDIALOG => {
            let tree = GetDlgItem(h, TREE);
            let style = GetWindowLongW(tree, GWL_STYLE);
            SetWindowLongW(tree, GWL_STYLE, style | TVS_CHECKBOXES as i32);
            if review.dark {
                let dark = 1u32;
                DwmSetWindowAttribute(h, 20, &dark as *const _ as _, 4);
                SetWindowTheme(tree, wide("DarkMode_Explorer").as_ptr(), null());
                SendMessageW(tree, TVM_SETBKCOLOR, 0, rgb(33) as _);
                SendMessageW(tree, TVM_SETTEXTCOLOR, 0, rgb(239) as _);
            }
            set_text(h, &review.app.name);
            set_text(GetDlgItem(h, STATUS), locale::text(locale::Text::Scanning));
            EnableWindow(GetDlgItem(h, FINISH), 0);
            SetTimer(h, TIMER, 80, None);
            1
        }
        WM_CTLCOLORDLG | WM_CTLCOLORSTATIC if review.dark => {
            SetTextColor(w as HDC, rgb(239));
            SetBkColor(w as HDC, rgb(33));
            review.brush as _
        }
        WM_DRAWITEM if l != 0 => {
            dialogs::draw_button(review.dark, &*(l as *const DRAWITEMSTRUCT));
            1
        }
        WM_NOTIFY
            if l != 0
                && review.scan_result.is_none()
                && review.updates.is_none()
                && !review.complete =>
        {
            let header = &*(l as *const NMHDR);
            let tree = GetDlgItem(h, TREE);
            if header.hwndFrom != tree || header.code != NM_RCLICK as u32 {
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
                        let _ = send.send(Update::Done);
                        return;
                    }
                }
                for trace in selected {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let result = trace.remove(&app, &stop);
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
                let _ = send.send(Update::Done);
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
                            populate_tree(GetDlgItem(h, TREE), &mut review);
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
                    Update::Done => {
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
                let mut status = if review.stop.load(Ordering::Relaxed) {
                    "Removal stopped".to_owned()
                } else if review.errors.is_empty() && review.requested == review.traces.len() {
                    locale::text(locale::Text::AllRemoved).to_owned()
                } else if review.errors.is_empty() {
                    "Selected traces removed".to_owned()
                } else {
                    "Some traces could not be removed".to_owned()
                };
                if review.scheduled > 0 {
                    status = if review.stop.load(Ordering::Relaxed) {
                        format!("Removal stopped. {} pending restart.", review.scheduled)
                    } else if review.errors.is_empty() {
                        format!("{} scheduled for removal at restart.", review.scheduled)
                    } else {
                        format!("{} pending restart. Some traces failed.", review.scheduled)
                    };
                }
                set_text(GetDlgItem(h, STATUS), &status);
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
) {
    let (send, scan_result) = channel();
    let entry = app.clone();
    let inventory = apps.to_vec();
    let stop = Arc::new(AtomicBool::new(false));
    let scanner_stop = Arc::clone(&stop);
    std::thread::spawn(move || {
        let _ = send.send(scan(&entry, &inventory, before_uninstall, &scanner_stop));
    });
    unsafe {
        InitCommonControlsEx(&INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_TREEVIEW_CLASSES | ICC_PROGRESS_CLASS,
        });
        let template = dialog_template();
        let review = RefCell::new(Review {
            app: app.clone(),
            traces: Vec::new(),
            entries: Vec::new(),
            scan_result: Some(scan_result),
            updates: None,
            stop,
            errors: Vec::new(),
            progress: 0,
            scheduled: 0,
            requested: 0,
            dark,
            brush: if dark {
                CreateSolidBrush(rgb(33))
            } else {
                null_mut()
            },
            complete: false,
        });
        let result = DialogBoxIndirectParamW(
            GetModuleHandleW(null()),
            template.0.as_ptr() as _,
            owner,
            Some(review_proc),
            &review as *const _ as _,
        );
        let review = review.into_inner();
        if !review.brush.is_null() {
            DeleteObject(review.brush);
        }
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
        let fixture = format!("SlopCleaner-msi-{}", std::process::id());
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
        let Trace::Value { name, expected, .. } = &traces[1] else {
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
        let fixture = format!("SlopCleaner-msi-context-{}", std::process::id());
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
        assert!(msi_context_has_no_product(
            "{3C0F5A18-BE76-4A3F-BD11-5E0373D093A3}",
            MSI_MACHINE_SID
        ));
        assert!(!msi_context_has_no_product(
            "missing-product",
            MSI_MACHINE_SID
        ));
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn software_scan_finds_nested_program_keys_and_values_without_shared_branches() {
        let parent = std::env::temp_dir().join(format!("slopcleaner-scan-{}", std::process::id()));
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
        let name = format!("SlopCleaner-scan-{}", std::process::id());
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
        let parent =
            std::env::temp_dir().join(format!("slopcleaner-registry-path-{}", std::process::id()));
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
        let fixture =
            std::env::temp_dir().join(format!("SlopCleaner-inferred-{}", std::process::id()));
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
    fn document_data_matches_the_exact_product_folder() {
        let documents =
            std::env::temp_dir().join(format!("SlopCleaner-documents-{}", std::process::id()));
        fs::create_dir(&documents).unwrap();
        let target = documents.join("Example Product");
        fs::create_dir(&target).unwrap();
        let matched = document_data_folder(&documents, "Example Product");
        let similar = document_data_folder(&documents, "Example Product Suite");
        let outside = document_data_folder(&documents, r"..\Example Product");
        fs::remove_dir(&target).unwrap();
        fs::remove_dir(&documents).unwrap();
        assert_eq!(matched, Some(target));
        assert!(similar.is_none());
        assert!(outside.is_none());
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
        assert_eq!(template.0[4] & 0xffff, 5);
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
            send.send(vec![Trace::Registration]).unwrap();
            let review = RefCell::new(Review {
                app: App {
                    name: "SlopCleaner Test Fixture".into(),
                    key: "TestFixture".into(),
                    ..App::default()
                },
                traces: Vec::new(),
                entries: Vec::new(),
                scan_result: Some(recv),
                updates: None,
                stop: Arc::new(AtomicBool::new(false)),
                errors: Vec::new(),
                progress: 0,
                scheduled: 0,
                requested: 0,
                dark: false,
                brush: null_mut(),
                complete: false,
            });
            let template = dialog_template();
            let h = CreateDialogIndirectParamW(
                GetModuleHandleW(null()),
                template.0.as_ptr() as _,
                null_mut(),
                Some(review_proc),
                &review as *const _ as _,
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
            assert_eq!(review.borrow().entries.len(), 1);
            let (group, entry) = review.borrow().entries[0];
            assert!(checked(tree, group) && checked(tree, entry));
            let (send, recv) = channel();
            send.send(Update::Processed {
                label: "FakeTrace".into(),
                result: Removal {
                    scheduled: 1,
                    errors: vec![],
                },
            })
            .unwrap();
            send.send(Update::Done).unwrap();
            review.borrow_mut().updates = Some(recv);
            SendMessageW(h, WM_TIMER, TIMER, 0);
            assert!(review.borrow().complete);
            let mut status = [0u16; 128];
            let len = GetWindowTextW(GetDlgItem(h, STATUS), status.as_mut_ptr(), 128) as usize;
            assert_eq!(
                String::from_utf16_lossy(&status[..len]),
                "1 scheduled for removal at restart."
            );
        }
    }

    #[test]
    fn locked_files_are_deferred_before_their_parent() {
        use std::os::windows::fs::OpenOptionsExt;
        let root = std::env::temp_dir().join(format!("SlopCleaner-files-{}", std::process::id()));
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
        let name = format!("SlopCleaner-tree-test-{}", std::process::id());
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
        assert!(reviewed.remove_registry(&App::default()).is_err());
        assert!(branch.open_subkey("NewData").is_ok());
        drop(branch);
        drop(key);
        traces.clear();
        add_key(&mut traces, true, KEY_WOW64_64KEY, path);
        traces[0].remove_registry(&App::default()).unwrap();
        assert!(root.open_subkey(&name).is_err());
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn delete_only_the_reviewed_registry_value() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("SlopCleaner-test-{}", std::process::id());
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
