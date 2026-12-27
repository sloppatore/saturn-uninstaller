use std::{
    collections::HashMap,
    io,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, SYSTEMTIME},
    Globalization::{GetDateFormatEx, GetTimeFormatEx, DATE_LONGDATE},
    System::{
        SystemInformation::GetLocalTime,
        Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime},
        WindowsProgramming::GetComputerNameW,
    },
    UI::Shell::StrFormatByteSizeW,
};
use winreg::{enums::*, RegKey};

const ROOT: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
pub(crate) const MSI_USER_DATA: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Installer\UserData";
pub(crate) const MSI_MACHINE_SID: &str = "S-1-5-18";
const FILETIME_EPOCH: u64 = 116_444_736_000_000_000;

#[derive(Clone, Default)]
pub struct App {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub size: u64,
    pub date: String,
    pub revision: u64,
    pub command: String,
    pub modify: String,
    pub icon: String,
    pub location: String,
    pub declared_location: bool,
    pub source: String,
    pub site: String,
    pub key: String,
    pub msi_sid: Option<String>,
    pub windows_installer: bool,
    pub user: bool,
    pub wow: bool,
    pub package: String,
    pub family: String,
    pub aumid: String,
    pub logo: String,
}
impl App {
    pub fn path(&self) -> String {
        if let Some((sid, packed)) = self.msi_sid.as_deref().zip(packed_product_code(&self.key)) {
            return format!(r"{MSI_USER_DATA}\{sid}\Products\{packed}");
        }
        format!(r"{}\{}", ROOT, self.key)
    }
    pub fn hive(&self) -> RegKey {
        RegKey::predef(if self.user {
            HKEY_CURRENT_USER
        } else {
            HKEY_LOCAL_MACHINE
        })
    }
    pub fn view(&self) -> u32 {
        if self.wow {
            KEY_WOW64_32KEY
        } else {
            KEY_WOW64_64KEY
        }
    }
    pub fn registry(&self) -> String {
        let base = if self.user {
            "HKEY_CURRENT_USER"
        } else {
            "HKEY_LOCAL_MACHINE"
        };
        let path = if self.wow && !self.user {
            self.path().replacen("Software", r"Software\WOW6432Node", 1)
        } else {
            self.path()
        };
        format!(r"{}\{}", base, path)
    }
    pub fn current(&self) -> bool {
        self.registration_matches(false)
    }
    fn registration(&self) -> io::Result<RegKey> {
        if self.key.is_empty() || self.key.contains(['\\', '/', '\0']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid registry key.",
            ));
        }
        let entry = self
            .hive()
            .open_subkey_with_flags(self.path(), KEY_READ | self.view())?;
        if self.msi_sid.is_some() {
            return entry.open_subkey_with_flags("InstallProperties", KEY_READ);
        }
        Ok(entry)
    }
    pub fn registration_absent(&self) -> bool {
        self.registration()
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }
    pub fn registration_matches(&self, modify: bool) -> bool {
        self.registration().is_ok_and(|key| {
            let windows_installer = self.msi_sid.is_some() || flag(&key, "WindowsInstaller");
            let (command, modify_path) = installer_commands(&key, &self.key, windows_installer);
            value(&key, "DisplayName") == self.name
                && command == self.command
                && windows_installer == self.windows_installer
                && (!modify || (!modify_path.is_empty() && modify_path == self.modify))
        })
    }
    pub fn remove_entry(&self) -> io::Result<()> {
        if !self.current() {
            return Err(io::Error::other("Registration changed. Refresh first."));
        }
        let path = self.path();
        let (parent, name) = path
            .rsplit_once('\\')
            .ok_or_else(|| io::Error::other("Invalid registration path."))?;
        self.hive()
            .open_subkey_with_flags(parent, KEY_READ | KEY_WRITE | self.view())?
            .delete_subkey_all(name)
    }
}
pub(crate) fn msi_product_groups(product: &str) -> Option<[&str; 5]> {
    let guid = product.strip_prefix('{')?.strip_suffix('}')?;
    let mut parts = guid.split('-');
    let mut groups = [""; 5];
    for (group, length) in groups.iter_mut().zip([8, 4, 4, 4, 12]) {
        *group = parts.next()?;
        if group.len() != length || !group.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
    }
    parts.next().is_none().then_some(groups)
}

pub(crate) fn packed_product_code(product: &str) -> Option<String> {
    let groups = msi_product_groups(product)?;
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

pub(crate) fn current_user_sid() -> Option<String> {
    use std::{mem::size_of, ptr::null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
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

fn unpacked_product_code(packed: &str) -> Option<String> {
    if packed.len() != 32 || !packed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let reverse = |group: &str| group.chars().rev().collect::<String>();
    let swaps = |group: &str| {
        group
            .as_bytes()
            .chunks_exact(2)
            .flat_map(|pair| [char::from(pair[1]), char::from(pair[0])])
            .collect::<String>()
    };
    Some(
        format!(
            "{{{}-{}-{}-{}-{}}}",
            reverse(&packed[..8]),
            reverse(&packed[8..12]),
            reverse(&packed[12..16]),
            swaps(&packed[16..20]),
            swaps(&packed[20..]),
        )
        .to_ascii_uppercase(),
    )
}

fn installer_commands(key: &RegKey, product: &str, windows_installer: bool) -> (String, String) {
    let mut uninstall = value(key, "UninstallString");
    let no_modify = flag(key, "NoModify");
    let mut modify = if no_modify {
        String::new()
    } else {
        value(key, "ModifyPath")
    };
    if !modify.is_empty() && modify.eq_ignore_ascii_case(&uninstall) {
        if modify.contains("/I{") {
            uninstall = uninstall.replace("/I{", "/X{");
        } else {
            modify.clear();
        }
    }
    if uninstall.is_empty() && windows_installer && msi_product_groups(product).is_some() {
        uninstall = format!("msiexec /X{product}");
        if !no_modify && modify.is_empty() {
            modify = format!("msiexec /I{product}");
        }
    }
    (uninstall, modify)
}

fn value(k: &RegKey, name: &str) -> String {
    let Ok(raw) = k.get_raw_value(name) else {
        return String::new();
    };
    let value = <String as winreg::types::FromRegValue>::from_reg_value(&raw).unwrap_or_default();
    if raw.vtype == REG_EXPAND_SZ {
        expand_environment(&value).unwrap_or(value)
    } else {
        value
    }
}
pub fn expand_environment(value: &str) -> Option<String> {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let source = crate::wide(value);
    unsafe {
        let length = ExpandEnvironmentStringsW(source.as_ptr(), std::ptr::null_mut(), 0);
        if length == 0 {
            return None;
        }
        let mut buffer = vec![0; length as usize];
        let written = ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), length);
        (written > 0 && written <= length)
            .then(|| String::from_utf16_lossy(&buffer[..written as usize - 1]))
    }
}
fn flag(k: &RegKey, name: &str) -> bool {
    k.get_value::<u32, _>(name).unwrap_or_default() != 0
}
// Geek 1.6.0.200 ignores EstimatedSize when either high bit is set.
pub fn estimated_bytes(kib: u32) -> u64 {
    if kib & 0xc0000000 != 0 {
        0
    } else {
        u64::from(kib) * 1024
    }
}
fn filetime_seconds(ticks: u64) -> u64 {
    ticks.saturating_sub(FILETIME_EPOCH) / 10_000_000
}

pub fn recently_changed(app: &App, previous_run: u64) -> bool {
    previous_run > 0 && app.revision > previous_run
}
pub fn icon_folder(icon: &str) -> Option<&Path> {
    let raw = icon
        .rsplit_once(',')
        .filter(|(_, index)| index.trim().parse::<i32>().is_ok())
        .map_or(icon, |(path, _)| path);
    let path = Path::new(raw.trim().trim_matches('"'));
    if !path.is_absolute()
        || path.extension()?.to_str()?.eq_ignore_ascii_case("exe") == false
        || !path.is_file()
    {
        return None;
    }
    path.parent()
}
pub(crate) fn executable_parents(app: &App) -> [Option<&Path>; 2] {
    let installer = crate::actions::split_command(&app.command)
        .ok()
        .map(|(exe, _)| Path::new(exe))
        .filter(|file| file.is_absolute() && file.is_file())
        .and_then(Path::parent);
    [installer, icon_folder(&app.icon)]
}

fn desktop_entry(k: &RegKey, mut entry: App) -> Option<App> {
    let name = value(k, "DisplayName");
    let windows_installer = entry.msi_sid.is_some() || flag(k, "WindowsInstaller");
    let (command, modify) = installer_commands(k, &entry.key, windows_installer);
    if name.trim().is_empty()
        || flag(k, "SystemComponent")
        || !value(k, "ParentKeyName").is_empty()
        || command.is_empty()
    {
        return None;
    }
    entry = App {
        windows_installer,
        name,
        command,
        publisher: value(k, "Publisher"),
        version: value(k, "DisplayVersion"),
        size: estimated_bytes(k.get_value::<u32, _>("EstimatedSize").unwrap_or_default()),
        date: value(k, "InstallDate"),
        location: value(k, "InstallLocation").trim_matches('"').into(),
        source: value(k, "InstallSource"),
        icon: value(k, "DisplayIcon"),
        site: value(k, "URLInfoAbout"),
        modify,
        ..entry
    };
    entry.declared_location = !entry.location.is_empty();
    if let Ok(info) = k.query_info() {
        entry.revision = filetime_seconds(
            (u64::from(info.last_write_time.dwHighDateTime) << 32)
                | u64::from(info.last_write_time.dwLowDateTime),
        );
        if entry.date.is_empty() {
            let t = info.get_last_write_time_system();
            entry.date = format!("{:04}{:02}{:02}", t.wYear, t.wMonth, t.wDay);
        }
    }
    recover_executable_location(&mut entry);
    Some(entry)
}

fn recover_executable_location(app: &mut App) {
    let has_location = local_real_directory(Path::new(&app.location));
    if has_location && !app.icon.is_empty() {
        return;
    }
    let system = std::env::var_os("SystemRoot").map(|root| path_key(Path::new(&root)));
    let lookup = |directory: &Path| {
        if !local_real_directory(directory) {
            return None;
        }
        let canonical = directory.canonicalize().ok()?;
        let canonical = canonical.to_str()?;
        let path = Path::new(canonical.strip_prefix(r"\\?\").unwrap_or(canonical));
        if !local_real_directory(path)
            || path.parent().and_then(Path::parent).is_none()
            || system
                .as_ref()
                .is_some_and(|system| contains_directory(system, &path_key(path)))
        {
            return None;
        }
        Some(path.to_owned())
    };
    let command = crate::actions::split_command(&app.command).ok();
    let installer = command.and_then(|(exe, _)| {
        let file = Path::new(exe);
        file.is_file().then_some(file)?.parent().and_then(lookup)
    });
    if app.icon.is_empty() && installer.is_some() {
        if let Some((exe, _)) = command {
            app.icon = exe.to_owned();
        }
    }
    if has_location {
        return;
    }
    app.declared_location = false;
    app.location.clear();
    if command.is_some_and(|(_, args)| {
        args.split_ascii_whitespace().any(|arg| {
            arg.trim_start_matches('"')
                .starts_with("--uninstall-app-id=")
        })
    }) {
        return;
    }
    let Some(directory) = installer.or_else(|| icon_folder(&app.icon).and_then(lookup)) else {
        return;
    };
    let names = [
        Some(app.name.as_str()),
        (!app.key.is_empty()).then_some(app.key.as_str()),
    ]
    .into_iter()
    .flatten()
    .filter(|name| !name.is_empty())
    .collect::<Vec<_>>();
    let boundaries = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramData",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .flat_map(|root| {
        let root = PathBuf::from(root);
        [path_key(&root), path_key(&root.join("Programs"))]
    })
    .collect::<Vec<_>>();
    let named_parent = directory
        .ancestors()
        .take_while(|ancestor| !boundaries.contains(&path_key(ancestor)))
        .filter(|ancestor| lookup(ancestor).is_some())
        .find(|ancestor| {
            ancestor
                .file_name()
                .and_then(|leaf| leaf.to_str())
                .filter(|leaf| name_component(leaf))
                .is_some_and(|leaf| names.iter().any(|name| location_name_matches(name, leaf)))
        });
    app.location = named_parent
        .unwrap_or(&directory)
        .to_string_lossy()
        .into_owned();
}

fn location_name_matches(product: &str, directory: &str) -> bool {
    if directory.is_empty() || product.is_empty() {
        return false;
    }
    if product.to_lowercase().contains(&directory.to_lowercase()) {
        return true;
    }
    let product = product.encode_utf16().collect::<Vec<_>>();
    let directory = directory.encode_utf16().collect::<Vec<_>>();
    let longest = product.len().max(directory.len());
    let mut previous = (0..=directory.len()).collect::<Vec<_>>();
    let mut current = vec![0; directory.len() + 1];
    for (row, left) in product.iter().enumerate() {
        current[0] = row + 1;
        for (column, right) in directory.iter().enumerate() {
            let replacement = previous[column] + usize::from(left != right);
            current[column + 1] = replacement
                .min(previous[column + 1] + 1)
                .min(current[column] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[directory.len()];
    let percent = 100.0f32 * (longest - distance) as f32 / longest as f32;
    percent as u32 >= 40
}

pub fn desktop() -> Vec<App> {
    let mut apps = Vec::new();
    for (user, wow) in [(false, false), (false, true), (true, false)] {
        let registration = App {
            user,
            wow,
            ..App::default()
        };
        let Ok(root) = registration
            .hive()
            .open_subkey_with_flags(ROOT, KEY_READ | registration.view())
        else {
            continue;
        };
        for key in root.enum_keys().flatten() {
            if let Ok(k) = root.open_subkey_with_flags(&key, KEY_READ) {
                apps.extend(desktop_entry(
                    &k,
                    App {
                        user,
                        wow,
                        key,
                        ..App::default()
                    },
                ));
            }
        }
    }

    append_msi_entries(
        &mut apps,
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        MSI_MACHINE_SID,
    );
    if let Some(user) = current_user_sid() {
        append_msi_entries(&mut apps, &RegKey::predef(HKEY_LOCAL_MACHINE), &user);
    }
    recover_locations_by_name(&mut apps);
    apps
}

fn append_msi_entries(apps: &mut Vec<App>, machine: &RegKey, sid: &str) {
    let path = format!(r"{MSI_USER_DATA}\{sid}\Products");
    let Ok(root) = machine.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) else {
        return;
    };
    for packed in root.enum_keys().flatten() {
        let Some(key) = unpacked_product_code(&packed) else {
            continue;
        };
        if apps
            .iter()
            .any(|app| app.windows_installer && app.key.eq_ignore_ascii_case(&key))
        {
            continue;
        }
        let Ok(metadata) =
            root.open_subkey_with_flags(format!(r"{packed}\InstallProperties"), KEY_READ)
        else {
            continue;
        };
        let Some(app) = desktop_entry(
            &metadata,
            App {
                key,
                msi_sid: Some(sid.to_owned()),
                ..App::default()
            },
        ) else {
            continue;
        };
        if !apps.iter().any(|existing| {
            existing.name.eq_ignore_ascii_case(&app.name)
                || existing.command.eq_ignore_ascii_case(&app.command)
        }) {
            apps.push(app);
        }
    }
}

pub(crate) fn name_key(name: &str) -> String {
    name.chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub(crate) fn versionless_name(app: &App) -> Option<&str> {
    let version = app.version.trim();
    if version.is_empty() {
        return None;
    }
    let stem = app.name.strip_suffix(version)?;
    if !stem.ends_with([' ', '-']) && !stem.ends_with(" v") && !stem.ends_with(" V") {
        return None;
    }
    let stem = stem.trim_end_matches([' ', '-']);
    let stem = stem
        .strip_suffix(" v")
        .or_else(|| stem.strip_suffix(" V"))
        .unwrap_or(stem);
    (stem.chars().count() >= 3).then_some(stem)
}

fn local_real_directory(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    path.is_absolute()
        && path.to_str().and_then(|path| path.as_bytes().get(1)) == Some(&b':')
        && path.symlink_metadata().is_ok_and(|metadata| {
            metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        })
}

fn install_directory_index(roots: &[PathBuf]) -> HashMap<String, Vec<PathBuf>> {
    let mut index: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for root in roots {
        if !local_real_directory(root) {
            continue;
        }
        let Ok(entries) = root.read_dir() else {
            continue;
        };
        for entry in entries.flatten() {
            let Some(name) = entry
                .file_name()
                .to_str()
                .filter(|name| name_component(name))
                .map(name_key)
            else {
                continue;
            };
            let path = entry.path();
            if name.len() < 3 || !local_real_directory(&path) {
                continue;
            }
            let dirs = index.entry(name).or_default();
            if !dirs.iter().any(|other| {
                other
                    .to_string_lossy()
                    .eq_ignore_ascii_case(&path.to_string_lossy())
            }) {
                dirs.push(path);
            }
        }
    }
    index
}

fn location_by_name(index: &HashMap<String, Vec<PathBuf>>, app: &App) -> Option<PathBuf> {
    let app_name = name_key(&app.name);
    let unique = |name: &str| {
        index
            .get(name)
            .filter(|paths| paths.len() == 1)
            .map(|paths| paths[0].clone())
    };
    if let Some(paths) = index.get(&app_name) {
        return (paths.len() == 1).then(|| paths[0].clone());
    }
    unique(&name_key(versionless_name(app)?))
}

fn recover_locations_by_name(apps: &mut [App]) {
    let unresolved: Vec<_> = apps
        .iter()
        .enumerate()
        .filter(|(_, app)| !local_real_directory(Path::new(&app.location)))
        .map(|(index, _)| index)
        .collect();
    if unresolved.is_empty() {
        return;
    }
    let mut roots: Vec<_> = ["ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Programs"));
    }
    let index = install_directory_index(&roots);
    for slot in unresolved {
        let app = &mut apps[slot];
        if let Some(path) = location_by_name(&index, app) {
            app.location = path.to_string_lossy().into_owned();
            app.declared_location = false;
        }
    }
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_lowercase()
}

fn contains_directory(parent: &str, child: &str) -> bool {
    parent == child
        || child
            .strip_prefix(parent)
            .is_some_and(|tail| tail.starts_with(['\\', '/']))
}

fn is_installation_subfolder(app: &App, standard_roots: &[String]) -> bool {
    let path = Path::new(&app.location);
    if !local_real_directory(path)
        || path
            .file_name()
            .and_then(|leaf| leaf.to_str())
            .is_none_or(|leaf| !name_component(leaf))
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return false;
    }
    let candidate = path_key(path);
    if standard_roots
        .iter()
        .any(|base| *base != candidate && contains_directory(base, &candidate))
    {
        return true;
    }
    if !app.declared_location {
        return false;
    }
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    let candidate = path_key(&canonical);
    if std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .and_then(|root| root.canonicalize().ok())
        .is_some_and(|root| contains_directory(&path_key(&root), &candidate))
    {
        return false;
    }
    executable_parents(app).into_iter().flatten().any(|parent| {
        parent
            .canonicalize()
            .is_ok_and(|parent| contains_directory(&candidate, &path_key(&parent)))
    })
}

pub struct DesktopSizeJob {
    pub index: usize,
    roots: Vec<PathBuf>,
}

impl DesktopSizeJob {
    pub fn measure(&self, stop: &AtomicBool) -> Option<u64> {
        self.roots
            .iter()
            .try_fold(0u64, |sum, root| {
                directory_bytes(root, stop).map(|size| sum.saturating_add(size))
            })
            .map(|size| size / 1024 * 1024)
    }
}

pub(crate) fn name_component(name: &str) -> bool {
    !name.is_empty()
        && Path::new(name).components().count() == 1
        && matches!(
            Path::new(name).components().next(),
            Some(std::path::Component::Normal(_))
        )
        && !name.contains(['\\', '/', ':', '\0'])
        && !name.ends_with(['.', ' '])
        && ![
            "microsoft",
            "programs",
            "packages",
            "temp",
            "documents",
            "windows",
            "common files",
            "programdata",
            "system",
        ]
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

pub(crate) fn data_folder(
    parent: &Path,
    product_names: &[&str],
    unique_partial: &impl Fn(&str) -> bool,
) -> Option<PathBuf> {
    if !local_real_directory(parent) {
        return None;
    }
    for &name in product_names {
        let direct = parent.join(name);
        if local_real_directory(&direct) {
            return Some(direct);
        }
        let key = name_key(name);
        if key.chars().count() < 5 {
            continue;
        }
        let Ok(entries) = parent.read_dir() else {
            return None;
        };
        let mut matches = entries.flatten().filter_map(|entry| {
            let file_name = entry.file_name();
            let leaf = file_name.to_str()?;
            let path = entry.path();
            (name_key(leaf) == key && local_real_directory(&path)).then_some(path)
        });
        if let Some(first) = matches.next() {
            return matches.next().is_none().then_some(first);
        }
    }
    let names = product_names
        .iter()
        .map(|name| data_name(name))
        .collect::<Vec<_>>();
    if names.is_empty() {
        return None;
    }
    let mut candidates = parent.read_dir().ok()?.flatten().filter_map(|entry| {
        let leaf = entry.file_name();
        let leaf = leaf.to_str()?;
        let path = entry.path();
        let key = data_name(leaf);
        if !names.iter().any(|name| partial_data_name(name, &key)) || !local_real_directory(&path) {
            return None;
        }
        if leaf.eq_ignore_ascii_case("Origin")
            && product_names.iter().any(|name| name.contains("Origins"))
        {
            return None;
        }
        let candidate = partial_data_folder(path, leaf, &names)?;
        let candidate_name = candidate.file_name()?.to_str()?;
        unique_partial(&data_name(candidate_name)).then_some(candidate)
    });
    let candidate = candidates.next()?;
    candidates.next().is_none().then_some(candidate)
}

pub(crate) fn data_name(name: &str) -> String {
    name.replace(' ', "").to_lowercase()
}

pub(crate) fn partial_data_name(product: &str, folder: &str) -> bool {
    (folder.encode_utf16().count() >= 5 && product.contains(folder))
        || (product.encode_utf16().count() >= 5 && folder.contains(product))
}

fn partial_data_folder(path: PathBuf, leaf: &str, names: &[String]) -> Option<PathBuf> {
    let microsoft = leaf.eq_ignore_ascii_case("Microsoft");
    let mut matching = None;
    let mut directories = 0;
    let mut files = false;
    for child in path.read_dir().ok()? {
        let child = child.ok()?;
        let kind = child.file_type().ok()?;
        if !kind.is_dir() {
            files |= kind.is_file();
            continue;
        }
        directories += 1;
        let child_name = child.file_name();
        let Some(child_name) = child_name.to_str() else {
            continue;
        };
        let key = data_name(child_name);
        if names.iter().any(|name| partial_data_name(name, &key)) {
            if microsoft
                && ["Windows", "Office", "VisualStudio"]
                    .iter()
                    .any(|excluded| child_name.eq_ignore_ascii_case(excluded))
            {
                return None;
            }
            let child_path = child.path();
            if matching.is_some() || !local_real_directory(&child_path) {
                return None;
            }
            matching = Some(child_path);
        }
    }
    if matching.is_none() && !microsoft && name_component(leaf) && (directories <= 1 || files) {
        return Some(path);
    }
    matching
}

fn sizing_roots(
    app: &App,
    owned: bool,
    data_dirs: &[PathBuf],
    unique_name: impl Fn(&str) -> bool,
    unique_partial: impl Fn(&str) -> bool,
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if owned && !app.location.is_empty() {
        roots.push(PathBuf::from(&app.location));
    }
    let names = [Some(app.name.as_str()), versionless_name(app)]
        .into_iter()
        .flatten()
        .filter(|name| name_component(name) && unique_name(name))
        .collect::<Vec<_>>();
    if !names.is_empty() {
        for dir in data_dirs {
            roots.extend(data_folder(dir, &names, &unique_partial));
            if name_component(&app.publisher) && !app.publisher.eq_ignore_ascii_case(&app.name) {
                let publisher = dir.join(&app.publisher);
                roots.extend(data_folder(&publisher, &names, &unique_partial));
            }
        }
    }
    use std::os::windows::fs::MetadataExt;
    roots.retain(|root| {
        root.to_str().and_then(|path| path.as_bytes().get(1)) == Some(&b':')
            && root.is_absolute()
            && root
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_dir() && metadata.file_attributes() & 0x400 == 0)
    });
    roots.sort_by_key(|root| root.components().count());
    let mut seen: Vec<(String, PathBuf)> = Vec::new();
    for root in roots {
        let canonical = root.canonicalize().unwrap_or_else(|_| root.clone());
        let lowered = path_key(&canonical);
        if !seen
            .iter()
            .any(|(prefix, _)| contains_directory(prefix, &lowered))
        {
            seen.push((lowered, root));
        }
    }
    seen.into_iter().map(|(_, root)| root).collect()
}

pub(crate) fn desktop_data_roots() -> Vec<PathBuf> {
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Documents, FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_RoamingAppData,
    };
    [
        &FOLDERID_Documents,
        &FOLDERID_RoamingAppData,
        &FOLDERID_LocalAppData,
        &FOLDERID_ProgramData,
    ]
    .into_iter()
    .filter_map(crate::actions::known_folder)
    .collect()
}

pub fn desktop_size_jobs(apps: &[App]) -> Vec<DesktopSizeJob> {
    let data_dirs = desktop_data_roots();
    let standard_roots = [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "LOCALAPPDATA",
        "APPDATA",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .map(|base| path_key(Path::new(&base)))
    .collect::<Vec<_>>();
    let mut locations = HashMap::new();
    let mut names = HashMap::new();
    for app in apps {
        *locations
            .entry(path_key(Path::new(&app.location)))
            .or_insert(0usize) += 1;
        let key = name_key(&app.name);
        if let Some(alias) = versionless_name(app)
            .map(name_key)
            .filter(|alias| *alias != key)
        {
            *names.entry(alias).or_insert(0usize) += 1;
        }
        *names.entry(key).or_insert(0usize) += 1;
    }
    let partial_names = apps
        .iter()
        .map(|app| {
            std::iter::once(app.name.as_str())
                .chain(versionless_name(app))
                .map(data_name)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    apps.iter()
        .enumerate()
        .filter(|(_, app)| app.size == 0)
        .filter_map(|(index, app)| {
            let unique = locations.get(&path_key(Path::new(&app.location))) == Some(&1)
                && is_installation_subfolder(app, &standard_roots);
            let roots = sizing_roots(
                app,
                unique,
                &data_dirs,
                |name| names.get(&name_key(name)) == Some(&1),
                |folder| {
                    !partial_names.iter().enumerate().any(|(other, names)| {
                        index != other && names.iter().any(|name| partial_data_name(name, folder))
                    })
                },
            );
            (!roots.is_empty()).then_some(DesktopSizeJob { index, roots })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msi_catalog_unpacks_only_valid_product_keys() {
        let packed = "76543210ba98fedc1032547698badcfe";
        let product = unpacked_product_code(packed).unwrap();
        assert_eq!(product, "{01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(
            packed_product_code(&product),
            Some(packed.to_ascii_uppercase())
        );
        assert!(unpacked_product_code("76543210BA98FEDC1032547698BADCFG").is_none());
        assert!(unpacked_product_code("12345678").is_none());
    }

    #[test]
    fn executable_location_recovers_a_named_parent_and_skips_shared_web_hosts() {
        let fixture = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-location-host-{}",
            std::process::id()
        ));
        std::fs::create_dir(&fixture).unwrap();
        let product = fixture.join("Example Product");
        let support = product.join("Support");
        let exe = support.join("uninstall.exe");
        std::fs::create_dir_all(&support).unwrap();
        std::fs::write(&exe, "").unwrap();
        let mut app = App {
            name: "Example Product v2.4".into(),
            version: "2.4".into(),
            command: format!("\"{}\" /uninstall", exe.display()),
            location: fixture
                .join("missing registration")
                .to_string_lossy()
                .into_owned(),
            declared_location: true,
            ..App::default()
        };
        recover_executable_location(&mut app);
        assert_eq!(Path::new(&app.location), product);
        assert!(!app.declared_location);
        app.name = "Example Product Enterprise".into();
        app.version.clear();
        app.location.clear();
        recover_executable_location(&mut app);
        assert_eq!(Path::new(&app.location), product);

        assert!(location_name_matches("abcde", "abxxx"));
        assert!(!location_name_matches("abcde", "axxxx"));
        assert!(location_name_matches("😀abc", "😀axy"));
        assert!(location_name_matches("Git", "Git"));
        assert!(!location_name_matches("", "Example Product"));
        app.name = "Example Browser Web App".into();
        app.location.clear();
        app.command = format!("\"{}\" --uninstall-app-id=test", exe.display());
        recover_executable_location(&mut app);
        assert!(app.location.is_empty());

        std::fs::remove_file(exe).unwrap();
        for dir in [support, product, fixture] {
            std::fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    #[ignore = "requires a writable user registry for a volatile catalog fixture"]
    fn registered_catalog_recovers_a_product_folder_from_its_uninstaller() {
        let parent = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(ROOT, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
            .unwrap();
        let key_name = format!("Saturn Uninstaller-location-probe-{}", std::process::id());
        let (key, disposition) = parent
            .create_subkey_with_options_flags(&key_name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        let root = std::env::temp_dir().join(&key_name);
        std::fs::create_dir(&root).unwrap();
        let product = root.join("Example Product");
        let helper = product.join("Support");
        std::fs::create_dir_all(&helper).unwrap();
        let exe = helper.join("uninstall.exe");
        std::fs::write(&exe, "").unwrap();
        struct Fixture<'a> {
            registry: &'a RegKey,
            key: &'a str,
            root: &'a Path,
            product: &'a Path,
            helper: &'a Path,
            exe: &'a Path,
        }
        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                let _ = self.registry.delete_subkey(self.key);
                let _ = std::fs::remove_file(self.exe);
                for path in [self.helper, self.product, self.root] {
                    let _ = std::fs::remove_dir(path);
                }
            }
        }
        let _owned = Fixture {
            registry: &parent,
            key: &key_name,
            root: &root,
            product: &product,
            helper: &helper,
            exe: &exe,
        };
        key.set_value("DisplayName", &"Example Product Enterprise")
            .unwrap();
        key.set_value(
            "UninstallString",
            &format!("\"{}\" /uninstall", exe.display()),
        )
        .unwrap();
        key.set_value("InstallLocation", &root.join("missing").to_str().unwrap())
            .unwrap();
        let find = || {
            desktop()
                .into_iter()
                .find(|app| app.user && app.key == key_name)
                .unwrap()
        };
        let recovered = find();
        assert_eq!(Path::new(&recovered.location), product);
        assert!(!recovered.declared_location);
        assert!(recovered.registration_matches(false));

        key.set_value(
            "UninstallString",
            &format!("\"{}\" --uninstall-app-id=test", exe.display()),
        )
        .unwrap();
        assert!(find().location.is_empty());
        assert!(!recovered.registration_matches(false));

        key.set_value("InstallLocation", &product.to_str().unwrap())
            .unwrap();
        let registered = find();
        assert_eq!(Path::new(&registered.location), product);
        assert!(registered.declared_location);
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile MSI fixture"]
    fn desktop_inventory_recovers_msi_commands_from_the_product_code() {
        let root = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(ROOT, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY)
            .unwrap();
        let product = format!("{{3C0F5A18-BE76-4A3F-BD11-{:012X}}}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&product, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        struct Fixture<'a>(&'a RegKey, &'a str);
        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete_subkey(self.1);
            }
        }
        let _owned = Fixture(&root, &product);
        key.set_value("DisplayName", &"Saturn Uninstaller MSI command fixture")
            .unwrap();
        key.set_value("WindowsInstaller", &1u32).unwrap();
        let find = || {
            desktop()
                .into_iter()
                .find(|app| app.user && app.key == product)
        };
        let entry = find().unwrap();
        assert_eq!(entry.command, format!("msiexec /X{product}"));
        assert_eq!(entry.modify, format!("msiexec /I{product}"));
        assert!(entry.registration_matches(false));
        assert!(entry.registration_matches(true));
        assert!(!entry.registration_absent());

        key.set_value("NoModify", &1u32).unwrap();
        assert!(find().unwrap().modify.is_empty());
        assert!(!entry.registration_matches(true));
        assert!(entry.registration_matches(false));
        key.set_value("NoModify", &0u32).unwrap();
        let maintenance = format!("MsiExec.exe /I{product}");
        key.set_value("UninstallString", &maintenance).unwrap();
        key.set_value("ModifyPath", &maintenance).unwrap();
        let normalized = find().unwrap();
        assert_eq!(normalized.command, format!("MsiExec.exe /X{product}"));
        assert_eq!(normalized.modify, maintenance);
        assert!(normalized.registration_matches(false));
        assert!(normalized.registration_matches(true));
        let remove = format!("MsiExec.exe /X{product}");
        key.set_value("UninstallString", &remove).unwrap();
        key.set_value("ModifyPath", &remove).unwrap();
        let identical = find().unwrap();
        assert!(identical.modify.is_empty());
        assert!(identical.registration_matches(false));
        assert!(!normalized.registration_matches(true));
        key.delete_value("UninstallString").unwrap();
        key.delete_value("ModifyPath").unwrap();
        key.set_value("WindowsInstaller", &0u32).unwrap();
        assert!(find().is_none());
        assert!(!entry.registration_matches(false));
        assert!(!entry.registration_absent());
        drop(key);
        root.delete_subkey(&product).unwrap();
        assert!(entry.registration_absent());
    }

    #[test]
    fn display_name_can_locate_only_an_unambiguous_program_directory() {
        let root = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-locations-{}",
            std::process::id()
        ));
        std::fs::create_dir(&root).unwrap();
        let program = root.join("Example-App");
        let other = root.join("Example App");
        std::fs::create_dir(&program).unwrap();
        let app = App {
            name: "Example App 1.2".into(),
            version: "1.2".into(),
            ..App::default()
        };
        let index = install_directory_index(std::slice::from_ref(&root));
        assert_eq!(location_by_name(&index, &app), Some(program.clone()));
        std::fs::create_dir(&other).unwrap();
        let index = install_directory_index(std::slice::from_ref(&root));
        assert!(location_by_name(&index, &app).is_none());
        std::fs::remove_dir(&program).unwrap();
        std::fs::remove_dir(&other).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }

    #[test]
    fn desktop_size_counts_distinct_install_and_data_roots_once() {
        let fixture =
            std::env::temp_dir().join(format!("Saturn Uninstaller-size-{}", std::process::id()));
        std::fs::create_dir(&fixture).unwrap();
        let install = fixture.join("Example App");
        let data = fixture.join("Publisher").join("Example App");
        std::fs::create_dir(&install).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let installed_file = install.join("installed.bin");
        let data_file = data.join("data.bin");
        std::fs::write(&installed_file, [0u8; 1700]).unwrap();
        std::fs::write(&data_file, [0u8; 500]).unwrap();
        let app = App {
            name: "Example App".into(),
            publisher: "Publisher".into(),
            location: install.to_string_lossy().into_owned(),
            ..App::default()
        };
        let roots = sizing_roots(
            &app,
            true,
            std::slice::from_ref(&fixture),
            |_| true,
            |_| true,
        );
        let stop = AtomicBool::new(false);
        let bytes: u64 = roots
            .iter()
            .map(|root| directory_bytes(root, &stop).unwrap())
            .sum();
        stop.store(true, Ordering::Relaxed);
        assert!(directory_bytes(&fixture, &stop).is_none());
        std::fs::remove_file(installed_file).unwrap();
        std::fs::remove_file(data_file).unwrap();
        std::fs::remove_dir(install).unwrap();
        std::fs::remove_dir(&data).unwrap();
        std::fs::remove_dir(data.parent().unwrap()).unwrap();
        std::fs::remove_dir(fixture).unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(bytes, 2200);
    }

    #[test]
    fn desktop_size_recovers_versionless_data_and_checks_external_installations() {
        let fixture = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-size-alias-{}",
            std::process::id()
        ));
        std::fs::create_dir(&fixture).unwrap();
        let install = fixture.join("Installed");
        let alias = fixture.join("ExampleProduct");
        let duplicate = fixture.join("Example-Product");
        std::fs::create_dir(&install).unwrap();
        std::fs::create_dir(&alias).unwrap();
        let uninstall = install.join("uninstall.exe");
        std::fs::write(&uninstall, [0u8; 2050]).unwrap();
        let data = alias.join("cache.bin");
        std::fs::write(&data, [0u8; 1000]).unwrap();
        let mut app = App {
            name: "Example Product v1.2".into(),
            version: "1.2".into(),
            location: install.to_string_lossy().into_owned(),
            command: format!("\"{}\"", uninstall.display()),
            declared_location: true,
            ..App::default()
        };
        assert!(is_installation_subfolder(&app, &[]));
        let candidates = sizing_roots(
            &app,
            true,
            std::slice::from_ref(&fixture),
            |_| true,
            |_| true,
        );
        assert!(candidates.contains(&install) && candidates.contains(&alias));
        let job = DesktopSizeJob {
            index: 0,
            roots: candidates,
        };
        assert_eq!(job.measure(&AtomicBool::new(false)), Some(2048));
        assert_eq!(
            sizing_roots(
                &app,
                true,
                std::slice::from_ref(&fixture),
                |name| name == app.name,
                |name| name != "exampleproduct",
            ),
            [install.clone()]
        );
        std::fs::create_dir(&duplicate).unwrap();
        assert_eq!(
            sizing_roots(
                &app,
                true,
                std::slice::from_ref(&fixture),
                |_| true,
                |_| true
            ),
            [install.clone()]
        );
        app.command.clear();
        assert!(!is_installation_subfolder(&app, &[]));
        std::fs::remove_file(uninstall).unwrap();
        std::fs::remove_file(data).unwrap();
        for dir in [duplicate, alias, install, fixture] {
            std::fs::remove_dir(dir).unwrap();
        }
    }

    #[test]
    fn desktop_size_finds_the_matching_child_of_a_product_folder() {
        let fixture = std::env::temp_dir().join(format!(
            "Saturn Uninstaller-size-child-{}",
            std::process::id()
        ));
        std::fs::create_dir(&fixture).unwrap();
        let group = fixture.join("Example");
        let child = group.join("Product Suite");
        let unrelated = group.join("Other App");
        let duplicate = fixture.join("Example Product Suite Backup");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir(&unrelated).unwrap();
        let product = ["Example Product Suite"];
        assert_eq!(
            data_folder(&fixture, &product, &|_| true),
            Some(child.clone())
        );
        assert!(data_folder(&fixture, &product, &|_| false).is_none());
        std::fs::create_dir(&duplicate).unwrap();
        assert!(data_folder(&fixture, &product, &|_| true).is_none());
        for dir in [duplicate, unrelated, child, group, fixture] {
            std::fs::remove_dir(dir).unwrap();
        }
    }
}

pub fn package_bytes(app: &App, stop: &AtomicBool) -> Option<u64> {
    let path = Path::new(&app.location);
    let installation = if local_real_directory(path)
        && !path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        directory_bytes(path, stop)?
    } else {
        0
    };
    let mut total = installation;
    if let Some(identity) = crate::store::Identity::from_app(app) {
        if let Some(local) =
            crate::actions::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)
        {
            let data = local.join("Packages").join(identity.family);
            if local_real_directory(&data) {
                let already_counted = installation > 0
                    && data
                        .canonicalize()
                        .ok()
                        .zip(path.canonicalize().ok())
                        .is_some_and(|(data, install)| data.starts_with(install));
                if !already_counted {
                    total = total.saturating_add(directory_bytes(&data, stop)?);
                }
            }
        }
    }
    Some(total / 1024 * 1024)
}

fn directory_bytes(path: &Path, stop: &AtomicBool) -> Option<u64> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let mut stack = vec![path.to_owned()];
    let mut size = 0u64;
    while let Some(dir) = stack.pop() {
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        if !dir
            .symlink_metadata()
            .is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
        {
            continue;
        }
        let Ok(entries) = dir.read_dir() else {
            continue;
        };
        for item in entries.flatten() {
            if stop.load(Ordering::Relaxed) {
                return None;
            }
            let Ok(m) = item.metadata() else { continue };
            let attributes = m.file_attributes();
            if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
                if attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
                    stack.push(item.path());
                }
            } else {
                // Geek counts the logical size of file entries, including reparse files.
                size = size.saturating_add(m.file_size())
            }
        }
    }
    Some(size)
}
pub fn powershell(script: &str) -> Command {
    let system = std::env::var_os("SystemRoot").unwrap();
    let mut cmd =
        Command::new(PathBuf::from(system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
    cmd.creation_flags(0x08000000)
        .args(["-NoProfile", "-NonInteractive", "-Command", script]);
    cmd
}
pub fn store() -> Result<Vec<App>, String> {
    let output=powershell(r#"$ErrorActionPreference='Stop'
 [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
 $start=@{}
 Get-StartApps -ErrorAction SilentlyContinue | ForEach-Object {
  if($_.AppID -like '*!*') {
   $family=($_.AppID -split '!',2)[0]
   if(!$start.ContainsKey($family)){$start[$family]=$_}
  }
 }
 Get-AppxPackage -PackageTypeFilter Main | Where-Object { !$_.NonRemovable -and !$_.IsFramework } | ForEach-Object {
 $entry=$start[$_.PackageFamilyName]
 $title=$entry.Name
 $aumid=$entry.AppID
 if(!$title){$title=$_.Name}
 $dir=if($_.InstallLocation){Get-Item -LiteralPath $_.InstallLocation -ErrorAction SilentlyContinue}
 $installed=if($dir){$dir.CreationTime}
 $repository='Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Families'
 try {
  $key=[Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey("$repository\$($_.PackageFamilyName)\$($_.PackageFullName)")
  if($key){
   try {
    $stamp=$key.GetValue('InstallTime')
    if($stamp -is [long] -and $stamp -gt 0){$installed=[DateTime]::FromFileTime($stamp)}
   } finally { $key.Close() }
  }
 } catch {}
 $date=if($installed){$installed.ToString('yyyyMMdd',[Globalization.CultureInfo]::InvariantCulture)}else{''}
 $revision=if($installed){$installed.ToFileTimeUtc()}else{0}
 $logo=''
 if($dir){
  try{
   [xml] $manifest=[IO.File]::ReadAllText([IO.Path]::Combine($dir.FullName,'AppxManifest.xml'))
   $apps=@($manifest.Package.Applications.Application)
   $application=if($aumid){$apps | Where-Object {$_.Id -eq ($aumid -split '!',2)[1]} | Select-Object -First 1}
   if(!$application){$application=$apps | Select-Object -First 1}
   if(!$aumid -and $application.Id){$aumid=$_.PackageFamilyName+'!'+$application.Id}
   if($application){$logo=$application.VisualElements.Square44x44Logo}
   if(!$logo){$logo=$manifest.Package.Properties.Logo}
  }catch{}
 }
 (($title -replace '[\r\n\t]',' '),$_.PackageFullName,$_.PackageFamilyName,$_.InstallLocation,$_.Version,$date,$aumid,$logo,$revision -join [char]9)
 }"#).output().map_err(|e|e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let mut apps = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let v: Vec<_> = line.split('\t').collect();
        if v.len() == 9 {
            apps.push(App {
                name: v[0].into(),
                package: v[1].into(),
                family: v[2].into(),
                location: v[3].into(),
                version: v[4].into(),
                date: v[5].into(),
                revision: filetime_seconds(v[8].parse().unwrap_or_default()),
                aumid: v[6].into(),
                logo: v[7].into(),
                ..App::default()
            })
        }
    }
    Ok(apps)
}
pub fn size(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    let mut amount = bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if amount < 1024. || unit == "TB" {
            let decimals = if amount >= 100. {
                0
            } else if amount >= 10. {
                1
            } else {
                2
            };
            return format!("{amount:.decimals$} {unit}");
        }
        amount /= 1024.;
    }
    unreachable!()
}
pub fn date(s: &str) -> String {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    if s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit()) {
        let m = s[4..6].parse::<usize>().unwrap();
        if (1..=12).contains(&m) {
            return format!("{} {}, {}", months[m - 1], &s[6..], &s[..4]);
        }
    }
    s.into()
}
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn report_size(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    let mut buffer = [0; 32];
    let value = i64::try_from(bytes).unwrap_or(i64::MAX);
    if unsafe { StrFormatByteSizeW(value, buffer.as_mut_ptr(), buffer.len() as u32) }.is_null() {
        return size(bytes);
    }
    let len = buffer
        .iter()
        .position(|&part| part == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

fn report_date(app: &App) -> String {
    let date = &app.date;
    if date.len() != 8 || !date.bytes().all(|byte| byte.is_ascii_digit()) {
        return date.clone();
    }
    let mut time = String::new();
    if !app.package.is_empty() && app.revision > 0 {
        let ticks = app
            .revision
            .saturating_mul(10_000_000)
            .saturating_add(FILETIME_EPOCH);
        let file = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
        let mut local = utc;
        if unsafe {
            FileTimeToSystemTime(&file, &mut utc) != 0
                && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) != 0
        } {
            time = format!(" {:02}:{:02}", local.wHour, local.wMinute);
        }
    }
    format!("{}.{}.{}{}", &date[6..], &date[4..6], &date[..4], time)
}

fn report_origin() -> (String, String) {
    let null = std::ptr::null();
    let mut now: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut day = [0; 128];
    let mut clock = [0; 64];
    let mut machine = [0; 64];
    let mut machine_len = machine.len() as u32;
    let (day_len, clock_len, named) = unsafe {
        GetLocalTime(&mut now);
        (
            GetDateFormatEx(
                null,
                DATE_LONGDATE,
                &now,
                null,
                day.as_mut_ptr(),
                day.len() as i32,
                null,
            ),
            GetTimeFormatEx(null, 0, &now, null, clock.as_mut_ptr(), clock.len() as i32),
            GetComputerNameW(machine.as_mut_ptr(), &mut machine_len) != 0,
        )
    };
    let date = if day_len > 0 && clock_len > 0 {
        format!(
            "{} {}",
            String::from_utf16_lossy(&day[..(day_len - 1) as usize]),
            String::from_utf16_lossy(&clock[..(clock_len - 1) as usize])
        )
    } else {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute
        )
    };
    let name = if named {
        String::from_utf16_lossy(&machine[..machine_len as usize])
    } else {
        String::new()
    };
    (date, name)
}

pub fn export(path: &Path, rows: &[&App]) -> io::Result<()> {
    use crate::locale::{right_to_left, text, Text};

    let direction = if right_to_left() { " dir=\"rtl\"" } else { "" };
    let (generated, machine) = report_origin();
    let title = text(Text::InstalledPrograms).replacen("%s", "Software", 1);
    let subtitle = text(Text::GeneratedByOn)
        .replacen(
            "%s",
            concat!("Saturn Uninstaller ", env!("CARGO_PKG_VERSION")),
            1,
        )
        .replacen("%s", &generated, 1);
    let mut html = format!(
        r#"<!doctype html>
<html{direction}><head><meta charset="utf-8"><title>{title}</title>
<style>
body {{ font: 8pt Tahoma, sans-serif; color: #000; background: #fff; }}
h1 {{ font-size: 10pt; }}
table {{ border-collapse: collapse; }}
th {{ background: #ece9d8; font-weight: normal; height: 20px; }}
th, td {{ padding: 4px; text-align: start; }}
td {{ height: 34px; vertical-align: top; }}
.program {{ width: 600px; }}
.size {{ width: 80px; }}
.date {{ width: 120px; text-align: end; }}
</style></head>
<body><h1>{title}</h1>
<p>{subtitle}<br>{machine}</p>
<table><thead><tr><th class="program">{program}</th><th class="size">{size}</th><th class="date">{date}</th></tr></thead><tbody>
"#,
        title = escape_html(&title),
        subtitle = escape_html(&subtitle),
        machine = escape_html(&machine),
        program = escape_html(text(Text::ProgramName)),
        size = escape_html(text(Text::Size)),
        date = escape_html(text(Text::InstalledOn)),
    );
    let mut total = 0u64;
    for app in rows {
        let estimated_bytes = app.size / 1024 * 1024;
        total = total.saturating_add(estimated_bytes);
        html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class=\"date\">{}</td></tr>\n",
            escape_html(&app.name),
            escape_html(&report_size(estimated_bytes)),
            escape_html(&report_date(app)),
        ));
    }
    let total_size = if total > 0 {
        report_size(total)
    } else {
        text(Text::Unknown).to_owned()
    };
    let footer = escape_html(text(Text::Total))
        .replacen("%d", &format!("<b>{}</b>", rows.len()), 1)
        .replacen("%s", &escape_html(&total_size), 1);
    html.push_str(&format!(
        "</tbody></table><hr><p>{footer}</p></body></html>\n"
    ));
    std::fs::write(path, html)
}
