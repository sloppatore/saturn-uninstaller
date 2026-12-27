use super::*;
use crate::store::Identity;

const CLASSES: &str = r"Software\Classes";
const CURRENT_VERSION: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion";
const USER_BRANCHES: &[&str] = &[
    r"Software\Classes\Extensions\ContractId",
    CURRENT_VERSION,
    r"Software\Classes\ActivatableClasses\Package",
    r"Software\Microsoft\Windows\CurrentVersion\ApplicationView",
    r"Software\Classes\Local Settings\MrtCache",
];
const MAPPINGS: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
const APP_SYNC: &str = r"Software\Microsoft\Windows\CurrentVersion\AppSync\DEH";

pub(super) fn scan(app: &App, stop: &AtomicBool) -> Vec<Trace> {
    let Some(identity) = Identity::from_app(app) else {
        return Vec::new();
    };
    let mut traces = Vec::new();
    if let Some(data) = data_folder(&identity) {
        traces.push(data);
    }
    let hkcu = hive(true);
    for branch in USER_BRANCHES {
        if stop.load(Ordering::Relaxed) {
            return traces;
        }
        if let Ok(root) = hkcu.open_subkey_with_flags(branch, KEY_READ | KEY_WOW64_64KEY) {
            collect_branch(&root, branch, true, &identity, stop, &mut traces);
        }
    }
    add_marked_keys(&hkcu, MAPPINGS, "Moniker", &identity, stop, &mut traces);
    add_marked_keys(&hkcu, APP_SYNC, "PFN", &identity, stop, &mut traces);
    add_app_classes(&hkcu, &identity, stop, &mut traces);
    if !stop.load(Ordering::Relaxed) && identity.all_users_absent().unwrap_or(false) {
        if let Ok(root) =
            hive(false).open_subkey_with_flags(CURRENT_VERSION, KEY_READ | KEY_WOW64_64KEY)
        {
            collect_branch(&root, CURRENT_VERSION, false, &identity, stop, &mut traces);
        }
    }
    traces
}

fn data_folder(identity: &Identity<'_>) -> Option<Trace> {
    let local = actions::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData)?;
    let base = local.join("Packages");
    let base_canonical = local_directory(&base)?;
    let path = base.join(identity.family);
    let canonical = local_directory(&path)?;
    if canonical.parent() != Some(base_canonical.as_path()) || !is_app_directory(&path) {
        return None;
    }
    Some(Trace::Folder {
        path,
        canonical,
        data_root: None,
        default_checked: true,
    })
}

fn open_key(root: &RegKey, path: &str) -> Option<RegKey> {
    checked_key(root, path, KEY_WOW64_64KEY).ok()
}

fn add_trace(traces: &mut Vec<Trace>, key: &RegKey, user: bool, path: String) {
    if traces.iter().any(|trace| {
        matches!(trace,Trace::Key{user:owner,path:existing,..}
        if *owner==user && existing.eq_ignore_ascii_case(&path))
    }) {
        return;
    }
    push_key_trace(traces, key, user, KEY_WOW64_64KEY, path);
}

fn collect_branch(
    root: &RegKey,
    branch: &str,
    user: bool,
    identity: &Identity<'_>,
    stop: &AtomicBool,
    traces: &mut Vec<Trace>,
) {
    let mut pending: Vec<_> = root.enum_keys().flatten().collect();
    while let Some(relative) = pending.pop() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Some(key) = open_key(root, &relative) else {
            continue;
        };
        let name = relative.rsplit('\\').next().unwrap_or(&relative);
        if identity.owns_reference(name) || identity.owns_encoded_path(name) {
            add_trace(traces, &key, user, format!(r"{branch}\{relative}"));
            continue;
        }
        pending.extend(
            key.enum_keys()
                .flatten()
                .map(|name| format!(r"{relative}\{name}")),
        );
    }
}

fn add_marked_keys(
    hive: &RegKey,
    branch: &str,
    property: &str,
    identity: &Identity<'_>,
    stop: &AtomicBool,
    traces: &mut Vec<Trace>,
) {
    let Some(root) = open_key(hive, branch) else {
        return;
    };
    for name in root.enum_keys().flatten() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Some(key) = open_key(&root, &name) else {
            continue;
        };
        if key
            .get_value::<String, _>(property)
            .is_ok_and(|value| identity.owns_reference(&value))
        {
            add_trace(traces, &key, true, format!(r"{branch}\{name}"));
        }
    }
}

fn add_app_classes(
    hive: &RegKey,
    identity: &Identity<'_>,
    stop: &AtomicBool,
    traces: &mut Vec<Trace>,
) {
    let Some(classes) = open_key(hive, CLASSES) else {
        return;
    };
    for name in classes.enum_keys().flatten() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        if !name
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("AppX"))
        {
            continue;
        }
        let Some(key) = open_key(&classes, &name) else {
            continue;
        };
        let Some(metadata) = open_key(&key, "Application") else {
            continue;
        };
        if metadata
            .get_value::<String, _>("AppUserModelID")
            .is_ok_and(|value| identity.owns_aumid(&value))
        {
            add_trace(traces, &key, true, format!(r"{CLASSES}\{name}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile fixture"]
    fn store_scan_uses_exact_package_identity_in_a_nested_registry_tree() {
        let root = hive(true)
            .open_subkey_with_flags("Software", KEY_READ | KEY_WRITE)
            .unwrap();
        let name = format!("Saturn Uninstaller-appx-{}", std::process::id());
        let (key, disposition) = root
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(disposition, REG_CREATED_NEW_KEY));
        struct Fixture<'a>(&'a RegKey, String);
        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete_subkey_all(&self.1);
            }
        }
        let _owned = Fixture(&root, name);
        let full = "Example.Test_1.2.3.4_x64__abcdefghijkl1";
        let family = "Example.Test_abcdefghijkl1";
        let app = App {
            package: full.into(),
            family: family.into(),
            ..Default::default()
        };
        let identity = Identity::from_app(&app).unwrap();
        let encoded = format!("C:%5CProgram Files%5CWindowsApps%5C{full}%5Cresources.pri");
        for path in [
            format!(r"ContractId\PackageId\{full}\Association"),
            format!(r"Views\{family}!Open"),
            format!(r"MrtCache\{encoded}"),
            format!(
                r"MrtCache\{}",
                encoded.replace(full, &format!("{full}.backup"))
            ),
            r"ContractId\PackageId\Example.Test_2.0.0.0_x64__abcdefghijkl1".into(),
            format!(r"Views\{family}Other!Open"),
        ] {
            key.create_subkey_with_options_flags(path, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
                .unwrap();
        }
        let mut traces = Vec::new();
        collect_branch(
            &key,
            "Fixture",
            true,
            &identity,
            &AtomicBool::new(false),
            &mut traces,
        );
        assert_eq!(traces.len(), 3, "{traces:?}");
        assert!(traces
            .iter()
            .any(|trace| matches!(trace, Trace::Key{path,..}
            if path==&format!(r"Fixture\ContractId\PackageId\{full}"))));
        assert!(traces
            .iter()
            .any(|trace| matches!(trace, Trace::Key{path,..}
            if path==&format!(r"Fixture\Views\{family}!Open"))));
        assert!(traces
            .iter()
            .any(|trace| matches!(trace, Trace::Key{path,..}
            if path==&format!(r"Fixture\MrtCache\{encoded}"))));
    }
}
