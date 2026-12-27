use super::*;
#[test]
fn catalog_cascade_staggers_rows_and_settles_without_overshoot() {
    let elapsed = Duration::from_millis(70);
    let first = catalog_row_motion(elapsed, 0);
    let next = catalog_row_motion(elapsed, 4);
    assert!(first.0 > next.0 && first.1 > next.1);
    assert_eq!(catalog_row_motion(elapsed, 10), (-14, 0.0));
    assert_eq!(catalog_row_motion(Duration::from_millis(650), 20), (0, 1.0));
}

#[test]
fn search_fits_the_top_bar_and_window_cannot_resize() {
    let toolbar_width = 560;
    let field = search_field(toolbar_width);
    assert!(field.left > 200 && field.right < toolbar_width - SEARCH_BUTTON_WIDTH);
    assert!(field.top >= 0 && field.bottom < TOOLBAR_HEIGHT);
    assert_eq!(MAIN_WINDOW_STYLE & (WS_THICKFRAME | WS_MAXIMIZEBOX), 0);
    assert!(search_bg(true) < 60);
}
#[test]
fn recently_changed_requires_an_earlier_run_and_newer_revision() {
    let app = App {
        revision: 150,
        ..Default::default()
    };
    assert!(!catalog::recently_changed(&app, 0));
    assert!(!catalog::recently_changed(&app, 150));
    assert!(!catalog::recently_changed(&app, 151));
    assert!(catalog::recently_changed(&app, 149));
}
#[test]
fn installer_completion_and_cancellation() {
    use actions::UninstallOutcome::*;
    for (code, expected) in [
        (0, Completed),
        (1602, Cancelled),
        (1223, Cancelled),
        (3010, RestartRequired),
        (1641, RestartInitiated),
    ] {
        assert_eq!(actions::installer_outcome(Some(code)), Ok(expected));
    }
    assert!(actions::installer_outcome(Some(1603)).is_err());
}

#[test]
fn installer_process_waits_and_preserves_exit_code() {
    use actions::UninstallOutcome::*;
    let exe =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
    let exe = exe.to_str().unwrap();
    let run =
        |params| actions::run_installer(exe, params, || panic!("Test must not request elevation"));
    assert_eq!(run("/d /c exit 0"), Ok(Completed));
    assert_eq!(run("/d /c exit 1602"), Ok(Cancelled));
    assert_eq!(run("/d /c exit 3010"), Ok(RestartRequired));
    assert!(run("/d /c exit 1603").is_err());
    let mut edge = App {
        key: "Microsoft Edge".into(),
        publisher: "Microsoft Corporation".into(),
        ..App::default()
    };
    assert_eq!(
        actions::app_installer_outcome(&edge, false, run("/d /c exit 532")),
        Ok(WindowsRemovalRequired)
    );
    assert!(actions::app_installer_outcome(&edge, true, run("/d /c exit 532")).is_err());
    edge.key = "Microsoft EdgeWebView".into();
    assert!(actions::app_installer_outcome(&edge, false, run("/d /c exit 532")).is_err());
}

#[test]
fn startup_prompts_once_and_exits_when_elevation_is_cancelled() {
    use std::io::{Error, ErrorKind};

    assert!(actions::start_with_elevation(true, true, || {
        panic!("An elevated process must open directly");
    })
    .unwrap());
    assert!(!actions::start_with_elevation(false, false, || Ok(())).unwrap());
    assert!(!actions::start_with_elevation(false, false, || {
        Err(Error::from_raw_os_error(ERROR_CANCELLED as i32))
    })
    .unwrap());
    let error = actions::start_with_elevation(false, true, || {
        panic!("A relaunch without elevation must not show a second prompt");
    })
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
}

#[test]
fn installer_retries_only_the_elevation_required_launch_error() {
    use actions::UninstallOutcome::*;
    use std::io::Error;
    let needs_admin = || Err(Error::from_raw_os_error(ERROR_ELEVATION_REQUIRED as i32));
    assert_eq!(
        actions::finish_installer(needs_admin(), || Ok(Some(3010))),
        Ok(RestartRequired)
    );
    assert_eq!(
        actions::finish_installer(needs_admin(), || Err(Error::from_raw_os_error(
            ERROR_CANCELLED as i32
        ))),
        Ok(Cancelled)
    );
    assert!(actions::finish_installer(
        Err(Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32)),
        || panic!("Access denied is not a request for elevation")
    )
    .is_err());
    assert!(
        actions::finish_installer(Ok(Some(ERROR_ELEVATION_REQUIRED as i32)), || panic!(
            "A completed process must not be launched again"
        ))
        .is_err()
    );
}

#[test]
#[ignore = "requires a writable user registry for a volatile uninstaller fixture"]
fn registered_installer_runs_modify_and_uninstall_and_rejects_stale_entries() {
    use std::{fs, path::PathBuf};
    use winreg::{enums::*, RegKey};
    let parent = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | KEY_WRITE | KEY_WOW64_64KEY,
        )
        .unwrap();
    let key_name = format!("Saturn Uninstaller-command-fixture-{}", std::process::id());
    let (registry, disposition) = parent
        .create_subkey_with_options_flags(&key_name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
        .unwrap();
    assert!(matches!(disposition, REG_CREATED_NEW_KEY));
    struct RegistryFixture<'a>(&'a RegKey, &'a str);
    impl Drop for RegistryFixture<'_> {
        fn drop(&mut self) {
            let _ = self.0.delete_subkey(self.1);
        }
    }
    let _registry = RegistryFixture(&parent, &key_name);
    let dir = std::env::temp_dir().join(&key_name);
    fs::create_dir(&dir).unwrap();
    struct Markers(PathBuf);
    impl Drop for Markers {
        fn drop(&mut self) {
            for name in ["modify.txt", "uninstall.txt"] {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _markers = Markers(dir.clone());
    let exe = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join(r"System32\cmd.exe");
    let command = |marker: &str| {
        format!(
            "\"{}\" /d /c echo done>\"{}\"",
            exe.display(),
            dir.join(marker).display()
        )
    };
    let app = App {
        user: true,
        key: key_name.clone(),
        name: "Saturn Uninstaller installer test fixture".into(),
        command: command("uninstall.txt"),
        modify: command("modify.txt"),
        ..Default::default()
    };
    registry.set_value("DisplayName", &app.name).unwrap();
    registry.set_value("UninstallString", &app.command).unwrap();
    registry.set_value("ModifyPath", &app.modify).unwrap();
    assert_eq!(
        actions::uninstall(&app, true),
        Ok(actions::UninstallOutcome::Completed)
    );
    assert!(dir.join("modify.txt").is_file());
    assert!(!dir.join("uninstall.txt").exists());
    registry
        .set_value("UninstallString", &"invalid fixture command")
        .unwrap();
    assert!(actions::uninstall(&app, false)
        .unwrap_err()
        .contains("registration changed"));
    assert!(!dir.join("uninstall.txt").exists());
    registry.set_value("UninstallString", &app.command).unwrap();
    assert_eq!(
        actions::uninstall(&app, false),
        Ok(actions::UninstallOutcome::Completed)
    );
    assert!(dir.join("uninstall.txt").is_file());
    // Remove only the uniquely named registry test entry created above.
    drop(registry);
    app.remove_entry().unwrap();
    assert!(!app.current());
}

#[test]
fn registered_path_expansion() {
    let system = std::env::var("SystemRoot").unwrap();
    let command = r#""%SystemRoot%\System32\msiexec.exe" /I{ABCD}"#;
    let expanded = catalog::expand_environment(command).unwrap();
    let (path, args) = actions::split_command(&expanded).unwrap();
    assert_eq!(
        path.to_lowercase(),
        format!(r"{}\System32\msiexec.exe", system).to_lowercase()
    );
    assert_eq!(args, "/I{ABCD}");
}
#[test]
fn desktop_menu_contract() {
    let english: Vec<_> = LANG.lines().next().unwrap().split('\t').collect();
    let labels = |group| {
        menu_items(group, false)
            .iter()
            .map(|&id| {
                if id == 0 {
                    String::from("-")
                } else {
                    english[id].replace('&', "")
                }
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        labels(4),
        [
            "Uninstall...",
            "Modify...",
            "-",
            "Force Removal",
            "Remove Entry",
            "-",
            "Registry Entry",
            "Installation Folder",
            "Browse Source...",
            "Program Website",
            "Google for"
        ]
    );
    assert_eq!(
        labels(18),
        [
            "Desktop Apps",
            "Microsoft Store Apps",
            "-",
            "Refresh",
            "Reset Columns",
            "-",
            "Color Scheme",
            "Interface Language"
        ]
    );
    assert_eq!(labels(1), ["Export to HTML...", "-", "Exit"]);
    assert_eq!(labels(28), ["About...", "Home Page"]);
}
#[test]
fn store_menu_contract() {
    assert_eq!(menu_items(4, true), [5, 0, 15, 14, 17]);
    for group in [1, 18, 28] {
        assert_eq!(menu_items(group, true), menu_items(group, false))
    }
}
#[test]
fn msi_arguments() {
    let exe = r"C:\Windows\System32\MSIEXEC.EXE";
    assert_eq!(actions::installer_args(exe, "/I{ABCD}", false), "/x{ABCD}");
    assert_eq!(actions::installer_args(exe, "/I{ABCD}", true), "/I{ABCD}");
    assert_eq!(actions::installer_args(exe, "/install", false), "/install");
    assert_eq!(actions::installer_args("custom.exe", "/I", false), "/I");
    assert_eq!(
        actions::split_command(r"C:\test.exe.dir\remove.exe /u").unwrap(),
        (r"C:\test.exe.dir\remove.exe", "/u")
    );
}
#[test]
fn registry_size_limits() {
    for (n, result) in [
        (0, 0),
        (1024, 1048576),
        (0x3fffffff, 1099511626752),
        (0x40000000, 0),
        (0x80000000, 0),
        (u32::MAX, 0),
    ] {
        assert_eq!(catalog::estimated_bytes(n), result)
    }
}
#[test]
fn fallback_path() {
    let exe = std::env::current_exe().unwrap();
    assert_eq!(
        catalog::icon_folder(&format!("\"{}\",-1", exe.display())),
        exe.parent()
    );
    assert!(catalog::icon_folder("relative.exe,0").is_none());
}
#[test]
fn commands() {
    assert_eq!(
        actions::split_command(r#""C:\My App\remove.exe" /u"#).unwrap(),
        (r"C:\My App\remove.exe", "/u")
    );
    assert_eq!(
        actions::split_command("MsiExec.exe /I{ABC}").unwrap(),
        ("MsiExec.exe", "/I{ABC}")
    );
    assert!(actions::split_command("").is_err());
    assert_eq!(
        actions::split_command("msiexec\t/I{ABC}").unwrap(),
        ("msiexec", "/I{ABC}")
    );
    assert_eq!(
        actions::split_command("rundll32 setup.dll,Uninstall").unwrap(),
        ("rundll32", "setup.dll,Uninstall")
    );
    assert!(actions::registered_executable("RUNDLL32", false)
        .unwrap()
        .ends_with(r"\System32\rundll32.exe"));
}
#[test]
fn invalid_targets() {
    for name in ["..", r"..\Windows", "Microsoft", "Programs", "C:", ""] {
        let a = App {
            name: name.into(),
            ..Default::default()
        };
        assert!(actions::candidates(&a).is_empty());
        assert!(!a.current());
    }
}
#[test]
fn formatting() {
    assert_eq!(catalog::size(1048576), "1.00 MB");
    assert_eq!(catalog::date("20260803"), "Aug 03, 2026");
    assert_eq!(catalog::date("invalid"), "invalid");
    assert!(LANG.lines().all(|l| l.split('\t').count() >= 38));
}
#[test]
fn inventory() {
    let start = std::time::Instant::now();
    let apps = catalog::desktop();
    println!("{} desktop entries in {:?}", apps.len(), start.elapsed());
    assert!(apps
        .iter()
        .all(|a| !a.name.is_empty() && !a.command.is_empty()));
}
#[test]
#[ignore]
fn desktop_totals() {
    let apps = catalog::desktop();
    let known: u64 = apps.iter().map(|app| app.size).sum();
    let measured: u64 = catalog::desktop_size_jobs(&apps)
        .iter()
        .map(|job| job.measure(&AtomicBool::new(false)).unwrap())
        .sum();
    let total = known + measured;
    println!(
        "Desktop total for {} entries = {}",
        apps.len(),
        catalog::size(total)
    );
    assert!(total >= known);
}
#[test]
#[ignore]
fn store_scan() {
    let start = std::time::Instant::now();
    let apps = catalog::store().unwrap();
    let listing_elapsed = start.elapsed();
    let loader = icons::IconLoader::new();
    let icons = apps.iter().filter(|app| loader.load(app).is_some()).count();
    println!(
        "{} Store entries in {:?}, {} with package icons",
        apps.len(),
        listing_elapsed,
        icons
    );
    assert!(apps.iter().all(|a| !a.package.is_empty()));
    for app in &apps {
        // A registered family must never reach the destructive cleanup path.
        assert!(
            !store::Identity::from_app(app).unwrap().can_clean().unwrap(),
            "Windows still registers {}",
            app.family
        );
    }
    let stop = AtomicBool::new(false);
    let total: u64 = apps
        .iter()
        .map(|app| catalog::package_bytes(app, &stop).unwrap())
        .sum();
    println!("Store size with package data = {}", catalog::size(total));
    assert!(apps.is_empty() || icons > 0);
}
#[test]
fn report() {
    let italian = locale::rows()
        .iter()
        .position(|row| row[0] == "Italiano")
        .unwrap();
    locale::select(italian);
    let path = std::env::temp_dir().join(format!(
        "saturn-uninstaller-test-{}.html",
        std::process::id()
    ));
    assert!(!path.exists());
    catalog::export(
        &path,
        &[&App {
            name: "<Test & Co>".into(),
            size: 2 * 1024 * 1024,
            date: "20261224".into(),
            publisher: "Do not include publisher".into(),
            ..Default::default()
        }],
    )
    .unwrap();
    let data = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(data.contains("&lt;Test &amp; Co&gt;"));
    assert!(data.contains(locale::word(italian, locale::Text::ProgramName as usize)));
    assert!(data.contains(concat!("Saturn Uninstaller ", env!("CARGO_PKG_VERSION"))));
    assert!(data.contains("24.12.2026"));
    assert!(data.contains("<b>1</b>"));
    assert_eq!(data.matches("<th ").count(), 3);
    assert!(!data.contains("Do not include publisher"));
    assert!(!data.contains("%s") && !data.contains("%d"));
}
