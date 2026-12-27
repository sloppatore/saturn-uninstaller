use super::*;
use std::{
    ffi::OsString,
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::{
    Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
    System::{
        Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED},
        Threading::{
            GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
        },
    },
};

const ELEVATED_START: &str = "--elevated-start";

fn process_is_elevated() -> io::Result<bool> {
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut elevation: TOKEN_ELEVATION = zeroed();
        let mut written = 0;
        let read = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut written,
        );
        let error = (read == 0).then(io::Error::last_os_error);
        CloseHandle(token);
        match error {
            Some(error) => Err(error),
            None => Ok(elevation.TokenIsElevated != 0),
        }
    }
}

pub(crate) fn start_with_elevation(
    elevated: bool,
    was_relaunched: bool,
    request: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    if elevated {
        return Ok(true);
    }
    if was_relaunched {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows did not grant administrator permissions.",
        ));
    }
    match request() {
        Ok(()) => Ok(false),
        Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED as i32) => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn require_elevation() -> io::Result<bool> {
    start_with_elevation(
        process_is_elevated()?,
        std::env::args_os().skip(1).any(|arg| arg == ELEVATED_START),
        || {
            let exe: Vec<_> = std::env::current_exe()?
                .as_os_str()
                .encode_wide()
                .chain([0])
                .collect();
            let process = launch_elevated(&exe, &wide(ELEVATED_START))?;
            unsafe { CloseHandle(process) };
            Ok(())
        },
    )
}

pub fn open(target: &str) -> Result<(), String> {
    let code = unsafe {
        ShellExecuteW(
            null_mut(),
            null(),
            wide(target).as_ptr(),
            null(),
            null(),
            SW_SHOW,
        )
    } as isize;
    if code <= 32 {
        Err(format!("Unable to open {target} ({code})"))
    } else {
        Ok(())
    }
}
pub fn show_registry(path: &str) -> Result<(), String> {
    let (k, _) = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Applets\Regedit")
        .map_err(|e| e.to_string())?;
    k.set_value("LastKey", &format!("Computer\\{}", path))
        .map_err(|e| e.to_string())?;
    open(&format!(
        r"{}\regedit.exe",
        std::env::var("SystemRoot").unwrap()
    ))
}
pub fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    unsafe {
        let mut buffer = null_mut();
        if SHGetKnownFolderPath(id, 0, null_mut(), &mut buffer) < 0 || buffer.is_null() {
            CoTaskMemFree(buffer.cast());
            return None;
        }
        let mut len = 0;
        while *buffer.add(len) != 0 {
            len += 1;
        }
        let path = PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(buffer, len)));
        CoTaskMemFree(buffer.cast());
        (path.is_absolute() && path.to_str().and_then(|path| path.as_bytes().get(1)) == Some(&b':'))
            .then_some(path)
    }
}
pub fn browse(app: &App, id: usize) -> Result<(), String> {
    match id {
        11 => show_registry(&app.registry()),
        12 | 15 | 16 => {
            let path = if id == 16 { &app.source } else { &app.location };
            if path.is_empty() || !Path::new(path).is_dir() {
                return Err("Folder unavailable".into());
            }
            open(path)
        }
        13 if app.site.starts_with("https://") || app.site.starts_with("http://") => {
            open(&app.site)
        }
        14 => open(&format!("ms-windows-store://pdp/?PFN={}", app.family)),
        17 | 117 => {
            let text = if id == 117 { &app.publisher } else { &app.name };
            let escaped: String = text.bytes().map(|b| format!("%{b:02X}")).collect();
            open(&format!("https://www.google.com/search?q={escaped}"))
        }
        _ => Err("This action is unavailable for this program.".into()),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UninstallOutcome {
    Completed,
    StoreRemoved { family_absent: Result<bool, String> },
    WindowsRemovalRequired,
    Cancelled,
    RestartRequired,
    RestartInitiated,
}

#[derive(Debug, PartialEq, Eq)]
pub enum InstallerError {
    ExitCode(i32),
    MissingExitCode,
    Launch(String),
}

impl std::fmt::Display for InstallerError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ExitCode(code) => write!(out, "Uninstaller exited with code {code}."),
            Self::MissingExitCode => out.write_str("The uninstaller ended without an exit code."),
            Self::Launch(message) => out.write_str(message),
        }
    }
}

pub fn installer_outcome(code: Option<i32>) -> Result<UninstallOutcome, InstallerError> {
    match code {
        Some(0) => Ok(UninstallOutcome::Completed),
        Some(1602 | 1223) => Ok(UninstallOutcome::Cancelled),
        Some(3010) => Ok(UninstallOutcome::RestartRequired),
        Some(1641) => Ok(UninstallOutcome::RestartInitiated),
        Some(code) => Err(InstallerError::ExitCode(code)),
        None => Err(InstallerError::MissingExitCode),
    }
}

pub(crate) fn app_installer_outcome(
    app: &App,
    modify: bool,
    result: Result<UninstallOutcome, InstallerError>,
) -> Result<UninstallOutcome, String> {
    match result {
        Err(InstallerError::ExitCode(532))
            if !modify
                && app.key.eq_ignore_ascii_case("Microsoft Edge")
                && app.publisher.eq_ignore_ascii_case("Microsoft Corporation") =>
        {
            Ok(UninstallOutcome::WindowsRemovalRequired)
        }
        result => result.map_err(|error| error.to_string()),
    }
}
pub fn uninstall(app: &App, modify: bool) -> Result<UninstallOutcome, String> {
    if !app.package.is_empty() {
        let identity = store::Identity::from_app(app)
            .ok_or("Incomplete Store package identity. Refresh first.")?;
        identity.uninstall()?;
        return Ok(UninstallOutcome::StoreRemoved {
            family_absent: identity.can_clean(),
        });
    }
    if !app.registration_matches(modify) {
        return Err("The registration changed. Refresh first.".into());
    }
    let command = if modify { &app.modify } else { &app.command };
    let (exe, args) = split_command(command)?;
    let file = registered_executable(exe, app.wow)?;
    if !Path::new(&file).is_absolute() || !Path::new(&file).is_file() {
        return Err(format!("Uninstaller unavailable\n{file}"));
    }
    let params = installer_args(&file, args, modify);
    app_installer_outcome(
        app,
        modify,
        run_installer(&file, &params, || app.registration_matches(modify)),
    )
}

pub fn run_installer(
    file: &str,
    params: &str,
    registration_still_matches: impl FnOnce() -> bool,
) -> Result<UninstallOutcome, InstallerError> {
    let status = Command::new(file)
        .raw_arg(params)
        .status()
        .map(|status| status.code());
    finish_installer(status, || {
        if !registration_still_matches() {
            return Err(io::Error::other("The registration changed. Refresh first."));
        }
        run_elevated_installer(file, params)
    })
}

pub(crate) fn finish_installer(
    status: io::Result<Option<i32>>,
    elevate: impl FnOnce() -> io::Result<Option<i32>>,
) -> Result<UninstallOutcome, InstallerError> {
    let status = match status {
        Err(error) if error.raw_os_error() == Some(ERROR_ELEVATION_REQUIRED as i32) => elevate(),
        other => other,
    };
    match status {
        Ok(code) => installer_outcome(code),
        Err(error) if error.raw_os_error() == Some(ERROR_CANCELLED as i32) => {
            Ok(UninstallOutcome::Cancelled)
        }
        Err(error) => Err(InstallerError::Launch(error.to_string())),
    }
}

fn run_elevated_installer(file: &str, params: &str) -> io::Result<Option<i32>> {
    let process = launch_elevated(&wide(file), &wide(params))?;
    unsafe {
        let result = if WaitForSingleObject(process, INFINITE) == WAIT_OBJECT_0 {
            let mut code = 0;
            if GetExitCodeProcess(process, &mut code) != 0 {
                Ok(Some(code as i32))
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(io::Error::last_os_error())
        };
        CloseHandle(process);
        result
    }
}

fn launch_elevated(file: &[u16], params: &[u16]) -> io::Result<HANDLE> {
    let verb = wide("runas");
    unsafe {
        let com_initialized = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) >= 0;
        let mut info: SHELLEXECUTEINFOW = zeroed();
        info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = params.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        let launched = ShellExecuteExW(&mut info) != 0;
        let launch_error = (!launched).then(io::Error::last_os_error);
        if com_initialized {
            CoUninitialize();
        }
        if let Some(error) = launch_error {
            return Err(error);
        }
        if info.hProcess.is_null() {
            return Err(io::Error::other(
                "Windows did not return the elevated process.",
            ));
        }
        Ok(info.hProcess)
    }
}
pub fn registered_executable(exe: &str, wow: bool) -> Result<String, String> {
    let system_exe = match exe.to_ascii_lowercase().as_str() {
        "msiexec" | "msiexec.exe" => "msiexec.exe",
        "rundll32" | "rundll32.exe" => "rundll32.exe",
        _ => return Ok(exe.to_owned()),
    };
    let root = std::env::var("SystemRoot").map_err(|error| error.to_string())?;
    let wow_exe = format!(r"{root}\SysWOW64\{system_exe}");
    if system_exe == "rundll32.exe" && wow && Path::new(&wow_exe).is_file() {
        return Ok(wow_exe);
    }
    Ok(format!(r"{root}\System32\{system_exe}"))
}
pub fn installer_args(file: &str, args: &str, modify: bool) -> String {
    let mut params = args.to_string();
    if !modify
        && file.to_ascii_lowercase().ends_with("\\msiexec.exe")
        && args.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("/i"))
        && args
            .as_bytes()
            .get(2)
            .is_none_or(|b| b.is_ascii_whitespace() || *b == b'{' || *b == b'"')
    {
        params.replace_range(..2, "/x")
    }
    params
}
pub fn split_command(line: &str) -> Result<(&str, &str), String> {
    let s = line.trim();
    if let Some(t) = s.strip_prefix('"') {
        if let Some((exe, args)) = t.split_once('"') {
            return Ok((exe, args.trim()));
        }
    }
    if let Some(i) = s.as_bytes().windows(4).enumerate().find_map(|(i, w)| {
        (w.eq_ignore_ascii_case(b".exe")
            && s.as_bytes().get(i + 4).is_none_or(u8::is_ascii_whitespace))
        .then_some(i)
    }) {
        return Ok((&s[..i + 4], s[i + 4..].trim()));
    }
    if let Some((name, args)) = s.split_once(char::is_whitespace) {
        if name.eq_ignore_ascii_case("msiexec") || name.eq_ignore_ascii_case("rundll32") {
            return Ok((name, args.trim()));
        }
    }
    Err("No valid uninstaller found.".into())
}

pub fn candidates(app: &App) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for var in [
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        let Some(base) = std::env::var_os(var) else {
            continue;
        };
        let base = PathBuf::from(base);
        for parent in [base.clone(), base.join("Programs")] {
            let path = parent.join(&app.name);
            if app.name.len() < 3
                || app.name.contains(['\\', '/', ':'])
                || app.name.ends_with(['.', ' '])
            {
                continue;
            }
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
            ]
            .contains(&app.name.to_lowercase().as_str())
            {
                continue;
            }
            use std::os::windows::fs::MetadataExt;
            let Ok(root) = parent.canonicalize() else {
                continue;
            };
            if path.is_dir()
                && path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_attributes() & 0x400 == 0)
                && path
                    .canonicalize()
                    .ok()
                    .and_then(|p| p.parent().map(Path::to_owned))
                    == Some(root)
            {
                paths.push(path);
            }
        }
    }
    paths
}
