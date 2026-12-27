use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::{
    System::{
        ApplicationInstallationAndServicing::MsiGetShortcutTargetW,
        Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, STGM_READ,
        },
    },
    UI::Shell::{
        FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_Programs, FOLDERID_PublicDesktop,
        FOLDERID_QuickLaunch, SLGP_RAWPATH,
    },
};

const SHELL_LINK: GUID = GUID::from_u128(0x00021401_0000_0000_c000_000000000046);
const LINK_W: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);

#[repr(C)]
struct Unknown {
    query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct ShellLink {
    unknown: Unknown,
    get_path: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> HRESULT,
}

#[repr(C)]
struct PersistFile {
    unknown: Unknown,
    get_class_id: unsafe extern "system" fn(*mut c_void, *mut GUID) -> HRESULT,
    is_dirty: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> HRESULT,
}

struct Interface(*mut c_void);
impl Interface {
    unsafe fn table<T>(&self) -> &T {
        &**self.0.cast::<*const T>()
    }
}
impl Drop for Interface {
    fn drop(&mut self) {
        unsafe {
            (self.table::<Unknown>().release)(self.0);
        }
    }
}

struct Apartment;
impl Apartment {
    fn initialize() -> Option<Self> {
        (unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) } >= 0).then(|| Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    File(PathBuf),
    Msi(String),
}

#[derive(Clone, Debug)]
pub struct Shortcut {
    pub path: PathBuf,
    canonical: PathBuf,
    target: Target,
}

fn local_path(path: &Path) -> bool {
    path.is_absolute() && path.to_str().and_then(|path| path.as_bytes().get(1)) == Some(&b':')
}

fn ordinary_path(path: &Path) -> Option<fs::Metadata> {
    path.symlink_metadata()
        .ok()
        .filter(|metadata| metadata.file_attributes() & 0x400 == 0)
}

fn read_target(path: &Path) -> Option<Target> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut msi_code = [0u16; 39];
    unsafe {
        if MsiGetShortcutTargetW(path.as_ptr(), msi_code.as_mut_ptr(), null_mut(), null_mut()) == 0
        {
            let end = msi_code.iter().position(|&unit| unit == 0)?;
            if end == 38 {
                return Some(Target::Msi(String::from_utf16_lossy(&msi_code[..end])));
            }
        }
        let mut link = null_mut();
        if CoCreateInstance(
            &SHELL_LINK,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &LINK_W,
            &mut link,
        ) < 0
            || link.is_null()
        {
            return None;
        }
        let link = Interface(link);
        let mut file = null_mut();
        if (link.table::<Unknown>().query)(link.0, &PERSIST_FILE, &mut file) < 0 || file.is_null() {
            return None;
        }
        let file = Interface(file);
        if (file.table::<PersistFile>().load)(file.0, path.as_ptr(), STGM_READ) < 0 {
            return None;
        }
        let mut target = vec![0u16; 32768];
        if (link.table::<ShellLink>().get_path)(
            link.0,
            target.as_mut_ptr(),
            target.len() as i32,
            null_mut(),
            SLGP_RAWPATH as u32,
        ) != 0
        {
            return None;
        }
        let end = target.iter().position(|&unit| unit == 0)?;
        if end == 0 {
            return None;
        }
        let path = String::from_utf16(&target[..end]).ok()?;
        let path = crate::catalog::expand_environment(&path).unwrap_or(path);
        let path = PathBuf::from(path);
        local_path(&path).then_some(Target::File(path))
    }
}

pub fn find(stop: &AtomicBool, matches: impl Fn(&Target) -> bool) -> Vec<Shortcut> {
    let Some(_apartment) = Apartment::initialize() else {
        return Vec::new();
    };
    let roots = [
        (&FOLDERID_Desktop, false),
        (&FOLDERID_PublicDesktop, false),
        (&FOLDERID_Programs, true),
        (&FOLDERID_CommonPrograms, true),
        (&FOLDERID_QuickLaunch, false),
    ];
    let mut shortcuts = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (folder, recurse) in roots {
        let Some(root) = crate::actions::known_folder(folder) else {
            continue;
        };
        let mut pending = vec![root];
        while let Some(dir) = pending.pop() {
            if stop.load(Ordering::Relaxed) {
                return shortcuts;
            }
            if !ordinary_path(&dir).is_some_and(|metadata| metadata.is_dir()) {
                continue;
            }
            let Ok(entries) = dir.read_dir() else {
                continue;
            };
            for entry in entries.flatten() {
                if stop.load(Ordering::Relaxed) {
                    return shortcuts;
                }
                let path = entry.path();
                let Some(metadata) = ordinary_path(&path) else {
                    continue;
                };
                if metadata.is_dir() {
                    if recurse {
                        pending.push(path);
                    }
                    continue;
                }
                if !path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
                {
                    continue;
                }
                let Some(target) = read_target(&path).filter(|target| matches(target)) else {
                    continue;
                };
                let Ok(canonical) = path.canonicalize() else {
                    continue;
                };
                if seen.insert(canonical.to_string_lossy().to_lowercase()) {
                    shortcuts.push(Shortcut {
                        path,
                        canonical,
                        target,
                    });
                }
            }
        }
    }
    shortcuts
}

impl Shortcut {
    pub fn remove(&self) -> io::Result<()> {
        let Some(_apartment) = Apartment::initialize() else {
            return Err(io::Error::other("Could not read the shortcut."));
        };
        match self.path.symlink_metadata() {
            Ok(meta) if meta.is_file() && meta.file_attributes() & 0x400 == 0 => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
            Ok(_) => return Err(io::Error::other("The shortcut changed during review.")),
        }
        if self.path.canonicalize()? != self.canonical
            || read_target(&self.path).as_ref() != Some(&self.target)
        {
            return Err(io::Error::other("The shortcut changed during review."));
        }
        fs::remove_file(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_link(link: &Path, target: &Path) {
        let output = crate::catalog::powershell(
            r#"$ErrorActionPreference='Stop'
            $shell=New-Object -ComObject WScript.Shell
            $link=$shell.CreateShortcut($env:SATURN_UNINSTALLER_TEST_LINK)
            $link.TargetPath=$env:SATURN_UNINSTALLER_TEST_TARGET
            $link.Save()"#,
        )
        .env("SATURN_UNINSTALLER_TEST_LINK", link)
        .env("SATURN_UNINSTALLER_TEST_TARGET", target)
        .output()
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn shortcut_reader_preserves_missing_targets_and_rejects_retargeting() {
        let dir =
            std::env::temp_dir().join(format!("Saturn Uninstaller-link-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let target = dir.join("old.exe");
        let path = dir.join("example.lnk");
        write_link(&path, &target);
        let _apartment = Apartment::initialize().unwrap();
        let first = read_target(&path).unwrap();
        assert!(
            matches!(&first,Target::File(actual) if actual.to_string_lossy().eq_ignore_ascii_case(&target.to_string_lossy()))
        );
        let shortcut = Shortcut {
            path: path.clone(),
            canonical: path.canonicalize().unwrap(),
            target: first,
        };
        write_link(&path, &dir.join("replacement.exe"));
        assert!(shortcut.remove().is_err());
        assert!(path.exists());
        write_link(&path, &target);
        shortcut.remove().unwrap();
        assert!(!path.exists());
        fs::remove_dir(&dir).unwrap();
    }
}
