use crate::{wide, App};
use std::mem::{size_of, zeroed};
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Graphics::GdiPlus::{
        GdipCreateBitmapFromFile, GdipCreateHICONFromBitmap, GdipDisposeImage, GdiplusShutdown,
        GdiplusStartup, GdiplusStartupInput,
    },
    System::Com::{CoInitializeEx, CoTaskMemFree, CoUninitialize, COINIT_APARTMENTTHREADED},
    UI::{
        Shell::*,
        WindowsAndMessaging::{DestroyIcon, HICON},
    },
};

pub struct Icon(usize);

impl Icon {
    pub fn handle(&self) -> HICON {
        self.0 as HICON
    }
}

impl Drop for Icon {
    fn drop(&mut self) {
        unsafe {
            DestroyIcon(self.handle());
        }
    }
}

pub struct IconLoader {
    imaging: usize,
    com: bool,
}

impl IconLoader {
    pub fn new() -> Self {
        unsafe {
            let com = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) >= 0;
            let mut imaging = 0;
            let input = GdiplusStartupInput {
                GdiplusVersion: 1,
                ..zeroed()
            };
            GdiplusStartup(&mut imaging, &input, null_mut());
            Self { imaging, com }
        }
    }

    pub fn load(&self, app: &App) -> Option<Icon> {
        if app.package.is_empty() {
            return executable_icon(&app.icon);
        }
        self.package_logo(&app.location, &app.logo)
            .or_else(|| self.shell_icon(&app.aumid))
    }

    fn shell_icon(&self, aumid: &str) -> Option<Icon> {
        if !self.com || aumid.is_empty() {
            return None;
        }
        let name = wide(&format!(r"shell:AppsFolder\{aumid}"));
        unsafe {
            let mut id = null_mut();
            if SHParseDisplayName(name.as_ptr(), null_mut(), &mut id, 0, null_mut()) < 0
                || id.is_null()
            {
                return None;
            }
            let mut info: SHFILEINFOW = zeroed();
            let result = SHGetFileInfoW(
                id.cast(),
                0,
                &mut info,
                size_of::<SHFILEINFOW>() as u32,
                SHGFI_PIDL | SHGFI_ICON | SHGFI_SMALLICON,
            );
            CoTaskMemFree(id.cast());
            (result != 0 && !info.hIcon.is_null()).then(|| Icon(info.hIcon as usize))
        }
    }

    fn package_logo(&self, location: &str, logo: &str) -> Option<Icon> {
        if self.imaging == 0 {
            return None;
        }
        let path = logo_asset(Path::new(location), Path::new(logo))?;
        let path = wide(&path.to_string_lossy());
        unsafe {
            let mut bitmap = null_mut();
            if GdipCreateBitmapFromFile(path.as_ptr(), &mut bitmap) != 0 || bitmap.is_null() {
                return None;
            }
            let mut icon = null_mut();
            let status = GdipCreateHICONFromBitmap(bitmap, &mut icon);
            GdipDisposeImage(bitmap.cast());
            (status == 0 && !icon.is_null()).then(|| Icon(icon as usize))
        }
    }
}

impl Drop for IconLoader {
    fn drop(&mut self) {
        unsafe {
            if self.imaging != 0 {
                GdiplusShutdown(self.imaging);
            }
            if self.com {
                CoUninitialize();
            }
        }
    }
}

fn executable_icon(value: &str) -> Option<Icon> {
    let (path, index) = value
        .rsplit_once(',')
        .and_then(|(path, index)| index.trim().parse::<i32>().ok().map(|index| (path, index)))
        .unwrap_or((value, 0));
    let path = path.trim().trim_matches('"');
    if path.as_bytes().get(1) != Some(&b':') {
        return None;
    }
    let mut icon = null_mut();
    unsafe {
        ExtractIconExW(wide(path).as_ptr(), index, null_mut(), &mut icon, 1);
    }
    (!icon.is_null()).then(|| Icon(icon as usize))
}

fn logo_asset(location: &Path, logo: &Path) -> Option<PathBuf> {
    if !location.is_absolute()
        || !logo
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let path = location.join(logo);
    let stem = path.file_stem()?.to_str()?.to_ascii_lowercase();
    let extension = path.extension()?.to_str()?.to_ascii_lowercase();
    if !matches!(extension.as_str(), "png" | "ico" | "jpg" | "jpeg") {
        return None;
    }
    let direct = path.is_file().then(|| path.clone());
    let prefix = format!("{stem}.");
    let suffix = format!(".{extension}");
    let Ok(entries) = path.parent()?.read_dir() else {
        return direct;
    };
    let selected = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_ascii_lowercase();
            let qual = name.strip_prefix(&prefix)?.strip_suffix(&suffix)?;
            if qual.contains("contrast-") || !entry.file_type().ok()?.is_file() {
                return None;
            }
            let qualifier = |kind: &str| -> Option<u32> {
                let (_, rest) = qual.split_once(kind)?;
                rest.split(['_', '.']).next()?.parse().ok()
            };
            let rank = if let Some(px) = qualifier("targetsize-") {
                (0, px.abs_diff(20), !qual.contains("unplated"))
            } else if let Some(scale) = qualifier("scale-") {
                (1, scale.abs_diff(100), false)
            } else {
                return None;
            };
            Some((rank, entry.path()))
        })
        .min();
    selected.map(|(_, path)| path).or(direct)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_logo_rejects_non_asset_paths() {
        let root = Path::new(r"C:\Program Files\WindowsApps\Example_1.0");
        for logo in ["", r"..\other.png", r"C:\other.png", "file.exe"] {
            assert!(logo_asset(root, Path::new(logo)).is_none());
        }
    }
}
