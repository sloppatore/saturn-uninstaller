use crate::locale;
use std::{io, time::SystemTime};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

const ROOT: &str = r"Software\Saturn Uninstaller";
// Read the former location until the renamed app saves its own preferences.
const LEGACY_ROOT: &str = r"Software\SlopCleaner";
pub const DEFAULT_WIDTHS: [i32; 2] = [70, 110];

#[derive(Debug, PartialEq, Eq)]
pub struct Preferences {
    pub theme: usize,
    pub language: usize,
    pub sort: usize,
    pub ascending: bool,
    pub widths: [i32; 2],
    pub position: Option<[i32; 2]>,
    pub previous_run: u64,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            theme: 24,
            language: 0,
            sort: 2,
            ascending: false,
            widths: DEFAULT_WIDTHS,
            position: None,
            previous_run: 0,
        }
    }
}

impl Preferences {
    pub fn load() -> Self {
        Self::read_from(&RegKey::predef(HKEY_CURRENT_USER), ROOT, LEGACY_ROOT)
    }

    fn read_from(root: &RegKey, current: &str, legacy: &str) -> Self {
        root.open_subkey(current)
            .or_else(|_| root.open_subkey(legacy))
            .map_or_else(|_| Self::default(), |key| Self::read(&key))
    }

    fn read(key: &RegKey) -> Self {
        let defaults = Self::default();
        let number = |name| key.get_value::<u32, _>(name).ok();
        let width = |name, min, fallback| {
            number(name)
                .filter(|width| (min..=500).contains(width))
                .map_or(fallback, |width| width as i32)
        };
        let language = key.get_value::<String, _>("InterfaceLanguage").ok();
        Self {
            theme: number("ColorScheme")
                .filter(|value| (24..=26).contains(value))
                .map_or(defaults.theme, |value| value as usize),
            language: language
                .and_then(|name| locale::rows().iter().position(|row| row[0] == name))
                .unwrap_or(defaults.language),
            sort: number("SortColumn")
                .filter(|column| *column < 3)
                .map_or(defaults.sort, |column| column as usize),
            ascending: number("SortAscending") == Some(1),
            widths: [
                width("SizeWidth", 48, DEFAULT_WIDTHS[0]),
                width("DateWidth", 64, DEFAULT_WIDTHS[1]),
            ],
            position: number("WindowX")
                .zip(number("WindowY"))
                .map(|(x, y)| [x as i32, y as i32]),
            previous_run: key.get_value("LastRunDate").unwrap_or_default(),
        }
    }

    pub fn save(&self, inventory_loaded: bool) -> io::Result<()> {
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(ROOT)?;
        let seen = inventory_loaded.then(|| {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(self.previous_run, |duration| duration.as_secs())
        });
        self.write(&key, seen)
    }

    fn write(&self, key: &RegKey, seen: Option<u64>) -> io::Result<()> {
        key.set_value("ColorScheme", &(self.theme as u32))?;
        key.set_value("InterfaceLanguage", &locale::word(self.language, 0))?;
        key.set_value("SortColumn", &(self.sort as u32))?;
        key.set_value("SortAscending", &u32::from(self.ascending))?;
        key.set_value("SizeWidth", &(self.widths[0] as u32))?;
        key.set_value("DateWidth", &(self.widths[1] as u32))?;
        if let Some([x, y]) = self.position {
            key.set_value("WindowX", &(x as u32))?;
            key.set_value("WindowY", &(y as u32))?;
        }
        if let Some(timestamp) = seen {
            key.set_value("LastRunDate", &timestamp)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::{KEY_ALL_ACCESS, REG_CREATED_NEW_KEY, REG_OPTION_VOLATILE};

    #[test]
    #[ignore = "requires a writable user registry for a volatile preference migration fixture"]
    fn renamed_app_reads_previous_preferences_and_prefers_its_new_settings() {
        let parent = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Software", KEY_ALL_ACCESS)
            .unwrap();
        let name = format!("SaturnUninstaller-migration-test-{}", std::process::id());
        let (root, result) = parent
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(result, REG_CREATED_NEW_KEY));
        struct Owned<'a>(&'a RegKey, String);
        impl Drop for Owned<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete_subkey_all(&self.1);
            }
        }
        let _owned = Owned(&parent, name);
        let old = root
            .create_subkey_with_options_flags("Old", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap()
            .0;
        let previous = Preferences {
            theme: 26,
            sort: 1,
            ascending: true,
            widths: [90, 130],
            position: Some([100, 200]),
            previous_run: 123,
            ..Preferences::default()
        };
        previous.write(&old, Some(previous.previous_run)).unwrap();
        assert_eq!(Preferences::read_from(&root, "New", "Old"), previous);
        let new = root
            .create_subkey_with_options_flags("New", REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap()
            .0;
        let current = Preferences {
            theme: 25,
            ..previous
        };
        current.write(&new, Some(current.previous_run)).unwrap();
        assert_eq!(Preferences::read_from(&root, "New", "Old"), current);
        assert_eq!(Preferences::read(&old).theme, 26);
    }

    #[test]
    #[ignore = "requires a writable Windows user registry for a volatile preference fixture"]
    fn saves_preferences_and_reads_older_or_invalid_settings() {
        let root = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags("Software", KEY_ALL_ACCESS)
            .unwrap();
        let name = format!("Saturn Uninstaller-preferences-test-{}", std::process::id());
        let (key, result) = root
            .create_subkey_with_options_flags(&name, REG_OPTION_VOLATILE, KEY_ALL_ACCESS)
            .unwrap();
        assert!(matches!(result, REG_CREATED_NEW_KEY));
        struct Fixture<'a>(&'a RegKey, &'a str);
        impl Drop for Fixture<'_> {
            fn drop(&mut self) {
                let _ = self.0.delete_subkey(self.1);
            }
        }
        let _owned = Fixture(&root, &name);
        key.set_value("LastRunDate", &100u64).unwrap();
        assert_eq!(
            Preferences::read(&key),
            Preferences {
                previous_run: 100,
                ..Preferences::default()
            }
        );
        let local = Preferences {
            theme: 26,
            language: locale::rows()
                .iter()
                .position(|row| row[0] == "Italiano")
                .unwrap(),
            sort: 1,
            ascending: true,
            widths: [92, 130],
            position: Some([-1200, 40]),
            previous_run: 100,
        };
        local.write(&key, None).unwrap();
        assert_eq!(Preferences::read(&key), local);
        key.set_value("ColorScheme", &999u32).unwrap();
        key.set_value("InterfaceLanguage", &"Unrecognized").unwrap();
        key.set_value("SizeWidth", &42000u32).unwrap();
        assert_eq!(
            Preferences::read(&key),
            Preferences {
                theme: 24,
                language: 0,
                widths: [70, 130],
                ..local
            }
        );
    }
}
