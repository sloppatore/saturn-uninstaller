use crate::{catalog, App};
use std::{io, process::Output, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
    Storage::Packaging::Appx::{
        FindPackagesByPackageFamily, PACKAGE_FILTER_BUNDLE, PACKAGE_FILTER_DIRECT,
        PACKAGE_FILTER_HEAD, PACKAGE_FILTER_OPTIONAL, PACKAGE_FILTER_RESOURCE,
    },
};

const REMOVE_PACKAGE: &str = r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Selected-Package {
    Get-AppxPackage -Name $env:SLOP_APPX_NAME -PackageTypeFilter Main |
        Where-Object {
            $_.PackageFullName -eq $env:SLOP_APPX_FULL -and $_.PackageFamilyName -eq $env:SLOP_APPX_FAMILY
        } | Select-Object -First 1
}
$target = Selected-Package
if (!$target) { throw 'The package changed. Refresh first.' }
if ($target.NonRemovable -or $target.IsFramework) { throw 'Windows reports that this package cannot be removed.' }
Remove-AppxPackage -Package $target.PackageFullName
if (Selected-Package) { throw 'Windows still reports the package as installed.' }
"#;

#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub name: &'a str,
    pub full: &'a str,
    pub family: &'a str,
}

impl<'a> Identity<'a> {
    pub fn from_app(app: &'a App) -> Option<Self> {
        Self::new(&app.package, &app.family)
    }

    fn new(full: &'a str, family: &'a str) -> Option<Self> {
        let parts: Vec<_> = full.split('_').collect();
        let [name, version, architecture, resource, publisher] = parts.as_slice() else {
            return None;
        };
        let valid_name = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
        };
        if !(3..=50).contains(&name.len())
            || !valid_name(name)
            || !matches!(
                *architecture,
                "x86" | "x64" | "arm" | "arm64" | "neutral" | "x86a64"
            )
            || !valid_name(resource)
            || publisher.len() != 13
            || !publisher.bytes().all(|byte| byte.is_ascii_alphanumeric())
            || version.split('.').count() != 4
            || !version.split('.').all(|field| {
                !field.is_empty()
                    && field.bytes().all(|b| b.is_ascii_digit())
                    && field.parse::<u16>().is_ok()
            })
            || !family.eq_ignore_ascii_case(&format!("{name}_{publisher}"))
        {
            return None;
        }
        Some(Self { name, full, family })
    }

    pub fn owns_reference(&self, value: &str) -> bool {
        let value = value.trim();
        let value = value
            .split_once(':')
            .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("PFN"))
            .map_or(value, |(_, identity)| identity);
        value.eq_ignore_ascii_case(self.full)
            || value.eq_ignore_ascii_case(self.family)
            || self.owns_aumid(value)
    }

    pub fn owns_aumid(&self, value: &str) -> bool {
        value.split_once('!').is_some_and(|(family, app)| {
            family.eq_ignore_ascii_case(self.family)
                && !app.is_empty()
                && app
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
        })
    }

    pub fn owns_encoded_path(&self, value: &str) -> bool {
        if !value.contains("%5") {
            return false;
        }
        let value = value.to_ascii_lowercase();
        let mut parts = value.split("%5c");
        let absolute = parts.next().is_some_and(
            |drive| matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic()),
        );
        if !absolute {
            return false;
        }
        let mut found = false;
        for part in parts {
            if matches!(part, "" | "." | "..") {
                return false;
            }
            found |= part.eq_ignore_ascii_case(self.full);
        }
        found
    }

    fn query(&self, script: &str) -> Result<Output, String> {
        let output = catalog::powershell(script)
            .env("SLOP_APPX_NAME", self.name)
            .env("SLOP_APPX_FULL", self.full)
            .env("SLOP_APPX_FAMILY", self.family)
            .output()
            .map_err(|error| error.to_string())?;
        if output.status.success() {
            Ok(output)
        } else {
            let error = String::from_utf8_lossy(&output.stderr);
            if error.trim().is_empty() {
                Err(format!(
                    "Windows package operation failed ({})",
                    output.status
                ))
            } else {
                Err(error.trim().to_owned())
            }
        }
    }

    pub fn uninstall(&self) -> Result<(), String> {
        self.query(REMOVE_PACKAGE).map(|_| ())
    }

    pub fn can_clean(&self) -> Result<bool, String> {
        let family = crate::wide(self.family);
        let mut count = 0;
        let mut chars = 0;
        let filters = PACKAGE_FILTER_HEAD
            | PACKAGE_FILTER_DIRECT
            | PACKAGE_FILTER_BUNDLE
            | PACKAGE_FILTER_OPTIONAL
            | PACKAGE_FILTER_RESOURCE;
        // Ask Windows for the count only. Cleanup does not need the package names.
        let status = unsafe {
            FindPackagesByPackageFamily(
                family.as_ptr(),
                filters,
                &mut count,
                null_mut(),
                &mut chars,
                null_mut(),
                null_mut(),
            )
        };
        match status {
            ERROR_SUCCESS => Ok(count == 0),
            ERROR_INSUFFICIENT_BUFFER if count > 0 => Ok(false),
            error => Err(io::Error::from_raw_os_error(error as i32).to_string()),
        }
    }

    pub fn all_users_absent(&self) -> Result<bool, String> {
        let output = self.query(
            r#"
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$remaining=@(Get-AppxPackage -AllUsers -Name $env:SLOP_APPX_NAME -PackageTypeFilter Main,Framework,Bundle,Resource,Optional |
    Where-Object { $_.PackageFamilyName -eq $env:SLOP_APPX_FAMILY })
if ($remaining.Count -eq 0) { 'absent' } else { 'registered' }
"#,
        )?;
        family_is_absent(&output.stdout)
    }
}

fn family_is_absent(stdout: &[u8]) -> Result<bool, String> {
    match std::str::from_utf8(stdout).ok().map(str::trim) {
        Some("absent") => Ok(true),
        Some("registered") => Ok(false),
        _ => Err("Could not verify the package registration.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_store_identity_and_reference_boundaries() {
        let full = "Example.Test_1.2.3.4_x64__abcdefghijkl1";
        let family = "Example.Test_abcdefghijkl1";
        let identity = Identity::new(full, family).unwrap();
        assert!(identity.owns_reference(&full.to_ascii_uppercase()));
        assert!(identity.owns_reference(&format!("PFN:{family}")));
        assert!(identity.owns_reference(&format!("{family}!App")));
        assert!(!identity.owns_reference(&format!("{family}!App\\other")));
        assert!(!identity.owns_reference(&format!("{family}Other")));
        assert!(!identity.owns_reference("Example.Test_1.2.3.5_x64__abcdefghijkl1"));
        let resource = format!("C:%5CProgram Files%5cWindowsApps%5C{full}%5Cresources.pri");
        assert!(identity.owns_encoded_path(&resource));
        assert!(!identity.owns_encoded_path(&resource.replace(full, &format!("{full}.backup"))));
        assert!(!identity.owns_encoded_path(&resource.replace(full, family)));
        assert!(!identity.owns_encoded_path(&resource.replace("C:", "relative")));
        assert!(!identity.owns_encoded_path(&format!("{resource}%5C..")));
        assert!(Identity::new(full, "Example.Other_abcdefghijkl1").is_none());
        assert!(Identity::new("../Example_1.2.3.4_x64__abcdefghijkl1", family).is_none());
        assert!(Identity::new("Example.Test_1.2.3.99999_x64__abcdefghijkl1", family).is_none());
    }
    #[test]
    fn family_probe_requires_an_explicit_answer() {
        assert_eq!(family_is_absent(b"absent\r\n"), Ok(true));
        assert_eq!(family_is_absent(b"registered\n"), Ok(false));
        assert!(family_is_absent(b"").is_err());
    }

    #[test]
    fn windows_reports_absence_for_a_missing_store_family() {
        let identity = Identity::new(
            "SaturnUninstaller.FixtureNeverInstalled_1.0.0.0_x64__abcdefghijkl1",
            "SaturnUninstaller.FixtureNeverInstalled_abcdefghijkl1",
        )
        .unwrap();
        assert!(identity.can_clean().unwrap());
    }

    #[test]
    fn store_removal_checks_package_identity_and_confirmation() {
        let fixture = r#"
function Get-AppxPackage {
    param([string] $Name, [string] $PackageTypeFilter)
    if ($Name -ne $env:SLOP_APPX_NAME -or $PackageTypeFilter -ne 'Main') {
        throw 'Unexpected inventory request.'
    }
    if ($script:removed -and $fixture -ne 'StillInstalled') { return }
    $full = $env:SLOP_APPX_FULL
    if ($fixture -eq 'Replaced') { $full = $full.Replace('1.0.0.0', '2.0.0.0') }
    [pscustomobject]@{
        PackageFullName = $full
        PackageFamilyName = $env:SLOP_APPX_FAMILY
        NonRemovable = $fixture -eq 'Protected'
        IsFramework = $false
    }
}
function Remove-AppxPackage {
    param([string] $Package)
    if ($Package -ne $env:SLOP_APPX_FULL -or $fixture -in 'Replaced', 'Protected') {
        throw 'Unexpected package removal.'
    }
    $script:removed = $true
}
"#;
        let identity = Identity::new(
            "SaturnUninstaller.FixtureNeverInstalled_1.0.0.0_x64__abcdefghijkl1",
            "SaturnUninstaller.FixtureNeverInstalled_abcdefghijkl1",
        )
        .unwrap();
        for (case, expected_error) in [
            ("Removed", None),
            ("Replaced", Some("The package changed.")),
            ("Protected", Some("this package cannot be removed.")),
            ("StillInstalled", Some("package as installed.")),
        ] {
            let script = format!(
                "$fixture='{case}'; $script:removed=$false\n{fixture}\n{REMOVE_PACKAGE}\n\
                 if (!$script:removed) {{ throw 'Remove-AppxPackage was not called.' }}"
            );
            let result = identity.query(&script);
            match expected_error {
                Some(message) => assert!(result.unwrap_err().contains(message)),
                None => assert!(result.is_ok(), "{result:?}"),
            }
        }
    }
}
