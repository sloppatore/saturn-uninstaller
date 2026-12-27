![SlopCleaner](assets/banner.png)

# SlopCleaner

A native Windows uninstaller written in Rust. Search desktop and Microsoft Store apps, export an inventory and review possible leftovers.

![SlopCleaner showing Microsoft Store apps in dark mode](assets/preview.png)

## Download

Download [SlopCleaner.exe](https://github.com/sloppatore/slopcleaner/raw/refs/heads/main/build/SlopCleaner.exe) for 64-bit Windows 10 and 11 and run it directly.

[GitHub Releases](https://github.com/sloppatore/slopcleaner/releases) provides versioned downloads and source archives.

## Using the app

Click the magnifier, press **Ctrl+F**, or type to search. **Esc** clears and closes search, **F5** refreshes, and **Ctrl+S** exports the visible results to HTML. Click a heading to sort or drag its boundary to resize the column. The main window has a fixed size. Use **View** or **Ctrl+Tab** to switch app lists.

Rows enter in a short cascade on startup and when switching lists.

The HTML report uses the selected interface language and includes program names, sizes, installation dates, the total, the export time, and the computer name.

SlopCleaner highlights entries added or changed since the previous run. It saves the selected theme, language, column widths, sorting, window position and last run time in your Windows user profile.

SlopCleaner asks for Windows administrator approval when it starts so it can remove selected system-wide traces. Right-click an entry for its available actions. **Enter** asks for confirmation before starting the registered uninstaller or removing the current Windows user's Store package. SlopCleaner waits for a desktop uninstaller to exit before reviewing leftovers.

- **Remove Entry** deletes the selected uninstall registration. The program files stay on disk and the normal uninstall option may disappear.
- **Force Removal** groups matching file system and registry items in one review window. Check the entries you want to delete permanently, then choose **Finish**. If Windows blocks deletion of a selected path, SlopCleaner can schedule it for the next restart and reports the number of paths queued.
- Ctrl-click or Shift-click to select multiple desktop entries for these two actions. Each removal requires confirmation.

## Build and test

On Windows with Rust stable and the MSVC build tools, run

```powershell
cargo build --release --locked
cargo test --release --locked -- --include-ignored
.\target\release\slopcleaner.exe
```

The Store view uses Windows PowerShell with the Appx module to read package metadata. SlopCleaner preloads that list, caches both catalogs for the session, and fills in app icons and folder sizes in the background. Store icons come from installed package assets or the Windows shell. Tests read installed app metadata and create a temporary HTML report. They do not uninstall software.

## How cleanup works

After a desktop uninstaller succeeds and its registration disappears, SlopCleaner checks for matching folders, App Paths registrations, and values in Windows Installer's folder list. It scans the current-user and machine Software branches for keys matching the display name or the internal uninstall entry name. It also looks for strings pointing into the app's installation folder, including commands that load an app DLL through Windows Rundll32. Inferred installation folders enter the review when the product name agrees and a registered executable can confirm the path. An exact product subfolder in Documents may appear in the review when the installation location can be verified. Shared Windows branches and multi-path values are excluded from this search. If the uninstaller fails and the registration is still current, you can choose to review possible leftovers. SlopCleaner checks for other registered apps in the same folder and verifies selected registry values, keys, and their subkeys before deletion.

For MSI applications with a product code, SlopCleaner can recover a missing uninstall command from the product code. The review lists Windows Installer registrations and individual shared component values for that product. Traces in another installation context are eligible only when SlopCleaner can verify that the product is absent there. It repeats that check before deletion. Other products' values are kept.

After a Store app is removed, SlopCleaner can review its remaining user data and package-specific registry entries, including resource cache keys containing encoded package paths. It checks that the package family is still absent before deleting anything, including bundle, resource, and optional package registrations. Machine registry entries are eligible only when Windows confirms the family is absent for all users. The Store list uses the package repository's installation date when available.

The file system review includes matching shortcuts in Desktop, Start Menu, and Quick Launch folders. SlopCleaner checks the shortcut target again before removing the shortcut.

## Limits

Sizes combine registry estimates and logical file sizes from eligible installations and matching application data folders. Folder matching can use an unambiguous product name without its version suffix. A desktop installation outside the usual folders can be measured when its registered location agrees with its uninstaller or executable icon. Store sizes include the package family's local data. If a desktop location is missing, SlopCleaner can infer it from an uninstaller, executable icon or unambiguous directory name. Dates may use registry modification times. Totals can differ from other tools. Translations cover menus, list headers and cleanup dialogs. Some runtime errors remain in English. Cleanup skips services and scheduled tasks. This build has no automatic updater or commercial edition.

## License and security

[MIT license](LICENSE) · [Security policy](SECURITY.md)
