![Saturn Uninstaller](assets/banner.png)

# Saturn Uninstaller

A native Windows uninstaller written in Rust. Search desktop and Microsoft Store apps, export an inventory and review possible leftovers.

![Saturn Uninstaller showing Microsoft Store apps in dark mode](assets/preview.png)

## Download

Download [SaturnUninstaller.exe](https://github.com/sloppatore/saturn-uninstaller/raw/refs/heads/main/build/SaturnUninstaller.exe) for 64-bit Windows 10 and 11 and run it directly.

[GitHub Releases](https://github.com/sloppatore/saturn-uninstaller/releases) provides versioned downloads and source archives.

## Using the app

Click the magnifier, press **Ctrl+F**, or type to search. **Esc** clears and closes search, **F5** refreshes, and **Ctrl+S** exports the visible results to HTML. Click a heading to sort or drag its boundary to resize the column. The main window has a fixed size. Use **View** or **Ctrl+Tab** to switch app lists.

Rows enter in a short cascade on startup and when switching lists.

The HTML report uses the selected interface language and includes program names, sizes, installation dates, the total, the export time, and the computer name.

Saturn Uninstaller highlights entries added or changed since the previous run. It saves the selected theme, language, column widths, sorting, window position and last run time in your Windows user profile.

Saturn Uninstaller asks for Windows administrator approval when it starts so it can remove selected system-wide traces. Right-click an entry for its available actions. **Enter** asks for confirmation before starting the registered uninstaller or removing the current Windows user's Store package. Saturn Uninstaller waits for a desktop uninstaller to exit before reviewing leftovers.

If Microsoft Edge refuses command-line removal with exit code 532, Saturn Uninstaller offers to open Windows Apps settings. This result is kept separate from normal uninstaller failures. Windows may restrict the available uninstall options.

- **Remove Entry** deletes the selected uninstall registration. The program files stay on disk and the normal uninstall option may disappear.
- **Force Removal** groups matching file system and registry items in one review window. Check the entries you want to delete permanently, then choose **Finish**. If Windows blocks deletion of a selected path, Saturn Uninstaller can schedule it for the next restart and reports the number of paths queued.
- Ctrl-click or Shift-click to select multiple desktop entries for these two actions. Each removal requires confirmation.

## Build and test

On Windows with Rust stable and the MSVC build tools, run

```powershell
cargo build --release --locked
cargo test --release --locked -- --include-ignored
.\target\release\saturn-uninstaller.exe
```

The Store view uses Windows PowerShell with the Appx module to read package metadata. Saturn Uninstaller preloads that list, caches both catalogs for the session, and fills in app icons and folder sizes in the background. Store icons come from installed package assets or the Windows shell. Tests read installed app metadata and create a temporary HTML report. They do not uninstall software.

## How cleanup works

After a desktop uninstaller succeeds and its registration disappears, Saturn Uninstaller checks for matching folders, App Paths registrations, and values in Windows Installer's folder list. It scans Documents, local and roaming AppData, and ProgramData for product data. It searches the current-user and machine Software branches for matching keys and strings pointing into the installation folder, including Windows Rundll32 commands. A partial match is left unchecked for you to review. Saturn Uninstaller checks for shared installations and verifies selected paths and registry entries before deletion. If the uninstaller fails and the registration is still current, you can choose to review possible leftovers.

The three desktop registry views are scanned concurrently. The review sorts file system and registry paths for readability while keeping the removal order needed by Windows Installer. It can also offer empty matching registry keys and matching parent keys containing settings. Candidates containing another registered product are excluded. Partial candidates remain unchecked.

After removal, Saturn Uninstaller checks the reviewed files, keys and values again. Removed entries disappear from the review. Unselected items, remaining traces, and paths pending restart stay listed. Verification errors keep their entries visible. The completion message refers to the reviewed traces, rather than a guarantee that every possible application artifact was found.

Targets that have already disappeared are treated as removed. Registry keys are removed from reviewed descendants to their parent, with cancellation checked between keys and failed branches kept while sibling cleanup continues. Newly created descendants are not recursively deleted. Read-only files inside a validated cleanup directory have their attributes cleared before deletion. This implementation is not a verified 1:1 reproduction of Geek Uninstaller: COM self-unregistration and its exact locked-file retry policy are not implemented.

The review starts at the File System group and supports the mouse wheel, native scrollbars and keyboard navigation. After verification it returns to the start of the paths. Select an item to read or copy its full path in the field below the list. Dark mode applies to the list, path field and scrollbars. Interrupted removal reports the remaining reviewed items and the number of paths pending restart separately. Group counts represent removable paths, registry items and shortcuts. A folder entry includes its nested files and directories.

For MSI applications, Saturn Uninstaller can recover an entry from Windows Installer data when the standard uninstall registration is missing. It can also reconstruct a missing uninstall command from the product code. The review lists matching Installer UserData entries, per-user product and feature keys, and individual component values. Force Removal uses the installation context reported by Windows Installer. The review also checks for stale traces in contexts where the product is absent and verifies the context again before deletion. Other products' component values are kept.

After a Store app is removed, Saturn Uninstaller can review its remaining user data and package-specific registry entries, including resource cache keys containing encoded package paths. It checks that the package family is still absent before deleting anything, including bundle, resource, and optional package registrations. Machine registry entries are eligible only when Windows confirms the family is absent for all users. The Store list uses the package repository's installation date when available.

The file system review includes matching shortcuts in Desktop, Start Menu, and Quick Launch folders. Saturn Uninstaller checks the shortcut target again before removing the shortcut.

## Limits

Sizes combine registry estimates and logical file sizes from eligible installations and matching application data folders. Folder matching can use an unambiguous product name without its version suffix. A desktop installation outside the usual folders can be measured when its registered location agrees with its uninstaller or executable icon. Store sizes include the package family's local data. If a desktop location is missing, Saturn Uninstaller can infer it from an uninstaller, executable icon or unambiguous directory name. The executable search compares the product's display and internal names with ancestor folder names, including abbreviated or similar names. Dates may use registry modification times. Totals can differ from other tools. Translations cover menus, list headers and cleanup dialogs. Some runtime errors remain in English. Cleanup skips services and scheduled tasks. This build has no automatic updater or commercial edition.

## License and security

[MIT license](LICENSE) · [Security policy](SECURITY.md)
