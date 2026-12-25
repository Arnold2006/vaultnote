# VaultNote

VaultNote is a private, encrypted space for your notes and documents on Windows 11. It keeps text files, PDF files and images (jpg and png) inside one folder, the vault folder. All file contents, file names and folder names are encrypted with AES-256, and the key is derived from your password with Argon2id. The key is never saved to disk, and it is cleared from memory when the vault locks. The app works only inside the vault folder. It does not use the network, it writes no logs, and it does not read or write anything outside the vault folder, except the files you choose to import or export yourself.

## What it does

- Create a vault with one encryption key, unlock it, and lock it again. Auto-lock after a chosen time of inactivity.
- Folders and files in a tree: create folders, create new empty .txt documents, import files and folders (file dialog or drag and drop from Explorer), rename, delete, move by drag and drop.
- Built-in viewers, all in memory: text editor (Ctrl+S to save), image viewer and PDF viewer with zoom (Ctrl + mouse wheel, buttons, fit width, 100 %, fit page).
- Export a decrypted copy with a save dialog, or drag a file from the vault to Explorer.
- Change the encryption key (the whole vault is re-encrypted with a new key) and move the vault folder to a new location.
- Theme: Light, Dark or Follow Windows (default). Choose it in Settings or in the Theme menu. The choice applies to the whole app, including the lock screen and dialogs.
- Security options in Settings (all on by default): clear the clipboard 30 seconds after copying, hide the window from screen capture, and use software rendering only.
- Files up to 50 MB. Larger files are rejected with a clear message.
- English user interface and English installer.

## Security model (short)

- **Encryption:** AES-256-GCM per file, 12-byte random nonce from the OS CSPRNG for every encryption, 16-byte authentication tag checked on every read. Metadata (names, folders, sizes, settings) is one encrypted blob. Each object is bound to its random 16-byte identifier through associated data, so files cannot be swapped, truncated or changed without detection.
- **Keys and passwords:** a random 32-byte master key protects the vault. The master key is wrapped by a key derived from the password with Argon2id (64 MiB memory, 3 iterations, 2 lanes, 16-byte random salt per vault). The password and keys are never written to disk and never logged. Passwords are read from the password boxes as bytes without creating a string, and are zeroed straight after use. The master key is never kept in clear text in memory: it is encrypted in memory with `CryptProtectMemory` (DPAPI with a per-boot key) and is decrypted only for the moment an operation needs it, in a buffer locked with `VirtualLock` and zeroed immediately afterwards. Everything is zeroed and released on lock and close.
- **On disk:** the vault folder contains only `vault.meta` and `objects/<random>.bin`. No names, no metadata, no plaintext.
- **Memory protection:** the master key and temporary key buffers are encrypted in memory and locked with `VirtualLock` while in use. If Windows refuses `VirtualLock` (it has a limit per process), the app continues without the lock; the in-memory encryption and zeroing still apply.
- **Crash dumps:** at startup the app asks Windows Error Reporting to exclude `VaultNote.exe` for the current user (`WerAddExcludedApplication`, HKCU), so WER does not make minidumps with app memory. An administrator can still enable LocalDumps machine-wide; the app cannot prevent that.
- **Clipboard:** text copied from the editor is written with `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` and `CanUploadToCloudClipboard = 0`, so the text does not enter the Win+V history or cloud clipboard sync. With "Clear clipboard after copy" (default on, 30 seconds), the app empties the clipboard after 30 seconds, but only if the clipboard still holds the copied text.
- **Screen capture:** all windows (main window, lock screen, viewers and dialogs) call `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`, so they are left out of screenshots, screen sharing and taskbar previews. Older Windows falls back to `WDA_MONITOR`. The option "Hide window from screen capture" is on by default; the lock screen is always hidden.
- **Software rendering:** with "Software rendering only" (default on) the app sets `RenderOptions.ProcessRenderMode = RenderMode.SoftwareOnly`, so text and images are not sent to the GPU. Turn it off if drawing is very slow.
- **Window title:** always just "VaultNote". File names never appear in the title bar, taskbar or Alt+Tab.
- **Closed room:** no network code, no logging and no temp files. The app writes only to the vault folder, to `%LOCALAPPDATA%\VaultNote\vaultpath.txt` (the vault path, when the vault is moved), to `%LOCALAPPDATA%\VaultNote\theme.txt` (only the word `system`, `light` or `dark`, so the lock screen has the same theme before the vault is unlocked) and to export files you choose yourself. It reads the Windows app theme from `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, asks Windows Error Reporting to exclude `VaultNote.exe` in HKCU, and writes no other registry values. The app runs as `asInvoker` (no administrator rights).
- **Limits:** WPF text in the editor and decoded images are managed objects that cannot be wiped. A process with the same user rights or administrator rights can read the app's memory while the vault is open, and an administrator can turn on Windows LocalDumps. Hibernation writes all of memory to disk. Use full-disk encryption and turn hibernation off (see below). The full list of findings, fixes and accepted risks is in [AUDIT.md](AUDIT.md).

## What you should do

- Use full-disk encryption: BitLocker (Windows Pro) or VeraCrypt, so the vault and any leftovers in the pagefile or hibernation file are protected when the PC is off or stolen.
- Turn off hibernation if you do not need it: run `powercfg /h off` in a terminal as administrator, so memory is not written to `hiberfil.sys`. Hibernation writes all of memory, including open documents, to disk.
- Lock the vault when you leave the PC, and use a long password you do not use elsewhere.

## Requirements

- Windows 11 (x64), build 19041 or later.
- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0).
- WiX v5 as a local dotnet tool. It is pinned in `.config/dotnet-tools.json` and restored automatically by `build.ps1` (`dotnet tool restore`).

## Build

From the project root:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

The script restores the WiX tool, runs the unit tests (`tests\VaultNote.Core.Tests`), publishes the app as a self-contained win-x64 build, builds the MSI installer with WiX and copies it to `dist\VaultNoteSetup.msi`. Use `-SkipTests` to skip the tests.

## Install

Run `dist\VaultNoteSetup.msi`. The installer is per-machine x64 and asks for the program folder and the vault folder (default `Documents\VaultNote`). It creates a Start Menu shortcut, a desktop shortcut and an entry in Add or Remove Programs. Uninstall removes the app, shortcuts and registry values; the vault folder is only removed if it is empty, so encrypted data is never deleted by the installer.

The app is not code-signed, so Windows SmartScreen may show a warning the first time the MSI or the exe is opened.

## Tests

```powershell
dotnet test tests\VaultNote.Core.Tests
```

The tests cover encryption round trips, absence of plaintext in the vault folder, nonce handling, tamper and swap detection, the 50 MB limit, export, rename, move, re-key, auto-lock, key zeroing on lock, in-memory protection (`CryptProtectMemory`), the security settings, and the clipboard exclusion formats.

## Repository layout

- `src/VaultNote.Core` - crypto, vault format and vault logic (`VaultCrypto`, `VaultFormat`, `VaultSession`).
- `src/VaultNote.App` - WPF application (views, drag and drop, settings, About).
- `src/VaultNote.Installer` - WiX v5 MSI definition (`Product.wxs`).
- `tests/VaultNote.Core.Tests` - xUnit tests.
- `tools` - helper scripts: `make-icon.ps1` regenerates `src/VaultNote.App/Assets/vaultnote.ico` from `assets/vaultnote-icon.jpg`; `smoke-app.ps1` and `verify-installer.ps1` are manual checks.
- `assets/vaultnote-icon.jpg` - icon source image. The generated `.ico` is committed so the build works without running the script.
- `AUDIT.md` - security audit report with findings, fixes and accepted risks.
