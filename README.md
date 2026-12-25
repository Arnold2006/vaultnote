# VaultNote

VaultNote is a private, encrypted space for your notes and documents on Windows 11. It keeps text files, PDF files and images (jpg and png) inside one folder, the vault folder. All file contents, file names and folder names are encrypted with AES-256, and the key is derived from your password with Argon2id. The key is never saved to disk, and it is cleared from memory when the vault locks. The app works only inside the vault folder. It does not use the network, it writes no logs, and it does not read or write anything outside the vault folder, except the files you choose to import or export yourself.

## What it does

- Create a vault with one encryption key, unlock it, and lock it again. Auto-lock after a chosen time of inactivity.
- Folders and files in a tree: create folders, create new empty .txt documents, import files and folders (file dialog or drag and drop from Explorer), rename, delete, move by drag and drop.
- Built-in viewers, all in memory: text editor (Ctrl+S to save), image viewer and PDF viewer with zoom (Ctrl + mouse wheel, buttons, fit width, 100 %, fit page).
- Export a decrypted copy with a save dialog, or drag a file from the vault to Explorer.
- Change the encryption key (the whole vault is re-encrypted with a new key) and move the vault folder to a new location.
- Theme: Light, Dark or Follow Windows (default). Choose it in Settings or in the Theme menu. The choice applies to the whole app, including the lock screen and dialogs.
- Files up to 50 MB. Larger files are rejected with a clear message.
- English user interface and English installer.

## Security model (short)

- **Encryption:** AES-256-GCM per file, 12-byte random nonce from the OS CSPRNG for every encryption, 16-byte authentication tag checked on every read. Metadata (names, folders, sizes, settings) is one encrypted blob. Each object is bound to its random 16-byte identifier through associated data, so files cannot be swapped, truncated or changed without detection.
- **Keys:** a random 32-byte master key protects the vault. The master key is wrapped by a key derived from the password with Argon2id (64 MiB memory, 3 iterations, 2 lanes, 16-byte random salt per vault). The password and keys are never written to disk and never logged. The master key buffer is zeroed on lock and on close.
- **On disk:** the vault folder contains only `vault.meta` and `objects/<random>.bin`. No names, no metadata, no plaintext.
- **Closed room:** no network code, no logging, no temp files, no crash dumps, no registry writes by the app. The app writes only to the vault folder, to `%LOCALAPPDATA%\VaultNote\vaultpath.txt` (the vault path, when the vault is moved), to `%LOCALAPPDATA%\VaultNote\theme.txt` (only the word `system`, `light` or `dark`, so the lock screen has the same theme before the vault is unlocked) and to export files you choose yourself. The app reads the Windows app theme from `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize` when Follow Windows is selected; it never writes to the registry. The app runs as `asInvoker` (no administrator rights).
- **Limits:** plaintext and keys can still reach the Windows pagefile or hibernation file (no `VirtualLock`; use BitLocker), and managed strings cannot be wiped. The full list of findings, fixes and accepted risks is in [AUDIT.md](AUDIT.md).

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

The tests cover encryption round trips, absence of plaintext in the vault folder, nonce handling, tamper and swap detection, the 50 MB limit, export, rename, move, re-key, auto-lock and key zeroing on lock.

## Repository layout

- `src/VaultNote.Core` - crypto, vault format and vault logic (`VaultCrypto`, `VaultFormat`, `VaultSession`).
- `src/VaultNote.App` - WPF application (views, drag and drop, settings, About).
- `src/VaultNote.Installer` - WiX v5 MSI definition (`Product.wxs`).
- `tests/VaultNote.Core.Tests` - xUnit tests.
- `tools` - helper scripts: `make-icon.ps1` regenerates `src/VaultNote.App/Assets/vaultnote.ico` from `assets/vaultnote-icon.jpg`; `smoke-app.ps1` and `verify-installer.ps1` are manual checks.
- `assets/vaultnote-icon.jpg` - icon source image. The generated `.ico` is committed so the build works without running the script.
- `AUDIT.md` - security audit report with findings, fixes and accepted risks.
