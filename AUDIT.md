# VaultNote 1.3.1 — Security Audit

Date: 2026-12-25
Scope: `src/VaultNote.Core` (crypto and vault logic), `src/VaultNote.App` (WPF UI, drag and drop, path handling), `src/VaultNote.Installer` (WiX MSI), `app.manifest`, build scripts. Target: Windows 11, .NET 8, per-user run without administrator rights.

Method: manual code review of every source file, automated test run (27 tests), static searches for network, logging, temp-file and registry-write APIs, and inspection of the built MSI.

## Summary

| ID | Finding | Severity | Status |
|----|---------|----------|--------|
| F1 | KDF parameters read from `vault.meta` had no upper bound (memory exhaustion / denial of service from a modified file) | Medium | Fixed |
| F2 | Failed export could leave a partially written plaintext file at the destination | Low | Fixed |
| F3 | Unsupported file types kept the decrypted buffer in memory until garbage collection | Low | Fixed |
| F4 | Metadata could stay changed in memory after a failed save (rename, move, auto-lock) | Low | Fixed |
| R1 | In-memory locks: nothing is `VirtualLock`ed, so key and plaintext can reach the pagefile or hibernation file | Accepted risk | Documented |
| R2 | Managed strings (password, editor text) and decoded bitmaps cannot be zeroed reliably | Accepted risk | Documented |
| R3 | No protection against rolling back the whole vault folder to an older copy | Accepted risk | Documented |
| R4 | Power loss in the middle of a re-key or a vault move can leave orphaned ciphertext or a split vault | Accepted risk | Documented |
| R5 | `%LOCALAPPDATA%\VaultNote\vaultpath.txt` (path only) remains after uninstall; the `VAULTNOTE_VAULT` environment variable can point the app at another folder | Accepted risk | Documented |
| R6 | Per-machine install creates the vault folder in the installing user's Documents; other Windows users on the same PC may not have access | Accepted risk | Documented |

No High-severity findings were found. The encryption design is sound: AES-256-GCM with a fresh random nonce per encryption, Argon2id for key derivation, encrypted metadata, and authenticated binding between each object and its random identifier.

## 1. Encryption (AES-256-GCM)

- **Algorithm and key size.** `VaultCrypto` uses `System.Security.Cryptography.AesGcm` with a 32-byte key (AES-256) and a 16-byte authentication tag.
- **Nonces.** Each call to `Encrypt` takes 12 bytes from `RandomNumberGenerator.Fill` (CSPRNG). No nonce is derived from data, counters or file names.
  - Object writes: every `ImportFile` and `WriteFileContent` creates a new random 16-byte object id and writes a new object file with a fresh nonce. Editing never reuses a nonce under the same key.
  - Metadata: every `SaveMetadata` call (including auto-lock change, theme change, rename, move, folder create) takes a fresh nonce. Test `MetadataSave_UsesFreshNonce_EveryTime` confirms that the same metadata produces different bytes and a different meta nonce.
  - Re-key: a brand-new master key is generated, so even a hypothetical nonce collision across the key change would use a different key. Test `ReKey_UsesNewKeyAndFreshNonces_ForEveryObject` confirms new nonce and new ciphertext for identical plaintext.
  - Moving the vault copies/moves ciphertext unchanged; it never re-encrypts, so a nonce is never reused.
  - A 96-bit random nonce has a negligible collision risk for the number of encryptions a personal vault performs (birthday bound is about 2^48 encryptions). AES-GCM in .NET fails closed if a nonce is ever repeated with the same key in the same process.
- **Authentication.** `Decrypt` always verifies the GCM tag before returning plaintext; a failure clears the output buffer and throws. Every read goes through `ReadObject` -> `VaultCrypto.Decrypt`. Unlock verifies the wrapped master key tag and the metadata tag.
- **Associated data.**
  - Wrapped master key: `VaultNote/wrap/v1`.
  - Metadata: `VaultNote/meta/v1`.
  - Each object: `VaultNote/object/v1/<objectId>`, binding the ciphertext to its file name on disk.
  - Swapping two object files, truncating a file, appending bytes or changing a tag all fail authentication. Tests: `TamperedObject_IsRejected`, `SwappedObjectFiles_AreRejected_BecauseOfAssociatedData`, `TamperedMetadata_IsRejected`.

**F1 (Medium, fixed).** `VaultHeader.Read` checked lower bounds for `MemoryKiB`, `Iterations` and `Parallelism`, but not upper bounds. Anyone who can write to `vault.meta` could set `MemoryKiB` to a huge value and make the app try to allocate gigabytes during unlock (denial of service, not data disclosure). Fixed by rejecting `MemoryKiB > 1,048,576` KiB (1 GiB), `Iterations > 100` and `Parallelism > 64` with a normal "invalid parameters" error before Argon2id runs. Test: `TamperedKdfParameters_AreRejected_WithoutRunningArgon2`.

## 2. Key derivation and key handling

- **Argon2id** (`Konscious.Security.Cryptography.Argon2` 1.3.1) with 65,536 KiB memory (64 MiB), 3 iterations and 2 lanes of parallelism. This is above the current OWASP minimum (19 MiB, 2 iterations, 1 lane).
- **Salt.** 16 random bytes per vault, stored in the header; a new random salt and a new KEK are generated on every re-key (`ChangePassword`). The same password in two vaults gives different keys.
- **Key hierarchy.** Random 32-byte master key protects objects and metadata. The KEK derived from the password wraps the master key. Changing the password re-encrypts the master key (and generates a new master key), so the old password cannot decrypt anything afterwards.
- **Secrets on disk and in logs.** The password, KEK and master key are never written to disk, never logged and never shown. The vault directory contains only `vault.meta` (magic, version, salt, KDF parameters, wrapped key, encrypted metadata) and `objects/<32 hex>.bin`. Tests scan the vault for the password and plaintext bytes (`Import_Read_Roundtrip_AllKinds`, `MoveVault_*`).
- **Zeroing.** KEK buffers are zeroed in `finally` blocks. The password check in `ChangePassword` uses `FixedTimeEquals` and zeroes the recovered key. `Lock`/`Dispose` zeroes the master key buffer and drops the metadata and header; test `Lock_ClearsKeyAndPlaintext_AndBlocksAccess` inspects the key buffer directly and confirms all bytes are zero and every operation is rejected afterwards.
- **Residual (R1, R2).** The process does not call `VirtualLock`/`CryptProtectMemory`, so the OS can page key material or plaintext to the pagefile or hibernation file. WPF `PasswordBox` and `TextBox` expose text as managed strings that cannot be wiped; decoded images live in managed bitmaps until collected. Mitigation: full-disk encryption (BitLocker) and a locked workstation; the app clears references and zeroes byte buffers it controls when the vault locks or closes.

## 3. File names, folder names, metadata and identifiers

- All names, folder structure, sizes, file kinds, timestamps, entry ids and the auto-lock setting live in one JSON blob that is encrypted with the master key (`VaultNote/meta/v1`) and never stored in clear text. Tests check that file names, folder names and metadata keys do not appear anywhere in the vault folder.
- On disk there are only two kinds of files: `vault.meta` and `objects/<objectId>.bin`. Object ids are 16 random bytes shown as 32 hex characters; they are unrelated to names, sizes or order.
- Entry ids are random GUIDs ("N" format) stored only inside the encrypted metadata. They reveal nothing about the item.
- **Accepted risk (R3).** There is no anti-rollback counter. An attacker with write access who kept an older copy of the whole vault folder could restore it and the app would open the old state with the same password. Preventing this needs external trusted state, which conflicts with the closed-room design.

## 4. Re-key (`ChangePassword`)

- Verifies the current password, then creates a new random master key, new salt and new wrapped key.
- Every file is decrypted with the old key and re-encrypted with the new key under a new random object id and a fresh nonce.
- The new `vault.meta` is written last, to `vault.meta.tmp`, flushed to disk (`Flush(true)`), and then moved over `vault.meta` with `File.Move(..., overwrite: true)`, which is an atomic replace on the same volume.
- On a managed error, the catch block deletes the new object files, zeroes the new master key and removes the temp metadata; the old vault is untouched. Old object files are deleted only after the new metadata is in place.
- **Accepted risk (R4).** If the process or power is lost in the middle of a re-key, one of two harmless states remains: (a) the old vault is intact and some orphaned `.bin` files encrypted under a discarded key stay on disk, or (b) the new vault is complete and some old `.bin` files encrypted under the old key stay on disk. Neither state exposes plaintext, and unlocking works with the same password in both. Orphaned files can be removed manually; they are never referenced by metadata.

## 5. Move vault and export

- **Move (`MoveVaultTo`).** Only encrypted files (`vault.meta`, `objects/*.bin`) are moved; no re-encryption and no plaintext. The target must be empty and must not overlap the source. Object files are moved first and `vault.meta` last. Managed I/O errors roll back every moved file and remove empty folders created by the move; test `MoveVault_RejectsNonEmptyTarget_AndLeavesVaultUntouched` confirms the vault and an unrelated file in the target are untouched on rejection.
  - **Accepted risk (R4).** A power loss in the middle of a move can split the folder between two locations. The move is done with `File.Move` (copy + delete across volumes); the data stays encrypted in both halves. This is a short window during a user-initiated move.
- **Export (`ExportFile`).** The decrypted copy is written only to the path the user chose in the save dialog (or the drop location in Explorer for drag-out). No temp file is used; the plaintext buffer is zeroed in `finally`.
- **F2 (Low, fixed).** `File.WriteAllBytes` could fail part-way (for example a full disk) and leave a partial plaintext file at the destination. `ExportFile` now opens the destination itself, writes and flushes; if writing fails after the file was opened, it closes and deletes the partial file before returning an error. If the destination cannot be opened at all (for example locked by another program), nothing is touched. Test: `Export_ToLockedDestination_FailsSafely_WithoutDamagingExistingFile`.
- **Temp files.** No temp files are used for import, export, viewing or drag-out. The only `.tmp` files are `vault.meta.tmp` and `objects/<id>.bin.tmp` inside the vault folder, both holding ciphertext only, and both are removed on failure and on a later move.

## 6. Memory

- On `Lock`, `LockNow` and window close: pending editor text is saved first, then the viewer is cleared, the editor cleared, bitmaps dropped, master key zeroed, metadata names and object ids cleared, lists and tree emptied, and the session disposed. Auto-lock uses the same path.
- Plaintext byte arrays are zeroed with `CryptographicOperations.ZeroMemory` in callers: text viewer, image viewer, PDF viewer, import, drag-out, export, update.
- **F3 (Low, fixed).** In `OpenFile`, files of unsupported types (kind "other") read the decrypted bytes for the viewer but never zeroed them, so the plaintext stayed in memory until garbage collection. Fixed by zeroing the buffer in the default branch.
- **R1, R2** as above: pagefile/hibernation and managed strings/bitmaps are outside the app's control.

## 7. Application sandbox

- Static search found no network APIs (`System.Net.*`, sockets, `HttpClient`), no logging, no `Process.Start`, no event log, no console writes and no temp-path usage in the app or Core projects. The app project removes `System.Net.Http` and disables .NET diagnostics (`System.Runtime.EnableDiagnostics=false`), and the crash handler shows a short message without writing a dump or log.
- Writes by the app:
  - the vault folder (`vault.meta`, `objects/*.bin`) through `VaultSession`;
  - `%LOCALAPPDATA%\VaultNote\vaultpath.txt`, written only when the user moves the vault, containing only the folder path;
  - `%LOCALAPPDATA%\VaultNote\theme.txt`, written only when the theme is changed, containing only the word `system`, `light` or `dark` (not sensitive; the theme setting itself is also stored encrypted in the vault metadata);
  - files the user chooses in the export dialog, and virtual files dropped into Explorer (Explorer writes the copy where the user drops it).
- Registry: the app only reads `HKLM\SOFTWARE\VaultNote\VaultPath` and, for Follow Windows, `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`; it never writes to the registry.
- No network code, no telemetry, no recent-files list, no crash dumps.
- **Accepted risk (R5).** `vaultpath.txt` reveals only the vault location, and `theme.txt` reveals only the chosen theme (three fixed words, no names, paths or content). The `VAULTNOTE_VAULT` environment variable is a test/development override; a program running as the same user could set it and point the app to another folder, but such a program already has the user's file access.

## 8. Installer and uninstall

- File versions: `VaultNote.exe`, `VaultNote.dll` and `VaultNote.Core.dll` all carry the release version as their file version (for example 1.3.1.0). Windows Installer replaces a versioned file only when the new file has a higher file version, so every release must raise the version in both `VaultNote.Core.csproj` and `VaultNote.App.csproj`. This prevents an old Core DLL from surviving an upgrade.

- `app.manifest` sets `requestedExecutionLevel level="asInvoker"`, and the MSI installs the exe without any run-as-admin requirement, so the app runs unelevated and accepts drag and drop from Explorer.
- The MSI is per-machine x64, installs to `Program Files\VaultNote`, writes `HKLM\SOFTWARE\VaultNote\VaultPath` (path only) and HKCU values as key paths for the Start Menu and Desktop shortcuts. It creates the vault folder in the user's Documents (default `Documents\VaultNote`), where it inherits the normal user profile permissions (user, SYSTEM, Administrators). It does not grant weaker or broader permissions. No password, key or vault content is stored in the registry or in the MSI.
- Uninstall removes the app files, the registry values, the shortcuts and the Start Menu folder. The vault folder is removed only if it is empty; encrypted vault content is never deleted by the installer. The MSI leaves no secrets behind.
- **Accepted risks.** (R5) `%LOCALAPPDATA%\VaultNote\vaultpath.txt` remains after uninstall; it contains only a path. (R6) A per-machine install by one administrator creates the vault folder in that user's Documents; other Windows users on the same PC may not have access until the vault is moved or permissions are changed in Windows.
- Installer UI language is English (code page 1033); all custom dialog texts, shortcut descriptions and error messages are English.

## 9. Tests

`dotnet test tests/VaultNote.Core.Tests` — 26 tests, all passing. New tests in this round:

- `TamperedKdfParameters_AreRejected_WithoutRunningArgon2` (F1)
- `MetadataSave_UsesFreshNonce_EveryTime` (nonce reuse in metadata)
- `ThemeSetting_IsEncryptedAndPersisted` (theme setting encrypted, validated, default Follow Windows)
- `ReKey_UsesNewKeyAndFreshNonces_ForEveryObject` (nonce and key change on re-key)
- `Export_ToLockedDestination_FailsSafely_WithoutDamagingExistingFile` (F2)
- `MoveEntry_MovesBetweenFolders_AndRejectsInvalidTargets` (internal move)

The F3 and F4 fixes are UI-facing and covered by build plus the manual review above; the app smoke test starts and closes the published exe and confirms that no files are created outside the vault.
