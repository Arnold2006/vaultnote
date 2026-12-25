using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VaultNote.Core;

/// <summary>
/// En åben boks. Alle læsninger og skrivninger sker i boksmappen.
/// Nøglen lever kun i hukommelsen og slettes ved Lock/Dispose.
/// </summary>
public sealed class VaultSession : IDisposable
{
    /// <summary>Største fil, der kan lægges ind i boksen (50 MB).</summary>
    public const long MaxPlaintextBytes = 50L * 1024 * 1024;

    public const int MinPasswordLength = 8;
    public const string MetaFileName = "vault.meta";
    public const string ObjectsDirName = "objects";

    private static readonly byte[] AadWrap = VaultCrypto.Aad("VaultNote/wrap/v1");
    private static readonly byte[] AadMeta = VaultCrypto.Aad("VaultNote/meta/v1");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private string _vaultDir;
    private string _metaPath;
    private string _metaTempPath;
    private string _objectsDir;

    // Hovednøglen ligger DPAPI-krypteret i hukommelsen (CryptProtectMemory) og dekrypteres kun kortvarigt
    // til en VirtualLock'et buffer under en operation.
    private byte[]? _protectedKey;
    private VaultHeader? _header;
    private VaultMetadata? _metadata;
    private bool _locked;

    private VaultSession(string vaultDir)
    {
        _vaultDir = vaultDir;
        _metaPath = Path.Combine(vaultDir, MetaFileName);
        _metaTempPath = Path.Combine(vaultDir, MetaFileName + ".tmp");
        _objectsDir = Path.Combine(vaultDir, ObjectsDirName);
    }

    public string VaultDirectory => _vaultDir;
    public bool IsLocked => _locked;

    /// <summary>Kun til test: den beskyttede nøglebuffer, så test kan se at den er nulstillet ved lås.</summary>
    internal byte[]? ProtectedKeyBufferForTests => _protectedKey;

    public static bool VaultExists(string vaultDir) => File.Exists(Path.Combine(vaultDir, MetaFileName));

    /// <summary>Kodeordet er UTF-8-bytes. Antallet af tegn tælles uden at lave en string.</summary>
    public static void ValidatePassword(byte[] password)
    {
        if (CountUtf8Characters(password) < MinPasswordLength)
            throw new VaultException($"The password must be at least {MinPasswordLength} characters.");
    }

    private static int CountUtf8Characters(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty) return 0;
        var count = 0;
        foreach (var b in bytes)
        {
            if ((b & 0xC0) != 0x80) count++; // ikke en fortsættelsesbyte i UTF-8
        }
        return count;
    }

    private void SetMasterKey(byte[] plainKey)
    {
        var protectedKey = MemoryProtection.ProtectInMemory(plainKey);
        if (_protectedKey is not null)
            CryptographicOperations.ZeroMemory(_protectedKey);
        _protectedKey = protectedKey;
        CryptographicOperations.ZeroMemory(plainKey);
    }

    private T WithMasterKey<T>(Func<byte[], T> action)
    {
        EnsureUnlocked();
        var plain = MemoryProtection.UnprotectInMemory(_protectedKey!);
        using var locked = new LockedBuffer(plain);
        return action(locked.Bytes);
    }

    private void WithMasterKey(Action<byte[]> action) =>
        WithMasterKey<object?>(key => { action(key); return null; });

    private static int ClampAutoLock(int seconds)
    {
        if (seconds <= 0) return 0; // slået fra
        return Math.Clamp(seconds, 10, 86400);
    }

    private static string ValidateTheme(string? theme) => (theme ?? "").Trim().ToLowerInvariant() switch
    {
        "system" => "system",
        "light" => "light",
        "dark" => "dark",
        _ => throw new VaultException("The theme is not valid."),
    };

    private static string NewEntryId() => Guid.NewGuid().ToString("N");

    private static string NewObjectId() => Convert.ToHexString(VaultCrypto.RandomBytes(16)).ToLowerInvariant();

    public static string KindFromName(string name) => Path.GetExtension(name).ToLowerInvariant() switch
    {
        ".txt" => "txt",
        ".pdf" => "pdf",
        ".jpg" or ".jpeg" or ".png" => "image",
        _ => "other",
    };

    // ---------------------------------------------------------------- opret / åbn

    /// <summary>Opretter en ny tom boks i mappen. Nøglen udledes fra password-bytes med Argon2id.</summary>
    public static VaultSession Create(string vaultDir, byte[] password, int autoLockSeconds = 300)
    {
        if (string.IsNullOrWhiteSpace(vaultDir))
            throw new VaultException("The vault folder is not set.");
        ValidatePassword(password);

        try
        {
            Directory.CreateDirectory(vaultDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new VaultException("Could not create the vault folder.", ex);
        }

        var session = new VaultSession(vaultDir);
        if (File.Exists(session._metaPath))
            throw new VaultException("A vault already exists in this folder.");

        Directory.CreateDirectory(session._objectsDir);

        var masterKey = VaultCrypto.RandomBytes(VaultCrypto.KeySize);
        var header = new VaultHeader
        {
            Salt = VaultCrypto.RandomBytes(VaultCrypto.SaltSize),
            MemoryKiB = VaultCrypto.DefaultMemoryKiB,
            Iterations = VaultCrypto.DefaultIterations,
            Parallelism = VaultCrypto.DefaultParallelism,
            MetaNonce = Array.Empty<byte>(),
            MetaCipher = Array.Empty<byte>(),
        };

        try
        {
            var derived = VaultCrypto.DeriveKey(password, header.Salt, header.MemoryKiB, header.Iterations, header.Parallelism);
            using (var kek = new LockedBuffer(derived))
            {
                var (wrapNonce, wrapped) = VaultCrypto.Encrypt(kek.Bytes, masterKey, AadWrap);
                header.WrapNonce = wrapNonce;
                header.WrappedKey = wrapped;
            }

            session.SetMasterKey(masterKey);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(masterKey);
            throw;
        }

        session._header = header;
        session._metadata = new VaultMetadata { AutoLockSeconds = ClampAutoLock(autoLockSeconds) };
        session.SaveMetadata();
        return session;
    }

    /// <summary>Låser boksen op. Kaster VaultException ved forkert kodeord eller ændrede data.</summary>
    public static VaultSession Unlock(string vaultDir, byte[] password)
    {
        var session = new VaultSession(vaultDir);
        var header = VaultHeader.Read(session._metaPath);

        var derived = VaultCrypto.DeriveKey(password, header.Salt, header.MemoryKiB, header.Iterations, header.Parallelism);
        byte[] masterKey;
        using (var kek = new LockedBuffer(derived))
        {
            try
            {
                masterKey = VaultCrypto.Decrypt(kek.Bytes, header.WrapNonce, header.WrappedKey, AadWrap);
            }
            catch (CryptographicException)
            {
                throw new VaultException("Wrong password.");
            }
        }

        if (masterKey.Length != VaultCrypto.KeySize)
        {
            CryptographicOperations.ZeroMemory(masterKey);
            throw new VaultException("The vault is damaged.");
        }

        try
        {
            session._metadata = DecryptMetadata(masterKey, header);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(masterKey);
            throw;
        }

        session.SetMasterKey(masterKey);
        session._header = header;
        return session;
    }

    private static VaultMetadata DecryptMetadata(byte[] masterKey, VaultHeader header)
    {
        byte[] json;
        try
        {
            json = VaultCrypto.Decrypt(masterKey, header.MetaNonce, header.MetaCipher, AadMeta);
        }
        catch (CryptographicException)
        {
            throw new VaultException("The vault could not be decrypted. The data may have been changed.");
        }

        try
        {
            var metadata = JsonSerializer.Deserialize<VaultMetadata>(json, JsonOptions);
            if (metadata is null || metadata.Entries is null || metadata.Version != 1)
                throw new VaultException("The vault is damaged.");
            // Ældre bokse har intet tema; de får standarden (Follow Windows).
            if (metadata.Theme is not ("system" or "light" or "dark"))
                metadata.Theme = "system";
            return metadata;
        }
        catch (JsonException ex)
        {
            throw new VaultException("The vault is damaged.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    // ---------------------------------------------------------------- metadata

    private void EnsureUnlocked()
    {
        if (_locked || _protectedKey is null || _metadata is null || _header is null)
            throw new VaultException("The vault is locked.");
    }

    private void SaveMetadata()
    {
        EnsureUnlocked();
        var json = JsonSerializer.SerializeToUtf8Bytes(_metadata!, JsonOptions);
        try
        {
            var (nonce, cipher) = WithMasterKey(key => VaultCrypto.Encrypt(key, json, AadMeta));
            _header!.MetaNonce = nonce;
            _header.MetaCipher = cipher;
            try
            {
                _header.Write(_metaTempPath, _metaPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                TryDelete(_metaTempPath);
                throw new VaultException("Could not save the vault.", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static VaultEntry Clone(VaultEntry e) => new()
    {
        Id = e.Id,
        ParentId = e.ParentId,
        Name = e.Name,
        IsFolder = e.IsFolder,
        Kind = e.Kind,
        Size = e.Size,
        ObjectId = e.ObjectId,
        Created = e.Created,
        Modified = e.Modified,
    };

    /// <summary>Alle elementer i boksen (kopier). Kræver ulåst boks.</summary>
    public IReadOnlyList<VaultEntry> GetEntries()
    {
        EnsureUnlocked();
        return _metadata!.Entries.Select(Clone).ToList();
    }

    public VaultEntry? FindEntry(string id)
    {
        EnsureUnlocked();
        var e = _metadata!.Entries.FirstOrDefault(x => x.Id == id);
        return e is null ? null : Clone(e);
    }

    public int AutoLockSeconds
    {
        get
        {
            EnsureUnlocked();
            return _metadata!.AutoLockSeconds;
        }
        set
        {
            EnsureUnlocked();
            var previous = _metadata!.AutoLockSeconds;
            _metadata.AutoLockSeconds = ClampAutoLock(value);
            try
            {
                SaveMetadata();
            }
            catch
            {
                _metadata.AutoLockSeconds = previous;
                throw;
            }
        }
    }

    /// <summary>"system", "light" eller "dark". Gemmes krypteret i boksens metadata.</summary>
    public string Theme
    {
        get
        {
            EnsureUnlocked();
            return _metadata!.Theme;
        }
        set
        {
            EnsureUnlocked();
            var next = ValidateTheme(value);
            var previous = _metadata!.Theme;
            _metadata.Theme = next;
            try
            {
                SaveMetadata();
            }
            catch
            {
                _metadata.Theme = previous;
                throw;
            }
        }
    }

    /// <summary>Ryd clipboarden 30 sekunder efter kopiering, hvis den stadig indeholder appens tekst.</summary>
    public bool ClearClipboardAfterCopy
    {
        get
        {
            EnsureUnlocked();
            return _metadata!.ClearClipboardAfterCopy;
        }
        set
        {
            EnsureUnlocked();
            if (_metadata!.ClearClipboardAfterCopy == value) return;
            _metadata.ClearClipboardAfterCopy = value;
            try
            {
                SaveMetadata();
            }
            catch
            {
                _metadata.ClearClipboardAfterCopy = !value;
                throw;
            }
        }
    }

    /// <summary>Skjul vinduerne for skærmbilleder og skærmdeling.</summary>
    public bool HideFromScreenCapture
    {
        get
        {
            EnsureUnlocked();
            return _metadata!.HideFromScreenCapture;
        }
        set
        {
            EnsureUnlocked();
            if (_metadata!.HideFromScreenCapture == value) return;
            _metadata.HideFromScreenCapture = value;
            try
            {
                SaveMetadata();
            }
            catch
            {
                _metadata.HideFromScreenCapture = !value;
                throw;
            }
        }
    }

    /// <summary>Brug kun software-rendering (ingen GPU).</summary>
    public bool SoftwareRenderingOnly
    {
        get
        {
            EnsureUnlocked();
            return _metadata!.SoftwareRenderingOnly;
        }
        set
        {
            EnsureUnlocked();
            if (_metadata!.SoftwareRenderingOnly == value) return;
            _metadata.SoftwareRenderingOnly = value;
            try
            {
                SaveMetadata();
            }
            catch
            {
                _metadata.SoftwareRenderingOnly = !value;
                throw;
            }
        }
    }

    // ---------------------------------------------------------------- hjælpere

    private static string ValidateName(string? name)
    {
        name = (name ?? string.Empty).Trim();
        if (name.Length == 0)
            throw new VaultException("The name cannot be empty.");
        if (name.Length > 100)
            throw new VaultException("The name is too long (max. 100 characters).");
        if (name is "." or "..")
            throw new VaultException("The name is not valid.");
        foreach (var c in name)
        {
            if (c < 32 || c is '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
                throw new VaultException("The name contains characters that are not allowed.");
        }
        return name;
    }

    private VaultEntry? ValidateParent(string? parentId, string? exceptEntryId = null, string? nameForDuplicateCheck = null)
    {
        VaultEntry? parent = null;
        if (parentId is not null)
        {
            parent = _metadata!.Entries.FirstOrDefault(x => x.Id == parentId);
            if (parent is null || !parent.IsFolder)
                throw new VaultException("The selected folder does not exist.");
        }

        if (nameForDuplicateCheck is not null)
        {
            var duplicate = _metadata!.Entries.Any(x =>
                x.Id != exceptEntryId &&
                x.ParentId == parentId &&
                string.Equals(x.Name, nameForDuplicateCheck, StringComparison.OrdinalIgnoreCase));
            if (duplicate)
                throw new VaultException("An item with that name already exists.");
        }
        return parent;
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Oprydning efter fejl. Intet logges.
        }
    }

    // ---------------------------------------------------------------- objekter (krypterede filer)

    private void WriteObject(byte[] key, string objectId, byte[] plaintext)
    {
        var aad = VaultCrypto.Aad("VaultNote/object/v1/" + objectId);
        var (nonce, cipher) = VaultCrypto.Encrypt(key, plaintext, aad);
        var path = Path.Combine(_objectsDir, objectId + ".bin");
        var tmp = path + ".tmp";
        try
        {
            Directory.CreateDirectory(_objectsDir);
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(nonce);
                fs.Write(cipher);
                fs.Flush(true);
            }
            File.Move(tmp, path, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(tmp);
            TryDelete(path);
            throw new VaultException("Could not write the file to the vault.", ex);
        }
    }

    private byte[] ReadObject(string objectId)
    {
        EnsureValidObjectId(objectId);
        var path = Path.Combine(_objectsDir, objectId + ".bin");
        byte[] raw;
        try
        {
            raw = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new VaultException("The file is missing from the vault or cannot be read.", ex);
        }

        if (raw.Length < VaultCrypto.NonceSize + VaultCrypto.TagSize)
            throw new VaultException("The file in the vault is damaged.");

        var nonce = new byte[VaultCrypto.NonceSize];
        var cipherAndTag = new byte[raw.Length - VaultCrypto.NonceSize];
        Buffer.BlockCopy(raw, 0, nonce, 0, VaultCrypto.NonceSize);
        Buffer.BlockCopy(raw, VaultCrypto.NonceSize, cipherAndTag, 0, cipherAndTag.Length);
        CryptographicOperations.ZeroMemory(raw);

        try
        {
            return WithMasterKey(key => VaultCrypto.Decrypt(key, nonce, cipherAndTag, VaultCrypto.Aad("VaultNote/object/v1/" + objectId)));
        }
        catch (CryptographicException ex)
        {
            throw new VaultException("The file could not be decrypted. The data may have been changed.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(cipherAndTag);
        }
    }

    private static void EnsureValidObjectId(string objectId)
    {
        if (string.IsNullOrEmpty(objectId) || objectId.Length != 32)
            throw new VaultException("The file in the vault is damaged.");
        foreach (var c in objectId)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                throw new VaultException("The file in the vault is damaged.");
        }
    }

    private void DeleteObjectFile(string? objectId)
    {
        if (objectId is null) return;
        if (objectId.Length != 32) return;
        foreach (var c in objectId)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return;
        TryDelete(Path.Combine(_objectsDir, objectId + ".bin"));
    }

    // ---------------------------------------------------------------- filer og mapper

    public VaultEntry CreateFolder(string? parentId, string name)
    {
        EnsureUnlocked();
        name = ValidateName(name);
        ValidateParent(parentId, null, name);

        var now = DateTimeOffset.UtcNow;
        var entry = new VaultEntry
        {
            Id = NewEntryId(),
            ParentId = parentId,
            Name = name,
            IsFolder = true,
            Kind = "folder",
            Created = now,
            Modified = now,
        };
        _metadata!.Entries.Add(entry);
        SaveMetadata();
        return Clone(entry);
    }

    /// <summary>Krypterer filens indhold (fra hukommelsen) og lægger den i boksen.</summary>
    public VaultEntry ImportFile(string? parentId, string fileName, byte[] data)
    {
        EnsureUnlocked();
        if (data is null)
            throw new VaultException("No data to save.");
        if (data.LongLength > MaxPlaintextBytes)
            throw new VaultException("The file is too large. The limit is 50 MB.");
        fileName = ValidateName(fileName);
        ValidateParent(parentId, null, fileName);

        var objectId = NewObjectId();
        WithMasterKey(key => WriteObject(key, objectId, data));

        var now = DateTimeOffset.UtcNow;
        var entry = new VaultEntry
        {
            Id = NewEntryId(),
            ParentId = parentId,
            Name = fileName,
            IsFolder = false,
            Kind = KindFromName(fileName),
            Size = data.LongLength,
            ObjectId = objectId,
            Created = now,
            Modified = now,
        };
        _metadata!.Entries.Add(entry);
        try
        {
            SaveMetadata();
        }
        catch
        {
            _metadata.Entries.Remove(entry);
            DeleteObjectFile(objectId);
            throw;
        }
        return Clone(entry);
    }

    /// <summary>Læser og dekrypterer en fil. Klarteksten ligger kun i den returnerede byte-array.</summary>
    public byte[] ReadFile(string entryId)
    {
        EnsureUnlocked();
        var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId);
        if (entry is null || entry.IsFolder || entry.ObjectId is null)
            throw new VaultException("The file does not exist in the vault.");
        return ReadObject(entry.ObjectId);
    }

    /// <summary>Erstatter indholdet af en fil (ny nonce, nyt objekt-id).</summary>
    public VaultEntry WriteFileContent(string entryId, byte[] data)
    {
        EnsureUnlocked();
        if (data is null)
            throw new VaultException("No data to save.");
        if (data.LongLength > MaxPlaintextBytes)
            throw new VaultException("The file is too large. The limit is 50 MB.");

        var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId);
        if (entry is null || entry.IsFolder)
            throw new VaultException("The file does not exist in the vault.");

        var newObjectId = NewObjectId();
        WithMasterKey(key => WriteObject(key, newObjectId, data));

        var oldObjectId = entry.ObjectId;
        var oldSize = entry.Size;
        var oldModified = entry.Modified;
        entry.ObjectId = newObjectId;
        entry.Size = data.LongLength;
        entry.Modified = DateTimeOffset.UtcNow;
        try
        {
            SaveMetadata();
        }
        catch
        {
            entry.ObjectId = oldObjectId;
            entry.Size = oldSize;
            entry.Modified = oldModified;
            DeleteObjectFile(newObjectId);
            throw;
        }
        DeleteObjectFile(oldObjectId);
        return Clone(entry);
    }

    public VaultEntry UpdateText(string entryId, string text)
    {
        EnsureUnlocked();
        var bytes = Encoding.UTF8.GetBytes(text ?? string.Empty);
        try
        {
            return WriteFileContent(entryId, bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>Skriver en dekrypteret kopi til en sti, som brugeren selv har valgt.</summary>
    public void ExportFile(string entryId, string destinationPath)
    {
        EnsureUnlocked();
        var data = ReadFile(entryId);
        try
        {
            FileStream? fs = null;
            try
            {
                // Skriv direkte til den sti, brugeren har valgt. Ingen midlertidig fil.
                fs = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None);
                fs.Write(data, 0, data.Length);
                fs.Flush(true);
                fs.Dispose();
                fs = null;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (fs is not null)
                {
                    try { fs.Dispose(); }
                    catch (Exception closeEx) when (closeEx is IOException or UnauthorizedAccessException) { /* bedste forsøg */ }
                    // Filen blev oprettet af os, og skrivningen fejlede. Fjern den delvise klartekst.
                    try { File.Delete(destinationPath); }
                    catch (Exception cleanupEx) when (cleanupEx is IOException or UnauthorizedAccessException) { /* bedste forsøg */ }
                }
                throw new VaultException("Could not write the export file.", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>Flytter en fil eller mappe til en anden mappe i boksen (eller til roden med null).</summary>
    public VaultEntry MoveEntry(string entryId, string? newParentId)
    {
        EnsureUnlocked();
        var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId)
            ?? throw new VaultException("The item does not exist in the vault.");
        ValidateParent(newParentId, entryId, entry.Name);

        // En mappe kan ikke flyttes ind i sig selv eller en undermappe.
        if (entry.IsFolder)
        {
            var cursor = newParentId is null ? null : _metadata.Entries.FirstOrDefault(x => x.Id == newParentId);
            while (cursor is not null)
            {
                if (cursor.Id == entry.Id)
                    throw new VaultException("A folder cannot be moved into itself or one of its subfolders.");
                cursor = cursor.ParentId is null ? null : _metadata.Entries.FirstOrDefault(x => x.Id == cursor.ParentId);
            }
        }

        if (entry.ParentId == newParentId)
            return Clone(entry);

        var oldParentId = entry.ParentId;
        var oldModified = entry.Modified;
        entry.ParentId = newParentId;
        entry.Modified = DateTimeOffset.UtcNow;
        try
        {
            SaveMetadata();
        }
        catch
        {
            entry.ParentId = oldParentId;
            entry.Modified = oldModified;
            throw;
        }
        return Clone(entry);
    }

    public VaultEntry RenameEntry(string entryId, string newName)
    {
        EnsureUnlocked();
        newName = ValidateName(newName);
        var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId)
            ?? throw new VaultException("The item does not exist in the vault.");
        ValidateParent(entry.ParentId, entryId, newName);

        if (!string.Equals(entry.Name, newName, StringComparison.Ordinal))
        {
            var oldName = entry.Name;
            var oldKind = entry.Kind;
            var oldModified = entry.Modified;
            entry.Name = newName;
            if (!entry.IsFolder)
                entry.Kind = KindFromName(newName);
            entry.Modified = DateTimeOffset.UtcNow;
            try
            {
                SaveMetadata();
            }
            catch
            {
                entry.Name = oldName;
                entry.Kind = oldKind;
                entry.Modified = oldModified;
                throw;
            }
        }
        return Clone(entry);
    }

    /// <summary>Sletter en fil eller en mappe med alt indhold.</summary>
    public void DeleteEntry(string entryId)
    {
        EnsureUnlocked();
        var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId)
            ?? throw new VaultException("The item does not exist in the vault.");

        var toRemove = new List<VaultEntry> { entry };
        if (entry.IsFolder)
        {
            var queue = new Queue<string>();
            queue.Enqueue(entry.Id);
            while (queue.Count > 0)
            {
                var pid = queue.Dequeue();
                foreach (var child in _metadata.Entries.Where(x => x.ParentId == pid).ToList())
                {
                    toRemove.Add(child);
                    if (child.IsFolder) queue.Enqueue(child.Id);
                }
            }
        }

        var removed = new List<VaultEntry>(toRemove);
        foreach (var e in toRemove)
            _metadata.Entries.Remove(e);

        try
        {
            SaveMetadata();
        }
        catch
        {
            _metadata.Entries.AddRange(removed);
            throw;
        }

        foreach (var e in removed)
            DeleteObjectFile(e.ObjectId);
    }

    // ---------------------------------------------------------------- skift nøgle

    /// <summary>
    /// Skifter kodeord og nøgle for hele boksen. En ny tilfældig hovednøgle
    /// krypterer alle filer og metadata på ny. Den gamle nøgle slettes.
    /// </summary>
    public void ChangePassword(byte[] currentPassword, byte[] newPassword)
    {
        EnsureUnlocked();
        ValidatePassword(newPassword);

        // Kontrollér det nuværende kodeord.
        byte[] check;
        var oldDerived = VaultCrypto.DeriveKey(currentPassword, _header!.Salt, _header.MemoryKiB, _header.Iterations, _header.Parallelism);
        using (var oldKek = new LockedBuffer(oldDerived))
        {
            try
            {
                check = VaultCrypto.Decrypt(oldKek.Bytes, _header.WrapNonce, _header.WrappedKey, AadWrap);
            }
            catch (CryptographicException)
            {
                throw new VaultException("The current password is wrong.");
            }
        }

        bool sameKey;
        try
        {
            sameKey = WithMasterKey(key => CryptographicOperations.FixedTimeEquals(check, key));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(check);
        }
        if (!sameKey)
            throw new VaultException("The current password is wrong.");

        var newMasterHolder = new LockedBuffer(VaultCrypto.RandomBytes(VaultCrypto.KeySize));
        try
        {
            var newMaster = newMasterHolder.Bytes;
            var newHeader = new VaultHeader
            {
                Salt = VaultCrypto.RandomBytes(VaultCrypto.SaltSize),
                MemoryKiB = VaultCrypto.DefaultMemoryKiB,
                Iterations = VaultCrypto.DefaultIterations,
                Parallelism = VaultCrypto.DefaultParallelism,
                MetaNonce = Array.Empty<byte>(),
                MetaCipher = Array.Empty<byte>(),
            };

            var derivedNew = VaultCrypto.DeriveKey(newPassword, newHeader.Salt, newHeader.MemoryKiB, newHeader.Iterations, newHeader.Parallelism);
            using (var newKek = new LockedBuffer(derivedNew))
            {
                var (wrapNonce, wrapped) = VaultCrypto.Encrypt(newKek.Bytes, newMaster, AadWrap);
                newHeader.WrapNonce = wrapNonce;
                newHeader.WrappedKey = wrapped;
            }

            var newEntries = new List<VaultEntry>();
            var newObjectIds = new List<string>();
            var oldObjectIds = new List<string>();

            try
            {
                foreach (var original in _metadata!.Entries)
                {
                    var copy = Clone(original);
                    if (!original.IsFolder && original.ObjectId is not null)
                    {
                        var plain = ReadObject(original.ObjectId);
                        var newObjectId = NewObjectId();
                        try
                        {
                            WriteObject(newMaster, newObjectId, plain);
                            newObjectIds.Add(newObjectId);
                            oldObjectIds.Add(original.ObjectId);
                            copy.ObjectId = newObjectId;
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(plain);
                        }
                    }
                    newEntries.Add(copy);
                }

                var newMetadata = new VaultMetadata
                {
                    Version = 1,
                    AutoLockSeconds = _metadata.AutoLockSeconds,
                    Theme = _metadata.Theme,
                    ClearClipboardAfterCopy = _metadata.ClearClipboardAfterCopy,
                    HideFromScreenCapture = _metadata.HideFromScreenCapture,
                    SoftwareRenderingOnly = _metadata.SoftwareRenderingOnly,
                    Entries = newEntries,
                };

                var json = JsonSerializer.SerializeToUtf8Bytes(newMetadata, JsonOptions);
                try
                {
                    var (metaNonce, metaCipher) = VaultCrypto.Encrypt(newMaster, json, AadMeta);
                    newHeader.MetaNonce = metaNonce;
                    newHeader.MetaCipher = metaCipher;
                    newHeader.Write(_metaTempPath, _metaPath);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(json);
                }

                // Nu er den nye boks gemt. Gem den nye nøgle beskyttet i hukommelsen og ryd op.
                var protectedNew = MemoryProtection.ProtectInMemory(newMaster);
                if (_protectedKey is not null)
                    CryptographicOperations.ZeroMemory(_protectedKey);
                _protectedKey = protectedNew;
                _header = newHeader;
                _metadata = newMetadata;
            }
            catch
            {
                foreach (var id in newObjectIds)
                    DeleteObjectFile(id);
                TryDelete(_metaTempPath);
                throw;
            }

            foreach (var id in oldObjectIds)
                DeleteObjectFile(id);
        }
        finally
        {
            newMasterHolder.Dispose();
        }
    }

    // ---------------------------------------------------------------- flyt boks

    /// <summary>
    /// Flytter hele boksen (stadig krypteret) til en ny mappe og rydder den gamle mappe.
    /// Målmappen skal være tom eller ikke findes. Ved fejl rulles alt tilbage.
    /// </summary>
    public void MoveVaultTo(string newVaultDir)
    {
        EnsureUnlocked();
        if (string.IsNullOrWhiteSpace(newVaultDir))
            throw new VaultException("Choose a folder for the vault.");

        string source, target;
        try
        {
            source = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_vaultDir));
            target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(newVaultDir));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw new VaultException("The vault path is not valid.", ex);
        }

        if (string.Equals(source, target, StringComparison.OrdinalIgnoreCase))
            throw new VaultException("The vault is already in that folder.");
        if (target.StartsWith(source + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new VaultException("The target folder cannot be inside the current vault folder.");
        if (source.StartsWith(target + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new VaultException("The new folder cannot contain the current vault.");

        if (File.Exists(target))
            throw new VaultException("The path points to a file, not a folder.");
        if (Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target).Any())
            throw new VaultException("The target folder is not empty. Choose an empty folder.");

        var targetObjects = Path.Combine(target, ObjectsDirName);
        var sourceObjects = _objectsDir;
        var createdTarget = !Directory.Exists(target);
        var moved = new List<(string From, string To)>();

        try
        {
            Directory.CreateDirectory(target);
            Directory.CreateDirectory(targetObjects);

            // Flyt objekterne først og metadataen til sidst, så en afbrudt flytning ikke ser ud som en gyldig boks.
            if (Directory.Exists(sourceObjects))
            {
                foreach (var file in Directory.GetFiles(sourceObjects))
                {
                    var name = Path.GetFileName(file);
                    if (name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
                    var dest = Path.Combine(targetObjects, name);
                    File.Move(file, dest);
                    moved.Add((file, dest));
                }
            }

            foreach (var file in Directory.GetFiles(source))
            {
                var name = Path.GetFileName(file);
                if (name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) continue;
                var dest = Path.Combine(target, name);
                File.Move(file, dest);
                moved.Add((file, dest));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            for (var i = moved.Count - 1; i >= 0; i--)
            {
                try { File.Move(moved[i].To, moved[i].From); }
                catch (Exception rollbackEx) when (rollbackEx is IOException or UnauthorizedAccessException) { /* bedste forsøg */ }
            }
            if (Directory.Exists(targetObjects) && !Directory.EnumerateFileSystemEntries(targetObjects).Any())
                TryDeleteDirectory(targetObjects);
            if (createdTarget && Directory.Exists(target) && !Directory.EnumerateFileSystemEntries(target).Any())
                TryDeleteDirectory(target);
            throw new VaultException("Could not move the vault. Nothing was changed.", ex);
        }

        // Opdatér stierne i den åbne session.
        _vaultDir = target;
        _metaPath = Path.Combine(target, MetaFileName);
        _metaTempPath = _metaPath + ".tmp";
        _objectsDir = targetObjects;

        // Ryd den gamle mappe: først rester af .tmp-filer, derefter tomme mapper.
        TryCleanupOldVault(source);
    }

    private static void TryCleanupOldVault(string oldDir)
    {
        var oldObjects = Path.Combine(oldDir, ObjectsDirName);
        foreach (var dir in new[] { oldObjects, oldDir })
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (var tmp in Directory.GetFiles(dir, "*.tmp", SearchOption.TopDirectoryOnly))
                    File.Delete(tmp);
                if (!Directory.EnumerateFileSystemEntries(dir).Any())
                    Directory.Delete(dir, false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Oprydning efter flytning. Boksen ligger nu på den nye sti.
            }
        }
    }

    private static void TryDeleteDirectory(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Oprydning efter fejl.
        }
    }

    // ---------------------------------------------------------------- lås

    /// <summary>Sletter nøgle og klartekst fra hukommelsen og låser boksen.</summary>
    public void Lock()
    {
        if (_locked) return;
        _locked = true;

        if (_protectedKey is not null)
        {
            CryptographicOperations.ZeroMemory(_protectedKey);
            _protectedKey = null;
        }
        if (_metadata is not null)
        {
            foreach (var e in _metadata.Entries)
            {
                e.Name = string.Empty;
                e.ObjectId = null;
            }
            _metadata.Entries.Clear();
            _metadata = null;
        }
        _header = null;
    }

    public void Dispose() => Lock();
}
