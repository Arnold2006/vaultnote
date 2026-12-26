using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace VaultNote.Core;

/// <summary>
/// En åben boks. Alle læsninger og skrivninger sker i boksmappen.
/// Nøglen lever kun i hukommelsen og slettes ved Lock/Dispose.
/// </summary>
public sealed class VaultSession : IDisposable
{
    /// <summary>Største fil, der kan lægges ind i boksen (50 MB).</summary>
    public const long MaxPlaintextBytes = 50L * 1024 * 1024;

    public const int MinPasswordLength = 15;
    public const int MaxPasswordLength = 1024;

    // Almindelige svage kodeord og mønstre, som afvises uanset hvor de står i kodeordet.
    private static readonly byte[][] WeakPasswordParts = new[]
    {
        "password", "passw0rd", "qwerty", "azerty", "letmein", "welcome", "iloveyou", "trustno1",
        "abc123", "123456", "654321", "111111", "000000", "012345", "abcdef", "qwertyuiop",
        "asdfgh", "zxcvbn", "vaultnote", "kodeord", "adgangskode", "hemmelig", "danmark",
        "copenhagen", "københavn", "hejhej", "changeme",
    }.Select(Encoding.UTF8.GetBytes).ToArray();

    // Almindelige svage ord, som afvises alene eller sammen med tal/tegn, men ikke som begyndelse
    // af et længere ord (for eksempel "dragonfruit" eller "administrator").
    private static readonly byte[][] WeakPasswordWords = new[]
    {
        "admin", "monkey", "dragon", "football", "baseball", "sunshine", "princess", "master", "login",
    }.Select(Encoding.UTF8.GetBytes).ToArray();
    public const string MetaFileName = "vault.meta";
    public const string ObjectsDirName = "objects";
    public const string LockFileName = "vault.lock";

    private static readonly byte[] AadWrap = VaultCrypto.Aad("VaultNote/wrap/v1");
    private static readonly byte[] AadMeta = VaultCrypto.Aad("VaultNote/meta/v1");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    // Låser alle offentlige kald på én session, så flere tråde kan bruge samme åbne boks sikkert.
    private readonly object _sync = new();
    private string _vaultDir;
    private string _metaPath;
    private string _objectsDir;
    private string _lockPath;

    // Hovednøglen ligger DPAPI-krypteret i hukommelsen (CryptProtectMemory) og dekrypteres kun kortvarigt
    // til en VirtualLock'et buffer under en operation.
    private byte[]? _protectedKey;
    private VaultHeader? _header;
    private VaultMetadata? _metadata;
    private bool _locked;
    private SafeFileHandle? _vaultDirHandle;
    private SafeFileHandle? _objectsDirHandle;
    private SafeFileHandle? _lockHandle;

    private VaultSession(string vaultDir)
    {
        _vaultDir = vaultDir;
        _metaPath = Path.Combine(vaultDir, MetaFileName);
        _objectsDir = Path.Combine(vaultDir, ObjectsDirName);
        _lockPath = Path.Combine(vaultDir, LockFileName);
    }

    public string VaultDirectory
    {
        get { lock (_sync) { return _vaultDir; } }
    }

    public bool IsLocked
    {
        get { lock (_sync) { return _locked; } }
    }

    /// <summary>Kun til test: den beskyttede nøglebuffer, så test kan se at den er nulstillet ved lås.</summary>
    internal byte[]? ProtectedKeyBufferForTests
    {
        get { lock (_sync) { return _protectedKey; } }
    }

    /// <summary>Kun til test: boksens id og generation i den krypterede metadata.</summary>
    internal string? VaultIdForTests
    {
        get { lock (_sync) { return _metadata?.VaultId; } }
    }

    internal long GenerationForTests
    {
        get { lock (_sync) { return _metadata?.Generation ?? 0; } }
    }

    public static bool VaultExists(string vaultDir) => File.Exists(Path.Combine(vaultDir, MetaFileName));

    /// <summary>
    /// Kodeordet er UTF-8-bytes. Nye kodeord skal have mindst 15 tegn, og almindelige svage
    /// kodeord og simple mønstre afvises. Bruges ved oprettelse og kodeordsskift, ikke ved
    /// oplåsning, så eksisterende bokse med kortere kodeord stadig kan åbnes.
    /// </summary>
    public static void ValidatePassword(byte[] password)
    {
        if (password is null) throw new VaultException("The password is empty.");
        var length = CountUtf8Characters(password);
        if (length < MinPasswordLength)
            throw new VaultException($"The password must be at least {MinPasswordLength} characters.");
        if (length > MaxPasswordLength)
            throw new VaultException($"The password must be at most {MaxPasswordLength} characters.");

        var codePoints = new int[length];
        try
        {
            var count = 0;
            var offset = 0;
            while (offset < password.Length)
            {
                var status = Rune.DecodeFromUtf8(password.AsSpan(offset), out var rune, out var used);
                if (status != OperationStatus.Done) throw new VaultException("The password contains characters that are not valid.");
                var cp = Rune.ToLowerInvariant(rune).Value;
                if (count >= codePoints.Length) throw new VaultException("The password contains characters that are not valid.");
                codePoints[count++] = cp;
                offset += used;
            }
            if (count != length) throw new VaultException("The password contains characters that are not valid.");
            if (IsSimplePattern(codePoints, count) || ContainsWeakWord(password))
                throw new VaultException("The password is too weak. Use a longer passphrase and avoid common words, repeated characters and simple patterns.");
        }
        finally
        {
            Array.Clear(codePoints, 0, codePoints.Length);
        }
    }

    private static bool IsSimplePattern(int[] codePoints, int length)
    {
        Span<int> seen = stackalloc int[5];
        var seenCount = 0;
        try
        {
            for (var i = 0; i < length && seenCount < 5; i++)
            {
                var cp = codePoints[i];
                var found = false;
                for (var j = 0; j < seenCount; j++)
                {
                    if (seen[j] == cp) { found = true; break; }
                }
                if (!found) seen[seenCount++] = cp;
            }
            if (seenCount < 5) return true;

            // Afvis kodeord, der er den samme korte streng gentaget (for eksempel abcabcabcabcabc).
            for (var period = 1; period <= length / 2; period++)
            {
                if (length % period != 0) continue;
                var repeats = true;
                for (var i = period; i < length; i++)
                {
                    if (codePoints[i] != codePoints[i % period]) { repeats = false; break; }
                }
                if (repeats) return true;
            }
            return false;
        }
        finally
        {
            seen.Clear();
        }
    }

    private static bool ContainsWeakWord(byte[] password)
    {
        var lower = new byte[password.Length * 2 + 4];
        var folded = new byte[lower.Length];
        try
        {
            var lowerLength = 0;
            var offset = 0;
            while (offset < password.Length)
            {
                Rune.DecodeFromUtf8(password.AsSpan(offset), out var rune, out var used);
                var written = Rune.ToLowerInvariant(rune).EncodeToUtf8(lower.AsSpan(lowerLength));
                lowerLength += written;
                offset += used;
            }

            // En foldet kopi hvor simple leet-erstatninger bliver bogstaver (P@ssw0rd -> password).
            var foldedLength = 0;
            for (var i = 0; i < lowerLength; i++)
            {
                var b = lower[i];
                if (b >= 'A' && b <= 'Z') b = (byte)(b + 32);
                folded[foldedLength++] = b switch
                {
                    (byte)'@' or (byte)'4' => (byte)'a',
                    (byte)'3' => (byte)'e',
                    (byte)'1' => (byte)'i',
                    (byte)'0' => (byte)'o',
                    (byte)'$' or (byte)'5' => (byte)'s',
                    (byte)'7' => (byte)'t',
                    (byte)'2' => (byte)'z',
                    (byte)'8' => (byte)'b',
                    (byte)'6' or (byte)'9' => (byte)'g',
                    _ => b,
                };
            }

            var raw = lower.AsSpan(0, lowerLength);
            var norm = folded.AsSpan(0, foldedLength);
            foreach (var part in WeakPasswordParts)
            {
                if (raw.IndexOf(part) >= 0 || norm.IndexOf(part) >= 0) return true;
            }
            foreach (var word in WeakPasswordWords)
            {
                if (ContainsWeakWordAtBoundary(raw, word) || ContainsWeakWordAtBoundary(norm, word)) return true;
            }
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(lower);
            CryptographicOperations.ZeroMemory(folded);
        }
    }

    private static bool ContainsWeakWordAtBoundary(ReadOnlySpan<byte> text, byte[] word)
    {
        var start = 0;
        while (start <= text.Length - word.Length)
        {
            var found = text[start..].IndexOf(word);
            if (found < 0) return false;
            var at = start + found;
            var prevLetter = at > 0 && IsAsciiLetter(text[at - 1]);
            var nextLetter = at + word.Length < text.Length && IsAsciiLetter(text[at + word.Length]);
            // Ordet inde i et længere ord (dragonfruit, administrator) er ikke et svagt kodeord.
            if (prevLetter || !nextLetter) return true;
            start = at + 1;
        }
        return false;
    }

    private static bool IsAsciiLetter(byte b) => (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z');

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

        var session = new VaultSession(vaultDir);
        try
        {
            session.EnsureVaultStorageSafe();
            try
            {
                Directory.CreateDirectory(vaultDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new VaultException("Could not create the vault folder.", ex);
            }
            session.EnsureVaultStorageSafe();

            // Låsefilen tages først, så to samtidige kald ikke begge kan oprette en boks.
            session.AcquireSessionLock();

            if (File.Exists(session._metaPath))
                throw new VaultException("A vault already exists in this folder.");

            try
            {
                Directory.CreateDirectory(session._objectsDir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new VaultException("Could not create the vault folder.", ex);
            }
            session.EnsureVaultStorageSafe();
            session.AcquireStorageGuards();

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
            session._metadata = new VaultMetadata { AutoLockSeconds = ClampAutoLock(autoLockSeconds), VaultId = VaultAnchorStore.NewVaultId() };
            session.SaveMetadata();
            return session;
        }
        catch
        {
            session.Lock();
            throw;
        }
    }

    /// <summary>
    /// Låser boksen op. Kaster VaultException ved forkert kodeord eller ændrede data.
    /// Kaster VaultStateException hvis boksen ikke passer til den gemte rul-tilbage-kontrol.
    /// </summary>
    public static VaultSession Unlock(string vaultDir, byte[] password, bool acceptRestoredState = false)
    {
        if (string.IsNullOrWhiteSpace(vaultDir))
            throw new VaultException("The vault folder is not set.");
        var session = new VaultSession(vaultDir);
        try
        {
            session.EnsureVaultStorageSafe();
            // Kun én åben session pr. boks. Låsen frigives i Lock/Dispose og ved fejl nedenfor.
            session.AcquireSessionLock();
            session.AcquireStorageGuards();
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
            session.VerifyOrInitializeAnchor(acceptRestoredState);
            return session;
        }
        catch
        {
            session.Lock();
            throw;
        }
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
            if (metadata.VaultId is not null && !VaultAnchorStore.IsValidVaultId(metadata.VaultId))
                throw new VaultException("The vault is damaged.");
            if (metadata.Generation < 0 || (metadata.VaultId is not null && metadata.Generation == 0))
                throw new VaultException("The vault is damaged.");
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

    private void EnsureVaultStorageSafe()
    {
        VaultStorage.EnsureNotReparsePoint(_vaultDir, "The vault folder is a link or junction. Choose a normal folder.");
        VaultStorage.EnsureNotReparsePoint(_metaPath, "The vault.meta file is a link or junction.");
        VaultStorage.EnsureNotReparsePoint(_objectsDir, "The objects folder in the vault is a link or junction.");
    }

    // Holder boksmappen og objects-mappen åbne uden delt sletning, så de ikke kan omdøbes
    // eller udskiftes med en junction eller et link, mens sessionen er åben.
    private void AcquireStorageGuards()
    {
        CloseStorageGuards();
        var vaultHandle = VaultStorage.OpenDirectoryGuard(_vaultDir,
            "The vault folder is a link or junction. Choose a normal folder.",
            "Could not open the vault folder.");
        try
        {
            var objectsHandle = VaultStorage.OpenDirectoryGuard(_objectsDir,
                "The objects folder in the vault is a link or junction.",
                "Could not open the vault folder.");
            _vaultDirHandle = vaultHandle;
            _objectsDirHandle = objectsHandle;
        }
        catch
        {
            vaultHandle.Dispose();
            throw;
        }
    }

    private void CloseStorageGuards()
    {
        _vaultDirHandle?.Dispose();
        _vaultDirHandle = null;
        _objectsDirHandle?.Dispose();
        _objectsDirHandle = null;
    }

    // Låsefilen i boksmappen holdes åben uden deling, så kun én session kan skrive i boksen.
    private void AcquireSessionLock()
    {
        if (_lockHandle is not null) return;
        _lockHandle = VaultStorage.OpenExclusiveLockFile(_lockPath);
    }

    private void CloseSessionLock()
    {
        _lockHandle?.Dispose();
        _lockHandle = null;
    }

    private static byte[] HashFile(string path)
    {
        using var fs = VaultStorage.OpenReadNoReparse(path, "The vault.meta file is a link or junction.");
        return SHA256.HashData(fs);
    }

    private void RestorePreviousMeta(byte[]? previous, bool deleteIfNull)
    {
        try
        {
            EnsureVaultStorageSafe();
            if (previous is null)
            {
                // Kun en helt ny boks (uden tidligere vault.meta) må få slettet filen her.
                // Hvis den gamle fil ikke kunne læses, må den nye fil ikke slettes.
                if (deleteIfNull) TryDelete(_metaPath);
                return;
            }
            VaultStorage.WriteAtomic(_metaPath, MetaFileName, fs => fs.Write(previous));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or VaultException)
        {
            // Oprydning efter fejl. Intet logges.
        }
    }

    private void SaveMetadata()
    {
        EnsureUnlocked();
        EnsureVaultStorageSafe();
        var metadata = _metadata!;
        var header = _header!;
        var oldNonce = header.MetaNonce;
        var oldCipher = header.MetaCipher;
        var oldGeneration = metadata.Generation;
        var hadVaultId = !string.IsNullOrEmpty(metadata.VaultId);
        var metaExisted = File.Exists(_metaPath);
        byte[]? previousMeta = null;
        if (metaExisted)
        {
            try
            {
                previousMeta = VaultStorage.ReadAllBytesNoReparse(_metaPath, "The vault.meta file is a link or junction.",
                    VaultHeader.MaxFileBytes, "The vault.meta file is too large.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { previousMeta = null; }
        }

        if (string.IsNullOrEmpty(metadata.VaultId)) metadata.VaultId = VaultAnchorStore.NewVaultId();
        metadata.Generation = oldGeneration + 1;
        var json = JsonSerializer.SerializeToUtf8Bytes(metadata, JsonOptions);
        try
        {
            var (nonce, cipher) = WithMasterKey(key => VaultCrypto.Encrypt(key, json, AadMeta));
            header.MetaNonce = nonce;
            header.MetaCipher = cipher;
            try
            {
                header.Write(_metaPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                header.MetaNonce = oldNonce;
                header.MetaCipher = oldCipher;
                metadata.Generation = oldGeneration;
                if (!hadVaultId) metadata.VaultId = null;
                throw new VaultException("Could not save the vault.", ex);
            }

            try
            {
                var hash = HashFile(_metaPath);
                try
                {
                    VaultAnchorStore.Write(metadata.VaultId!, metadata.Generation, hash);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(hash);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException or VaultException)
            {
                header.MetaNonce = oldNonce;
                header.MetaCipher = oldCipher;
                metadata.Generation = oldGeneration;
                if (!hadVaultId) metadata.VaultId = null;
                RestorePreviousMeta(previousMeta, deleteIfNull: !metaExisted);
                throw new VaultException("Could not save the rollback check.", ex);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
            if (previousMeta is not null) CryptographicOperations.ZeroMemory(previousMeta);
        }
    }

    /// <summary>
    /// Sammenligner boksens vault.meta med den DPAPI-beskyttede kontrolfil i brugerprofilen.
    /// En ældre boks (mindre generation) afvises, medmindre brugeren bekræfter at åbne den.
    /// En helt ny boks uden id (fra en ældre version) får et id og en kontrolfil ved første oplåsning.
    /// </summary>
    private void VerifyOrInitializeAnchor(bool acceptRestoredState)
    {
        EnsureUnlocked();
        var metadata = _metadata!;

        if (string.IsNullOrEmpty(metadata.VaultId))
        {
            var header = _header!;
            var fingerprint = VaultAnchorStore.ComputeLegacyFingerprint(header.Salt, header.WrapNonce, header.WrappedKey);
            var markerStatus = VaultAnchorStore.TryReadLegacyMarker(fingerprint, out var knownVaultId);
            if (markerStatus == VaultAnchorStatus.Ok && knownVaultId is not null)
            {
                // Denne gamle boks er allerede migreret én gang. En legacy-kopi uden id er derfor en ældre kopi.
                if (!acceptRestoredState)
                    throw new VaultStateException("The vault is not in the state VaultNote saved last. It may have been restored from an older copy. Unlock was stopped.", isRollback: true);
                metadata.VaultId = knownVaultId;
            }
            else if (markerStatus == VaultAnchorStatus.Invalid)
            {
                if (!acceptRestoredState)
                    throw new VaultStateException("The rollback check for this old vault copy is damaged or not valid. Unlock was stopped.", isRollback: false);
                metadata.VaultId = VaultAnchorStore.NewVaultId();
            }
            else
            {
                metadata.VaultId = VaultAnchorStore.NewVaultId();
            }

            metadata.Generation = 0;
            SaveMetadata();
            if (markerStatus != VaultAnchorStatus.Ok)
            {
                try { VaultAnchorStore.WriteLegacyMarker(fingerprint, metadata.VaultId!); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
                {
                    // Kontrollen for selve boksen er skrevet. En manglende gammel-markør giver kun en svagere kontrol for gamle kopier.
                }
            }
            return;
        }

        var vaultId = metadata.VaultId;
        var currentHash = HashFile(_metaPath);
        try
        {
            var status = VaultAnchorStore.TryRead(vaultId, out var anchor);
            if (status == VaultAnchorStatus.Ok && anchor is not null)
            {
                if (anchor.Generation > metadata.Generation)
                {
                    if (!acceptRestoredState)
                        throw new VaultStateException("The vault is not in the state VaultNote saved last. It may have been restored from an older copy. Unlock was stopped.", isRollback: true);
                    VaultAnchorStore.Write(vaultId, metadata.Generation, currentHash);
                    return;
                }
                if (anchor.Generation == metadata.Generation)
                {
                    if (CryptographicOperations.FixedTimeEquals(anchor.MetaHash, currentHash)) return;
                    if (!acceptRestoredState)
                        throw new VaultStateException("The vault does not match the saved rollback check. It may have been changed outside VaultNote. Unlock was stopped.", isRollback: false);
                    VaultAnchorStore.Write(vaultId, metadata.Generation, currentHash);
                    return;
                }
                // Boksen er nyere end kontrolfilen (for eksempel efter en afbrudt gemning).
                // Metadata er autentisk og kan ikke laves af en angriber uden nøglen.
                VaultAnchorStore.Write(vaultId, metadata.Generation, currentHash);
                return;
            }

            if (!acceptRestoredState)
            {
                var message = status == VaultAnchorStatus.Missing
                    ? "The rollback check for this vault is missing. The vault may have been changed, or the check file was removed. Unlock was stopped."
                    : "The rollback check for this vault is damaged or not valid. The vault may have been changed. Unlock was stopped.";
                throw new VaultStateException(message, isRollback: false);
            }
            VaultAnchorStore.Write(vaultId, metadata.Generation, currentHash);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(currentHash);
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
        lock (_sync)
        {
            EnsureUnlocked();
            return _metadata!.Entries.Select(Clone).ToList();
        }
    }

    public VaultEntry? FindEntry(string id)
    {
        lock (_sync)
        {
            EnsureUnlocked();
            var e = _metadata!.Entries.FirstOrDefault(x => x.Id == id);
            return e is null ? null : Clone(e);
        }
    }

    public int AutoLockSeconds
    {
        get
        {
            lock (_sync)
            {
                EnsureUnlocked();
                return _metadata!.AutoLockSeconds;
            }
        }
        set
        {
            lock (_sync)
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
    }

    /// <summary>"system", "light" eller "dark". Gemmes krypteret i boksens metadata.</summary>
    public string Theme
    {
        get
        {
            lock (_sync)
            {
                EnsureUnlocked();
                return _metadata!.Theme;
            }
        }
        set
        {
            lock (_sync)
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
    }

    /// <summary>Ryd clipboarden 30 sekunder efter kopiering, hvis den stadig indeholder appens tekst.</summary>
    public bool ClearClipboardAfterCopy
    {
        get
        {
            lock (_sync)
            {
                EnsureUnlocked();
                return _metadata!.ClearClipboardAfterCopy;
            }
        }
        set
        {
            lock (_sync)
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
    }

    /// <summary>Skjul vinduerne for skærmbilleder og skærmdeling.</summary>
    public bool HideFromScreenCapture
    {
        get
        {
            lock (_sync)
            {
                EnsureUnlocked();
                return _metadata!.HideFromScreenCapture;
            }
        }
        set
        {
            lock (_sync)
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
    }

    /// <summary>Brug kun software-rendering (ingen GPU).</summary>
    public bool SoftwareRenderingOnly
    {
        get
        {
            lock (_sync)
            {
                EnsureUnlocked();
                return _metadata!.SoftwareRenderingOnly;
            }
        }
        set
        {
            lock (_sync)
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
        EnsureVaultStorageSafe();
        var aad = VaultCrypto.Aad("VaultNote/object/v1/" + objectId);
        var (nonce, cipher) = VaultCrypto.Encrypt(key, plaintext, aad);
        var path = Path.Combine(_objectsDir, objectId + ".bin");
        try
        {
            Directory.CreateDirectory(_objectsDir);
            EnsureVaultStorageSafe();
            VaultStorage.WriteAtomic(path, objectId, fs =>
            {
                fs.Write(nonce);
                fs.Write(cipher);
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDelete(path);
            throw new VaultException("Could not write the file to the vault.", ex);
        }
    }

    private byte[] ReadObject(string objectId)
    {
        EnsureValidObjectId(objectId);
        EnsureVaultStorageSafe();
        var path = Path.Combine(_objectsDir, objectId + ".bin");
        byte[] raw;
        try
        {
            // Størrelsen kontrolleres på håndtaget, før der allokeres hukommelse. En objektfil kan
            // højst være 50 MB plus nonce og tag; alt større afvises uden at blive læst.
            raw = VaultStorage.ReadAllBytesNoReparse(path, "A file in the vault is a link or junction.",
                MaxPlaintextBytes + VaultCrypto.NonceSize + VaultCrypto.TagSize,
                "The file in the vault is too large.");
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
        // Oprydning må aldrig kaste en ny fejl eller slette gennem et link.
        if (!IsVaultStorageSafeForCleanup()) return;
        TryDelete(Path.Combine(_objectsDir, objectId + ".bin"));
    }

    private bool IsVaultStorageSafeForCleanup()
    {
        try
        {
            EnsureVaultStorageSafe();
            return true;
        }
        catch (VaultException)
        {
            return false;
        }
    }

    // ---------------------------------------------------------------- filer og mapper

    public VaultEntry CreateFolder(string? parentId, string name)
    {
        lock (_sync)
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
    }

    /// <summary>Krypterer filens indhold (fra hukommelsen) og lægger den i boksen.</summary>
    public VaultEntry ImportFile(string? parentId, string fileName, byte[] data)
    {
        lock (_sync)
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
    }

    /// <summary>Læser og dekrypterer en fil. Klarteksten ligger kun i den returnerede byte-array.</summary>
    public byte[] ReadFile(string entryId)
    {
        lock (_sync)
        {
            EnsureUnlocked();
            var entry = _metadata!.Entries.FirstOrDefault(x => x.Id == entryId);
            if (entry is null || entry.IsFolder || entry.ObjectId is null)
                throw new VaultException("The file does not exist in the vault.");
            return ReadObject(entry.ObjectId);
        }
    }

    /// <summary>Erstatter indholdet af en fil (ny nonce, nyt objekt-id).</summary>
    public VaultEntry WriteFileContent(string entryId, byte[] data)
    {
        lock (_sync)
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
    }

    public VaultEntry UpdateText(string entryId, string text)
    {
        lock (_sync)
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
    }

    /// <summary>Skriver en dekrypteret kopi til en sti, som brugeren selv har valgt.</summary>
    public void ExportFile(string entryId, string destinationPath)
    {
        lock (_sync)
        {
            ExportFileLocked(entryId, destinationPath);
        }
    }

    private void ExportFileLocked(string entryId, string destinationPath)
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
        lock (_sync)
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
    }

    public VaultEntry RenameEntry(string entryId, string newName)
    {
        lock (_sync)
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
    }

    /// <summary>Sletter en fil eller en mappe med alt indhold.</summary>
    public void DeleteEntry(string entryId)
    {
        lock (_sync)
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
    }

    // ---------------------------------------------------------------- skift nøgle

    /// <summary>
    /// Skifter kodeord og nøgle for hele boksen. En ny tilfældig hovednøgle
    /// krypterer alle filer og metadata på ny. Den gamle nøgle slettes.
    /// </summary>
    public void ChangePassword(byte[] currentPassword, byte[] newPassword)
    {
        lock (_sync)
        {
            ChangePasswordLocked(currentPassword, newPassword);
        }
    }

    private void ChangePasswordLocked(byte[] currentPassword, byte[] newPassword)
    {
        EnsureUnlocked();
        EnsureVaultStorageSafe();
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
            byte[]? oldMeta = null;
            try
            {
                oldMeta = VaultStorage.ReadAllBytesNoReparse(_metaPath, "The vault.meta file is a link or junction.",
                    VaultHeader.MaxFileBytes, "The vault.meta file is too large.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { oldMeta = null; }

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
                    VaultId = _metadata.VaultId ?? VaultAnchorStore.NewVaultId(),
                    Generation = _metadata.Generation + 1,
                    Entries = newEntries,
                };

                var json = JsonSerializer.SerializeToUtf8Bytes(newMetadata, JsonOptions);
                try
                {
                    var (metaNonce, metaCipher) = VaultCrypto.Encrypt(newMaster, json, AadMeta);
                    newHeader.MetaNonce = metaNonce;
                    newHeader.MetaCipher = metaCipher;
                    newHeader.Write(_metaPath);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(json);
                }

                // Opdatér rul-tilbage-kontrollen, før den nye nøgle tages i brug.
                var newHash = HashFile(_metaPath);
                try
                {
                    VaultAnchorStore.Write(newMetadata.VaultId!, newMetadata.Generation, newHash);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
                {
                    throw new VaultException("Could not save the rollback check.", ex);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(newHash);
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
                RestorePreviousMeta(oldMeta, deleteIfNull: false);
                foreach (var id in newObjectIds)
                    DeleteObjectFile(id);
                throw;
            }
            finally
            {
                if (oldMeta is not null) CryptographicOperations.ZeroMemory(oldMeta);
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
        lock (_sync)
        {
            MoveVaultToLocked(newVaultDir);
        }
    }

    private void MoveVaultToLocked(string newVaultDir)
    {
        EnsureUnlocked();
        EnsureVaultStorageSafe();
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
        VaultStorage.EnsureNotReparsePoint(target, "The target folder is a link or junction. Choose a normal folder.");
        // En gammel låsefil uden åben session må ikke blokere målmappen; den genbruges og slettes ved næste lås.
        if (Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target)
                .Any(e => !string.Equals(Path.GetFileName(e), LockFileName, StringComparison.OrdinalIgnoreCase)))
            throw new VaultException("The target folder is not empty. Choose an empty folder.");

        var targetObjects = Path.Combine(target, ObjectsDirName);
        var sourceObjects = _objectsDir;
        var createdTarget = !Directory.Exists(target);
        var moved = new List<(string From, string To)>();
        SafeFileHandle? targetVaultHandle = null;
        SafeFileHandle? targetObjectsHandle = null;
        SafeFileHandle? targetLockHandle = null;

        try
        {
            Directory.CreateDirectory(target);
            targetVaultHandle = VaultStorage.OpenDirectoryGuard(target,
                "The target folder is a link or junction. Choose a normal folder.",
                "Could not open the target folder.");
            // Lås målmappen, før noget flyttes, så en anden session ikke kan åbne den undervejs.
            targetLockHandle = VaultStorage.OpenExclusiveLockFile(Path.Combine(target, LockFileName));
            Directory.CreateDirectory(targetObjects);
            targetObjectsHandle = VaultStorage.OpenDirectoryGuard(targetObjects,
                "The objects folder in the target is a link or junction.",
                "Could not open the target folder.");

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
                if (string.Equals(name, LockFileName, StringComparison.OrdinalIgnoreCase)) continue;
                var dest = Path.Combine(target, name);
                File.Move(file, dest);
                moved.Add((file, dest));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or VaultException)
        {
            targetVaultHandle?.Dispose();
            targetVaultHandle = null;
            targetObjectsHandle?.Dispose();
            targetObjectsHandle = null;
            targetLockHandle?.Dispose();
            targetLockHandle = null;
            for (var i = moved.Count - 1; i >= 0; i--)
            {
                try { File.Move(moved[i].To, moved[i].From); }
                catch (Exception rollbackEx) when (rollbackEx is IOException or UnauthorizedAccessException) { /* bedste forsøg */ }
            }
            if (Directory.Exists(targetObjects) && !Directory.EnumerateFileSystemEntries(targetObjects).Any())
                TryDeleteDirectory(targetObjects);
            if (createdTarget && Directory.Exists(target) && !Directory.EnumerateFileSystemEntries(target).Any())
                TryDeleteDirectory(target);
            if (ex is VaultException) throw;
            throw new VaultException("Could not move the vault. Nothing was changed.", ex);
        }

        // Ryd rester af .tmp i den gamle mappe, mens den stadig er låst af sine håndtag.
        TryDeleteTempFilesIn(sourceObjects);
        TryDeleteTempFilesIn(source);

        // Luk de gamle håndtag og den gamle låsefil (den slettes ved luk), og tag de nye i brug.
        CloseStorageGuards();
        CloseSessionLock();
        _vaultDirHandle = targetVaultHandle;
        _objectsDirHandle = targetObjectsHandle;
        _lockHandle = targetLockHandle;
        _vaultDir = target;
        _metaPath = Path.Combine(target, MetaFileName);
        _objectsDir = targetObjects;
        _lockPath = Path.Combine(target, LockFileName);

        // Fjern tomme gamle mapper.
        TryCleanupOldVault(source);
    }

    private static void TryDeleteTempFilesIn(string dir)
    {
        try
        {
            if (!Directory.Exists(dir)) return;
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) return;
            foreach (var tmp in Directory.GetFiles(dir, "*.tmp", SearchOption.TopDirectoryOnly))
                File.Delete(tmp);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Oprydning efter flytning. Boksen ligger nu på den nye sti.
        }
    }

    private static void TryCleanupOldVault(string oldDir)
    {
        var oldObjects = Path.Combine(oldDir, ObjectsDirName);
        foreach (var dir in new[] { oldObjects, oldDir })
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) continue;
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
        lock (_sync)
        {
            if (_locked) return;
            _locked = true;
            CloseStorageGuards();
            CloseSessionLock();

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
    }

    public void Dispose() => Lock();
}
