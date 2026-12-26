using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VaultNote.Core;

internal enum VaultAnchorStatus
{
    Ok,
    Missing,
    Invalid,
}

internal sealed class VaultAnchorRecord
{
    public required string VaultId { get; init; }
    public required long Generation { get; init; }
    public required byte[] MetaHash { get; init; }
}

/// <summary>
/// Rul-tilbage-kontrol uden for boksmappen. Hver boks har en lille fil i
/// %LOCALAPPDATA%\VaultNote\anchors med boksens id, en stigende generation og
/// SHA-256 af den seneste vault.meta. Filen er beskyttet med DPAPI (CurrentUser),
/// så en angriber med skriveadgang til profilen ikke kan lave en gyldig fil for
/// en ældre boks, men kan stadig kopiere en gemt gammel fil tilbage.
/// </summary>
internal static class VaultAnchorStore
{
    internal const string DirectoryName = "anchors";
    private const string Magic = "VNANCHOR1";
    private const string LegacyMagic = "VNLEGACY1";
    private const int MagicLength = 9;
    private const int PayloadLength = MagicLength + 16 + 8 + 32;
    private const int LegacyPayloadLength = MagicLength + 32 + 16;
    private const int CryptProtectUiForbidden = 0x1;

    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("VaultNote/rollback-anchor/v1");

    /// <summary>Kun til test: en anden rodmappe i stedet for %LOCALAPPDATA%\VaultNote\anchors.</summary>
    internal static string? RootDirectoryOverride { get; set; }

    internal static string RootDirectory
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(RootDirectoryOverride)) return RootDirectoryOverride!;
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(local, "VaultNote", DirectoryName);
        }
    }

    internal static string AnchorPath(string vaultId) => Path.Combine(RootDirectory, vaultId + ".anchor");

    internal static string LegacyMarkerPath(string fingerprint) => Path.Combine(RootDirectory, "legacy-" + fingerprint + ".marker");

    internal static bool IsValidFingerprint(string? fingerprint)
    {
        if (fingerprint is null || fingerprint.Length != 64) return false;
        foreach (var c in fingerprint)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    /// <summary>Fingeraftryk af den gamle headers offentlige felter, brugt til at genkende en gammel kopi efter migrering.</summary>
    internal static string ComputeLegacyFingerprint(byte[] salt, byte[] wrapNonce, byte[] wrappedKey)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(Encoding.ASCII.GetBytes("VaultNote/legacy-header/v1"));
        hash.AppendData(salt);
        hash.AppendData(wrapNonce);
        hash.AppendData(wrappedKey);
        return Convert.ToHexString(hash.GetHashAndReset()).ToLowerInvariant();
    }

    internal static bool IsValidVaultId(string? vaultId)
    {
        if (vaultId is null || vaultId.Length != 32) return false;
        foreach (var c in vaultId)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        }
        return true;
    }

    internal static string NewVaultId() => Convert.ToHexString(VaultCrypto.RandomBytes(16)).ToLowerInvariant();

    internal static void Write(string vaultId, long generation, byte[] metaHash)
    {
        if (!IsValidVaultId(vaultId)) throw new CryptographicException("The vault id is not valid.");
        if (metaHash.Length != 32) throw new CryptographicException("The vault hash is not valid.");

        var payload = new byte[PayloadLength];
        try
        {
            Encoding.ASCII.GetBytes(Magic, payload);
            Convert.FromHexString(vaultId).CopyTo(payload, MagicLength);
            BitConverter.TryWriteBytes(payload.AsSpan(MagicLength + 16, 8), generation);
            metaHash.CopyTo(payload, MagicLength + 16 + 8);

            WriteProtectedFile(AnchorPath(vaultId), payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    /// <summary>Gemmer en marker for en migreret gammel boks: fingeraftryk af den gamle header -> boksens id.</summary>
    internal static void WriteLegacyMarker(string fingerprint, string vaultId)
    {
        if (!IsValidFingerprint(fingerprint) || !IsValidVaultId(vaultId)) throw new CryptographicException("The legacy marker is not valid.");

        var payload = new byte[LegacyPayloadLength];
        try
        {
            Encoding.ASCII.GetBytes(LegacyMagic, payload);
            Convert.FromHexString(fingerprint).CopyTo(payload, MagicLength);
            Convert.FromHexString(vaultId).CopyTo(payload, MagicLength + 32);
            WriteProtectedFile(LegacyMarkerPath(fingerprint), payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    internal static VaultAnchorStatus TryReadLegacyMarker(string fingerprint, out string? vaultId)
    {
        vaultId = null;
        if (!IsValidFingerprint(fingerprint)) return VaultAnchorStatus.Invalid;
        var path = LegacyMarkerPath(fingerprint);
        try
        {
            if (!File.Exists(path)) return VaultAnchorStatus.Missing;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return VaultAnchorStatus.Invalid;
        }
        if (!TryReadProtectedFile(path, out var payload) || payload is null) return VaultAnchorStatus.Invalid;
        try
        {
            if (payload.Length != LegacyPayloadLength) return VaultAnchorStatus.Invalid;
            if (!payload.AsSpan(0, MagicLength).SequenceEqual(Encoding.ASCII.GetBytes(LegacyMagic))) return VaultAnchorStatus.Invalid;
            var storedFingerprint = Convert.ToHexString(payload.AsSpan(MagicLength, 32)).ToLowerInvariant();
            if (!string.Equals(storedFingerprint, fingerprint, StringComparison.Ordinal)) return VaultAnchorStatus.Invalid;
            vaultId = Convert.ToHexString(payload.AsSpan(MagicLength + 32, 16)).ToLowerInvariant();
            return VaultAnchorStatus.Ok;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static void WriteProtectedFile(string path, byte[] payload)
    {
        var blob = Protect(payload);
        try
        {
            Directory.CreateDirectory(RootDirectory);
            var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fs.Write(blob);
                    fs.Flush(true);
                }
                File.Move(temp, path, true);
            }
            catch
            {
                TryDelete(temp);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    private static bool TryReadProtectedFile(string path, out byte[]? payload)
    {
        payload = null;
        byte[]? blob = null;
        try
        {
            if (!File.Exists(path)) return false;
            blob = File.ReadAllBytes(path);
            payload = Unprotect(blob);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            return false;
        }
        finally
        {
            if (blob is not null) CryptographicOperations.ZeroMemory(blob);
        }
    }

    internal static VaultAnchorStatus TryRead(string vaultId, out VaultAnchorRecord? record)
    {
        record = null;
        if (!IsValidVaultId(vaultId)) return VaultAnchorStatus.Invalid;

        var path = AnchorPath(vaultId);
        try
        {
            if (!File.Exists(path)) return VaultAnchorStatus.Missing;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return VaultAnchorStatus.Invalid;
        }
        if (!TryReadProtectedFile(path, out var payload) || payload is null) return VaultAnchorStatus.Invalid;
        try
        {
            if (payload.Length != PayloadLength) return VaultAnchorStatus.Invalid;
            if (!payload.AsSpan(0, MagicLength).SequenceEqual(Encoding.ASCII.GetBytes(Magic))) return VaultAnchorStatus.Invalid;

            var id = Convert.ToHexString(payload.AsSpan(MagicLength, 16)).ToLowerInvariant();
            if (!string.Equals(id, vaultId, StringComparison.Ordinal)) return VaultAnchorStatus.Invalid;

            var generation = BitConverter.ToInt64(payload.AsSpan(MagicLength + 16, 8));
            if (generation <= 0) return VaultAnchorStatus.Invalid;
            record = new VaultAnchorRecord
            {
                VaultId = id,
                Generation = generation,
                MetaHash = payload.AsSpan(MagicLength + 16 + 8, 32).ToArray(),
            };
            return VaultAnchorStatus.Ok;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Oprydning efter fejl.
        }
    }

    // ---------------------------------------------------------------- DPAPI (CurrentUser)

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        ref DataBlob pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private static byte[] Protect(byte[] plain)
    {
        var input = AllocBlob(plain);
        var entropy = AllocBlob(Entropy);
        DataBlob output = default;
        try
        {
            if (!CryptProtectData(ref input, "VaultNote rollback check", ref entropy, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out output))
                throw new CryptographicException(Marshal.GetLastWin32Error());
            return CopyOutput(ref output);
        }
        finally
        {
            FreeInput(ref input);
            FreeInput(ref entropy);
            FreeOutput(ref output);
        }
    }

    private static byte[] Unprotect(byte[] blob)
    {
        var input = AllocBlob(blob);
        var entropy = AllocBlob(Entropy);
        DataBlob output = default;
        try
        {
            if (!CryptUnprotectData(ref input, IntPtr.Zero, ref entropy, IntPtr.Zero, IntPtr.Zero, CryptProtectUiForbidden, out output))
                throw new CryptographicException(Marshal.GetLastWin32Error());
            return CopyOutput(ref output);
        }
        finally
        {
            FreeInput(ref input);
            FreeInput(ref entropy);
            FreeOutput(ref output);
        }
    }

    private static DataBlob AllocBlob(byte[] data)
    {
        var blob = new DataBlob
        {
            cbData = data.Length,
            pbData = Marshal.AllocHGlobal(Math.Max(1, data.Length)),
        };
        if (data.Length > 0) Marshal.Copy(data, 0, blob.pbData, data.Length);
        return blob;
    }

    private static byte[] CopyOutput(ref DataBlob output)
    {
        if (output.cbData <= 0 || output.pbData == IntPtr.Zero) return Array.Empty<byte>();
        var result = new byte[output.cbData];
        Marshal.Copy(output.pbData, result, 0, output.cbData);
        return result;
    }

    private static void FreeInput(ref DataBlob blob)
    {
        if (blob.pbData == IntPtr.Zero) return;
        ZeroNative(blob.pbData, blob.cbData);
        Marshal.FreeHGlobal(blob.pbData);
        blob.pbData = IntPtr.Zero;
        blob.cbData = 0;
    }

    private static void FreeOutput(ref DataBlob blob)
    {
        if (blob.pbData == IntPtr.Zero) return;
        ZeroNative(blob.pbData, blob.cbData);
        LocalFree(blob.pbData);
        blob.pbData = IntPtr.Zero;
        blob.cbData = 0;
    }

    private static void ZeroNative(IntPtr pointer, int length)
    {
        for (var i = 0; i < length; i++) Marshal.WriteByte(pointer, i, 0);
    }
}
