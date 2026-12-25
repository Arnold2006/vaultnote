using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace VaultNote.Core;

/// <summary>
/// Beskytter følsomme byte-buffere i hukommelsen.
/// CryptProtectMemory krypterer med en nøgle, der kun findes i denne proces (per boot), så indholdet
/// ikke kan læses direkte fra pagefilen eller en dump. VirtualLock beder Windows om at holde siderne
/// ude af pagefilen, så længe bufferen er i brug. VirtualLock kan fejle (grænse pr. proces); så
/// fortsætter appen uden lås, men krypteringen og nulstillingen virker stadig.
/// </summary>
public static class MemoryProtection
{
    private const int CryptprotectmemorySameProcess = 0;
    public const int BlockSize = 16;

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptProtectMemory(byte[] pDataIn, int cbDataIn, int dwFlags);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectMemory(byte[] pDataIn, int cbDataIn, int dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualLock(IntPtr lpAddress, UIntPtr dwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualUnlock(IntPtr lpAddress, UIntPtr dwSize);

    /// <summary>Krypterer en buffer i hukommelsen. Format: 4 byte længde + data + nul-padding til 16 byte.</summary>
    public static byte[] ProtectInMemory(ReadOnlySpan<byte> plaintext)
    {
        var total = AlignToBlock(4 + plaintext.Length);
        var buffer = new byte[total];
        BitConverter.TryWriteBytes(buffer.AsSpan(0, 4), plaintext.Length);
        plaintext.CopyTo(buffer.AsSpan(4));
        if (!CryptProtectMemory(buffer, buffer.Length, CryptprotectmemorySameProcess))
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw new CryptographicException("Could not protect memory.");
        }
        return buffer;
    }

    /// <summary>Dekrypterer en buffer, der er lavet med ProtectInMemory. Returnerer en ny byte-array.</summary>
    public static byte[] UnprotectInMemory(ReadOnlySpan<byte> protectedData)
    {
        if (protectedData.Length == 0 || protectedData.Length % BlockSize != 0)
            throw new CryptographicException("Protected memory has the wrong length.");

        var buffer = protectedData.ToArray();
        try
        {
            if (!CryptUnprotectMemory(buffer, buffer.Length, CryptprotectmemorySameProcess))
                throw new CryptographicException("Could not unprotect memory.");
            var length = BitConverter.ToInt32(buffer, 0);
            if (length < 0 || length > buffer.Length - 4)
                throw new CryptographicException("Protected memory is damaged.");
            var plain = new byte[length];
            buffer.AsSpan(4, length).CopyTo(plain);
            return plain;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>Låser en buffer i hukommelsen (VirtualLock), hvis muligt. Returnerer false, hvis låsen afvises.</summary>
    public static bool TryLockMemory(byte[] data, out GCHandle pin)
    {
        pin = default;
        if (data.Length == 0) return false;
        pin = GCHandle.Alloc(data, GCHandleType.Pinned);
        try
        {
            if (VirtualLock(pin.AddrOfPinnedObject(), (UIntPtr)(uint)data.Length))
                return true;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
        }
        pin.Free();
        pin = default;
        return false;
    }

    /// <summary>Frigiver VirtualLock og pinned hukommelse. Fejl ignoreres.</summary>
    public static void UnlockMemory(byte[] data, ref GCHandle pin, bool locked)
    {
        if (locked && pin.IsAllocated)
        {
            try { VirtualUnlock(pin.AddrOfPinnedObject(), (UIntPtr)(uint)data.Length); }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException) { }
        }
        if (pin.IsAllocated)
            pin.Free();
        pin = default;
    }

    private static int AlignToBlock(int length) => Math.Max(BlockSize, ((length + BlockSize - 1) / BlockSize) * BlockSize);
}

/// <summary>
/// En byte-buffer, der ejes af objektet: den forsøges VirtualLock'et i sin levetid, og ved Dispose
/// nulstilles indholdet, låsen frigives, og bufferen frigives fra pinned hukommelse.
/// </summary>
public sealed class LockedBuffer : IDisposable
{
    private readonly byte[] _data;
    private GCHandle _pin;
    private bool _locked;
    private bool _disposed;

    public LockedBuffer(byte[] data)
    {
        _data = data ?? throw new ArgumentNullException(nameof(data));
        if (_data.Length > 0)
            _locked = MemoryProtection.TryLockMemory(_data, out _pin);
    }

    public byte[] Bytes => _data;

    /// <summary>True hvis Windows accepterede VirtualLock. Kan være false uden at være en fejl.</summary>
    public bool IsVirtualLocked => _locked;

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_data);
        MemoryProtection.UnlockMemory(_data, ref _pin, _locked);
        _locked = false;
    }
}
