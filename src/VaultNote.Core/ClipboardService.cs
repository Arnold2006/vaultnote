using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace VaultNote.Core;

/// <summary>
/// Skriver tekst til Windows-clipboarden med de formater, der holder indholdet ude af
/// Win+V-historikken og cloud-sync:
/// ExcludeClipboardContentFromMonitorProcessing, CanIncludeInClipboardHistory = 0,
/// CanUploadToCloudClipboard = 0.
/// </summary>
public static class ClipboardService
{
    public const string ExcludeFromMonitorFormat = "ExcludeClipboardContentFromMonitorProcessing";
    public const string IncludeInHistoryFormat = "CanIncludeInClipboardHistory";
    public const string UploadToCloudFormat = "CanUploadToCloudClipboard";

    private const uint CfUnicodeText = 13;
    private const uint GmemMoveable = 0x0002;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr hWndNewOwner);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool EmptyClipboard();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetClipboardData(uint uFormat, IntPtr hMem);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetClipboardData(uint uFormat);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormat(string lpszFormat);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalAlloc(uint uFlags, UIntPtr dwBytes);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalLock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalUnlock(IntPtr hMem);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GlobalFree(IntPtr hMem);

    private static bool OpenClipboardWithRetry(IntPtr owner)
    {
        for (var attempt = 0; attempt < 6; attempt++)
        {
            if (OpenClipboard(owner)) return true;
            Thread.Sleep(20);
        }
        return false;
    }

    private static bool SetBytes(uint format, byte[] data)
    {
        var handle = GlobalAlloc(GmemMoveable, (UIntPtr)(uint)Math.Max(1, data.Length));
        if (handle == IntPtr.Zero) return false;
        var pointer = GlobalLock(handle);
        if (pointer == IntPtr.Zero)
        {
            GlobalFree(handle);
            return false;
        }
        try
        {
            if (data.Length > 0)
                Marshal.Copy(data, 0, pointer, data.Length);
        }
        finally
        {
            GlobalUnlock(handle);
        }
        if (SetClipboardData(format, handle) == IntPtr.Zero)
        {
            GlobalFree(handle);
            return false;
        }
        return true;
    }

    /// <summary>Kopierer tekst med beskyttelsesformaterne. Returnerer false, hvis clipboarden er optaget.</summary>
    public static bool CopyText(IntPtr owner, string text)
    {
        if (!OpenClipboardWithRetry(owner)) return false;
        try
        {
            if (!EmptyClipboard()) return false;

            var textBytes = Encoding.Unicode.GetBytes((text ?? string.Empty) + "\0");
            try
            {
                if (!SetBytes(CfUnicodeText, textBytes)) return false;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(textBytes);
            }

            // "Enhver data": en lille nul-blok er nok til at markere formatet.
            if (!SetBytes(RegisterClipboardFormat(ExcludeFromMonitorFormat), new byte[] { 0, 0, 0, 0 })) return false;
            // DWORD 0 = må ikke komme i Win+V-historikken og må ikke uploades til cloud-clipboard.
            if (!SetBytes(RegisterClipboardFormat(IncludeInHistoryFormat), BitConverter.GetBytes(0u))) return false;
            if (!SetBytes(RegisterClipboardFormat(UploadToCloudFormat), BitConverter.GetBytes(0u))) return false;
            return true;
        }
        finally
        {
            CloseClipboard();
        }
    }

    public static byte[] HashText(string text)
    {
        var bytes = Encoding.Unicode.GetBytes(text ?? string.Empty);
        try
        {
            return SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static byte[]? HashOpenClipboardText(IntPtr pointer)
    {
        var chars = 0;
        while (Marshal.ReadInt16(pointer, chars * 2) != 0)
        {
            chars++;
            if (chars > 50 * 1024 * 1024) return null; // urimeligt stor clipboard
        }
        var byteCount = chars * 2;
        var bytes = new byte[byteCount];
        try
        {
            if (byteCount > 0)
                Marshal.Copy(pointer, bytes, 0, byteCount);
            return SHA256.HashData(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// Rydder clipboarden, men kun hvis den stadig indeholder teksten med den givne SHA-256-hash.
    /// Hashen gør, at appen ikke behøver at gemme klarteksten for at sammenligne.
    /// </summary>
    public static bool ClearIfTextMatches(byte[] expectedHash)
    {
        if (expectedHash is null || expectedHash.Length != 32) return false;
        if (!IsClipboardFormatAvailable(CfUnicodeText)) return false;
        if (!OpenClipboardWithRetry(IntPtr.Zero)) return false;
        try
        {
            var handle = GetClipboardData(CfUnicodeText);
            if (handle == IntPtr.Zero) return false;
            var pointer = GlobalLock(handle);
            if (pointer == IntPtr.Zero) return false;
            byte[]? current;
            try
            {
                current = HashOpenClipboardText(pointer);
            }
            finally
            {
                GlobalUnlock(handle);
            }
            if (current is null) return false;
            bool matches;
            try
            {
                matches = CryptographicOperations.FixedTimeEquals(current, expectedHash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(current);
            }
            if (!matches) return false;
            return EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
        }
    }

    // ---------------------------------------------------------------- kun til test

    internal static string? ReadTextForTests()
    {
        if (!IsClipboardFormatAvailable(CfUnicodeText)) return null;
        if (!OpenClipboardWithRetry(IntPtr.Zero)) return null;
        try
        {
            var handle = GetClipboardData(CfUnicodeText);
            if (handle == IntPtr.Zero) return null;
            var pointer = GlobalLock(handle);
            if (pointer == IntPtr.Zero) return null;
            try
            {
                return Marshal.PtrToStringUni(pointer);
            }
            finally
            {
                GlobalUnlock(handle);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    internal static bool IsFormatPresentForTests(string formatName)
    {
        if (!OpenClipboardWithRetry(IntPtr.Zero)) return false;
        try
        {
            return IsClipboardFormatAvailable(RegisterClipboardFormat(formatName));
        }
        finally
        {
            CloseClipboard();
        }
    }

    internal static uint? ReadDwordFormatForTests(string formatName)
    {
        if (!OpenClipboardWithRetry(IntPtr.Zero)) return null;
        try
        {
            var format = RegisterClipboardFormat(formatName);
            if (!IsClipboardFormatAvailable(format)) return null;
            var handle = GetClipboardData(format);
            if (handle == IntPtr.Zero) return null;
            var pointer = GlobalLock(handle);
            if (pointer == IntPtr.Zero) return null;
            try
            {
                return unchecked((uint)Marshal.ReadInt32(pointer));
            }
            finally
            {
                GlobalUnlock(handle);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    internal static void ClearForTests()
    {
        if (!OpenClipboardWithRetry(IntPtr.Zero)) return;
        try
        {
            EmptyClipboard();
        }
        finally
        {
            CloseClipboard();
        }
    }
}
