using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Controls;

namespace VaultNote.App;

/// <summary>
/// Læser kodeord fra PasswordBox uden at lave en managed string.
/// SecureString kopieres til unmanaged hukommelse, som straks nulstilles, og kodeordet
/// returneres som UTF-8-bytes i en buffer, som kalderen nulstiller (fx med LockedBuffer).
/// </summary>
internal static class SecureInput
{
    public static byte[] ReadPassword(PasswordBox box)
    {
        var secure = box.SecurePassword;
        try
        {
            return secure.Length == 0 ? Array.Empty<byte>() : ToUtf8Bytes(secure);
        }
        finally
        {
            secure.Dispose();
        }
    }

    public static byte[] ToUtf8Bytes(SecureString value)
    {
        if (value.Length == 0) return Array.Empty<byte>();
        var bstr = Marshal.SecureStringToGlobalAllocUnicode(value);
        try
        {
            var utf16 = new byte[value.Length * 2];
            try
            {
                Marshal.Copy(bstr, utf16, 0, utf16.Length);
                // UTF-16LE -> UTF-8 uden at lave en string. Samme bytes som Encoding.UTF8.GetBytes(string),
                // så eksisterende bokse kan åbnes med samme kodeord som før.
                return Encoding.Convert(Encoding.Unicode, Encoding.UTF8, utf16);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(utf16);
            }
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(bstr);
        }
    }

    public static int CharacterCount(ReadOnlySpan<byte> utf8)
    {
        var count = 0;
        foreach (var b in utf8)
        {
            if ((b & 0xC0) != 0x80) count++; // ikke en fortsættelsesbyte i UTF-8
        }
        return count;
    }

    public static bool FixedTimeEquals(byte[] a, byte[] b) =>
        a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
}
