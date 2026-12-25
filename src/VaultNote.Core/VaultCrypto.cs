using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;

namespace VaultNote.Core;

/// <summary>
/// Primitive krypteringsfunktioner: Argon2id (nøgleudledning) og AES-256-GCM.
/// Alt arbejde sker i hukommelsen. Intet skrives til disk her.
/// </summary>
internal static class VaultCrypto
{
    public const int KeySize = 32;   // 256 bit
    public const int NonceSize = 12; // 96 bit, standard til GCM
    public const int TagSize = 16;   // 128 bit
    public const int SaltSize = 16;

    // Argon2id-parametre gemmes i boksens header, så de kan ændres senere.
    public const int DefaultMemoryKiB = 65536; // 64 MiB
    public const int DefaultIterations = 3;
    public const int DefaultParallelism = 2;

    public static byte[] RandomBytes(int count)
    {
        var bytes = new byte[count];
        RandomNumberGenerator.Fill(bytes);
        return bytes;
    }

    /// <summary>Udleder en 256-bit nøgle fra password med Argon2id.</summary>
    public static byte[] DeriveKey(string password, byte[] salt, int memoryKiB, int iterations, int parallelism)
    {
        if (string.IsNullOrEmpty(password))
            throw new VaultException("The password cannot be empty.");

        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            using var argon = new Argon2id(passwordBytes)
            {
                Salt = salt,
                MemorySize = memoryKiB,
                Iterations = iterations,
                DegreeOfParallelism = parallelism,
            };
            return argon.GetBytes(KeySize);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    /// <summary>Krypterer med AES-256-GCM. Returnerer nonce, ciphertext og auth-tag.</summary>
    public static (byte[] Nonce, byte[] CipherAndTag) Encrypt(byte[] key, byte[] plaintext, byte[]? associatedData)
    {
        var nonce = RandomBytes(NonceSize);
        var cipher = new byte[plaintext.Length];
        var tag = new byte[TagSize];
        using (var aes = new AesGcm(key, TagSize))
        {
            aes.Encrypt(nonce, plaintext, cipher, tag, associatedData);
        }
        var result = new byte[cipher.Length + TagSize];
        Buffer.BlockCopy(cipher, 0, result, 0, cipher.Length);
        Buffer.BlockCopy(tag, 0, result, cipher.Length, TagSize);
        CryptographicOperations.ZeroMemory(cipher);
        return (nonce, result);
    }

    /// <summary>Dekrypterer og kontrollerer auth-tag. Kaster CryptographicException hvis tag ikke passer.</summary>
    public static byte[] Decrypt(byte[] key, byte[] nonce, byte[] cipherAndTag, byte[]? associatedData)
    {
        if (nonce.Length != NonceSize || cipherAndTag.Length < TagSize)
            throw new CryptographicException("Encrypted data has the wrong length.");

        var cipherLength = cipherAndTag.Length - TagSize;
        var cipher = new byte[cipherLength];
        var tag = new byte[TagSize];
        Buffer.BlockCopy(cipherAndTag, 0, cipher, 0, cipherLength);
        Buffer.BlockCopy(cipherAndTag, cipherLength, tag, 0, TagSize);

        var plain = new byte[cipherLength];
        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, cipher, tag, plain, associatedData);
            return plain;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plain);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cipher);
        }
    }

    public static byte[] Aad(string label) => Encoding.UTF8.GetBytes(label);
}
