using System.Text;

namespace VaultNote.Core;

/// <summary>
/// Den ydre header i vault.meta. Den indeholder kun salts, KDF-parametre og
/// krypterede blobs. Der står ingen filnavne, mappenavne eller kodeord i den.
/// </summary>
internal sealed class VaultHeader
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("VNVAULT1");
    private const int FormatVersion = 1;

    public byte[] Salt { get; set; } = Array.Empty<byte>();
    public int MemoryKiB { get; set; }
    public int Iterations { get; set; }
    public int Parallelism { get; set; }
    public byte[] WrapNonce { get; set; } = Array.Empty<byte>();
    public byte[] WrappedKey { get; set; } = Array.Empty<byte>();
    public byte[] MetaNonce { get; set; } = Array.Empty<byte>();
    public byte[] MetaCipher { get; set; } = Array.Empty<byte>();

    public static VaultHeader Read(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var br = new BinaryReader(fs);
            var magic = br.ReadBytes(Magic.Length);
            if (magic.Length != Magic.Length || !magic.AsSpan().SequenceEqual(Magic))
                throw new VaultException("The vault.meta file is not a VaultNote vault.");
            var version = br.ReadInt32();
            if (version != FormatVersion)
                throw new VaultException("The vault has an unknown format version.");

            var header = new VaultHeader
            {
                Salt = br.ReadBytes(VaultCrypto.SaltSize),
                MemoryKiB = br.ReadInt32(),
                Iterations = br.ReadInt32(),
                Parallelism = br.ReadInt32(),
                WrapNonce = br.ReadBytes(VaultCrypto.NonceSize),
                WrappedKey = br.ReadBytes(VaultCrypto.KeySize + VaultCrypto.TagSize),
            };

            var metaLen = br.ReadInt32();
            if (metaLen < VaultCrypto.TagSize || metaLen > 256 * 1024 * 1024)
                throw new VaultException("The vault.meta file is damaged.");

            header.MetaNonce = br.ReadBytes(VaultCrypto.NonceSize);
            header.MetaCipher = br.ReadBytes(metaLen);

            if (fs.Position != fs.Length)
                throw new VaultException("The vault.meta file is damaged.");

            if (header.Salt.Length != VaultCrypto.SaltSize ||
                header.WrapNonce.Length != VaultCrypto.NonceSize ||
                header.WrappedKey.Length != VaultCrypto.KeySize + VaultCrypto.TagSize ||
                header.MetaNonce.Length != VaultCrypto.NonceSize ||
                header.MetaCipher.Length != metaLen)
                throw new VaultException("The vault.meta file is damaged.");

            // Grænserne forhindrer, at en ændret header kan tvinge appen til at bruge urimeligt meget
            // hukommelse eller tid, når nøglen udledes.
            if (header.MemoryKiB < 8 || header.MemoryKiB > 1048576 ||
                header.Iterations < 1 || header.Iterations > 100 ||
                header.Parallelism < 1 || header.Parallelism > 64)
                throw new VaultException("The vault.meta file contains invalid parameters.");

            return header;
        }
        catch (EndOfStreamException ex)
        {
            throw new VaultException("The vault.meta file is damaged.", ex);
        }
        catch (IOException ex)
        {
            throw new VaultException("Could not read the vault.", ex);
        }
    }

    /// <summary>Skriver først til en midlertidig fil inde i boksen og flytter den bagefter.</summary>
    public void Write(string tempPath, string finalPath)
    {
        using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
        using (var bw = new BinaryWriter(fs))
        {
            bw.Write(Magic);
            bw.Write(FormatVersion);
            bw.Write(Salt);
            bw.Write(MemoryKiB);
            bw.Write(Iterations);
            bw.Write(Parallelism);
            bw.Write(WrapNonce);
            bw.Write(WrappedKey);
            bw.Write(MetaCipher.Length);
            bw.Write(MetaNonce);
            bw.Write(MetaCipher);
            bw.Flush();
            fs.Flush(true);
        }
        File.Move(tempPath, finalPath, true);
    }
}
