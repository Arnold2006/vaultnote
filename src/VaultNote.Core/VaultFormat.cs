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

    // Grænser for de uautenticerede header-felter. De bruges før nøglen er kontrolleret, så de
    // skal være små nok til at et ændret vault.meta ikke kan tvinge dyr Argon2id eller en stor
    // allokering. Standardværdierne er 64 MiB / 3 iterationer / 2 lanes.
    public const int MaxMemoryKiB = 262144; // 256 MiB
    public const int MaxIterations = 10;
    public const int MaxParallelism = 8;
    public const int MaxMetaCipherBytes = 32 * 1024 * 1024; // 32 MiB
    public const int FixedHeaderBytes = 8 + 4 + 16 + 4 + 4 + 4 + 12 + (VaultCrypto.KeySize + VaultCrypto.TagSize) + 4 + 12;
    public const int MaxFileBytes = FixedHeaderBytes + MaxMetaCipherBytes;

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
            using var fs = VaultStorage.OpenReadNoReparse(path, "The vault.meta file is a link or junction.");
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
            };

            // Grænserne kontrolleres straks efter de tre KDF-felter, før resten af filen læses.
            // De forhindrer, at en ændret header kan tvinge appen til at bruge urimeligt meget
            // hukommelse eller tid, når nøglen udledes. Argon2id kræver mindst 8 KiB pr. lane.
            if (header.MemoryKiB < 8 || header.MemoryKiB > MaxMemoryKiB ||
                header.Iterations < 1 || header.Iterations > MaxIterations ||
                header.Parallelism < 1 || header.Parallelism > MaxParallelism ||
                header.MemoryKiB < 8 * header.Parallelism)
                throw new VaultException("The vault.meta file contains invalid parameters.");

            header.WrapNonce = br.ReadBytes(VaultCrypto.NonceSize);
            header.WrappedKey = br.ReadBytes(VaultCrypto.KeySize + VaultCrypto.TagSize);

            var metaLen = br.ReadInt32();
            // Længden skal være inden for grænsen og passe præcis til filens faktiske størrelse,
            // før der allokeres hukommelse til metadata-chifferteksten.
            if (metaLen < VaultCrypto.TagSize || metaLen > MaxMetaCipherBytes)
                throw new VaultException("The vault.meta file is damaged.");
            if (fs.Length - fs.Position != (long)VaultCrypto.NonceSize + metaLen)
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

    /// <summary>
    /// Skriver først til en ny, tilfældigt navngivet midlertidig fil i samme mappe og flytter den bagefter.
    /// CreateNew sikrer, at en på forhånd anlagt hardlink eller et link med samme navn ikke skrives igennem.
    /// </summary>
    public void Write(string finalPath)
    {
        VaultStorage.WriteAtomic(finalPath, "vault.meta", fs =>
        {
            using var bw = new BinaryWriter(fs, Encoding.UTF8, leaveOpen: true);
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
        });
    }
}
