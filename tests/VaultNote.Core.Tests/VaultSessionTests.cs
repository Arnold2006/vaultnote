using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using VaultNote.Core;
using Xunit;

namespace VaultNote.Core.Tests;

public sealed class TempVault : IDisposable
{
    public string Dir { get; }

    public TempVault()
    {
        Dir = Path.Combine(Path.GetTempPath(), "VaultNoteTests", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Dir);
    }

    public string VaultDir => Path.Combine(Dir, "vault");

    public void Dispose()
    {
        try { Directory.Delete(Dir, true); } catch { /* testoprydning */ }
    }
}

public class VaultSessionTests
{
    private const string Password = "RigtigKode123!x";
    private const string NewPassword = "NyKode456#Langt";
    private const string LegacyShortPassword = "12345678";
    private static readonly string AnchorRoot = Path.Combine(Path.GetTempPath(), "VaultNoteTests", "anchors-" + Guid.NewGuid().ToString("N"));

    static VaultSessionTests()
    {
        // Hold rul-tilbage-kontrollerne i en midlertidig mappe, så test ikke skriver i brugerprofilen.
        VaultAnchorStore.RootDirectoryOverride = AnchorRoot;
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try { if (Directory.Exists(AnchorRoot)) Directory.Delete(AnchorRoot, true); } catch { /* testoprydning */ }
        };
    }

    private static byte[] Pw(string value) => Encoding.UTF8.GetBytes(value);

    private static string RunCmd(string arguments)
    {
        using var p = Process.Start(new ProcessStartInfo("cmd.exe", "/c " + arguments)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException("cmd failed: " + output.Trim());
        return output;
    }

    private static void CreateHardLink(string link, string target) => RunCmd($"mklink /H \"{link}\" \"{target}\"");

    private static void CreateJunction(string link, string target) => RunCmd($"mklink /J \"{link}\" \"{target}\"");

    private static void RemoveJunction(string link)
    {
        if (Directory.Exists(link)) RunCmd($"rmdir \"{link}\"");
    }

    private static void CopyDir(string src, string dst)
    {
        Directory.CreateDirectory(dst);
        foreach (var file in Directory.GetFiles(src))
            File.Copy(file, Path.Combine(dst, Path.GetFileName(file)), true);
        foreach (var dir in Directory.GetDirectories(src))
            CopyDir(dir, Path.Combine(dst, Path.GetFileName(dir)));
    }

    /// <summary>Skriver metadata om til det gamle format uden vaultId og generation.</summary>
    private static void StripAnchorFields(string vaultDir)
    {
        var metaPath = Path.Combine(vaultDir, VaultSession.MetaFileName);
        var header = VaultHeader.Read(metaPath);
        var kek = VaultCrypto.DeriveKey(Pw(Password), header.Salt, header.MemoryKiB, header.Iterations, header.Parallelism);
        var master = VaultCrypto.Decrypt(kek, header.WrapNonce, header.WrappedKey, VaultCrypto.Aad("VaultNote/wrap/v1"));
        var json = VaultCrypto.Decrypt(master, header.MetaNonce, header.MetaCipher, VaultCrypto.Aad("VaultNote/meta/v1"));
        try
        {
            var node = JsonNode.Parse(json)!.AsObject();
            Assert.True(node.Remove("vaultId"));
            Assert.True(node.Remove("generation"));
            var legacyJson = JsonSerializer.SerializeToUtf8Bytes(node, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
            var (nonce, cipher) = VaultCrypto.Encrypt(master, legacyJson, VaultCrypto.Aad("VaultNote/meta/v1"));
            header.MetaNonce = nonce;
            header.MetaCipher = cipher;
            header.Write(metaPath);
            CryptographicOperations.ZeroMemory(legacyJson);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(p => p.Length)];
        var offset = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, result, offset, p.Length);
            offset += p.Length;
        }
        return result;
    }

    private static bool DirContainsBytes(string dir, byte[] needle)
    {
        foreach (var file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
        {
            // Låsefilen er tom og holdes eksklusivt åben af sessionen, så den kan ikke læses her.
            if (string.Equals(Path.GetFileName(file), VaultSession.LockFileName, StringComparison.OrdinalIgnoreCase)) continue;
            var bytes = File.ReadAllBytes(file);
            if (bytes.AsSpan().IndexOf(needle) >= 0) return true;
        }
        return false;
    }

    private static string[] ObjectFiles(string vaultDir)
    {
        var objects = Path.Combine(vaultDir, VaultSession.ObjectsDirName);
        return Directory.Exists(objects)
            ? Directory.GetFiles(objects).Select(Path.GetFileName).Where(n => n is not null && n.EndsWith(".bin")).Select(n => n!).OrderBy(n => n).ToArray()
            : Array.Empty<string>();
    }

    [Fact]
    public void Create_MakesVaultWithOnlyOpaqueFiles()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        Assert.True(VaultSession.VaultExists(t.VaultDir));
        Assert.Empty(s.GetEntries());
        Assert.Equal(300, s.AutoLockSeconds);
        var files = Directory.GetFiles(t.VaultDir, "*", SearchOption.AllDirectories);
        Assert.Contains(files, f => f.EndsWith(VaultSession.MetaFileName));
        Assert.DoesNotContain(files, f => f.EndsWith(".tmp"));
    }

    [Fact]
    public void Create_RejectsExistingVault_ShortPassword_AndEmptyDir()
    {
        using var t = new TempVault();
        using (VaultSession.Create(t.VaultDir, Pw(Password))) { }

        Assert.Throws<VaultException>(() => VaultSession.Create(t.VaultDir, Pw(Password)));
        Assert.Throws<VaultException>(() => VaultSession.Create(Path.Combine(t.Dir, "v2"), Pw("kort")));
        Assert.Throws<VaultException>(() => VaultSession.Create(Path.Combine(t.Dir, "v3"), Pw("")));
        Assert.Throws<VaultException>(() => VaultSession.Create("", Pw(Password)));
    }

    [Fact]
    public void Unlock_WithCorrectPassword_Works_WrongPasswordFails()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.CreateFolder(null, "Billeder");
        }

        var metaBefore = File.ReadAllBytes(Path.Combine(t.VaultDir, VaultSession.MetaFileName));

        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw("ForkertKode123")));
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw("")));
        Assert.Equal(metaBefore, File.ReadAllBytes(Path.Combine(t.VaultDir, VaultSession.MetaFileName)));

        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        var entry = Assert.Single(s2.GetEntries());
        Assert.Equal("Billeder", entry.Name);
        Assert.True(entry.IsFolder);
    }

    [Fact]
    public void Import_Read_Roundtrip_AllKinds()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        var txt = Encoding.UTF8.GetBytes("Hej Ole – æøå og emoji 📷");
        var pdf = new byte[] { 0x25, 0x50, 0x44, 0x46, 0x2D, 0x31, 0x2E, 0x37 };
        var jpg = RandomNumberGenerator.GetBytes(4096);

        var eTxt = s.ImportFile(null, "noter.txt", txt);
        var ePdf = s.ImportFile(null, "kontrakt.PDF", pdf);
        var eJpg = s.ImportFile(null, "bryllup.jpg", jpg);
        var eBin = s.ImportFile(null, "rådata.bin", new byte[] { 1, 2, 3 });

        Assert.Equal("txt", eTxt.Kind);
        Assert.Equal("pdf", ePdf.Kind);
        Assert.Equal("image", eJpg.Kind);
        Assert.Equal("other", eBin.Kind);
        Assert.Equal(txt.Length, eTxt.Size);

        Assert.Equal(txt, s.ReadFile(eTxt.Id));
        Assert.Equal(pdf, s.ReadFile(ePdf.Id));
        Assert.Equal(jpg, s.ReadFile(eJpg.Id));
        Assert.Equal(new byte[] { 1, 2, 3 }, s.ReadFile(eBin.Id));

        // Ingen klartekst på disken: hverken filnavne, mappenavne eller indhold.
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("noter.txt")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("kontrakt.PDF")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("bryllup.jpg")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("Hej Ole")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes(Password)));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("txt")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("\"name\"")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("VaultMetadata")));

        // Objektfilerne har tilfældige navne uden forbindelse til originalnavnet.
        var objs = ObjectFiles(t.VaultDir);
        Assert.Equal(4, objs.Length);
        Assert.All(objs, n => Assert.Matches("^[0-9a-f]{32}\\.bin$", n));
    }

    [Fact]
    public void Import_EmptyFile_Works()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var e = s.ImportFile(null, "tom.txt", Array.Empty<byte>());
        Assert.Equal(0, e.Size);
        Assert.Empty(s.ReadFile(e.Id));
    }

    [Fact]
    public void Encryption_UsesRandomNoncePerFile()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var data = Encoding.UTF8.GetBytes("Samme indhold hver gang");

        var a = s.ImportFile(null, "a.txt", data);
        var b = s.ImportFile(null, "b.txt", data);

        var objects = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName);
        var bytesA = File.ReadAllBytes(Path.Combine(objects, a.ObjectId + ".bin"));
        var bytesB = File.ReadAllBytes(Path.Combine(objects, b.ObjectId + ".bin"));

        Assert.NotEqual(bytesA, bytesB);
        // Nonce (12 bytes) og auth-tag (16 bytes) er forskellige.
        Assert.NotEqual(bytesA.Take(12), bytesB.Take(12));
        Assert.NotEqual(bytesA.TakeLast(16), bytesB.TakeLast(16));
        // Samme længde: 12 nonce + klartekst + 16 tag. Intet overhead ud over det.
        Assert.Equal(12 + data.Length + 16, bytesA.Length);

        // Nyt objekt for samme fil efter gem får også ny nonce.
        s.UpdateText(a.Id, "Samme indhold hver gang");
        var updated = s.FindEntry(a.Id)!;
        Assert.NotEqual(a.ObjectId, updated.ObjectId);
    }

    [Fact]
    public void TamperedObject_IsRejected()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var e = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("Hemmeligt indhold"));
        var path = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName, e.ObjectId + ".bin");

        // Ændr én bit i ciphertext.
        var bytes = File.ReadAllBytes(path);
        bytes[15] ^= 0x01;
        File.WriteAllBytes(path, bytes);

        Assert.Throws<VaultException>(() => s.ReadFile(e.Id));

        // Ændr auth-tag.
        bytes = File.ReadAllBytes(path);
        bytes[15] ^= 0x01;
        bytes[^1] ^= 0x80;
        File.WriteAllBytes(path, bytes);
        Assert.Throws<VaultException>(() => s.ReadFile(e.Id));
    }

    [Fact]
    public void SwappedObjectFiles_AreRejected_BecauseOfAssociatedData()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var a = s.ImportFile(null, "a.txt", Encoding.UTF8.GetBytes("Første fil"));
        var b = s.ImportFile(null, "b.txt", Encoding.UTF8.GetBytes("Anden fil"));

        var objects = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName);
        var pathA = Path.Combine(objects, a.ObjectId + ".bin");
        var pathB = Path.Combine(objects, b.ObjectId + ".bin");
        var tmp = Path.Combine(objects, "swap.tmp");
        File.Move(pathA, tmp);
        File.Move(pathB, pathA);
        File.Move(tmp, pathB);

        Assert.Throws<VaultException>(() => s.ReadFile(a.Id));
        Assert.Throws<VaultException>(() => s.ReadFile(b.Id));

        // En trunkeret fil afvises også pænt.
        File.WriteAllBytes(pathA, new byte[5]);
        Assert.Throws<VaultException>(() => s.ReadFile(a.Id));
    }

    [Fact]
    public void TamperedMetadata_IsRejected()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("Hej"));
        }
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var bytes = File.ReadAllBytes(metaPath);
        bytes[^5] ^= 0x01;
        File.WriteAllBytes(metaPath, bytes);

        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));

        // Trunkeret header afvises.
        File.WriteAllBytes(metaPath, new byte[10]);
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
    }

    [Fact]
    public void Folders_Nested_And_RecursiveDelete()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        var root = s.CreateFolder(null, "Kunder");
        var sub = s.CreateFolder(root.Id, "Jensen");
        var f1 = s.ImportFile(sub.Id, "kontrakt.pdf", new byte[] { 1, 2, 3 });
        var f2 = s.ImportFile(root.Id, "notat.txt", Encoding.UTF8.GetBytes("hej"));
        var keep = s.ImportFile(null, "top.txt", Encoding.UTF8.GetBytes("bliv her"));

        Assert.Equal(3, ObjectFiles(t.VaultDir).Length);

        // Slet undermappe: kun dens fil forsvinder.
        s.DeleteEntry(sub.Id);
        Assert.Equal(2, ObjectFiles(t.VaultDir).Length);
        Assert.Null(s.FindEntry(sub.Id));
        Assert.Null(s.FindEntry(f1.Id));
        Assert.DoesNotContain(ObjectFiles(t.VaultDir), n => n == f1.ObjectId + ".bin");
        Assert.Equal(3, s.GetEntries().Count);

        // Slet rodmappe: dens fil forsvinder også.
        s.DeleteEntry(root.Id);
        Assert.Equal(1, ObjectFiles(t.VaultDir).Length);
        Assert.Null(s.FindEntry(f2.Id));
        Assert.NotNull(s.FindEntry(keep.Id));
        Assert.Equal(Encoding.UTF8.GetBytes("bliv her"), s.ReadFile(keep.Id));

        // Kan ikke oprette i en fil eller i en slettet mappe.
        Assert.Throws<VaultException>(() => s.CreateFolder(keep.Id, "X"));
        Assert.Throws<VaultException>(() => s.CreateFolder(root.Id, "X"));
    }

    [Fact]
    public void Names_AreValidated_AndDuplicatesRejected()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        s.CreateFolder(null, "Mappe");
        s.ImportFile(null, "note.txt", new byte[] { 1 });

        Assert.Throws<VaultException>(() => s.CreateFolder(null, "mappe")); // ens uanset store/små bogstaver
        Assert.Throws<VaultException>(() => s.ImportFile(null, "NOTE.TXT", new byte[] { 2 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "note.txt", new byte[] { 2 }));

        // Samme navn i forskellige mapper er tilladt.
        var folder = s.GetEntries().Single(e => e.IsFolder);
        var inFolder = s.ImportFile(folder.Id, "note.txt", new byte[] { 3 });
        Assert.Equal(folder.Id, inFolder.ParentId);

        Assert.Throws<VaultException>(() => s.ImportFile(null, "", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "   ", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "../ude.txt", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "a/b.txt", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "a\\b.txt", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "..", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, new string('a', 101), new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "a:b.txt", new byte[] { 1 }));

        // Intet blev skrevet ved afvisningerne. Objekter: kun de to gyldige filer.
        Assert.Equal(2, ObjectFiles(t.VaultDir).Length);
    }

    [Fact]
    public void TooLargeFile_IsRejected_WithoutLeavingData()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        var tooBig = new byte[VaultSession.MaxPlaintextBytes + 1];
        var ex = Assert.Throws<VaultException>(() => s.ImportFile(null, "stor.bin", tooBig));
        Assert.Contains("50 MB", ex.Message);
        Assert.Empty(s.GetEntries());
        Assert.Empty(ObjectFiles(t.VaultDir));

        // Præcis 50 MB er tilladt (grænsen er "op til ca. 50 MB").
        var max = new byte[VaultSession.MaxPlaintextBytes];
        max[0] = 7;
        max[^1] = 9;
        var e = s.ImportFile(null, "stor.bin", max);
        Assert.Equal(VaultSession.MaxPlaintextBytes, e.Size);
        var read = s.ReadFile(e.Id);
        Assert.Equal(7, read[0]);
        Assert.Equal(9, read[^1]);

        // Også ved gem af for meget indhold.
        Assert.Throws<VaultException>(() => s.WriteFileContent(e.Id, tooBig));
    }

    [Fact]
    public void OversizedObjectFile_IsRejected_WithoutReadingTheWholeFile()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("lille"));
        var other = s.ImportFile(null, "other.txt", Encoding.UTF8.GetBytes("ok"));
        var objectPath = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName, note.ObjectId + ".bin");
        var maxObjectBytes = VaultSession.MaxPlaintextBytes + VaultCrypto.NonceSize + VaultCrypto.TagSize;

        // En objektfil, der er større end 50 MB + nonce + tag, må ikke læses ind i hukommelsen.
        using (var fs = new FileStream(objectPath, FileMode.Create, FileAccess.Write, FileShare.None))
            fs.SetLength(maxObjectBytes + 1);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var ex = Assert.Throws<VaultException>(() => s.ReadFile(note.Id));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Contains("too large", ex.Message);
        Assert.True(allocated < 1_000_000, "ReadFile allocated " + allocated + " bytes for an oversized object file.");

        // Den overstørrede fil ligger stadig i boksen, og andre filer kan stadig læses.
        Assert.Equal(maxObjectBytes + 1, new FileInfo(objectPath).Length);
        Assert.Equal("ok", Encoding.UTF8.GetString(s.ReadFile(other.Id)));
        s.Lock();
        using var reopened = VaultSession.Unlock(t.VaultDir, Pw(Password));
        var reopenedEx = Assert.Throws<VaultException>(() => reopened.ReadFile(note.Id));
        Assert.Contains("too large", reopenedEx.Message);
        Assert.Equal("ok", Encoding.UTF8.GetString(reopened.ReadFile(other.Id)));
    }

    [Fact]
    public void Export_WritesPlaintextCopy_ToChosenPath()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var data = RandomNumberGenerator.GetBytes(10000);
        var e = s.ImportFile(null, "billede.jpg", data);

        var exportPath = Path.Combine(t.Dir, "eksport", "billede.jpg");
        Directory.CreateDirectory(Path.GetDirectoryName(exportPath)!);
        s.ExportFile(e.Id, exportPath);

        Assert.Equal(data, File.ReadAllBytes(exportPath));
        // Boksen er stadig kun krypteret.
        Assert.False(DirContainsBytes(t.VaultDir, data.AsSpan(0, 64).ToArray()));

        // Eksport til en sti, der ikke kan skrives, giver en pæn fejl.
        Assert.Throws<VaultException>(() => s.ExportFile(e.Id, Path.Combine(t.Dir, "findes-ikke", "x.bin")));
        // Eksport af mappe eller ukendt id afvises.
        var folder = s.CreateFolder(null, "M");
        Assert.Throws<VaultException>(() => s.ExportFile(folder.Id, exportPath));
        Assert.Throws<VaultException>(() => s.ExportFile("findesikke", exportPath));
    }

    [Fact]
    public void UpdateText_And_Rename_PersistAcrossUnlock()
    {
        using var t = new TempVault();
        string id;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            var e = s.ImportFile(null, "kladde.txt", Encoding.UTF8.GetBytes("første"));
            id = e.Id;
            var updated = s.UpdateText(id, "ændret tekst\nlinje 2");
            Assert.Equal("kladde.txt", updated.Name);
            Assert.Equal(Encoding.UTF8.GetByteCount("ændret tekst\nlinje 2"), updated.Size);
            Assert.True(updated.Modified >= updated.Created);

            var renamed = s.RenameEntry(id, "endelig.pdf");
            Assert.Equal("endelig.pdf", renamed.Name);
            Assert.Equal("pdf", renamed.Kind);
            Assert.Equal(id, renamed.Id);
            Assert.Throws<VaultException>(() => s.RenameEntry(id, "ugyldig/navn"));
        }

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            var e = s.FindEntry(id)!;
            Assert.Equal("endelig.pdf", e.Name);
            Assert.Equal("ændret tekst\nlinje 2", Encoding.UTF8.GetString(s.ReadFile(id)));
            Assert.Single(ObjectFiles(t.VaultDir)); // gammelt objekt er ryddet op
        }
    }

    [Fact]
    public void ChangePassword_ReKeysWholeVault()
    {
        using var t = new TempVault();
        string folderId, txtId, jpgId;
        var jpgData = RandomNumberGenerator.GetBytes(5000);
        string[] oldObjects;

        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.AutoLockSeconds = 60;
            folderId = s.CreateFolder(null, "Foto").Id;
            txtId = s.ImportFile(folderId, "note.txt", Encoding.UTF8.GetBytes("hemmelig tekst")).Id;
            jpgId = s.ImportFile(folderId, "b.jpg", jpgData).Id;
            oldObjects = ObjectFiles(t.VaultDir);
            Assert.Equal(2, oldObjects.Length);

            // Forkert nuværende kodeord ændrer intet.
            Assert.Throws<VaultException>(() => s.ChangePassword(Pw("ForkertKode123"), Pw(NewPassword)));
            Assert.Throws<VaultException>(() => s.ChangePassword(Pw(Password), Pw("kort")));
            Assert.Equal(oldObjects, ObjectFiles(t.VaultDir));

            s.ChangePassword(Pw(Password), Pw(NewPassword));

            // Alle objektfiler er nye, og de gamle er væk.
            var newObjects = ObjectFiles(t.VaultDir);
            Assert.Equal(2, newObjects.Length);
            Assert.Empty(newObjects.Intersect(oldObjects));

            // Data er intakte med det samme.
            Assert.Equal("hemmelig tekst", Encoding.UTF8.GetString(s.ReadFile(txtId)));
            Assert.Equal(jpgData, s.ReadFile(jpgId));
            Assert.Equal(60, s.AutoLockSeconds);
        }

        // Gammelt kodeord virker ikke. Nyt virker, og alt er der.
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(NewPassword)))
        {
            Assert.Equal(60, s.AutoLockSeconds);
            var entries = s.GetEntries();
            Assert.Equal(3, entries.Count);
            Assert.Equal("Foto", entries.Single(e => e.Id == folderId).Name);
            Assert.Equal("note.txt", entries.Single(e => e.Id == txtId).Name);
            Assert.Equal(jpgData, s.ReadFile(jpgId));
            Assert.Equal(2, Directory.GetFiles(Path.Combine(t.VaultDir, VaultSession.ObjectsDirName)).Length);
        }

        // Skift tilbage igen virker også.
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(NewPassword)))
        {
            s.ChangePassword(Pw(NewPassword), Pw(Password));
        }
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Equal("hemmelig tekst", Encoding.UTF8.GetString(s.ReadFile(txtId)));
        }
    }

    [Fact]
    public void AutoLockSetting_IsEncryptedAndPersisted()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password), autoLockSeconds: 180))
        {
            Assert.Equal(180, s.AutoLockSeconds);
            s.AutoLockSeconds = 30;
            s.AutoLockSeconds = 0; // slået fra
            Assert.Equal(0, s.AutoLockSeconds);
            s.AutoLockSeconds = 5; // for lavt -> mindst 10
            Assert.Equal(10, s.AutoLockSeconds);
            s.AutoLockSeconds = 30;
        }

        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("autoLock")));

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Equal(30, s.AutoLockSeconds);
        }
    }

    [Fact]
    public void ThemeSetting_IsEncryptedAndPersisted()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            Assert.Equal("system", s.Theme);
            s.Theme = "dark";
            Assert.Equal("dark", s.Theme);
            s.Theme = "Light"; // store bogstaver og mellemrum accepteres
            Assert.Equal("light", s.Theme);
            Assert.Throws<VaultException>(() => s.Theme = "blue");
            Assert.Equal("light", s.Theme);
            s.Theme = "dark";
        }

        // Temaet ligger kun i den krypterede metadata, ikke som klartekst i boksmappen.
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("dark")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("theme")));

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Equal("dark", s.Theme);
        }
    }

    [Fact]
    public void Lock_ClearsKeyAndPlaintext_AndBlocksAccess()
    {
        using var t = new TempVault();
        var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var e = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("meget hemmeligt"));

        var keyBuffer = s.ProtectedKeyBufferForTests!;
        Assert.Equal(0, keyBuffer.Length % MemoryProtection.BlockSize);
        Assert.Contains(keyBuffer, b => b != 0);
        // Den beskyttede buffer kan dekrypteres igen til den 32-byte nøgle, mens boksen er åben.
        var plainKey = MemoryProtection.UnprotectInMemory(keyBuffer);
        Assert.Equal(32, plainKey.Length);
        CryptographicOperations.ZeroMemory(plainKey);

        s.Lock();

        // Nøglen er nulstillet i hukommelsen.
        Assert.All(keyBuffer, b => Assert.Equal(0, b));
        Assert.Null(s.ProtectedKeyBufferForTests);
        Assert.True(s.IsLocked);

        // Alle handlinger afvises efter lås.
        Assert.Throws<VaultException>(() => s.GetEntries());
        Assert.Throws<VaultException>(() => s.ReadFile(e.Id));
        Assert.Throws<VaultException>(() => s.ImportFile(null, "x.txt", new byte[] { 1 }));
        Assert.Throws<VaultException>(() => s.UpdateText(e.Id, "x"));
        Assert.Throws<VaultException>(() => s.CreateFolder(null, "x"));
        Assert.Throws<VaultException>(() => s.DeleteEntry(e.Id));
        Assert.Throws<VaultException>(() => s.ChangePassword(Pw(Password), Pw(NewPassword)));
        Assert.Throws<VaultException>(() => s.ExportFile(e.Id, Path.Combine(t.Dir, "x.txt")));
        Assert.Throws<VaultException>(() => { var _ = s.AutoLockSeconds; });
        Assert.Throws<VaultException>(() => s.AutoLockSeconds = 60);
        Assert.Throws<VaultException>(() => { var _ = s.Theme; });
        Assert.Throws<VaultException>(() => s.Theme = "dark");

        // Lås igen og Dispose er ufarlige.
        s.Lock();
        s.Dispose();

        // Boksen kan åbnes igen, og intet er gået tabt.
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal("meget hemmeligt", Encoding.UTF8.GetString(s2.ReadFile(e.Id)));
    }

    [Fact]
    public void MoveEntry_MovesBetweenFolders_AndRejectsInvalidTargets()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var a = s.CreateFolder(null, "A");
        var b = s.CreateFolder(null, "B");
        var sub = s.CreateFolder(a.Id, "Under");
        var file = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("flyt mig"));
        var other = s.ImportFile(b.Id, "NOTE.TXT", Encoding.UTF8.GetBytes("anden"));
        var objectsBefore = ObjectFiles(t.VaultDir);

        // Flyt en fil fra roden til A. Indholdet er uændret, og der kommer ingen nye objektfiler.
        var moved = s.MoveEntry(file.Id, a.Id);
        Assert.Equal(a.Id, moved.ParentId);
        Assert.Equal(file.Id, moved.Id);
        Assert.Equal("flyt mig", Encoding.UTF8.GetString(s.ReadFile(file.Id)));
        Assert.Equal(objectsBefore, ObjectFiles(t.VaultDir));

        // Navnet er nu optaget i A.
        Assert.Throws<VaultException>(() => s.ImportFile(a.Id, "note.txt", new byte[] { 1 }));

        // Flyt mappen A ind i B. Undermappen og filen følger med.
        var movedFolder = s.MoveEntry(a.Id, b.Id);
        Assert.Equal(b.Id, movedFolder.ParentId);
        Assert.Equal(a.Id, s.FindEntry(sub.Id)!.ParentId);
        Assert.Equal(a.Id, s.FindEntry(file.Id)!.ParentId);

        // En mappe kan ikke flyttes ind i sig selv, en undermappe eller en fil.
        Assert.Throws<VaultException>(() => s.MoveEntry(b.Id, b.Id));
        Assert.Throws<VaultException>(() => s.MoveEntry(b.Id, sub.Id));
        Assert.Throws<VaultException>(() => s.MoveEntry(sub.Id, sub.Id));
        Assert.Throws<VaultException>(() => s.MoveEntry(other.Id, file.Id));
        Assert.Throws<VaultException>(() => s.MoveEntry(other.Id, "findesikke"));
        Assert.Throws<VaultException>(() => s.MoveEntry("findesikke", a.Id));

        // Navnekollision i målmappen afvises, også mod roden.
        s.CreateFolder(null, "Under");
        Assert.Throws<VaultException>(() => s.MoveEntry(sub.Id, null));
        Assert.Equal(a.Id, s.FindEntry(sub.Id)!.ParentId);

        // Flyt tilbage til roden, og flyt en undermappe til B.
        var back = s.MoveEntry(file.Id, null);
        Assert.Null(back.ParentId);
        var movedSub = s.MoveEntry(sub.Id, b.Id);
        Assert.Equal(b.Id, movedSub.ParentId);

        // Flytning til samme mappe er en ufarlig no-op.
        var same = s.MoveEntry(sub.Id, b.Id);
        Assert.Equal(b.Id, same.ParentId);

        // Alt ligger stadig kun krypteret, og ændringerne huskes efter lås.
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("flyt mig")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("note.txt")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("Under")));
        s.Lock();
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Null(s2.FindEntry(file.Id)!.ParentId);
        Assert.Equal(b.Id, s2.FindEntry(sub.Id)!.ParentId);
        Assert.Equal(b.Id, s2.FindEntry(a.Id)!.ParentId);
        Assert.Equal("flyt mig", Encoding.UTF8.GetString(s2.ReadFile(file.Id)));
    }

    [Fact]
    public void MoveVault_MovesEncryptedVault_AndSessionKeepsWorking()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var folder = s.CreateFolder(null, "Foto");
        var txt = s.ImportFile(folder.Id, "note.txt", Encoding.UTF8.GetBytes("hemmelig tekst"));
        var jpgData = RandomNumberGenerator.GetBytes(4000);
        var jpg = s.ImportFile(null, "billede.jpg", jpgData);

        var newDir = Path.Combine(t.Dir, "ny-boks");
        s.MoveVaultTo(newDir);

        // Boksen ligger nu i den nye mappe, og den gamle er væk.
        Assert.False(Directory.Exists(t.VaultDir));
        Assert.True(VaultSession.VaultExists(newDir));
        Assert.Equal(newDir, s.VaultDirectory);
        Assert.Equal(2, ObjectFiles(newDir).Length);

        // Sessionen virker videre efter flytningen.
        Assert.Equal("hemmelig tekst", Encoding.UTF8.GetString(s.ReadFile(txt.Id)));
        Assert.Equal(jpgData, s.ReadFile(jpg.Id));
        var added = s.ImportFile(folder.Id, "efter.txt", Encoding.UTF8.GetBytes("efter flyt"));
        Assert.Equal(3, ObjectFiles(newDir).Length);

        // Intet klartekst i den nye mappe.
        Assert.False(DirContainsBytes(newDir, Encoding.UTF8.GetBytes("hemmelig tekst")));
        Assert.False(DirContainsBytes(newDir, Encoding.UTF8.GetBytes("note.txt")));
        Assert.False(DirContainsBytes(newDir, Encoding.UTF8.GetBytes("Foto")));
        Assert.False(DirContainsBytes(newDir, Encoding.UTF8.GetBytes(Password)));

        s.Lock();

        // Boksen kan låses op på den nye sti med samme kodeord, og den gamle sti er tom.
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        using (var s2 = VaultSession.Unlock(newDir, Pw(Password)))
        {
            Assert.Equal(4, s2.GetEntries().Count);
            Assert.Equal("hemmelig tekst", Encoding.UTF8.GetString(s2.ReadFile(txt.Id)));
            Assert.Equal(jpgData, s2.ReadFile(jpg.Id));
            Assert.Equal("efter flyt", Encoding.UTF8.GetString(s2.ReadFile(added.Id)));
        }
    }

    [Fact]
    public void MoveVault_RejectsNonEmptyTarget_AndLeavesVaultUntouched()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var txt = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("bliv her"));

        var busy = Path.Combine(t.Dir, "fyldt");
        Directory.CreateDirectory(busy);
        File.WriteAllText(Path.Combine(busy, "noget.txt"), "andet indhold");

        var ex = Assert.Throws<VaultException>(() => s.MoveVaultTo(busy));
        Assert.Contains("not empty", ex.Message);

        // Intet er flyttet, og målmappen er urørt.
        Assert.True(VaultSession.VaultExists(t.VaultDir));
        Assert.Equal(t.VaultDir, s.VaultDirectory);
        Assert.Equal("bliv her", Encoding.UTF8.GetString(s.ReadFile(txt.Id)));
        Assert.Single(Directory.GetFiles(busy));
        Assert.Equal("andet indhold", File.ReadAllText(Path.Combine(busy, "noget.txt")));
        Assert.Equal(1, ObjectFiles(t.VaultDir).Length);

        // En mappe med en fil i er også "ikke tom".
        var other = Path.Combine(t.Dir, "anden-boks");
        Directory.CreateDirectory(other);
        File.WriteAllBytes(Path.Combine(other, VaultSession.MetaFileName), new byte[] { 1, 2, 3 });
        Assert.Throws<VaultException>(() => s.MoveVaultTo(other));
        Assert.True(VaultSession.VaultExists(t.VaultDir));

        // Samme mappe, undermappe til boksen og en mappe der omslutter boksen afvises.
        Assert.Throws<VaultException>(() => s.MoveVaultTo(t.VaultDir));
        Assert.Throws<VaultException>(() => s.MoveVaultTo(Path.Combine(t.VaultDir, "inde")));
        Assert.Throws<VaultException>(() => s.MoveVaultTo(t.Dir));
        Assert.Throws<VaultException>(() => s.MoveVaultTo(""));
        Assert.True(VaultSession.VaultExists(t.VaultDir));
    }

    [Fact]
    public void MoveVault_EmptyVault_And_ExistingEmptyTarget_Work()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));

        // En tom boks med en tom målmappe, der allerede findes.
        var target = Path.Combine(t.Dir, "tom");
        Directory.CreateDirectory(target);
        s.MoveVaultTo(target);

        Assert.False(Directory.Exists(t.VaultDir));
        Assert.True(VaultSession.VaultExists(target));
        Assert.Empty(s.GetEntries());
        Assert.Equal(target, s.VaultDirectory);

        var e = s.ImportFile(null, "a.txt", Encoding.UTF8.GetBytes("efter"));
        s.Lock();
        using var s2 = VaultSession.Unlock(target, Pw(Password));
        Assert.Equal("efter", Encoding.UTF8.GetString(s2.ReadFile(e.Id)));
    }

    [Fact]
    public void TamperedKdfParameters_AreRejected_WithoutRunningArgon2()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password))) { s.ImportFile(null, "a.txt", new byte[] { 1 }); }
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var original = File.ReadAllBytes(metaPath);

        // Header: 8 bytes magi + 4 bytes version + 16 bytes salt. Derefter MemoryKiB, Iterations, Parallelism.
        const int memoryOffset = 8 + 4 + 16;
        const int iterationsOffset = memoryOffset + 4;
        const int parallelismOffset = iterationsOffset + 4;

        static void Patch(byte[] bytes, int offset, int value) =>
            BitConverter.GetBytes(value).CopyTo(bytes, offset);

        void Reject(string field, int offset, int value)
        {
            var patched = (byte[])original.Clone();
            Patch(patched, offset, value);
            File.WriteAllBytes(metaPath, patched);
            var before = GC.GetAllocatedBytesForCurrentThread();
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Contains("invalid parameters", ex.Message);
            Assert.True(allocated < 1_000_000, field + " allocated " + allocated + " bytes before rejection.");
        }

        // Grænserne er nu 256 MiB, 10 iterationer og 8 lanes. Alt over afvises før Argon2id.
        Reject("memory over limit", memoryOffset, VaultHeader.MaxMemoryKiB + 1);
        Reject("memory int.Max", memoryOffset, int.MaxValue);
        Reject("iterations over limit", iterationsOffset, VaultHeader.MaxIterations + 1);
        Reject("iterations old maximum", iterationsOffset, 100);
        Reject("parallelism over limit", parallelismOffset, VaultHeader.MaxParallelism + 1);
        Reject("parallelism zero", parallelismOffset, 0);
        // Argon2id kræver mindst 8 KiB hukommelse pr. lane (standard er 2 lanes).
        Reject("memory below lanes", memoryOffset, 8);

        // Præcis grænserne (256 MiB, 10 iterationer, 8 lanes) accepteres af header-læsningen;
        // selve Argon2id køres ikke i denne test.
        var atLimit = (byte[])original.Clone();
        Patch(atLimit, memoryOffset, VaultHeader.MaxMemoryKiB);
        Patch(atLimit, iterationsOffset, VaultHeader.MaxIterations);
        Patch(atLimit, parallelismOffset, VaultHeader.MaxParallelism);
        File.WriteAllBytes(metaPath, atLimit);
        var parsed = VaultHeader.Read(metaPath);
        Assert.Equal(VaultHeader.MaxMemoryKiB, parsed.MemoryKiB);
        Assert.Equal(VaultHeader.MaxIterations, parsed.Iterations);
        Assert.Equal(VaultHeader.MaxParallelism, parsed.Parallelism);

        // Den oprindelige header virker stadig.
        File.WriteAllBytes(metaPath, original);
        using (var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Single(s2.GetEntries());
        }
    }

    [Fact]
    public void TamperedMetaLength_IsRejected_WithoutLargeAllocation()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password))) { s.ImportFile(null, "a.txt", new byte[] { 1 }); }
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var original = File.ReadAllBytes(metaPath);
        const int metaLenOffset = 100;

        void Reject(string label, byte[] data)
        {
            File.WriteAllBytes(metaPath, data);
            var before = GC.GetAllocatedBytesForCurrentThread();
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.Contains("damaged", ex.Message);
            Assert.True(allocated < 1_000_000, label + " allocated " + allocated + " bytes before rejection.");
        }

        // Over grænsen (32 MiB) på en lille fil: afvises før allokering.
        var over = (byte[])original.Clone();
        BitConverter.GetBytes(VaultHeader.MaxMetaCipherBytes + 1).CopyTo(over, metaLenOffset);
        Reject("metaLen over cap", over);

        // Inden for grænsen, men større end den faktiske fil: afvises før allokering.
        var mismatch = (byte[])original.Clone();
        BitConverter.GetBytes(VaultHeader.MaxMetaCipherBytes).CopyTo(mismatch, metaLenOffset);
        Reject("metaLen larger than file", mismatch);

        // For lille og den gamle værdi på 256 MiB afvises også.
        var tinyLen = (byte[])original.Clone();
        BitConverter.GetBytes(VaultCrypto.TagSize - 1).CopyTo(tinyLen, metaLenOffset);
        Reject("metaLen too small", tinyLen);
        var oldHuge = (byte[])original.Clone();
        BitConverter.GetBytes(256 * 1024 * 1024).CopyTo(oldHuge, metaLenOffset);
        Reject("metaLen 256 MiB", oldHuge);

        // En trunkeret eller forlænget fil afvises, før chifferteksten læses.
        Reject("truncated file", original.Take(original.Length - 1).ToArray());
        Reject("appended byte", original.Concat(new byte[] { 0 }).ToArray());

        // Den oprindelige header virker stadig.
        File.WriteAllBytes(metaPath, original);
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Single(s2.GetEntries());
    }

    [Fact]
    public void HugeMetadataFile_IsRejected_WhenPreviousCopyIsRead()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("data"));
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var original = File.ReadAllBytes(metaPath);

        using (var fs = new FileStream(metaPath, FileMode.Create, FileAccess.Write, FileShare.None))
            fs.SetLength(VaultHeader.MaxFileBytes + 1);

        var before = GC.GetAllocatedBytesForCurrentThread();
        var ex = Assert.Throws<VaultException>(() => s.Theme = "dark");
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Contains("too large", ex.Message);
        Assert.True(allocated < 1_000_000, "Save allocated " + allocated + " bytes for an oversized vault.meta file.");
        Assert.Equal("system", s.Theme);
        Assert.Equal("data", Encoding.UTF8.GetString(s.ReadFile(note.Id)));

        var cpEx = Assert.Throws<VaultException>(() => s.ChangePassword(Pw(Password), Pw(NewPassword)));
        Assert.Contains("too large", cpEx.Message);

        // Efter gendannelse af den rigtige fil virker både læsning og en ny gemning igen.
        File.WriteAllBytes(metaPath, original);
        Assert.Equal("data", Encoding.UTF8.GetString(s.ReadFile(note.Id)));
        s.Theme = "dark";
        Assert.Equal("dark", s.Theme);
    }

    [Fact]
    public void MetadataSave_UsesFreshNonce_EveryTime()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);

        s.AutoLockSeconds = 60;
        var first = File.ReadAllBytes(metaPath);
        s.AutoLockSeconds = 300;
        var second = File.ReadAllBytes(metaPath);
        s.AutoLockSeconds = 60;
        var third = File.ReadAllBytes(metaPath);

        // Samme metadata (60) giver to helt forskellige filer, fordi nonce er ny hver gang.
        Assert.NotEqual(first, third);
        Assert.NotEqual(first, second);
        // Header er ens (samme salt og wrapped key), men meta-nonce og -ciphertext er forskellige.
        var nonceOffset = 8 + 4 + 16 + 4 + 4 + 4 + 12 + (32 + 16);
        Assert.NotEqual(first.Skip(nonceOffset).Take(12), third.Skip(nonceOffset).Take(12));
        Assert.Equal(first.Take(nonceOffset), third.Take(nonceOffset));
    }

    [Fact]
    public void ReKey_UsesNewKeyAndFreshNonces_ForEveryObject()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var data = Encoding.UTF8.GetBytes("samme indhold før og efter re-key");
        var e = s.ImportFile(null, "note.txt", data);
        var objects = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName);
        var before = File.ReadAllBytes(Path.Combine(objects, e.ObjectId + ".bin"));

        s.ChangePassword(Pw(Password), Pw(NewPassword));

        var afterEntry = s.FindEntry(e.Id)!;
        var after = File.ReadAllBytes(Path.Combine(objects, afterEntry.ObjectId + ".bin"));
        Assert.NotEqual(e.ObjectId, afterEntry.ObjectId);
        // Ny nonce (12 bytes) og helt nyt ciphertext/tag, selv om klarteksten er den samme.
        Assert.NotEqual(before.Take(12), after.Take(12));
        Assert.NotEqual(before, after);
        Assert.Equal(data, s.ReadFile(e.Id));
    }

    [Fact]
    public void Export_ToLockedDestination_FailsSafely_WithoutDamagingExistingFile()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var e = s.ImportFile(null, "hemmelig.txt", Encoding.UTF8.GetBytes("hemmeligt indhold"));

        var dest = Path.Combine(t.Dir, "laast.txt");
        File.WriteAllText(dest, "brugerens eksisterende fil");

        // Lås filen fra en anden stream, så eksporten ikke kan skrive.
        using (var hold = new FileStream(dest, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.Throws<VaultException>(() => s.ExportFile(e.Id, dest));
        }

        // Den eksisterende fil er urørt, og der ligger ingen delvis klartekst.
        Assert.Equal("brugerens eksisterende fil", File.ReadAllText(dest));
    }

    [Fact]
    public void MemoryProtection_ProtectsAndUnprotects_InMemory()
    {
        var data = Encoding.UTF8.GetBytes("hemmelig klartekst i hukommelsen");
        var original = (byte[])data.Clone();

        var protectedData = MemoryProtection.ProtectInMemory(data);
        Assert.NotEqual(data, protectedData);
        Assert.Equal(0, protectedData.Length % MemoryProtection.BlockSize);
        // Klarteksten kan ikke findes direkte i den beskyttede buffer.
        Assert.True(protectedData.AsSpan().IndexOf(original) < 0);

        var roundtrip = MemoryProtection.UnprotectInMemory(protectedData);
        Assert.Equal(original, roundtrip);
        CryptographicOperations.ZeroMemory(roundtrip);
        CryptographicOperations.ZeroMemory(original);

        // Forkert længde afvises.
        Assert.Throws<CryptographicException>(() => MemoryProtection.UnprotectInMemory(new byte[] { 1, 2, 3 }));

        // LockedBuffer nulstiller indholdet og frigiver låsen ved Dispose (VirtualLock kan afvises uden fejl).
        var copy = Encoding.UTF8.GetBytes("aktiv klartekst");
        var locked = new LockedBuffer(copy);
        _ = locked.IsVirtualLocked;
        locked.Dispose();
        Assert.All(copy, b => Assert.Equal(0, b));
        Assert.All(locked.Bytes, b => Assert.Equal(0, b));
    }

    [Fact]
    public void SecuritySettings_DefaultOn_AreEncryptedPersisted_AndSurviveReKey()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            Assert.True(s.ClearClipboardAfterCopy);
            Assert.True(s.HideFromScreenCapture);
            Assert.True(s.SoftwareRenderingOnly);

            s.Theme = "dark";
            s.ClearClipboardAfterCopy = false;
            s.HideFromScreenCapture = false;
            s.SoftwareRenderingOnly = false;
            Assert.False(s.ClearClipboardAfterCopy);
            Assert.False(s.HideFromScreenCapture);
            Assert.False(s.SoftwareRenderingOnly);

            // Re-key må ikke tabe tema eller sikkerhedsindstillinger.
            s.ChangePassword(Pw(Password), Pw(NewPassword));
            Assert.Equal("dark", s.Theme);
            Assert.False(s.ClearClipboardAfterCopy);
            Assert.False(s.HideFromScreenCapture);
            Assert.False(s.SoftwareRenderingOnly);
        }

        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("clearClipboardAfterCopy")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("hideFromScreenCapture")));
        Assert.False(DirContainsBytes(t.VaultDir, Encoding.UTF8.GetBytes("softwareRenderingOnly")));

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(NewPassword)))
        {
            Assert.Equal("dark", s.Theme);
            Assert.False(s.ClearClipboardAfterCopy);
            Assert.False(s.HideFromScreenCapture);
            Assert.False(s.SoftwareRenderingOnly);
        }
    }

    [Fact]
    public void Dispose_LocksVault()
    {
        using var t = new TempVault();
        var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var keyBuffer = s.ProtectedKeyBufferForTests!;
        s.Dispose();
        Assert.True(s.IsLocked);
        Assert.All(keyBuffer, b => Assert.Equal(0, b));
        Assert.Null(s.ProtectedKeyBufferForTests);
    }

    [Fact]
    public void Rollback_WholeVault_IsDetected_AndCanBeAccepted()
    {
        using var t = new TempVault();
        var snap = Path.Combine(t.Dir, "snapshot");
        string noteId;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            noteId = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("version 1")).Id;
        }
        CopyDir(t.VaultDir, snap);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            s.UpdateText(noteId, "version 2");
            s.ImportFile(null, "secret-new.txt", Encoding.UTF8.GetBytes("new file"));
        }

        // Gendan hele boksen fra den gamle kopi.
        Directory.Delete(t.VaultDir, true);
        CopyDir(snap, t.VaultDir);

        var ex = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.True(ex.IsRollback);

        // Efter udtrykkelig bekræftelse kan den gamle tilstand åbnes og bliver den nye reference.
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password), acceptRestoredState: true))
        {
            var e = Assert.Single(s.GetEntries());
            Assert.Equal("note.txt", e.Name);
            Assert.Equal("version 1", Encoding.UTF8.GetString(s.ReadFile(e.Id)));
        }
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Single(s.GetEntries());
        }
    }

    [Fact]
    public void Rollback_BeforeRekey_IsDetected_WithOldPassword()
    {
        using var t = new TempVault();
        var snap = Path.Combine(t.Dir, "snapshot");
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("old password data"));
        }
        CopyDir(t.VaultDir, snap);
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            s.ChangePassword(Pw(Password), Pw(NewPassword));
        }

        Directory.Delete(t.VaultDir, true);
        CopyDir(snap, t.VaultDir);

        // Det gamle kodeord passer til den gamle nøgle, men boksen er ældre end kontrollen.
        var ex = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.True(ex.IsRollback);

        // Det nye kodeord passer slet ikke til den gamle kopi (almindelig fejl, ikke rul-tilbage).
        var wrong = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(NewPassword)));
        Assert.IsType<VaultException>(wrong);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password), acceptRestoredState: true))
        {
            Assert.Equal("old password data", Encoding.UTF8.GetString(s.ReadFile(Assert.Single(s.GetEntries()).Id)));
        }
    }

    [Fact]
    public void MissingOrDamagedAnchor_IsDetected_AndCanBeAccepted()
    {
        using var t = new TempVault();
        string vaultId;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            vaultId = s.VaultIdForTests!;
            Assert.Equal(1, s.GenerationForTests);
            s.ImportFile(null, "a.txt", new byte[] { 1 });
        }

        var anchorPath = VaultAnchorStore.AnchorPath(vaultId);
        Assert.True(File.Exists(anchorPath));
        File.Delete(anchorPath);

        var missing = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.False(missing.IsRollback);
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password), acceptRestoredState: true))
        {
            Assert.Single(s.GetEntries());
        }
        Assert.True(File.Exists(anchorPath));

        File.WriteAllBytes(anchorPath, new byte[] { 1, 2, 3 });
        var damaged = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.False(damaged.IsRollback);
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password), acceptRestoredState: true))
        {
            Assert.Single(s.GetEntries());
        }
    }

    [Fact]
    public void LegacyVaultWithoutAnchor_IsMigrated_OnUnlock()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("legacy"));
        }

        StripAnchorFields(t.VaultDir);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.NotNull(s.VaultIdForTests);
            Assert.Equal(1, s.GenerationForTests);
            Assert.Single(s.GetEntries());
            Assert.True(File.Exists(VaultAnchorStore.AnchorPath(s.VaultIdForTests!)));
            var header = VaultHeader.Read(Path.Combine(t.VaultDir, VaultSession.MetaFileName));
            var fp = VaultAnchorStore.ComputeLegacyFingerprint(header.Salt, header.WrapNonce, header.WrappedKey);
            Assert.True(File.Exists(VaultAnchorStore.LegacyMarkerPath(fp)));
        }
    }

    [Fact]
    public void LegacySnapshot_RestoredAfterMigration_IsDetected()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("legacy text"));
        }
        StripAnchorFields(t.VaultDir);
        var legacySnap = Path.Combine(t.Dir, "legacy-snapshot");
        CopyDir(t.VaultDir, legacySnap);

        string migratedId;
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            migratedId = s.VaultIdForTests!;
            Assert.Equal(1, s.GenerationForTests);
            s.UpdateText(s.GetEntries().Single().Id, "newer text");
        }

        Directory.Delete(t.VaultDir, true);
        CopyDir(legacySnap, t.VaultDir);

        var ex = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.True(ex.IsRollback);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password), acceptRestoredState: true))
        {
            Assert.Equal(migratedId, s.VaultIdForTests);
            Assert.Equal("legacy text", Encoding.UTF8.GetString(s.ReadFile(Assert.Single(s.GetEntries()).Id)));
        }
    }

    [Fact]
    public void NewerVaultThanAnchor_IsAccepted_AndAnchorUpdated()
    {
        using var t = new TempVault();
        string id, vaultId;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            id = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("old")).Id;
            vaultId = s.VaultIdForTests!;
        }
        var anchorPath = VaultAnchorStore.AnchorPath(vaultId);
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var oldAnchor = File.ReadAllBytes(anchorPath);
        var oldMeta = File.ReadAllBytes(metaPath);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            s.UpdateText(id, "newer");
        }

        // Simulér at kontrolfilen er bagud (for eksempel efter en crash mellem meta og kontrolfil).
        File.WriteAllBytes(anchorPath, oldAnchor);
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Equal("newer", Encoding.UTF8.GetString(s.ReadFile(id)));
        }
        // Kontrolfilen er nu opdateret til den nyeste tilstand, så den gamle meta igen afvises.
        File.WriteAllBytes(metaPath, oldMeta);
        var ex = Assert.Throws<VaultStateException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
        Assert.True(ex.IsRollback);
    }

    [Fact]
    public void AnchorWriteFailure_RestoresMetadata_AndDoesNotLoseVault()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("keep me"));
        var oldRoot = VaultAnchorStore.RootDirectoryOverride;
        var blockedRoot = Path.Combine(t.Dir, "anchor-blocked");
        File.WriteAllText(blockedRoot, "not a directory");
        try
        {
            VaultAnchorStore.RootDirectoryOverride = blockedRoot;
            var ex = Assert.Throws<VaultException>(() => s.AutoLockSeconds = 60);
            Assert.Contains("rollback check", ex.Message);
            Assert.Equal(300, s.AutoLockSeconds);
            // Metadata og nøgle skal stadig virke, og intet må være slettet.
            Assert.Equal("keep me", Encoding.UTF8.GetString(s.ReadFile(note.Id)));
        }
        finally
        {
            VaultAnchorStore.RootDirectoryOverride = oldRoot;
        }

        s.AutoLockSeconds = 60;
        s.Lock();
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal(60, s2.AutoLockSeconds);
        Assert.Equal("keep me", Encoding.UTF8.GetString(s2.ReadFile(note.Id)));
    }

    [Fact]
    public void PasswordPolicy_RejectsWeakAndAcceptsStrongPasswords()
    {
        var weak = new[]
        {
            "",
            "kort",
            "12345678",
            "RigtigKode123!", // 14 tegn, den gamle testgrænse
            "password1234567",
            "qwertyuiopasdfg",
            "Qwerty2026xyz",
            "vaultnote123456",
            "P@ssw0rd!2026xyz",
            "KØBENHAVN2026xyz",
            "MyPassword12345",
            "123456789012345",
            "12345678901234567890",
            "aaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaab",
            "abababababababa",
            "abcabcabcabcabc",
            "!@#$%!@#$%!@#$%",
            new string('a', 1025),
            "Ab1!c" + new string('q', 1020),
        };
        foreach (var value in weak)
        {
            Assert.Throws<VaultException>(() => VaultSession.ValidatePassword(Pw(value)));
        }

        var tooLong = Assert.Throws<VaultException>(() => VaultSession.ValidatePassword(Pw("Ab1!c" + new string('q', 1020))));
        Assert.Contains("at most 1024", tooLong.Message);
        var invalidUtf8 = new byte[15];
        Array.Fill(invalidUtf8, (byte)0xFF);
        Assert.Throws<VaultException>(() => VaultSession.ValidatePassword(invalidUtf8));

        var strong = new[]
        {
            Password,
            NewPassword,
            "correct horse battery staple",
            "æøårigtigkode42x",
            "Træk Ud Af Vinduet 42",
            "dragonfruit orchard 42",
            "administrator of my vault 42",
        };
        foreach (var value in strong)
        {
            VaultSession.ValidatePassword(Pw(value));
        }

        // Præcis 1024 tegn med mindst 5 forskellige tegn er tilladt.
        VaultSession.ValidatePassword(Pw("Ab1!c" + new string('q', 1019)));
    }

    [Fact]
    public void PasswordPolicy_IsEnforcedOnCreateAndChange()
    {
        using var t = new TempVault();

        Assert.Throws<VaultException>(() => VaultSession.Create(t.VaultDir, Pw("password1234567")));
        Assert.False(VaultSession.VaultExists(t.VaultDir));
        var shortEx = Assert.Throws<VaultException>(() => VaultSession.Create(t.VaultDir, Pw("RigtigKode123!")));
        Assert.Contains("at least 15", shortEx.Message);

        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("policy"));
        var weakEx = Assert.Throws<VaultException>(() => s.ChangePassword(Pw(Password), Pw("password1234567")));
        Assert.Contains("too weak", weakEx.Message);
        Assert.Throws<VaultException>(() => s.ChangePassword(Pw(Password), Pw("RigtigKode123!")));
        Assert.Single(ObjectFiles(t.VaultDir));
        Assert.Equal("policy", Encoding.UTF8.GetString(s.ReadFile(note.Id)));

        s.ChangePassword(Pw(Password), Pw(NewPassword));
        s.Lock();
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(NewPassword));
        Assert.Equal("policy", Encoding.UTF8.GetString(s2.ReadFile(note.Id)));
    }

    [Fact]
    public void ExistingShortPassword_StillUnlocks_AndCanBeChanged()
    {
        using var t = new TempVault();
        string id;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            id = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("old vault")).Id;
        }

        // Skriv headeren om, så en gammel boks med det korte kodeord 12345678 efterlignes.
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        var header = VaultHeader.Read(metaPath);
        var kek = VaultCrypto.DeriveKey(Pw(Password), header.Salt, header.MemoryKiB, header.Iterations, header.Parallelism);
        var master = VaultCrypto.Decrypt(kek, header.WrapNonce, header.WrappedKey, VaultCrypto.Aad("VaultNote/wrap/v1"));
        var shortKek = VaultCrypto.DeriveKey(Pw(LegacyShortPassword), header.Salt, header.MemoryKiB, header.Iterations, header.Parallelism);
        try
        {
            var (wrapNonce, wrapped) = VaultCrypto.Encrypt(shortKek, master, VaultCrypto.Aad("VaultNote/wrap/v1"));
            header.WrapNonce = wrapNonce;
            header.WrappedKey = wrapped;
            header.Write(metaPath);

            // Opdatér rul-tilbage-kontrollen, så den passer til den ændrede header (samme metadata).
            var metaJson = VaultCrypto.Decrypt(master, header.MetaNonce, header.MetaCipher, VaultCrypto.Aad("VaultNote/meta/v1"));
            try
            {
                using var doc = JsonDocument.Parse(metaJson);
                var vaultId = doc.RootElement.GetProperty("vaultId").GetString()!;
                var generation = doc.RootElement.GetProperty("generation").GetInt64();
                VaultAnchorStore.Write(vaultId, generation, SHA256.HashData(File.ReadAllBytes(metaPath)));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(metaJson);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
            CryptographicOperations.ZeroMemory(master);
            CryptographicOperations.ZeroMemory(shortKek);
        }

        // Det korte kodeord afvises til nye bokse, men den gamle boks kan stadig låses op.
        Assert.Throws<VaultException>(() => VaultSession.ValidatePassword(Pw(LegacyShortPassword)));
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(LegacyShortPassword)))
        {
            Assert.Equal("old vault", Encoding.UTF8.GetString(s.ReadFile(id)));
            s.ChangePassword(Pw(LegacyShortPassword), Pw(NewPassword));
        }
        using (var s = VaultSession.Unlock(t.VaultDir, Pw(NewPassword)))
        {
            Assert.Equal("old vault", Encoding.UTF8.GetString(s.ReadFile(id)));
        }
    }

    [Fact]
    public void HardLinkedMetadataTemp_DoesNotOverwriteTarget()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("data"));
        }

        const string victimText = "USER DATA THAT MUST NOT CHANGE";
        var victim = Path.Combine(t.Dir, "victim-user-file.txt");
        File.WriteAllText(victim, victimText);
        // Det gamle, faste temp-navn: en angriber kan anlægge et hardlink her til brugerens fil.
        var planted = Path.Combine(t.VaultDir, "vault.meta.tmp");
        CreateHardLink(planted, victim);

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            s.Theme = "dark";
            Assert.Equal("dark", s.Theme);
        }

        // Brugerens fil og det plantede link er urørte, og appen har ikke efterladt egne temp-filer.
        Assert.Equal(victimText, File.ReadAllText(victim));
        Assert.Equal(victimText, File.ReadAllText(planted));
        Assert.Equal(new[] { "vault.meta.tmp" }, Directory.GetFiles(t.VaultDir, "*.tmp").Select(Path.GetFileName).ToArray());

        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal("dark", s2.Theme);
        Assert.Single(s2.GetEntries());
    }

    [Fact]
    public void HardLinkedMetadataFile_IsReplaced_WithoutOverwritingTarget()
    {
        using var t = new TempVault();
        string id;
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            id = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("meta hardlink")).Id;
        }

        using var open = VaultSession.Unlock(t.VaultDir, Pw(Password));
        const string victimText = "USER DATA META FILE";
        var victim = Path.Combine(t.Dir, "victim-meta-target.txt");
        File.WriteAllText(victim, victimText);
        var metaPath = Path.Combine(t.VaultDir, VaultSession.MetaFileName);
        File.Delete(metaPath);
        CreateHardLink(metaPath, victim);

        open.Theme = "dark";

        // Den nye metadata erstatter linket i boksen; brugerens fil skrives der ikke igennem.
        Assert.Equal(victimText, File.ReadAllText(victim));
        open.Lock();
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal("dark", s2.Theme);
        Assert.Equal("meta hardlink", Encoding.UTF8.GetString(s2.ReadFile(id)));
    }

    [Fact]
    public void ObjectsJunction_IsRejected_OnUnlock_AndNothingIsWrittenOutside()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("data"));
        }

        var outside = Path.Combine(t.Dir, "outside-objects");
        Directory.CreateDirectory(outside);
        var objects = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName);
        var moved = Path.Combine(t.Dir, "moved-objects");
        Directory.Move(objects, moved);
        CreateJunction(objects, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            Assert.Contains("link or junction", ex.Message);
            Assert.Empty(Directory.GetFiles(outside));
        }
        finally
        {
            RemoveJunction(objects);
        }
    }

    [Fact]
    public void ObjectsJunction_IsRejected_DuringOpenSession()
    {
        using var t = new TempVault();
        var outside = Path.Combine(t.Dir, "outside-open");
        Directory.CreateDirectory(outside);
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("data"));

        var objects = Path.Combine(t.VaultDir, VaultSession.ObjectsDirName);
        var moved = Path.Combine(t.Dir, "moved-objects");

        // Så længe sessionen er åben, holder appen objects-mappen åben uden delt sletning,
        // så en angriber ikke kan omdøbe den eller sætte en junction i stedet.
        Exception? swapError = null;
        try { Directory.Move(objects, moved); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { swapError = ex; }
        Assert.NotNull(swapError);
        Assert.True(Directory.Exists(objects));
        Assert.False(Directory.Exists(moved));
        var added = s.ImportFile(null, "b.txt", Encoding.UTF8.GetBytes("inside"));
        Assert.Equal("inside", Encoding.UTF8.GetString(s.ReadFile(added.Id)));
        Assert.Equal("data", Encoding.UTF8.GetString(s.ReadFile(note.Id)));
        Assert.Empty(Directory.GetFiles(outside));

        // Efter lås kan mappen udskiftes; næste oplåsning afvises, og intet skrives udenfor.
        s.Lock();
        Directory.Move(objects, moved);
        CreateJunction(objects, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            Assert.Contains("link or junction", ex.Message);
            Assert.Empty(Directory.GetFiles(outside));
        }
        finally
        {
            RemoveJunction(objects);
        }
        Directory.Move(moved, objects);
        using var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal("inside", Encoding.UTF8.GetString(s2.ReadFile(added.Id)));
    }

    [Fact]
    public void Create_OnFolderWithObjectsJunction_IsRejected_AndWritesNothing()
    {
        using var t = new TempVault();
        var dir = Path.Combine(t.Dir, "existing");
        Directory.CreateDirectory(dir);
        var outside = Path.Combine(t.Dir, "outside-create");
        Directory.CreateDirectory(outside);
        var objects = Path.Combine(dir, VaultSession.ObjectsDirName);
        CreateJunction(objects, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => VaultSession.Create(dir, Pw(Password)));
            Assert.Contains("objects folder", ex.Message);
            Assert.False(File.Exists(Path.Combine(dir, VaultSession.MetaFileName)));
            Assert.Empty(Directory.GetFileSystemEntries(outside));
        }
        finally
        {
            RemoveJunction(objects);
        }
    }

    [Fact]
    public void MoveVault_LeavesTmpHardLinkTargetIntact_AndRemovesOldFolder()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("flyt med link"));

        const string victimText = "USER DATA MOVE TARGET";
        var victim = Path.Combine(t.Dir, "victim-move.txt");
        File.WriteAllText(victim, victimText);
        var planted = Path.Combine(t.VaultDir, "vault.meta.tmp");
        CreateHardLink(planted, victim);

        var target = Path.Combine(t.Dir, "moved-target");
        s.MoveVaultTo(target);

        Assert.Equal(victimText, File.ReadAllText(victim));
        Assert.False(Directory.Exists(t.VaultDir));
        Assert.True(VaultSession.VaultExists(target));
        s.Lock();
        using var s2 = VaultSession.Unlock(target, Pw(Password));
        Assert.Equal("flyt med link", Encoding.UTF8.GetString(s2.ReadFile(note.Id)));
    }

    [Fact]
    public void JunctionAsVaultFolder_IsRejected_OnCreateAndUnlock()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", new byte[] { 1 });
        }

        var link = Path.Combine(t.Dir, "vault-link");
        CreateJunction(link, t.VaultDir);
        try
        {
            var unlockEx = Assert.Throws<VaultException>(() => VaultSession.Unlock(link, Pw(Password)));
            Assert.Contains("vault folder is a link or junction", unlockEx.Message);
            var createEx = Assert.Throws<VaultException>(() => VaultSession.Create(link, Pw(Password)));
            Assert.Contains("vault folder is a link or junction", createEx.Message);
        }
        finally
        {
            RemoveJunction(link);
        }

        var outside = Path.Combine(t.Dir, "outside-new");
        Directory.CreateDirectory(outside);
        var newLink = Path.Combine(t.Dir, "new-vault-link");
        CreateJunction(newLink, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => VaultSession.Create(newLink, Pw(Password)));
            Assert.Contains("vault folder is a link or junction", ex.Message);
            Assert.Empty(Directory.GetFileSystemEntries(outside));
        }
        finally
        {
            RemoveJunction(newLink);
        }
    }

    [Fact]
    public void MoveVault_RejectsJunctionTarget_AndLeavesVaultUntouched()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("bliv her"));

        var outside = Path.Combine(t.Dir, "outside-target");
        Directory.CreateDirectory(outside);
        var target = Path.Combine(t.Dir, "target-link");
        CreateJunction(target, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => s.MoveVaultTo(target));
            Assert.Contains("link or junction", ex.Message);
            Assert.True(VaultSession.VaultExists(t.VaultDir));
            Assert.Equal(t.VaultDir, s.VaultDirectory);
            Assert.Equal("bliv her", Encoding.UTF8.GetString(s.ReadFile(note.Id)));
            Assert.Empty(Directory.GetFileSystemEntries(outside));
        }
        finally
        {
            RemoveJunction(target);
        }
    }

    [Fact]
    public void SecondSession_IsRejected_WhileVaultIsOpen_AndAllowedAfterLock()
    {
        using var t = new TempVault();
        var lockPath = Path.Combine(t.VaultDir, VaultSession.LockFileName);
        string noteId;
        using (var open = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            noteId = open.ImportFile(null, "from-a.txt", Encoding.UTF8.GetBytes("A")).Id;
            Assert.True(File.Exists(lockPath));
            Assert.Equal(0, new FileInfo(lockPath).Length);

            // En anden session eller et andet program kan ikke åbne den samme boks som skriver.
            var unlockEx = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            Assert.Contains("already open", unlockEx.Message);
            var createEx = Assert.Throws<VaultException>(() => VaultSession.Create(t.VaultDir, Pw(Password)));
            Assert.Contains("already open", createEx.Message);
            // Låsen tages før kodeordskontrollen, så et andet kald afvises straks.
            var wrongEx = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw("ForkertKode123!x")));
            Assert.Contains("already open", wrongEx.Message);

            // Den åbne session virker uforstyrret.
            open.ImportFile(null, "from-b.txt", Encoding.UTF8.GetBytes("B"));
            Assert.Equal(2, open.GetEntries().Count);
        }

        // Låsefilen forsvinder ved lås, så boksen kan åbnes igen.
        Assert.False(File.Exists(lockPath));
        // En fejlet oplåsning frigiver også låsen.
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw("ForkertKode123!x")));
        Assert.False(File.Exists(lockPath));

        using var reopened = VaultSession.Unlock(t.VaultDir, Pw(Password));
        var names = reopened.GetEntries().Select(e => e.Name).OrderBy(n => n).ToArray();
        Assert.Equal(new[] { "from-a.txt", "from-b.txt" }, names);
        Assert.Equal("A", Encoding.UTF8.GetString(reopened.ReadFile(noteId)));
        Assert.Equal(2, ObjectFiles(t.VaultDir).Length);
    }

    [Fact]
    public async Task ParallelImports_OnOneSession_AllSucceed_WithoutLostUpdatesOrOrphans()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        const int count = 20;
        var errors = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        var tasks = Enumerable.Range(0, count).Select(i => Task.Run(() =>
        {
            try { s.ImportFile(null, $"race-{i}.txt", Encoding.UTF8.GetBytes("x" + i)); }
            catch (Exception ex) { errors.Add(ex); }
        })).ToArray();
        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Empty(errors);

        Assert.Equal(count, s.GetEntries().Count);
        Assert.Equal(count, ObjectFiles(t.VaultDir).Length);
        Assert.Empty(Directory.GetFiles(t.VaultDir, "*.tmp", SearchOption.AllDirectories));
        s.Lock();

        using var check = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal(count, check.GetEntries().Count);
        Assert.Equal(count, ObjectFiles(t.VaultDir).Length);
        var ids = check.GetEntries().ToDictionary(e => e.Name, e => e.Id);
        for (var i = 0; i < count; i++)
            Assert.Equal("x" + i, Encoding.UTF8.GetString(check.ReadFile(ids[$"race-{i}.txt"])));
    }

    [Fact]
    public async Task ParallelFolderCreates_OnOneSession_AllSucceed_WithoutErrors()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var errors = new System.Collections.Concurrent.ConcurrentBag<Exception>();
        var tasks = new List<Task>();
        for (var i = 0; i < 30; i++)
        {
            var n = i;
            tasks.Add(Task.Run(() =>
            {
                try { s.CreateFolder(null, "folder-" + n); }
                catch (Exception ex) { errors.Add(ex); }
            }));
        }
        await Task.WhenAll(tasks).WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Empty(errors);
        Assert.Equal(30, s.GetEntries().Count(e => e.IsFolder));
        s.Lock();
        using var check = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Equal(30, check.GetEntries().Count(e => e.IsFolder));
    }

    [Fact]
    public void MoveVault_TransfersExclusiveLock_ToNewFolder()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("flyt med lås"));

        var target = Path.Combine(t.Dir, "target-with-lock");
        s.MoveVaultTo(target);

        Assert.False(Directory.Exists(t.VaultDir));
        Assert.True(File.Exists(Path.Combine(target, VaultSession.LockFileName)));
        Assert.False(File.Exists(Path.Combine(t.VaultDir, VaultSession.LockFileName)));
        var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(target, Pw(Password)));
        Assert.Contains("already open", ex.Message);
        Assert.Equal("flyt med lås", Encoding.UTF8.GetString(s.ReadFile(note.Id)));

        s.Lock();
        Assert.False(File.Exists(Path.Combine(target, VaultSession.LockFileName)));
        using var s2 = VaultSession.Unlock(target, Pw(Password));
        Assert.Equal("flyt med lås", Encoding.UTF8.GetString(s2.ReadFile(note.Id)));
    }

    [Fact]
    public void LockFileJunction_IsRejected_AndNothingIsWrittenOutside()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", new byte[] { 1 });
        }

        var outside = Path.Combine(t.Dir, "outside-lock");
        Directory.CreateDirectory(outside);
        var lockPath = Path.Combine(t.VaultDir, VaultSession.LockFileName);
        CreateJunction(lockPath, outside);
        try
        {
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            Assert.Contains("lock file is a link or junction", ex.Message);
            Assert.Empty(Directory.GetFileSystemEntries(outside));

            // Også et nyt create-kald afvises, og der skrives intet udenfor.
            var createEx = Assert.Throws<VaultException>(() => VaultSession.Create(t.VaultDir, Pw(Password)));
            Assert.Contains("lock file is a link or junction", createEx.Message);
            Assert.Empty(Directory.GetFileSystemEntries(outside));
        }
        finally
        {
            RemoveJunction(lockPath);
        }

        using var reopened = VaultSession.Unlock(t.VaultDir, Pw(Password));
        Assert.Single(reopened.GetEntries());
    }

    [Fact]
    public void StaleLockFile_IsReusedAndRemoved()
    {
        using var t = new TempVault();
        using (var s = VaultSession.Create(t.VaultDir, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("data"));
        }

        var lockPath = Path.Combine(t.VaultDir, VaultSession.LockFileName);
        File.WriteAllBytes(lockPath, Array.Empty<byte>());
        Assert.True(File.Exists(lockPath));

        using (var s = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.True(File.Exists(lockPath));
            Assert.Equal(0, new FileInfo(lockPath).Length);
            var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));
            Assert.Contains("already open", ex.Message);
        }
        Assert.False(File.Exists(lockPath));
    }

    [Fact]
    public void MoveVault_AcceptsTargetWithOnlyStaleLockFile()
    {
        using var t = new TempVault();
        using var s = VaultSession.Create(t.VaultDir, Pw(Password));
        var note = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("flyt"));
        var target = Path.Combine(t.Dir, "target-stale-lock");
        Directory.CreateDirectory(target);
        File.WriteAllBytes(Path.Combine(target, VaultSession.LockFileName), Array.Empty<byte>());

        s.MoveVaultTo(target);

        Assert.False(Directory.Exists(t.VaultDir));
        Assert.True(File.Exists(Path.Combine(target, VaultSession.LockFileName)));
        Assert.Equal("flyt", Encoding.UTF8.GetString(s.ReadFile(note.Id)));
        var ex = Assert.Throws<VaultException>(() => VaultSession.Unlock(target, Pw(Password)));
        Assert.Contains("already open", ex.Message);
        s.Lock();
        Assert.False(File.Exists(Path.Combine(target, VaultSession.LockFileName)));
        using var s2 = VaultSession.Unlock(target, Pw(Password));
        Assert.Equal("flyt", Encoding.UTF8.GetString(s2.ReadFile(note.Id)));
    }
}
