using System.Security.Cryptography;
using System.Text;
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
    private const string Password = "RigtigKode123!";
    private const string NewPassword = "NyKode456#";

    private static byte[] Pw(string value) => Encoding.UTF8.GetBytes(value);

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

        // En mappe med en anden boks i er også "ikke tom".
        var other = Path.Combine(t.Dir, "anden-boks");
        using (VaultSession.Unlock(t.VaultDir, Pw(Password))) { }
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

        // Urímeligt stor hukommelse må afvises med en pæn fejl i stedet for at prøve at allokere den.
        var huge = (byte[])original.Clone();
        Patch(huge, memoryOffset, int.MaxValue);
        File.WriteAllBytes(metaPath, huge);
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));

        // For mange iterationer afvises også.
        var many = (byte[])original.Clone();
        Patch(many, iterationsOffset, 100000);
        File.WriteAllBytes(metaPath, many);
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));

        // Ugyldig parallelitet afvises.
        var par = (byte[])original.Clone();
        Patch(par, parallelismOffset, 0);
        File.WriteAllBytes(metaPath, par);
        Assert.Throws<VaultException>(() => VaultSession.Unlock(t.VaultDir, Pw(Password)));

        // Den oprindelige header virker stadig.
        File.WriteAllBytes(metaPath, original);
        using (var s2 = VaultSession.Unlock(t.VaultDir, Pw(Password)))
        {
            Assert.Single(s2.GetEntries());
        }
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
}
