using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using VaultNote.Core;

namespace VaultAttack;

internal static class Program
{
    private const string Password = "RigtigKode123!x";
    private const string NewPassword = "NyKode456#Langt";
    private static byte[] Pw(string s) => Encoding.UTF8.GetBytes(s);

    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "scan") return ScanCommand(args);
        if (args.Length > 0 && args[0] == "makevault") return MakeVault(args);
        if (args.Length > 0 && args[0] == "list") { using var s = VaultSession.Unlock(args[1], Pw(args[2])); Console.WriteLine(string.Join(",", s.GetEntries().Select(e => e.Name + ":" + e.ParentId))); return 0; }
        if (args.Length > 0 && args[0] == "clipboard") return ClipboardCommand();
        RunFormatAttacks();
        return 0;
    }

    private static string TempRoot()
    {
        var dir = Path.Combine(Path.GetTempPath(), "VaultAttack-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteAll(string dir)
    {
        try
        {
            foreach (var f in Directory.EnumerateFileSystemEntries(dir, "*", SearchOption.AllDirectories))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
            }
            Directory.Delete(dir, true);
        }
        catch { }
    }

    private static void CopyDir(string src, string dst)
    {
        Directory.CreateDirectory(dst);
        foreach (var f in Directory.GetFiles(src)) File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
        foreach (var d in Directory.GetDirectories(src)) CopyDir(d, Path.Combine(dst, Path.GetFileName(d)));
    }

    private static void Note(string name, string value) => Console.WriteLine($"RESULT | {name} | {value}");

    private const string SecretMarker = "SECRET-MARKER-This is the confidential text for the memory scan 42";

    private static string AnchorDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultNote", "anchors");

    private static string[] SnapshotAnchors()
    {
        try
        {
            var dir = AnchorDirectory();
            return Directory.Exists(dir) ? Directory.GetFiles(dir) : Array.Empty<string>();
        }
        catch { return Array.Empty<string>(); }
    }

    private static void CleanupNewAnchors(string[] before)
    {
        try
        {
            var dir = AnchorDirectory();
            if (!Directory.Exists(dir)) return;
            foreach (var f in Directory.GetFiles(dir))
            {
                if (!before.Contains(f, StringComparer.OrdinalIgnoreCase)) { try { File.Delete(f); } catch { } }
            }
            if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir, false);
        }
        catch { }
    }

    private static void RunFormatAttacks()
    {
        var root = TempRoot();
        var anchorsBefore = SnapshotAnchors();
        try
        {
            Safe("TamperObject", () => TamperObject(root));
            Safe("TruncateAndAppend", () => TruncateAndAppend(root));
            Safe("SwapRenameForeign", () => SwapRenameForeign(root));
            Safe("MetadataTamper", () => MetadataTamper(root));
            Safe("RollbackAttacks", () => RollbackAttacks(root));
            Safe("SizeAndLimits", () => SizeAndLimits(root));
            Safe("Names", () => Names(root));
            Safe("Concurrency", () => Concurrency(root));
            Safe("JunctionAndHardlink", () => JunctionAndHardlink(root));
            Safe("KdfAndHeader", () => KdfAndHeader(root));
            Safe("ManyFiles", () => ManyFiles(root));
            Safe("Clipboard", () => ClipboardCommand());
        }
        finally
        {
            TryDeleteAll(root);
            CleanupNewAnchors(anchorsBefore);
        }
    }

    private static void Safe(string name, Action action)
    {
        try { action(); }
        catch (Exception ex) { Note("SCENARIO-FAILED-" + name, ex.GetType().Name + ": " + ex.Message); }
    }

    private static void TamperObject(string root)
    {
        var d = Path.Combine(root, "tamper");
        using var s = VaultSession.Create(d, Pw(Password));
        var e = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("Hemmeligt indhold 1234567890"));
        var path = Path.Combine(d, "objects", e.ObjectId + ".bin");
        var orig = File.ReadAllBytes(path);

        foreach (var (label, mut) in new (string, Action<byte[]>)[]
        {
            ("flip-cipher-byte", b => b[20] ^= 0x01),
            ("flip-tag-byte", b => b[^1] ^= 0x80),
            ("flip-nonce-byte", b => b[0] ^= 0x01),
        })
        {
            var copy = (byte[])orig.Clone();
            mut(copy);
            File.WriteAllBytes(path, copy);
            var detected = false; string msg = "";
            try { s.ReadFile(e.Id); } catch (Exception ex) { detected = true; msg = ex.GetType().Name + ": " + ex.Message; }
            Note("tamper-" + label, $"detected={detected} | {msg}");
        }
        File.WriteAllBytes(path, orig);
        Note("tamper-restore", "original still readable: " + Encoding.UTF8.GetString(s.ReadFile(e.Id)));
    }

    private static void TruncateAndAppend(string root)
    {
        var d = Path.Combine(root, "trunc");
        using var s = VaultSession.Create(d, Pw(Password));
        var e = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("Hemmeligt indhold 1234567890"));
        var path = Path.Combine(d, "objects", e.ObjectId + ".bin");
        var orig = File.ReadAllBytes(path);
        foreach (var len in new[] { 0, 1, 5, 11, 12, 15, 27, orig.Length - 1 })
        {
            File.WriteAllBytes(path, orig.Take(len).ToArray());
            var detected = false; string msg = "";
            try { s.ReadFile(e.Id); } catch (Exception ex) { detected = true; msg = ex.Message; }
            Note($"truncate-{len}-bytes", $"detected={detected} | {msg}");
        }
        var appended = orig.Concat(new byte[] { 0, 0, 0, 0 }).ToArray();
        File.WriteAllBytes(path, appended);
        var det = false; var amsg = "";
        try { s.ReadFile(e.Id); } catch (Exception ex) { det = true; amsg = ex.Message; }
        Note("append-4-bytes", $"detected={det} | {amsg}");
        File.WriteAllBytes(path, orig);
    }

    private static void SwapRenameForeign(string root)
    {
        var d = Path.Combine(root, "swap");
        using var s = VaultSession.Create(d, Pw(Password));
        var a = s.ImportFile(null, "a.txt", Encoding.UTF8.GetBytes("Første fil"));
        var b = s.ImportFile(null, "b.txt", Encoding.UTF8.GetBytes("Anden fil"));
        var dir = Path.Combine(d, "objects");
        var pa = Path.Combine(dir, a.ObjectId + ".bin");
        var pb = Path.Combine(dir, b.ObjectId + ".bin");
        var oa = File.ReadAllBytes(pa); var ob = File.ReadAllBytes(pb);

        // Swap the two object files.
        File.WriteAllBytes(pa, ob); File.WriteAllBytes(pb, oa);
        var detA = false; string mA = "";
        try { s.ReadFile(a.Id); } catch (Exception ex) { detA = true; mA = ex.Message; }
        var detB = false; string mB = "";
        try { s.ReadFile(b.Id); } catch (Exception ex) { detB = true; mB = ex.Message; }
        Note("swap-objects", $"a.detected={detA} ({mA}) | b.detected={detB} ({mB})");

        // Rename object B to object A's name (and delete A's).
        File.WriteAllBytes(pa, ob);
        File.Delete(pb);
        var detR = false; string mR = "";
        try { s.ReadFile(a.Id); } catch (Exception ex) { detR = true; mR = ex.Message; }
        Note("rename-object-b-to-a", $"detected={detR} | {mR}");

        // Foreign object from another vault copied into this object's path.
        var d2 = Path.Combine(root, "swap-other");
        using (var s2 = VaultSession.Create(d2, Pw(Password)))
        {
            var f = s2.ImportFile(null, "f.txt", Encoding.UTF8.GetBytes("Fremmed boks"));
            var foreign = File.ReadAllBytes(Path.Combine(d2, "objects", f.ObjectId + ".bin"));
            File.WriteAllBytes(pa, foreign);
            var detF = false; string mF = "";
            try { s.ReadFile(a.Id); } catch (Exception ex) { detF = true; mF = ex.Message; }
            Note("foreign-object-same-id", $"detected={detF} | {mF}");
        }
        // Delete object file.
        File.Delete(pa);
        var detM = false; string mM = "";
        try { s.ReadFile(a.Id); } catch (Exception ex) { detM = true; mM = ex.Message; }
        Note("delete-object-file", $"detected={detM} | {mM}");
    }

    private static void MetadataTamper(string root)
    {
        var d = Path.Combine(root, "meta");
        using (var s = VaultSession.Create(d, Pw(Password)))
        {
            s.ImportFile(null, "n.txt", Encoding.UTF8.GetBytes("data"));
        }
        var meta = Path.Combine(d, "vault.meta");
        var orig = File.ReadAllBytes(meta);

        void Check(string label, byte[] data)
        {
            File.WriteAllBytes(meta, data);
            var detected = false; string msg = "";
            try { using var s2 = VaultSession.Unlock(d, Pw(Password)); msg = "UNLOCKED entries=" + s2.GetEntries().Count; }
            catch (Exception ex) { detected = true; msg = ex.GetType().Name + ": " + ex.Message; }
            Note("meta-" + label, $"detected={detected} | {msg}");
        }

        var b = (byte[])orig.Clone(); b[^1] ^= 1; Check("flip-meta-cipher", b);
        b = (byte[])orig.Clone(); b[30] ^= 1; Check("flip-kdf-memory", b);
        b = (byte[])orig.Clone(); b[104] ^= 1; Check("flip-meta-nonce", b);
        b = (byte[])orig.Clone(); b[60] ^= 1; Check("flip-wrapped-key", b);
        b = (byte[])orig.Clone(); b[14] ^= 1; Check("flip-salt", b);
        b = (byte[])orig.Clone(); b[0] = (byte)'X'; Check("bad-magic", b);
        b = (byte[])orig.Clone(); b[8] = 2; Check("format-version-2", b);
        Check("truncate-header-10", orig.Take(10).ToArray());
        Check("truncate-last-byte", orig.Take(orig.Length - 1).ToArray());
        Check("append-1-byte", orig.Concat(new byte[] { 0 }).ToArray());
        // metaLen field at offset 100.
        b = (byte[])orig.Clone(); BitConverter.GetBytes(256 * 1024 * 1024).CopyTo(b, 100); Check("metalength-256MB", b);
        File.WriteAllBytes(meta, orig);
        using (var s3 = VaultSession.Unlock(d, Pw(Password))) Note("meta-restore", "unlocked entries=" + s3.GetEntries().Count);
    }

    private static void RollbackAttacks(string root)
    {
        // 1) Roll back a single object file after an edit.
        var d = Path.Combine(root, "rollback");
        string id, objOld, objNew;
        using (var s = VaultSession.Create(d, Pw(Password)))
        {
            var e = s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("gammel tekst"));
            id = e.Id; objOld = e.ObjectId!;
            var snap = File.ReadAllBytes(Path.Combine(d, "objects", objOld + ".bin"));
            s.UpdateText(id, "ny tekst");
            var e2 = s.FindEntry(id)!; objNew = e2.ObjectId!;
            // Restore the old object file under the new object id (AAD must match new id -> fails).
            File.WriteAllBytes(Path.Combine(d, "objects", objNew + ".bin"), snap);
            var det = false; string msg = "";
            try { s.ReadFile(id); } catch (Exception ex) { det = true; msg = ex.Message; }
            Note("rollback-single-object-foreign-id", $"detected={det} | {msg}");
        }
        // 2) Roll back the whole vault folder to an earlier snapshot after an edit.
        var d2 = Path.Combine(root, "rollback2");
        string snapDir = Path.Combine(root, "rollback2-snapshot");
        using (var s = VaultSession.Create(d2, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("version 1"));
        }
        CopyDir(d2, snapDir);
        using (var s = VaultSession.Unlock(d2, Pw(Password)))
        {
            var e = s.GetEntries().Single();
            s.UpdateText(e.Id, "version 2");
            s.ImportFile(null, "secret-new.txt", Encoding.UTF8.GetBytes("new file"));
            s.DeleteEntry(e.Id);
        }
        // Restore snapshot over the current folder.
        foreach (var f in Directory.GetFiles(d2)) File.Delete(f);
        foreach (var f in Directory.GetFiles(Path.Combine(d2, "objects"))) File.Delete(f);
        CopyDir(snapDir, d2);
        var rollbackDetected = false; string rollbackMsg = "";
        try
        {
            using var s = VaultSession.Unlock(d2, Pw(Password));
            rollbackMsg = "UNLOCKED without warning; entries=" + s.GetEntries().Count;
        }
        catch (VaultStateException ex)
        {
            rollbackDetected = true;
            rollbackMsg = $"isRollback={ex.IsRollback} | {ex.Message}";
        }
        var acceptedOld = "";
        using (var s = VaultSession.Unlock(d2, Pw(Password), acceptRestoredState: true))
        {
            var entries = s.GetEntries();
            acceptedOld = $"entries={entries.Count} [{string.Join(",", entries.Select(x => x.Name))}]; content={Encoding.UTF8.GetString(s.ReadFile(entries[0].Id))}";
        }
        Note("rollback-whole-vault", $"detected={rollbackDetected} | {rollbackMsg} | acceptRestoredState-visible: {acceptedOld}");
        // 3) Roll back to snapshot taken before a password change, then open with the old password.
        var d3 = Path.Combine(root, "rollback3");
        var snap3 = Path.Combine(root, "rollback3-snapshot");
        using (var s = VaultSession.Create(d3, Pw(Password)))
        {
            s.ImportFile(null, "note.txt", Encoding.UTF8.GetBytes("old password data"));
        }
        CopyDir(d3, snap3);
        using (var s = VaultSession.Unlock(d3, Pw(Password)))
        {
            s.ChangePassword(Pw(Password), Pw(NewPassword));
        }
        var newPwRejectedOnCurrent = false;
        try { using var _ = VaultSession.Unlock(d3, Pw(NewPassword)); } catch { newPwRejectedOnCurrent = true; }
        foreach (var f in Directory.GetFiles(d3)) File.Delete(f);
        foreach (var f in Directory.GetFiles(Path.Combine(d3, "objects"))) File.Delete(f);
        CopyDir(snap3, d3);
        var oldDetected = false; string oldMsg = "";
        try
        {
            using var s = VaultSession.Unlock(d3, Pw(Password));
            oldMsg = $"UNLOCKED with old password; entries={s.GetEntries().Count}";
        }
        catch (VaultStateException ex) { oldDetected = true; oldMsg = $"isRollback={ex.IsRollback} | {ex.Message}"; }
        catch (Exception ex) { oldMsg = ex.GetType().Name + ": " + ex.Message; }
        var newWorks = false; string newMsg = "";
        try { using var _ = VaultSession.Unlock(d3, Pw(NewPassword)); newWorks = true; }
        catch (Exception ex) { newMsg = ex.GetType().Name + ": " + ex.Message; }
        var acceptedOldWorks = false;
        try { using var s = VaultSession.Unlock(d3, Pw(Password), acceptRestoredState: true); acceptedOldWorks = s.GetEntries().Count == 1; } catch { }
        Note("rollback-before-rekey", $"current vault rejects NEW password={newPwRejectedOnCurrent}; restored snapshot old password detected={oldDetected} | {oldMsg} | new password on old snapshot={newWorks} ({newMsg}) | acceptRestoredState old password works={acceptedOldWorks}");
    }

    private static void SizeAndLimits(string root)
    {
        var d = Path.Combine(root, "sizes");
        using var s = VaultSession.Create(d, Pw(Password));
        var empty = s.ImportFile(null, "empty.txt", Array.Empty<byte>());
        Note("zero-byte-file", $"size={empty.Size} onDisk={new FileInfo(Path.Combine(d, "objects", empty.ObjectId + ".bin")).Length}");
        var bigData = new byte[50 * 1024 * 1024];
        var big = s.ImportFile(null, "big.bin", bigData);
        Note("50MB-file", $"size={big.Size} onDisk={new FileInfo(Path.Combine(d, "objects", big.ObjectId + ".bin")).Length} overhead={new FileInfo(Path.Combine(d, "objects", big.ObjectId + ".bin")).Length - big.Size}");
        var overDet = false; string overMsg = "";
        try { s.ImportFile(null, "over.bin", new byte[50 * 1024 * 1024 + 1]); } catch (Exception ex) { overDet = true; overMsg = ex.Message; }
        Note("over-50MB", $"rejected={overDet} | {overMsg}");

        // Oversized object file on disk: the size is checked on the handle before anything is read.
        var small = s.ImportFile(null, "small.txt", Encoding.UTF8.GetBytes("lille"));
        var keep = s.ImportFile(null, "keep.txt", Encoding.UTF8.GetBytes("behold"));
        var p = Path.Combine(d, "objects", small.ObjectId + ".bin");
        using (var fs = new FileStream(p, FileMode.Create, FileAccess.Write, FileShare.None))
            fs.SetLength(150L * 1024 * 1024);
        var sw = Stopwatch.StartNew();
        var det = false; string msg = "";
        var allocBefore = GC.GetAllocatedBytesForCurrentThread();
        try { s.ReadFile(small.Id); } catch (Exception ex) { det = true; msg = ex.Message; }
        var allocated = GC.GetAllocatedBytesForCurrentThread() - allocBefore;
        sw.Stop();
        var keepOk = Encoding.UTF8.GetString(s.ReadFile(keep.Id)) == "behold";
        Note("oversized-object-file-150MB", $"detected={det} after {sw.ElapsedMilliseconds} ms | {msg} | allocated on calling thread={allocated} bytes | other file still readable={keepOk}");
        // Length leak: ciphertext length == plaintext length + 28.
        var l1 = s.ImportFile(null, "len1.txt", new byte[1]);
        var l2 = s.ImportFile(null, "len2.txt", new byte[2]);
        var f1 = new FileInfo(Path.Combine(d, "objects", l1.ObjectId + ".bin")).Length;
        var f2 = new FileInfo(Path.Combine(d, "objects", l2.ObjectId + ".bin")).Length;
        Note("length-leak", $"plaintext 1 -> file {f1}; plaintext 2 -> file {f2}; exact length observable");
    }

    private static void Names(string root)
    {
        var d = Path.Combine(root, "names");
        using var s = VaultSession.Create(d, Pw(Password));
        string[] candidates =
        {
            "../escape.txt", "a/b.txt", "a\\b.txt", "C:\\x.txt", "..", ".", "CON", "NUL.txt", "trailing.",
            "trailing space ", "emoji-📷-æøå.txt", "zero\u200bwidth.txt", "rtl\u202Etxt.exe", "tab\tname.txt",
            "newline\nname.txt", new string('a', 100), new string('a', 101), "a:b", "a*b", "a?b", "a\"b", "a<b>c|d"
        };
        foreach (var n in candidates)
        {
            var accepted = false; string msg = "";
            try { s.ImportFile(null, n, new byte[] { 1 }); accepted = true; }
            catch (Exception ex) { msg = ex.Message; }
            var shown = n.Replace("\t", "\\t").Replace("\n", "\\n").Replace("\u200b", "\\u200b").Replace("\u202e", "\\u202e");
            if (shown.Length > 40) shown = shown[..40] + "...(" + n.Length + ")";
            Note("name " + shown, accepted ? "ACCEPTED" : "rejected: " + msg);
        }
        // Export a file with reserved/unicode name to disk.
        var con = s.ImportFile(null, "CON.txt", Encoding.UTF8.GetBytes("x"));
        try
        {
            var outPath = Path.Combine(root, "names-export", "CON.txt");
            Directory.CreateDirectory(Path.GetDirectoryName(outPath)!);
            s.ExportFile(con.Id, outPath);
            Note("export-reserved-name", "export to CON.txt path: file exists=" + File.Exists(outPath) + " content=" + File.ReadAllText(outPath));
        }
        catch (Exception ex) { Note("export-reserved-name", "exception " + ex.Message); }
    }

    private static void Concurrency(string root)
    {
        var d = Path.Combine(root, "concurrent");
        using (var first = VaultSession.Create(d, Pw(Password)))
        {
            first.ImportFile(null, "base.txt", Encoding.UTF8.GetBytes("base"));
        }
        // Kun én åben session pr. boks: et andet kald afvises, mens den åbne session virker.
        string[] namesAfterLock;
        bool lockAfterClose;
        using (var a = VaultSession.Unlock(d, Pw(Password)))
        {
            var secondUnlock = ""; var secondCreate = ""; var secondWrong = "";
            try { using var b = VaultSession.Unlock(d, Pw(Password)); secondUnlock = "ACCEPTED"; }
            catch (VaultException ex) { secondUnlock = "rejected: " + ex.Message; }
            try { using var b = VaultSession.Create(d, Pw(Password)); secondCreate = "ACCEPTED"; }
            catch (VaultException ex) { secondCreate = "rejected: " + ex.Message; }
            try { using var b = VaultSession.Unlock(d, Pw("ForkertKode123!x")); secondWrong = "ACCEPTED"; }
            catch (VaultException ex) { secondWrong = "rejected: " + ex.Message; }
            var ea = a.ImportFile(null, "from-a.txt", Encoding.UTF8.GetBytes("A"));
            var lockExists = File.Exists(Path.Combine(d, VaultSession.LockFileName));
            var objs = Directory.GetFiles(Path.Combine(d, "objects")).Length;
            Note("second-session-blocked", $"second unlock={secondUnlock} | second create={secondCreate} | second wrong-password={secondWrong} | lock file={lockExists} | imported={ea.Name} | objects on disk={objs}");
        }
        lockAfterClose = File.Exists(Path.Combine(d, VaultSession.LockFileName));
        using (var check = VaultSession.Unlock(d, Pw(Password)))
        {
            namesAfterLock = check.GetEntries().Select(x => x.Name).OrderBy(x => x).ToArray();
        }
        Note("state-after-lock", $"lock file after close={lockAfterClose}; entries after={namesAfterLock.Length} [{string.Join(",", namesAfterLock)}]; 'from-a' present={namesAfterLock.Contains("from-a.txt")}, 'from-b' present={namesAfterLock.Contains("from-b.txt")}");
        // Parallel writers to different files in the same vault / same session.
        var d2 = Path.Combine(root, "concurrent-race");
        using (VaultSession.Create(d2, Pw(Password))) { }
        using (var s = VaultSession.Unlock(d2, Pw(Password)))
        {
            var errors = new List<string>();
            var tasks = new List<Task>();
            for (var i = 0; i < 20; i++)
            {
                var n = i;
                tasks.Add(Task.Run(() =>
                {
                    try { s.ImportFile(null, $"race-{n}.txt", Encoding.UTF8.GetBytes("x" + n)); }
                    catch (Exception ex) { lock (errors) errors.Add(ex.GetType().Name + ": " + ex.Message); }
                }));
            }
            Task.WaitAll(tasks.ToArray());
            string sessionState;
            try { sessionState = $"same-session entries={s.GetEntries().Count}"; }
            catch (Exception ex) { sessionState = "same-session GetEntries FAILED: " + ex.GetType().Name + ": " + ex.Message; }
            s.Lock();
            string freshState;
            try { using var fresh = VaultSession.Unlock(d2, Pw(Password)); freshState = $"fresh-unlock entries={fresh.GetEntries().Count}"; }
            catch (Exception ex) { freshState = "fresh-unlock FAILED: " + ex.GetType().Name + ": " + ex.Message; }
            Note("same-session-parallel-imports", $"requests=20 errors={errors.Count} [{string.Join(" || ", errors.Distinct().Take(3))}] {sessionState} | {freshState} | objects={Directory.GetFiles(Path.Combine(d2, "objects")).Length} orphanTmp={Directory.GetFiles(d2, "*.tmp", SearchOption.AllDirectories).Length}");
        }
        // Two parallel writers to the same session (folders).
        var d3 = Path.Combine(root, "concurrent-race2");
        using (VaultSession.Create(d3, Pw(Password))) { }
        var exceptions = new List<string>();
        const int foldersPerWriter = 50;
        using (var s = VaultSession.Unlock(d3, Pw(Password)))
        {
            var t1 = Task.Run(() => { for (var i = 0; i < foldersPerWriter; i++) try { s.CreateFolder(null, "fa" + i); } catch (Exception ex) { lock (exceptions) exceptions.Add("A:" + ex.Message); } });
            var t2 = Task.Run(() => { for (var i = 0; i < foldersPerWriter; i++) try { s.CreateFolder(null, "fb" + i); } catch (Exception ex) { lock (exceptions) exceptions.Add("B:" + ex.Message); } });
            Task.WaitAll(t1, t2);
        }
        var vaultOk = true; int count = -1; string err = "";
        try { using var check = VaultSession.Unlock(d3, Pw(Password)); count = check.GetEntries().Count; }
        catch (Exception ex) { vaultOk = false; err = ex.Message; }
        Note("same-session-parallel-folders", $"writers=2 x {foldersPerWriter}; vault unlocks={vaultOk} entries={count} (expected {2 * foldersPerWriter}) errors={exceptions.Count} [{string.Join(" || ", exceptions.Distinct().Take(4))}]{err}");
    }

    private static string Run(string file, string args)
    {
        using var p = Process.Start(new ProcessStartInfo(file, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
        var o = p!.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        return $"exit={p.ExitCode} {o.Trim()}";
    }

    private static void JunctionAndHardlink(string root)
    {
        // Junction on objects: unlock must be refused, and nothing may be written outside the vault.
        var d = Path.Combine(root, "junction-vault");
        var outside = Path.Combine(root, "junction-outside");
        Directory.CreateDirectory(outside);
        using (var s = VaultSession.Create(d, Pw(Password))) { s.ImportFile(null, "a.txt", Encoding.UTF8.GetBytes("data")); }
        foreach (var f in Directory.GetFiles(Path.Combine(d, "objects"))) File.Delete(f);
        var jdir = Path.Combine(d, "objects");
        Directory.Delete(jdir);
        var jr = Run("cmd.exe", $"/c mklink /J \"{jdir}\" \"{outside}\"");
        Note("junction-create", jr);
        var unlockRejected = false; var unlockMsg = "";
        try { using var s = VaultSession.Unlock(d, Pw(Password)); }
        catch (VaultException ex) { unlockRejected = true; unlockMsg = ex.Message; }
        Note("junction-unlock-rejected", $"rejected={unlockRejected} | {unlockMsg} | outsideFiles={Directory.GetFiles(outside).Length}");
        Run("cmd.exe", $"/c rmdir \"{jdir}\"");

        // Trying to swap objects for a junction while a session is open must be blocked by the directory guard.
        var d2 = Path.Combine(root, "junction-open-vault");
        var outside2 = Path.Combine(root, "junction-open-outside");
        Directory.CreateDirectory(outside2);
        using (var s = VaultSession.Create(d2, Pw(Password)))
        {
            s.ImportFile(null, "a.txt", Encoding.UTF8.GetBytes("data"));
            var openObjects = Path.Combine(d2, "objects");
            var swapBlocked = false; var swapMsg = "";
            try { Directory.Delete(openObjects, true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { swapBlocked = true; swapMsg = ex.Message; }
            var stillWorks = false;
            try
            {
                var added = s.ImportFile(null, "b.txt", Encoding.UTF8.GetBytes("indenfor"));
                stillWorks = Encoding.UTF8.GetString(s.ReadFile(added.Id)) == "indenfor";
            }
            catch { }
            Note("junction-open-swap-blocked", $"blocked={swapBlocked} | {swapMsg} | objectsKept={Directory.Exists(openObjects)} | outsideFiles={Directory.GetFiles(outside2).Length} | importStillWorks={stillWorks}");
        }

        // Hard link at the old fixed temp name: SaveMetadata must not write through it.
        var d3 = Path.Combine(root, "hardlink-vault");
        using (var s = VaultSession.Create(d3, Pw(Password))) { s.ImportFile(null, "a.txt", new byte[] { 1 }); }
        var victim = Path.Combine(root, "victim-user-file.txt");
        const string victimText = "USER DATA THAT MUST NOT CHANGE";
        File.WriteAllText(victim, victimText);
        var tmp = Path.Combine(d3, "vault.meta.tmp");
        var hr = Run("cmd.exe", $"/c mklink /H \"{tmp}\" \"{victim}\"");
        Note("hardlink-create", hr);
        using (var s = VaultSession.Unlock(d3, Pw(Password)))
        {
            s.Theme = "dark"; // triggers SaveMetadata
        }
        var after = File.ReadAllText(victim);
        var leftovers = Directory.GetFiles(d3, "*.tmp").Select(Path.GetFileName).ToArray();
        Note("hardlink-victim-overwritten", $"victim changed={after != victimText}; original text intact={after == victimText}; size now={new FileInfo(victim).Length}; remainingTmp=[{string.Join(",", leftovers)}]");
    }

    private static void KdfAndHeader(string root)
    {
        var d = Path.Combine(root, "kdf");
        using (VaultSession.Create(d, Pw(Password))) { }
        var meta = Path.Combine(d, "vault.meta");
        var orig = File.ReadAllBytes(meta);
        // Measure normal unlock time.
        var sw = Stopwatch.StartNew();
        using (VaultSession.Unlock(d, Pw(Password))) { }
        sw.Stop();
        var normalMs = sw.ElapsedMilliseconds;

        // Out-of-range KDF fields are rejected before Argon2id runs and before any big allocation.
        void TryPatched(string label, int offset, int value)
        {
            var patched = (byte[])orig.Clone();
            BitConverter.GetBytes(value).CopyTo(patched, offset);
            File.WriteAllBytes(meta, patched);
            var t = Stopwatch.StartNew();
            var before = GC.GetAllocatedBytesForCurrentThread();
            var unlocked = false; string msg = "";
            try { using var _ = VaultSession.Unlock(d, Pw(Password)); unlocked = true; }
            catch (Exception ex) { msg = ex.GetType().Name + ": " + ex.Message; }
            t.Stop();
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Note("kdf-" + label, $"unlocked={unlocked} in {t.ElapsedMilliseconds} ms | {msg} | allocated on calling thread={allocated} bytes");
        }
        Note("kdf-normal-unlock", $"normal unlock={normalMs} ms; code now allows up to 256 MiB, 10 iterations, 8 lanes");
        TryPatched("memory-over-256MiB", 28, 262145);
        TryPatched("iterations-over-10", 32, 11);
        TryPatched("parallelism-over-8", 36, 9);
        TryPatched("memory-below-lanes-minimum", 28, 8);
        File.WriteAllBytes(meta, orig);
        using (var s = VaultSession.Unlock(d, Pw(Password))) Note("kdf-restore", "original unlocks, entries=" + s.GetEntries().Count);

        // metaLen: capped at 32 MiB and checked against the actual file size before allocating.
        var tiny = Path.Combine(root, "metalength");
        using (VaultSession.Create(tiny, Pw(Password))) { }
        var tinyMeta = Path.Combine(tiny, "vault.meta");
        var tb = File.ReadAllBytes(tinyMeta);
        void TryMetaLen(string label, int value)
        {
            var b = (byte[])tb.Clone();
            BitConverter.GetBytes(value).CopyTo(b, 100);
            File.WriteAllBytes(tinyMeta, b);
            var t = Stopwatch.StartNew();
            var before = GC.GetAllocatedBytesForCurrentThread();
            var det = false; string emsg = "";
            try { using var _ = VaultSession.Unlock(tiny, Pw(Password)); }
            catch (Exception ex) { det = true; emsg = ex.Message; }
            t.Stop();
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Note("metaLen-" + label, $"rejected={det} in {t.ElapsedMilliseconds} ms ({emsg}); allocated on calling thread={allocated} bytes");
        }
        TryMetaLen("256MB-on-tiny", 256 * 1024 * 1024);
        TryMetaLen("32MB-within-cap-larger-than-file", 32 * 1024 * 1024);
        File.WriteAllBytes(tinyMeta, tb);
        using (var s2 = VaultSession.Unlock(tiny, Pw(Password))) Note("metaLen-restore", "original unlocks, entries=" + s2.GetEntries().Count);
    }

    private static void ManyFiles(string root)
    {
        var d = Path.Combine(root, "many");
        using var s = VaultSession.Create(d, Pw(Password));
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < 300; i++)
            s.ImportFile(null, $"file-{i}.txt", Encoding.UTF8.GetBytes("x"));
        sw.Stop();
        var importMs = sw.ElapsedMilliseconds;
        var metaSize = new FileInfo(Path.Combine(d, "vault.meta")).Length;
        sw.Restart();
        s.RenameEntry(s.GetEntries()[0].Id, "renamed.txt");
        sw.Stop();
        Note("300-files", $"import 300 files sequential={importMs} ms; metadata size={metaSize} bytes; one rename after 300 files takes {sw.ElapsedMilliseconds} ms");
    }

    // ---------------------------------------------------------------- clipboard

    [DllImport("user32.dll", SetLastError = true)] private static extern bool OpenClipboard(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseClipboard();
    [DllImport("user32.dll", SetLastError = true)] private static extern bool EmptyClipboard();
    [DllImport("user32.dll", SetLastError = true)] private static extern uint EnumClipboardFormats(uint format);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern int GetClipboardFormatName(uint format, StringBuilder name, int max);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr GetClipboardData(uint format);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool IsClipboardFormatAvailable(uint format);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr GlobalLock(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GlobalUnlock(IntPtr h);

    private static int ClipboardCommand()
    {
        var th = new Thread(ClipboardCore);
        th.SetApartmentState(ApartmentState.STA);
        th.Start();
        th.Join();
        return 0;
    }

    private static void ClipboardCore()
    {
        try
        {
            const string secret = "CLIP-SECRET-æøå-123";
            if (!ClipboardService.CopyText(IntPtr.Zero, secret))
            {
                Note("clipboard-copy", "CopyText returned false (clipboard busy)");
                return;
            }
            var formats = new List<string>();
            if (OpenClipboard(IntPtr.Zero))
            {
                try
                {
                    uint f = 0;
                    while ((f = EnumClipboardFormats(f)) != 0)
                    {
                        if (f >= 0xC000)
                        {
                            var sb = new StringBuilder(256);
                            GetClipboardFormatName(f, sb, sb.Capacity);
                            var name = sb.ToString();
                            string val = "";
                            var h = GetClipboardData(f);
                            if (h != IntPtr.Zero)
                            {
                                var p = GlobalLock(h);
                                if (p != IntPtr.Zero)
                                {
                                    var bytes = new byte[16];
                                    Marshal.Copy(p, bytes, 0, 16);
                                    GlobalUnlock(h);
                                    val = " bytes=" + BitConverter.ToString(bytes) + " dword=" + BitConverter.ToUInt32(bytes, 0);
                                }
                            }
                            formats.Add(name + val);
                        }
                        else if (f == 13) formats.Add("CF_UNICODETEXT");
                        else formats.Add("std-" + f);
                    }
                }
                finally { CloseClipboard(); }
            }
            Note("clipboard-formats-after-copy", string.Join(" ; ", formats));

            // Read text back.
            var textOk = IsClipboardFormatAvailable(13);
            Note("clipboard-text-present", "CF_UNICODETEXT available=" + textOk);

            // Clear only if text still matches.
            var hash = ClipboardService.HashText(secret);
            ClipboardService.CopyText(IntPtr.Zero, "other app text");
            var clearedOther = ClipboardService.ClearIfTextMatches(hash);
            Note("clipboard-clear-wrong-text", $"ClearIfTextMatches for old text returned {clearedOther}; current still available={IsClipboardFormatAvailable(13)}");
            ClipboardService.CopyText(IntPtr.Zero, secret);
            var cleared = ClipboardService.ClearIfTextMatches(hash);
            Note("clipboard-clear-matching-text", $"ClearIfTextMatches returned {cleared}; any text format still available={IsClipboardFormatAvailable(13)}");
        }
        catch (Exception ex)
        {
            Note("clipboard-exception", ex.ToString());
        }
        finally
        {
            try { if (OpenClipboard(IntPtr.Zero)) { EmptyClipboard(); CloseClipboard(); } } catch { }
        }
    }

    // ---------------------------------------------------------------- app helper commands

    private static int MakeVault(string[] args)
    {
        if (args.Length < 3) { Console.WriteLine("makevault <dir> <password>"); return 1; }
        var dir = args[1]; var pw = args[2];
        if (Directory.Exists(dir)) TryDeleteAll(dir);
        try
        {
            using var s = VaultSession.Create(dir, Pw(pw));
            s.AutoLockSeconds = 0; // keep unlocked during tests
            if (args.Length > 3 && args[3] == "insecure")
            {
                s.HideFromScreenCapture = false;
                s.ClearClipboardAfterCopy = false;
                s.SoftwareRenderingOnly = false;
            }
            s.ImportFile(null, "hemmelig.txt", Encoding.UTF8.GetBytes(SecretMarker));
            s.ImportFile(null, "billede-med-navn.txt", Encoding.UTF8.GetBytes("second file"));
            Console.WriteLine("created " + dir + " key=" + Convert.ToHexString(DeriveMasterKey(dir, Pw(pw))));
            return 0;
        }
        catch (VaultException ex)
        {
            Console.WriteLine("error: " + ex.Message);
            return 1;
        }
    }

    private static byte[] DeriveMasterKey(string vaultDir, byte[] password)
    {
        var b = File.ReadAllBytes(Path.Combine(vaultDir, "vault.meta"));
        var salt = b.AsSpan(12, 16).ToArray();
        int mem = BitConverter.ToInt32(b, 28), iter = BitConverter.ToInt32(b, 32), par = BitConverter.ToInt32(b, 36);
        var nonce = b.AsSpan(40, 12).ToArray();
        var wrapped = b.AsSpan(52, 48).ToArray();
        using var argon = new Argon2id(password) { Salt = salt, MemorySize = mem, Iterations = iter, DegreeOfParallelism = par };
        var kek = argon.GetBytes(32);
        var plain = new byte[32];
        using var aes = new AesGcm(kek, 16);
        aes.Decrypt(nonce, wrapped.AsSpan(0, 32), wrapped.AsSpan(32, 16), plain, Encoding.UTF8.GetBytes("VaultNote/wrap/v1"));
        CryptographicOperations.ZeroMemory(kek);
        return plain;
    }

    private static int ScanCommand(string[] args)
    {
        // scan <pid> <vaultDir> <password> <secret>
        if (args.Length < 5) { Console.WriteLine("scan <pid> <vaultDir> <password> <secret>"); return 1; }
        var pid = int.Parse(args[1]);
        var vaultDir = args[2];
        var password = args[3];
        var secret = args[4];
        byte[] masterKey;
        try { masterKey = DeriveMasterKey(vaultDir, Pw(password)); }
        catch (Exception ex) { Console.WriteLine("could not derive master key: " + ex.Message); return 1; }
        var patterns = new (string Name, byte[] Bytes)[]
        {
            ("secret-utf8", Encoding.UTF8.GetBytes(secret)),
            ("secret-utf16", Encoding.Unicode.GetBytes(secret)),
            ("password-utf8", Pw(password)),
            ("password-utf16", Encoding.Unicode.GetBytes(password)),
            ("masterkey-32", masterKey),
        };
        try
        {
            using var proc = Process.GetProcessById(pid);
            var counts = new Dictionary<string, int>();
            var examples = new Dictionary<string, List<string>>();
            foreach (var (name, _) in patterns) { counts[name] = 0; examples[name] = new List<string>(); }
            var h = OpenProcess(0x0010 | 0x0400, false, pid);
            if (h == IntPtr.Zero) { Console.WriteLine("OpenProcess failed: " + Marshal.GetLastWin32Error()); return 1; }
            try
            {
                long addr = 0;
                var mbiSize = Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
                var buf = new byte[1024 * 1024 + 64];
                while (VirtualQueryEx(h, (IntPtr)addr, out var mbi, (uint)mbiSize) != 0)
                {
                    long baseAddr = mbi.BaseAddress.ToInt64();
                    long size = (long)mbi.RegionSize.ToUInt64();
                    if (size <= 0) break;
                    var readable = mbi.State == 0x1000 && (mbi.Protect & 0x100) == 0 && (mbi.Protect & 0x01) == 0 && mbi.Protect != 0;
                    if (readable)
                    {
                        long pos = 0;
                        while (pos < size)
                        {
                            var chunk = (int)Math.Min(buf.Length, size - pos);
                            if (ReadProcessMemory(h, (IntPtr)(baseAddr + pos), buf, (UIntPtr)chunk, out var read) && read > 0)
                            {
                                var span = buf.AsSpan(0, (int)read);
                                foreach (var (name, pat) in patterns)
                                {
                                    var idx = 0;
                                    while (true)
                                    {
                                        var found = span[idx..].IndexOf(pat);
                                        if (found < 0) break;
                                        var at = baseAddr + pos + idx + found;
                                        counts[name]++;
                                        if (examples[name].Count < 5) examples[name].Add("0x" + at.ToString("X"));
                                        idx += found + 1;
                                    }
                                }
                            }
                            if (chunk <= 64) break;
                            pos += chunk - 64; // overlap
                        }
                    }
                    addr = baseAddr + size;
                    if (addr <= 0) break;
                }
            }
            finally { CloseHandle(h); }
            foreach (var (name, _) in patterns)
                Console.WriteLine($"SCAN | {name} | count={counts[name]} | at={string.Join(",", examples[name])}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("scan failed: " + ex);
            return 1;
        }
        return 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ushort Pad;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Pad2;
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, uint len);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr size, out UIntPtr read);
}
