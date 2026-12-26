using System.Diagnostics;
using System.Text;
using VaultNote.Core;
using Xunit;

namespace VaultNote.Core.Tests;

public class VaultPathPolicyTests
{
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

    private static void CreateJunction(string link, string target) => RunCmd($"mklink /J \"{link}\" \"{target}\"");

    private static void RemoveJunction(string link)
    {
        if (Directory.Exists(link)) RunCmd($"rmdir \"{link}\"");
    }

    private sealed class TempDir : IDisposable
    {
        public string Path { get; }

        public TempDir()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "VaultNotePathTests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path);
        }

        public void Dispose()
        {
            try { Directory.Delete(Path, true); } catch { /* testoprydning */ }
        }
    }

    [Fact]
    public void NormalLocalFolder_HasNoConcernsAndIsAcceptedByInstaller()
    {
        using var temp = new TempDir();

        Assert.Equal(VaultPathConcern.None, VaultPathPolicy.CheckVaultPath(temp.Path));
        Assert.Null(VaultPathPolicy.GetInstallPathError(temp.Path));
    }

    [Fact]
    public void NetworkAndDevicePaths_AreFlagged()
    {
        Assert.True(VaultPathPolicy.CheckVaultPath(@"\\server\share\Vault").HasFlag(VaultPathConcern.NetworkShare));
        Assert.True(VaultPathPolicy.CheckVaultPath("//server/share/Vault").HasFlag(VaultPathConcern.NetworkShare));
        Assert.Contains("network share", VaultPathPolicy.GetInstallPathError(@"\\server\share\Vault"));

        Assert.Equal(VaultPathConcern.Invalid, VaultPathPolicy.CheckVaultPath(@"\\?\C:\Vault"));
        Assert.Equal(VaultPathConcern.Invalid, VaultPathPolicy.CheckVaultPath(@"\\.\C:\Vault"));
        Assert.Equal(VaultPathConcern.Invalid, VaultPathPolicy.CheckVaultPath("Vault"));
        Assert.Equal(VaultPathConcern.Invalid, VaultPathPolicy.CheckVaultPath("C:Vault"));
        Assert.NotNull(VaultPathPolicy.GetInstallPathError("Vault"));
    }

    [Fact]
    public void ReparsePointInExistingPath_IsFlagged()
    {
        using var temp = new TempDir();
        var target = Path.Combine(temp.Path, "target");
        var link = Path.Combine(temp.Path, "link");
        Directory.CreateDirectory(target);
        CreateJunction(link, target);
        try
        {
            var throughLink = Path.Combine(link, "Vault");
            Assert.True(VaultPathPolicy.CheckVaultPath(throughLink).HasFlag(VaultPathConcern.ReparsePoint));
            Assert.Contains("link or junction", VaultPathPolicy.GetInstallPathError(throughLink));
        }
        finally
        {
            RemoveJunction(link);
        }
    }

    [Fact]
    public void AppConfigFolder_IsFlagged()
    {
        var appFolder = VaultPathPolicy.AppConfigDirectory;

        Assert.True(VaultPathPolicy.CheckVaultPath(appFolder).HasFlag(VaultPathConcern.AppConfigFolder));
        Assert.True(VaultPathPolicy.CheckVaultPath(Path.Combine(appFolder, "sub")).HasFlag(VaultPathConcern.AppConfigFolder));
        Assert.Contains("settings folder", VaultPathPolicy.GetInstallPathError(appFolder));
    }

    [Fact]
    public void InstallerRejectsRootsSystemFoldersAndFiles()
    {
        using var temp = new TempDir();
        Assert.NotNull(VaultPathPolicy.GetInstallPathError(null));
        Assert.NotNull(VaultPathPolicy.GetInstallPathError("   "));
        Assert.Contains("drive root", VaultPathPolicy.GetInstallPathError("C:\\"));

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Assert.Contains("protected system folder", VaultPathPolicy.GetInstallPathError(Path.Combine(windows, "VaultNoteTest")));
        Assert.Contains("protected system folder", VaultPathPolicy.GetInstallPathError(Path.Combine(programFiles, "VaultNoteTest")));
        Assert.Contains("protected system folder", VaultPathPolicy.GetInstallPathError(Path.Combine(programData, "VaultNoteTest")));

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        Assert.Contains("user profile", VaultPathPolicy.GetInstallPathError(profile));

        var file = Path.Combine(temp.Path, "file.txt");
        File.WriteAllText(file, "x");
        Assert.Contains("file, not a folder", VaultPathPolicy.GetInstallPathError(file));
    }

    [Fact]
    public void RemovesOnlyAppFiles_AndLeavesUnknownFiles()
    {
        using var temp = new TempDir();
        var anchors = Path.Combine(temp.Path, VaultUserDataCleanup.AnchorsDirectoryName);
        Directory.CreateDirectory(anchors);

        var anchorName = new string('a', 32) + ".anchor";
        var markerName = "legacy-" + new string('b', 64) + ".marker";
        var tempAnchorName = new string('c', 32) + ".anchor." + new string('d', 32) + ".tmp";
        File.WriteAllText(Path.Combine(temp.Path, VaultUserDataCleanup.ThemeFileName), "dark");
        File.WriteAllText(Path.Combine(temp.Path, VaultUserDataCleanup.VaultPathFileName), temp.Path);
        File.WriteAllText(Path.Combine(temp.Path, "keep.txt"), "keep");
        File.WriteAllText(Path.Combine(anchors, anchorName), "x");
        File.WriteAllText(Path.Combine(anchors, markerName), "x");
        File.WriteAllText(Path.Combine(anchors, tempAnchorName), "x");
        File.WriteAllText(Path.Combine(anchors, "keep-anchor.txt"), "keep");

        Assert.Equal(5, VaultUserDataCleanup.RemoveAppFiles(temp.Path));

        Assert.False(File.Exists(Path.Combine(temp.Path, VaultUserDataCleanup.ThemeFileName)));
        Assert.False(File.Exists(Path.Combine(temp.Path, VaultUserDataCleanup.VaultPathFileName)));
        Assert.False(File.Exists(Path.Combine(anchors, anchorName)));
        Assert.False(File.Exists(Path.Combine(anchors, markerName)));
        Assert.False(File.Exists(Path.Combine(anchors, tempAnchorName)));
        Assert.True(File.Exists(Path.Combine(temp.Path, "keep.txt")));
        Assert.True(File.Exists(Path.Combine(anchors, "keep-anchor.txt")));
        Assert.True(Directory.Exists(anchors));

        File.Delete(Path.Combine(temp.Path, "keep.txt"));
        File.Delete(Path.Combine(anchors, "keep-anchor.txt"));
        Assert.Equal(0, VaultUserDataCleanup.RemoveAppFiles(temp.Path));
        Assert.False(Directory.Exists(anchors));
        Assert.False(Directory.Exists(temp.Path));
    }

    [Fact]
    public void CleanupDoesNotFollowJunctions()
    {
        using var temp = new TempDir();

        // anchors er en junction til en anden mappe: målfilen må ikke slettes.
        var root = Path.Combine(temp.Path, "config");
        var target = Path.Combine(temp.Path, "target");
        var anchorsLink = Path.Combine(root, VaultUserDataCleanup.AnchorsDirectoryName);
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(target);
        var targetAnchor = Path.Combine(target, new string('e', 32) + ".anchor");
        File.WriteAllText(targetAnchor, "target");
        File.WriteAllText(Path.Combine(root, VaultUserDataCleanup.ThemeFileName), "dark");
        CreateJunction(anchorsLink, target);
        try
        {
            Assert.Equal(1, VaultUserDataCleanup.RemoveAppFiles(root));
            Assert.False(File.Exists(Path.Combine(root, VaultUserDataCleanup.ThemeFileName)));
            Assert.True(File.Exists(targetAnchor));
            Assert.True(Directory.Exists(anchorsLink));
            Assert.True(Directory.Exists(root));
        }
        finally
        {
            RemoveJunction(anchorsLink);
        }

        // Selve config-mappen er en junction: den røres ikke, og målets filer er intakte.
        var targetRoot = Path.Combine(temp.Path, "target-root");
        var rootLink = Path.Combine(temp.Path, "config-link");
        Directory.CreateDirectory(targetRoot);
        File.WriteAllText(Path.Combine(targetRoot, VaultUserDataCleanup.ThemeFileName), "light");
        CreateJunction(rootLink, targetRoot);
        try
        {
            Assert.Equal(0, VaultUserDataCleanup.RemoveAppFiles(rootLink));
            Assert.True(File.Exists(Path.Combine(targetRoot, VaultUserDataCleanup.ThemeFileName)));
        }
        finally
        {
            RemoveJunction(rootLink);
        }
    }
}
