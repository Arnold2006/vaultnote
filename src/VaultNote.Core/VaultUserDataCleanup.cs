#nullable enable

using System;
using System.IO;

namespace VaultNote.Core;

/// <summary>
/// Fjerner appens egne brugerfiler i %LOCALAPPDATA%\VaultNote på en sikker måde:
/// kun theme.txt, vaultpath.txt og appens ankerfiler (og midlertidige ankerfiler)
/// i anchors. Links og junctions følges ikke, og ukendte filer og mapper røres ikke.
/// </summary>
public static class VaultUserDataCleanup
{
    public const string ThemeFileName = "theme.txt";
    public const string VaultPathFileName = "vaultpath.txt";
    public const string AnchorsDirectoryName = "anchors";

    /// <summary>
    /// Sletter appens kendte filer og tomme mapper i configDirectory. Returnerer antal slettede filer.
    /// Fejl ignoreres, så oprydning aldrig stopper afinstallationen.
    /// </summary>
    public static int RemoveAppFiles(string configDirectory)
    {
        if (string.IsNullOrWhiteSpace(configDirectory)) return 0;
        string root;
        try { root = Path.GetFullPath(configDirectory); }
        catch { return 0; }
        if (!Directory.Exists(root)) return 0;

        // Er selve mappen et link eller en junction, så rør den ikke (undgå at slette i et andet mål).
        try
        {
            if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0) return 0;
        }
        catch { return 0; }

        var deleted = 0;
        deleted += DeleteFileIfExists(Path.Combine(root, ThemeFileName));
        deleted += DeleteFileIfExists(Path.Combine(root, VaultPathFileName));

        var anchors = Path.Combine(root, AnchorsDirectoryName);
        if (Directory.Exists(anchors) && IsPlainDirectory(anchors))
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(anchors, "*", SearchOption.TopDirectoryOnly))
                {
                    if (!IsAnchorFileName(Path.GetFileName(file))) continue;
                    deleted += DeleteFileIfExists(file);
                }
            }
            catch { /* bedste forsøg */ }
            TryDeleteEmptyDirectory(anchors);
        }

        TryDeleteEmptyDirectory(root);
        return deleted;
    }

    private static bool IsPlainDirectory(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.Directory) != 0 &&
                   (attributes & FileAttributes.ReparsePoint) == 0;
        }
        catch { return false; }
    }

    private static bool IsAnchorFileName(string name)
    {
        if (name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
        {
            // Midlertidig ankerfil fra appen: <gyldigt ankernavn>.<32 hex>.tmp
            var withoutTmp = name.Substring(0, name.Length - 4);
            var dot = withoutTmp.LastIndexOf('.');
            if (dot <= 0) return false;
            if (!IsHex(withoutTmp.Substring(dot + 1), 32)) return false;
            return IsAnchorFileName(withoutTmp.Substring(0, dot));
        }
        if (name.EndsWith(".anchor", StringComparison.OrdinalIgnoreCase))
            return IsHex(name.Substring(0, name.Length - 7), 32);
        if (name.StartsWith("legacy-", StringComparison.OrdinalIgnoreCase) &&
            name.EndsWith(".marker", StringComparison.OrdinalIgnoreCase) &&
            name.Length > 14)
            return IsHex(name.Substring(7, name.Length - 14), 64);
        return false;
    }

    private static bool IsHex(string value, int length)
    {
        if (value.Length != length) return false;
        foreach (var c in value)
        {
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                return false;
        }
        return true;
    }

    private static int DeleteFileIfExists(string path)
    {
        try
        {
            if (!File.Exists(path)) return 0;
            File.Delete(path);
            return 1;
        }
        catch { return 0; }
    }

    private static void TryDeleteEmptyDirectory(string path)
    {
        try
        {
            if (!Directory.Exists(path)) return;
            if (Directory.GetFileSystemEntries(path).Length == 0)
                Directory.Delete(path, false);
        }
        catch { /* bedste forsøg */ }
    }
}
