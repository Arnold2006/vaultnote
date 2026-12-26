#nullable enable

using System;
using System.Collections.Generic;
using System.IO;

namespace VaultNote.Core;

/// <summary>Hvad der gør en bokssti utryg, eller ugyldig for installationsprogrammet.</summary>
[Flags]
public enum VaultPathConcern
{
    None = 0,
    NetworkShare = 1,
    ReparsePoint = 2,
    AppConfigFolder = 4,
    Invalid = 8,
    CannotCheck = 16,
}

/// <summary>
/// Sikkerhedsregler for boksmappen. Deles af appen (advarsel om en utryg sti) og
/// installationsprogrammets custom action (validering af VAULTDIR).
/// </summary>
public static class VaultPathPolicy
{
    /// <summary>Mappen hvor appen gemmer tema, boks-sti og rul-tilbage-kontrol.</summary>
    public static string AppConfigDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultNote");

    /// <summary>
    /// Undersøger en sti til en boksmappe. Returnerer None for en almindelig lokal mappe.
    /// Stier på netværksdrev eller UNC, stier gennem links eller junctions, og appens egen
    /// mappe i AppData markeres.
    /// </summary>
    public static VaultPathConcern CheckVaultPath(string? path) => CheckVaultPath(path, out _);

    private static VaultPathConcern CheckVaultPath(string? path, out string full)
    {
        full = "";
        if (string.IsNullOrWhiteSpace(path)) return VaultPathConcern.Invalid;

        var raw = path!.Trim().Replace('/', '\\');
        if (raw.StartsWith(@"\\?\") || raw.StartsWith(@"\\.\") || raw.StartsWith(@"\??\"))
            return VaultPathConcern.Invalid;
        if (raw.StartsWith(@"\\"))
            return VaultPathConcern.NetworkShare;
        // Kræv en fuld drevsti med det samme, så relative stier og C:boks afvises.
        if (raw.Length < 3 || !char.IsLetter(raw[0]) || raw[1] != ':' || raw[2] != '\\' || raw.IndexOf(':', 2) >= 0)
            return VaultPathConcern.Invalid;

        if (!TryGetFullPath(raw, out full)) return VaultPathConcern.Invalid;

        // Kun almindelige drevstier som C:\... (ikke C:boks eller stier med flere kolonner).
        if (full.Length < 3 || !char.IsLetter(full[0]) || full[1] != ':' || full[2] != '\\' ||
            full.IndexOf(':', 2) >= 0)
            return VaultPathConcern.Invalid;

        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root)) return VaultPathConcern.Invalid;

        var concern = VaultPathConcern.None;
        try
        {
            var drive = new DriveInfo(root);
            if (drive.DriveType == DriveType.Network)
                concern |= VaultPathConcern.NetworkShare;
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return VaultPathConcern.Invalid;
        }

        if (IsSameOrInside(full, AppConfigDirectory))
            concern |= VaultPathConcern.AppConfigFolder;

        concern |= CheckExistingPathForReparse(full, root);
        return concern;
    }

    /// <summary>
    /// Validerer VAULTDIR til installationsprogrammet. Returnerer null for en sikker lokal mappe,
    /// ellers en kort engelsk fejlbesked. Kræver et lokalt fast drev, en mappe under drevroden,
    /// ingen links eller junctions i stien og ingen systemmapper, Program Files, ProgramData,
    /// brugerprofilens rod eller appens egen mappe i %LOCALAPPDATA%\VaultNote.
    /// </summary>
    public static string? GetInstallPathError(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return "Choose a folder for the vault.";

        var concern = CheckVaultPath(path, out var full);
        if ((concern & VaultPathConcern.Invalid) != 0)
            return "Choose a full folder path on a local drive, for example C:\\Users\\YourName\\Documents\\VaultNote.";
        if ((concern & VaultPathConcern.NetworkShare) != 0)
            return "The vault folder must be on a local drive, not a network share.";
        if ((concern & VaultPathConcern.ReparsePoint) != 0)
            return "The vault folder cannot use a symbolic link or junction.";
        if ((concern & VaultPathConcern.CannotCheck) != 0)
            return "Could not check the vault folder path. Choose a folder you can access.";
        if ((concern & VaultPathConcern.AppConfigFolder) != 0)
            return "The vault folder cannot be VaultNote's own settings folder in AppData.";

        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
            return "Choose a full folder path on a local drive, for example C:\\Users\\YourName\\Documents\\VaultNote.";

        var trimmedRoot = TrimEndSlash(root);
        var trimmedFull = TrimEndSlash(full);
        if (string.Equals(trimmedFull, trimmedRoot, StringComparison.OrdinalIgnoreCase))
            return "Choose a folder below the drive root, not the drive root itself.";

        try
        {
            var drive = new DriveInfo(root);
            if (drive.DriveType != DriveType.Fixed)
                return "The vault folder must be on a local fixed drive.";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException)
        {
            return "The vault folder must be on a local fixed drive.";
        }

        if (File.Exists(full))
            return "The selected path is a file, not a folder.";

        foreach (var protectedDir in GetProtectedDirectories())
        {
            if (IsSameOrInside(full, protectedDir))
                return "The vault folder cannot be inside Windows, Program Files, ProgramData or another protected system folder.";
        }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(profile))
        {
            var profileRoot = TrimEndSlash(Path.GetFullPath(profile));
            if (string.Equals(trimmedFull, profileRoot, StringComparison.OrdinalIgnoreCase))
                return "Choose a folder below your user profile, not the profile folder itself.";
            var usersRoot = Path.GetDirectoryName(profileRoot);
            if (!string.IsNullOrWhiteSpace(usersRoot) &&
                string.Equals(trimmedFull, TrimEndSlash(usersRoot), StringComparison.OrdinalIgnoreCase))
                return "Choose a folder below your user profile, not the folder that holds user profiles.";
        }

        return null;
    }

    private static bool TryGetFullPath(string path, out string full)
    {
        full = "";
        foreach (var c in path)
        {
            if (c < 32 || c == '"' || c == '<' || c == '>' || c == '|' || c == '*' || c == '?')
                return false;
        }
        try
        {
            full = Path.GetFullPath(path);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException
                                       or IOException or System.Security.SecurityException)
        {
            return false;
        }
    }

    private static VaultPathConcern CheckExistingPathForReparse(string full, string root)
    {
        var result = CheckReparse(root);
        if (result == 1) return VaultPathConcern.ReparsePoint;
        if (result == -2) return VaultPathConcern.CannotCheck;

        var rest = full.Substring(root.Length);
        var current = root;
        foreach (var segment in rest.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            result = CheckReparse(current);
            if (result == -1) break;
            if (result == -2) return VaultPathConcern.CannotCheck;
            if (result == 1) return VaultPathConcern.ReparsePoint;
        }
        return VaultPathConcern.None;
    }

    // 1 = reparse point, 0 = normal, -1 = findes ikke, -2 = kunne ikke undersøges.
    private static int CheckReparse(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            return (attributes & FileAttributes.ReparsePoint) != 0 ? 1 : 0;
        }
        catch (FileNotFoundException) { return -1; }
        catch (DirectoryNotFoundException) { return -1; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return -2;
        }
    }

    private static IEnumerable<string> GetProtectedDirectories()
    {
        var folders = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            Environment.GetFolderPath(Environment.SpecialFolder.SystemX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        };
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in folders)
        {
            if (string.IsNullOrWhiteSpace(folder)) continue;
            string normalized;
            try { normalized = TrimEndSlash(Path.GetFullPath(folder)); }
            catch { continue; }
            if (seen.Add(normalized))
                yield return normalized;
        }
    }

    private static bool IsSameOrInside(string full, string directory)
    {
        string normalized;
        try { normalized = TrimEndSlash(Path.GetFullPath(directory)); }
        catch { return false; }
        if (normalized.Length == 0) return false;
        var trimmedFull = TrimEndSlash(full);
        if (string.Equals(trimmedFull, normalized, StringComparison.OrdinalIgnoreCase)) return true;
        return trimmedFull.StartsWith(normalized + "\\", StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimEndSlash(string path) => path.TrimEnd('\\', '/');
}
