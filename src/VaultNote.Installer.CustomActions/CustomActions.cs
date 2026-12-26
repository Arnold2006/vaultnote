using System;
using System.IO;
using Microsoft.Win32;
using VaultNote.Core;
using WixToolset.Dtf.WindowsInstaller;

namespace VaultNote.Installer.CustomActions;

/// <summary>
/// Custom actions til installationsprogrammet:
/// - ValidateVaultDir kontrollerer VAULTDIR, før installationen ændrer noget.
/// - CleanupUserData fjerner appens egne brugerfiler og WER-ekskluderingen ved afinstallation.
/// </summary>
public static class CustomActions
{
    private const string WerExcludedApplicationsKey =
        @"Software\Microsoft\Windows\Windows Error Reporting\ExcludedApplications";
    private const string WerValueName = "VaultNote.exe";

    [CustomAction]
    public static ActionResult ValidateVaultDir(Session session)
    {
        string path;
        try
        {
            path = session["VAULTDIR"] ?? "";
            var error = VaultPathPolicy.GetInstallPathError(path);
            if (error is null)
            {
                session.Log("VaultNote: vault folder accepted: " + path.Trim());
                return ActionResult.Success;
            }

            session.Log("VaultNote: vault folder rejected (" + path + "): " + error);
            ShowError(session, error);
            return ActionResult.Failure;
        }
        catch (Exception ex)
        {
            session.Log("VaultNote: vault folder check failed: " + ex.Message);
            ShowError(session, "Could not check the vault folder path. Choose another folder.");
            return ActionResult.Failure;
        }
    }

    [CustomAction]
    public static ActionResult CleanupUserData(Session session)
    {
        RemoveWerExclusion(session);
        RemoveLocalAppData(session);
        return ActionResult.Success;
    }

    private static void ShowError(Session session, string message)
    {
        using (var record = new Record(0))
        {
            record.FormatString = message;
            session.Message(InstallMessage.Error, record);
        }
    }

    private static void RemoveWerExclusion(Session session)
    {
        try
        {
            using (var key = Registry.CurrentUser.OpenSubKey(WerExcludedApplicationsKey, writable: true))
            {
                if (key is null) return;
                key.DeleteValue(WerValueName, throwOnMissingValue: false);
                session.Log("VaultNote: removed the Windows Error Reporting exclusion for the current user.");
            }
        }
        catch (Exception ex)
        {
            session.Log("VaultNote: could not remove the WER exclusion: " + ex.Message);
        }
    }

    private static void RemoveLocalAppData(Session session)
    {
        try
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(local)) return;
            var directory = Path.Combine(local, "VaultNote");
            var deleted = VaultUserDataCleanup.RemoveAppFiles(directory);
            session.Log("VaultNote: removed " + deleted + " user file(s) from " + directory + ".");
        }
        catch (Exception ex)
        {
            session.Log("VaultNote: could not clean the VaultNote user folder: " + ex.Message);
        }
    }
}
