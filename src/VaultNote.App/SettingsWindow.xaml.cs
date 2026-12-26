using System.IO;
using System.Windows;
using System.Windows.Media;
using Microsoft.Win32;
using VaultNote.Core;

namespace VaultNote.App;

public partial class SettingsWindow : Window
{
    private readonly VaultSession _session;
    private bool _loadingTheme;
    private bool _loadingSecurity;

    private static readonly (string Label, int Seconds)[] AutoLockOptions =
    {
        ("Off", 0),
        ("1 minute", 60),
        ("5 minutes", 300),
        ("10 minutes", 600),
        ("15 minutes", 900),
        ("30 minutes", 1800),
        ("1 hour", 3600),
    };

    public SettingsWindow(VaultSession session)
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        AppSecurity.Attach(this);
        _session = session;

        _loadingTheme = true;
        switch (ThemeManager.Normalize(_session.Theme))
        {
            case ThemeManager.Light:
                ThemeLight.IsChecked = true;
                break;
            case ThemeManager.Dark:
                ThemeDark.IsChecked = true;
                break;
            default:
                ThemeSystem.IsChecked = true;
                break;
        }
        _loadingTheme = false;

        _loadingSecurity = true;
        ClearClipboardBox.IsChecked = _session.ClearClipboardAfterCopy;
        HideFromCaptureBox.IsChecked = _session.HideFromScreenCapture;
        SoftwareRenderingBox.IsChecked = _session.SoftwareRenderingOnly;
        _loadingSecurity = false;

        NewPasswordHint.Text = $"New password (at least {VaultSession.MinPasswordLength} characters, no common words or simple patterns)";

        foreach (var option in AutoLockOptions)
            AutoLockBox.Items.Add(option.Label);

        var current = _session.AutoLockSeconds;
        var index = Array.FindIndex(AutoLockOptions, o => o.Seconds == current);
        AutoLockBox.SelectedIndex = index >= 0 ? index : 1;
        VaultPathBox.Text = _session.VaultDirectory;
    }

    // ---------------------------------------------------------------- theme

    private void Theme_Checked(object sender, RoutedEventArgs e)
    {
        if (_loadingTheme || _session is null) return;
        var preference = ReferenceEquals(sender, ThemeDark) ? ThemeManager.Dark
            : ReferenceEquals(sender, ThemeLight) ? ThemeManager.Light
            : ThemeManager.FollowSystem;
        try
        {
            // Temaet gemmes krypteret sammen med de andre indstillinger i boksen.
            _session.Theme = preference;
        }
        catch (VaultException ex)
        {
            ShowThemeMessage(ex.Message, success: false);
            return;
        }
        App.SaveThemePreference(preference);
        ThemeManager.Apply(preference);
        ShowThemeMessage("Theme is saved.", success: true);
    }

    private void ShowThemeMessage(string message, bool success)
    {
        ThemeMessage.Text = message;
        ThemeMessage.Foreground = ThemeManager.GetBrush(success ? "SuccessText" : "ErrorText");
        ThemeMessage.Visibility = Visibility.Visible;
    }

    // ---------------------------------------------------------------- security

    private void Security_Changed(object sender, RoutedEventArgs e)
    {
        if (_loadingSecurity || _session is null) return;
        try
        {
            _session.ClearClipboardAfterCopy = ClearClipboardBox.IsChecked == true;
            _session.HideFromScreenCapture = HideFromCaptureBox.IsChecked == true;
            _session.SoftwareRenderingOnly = SoftwareRenderingBox.IsChecked == true;
        }
        catch (VaultException ex)
        {
            ShowSecurityMessage(ex.Message, success: false);
            return;
        }
        AppSecurity.SetHideFromScreenCapture(_session.HideFromScreenCapture);
        AppSecurity.ApplySoftwareRendering(_session.SoftwareRenderingOnly);
        ShowSecurityMessage("Security settings are saved.", success: true);
    }

    private void ShowSecurityMessage(string message, bool success)
    {
        SecurityMessage.Text = message;
        SecurityMessage.Foreground = ThemeManager.GetBrush(success ? "SuccessText" : "ErrorText");
        SecurityMessage.Visibility = Visibility.Visible;
    }

    private void SaveAutoLock_Click(object sender, RoutedEventArgs e)
    {
        if (AutoLockBox.SelectedIndex < 0) return;
        try
        {
            _session.AutoLockSeconds = AutoLockOptions[AutoLockBox.SelectedIndex].Seconds;
            ShowMessage("Auto-lock is saved.", success: true);
        }
        catch (VaultException ex)
        {
            ShowMessage(ex.Message, success: false);
        }
    }

    // ---------------------------------------------------------------- change vault folder

    private void ChangeVaultFolder_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "Choose a new folder for the vault",
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true) return;

        string target;
        string current;
        try
        {
            target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dialog.FolderName));
            current = Path.TrimEndingDirectorySeparator(Path.GetFullPath(_session.VaultDirectory));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            ShowFolderMessage("The path is not valid.", success: false);
            return;
        }

        if (string.Equals(target, current, StringComparison.OrdinalIgnoreCase))
        {
            ShowFolderMessage("The vault is already in that folder.", success: false);
            return;
        }

        if (File.Exists(target))
        {
            ShowFolderMessage("The path points to a file, not a folder.", success: false);
            return;
        }

        var pathProblem = App.GetVaultPathProblem(target);
        if (pathProblem is not null)
        {
            ShowFolderMessage(pathProblem, success: false);
            return;
        }

        if (Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target)
                .Any(e => !string.Equals(Path.GetFileName(e), VaultSession.LockFileName, StringComparison.OrdinalIgnoreCase)))
        {
            ShowFolderMessage("The target folder is not empty. Choose an empty folder (or a new folder).", success: false);
            return;
        }

        var question = "Move the vault to:\n" + target + "\n\nAll content is moved still encrypted. The old folder is cleared afterwards.";
        if (!MessageWindow.Confirm(this, question, "Change vault folder"))
            return;

        var previousPath = App.VaultPath;
        try
        {
            // Save the new path first, so the app also finds the vault next time.
            App.SetVaultPath(target);
            _session.MoveVaultTo(target);
        }
        catch (VaultException ex)
        {
            TryRestorePath(previousPath);
            ShowFolderMessage(ex.Message, success: false);
            return;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            TryRestorePath(previousPath);
            ShowFolderMessage("Could not save the new path. The vault was not moved.", success: false);
            return;
        }

        VaultPathBox.Text = _session.VaultDirectory;
        ShowFolderMessage("The vault was moved. The old folder is cleared, and the new path is saved.", success: true);
    }

    private static void TryRestorePath(string previousPath)
    {
        try
        {
            App.SetVaultPath(previousPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Best effort; the vault is still in the old folder.
        }
    }

    private void ShowFolderMessage(string message, bool success)
    {
        FolderMessage.Text = message;
        FolderMessage.Foreground = ThemeManager.GetBrush(success ? "SuccessText" : "ErrorText");
        FolderMessage.Visibility = Visibility.Visible;
    }

    // ---------------------------------------------------------------- change key

    private void ChangeKey_Click(object sender, RoutedEventArgs e)
    {
        // Kodeordene læses som bytes direkte fra SecureString (ingen string) og låses/nulstilles straks efter.
        using var current = new LockedBuffer(SecureInput.ReadPassword(CurrentBox));
        using var next = new LockedBuffer(SecureInput.ReadPassword(NewBox));
        using var confirm = new LockedBuffer(SecureInput.ReadPassword(ConfirmBox));

        if (!SecureInput.FixedTimeEquals(next.Bytes, confirm.Bytes))
        {
            ShowMessage("The two new passwords do not match.", success: false);
            return;
        }

        try
        {
            _session.ChangePassword(current.Bytes, next.Bytes);
            CurrentBox.Clear();
            NewBox.Clear();
            ConfirmBox.Clear();
            ShowMessage("The key is changed. The whole vault is encrypted again. Use your new password next time.", success: true);
        }
        catch (VaultException ex)
        {
            ShowMessage(ex.Message, success: false);
        }
    }

    private void ShowMessage(string message, bool success)
    {
        KeyMessage.Text = message;
        KeyMessage.Foreground = ThemeManager.GetBrush(success ? "SuccessText" : "ErrorText");
        KeyMessage.Visibility = Visibility.Visible;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
