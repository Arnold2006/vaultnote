using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Microsoft.Win32;
using VaultNote.Core;
using Windows.Data.Pdf;
using Windows.Storage.Streams;

namespace VaultNote.App;

public partial class MainWindow : Window
{
    private VaultSession? _session;
    private string? _currentFolderId;
    private VaultEntry? _currentFile;
    private bool _dirty;
    private bool _loadingEditor;
    private bool _suppressItemEvents;
    private bool _createMode;
    private int _viewToken;
    private DateTime _lastActivity;
    private readonly DispatcherTimer _autoLockTimer;
    private readonly DispatcherTimer _clipboardTimer;
    private byte[]? _clipboardHash;
    private readonly List<BitmapImage> _pdfPages = new();

    // Zoom i viserne. 1.0 = 100 % (billedets eller PDF-sidens pixler).
    private const double MinZoom = 0.1;
    private const double MinImageZoom = 0.01;
    private const double MaxZoom = 8.0;
    private double _imageZoom = 1.0;
    private int _imagePixelWidth;
    private int _imagePixelHeight;
    private bool _imageFitPending;
    private double _pdfZoom = 1.0;
    private bool _pdfFitPending;
    private readonly List<(double Width, double Height)> _pdfPageSizes = new();

    // Træk og slip.
    private TreeViewItem? _dropHighlightItem;
    private Point _dragStartPoint;
    private bool _dragCandidate;
    // Id på det element, der trækkes fra fillisten. Sat kun mens trækket varer (samme proces).
    private string? _internalDragEntryId;

    public MainWindow()
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        AppSecurity.Attach(this);

        // Følg Windows-temaet live, når brugeren skifter tema i Windows.
        SourceInitialized += (_, _) =>
        {
            var source = HwndSource.FromHwnd(new WindowInteropHelper(this).Handle);
            source?.AddHook(WndProc);
        };

        VaultPathText.Text = "Vault: " + App.VaultPath;

        _autoLockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _autoLockTimer.Tick += AutoLockTimer_Tick;
        _autoLockTimer.Start();

        // Rydder kopieret tekst efter 30 sekunder, hvis clipboarden stadig indeholder den.
        _clipboardTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        _clipboardTimer.Tick += ClipboardTimer_Tick;

        AddHandler(PreviewMouseDownEvent, new MouseButtonEventHandler(Activity_Mouse), true);
        AddHandler(PreviewMouseWheelEvent, new MouseWheelEventHandler(Activity_Mouse), true);
        PreviewKeyDown += Activity_Key;

        // Alle kopierings- og klipveje i editoren (Ctrl+C, Ctrl+X, Ctrl+Insert, Shift+Delete og
        // WPF-kommandoer) skal gå gennem ClipboardService via vores handlers i stedet for WPF's
        // indbyggede clipboard-vej, så beskyttelsesformaterne og auto-rydningen altid gælder.
        void BindEditorCommand(RoutedUICommand command, Action action)
        {
            EditorBox.CommandBindings.Add(new CommandBinding(
                command,
                (_, e) => { action(); e.Handled = true; },
                (_, e) => { e.CanExecute = EditorBox.SelectionLength > 0 && _session is not null && !_session.IsLocked; e.Handled = true; }));
        }
        BindEditorCommand(ApplicationCommands.Copy, () => CopySelectedText());
        BindEditorCommand(ApplicationCommands.Cut, CutSelectedText);

        ShowLockScreen(detectCreateMode());
    }

    private bool detectCreateMode() => !VaultSession.VaultExists(App.VaultPath);

    private static void Zero(byte[] data) => CryptographicOperations.ZeroMemory(data);

    private static string FormatSize(long bytes)
    {
        if (bytes < 1024) return bytes.ToString(CultureInfo.CurrentCulture) + " B";
        if (bytes < 1024 * 1024) return (bytes / 1024.0).ToString("0.#", CultureInfo.CurrentCulture) + " KB";
        return (bytes / (1024.0 * 1024.0)).ToString("0.#", CultureInfo.CurrentCulture) + " MB";
    }

    private static string FormatSeconds(int seconds)
    {
        if (seconds <= 0) return "off";
        if (seconds < 60) return seconds + " sec.";
        if (seconds % 3600 == 0) return (seconds / 3600) + (seconds == 3600 ? " hour" : " hours");
        if (seconds % 60 == 0) return (seconds / 60) + " min.";
        return seconds + " sec.";
    }

    private VaultEntry? SelectedEntry => (ItemsList.SelectedItem as ListBoxItem)?.Tag as VaultEntry;

    // ---------------------------------------------------------------- tema

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        const int WmSettingChange = 0x001A;
        if (msg == WmSettingChange && ThemeManager.Preference == ThemeManager.FollowSystem)
        {
            var area = lParam == IntPtr.Zero ? null : Marshal.PtrToStringUni(lParam);
            if (area == "ImmersiveColorSet")
            {
                Dispatcher.BeginInvoke(new Action(() => ThemeManager.Apply(ThemeManager.FollowSystem)));
            }
        }
        return IntPtr.Zero;
    }

    private void UpdateThemeMenu()
    {
        var preference = ThemeManager.Preference;
        ThemeSystemItem.IsChecked = preference == ThemeManager.FollowSystem;
        ThemeLightItem.IsChecked = preference == ThemeManager.Light;
        ThemeDarkItem.IsChecked = preference == ThemeManager.Dark;
    }

    /// <summary>Henter temaet fra den åbne boks, så valget følger med boksen.</summary>
    private void SyncThemeFromSession()
    {
        if (_session is null || _session.IsLocked) return;
        var preference = ThemeManager.Normalize(_session.Theme);
        if (!string.Equals(preference, ThemeManager.Preference, StringComparison.Ordinal))
        {
            ThemeManager.Apply(preference);
            App.SaveThemePreference(preference);
        }
        UpdateThemeMenu();
    }

    private void ThemeMenuItem_Click(object sender, RoutedEventArgs e)
    {
        TouchActivity();
        if (_session is null || _session.IsLocked) return;
        if (sender is not MenuItem { Tag: string tag }) return;
        var preference = ThemeManager.Normalize(tag);
        try
        {
            _session.Theme = preference;
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
            UpdateThemeMenu();
            return;
        }
        App.SaveThemePreference(preference);
        ThemeManager.Apply(preference);
        UpdateThemeMenu();
        TouchActivity();
    }

    // ---------------------------------------------------------------- aktivitet og auto-lås

    private void Activity_Key(object sender, KeyEventArgs e) => TouchActivity();
    private void Activity_Mouse(object sender, MouseEventArgs e) => TouchActivity();
    private void TouchActivity() => _lastActivity = DateTime.UtcNow;

    private void AutoLockTimer_Tick(object? sender, EventArgs e)
    {
        if (_session is null || _session.IsLocked) return;
        var seconds = _session.AutoLockSeconds;
        if (seconds <= 0) return;
        if ((DateTime.UtcNow - _lastActivity).TotalSeconds >= seconds)
            LockNow();
    }

    private void UpdateAutoLockText()
    {
        if (_session is null || _session.IsLocked)
        {
            AutoLockText.Text = "";
            return;
        }
        AutoLockText.Text = "Auto-lock: " + FormatSeconds(_session.AutoLockSeconds);
    }

    // ---------------------------------------------------------------- låseskærm

    private void ShowLockScreen(bool createMode)
    {
        _createMode = createMode;
        Toolbar.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Collapsed;
        LockPanel.Visibility = Visibility.Visible;
        MenuSettings.IsEnabled = false;
        MenuTheme.IsEnabled = false;
        // Låseskærmen er altid skjult for skærmoptagelse, uanset indstillingen.
        AppSecurity.SetHideFromScreenCapture(true);

        LockPasswordBox.Clear();
        LockConfirmBox.Clear();
        LockError.Visibility = Visibility.Collapsed;

        if (createMode)
        {
            LockTitle.Text = "Create your vault";
            LockInfo.Text = $"Choose an encryption key of at least {VaultSession.MinPasswordLength} characters. Use a long passphrase; common words and simple patterns are rejected. The key is never stored on disk. If you forget it, the vault contents cannot be recovered.";
            LockConfirmBox.Visibility = Visibility.Visible;
            LockButton.Content = "Create vault";
        }
        else
        {
            LockTitle.Text = "The vault is locked";
            LockInfo.Text = "Enter your encryption key to open the vault.";
            LockConfirmBox.Visibility = Visibility.Collapsed;
            LockButton.Content = "Unlock";
        }

        LockChangeFolderButton.Visibility = createMode ? Visibility.Visible : Visibility.Collapsed;
        LockPathText.Text = "Vault: " + App.VaultPath;
        StatusText.Text = "";
        AutoLockText.Text = "";
        LockPasswordBox.Focus();
    }

    private void ShowLockError(string message)
    {
        LockError.Text = message;
        LockError.Visibility = Visibility.Visible;
    }

    /// <summary>Lader Ole vælge en anden boks-mappe, når der ikke findes en boks endnu.</summary>
    private void LockChangeFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_session is not null && !_session.IsLocked) return;

        var dialog = new OpenFolderDialog
        {
            Title = "Choose a folder for the vault",
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true) return;

        string target, oldPath;
        try
        {
            target = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dialog.FolderName));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            ShowLockError("The path is not valid.");
            return;
        }
        try
        {
            oldPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(App.VaultPath));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            oldPath = App.VaultPath;
        }

        if (string.Equals(target, oldPath, StringComparison.OrdinalIgnoreCase))
            return;

        if (File.Exists(target))
        {
            ShowLockError("The path points to a file, not a folder.");
            return;
        }

        var pathProblem = App.GetVaultPathProblem(target);
        if (pathProblem is not null)
        {
            ShowLockError(pathProblem);
            return;
        }

        var hasVault = VaultSession.VaultExists(target);
        if (!hasVault && Directory.Exists(target) && Directory.EnumerateFileSystemEntries(target)
                .Any(e => !string.Equals(Path.GetFileName(e), VaultSession.LockFileName, StringComparison.OrdinalIgnoreCase)))
        {
            ShowLockError("The target folder is not empty. Choose an empty folder, or a folder that already contains a vault.");
            return;
        }

        try
        {
            App.SetVaultPath(target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            ShowLockError("Could not save the new path.");
            return;
        }

        // Ryd den gamle mappe, hvis den findes og er tom.
        try
        {
            if (Directory.Exists(oldPath) && !Directory.EnumerateFileSystemEntries(oldPath).Any())
                Directory.Delete(oldPath, false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Oprydning. Den nye sti er gemt.
        }

        VaultPathText.Text = "Vault: " + App.VaultPath;
        // Hvis der allerede ligger en boks i mappen, vises låseskærmen til at låse den op.
        ShowLockScreen(!hasVault);
    }

    private void PasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            LockButton_Click(sender, e);
            e.Handled = true;
        }
    }

    private void LockButton_Click(object sender, RoutedEventArgs e)
    {
        // Kodeordet læses som bytes direkte fra SecureString (ingen string) og låses/nulstilles straks efter.
        using var password = new LockedBuffer(SecureInput.ReadPassword(LockPasswordBox));
        if (_createMode)
        {
            using var confirm = new LockedBuffer(SecureInput.ReadPassword(LockConfirmBox));
            if (!SecureInput.FixedTimeEquals(password.Bytes, confirm.Bytes))
            {
                ShowLockError("The two passwords do not match.");
                return;
            }
            try
            {
                _session = VaultSession.Create(App.VaultPath, password.Bytes);
            }
            catch (VaultException ex)
            {
                ShowLockError(ex.Message);
                return;
            }
        }
        else
        {
            try
            {
                _session = VaultSession.Unlock(App.VaultPath, password.Bytes);
            }
            catch (VaultStateException ex)
            {
                var question = "The vault is not in the state VaultNote saved last. It may have been restored from an older copy, or the rollback check is missing or changed.\n\n" +
                    "Open it anyway and accept the current state as the new reference?\n\n" +
                    "Choose Yes only if you restored a backup yourself.";
                if (!MessageWindow.Confirm(this, question, "Vault check"))
                {
                    ShowLockError(ex.Message);
                    return;
                }
                try
                {
                    _session = VaultSession.Unlock(App.VaultPath, password.Bytes, acceptRestoredState: true);
                }
                catch (VaultException retryEx)
                {
                    ShowLockError(retryEx.Message);
                    return;
                }
            }
            catch (VaultException ex)
            {
                ShowLockError(ex.Message);
                return;
            }
        }

        LockPasswordBox.Clear();
        LockConfirmBox.Clear();
        LockError.Visibility = Visibility.Collapsed;
        EnterUnlocked();
    }

    private void EnterUnlocked()
    {
        _currentFolderId = null;
        _currentFile = null;
        _dirty = false;

        LockPanel.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Visible;
        Toolbar.Visibility = Visibility.Visible;
        MenuSettings.IsEnabled = true;
        MenuTheme.IsEnabled = true;
        SyncThemeFromSession();
        AppSecurity.SetHideFromScreenCapture(_session?.HideFromScreenCapture ?? true);
        AppSecurity.ApplySoftwareRendering(_session?.SoftwareRenderingOnly ?? true);

        RefreshFolderTree(null);
        CloseViewer();
        FolderTitle.Text = "Vault";
        RefreshItems();
        UpdateAutoLockText();
        StatusText.Text = "The vault is open.";
        TouchActivity();
    }

    private void LockNow()
    {
        if (_session is null) return;

        // Gem eventuelle ændringer i editoren, før alt slettes fra hukommelsen.
        SaveCurrentTextIfDirty();
        // Ryd clipboarden med det samme, hvis den stadig indeholder vores kopierede tekst.
        ClearOwnClipboard();

        _viewToken++;
        CloseViewer();
        _session.Lock();
        _session.Dispose();
        _session = null;

        _suppressItemEvents = true;
        ItemsList.Items.Clear();
        _suppressItemEvents = false;
        FolderTree.Items.Clear();
        // Nulstil mappetitlen, så et gammelt mappenavn ikke står der efter næste oplåsning.
        FolderTitle.Text = "Vault";
        _currentFolderId = null;

        ShowLockScreen(false);
    }

    private void Lock_Click(object sender, RoutedEventArgs e)
    {
        TouchActivity();
        LockNow();
    }

    private void Window_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        // Klartekst og nøgle slettes ved luk. Ulåste tekster gemmes først i boksen.
        try
        {
            if (_session is not null && !_session.IsLocked)
            {
                SaveCurrentTextIfDirty();
                _session.Lock();
            }
        }
        catch
        {
            // Luk altid.
        }
        finally
        {
            ClearOwnClipboard();
            _session?.Dispose();
            _session = null;
            _autoLockTimer.Stop();
        }
    }

    // ---------------------------------------------------------------- filbrowser

    private void RefreshFolderTree(string? selectId)
    {
        if (_session is null) return;
        FolderTree.Items.Clear();
        var entries = _session.GetEntries();
        var folders = entries.Where(x => x.IsFolder).ToLookup(x => x.ParentId);

        // Hver række har en gennemsigtig baggrund og AllowDrop, så hele rækken kan rammes af
        // musen under træk og slip (ikke kun teksten), og så slippet ikke afvises.
        TreeViewItem Make(VaultEntry folder)
        {
            var item = new TreeViewItem
            {
                Header = folder.Name,
                Tag = folder.Id,
                IsExpanded = true,
                Padding = new Thickness(2, 4, 2, 4),
                AllowDrop = true,
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
            };
            foreach (var child in folders[folder.Id].OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase))
                item.Items.Add(Make(child));
            return item;
        }

        var root = new TreeViewItem
        {
            Header = "Vault",
            Tag = "",
            IsExpanded = true,
            Padding = new Thickness(2, 4, 2, 4),
            AllowDrop = true,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
        };
        foreach (var folder in folders[null].OrderBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase))
            root.Items.Add(Make(folder));
        FolderTree.Items.Add(root);

        if (!SelectTreeNode(selectId))
        {
            root.IsSelected = true;
        }
    }

    private bool SelectTreeNode(string? folderId)
    {
        var tag = folderId ?? "";
        foreach (var obj in FolderTree.Items)
            if (obj is TreeViewItem root && FindAndSelect(root, tag))
                return true;
        return false;
    }

    private static bool FindAndSelect(TreeViewItem item, string tag)
    {
        if (item.Tag as string == tag)
        {
            item.IsSelected = true;
            item.BringIntoView();
            return true;
        }
        foreach (var child in item.Items)
        {
            if (child is TreeViewItem childItem && FindAndSelect(childItem, tag))
            {
                item.IsExpanded = true;
                return true;
            }
        }
        return false;
    }

    private void FolderTree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (_session is null || _session.IsLocked) return;
        if (e.NewValue is TreeViewItem item && item.Tag is string tag)
            NavigateToFolder(tag.Length == 0 ? null : tag);
    }

    private void NavigateToFolder(string? folderId)
    {
        if (_session is null || folderId == _currentFolderId) return;
        if (!SaveCurrentTextIfDirty()) return;

        _viewToken++;
        CloseViewer();
        _currentFolderId = folderId;
        var folder = folderId is null ? null : _session.FindEntry(folderId);
        FolderTitle.Text = folder?.Name ?? "Vault";
        RefreshItems();
        StatusText.Text = "";
    }

    private void RefreshItems(string? selectId = null)
    {
        if (_session is null) return;
        _suppressItemEvents = true;
        ItemsList.Items.Clear();

        var entries = _session.GetEntries()
            .Where(x => x.ParentId == _currentFolderId)
            .OrderByDescending(x => x.IsFolder)
            .ThenBy(x => x.Name, StringComparer.CurrentCultureIgnoreCase);

        foreach (var entry in entries)
        {
            var text = entry.IsFolder ? entry.Name + "   (folder)" : entry.Name + "   ·   " + FormatSize(entry.Size);
            var item = new ListBoxItem { Content = text, Tag = entry, ToolTip = entry.IsFolder ? "Click to open the folder" : entry.Name };
            ItemsList.Items.Add(item);
            if (selectId is not null && entry.Id == selectId)
                ItemsList.SelectedItem = item;
        }
        _suppressItemEvents = false;
    }

    private void ItemsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressItemEvents || _session is null || _session.IsLocked) return;
        if (ItemsList.SelectedItem is not ListBoxItem { Tag: VaultEntry entry }) return;

        if (entry.IsFolder)
        {
            _suppressItemEvents = true;
            ItemsList.SelectedItem = null;
            _suppressItemEvents = false;
            if (!SelectTreeNode(entry.Id))
                NavigateToFolder(entry.Id);
        }
        else
        {
            OpenFile(entry);
        }
    }

    // ---------------------------------------------------------------- visere (kun i hukommelsen)

    private void CloseViewer()
    {
        EmptyHint.Visibility = Visibility.Visible;
        TxtViewer.Visibility = Visibility.Collapsed;
        ImageViewerPanel.Visibility = Visibility.Collapsed;
        PdfViewerPanel.Visibility = Visibility.Collapsed;
        OtherViewer.Visibility = Visibility.Collapsed;

        _loadingEditor = true;
        EditorBox.Clear();
        _loadingEditor = false;
        TxtTitle.Text = "";
        TxtDirty.Text = "";
        OtherTitle.Text = "";
        OtherInfo.Text = "";

        ImageViewer.Source = null;
        ImageViewer.Width = double.NaN;
        ImageViewer.Height = double.NaN;
        PdfPages.Children.Clear();
        _pdfPages.Clear();
        _pdfPageSizes.Clear();

        _imageZoom = 1.0;
        _imageFitPending = false;
        _imagePixelWidth = 0;
        _imagePixelHeight = 0;
        ImageZoomText.Text = "100 %";
        _pdfZoom = 1.0;
        _pdfFitPending = false;
        PdfZoomText.Text = "100 %";

        _currentFile = null;
        _dirty = false;
    }

    private void OpenFile(VaultEntry entry)
    {
        if (_session is null) return;
        if (!SaveCurrentTextIfDirty()) return;

        byte[] data;
        try
        {
            data = _session.ReadFile(entry.Id);
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
            return;
        }

        _viewToken++;
        var token = _viewToken;
        CloseViewer();
        _currentFile = entry;
        _dirty = false;
        EmptyHint.Visibility = Visibility.Collapsed;

        switch (entry.Kind)
        {
            case "txt":
                ShowTextViewer(entry, data);
                break;
            case "image":
                ShowImageViewer(entry, data);
                break;
            case "pdf":
                _ = ShowPdfViewerAsync(entry, data, token);
                break;
            default:
                Zero(data); // ingen klartekst bliver liggende for filtyper uden viser
                ShowOtherViewer(entry, "This file type cannot be shown in the app. You can export a decrypted copy.");
                break;
        }
        StatusText.Text = entry.Name + "  ·  " + FormatSize(entry.Size);
    }

    private void ShowTextViewer(VaultEntry entry, byte[] data)
    {
        string text;
        try
        {
            text = new UTF8Encoding(false, false).GetString(data);
        }
        finally
        {
            Zero(data);
        }
        _loadingEditor = true;
        EditorBox.Text = text;
        _loadingEditor = false;
        TxtTitle.Text = entry.Name;
        TxtDirty.Text = "";
        TxtViewer.Visibility = Visibility.Visible;
        EditorBox.Focus();
    }

    private void ShowImageViewer(VaultEntry entry, byte[] data)
    {
        try
        {
            BitmapImage bitmap;
            using (var ms = new MemoryStream(data))
            {
                bitmap = new BitmapImage();
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.StreamSource = ms;
                bitmap.EndInit();
            }
            bitmap.Freeze();
            _imagePixelWidth = bitmap.PixelWidth;
            _imagePixelHeight = bitmap.PixelHeight;
            ImageViewer.Source = bitmap;
            _imageZoom = 1.0;
            _imageFitPending = true;
            ApplyImageZoom();
            ImageViewerPanel.Visibility = Visibility.Visible;

            // Start with Fit page so the whole image is visible.
            _ = Dispatcher.BeginInvoke(new Action(RequestImageInitialZoom), DispatcherPriority.Loaded);
        }
        catch (Exception)
        {
            _imageFitPending = false;
            _imagePixelWidth = 0;
            _imagePixelHeight = 0;
            ShowOtherViewer(entry, "The image could not be shown. The file may be damaged. You can export it.");
        }
        finally
        {
            Zero(data);
        }
    }

    // ---------------------------------------------------------------- zoom: billeder og PDF

    private double AvailableImageWidth
    {
        get
        {
            var viewport = ImageViewerScroll.ViewportWidth > 0 ? ImageViewerScroll.ViewportWidth : ImageViewerScroll.ActualWidth;
            return viewport > 0 ? Math.Max(80, viewport - 40) : 0;
        }
    }
    private double AvailableImageHeight
    {
        get
        {
            var viewport = ImageViewerScroll.ViewportHeight > 0 ? ImageViewerScroll.ViewportHeight : ImageViewerScroll.ActualHeight;
            return viewport > 0 ? Math.Max(80, viewport - 40) : 0;
        }
    }
    private double AvailablePdfWidth => PdfScroll.ViewportWidth > 0
        ? Math.Max(80, PdfScroll.ViewportWidth - 60) : 0;
    private double AvailablePdfHeight => PdfScroll.ViewportHeight > 0
        ? Math.Max(80, PdfScroll.ViewportHeight - 60) : 0;

    private void SetImageZoom(double zoom)
    {
        _imageFitPending = false;
        _imageZoom = zoom;
        ApplyImageZoom();
    }

    private void ApplyImageZoom()
    {
        if (_imagePixelWidth <= 0 || _imagePixelHeight <= 0) return;
        _imageZoom = Math.Clamp(_imageZoom, MinImageZoom, MaxZoom);
        ImageViewer.Width = _imagePixelWidth * _imageZoom;
        ImageViewer.Height = _imagePixelHeight * _imageZoom;
        ImageZoomText.Text = Math.Round(_imageZoom * 100) + " %";
    }

    private void FitImageWidth()
    {
        var available = AvailableImageWidth;
        if (available <= 0 || _imagePixelWidth <= 0) return;
        SetImageZoom(available / _imagePixelWidth);
    }

    private void FitImagePage()
    {
        var w = AvailableImageWidth;
        var h = AvailableImageHeight;
        if (w <= 0 || h <= 0 || _imagePixelWidth <= 0 || _imagePixelHeight <= 0) return;
        SetImageZoom(Math.Min(w / _imagePixelWidth, h / _imagePixelHeight));
    }

    private void RequestImageInitialZoom()
    {
        if (!_imageFitPending || ImageViewerPanel.Visibility != Visibility.Visible) return;
        if (_imagePixelWidth <= 0 || _imagePixelHeight <= 0) return;
        if (AvailableImageWidth <= 0 || AvailableImageHeight <= 0) return;
        FitImagePage();
    }

    private void ImageViewerScroll_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!_imageFitPending) return;
        RequestImageInitialZoom();
    }

    private void ImageZoomIn_Click(object sender, RoutedEventArgs e) => SetImageZoom(_imageZoom * 1.25);
    private void ImageZoomOut_Click(object sender, RoutedEventArgs e) => SetImageZoom(_imageZoom / 1.25);
    private void ImageZoom100_Click(object sender, RoutedEventArgs e) => SetImageZoom(1.0);
    private void ImageFitWidth_Click(object sender, RoutedEventArgs e) => FitImageWidth();
    private void ImageFitPage_Click(object sender, RoutedEventArgs e) => FitImagePage();

    private void ImageScroll_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (ImageViewerPanel.Visibility != Visibility.Visible) return;
        if ((Keyboard.Modifiers & ModifierKeys.Control) == 0) return;
        e.Handled = true;
        SetImageZoom(_imageZoom * Math.Pow(1.1, e.Delta / 120.0));
    }

    private double PdfMaxWidth => _pdfPageSizes.Count == 0 ? 0 : _pdfPageSizes.Max(p => p.Width);
    private double PdfMaxHeight => _pdfPageSizes.Count == 0 ? 0 : _pdfPageSizes.Max(p => p.Height);

    private void SetPdfZoom(double zoom)
    {
        _pdfZoom = zoom;
        ApplyPdfZoom();
    }

    private void ApplyPdfZoom()
    {
        if (_pdfPageSizes.Count == 0) return;
        _pdfZoom = Math.Clamp(_pdfZoom, MinZoom, MaxZoom);
        for (var i = 0; i < PdfPages.Children.Count && i < _pdfPageSizes.Count; i++)
        {
            if (PdfPages.Children[i] is Image img)
            {
                img.Width = _pdfPageSizes[i].Width * _pdfZoom;
                img.Height = _pdfPageSizes[i].Height * _pdfZoom;
            }
        }
        PdfZoomText.Text = Math.Round(_pdfZoom * 100) + " %";
    }

    private void FitPdfWidth()
    {
        var available = AvailablePdfWidth;
        if (available <= 0 || PdfMaxWidth <= 0) return;
        SetPdfZoom(available / PdfMaxWidth);
    }

    private void FitPdfPage()
    {
        var w = AvailablePdfWidth;
        var h = AvailablePdfHeight;
        if (w <= 0 || h <= 0 || PdfMaxWidth <= 0 || PdfMaxHeight <= 0) return;
        SetPdfZoom(Math.Min(w / PdfMaxWidth, h / PdfMaxHeight));
    }

    /// <summary>Vælger standardzoom for en ny PDF: tilpas bredde, hvis siden er bredere end visningen.</summary>
    private void RequestPdfInitialZoom()
    {
        if (_pdfPageSizes.Count == 0) return;
        _pdfZoom = 1.0;
        ApplyPdfZoom();
        if (AvailablePdfWidth <= 0)
        {
            _pdfFitPending = true;
            return;
        }
        if (PdfMaxWidth > AvailablePdfWidth) FitPdfWidth();
    }

    private void PdfScroll_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (!_pdfFitPending || _pdfPageSizes.Count == 0) return;
        if (AvailablePdfWidth <= 0) return;
        _pdfFitPending = false;
        if (PdfMaxWidth > AvailablePdfWidth) FitPdfWidth();
    }

    private void PdfZoomIn_Click(object sender, RoutedEventArgs e) => SetPdfZoom(_pdfZoom * 1.25);
    private void PdfZoomOut_Click(object sender, RoutedEventArgs e) => SetPdfZoom(_pdfZoom / 1.25);
    private void PdfZoom100_Click(object sender, RoutedEventArgs e) => SetPdfZoom(1.0);
    private void PdfFitWidth_Click(object sender, RoutedEventArgs e) => FitPdfWidth();
    private void PdfFitPage_Click(object sender, RoutedEventArgs e) => FitPdfPage();

    private void PdfScroll_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if (PdfViewerPanel.Visibility != Visibility.Visible) return;
        if ((Keyboard.Modifiers & ModifierKeys.Control) == 0) return;
        e.Handled = true;
        SetPdfZoom(_pdfZoom * Math.Pow(1.1, e.Delta / 120.0));
    }

    /// <summary>Renderer PDF-sider til billeder i hukommelsen med Windows' indbyggede PDF-motor. Intet skrives til disk.</summary>
    private async Task ShowPdfViewerAsync(VaultEntry entry, byte[] data, int token)
    {
        try
        {
            PdfViewerPanel.Visibility = Visibility.Visible;
            PdfPages.Children.Clear();
            _pdfPages.Clear();
            _pdfPageSizes.Clear();

            using var mem = new MemoryStream(data);
            using var ras = mem.AsRandomAccessStream();
            var document = await PdfDocument.LoadFromStreamAsync(ras);

            for (uint i = 0; i < document.PageCount; i++)
            {
                if (token != _viewToken) return;
                using var page = document.GetPage(i);
                using var outStream = new InMemoryRandomAccessStream();
                await page.RenderToStreamAsync(outStream, new PdfPageRenderOptions { DestinationWidth = 1400 });
                outStream.Seek(0);

                using var pageBuffer = new MemoryStream();
                await outStream.AsStreamForRead().CopyToAsync(pageBuffer);
                pageBuffer.Position = 0;

                var bitmap = new BitmapImage();
                bitmap.BeginInit();
                bitmap.CacheOption = BitmapCacheOption.OnLoad;
                bitmap.StreamSource = pageBuffer;
                bitmap.EndInit();
                bitmap.Freeze();

                if (token != _viewToken) return;
                _pdfPages.Add(bitmap);
                _pdfPageSizes.Add((bitmap.PixelWidth, bitmap.PixelHeight));
                PdfPages.Children.Add(new Image
                {
                    Source = bitmap,
                    Stretch = Stretch.Fill,
                    Margin = new Thickness(0, 0, 0, 14),
                });
            }

            if (token != _viewToken) return;
            ApplyPdfZoom();
            _ = Dispatcher.BeginInvoke(new Action(() =>
            {
                if (token == _viewToken) RequestPdfInitialZoom();
            }), DispatcherPriority.Loaded);
        }
        catch (Exception)
        {
            if (token == _viewToken)
            {
                CloseViewer();
                _currentFile = entry;
                EmptyHint.Visibility = Visibility.Collapsed;
                ShowOtherViewer(entry, "The PDF file could not be shown. It may be damaged or protected with a password. You can export it.");
            }
        }
        finally
        {
            Zero(data);
        }
    }

    private void ShowOtherViewer(VaultEntry entry, string message)
    {
        OtherTitle.Text = entry.Name;
        OtherInfo.Text = message;
        OtherViewer.Visibility = Visibility.Visible;
    }

    // ---------------------------------------------------------------- editor

    private void EditorBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_loadingEditor || _session is null || _session.IsLocked) return;
        if (_currentFile is null || _currentFile.Kind != "txt") return;
        if (!_dirty)
        {
            _dirty = true;
            TxtDirty.Text = "Unsaved";
        }
    }

    private void EditorBox_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        // Copy og Cut håndteres af CommandBindings i konstruktøren, så alle genveje og
        // kommandoer går gennem ClipboardService. Her er kun gem tilbage.
        if (e.Key == Key.S && Keyboard.Modifiers == ModifierKeys.Control)
        {
            Save_Click(sender, e);
            e.Handled = true;
        }
    }

    // ---------------------------------------------------------------- clipboard

    /// <summary>Kopierer markeringen gennem ClipboardService. Returnerer false, hvis intet blev kopieret.</summary>
    private bool CopySelectedText()
    {
        var text = EditorBox.SelectedText;
        if (string.IsNullOrEmpty(text)) return false;
        var hwnd = new WindowInteropHelper(this).Handle;
        if (!ClipboardService.CopyText(hwnd, text))
        {
            ShowError("The text could not be copied. The clipboard may be in use by another app.");
            return false;
        }
        ScheduleClipboardClear(text);
        TouchActivity();
        StatusText.Text = _clipboardHash is not null
            ? "Copied. The clipboard is cleared after 30 seconds."
            : "Copied.";
        return true;
    }

    private void CutSelectedText()
    {
        if (EditorBox.SelectedText.Length == 0) return;
        // Slet kun markeringen, hvis kopieringen til clipboarden faktisk lykkedes.
        if (!CopySelectedText()) return;
        EditorBox.SelectedText = string.Empty;
    }

    private void EditorCopy_Click(object sender, RoutedEventArgs e)
    {
        CopySelectedText();
        EditorBox.Focus();
    }

    private void EditorCut_Click(object sender, RoutedEventArgs e)
    {
        CutSelectedText();
        EditorBox.Focus();
    }

    private void EditorPaste_Click(object sender, RoutedEventArgs e)
    {
        EditorBox.Paste();
        EditorBox.Focus();
    }

    private void EditorSelectAll_Click(object sender, RoutedEventArgs e)
    {
        EditorBox.SelectAll();
        EditorBox.Focus();
    }

    /// <summary>Gemmer kun hashen af det kopierede (ikke klarteksten) til tidsstyret oprydning.</summary>
    private void ScheduleClipboardClear(string copiedText)
    {
        ClearOwnClipboard();
        if (_session is null || _session.IsLocked || !_session.ClearClipboardAfterCopy) return;
        _clipboardHash = ClipboardService.HashText(copiedText);
        _clipboardTimer.Start();
    }

    private void ClipboardTimer_Tick(object? sender, EventArgs e) => ClearOwnClipboard();

    /// <summary>Rydder clipboarden, men kun hvis den stadig indeholder teksten, appen kopierede.</summary>
    private void ClearOwnClipboard()
    {
        _clipboardTimer.Stop();
        if (_clipboardHash is null) return;
        ClipboardService.ClearIfTextMatches(_clipboardHash);
        CryptographicOperations.ZeroMemory(_clipboardHash);
        _clipboardHash = null;
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null || _currentFile is null) return;
        if (SaveCurrentTextIfDirty())
            StatusText.Text = "Saved in the vault.";
    }

    /// <summary>Gemmer editorens tekst i boksen, hvis den er ændret. Returnerer false ved fejl.</summary>
    private bool SaveCurrentTextIfDirty()
    {
        if (!_dirty || _currentFile is null || _currentFile.Kind != "txt") return true;
        if (_session is null || _session.IsLocked) return true;
        try
        {
            _currentFile = _session.UpdateText(_currentFile.Id, EditorBox.Text);
            _dirty = false;
            TxtDirty.Text = "";
            TxtTitle.Text = _currentFile.Name;
            var selectedId = _currentFile.Id;
            if (_currentFolderId == _currentFile.ParentId)
                RefreshItems(selectedId);
            return true;
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
            return false;
        }
    }

    // ---------------------------------------------------------------- værktøjsknapper

    private void NewFolder_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        if (!SaveCurrentTextIfDirty()) return;
        var name = PromptWindow.Ask(this, "New folder", "Folder name:", "");
        if (name is null) return;
        try
        {
            var folder = _session.CreateFolder(_currentFolderId, name);
            RefreshFolderTree(_currentFolderId);
            RefreshItems();
            StatusText.Text = "Folder \"" + folder.Name + "\" was created.";
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
        }
    }

    /// <summary>Opretter et tomt .txt-dokument i den valgte mappe og åbner det straks i editoren.</summary>
    private void NewDocument_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        if (!SaveCurrentTextIfDirty()) return;

        var name = PromptWindow.Ask(this, "New document", "File name (.txt is added automatically):", SuggestNewDocumentName());
        if (name is null) return;
        name = name.Trim();
        if (name.Length == 0)
        {
            ShowError("Enter a name for the document.");
            return;
        }
        if (!name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
            name += ".txt";

        try
        {
            // Samme vej som import: tomt indhold gemmes krypteret i boksen.
            var entry = _session.ImportFile(_currentFolderId, name, Array.Empty<byte>());
            RefreshFolderTree(_currentFolderId);
            RefreshItems();
            SelectListItem(entry.Id); // åbner dokumentet i editoren, så der kan skrives med det samme
            StatusText.Text = "Document \"" + entry.Name + "\" was created in the vault.";
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
        }
    }

    /// <summary>Foreslår et ledigt standardnavn til et nyt dokument i den aktuelle mappe.</summary>
    private string SuggestNewDocumentName()
    {
        if (_session is null) return "New document.txt";
        var existing = _session.GetEntries()
            .Where(x => x.ParentId == _currentFolderId)
            .Select(x => x.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var name = "New document.txt";
        for (var i = 2; existing.Contains(name); i++)
            name = "New document " + i + ".txt";
        return name;
    }

    /// <summary>Vælger et element i fillisten, så det åbnes (SelectionChanged).</summary>
    private void SelectListItem(string entryId)
    {
        foreach (var obj in ItemsList.Items)
        {
            if (obj is ListBoxItem item && item.Tag is VaultEntry entry && entry.Id == entryId)
            {
                ItemsList.SelectedItem = item;
                item.BringIntoView();
                return;
            }
        }
    }

    private void Import_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        var dialog = new OpenFileDialog
        {
            Title = "Choose files to import into the vault",
            Multiselect = true,
            CheckFileExists = true,
        };
        if (dialog.ShowDialog(this) != true) return;

        var (imported, problems) = ImportPaths(_currentFolderId, dialog.FileNames);
        RefreshFolderTree(_currentFolderId);
        RefreshItems();
        StatusText.Text = imported + " file(s) imported.";
        if (problems.Count > 0)
            MessageWindow.ShowWarning(this, string.Join("\n", problems), "Import");
    }

    /// <summary>
    /// Importerer filer og mapper fra Stifinder (både via knappen og via træk og slip).
    /// Hver fil læses ind i hukommelsen, krypteres og gemmes direkte i boksen. Ingen midlertidig fil.
    /// </summary>
    private (int Imported, List<string> Problems) ImportPaths(string? folderId, IEnumerable<string> paths)
    {
        var imported = 0;
        var problems = new List<string>();
        if (_session is null) return (imported, problems);

        foreach (var path in paths)
        {
            try
            {
                if (Directory.Exists(path))
                    ImportDirectory(folderId, path, ref imported, problems);
                else if (File.Exists(path))
                    ImportSingleFile(folderId, path, ref imported, problems);
                else
                    problems.Add(Path.GetFileName(path) + ": The item does not exist.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or VaultException)
            {
                problems.Add(Path.GetFileName(path) + ": " + (ex is VaultException ? ex.Message : "Could not be read."));
            }
        }
        return (imported, problems);
    }

    private void ImportDirectory(string? parentId, string dirPath, ref int imported, List<string> problems)
    {
        if (_session is null) return;
        var name = Path.GetFileName(Path.TrimEndingDirectorySeparator(dirPath));
        try
        {
            if ((File.GetAttributes(dirPath) & FileAttributes.ReparsePoint) != 0)
            {
                problems.Add(name + ": Shortcuts and links are not imported.");
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add(name + ": The folder could not be read.");
            return;
        }
        string folderId;
        try
        {
            folderId = _session.CreateFolder(parentId, name).Id;
        }
        catch (VaultException ex)
        {
            problems.Add(name + ": " + ex.Message + " The folder and its contents were not imported.");
            return;
        }

        string[] subDirs, files;
        try
        {
            subDirs = Directory.GetDirectories(dirPath);
            files = Directory.GetFiles(dirPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add(name + ": The folder could not be read completely.");
            return;
        }

        foreach (var sub in subDirs)
        {
            try
            {
                if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                {
                    problems.Add(Path.GetFileName(sub) + ": Shortcuts and links are not imported.");
                    continue;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                problems.Add(Path.GetFileName(sub) + ": The folder could not be read.");
                continue;
            }
            ImportDirectory(folderId, sub, ref imported, problems);
        }
        foreach (var file in files)
            ImportSingleFile(folderId, file, ref imported, problems);
    }

    private void ImportSingleFile(string? folderId, string path, ref int imported, List<string> problems)
    {
        if (_session is null) return;
        var fileName = Path.GetFileName(path);
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            {
                problems.Add(fileName + ": Shortcuts and links are not imported.");
                return;
            }
            // Størrelsen tjekkes før læsning, så store filer afvises pænt.
            var info = new FileInfo(path);
            if (info.Length > VaultSession.MaxPlaintextBytes)
            {
                problems.Add(fileName + ": The file is too large. The limit is 50 MB.");
                return;
            }

            // Læses ind i hukommelsen, krypteres og gemmes direkte i boksen. Ingen midlertidig fil.
            var bytes = File.ReadAllBytes(path);
            try
            {
                _session.ImportFile(folderId, fileName, bytes);
                imported++;
            }
            finally
            {
                Zero(bytes);
            }
        }
        catch (VaultException ex)
        {
            problems.Add(fileName + ": " + ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problems.Add(fileName + ": The file could not be read.");
        }
    }

    // ---------------------------------------------------------------- træk og slip

    private TreeViewItem? FindTreeItemAt(Point point)
    {
        var hit = FolderTree.InputHitTest(point) as DependencyObject;
        while (hit is not null && hit is not TreeViewItem)
            hit = VisualTreeHelper.GetParent(hit);
        return hit as TreeViewItem;
    }

    private void SetDropHighlight(TreeViewItem item)
    {
        if (ReferenceEquals(_dropHighlightItem, item)) return;
        ClearDropHighlight();
        _dropHighlightItem = item;
        item.SetValue(Control.BackgroundProperty, ThemeManager.GetBrush("DropHighlight"));
    }

    private void ClearDropHighlight()
    {
        if (_dropHighlightItem is null) return;
        // Tilbage til temaets standardbaggrund, så hele rækken stadig kan rammes af musen.
        _dropHighlightItem.ClearValue(Control.BackgroundProperty);
        _dropHighlightItem = null;
    }

    /// <summary>Returnerer true, hvis elementet må flyttes til mappen (eller roden med null).</summary>
    private bool CanMoveEntryTo(string entryId, string? targetFolderId)
    {
        if (_session is null) return false;
        var entries = _session.GetEntries();
        var entry = entries.FirstOrDefault(x => x.Id == entryId);
        if (entry is null || entry.ParentId == targetFolderId) return false;

        if (targetFolderId is not null)
        {
            var target = entries.FirstOrDefault(x => x.Id == targetFolderId);
            if (target is null || !target.IsFolder) return false;
            // En mappe må ikke flyttes ind i sig selv eller en undermappe.
            var cursor = target;
            while (cursor is not null)
            {
                if (cursor.Id == entryId) return false;
                cursor = cursor.ParentId is null ? null : entries.FirstOrDefault(x => x.Id == cursor.ParentId);
            }
        }

        // Navnet må ikke findes i forvejen i målmappen.
        return !entries.Any(x =>
            x.Id != entryId &&
            x.ParentId == targetFolderId &&
            string.Equals(x.Name, entry.Name, StringComparison.OrdinalIgnoreCase));
    }

    private void FolderTree_DragOver(object sender, DragEventArgs e)
    {
        e.Handled = true;
        if (_session is null || _session.IsLocked)
        {
            e.Effects = DragDropEffects.None;
            ClearDropHighlight();
            return;
        }

        // Træk fra Stifinder (CF_HDROP / FileDrop) eller træk af et element fra boksen selv.
        bool isFileDrop;
        try
        {
            isFileDrop = e.Data.GetDataPresent(DataFormats.FileDrop);
        }
        catch (ExternalException)
        {
            isFileDrop = false;
        }
        var internalEntryId = _internalDragEntryId;
        if (!isFileDrop && internalEntryId is null)
        {
            e.Effects = DragDropEffects.None;
            ClearDropHighlight();
            return;
        }

        var item = FindTreeItemAt(e.GetPosition(FolderTree));
        if (item is null || item.Tag is not string tag)
        {
            e.Effects = DragDropEffects.None;
            ClearDropHighlight();
            return;
        }

        if (internalEntryId is not null)
        {
            // Flytning mellem mapper i boksen.
            var targetId = tag.Length == 0 ? null : tag;
            if (!CanMoveEntryTo(internalEntryId, targetId))
            {
                e.Effects = DragDropEffects.None;
                ClearDropHighlight();
                return;
            }
            SetDropHighlight(item);
            e.Effects = DragDropEffects.Move;
            return;
        }

        // Import fra Stifinder.
        SetDropHighlight(item);
        e.Effects = DragDropEffects.Copy;
    }

    private void FolderTree_DragLeave(object sender, DragEventArgs e) => ClearDropHighlight();

    private void FolderTree_Drop(object sender, DragEventArgs e)
    {
        e.Handled = true;
        var item = FindTreeItemAt(e.GetPosition(FolderTree));
        ClearDropHighlight();
        if (_session is null || _session.IsLocked) return;
        if (item?.Tag is not string tag) return;
        var targetFolderId = tag.Length == 0 ? null : tag;
        var targetName = targetFolderId is null ? "Vault" : (_session.FindEntry(targetFolderId)?.Name ?? "the folder");

        // Træk internt i boksen: flyt elementet til den mappe, der slippes på.
        var internalEntryId = _internalDragEntryId;
        _internalDragEntryId = null;
        if (internalEntryId is not null)
        {
            try
            {
                if (!SaveCurrentTextIfDirty()) return;
                var moved = _session.MoveEntry(internalEntryId, targetFolderId);
                RefreshFolderTree(_currentFolderId);
                RefreshItems();
                StatusText.Text = "\"" + moved.Name + "\" was moved to " + targetName + ".";
            }
            catch (VaultException ex)
            {
                ShowError(ex.Message);
            }
            return;
        }

        // Import fra Stifinder.
        string[]? paths;
        try
        {
            paths = e.Data.GetData(DataFormats.FileDrop) as string[];
        }
        catch (ExternalException)
        {
            paths = null;
        }
        if (paths is null || paths.Length == 0) return;
        if (!SaveCurrentTextIfDirty()) return;

        var (imported, problems) = ImportPaths(targetFolderId, paths);
        RefreshFolderTree(_currentFolderId);
        RefreshItems();
        StatusText.Text = imported + " file(s) imported into " + targetName + ".";
        if (problems.Count > 0)
            MessageWindow.ShowWarning(this, string.Join("\n", problems), "Import");
    }

    // Træk et element fra fillisten: en fil kan både flyttes til en anden mappe i boksen og
    // eksporteres ud til Stifinder (via virtuel fil direkte fra hukommelsen, ingen midlertidig fil).
    // En mappe kan kun flyttes mellem mapper i boksen.
    private void ItemsList_PreviewMouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        _dragStartPoint = e.GetPosition(ItemsList);
        _dragCandidate = false;
        if (_session is null || _session.IsLocked) return;

        var hit = ItemsList.InputHitTest(_dragStartPoint) as DependencyObject;
        while (hit is not null && hit is not ListBoxItem)
            hit = VisualTreeHelper.GetParent(hit);
        if (hit is ListBoxItem { Tag: VaultEntry })
            _dragCandidate = true;
    }

    private void ItemsList_PreviewMouseLeftButtonUp(object sender, MouseButtonEventArgs e) => _dragCandidate = false;

    private void ItemsList_PreviewMouseMove(object sender, MouseEventArgs e)
    {
        if (!_dragCandidate || e.LeftButton != MouseButtonState.Pressed) return;
        var pos = e.GetPosition(ItemsList);
        if (Math.Abs(pos.X - _dragStartPoint.X) < SystemParameters.MinimumHorizontalDragDistance &&
            Math.Abs(pos.Y - _dragStartPoint.Y) < SystemParameters.MinimumVerticalDragDistance)
            return;
        _dragCandidate = false;

        if (_session is null || _session.IsLocked) return;
        if (ItemsList.SelectedItem is not ListBoxItem { Tag: VaultEntry entry }) return;
        if (!SaveCurrentTextIfDirty()) return;

        if (entry.IsFolder)
        {
            // Kun flytning inde i boksen. Intet indhold deles med Stifinder.
            _internalDragEntryId = entry.Id;
            try
            {
                var dataObject = new DataObject("VaultNote.EntryId", entry.Id);
                DragDrop.DoDragDrop(ItemsList, dataObject, DragDropEffects.Move);
            }
            catch (ExternalException)
            {
                ShowError("The folder could not be moved.");
            }
            finally
            {
                _internalDragEntryId = null;
            }
            return;
        }

        byte[] data;
        try
        {
            data = _session.ReadFile(entry.Id);
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
            return;
        }

        var virtualFile = new VirtualFileDataObject(entry.Name, data, entry.Modified.UtcDateTime);
        _internalDragEntryId = entry.Id;
        try
        {
            var result = DragDrop.DoDragDrop(ItemsList, virtualFile, DragDropEffects.Copy | DragDropEffects.Move);
            if (result == DragDropEffects.Copy)
                StatusText.Text = entry.Name + " was exported.";
            else if (result == DragDropEffects.Move)
                StatusText.Text = entry.Name + " was moved.";
        }
        catch (ExternalException)
        {
            ShowError("The file could not be dragged. Use the Export or Rename button instead.");
        }
        finally
        {
            _internalDragEntryId = null;
            virtualFile.Clear();
            Zero(data);
        }
    }

    private void Export_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        var entry = SelectedEntry ?? (_currentFile is not null ? _session.FindEntry(_currentFile.Id) : null);
        if (entry is null)
        {
            ShowInfo("Select a file in the list first.");
            return;
        }
        if (entry.IsFolder)
        {
            ShowInfo("Only files can be exported.");
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = "Export a decrypted copy",
            FileName = entry.Name,
            OverwritePrompt = true,
            AddExtension = false,
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            _session.ExportFile(entry.Id, dialog.FileName);
            StatusText.Text = "Exported to " + dialog.FileName;
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
        }
    }

    private void Rename_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        var entry = SelectedEntry;
        if (entry is null)
        {
            ShowInfo("Select an item in the list first.");
            return;
        }
        var name = PromptWindow.Ask(this, "Rename", "New name:", entry.Name);
        if (name is null) return;
        try
        {
            var renamed = _session.RenameEntry(entry.Id, name);
            RefreshFolderTree(_currentFolderId);
            RefreshItems(renamed.Id);
            if (_currentFile is not null && _currentFile.Id == renamed.Id)
            {
                _currentFile = renamed;
                if (renamed.Kind == "txt") TxtTitle.Text = renamed.Name;
                else if (OtherViewer.Visibility == Visibility.Visible) OtherTitle.Text = renamed.Name;
            }
            StatusText.Text = "The name was changed.";
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
        }
    }

    private void Delete_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        var entry = SelectedEntry;
        if (entry is null)
        {
            ShowInfo("Select an item in the list first.");
            return;
        }

        var question = entry.IsFolder
            ? "Delete the folder \"" + entry.Name + "\" and everything in it? This cannot be undone."
            : "Delete the file \"" + entry.Name + "\"? This cannot be undone.";
        if (!MessageWindow.Confirm(this, question, "Delete"))
            return;

        try
        {
            var wasOpen = _currentFile is not null && _session.FindEntry(_currentFile.Id) is not null &&
                          (entry.Id == _currentFile.Id || entry.IsFolder);
            _session.DeleteEntry(entry.Id);

            if (wasOpen && _session.FindEntry(_currentFile!.Id) is null)
            {
                _viewToken++;
                CloseViewer();
                EmptyHint.Visibility = Visibility.Visible;
            }
            else if (entry.Id == _currentFile?.ParentId)
            {
                // Den åbne fil ligger i den slettede mappe, men er ikke slettet (kan ikke ske med denne knap).
            }

            RefreshFolderTree(_currentFolderId);
            RefreshItems();
            StatusText.Text = "Deleted.";
        }
        catch (VaultException ex)
        {
            ShowError(ex.Message);
        }
    }

    private void About_Click(object sender, RoutedEventArgs e)
    {
        TouchActivity();
        var window = new AboutWindow { Owner = this };
        window.ShowDialog();
        TouchActivity();
    }

    private void Settings_Click(object sender, RoutedEventArgs e)
    {
        if (_session is null) return;
        if (!SaveCurrentTextIfDirty()) return;
        var window = new SettingsWindow(_session) { Owner = this };
        window.ShowDialog();
        TouchActivity();
        UpdateAutoLockText();
        SyncThemeFromSession();
        UpdateThemeMenu();
        if (_session is not null && !_session.IsLocked)
        {
            AppSecurity.SetHideFromScreenCapture(_session.HideFromScreenCapture);
            AppSecurity.ApplySoftwareRendering(_session.SoftwareRenderingOnly);
        }
        // Stien kan være ændret i indstillingerne (Skift boks-mappe).
        VaultPathText.Text = "Vault: " + App.VaultPath;
        LockPathText.Text = "Vault: " + App.VaultPath;
    }

    private void ShowError(string message) =>
        MessageWindow.ShowWarning(this, message, "VaultNote");

    private void ShowInfo(string message) =>
        MessageWindow.ShowInfo(this, message, "VaultNote");
}
