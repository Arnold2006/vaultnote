using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace VaultNote.App;

/// <summary>
/// Tema (Light, Dark eller Follow Windows). Farverne ligger som ressourcer i App.xaml og
/// udskiftes her ved kørsel. Windows-temaet læses kun fra HKCU; appen skriver aldrig i registreringsdatabasen.
/// </summary>
public static class ThemeManager
{
    public const string FollowSystem = "system";
    public const string Light = "light";
    public const string Dark = "dark";

    public static string Preference { get; private set; } = FollowSystem;
    public static bool IsDark { get; private set; }

    public static string Normalize(string? value) => (value ?? "").Trim().ToLowerInvariant() switch
    {
        Light => Light,
        Dark => Dark,
        _ => FollowSystem,
    };

    public static string DisplayName(string? value) => Normalize(value) switch
    {
        Light => "Light",
        Dark => "Dark",
        _ => "Follow Windows",
    };

    public static Brush GetBrush(string key) =>
        Application.Current?.TryFindResource(key) as Brush ?? Brushes.Transparent;

    private static bool IsWindowsDark()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            if (key?.GetValue("AppsUseLightTheme") is int value)
                return value == 0;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // Kan Windows-temaet ikke læses, bruges lyst tema.
        }
        return false;
    }

    private static Color C(uint rgb) => Color.FromRgb((byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb);

    private sealed record Palette(
        Color WindowBg, Color SurfaceBg, Color SurfaceAltBg, Color MenuPopupBg, Color Border, Color ControlBorder,
        Color TextPrimary, Color TextSecondary, Color TextFaint, Color TextHint,
        Color ControlBg, Color ControlHover, Color ControlPressed,
        Color Accent, Color AccentHover, Color AccentPressed,
        Color ErrorText, Color SuccessText, Color WarningText,
        Color SelectionBg, Color SelectionText,
        Color HoverBg, Color DropHighlight,
        Color EditorBg, Color ViewerBg, Color ScrollThumb, Color ScrollThumbHover);

    private static readonly Palette LightPalette = new(
        C(0xF7F6F3), C(0xFFFFFF), C(0xFCFBF9), C(0xFFFFFF), C(0xE4E1DA), C(0xD6D2C9),
        C(0x25322D), C(0x5C6662), C(0x7E8581), C(0x9AA19D),
        C(0xFFFFFF), C(0xF1EFEA), C(0xE8E5DE),
        C(0x2F5D50), C(0x3A7060), C(0x254A40),
        C(0xB23B3B), C(0x2F5D50), C(0x8A5A14),
        C(0xD2E9DE), C(0x1B2A24),
        C(0xF0EDE7), C(0xD2E9DE),
        C(0xFFFFFF), C(0xF3F2EF), C(0xC9C5BC), C(0xA8A39A));

    private static readonly Palette DarkPalette = new(
        C(0x1B1D1F), C(0x24272A), C(0x202326), C(0x2B2F33), C(0x3A4044), C(0x4C5459),
        C(0xE9EDEA), C(0xAAB4AF), C(0x8E9893), C(0x7E8883),
        C(0x2C3135), C(0x383E43), C(0x434A50),
        C(0x3A7563), C(0x468A75), C(0x2C5A4C),
        C(0xF28B82), C(0x7FD1B5), C(0xE7B45E),
        C(0x2F5D50), C(0xFFFFFF),
        C(0x2E3337), C(0x2F5D50),
        C(0x1E2124), C(0x151719), C(0x555D63), C(0x6E777E));

    /// <summary>Anvender temaet på alle åbne vinduer og på vinduer, der åbnes senere.</summary>
    public static void Apply(string? preference)
    {
        Preference = Normalize(preference);
        IsDark = Preference == Dark || (Preference == FollowSystem && IsWindowsDark());

        var app = Application.Current;
        if (app is null) return;
        var res = app.Resources;
        var p = IsDark ? DarkPalette : LightPalette;

        static SolidColorBrush B(Color c)
        {
            var brush = new SolidColorBrush(c);
            brush.Freeze();
            return brush;
        }

        var textPrimary = B(p.TextPrimary);
        res["WindowBg"] = B(p.WindowBg);
        res["SurfaceBg"] = B(p.SurfaceBg);
        res["SurfaceAltBg"] = B(p.SurfaceAltBg);
        res["MenuPopupBg"] = B(p.MenuPopupBg);
        res["BorderBrush"] = B(p.Border);
        res["ControlBorder"] = B(p.ControlBorder);
        res["TextPrimary"] = textPrimary;
        res["TextSecondary"] = B(p.TextSecondary);
        res["TextFaint"] = B(p.TextFaint);
        res["TextHint"] = B(p.TextHint);
        res["ControlBg"] = B(p.ControlBg);
        res["ControlHover"] = B(p.ControlHover);
        res["ControlPressed"] = B(p.ControlPressed);
        res["AccentBg"] = B(p.Accent);
        res["AccentHover"] = B(p.AccentHover);
        res["AccentPressed"] = B(p.AccentPressed);
        res["AccentText"] = B(Colors.White);
        res["ErrorText"] = B(p.ErrorText);
        res["SuccessText"] = B(p.SuccessText);
        res["WarningText"] = B(p.WarningText);
        res["SelectionBg"] = B(p.SelectionBg);
        res["SelectionText"] = B(p.SelectionText);
        res["HoverBg"] = B(p.HoverBg);
        res["DropHighlight"] = B(p.DropHighlight);
        res["EditorBg"] = B(p.EditorBg);
        res["ViewerBg"] = B(p.ViewerBg);
        res["ScrollThumb"] = B(p.ScrollThumb);
        res["ScrollThumbHover"] = B(p.ScrollThumbHover);

        // Indbyggede WPF-skabeloner (rulningslinjer, træets pile, popup-rammer m.m.) læser systemfarver.
        // De peger nu på temaets farver i stedet for Windows' lyse standardfarver.
        res[SystemColors.ControlTextBrushKey] = textPrimary;
        res[SystemColors.WindowBrushKey] = B(p.ControlBg);
        res[SystemColors.WindowTextBrushKey] = textPrimary;
        res[SystemColors.ControlBrushKey] = B(p.ControlBg);
        res[SystemColors.ControlDarkBrushKey] = B(p.ControlBorder);
        res[SystemColors.ControlLightBrushKey] = B(p.ControlHover);
        res[SystemColors.HighlightBrushKey] = B(p.SelectionBg);
        res[SystemColors.HighlightTextBrushKey] = B(p.SelectionText);
        res[SystemColors.InactiveSelectionHighlightBrushKey] = B(p.HoverBg);
        res[SystemColors.InactiveSelectionHighlightTextBrushKey] = textPrimary;
        res[SystemColors.GrayTextBrushKey] = B(p.TextFaint);
        res[SystemColors.MenuBrushKey] = B(p.MenuPopupBg);
        res[SystemColors.MenuTextBrushKey] = textPrimary;
        res[SystemColors.MenuBarBrushKey] = B(p.SurfaceBg);
        res[SystemColors.MenuHighlightBrushKey] = B(p.SelectionBg);

        foreach (Window window in app.Windows)
            ApplyTitleBar(window);
    }

    /// <summary>Sætter mørk eller lys titellinje på et vindue, når vinduet er klar.</summary>
    public static void Attach(Window window)
    {
        window.SourceInitialized += (_, _) => ApplyTitleBar(window);
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    public static void ApplyTitleBar(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        var value = IsDark ? 1 : 0;
        try
        {
            // 20 virker på Windows 11 og nyere Windows 10; 19 er den ældre attribut.
            if (DwmSetWindowAttribute(hwnd, 20, ref value, sizeof(int)) != 0)
                DwmSetWindowAttribute(hwnd, 19, ref value, sizeof(int));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Titellinjen følger så Windows' eget tema.
        }
    }
}
