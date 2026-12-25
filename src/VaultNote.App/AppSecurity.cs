using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;

namespace VaultNote.App;

/// <summary>
/// Proces- og vinduesbeskyttelse ud over krypteringen:
/// - WER-udelukkelse, så Windows Error Reporting ikke laver minidumps med appens hukommelse (HKCU).
/// - Skjuler vinduerne for skærmbilleder, skærmdeling og taskbar-previews (WDA_EXCLUDEFROMCAPTURE).
/// - Software-rendering, så tekst og billeder ikke sendes til GPU'en.
/// Alle kald tåler, at Windows afviser dem; appen fortsætter uden at forstyrre brugeren.
/// </summary>
public static class AppSecurity
{
    [DllImport("wer.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int WerAddExcludedApplication(string pwzExeName, bool bAllUsers);

    private const uint WdaNone = 0x00000000;
    private const uint WdaMonitor = 0x00000001;
    private const uint WdaExcludeFromCapture = 0x00000011;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint dwAffinity);

    public static bool HideFromScreenCapture { get; private set; } = true;

    /// <summary>Bed Windows Error Reporting om ikke at lave dumps for denne exe. Fejl ignoreres.</summary>
    public static void ExcludeFromErrorReporting()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exe))
                WerAddExcludedApplication(exe, false); // false = kun for denne bruger (HKCU)
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // WER-udelukkelse er en ekstra beskyttelse; appen virker uden.
        }
    }

    /// <summary>Sætter skærmoptagelsesbeskyttelsen, når vinduets HWND findes.</summary>
    public static void Attach(Window window)
    {
        window.SourceInitialized += (_, _) => ApplyCaptureProtection(window);
    }

    public static void ApplyCaptureProtection(Window window)
    {
        var hwnd = new WindowInteropHelper(window).Handle;
        if (hwnd == IntPtr.Zero) return;
        try
        {
            if (HideFromScreenCapture)
            {
                // WDA_EXCLUDEFROMCAPTURE virker fra Windows 10 version 2004. Ældre Windows får WDA_MONITOR.
                if (!SetWindowDisplayAffinity(hwnd, WdaExcludeFromCapture))
                    SetWindowDisplayAffinity(hwnd, WdaMonitor);
            }
            else
            {
                SetWindowDisplayAffinity(hwnd, WdaNone);
            }
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // Vinduet kan ikke skjules for optagelse på dette system.
        }
    }

    public static void SetHideFromScreenCapture(bool enabled)
    {
        HideFromScreenCapture = enabled;
        if (Application.Current is null) return;
        foreach (Window window in Application.Current.Windows)
            ApplyCaptureProtection(window);
    }

    public static void ApplySoftwareRendering(bool enabled)
    {
        RenderOptions.ProcessRenderMode = enabled ? RenderMode.SoftwareOnly : RenderMode.Default;
    }
}
