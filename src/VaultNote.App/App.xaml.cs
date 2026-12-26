using System.IO;
using System.Text;
using System.Windows;
using Microsoft.Win32;
using VaultNote.App;
using VaultNote.Core;

namespace VaultNote.App;

public partial class App : Application
{
    /// <summary>Stien til boksen. Læses fra miljøvariablen VAULTNOTE_VAULT, den gemte sti eller installationsregistreringen.</summary>
    public static string VaultPath { get; private set; } = "";

    private static string UserConfigDir => VaultPathPolicy.AppConfigDirectory;

    private static string UserConfigPath => Path.Combine(UserConfigDir, "vaultpath.txt");

    private static string ThemeConfigPath => Path.Combine(UserConfigDir, "theme.txt");

    /// <summary>
    /// Læser tema-valget ("system", "light" eller "dark") fra den lokale indstilling. Filen indeholder kun
    /// det ene ord og bruges til låseskærmen, før boksen er låst op. Intet følsomt står i den.
    /// </summary>
    public static string ReadThemePreference()
    {
        try
        {
            if (File.Exists(ThemeConfigPath))
            {
                var value = File.ReadAllText(ThemeConfigPath).Trim().ToLowerInvariant();
                if (value is "light" or "dark" or "system")
                    return value;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Falder tilbage til Follow Windows.
        }
        return "system";
    }

    /// <summary>Gemmer tema-valget lokalt (kun ordet), så låseskærmen har samme tema næste gang.</summary>
    public static void SaveThemePreference(string preference)
    {
        try
        {
            Directory.CreateDirectory(UserConfigDir);
            File.WriteAllText(ThemeConfigPath, ThemeManager.Normalize(preference), new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Valget er gemt krypteret i boksen; den lokale kopi er kun til låseskærmen.
        }
    }

    /// <summary>
    /// Gemmer en ny sti til boksen, når Ole flytter den. Filen indeholder kun stien, ingen data eller nøgler.
    /// Appen skriver aldrig i registreringsdatabasen.
    /// </summary>
    public static void SetVaultPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("The path is empty.", nameof(path));
        Directory.CreateDirectory(UserConfigDir);
        File.WriteAllText(UserConfigPath, path, new UTF8Encoding(false));
        VaultPath = path;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        // Ingen crash-dumps eller logfiler: vis en kort besked og afslut.
        DispatcherUnhandledException += (_, args) =>
        {
            MessageWindow.ShowWarning(null, "An unexpected error occurred. The app will close now.\n\n" + args.Exception.Message, "VaultNote");
            args.Handled = true;
            Shutdown(1);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, _) => Shutdown(1);

        VaultPath = ResolveVaultPath();
        // Beskyttelse ved opstart. Software-rendering er standard; indstillingen i boksen anvendes efter oplåsning.
        AppSecurity.ExcludeFromErrorReporting();
        AppSecurity.ApplySoftwareRendering(true);
        // Temaet anvendes, før vinduet vises, så både låseskærm og hovedvindue får det rigtige tema.
        ThemeManager.Apply(ReadThemePreference());
        base.OnStartup(e);

        // Advarsel hvis boksstien kommer fra en utryg placering (netværk, link eller appens egen mappe).
        // Den vises, før hovedvinduet oprettes, så en UNC-sti eller et link ikke læses før advarslen.
        var concern = VaultPathPolicy.CheckVaultPath(VaultPath);
        if (concern != VaultPathConcern.None)
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            MessageWindow.ShowWarning(null, BuildVaultPathWarning(VaultPath, concern), "Vault folder warning");
            ShutdownMode = ShutdownMode.OnLastWindowClose;
        }

        var window = new MainWindow();
        MainWindow = window;
        window.Show();
    }

    /// <summary>Returnerer en fejlbesked, hvis stien ikke må bruges til boksen; ellers null.</summary>
    public static string? GetVaultPathProblem(string path)
    {
        var concern = VaultPathPolicy.CheckVaultPath(path);
        if ((concern & VaultPathConcern.NetworkShare) != 0)
            return "The vault folder must be on a local drive, not a network share.";
        if ((concern & VaultPathConcern.ReparsePoint) != 0)
            return "The vault folder cannot use a symbolic link or junction.";
        if ((concern & VaultPathConcern.AppConfigFolder) != 0)
            return "The vault folder cannot be VaultNote's own settings folder in AppData.";
        if ((concern & (VaultPathConcern.Invalid | VaultPathConcern.CannotCheck)) != 0)
            return "Choose a full folder path on a local drive.";
        return null;
    }

    private static string BuildVaultPathWarning(string path, VaultPathConcern concern)
    {
        var reasons = new List<string>();
        if ((concern & VaultPathConcern.NetworkShare) != 0)
            reasons.Add("It is on a network share or UNC path. Another computer or program can supply or change the files in the vault.");
        if ((concern & VaultPathConcern.ReparsePoint) != 0)
            reasons.Add("The path goes through a symbolic link or junction, which can point to a different folder than the one shown.");
        if ((concern & VaultPathConcern.AppConfigFolder) != 0)
            reasons.Add("It is VaultNote's own settings folder in AppData, which VaultNote uses for its theme, vault path and rollback check files.");
        if ((concern & VaultPathConcern.Invalid) != 0)
            reasons.Add("The path is not a valid local folder path.");
        if ((concern & VaultPathConcern.CannotCheck) != 0)
            reasons.Add("VaultNote could not check the path.");
        return "VaultNote will use this vault folder:\n" + path + "\n\n" + string.Join("\n\n", reasons) +
               "\n\nContinue only if you trust this location. You can change the vault folder in Settings after you unlock the vault.";
    }

    private static string ResolveVaultPath()
    {
        var fromEnv = Environment.GetEnvironmentVariable("VAULTNOTE_VAULT");
        if (!string.IsNullOrWhiteSpace(fromEnv))
            return fromEnv;

        try
        {
            // Sti gemt af appen selv, når boksen er flyttet til en ny mappe.
            if (File.Exists(UserConfigPath))
            {
                var saved = File.ReadAllText(UserConfigPath).Trim();
                if (saved.Length > 0)
                    return saved;
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // Falder tilbage til registreringen nedenfor.
        }

        try
        {
            // Skrevet af installationsprogrammet. Appen læser kun her; den skriver aldrig i registreringsdatabasen.
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\VaultNote");
            if (key?.GetValue("VaultPath") is string path && !string.IsNullOrWhiteSpace(path))
                return path;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // Falder tilbage til standardmappen nedenfor.
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "VaultNote");
    }
}
