using System.IO;
using System.Text;
using System.Windows;
using Microsoft.Win32;
using VaultNote.App;

namespace VaultNote.App;

public partial class App : Application
{
    /// <summary>Stien til boksen. Læses fra miljøvariablen VAULTNOTE_VAULT, den gemte sti eller installationsregistreringen.</summary>
    public static string VaultPath { get; private set; } = "";

    private static string UserConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VaultNote");

    private static string UserConfigPath => Path.Combine(UserConfigDir, "vaultpath.txt");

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
            MessageBox.Show("An unexpected error occurred. The app will close now.\n\n" + args.Exception.Message,
                "VaultNote", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
            Shutdown(1);
        };
        AppDomain.CurrentDomain.UnhandledException += (_, _) => Shutdown(1);

        VaultPath = ResolveVaultPath();
        base.OnStartup(e);

        var window = new MainWindow();
        window.Show();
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
