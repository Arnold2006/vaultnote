using System.Windows;

namespace VaultNote.App;

public partial class AboutWindow : Window
{
    public AboutWindow()
    {
        InitializeComponent();
        ThemeManager.Attach(this);

        var version = typeof(AboutWindow).Assembly.GetName().Version;
        VersionText.Text = "Version " + (version is null ? "1.3.0" : version.ToString(3));
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
