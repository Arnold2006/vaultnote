using System.Windows;

namespace VaultNote.App;

public partial class AboutWindow : Window
{
    public AboutWindow()
    {
        InitializeComponent();

        var version = typeof(AboutWindow).Assembly.GetName().Version;
        VersionText.Text = "Version " + (version is null ? "1.2.0" : version.ToString(3));
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
