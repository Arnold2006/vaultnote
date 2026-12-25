using System.Windows;
using System.Windows.Input;

namespace VaultNote.App;

public partial class PromptWindow : Window
{
    public string? Result { get; private set; }

    public PromptWindow(string title, string prompt, string initial)
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        AppSecurity.Attach(this);
        Title = title;
        PromptText.Text = prompt;
        ValueBox.Text = initial;
        Loaded += (_, _) =>
        {
            ValueBox.Focus();
            ValueBox.SelectAll();
        };
    }

    /// <summary>Spørger om et navn. Returnerer null, hvis brugeren fortryder.</summary>
    public static string? Ask(Window owner, string title, string prompt, string initial)
    {
        var window = new PromptWindow(title, prompt, initial) { Owner = owner };
        return window.ShowDialog() == true ? window.Result : null;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        Result = ValueBox.Text;
        DialogResult = true;
    }

    private void ValueBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            DialogResult = false;
            e.Handled = true;
        }
    }
}
