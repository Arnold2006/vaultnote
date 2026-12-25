using System.Windows;

namespace VaultNote.App;

/// <summary>Vindue til beskeder og ja/nej-spørgsmål, så dialoger følger appens tema.</summary>
public partial class MessageWindow : Window
{
    private bool _result;

    private MessageWindow(string title, string message, bool yesNo, string okText)
    {
        InitializeComponent();
        ThemeManager.Attach(this);
        AppSecurity.Attach(this);
        Title = title;
        MessageText.Text = message;
        OkButton.Content = okText;
        CancelButton.Visibility = yesNo ? Visibility.Visible : Visibility.Collapsed;
        CancelButton.Content = "No";
    }

    private static bool? ShowDialog(Window? owner, MessageWindow window)
    {
        if (owner is not null)
        {
            window.Owner = owner;
            window.WindowStartupLocation = WindowStartupLocation.CenterOwner;
        }
        else
        {
            window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
        }
        return window.ShowDialog();
    }

    public static void ShowInfo(Window? owner, string message, string title = "VaultNote")
    {
        var window = new MessageWindow(title, message, yesNo: false, okText: "OK");
        ShowDialog(owner, window);
    }

    public static void ShowWarning(Window? owner, string message, string title = "VaultNote")
    {
        var window = new MessageWindow(title, message, yesNo: false, okText: "OK");
        ShowDialog(owner, window);
    }

    public static bool Confirm(Window? owner, string message, string title)
    {
        var window = new MessageWindow(title, message, yesNo: true, okText: "Yes");
        return ShowDialog(owner, window) == true && window._result;
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        _result = true;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        _result = false;
        DialogResult = false;
    }
}
