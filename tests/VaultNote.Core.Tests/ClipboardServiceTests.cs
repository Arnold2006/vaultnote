using System.Runtime.Versioning;
using VaultNote.Core;
using Xunit;

namespace VaultNote.Core.Tests;

[SupportedOSPlatform("windows")]
public class ClipboardServiceTests
{
    private static void RunOnStaThread(Action action)
    {
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try { action(); }
            catch (Exception ex) { error = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (error is not null)
            throw new Exception("Clipboard test failed on STA thread.", error);
    }

    [Fact]
    public void CopyText_SetsClipboardExclusionFormats()
    {
        if (!OperatingSystem.IsWindows()) return;
        RunOnStaThread(() =>
        {
            try
            {
                const string text = "hemmelig tekst æøå 123";
                Assert.True(ClipboardService.CopyText(IntPtr.Zero, text));

                // Teksten ligger på clipboarden som Unicode-tekst.
                Assert.Equal(text, ClipboardService.ReadTextForTests());

                // Formaterne, der holder teksten ude af Win+V og cloud-sync, er sat.
                Assert.True(ClipboardService.IsFormatPresentForTests(ClipboardService.ExcludeFromMonitorFormat));
                Assert.Equal(0u, ClipboardService.ReadDwordFormatForTests(ClipboardService.IncludeInHistoryFormat));
                Assert.Equal(0u, ClipboardService.ReadDwordFormatForTests(ClipboardService.UploadToCloudFormat));
            }
            finally
            {
                ClipboardService.ClearForTests();
            }
        });
    }

    [Fact]
    public void ClearIfTextMatches_ClearsOnlyWhenClipboardStillHasTheCopiedText()
    {
        if (!OperatingSystem.IsWindows()) return;
        RunOnStaThread(() =>
        {
            try
            {
                Assert.True(ClipboardService.CopyText(IntPtr.Zero, "det appen kopierede"));
                var hash = ClipboardService.HashText("det appen kopierede");

                // En anden tekst (eller en anden hash) må ikke rydde clipboarden.
                Assert.False(ClipboardService.ClearIfTextMatches(ClipboardService.HashText("noget andet")));
                Assert.Equal("det appen kopierede", ClipboardService.ReadTextForTests());

                // Brugeren har kopieret noget andet: appen rydder ikke.
                Assert.True(ClipboardService.CopyText(IntPtr.Zero, "brugerens egen tekst"));
                Assert.False(ClipboardService.ClearIfTextMatches(hash));
                Assert.Equal("brugerens egen tekst", ClipboardService.ReadTextForTests());

                // Clipboarden indeholder stadig appens tekst: den ryddes.
                Assert.True(ClipboardService.CopyText(IntPtr.Zero, "det appen kopierede"));
                Assert.True(ClipboardService.ClearIfTextMatches(hash));
                Assert.Null(ClipboardService.ReadTextForTests());
            }
            finally
            {
                ClipboardService.ClearForTests();
            }
        });
    }
}
