namespace VaultNote.Core;

/// <summary>En fil eller mappe inde i boksen. Lever kun krypteret på disken.</summary>
public sealed class VaultEntry
{
    public string Id { get; set; } = "";
    public string? ParentId { get; set; }
    public string Name { get; set; } = "";
    public bool IsFolder { get; set; }

    /// <summary>"folder", "txt", "pdf", "image" eller "other".</summary>
    public string Kind { get; set; } = "other";

    public long Size { get; set; }
    public string? ObjectId { get; set; }
    public DateTimeOffset Created { get; set; }
    public DateTimeOffset Modified { get; set; }
}

/// <summary>Al boksens metadata. Krypteres som én blob med boksens nøgle.</summary>
public sealed class VaultMetadata
{
    public int Version { get; set; } = 1;
    public int AutoLockSeconds { get; set; } = 300;

    /// <summary>"system", "light" eller "dark". Ligger krypteret sammen med de andre indstillinger.</summary>
    public string Theme { get; set; } = "system";

    /// <summary>Ryd clipboarden 30 sekunder efter kopiering, hvis den stadig indeholder appens tekst.</summary>
    public bool ClearClipboardAfterCopy { get; set; } = true;

    /// <summary>Skjul vinduerne for skærmbilleder, skærmdeling og taskbar-previews (WDA_EXCLUDEFROMCAPTURE).</summary>
    public bool HideFromScreenCapture { get; set; } = true;

    /// <summary>Brug kun software-rendering, så tekst og billeder ikke sendes til GPU'en.</summary>
    public bool SoftwareRenderingOnly { get; set; } = true;

    /// <summary>Tilfældigt id for boksen. Bruges til at finde rul-tilbage-kontrollen uden for boksmappen.</summary>
    public string? VaultId { get; set; }

    /// <summary>Stiger ved hver gemning af metadata, så en ældre kopi kan genkendes.</summary>
    public long Generation { get; set; }

    public List<VaultEntry> Entries { get; set; } = new();
}
