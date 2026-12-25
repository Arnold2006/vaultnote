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

    public List<VaultEntry> Entries { get; set; } = new();
}
