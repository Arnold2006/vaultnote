namespace VaultNote.Core;

/// <summary>Afventet fejl med en besked, der kan vises for brugeren.</summary>
public class VaultException : Exception
{
    public VaultException(string message) : base(message) { }
    public VaultException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>Boksen passer ikke til den gemte rul-tilbage-kontrol (eller kontrollen mangler).</summary>
public sealed class VaultStateException : VaultException
{
    /// <summary>Sand når boksen er ældre end den gemte kontrol (en tidligere kopi blev genskabt).</summary>
    public bool IsRollback { get; }

    public VaultStateException(string message, bool isRollback) : base(message)
    {
        IsRollback = isRollback;
    }
}
