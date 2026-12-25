namespace VaultNote.Core;

/// <summary>Afventet fejl med en besked, der kan vises for brugeren.</summary>
public sealed class VaultException : Exception
{
    public VaultException(string message) : base(message) { }
    public VaultException(string message, Exception inner) : base(message, inner) { }
}
