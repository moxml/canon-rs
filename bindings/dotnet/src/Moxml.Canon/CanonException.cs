namespace Moxml.Canon;

/// <summary>
/// Base exception for failures reported by the canon C ABI. The ABI status
/// is available from <see cref="Status"/>; concrete subclasses map each
/// <see cref="CanonStatus"/> error code.
/// </summary>
public class CanonException : Exception
{
    public CanonException(CanonStatus status, string message)
        : base(message)
    {
        Status = status;
    }

    /// <summary>The ABI status code that produced this exception.</summary>
    public CanonStatus Status { get; }

    internal static CanonException From(CanonStatus status, string? message)
    {
        string text = string.IsNullOrEmpty(message) ? $"canon: {status}" : message!;
        return status switch
        {
            CanonStatus.InvalidArgument => new CanonInvalidArgumentException(text),
            CanonStatus.Unsupported => new CanonUnsupportedException(text),
            CanonStatus.Parse => new CanonParseException(text),
            CanonStatus.Patch => new CanonPatchException(text),
            CanonStatus.Panic => new CanonPanicException(text),
            _ => new CanonException(status, text),
        };
    }
}

/// <summary>The ABI reported <c>CANON_ERROR_INVALID_ARGUMENT</c> (status 1).</summary>
public sealed class CanonInvalidArgumentException : CanonException
{
    public CanonInvalidArgumentException(string message)
        : base(CanonStatus.InvalidArgument, message)
    {
    }
}

/// <summary>The ABI reported <c>CANON_ERROR_UNSUPPORTED</c> (status 2).</summary>
public sealed class CanonUnsupportedException : CanonException
{
    public CanonUnsupportedException(string message)
        : base(CanonStatus.Unsupported, message)
    {
    }
}

/// <summary>The ABI reported <c>CANON_ERROR_PARSE</c> (status 3).</summary>
public sealed class CanonParseException : CanonException
{
    public CanonParseException(string message)
        : base(CanonStatus.Parse, message)
    {
    }
}

/// <summary>The ABI reported <c>CANON_ERROR_PATCH</c> (status 4).</summary>
public sealed class CanonPatchException : CanonException
{
    public CanonPatchException(string message)
        : base(CanonStatus.Patch, message)
    {
    }
}

/// <summary>The ABI reported <c>CANON_ERROR_PANIC</c> (status 5): an internal panic caught at the boundary.</summary>
public sealed class CanonPanicException : CanonException
{
    public CanonPanicException(string message)
        : base(CanonStatus.Panic, message)
    {
    }
}
