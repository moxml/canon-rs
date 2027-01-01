namespace Moxml.Canon;

/// <summary>
/// Status code of a canon ABI call; mirrors <c>canon_status</c> in
/// <c>canon.h</c>.
/// </summary>
public enum CanonStatus
{
    /// <summary>Success.</summary>
    Ok = 0,

    /// <summary>NULL required pointer, bad length/target or non-UTF-8 input.</summary>
    InvalidArgument = 1,

    /// <summary>Unsupported format, profile, patch format or merge format.</summary>
    Unsupported = 2,

    /// <summary>Malformed document, or a canonicalization/parser refusal.</summary>
    Parse = 3,

    /// <summary>A patch operation failed, or the document cannot be expressed as the requested patch.</summary>
    Patch = 4,

    /// <summary>Internal panic caught at the ABI boundary.</summary>
    Panic = 5,

    /// <summary>A status code this binding does not recognize.</summary>
    Unknown = -1,
}

internal static class CanonStatusExtensions
{
    internal static CanonStatus FromCode(int code) => code switch
    {
        0 => CanonStatus.Ok,
        1 => CanonStatus.InvalidArgument,
        2 => CanonStatus.Unsupported,
        3 => CanonStatus.Parse,
        4 => CanonStatus.Patch,
        5 => CanonStatus.Panic,
        _ => CanonStatus.Unknown,
    };
}
