using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Moxml.Canon;

/// <summary>
/// .NET binding to the canon C ABI (libcanon) over P/Invoke.
/// </summary>
/// <remarks>
/// <para>
/// Every data-producing call has two shapes:
/// </para>
/// <list type="bullet">
/// <item><description>
/// a convenience method returning the decoded value (<see cref="string"/>,
/// <c>byte[]</c> or <c>bool</c>); the native handle is released before the
/// method returns, and a failed status is thrown as a typed
/// <see cref="CanonException"/> carrying the ABI error message;
/// </description></item>
/// <item><description>
/// an <c>Open*</c> method returning an owned <see cref="CanonResult"/>
/// (<c>using</c>) for callers that want the raw status and payload, or the
/// custom error mapping themselves.
/// </description></item>
/// </list>
/// <para>
/// Text inputs are UTF-8; the <c>byte[]</c> overloads pass the exact bytes
/// through the ABI (so invalid UTF-8 surfaces as
/// <see cref="CanonInvalidArgumentException"/>, matching the C contract).
/// CBOR input and the deterministic CBOR canonical form are binary and use
/// <c>byte[]</c> only. A <c>null</c> profile selects the default profile; a
/// <c>null</c> identity attribute selects the format default.
/// </para>
/// </remarks>
public static unsafe class Canon
{
    // -- configuration and metadata -----------------------------------------

    /// <summary>
    /// Loads libcanon from an explicit file (or a directory containing it).
    /// Must be called before the first ABI call; the <c>CANON_LIBRARY</c>
    /// environment variable (file or directory) is also honored without this
    /// call.
    /// </summary>
    public static void LoadLibrary(string path)
    {
        CanonConfiguration.SetPath(path);
    }

    /// <summary>The ABI version the loaded library reports (checked against <c>CANON_ABI_VERSION</c> at load).</summary>
    public static uint AbiVersion() => CanonNative.AbiVersion();

    /// <summary>The wrapped canon-rs crate version reported by <c>canon_version()</c>.</summary>
    public static string Version()
    {
        byte* pointer = CanonNative.Version();
        return pointer == null ? string.Empty : Marshal.PtrToStringUTF8((IntPtr)pointer) ?? string.Empty;
    }

    /// <summary>
    /// The calling thread's last ABI error message, or <c>null</c> when the
    /// last data-producing or comparison call on this thread succeeded.
    /// </summary>
    public static string? LastError() => TakeLastError();

    // -- canonical forms and digests ----------------------------------------

    public static CanonResult OpenCanonicalForm(string? format, byte[] input) =>
        FormatInput(CanonNative.CanonicalForm, format, input);

    public static string CanonicalForm(string format, string input) =>
        DecodeText(OpenCanonicalForm(format, Utf8(input)));

    public static string CanonicalForm(string format, byte[] input) =>
        DecodeText(OpenCanonicalForm(format, input));

    public static CanonResult OpenCanonicalBytes(string? format, byte[] input) =>
        FormatInput(CanonNative.CanonicalBytes, format, input);

    public static byte[] CanonicalBytes(string format, string input) =>
        DecodeBytes(OpenCanonicalBytes(format, Utf8(input)));

    public static byte[] CanonicalBytes(string format, byte[] input) =>
        DecodeBytes(OpenCanonicalBytes(format, input));

    public static CanonResult OpenCanonicalDigest(string? format, byte[] input) =>
        FormatInput(CanonNative.CanonicalDigest, format, input);

    public static string CanonicalDigest(string format, string input) =>
        DecodeText(OpenCanonicalDigest(format, Utf8(input)));

    public static string CanonicalDigest(string format, byte[] input) =>
        DecodeText(OpenCanonicalDigest(format, input));

    public static CanonResult OpenRubyCanonicalForm(string? format, byte[] input) =>
        FormatInput(CanonNative.RubyCanonicalForm, format, input);

    public static string RubyCanonicalForm(string format, string input) =>
        DecodeText(OpenRubyCanonicalForm(format, Utf8(input)));

    public static string RubyCanonicalForm(string format, byte[] input) =>
        DecodeText(OpenRubyCanonicalForm(format, input));

    public static CanonResult OpenRubyCanonicalDigest(string? format, byte[] input) =>
        FormatInput(CanonNative.RubyCanonicalDigest, format, input);

    public static string RubyCanonicalDigest(string format, string input) =>
        DecodeText(OpenRubyCanonicalDigest(format, Utf8(input)));

    public static string RubyCanonicalDigest(string format, byte[] input) =>
        DecodeText(OpenRubyCanonicalDigest(format, input));

    public static CanonResult OpenJcsCanonicalize(byte[] input) =>
        Input(CanonNative.JcsCanonicalize, input);

    public static string JcsCanonicalize(string input) =>
        DecodeText(OpenJcsCanonicalize(Utf8(input)));

    public static string JcsCanonicalize(byte[] input) =>
        DecodeText(OpenJcsCanonicalize(input));

    // -- deterministic CBOR (RFC 8949 Section 4.2.1) ------------------------

    public static CanonResult OpenCborCanonicalForm(byte[] input) =>
        Input(CanonNative.CborCanonicalForm, input);

    public static byte[] CborCanonicalForm(byte[] input) =>
        DecodeBytes(OpenCborCanonicalForm(input));

    public static CanonResult OpenCborCanonicalDigest(byte[] input) =>
        Input(CanonNative.CborCanonicalDigest, input);

    public static string CborCanonicalDigest(byte[] input) =>
        DecodeText(OpenCborCanonicalDigest(input));

    public static bool CborEquivalent(byte[] first, byte[] second) =>
        EquivalentNoFormat(CanonNative.CborEquivalent, first, second);

    public static CanonResult OpenCborDiff(byte[] first, byte[] second) =>
        InputPair(CanonNative.CborDiff, first, second);

    public static string CborDiff(byte[] first, byte[] second) =>
        DecodeText(OpenCborDiff(first, second));

    // -- RDF Dataset Canonicalization 1.0 (RDFC-1.0) ------------------------

    public static CanonResult OpenRdfcCanonicalize(byte[] input) =>
        Input(CanonNative.RdfcCanonicalize, input);

    public static string RdfcCanonicalize(string input) =>
        DecodeText(OpenRdfcCanonicalize(Utf8(input)));

    public static string RdfcCanonicalize(byte[] input) =>
        DecodeText(OpenRdfcCanonicalize(input));

    public static CanonResult OpenRdfcCanonicalDigest(byte[] input) =>
        Input(CanonNative.RdfcCanonicalDigest, input);

    public static string RdfcCanonicalDigest(string input) =>
        DecodeText(OpenRdfcCanonicalDigest(Utf8(input)));

    public static string RdfcCanonicalDigest(byte[] input) =>
        DecodeText(OpenRdfcCanonicalDigest(input));

    public static bool RdfcEquivalent(string first, string second) =>
        RdfcEquivalent(Utf8(first), Utf8(second));

    public static bool RdfcEquivalent(byte[] first, byte[] second) =>
        EquivalentNoFormat(CanonNative.RdfcEquivalent, first, second);

    public static CanonResult OpenRdfcDiff(byte[] first, byte[] second) =>
        InputPair(CanonNative.RdfcDiff, first, second);

    public static string RdfcDiff(string first, string second) =>
        DecodeText(OpenRdfcDiff(Utf8(first), Utf8(second)));

    public static string RdfcDiff(byte[] first, byte[] second) =>
        DecodeText(OpenRdfcDiff(first, second));

    // -- JSON-LD 1.1 expansion to RDF ---------------------------------------

    public static CanonResult OpenJsonLdCanonicalRdf(byte[] input) =>
        Input(CanonNative.JsonLdCanonicalRdf, input);

    public static string JsonLdCanonicalRdf(string input) =>
        DecodeText(OpenJsonLdCanonicalRdf(Utf8(input)));

    public static string JsonLdCanonicalRdf(byte[] input) =>
        DecodeText(OpenJsonLdCanonicalRdf(input));

    public static CanonResult OpenJsonLdCanonicalDigest(byte[] input) =>
        Input(CanonNative.JsonLdCanonicalDigest, input);

    public static string JsonLdCanonicalDigest(string input) =>
        DecodeText(OpenJsonLdCanonicalDigest(Utf8(input)));

    public static string JsonLdCanonicalDigest(byte[] input) =>
        DecodeText(OpenJsonLdCanonicalDigest(input));

    public static bool JsonLdEquivalent(string first, string second) =>
        JsonLdEquivalent(Utf8(first), Utf8(second));

    public static bool JsonLdEquivalent(byte[] first, byte[] second) =>
        EquivalentNoFormat(CanonNative.JsonLdEquivalent, first, second);

    // -- comparison ---------------------------------------------------------

    public static bool Equivalent(string format, string first, string second) =>
        Equivalent(format, first, second, null);

    public static bool Equivalent(string format, string first, string second, string? profile) =>
        EquivalentCall(CanonNative.Equivalent, format, Utf8(first), Utf8(second), profile);

    public static bool Equivalent(string format, byte[] first, byte[] second) =>
        Equivalent(format, first, second, null);

    public static bool Equivalent(string format, byte[] first, byte[] second, string? profile) =>
        EquivalentCall(CanonNative.Equivalent, format, first, second, profile);

    public static CanonResult OpenDiff(string? format, byte[] first, byte[] second, string? profile) =>
        DiffCall(CanonNative.Diff, format, first, second, profile);

    public static string Diff(string format, string first, string second) =>
        Diff(format, first, second, null);

    public static string Diff(string format, string first, string second, string? profile) =>
        DecodeText(OpenDiff(format, Utf8(first), Utf8(second), profile));

    public static string Diff(string format, byte[] first, byte[] second) =>
        DecodeText(OpenDiff(format, first, second, null));

    public static string Diff(string format, byte[] first, byte[] second, string? profile) =>
        DecodeText(OpenDiff(format, first, second, profile));

    // -- structural three-way merge -----------------------------------------

    public static CanonResult OpenMerge(
        string? format, byte[] baseDoc, byte[] ours, byte[] theirs) =>
        MergeCall(CanonNative.Merge, format, baseDoc, ours, theirs);

    public static CanonResult OpenMergeOptions(
        string? format, byte[] baseDoc, byte[] ours, byte[] theirs, string? identityAttribute) =>
        MergeOptionsCall(CanonNative.MergeOptions, format, baseDoc, ours, theirs, identityAttribute);

    public static string Merge(string format, string baseDoc, string ours, string theirs) =>
        DecodeText(OpenMerge(format, Utf8(baseDoc), Utf8(ours), Utf8(theirs)));

    public static string Merge(
        string format, string baseDoc, string ours, string theirs, string? identityAttribute) =>
        DecodeText(OpenMergeOptions(
            format, Utf8(baseDoc), Utf8(ours), Utf8(theirs), identityAttribute));

    public static string Merge(string format, byte[] baseDoc, byte[] ours, byte[] theirs) =>
        DecodeText(OpenMerge(format, baseDoc, ours, theirs));

    public static string Merge(
        string format, byte[] baseDoc, byte[] ours, byte[] theirs, string? identityAttribute) =>
        DecodeText(OpenMergeOptions(format, baseDoc, ours, theirs, identityAttribute));

    // -- patch ---------------------------------------------------------------

    public static CanonResult OpenPatchGenerate(string? format, byte[] from, byte[] to) =>
        FormatPair(CanonNative.PatchGenerate, format, from, to);

    public static CanonResult OpenPatchApply(string? format, byte[] document, byte[] patch) =>
        FormatPair(CanonNative.PatchApply, format, document, patch);

    public static CanonResult OpenMergePatch(string? format, byte[] target, byte[] patch) =>
        FormatPair(CanonNative.MergePatch, format, target, patch);

    public static CanonResult OpenMergeGenerate(string? format, byte[] from, byte[] to) =>
        FormatPair(CanonNative.MergeGenerate, format, from, to);

    public static string PatchGenerate(string format, string from, string to) =>
        DecodeText(OpenPatchGenerate(format, Utf8(from), Utf8(to)));

    public static string PatchGenerate(string format, byte[] from, byte[] to) =>
        DecodeText(OpenPatchGenerate(format, from, to));

    public static string PatchApply(string format, string document, string patch) =>
        DecodeText(OpenPatchApply(format, Utf8(document), Utf8(patch)));

    public static string PatchApply(string format, byte[] document, byte[] patch) =>
        DecodeText(OpenPatchApply(format, document, patch));

    public static string MergePatch(string format, string target, string patch) =>
        DecodeText(OpenMergePatch(format, Utf8(target), Utf8(patch)));

    public static string MergePatch(string format, byte[] target, byte[] patch) =>
        DecodeText(OpenMergePatch(format, target, patch));

    public static string MergeGenerate(string format, string from, string to) =>
        DecodeText(OpenMergeGenerate(format, Utf8(from), Utf8(to)));

    public static string MergeGenerate(string format, byte[] from, byte[] to) =>
        DecodeText(OpenMergeGenerate(format, from, to));

    // -- multi-document streams ---------------------------------------------

    public static CanonResult OpenYamlMultidocCanonicalForm(byte[] input) =>
        Input(CanonNative.YamlMultidocCanonicalForm, input);

    public static string YamlMultidocCanonicalForm(string input) =>
        DecodeText(OpenYamlMultidocCanonicalForm(Utf8(input)));

    public static string YamlMultidocCanonicalForm(byte[] input) =>
        DecodeText(OpenYamlMultidocCanonicalForm(input));

    public static CanonResult OpenYamlMultidocCanonicalDigest(byte[] input) =>
        Input(CanonNative.YamlMultidocCanonicalDigest, input);

    public static string YamlMultidocCanonicalDigest(string input) =>
        DecodeText(OpenYamlMultidocCanonicalDigest(Utf8(input)));

    public static string YamlMultidocCanonicalDigest(byte[] input) =>
        DecodeText(OpenYamlMultidocCanonicalDigest(input));

    public static CanonResult OpenYamlMultidocDigests(byte[] input) =>
        Input(CanonNative.YamlMultidocDigests, input);

    public static string YamlMultidocDigests(string input) =>
        DecodeText(OpenYamlMultidocDigests(Utf8(input)));

    public static string YamlMultidocDigests(byte[] input) =>
        DecodeText(OpenYamlMultidocDigests(input));

    public static bool YamlMultidocEquivalent(string first, string second) =>
        YamlMultidocEquivalent(Utf8(first), Utf8(second));

    public static bool YamlMultidocEquivalent(byte[] first, byte[] second) =>
        EquivalentNoFormat(CanonNative.YamlMultidocEquivalent, first, second);

    public static CanonResult OpenJsonlCanonicalForm(byte[] input, bool sorted) =>
        JsonlCall(CanonNative.JsonlCanonicalForm, input, sorted);

    public static string JsonlCanonicalForm(string input, bool sorted) =>
        DecodeText(OpenJsonlCanonicalForm(Utf8(input), sorted));

    public static string JsonlCanonicalForm(byte[] input, bool sorted) =>
        DecodeText(OpenJsonlCanonicalForm(input, sorted));

    public static CanonResult OpenJsonlCanonicalDigest(byte[] input, bool sorted) =>
        JsonlCall(CanonNative.JsonlCanonicalDigest, input, sorted);

    public static string JsonlCanonicalDigest(string input, bool sorted) =>
        DecodeText(OpenJsonlCanonicalDigest(Utf8(input), sorted));

    public static string JsonlCanonicalDigest(byte[] input, bool sorted) =>
        DecodeText(OpenJsonlCanonicalDigest(input, sorted));

    public static CanonResult OpenJsonlDigests(byte[] input) =>
        Input(CanonNative.JsonlDigests, input);

    public static string JsonlDigests(string input) =>
        DecodeText(OpenJsonlDigests(Utf8(input)));

    public static string JsonlDigests(byte[] input) =>
        DecodeText(OpenJsonlDigests(input));

    public static bool JsonlEquivalent(string first, string second, bool sorted) =>
        JsonlEquivalent(Utf8(first), Utf8(second), sorted);

    public static bool JsonlEquivalent(byte[] first, byte[] second, bool sorted) =>
        JsonlEquivalentCall(CanonNative.JsonlEquivalent, first, second, sorted);

    // -- call helpers -------------------------------------------------------

    private static CanonResult FormatInput(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> function,
        string? format,
        byte[] input)
    {
        ArgumentNullException.ThrowIfNull(input);
        byte[]? formatBytes = Utf8Z(format);
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* inputPointer = input)
        {
            return new CanonResult(function(formatPointer, inputPointer, (nuint)input.Length));
        }
    }

    private static CanonResult Input(
        delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> function,
        byte[] input)
    {
        ArgumentNullException.ThrowIfNull(input);
        fixed (byte* inputPointer = input)
        {
            return new CanonResult(function(inputPointer, (nuint)input.Length));
        }
    }

    private static CanonResult FormatPair(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr> function,
        string? format,
        byte[] first,
        byte[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        byte[]? formatBytes = Utf8Z(format);
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        {
            return new CanonResult(function(
                formatPointer,
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length));
        }
    }

    private static CanonResult InputPair(
        delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, IntPtr> function,
        byte[] first,
        byte[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        {
            return new CanonResult(function(
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length));
        }
    }

    private static CanonResult DiffCall(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, IntPtr> function,
        string? format,
        byte[] first,
        byte[] second,
        string? profile)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        byte[]? formatBytes = Utf8Z(format);
        byte[]? profileBytes = Utf8Z(profile);
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        fixed (byte* profilePointer = profileBytes)
        {
            return new CanonResult(function(
                formatPointer,
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length,
                profilePointer));
        }
    }

    private static CanonResult MergeCall(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, IntPtr> function,
        string? format,
        byte[] baseDoc,
        byte[] ours,
        byte[] theirs)
    {
        ArgumentNullException.ThrowIfNull(baseDoc);
        ArgumentNullException.ThrowIfNull(ours);
        ArgumentNullException.ThrowIfNull(theirs);
        byte[]? formatBytes = Utf8Z(format);
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* basePointer = baseDoc)
        fixed (byte* oursPointer = ours)
        fixed (byte* theirsPointer = theirs)
        {
            return new CanonResult(function(
                formatPointer,
                basePointer, (nuint)baseDoc.Length,
                oursPointer, (nuint)ours.Length,
                theirsPointer, (nuint)theirs.Length));
        }
    }

    private static CanonResult MergeOptionsCall(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, byte*, IntPtr> function,
        string? format,
        byte[] baseDoc,
        byte[] ours,
        byte[] theirs,
        string? identityAttribute)
    {
        ArgumentNullException.ThrowIfNull(baseDoc);
        ArgumentNullException.ThrowIfNull(ours);
        ArgumentNullException.ThrowIfNull(theirs);
        byte[]? formatBytes = Utf8Z(format);
        byte[]? identityBytes = Utf8Z(identityAttribute);
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* basePointer = baseDoc)
        fixed (byte* oursPointer = ours)
        fixed (byte* theirsPointer = theirs)
        fixed (byte* identityPointer = identityBytes)
        {
            return new CanonResult(function(
                formatPointer,
                basePointer, (nuint)baseDoc.Length,
                oursPointer, (nuint)ours.Length,
                theirsPointer, (nuint)theirs.Length,
                identityPointer));
        }
    }

    private static CanonResult JsonlCall(
        delegate* unmanaged[Cdecl]<byte*, nuint, int, IntPtr> function,
        byte[] input,
        bool sorted)
    {
        ArgumentNullException.ThrowIfNull(input);
        fixed (byte* inputPointer = input)
        {
            return new CanonResult(function(inputPointer, (nuint)input.Length, sorted ? 1 : 0));
        }
    }

    private static bool EquivalentCall(
        delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, int*, int> function,
        string? format,
        byte[] first,
        byte[] second,
        string? profile)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        byte[]? formatBytes = Utf8Z(format);
        byte[]? profileBytes = Utf8Z(profile);
        int equal = -1;
        int status;
        fixed (byte* formatPointer = formatBytes)
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        fixed (byte* profilePointer = profileBytes)
        {
            status = function(
                formatPointer,
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length,
                profilePointer,
                &equal);
        }
        CheckStatus(status);
        return equal != 0;
    }

    private static bool EquivalentNoFormat(
        delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int> function,
        byte[] first,
        byte[] second)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        int equal = -1;
        int status;
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        {
            status = function(
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length,
                &equal);
        }
        CheckStatus(status);
        return equal != 0;
    }

    private static bool JsonlEquivalentCall(
        delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int, int*, int> function,
        byte[] first,
        byte[] second,
        bool sorted)
    {
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        int equal = -1;
        int status;
        fixed (byte* firstPointer = first)
        fixed (byte* secondPointer = second)
        {
            status = function(
                firstPointer, (nuint)first.Length,
                secondPointer, (nuint)second.Length,
                sorted ? 1 : 0,
                &equal);
        }
        CheckStatus(status);
        return equal != 0;
    }

    private static void CheckStatus(int statusCode)
    {
        if (statusCode == 0)
        {
            return;
        }
        throw CanonException.From(CanonStatusExtensions.FromCode(statusCode), TakeLastError());
    }

    internal static string? TakeLastError()
    {
        IntPtr pointer = CanonNative.LastError();
        if (pointer == IntPtr.Zero)
        {
            return null;
        }
        try
        {
            return Marshal.PtrToStringUTF8(pointer);
        }
        finally
        {
            CanonNative.StringFree(pointer);
        }
    }

    private static string DecodeText(CanonResult result)
    {
        using (result)
        {
            result.RequireOk();
            return result.Text();
        }
    }

    private static byte[] DecodeBytes(CanonResult result)
    {
        using (result)
        {
            result.RequireOk();
            return result.Bytes();
        }
    }

    private static byte[] Utf8(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return Encoding.UTF8.GetBytes(text);
    }

    private static byte[]? Utf8Z(string? text) =>
        text is null ? null : Encoding.UTF8.GetBytes(text + "\0");
}
