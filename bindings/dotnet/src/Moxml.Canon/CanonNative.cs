using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace Moxml.Canon;

/// <summary>
/// Loads libcanon and resolves its exported <c>canon_*</c> symbols as
/// unmanaged function pointers. This is the single place that knows the C
/// symbol names and their signatures: adding a new symbol means adding one
/// function pointer field initialized with <see cref="Export"/> and one
/// wrapper method in <see cref="Canon"/>.
/// </summary>
internal static unsafe class CanonNative
{
    internal const uint ExpectedAbiVersion = 1;
    private const string LibraryName = "canon";

    internal static readonly IntPtr Handle;
    internal static readonly delegate* unmanaged[Cdecl]<uint> AbiVersion;
    internal static readonly delegate* unmanaged[Cdecl]<byte*> Version;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> CanonicalForm;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> CanonicalBytes;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> CanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> RubyCanonicalForm;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr> RubyCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> JcsCanonicalize;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> CborCanonicalForm;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> CborCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int> CborEquivalent;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, IntPtr> CborDiff;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> RdfcCanonicalize;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> RdfcCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int> RdfcEquivalent;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, IntPtr> RdfcDiff;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> JsonLdCanonicalRdf;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> JsonLdCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int> JsonLdEquivalent;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, int*, int> Equivalent;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, IntPtr> Diff;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, IntPtr> Merge;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, byte*, IntPtr> MergeOptions;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr> PatchGenerate;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr> PatchApply;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr> MergePatch;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr> MergeGenerate;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> YamlMultidocCanonicalForm;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> YamlMultidocCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> YamlMultidocDigests;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int> YamlMultidocEquivalent;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, int, IntPtr> JsonlCanonicalForm;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, int, IntPtr> JsonlCanonicalDigest;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr> JsonlDigests;
    internal static readonly delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int, int*, int> JsonlEquivalent;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr, int> ResultStatus;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr, nuint*, byte*> ResultData;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr, nuint> ResultLen;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr, void> ResultFree;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr> LastError;
    internal static readonly delegate* unmanaged[Cdecl]<IntPtr, void> StringFree;

    static CanonNative()
    {
        Handle = Load();
        CanonConfiguration.MarkLoaded();

        AbiVersion = (delegate* unmanaged[Cdecl]<uint>)Export("canon_abi_version");
        uint abi = AbiVersion();
        if (abi != ExpectedAbiVersion)
        {
            throw new InvalidOperationException(
                $"libcanon ABI mismatch: binding expects {ExpectedAbiVersion}, library reports {abi}");
        }
        Version = (delegate* unmanaged[Cdecl]<byte*>)Export("canon_version");
        CanonicalForm = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr>)Export("canon_canonical_form");
        CanonicalBytes = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr>)Export("canon_canonical_bytes");
        CanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr>)Export("canon_canonical_digest");
        RubyCanonicalForm = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr>)Export("canon_ruby_canonical_form");
        RubyCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, IntPtr>)Export("canon_ruby_canonical_digest");
        JcsCanonicalize = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_jcs_canonicalize");
        CborCanonicalForm = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_cbor_canonical_form");
        CborCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_cbor_canonical_digest");
        CborEquivalent = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int>)Export("canon_cbor_equivalent");
        CborDiff = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, IntPtr>)Export("canon_cbor_diff");
        RdfcCanonicalize = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_rdfc_canonicalize");
        RdfcCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_rdfc_canonical_digest");
        RdfcEquivalent = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int>)Export("canon_rdfc_equivalent");
        RdfcDiff = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, IntPtr>)Export("canon_rdfc_diff");
        JsonLdCanonicalRdf = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_jsonld_canonical_rdf");
        JsonLdCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_jsonld_canonical_digest");
        JsonLdEquivalent = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int>)Export("canon_jsonld_equivalent");
        Equivalent = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, int*, int>)Export("canon_equivalent");
        Diff = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, IntPtr>)Export("canon_diff");
        Merge = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, IntPtr>)Export("canon_merge");
        MergeOptions = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, byte*, nuint, byte*, IntPtr>)Export("canon_merge_options");
        PatchGenerate = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr>)Export("canon_patch_generate");
        PatchApply = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr>)Export("canon_patch_apply");
        MergePatch = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr>)Export("canon_merge_patch");
        MergeGenerate = (delegate* unmanaged[Cdecl]<byte*, byte*, nuint, byte*, nuint, IntPtr>)Export("canon_merge_generate");
        YamlMultidocCanonicalForm = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_yaml_multidoc_canonical_form");
        YamlMultidocCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_yaml_multidoc_canonical_digest");
        YamlMultidocDigests = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_yaml_multidoc_digests");
        YamlMultidocEquivalent = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int*, int>)Export("canon_yaml_multidoc_equivalent");
        JsonlCanonicalForm = (delegate* unmanaged[Cdecl]<byte*, nuint, int, IntPtr>)Export("canon_jsonl_canonical_form");
        JsonlCanonicalDigest = (delegate* unmanaged[Cdecl]<byte*, nuint, int, IntPtr>)Export("canon_jsonl_canonical_digest");
        JsonlDigests = (delegate* unmanaged[Cdecl]<byte*, nuint, IntPtr>)Export("canon_jsonl_digests");
        JsonlEquivalent = (delegate* unmanaged[Cdecl]<byte*, nuint, byte*, nuint, int, int*, int>)Export("canon_jsonl_equivalent");
        ResultStatus = (delegate* unmanaged[Cdecl]<IntPtr, int>)Export("canon_result_status");
        ResultData = (delegate* unmanaged[Cdecl]<IntPtr, nuint*, byte*>)Export("canon_result_data");
        ResultLen = (delegate* unmanaged[Cdecl]<IntPtr, nuint>)Export("canon_result_len");
        ResultFree = (delegate* unmanaged[Cdecl]<IntPtr, void>)Export("canon_result_free");
        LastError = (delegate* unmanaged[Cdecl]<IntPtr>)Export("canon_last_error");
        StringFree = (delegate* unmanaged[Cdecl]<IntPtr, void>)Export("canon_string_free");
    }

    private static IntPtr Export(string symbol)
    {
        if (!NativeLibrary.TryGetExport(Handle, symbol, out IntPtr address))
        {
            throw new EntryPointNotFoundException($"libcanon does not export {symbol}");
        }
        return address;
    }

    private static IntPtr Load()
    {
        string? configured = CanonConfiguration.Path;
        if (!string.IsNullOrEmpty(configured))
        {
            if (TryLoadPath(configured, out IntPtr configuredHandle))
            {
                return configuredHandle;
            }
            throw new DllNotFoundException(
                $"could not load libcanon from LoadLibrary path '{configured}'");
        }

        string? environment = Environment.GetEnvironmentVariable("CANON_LIBRARY");
        if (!string.IsNullOrEmpty(environment))
        {
            if (TryLoadPath(environment, out IntPtr environmentHandle))
            {
                return environmentHandle;
            }
            throw new DllNotFoundException(
                $"could not load libcanon from CANON_LIBRARY '{environment}'");
        }

        if (NativeLibrary.TryLoad(LibraryName, typeof(CanonNative).Assembly, null, out IntPtr handle))
        {
            return handle;
        }

        foreach (string candidate in ProbePaths())
        {
            if (NativeLibrary.TryLoad(candidate, out handle))
            {
                return handle;
            }
        }

        throw new DllNotFoundException(
            "libcanon not found. Set the CANON_LIBRARY environment variable to the libcanon file "
            + "or its directory, or place the library next to the application. Searched: "
            + string.Join(", ", ProbePaths()));
    }

    private static bool TryLoadPath(string path, out IntPtr handle)
    {
        if (Directory.Exists(path))
        {
            foreach (string name in LibraryFileNames())
            {
                string file = Path.Combine(path, name);
                if (File.Exists(file) && NativeLibrary.TryLoad(file, out handle))
                {
                    return true;
                }
            }
            handle = IntPtr.Zero;
            return false;
        }
        return NativeLibrary.TryLoad(path, out handle);
    }

    private static IEnumerable<string> LibraryFileNames()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return new[] { "canon.dll", "libcanon.dll" };
        }
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            return new[] { "libcanon.dylib", "canon.dylib" };
        }
        return new[] { "libcanon.so" };
    }

    private static IEnumerable<string> ProbePaths()
    {
        var roots = new List<string> { AppContext.BaseDirectory };
        string? assemblyDirectory = Path.GetDirectoryName(typeof(CanonNative).Assembly.Location);
        if (!string.IsNullOrEmpty(assemblyDirectory) && assemblyDirectory != AppContext.BaseDirectory)
        {
            roots.Add(assemblyDirectory);
        }
        string runtimeIdentifier = RuntimeInformation.RuntimeIdentifier;
        foreach (string root in roots)
        {
            if (string.IsNullOrEmpty(root))
            {
                continue;
            }
            foreach (string name in LibraryFileNames())
            {
                yield return Path.Combine(root, name);
                yield return Path.Combine(root, "runtimes", runtimeIdentifier, "native", name);
            }
        }
    }
}
