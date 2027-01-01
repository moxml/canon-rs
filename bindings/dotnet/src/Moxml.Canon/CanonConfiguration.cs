namespace Moxml.Canon;

/// <summary>
/// Holds the optional explicit library path set by <see cref="Canon.LoadLibrary(string)"/>
/// before the first ABI call. Kept separate from <see cref="CanonNative"/> so
/// configuring a path does not trigger library loading.
/// </summary>
internal static class CanonConfiguration
{
    private static readonly object Sync = new();
    private static string? _path;
    private static bool _loaded;

    internal static void SetPath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        lock (Sync)
        {
            if (_loaded)
            {
                throw new InvalidOperationException(
                    "libcanon is already loaded; LoadLibrary must be called before first use");
            }
            _path = path;
        }
    }

    internal static string? Path
    {
        get
        {
            lock (Sync)
            {
                return _path;
            }
        }
    }

    internal static void MarkLoaded()
    {
        lock (Sync)
        {
            _loaded = true;
        }
    }
}
