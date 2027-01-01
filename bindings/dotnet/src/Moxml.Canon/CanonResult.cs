using System;
using System.Text;

namespace Moxml.Canon;

/// <summary>
/// An owned <c>canon_result*</c> handle returned by a canon ABI call.
/// </summary>
/// <remarks>
/// A result owns the native allocation until <see cref="Dispose"/> calls
/// <c>canon_result_free</c>. Use it with <c>using</c>; disposing twice is a
/// no-op, and reading after dispose throws <see cref="ObjectDisposedException"/>.
/// A finalizer releases a handle whose owner forgot to dispose it. The
/// high-level methods on <see cref="Canon"/> decode and dispose the handle
/// for you; the <c>Open*</c> methods return the handle so callers can
/// inspect the status and payload directly.
/// </remarks>
public sealed unsafe class CanonResult : IDisposable
{
    private IntPtr _handle;
    private int _disposed;

    internal CanonResult(IntPtr handle)
    {
        _handle = handle;
    }

    /// <summary>The ABI status of the call that produced this result.</summary>
    public CanonStatus Status
    {
        get
        {
            IntPtr handle = OpenHandle();
            int code = CanonNative.ResultStatus(handle);
            return CanonStatusExtensions.FromCode(code);
        }
    }

    /// <summary>True when <see cref="Status"/> is <see cref="CanonStatus.Ok"/>.</summary>
    public bool IsOk => Status == CanonStatus.Ok;

    /// <summary>
    /// Payload length in bytes, excluding the trailing NUL byte the ABI
    /// writes after the payload. On a failed result this is the length of
    /// the error message.
    /// </summary>
    public ulong Length
    {
        get
        {
            IntPtr handle = OpenHandle();
            return (ulong)CanonNative.ResultLen(handle);
        }
    }

    /// <summary>
    /// Copies the payload to a new byte array: the canonical text, JSON
    /// text, digest, binary CBOR bytes, or the error message on failure.
    /// </summary>
    public byte[] Bytes()
    {
        IntPtr handle = OpenHandle();
        nuint length = 0;
        byte* data = CanonNative.ResultData(handle, &length);
        if (data == null || length == 0)
        {
            return Array.Empty<byte>();
        }
        if (length > int.MaxValue)
        {
            throw new InvalidOperationException($"result payload too large: {length} bytes");
        }
        byte[] copy = new byte[(int)length];
        new ReadOnlySpan<byte>(data, copy.Length).CopyTo(copy);
        return copy;
    }

    /// <summary>The payload decoded as UTF-8 text.</summary>
    public string Text() => Encoding.UTF8.GetString(Bytes());

    /// <summary>
    /// Throws the typed <see cref="CanonException"/> mapped from a failed
    /// status, carrying the ABI error message. Does nothing on
    /// <see cref="CanonStatus.Ok"/>.
    /// </summary>
    public void RequireOk()
    {
        CanonStatus status = Status;
        if (status != CanonStatus.Ok)
        {
            throw CanonException.From(status, Text());
        }
    }

    /// <summary>Releases the native handle with <c>canon_result_free</c>. Idempotent.</summary>
    public void Dispose()
    {
        Release();
        GC.SuppressFinalize(this);
    }

    /// <summary>Releases the native handle.</summary>
    ~CanonResult()
    {
        Release();
    }

    private void Release()
    {
        if (System.Threading.Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            IntPtr handle = System.Threading.Interlocked.Exchange(ref _handle, IntPtr.Zero);
            CanonNative.ResultFree(handle);
        }
    }

    private IntPtr OpenHandle()
    {
        if (System.Threading.Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(nameof(CanonResult));
        }
        return _handle;
    }
}
