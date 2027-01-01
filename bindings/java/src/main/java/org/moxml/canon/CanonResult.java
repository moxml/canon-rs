package org.moxml.canon;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * An owned {@code canon_result*} handle returned by a canon ABI call.
 *
 * <p>A result owns the native allocation until {@link #close()} calls
 * {@code canon_result_free}. Use it with try-with-resources (or call
 * {@link #close()}); closing twice is a no-op, and reading after close
 * throws {@link IllegalStateException}. The high-level methods on
 * {@link Canon} decode and close the handle for you; the
 * {@code *Result} methods return the handle so callers can inspect the
 * status and payload directly.
 */
@SuppressWarnings("restricted") // FFM downcalls are the binding's purpose.
public final class CanonResult implements AutoCloseable {
    private final CanonLibrary lib;
    private MemorySegment handle;

    CanonResult(CanonLibrary lib, MemorySegment handle) {
        this.lib = Objects.requireNonNull(lib, "lib");
        this.handle = Objects.requireNonNull(handle, "handle");
    }

    /** The ABI status of the call that produced this result. */
    public CanonStatus status() {
        MemorySegment current = openHandle();
        try {
            int code = (int) lib.resultStatus.invokeExact(current);
            return CanonStatus.fromCode(code);
        } catch (Throwable throwable) {
            throw CanonLibrary.rethrow(throwable);
        }
    }

    /** True when {@link #status()} is {@link CanonStatus#OK}. */
    public boolean isOk() {
        return status() == CanonStatus.OK;
    }

    /**
     * Payload length in bytes, excluding the trailing NUL byte the ABI
     * writes after the payload. On a failed result this is the length of
     * the error message.
     */
    public long length() {
        MemorySegment current = openHandle();
        try {
            return (long) lib.resultLen.invokeExact(current);
        } catch (Throwable throwable) {
            throw CanonLibrary.rethrow(throwable);
        }
    }

    /**
     * Copies the payload to a new byte array: the canonical text, JSON
     * text, digest, binary CBOR bytes, or the error message on failure.
     */
    public byte[] bytes() {
        MemorySegment current = openHandle();
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment outLen = arena.allocate(JAVA_LONG);
            outLen.set(JAVA_LONG, 0, 0L);
            MemorySegment data = (MemorySegment) lib.resultData.invokeExact(current, outLen);
            long len = outLen.get(JAVA_LONG, 0);
            if (data.equals(MemorySegment.NULL) || len == 0) {
                return new byte[0];
            }
            if (len > Integer.MAX_VALUE) {
                throw new IllegalStateException("result payload too large: " + len + " bytes");
            }
            byte[] copy = new byte[(int) len];
            MemorySegment payload = data.reinterpret(len);
            MemorySegment.copy(payload, JAVA_BYTE, 0, copy, 0, copy.length);
            return copy;
        } catch (Throwable throwable) {
            throw CanonLibrary.rethrow(throwable);
        }
    }

    /** The payload decoded as UTF-8 text. */
    public String text() {
        return new String(bytes(), StandardCharsets.UTF_8);
    }

    /**
     * Throws the typed {@link CanonException} mapped from a failed status,
     * carrying the ABI error message. Does nothing on {@link CanonStatus#OK}.
     */
    public void requireOk() {
        CanonStatus status = status();
        if (status != CanonStatus.OK) {
            throw CanonException.from(status, new String(bytes(), StandardCharsets.UTF_8));
        }
    }

    /** Releases the native handle with {@code canon_result_free}. Idempotent. */
    @Override
    public void close() {
        MemorySegment current = handle;
        if (current == null || current.equals(MemorySegment.NULL)) {
            handle = null;
            return;
        }
        handle = null;
        try {
            lib.resultFree.invokeExact(current);
        } catch (Throwable throwable) {
            throw CanonLibrary.rethrow(throwable);
        }
    }

    private MemorySegment openHandle() {
        if (handle == null || handle.equals(MemorySegment.NULL)) {
            throw new IllegalStateException("canon result handle is closed");
        }
        return handle;
    }
}
