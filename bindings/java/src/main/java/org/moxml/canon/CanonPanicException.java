package org.moxml.canon;

/** The ABI reported {@code CANON_ERROR_PANIC} (status 5): an internal panic caught at the boundary. */
public final class CanonPanicException extends CanonException {
    private static final long serialVersionUID = 1L;

    public CanonPanicException(String message) {
        super(CanonStatus.PANIC, message);
    }
}
