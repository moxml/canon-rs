package org.moxml.canon;

/** The ABI reported {@code CANON_ERROR_UNSUPPORTED} (status 2). */
public final class CanonUnsupportedException extends CanonException {
    private static final long serialVersionUID = 1L;

    public CanonUnsupportedException(String message) {
        super(CanonStatus.UNSUPPORTED, message);
    }
}
