package org.moxml.canon;

/** The ABI reported {@code CANON_ERROR_INVALID_ARGUMENT} (status 1). */
public final class CanonInvalidArgumentException extends CanonException {
    private static final long serialVersionUID = 1L;

    public CanonInvalidArgumentException(String message) {
        super(CanonStatus.INVALID_ARGUMENT, message);
    }
}
