package org.moxml.canon;

/** The ABI reported {@code CANON_ERROR_PARSE} (status 3). */
public final class CanonParseException extends CanonException {
    private static final long serialVersionUID = 1L;

    public CanonParseException(String message) {
        super(CanonStatus.PARSE, message);
    }
}
