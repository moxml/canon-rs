package org.moxml.canon;

/** The ABI reported {@code CANON_ERROR_PATCH} (status 4). */
public final class CanonPatchException extends CanonException {
    private static final long serialVersionUID = 1L;

    public CanonPatchException(String message) {
        super(CanonStatus.PATCH, message);
    }
}
