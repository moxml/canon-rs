package org.moxml.canon;

/**
 * Base exception for failures reported by the canon C ABI. The ABI status
 * is available from {@link #status()}; concrete subclasses map each
 * {@link CanonStatus} error code.
 */
public class CanonException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final CanonStatus status;

    public CanonException(CanonStatus status, String message) {
        super(message);
        this.status = status;
    }

    /** The ABI status code that produced this exception. */
    public CanonStatus status() {
        return status;
    }

    static CanonException from(CanonStatus status, String message) {
        String text = message == null || message.isEmpty()
                ? "canon: " + status
                : message;
        return switch (status) {
            case INVALID_ARGUMENT -> new CanonInvalidArgumentException(text);
            case UNSUPPORTED -> new CanonUnsupportedException(text);
            case PARSE -> new CanonParseException(text);
            case PATCH -> new CanonPatchException(text);
            case PANIC -> new CanonPanicException(text);
            default -> new CanonException(status, text);
        };
    }
}
