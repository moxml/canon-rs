package org.moxml.canon;

/**
 * Status code of a canon ABI call; mirrors {@code canon_status} in
 * {@code canon.h}.
 */
public enum CanonStatus {
    /** Success. */
    OK(0),
    /** NULL required pointer, bad length/target or non-UTF-8 input. */
    INVALID_ARGUMENT(1),
    /** Unsupported format, profile, patch format or merge format. */
    UNSUPPORTED(2),
    /** Malformed document, or a canonicalization/parser refusal. */
    PARSE(3),
    /** A patch operation failed, or the document cannot be expressed as the requested patch. */
    PATCH(4),
    /** Internal panic caught at the ABI boundary. */
    PANIC(5),
    /** A status code this binding does not recognize. */
    UNKNOWN(-1);

    private final int code;

    CanonStatus(int code) {
        this.code = code;
    }

    /** The numeric {@code canon_status} value. */
    public int code() {
        return code;
    }

    static CanonStatus fromCode(int code) {
        for (CanonStatus status : values()) {
            if (status != UNKNOWN && status.code == code) {
                return status;
            }
        }
        return UNKNOWN;
    }
}
