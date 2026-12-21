package org.tidecloak.iga.providers;

/**
 * Thrown when a PENDING change request already exists for an entity.
 * The REST layer maps this to HTTP 409.
 */
public class IgaConflictException extends RuntimeException {

    private final String existingChangeRequestId;

    public IgaConflictException(String existingChangeRequestId) {
        super("A pending IGA change request already exists: " + existingChangeRequestId);
        this.existingChangeRequestId = existingChangeRequestId;
    }

    /**
     * A conflict with its own message, for refusals that are not about a pending change request
     * (e.g. a single-use name that has already been used). {@code existingChangeRequestId} may be
     * null.
     */
    public IgaConflictException(String message, String existingChangeRequestId) {
        super(message);
        this.existingChangeRequestId = existingChangeRequestId;
    }

    public String getExistingChangeRequestId() {
        return existingChangeRequestId;
    }
}
