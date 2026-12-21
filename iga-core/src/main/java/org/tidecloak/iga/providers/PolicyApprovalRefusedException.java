package org.tidecloak.iga.providers;

/**
 * A policy-signature change request whose approval (phase 2) or commit was refused because the
 * approval it carries can no longer be used as it stands: the carrier does not frame the change
 * request's policy bytes, an approver's enclave returned something other than the issued carrier
 * plus a doken, the realm's admin policy changed since approval, or the plan uses keys the realm
 * does not accept.
 *
 * <p>Every check that raises this runs before anything is written, so the change request stays
 * PENDING and no approval is recorded by the refused call. The admins' way out is to deny the
 * change request and file it again. An {@link IgaConflictException}, so the REST layer reports it
 * as a 409 with {@link #getCode()} as the error code (see {@code IgaConflictExceptionMapper}).</p>
 */
public class PolicyApprovalRefusedException extends IgaConflictException {

    /** The carrier does not frame this change request's policy, or does not extend the issued one. */
    public static final String APPROVAL_CARRIER_MISMATCH = "APPROVAL_CARRIER_MISMATCH";
    /** The carrier presents an admin policy other than the realm's current one. */
    public static final String ADMIN_POLICY_CHANGED = "ADMIN_POLICY_CHANGED";
    /** The plan names a published test key and the realm does not allow test keys. */
    public static final String PUBLISHED_TEST_KEY = "PUBLISHED_TEST_KEY";

    /** What the admins should do next; the same for every code. */
    public static final String REMEDY = "Nothing was applied and the change request is still PENDING. "
            + "Deny this change request and file it again.";

    private final String code;
    private final String changeRequestId;

    public PolicyApprovalRefusedException(String code, String changeRequestId, String message) {
        super(message, null);
        this.code = code;
        this.changeRequestId = changeRequestId;
    }

    public PolicyApprovalRefusedException(String code, String changeRequestId, String message,
                                          Throwable cause) {
        this(code, changeRequestId, message);
        initCause(cause);
    }

    /** Error code for the 409 body. */
    public String getCode() {
        return code;
    }

    /** The refused change request. */
    public String getChangeRequestId() {
        return changeRequestId;
    }
}
