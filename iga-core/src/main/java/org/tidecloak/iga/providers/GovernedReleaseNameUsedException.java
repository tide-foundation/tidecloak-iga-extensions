package org.tidecloak.iga.providers;

/**
 * A {@code governed-release:<PlanId>} name that has already been used: a row with that name is
 * stored, or a change request for it was approved once. Plan names are single-use.
 *
 * <p>An {@link IgaConflictException} so every path that already turns a conflict into a 409 still
 * does, but with no conflicting change request: the REST layer reports it as
 * {@code GOVERNED_RELEASE_NAME_USED} with this message, never as a pending-change-request
 * conflict.</p>
 */
public class GovernedReleaseNameUsedException extends IgaConflictException {

    /** Error code in the 409 body. */
    public static final String ERROR = "GOVERNED_RELEASE_NAME_USED";

    private final String policyName;

    public GovernedReleaseNameUsedException(String policyName, String message) {
        super(message, null);
        this.policyName = policyName;
    }

    public String getPolicyName() {
        return policyName;
    }
}
