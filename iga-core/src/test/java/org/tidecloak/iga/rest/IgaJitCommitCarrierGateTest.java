package org.tidecloak.iga.rest;

import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import org.tidecloak.iga.attestors.TideAttestor;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A SIGN_JIT_POLICY commit with no phase-1 carrier (a Tideless realm, say) is refused with a 409
 * before anything is applied, instead of the replay throwing into a 500.
 */
class IgaJitCommitCarrierGateTest {

    private static IgaChangeRequestEntity cr(String action, String carrier) {
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-1");
        cr.setActionType(action);
        cr.setStatus("PENDING");
        cr.setRequestModel(carrier);
        return cr;
    }

    @Test
    void aJitCommitWithNoCarrierIsA409AndLeavesTheCrPending() {
        for (String carrier : new String[]{null, "", "  "}) {
            IgaChangeRequestEntity cr = cr(TideAttestor.ACTION_SIGN_JIT_POLICY, carrier);
            Response r = IgaAdminResource.jitPolicyCarrierMissing(cr);
            assertNotNull(r, "carrier=" + carrier);
            assertEquals(409, r.getStatus());
            Map<?, ?> body = (Map<?, ?>) r.getEntity();
            assertEquals("NO_APPROVAL_CARRIER", body.get("error"));
            assertEquals("cr-1", body.get("changeRequestId"));
            assertTrue(body.get("message").toString().contains("no approval-model carrier"));
            assertEquals("PENDING", cr.getStatus());
            assertNull(cr.getResolvedAt());
        }
    }

    @Test
    void aJitCommitWithACarrierAndOtherActionsPassThrough() {
        assertNull(IgaAdminResource.jitPolicyCarrierMissing(cr(TideAttestor.ACTION_SIGN_JIT_POLICY, "AAAA")));
        assertNull(IgaAdminResource.jitPolicyCarrierMissing(cr("GRANT_ROLE", null)));
        assertNull(IgaAdminResource.jitPolicyCarrierMissing(cr(TideAttestor.ACTION_REGEN_ADMIN_POLICY, null)));
    }
}
