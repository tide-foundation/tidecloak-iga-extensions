package org.tidecloak.iga.rest;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.mockito.Answers;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.tidecloak.iga.attestors.TideAttestor;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.providers.GovernedReleasePlan;
import org.tidecloak.iga.providers.PolicySummary;
import org.tidecloak.iga.providers.ReleasePlanFixtures;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.OTHER_PLAN_ID;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/**
 * The REST surface of a SIGN_JIT_POLICY change request: its rows cannot be edited in place, and
 * every read (list and single) carries the POLICY_SUMMARY computed from the rows' policy bytes,
 * never a stored one.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@SuppressWarnings("unchecked")
class IgaJitPolicyChangeRequestRestTest {

    private static final String REALM_ID = "realm-releases";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Mock KeycloakSession session;
    @Mock RealmModel realm;
    @Mock(answer = Answers.RETURNS_DEEP_STUBS) AdminPermissionEvaluator auth;
    @Mock JpaConnectionProvider jpa;
    @Mock EntityManager em;

    private IgaAdminResource resource;

    @BeforeEach
    void setUp() {
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn("tide-releases");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);

        TypedQuery<Long> count = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(Long.class))).thenReturn(count);
        when(count.setParameter(anyString(), any())).thenReturn(count);
        when(count.getSingleResult()).thenReturn(0L);

        resource = new IgaAdminResource(session, realm, auth);
    }

    private static IgaChangeRequestEntity jitCr(byte[] policy, Object storedSummary) throws Exception {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put(TideAttestor.ROW_JIT_POLICY_NAME, ReleasePlanFixtures.name(PLAN_ID));
        row.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, Base64.getEncoder().encodeToString(policy));
        if (storedSummary != null) row.put(PolicySummary.ROW_KEY, storedSummary);
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-plan");
        cr.setRealmId(REALM_ID);
        cr.setStatus("PENDING");
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId("jit-entity-id");
        cr.setRowsJson(MAPPER.writeValueAsString(List.of(row)));
        return cr;
    }

    private void stubList(IgaChangeRequestEntity cr) {
        // The PENDING named query is built first whatever the status; APPROVED then uses JPQL.
        TypedQuery<IgaChangeRequestEntity> pending = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaChangeRequestEntity.class))).thenReturn(pending);
        when(pending.setParameter(anyString(), any())).thenReturn(pending);
        when(pending.getResultList()).thenReturn(List.of(cr));
        TypedQuery<IgaChangeRequestEntity> byStatus = mock(TypedQuery.class);
        when(em.createQuery(anyString(), eq(IgaChangeRequestEntity.class))).thenReturn(byStatus);
        when(byStatus.setParameter(anyString(), any())).thenReturn(byStatus);
        when(byStatus.getResultList()).thenReturn(List.of(cr));
    }

    private static Map<String, Object> summaryOf(IgaChangeRequestRepresentation rep) {
        assertNotNull(rep.getRows());
        Object s = rep.getRows().get(0).get(PolicySummary.ROW_KEY);
        assertNotNull(s, "the representation carries no " + PolicySummary.ROW_KEY);
        return (Map<String, Object>) s;
    }

    // ---- PUT change-requests/{id} --------------------------------------------------------------

    @Test
    void theRowsOfAPolicySignatureRequestCannotBeEdited() throws Exception {
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.planBytes(PLAN_ID), null);
        String rowsBefore = cr.getRowsJson();
        when(em.find(IgaChangeRequestEntity.class, "cr-plan")).thenReturn(cr);

        Map<String, Object> swapped = new LinkedHashMap<>();
        swapped.put(TideAttestor.ROW_JIT_POLICY_NAME, ReleasePlanFixtures.name(PLAN_ID));
        swapped.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, Base64.getEncoder().encodeToString(
                ReleasePlanFixtures.planBytes(PLAN_ID, Map.of(GovernedReleasePlan.P_TARGET_ENV, "production"))));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", List.of(swapped));

        Response r = resource.updateChangeRequest("cr-plan", body);

        assertEquals(409, r.getStatus());
        Map<?, ?> entity = (Map<?, ?>) r.getEntity();
        assertEquals("POLICY_ROWS_IMMUTABLE", entity.get("error"));
        assertTrue(entity.get("message").toString().contains("deny it and file a new one"), entity.toString());
        assertEquals(rowsBefore, cr.getRowsJson(), "the stored rows are untouched");
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).merge(any());
        verify(em, never()).persist(any());
    }

    // ---- GET change-requests (list) and change-requests/{id} -----------------------------------

    @Test
    void theListCarriesTheComputedSummaryNotAStoredOne() throws Exception {
        Map<String, Object> forged = new LinkedHashMap<>();
        forged.put("kind", GovernedReleasePlan.PLAN_KIND);
        forged.put("policySha256", "00".repeat(32));
        forged.put("release", Map.of("planId", OTHER_PLAN_ID, "targetEnv", "nowhere"));
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        stubList(jitCr(plan, forged));

        List<IgaChangeRequestRepresentation> list = resource.listChangeRequests("APPROVED");

        assertEquals(1, list.size());
        Map<String, Object> s = summaryOf(list.get(0));
        assertEquals(GovernedReleasePlan.PLAN_KIND, s.get("kind"));
        assertNull(s.get("error"), String.valueOf(s.get("error")));
        Map<String, Object> release = (Map<String, Object>) s.get("release");
        assertEquals(PLAN_ID, release.get("planId"));
        assertEquals("staging", release.get("targetEnv"));
        assertNotEquals("00".repeat(32), s.get("policySha256"));
        assertEquals(PolicySummary.of(plan, ReleasePlanFixtures.name(PLAN_ID), null, 0L).get("policySha256"),
                s.get("policySha256"));
    }

    @Test
    void theSingleReadCarriesTheSummaryToo() throws Exception {
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.planBytes(PLAN_ID), null);
        when(em.find(IgaChangeRequestEntity.class, "cr-plan")).thenReturn(cr);

        Response r = resource.getChangeRequest("cr-plan");

        assertEquals(200, r.getStatus());
        Map<String, Object> s = summaryOf((IgaChangeRequestRepresentation) r.getEntity());
        assertEquals(PLAN_ID, ((Map<String, Object>) s.get("release")).get("planId"));
    }

    @Test
    void theSummaryFollowsTheRealmsTestKeyAttribute() throws Exception {
        byte[] withTestKey = ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_AGENT_KEY, "2gFi45x0sNwlwEr_tXpQyxNEZvcLeVzqrwEuPUt_UvQ"));
        stubList(jitCr(withTestKey, null));

        Map<String, Object> refused = summaryOf(resource.listChangeRequests("APPROVED").get(0));
        assertNotNull(refused.get("error"), "test keys are a plan error by default");
        assertTrue(refused.get("error").toString().contains("published test key 'agent'"),
                refused.get("error").toString());

        when(realm.getAttribute(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS)).thenReturn("true");
        Map<String, Object> allowed = summaryOf(resource.listChangeRequests("APPROVED").get(0));
        assertNull(allowed.get("error"), String.valueOf(allowed.get("error")));
        assertTrue(((List<String>) allowed.get("warnings")).stream()
                        .anyMatch(w -> w.contains("published test key 'agent'")),
                String.valueOf(allowed.get("warnings")));
    }
}
