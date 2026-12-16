package org.tidecloak.iga.rest;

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
import org.tidecloak.iga.entities.IgaRolePolicyEntity;
import org.tidecloak.iga.providers.ReleasePlanFixtures;

import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/**
 * POST role-policies stores whatever signature it is handed, from a single manage-realm admin.
 * A governed-release plan row must only ever come from the quorum-signed SIGN_JIT_POLICY commit,
 * so this endpoint refuses both governed-release names and any policy declaring a PlanKind.
 * Otherwise one admin could install an unapproved plan, and (plan names being single-use) burn
 * the name so the real plan can never be filed.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class IgaGovernedReleaseUpsertRefusalTest {

    @Mock KeycloakSession session;
    @Mock RealmModel realm;
    @Mock(answer = Answers.RETURNS_DEEP_STUBS) AdminPermissionEvaluator auth;
    @Mock JpaConnectionProvider jpa;
    @Mock EntityManager em;

    private IgaAdminResource resource;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        when(realm.getId()).thenReturn("realm-releases");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        TypedQuery<IgaRolePolicyEntity> q = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaRolePolicyEntity.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        when(q.getSingleResult()).thenThrow(new jakarta.persistence.NoResultException());
        resource = new IgaAdminResource(session, realm, auth);
    }

    private Response upsert(String name, byte[] policy) {
        IgaRolePolicyRepresentation rep = new IgaRolePolicyRepresentation();
        rep.setName(name);
        rep.setPolicy(Base64.getEncoder().encodeToString(policy));
        rep.setPolicySig("ANY-SIGNATURE-AT-ALL");
        return resource.upsertRolePolicy(rep);
    }

    private void assertRefusedWithoutWrite(Response resp) {
        assertEquals(403, resp.getStatus());
        assertEquals("GOVERNED_RELEASE_DIRECT_WRITE", ((Map<?, ?>) resp.getEntity()).get("error"));
        verify(em, never()).persist(any());
        verify(em, never()).merge(any());
    }

    @Test
    void aWellFormedPlanUnderItsOwnNameIsRefused() {
        // Exactly what QA stored with a 200 before this fix.
        assertRefusedWithoutWrite(upsert(ReleasePlanFixtures.name(PLAN_ID),
                ReleasePlanFixtures.planBytes(PLAN_ID)));
        verify(auth, atLeastOnce()).realm(); // still role-gated first
    }

    @Test
    void aGovernedReleaseNameIsRefusedWhateverThePolicy() {
        assertRefusedWithoutWrite(upsert(ReleasePlanFixtures.name(PLAN_ID), new byte[]{1, 2, 3}));
    }

    @Test
    void caseAndWhitespaceVariantsOfTheNameAreRefused() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        assertRefusedWithoutWrite(upsert("GOVERNED-RELEASE:" + PLAN_ID, plan));
        assertRefusedWithoutWrite(upsert("  governed-release:" + PLAN_ID, plan));
        assertRefusedWithoutWrite(upsert("Governed-Release:" + PLAN_ID + "\t", plan));
    }

    @Test
    void aPlanUnderAnOrdinaryNameIsRefused() {
        assertRefusedWithoutWrite(upsert("innocent-looking", ReleasePlanFixtures.planBytes(PLAN_ID)));
    }

    @Test
    void aPlanHidingItsPlanKindBehindAnUnknownTypeIsRefused() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        java.util.List<byte[]> entries = new java.util.ArrayList<>();
        entries.add(ReleasePlanFixtures.paramEntry("Aaa", "xyz", new byte[]{1}));
        entries.addAll(ReleasePlanFixtures.paramEntries(plan));
        assertRefusedWithoutWrite(upsert("innocent-looking", ReleasePlanFixtures.withParamEntries(plan, entries)));
    }

    @Test
    void ordinaryPoliciesAreStillStored() {
        org.midgard.models.Policy.PolicyParameters p = new org.midgard.models.Policy.PolicyParameters();
        p.put("resource", "myclient");
        byte[] ordinary = new org.midgard.models.Policy.Policy("contract-1", new String[]{"m:1"}, "vuid-abc",
                org.midgard.models.Policy.ApprovalType.EXPLICIT, org.midgard.models.Policy.ExecutionType.PUBLIC,
                p, (Long) null).ToBytes();
        Response resp = upsert("custom-policy", ordinary);
        assertEquals(200, resp.getStatus());
        verify(em).persist(any(IgaRolePolicyEntity.class));
    }
}
