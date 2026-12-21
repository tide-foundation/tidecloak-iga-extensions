package org.tidecloak.iga.attestors;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.TypedQuery;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.midgard.Serialization.Tools;
import org.midgard.models.Policy.ApprovalType;
import org.midgard.models.Policy.ExecutionType;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;
import org.midgard.models.RequestExtensions.AttestationUnitSignRequest;
import org.midgard.models.RequestExtensions.PolicySignRequest;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.tidecloak.iga.entities.IgaAuthorizationEntity;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.entities.IgaRolePolicyEntity;
import org.tidecloak.iga.providers.GovernedReleasePlan;
import org.tidecloak.iga.providers.IgaConflictException;
import org.tidecloak.iga.providers.PolicyApprovalRefusedException;
import org.tidecloak.iga.providers.ReleasePlanFixtures;
import org.tidecloak.iga.rest.IgaConflictExceptionMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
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
 * A policy-signature change request is approved and committed only over the exact policy bytes it
 * carries, and governed-release names are single-use and equal to the plan's PlanId.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class TideAttestorGovernedReleaseBindingTest {

    private static final String REALM_ID = "realm-uuid-releases";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Mock KeycloakSession session;
    @Mock RealmModel realm;
    @Mock JpaConnectionProvider jpa;
    @Mock EntityManager em;
    @Mock UserModel admin;

    private TideAttestor attestor;

    @BeforeEach
    void setUp() {
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn("tide-releases");
        when(admin.getId()).thenReturn("admin-id");
        when(admin.getUsername()).thenReturn("alice");
        stubNoPendingCr();
        stubNoApprovals();
        stubCommittedRow(null);
        stubApprovedCrCount(0L);
        attestor = new TideAttestor(session);
    }

    // ---- stubs ------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private void stubNoPendingCr() {
        TypedQuery<IgaChangeRequestEntity> q = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaChangeRequestEntity.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        when(q.getResultList()).thenReturn(Collections.emptyList());
    }

    @SuppressWarnings("unchecked")
    private void stubNoApprovals() {
        TypedQuery<IgaAuthorizationEntity> q = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaAuthorizationEntity.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        when(q.getResultList()).thenReturn(Collections.emptyList());
    }

    @SuppressWarnings("unchecked")
    private void stubCommittedRow(IgaRolePolicyEntity row) {
        TypedQuery<IgaRolePolicyEntity> q = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaRolePolicyEntity.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        if (row == null) when(q.getSingleResult()).thenThrow(new NoResultException());
        else when(q.getSingleResult()).thenReturn(row);
    }

    @SuppressWarnings("unchecked")
    private void stubApprovedCrCount(long n) {
        TypedQuery<Long> q = mock(TypedQuery.class);
        when(em.createQuery(anyString(), eq(Long.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        when(q.getSingleResult()).thenReturn(n);
    }

    // ---- fixtures ---------------------------------------------------------------------------

    private static byte[] carrierBytes(byte[] policy, String contractSource, boolean revokeFlag) {
        PolicySignRequest req = new PolicySignRequest(policy, "Policy:1");
        if (contractSource != null) {
            req.AddContractToUpload(PolicySignRequest.ContractType.forseti,
                    Tools.CreateTideMemory(new byte[0],
                            Tools.CreateTideMemory(contractSource.getBytes(StandardCharsets.UTF_8))));
        }
        if (revokeFlag) req.SetRevokeAuthorizingPolicyOnSign();
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + 3600);
        req.SetPolicy("admin-policy-bytes".getBytes(StandardCharsets.UTF_8));
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new IllegalStateException("could not build the test carrier", e);
        }
        return req.Encode();
    }

    private static String carrier(byte[] policy) {
        return Base64.getEncoder().encodeToString(carrierBytes(policy, null, false));
    }

    private static IgaChangeRequestEntity jitCr(String name, byte[] rowsPolicy, String storedCarrier)
            throws Exception {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put(TideAttestor.ROW_JIT_POLICY_NAME, name);
        row.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, Base64.getEncoder().encodeToString(rowsPolicy));
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-plan");
        cr.setRealmId(REALM_ID);
        cr.setStatus("PENDING");
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId(TideAttestor.jitPolicyEntityId(name));
        cr.setRowsJson(MAPPER.writeValueAsString(List.of(row)));
        cr.setRequestModel(storedCarrier);
        return cr;
    }

    private static String orkContractId(String source) throws Exception {
        return HexFormat.of().withUpperCase().formatHex(
                MessageDigest.getInstance("SHA-512").digest(source.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] policyNamingContract(String contractId) {
        return new Policy(contractId, new String[]{"BasicCustom<ReleaseStep>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC,
                new PolicyParameters(), ReleasePlanFixtures.NOT_AFTER).ToBytes();
    }

    // ---- the carrier must frame exactly the stored policy ------------------------------------

    @Test
    void aCarrierFramingTheStoredPolicyBinds() {
        byte[] policy = ReleasePlanFixtures.planBytes(PLAN_ID);
        assertDoesNotThrow(() -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy, null, false), policy, "cr", "test"));
    }

    @Test
    void aCarrierFramingADifferentPolicyIsRefused() {
        byte[] stored = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] other = ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of("TargetEnv", "production"));
        RuntimeException e = assertThrows(RuntimeException.class, () -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(other, null, false), stored, "cr", "test"));
        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
    }

    @Test
    void aCarrierWithARevokeFlagIsRefused() {
        byte[] policy = ReleasePlanFixtures.planBytes(PLAN_ID);
        assertThrows(RuntimeException.class, () -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy, null, true), policy, "cr", "test"));
    }

    @Test
    void aCarrierUploadingTheNamedContractBinds() throws Exception {
        String source = "public class Contract { }";
        byte[] policy = policyNamingContract(orkContractId(source));
        assertDoesNotThrow(() -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy, source, false), policy, "cr", "test"));
    }

    @Test
    void aCarrierUploadingAnotherContractIsRefused() throws Exception {
        byte[] policy = policyNamingContract(orkContractId("public class Contract { }"));
        RuntimeException e = assertThrows(RuntimeException.class, () -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy, "public class Contract { /* other */ }", false), policy, "cr", "test"));
        assertTrue(e.getMessage().contains("contract"), e.getMessage());
    }

    @Test
    void aNonPolicySignCarrierIsRefused() {
        AttestationUnitSignRequest req = new AttestationUnitSignRequest("Policy:1");
        req.SetUnits(new byte[][]{"unit".getBytes(StandardCharsets.UTF_8)});
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        byte[] policy = ReleasePlanFixtures.planBytes(PLAN_ID);
        assertThrows(RuntimeException.class,
                () -> TideAttestor.requireCarrierBindsPolicy(req.Encode(), policy, "cr", "test"));
    }

    // ---- phase-2 approval --------------------------------------------------------------------

    @Test
    void phase2IsRefusedWhenTheStoredRowWasTamperedWith() throws Exception {
        // Phase 1 issued a carrier over plan A; the rows were then edited to plan B. An approval
        // of A must not be recorded against a change request that now commits B.
        byte[] planA = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] planB = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of("TargetEnv", "production"));
        String issued = carrier(planA);
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.name(PLAN_ID), planB, issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, issued, admin));

        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("cr-plan", e.getChangeRequestId());
        assertEquals(issued, cr.getRequestModel(), "the stored carrier is untouched");
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).persist(any());
        assertRefusal409(e, PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    /** What the client sees: a 409 with the code, the CR id and the deny-and-refile guidance. */
    static void assertRefusal409(PolicyApprovalRefusedException e, String code) {
        jakarta.ws.rs.core.Response r = IgaConflictExceptionMapper.approvalRefused(e);
        assertEquals(409, r.getStatus());
        Map<?, ?> body = (Map<?, ?>) r.getEntity();
        assertEquals(code, body.get("error"));
        assertEquals(e.getChangeRequestId(), body.get("changeRequestId"));
        assertEquals(e.getMessage(), body.get("message"));
        assertTrue(body.get("remedy").toString().contains("Deny this change request and file it again"),
                body.toString());
        assertTrue(body.get("remedy").toString().contains("still PENDING"), body.toString());
        // The generic mapper, for any path that lets the exception through, gives the same body.
        assertEquals(body, new IgaConflictExceptionMapper().toResponse(e).getEntity());
    }

    @Test
    void phase2IsRefusedWhenTheReturnedModelFramesAnotherPolicy() throws Exception {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] other = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of("TargetEnv", "production"));
        String issued = carrier(plan);
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.name(PLAN_ID), plan, issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, carrier(other), admin));
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals(issued, cr.getRequestModel());
        verify(em, never()).persist(any());
    }

    @Test
    void phase2IsRefusedWhenTheDraftDiffersFromTheIssuedCarrier() throws Exception {
        // Both carriers frame the same policy, but the returned one drops the contract upload the
        // issued one carried: not the bytes the change request issued.
        String source = "public class Contract { }";
        byte[] plan = policyNamingContract(orkContractId(source));
        String issued = Base64.getEncoder().encodeToString(carrierBytes(plan, source, false));
        IgaChangeRequestEntity cr = jitCr("jit:grant", plan, issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, carrier(plan), admin));
        assertTrue(e.getMessage().contains("same Draft"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals(issued, cr.getRequestModel());
    }

    // ---- commit ------------------------------------------------------------------------------

    private void stubVendorKey() {
        ComponentModel vendorKey = new ComponentModel();
        vendorKey.setProviderId(TideAttestor.TIDE_VENDOR_KEY_PROVIDER_ID);
        vendorKey.setConfig(new MultivaluedHashMap<>());
        when(realm.getComponentsStream()).thenAnswer(inv -> Stream.of(vendorKey));
    }

    @Test
    void commitIsRefusedWhenTheStoredRowWasTamperedWith() throws Exception {
        stubVendorKey();
        byte[] planA = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] planB = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of("TargetEnv", "production"));
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.name(PLAN_ID), planB, carrier(planA));

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));

        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("PENDING", cr.getStatus());
        assertEquals(null, cr.getResolvedAt());
        verify(em, never()).persist(any());
        verify(em, never()).merge(any());
        assertRefusal409(e, PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    // ---- published test keys -------------------------------------------------------------------

    private static final String PUBLISHED_AGENT_KEY = "2gFi45x0sNwlwEr_tXpQyxNEZvcLeVzqrwEuPUt_UvQ";

    private static byte[] planWithTestKey() {
        return ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_AGENT_KEY, PUBLISHED_AGENT_KEY));
    }

    @Test
    void aPlanUsingAPublishedTestKeyIsRefusedAtRequestTime() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID),
                        planWithTestKey(), "alice"));
        assertTrue(e.getMessage().contains("AgentPublicKey is the published test key 'agent'"), e.getMessage());
        assertTrue(e.getMessage().contains(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS + "=true"), e.getMessage());
        verify(em, never()).persist(any());
    }

    @Test
    void aRealmThatAllowsTestKeysAcceptsThePlan() {
        when(realm.getAttribute(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS)).thenReturn("true");
        IgaChangeRequestEntity cr = attestor.requestJitPolicySignature(session, realm,
                ReleasePlanFixtures.name(PLAN_ID), planWithTestKey(), "alice");
        assertEquals(TideAttestor.ACTION_SIGN_JIT_POLICY, cr.getActionType());
    }

    @Test
    void anAttributeOtherThanTrueStillRefuses() {
        when(realm.getAttribute(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS)).thenReturn("yes");
        assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID),
                        planWithTestKey(), "alice"));
    }

    @Test
    void ordinaryPoliciesAreNotCheckedForTestKeys() {
        // The test-key rule is a governed-release rule; a non-plan policy is never refused by it.
        PolicyParameters p = new PolicyParameters();
        p.put("AgentPublicKey", PUBLISHED_AGENT_KEY);
        byte[] grant = new Policy("contract-1", new String[]{"BasicCustom<AgentGrant>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC, p,
                (System.currentTimeMillis() / 1000L) + 3600).ToBytes();
        assertEquals(null, TideAttestor.publishedTestKeyRefusal(realm, "agent-grant-a", grant));
    }

    @Test
    void commitIsRefusedWhenTheRealmNoLongerAllowsTestKeys() throws Exception {
        // Filed while the realm allowed test keys; the attribute has since been removed.
        stubVendorKey();
        byte[] plan = planWithTestKey();
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.name(PLAN_ID), plan, carrier(plan));

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));
        assertEquals(PolicyApprovalRefusedException.PUBLISHED_TEST_KEY, e.getCode());
        assertNotNull(e.getMessage());
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).persist(any());
        verify(em, never()).merge(any());
        assertRefusal409(e, PolicyApprovalRefusedException.PUBLISHED_TEST_KEY);
    }

    @Test
    void commitIsRefusedWhenTheNameWasUsedMeanwhile() throws Exception {
        stubVendorKey();
        stubCommittedRow(new IgaRolePolicyEntity());
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        IgaChangeRequestEntity cr = jitCr(ReleasePlanFixtures.name(PLAN_ID), plan, carrier(plan));

        org.tidecloak.iga.providers.GovernedReleaseNameUsedException e = assertThrows(
                org.tidecloak.iga.providers.GovernedReleaseNameUsedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));
        assertEquals("PENDING", cr.getStatus());

        // What the client sees on the commit path: the name-used refusal, not a pending-CR
        // conflict naming change request "null".
        jakarta.ws.rs.core.Response r = org.tidecloak.iga.rest.IgaConflictExceptionMapper.nameUsed(e);
        assertEquals(409, r.getStatus());
        Map<?, ?> body = (Map<?, ?>) r.getEntity();
        assertEquals("GOVERNED_RELEASE_NAME_USED", body.get("error"));
        assertEquals(ReleasePlanFixtures.name(PLAN_ID), body.get("policyName"));
        assertTrue(body.get("message").toString().contains("single-use"), body.toString());
        // The generic mapper, for any path that lets it through, gives the same body.
        assertEquals(body, new org.tidecloak.iga.rest.IgaConflictExceptionMapper().toResponse(e).getEntity());
        assertTrue(!body.toString().contains("PENDING_CHANGE_REQUEST_CONFLICT"));
    }

    // ---- names ---------------------------------------------------------------------------------

    @Test
    void aPlanFiledUnderAnotherPlansNameIsRefused() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(OTHER_PLAN_ID),
                        ReleasePlanFixtures.planBytes(PLAN_ID), "alice"));
        assertTrue(e.getMessage().contains(ReleasePlanFixtures.name(PLAN_ID)), e.getMessage());
        verify(em, never()).persist(any());
    }

    @Test
    void aCommittedNameCannotBeReused() {
        stubCommittedRow(new IgaRolePolicyEntity());
        IgaConflictException e = assertThrows(
                org.tidecloak.iga.providers.GovernedReleaseNameUsedException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID),
                        ReleasePlanFixtures.planBytes(PLAN_ID), "alice"));
        assertTrue(e.getMessage().contains("single-use"), e.getMessage());
        verify(em, never()).persist(any());
    }

    @Test
    void aNameStaysUsedAfterItsRowIsDeletedOrPurged() {
        // No row any more (deleted, or purged at expiry), but an approved change request for the
        // name exists: still refused.
        stubApprovedCrCount(1L);
        assertThrows(IgaConflictException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID),
                        ReleasePlanFixtures.planBytes(PLAN_ID), "alice"));
        verify(em, never()).persist(any());
    }

    @Test
    void aFreshPlanNameIsAccepted() {
        IgaChangeRequestEntity cr = attestor.requestJitPolicySignature(session, realm,
                ReleasePlanFixtures.name(PLAN_ID), ReleasePlanFixtures.planBytes(PLAN_ID), "alice");
        assertEquals(TideAttestor.ACTION_SIGN_JIT_POLICY, cr.getActionType());
    }

    @Test
    void ordinaryNamesMayStillBeReused() {
        // An agent grant renewed weekly under the same name: the single-use rule must not reach it.
        stubCommittedRow(new IgaRolePolicyEntity());
        stubApprovedCrCount(3L);
        PolicyParameters p = new PolicyParameters();
        p.put("Grant", "case:read");
        byte[] grant = new Policy("contract-1", new String[]{"BasicCustom<AgentGrant>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC, p,
                (System.currentTimeMillis() / 1000L) + 3600).ToBytes();
        assertDoesNotThrow(() -> attestor.requestJitPolicySignature(session, realm, "agent-grant-a", grant, "alice"));
    }
}
