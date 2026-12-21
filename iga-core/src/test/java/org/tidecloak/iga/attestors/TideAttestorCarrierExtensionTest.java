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
import org.tidecloak.iga.providers.PolicyApprovalRefusedException;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A policy-signature change request is approved and committed only over the exact policy bytes it
 * carries. The carrier must frame exactly the change request's policy; a carrier handed back by an
 * approver's enclave may only ADD a doken and its signature (every other fixed segment, the
 * authorizing admin policy (segment 9) included, must be the one issued, and no stored doken may
 * disappear). Phase 1 hands out the issued carrier again instead of replacing it, and commit
 * requires the carrier to present the realm's current admin policy.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class TideAttestorCarrierExtensionTest {

    private static final String REALM_ID = "realm-jit";
    private static final String POLICY_NAME = "agent-grant-a";
    private static final long POLICY_EXPIRY = 1_900_021_600L;
    private static final byte[] M0 = "admin-policy-bytes".getBytes(StandardCharsets.UTF_8);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Mock KeycloakSession session;
    @Mock RealmModel realm;
    @Mock JpaConnectionProvider jpa;
    @Mock EntityManager em;
    @Mock UserModel admin;

    private TideAttestor attestor;
    private final long expiry = (System.currentTimeMillis() / 1000L) + 86400;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        when(realm.getId()).thenReturn(REALM_ID);
        when(realm.getName()).thenReturn("tide-jit");
        when(admin.getId()).thenReturn("admin-id");
        when(admin.getUsername()).thenReturn("alice");

        TypedQuery<IgaAuthorizationEntity> auths = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaAuthorizationEntity.class))).thenReturn(auths);
        when(auths.setParameter(anyString(), any())).thenReturn(auths);
        when(auths.getResultList()).thenReturn(Collections.emptyList());

        stubAdminPolicy(M0);
        attestor = new TideAttestor(session);
    }

    /** The realm's M0 row; the JIT policy itself is not committed. */
    @SuppressWarnings("unchecked")
    private void stubAdminPolicy(byte[] m0) {
        IgaRolePolicyEntity row = new IgaRolePolicyEntity();
        row.setName(TideAttestor.TIDE_REALM_ADMIN_POLICY_KEY);
        row.setPolicy(Base64.getEncoder().encodeToString(m0));
        TypedQuery<IgaRolePolicyEntity> q = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaRolePolicyEntity.class))).thenReturn(q);
        when(q.setParameter(anyString(), any())).thenReturn(q);
        when(q.getResultStream()).thenAnswer(inv -> Stream.of(row));
        when(q.getSingleResult()).thenThrow(new NoResultException());
    }

    private void stubVendorKey() {
        ComponentModel vendorKey = new ComponentModel();
        vendorKey.setProviderId(TideAttestor.TIDE_VENDOR_KEY_PROVIDER_ID);
        vendorKey.setConfig(new MultivaluedHashMap<>());
        when(realm.getComponentsStream()).thenAnswer(inv -> Stream.of(vendorKey));
    }

    // ---- fixtures ---------------------------------------------------------------------------

    /** An unsigned JIT policy granting {@code grant}; same grant, same bytes. */
    private static byte[] grantPolicy(String grant) {
        PolicyParameters p = new PolicyParameters();
        p.put("Grant", grant);
        return new Policy("contract-1", new String[]{"BasicCustom<AgentGrant>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC, p, POLICY_EXPIRY).ToBytes();
    }

    private static byte[] policy() {
        return grantPolicy("case:read");
    }

    private static byte[] otherPolicy() {
        return grantPolicy("case:write");
    }

    private static byte[] policyNamingContract(String contractId) {
        return new Policy(contractId, new String[]{"BasicCustom<AgentGrant>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC,
                new PolicyParameters(), POLICY_EXPIRY).ToBytes();
    }

    private static String orkContractId(String source) throws Exception {
        return HexFormat.of().withUpperCase().formatHex(
                MessageDigest.getInstance("SHA-512").digest(source.getBytes(StandardCharsets.UTF_8)));
    }

    /** A Policy:1 carrier over {@code policy} presenting {@code authorizer}, holding {@code dokens}. */
    private static byte[] carrier(byte[] policy, byte[] authorizer, long exp, String... dokens) {
        PolicySignRequest req = new PolicySignRequest(policy, "Policy:1");
        req.SetCustomExpiry(exp);
        req.SetPolicy(authorizer);
        if (dokens.length > 0) {
            byte[][] d = new byte[dokens.length][];
            byte[][] sigs = new byte[dokens.length][];
            for (int i = 0; i < dokens.length; i++) {
                d[i] = dokens[i].getBytes(StandardCharsets.UTF_8);
                sigs[i] = ("sig-" + dokens[i]).getBytes(StandardCharsets.UTF_8);
            }
            req.SetAuthorizer(Tools.CreateTideMemory(d));
            req.SetAuthorization(Tools.CreateTideMemory("creation-auth".getBytes(StandardCharsets.UTF_8),
                    Tools.CreateTideMemory(sigs)));
        }
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return req.Encode();
    }

    /** A Policy:1 carrier over {@code policy}, optionally uploading a contract or flagging a revoke. */
    private static byte[] carrierBytes(byte[] policy, String contractSource, boolean revokeFlag) {
        PolicySignRequest req = new PolicySignRequest(policy, "Policy:1");
        if (contractSource != null) {
            req.AddContractToUpload(PolicySignRequest.ContractType.forseti,
                    Tools.CreateTideMemory(new byte[0],
                            Tools.CreateTideMemory(contractSource.getBytes(StandardCharsets.UTF_8))));
        }
        if (revokeFlag) req.SetRevokeAuthorizingPolicyOnSign();
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + 3600);
        req.SetPolicy(M0);
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new IllegalStateException("could not build the test carrier", e);
        }
        return req.Encode();
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static IgaChangeRequestEntity jitCr(byte[] rowsPolicy, String storedCarrier) throws Exception {
        return jitCr(POLICY_NAME, rowsPolicy, storedCarrier);
    }

    private static IgaChangeRequestEntity jitCr(String name, byte[] rowsPolicy, String storedCarrier)
            throws Exception {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put(TideAttestor.ROW_JIT_POLICY_NAME, name);
        row.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, b64(rowsPolicy));
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-jit");
        cr.setRealmId(REALM_ID);
        cr.setStatus("PENDING");
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId(TideAttestor.jitPolicyEntityId(name));
        cr.setRowsJson(MAPPER.writeValueAsString(List.of(row)));
        cr.setRequestModel(storedCarrier);
        return cr;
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

    // ---- the carrier must frame exactly the stored policy ------------------------------------

    @Test
    void aCarrierFramingTheStoredPolicyBinds() {
        assertDoesNotThrow(() -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy(), null, false), policy(), "cr", "test"));
    }

    @Test
    void aCarrierFramingADifferentPolicyIsRefused() {
        RuntimeException e = assertThrows(RuntimeException.class, () -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(otherPolicy(), null, false), policy(), "cr", "test"));
        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
    }

    @Test
    void aCarrierWithARevokeFlagIsRefused() {
        assertThrows(RuntimeException.class, () -> TideAttestor.requireCarrierBindsPolicy(
                carrierBytes(policy(), null, true), policy(), "cr", "test"));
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
        assertThrows(RuntimeException.class,
                () -> TideAttestor.requireCarrierBindsPolicy(req.Encode(), policy(), "cr", "test"));
    }

    // ---- phase 2: the returned carrier must frame the rows and extend the issued one ----------

    @Test
    void phase2IsRefusedWhenTheStoredRowWasTamperedWith() throws Exception {
        // Phase 1 issued a carrier over policy A; the rows were then edited to policy B. An
        // approval of A must not be recorded against a change request that now commits B.
        String issued = b64(carrierBytes(policy(), null, false));
        IgaChangeRequestEntity cr = jitCr(otherPolicy(), issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, issued, admin));

        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("cr-jit", e.getChangeRequestId());
        assertEquals(issued, cr.getRequestModel(), "the stored carrier is untouched");
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).persist(any());
        assertRefusal409(e, PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    @Test
    void phase2IsRefusedWhenTheReturnedModelFramesAnotherPolicy() throws Exception {
        String issued = b64(carrierBytes(policy(), null, false));
        IgaChangeRequestEntity cr = jitCr(policy(), issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr,
                        b64(carrierBytes(otherPolicy(), null, false)), admin));
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals(issued, cr.getRequestModel());
        verify(em, never()).persist(any());
    }

    @Test
    void phase2IsRefusedWhenTheDraftDiffersFromTheIssuedCarrier() throws Exception {
        // Both carriers frame the same policy, but the returned one drops the contract upload the
        // issued one carried: not the bytes the change request issued.
        String source = "public class Contract { }";
        byte[] policy = policyNamingContract(orkContractId(source));
        String issued = b64(carrierBytes(policy, source, false));
        IgaChangeRequestEntity cr = jitCr("jit:grant", policy, issued);

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr,
                        b64(carrierBytes(policy, null, false)), admin));
        assertTrue(e.getMessage().contains("same Draft"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals(issued, cr.getRequestModel());
    }

    @Test
    void addingADokenIsTheOnlyChangeAllowed() {
        byte[] stored = carrier(policy(), M0, expiry, "doken-alice");
        assertDoesNotThrow(() -> TideAttestor.requireReturnedCarrierExtendsStored(
                stored, carrier(policy(), M0, expiry, "doken-alice", "doken-bob"), "cr"));
        assertDoesNotThrow(() -> TideAttestor.requireReturnedCarrierExtendsStored(
                carrier(policy(), M0, expiry), carrier(policy(), M0, expiry, "doken-alice"), "cr"));
    }

    @Test
    void aDifferentAuthorizingPolicyIsRefused() {
        byte[] stored = carrier(policy(), M0, expiry);
        byte[] swapped = carrier(policy(), "weaker-authoriser".getBytes(StandardCharsets.UTF_8), expiry, "doken-alice");
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored, swapped, "cr"));
        assertTrue(e.getMessage().contains("authorizing policy"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
    }

    @Test
    void aDifferentExpiryIsRefused() {
        byte[] stored = carrier(policy(), M0, expiry);
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored,
                        carrier(policy(), M0, expiry + 60, "doken-alice"), "cr"));
        assertTrue(e.getMessage().contains("expiry"), e.getMessage());
    }

    @Test
    void droppingAStoredDokenIsRefused() {
        byte[] stored = carrier(policy(), M0, expiry, "doken-alice", "doken-bob");
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored,
                        carrier(policy(), M0, expiry, "doken-carol"), "cr"));
        assertTrue(e.getMessage().contains("drops an admin approval"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
    }

    @Test
    void phase2WithASwappedAuthorizerLeavesTheStoredCarrierAlone() throws Exception {
        String issued = b64(carrier(policy(), M0, expiry));
        IgaChangeRequestEntity cr = jitCr(policy(), issued);
        String returned = b64(carrier(policy(), "weaker-authoriser".getBytes(StandardCharsets.UTF_8), expiry, "doken-alice"));

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, returned, admin));
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("cr-jit", e.getChangeRequestId());
        assertEquals(issued, cr.getRequestModel());
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).persist(any());
        assertRefusal409(e, PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    @Test
    void dokensAreReadFromTheAuthorizerSegment() {
        assertEquals(0, TideAttestor.dokensOf(carrier(policy(), M0, expiry)).size());
        List<byte[]> d = TideAttestor.dokensOf(carrier(policy(), M0, expiry, "a", "b"));
        assertEquals(2, d.size());
        assertEquals("b", new String(d.get(1), StandardCharsets.UTF_8));
    }

    // ---- phase 1: hand out the issued carrier again -------------------------------------------

    @Test
    void phase1ReusesAValidIssuedCarrierEvenWithNoApprovals() throws Exception {
        String issued = b64(carrier(policy(), M0, expiry));
        IgaChangeRequestEntity cr = jitCr(policy(), issued);
        assertEquals(issued, TideAttestor.reusableJitCarrier(session, realm, cr, policy()));
    }

    @Test
    void phase1RebuildsWhenTheIssuedCarrierIsNoLongerUsable() throws Exception {
        long soon = (System.currentTimeMillis() / 1000L) + 600;

        assertNull(TideAttestor.reusableJitCarrier(session, realm, jitCr(policy(), null), policy()));
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(policy(), b64(carrier(otherPolicy(), M0, expiry))), policy()), "frames another policy");
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(policy(), b64(carrier(policy(), "old-m0".getBytes(StandardCharsets.UTF_8), expiry))), policy()),
                "presents a superseded admin policy");
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(policy(), b64(carrier(policy(), M0, soon))), policy()), "expires within the hour");
    }

    @Test
    void phase1ReuseStopsAtTheMinimumRemainingLifetime() throws Exception {
        // Either side of the threshold, with a minute of slack for the clock moving during the test.
        long now = System.currentTimeMillis() / 1000L;
        long min = TideAttestor.JIT_CARRIER_REUSE_MIN_SECONDS;
        assertEquals(3600, min, "the carrier must outlive an approver's enclave session");

        String justLongEnough = b64(carrier(policy(), M0, now + min + 60));
        assertEquals(justLongEnough, TideAttestor.reusableJitCarrier(session, realm,
                jitCr(policy(), justLongEnough), policy()), "a minute more than the minimum is reused");

        String justTooShort = b64(carrier(policy(), M0, now + min - 60));
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(policy(), justTooShort), policy()), "a minute less than the minimum is rebuilt");
    }

    // ---- commit ------------------------------------------------------------------------------

    @Test
    void commitIsRefusedWhenTheStoredRowWasTamperedWith() throws Exception {
        stubVendorKey();
        IgaChangeRequestEntity cr = jitCr(otherPolicy(), b64(carrierBytes(policy(), null, false)));

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));

        assertTrue(e.getMessage().contains("frames different policy bytes"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("PENDING", cr.getStatus());
        assertNull(cr.getResolvedAt());
        verify(em, never()).persist(any());
        verify(em, never()).merge(any());
        assertRefusal409(e, PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    @Test
    void commitIsRefusedWhenTheAdminPolicyChangedSinceApproval() throws Exception {
        stubVendorKey();
        stubAdminPolicy("re-signed-admin-policy".getBytes(StandardCharsets.UTF_8));

        IgaChangeRequestEntity cr = jitCr(policy(), b64(carrier(policy(), M0, expiry, "doken-alice")));
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));
        assertTrue(e.getMessage().contains("current admin policy"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED, e.getCode());
        assertEquals("PENDING", cr.getStatus());
        assertNull(cr.getResolvedAt());
        verify(em, never()).persist(any());
        assertRefusal409(e, PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED);
    }

    @Test
    void commitPresentingTheCurrentAdminPolicyPassesTheCheck() {
        assertDoesNotThrow(() -> TideAttestor.requireCarrierPresentsAdminPolicy(
                carrier(policy(), M0, expiry), M0, "cr"));
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireCarrierPresentsAdminPolicy(carrier(policy(), M0, expiry), null, "cr"),
                "a realm with no admin policy");
        assertEquals(PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED, e.getCode());
    }
}
