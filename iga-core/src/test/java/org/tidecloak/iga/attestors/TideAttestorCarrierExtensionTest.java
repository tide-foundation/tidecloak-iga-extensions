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
import org.midgard.models.RequestExtensions.PolicySignRequest;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.tidecloak.iga.entities.IgaAuthorizationEntity;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.entities.IgaRolePolicyEntity;
import org.tidecloak.iga.providers.PolicyApprovalRefusedException;
import org.tidecloak.iga.providers.ReleasePlanFixtures;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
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
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/**
 * A carrier handed back by an approver's enclave may only ADD a doken and its signature: every
 * other fixed segment, the authorizing admin policy (segment 9) included, must be the one issued,
 * and no stored doken may disappear. Phase 1 hands out the issued carrier again instead of
 * replacing it, and commit requires the carrier to present the realm's current admin policy.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class TideAttestorCarrierExtensionTest {

    private static final String REALM_ID = "realm-releases";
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
        when(realm.getName()).thenReturn("tide-releases");
        when(admin.getId()).thenReturn("admin-id");
        when(admin.getUsername()).thenReturn("alice");

        TypedQuery<IgaAuthorizationEntity> auths = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(IgaAuthorizationEntity.class))).thenReturn(auths);
        when(auths.setParameter(anyString(), any())).thenReturn(auths);
        when(auths.getResultList()).thenReturn(Collections.emptyList());

        TypedQuery<Long> count = mock(TypedQuery.class);
        when(em.createQuery(anyString(), eq(Long.class))).thenReturn(count);
        when(count.setParameter(anyString(), any())).thenReturn(count);
        when(count.getSingleResult()).thenReturn(0L);

        stubAdminPolicy(M0);
        attestor = new TideAttestor(session);
    }

    /** The realm's M0 row; the plan name itself is never committed. */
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

    /** A Policy:1 carrier over {@code policy} presenting {@code authorizer}, holding {@code dokens}. */
    private byte[] carrier(byte[] policy, byte[] authorizer, long exp, String... dokens) {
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

    private byte[] plan() {
        return ReleasePlanFixtures.planBytes(PLAN_ID);
    }

    private static String b64(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    private static IgaChangeRequestEntity jitCr(byte[] rowsPolicy, String storedCarrier) throws Exception {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put(TideAttestor.ROW_JIT_POLICY_NAME, ReleasePlanFixtures.name(PLAN_ID));
        row.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, b64(rowsPolicy));
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-plan");
        cr.setRealmId(REALM_ID);
        cr.setStatus("PENDING");
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId(TideAttestor.jitPolicyEntityId(ReleasePlanFixtures.name(PLAN_ID)));
        cr.setRowsJson(MAPPER.writeValueAsString(List.of(row)));
        cr.setRequestModel(storedCarrier);
        return cr;
    }

    // ---- phase 2: the returned carrier must extend the issued one --------------------------

    @Test
    void addingADokenIsTheOnlyChangeAllowed() {
        byte[] stored = carrier(plan(), M0, expiry, "doken-alice");
        assertDoesNotThrow(() -> TideAttestor.requireReturnedCarrierExtendsStored(
                stored, carrier(plan(), M0, expiry, "doken-alice", "doken-bob"), "cr"));
        assertDoesNotThrow(() -> TideAttestor.requireReturnedCarrierExtendsStored(
                carrier(plan(), M0, expiry), carrier(plan(), M0, expiry, "doken-alice"), "cr"));
    }

    @Test
    void aDifferentAuthorizingPolicyIsRefused() {
        byte[] stored = carrier(plan(), M0, expiry);
        byte[] swapped = carrier(plan(), "weaker-authoriser".getBytes(StandardCharsets.UTF_8), expiry, "doken-alice");
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored, swapped, "cr"));
        assertTrue(e.getMessage().contains("authorizing policy"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
    }

    @Test
    void aDifferentExpiryIsRefused() {
        byte[] stored = carrier(plan(), M0, expiry);
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored,
                        carrier(plan(), M0, expiry + 60, "doken-alice"), "cr"));
        assertTrue(e.getMessage().contains("expiry"), e.getMessage());
    }

    @Test
    void droppingAStoredDokenIsRefused() {
        byte[] stored = carrier(plan(), M0, expiry, "doken-alice", "doken-bob");
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireReturnedCarrierExtendsStored(stored,
                        carrier(plan(), M0, expiry, "doken-carol"), "cr"));
        assertTrue(e.getMessage().contains("drops an admin approval"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
    }

    @Test
    void phase2WithASwappedAuthorizerLeavesTheStoredCarrierAlone() throws Exception {
        String issued = b64(carrier(plan(), M0, expiry));
        IgaChangeRequestEntity cr = jitCr(plan(), issued);
        String returned = b64(carrier(plan(), "weaker-authoriser".getBytes(StandardCharsets.UTF_8), expiry, "doken-alice"));

        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.acceptMultiAdminApprovalModel(session, realm, cr, returned, admin));
        assertEquals(PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, e.getCode());
        assertEquals("cr-plan", e.getChangeRequestId());
        assertEquals(issued, cr.getRequestModel());
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).persist(any());
        TideAttestorGovernedReleaseBindingTest.assertRefusal409(e,
                PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH);
    }

    @Test
    void dokensAreReadFromTheAuthorizerSegment() {
        assertEquals(0, TideAttestor.dokensOf(carrier(plan(), M0, expiry)).size());
        List<byte[]> d = TideAttestor.dokensOf(carrier(plan(), M0, expiry, "a", "b"));
        assertEquals(2, d.size());
        assertEquals("b", new String(d.get(1), StandardCharsets.UTF_8));
    }

    // ---- phase 1: hand out the issued carrier again -------------------------------------------

    @Test
    void phase1ReusesAValidIssuedCarrierEvenWithNoApprovals() throws Exception {
        String issued = b64(carrier(plan(), M0, expiry));
        IgaChangeRequestEntity cr = jitCr(plan(), issued);
        assertEquals(issued, TideAttestor.reusableJitCarrier(session, realm, cr, plan()));
    }

    @Test
    void phase1RebuildsWhenTheIssuedCarrierIsNoLongerUsable() throws Exception {
        byte[] other = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of("TargetEnv", "production"));
        long soon = (System.currentTimeMillis() / 1000L) + 600;

        assertNull(TideAttestor.reusableJitCarrier(session, realm, jitCr(plan(), null), plan()));
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(plan(), b64(carrier(other, M0, expiry))), plan()), "frames another policy");
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(plan(), b64(carrier(plan(), "old-m0".getBytes(StandardCharsets.UTF_8), expiry))), plan()),
                "presents a superseded admin policy");
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(plan(), b64(carrier(plan(), M0, soon))), plan()), "expires within the hour");
    }

    @Test
    void phase1ReuseStopsAtTheMinimumRemainingLifetime() throws Exception {
        // Either side of the threshold, with a minute of slack for the clock moving during the test.
        long now = System.currentTimeMillis() / 1000L;
        long min = TideAttestor.JIT_CARRIER_REUSE_MIN_SECONDS;
        assertEquals(3600, min, "the carrier must outlive an approver's enclave session");

        String justLongEnough = b64(carrier(plan(), M0, now + min + 60));
        assertEquals(justLongEnough, TideAttestor.reusableJitCarrier(session, realm,
                jitCr(plan(), justLongEnough), plan()), "a minute more than the minimum is reused");

        String justTooShort = b64(carrier(plan(), M0, now + min - 60));
        assertNull(TideAttestor.reusableJitCarrier(session, realm,
                jitCr(plan(), justTooShort), plan()), "a minute less than the minimum is rebuilt");
    }

    // ---- commit: the carrier must present the current admin policy ---------------------------

    @Test
    void commitIsRefusedWhenTheAdminPolicyChangedSinceApproval() throws Exception {
        ComponentModel vendorKey = new ComponentModel();
        vendorKey.setProviderId(TideAttestor.TIDE_VENDOR_KEY_PROVIDER_ID);
        vendorKey.setConfig(new MultivaluedHashMap<>());
        when(realm.getComponentsStream()).thenAnswer(inv -> Stream.of(vendorKey));
        stubAdminPolicy("re-signed-admin-policy".getBytes(StandardCharsets.UTF_8));

        IgaChangeRequestEntity cr = jitCr(plan(), b64(carrier(plan(), M0, expiry, "doken-alice")));
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> attestor.replaySignJitPolicy(session, realm, cr));
        assertTrue(e.getMessage().contains("current admin policy"), e.getMessage());
        assertEquals(PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED, e.getCode());
        assertEquals("PENDING", cr.getStatus());
        assertNull(cr.getResolvedAt());
        verify(em, never()).persist(any());
        TideAttestorGovernedReleaseBindingTest.assertRefusal409(e,
                PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED);
    }

    @Test
    void commitPresentingTheCurrentAdminPolicyPassesTheCheck() {
        assertDoesNotThrow(() -> TideAttestor.requireCarrierPresentsAdminPolicy(
                carrier(plan(), M0, expiry), M0, "cr"));
        PolicyApprovalRefusedException e = assertThrows(PolicyApprovalRefusedException.class,
                () -> TideAttestor.requireCarrierPresentsAdminPolicy(carrier(plan(), M0, expiry), null, "cr"),
                "a realm with no admin policy");
        assertEquals(PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED, e.getCode());
    }

    // ---- plan integrity at request time ---------------------------------------------------------------------

    @Test
    void aPlanHidingItsPlanKindIsRefusedWhateverItsName() {
        byte[] plan = plan();
        List<byte[]> entries = new ArrayList<>();
        entries.add(ReleasePlanFixtures.paramEntry("Aaa", "xyz", new byte[]{1}));
        entries.addAll(ReleasePlanFixtures.paramEntries(plan));
        byte[] hidden = ReleasePlanFixtures.withParamEntries(plan, entries);

        assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, "innocent-looking", hidden, "alice"));
        verify(em, never()).persist(any());
    }

    @Test
    void aPlanWithADuplicateParamIsRefused() {
        byte[] plan = plan();
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(plan));
        entries.add(ReleasePlanFixtures.strEntry("TargetEnv", "production"));
        byte[] dup = ReleasePlanFixtures.withParamEntries(plan, entries);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID), dup, "alice"));
        assertTrue(e.getMessage().contains("appears more than once"), e.getMessage());
    }

    @Test
    void aPlanWithParamsOutOfOrderIsRefused() {
        // Every entry valid and unique; only the order differs, which the round-trip cannot see.
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(plan()));
        java.util.Collections.reverse(entries);
        byte[] reordered = ReleasePlanFixtures.withParamEntries(plan(), entries);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID), reordered, "alice"));
        assertTrue(e.getMessage().contains("ordinal name order"), e.getMessage());
        verify(em, never()).persist(any());
    }

    @Test
    void aPlanWithALongNumIsRefused() {
        // Midgard and the orks read the first 4 bytes and ignore the rest.
        List<byte[]> entries = new ArrayList<>();
        for (byte[] en : ReleasePlanFixtures.paramEntries(plan())) {
            String name = new String(Tools.GetValue(en, 0), StandardCharsets.UTF_8);
            entries.add(name.equals("MaxSkewSeconds")
                    ? ReleasePlanFixtures.paramEntry(name, "num", new byte[]{120, 0, 0, 0, 7}) : en);
        }
        byte[] longNum = ReleasePlanFixtures.withParamEntries(plan(), entries);

        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID), longNum, "alice"));
        assertTrue(e.getMessage().contains("is a num of 5 bytes"), e.getMessage());
    }

    @Test
    void aPlanWhoseKeysAreNotThreeDifferentKeysIsRefused() {
        String[][] pairs = {
                {"AgentPublicKey", "GatewayPublicKey"},
                {"AgentPublicKey", "VvkPublicKey"},
                {"GatewayPublicKey", "VvkPublicKey"}};
        for (String[] pair : pairs) {
            // Non-test keys: the shared key is fixture key 9, not a published test key.
            Map<String, Object> overrides = new LinkedHashMap<>();
            overrides.put(pair[0], ReleasePlanFixtures.key(9));
            overrides.put(pair[1], ReleasePlanFixtures.key(9));
            byte[] shared = ReleasePlanFixtures.planBytes(PLAN_ID, overrides);

            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                    attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID), shared, "alice"),
                    pair[0] + "=" + pair[1]);
            assertTrue(e.getMessage().contains(pair[0] + " and " + pair[1] + " are the same key"), e.getMessage());
        }
        verify(em, never()).persist(any());
    }

    @Test
    void aPublishedTestKeyIsARealmRuleNotAnIntegrityDefect() {
        // Refused by the realm's test-key rule (see TideAttestorGovernedReleaseBindingTest), which a
        // test realm may lift; the plan's bytes themselves are well formed.
        Map<String, Object> overrides = new LinkedHashMap<>();
        overrides.put("AgentPublicKey", "2gFi45x0sNwlwEr_tXpQyxNEZvcLeVzqrwEuPUt_UvQ");
        byte[] withTestKey = ReleasePlanFixtures.planBytes(PLAN_ID, overrides);
        assertTrue(org.tidecloak.iga.providers.GovernedReleasePlan.planIntegrityErrors(withTestKey,
                org.midgard.models.Policy.Policy.From(withTestKey)).isEmpty());
        assertTrue(TideAttestor.publishedTestKeyRefusal(realm, ReleasePlanFixtures.name(PLAN_ID), withTestKey)
                .contains("published test key 'agent'"));
    }

    @Test
    void aPlanThatCouldAuthorizeNewPoliciesIsRefused() {
        for (String[] models : List.of(new String[]{"Policy:1"}, new String[]{"any"},
                new String[]{"BasicCustom<ReleaseStep>:BasicCustom<1>", "Policy:1"})) {
            byte[] authorizer = new org.midgard.models.Policy.Policy(ReleasePlanFixtures.CONTRACT_ID, models,
                    "the-realms-vvk", org.midgard.models.Policy.ApprovalType.IMPLICIT,
                    org.midgard.models.Policy.ExecutionType.PUBLIC,
                    ReleasePlanFixtures.params(PLAN_ID, null), ReleasePlanFixtures.NOT_AFTER).ToBytes();

            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () ->
                    attestor.requestJitPolicySignature(session, realm, ReleasePlanFixtures.name(PLAN_ID), authorizer, "alice"),
                    String.join(",", models));
            assertTrue(e.getMessage().contains("must not be able to authorize new policies"), e.getMessage());
        }
        verify(em, never()).persist(any());
    }
}
