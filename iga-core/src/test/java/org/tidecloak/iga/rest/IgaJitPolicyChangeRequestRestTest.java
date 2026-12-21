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
import org.midgard.models.Policy.ApprovalType;
import org.midgard.models.Policy.ExecutionType;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;
import org.mockito.Answers;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.tidecloak.iga.attestors.TideAttestor;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The REST surface of a SIGN_JIT_POLICY change request: its rows cannot be edited in place.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@SuppressWarnings("unchecked")
class IgaJitPolicyChangeRequestRestTest {

    private static final String REALM_ID = "realm-jit";
    private static final String POLICY_NAME = "agent-grant-a";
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
        when(realm.getName()).thenReturn("tide-jit");
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);

        TypedQuery<Long> count = mock(TypedQuery.class);
        when(em.createNamedQuery(anyString(), eq(Long.class))).thenReturn(count);
        when(count.setParameter(anyString(), any())).thenReturn(count);
        when(count.getSingleResult()).thenReturn(0L);

        resource = new IgaAdminResource(session, realm, auth);
    }

    /** An unsigned JIT policy granting {@code grant}. */
    private static byte[] grantPolicy(String grant) {
        PolicyParameters p = new PolicyParameters();
        p.put("Grant", grant);
        return new Policy("contract-1", new String[]{"BasicCustom<AgentGrant>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC, p,
                (System.currentTimeMillis() / 1000L) + 3600).ToBytes();
    }

    private static IgaChangeRequestEntity jitCr(byte[] policy) throws Exception {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put(TideAttestor.ROW_JIT_POLICY_NAME, POLICY_NAME);
        row.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED, Base64.getEncoder().encodeToString(policy));
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId("cr-jit");
        cr.setRealmId(REALM_ID);
        cr.setStatus("PENDING");
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId("jit-entity-id");
        cr.setRowsJson(MAPPER.writeValueAsString(List.of(row)));
        return cr;
    }

    // ---- PUT change-requests/{id} --------------------------------------------------------------

    @Test
    void theRowsOfAPolicySignatureRequestCannotBeEdited() throws Exception {
        IgaChangeRequestEntity cr = jitCr(grantPolicy("case:read"));
        String rowsBefore = cr.getRowsJson();
        when(em.find(IgaChangeRequestEntity.class, "cr-jit")).thenReturn(cr);

        Map<String, Object> swapped = new LinkedHashMap<>();
        swapped.put(TideAttestor.ROW_JIT_POLICY_NAME, POLICY_NAME);
        swapped.put(TideAttestor.ROW_POLICY_BODY_UNSIGNED,
                Base64.getEncoder().encodeToString(grantPolicy("case:write")));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("rows", List.of(swapped));

        Response r = resource.updateChangeRequest("cr-jit", body);

        assertEquals(409, r.getStatus());
        Map<?, ?> entity = (Map<?, ?>) r.getEntity();
        assertEquals("POLICY_ROWS_IMMUTABLE", entity.get("error"));
        assertTrue(entity.get("message").toString().contains("deny it and file a new one"), entity.toString());
        assertEquals(rowsBefore, cr.getRowsJson(), "the stored rows are untouched");
        assertEquals("PENDING", cr.getStatus());
        verify(em, never()).merge(any());
        verify(em, never()).persist(any());
    }
}
