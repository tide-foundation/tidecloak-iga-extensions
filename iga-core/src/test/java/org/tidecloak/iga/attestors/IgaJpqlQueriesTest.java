package org.tidecloak.iga.attestors;

import jakarta.persistence.EntityManager;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.tidecloak.iga.providers.IgaChangeRequestService;
import org.tidecloak.iga.providers.IgaConflictException;
import org.tidecloak.iga.providers.IgaRolePolicyService;
import org.tidecloak.iga.providers.ReleasePlanFixtures;
import org.tidecloak.iga.entities.IgaAuthorizationEntity;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.entities.IgaRolePolicyEntity;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Runs the queries the governed-release name rules depend on through real Hibernate against an
 * in-memory H2 database, so a JPQL mistake fails here rather than as a 500 on a live realm.
 *
 * <p>Building the SessionFactory also validates every {@code @NamedQuery} on the registered
 * entities ({@link IgaChangeRequestEntity}, {@link IgaAuthorizationEntity},
 * {@link IgaRolePolicyEntity}). H2 runs in PostgreSQL mode; it checks the query against the
 * entity model and executes it, but it is not PostgreSQL, so dialect-specific SQL differences
 * are out of scope.</p>
 */
class IgaJpqlQueriesTest {

    private static final String REALM = "realm-a";
    private static final String OTHER_REALM = "realm-b";

    private static SessionFactory sessionFactory;
    private EntityManager em;

    @BeforeAll
    static void bootHibernate() {
        sessionFactory = new Configuration()
                .addAnnotatedClass(IgaChangeRequestEntity.class)
                .addAnnotatedClass(IgaAuthorizationEntity.class)
                .addAnnotatedClass(IgaRolePolicyEntity.class)
                .setProperty("jakarta.persistence.jdbc.driver", "org.h2.Driver")
                .setProperty("jakarta.persistence.jdbc.url",
                        "jdbc:h2:mem:iga-jpql;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
                .setProperty("jakarta.persistence.jdbc.user", "sa")
                .setProperty("jakarta.persistence.jdbc.password", "")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .buildSessionFactory();
    }

    @AfterAll
    static void closeHibernate() {
        if (sessionFactory != null) sessionFactory.close();
    }

    @BeforeEach
    void begin() {
        em = sessionFactory.createEntityManager();
        em.getTransaction().begin();
    }

    @AfterEach
    void rollback() {
        if (em.getTransaction().isActive()) em.getTransaction().rollback();
        em.close();
    }

    private void cr(String realmId, String name, String status) {
        IgaChangeRequestEntity cr = new IgaChangeRequestEntity();
        cr.setId(UUID.randomUUID().toString());
        cr.setRealmId(realmId);
        cr.setEntityType(TideAttestor.ENTITY_TYPE_JIT_POLICY);
        cr.setEntityId(TideAttestor.jitPolicyEntityId(name));
        cr.setActionType(TideAttestor.ACTION_SIGN_JIT_POLICY);
        cr.setRowsJson("[]");
        cr.setStatus(status);
        cr.setCreatedAt(System.currentTimeMillis());
        em.persist(cr);
        em.flush();
    }

    private boolean hasApproved(String realmId, String name) {
        return new IgaChangeRequestService(em, null).hasApproved(realmId,
                TideAttestor.ENTITY_TYPE_JIT_POLICY, TideAttestor.jitPolicyEntityId(name));
    }

    // ---- hasApproved -------------------------------------------------------------------------

    @Test
    void hasApprovedRunsAndCountsOnlyApprovedRows() {
        String name = ReleasePlanFixtures.name(ReleasePlanFixtures.PLAN_ID);
        assertFalse(hasApproved(REALM, name), "no rows");

        cr(REALM, name, "PENDING");
        cr(REALM, name, "DENIED");
        cr(REALM, name, "CANCELLED");
        assertFalse(hasApproved(REALM, name), "only non-approved rows");

        cr(REALM, name, "APPROVED");
        assertTrue(hasApproved(REALM, name));
        assertFalse(hasApproved(OTHER_REALM, name), "scoped to the realm");
        assertFalse(hasApproved(REALM, ReleasePlanFixtures.name(ReleasePlanFixtures.OTHER_PLAN_ID)),
                "scoped to the entity");
    }

    // ---- the name rule end to end on the real queries ------------------------------------------

    private KeycloakSession sessionOnRealEm() {
        KeycloakSession session = mock(KeycloakSession.class);
        JpaConnectionProvider jpa = mock(JpaConnectionProvider.class);
        when(session.getProvider(JpaConnectionProvider.class)).thenReturn(jpa);
        when(jpa.getEntityManager()).thenReturn(em);
        return session;
    }

    private static RealmModel realm(String id) {
        RealmModel realm = mock(RealmModel.class);
        when(realm.getId()).thenReturn(id);
        return realm;
    }

    @Test
    void aFreshNamePassesOnTheRealQueries() {
        String name = ReleasePlanFixtures.name(ReleasePlanFixtures.PLAN_ID);
        assertDoesNotThrow(() -> TideAttestor.requireGovernedReleaseNameUsable(sessionOnRealEm(),
                realm(REALM), name, ReleasePlanFixtures.planBytes(ReleasePlanFixtures.PLAN_ID)));
    }

    @Test
    void aNameWithAnApprovedChangeRequestIsRefusedOnTheRealQueries() {
        String name = ReleasePlanFixtures.name(ReleasePlanFixtures.PLAN_ID);
        cr(REALM, name, "APPROVED");
        assertThrows(IgaConflictException.class, () -> TideAttestor.requireGovernedReleaseNameUsable(
                sessionOnRealEm(), realm(REALM), name, ReleasePlanFixtures.planBytes(ReleasePlanFixtures.PLAN_ID)));
    }

    @Test
    void aNameWithACommittedRowIsRefusedOnTheRealQueries() {
        String name = ReleasePlanFixtures.name(ReleasePlanFixtures.PLAN_ID);
        IgaRolePolicyService policies = new IgaRolePolicyService(em);
        assertNull(policies.findByRealmAndName(REALM, name));
        policies.upsert(REALM, name, "cG9saWN5", "c2ln", null, "IMPLICIT", "PUBLIC", null, null, null);
        assertNotNull(policies.findByRealmAndName(REALM, name));

        assertThrows(IgaConflictException.class, () -> TideAttestor.requireGovernedReleaseNameUsable(
                sessionOnRealEm(), realm(REALM), name, ReleasePlanFixtures.planBytes(ReleasePlanFixtures.PLAN_ID)));
    }
}
