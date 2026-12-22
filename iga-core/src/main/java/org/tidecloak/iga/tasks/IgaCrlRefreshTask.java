package org.tidecloak.iga.tasks;

import jakarta.persistence.EntityManager;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.timer.ScheduledTask;
import org.tidecloak.iga.attestors.TideAttestor;
import org.tidecloak.iga.entities.IgaRealmCrlEntity;
import org.tidecloak.iga.providers.IgaChangeRequestService;
import org.tidecloak.iga.providers.IgaRealmCrlService;

/**
 * Keeps each realm's published CRL from expiring.
 *
 * <p>A CRL is valid for a fixed window. Once its {@code nextUpdate} passes, relying parties refuse
 * every certificate of the realm, so a realm must be re-issued before then. This task files a
 * {@code REFRESH_SERVER_CRL} request for each real-signing realm whose CRL is within
 * {@link #LEAD_SECONDS} of expiry. Filing is all it does: the request still goes through the normal
 * approval and commit path, and the ORK signs only what is approved.
 *
 * <p>A realm with no CRL yet is refreshed only once it has a revocation to publish. Until then
 * relying parties accept everything, as they always have.
 *
 * <p>Filing is idempotent. {@link IgaRealmCrlService#requestRefresh} returns the refresh already
 * waiting, so a task that runs every few minutes files at most one request per realm.
 */
public class IgaCrlRefreshTask implements ScheduledTask {

    private static final Logger log = Logger.getLogger(IgaCrlRefreshTask.class);

    /** Also the timer key, so a second schedule of the same task replaces rather than duplicates. */
    public static final String TASK_NAME = "tide:iga:crl-refresh";

    /** How far before nextUpdate a refresh is filed. Admins must approve inside this window. */
    public static final long LEAD_SECONDS = 6L * 60L * 60L;

    /** The requester recorded on the refresh and in its audit trail. */
    public static final String REQUESTED_BY = "system:crl-refresh";

    @Override
    public String getTaskName() {
        return TASK_NAME;
    }

    @Override
    public void run(KeycloakSession session) {
        long now = System.currentTimeMillis() / 1000L;
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        session.realms().getRealmsStream().forEach(realm -> {
            try {
                refreshIfDue(session, em, realm, now);
            } catch (RuntimeException e) {
                // One realm's failure must not stop the others from being checked.
                log.warnf(e, "IGA CRL refresh check failed for realm %s", realm.getName());
            }
        });
    }

    private static void refreshIfDue(KeycloakSession session, EntityManager em, RealmModel realm, long now) {
        IgaChangeRequestService changeRequests = new IgaChangeRequestService(em, session);
        if (!changeRequests.isIgaEnabled(realm) || !TideAttestor.isRealSigningCapableRealm(realm)) {
            return;
        }

        IgaRealmCrlEntity current = IgaRealmCrlService.findCurrent(em, realm.getId());
        boolean hasRevocations = current != null || countRevoked(em, realm.getId()) > 0;
        if (!refreshDue(current == null ? null : current.getNextUpdate(), hasRevocations, now, LEAD_SECONDS)) {
            return;
        }

        IgaRealmCrlEntity filed = new IgaRealmCrlService(em, changeRequests).requestRefresh(realm, REQUESTED_BY);
        // requestRefresh returns the refresh already waiting, if there is one, so this line reports a
        // refresh awaiting approval, not necessarily a new one.
        log.infof("IGA CRL refresh for realm %s: CRL %d is awaiting approval (request %s).",
                realm.getName(), filed.getCrlNumber(), filed.getChangeRequest().getId());
    }

    /**
     * Whether a refresh should be filed now.
     *
     * @param currentNextUpdate the published CRL's nextUpdate in epoch seconds, or null if none has been published
     * @param hasRevocations whether the realm has any revoked certificate to publish
     * @param nowSeconds the current time in epoch seconds
     * @param leadSeconds how far before nextUpdate to file
     */
    public static boolean refreshDue(Long currentNextUpdate, boolean hasRevocations, long nowSeconds, long leadSeconds) {
        if (currentNextUpdate == null) {
            return hasRevocations;
        }
        return currentNextUpdate - nowSeconds <= leadSeconds;
    }

    private static long countRevoked(EntityManager em, String realmId) {
        return em.createQuery(
                        "SELECT COUNT(d) FROM IgaServerCertDraftEntity d WHERE d.realmId = :realmId "
                                + "AND d.revoked = true AND d.certificate IS NOT NULL "
                                + "AND d.serialNumber IS NOT NULL AND d.revokedAt IS NOT NULL",
                        Long.class)
                .setParameter("realmId", realmId)
                .getSingleResult();
    }
}
