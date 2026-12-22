package org.tidecloak.iga.providers;

import org.keycloak.models.RealmModel;
import org.tidecloak.iga.crypto.CertificateRevocationList;
import org.tidecloak.iga.entities.IgaAuthorizationEntity;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.entities.IgaRealmCrlAuditEntity;
import org.tidecloak.iga.entities.IgaRealmCrlEntity;
import org.tidecloak.iga.entities.IgaServerCertDraftEntity;

import jakarta.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * Files and records realm CRL refreshes.
 *
 * <p>A refresh is a {@code REFRESH_SERVER_CRL} change request (entity_type = REALM) with an
 * {@link IgaRealmCrlEntity} sidecar. Filing one freezes the revoked list: every issued server
 * certificate of the realm that is revoked goes into the sidecar with its revocation time. The
 * admins approve that exact list, and the ORK signs it at commit.
 *
 * <p>At most one refresh is pending per realm. A second revocation while one waits returns the
 * waiting request instead of filing another, so the list the admins approve is always the newest
 * one that was asked for, and CRL numbers never run ahead of what has been signed.
 */
public class IgaRealmCrlService {

    /** Action type on the parent CR. The replay dispatcher and the attestor key on this. */
    public static final String ACTION_TYPE = "REFRESH_SERVER_CRL";

    private final EntityManager em;
    private final IgaChangeRequestService changeRequestService;

    public IgaRealmCrlService(EntityManager em, IgaChangeRequestService changeRequestService) {
        this.em = em;
        this.changeRequestService = changeRequestService;
    }

    /**
     * File a refresh for the realm's current revocations, or return the refresh already waiting.
     *
     * @throws IllegalStateException when the realm has more revoked certificates than one CRL may list
     */
    public IgaRealmCrlEntity requestRefresh(RealmModel realm, String requestedBy) {
        List<IgaRealmCrlEntity> pending = em.createNamedQuery("IgaRealmCrl.findPending", IgaRealmCrlEntity.class)
                .setParameter("realmId", realm.getId())
                .setMaxResults(1)
                .getResultList();
        if (!pending.isEmpty()) {
            return pending.get(0);
        }

        List<IgaServerCertDraftEntity> revoked = em.createQuery(
                        "SELECT d FROM IgaServerCertDraftEntity d WHERE d.realmId = :realmId "
                                + "AND d.revoked = true AND d.certificate IS NOT NULL "
                                + "AND d.serialNumber IS NOT NULL AND d.revokedAt IS NOT NULL "
                                + "ORDER BY d.revokedAt ASC",
                        IgaServerCertDraftEntity.class)
                .setParameter("realmId", realm.getId())
                .getResultList();
        if (revoked.size() > CertificateRevocationList.MAX_REVOKED_ENTRIES) {
            throw new IllegalStateException("Realm " + realm.getName() + " has " + revoked.size()
                    + " revoked certificates; one CRL may list at most "
                    + CertificateRevocationList.MAX_REVOKED_ENTRIES);
        }

        List<String> frozen = new ArrayList<>(revoked.size());
        for (IgaServerCertDraftEntity draft : revoked) {
            frozen.add(draft.getSerialNumber().toLowerCase() + ":" + draft.getRevokedAt() / 1000L);
        }
        String frozenList = String.join(",", frozen);

        // A refresh may only add to the list the realm last published. A serial missing from the
        // new list would be un-revoked for every relying party, so it is refused here, before any
        // admin is asked to approve it.
        IgaRealmCrlEntity previous = findCurrent(em, realm.getId());
        if (previous != null) {
            requireAddOnly(previous.getCrlNumber(), serialsOf(previous.getRevokedEntries()), serialsOf(frozenList));
        }

        long crlNumber = em.createNamedQuery("IgaRealmCrl.maxCrlNumber", Long.class)
                .setParameter("realmId", realm.getId())
                .getSingleResult() + 1L;

        Map<String, Object> row = Map.of(
                "crl_number", crlNumber,
                "revoked_count", revoked.size());
        IgaChangeRequestEntity cr = changeRequestService.create(
                realm, "REALM", realm.getId(), ACTION_TYPE, List.of(row), requestedBy);

        IgaRealmCrlEntity entity = new IgaRealmCrlEntity();
        entity.setId(UUID.randomUUID().toString());
        entity.setChangeRequest(cr);
        entity.setRealmId(realm.getId());
        entity.setCrlNumber(crlNumber);
        entity.setRevokedCount(revoked.size());
        entity.setRevokedEntries(frozenList);
        entity.setCreatedAt(System.currentTimeMillis());
        em.persist(entity);
        em.flush();
        return entity;
    }

    /**
     * Record the signed CRL for a committed refresh. Sidecar only: the CR's status transition belongs
     * to the commit path, as for the certificate sidecars.
     */
    public IgaRealmCrlEntity issueCrl(String id, byte[] derCrl, long thisUpdateSeconds, long nextUpdateSeconds) {
        IgaRealmCrlEntity entity = em.find(IgaRealmCrlEntity.class, id);
        if (entity == null) {
            throw new IllegalArgumentException("CRL refresh not found: " + id);
        }
        entity.setCrlDer(Base64.getEncoder().encodeToString(derCrl));
        entity.setThisUpdate(thisUpdateSeconds);
        entity.setNextUpdate(nextUpdateSeconds);
        // A new list changes the file nginx must load, so it advances the generation in this same
        // transaction, as a certificate issuance does.
        new org.tidecloak.iga.nginx.NginxGlobalCounterService(em).allocateNextGeneration();
        // The audit record is written here, in the same transaction as the signed list, so the
        // issued list and its record commit or roll back together.
        writeAudit(entity, System.currentTimeMillis());
        em.flush();
        return entity;
    }

    /** The approval trail of a refresh: who filed it, and every authorization recorded on it. */
    private void writeAudit(IgaRealmCrlEntity entity, long issuedAt) {
        IgaChangeRequestEntity cr = entity.getChangeRequest();
        String approvers = "";
        if (cr != null) {
            List<IgaAuthorizationEntity> authorizations = em.createQuery(
                            "SELECT a FROM IgaAuthorizationEntity a WHERE a.changeRequest.id = :crId ORDER BY a.createdAt",
                            IgaAuthorizationEntity.class)
                    .setParameter("crId", cr.getId())
                    .getResultList();
            List<String> recorded = new ArrayList<>(authorizations.size());
            for (IgaAuthorizationEntity authorization : authorizations) {
                recorded.add(authorization.getAuthorizedBy() + "=" + authorization.getApproval());
            }
            approvers = String.join(";", recorded);
        }

        IgaRealmCrlAuditEntity audit = new IgaRealmCrlAuditEntity();
        audit.setId(UUID.randomUUID().toString());
        audit.setRealmId(entity.getRealmId());
        audit.setCrlId(entity.getId());
        audit.setChangeRequestId(cr == null ? null : cr.getId());
        audit.setCrlNumber(entity.getCrlNumber());
        audit.setRequestedBy(cr == null ? null : cr.getRequestedBy());
        audit.setApprovers(approvers);
        audit.setPolicyId(null);
        audit.setRevokedCount(entity.getRevokedCount());
        audit.setRevokedSha256(revokedSha256(entity.getRevokedEntries()));
        audit.setThisUpdate(entity.getThisUpdate());
        audit.setNextUpdate(entity.getNextUpdate());
        audit.setIssuedAt(issuedAt);
        em.persist(audit);
    }

    /**
     * The audit records for a realm, oldest CRL first. Append-only: nothing here changes a row.
     */
    public static List<IgaRealmCrlAuditEntity> auditTrail(EntityManager em, String realmId) {
        return em.createQuery("SELECT a FROM IgaRealmCrlAuditEntity a WHERE a.realmId = :realmId ORDER BY a.crlNumber ASC",
                        IgaRealmCrlAuditEntity.class)
                .setParameter("realmId", realmId)
                .getResultList();
    }

    /**
     * The serials on a frozen list, lower-case hex, without their revocation times.
     *
     * @throws IllegalStateException when a stored entry is malformed
     */
    static Set<String> serialsOf(String stored) {
        Set<String> serials = new TreeSet<>();
        if (stored == null || stored.isEmpty()) {
            return serials;
        }
        for (String item : stored.split(",")) {
            int colon = item.indexOf(':');
            if (colon <= 0) {
                throw new IllegalStateException("Malformed revoked entry in CRL sidecar: " + item);
            }
            serials.add(item.substring(0, colon).toLowerCase(Locale.ROOT));
        }
        return serials;
    }

    /**
     * Refuses a proposed list that drops any serial the previous list revoked.
     *
     * @throws IllegalStateException naming the first serial that would be un-revoked
     */
    static void requireAddOnly(long previousCrlNumber, Set<String> previouslyRevoked, Set<String> proposed) {
        for (String serial : previouslyRevoked) {
            if (!proposed.contains(serial)) {
                throw new IllegalStateException("Refusing a CRL refresh that would un-revoke serial " + serial
                        + ", which CRL " + previousCrlNumber + " lists as revoked. Revocations are only ever added.");
            }
        }
    }

    /** SHA-256 (lower-case hex) of the revoked list in canonical order, so the same revocations always hash alike. */
    static String revokedSha256(String stored) {
        Set<String> items = new TreeSet<>();
        if (stored != null) {
            for (String item : stored.split(",")) {
                if (!item.isEmpty()) {
                    items.add(item);
                }
            }
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(String.join(",", items).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** The CRL the realm serves now: the newest signed one, or null before the first is issued. */
    public static IgaRealmCrlEntity findCurrent(EntityManager em, String realmId) {
        List<IgaRealmCrlEntity> rows = em.createNamedQuery("IgaRealmCrl.findCurrent", IgaRealmCrlEntity.class)
                .setParameter("realmId", realmId)
                .setMaxResults(1)
                .getResultList();
        return rows.isEmpty() ? null : rows.get(0);
    }

    /**
     * The revoked list frozen on a sidecar, parsed back into the form the CRL encoder takes.
     *
     * @throws IllegalStateException when a stored entry is malformed (the sidecar was not written by {@link #requestRefresh})
     */
    public static List<CertificateRevocationList.RevokedEntry> parseRevoked(String stored) {
        List<CertificateRevocationList.RevokedEntry> entries = new ArrayList<>();
        if (stored == null || stored.isEmpty()) {
            return entries;
        }
        for (String item : stored.split(",")) {
            int colon = item.indexOf(':');
            if (colon <= 0) {
                throw new IllegalStateException("Malformed revoked entry in CRL sidecar: " + item);
            }
            byte[] serial = HexFormat.of().parseHex(item.substring(0, colon));
            long revokedAt = Long.parseLong(item.substring(colon + 1));
            entries.add(new CertificateRevocationList.RevokedEntry(serial, Instant.ofEpochSecond(revokedAt)));
        }
        return entries;
    }
}
