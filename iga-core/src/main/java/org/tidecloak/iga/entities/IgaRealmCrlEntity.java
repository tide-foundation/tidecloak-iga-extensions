package org.tidecloak.iga.entities;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.NamedQueries;
import jakarta.persistence.NamedQuery;
import jakarta.persistence.Table;

/**
 * One X.509 CRL refresh for a realm: the request (CRL number, frozen revoked list) and, once the
 * cohort has signed it, the DER CRL the realm serves.
 *
 * <p>Sidecar to a {@code REFRESH_SERVER_CRL} change request ({@code entity_type = REALM}). The
 * revoked list is frozen at request time in {@link #getRevokedEntries()}, so what the admins
 * approve is exactly what the ORK signs, even if more certificates are revoked while the request
 * waits. A later revocation files its own request with the next CRL number.
 *
 * <p>Format of {@link #getRevokedEntries()}: comma-separated {@code <serial-hex>:<revoked-at-unix-seconds>}.
 */
@Entity
@Table(name = "IGA_REALM_CRL")
@NamedQueries({
    @NamedQuery(
        name = "IgaRealmCrl.findByChangeRequestId",
        query = "SELECT c FROM IgaRealmCrlEntity c WHERE c.changeRequest.id = :crId"
    ),
    // The newest CRL that has actually been signed: the one the realm serves.
    @NamedQuery(
        name = "IgaRealmCrl.findCurrent",
        query = "SELECT c FROM IgaRealmCrlEntity c WHERE c.realmId = :realmId AND c.crlDer IS NOT NULL "
                + "ORDER BY c.crlNumber DESC"
    ),
    @NamedQuery(
        name = "IgaRealmCrl.findPending",
        query = "SELECT c FROM IgaRealmCrlEntity c WHERE c.realmId = :realmId "
                + "AND c.changeRequest.status = 'PENDING' ORDER BY c.createdAt DESC"
    ),
    @NamedQuery(
        name = "IgaRealmCrl.maxCrlNumber",
        query = "SELECT COALESCE(MAX(c.crlNumber), 0) FROM IgaRealmCrlEntity c WHERE c.realmId = :realmId"
    )
})
public class IgaRealmCrlEntity {

    @Id
    @Column(name = "ID", length = 36)
    private String id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "CHANGE_REQUEST_ID")
    private IgaChangeRequestEntity changeRequest;

    @Column(name = "REALM_ID", length = 36, nullable = false)
    private String realmId;

    @Column(name = "CRL_NUMBER", nullable = false)
    private long crlNumber;

    @Column(name = "REVOKED_COUNT", nullable = false)
    private int revokedCount;

    @Column(name = "REVOKED_ENTRIES", columnDefinition = "TEXT")
    private String revokedEntries;

    /** thisUpdate of the signed list, Unix seconds. Null until issued. */
    @Column(name = "THIS_UPDATE")
    private Long thisUpdate;

    /** nextUpdate of the signed list, Unix seconds. Null until issued. */
    @Column(name = "NEXT_UPDATE")
    private Long nextUpdate;

    /** The signed DER CRL, base64. Null until the cohort signs it. */
    @Column(name = "CRL_DER", columnDefinition = "TEXT")
    private String crlDer;

    @Column(name = "CREATED_AT", nullable = false)
    private long createdAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public IgaChangeRequestEntity getChangeRequest() { return changeRequest; }
    public void setChangeRequest(IgaChangeRequestEntity changeRequest) { this.changeRequest = changeRequest; }

    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }

    public long getCrlNumber() { return crlNumber; }
    public void setCrlNumber(long crlNumber) { this.crlNumber = crlNumber; }

    public int getRevokedCount() { return revokedCount; }
    public void setRevokedCount(int revokedCount) { this.revokedCount = revokedCount; }

    public String getRevokedEntries() { return revokedEntries; }
    public void setRevokedEntries(String revokedEntries) { this.revokedEntries = revokedEntries; }

    public Long getThisUpdate() { return thisUpdate; }
    public void setThisUpdate(Long thisUpdate) { this.thisUpdate = thisUpdate; }

    public Long getNextUpdate() { return nextUpdate; }
    public void setNextUpdate(Long nextUpdate) { this.nextUpdate = nextUpdate; }

    public String getCrlDer() { return crlDer; }
    public void setCrlDer(String crlDer) { this.crlDer = crlDer; }

    public long getCreatedAt() { return createdAt; }
    public void setCreatedAt(long createdAt) { this.createdAt = createdAt; }
}
