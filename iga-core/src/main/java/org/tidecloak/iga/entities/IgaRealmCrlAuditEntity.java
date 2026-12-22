package org.tidecloak.iga.entities;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * The audit record for one issued realm CRL: who filed the refresh, who signed off on it, and what
 * the list contained. Written in the same transaction as the signed CRL, so an issued list always
 * has its record and a record never describes a list that was not issued.
 *
 * <p>Append-only. Nothing updates or deletes a row; a realm's history is read in CRL-number order.
 *
 * <p>{@link #getApprovers()} is {@code <authorizedBy>=<approval>} for each authorization on the
 * change request, joined with {@code ;}, in the order they were recorded. A policy-authorized
 * refresh will carry its policy id in {@link #getPolicyId()}; until then it is null.
 */
@Entity
@Table(name = "IGA_REALM_CRL_AUDIT")
public class IgaRealmCrlAuditEntity {

    @Id
    @Column(name = "ID", length = 36)
    private String id;

    @Column(name = "REALM_ID", length = 36, nullable = false)
    private String realmId;

    @Column(name = "CRL_ID", length = 36, nullable = false)
    private String crlId;

    @Column(name = "CHANGE_REQUEST_ID", length = 36)
    private String changeRequestId;

    @Column(name = "CRL_NUMBER", nullable = false)
    private long crlNumber;

    @Column(name = "REQUESTED_BY", length = 255)
    private String requestedBy;

    @Column(name = "APPROVERS", columnDefinition = "TEXT")
    private String approvers;

    @Column(name = "POLICY_ID", length = 255)
    private String policyId;

    @Column(name = "REVOKED_COUNT", nullable = false)
    private int revokedCount;

    /** SHA-256 (lower-case hex) of the canonical revoked list, so a reviewer can compare it with the CRL. */
    @Column(name = "REVOKED_SHA256", length = 64, nullable = false)
    private String revokedSha256;

    @Column(name = "THIS_UPDATE")
    private Long thisUpdate;

    @Column(name = "NEXT_UPDATE")
    private Long nextUpdate;

    @Column(name = "ISSUED_AT", nullable = false)
    private long issuedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getRealmId() { return realmId; }
    public void setRealmId(String realmId) { this.realmId = realmId; }

    public String getCrlId() { return crlId; }
    public void setCrlId(String crlId) { this.crlId = crlId; }

    public String getChangeRequestId() { return changeRequestId; }
    public void setChangeRequestId(String changeRequestId) { this.changeRequestId = changeRequestId; }

    public long getCrlNumber() { return crlNumber; }
    public void setCrlNumber(long crlNumber) { this.crlNumber = crlNumber; }

    public String getRequestedBy() { return requestedBy; }
    public void setRequestedBy(String requestedBy) { this.requestedBy = requestedBy; }

    public String getApprovers() { return approvers; }
    public void setApprovers(String approvers) { this.approvers = approvers; }

    public String getPolicyId() { return policyId; }
    public void setPolicyId(String policyId) { this.policyId = policyId; }

    public int getRevokedCount() { return revokedCount; }
    public void setRevokedCount(int revokedCount) { this.revokedCount = revokedCount; }

    public String getRevokedSha256() { return revokedSha256; }
    public void setRevokedSha256(String revokedSha256) { this.revokedSha256 = revokedSha256; }

    public Long getThisUpdate() { return thisUpdate; }
    public void setThisUpdate(Long thisUpdate) { this.thisUpdate = thisUpdate; }

    public Long getNextUpdate() { return nextUpdate; }
    public void setNextUpdate(Long nextUpdate) { this.nextUpdate = nextUpdate; }

    public long getIssuedAt() { return issuedAt; }
    public void setIssuedAt(long issuedAt) { this.issuedAt = issuedAt; }
}
