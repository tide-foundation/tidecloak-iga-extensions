package org.tidecloak.iga.providers;

import org.keycloak.Config;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.services.IgaMigrationContext;
import org.keycloak.models.AdminRoles;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.GroupModel;
import org.keycloak.models.GroupModel.Type;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.jpa.JpaRealmProvider;
import org.keycloak.models.jpa.RealmAdapter;
import org.keycloak.models.jpa.entities.ClientEntity;
import org.keycloak.models.jpa.entities.ClientScopeEntity;
import org.keycloak.models.jpa.entities.GroupEntity;
import org.keycloak.models.jpa.entities.RealmEntity;
import org.keycloak.models.jpa.entities.RoleEntity;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.jboss.logging.Logger;

import jakarta.persistence.EntityManager;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

/**
 * Extends JpaRealmProvider to intercept group/role/client creation and mutations
 * through the IGA approval workflow when IGA is enabled.
 */
public class IgaRealmProvider extends JpaRealmProvider {

    private static final Logger log = Logger.getLogger(IgaRealmProvider.class);

    /** SPI config key for the master admin realm-delete bypass, read by the factory. Default on. */
    static final String MASTER_ADMIN_DELETE_BYPASS_KEY = "masterAdminRealmDeleteBypass";

    static volatile boolean masterAdminDeleteBypass = true;

    private final KeycloakSession igaSession;

    public IgaRealmProvider(KeycloakSession session) {
        super(session,
                session.getProvider(JpaConnectionProvider.class).getEntityManager(),
                null, null);
        this.igaSession = session;
    }

    private IgaChangeRequestService getService() {
        EntityManager em = igaSession.getProvider(JpaConnectionProvider.class).getEntityManager();
        return new IgaChangeRequestService(em, igaSession);
    }

    private boolean isIgaActive(RealmModel realm) {
        IgaChangeRequestService service = getService();
        if (!service.isIgaEnabled(realm)) return false;
        // Scoped vendor/system provisioning bypass (see
        // IgaChangeRequestService.IGA_VENDOR_PROVISIONING). While VendorResource's
        // license/keygen provisioning block is active on this session, provider-
        // level captures pass straight through to super: this single chokepoint
        // covers createGroup/addRealmRole/addClientRole/addClient/addClientScope
        // (the CREATE_* accumulate-then-veto branches) AND the addClientScopes /
        // removeClientScope ASSIGN_SCOPE/REMOVE_SCOPE seam — so provisionTideClaims
        // Scope's tide-claims attach applies directly, MODE-INDEPENDENTLY (no longer
        // limited to the firstAdmin tide-claims passthrough). Inert when the flag is
        // absent — ongoing admin edits stay governed.
        if (service.isVendorProvisioning()) return false;
        // TIDECLOAK: Keycloak's own model migration must apply directly — never
        // captured as a governance CR (would 409 on a realm with a pending CR
        // and abort boot). See IgaMigrationContext.
        if (IgaMigrationContext.isOnKeycloakMigrationPath()) return false;
        Object replay = igaSession.getAttribute("IGA_REPLAY_ACTIVE");
        return !"true".equals(replay);
    }

    // -------------------------------------------------------------------------
    // REALM lookup — wrap with IgaRealmAdapter so realm-attribute writes are
    // intercepted. We only override these two; everything else stays in
    // JpaRealmProvider via super.
    // -------------------------------------------------------------------------

    @Override
    public RealmModel getRealm(String id) {
        RealmModel base = super.getRealm(id);
        if (base == null) return null;
        if (base instanceof RealmAdapter ra) {
            RealmEntity entity = ra.getEntity();
            if (entity != null) {
                return new IgaRealmAdapter(igaSession, em, entity);
            }
        }
        return base;
    }

    @Override
    public RealmModel getRealmByName(String name) {
        RealmModel base = super.getRealmByName(name);
        if (base == null) return null;
        if (base instanceof RealmAdapter ra) {
            RealmEntity entity = ra.getEntity();
            if (entity != null) {
                return new IgaRealmAdapter(igaSession, em, entity);
            }
        }
        return base;
    }

    // -------------------------------------------------------------------------
    // REALM delete — governed as a first-class DELETE_REALM change request.
    // -------------------------------------------------------------------------

    /**
     * Whole-realm delete (DELETE {realm} → RealmAdminResource.deleteRealm →
     * RealmManager.removeRealm → model.removeRealm(id)). Governed as a first-class
     * {@code DELETE_REALM} CR (entityType {@code REALM}).
     *
     * <p><b>Why this override exists.</b> Without it, the delete falls through to
     * {@code JpaRealmProvider.removeRealm}, whose cascade calls
     * {@code session.clients().removeClients(realm)} →
     * {@code JpaRealmProvider.removeClients} which iterates
     * {@code forEach(id -> removeClient(realm, id))}. That is a VIRTUAL call and
     * {@code this} is the IGA mega-provider, so it re-enters
     * {@link #removeClient(RealmModel, String)} — which, on an IGA-on realm, MIS-FILES
     * a {@code DELETE_CLIENT} CR for the realm's first client and rolls the whole
     * realm-delete back. The admin then sees "a change request was created" (a
     * DELETE_CLIENT, not a DELETE_REALM), and committing it deletes only that one
     * client while the realm survives. Capturing the delete HERE, before the cascade,
     * closes that leak.
     *
     * <p>The REAL teardown runs on commit-replay
     * ({@code IgaReplayDispatcher.replayDeleteRealm} → {@code RealmManager.removeRealm})
     * under {@code IGA_REPLAY_ACTIVE}, where {@link #isIgaActive(RealmModel)} returns
     * false — so this override falls straight through to {@code super.removeRealm(id)}
     * and the internal cascade passes through the IGA wrappers WITHOUT re-capture.
     */
    @Override
    public boolean removeRealm(String id) {
        if (id != null) {
            RealmModel realm = getRealm(id);
            if (realm != null && isIgaActive(realm)) {
                // A master super admin deletes the realm directly, no CR. Checked only
                // here, never in isIgaActive, so every other master write stays governed.
                if (masterAdminDeleteBypass && isMasterAdmin(igaSession)) {
                    UserModel admin = igaSession.getContext().getUserSession().getUser();
                    RealmModel adminRealm = igaSession.getContext().getUserSession().getRealm();
                    String realmName = realm.getName();
                    log.warnf("IGA bypass: realm %s (%s) deleted with no change request by master admin %s (%s)",
                            realmName, id, admin.getUsername(), admin.getId());
                    // Same flag the commit replay uses, so the delete cascade is not captured again.
                    Object prior = igaSession.getAttribute("IGA_REPLAY_ACTIVE");
                    igaSession.setAttribute("IGA_REPLAY_ACTIVE", "true");
                    boolean removed;
                    try {
                        removed = super.removeRealm(id);
                    } finally {
                        if (prior == null) {
                            igaSession.removeAttribute("IGA_REPLAY_ACTIVE");
                        } else {
                            igaSession.setAttribute("IGA_REPLAY_ACTIVE", prior);
                        }
                    }
                    if (removed) {
                        recordBypassAudit(adminRealm, id, realmName, admin.getId(), admin.getUsername());
                    }
                    return removed;
                }
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("REALM_ID", id);
                // REALM_NAME so the approval UI can render which realm is being deleted.
                row.put("REALM_NAME", realm.getName());
                recordAndThrow(realm, "REALM", id, "DELETE_REALM", List.of(row));
                return false; // unreachable
            }
        }
        return super.removeRealm(id);
    }

    /**
     * True when the request comes from a master realm user holding the master
     * {@code admin} role. No bearer token or user session (import overwrite, jobs)
     * means false, and so does any error.
     */
    static boolean isMasterAdmin(KeycloakSession session) {
        try {
            if (session.getContext().getBearerToken() == null) return false;
            UserSessionModel userSession = session.getContext().getUserSession();
            if (userSession == null) return false;
            RealmModel adminRealm = userSession.getRealm();
            if (adminRealm == null || !Config.getAdminRealm().equals(adminRealm.getName())) return false;
            UserModel user = userSession.getUser();
            RoleModel admin = adminRealm.getRole(AdminRoles.ADMIN);
            return user != null && user.isEnabled() && admin != null && user.hasRole(admin);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Audit row for a bypassed delete. It is filed under the MASTER realm, already
     * APPROVED, so it outlives the deleted realm and nothing can act on it. Same
     * transaction as the delete: if the delete rolls back, so does the record.
     */
    private void recordBypassAudit(RealmModel adminRealm, String realmId, String realmName,
                                   String adminUserId, String adminUsername) {
        // ENTITY_ID and REQUESTED_BY are 36-char columns.
        if (realmId.length() > 36) {
            log.warnf("IGA bypass: no audit row for realm %s, id %s is longer than 36 chars",
                    realmName, realmId);
            return;
        }
        String requestedBy = adminUserId != null && adminUserId.length() <= 36 ? adminUserId : null;
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("REALM_ID", realmId);
        row.put("REALM_NAME", realmName);
        row.put("BYPASS", "master-admin");
        row.put("ADMIN_USERNAME", adminUsername);
        IgaChangeRequestEntity audit = getService().create(adminRealm, "REALM", realmId,
                "DELETE_REALM", List.of(row), requestedBy);
        audit.setStatus("APPROVED");
        audit.setResolvedAt(System.currentTimeMillis());
        audit.setResolvedBy(requestedBy);
        em.flush();
    }

    /**
     * Persist the change request in a SEPARATE Keycloak session/transaction so it survives
     * the rollback caused by the pending-approval exception we throw afterwards, mark the
     * REQUEST transaction rollback-only so {@code DefaultKeycloakSession#close()} rolls back
     * (rather than commits) the in-flight request tx, then throw the pending-approval signal
     * (mapped to HTTP 202 + Location). Same draft-no-persist idiom as
     * {@code IgaClientAdapter#updateClient}: mapping the exception to a 202 CONSUMES it, so
     * without the explicit rollback-only the request tx would be committed at close(); for
     * ASSIGN_SCOPE/REMOVE_SCOPE this is what guarantees the {@code CLIENT_SCOPE_CLIENT}
     * linkage row is NOT written at draft time (we also never call super, so nothing is
     * persisted by the capture path — the rollback-only is belt-and-braces and discards any
     * incidental cache/JPA bookkeeping the admin write started before reaching this seam).
     */
    private void recordAndThrow(RealmModel realm, String entityType, String entityId,
                                 String actionType, List<Map<String, Object>> rows) {
        recordAndThrow(realm, entityType, entityId, actionType, rows, null);
    }

    /**
     * As {@link #recordAndThrow(RealmModel, String, String, String, List)}, but
     * {@code prerequisites} runs first, in the same job transaction, and returns the
     * CR ids the new CR must wait for ({@code dependsOn}). It may also file CRs of its
     * own. If it throws, nothing is persisted.
     */
    private void recordAndThrow(RealmModel realm, String entityType, String entityId,
                                 String actionType, List<Map<String, Object>> rows,
                                 BiFunction<EntityManager, IgaChangeRequestService, List<String>> prerequisites) {
        String[] crIdHolder = new String[1];
        KeycloakModelUtils.runJobInTransaction(igaSession.getKeycloakSessionFactory(), newSession -> {
            RealmModel newRealm = newSession.realms().getRealm(realm.getId());
            EntityManager newEm = newSession.getProvider(JpaConnectionProvider.class).getEntityManager();
            IgaChangeRequestService newService = new IgaChangeRequestService(newEm, newSession);
            List<String> dependsOn = prerequisites == null ? null : prerequisites.apply(newEm, newService);
            crIdHolder[0] = newService.create(newRealm, entityType, entityId, actionType, rows, null, dependsOn).getId();
        });
        igaSession.getTransactionManager().setRollbackOnly();
        throw new IgaPendingApprovalException(crIdHolder[0], entityType, actionType);
    }

    // -------------------------------------------------------------------------
    // GROUP
    // -------------------------------------------------------------------------

    @Override
    public GroupModel createGroup(RealmModel realm, String id, Type type, String name, GroupModel toParent) {
        // partialImport batch governance for GROUP. This branch MUST
        // come BEFORE the single-entity isIgaActive() capture return and is
        // strictly gated by the import-mode predicate; the single-entity
        // admin-create path below is unchanged.
        //
        // Mechanism: create the REAL scratch group via super.createGroup
        // (em.persist + em.flush) so the group is FULLY persisted and queryable by
        // name+parent in the nested import session. Return a capture-mode
        // IgaGroupAdapter whose per-setter overrides all fall straight through
        // to the real GroupAdapter (captureMode bypasses isIgaActive in every
        // attribute/role/setDescription override) AND register it with the
        // BatchEmitTransaction (registerImportGroup → enlistPrepare). The
        // CREATE_GROUP row is harvested ONCE at batch-emit time
        // (buildImportGroupPendingCr → ModelToRepresentation.toRepresentation
        // on the live pass-through model AFTER importGroup has applied every
        // conditional setDescription/setAttribute/grantRole). The whole
        // nested import tx is then vetoed by the BatchEmit prepare-seam throw
        // (DefaultKeycloakTransactionManager.commit → rollback) so
        // the scratch group is discarded atomically; one 202 + Location is
        // returned by IgaPendingApprovalExceptionMapper.
        //
        // A "still NPEs at GroupsPartialImport" symptom is NOT an IGA
        // capture-mode artifact. KC's getModelId is
        // `findGroupModel(...).getId()` where findGroupModel ==
        // KeycloakModelUtils.findGroupByPath(session, realm,
        // groupRep.getPath()). findGroupByPath returns null at its first
        // guard (`if (path == null) return null;`) when the GroupRepresentation in
        // the partialImport payload omits `path`, so `.getId()` on the next
        // line NPEs UNCONDITIONALLY, regardless of whether the scratch group
        // is persisted and regardless of IGA (an IGA-disabled vanilla-KC realm
        // NPEs identically on a pathless group rep). Pathless group reps
        // are malformed per KC's partialImport contract, not an IGA defect.
        // Roles/users don't NPE because RealmRolesPartialImport.getModelId
        // uses `.orElse(null)` and
        // UsersPartialImport.getModelId uses a createdIds cache populated by
        // create().
        //
        // The corresponding E2E payload sets `path` on the group rep so
        // KC's intra-import getModelId resolves the (real, persisted, super-
        // created) scratch group via findGroupByPath → getGroupByName
        // (JpaRealmProvider.getGroupByName — name+parent+type=REALM
        // criteria query that finds the scratch group flushed by super.
        // createGroup above).
        if (IgaImportMode.isImportMode(igaSession, realm)) {
            GroupModel base = super.createGroup(realm, id, type, name, toParent);
            if (base == null) return null;
            GroupEntity entity = em.find(GroupEntity.class, base.getId());
            if (entity == null) return base;
            log.infof("IGA multi-entity: capture CREATE_GROUP via partialImport "
                    + "RepresentationToModel.importGroup for name=%s (uuid=%s, "
                    + "parent=%s) — scratch group persisted via super "
                    + "(em.persist+flush, queryable by name+parent in the "
                    + "nested import session); capture-mode adapter is pass-"
                    + "through to the real GroupAdapter and registered for "
                    + "deferred-harvest at the BatchEmit prepare seam. KC's "
                    + "subsequent GroupsPartialImport.getModelId will resolve "
                    + "via findGroupByPath PROVIDED the partialImport payload "
                    + "carries groupRep.path (vanilla-KC requirement, see "
                    + "KeycloakModelUtils.findGroupByPath:800-802 null-path "
                    + "guard — payloads with only `name` NPE in stock KC too)",
                    name, base.getId(),
                    (toParent != null ? toParent.getId() : null));
            IgaGroupAdapter adapter = new IgaGroupAdapter(
                    igaSession, realm, em, entity, /*captureMode=*/ true);
            IgaImportMode.registerImportGroup(igaSession, realm, adapter);
            adapter.markImportDeferred();
            return adapter;
        }
        if (isIgaActive(realm)) {
            // Model-layer accumulate-then-veto, identical mechanism to
            // addClient. Create the REAL (scratch) GroupEntity via super so
            // Keycloak's GroupResource.updateGroup(rep, model, realm, session)
            // can apply the COMPLETE incoming GroupRepresentation (name,
            // attributes, description) to a genuine GroupAdapter. The
            // IgaGroupAdapter is returned in capture mode: every per-setter
            // override falls through to the real adapter, and the LAST mutation
            // KC makes in that path — GroupModel.setDescription()
            // (GroupResource.updateGroup, KC 26.5.5) — is the terminal
            // seam where the now-complete model is snapshotted to a
            // GroupRepresentation, the CREATE_GROUP change request (with full
            // REP_JSON) is written in a separate transaction, the REQUEST
            // transaction is marked rollback-only and IgaPendingApprovalException
            // is thrown (→ HTTP 202). See IgaGroupAdapter#setDescription and the
            // IgaClientAdapter#updateClient lifecycle proof.
            GroupModel base = super.createGroup(realm, id, type, name, toParent);
            if (base == null) return null;
            GroupEntity entity = em.find(GroupEntity.class, base.getId());
            if (entity == null) return base;
            log.debugf("IGA capture CREATE_GROUP: scratch group entity created for name=%s "
                    + "(uuid=%s, parent=%s) — accumulating full representation until the "
                    + "model-layer terminal seam (GroupResource.updateGroup#setDescription)",
                    name, base.getId(), (toParent != null ? toParent.getId() : null));
            return new IgaGroupAdapter(igaSession, realm, em, entity, /*captureMode=*/ true);
        }
        GroupModel base = super.createGroup(realm, id, type, name, toParent);
        if (base == null) return null;
        GroupEntity entity = em.find(GroupEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaGroupAdapter(igaSession, realm, em, entity);
    }

    @Override
    public GroupModel getGroupById(RealmModel realm, String id) {
        GroupModel base = super.getGroupById(realm, id);
        if (base == null) return null;
        GroupEntity entity = em.find(GroupEntity.class, id);
        if (entity == null) return base;
        return new IgaGroupAdapter(igaSession, realm, em, entity);
    }

    // -------------------------------------------------------------------------
    // ROLE
    // -------------------------------------------------------------------------

    @Override
    public RoleModel addRealmRole(RealmModel realm, String name) {
        return addRealmRole(realm, KeycloakModelUtils.generateId(), name);
    }

    @Override
    public RoleModel addRealmRole(RealmModel realm, String id, String name) {
        // TIDECLOAK: Keycloak's own model migration on an IGA-on realm must NOT apply
        // this create directly (it would land un-attested and fail the login closure)
        // nor throw through the REST capture seam (uncaught at boot). Capture it as a
        // pending CREATE_ROLE CR and return a non-persisting phantom handle. See
        // IgaMigrationRoleCapture.
        if (IgaMigrationRoleCapture.isActive(igaSession, realm)) {
            return new IgaMigrationRoleCapture(igaSession).captureRealmRole(realm, id, name);
        }
        // partialImport batch governance for REALM ROLE. Same gap
        // class as createGroup: under POST /partialImport, KC's
        // RolesPartialImport.doImport → RepresentationToModel.importRoles →
        // createRole calls realm.addRole(...) (→ here) then applies
        // setDescription/setAttribute CONDITIONALLY and the composites only on
        // a SECOND pass via addComposites; createRole/importRoles NEVER calls
        // role.getName() on the returned adapter, so the single-entity
        // IgaRoleAdapter#getName terminal seam is never reached on the import
        // path (role ungoverned + capture-mode scratch role on the veto path).
        // Fix: identical deferred-harvest mechanism as createGroup / the 5-arg
        // addUser import branch — real scratch role via super, capture-mode
        // adapter (per-setter + composites still pass through to the real
        // model so RealmRolesPartialImport.getModelId resolves a real id),
        // markImportDeferred() makes getName() a pure pass-through, and the
        // CREATE_ROLE row is harvested ONCE for the batch by the
        // BatchEmitTransaction (registerImportRole). No per-entity throw.
        if (IgaImportMode.isImportMode(igaSession, realm)) {
            RoleModel base = super.addRealmRole(realm, id, name);
            if (base == null) return null;
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity == null) return base;
            log.infof("IGA multi-entity: capture CREATE_ROLE (realm) via "
                    + "partialImport RepresentationToModel.importRoles for "
                    + "name=%s (uuid=%s) — capture-mode adapter registered "
                    + "with the batch (deferred-harvest; role create proceeds "
                    + "so RealmRolesPartialImport.getModelId resolves)",
                    name, base.getId());
            IgaRoleAdapter adapter = new IgaRoleAdapter(igaSession, realm, em,
                    entity, /*captureMode=*/ true, /*clientUuid=*/ null,
                    /*clientId=*/ null);
            IgaImportMode.registerImportRole(igaSession, realm, adapter);
            adapter.markImportDeferred();
            return adapter;
        }
        if (isIgaActive(realm)) {
            // Model-layer accumulate-then-veto, same proven mechanism as
            // addClient/createGroup. Create the REAL (scratch) RoleEntity via
            // super so Keycloak's RoleContainerResource.createRole can apply the
            // COMPLETE incoming RoleRepresentation (description, attributes AND
            // composites) to a genuine RoleAdapter. The IgaRoleAdapter is
            // returned in capture mode: setDescription/setAttribute fall through
            // to the real adapter, addCompositeRole falls through AND records
            // each composite child's identity (because
            // ModelToRepresentation.toRepresentation(RoleModel) does NOT
            // serialize composites — KC 26.5.5
            // ModelToRepresentation), and the LAST unconditional model
            // call KC makes in createRole — role.getName() at
            // RoleContainerResource.createRole, AFTER setDescription,
            // the setAttribute loop and the conditional
            // addCompositeRole loop — is the terminal seam where the
            // now-complete model is snapshotted into a RoleRepresentation
            // (base via ModelToRepresentation.toRepresentation PLUS
            // setComposite(true)+setComposites(...) reconstructed from the
            // recorded addCompositeRole calls), the CREATE_ROLE change request
            // (with full REP_JSON) is written in a separate transaction, the
            // REQUEST tx is marked rollback-only and IgaPendingApprovalException
            // is thrown (→ HTTP 202 + Location). The scratch role + composite
            // links are discarded by the request-tx rollback exactly as in
            // IgaClientAdapter. See IgaRoleAdapter capture-mode javadoc.
            RoleModel base = super.addRealmRole(realm, id, name);
            if (base == null) return null;
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity == null) return base;
            log.debugf("IGA capture CREATE_ROLE: scratch realm-role entity created for name=%s "
                    + "(uuid=%s) — accumulating full representation until the model-layer "
                    + "terminal seam (RoleContainerResource.createRole#getName)",
                    name, base.getId());
            return new IgaRoleAdapter(igaSession, realm, em, entity, /*captureMode=*/ true,
                    /*clientUuid=*/ null, /*clientId=*/ null);
        }
        RoleModel base = super.addRealmRole(realm, id, name);
        if (base == null) return null;
        RoleEntity entity = em.find(RoleEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaRoleAdapter(igaSession, realm, em, entity);
    }

    @Override
    public RoleModel addClientRole(ClientModel client, String name) {
        return addClientRole(client, KeycloakModelUtils.generateId(), name);
    }

    @Override
    public RoleModel addClientRole(ClientModel client, String id, String name) {
        RealmModel realm = client.getRealm();
        // TIDECLOAK: migration-capture (see addRealmRole / IgaMigrationRoleCapture). The
        // 26.7.0 org-admin roles (view-/manage-/query-organizations) are created here.
        if (IgaMigrationRoleCapture.isActive(igaSession, realm)) {
            return new IgaMigrationRoleCapture(igaSession).captureClientRole(realm, client, id, name);
        }
        // partialImport batch governance for CLIENT ROLE. Same gap
        // class as addRealmRole: under POST /partialImport, KC's
        // RolesPartialImport.doImport → RepresentationToModel.importRoles
        // (client-roles branch) calls
        // client.addRole(...) (→ here) then conditional setDescription/
        // setAttribute and second-pass addComposites; getName() is never
        // called on the returned adapter. Fix mirrors addRealmRole, with the
        // owning-client linkage carried in the row exactly as the
        // single-entity client-role capture does (CLIENT_UUID/CLIENT_ID) so
        // IgaReplayDispatcher.resolveClient/replayCreateRole is byte-unchanged.
        if (IgaImportMode.isImportMode(igaSession, realm)) {
            RoleModel base = super.addClientRole(client, id, name);
            if (base == null) return null;
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity == null) return base;
            log.infof("IGA multi-entity: capture CREATE_ROLE (client) via "
                    + "partialImport RepresentationToModel.importRoles for "
                    + "name=%s (uuid=%s, clientUuid=%s, clientId=%s) — "
                    + "capture-mode adapter registered with the batch "
                    + "(deferred-harvest; role create proceeds so "
                    + "ClientRolesPartialImport.getModelId resolves)",
                    name, base.getId(), client.getId(), client.getClientId());
            IgaRoleAdapter adapter = new IgaRoleAdapter(igaSession, realm, em,
                    entity, /*captureMode=*/ true,
                    /*clientUuid=*/ client.getId(),
                    /*clientId=*/ client.getClientId());
            IgaImportMode.registerImportRole(igaSession, realm, adapter);
            adapter.markImportDeferred();
            return adapter;
        }
        if (isIgaActive(realm)) {
            // Same model-layer accumulate-then-veto as addRealmRole; the only
            // difference is the rowsJson client linkage so replay's
            // resolveClient + replayCreateRole(clientRole=true) path can find
            // the owning client. rowsJson contract (must match
            // IgaReplayDispatcher.resolveClient/replayCreateRole):
            // CLIENT_UUID = client UUID (resolveClient prefers it),
            // CLIENT_ID = human clientId (never a UUID), CLIENT_ROLE = true.
            RoleModel base = super.addClientRole(client, id, name);
            if (base == null) return null;
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity == null) return base;
            log.debugf("IGA capture CREATE_ROLE: scratch client-role entity created for name=%s "
                    + "(uuid=%s, clientUuid=%s, clientId=%s) — accumulating full representation "
                    + "until the model-layer terminal seam (RoleContainerResource.createRole#getName)",
                    name, base.getId(), client.getId(), client.getClientId());
            return new IgaRoleAdapter(igaSession, realm, em, entity, /*captureMode=*/ true,
                    /*clientUuid=*/ client.getId(), /*clientId=*/ client.getClientId());
        }
        RoleModel base = super.addClientRole(client, id, name);
        if (base == null) return null;
        RoleEntity entity = em.find(RoleEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaRoleAdapter(igaSession, realm, em, entity);
    }

    @Override
    public RoleModel getRoleById(RealmModel realm, String id) {
        RoleModel base = super.getRoleById(realm, id);
        if (base == null) return null;
        RoleEntity entity = em.find(RoleEntity.class, id);
        if (entity == null) return base;
        return new IgaRoleAdapter(igaSession, realm, em, entity);
    }

    // -------------------------------------------------------------------------
    // Role-by-NAME lookups — normally left to JpaRealmProvider (returning a plain
    // RoleAdapter). During a Keycloak model migration ONLY, wrap the result in an
    // IgaRoleAdapter so a composite-add the migrator performs on an EXISTING role
    // (MigrationUtils.addAdminRole: realm.getRole("admin")/client.getRole("realm-admin")
    // .addCompositeRole(newOrgRole)) is intercepted at IgaRoleAdapter.addCompositeRole
    // and captured as an ADD_COMPOSITE CR — instead of a plain RoleAdapter persisting a
    // CompositeRoleEntity that references the not-yet-committed phantom child (FK-fail at
    // the outer flush) UNSIGNED. The StackWalker gate keeps ordinary runtime lookups
    // (token issuance, admin edits) on the unwrapped fast path. Phantom (not-yet-committed)
    // roles are never wrapped here: super.get*Role queries the DB and returns null for
    // them, so core's null-guarded addQueryCompositeRoles still skips cleanly.
    // -------------------------------------------------------------------------

    @Override
    public RoleModel getRealmRole(RealmModel realm, String name) {
        RoleModel base = super.getRealmRole(realm, name);
        if (base != null && IgaMigrationContext.isOnKeycloakMigrationPath()) {
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity != null) return new IgaRoleAdapter(igaSession, realm, em, entity);
        }
        return base;
    }

    @Override
    public RoleModel getClientRole(ClientModel client, String name) {
        RoleModel base = super.getClientRole(client, name);
        if (base != null && IgaMigrationContext.isOnKeycloakMigrationPath()) {
            RoleEntity entity = em.find(RoleEntity.class, base.getId());
            if (entity != null) return new IgaRoleAdapter(igaSession, client.getRealm(), em, entity);
        }
        return base;
    }

    // -------------------------------------------------------------------------
    // CLIENT
    // -------------------------------------------------------------------------

    @Override
    public ClientModel addClient(RealmModel realm, String clientId) {
        return addClient(realm, KeycloakModelUtils.generateId(), clientId);
    }

    @Override
    public ClientModel addClient(RealmModel realm, String id, String clientId) {
        // partialImport batch governance for CLIENT. This branch MUST
        // come BEFORE the single-entity isIgaActive() capture return and is
        // strictly gated by the import-mode predicate; the single-entity
        // admin-create path below is unchanged.
        //
        // Mechanism (mirrors createGroup / addRealmRole / addClientRole /
        // 5-arg addUser exactly): under POST /partialImport,
        // PartialImportManager.saveResources → ClientsPartialImport.doImport →
        // ClientsPartialImport.create calls RepresentationToModel.createClient
        // which in turn calls
        // realm.addClient(rep.getId(), rep.getClientId()) (→ here). KC's very
        // next call after create() returns is ClientsPartialImport.getModelId:
        // `realm.getClientByClientId(
        // getName(clientRep)).getId()`, where getName(clientRep) ==
        // clientRep.getClientId(). That lookup MUST resolve in the nested
        // import session — so we persist the REAL scratch ClientEntity via
        // super.addClient (em.persist+flush in JpaRealmProvider.addClient)
        // exactly like the single-entity branch already does, and return a
        // capture-mode IgaClientAdapter whose every per-setter / every
        // updateClient override falls through to the real ClientAdapter
        // (captureMode bypasses isIgaActive in every override; the terminal
        // updateClient() seam is gated on importDeferred to be a pure pass-
        // through here so KC's createClient finishes normally and the
        // resource-level getModelId lookup succeeds against the persisted
        // scratch client). The CREATE_CLIENT row is harvested ONCE at
        // batch-emit time (buildImportClientPendingCr →
        // ModelToRepresentation.toRepresentation on the live pass-through
        // model AFTER RepresentationToModel.createClient has applied every
        // updateClientProperties field / protocol-mapper / scope / final
        // updateClient). The
        // whole nested import tx is then vetoed by the BatchEmit prepare-seam
        // throw (DefaultKeycloakTransactionManager.commit → rollback)
        // so the scratch client + its mappers + scope links + redirectUri /
        // webOrigin rows are discarded atomically; one 202 + Location is
        // returned by IgaPendingApprovalExceptionMapper.
        if (IgaImportMode.isImportMode(igaSession, realm)) {
            ClientModel base = super.addClient(realm, id, clientId);
            if (base == null) return null;
            ClientEntity entity = em.find(ClientEntity.class, base.getId());
            if (entity == null) return base;
            log.infof("IGA multi-entity: capture CREATE_CLIENT via partialImport "
                    + "ClientsPartialImport.create → RepresentationToModel."
                    + "createClient for clientId=%s (uuid=%s) — scratch client "
                    + "persisted via super (em.persist+flush, queryable by "
                    + "clientId in the nested import session so KC's "
                    + "ClientsPartialImport.getModelId — "
                    + "realm.getClientByClientId(clientId).getId() — "
                    + "resolves); capture-mode adapter is pass-through to the "
                    + "real ClientAdapter and registered for deferred-harvest "
                    + "at the BatchEmit prepare seam (the single-entity "
                    + "updateClient terminal seam is inert for this client)",
                    clientId, base.getId());
            IgaClientAdapter adapter = new IgaClientAdapter(realm, em, igaSession,
                    entity, /*captureMode=*/ true);
            IgaImportMode.registerImportClient(igaSession, realm, adapter);
            adapter.markImportDeferred();
            return adapter;
        }
        if (isIgaActive(realm)) {
            // Model-layer accumulate-then-veto (replaces the dead JAX-RS
            // IgaRepresentationCaptureFilter — provider-jar @Provider
            // ContainerRequestFilters are never discovered by Keycloak's
            // RESTEasy runtime, see report). We do NOT throw here any more.
            //
            // Instead create the REAL (scratch) ClientEntity via super so
            // Keycloak's RepresentationToModel.createClient can apply the
            // COMPLETE incoming ClientRepresentation (webOrigins, redirectUris,
            // attributes, protocol mappers, client scopes, flow flags) to a
            // genuine ClientAdapter. The IgaClientAdapter is returned in
            // capture mode: every per-setter override falls through to the real
            // adapter, and the LAST mutation KC makes in that path —
            // ClientModel.updateClient() (RepresentationToModel.createClient,
            // KC 26.5.5) — is the terminal seam where the now
            // complete model is snapshotted to a ClientRepresentation, the
            // CREATE_CLIENT change request (with full REP_JSON) is written in a
            // separate transaction, the REQUEST transaction is marked
            // rollback-only (igaSession.getTransactionManager()
            // .setRollbackOnly()) and IgaPendingApprovalException is thrown
            // (→ HTTP 202). The scratch entity is never committed: the
            // rollback-only flag makes DefaultKeycloakSession#close() roll the
            // request tx back instead of committing it (mapping the exception
            // to a 202 CONSUMES it, so without the explicit flag close() would
            // commit and leak the scratch client). Throwing LATE (full graph
            // built) is what avoids the original
            // TransientPropertyValueException/cascade.
            ClientModel base = super.addClient(realm, id, clientId);
            if (base == null) return null;
            ClientEntity entity = em.find(ClientEntity.class, base.getId());
            if (entity == null) return base;
            log.debugf("IGA capture CREATE_CLIENT: scratch client entity created for clientId=%s "
                    + "(uuid=%s) — accumulating full representation until the model-layer "
                    + "terminal seam (updateClient)", clientId, base.getId());
            return new IgaClientAdapter(realm, em, igaSession, entity, /*captureMode=*/ true);
        }
        ClientModel base = super.addClient(realm, id, clientId);
        if (base == null) return null;
        ClientEntity entity = em.find(ClientEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaClientAdapter(realm, em, igaSession, entity);
    }

    @Override
    public ClientModel getClientById(RealmModel realm, String id) {
        ClientModel base = super.getClientById(realm, id);
        if (base == null) return null;
        ClientEntity entity = em.find(ClientEntity.class, id);
        if (entity == null) return base;
        return new IgaClientAdapter(realm, em, igaSession, entity);
    }

    @Override
    public ClientModel getClientByClientId(RealmModel realm, String clientId) {
        ClientModel base = super.getClientByClientId(realm, clientId);
        if (base == null) return null;
        if (base.getId() == null) return base;
        ClientEntity entity = em.find(ClientEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaClientAdapter(realm, em, igaSession, entity);
    }

    // -------------------------------------------------------------------------
    // CLIENT-SCOPE ATTACH / DETACH (CLIENT_SCOPE_CLIENT linkage)
    //
    // The capture seam for "attach a client scope to a client" lives HERE, at
    // the provider layer, NOT on IgaClientAdapter. With the infinispan cache ON
    // (the production config), the admin route
    //   PUT /admin/realms/{realm}/clients/{uuid}/default-client-scopes/{scopeId}
    //     → ClientResource.addDefaultClientScope
    //     → client.addClientScope(scope, defaultScope)   [CacheClientAdapter]
    //     → cacheSession.addClientScopes(realm, client, singleton(scope), def)
    //     → RealmCacheSession.addClientScopes
    //     → getClientDelegate().addClientScopes(...)      [== this provider]
    // bypasses the ClientModel delegate entirely, so the old
    // IgaClientAdapter.addClientScope override is dead code (never hit at
    // runtime under cache). The same routing applies to the singular cache
    // adapter calls KC's own create flow makes (RepresentationToModel
    // .updateClientScopes → client.addClientScope, ClientManager
    // .enableServiceAccount → client.addClientScope) and the optional-scope and
    // DELETE routes. So a single override of the provider-interface
    // addClientScopes(Set)/removeClientScope on this class governs ALL of them.
    //
    // Design (approved):
    //  * One addClientScopes(Set) call → ONE ASSIGN_SCOPE CR carrying ALL scopes
    //    in the set, one row per scope (the admin REST route passes a singleton,
    //    so it naturally becomes a 1-row CR; the batch matters for the Set model
    //    path, e.g. AbstractLoginProtocolFactory.addDefaultClientScopes).
    //  * removeClientScope(one) → ONE REMOVE_SCOPE CR, one row.
    //  * Default scopes auto-attached DURING client creation are already folded
    //    into the CREATE_CLIENT CR's REP_JSON (RepresentationToModel.createClient
    //    serializes default/optional scope links), and the service-account-enable
    //    path attaches scopes as part of client setup — so we SUPPRESS standalone
    //    ASSIGN_SCOPE capture on those paths (pass straight through to super) and
    //    only govern LATER, admin-initiated attach/detach on an already-existing
    //    client. Suppression frames (StackWalker, see isOnClientCreationPath):
    //    RepresentationToModel.{createClient,updateClientScopes,
    //    addClientScopeToClient}, ClientManager.{createClient,enableServiceAccount}
    //    and AbstractLoginProtocolFactory.addDefaultClientScopes.
    //  * Replay: IgaReplayDispatcher already handles ASSIGN_SCOPE/REMOVE_SCOPE
    //    by iterating ALL rows (replayRelationship/replayRevoke), so a multi-row
    //    CR replays each scope link + stamps each ClientScopeClientMappingEntity
    //    .attestation. No replay change was needed.
    // -------------------------------------------------------------------------

    @Override
    public void addClientScopes(RealmModel realm, ClientModel client,
                                Set<ClientScopeModel> clientScopes, boolean defaultScope) {
        // Pass-through when IGA is not the governing authority for this write:
        // IGA disabled, replay (IGA_REPLAY_ACTIVE), or a partialImport/import
        // frame on the stack — the SAME gating the other IgaRealmProvider
        // overrides use (isIgaActive + IgaImportMode.isImportMode).
        if (!isIgaActive(realm) || IgaImportMode.isImportMode(igaSession, realm)) {
            super.addClientScopes(realm, client, clientScopes, defaultScope);
            return;
        }
        // Suppress standalone capture on the client-creation / service-account
        // path: those scope links are already governed by the CREATE_CLIENT CR
        // (default/optional scopes ride in its REP_JSON) and must not block or
        // double-govern client creation.
        if (isOnClientCreationPath()) {
            log.debugf("IGA ASSIGN_SCOPE suppressed on client-creation path for "
                    + "client uuid=%s (%d scope(s)) — governed by CREATE_CLIENT CR",
                    client.getId(), clientScopes == null ? 0 : clientScopes.size());
            super.addClientScopes(realm, client, clientScopes, defaultScope);
            return;
        }
        if (clientScopes == null || clientScopes.isEmpty()) {
            // Nothing to govern; let super no-op faithfully.
            super.addClientScopes(realm, client, clientScopes, defaultScope);
            return;
        }

        // SYSTEM baseline-config suppression (firstAdmin only): the tide-claims identity scope
        // being attached to a BUILT-IN/stock client (account, account-console, admin-cli, broker,
        // realm-management, security-admin-console) is system/baseline config filed by the
        // IgaSystemProvisioner backfill / re-applied idempotently by VendorResource keygen
        // (confirmInitialVRK → provisionTideClaimsScope) — NOT an admin-authored governed change.
        // Capturing-and-throwing it here (IgaPendingApprovalException) WEDGES VRK keygen. While the
        // realm is in firstAdmin (the single-signer bootstrap window), apply it DIRECTLY instead —
        // it lands in the un-governed baseline the firstAdmin signer / ADOPT scan already attests,
        // exactly like the client-creation-path scope links above. Post-flip (multiAdmin) this is a
        // no-op and the normal governed capture below applies. Gate is tight: ALL scopes must be
        // tide-claims AND the client must be built-in; anything else falls through to capture.
        if (isSystemTideClaimsAttachInFirstAdmin(realm, client, clientScopes)) {
            log.infof("IGA ASSIGN_SCOPE auto-applied (firstAdmin system baseline): tide-claims scope "
                    + "onto built-in client %s (uuid=%s) — not captured (would wedge keygen).",
                    client.getClientId(), client.getId());
            super.addClientScopes(realm, client, clientScopes, defaultScope);
            return;
        }

        // tide-mcp-login must never carry the stock "roles" scope. Refuse a governed
        // attach of it, so no later commit can bring it back.
        if (org.tidecloak.iga.services.TideMcpClientProvisioner.TIDE_MCP_CLIENT_ID
                .equals(client.getClientId())) {
            for (ClientScopeModel scope : clientScopes) {
                if (org.tidecloak.iga.services.TideMcpClientProvisioner.ROLES_SCOPE_NAME
                        .equals(scope.getName())) {
                    throw new org.keycloak.models.ModelValidationException(
                            "The tide-mcp-login client cannot have the roles client scope");
                }
            }
        }

        // Governed admin-initiated attach: emit ONE ASSIGN_SCOPE CR carrying all
        // scopes as multiple rows, then defer persistence to commit/replay.
        String clientUuid = client.getId();
        String clientId = client.getClientId();
        List<Map<String, Object>> rows = new ArrayList<>();
        for (ClientScopeModel scope : clientScopes) {
            // Row shape MUST match IgaReplayDispatcher ASSIGN_SCOPE consumption:
            // CLIENT_UUID = client UUID (stamp key + resolveClient), CLIENT_ID =
            // human clientId, SCOPE_ID = scope UUID, DEFAULT_SCOPE flag.
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("CLIENT_UUID", clientUuid);
            row.put("CLIENT_ID", clientId);
            row.put("SCOPE_ID", scope.getId());
            row.put("DEFAULT_SCOPE", defaultScope);
            rows.add(row);
        }
        log.debugf("IGA capture ASSIGN_SCOPE: client uuid=%s clientId=%s — %d scope(s) "
                + "in one CR (defaultScope=%s)", clientUuid, clientId, rows.size(), defaultScope);
        recordAndThrow(realm, "CLIENT", clientUuid, "ASSIGN_SCOPE", rows);
    }

    /**
     * True iff this is the SYSTEM tide-claims baseline attach that firstAdmin should apply
     * directly rather than capture: the realm is in firstAdmin mode AND the target client is a
     * built-in/stock client ({@link org.tidecloak.iga.services.IgaSystemEntityFilter#BUILTIN_CLIENT_IDS})
     * AND every scope being attached is the {@code tide-claims} identity scope. Any other
     * combination (a custom client, or any non-tide-claims scope in the set) returns {@code false}
     * → normal governed capture. Mirrors the {@code IgaFirstAdminAutoCommit} ASSIGN_SCOPE gate so
     * the inline-applied set and the auto-committable set are the same shape.
     */
    private boolean isSystemTideClaimsAttachInFirstAdmin(RealmModel realm, ClientModel client,
                                                         Set<ClientScopeModel> clientScopes) {
        if (client == null || clientScopes == null || clientScopes.isEmpty()) {
            return false;
        }
        if (!org.tidecloak.iga.services.IgaSystemEntityFilter.BUILTIN_CLIENT_IDS
                .contains(client.getClientId())) {
            return false;
        }
        if (!org.tidecloak.iga.attestors.TideAttestor.isFirstAdminMode(igaSession, realm)) {
            return false;
        }
        for (ClientScopeModel scope : clientScopes) {
            if (scope == null || !org.tidecloak.iga.services.IgaSystemEntityFilter.TIDE_CLAIMS_SCOPE_NAME
                    .equals(scope.getName())) {
                return false;
            }
        }
        return true;
    }

    @Override
    public void removeClientScope(RealmModel realm, ClientModel client, ClientScopeModel clientScope) {
        if (!isIgaActive(realm) || IgaImportMode.isImportMode(igaSession, realm)) {
            super.removeClientScope(realm, client, clientScope);
            return;
        }
        // updateClientScopes (on the create path) can also call removeClientScope
        // while reconciling default/optional sets; suppress those exactly like
        // the attach side so client creation is never blocked/double-governed.
        if (isOnClientCreationPath()) {
            log.debugf("IGA REMOVE_SCOPE suppressed on client-creation path for "
                    + "client uuid=%s scope=%s — governed by CREATE_CLIENT CR",
                    client.getId(), clientScope == null ? null : clientScope.getId());
            super.removeClientScope(realm, client, clientScope);
            return;
        }
        if (clientScope == null) {
            super.removeClientScope(realm, client, clientScope);
            return;
        }
        String clientUuid = client.getId();
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("CLIENT_UUID", clientUuid);
        row.put("CLIENT_ID", client.getClientId());
        row.put("SCOPE_ID", clientScope.getId());
        log.debugf("IGA capture REMOVE_SCOPE: client uuid=%s scope=%s",
                clientUuid, clientScope.getId());
        recordAndThrow(realm, "CLIENT", clientUuid, "REMOVE_SCOPE", List.of(row));
    }

    /**
     * StackWalker discriminator: are we executing inside Keycloak's
     * client-creation (or service-account-enable) flow, where default/optional
     * client scopes are auto-attached and are ALREADY governed by the
     * CREATE_CLIENT change request? Mirrors the StackWalker idiom used by
     * {@code IgaUserAdapter}/{@code IgaImportMode.inPartialImport} — matches if
     * ANY of the create-path frames is present ANYWHERE on the current stack.
     *
     * <p>Suppression frames (KC 26.5.5):
     * <ul>
     *   <li>{@code RepresentationToModel.createClient} — POST {realm}/clients
     *       and replay; its {@code updateClientScopes} →
     *       {@code addClientScopeToClient} → {@code client.addClientScope}
     *       lands here via the cache adapter.</li>
     *   <li>{@code RepresentationToModel.updateClientScopes} /
     *       {@code addClientScopeToClient} — the actual frames that call
     *       {@code addClientScope}/{@code removeClientScope} during create.</li>
     *   <li>{@code ClientManager.createClient} — the services-layer create
     *       entry point.</li>
     *   <li>{@code ClientManager.enableServiceAccount} — attaches the
     *       service-account scope (ClientManager,
     *       {@code client.addClientScope(serviceAccountScope, true)}).</li>
     *   <li>{@code AbstractLoginProtocolFactory.addDefaultClientScopes}
     *       (server-spi-private) — the protocol-factory hook that calls
     *       {@code client.addClientScopes(Set, boolean)} directly via a
     *       Consumer lambda (so the frame may be the synthetic
     *       {@code lambda$addDefaultClientScopes$N}); matched by class-name
     *       prefix so the lambda frame counts too.</li>
     * </ul>
     * The governed admin route ({@code ClientResource.addDefaultClientScope} /
     * {@code addOptionalClientScope} on an already-existing client) carries NONE
     * of these frames, so it is correctly NOT suppressed.
     */
    private boolean isOnClientCreationPath() {
        return StackWalker.getInstance(StackWalker.Option.RETAIN_CLASS_REFERENCE)
                .walk(frames -> frames.anyMatch(f -> {
                    String cn = f.getDeclaringClass().getName();
                    String mn = f.getMethodName();
                    if ("org.keycloak.models.utils.RepresentationToModel".equals(cn)
                            && ("createClient".equals(mn)
                                || "updateClientScopes".equals(mn)
                                || "addClientScopeToClient".equals(mn))) {
                        return true;
                    }
                    if ("org.keycloak.services.managers.ClientManager".equals(cn)
                            && ("createClient".equals(mn)
                                || "enableServiceAccount".equals(mn))) {
                        return true;
                    }
                    // AbstractLoginProtocolFactory.addDefaultClientScopes calls
                    // addClientScopes via a Consumer lambda, so the on-stack
                    // frame may be a synthetic lambda$addDefaultClientScopes$N
                    // on the same declaring class — match by class-name prefix.
                    return cn.startsWith(
                            "org.keycloak.protocol.AbstractLoginProtocolFactory");
                }));
    }

    // -------------------------------------------------------------------------
    // CLIENT SCOPE
    // -------------------------------------------------------------------------

    @Override
    public ClientScopeModel addClientScope(RealmModel realm, String id, String name) {
        // partialImport batch governance for CLIENT_SCOPE
        // (defensive parity with addClient). This branch
        // MUST come BEFORE the single-entity isIgaActive() capture return and
        // is strictly gated by the import-mode predicate; the single-entity
        // admin-create path below is unchanged.
        //
        // PartialImportManager
        // registers ONLY ClientsPartialImport / RolesPartialImport /
        // IdentityProvidersPartialImport / IdentityProviderMappersPartialImport
        // / GroupsPartialImport / UsersPartialImport — there is NO
        // ClientScopesPartialImport in the partialimport package, so no
        // current per-type partialImport handler reaches addClientScope. This
        // branch is therefore cheap insurance against (a) future KC versions
        // that add ClientScopesPartialImport, and (b) any indirect
        // multi-entity import path (export/import util, future SPI) that
        // could call addClientScope under a partialImport frame.
        //
        // Mechanism (mirrors addClient exactly): persist the REAL scratch
        // ClientScopeEntity via super.addClientScope (so any inbound resolve
        // by id or by name works in the nested import session — same
        // precondition the single-entity branch already establishes). Return
        // a capture-mode IgaClientScopeAdapter whose per-setter / per-mapper
        // overrides accumulate into capturedRep/capturedMappers/
        // capturedAttributes AND pass through to the real ClientScopeAdapter;
        // the terminal getId() seam is gated on importDeferred to be a pure
        // pass-through here (so KC's createClientScope finishes normally).
        // The CREATE_CLIENT_SCOPE row is harvested ONCE at batch-emit time
        // (buildImportClientScopePendingCr from the SAME accumulator the
        // single-entity getId seam emits from, so REP_JSON is byte-identical
        // and IgaReplayDispatcher.replayCreateClientScope is byte-unchanged).
        // The nested import tx is vetoed by the BatchEmit prepare-seam throw
        // — the scratch scope + mappers + attributes are discarded
        // atomically; one 202 + Location is returned.
        if (IgaImportMode.isImportMode(igaSession, realm)) {
            String resolvedId = (id != null) ? id : KeycloakModelUtils.generateId();
            ClientScopeModel base = super.addClientScope(realm, resolvedId, name);
            if (base == null) return null;
            ClientScopeEntity entity = em.find(ClientScopeEntity.class, base.getId());
            if (entity == null) return base;
            log.infof("IGA multi-entity: capture CREATE_CLIENT_SCOPE via "
                    + "partialImport / multi-entity import for name=%s "
                    + "(uuid=%s) — scratch client-scope persisted via super "
                    + "(em.persist+flush, queryable in the nested import "
                    + "session); capture-mode adapter is pass-through to the "
                    + "real ClientScopeAdapter and registered for deferred-"
                    + "harvest at the BatchEmit prepare seam (DEFENSIVE "
                    + "PARITY: KC 26.5.5 has no ClientScopesPartialImport so "
                    + "no per-type partialImport handler reaches this branch "
                    + "today; the single-entity getId terminal seam is inert "
                    + "for this scope)",
                    name, base.getId());
            IgaClientScopeAdapter adapter = new IgaClientScopeAdapter(realm, em,
                    igaSession, entity, /*captureMode=*/ true);
            IgaImportMode.registerImportClientScope(igaSession, realm, adapter);
            adapter.markImportDeferred();
            return adapter;
        }
        if (isIgaActive(realm)) {
            // Model-layer accumulate-then-veto — the SAME proven mechanism as
            // addRealmRole/addClientRole/addClient/createGroup (replaces the
            // dead JAX-RS IgaRepresentationCaptureFilter.pendingRepJson early
            // throw; provider-jar @Provider request filters are never
            // discovered by Keycloak's RESTEasy runtime, see the addClient
            // comment). Create the REAL (scratch)
            // ClientScopeEntity via super so Keycloak's
            // RepresentationToModel.createClientScope (invoked by
            // ClientScopesResource.createClientScope) can apply the
            // COMPLETE incoming ClientScopeRepresentation (name, description,
            // protocol, protocol mappers WITH full config, attributes) to a
            // genuine ClientScopeAdapter. The IgaClientScopeAdapter is returned
            // in capture mode: every per-setter/mapper override falls straight
            // through to the real adapter, and the FIRST unconditional model
            // call KC makes AFTER the conditional-only createClientScope body —
            // clientScope.getId() at ClientScopesResource.createClientScope
            // (adminEvent.resourcePath, then Response.created) — is the terminal
            // seam where the now-complete model is snapshotted to a
            // ClientScopeRepresentation via
            // ModelToRepresentation.toRepresentation(ClientScopeModel) (which —
            // unlike role's composites — DOES serialize name, description,
            // protocol, protocolMappers WITH full config, AND attributes, so NO
            // field accumulation is needed), the CREATE_CLIENT_SCOPE change request
            // (with full REP_JSON) is written in a separate transaction, the
            // REQUEST transaction is marked rollback-only and
            // IgaPendingApprovalException is thrown (→ HTTP 202 + Location).
            // The scratch scope + its protocol mappers + attributes are
            // discarded by the request-tx rollback exactly as in
            // IgaClientAdapter. See IgaClientScopeAdapter capture-mode javadoc.
            String resolvedId = (id != null) ? id : KeycloakModelUtils.generateId();
            ClientScopeModel base = super.addClientScope(realm, resolvedId, name);
            if (base == null) return null;
            ClientScopeEntity entity = em.find(ClientScopeEntity.class, base.getId());
            if (entity == null) return base;
            log.debugf("IGA capture CREATE_CLIENT_SCOPE: scratch client-scope entity created for "
                    + "name=%s (uuid=%s) — accumulating full representation until the model-layer "
                    + "terminal seam (ClientScopesResource.createClientScope#getId)",
                    name, base.getId());
            return new IgaClientScopeAdapter(realm, em, igaSession, entity, /*captureMode=*/ true);
        }
        ClientScopeModel base = super.addClientScope(realm, id, name);
        if (base == null) return null;
        ClientScopeEntity entity = em.find(ClientScopeEntity.class, base.getId());
        if (entity == null) return base;
        return new IgaClientScopeAdapter(realm, em, igaSession, entity);
    }

    @Override
    public ClientScopeModel getClientScopeById(RealmModel realm, String id) {
        ClientScopeModel base = super.getClientScopeById(realm, id);
        if (base == null) return null;
        ClientScopeEntity entity = em.find(ClientScopeEntity.class, id);
        if (entity == null) return base;
        return new IgaClientScopeAdapter(realm, em, igaSession, entity);
    }

    // -------------------------------------------------------------------------
    // WHOLE-ENTITY DELETES — govern role/group/client/client-scope deletes
    // (capture → approve → replay-delete-on-commit). Each mirrors
    // IgaOrganizationProvider.remove exactly: gate on isIgaActive (IGA-on and NOT
    // vendor-provisioning and NOT IGA_REPLAY_ACTIVE) → file a DELETE_* CR and
    // throw IgaPendingApprovalException (→ 202; request tx rolled back so the
    // entity survives while PENDING). The real delete runs at commit via the
    // matching IgaReplayDispatcher.replayDelete* handler under IGA_REPLAY_ACTIVE
    // (isIgaActive false → these overrides pass straight through to super).
    // System/default entities are GOVERNED too (no hard block) — the only
    // pass-through is the vendor-provisioning bypass + IGA-off, both folded into
    // isIgaActive.
    // -------------------------------------------------------------------------

    @Override
    public boolean removeRole(RoleModel role) {
        if (role != null) {
            // removeRole takes no RealmModel arg; derive it from the role's
            // container exactly as JpaRealmProvider.removeRole does, so the IGA
            // gate sees the correct realm.
            RealmModel realm = (role.getContainer() instanceof RealmModel rm)
                    ? rm
                    : (role.getContainer() instanceof ClientModel cm ? cm.getRealm() : null);
            if (realm != null && isIgaActive(realm)) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("ROLE_ID", role.getId());
                row.put("ROLE_NAME", role.getName());
                row.put("CLIENT_ROLE", role.isClientRole());
                row.put("CONTAINER_ID", role.getContainerId());
                row.put("REALM_ID", realm.getId());
                // Unwind every direct reference first. DELETE_ROLE waits on those CRs.
                recordAndThrow(realm, "ROLE", role.getId(), "DELETE_ROLE", List.of(row),
                        (em, service) -> fileUnassignments(em, service, realm, Set.of(role.getId()), null));
                return false; // unreachable
            }
        }
        return super.removeRole(role);
    }

    /** One CR a DELETE_ROLE must wait for. */
    private record Unassign(String entityType, String entityId, String actionType,
                            List<Map<String, Object>> rows) {}

    /**
     * File the CRs that unwind every direct reference to {@code roleIds}: REVOKE_ROLES per
     * user, REMOVE_COMPOSITE per parent composite, GROUP_REVOKE_ROLES per group, and the
     * scope allowlist removals. References between the removed roles, and allowlist entries
     * of {@code ownClientId}, go with the delete, so they are skipped. Returns the CR ids for
     * the delete to depend on. An identical pending CR is reused. If an entity has any other
     * pending CR, throw a conflict before filing anything.
     */
    private List<String> fileUnassignments(EntityManager em, IgaChangeRequestService service,
                                           RealmModel realm, Set<String> roleIds, String ownClientId) {
        List<Unassign> plan = new ArrayList<>();
        for (String roleId : roleIds) {
            for (String userId : idsOf(em, "SELECT urm.user.id FROM UserRoleMappingEntity urm WHERE urm.roleId = :roleId", roleId)) {
                plan.add(new Unassign("USER", userId, "REVOKE_ROLES",
                        List.of(Map.of("USER_ID", userId, "ROLE_ID", roleId))));
            }
            for (String parentId : idsOf(em, "SELECT c.parentRole.id FROM CompositeRoleEntity c WHERE c.childRole.id = :roleId", roleId)) {
                if (roleIds.contains(parentId)) continue;
                plan.add(new Unassign("ROLE", parentId, "REMOVE_COMPOSITE",
                        List.of(Map.of("COMPOSITE", parentId, "CHILD_ROLE", roleId))));
            }
            for (String groupId : idsOf(em, "SELECT g.group.id FROM GroupRoleMappingEntity g WHERE g.roleId = :roleId", roleId)) {
                plan.add(new Unassign("GROUP", groupId, "GROUP_REVOKE_ROLES",
                        List.of(Map.of("GROUP", groupId, "ROLE", roleId))));
            }
            for (String scopeId : idsOf(em, "SELECT m.clientScope.id FROM ClientScopeRoleMappingEntity m WHERE m.role.id = :roleId", roleId)) {
                plan.add(new Unassign("CLIENT_SCOPE", scopeId, "SCOPE_REMOVE_ROLE",
                        List.of(Map.of("SCOPE_ID", scopeId, "ROLE_ID", roleId))));
            }
            for (String clientId : idsOf(em, "SELECT s.clientId FROM ScopeMappingEntity s WHERE s.roleId = :roleId", roleId)) {
                if (clientId.equals(ownClientId)) continue;
                plan.add(new Unassign("CLIENT", clientId, "SCOPE_MAPPING_REMOVE",
                        List.of(Map.of("CLIENT_UUID", clientId, "ROLE_ID", roleId))));
            }
        }
        // Pass 1: check every entity first, so a conflict files nothing.
        List<IgaChangeRequestEntity> dups = new ArrayList<>();
        for (Unassign u : plan) {
            IgaChangeRequestEntity dup = service.findDuplicatePending(
                    realm.getId(), u.entityType(), u.entityId(), u.actionType(), u.rows());
            List<IgaChangeRequestEntity> pending = em.createNamedQuery(
                            "IgaChangeRequest.findPendingByEntity", IgaChangeRequestEntity.class)
                    .setParameter("realmId", realm.getId())
                    .setParameter("entityType", u.entityType())
                    .setParameter("entityId", u.entityId())
                    .getResultList();
            for (IgaChangeRequestEntity other : pending) {
                if (dup == null || !other.getId().equals(dup.getId())) {
                    throw new IgaConflictException(other.getId());
                }
            }
            dups.add(dup);
        }
        // Pass 2: reuse identical pending CRs, file the rest.
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < plan.size(); i++) {
            Unassign u = plan.get(i);
            IgaChangeRequestEntity dup = dups.get(i);
            ids.add(dup != null ? dup.getId()
                    : service.create(realm, u.entityType(), u.entityId(), u.actionType(), u.rows(), null).getId());
        }
        return ids;
    }

    private static List<String> idsOf(EntityManager em, String jpql, String roleId) {
        @SuppressWarnings("unchecked")
        List<String> ids = em.createQuery(jpql).setParameter("roleId", roleId).getResultList();
        return ids;
    }

    @Override
    public boolean removeGroup(RealmModel realm, GroupModel group) {
        if (isIgaActive(realm) && group != null) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("GROUP_ID", group.getId());
            row.put("GROUP_NAME", group.getName());
            row.put("REALM_ID", realm.getId());
            recordAndThrow(realm, "GROUP", group.getId(), "DELETE_GROUP", List.of(row));
            return false; // unreachable
        }
        return super.removeGroup(realm, group);
    }

    @Override
    public boolean removeClient(RealmModel realm, String id) {
        if (isIgaActive(realm) && id != null) {
            ClientModel client = getClientById(realm, id);
            if (client != null) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("CLIENT_UUID", id);
                row.put("CLIENT_ID", client.getClientId());
                row.put("REALM_ID", realm.getId());
                // Unwind the client's roles first. DELETE_CLIENT waits on those CRs.
                Set<String> roleIds = client.getRolesStream().map(RoleModel::getId).collect(Collectors.toSet());
                recordAndThrow(realm, "CLIENT", id, "DELETE_CLIENT", List.of(row),
                        (em, service) -> fileUnassignments(em, service, realm, roleIds, id));
                return false; // unreachable
            }
        }
        return super.removeClient(realm, id);
    }

    @Override
    public boolean removeClientScope(RealmModel realm, String id) {
        if (isIgaActive(realm) && id != null) {
            // The 2-arg whole-entity client-scope delete (ClientScopeResource
            // DELETE {realm}/client-scopes/{id}). NOTE: IgaSystemProvisioner files
            // its OWN DELETE_CLIENT_SCOPE for tide-claims deprovision by calling
            // service.create(...) DIRECTLY — it never routes through this seam — so
            // there is no double-capture. The provisioner also runs under the
            // vendor/system bypass (isVendorProvisioning) which makes isIgaActive
            // false here, and its own pending-guard dedups by scope id.
            ClientScopeModel scope = getClientScopeById(realm, id);
            if (scope != null) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("CLIENT_SCOPE_ID", id);
                row.put("ID", id); // replay reads ID then SCOPE_ID (see replayDeleteClientScope)
                row.put("CLIENT_SCOPE_NAME", scope.getName());
                row.put("REALM_ID", realm.getId());
                recordAndThrow(realm, "CLIENT_SCOPE", id, "DELETE_CLIENT_SCOPE", List.of(row));
                return false; // unreachable
            }
        }
        return super.removeClientScope(realm, id);
    }
}
