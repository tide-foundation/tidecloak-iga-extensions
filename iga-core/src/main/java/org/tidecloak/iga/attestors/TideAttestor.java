package org.tidecloak.iga.attestors;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientScopeModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.OrganizationModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.UserModel;
import org.midgard.Midgard;
import org.midgard.models.ModelRequest;
import org.midgard.models.Policy.ApprovalType;
import org.midgard.models.Policy.ExecutionType;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;
import org.midgard.models.RequestExtensions.AttestationUnitSignRequest;
import org.midgard.models.RequestExtensions.PolicySignRequest;
import org.midgard.models.RequestExtensions.UserIdentityAttestationUnitSignRequest;
import org.midgard.models.SignRequestSettingsMidgard;
import org.midgard.models.SignatureResponse;
import org.tidecloak.iga.crypto.SecretKeys;
import org.tidecloak.iga.producer.IgaScratchUnitBuilder;
import org.tidecloak.iga.producer.RealmAttestationExporter;
import org.tidecloak.iga.producer.spi.UnitColumnMapping;
import org.tidecloak.iga.producer.units.AttestationUnit;
import org.tidecloak.iga.producer.units.GroupRoleMappingSetUnit;
import org.tidecloak.iga.producer.units.ParentType;
import org.tidecloak.iga.producer.units.ProtocolMapperUnit;
import org.tidecloak.iga.producer.units.RoleCompositeChildrenSetUnit;
import org.tidecloak.iga.producer.units.UserGroupMembershipSetUnit;
import org.tidecloak.iga.producer.units.UserRoleMappingSetUnit;
import org.tidecloak.iga.entities.IgaAuthorizationEntity;
import org.tidecloak.iga.entities.IgaAuthorizerEntity;
import org.tidecloak.iga.entities.IgaChangeRequestEntity;
import org.tidecloak.iga.entities.IgaRealmCertEntity;
import org.tidecloak.iga.entities.IgaServerCertDraftEntity;
import org.tidecloak.iga.entities.IgaRolePolicyEntity;
import org.tidecloak.iga.providers.IgaAuthorizerService;
import org.tidecloak.iga.entities.IgaForsetiContractEntity;
import org.tidecloak.iga.providers.IgaChangeRequestService;
import org.tidecloak.iga.providers.IgaForsetiContractService;
import org.tidecloak.iga.providers.GovernedReleaseNameUsedException;
import org.tidecloak.iga.providers.IgaConflictException;
import org.tidecloak.iga.providers.GovernedReleasePlan;
import org.tidecloak.iga.providers.PolicyApprovalRefusedException;
import org.tidecloak.iga.providers.IgaRolePolicyService;
import org.tidecloak.iga.replay.IgaReplayExtension;

import jakarta.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;

/**
 * DUMMY set-signing attestor (id {@code tide}). It implements the FULL
 * per-(table, owner) SET-SIGNING mechanism — owner resolution, post-change-set
 * gathering, deterministic canonicalization, and a single signing swap-point —
 * with only the cryptography stubbed. The real Midgard {@code signClaims()} call
 * swaps in at exactly one method: {@link #sign(byte[])}.
 *
 * <h2>The set-signing model</h2>
 * The signing unit for a LINKAGE table is a per-(table, owner) SET: all rows in
 * that table sharing the same owner key are signed as ONE aggregate. When a row
 * is added or removed, the owner's WHOLE set is re-signed (including/excluding
 * the changed row) and that one signature is written to EVERY row in the owner's
 * set (the fan-out is done by {@code IgaReplayDispatcher} gated on
 * {@link #isSetSigned()}). NODE tables stay PER-ENTITY: the "set" is the single
 * entity, so its signature is over its own canonical state.
 *
 * <h2>combineFinal runs BEFORE replay applies the change</h2>
 * {@code IgaAdminResource.commit} calls {@code combineFinal} and then passes the
 * returned string to the dispatcher, which applies the model change and stamps.
 * So at combineFinal time the DB still holds the PRE-change set; we therefore
 * read the current set and adjust it by the CR's pending delta (ADD → union the
 * new member(s); REMOVE → minus the removed member(s)) to obtain the POST-change
 * set that the signature commits to.
 *
 * <p>The per-admin authorization recording is identical to
 * {@link SimpleNameAttestor} (the dummy needs no real per-admin crypto), so the
 * approver-role / threshold gates behave exactly as on a Tideless realm.
 */
public class TideAttestor implements IgaAttestor {

    private static final Logger log = Logger.getLogger(TideAttestor.class);

    public static final String ID = "tide";

    /** Prefix marking the stubbed signature so it is unmistakably a dummy. */
    public static final String DUMMY_SIG_PREFIX = "TIDE-DUMMY-v1:";

    /**
     * Prefix marking a firstAdmin (single-signer, 1-of-1 admin quorum) bootstrap
     * signature, distinct from the multiAdmin {@link #DUMMY_SIG_PREFIX}. Currently
     * {@link #sign(KeycloakSession, RealmModel, String, byte[])}'s firstAdmin branch
     * produces the SHA-256 stub under this prefix; the real VRK → Midgard → ORK
     * signature is the eventual replacement here.
     */
    public static final String FIRSTADMIN_SIG_PREFIX = "TIDE-FIRSTADMIN-v1:";

    /** Mode column values on {@link IgaAuthorizerEntity}. */
    public static final String MODE_FIRST_ADMIN = "firstAdmin";
    public static final String MODE_MULTI_ADMIN = "multiAdmin";

    /** Realm attribute discriminating Tide vs Tideless. */
    private static final String ATTR_IGA_ATTESTOR = "iga.attestor";

    /** Stock KC realm-management client + the legacy {@code Constants.TIDE_REALM_ADMIN} role name. */
    private static final String REALM_MANAGEMENT_CLIENT_ID = "realm-management";
    private static final String TIDE_REALM_ADMIN_ROLE = "tide-realm-admin";

    /**
     * Reserved, IMMUTABLE realm-level policy name for the M0 admin-quorum policy.
     * The {@link IgaRolePolicyEntity} row keyed by (realm, this name) holds the
     * tide-realm-admin admin threshold Policy bytes / signature. This is the ONLY
     * name the M0 writer ({@link #upsertAdminPolicyRow}) may write; operators may
     * not CREATE or RENAME a realm-level policy to this name via the REST surface,
     * and a policy bearing this name may not be renamed at all.
     */
    public static final String TIDE_REALM_ADMIN_POLICY_KEY = "tide-realm-admin";

    /** Multiplier for the dynamic multiAdmin threshold floor. */
    private static final double THRESHOLD_PERCENTAGE = 0.7;

    /**
     * Action type for a governed Ragnarok realm-offboard (mirrors
     * {@code DISABLE_IGA}): non-producer (stub-signed CR, no ORK Policy:1 carrier
     * round-trip), NOT auto-committable even for firstAdmin (irreversible), NOT an
     * ADOPT action. The real teardown runs on commit via the
     * {@link org.tidecloak.iga.providers.RagnarokOffboardService} SPI looked up by
     * {@code IgaReplayDispatcher}.
     */
    public static final String ACTION_OFFBOARD_REALM = "OFFBOARD_REALM";

    /**
     * Workload server-identity cert request (public {@code tide-server-identity} endpoint).
     * Non-producer: signs three opaque ServerCert:1 blobs (leaf TBS / VVK-CA TBS / public key)
     * via {@link org.tidecloak.iga.crypto.ServerCertSigner}, NOT a re-derivable AttestationUnit.
     */
    public static final String ACTION_REQUEST_SERVER_CERT = "REQUEST_SERVER_CERT";

    /**
     * Realm certificate request — the P-256 realm server certificate and, with it, the Ed25519
     * realm root CA. Same {@code ResourceIdentity:1} request as
     * {@link #ACTION_REQUEST_SERVER_CERT} but in its realm mode (realm sub-request set, resource
     * sub-request left empty), and likewise non-producer. Mirrors
     * {@link org.tidecloak.iga.providers.IgaRealmCertService#ACTION_TYPE}.
     */
    public static final String ACTION_REQUEST_REALM_CERT = "REQUEST_REALM_CERT";

    /**
     * Action type for a governed whole-realm delete. It is a NON-producer teardown CR
     * (stub-signed own attestation, NOT auto-committable, NOT an ADOPT action) and runs
     * NO ORK/doken ceremony: the teardown is a plain {@code RealmManager.removeRealm} on
     * commit ({@code IgaReplayDispatcher.replayDeleteRealm}), and in multiAdmin its
     * quorum is collected as ordinary enclave dokens over a canonical carrier exactly
     * like {@code DISABLE_IGA}. UNLIKE {@code OFFBOARD_REALM}, DELETE_REALM is governed
     * at the realm's ORDINARY admin quorum — the SAME threshold path as
     * {@code DELETE_CLIENT} / {@code DELETE_USER}. It has NO offboard min-admins floor
     * and NO dedicated delete floor; {@code iga.offboardMinAdmins} does not affect it.
     */
    public static final String ACTION_DELETE_REALM = "DELETE_REALM";

    /**
     * Realm attribute overriding the minimum distinct-admin approvals required to
     * commit an {@code OFFBOARD_REALM} CR. Optional; absent/invalid →
     * {@link #OFFBOARD_MIN_ADMINS_DEFAULT}.
     */
    public static final String ATTR_OFFBOARD_MIN_ADMINS = "iga.offboardMinAdmins";

    /**
     * Default minimum distinct-admin approvals to commit an irreversible
     * {@code OFFBOARD_REALM} CR. An offboard requires
     * {@code max(normalQuorumThreshold, OFFBOARD_MIN_ADMINS)} signatures, so even a
     * small realm cannot tear itself down on a single (or sub-3) quorum.
     */
    public static final int OFFBOARD_MIN_ADMINS_DEFAULT = 3;

    /**
     * The realm's VRK key-provider component. Its presence is
     * the VRK-availability precondition for the firstAdmin lazy seed: absent → no
     * VRK to sign with, so the seed is skipped and resolveMode's no-row branch
     * keeps reporting firstAdmin.
     */
    public static final String TIDE_VENDOR_KEY_PROVIDER_ID = "tide-vendor-key";
    /** Component config keys carrying the VRK authorizer material. */
    private static final String CFG_GVRK = "gVRK";
    private static final String CFG_GVRK_CERTIFICATE = "gVRKCertificate";
    /**
     * Component config keys carrying the <b>firstAdmin</b> AuthorizerPack + its
     * authenticating cert — the SignModel request's seg-6 authorizer / seg-8
     * authorizer-certificate for a firstAdmin ceremony. Written by
     * {@code VendorResource.SetUpTideRealm} ({@code authorizer}={@code FIRST_ADMIN},
     * {@code authorizerCertificate}={@code FIRST_ADMIN_SIGNATURE}) and consumed
     * exactly as {@code IGAUtils.signInitialTideAdmin}
     * ({@code parseHex(authorizer)} / {@code Base64.decode(authorizerCertificate)}).
     * <p>Unlike {@link #CFG_GVRK} (the 7-model MAIN VRK pack: RotateVRK, UpdateSettings,
     * UserToken, EnableOffboard, RequestInitialization, DelegationToken, ServerCert —
     * <b>NO {@code AttestationUnit:1}</b>), the firstAdmin pack's ModelIds are
     * { so the
     * ORK's VRKAuthorizationFlow finds {@code AttestationUnit:1} among the authorizer's
     * allowed models and accepts the sign. {@code authorizer} is hex; its cert base64.
     */
    public static final String CFG_FIRST_ADMIN_AUTHORIZER = "authorizer";
    public static final String CFG_FIRST_ADMIN_AUTHORIZER_CERTIFICATE = "authorizerCertificate";
    /** Vendor verifying-key id the admin policy artifact is keyed to. */
    private static final String CFG_VVK_ID = "vvkId";
    /**
     * Component config keys the firstAdmin VRK signing ceremony sources for its
     * {@link SignRequestSettingsMidgard} (via {@code VendorResource.ConstructSignSettings}).
     * {@code clientSecret} is the {@link SecretKeys} JSON blob carrying {@code activeVrk};
     * the rest are the ORK-network endpoint + vendor identity the native Midgard core dials.
     */
    private static final String CFG_CLIENT_SECRET = "clientSecret";
    private static final String CFG_HOME_ORK = "systemHomeOrk";
    private static final String CFG_PAYER_PUBLIC = "payerPublic";
    private static final String CFG_OBF_GVVK = "obfGVVK";

    /** Threshold env vars the Midgard signing settings require. */
    private static final String ENV_THRESHOLD_T = "THRESHOLD_T";
    private static final String ENV_THRESHOLD_N = "THRESHOLD_N";

    /**
     * Auth-flow id for a firstAdmin attestation-unit VRK sign — the single
     * {@code String} the {@link AttestationUnitSignRequest} constructor takes (the
     * positional successor to {@code ModelRequest.New}'s auth-flow arg). {@code "VRK:1"}
     * mirrors every VRK sign site.
     */
    private static final String VRK_AUTH_FLOW = "VRK:1";

    /** GRANT_ROLES CR row keys. */
    private static final String ROW_USER_ID = "USER_ID";
    private static final String ROW_ROLE_ID = "ROLE_ID";

    // SET-unit CR row keys (mirror IgaReplayDispatcher / TideSetResolver linkages).
    private static final String ROW_USER = "USER";            // JOIN/LEAVE_GROUPS owner
    private static final String ROW_GROUP = "GROUP";          // JOIN/LEAVE_GROUPS member, GROUP_*_ROLES owner
    private static final String ROW_ROLE = "ROLE";            // GROUP_*_ROLES member
    private static final String ROW_COMPOSITE = "COMPOSITE";  // ADD/REMOVE_COMPOSITE owner (parent role)
    private static final String ROW_CHILD_ROLE = "CHILD_ROLE";// ADD/REMOVE_COMPOSITE member (child role)

    // SET-unit actionTypes whose commit signs the producer set-envelope CBOR.
    private static final String ACTION_JOIN_GROUPS = "JOIN_GROUPS";
    private static final String ACTION_LEAVE_GROUPS = "LEAVE_GROUPS";
    private static final String ACTION_GROUP_GRANT_ROLES = "GROUP_GRANT_ROLES";
    private static final String ACTION_GROUP_REVOKE_ROLES = "GROUP_REVOKE_ROLES";
    private static final String ACTION_ADD_COMPOSITE = "ADD_COMPOSITE";
    private static final String ACTION_REMOVE_COMPOSITE = "REMOVE_COMPOSITE";

    // -------------------------------------------------------------------------
    // M1: multiAdmin two-phase approval ModelRequest (doken-collection seam)
    // -------------------------------------------------------------------------
    /**
     * Auth-flow id stamped on the phase-1 multiAdmin approval {@link org.midgard.models.ModelRequest}.
     * {@code "Policy:1"} is the admin-quorum (threshold-Policy) authorization flow —
     * the ORK evaluates the embedded admin {@link Policy} (the M0 artifact) against the
     * collected dokens. Mirrors the gold-reference {@code MultiAdmin.signWithAuthorizer}
     * ({@code ModelRequest.New(name, version, "Policy:1", draft)}) and the
     * {@code AddPolicyAuthorizationToSerializedRequest} contract Heimdall uses.
     */
    private static final String POLICY_AUTH_FLOW = "Policy:1";

    /**
     * Seconds added to the signing request's default expiry before
     * {@code GetDataToAuthorize} (the 30s Midgard default is too short for the ORK
     * ceremony round-trip). 3 minutes.
     */
    private static final long FIRSTADMIN_SIGN_EXPIRY_SECONDS = 180L;

    /**
     * Expiry (seconds-from-build) for the PERSISTED multiAdmin two-phase approval-model
     * carriers ({@link #buildMultiAdminApprovalModel} / {@link #buildPolicyResignApprovalModel}).
     *
     * <p>Unlike the immediate single-ceremony signs (M0 policy / firstAdmin unit /
     * regen-resign — which round-trip the ORK in seconds, so {@link #FIRSTADMIN_SIGN_EXPIRY_SECONDS}
     * = 3 min is plenty), these carriers are built once at the FIRST admin's enclave open and
     * then sit PENDING while each subsequent admin signs — admins may sign hours or days apart.
     * The expiry is part of the signed {@code Draft} the dokens cover, so it is set ONCE at the
     * first phase-1 build and preserved verbatim by the accumulation short-circuit; it must
     * therefore be a generous OUTER bound on a realistic multi-admin approval window. The
     * request is GATED by the collected dokens + the iga-core threshold (the expiry is just a
     * stale-carrier backstop), so a long value is safe. 7 days.
     *
     * <p>This fixes the {@code "Expiry cannot be in the past"} {@link RuntimeException} thrown at
     * commit by {@code ModelRequest.FromBytes} when a real multi-admin approval (admin1 signs,
     * admin2 signs later, then commit) exceeded the old 3-minute carrier window.
     */
    private static final long MULTIADMIN_APPROVAL_EXPIRY_SECONDS = 7L * 24L * 60L * 60L; // 7 days

    /**
     * Defensive upper bound on the number of producer unit-envelopes packed into a SINGLE
     * {@link #signUnitsWithFirstAdminVvk} / {@code AttestationUnit:1} ORK request. The ork
     * imposes NO hard cap (only a {@code >= 1} minimum — {@code AttestationUnitSignRequest.cs}
     * Validate), so the realm's whole ~dozens-of-units toggle-on closure normally fits in one
     * round-trip; this only chunks a pathologically large closure to keep any single request's
     * wire size sane.
     */
    private static final int FIRSTADMIN_SIGN_BATCH_MAX = 100;

    /**
     * Hard upper bound on the number of producer unit-envelopes ONE approval carrier may frame.
     *
     * <p><b>Where 255 comes from.</b> The ork derives one nonce per requested signature and
     * encodes the count in a SINGLE BYTE, so a request framing more than 255 units overflows
     * that counter and the ork indexes past the end of its own nonce array. The failure is an
     * {@code IndexOutOfRangeException} 500 with nothing in it naming the change request, the
     * realm or the unit count, which makes a field occurrence close to undiagnosable.
     *
     * <p><b>Why 250 and not 255.</b> 255 is the exact overflow point, so sitting on it leaves no
     * margin for a unit the producer may later add to an existing family (the enumerator has
     * grown twice already: the {@code CREATE_CLIENT} family, then the per-mapper units). Five
     * units of headroom cost nothing, because the bound is unreachable in practice either way:
     * an entire default realm closure carries about 39 {@code protocol_mapper} units across ALL
     * clients and scopes, so reaching even 250 needs roughly 246 jwt-relevant mappers attached
     * to ONE client in ONE admin request.
     *
     * <p><b>Why refuse rather than split or truncate.</b> The quorum's approval commits
     * {@code SHA512} over the ENTIRE Draft, so a carrier cannot be split across requests and
     * still verify: each chunk would present a different Draft from the one the admins signed.
     * Truncating would silently drop units, leaving exactly the unsigned columns this whole
     * change exists to eliminate. Refusing is the only fail-closed option, and it is raised
     * BEFORE the request is sent so no doken is ever collected against a carrier that cannot
     * be signed.
     */
    static final int MAX_CARRIER_UNITS = 250;

    /** The action type whose firstAdmin sign is upgraded to the real VRK ceremony. */
    private static final String ACTION_GRANT_ROLES = "GRANT_ROLES";
    /** The role-REMOVAL twin of {@link #ACTION_GRANT_ROLES}; signs the same shrunken user_role_mapping_set unit. */
    private static final String ACTION_REVOKE_ROLES = "REVOKE_ROLES";

    // -------------------------------------------------------------------------
    // Threshold-policy re-sign CR (steady-state multiAdmin admin-policy regen)
    // -------------------------------------------------------------------------
    /**
     * Action type of the explicit, enclave-signed admin-policy threshold re-sign CR.
     * Emitted in {@link #combineFinal}'s multiAdmin branch when a committing
     * tide-realm-admin membership change moves the dynamic threshold; it carries the
     * NEW unsigned {@link Policy} bytes and is committed (after the assignment CRs it
     * {@code dependsOn}) through a REAL Policy:1 quorum {@code Midgard.SignModel} with
     * the collected dokens — replacing the old SILENT, doken-less in-line re-sign that
     * a signing-capable ORK would have rejected (fail-closed).
     */
    public static final String ACTION_REGEN_ADMIN_POLICY = "REGEN_ADMIN_POLICY";
    /** Entity type stamped on a {@link #ACTION_REGEN_ADMIN_POLICY} CR. */
    public static final String ENTITY_TYPE_ADMIN_POLICY = "ADMIN_POLICY";
    /** ROWS_JSON keys carried by a {@link #ACTION_REGEN_ADMIN_POLICY} CR. */
    public static final String ROW_OLD_THRESHOLD = "OLD_THRESHOLD";
    public static final String ROW_NEW_THRESHOLD = "NEW_THRESHOLD";
    public static final String ROW_POLICY_ROLE_ID = "ROLE_ID";
    public static final String ROW_POLICY_VVK_ID = "VVK_ID";
    /** Base64 of the NEW unsigned {@code Policy.ToBytes()} at NEW_THRESHOLD. */
    public static final String ROW_POLICY_BODY_UNSIGNED = "POLICY_BODY_UNSIGNED";

    /**
     * Sign ONE per-grant just-in-time policy under the admin quorum.
     *
     * <p>Separate from {@link #ACTION_REGEN_ADMIN_POLICY} because it installs a DIFFERENT policy:
     * that one re-signs the M0 the quorum itself is defined by, this one signs a policy that lets
     * a single user mint a time-limited credential for a single role. They share the carrier
     * ({@link #buildPolicySignCarrier}) because the approval ceremony is identical; they share
     * nothing else, and conflating them would let a JIT grant rewrite the admin quorum.</p>
     */
    public static final String ACTION_SIGN_JIT_POLICY = "SIGN_JIT_POLICY";
    /** Entity type stamped on a {@link #ACTION_SIGN_JIT_POLICY} CR. */
    public static final String ENTITY_TYPE_JIT_POLICY = "JIT_POLICY";
    /** The IGA_ROLE_POLICY name the signed JIT policy is stored under. */
    public static final String ROW_JIT_POLICY_NAME = "JIT_POLICY_NAME";

    // -------------------------------------------------------------------------
    // Tide policy CR (a caller-supplied Policy, drafted via TidePolicyService)
    // -------------------------------------------------------------------------
    /**
     * Action type of a {@code TidePolicyEntity} create. Like {@link #ACTION_REGEN_ADMIN_POLICY}
     * it is NOT a producer-unit CR: the thing being authorized and signed is the unsigned
     * {@link Policy} carried in ROWS_JSON, wrapped in a {@link PolicySignRequest}.
     */
    public static final String ACTION_CREATE_TIDE_POLICY = "CREATE_TIDE_POLICY";
    /** Entity type stamped on a {@link #ACTION_CREATE_TIDE_POLICY} CR. */
    public static final String ENTITY_TYPE_TIDE_POLICY = "TIDE_POLICY";

    // -------------------------------------------------------------------------
    // Admin-policy artifact shape
    // -------------------------------------------------------------------------
    /** Stock realm-management client id the admin policy scopes. */
    private static final String POLICY_RESOURCE = REALM_MANAGEMENT_CLIENT_ID;
    /** Policy type tag stamped on the {@code tide-realm-admin} policy. */
    private static final String POLICY_TYPE = "GenericResourceAccessThresholdRole:1";
    /** ApprovalType.EXPLICIT / ExecutionType.PUBLIC. */
    private static final String POLICY_APPROVAL_TYPE = "EXPLICIT";
    private static final String POLICY_EXECUTION_TYPE = "PUBLIC";

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<List<Map<String, Object>>> LIST_MAP_REF =
            new TypeReference<List<Map<String, Object>>>() {};

    public TideAttestor(KeycloakSession session) {
        // session is supplied per-call; matches the factory create(session) wiring.
    }

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public boolean isSetSigned() {
        return true;
    }

    /**
     * Record one admin's authorization toward threshold — identical mechanism
     * to {@link SimpleNameAttestor}: enforce the approver-role gate via
     * {@link IgaScopeResolver}, then persist the admin's username as the partial
     * signature. The dummy attestor performs no real per-admin cryptography.
     */
    @Override
    public IgaAuthorizationEntity record(KeycloakSession session,
                                         IgaChangeRequestEntity cr,
                                         UserModel admin,
                                         String attestationPayload) {
        RealmModel realm = session.realms().getRealm(cr.getRealmId());

        // Lazy firstAdmin seed: the FIRST authorizer row is born here, on the first
        // Tide-mode record(), seeded firstAdmin. Idempotent — only creates when
        // absent. No mode-specific dedup difference: both firstAdmin and multiAdmin
        // persist the same IgaAuthorizationEntity shape (approval = admin username),
        // and the existing approver-role gate + the one-layer-up dedup
        // (IgaAdminResource.authorize) are unchanged.
        maybeSeedFirstAdminAuthorizer(session, realm);

        IgaScopeResolver.ResolvedScope scope = IgaScopeResolver.resolve(session, realm, cr);
        IgaScopeResolver.requireApprover(session, realm, admin, scope, cr);

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaAuthorizationEntity auth = new IgaAuthorizationEntity();
        auth.setId(UUID.randomUUID().toString());
        auth.setChangeRequest(cr);
        auth.setAuthorizedBy(admin.getId());
        auth.setApproval(admin.getUsername());
        auth.setCreatedAt(System.currentTimeMillis());
        em.persist(auth);
        em.flush();
        return auth;
    }

    @Override
    public int getThreshold(KeycloakSession session, RealmModel realm, IgaChangeRequestEntity cr) {
        // OFFBOARD_REALM is irreversible: it MUST require a minimum number of distinct
        // admin approvals REGARDLESS of mode (even firstAdmin's single-signer 1-of-1 is
        // not enough to tear a realm down). The gate is max(normal quorum, min-admins),
        // so a larger multiAdmin quorum still wins, but the floor can never drop below
        // the configured minimum (default 3). Computed FIRST, before the firstAdmin
        // short-circuit, so firstAdmin offboards are NOT 1-of-1.
        //
        // DELETE_REALM is deliberately NOT here: a realm-delete is governed at the
        // realm's ORDINARY admin quorum, exactly like DELETE_CLIENT / DELETE_USER (which
        // also fall through to the normal-quorum branches below). It carries NO offboard
        // floor and NO dedicated delete floor — iga.offboardMinAdmins / the offboard
        // min-admins path have NO effect on DELETE_REALM. So a single-admin realm needs
        // 1 approval to delete a realm, the same as to delete a client there.
        if (cr != null && ACTION_OFFBOARD_REALM.equals(cr.getActionType())) {
            return Math.max(normalQuorumThreshold(session, realm, cr), resolveOffboardMinAdmins(realm));
        }
        // firstAdmin is single-signer onboarding: ALWAYS 1, unconditionally — it
        // does not consult per-scope overrides, the realm attribute, or the admin
        // count. The constant-first equals() is null-safe for resolveMode's null return.
        if (MODE_FIRST_ADMIN.equals(resolveMode(session, realm))) {
            return 1;
        }
        // multiAdmin: a per-scope iga.threshold (set WITH iga.approverRole on the
        // same entity) or an ADOPT_* short-circuit still wins via the shared
        // resolver; only the realm-level default flips from the static
        // iga.threshold to the dynamic 0.7 floor. The shared IgaScopeResolver
        // stays the Tideless-static path.
        IgaScopeResolver.ResolvedScope scope = IgaScopeResolver.resolve(session, realm, cr);
        if (scope != null && !scope.thresholds.isEmpty()) {
            return IgaScopeResolver.resolveThreshold(session, realm, scope, cr);   // per-scope override wins
        }
        if (cr != null && IgaReplayExtension.isAdoptAction(cr.getActionType())) {
            return 1;                                                              // ADOPT bypass wins
        }
        // multiAdmin realm-default gate: the CURRENTLY-IN-EFFECT quorum is the ENCODED
        // threshold in the signed M0 admin Policy (IGA_ROLE_POLICY.threshold) — the value
        // the ORK enforces and the REGEN_ADMIN_POLICY CR keeps updated. We deliberately do
        // NOT recompute the live floor(0.7 × countActiveTideRealmAdmins) here:
        //   - Mid-batch stability: when a batch of tide-realm-admin GRANT/REVOKE CRs commits,
        //     the live admin count moves AS the assignment CRs commit, which would re-gate the
        //     still-uncommitted REGEN_ADMIN_POLICY CR (and any sibling) upward to a quorum the
        //     batch was never signed for → unsatisfiable commit block. The encoded threshold is
        //     stable across the whole in-flight batch.
        //   - Authorization model: the REGEN_ADMIN_POLICY commit re-signs the new Policy under
        //     the EXISTING M0 quorum (Policy:1), i.e. OLD_THRESHOLD signatures. Gating the batch
        //     at the encoded (old) threshold is exactly that quorum. Only AFTER the policy CR
        //     commits and writes the NEW encoded threshold do subsequent operations see it.
        //   - Order-independence: whether the policy CR commits before or after the assignment
        //     CRs, every CR in the batch gates at the same old encoded value until the policy CR
        //     itself lands.
        // The live floor stays the source of the policy CR's PROJECTED NEW_THRESHOLD only
        // (computed separately in the regen-emit path), never the commit gate.
        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);
        if (policy != null) {
            Integer encoded = currentEncodedThreshold(policy);
            if (encoded != null) {
                return Math.max(1, encoded);
            }
        }
        // No IGA_ROLE_POLICY row yet (or a row with no encoded threshold) — pre-bootstrap /
        // legacy. Fall back to the live floor so the gate is still sensibly populated.
        return thresholdFloor(countActiveTideRealmAdmins(realm, session));
    }

    /**
     * The realm-default quorum an {@code OFFBOARD_REALM} CR would gate at on its
     * own, IGNORING the offboard minimum — i.e. the same realm-default value the
     * multiAdmin branch of {@link #getThreshold} resolves to (encoded M0 policy
     * threshold → live {@code floor(0.7 × N)} fallback). In firstAdmin / Tideless
     * mode this is 1. {@link #getThreshold} takes {@code max(this, min-admins)}, so
     * a realm whose normal quorum already EXCEEDS the offboard minimum still
     * requires the larger quorum, while a small realm is floored at the minimum.
     *
     * <p>OFFBOARD_REALM is a realm-node action with no per-scope entity, so the
     * per-scope override / ADOPT short-circuits never apply to it; this helper goes
     * straight to the realm-default gate.
     */
    private int normalQuorumThreshold(KeycloakSession session, RealmModel realm, IgaChangeRequestEntity cr) {
        return inForceAdminQuorum(session, realm);
    }

    /**
     * The realm-default quorum in force RIGHT NOW: the encoded M0 policy threshold, falling back
     * to the live floor when no policy row exists. This is the value {@link #getThreshold}'s
     * multiAdmin realm-default branch returns and therefore the number of signatures every
     * governed action in the realm currently needs, so it is also the floor the committed
     * tide-realm-admin count must never fall below.
     */
    public int inForceAdminQuorum(KeycloakSession session, RealmModel realm) {
        if (MODE_FIRST_ADMIN.equals(resolveMode(session, realm))) {
            return 1;
        }
        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);
        if (policy != null) {
            Integer encoded = currentEncodedThreshold(policy);
            if (encoded != null) {
                return Math.max(1, encoded);
            }
        }
        return thresholdFloor(countActiveTideRealmAdmins(realm, session));
    }

    /**
     * The configured minimum distinct-admin approvals for an
     * {@code OFFBOARD_REALM} CR: realm attribute {@link #ATTR_OFFBOARD_MIN_ADMINS}
     * if present and a valid integer ≥ 1, else {@link #OFFBOARD_MIN_ADMINS_DEFAULT}
     * (3). A non-positive / non-numeric attribute is ignored (falls back to the
     * default) so the offboard floor can never be silently weakened below 1.
     */
    private static int resolveOffboardMinAdmins(RealmModel realm) {
        String raw = realm != null ? realm.getAttribute(ATTR_OFFBOARD_MIN_ADMINS) : null;
        if (raw != null) {
            try {
                int v = Integer.parseInt(raw.trim());
                if (v >= 1) {
                    return v;
                }
            } catch (NumberFormatException ignored) {
                // fall through to default
            }
        }
        return OFFBOARD_MIN_ADMINS_DEFAULT;
    }

    /**
     * Public pre-flight helper for the offboard CREATOR (ragnarok): the number of
     * distinct admin approvals an {@code OFFBOARD_REALM} CR would require to commit
     * in {@code realm} right now ({@code max(normalQuorumThreshold, min-admins)}).
     * Ragnarok can compare this against the count of admins that CAN sign and
     * pre-reject triggering an un-approvable offboard, rather than filing a CR that
     * can never reach threshold.
     */
    public int offboardRealmThreshold(KeycloakSession session, RealmModel realm) {
        return Math.max(normalQuorumThreshold(session, realm, null), resolveOffboardMinAdmins(realm));
    }

    /**
     * Public pre-flight helper: the count of ACTIVE tide-realm-admins in
     * {@code realm} (committed, enabled, Tide-identity grant). Exposed so the
     * offboard creator (ragnarok) can check it against
     * {@link #offboardRealmThreshold} before filing an {@code OFFBOARD_REALM} CR —
     * if fewer admins exist than the threshold requires, the offboard could never
     * be approved, so it should be refused at creation time.
     */
    public static int countActiveTideRealmAdminsForOffboard(KeycloakSession session, RealmModel realm) {
        return countActiveTideRealmAdmins(realm, session);
    }

    // -------------------------------------------------------------------------
    // Mode resolution + dynamic threshold count
    // -------------------------------------------------------------------------

    /**
     * Resolve the firstAdmin/multiAdmin mode for the realm.
     *
     * <p>If an {@link IgaAuthorizerEntity} row exists and its {@code mode} column
     * is set, that column is authoritative. Otherwise (the dormant-entity default
     * — {@code iga_authorizer} holds 0 rows for every realm today) the mode
     * is decided by the realm's Tide-vs-Tideless discriminator
     * {@code iga.attestor}:
     * <ul>
     *   <li>{@code iga.attestor=="tide"} → {@code "firstAdmin"} — a Tide realm
     *       that has not yet bootstrapped its admin policy. The first Tide-mode
     *       {@link #record} lazily materialises this row seeded {@code firstAdmin};
     *       until then this no-row branch reports {@code firstAdmin} so the
     *       bootstrap branch runs.</li>
     *   <li>otherwise → {@code null} (no-op). The authorizer entity is irrelevant
     *       to Tideless; {@code SimpleNameAttestor} never consults it and never
     *       calls this method, so this branch is reached only by a defensive stray
     *       call and deliberately does not fabricate a mode for a non-Tide realm.</li>
     * </ul>
     *
     * <p>Package-static so the single chokepoint {@link IgaScopeResolver#requireApprover}
     * can consult the SAME mode signal that drives {@link #getThreshold} — the
     * firstAdmin gate-bypass and the firstAdmin threshold=1 must agree on the mode
     * or they could diverge (bypass without 1-of-1, or vice versa).
     */
    /**
     * Public mode check for the REST layer (which lives in a different package and
     * cannot see the package-private {@link #resolveMode}). True iff the realm's
     * authorizer mode resolves to {@code multiAdmin} — the discriminator the two-phase
     * approval endpoints branch on (firstAdmin stays single-phase).
     */
    public static boolean isMultiAdminMode(KeycloakSession session, RealmModel realm) {
        return MODE_MULTI_ADMIN.equals(resolveMode(session, realm));
    }

    static String resolveMode(KeycloakSession session, RealmModel realm) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaAuthorizerEntity row = em.createNamedQuery("IgaAuthorizer.findByRealm", IgaAuthorizerEntity.class)
                .setParameter("realmId", realm.getId())
                .getResultStream().findFirst().orElse(null);

        // A row exists with a set mode column: it is authoritative.
        if (row != null && row.getMode() != null) {
            return row.getMode();
        }

        // No row (or a legacy row predating the MODE column): derive from the
        // realm's Tide-vs-Tideless discriminator.
        String attestor = realm.getAttribute(ATTR_IGA_ATTESTOR);
        if (ID.equals(attestor)) {
            return MODE_FIRST_ADMIN;
        }
        return null;
    }

    /**
     * The admin quorum {@code n} holders justify: {@code max(1, floor(0.7 x n))}. The single
     * place the formula lives, so the commit gate, the policy projection and the revoke floor
     * guard can never drift apart. Note {@code thresholdFloor(n) <= n} for every {@code n >= 0},
     * which is why a threshold pinned to the CURRENT holder count is always collectable.
     */
    static int thresholdFloor(int adminCount) {
        return Math.max(1, (int) (THRESHOLD_PERCENTAGE * Math.max(0, adminCount)));
    }

    /**
     * Count the realm's ACTIVE tide-realm-admins for the dynamic multiAdmin
     * threshold. A user counts iff it simultaneously
     * (a) holds the {@code tide-realm-admin} realm-management role,
     * (b) is enabled, and (c) has a COMMITTED Tide identity — operationalised as a
     * {@code USER_ROLE_MAPPING} row for {@code (user, tide-realm-admin)} with
     * {@code attestation IS NOT NULL} (the inverse of the unsigned-row scan
     * {@code IgaUnsignedRowScanner.userRoleMappings}).
     * A PENDING grant stamps nothing, so a committed grant is exactly a non-pending
     * one and this single signal subsumes both the "committed" and "not pending"
     * sub-predicates.
     */
    private static int countActiveTideRealmAdmins(RealmModel realm, KeycloakSession session) {
        return activeTideRealmAdminUserIds(realm, session).size();
    }

    /**
     * The user ids {@link #countActiveTideRealmAdmins} counts: same predicate, same order of
     * checks, just the identities instead of the tally. The revoke floor guard needs to know
     * WHICH holders a change request would remove, and it must ask the question the exact way
     * the threshold projection asks it, or the two would disagree about who counts.
     */
    private static Set<String> activeTideRealmAdminUserIds(RealmModel realm, KeycloakSession session) {
        ClientModel rm = realm.getClientByClientId(REALM_MANAGEMENT_CLIENT_ID);
        if (rm == null) return Set.of();
        RoleModel tideAdmin = rm.getRole(TIDE_REALM_ADMIN_ROLE);
        if (tideAdmin == null) return Set.of();

        // (user id) set whose USER_ROLE_MAPPING.attestation IS NOT NULL for the
        // tide-realm-admin role — the committed/stamped grants.
        Set<String> committedAdminUserIds = committedTideAdminUserIds(session, realm, tideAdmin.getId());
        if (committedAdminUserIds.isEmpty()) return Set.of();

        // Defensive: ensure the realm is bound on the session context before the user-stream
        // lookup. In KC 26.5.5, session.users().getRoleMembersStream hits the Infinispan
        // organization-provider guard, which reads session.getContext().getRealm() and throws
        // "Session not bound to a realm" if it is null. Callers running inside a fresh
        // runJobInTransaction session may not have bound the realm; bind it here so any
        // unbound caller is safe.
        KeycloakContext ctx = session.getContext();
        if (ctx != null && ctx.getRealm() == null) {
            ctx.setRealm(realm);
        }

        return session.users().getRoleMembersStream(realm, tideAdmin)
                .filter(UserModel::isEnabled)
                .map(UserModel::getId)
                .filter(committedAdminUserIds::contains)  // committed grant only (not PENDING)
                .collect(java.util.stream.Collectors.toSet());
    }

    /**
     * Inverse of {@code IgaUnsignedRowScanner.userRoleMappings}:
     * the user ids whose {@code (user, roleId)} USER_ROLE_MAPPING row is stamped
     * ({@code attestation IS NOT NULL}) — i.e. the committed grants of {@code roleId}
     * in the realm.
     */
    private static Set<String> committedTideAdminUserIds(KeycloakSession session, RealmModel realm, String roleId) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        @SuppressWarnings("unchecked")
        List<String> ids = em.createQuery(
                        "SELECT urm.user.id FROM UserRoleMappingEntity urm "
                                + "WHERE urm.user.realmId = :realmId AND urm.roleId = :roleId "
                                + "AND urm.attestation IS NOT NULL")
                .setParameter("realmId", realm.getId())
                .setParameter("roleId", roleId)
                .getResultList();
        return new HashSet<>(ids);
    }

    /**
     * Lazy firstAdmin authorizer seed. On the first
     * Tide-mode {@link #record}, if the realm has NO {@link IgaAuthorizerEntity}
     * row AND {@code iga.attestor=="tide"}, create exactly one seeded
     * {@code mode="firstAdmin"} via the existing {@link IgaAuthorizerService#create}
     * persist path. This is the ONLY place the first row is born (no eager
     * toggle-on / realm-init seed); it is idempotent (the {@code !hasRow} guard
     * skips re-seeding).
     *
     * <p>VRK-availability precondition: the seed needs the realm's
     * {@code tide-vendor-key} component for its NOT-NULL {@code providerId} /
     * {@code authorizer} / {@code authorizerCertificate} fields (the VRK material).
     * If that component is absent — or present but not yet VRK-provisioned — the
     * seed is SKIPPED and {@link #resolveMode}'s no-row branch keeps reporting
     * {@code firstAdmin}. A missing component means "VRK not
     * provisioned", NOT "Tideless": the Tide discriminator is {@code iga.attestor},
     * and this whole method runs only on the tide attestor's path.
     *
     * <p>This reads the component with plain KC model access only
     * (no MidgardJava / no {@code SecretKeys} deserialization / no crypto). The
     * gVRK / gVRKCertificate config values are carried verbatim into the row; the
     * VRK signing that interprets them is a later step.
     */
    private void maybeSeedFirstAdminAuthorizer(KeycloakSession session, RealmModel realm) {
        if (!ID.equals(realm.getAttribute(ATTR_IGA_ATTESTOR))) {
            return; // not a Tide realm — never seed (defensive; tide attestor only).
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaAuthorizerService authorizerService = new IgaAuthorizerService(em);
        if (!authorizerService.listByRealm(realm.getId()).isEmpty()) {
            return; // row already exists — idempotent, do not re-seed.
        }

        // VRK material from the realm's tide-vendor-key component. Absent component
        // or unprovisioned material → defer the seed (the no-row branch reports firstAdmin).
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElse(null);
        if (vendorKey == null) {
            log.infof("IGA firstAdmin seed deferred: realm %s has no tide-vendor-key component "
                    + "(VRK not provisioned); resolveMode reports firstAdmin via the no-row branch.",
                    realm.getName());
            return;
        }
        String gVrk = vendorKey.getConfig() != null ? vendorKey.getConfig().getFirst(CFG_GVRK) : null;
        String gVrkCert = vendorKey.getConfig() != null ? vendorKey.getConfig().getFirst(CFG_GVRK_CERTIFICATE) : null;
        if (gVrk == null || gVrk.isBlank() || gVrkCert == null || gVrkCert.isBlank()) {
            log.infof("IGA firstAdmin seed deferred: realm %s tide-vendor-key component is missing "
                    + "VRK authorizer material (gVRK/gVRKCertificate); resolveMode reports firstAdmin "
                    + "via the no-row branch.", realm.getName());
            return;
        }

        authorizerService.create(realm.getId(), vendorKey.getId(), MODE_FIRST_ADMIN,
                gVrk, gVrkCert, MODE_FIRST_ADMIN);
        log.infof("IGA firstAdmin authorizer lazily seeded for realm %s (mode=firstAdmin).",
                realm.getName());
    }

    /**
     * SET-SIGNING core. Resolve (table, owner) from the CR, gather the owner's
     * POST-change set, canonicalize it deterministically, and sign it once via
     * the single {@link #sign(byte[])} swap-point. For NODE creates the "set" is
     * the single entity's own canonical state.
     */
    @Override
    public String combineFinal(KeycloakSession session,
                               IgaChangeRequestEntity cr,
                               List<IgaAuthorizationEntity> authorizations) {
        RealmModel realm = session.realms().getRealm(cr.getRealmId());
        String mode = resolveMode(session, realm);   // "firstAdmin" (row or no-row tide) | "multiAdmin" | null

        // The tide-realm-admin POLICY bootstrap is the flip-triggering CR: a firstAdmin
        // GRANT_ROLES of tide-realm-admin. It has TWO distinct signing obligations:
        //   (1) the granted user's producer `user_role_mapping_set` unit — the edge this
        //       CR actually mutates (it adds the direct tide-realm-admin role-mapping row);
        //       this is the attestation the dispatcher fans onto the role-mapping rows and
        //       that the login emits/replays, so it MUST be a REAL 64B firstAdmin VVK sig.
        //   (2) the realm's M0 admin Policy bytes — keyed into the IGA_ROLE_POLICY row by
        //       writeBackPolicySig (on a real-signing-capable realm writeBackPolicySig
        //       builds its OWN VVK policy sig and ignores the arg; only the non-capable
        //       dev/test path stamps the passed value as a stub POLICY_SIG).
        // These must NOT be conflated: the bootstrap CR's producer unit is signed REAL with
        // the still-alive firstAdmin pack BEFORE the M0 policy sign / pack-burn / flip. If the
        // user_role_mapping_set were stamped with the POLICY-bytes stub instead, the pack-burn
        // at flip would leave that stub un-re-signable forever and the new admin's login would
        // fail-closed ("user_role_mapping_set ... has a stub / wrong-length sig (not 64 bytes)").
        // A GRANT_ROLES of tide-realm-admin is a producer-envelope-signed action exactly like any
        // other firstAdmin GRANT_ROLES, so it is real-ceremony-eligible — the policy-bytes stub
        // is computed SEPARATELY (policyStubSig) and passed to writeBackPolicySig.
        boolean isPolicyBootstrap = MODE_FIRST_ADMIN.equals(mode)
                && isTideRealmAdminAssignment(realm, cr);

        // (1) The producer-unit attestation. For BOTH the bootstrap GRANT_ROLES and every
        // other firstAdmin GRANT_ROLES this is the REAL VVK → Midgard → ORK ceremony over
        // the producer's `user_role_mapping_set` unit-envelope CBOR (built fresh from the
        // CR's POST-change role set, NOT the entity-state canonical) — so the signed bytes
        // are exactly what the ork TVE re-derives. The ceremony rebuilds its OWN unit CBOR
        // from `cr`; `canonical` is only the stub fallback's input (non-capable dev/test).
        byte[] canonical = canonicalForRegularCr(session, cr);
        boolean realCeremonyEligible = isProducerEnvelopeSignedAction(cr.getActionType());
        String sig = sign(session, realm, mode, realCeremonyEligible, cr, canonical);

        // Transition trigger: on a successful firstAdmin-mode sign of the
        // tide-realm-admin policy CR, sign+commit the M0 admin Policy and ONLY
        // THEN flip the realm's authorizer mode to multiAdmin — in the SAME JPA
        // transaction as the dispatcher's ATTESTATION write.
        //
        // FLIP IS GATED ON A COMMITTED, SIGNED M0 POLICY. The flip burns the firstAdmin
        // AuthorizerPack on the ORK side, and that pack is the ONLY pack carrying Policy:1 —
        // i.e. the ONLY pack that can sign the M0 admin Policy. So the ordering is strict:
        //   sign M0 policy (firstAdmin pack, ALIVE) -> commit/persist the policy row
        //   -> THEN flip (which burns the pack).
        // The pack must NEVER be burned before the policy is committed, and the realm
        // must NEVER flip without a signed+committed M0 policy: that mis-order leaves the
        // realm flipped with no M0 policy, so every subsequent multiAdmin approval-model
        // build throws APPROVAL_MODEL_BUILD_FAILED and the burned pack can never re-sign it.
        // writeBackPolicySig RETURNS whether a signed M0 policy was actually committed: if it was not
        // (the non-capable role-unresolvable skip path), the realm STAYS firstAdmin
        // — the pack is preserved so a later attempt can still sign+commit+flip. A
        // capable-realm sign FAILURE throws out of writeBackPolicySig (fail-closed)
        // and aborts combineFinal before the flip — the realm stays firstAdmin and
        // the error surfaces. Idempotent: already-multiAdmin never reaches here
        // (gated on firstAdmin).
        if (isPolicyBootstrap) {
            // Pack-burn ordering. `sig` above is the granted user's REAL user_role_mapping_set
            // VVK sig, produced by the firstAdmin pack while it is STILL ALIVE — combineFinal
            // returns it and IgaReplayDispatcher fans it across every UserRoleMappingEntity row
            // for the user (incl. the new tide-realm-admin row it inserts), so the login emits a
            // 64B sig, not a stub. The user_role_mapping_set is the ONLY producer unit a
            // GRANT_ROLES touches (enumerateLiveCrUnits returns the edge-set unit at index 0 for
            // GRANT_ROLES; the 27 realm-management roles the admin gains are reached by
            // composite expansion at token time, NOT stored as direct mappings, and their
            // role metadata is convergence-signed membership-independently). So `sig`
            // fully covers the grant's producer-unit closure.
            //
            // ONLY AFTER the producer unit is signed is the M0 admin Policy signed and the
            // realm flipped. writeBackPolicySig builds its OWN real VVK policy sig on a capable
            // realm (the policyStubSig arg is used only by the non-capable dev/test path
            // as a stub POLICY_SIG); we sign the policy bytes here for that fallback so the
            // M0 row's stub still reflects the policy payload (not the role-mapping-set).
            String policyStubSig = stubSign(FIRSTADMIN_SIG_PREFIX,
                    readTideRealmAdminPolicyBytes(session, realm, cr));
            boolean policyCommitted = writeBackPolicySig(session, realm, cr, policyStubSig);
            if (policyCommitted) {
                flipModeToMultiAdmin(session, realm);
            } else {
                log.warnf("IGA firstAdmin policy bootstrap: realm %s did NOT commit a signed M0 admin "
                        + "Policy (no tide-realm-admin role to key the row); STAYING firstAdmin — the "
                        + "firstAdmin pack is preserved so the flip can be retried once the policy commits.",
                        realm.getName());
            }
        }
        // STEADY-STATE multiAdmin threshold re-sign is NOT emitted here. The
        // REGEN_ADMIN_POLICY CR is created when the admin OPENS THE APPROVAL ENCLAVE — the
        // moment the PENDING change requests are listed/assembled for approval (see
        // ensureThresholdPolicyCrForEnclave, called from IgaAdminResource.listChangeRequests) —
        // so the policy CR surfaces alongside the assignment CRs in the SAME enclave, and is
        // robust to grants captured before the hook deployed OR coalesced into an existing
        // pending CR. At commit the policy CR
        // follows the Policy:1 quorum sign path (replayRegenAdminPolicy); it carries NO
        // dependsOn on the assignments (its NEW threshold is pinned + the M0 quorum authorizes the
        // re-sign now), so it can be signed in the SAME enclave session as the assignments.
        // combineFinal therefore does NOTHING extra for the steady-state membership change beyond
        // signing the assignment CR itself.
        return sig;
    }

    /**
     * The regular set/node canonical today's attestor produces. LINKAGE actions sign the owner's
     * POST-change member set; NODE / non-linkage actions sign the entity's own
     * canonical state.
     */
    private byte[] canonicalForRegularCr(KeycloakSession session, IgaChangeRequestEntity cr) {
        String actionType = cr.getActionType();
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        TideSetResolver.Linkage linkage = TideSetResolver.linkageFor(actionType);
        if (linkage != null) {
            // LINKAGE: sign the owner's POST-change member set. (rows may span
            // more than one owner for a multi-row CR — we sign the union keyed
            // by owner so every affected owner's set commits to the same final
            // string; the dispatcher fans out per owner.)
            return canonicalizeLinkageSet(session, cr, linkage, rows, actionType);
        }
        // NODE / non-linkage: per-entity — sign the entity's own canonical state,
        // exactly the single-row scope the per-row attestor stamps.
        return canonicalizeNode(cr, rows);
    }

    // -------------------------------------------------------------------------
    // firstAdmin policy-bootstrap detection + transition flip
    // -------------------------------------------------------------------------

    /**
     * Detect "this CR is the tide-realm-admin policy CR" — a {@code GRANT_ROLES}
     * CR whose row carries the realm-management {@code tide-realm-admin} role id.
     * GRANT_ROLES rows carry USER_ID + ROLE_ID.
     */
    private boolean isTideRealmAdminAssignment(RealmModel realm, IgaChangeRequestEntity cr) {
        if (cr == null || !"GRANT_ROLES".equals(cr.getActionType())) return false;
        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) return false;
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            if (tideRoleId.equals(str(row, "ROLE_ID"))) return true;
        }
        return false;
    }

    /** Resolve the realm-management {@code tide-realm-admin} role id, or null if absent. */
    private static String tideRealmAdminRoleId(RealmModel realm) {
        ClientModel rm = realm.getClientByClientId(REALM_MANAGEMENT_CLIENT_ID);
        if (rm == null) return null;
        RoleModel tideRole = rm.getRole(TIDE_REALM_ADMIN_ROLE);
        return tideRole != null ? tideRole.getId() : null;
    }

    /**
     * The bootstrap payload: the realm's tide-realm-admin
     * {@code IgaRolePolicyEntity.policy} value, signed as UTF-8 bytes VERBATIM
     * (no base64-decode — iga-core does not base64-encode the policy on the way
     * in). If no policy row exists yet for the
     * tide-realm-admin role (the policy may be upserted via the separate
     * {@code POST /iga/role-policies} path), fall back to the regular CR
     * canonical so the role grant still receives a valid attestation and the
     * transition still fires on the role-assignment signal. The policy write-back
     * is then a no-op (there is no row to stamp).
     */
    private byte[] readTideRealmAdminPolicyBytes(KeycloakSession session, RealmModel realm,
                                                 IgaChangeRequestEntity cr) {
        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);
        if (policy != null && policy.getPolicy() != null) {
            return policy.getPolicy().getBytes(StandardCharsets.UTF_8);
        }
        log.infof("IGA firstAdmin policy bootstrap: realm %s has no tide-realm-admin role-policy row "
                + "to sign; signing the grant's regular canonical and flipping to multiAdmin on the "
                + "role-assignment signal (policySig write-back skipped).", realm.getName());
        return canonicalForRegularCr(session, cr);
    }

    /**
     * Look up the tide-realm-admin M0 admin-quorum {@link IgaRolePolicyEntity},
     * keyed by (realm, {@link #TIDE_REALM_ADMIN_POLICY_KEY}) — a realm-level named
     * record, decoupled from the role id. Returns null if no such row exists.
     */
    private static IgaRolePolicyEntity findTideRealmAdminPolicy(KeycloakSession session, RealmModel realm) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        return em.createNamedQuery("IgaRolePolicy.findByRealmAndName", IgaRolePolicyEntity.class)
                .setParameter("realmId", realm.getId())
                .setParameter("name", TIDE_REALM_ADMIN_POLICY_KEY)
                .getResultStream().findFirst().orElse(null);
    }

    /**
     * Write the firstAdmin bootstrap result back to the tide-realm-admin
     * {@code IgaRolePolicyEntity}, in the same JPA transaction as the dispatcher's
     * ATTESTATION write (the entity is managed, so the column updates commit
     * atomically with the replay). No-op when no policy row exists (see
     * {@link #readTideRealmAdminPolicyBytes}).
     *
     * <h3>M0 capability split</h3>
     * <ul>
     *   <li>REAL-SIGNING-CAPABLE realm: install a genuine VVK-signed admin
     *       threshold {@link Policy} — {@code POLICY = Base64(signed Policy.ToBytes())},
     *       {@code POLICY_SIG = real VVK sig}, plus {@code THRESHOLD}/types — at the
     *       POST-bootstrap admin threshold (the multiAdmin floor the realm transitions
     *       into). The real {@link #signAdminPolicyWithVvk} ceremony is fail-closed.</li>
     *   <li>NON-capable (dev/test) realm: keep the pre-M0 behaviour exactly — stamp
     *       only {@code POLICY_SIG} with the firstAdmin bootstrap signature {@code sig}
     *       (the VVK-unit / stub GRANT signature produced by {@link #combineFinal}),
     *       leaving {@code POLICY} as upserted.</li>
     * </ul>
     *
     * <h3>Flip gate (return contract)</h3>
     * Returns {@code true} iff a signed M0 admin Policy row was actually committed
     * (capable: real VVK-signed; non-capable: stub-bodied + bootstrap-sig). The caller
     * ({@link #combineFinal}) flips firstAdmin→multiAdmin ONLY on {@code true} — the flip
     * burns the firstAdmin pack (the only Policy:1 signer), so it must never fire without
     * a committed policy. Returns {@code false} ONLY on the one non-fatal skip: a
     * NON-capable realm whose tide-realm-admin role cannot be resolved to key the row — no
     * policy committed, so the realm STAYS firstAdmin (pack preserved for a retry). A
     * CAPABLE-realm sign/key failure THROWS (fail-closed) rather than returning, aborting
     * combineFinal before any flip.
     */
    boolean writeBackPolicySig(KeycloakSession session, RealmModel realm, IgaChangeRequestEntity cr,
                                    String sig) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);

        if (isRealSigningCapable(realm)) {
            // POST-bootstrap admin threshold: combineFinal runs PRE-replay, so the live
            // count excludes this bootstrap CR's tide-realm-admin grant; add its pending
            // delta (+1) and apply the SAME max(1, floor(0.7 x N)) floor getThreshold /
            // the regen use, so the installed admin policy and the live gate agree.
            int postCommitCount = Math.max(0,
                    countActiveTideRealmAdmins(realm, session) + tideRealmAdminMembershipDelta(realm, cr));
            int threshold = thresholdFloor(postCommitCount);
            String vvkId = realmVvkId(realm);
            AdminPolicyArtifact artifact = buildSignedAdminPolicyArtifact(session, realm, threshold, vvkId);
            // M0 FIX: the policy row MUST exist after the flip. On a real-signing-capable
            // realm the firstAdmin->multiAdmin transition is the moment the admin Policy is
            // generated + VVK-signed, so INSERT it if no row was pre-seeded via the separate
            // POST /iga/role-policies path. A missing row must NOT flip the realm to multiAdmin
            // with NO signed M0 Policy — that leaves every subsequent multiAdmin approval-model
            // build throwing APPROVAL_MODEL_BUILD_FAILED.
            policy = upsertAdminPolicyRow(session, realm, policy,
                    artifact.policyBody, artifact.policySig, threshold);
            if (policy == null) {
                // tide-realm-admin role id unresolvable — cannot key a row. The flip should
                // not proceed without a signed policy on a capable realm: fail-closed.
                throw new RuntimeException("IGA firstAdmin policy bootstrap: realm " + realm.getName()
                        + " has no realm-management tide-realm-admin role to key the admin Policy (M0)");
            }
            em.flush();
            log.infof("IGA firstAdmin policy bootstrap: realm %s installed REAL VVK-signed admin "
                    + "threshold Policy (threshold %d).", realm.getName(), threshold);
            return true; // signed M0 policy committed → caller may flip
        }

        // NON-capable: pre-M0 behaviour — stamp the bootstrap GRANT signature only.
        // Still create the row if absent so the multiAdmin approval-model build has an
        // M0 Policy to embed (stub body + the bootstrap GRANT sig). Threshold mirrors the
        // capable path: max(1, floor(0.7 x post-commit admins)).
        if (policy == null) {
            int postCommitCount = Math.max(0,
                    countActiveTideRealmAdmins(realm, session) + tideRealmAdminMembershipDelta(realm, cr));
            int threshold = thresholdFloor(postCommitCount);
            String stubBody = buildAdminPolicyArtifact(threshold, realmVvkId(realm));
            policy = upsertAdminPolicyRow(session, realm, null, stubBody, sig, threshold);
            if (policy == null) {
                log.infof("IGA firstAdmin policy bootstrap (non-capable): realm %s has no "
                        + "tide-realm-admin role to key the admin Policy row; policySig write-back skipped.",
                        realm.getName());
                return false; // NO policy committed → caller must NOT flip; stay firstAdmin
            }
            em.flush();
            return true; // stub M0 policy row committed → caller may flip
        }
        policy.setPolicySig(sig);
        policy.setUpdatedAt(System.currentTimeMillis());
        // managed entity — no explicit persist needed; flush keeps it in-tx.
        em.flush();
        return true; // existing M0 policy row re-stamped + committed → caller may flip
    }

    /**
     * M0 FIX — insert-or-update the tide-realm-admin {@link IgaRolePolicyEntity}.
     * The firstAdmin bootstrap and the threshold-change regen both need the row to
     * EXIST after they run (the previous update-only behaviour silently no-op'd when
     * the row had never been pre-seeded, leaving a multiAdmin realm with no M0 Policy).
     *
     * @param existing the already-looked-up row (may be {@code null} → INSERT a new one)
     * @return the managed (inserted or updated) entity, or {@code null} when the
     *         realm-management tide-realm-admin role cannot be resolved to key the row.
     */
    IgaRolePolicyEntity upsertAdminPolicyRow(KeycloakSession session, RealmModel realm,
                                                     IgaRolePolicyEntity existing,
                                                     String policyBody, String policySig, int threshold) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        long now = System.currentTimeMillis();

        // Set on BOTH branches, including when it is null. On a re-sign the row keeps whatever it
        // held unless something overwrites it, so a policy that drops its expiry would otherwise
        // leave the old one standing - a row claiming a lifetime the signed bytes no longer carry.
        Long expiry = policyBodyExpiry(policyBody);

        if (existing != null) {
            existing.setPolicy(policyBody);
            existing.setPolicySig(policySig);
            existing.setThreshold(threshold);
            existing.setApprovalType(POLICY_APPROVAL_TYPE);
            existing.setExecutionType(POLICY_EXECUTION_TYPE);
            existing.setExpiry(expiry);
            existing.setUpdatedAt(now);
            return existing;
        }
        // The policy STORAGE is realm-level (keyed by the reserved name), but the
        // tide-realm-admin ROLE still defines WHO approves. Preserve the flip-gate
        // safety: a realm with no tide-realm-admin role is not a valid M0 quorum
        // realm, so refuse to seed the policy row (caller stays firstAdmin / throws
        // on a capable realm) exactly as before.
        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) {
            return null;
        }
        IgaRolePolicyEntity row = new IgaRolePolicyEntity();
        row.setId(java.util.UUID.randomUUID().toString());
        row.setRealmId(realm.getId());
        row.setName(TIDE_REALM_ADMIN_POLICY_KEY);
        row.setPolicy(policyBody);
        row.setPolicySig(policySig);
        row.setThreshold(threshold);
        row.setApprovalType(POLICY_APPROVAL_TYPE);
        row.setExecutionType(POLICY_EXECUTION_TYPE);
        row.setExpiry(expiry);
        row.setCreatedAt(now);
        em.persist(row);
        log.infof("IGA admin Policy (M0) row created for realm %s (tide-realm-admin, threshold %d).",
                realm.getName(), threshold);
        return row;
    }

    /**
     * The expiry a policy body carries, or null when it carries none.
     *
     * DERIVED from the bytes, never passed in - the same rule the REST upsert follows. EXPIRY is a
     * read-back of what POLICY already contains, so deriving it is what makes the column unable to
     * disagree with the bytes an ork will verify. A value arriving from anywhere else could claim a
     * lifetime the signed policy does not have, and nothing downstream would notice.
     *
     * A body that is not a policy has no expiry rather than being an error: the non-capable
     * bootstrap stores a JSON stub here, which is not a broken policy, it is not one at all.
     */
    private static Long policyBodyExpiry(String policyBody) {
        if (policyBody == null || policyBody.isBlank()) return null;
        try {
            return Policy.From(java.util.Base64.getDecoder().decode(policyBody)).getExpiry();
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Transition flip: set the realm's authorizer
     * {@code mode = "multiAdmin"} in the same JPA transaction as the ATTESTATION
     * write. Null-safe + idempotent — a redundant flip is a harmless no-op.
     * The lazy seed guarantees the row exists by the time
     * this runs (record() fires before combineFinal), but we guard defensively.
     */
    void flipModeToMultiAdmin(KeycloakSession session, RealmModel realm) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaAuthorizerEntity row = em.createNamedQuery("IgaAuthorizer.findByRealm", IgaAuthorizerEntity.class)
                .setParameter("realmId", realm.getId())
                .getResultStream().findFirst().orElse(null);
        if (row == null) return; // defensive: lazy seed should have created it.
        if (MODE_FIRST_ADMIN.equals(row.getMode())) {
            row.setMode(MODE_MULTI_ADMIN);
            em.flush();
            log.infof("IGA mode transition: realm %s flipped firstAdmin -> multiAdmin on tide-realm-admin "
                    + "policy sign.", realm.getName());
        }
    }

    // -------------------------------------------------------------------------
    // Threshold-change admin-policy regeneration
    // -------------------------------------------------------------------------

    /**
     * Steady-state (multiAdmin) admin-policy threshold re-sign, emitted as an EXPLICIT,
     * enclave-signed {@link #ACTION_REGEN_ADMIN_POLICY} change request — exactly ONE per realm,
     * folded. Fired when the admin OPENS THE APPROVAL ENCLAVE — i.e. when the PENDING change
     * requests are listed/assembled for approval ({@code GET /iga/change-requests?status=PENDING}
     * in {@link org.tidecloak.iga.rest.IgaAdminResource}). This is the single source of truth for
     * the policy CR.
     *
     * <h3>Why enclave-open, not grant-capture</h3>
     * The previous behaviour created the policy CR at grant CAPTURE
     * ({@code maybeEmitThresholdPolicyCrAtCapture}, called from {@code IgaUserAdapter.grantRole}/
     * {@code deleteRoleMapping}). That missed (a) tide-realm-admin assignment CRs captured BEFORE
     * the hook was deployed (stale realms), and (b) grants that COALESCE into an existing pending
     * CR (the de-dup path returns the existing CR and never runs the capture hook). Moving the
     * ensure to the moment the enclave is OPENED scans the WHOLE pending set every time, so it is
     * robust to both — and idempotent: a second enclave open recomputes the SAME projected
     * threshold and folds the existing policy CR in place (never a duplicate).
     *
     * <h3>Why a CR, not an in-line re-sign</h3>
     * The original behaviour re-signed the M0 policy in-line with a doken-LESS
     * {@code Midgard.SignModel(Policy:1)}. On a real signing-capable realm the ORK's
     * {@code PolicyAuthorizationFlow} REJECTS that (no collected admin dokens authorize the
     * re-sign). We instead emit a governed CR whose Policy:1 re-sign runs at commit with the
     * dokens the admins collected via the two-phase ceremony.
     *
     * <h3>What it does (idempotent ensure)</h3>
     * <ol>
     *   <li><b>firstAdmin-bootstrap exclusion.</b> Only acts in {@code multiAdmin} mode. A
     *       firstAdmin realm bootstraps the M0 inline at the first grant's commit and must NOT
     *       spawn a REGEN CR.</li>
     *   <li>Gather EVERY pending tide-realm-admin GRANT/REVOKE assignment CR
     *       ({@link #pendingTideRealmAdminAssignmentCrIds}). If there are NONE and no pending
     *       policy CR exists, no-op. If there are none but a STALE policy CR lingers (every
     *       assignment already committed/cancelled), the IsEqualTo branch cancels it.</li>
     *   <li>Compute the PROJECTED post-commit count: committed count
     *       ({@link #countActiveTideRealmAdmins}) plus the NET delta of every pending assignment
     *       CR ({@link #pendingTideRealmAdminDelta}). Clamp at 0, apply the SAME
     *       {@link #thresholdFloor} formula {@link #getThreshold} uses, then take the LARGER of
     *       that and the floor the COMMITTED count alone justifies. Raising is unchanged (the
     *       projection wins); lowering is clamped to the committed floor so the realm never
     *       installs a quorum it has not yet earned. See "Why lowering is clamped" below.</li>
     *   <li>IsEqualTo no-op: if {@code newThreshold} equals the current encoded threshold, emit
     *       NO CR — and CANCEL any stale pending policy CR.</li>
     *   <li>Fold to exactly ONE: if a pending policy CR exists, UPDATE its ROWS_JSON in place
     *       (rebuilt OLD/NEW threshold + fresh unsigned policy bytes) and CLEAR its authorizations
     *       (a new threshold needs a fresh quorum). Otherwise CREATE one.</li>
     * </ol>
     *
     * <h3>No {@code dependsOn} on the policy CR</h3>
     * The policy CR carries NO {@code dependsOn} coupling to the assignment CRs (and the fold path
     * CLEARS any stale dependsOn). Its NEW threshold is PINNED at create/fold time (in ROWS_JSON +
     * {@code POLICY_BODY_UNSIGNED}) and its {@code Policy:1} re-sign is authorized by the EXISTING M0
     * quorum (available now) — so it does NOT need the assignments committed first. This lets the admin
     * select the tide-realm-admin assignments AND sign the resulting policy CR together in ONE enclave
     * session (no grey-out, no 412 DEPENDENCY_NOT_MET). If the policy happens to commit before the
     * assignments in a batch, the new (higher) threshold is briefly in effect before the new admins
     * land — that is FAIL-SAFE (more approvers required, not fewer) and self-resolves when the
     * assignments commit. The enclave-open re-ensure also self-corrects: if the pending assignment set
     * changes before signing, the next open folds the policy CR to the new pinned threshold (or cancels
     * it if it nets back to the encoded value).
     *
     * <h3>Why lowering is clamped to the committed floor</h3>
     * That FAIL-SAFE argument only holds while the threshold is RISING. Pinning a LOWER threshold
     * to a projection is the opposite: it installs a quorum the realm has not earned. Five admins
     * at threshold 3 with four pending revokes project down to 1, so committing the policy first
     * would leave ONE signature in control while all five still hold the role, and leave it that
     * way permanently if the revokes are never committed. So a lowering threshold is clamped to
     * {@code thresholdFloor(committedCount)}, the quorum the holders who exist RIGHT NOW justify.
     * Shrinking then converges over several enclave rounds (revoke down to the floor, regen, repeat)
     * instead of one, and at every point the encoded threshold is both collectable and no weaker
     * than the live admin set warrants. The paired revoke floor guard
     * ({@code IgaAdminResource.commitResolvedLocked}) stops the count running ahead of the policy
     * in the other direction; neither guard works without the other.
     *
     * <p>This method NEVER signs. The Policy:1 sign happens at the policy CR's own commit
     * ({@link #replayRegenAdminPolicy}). Because it runs as a side-effect of a read (the enclave
     * GET), the CALLER must invoke it in its OWN write transaction and swallow any error — it must
     * never poison the list read.
     *
     * @return the id of the ensured/folded policy CR, or {@code null} if none is needed.
     */
    public String ensureThresholdPolicyCrForEnclave(KeycloakSession session, RealmModel realm) {
        // firstAdmin-bootstrap exclusion: only STEADY-STATE multiAdmin realms get a REGEN CR.
        if (!MODE_MULTI_ADMIN.equals(resolveMode(session, realm))) {
            return null;
        }

        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) {
            // No tide-realm-admin role to key the admin Policy — nothing to ensure.
            return null;
        }

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaChangeRequestService service = new IgaChangeRequestService(em, session);
        IgaChangeRequestEntity pending =
                service.findPending(realm.getId(), ENTITY_TYPE_ADMIN_POLICY, tideRoleId);

        List<String> assignmentCrIds = pendingTideRealmAdminAssignmentCrIds(session, realm, tideRoleId);
        if (assignmentCrIds.isEmpty() && pending == null) {
            // No pending tide-realm-admin membership change and no lingering policy CR — no-op.
            return null;
        }

        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);

        // Projected post-commit count = committed count + the NET delta of ALL pending
        // tide-realm-admin assignment CRs. Clamp at 0. SAME formula getThreshold uses.
        int netPending = pendingTideRealmAdminDelta(session, realm, tideRoleId);
        int committedCount = countActiveTideRealmAdmins(realm, session);
        int postCommitCount = Math.max(0, committedCount + netPending);
        // The threshold NEVER drops below what the admins who actually hold the role RIGHT NOW
        // justify. Raising is unaffected (the projection is the larger value, so max picks it and
        // the policy keeps running ahead of the incoming admins: fail-safe, more approvers than
        // the current set needs). Lowering is clamped to the committed floor, because a threshold
        // pinned to a projection is a threshold the realm has not earned yet: installing
        // floor(0.7 x 1) while five admins still hold the role hands any one of them what
        // previously took three signatures, and it stays that way if the revokes never commit.
        // Clamping keeps `encoded <= committed` (floor(0.7 x N) <= N for all N), which is what
        // makes the quorum always collectable, and costs only that a large shrink converges over
        // several rounds instead of one. See the revoke floor guard in IgaAdminResource.
        int projectedFloor = thresholdFloor(postCommitCount);
        int committedFloor = thresholdFloor(committedCount);
        int newThreshold = Math.max(projectedFloor, committedFloor);

        Integer priorThreshold = (policy == null) ? null : currentEncodedThreshold(policy);

        // IsEqualTo no-op: the threshold does not move (or there are no pending assignments left
        // so the projection equals the committed state). Emit no CR; CANCEL any stale pending one.
        if (priorThreshold != null && priorThreshold == newThreshold) {
            if (pending != null) {
                pending.setStatus("CANCELLED");
                pending.setResolvedAt(System.currentTimeMillis());
                em.flush();
                log.infof("IGA threshold-policy CR cancelled (threshold unchanged at enclave open): "
                        + "realm %s tide-realm-admin threshold stays %d (net pending delta %+d) — "
                        + "pending CR %s CANCELLED.",
                        realm.getName(), newThreshold, netPending, pending.getId());
            } else if (committedFloor > projectedFloor) {
                // The clamp is what held the threshold here: the pending revokes want it lower,
                // but the admins who still hold the role justify this value. Say so plainly:
                // an operator mid-shrink needs to know the round is waiting on revokes, not stuck.
                log.infof("IGA threshold-policy CR skipped (lowering clamped to the committed floor): "
                        + "realm %s tide-realm-admin stays at threshold %d: %d committed admin(s) "
                        + "justify %d, the %+d pending assignment delta would project %d. Commit the "
                        + "revokes that keep the count at or above %d, then re-open the enclave to "
                        + "lower the threshold in the next round.",
                        realm.getName(), newThreshold, committedCount, committedFloor,
                        netPending, projectedFloor, newThreshold);
            } else {
                log.infof("IGA threshold-policy CR skipped (threshold unchanged at enclave open): "
                        + "realm %s tide-realm-admin policy already encodes threshold %d "
                        + "(net pending delta %+d, projected admins %d).",
                        realm.getName(), newThreshold, netPending, postCommitCount);
            }
            return null;
        }

        int oldThreshold = (priorThreshold == null) ? 0 : priorThreshold;
        String vvkId = realmVvkId(realm);
        // The NEW unsigned admin Policy bytes (Base64) the policy CR will Policy:1-sign at commit.
        String policyBodyUnsigned = java.util.Base64.getEncoder()
                .encodeToString(buildUnsignedAdminPolicyBytes(newThreshold, vvkId));

        List<Map<String, Object>> rows = new ArrayList<>(1);
        Map<String, Object> row = new java.util.LinkedHashMap<>();
        row.put(ROW_OLD_THRESHOLD, oldThreshold);
        row.put(ROW_NEW_THRESHOLD, newThreshold);
        row.put(ROW_POLICY_ROLE_ID, tideRoleId);
        row.put(ROW_POLICY_VVK_ID, vvkId);
        row.put(ROW_POLICY_BODY_UNSIGNED, policyBodyUnsigned);
        rows.add(row);

        // requestedBy: prefer the requester of the first pending assignment CR so the policy CR
        // attributes to an admin (not the read caller). Falls back to "system" when unresolvable.
        String requestedBy = "system";
        if (!assignmentCrIds.isEmpty()) {
            IgaChangeRequestEntity first = em.find(IgaChangeRequestEntity.class, assignmentCrIds.get(0));
            if (first != null && first.getRequestedBy() != null) {
                requestedBy = first.getRequestedBy();
            }
        }

        if (pending != null) {
            // UNCHANGED-DETECTION GUARD (signature-preservation): the enclave re-opens/polls
            // constantly. If the pending policy CR ALREADY encodes the SAME projected threshold
            // AND the SAME unsigned policy bytes (i.e. the pending tide-realm-admin assignment set
            // hasn't changed what's being signed), folding would be a destructive no-op — it would
            // wipe ROWS_JSON / NULL the phase-2 REQUEST_MODEL carrier / CLEAR the recorded
            // authorizations that admins accumulated since this CR was last (re)pinned. So when
            // nothing about the signed content moved, DO NOTHING: preserve the accumulated
            // signatures exactly like the assignment CRs do. This is the overwhelmingly common path.
            if (pendingPolicyCrIsUnchanged(pending, newThreshold, policyBodyUnsigned)) {
                log.debugf("IGA threshold-policy CR unchanged at enclave open: realm %s "
                        + "tide-realm-admin pending CR %s already encodes threshold %d and the same "
                        + "pinned policy bytes (net pending delta %+d, projected admins %d) — fold is a "
                        + "no-op, recorded authorizations/REQUEST_MODEL PRESERVED.",
                        realm.getName(), pending.getId(), newThreshold, netPending, postCommitCount);
                return pending.getId();
            }
            // FOLD: the pending tide-realm-admin assignment set actually CHANGED → a different
            // threshold/policy must be signed. Rewrite the pending CR's payload to the new projected
            // threshold and CLEAR its authorizations — the old signatures are genuinely invalid (they
            // signed a different threshold); the phase-1/2 carrier (REQUEST_MODEL) is now stale too.
            //
            // NO dependsOn: the policy CR's NEW threshold is PINNED in ROWS_JSON / POLICY_BODY_UNSIGNED
            // at fold time and its Policy:1 re-sign is authorized by the EXISTING M0 quorum (available
            // now), so it does NOT need the assignment CRs committed first. Removing the dependsOn lets
            // it be approved/signed in the SAME enclave session as the assignments (no grey-out, no 412).
            // We CLEAR any stale dependsOn left by an older CR so a folded carrier is unblocked too.
            pending.setRowsJson(serializeRows(rows));
            clearFramingCarrier(em, pending);
            pending.setDependsOnList(new ArrayList<>());
            em.flush();
            log.infof("IGA threshold-policy CR RE-PINNED at enclave open (signed content CHANGED): "
                    + "realm %s tide-realm-admin threshold %d -> %d (net pending delta %+d, projected "
                    + "admins %d); pending CR %s rewritten, authorizations cleared, dependsOn cleared "
                    + "(pinned threshold; signable alongside assignments %s).",
                    realm.getName(), oldThreshold, newThreshold, netPending, postCommitCount,
                    pending.getId(), assignmentCrIds);
            return pending.getId();
        }

        // NO dependsOn on create either (same rationale as the fold path): the new threshold is pinned
        // and the Policy:1 re-sign uses the existing M0 quorum — independently signable/committable.
        IgaChangeRequestEntity created = service.create(realm, ENTITY_TYPE_ADMIN_POLICY, tideRoleId,
                ACTION_REGEN_ADMIN_POLICY, rows, requestedBy, new ArrayList<>());
        log.infof("IGA threshold-policy CR created at enclave open: realm %s tide-realm-admin "
                + "threshold %d -> %d (net pending delta %+d, projected admins %d); CR %s (no dependsOn — "
                + "pinned threshold, signable alongside assignments %s).",
                realm.getName(), oldThreshold, newThreshold, netPending, postCommitCount,
                created.getId(), assignmentCrIds);
        return created.getId();
    }

    // -------------------------------------------------------------------------
    // Admin quorum floor: the committed holder count may never fall below the
    // threshold in force
    // -------------------------------------------------------------------------

    /** What a {@code REVOKE_ROLES} commit would do to the realm's admin quorum. */
    public static final class AdminQuorumFloor {
        /** Committed, enabled tide-realm-admin holders before this change request applies. */
        public final int committedNow;
        /** How many of them this change request removes. */
        public final int removed;
        /** Committed holders left afterwards. */
        public final int committedAfter;
        /** Signatures every governed action in the realm needs right now. */
        public final int inForceThreshold;

        AdminQuorumFloor(int committedNow, int removed, int inForceThreshold) {
            this.committedNow = committedNow;
            this.removed = removed;
            this.committedAfter = Math.max(0, committedNow - removed);
            this.inForceThreshold = inForceThreshold;
        }

        /** True when applying this change request would leave the quorum uncollectable. */
        public boolean breached() {
            return committedAfter < inForceThreshold;
        }

        /** The largest committed count this change request may reduce the realm to. */
        public int safeFloor() {
            return inForceThreshold;
        }
    }

    /**
     * Would committing {@code cr} leave the realm with fewer committed tide-realm-admins than the
     * threshold in force needs signatures?
     *
     * <p>This is the missing mirror of the grant-side lockout safeguard
     * ({@code TideRealmAdminGuard}). That one stops the approver role reaching someone who could
     * never sign; this one stops the approver set shrinking below the number of signatures the
     * realm demands. Both end in the same place if unguarded: a realm where no change request can
     * ever be committed again, including the one that would fix it. The threshold is enforced
     * cryptographically by every ORK at PreSign against the signed M0 policy, so a realm that
     * reaches this state cannot be argued out of it locally: it has to be prevented.
     *
     * <p>Returns {@code null} when the question does not apply: not a {@code REVOKE_ROLES} change
     * request, not steady-state multiAdmin, no resolvable tide-realm-admin role, or the change
     * request removes no committed holder. Otherwise returns the counts, and the caller checks
     * {@link AdminQuorumFloor#breached()}.
     */
    public AdminQuorumFloor checkTideRealmAdminRevokeFloor(KeycloakSession session, RealmModel realm,
                                                           IgaChangeRequestEntity cr) {
        if (cr == null || !"REVOKE_ROLES".equals(cr.getActionType())) {
            return null;
        }
        if (!MODE_MULTI_ADMIN.equals(resolveMode(session, realm))) {
            return null;
        }
        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) {
            return null;
        }
        // Unreadable rows are the caller's problem to surface, not ours to wave through: a revoke
        // whose rows cannot be parsed cannot be replayed either, so let it throw.
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());

        Set<String> active = activeTideRealmAdminUserIds(realm, session);
        // Distinct users, because one change request can carry several rows for the same user and
        // double-counting them would refuse a revoke that is actually safe.
        Set<String> removing = new HashSet<>();
        for (Map<String, Object> row : rows) {
            if (!tideRoleId.equals(str(row, "ROLE_ID"))) continue;
            String userId = str(row, "USER_ID");
            if (userId != null && active.contains(userId)) {
                removing.add(userId);
            }
        }
        if (removing.isEmpty()) {
            return null;
        }
        return new AdminQuorumFloor(active.size(), removing.size(), inForceAdminQuorum(session, realm));
    }

    /**
     * READ-ONLY linkage holder for the admin-UI auto-bundle hint: the id of the realm's current
     * PENDING {@link #ACTION_REGEN_ADMIN_POLICY} CR (or {@code null}) plus the set of PENDING
     * tide-realm-admin assignment CR ids it covers. Computed once per change-request list call so
     * the representation builder can tag each assignment CR with {@code relatedPolicyCrId} WITHOUT
     * touching the blocking {@code dependsOn}. Empty/null on firstAdmin and non-tide realms.
     */
    public static final class PolicyCrLinkage {
        /** The id of the current PENDING REGEN_ADMIN_POLICY CR, or {@code null} if none exists. */
        public final String policyCrId;
        /** The PENDING tide-realm-admin GRANT/REVOKE assignment CR ids the policy CR covers. */
        public final java.util.Set<String> assignmentCrIds;

        PolicyCrLinkage(String policyCrId, java.util.Set<String> assignmentCrIds) {
            this.policyCrId = policyCrId;
            this.assignmentCrIds = assignmentCrIds;
        }

        public static PolicyCrLinkage none() {
            return new PolicyCrLinkage(null, java.util.Collections.emptySet());
        }
    }

    /**
     * READ-ONLY: resolve the linkage between the realm's current PENDING threshold-policy CR
     * ({@link #ACTION_REGEN_ADMIN_POLICY}) and the PENDING tide-realm-admin assignment CRs it
     * covers, for the admin-UI auto-bundle hint ({@code relatedPolicyCrId}). Side-effect-free:
     * it only READS the already-ensured pending policy CR (created/folded separately at enclave
     * open via {@link #ensureThresholdPolicyCrForEnclave}) and the pending assignment set, using
     * the SAME helpers ({@link #findTideRealmAdminPolicy}'s keying via
     * {@code findPending(ENTITY_TYPE_ADMIN_POLICY, tideRoleId)} and
     * {@link #pendingTideRealmAdminAssignmentCrIds}). Returns {@link PolicyCrLinkage#none()} for
     * firstAdmin / non-tide realms, for a realm with no resolvable tide-realm-admin role, or when
     * no pending policy CR exists (so all assignment CRs simply stay {@code relatedPolicyCrId=null}).
     */
    public PolicyCrLinkage resolvePolicyCrLinkage(KeycloakSession session, RealmModel realm) {
        if (!MODE_MULTI_ADMIN.equals(resolveMode(session, realm))) {
            return PolicyCrLinkage.none();
        }
        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) {
            return PolicyCrLinkage.none();
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaChangeRequestService service = new IgaChangeRequestService(em, session);
        IgaChangeRequestEntity pending =
                service.findPending(realm.getId(), ENTITY_TYPE_ADMIN_POLICY, tideRoleId);
        if (pending == null) {
            // No pending policy CR → nothing to auto-bundle; leave every CR's relatedPolicyCrId null.
            return PolicyCrLinkage.none();
        }
        java.util.Set<String> assignmentCrIds = new java.util.LinkedHashSet<>(
                pendingTideRealmAdminAssignmentCrIds(session, realm, tideRoleId));
        return new PolicyCrLinkage(pending.getId(), assignmentCrIds);
    }

    /**
     * The NET membership delta of all PENDING tide-realm-admin assignment CRs in the realm:
     * {@code +1} per pending {@code GRANT_ROLES} and {@code -1} per pending {@code REVOKE_ROLES}
     * whose ROWS_JSON targets the {@code tide-realm-admin} role id. Used at CAPTURE to project
     * the post-commit admin count: because the triggering assignment CR is persisted by the
     * adapter BEFORE the policy hook runs, it is already in this pending set — so summing the
     * set (rather than adding a single per-CR delta) makes a bulk batch fold to the FINAL
     * threshold and a grant+revoke pair net to zero. Mirrors {@link #tideRealmAdminMembershipDelta}'s
     * per-CR detection over the pending GRANT/REVOKE CRs.
     */
    private int pendingTideRealmAdminDelta(KeycloakSession session, RealmModel realm, String tideRoleId) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaChangeRequestService service = new IgaChangeRequestService(em, session);
        int net = 0;
        for (IgaChangeRequestEntity grant
                : service.findPendingByAction(realm.getId(), "USER", "GRANT_ROLES")) {
            if (crTargetsRole(grant, tideRoleId)) net += 1;
        }
        for (IgaChangeRequestEntity revoke
                : service.findPendingByAction(realm.getId(), "USER", "REVOKE_ROLES")) {
            if (crTargetsRole(revoke, tideRoleId)) net -= 1;
        }
        return net;
    }

    /**
     * Every PENDING tide-realm-admin GRANT/REVOKE assignment CR id in the realm — the membership
     * set whose NET delta projects the policy threshold. (No longer used as the policy CR's
     * {@code dependsOn}: the policy CR is intentionally uncoupled so it can be signed in the same
     * enclave session as the assignments. Still used to attribute the policy CR's {@code requestedBy}
     * and for diagnostic logging.) Order is deterministic (grants then revokes, each in the JPQL's
     * order) so the projection and the fold-comparison are stable across repeated enclave opens.
     */
    private List<String> pendingTideRealmAdminAssignmentCrIds(KeycloakSession session,
                                                              RealmModel realm, String tideRoleId) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaChangeRequestService service = new IgaChangeRequestService(em, session);
        java.util.LinkedHashSet<String> ids = new java.util.LinkedHashSet<>();
        for (IgaChangeRequestEntity grant
                : service.findPendingByAction(realm.getId(), "USER", "GRANT_ROLES")) {
            if (crTargetsRole(grant, tideRoleId)) ids.add(grant.getId());
        }
        for (IgaChangeRequestEntity revoke
                : service.findPendingByAction(realm.getId(), "USER", "REVOKE_ROLES")) {
            if (crTargetsRole(revoke, tideRoleId)) ids.add(revoke.getId());
        }
        return new ArrayList<>(ids);
    }

    /** True iff any ROWS_JSON row of {@code cr} carries {@code ROLE_ID == roleId}. */
    private static boolean crTargetsRole(IgaChangeRequestEntity cr, String roleId) {
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            if (roleId.equals(str(row, "ROLE_ID"))) return true;
        }
        return false;
    }

    /**
     * The NEW unsigned admin-threshold {@link Policy} bytes at {@code threshold} — the exact
     * {@code Policy.ToBytes()} (NO signature attached) the {@link #ACTION_REGEN_ADMIN_POLICY}
     * carrier wraps in a {@link PolicySignRequest} and the commit-time Policy:1 ceremony signs.
     * Same shape (contractId / modelId={@code "any"} / EXPLICIT / PUBLIC / {threshold, role,
     * resource}) the firstAdmin {@link #signAdminPolicyWithVvk} and the post-flip re-sign use,
     * so the signed artifact is byte-compatible with the M0 the rest of the stack consumes.
     */
    static byte[] buildUnsignedAdminPolicyBytes(int threshold, String vvkId) {
        PolicyParameters params = new PolicyParameters();
        params.put("threshold", threshold);
        params.put("role", TIDE_REALM_ADMIN_ROLE);
        params.put("resource", POLICY_RESOURCE);
        // Midgard's Policy keyId is NOT-NULL (it digests KeyId.getBytes()); a non-capable
        // dev/test realm may have no vvkId yet, so coalesce to "" — the carrier still builds,
        // and a real signing-capable realm always carries a real vvkId.
        Policy policy = new Policy(POLICY_TYPE, "any", vvkId == null ? "" : vvkId,
                ApprovalType.EXPLICIT, ExecutionType.PUBLIC, params);
        return policy.ToBytes();
    }

    /**
     * Signature-preservation guard for the enclave-open fold: is the existing pending
     * {@code REGEN_ADMIN_POLICY} CR already pinned to the SAME content we'd otherwise re-pin?
     *
     * <p>"Same content" = the SAME {@link #ROW_NEW_THRESHOLD} AND the SAME
     * {@link #ROW_POLICY_BODY_UNSIGNED} (the Base64 unsigned Policy bytes that determine exactly
     * what the admins sign). These are the only fields whose change makes the accumulated
     * signatures invalid. Volatile/derivative fields ({@code OLD_THRESHOLD}, {@code dependsOn},
     * {@code REQUEST_MODEL}) are deliberately NOT compared. If the CR's rows are unreadable
     * (malformed / missing keys), we return {@code false} so the caller re-pins (fail-safe toward
     * a correct, freshly-signed CR rather than preserving an unparseable one).
     */
    private static boolean pendingPolicyCrIsUnchanged(IgaChangeRequestEntity pending,
                                                      int newThreshold, String newPolicyBodyUnsigned) {
        try {
            if (readNewThresholdFromCr(pending) != newThreshold) {
                return false;
            }
            // Compare the pinned unsigned policy bytes verbatim (Base64 string equality is
            // sufficient — buildUnsignedAdminPolicyBytes is deterministic for a given threshold/vvk,
            // so identical inputs yield an identical Base64 string).
            String existingB64 = pendingPolicyBodyUnsignedB64(pending);
            return existingB64 != null && existingB64.equals(newPolicyBodyUnsigned);
        } catch (RuntimeException unreadable) {
            // Malformed/legacy rows that can't be projected → don't claim "unchanged"; re-pin.
            return false;
        }
    }

    /** Raw Base64 {@link #ROW_POLICY_BODY_UNSIGNED} string from a REGEN CR's rows (null if absent). */
    private static String pendingPolicyBodyUnsignedB64(IgaChangeRequestEntity cr) {
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            String b64 = str(row, ROW_POLICY_BODY_UNSIGNED);
            if (b64 != null && !b64.isBlank()) {
                return b64;
            }
        }
        return null;
    }

    /**
     * Count the recorded per-approver {@link IgaAuthorizationEntity} rows for a CR. Used by the
     * phase-1 accumulation short-circuit ({@link #buildMultiAdminApprovalModel}) to decide whether
     * this is the FIRST open (0 → build a fresh vendor-initialized carrier) or a 2nd..Nth open
     * (≥1 → return the already-accumulated carrier so the enclave appends the next doken).
     */
    int countRecordedApprovals(KeycloakSession session, IgaChangeRequestEntity cr) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        return em.createNamedQuery("IgaAuthorization.findByChangeRequest", IgaAuthorizationEntity.class)
                .setParameter("changeRequestId", cr.getId())
                .getResultList()
                .size();
    }

    /** Delete every {@link IgaAuthorizationEntity} for a CR (re-sign required after a fold). */
    private static void clearAuthorizations(EntityManager em, IgaChangeRequestEntity cr) {
        List<IgaAuthorizationEntity> auths = em.createNamedQuery(
                        "IgaAuthorization.findByChangeRequest", IgaAuthorizationEntity.class)
                .setParameter("changeRequestId", cr.getId())
                .getResultList();
        for (IgaAuthorizationEntity a : auths) {
            em.remove(a);
        }
    }

    /**
     * The pending net delta this CR applies to the active tide-realm-admin count:
     * {@code +1} for a committed GRANT of the realm-management {@code tide-realm-admin} role,
     * {@code -1} for a committed REVOKE, {@code 0} for any other CR. Detection
     * mirrors {@link #isTideRealmAdminAssignment} (the role's IDENTITY on a CR row),
     * extended to the REVOKE action.
     */
    private int tideRealmAdminMembershipDelta(RealmModel realm, IgaChangeRequestEntity cr) {
        if (cr == null) return 0;
        String action = cr.getActionType();
        if (!"GRANT_ROLES".equals(action) && !"REVOKE_ROLES".equals(action)) return 0;
        String tideRoleId = tideRealmAdminRoleId(realm);
        if (tideRoleId == null) return 0;
        boolean touchesTideAdmin = false;
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            if (tideRoleId.equals(str(row, "ROLE_ID"))) { touchesTideAdmin = true; break; }
        }
        if (!touchesTideAdmin) return 0;
        return "GRANT_ROLES".equals(action) ? 1 : -1;
    }

    /**
     * Build the admin-policy artifact body: a deterministic JSON object carrying the
     * recomputed {@code threshold} + the {@code role}/{@code resource} scope +
     * the policy-type metadata, keyed to the realm's {@code vvkId}. The equivalent
     * Midgard {@code Policy("GenericResourceAccessThresholdRole:1","any",vvkId,
     * EXPLICIT,PUBLIC,{threshold,role,resource})} has no type in iga-core, so the
     * same field set is emitted as canonical JSON. Keys are written in
     * a FIXED order so the bytes are stable (same threshold → same body → the
     * IsEqualTo skip and the deterministic stub signature both hold).
     */
    private static String buildAdminPolicyArtifact(int threshold, String vvkId) {
        StringBuilder b = new StringBuilder(160);
        b.append('{');
        b.append("\"type\":\"").append(POLICY_TYPE).append("\",");
        b.append("\"vvkId\":").append(vvkId == null ? "null" : "\"" + jsonEscape(vvkId) + "\"").append(',');
        b.append("\"approvalType\":\"").append(POLICY_APPROVAL_TYPE).append("\",");
        b.append("\"executionType\":\"").append(POLICY_EXECUTION_TYPE).append("\",");
        b.append("\"threshold\":").append(threshold).append(',');
        b.append("\"role\":\"").append(TIDE_REALM_ADMIN_ROLE).append("\",");
        b.append("\"resource\":\"").append(POLICY_RESOURCE).append('"');
        b.append('}');
        return b.toString();
    }

    // -------------------------------------------------------------------------
    // M0: real VVK-signed admin threshold Policy (multiAdmin ceremony)
    // -------------------------------------------------------------------------

    /**
     * The (policy-body, policy-signature) pair an admin-policy artifact resolves to.
     * <ul>
     *   <li>REAL-SIGNING-CAPABLE realm: {@code policyBody} is
     *       {@code Base64(Policy.ToBytes())} of a REAL VVK-signed Midgard
     *       {@link Policy} (signature attached via {@link Policy#AddSignature}), and
     *       {@code policySig} is the Base64 VVK signature string returned by the ORK
     *       network; {@code real == true}.</li>
     *   <li>NON-capable (dev/test) realm: {@code policyBody} is the legacy hand-rolled
     *       canonical JSON ({@link #buildAdminPolicyArtifact}) and {@code policySig} is
     *       the SHA-256 stub under {@link #DUMMY_SIG_PREFIX}; {@code real == false}.</li>
     * </ul>
     * Carrying both together lets every write site stamp {@code POLICY} and
     * {@code POLICY_SIG} consistently from ONE capability decision.
     */
    private static final class AdminPolicyArtifact {
        final String policyBody;
        final String policySig;
        final boolean real;
        AdminPolicyArtifact(String policyBody, String policySig, boolean real) {
            this.policyBody = policyBody;
            this.policySig = policySig;
            this.real = real;
        }
    }

    /**
     * Capability-aware admin-policy producer — the single seam M0 introduces so the
     * {@code IgaRolePolicyEntity.POLICY}/{@code POLICY_SIG} write sites no longer
     * hand-roll the body + SHA-256 stub directly.
     *
     * <p>When the realm is REAL-SIGNING-CAPABLE ({@link #isRealSigningCapable}) the
     * artifact is a genuine VVK-signed Midgard {@link Policy} produced by
     * {@link #signAdminPolicyWithVvk} (routed Midgard → native core → ORK network).
     * Otherwise it is the EXISTING stub: the legacy hand-rolled JSON body
     * ({@link #buildAdminPolicyArtifact}) plus a {@link #DUMMY_SIG_PREFIX} SHA-256
     * signature over those bytes — byte-for-byte what the pre-M0 code produced, so
     * current dev/test realms and their assertions are unaffected.
     *
     * <p>The real path is fail-closed (it throws if the ORK ceremony fails): once a
     * realm is provisioned, its admin policy must never be stamped with a fake digest.
     * The stub path never throws.
     */
    private AdminPolicyArtifact buildSignedAdminPolicyArtifact(KeycloakSession session, RealmModel realm,
                                                               int threshold, String vvkId) {
        if (isRealSigningCapable(realm)) {
            // Branch the policy SIGNER on the realm's authorizer mode.
            //   firstAdmin (pre-flip)  → the firstAdmin AuthorizerPack VRK:1 ceremony
            //                            (signAdminPolicyWithVvk) — the pack is ALIVE.
            //   multiAdmin (post-flip) → the Policy:1 quorum re-sign bootstrapped by the
            //                            EXISTING M0 policy (signAdminPolicyViaPolicyFlow) —
            //                            the firstAdmin pack is BURNED, so VRK:1 would be
            //                            rejected by the ORK. The existing admin Policy
            //                            authorizes the tide-realm-admin quorum to sign the
            //                            UPDATED Policy (the policy bootstraps its own re-sign).
            boolean multiAdmin = MODE_MULTI_ADMIN.equals(resolveMode(session, realm));
            SignedPolicy signed = multiAdmin
                    ? signAdminPolicyViaPolicyFlow(session, realm, threshold, vvkId)
                    : signAdminPolicyWithVvk(session, realm, threshold, vvkId);
            // Store the SIGNED Policy bytes Base64-encoded into the TEXT POLICY column
            // (TideRoleRequests: Base64.encode(policy.ToBytes())).
            String body = java.util.Base64.getEncoder().encodeToString(signed.signedPolicyBytes);
            return new AdminPolicyArtifact(body, signed.vvkSignature, true);
        }
        // NON-capable: keep the pre-M0 stub (hand-rolled body + DUMMY_SIG_PREFIX digest).
        String body = buildAdminPolicyArtifact(threshold, vvkId);
        String sig = stubSign(DUMMY_SIG_PREFIX, body.getBytes(StandardCharsets.UTF_8));
        return new AdminPolicyArtifact(body, sig, false);
    }

    /** The (signed-policy-bytes, VVK-signature) result of the real admin-policy ceremony. */
    private static final class SignedPolicy {
        final byte[] signedPolicyBytes;
        final String vvkSignature;
        SignedPolicy(byte[] signedPolicyBytes, String vvkSignature) {
            this.signedPolicyBytes = signedPolicyBytes;
            this.vvkSignature = vvkSignature;
        }
    }

    /**
     * The REAL admin-threshold Policy signing ceremony (M0) — a single-signer
     * (1-of-1 ADMIN quorum) VVK signature over a genuine Midgard {@link Policy},
     * routed Midgard → native core → ORK network. It mirrors
     * {@link #signFirstAdminUnitWithVvk} field-for-field: the SAME
     * {@link #constructSignSettings} settings build, the SAME firstAdmin authorizer
     * pack ({@code authorizer}/{@code authorizerCertificate} — whose ModelIds carry
     * {@code Policy:1} so the ORK's VRKAuthorizationFlow accepts the policy sign),
     * the SAME {@code Midgard.SignWithVrk(req.GetDataToAuthorize(), activeVrk)}
     * VRK:1 authorization, and the SAME {@code Midgard.SignModel} call. The ONLY
     * difference from the firstAdmin GRANT ceremony is the signed payload: a
     * {@link PolicySignRequest} carrying {@code policy.ToBytes()} instead of an
     * {@link AttestationUnitSignRequest} carrying a {@code user_role_mapping_set}
     * unit CBOR. This is the exact shape the gold reference
     * {@code IGAUtils.signInitialTideAdmin} / {@code TideRoleRequests} uses for the
     * admin-policy sign.
     *
     * <h3>Policy shape</h3>
     * {@code new Policy("GenericResourceAccessThresholdRole:1", "any", vvkId,
     * EXPLICIT, PUBLIC, {threshold, role=tide-realm-admin, resource=realm-management})}
     * — reusing the existing {@link #POLICY_TYPE}/{@link #TIDE_REALM_ADMIN_ROLE}/
     * {@link #POLICY_RESOURCE} constants and the {@code "any"} modelId the gold
     * reference uses. The ORK feeds the policy's v3 {@code DataToVerify} to the VVK
     * signer; the returned signature is attached back onto the {@link Policy} via
     * {@link Policy#AddSignature} so {@link Policy#ToBytes()} carries it.
     *
     * <p>Called only after {@link #isRealSigningCapable} already passed (via
     * {@link #buildSignedAdminPolicyArtifact}), so the settings/material are present.
     * A signing FAILURE is fail-closed (throws) — a real-provisioned admin policy
     * must not fall back to a fake stub.
     *
     * @return the real VVK-signed {@link Policy#ToBytes()} (signature attached) plus
     *         the Base64 VVK signature string.
     * @throws RuntimeException if material is missing or the Midgard sign fails.
     */
    private SignedPolicy signAdminPolicyWithVvk(KeycloakSession session, RealmModel realm,
                                                int threshold, String vvkId) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA admin-policy sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA admin-policy sign: tide-vendor-key component has no config (realm "
                    + realm.getName() + ")");
        }

        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);
            // seg-6 authorizer + seg-8 authorizer-certificate: the SAME firstAdmin
            // AuthorizerPack signFirstAdminUnitWithVvk uses (its ModelIds include
            // Policy:1, so the ORK's VRKAuthorizationFlow accepts a Policy sign) —
            // NOT the gVRK/gVRKCertificate MAIN pack. Sourced exactly as
            // IGAUtils.signInitialTideAdmin (parseHex(authorizer) /
            // Base64.decode(authorizerCertificate)).
            String firstAdminAuthorizer = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER);
            String firstAdminAuthorizerCert = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER_CERTIFICATE);
            if (firstAdminAuthorizer == null || firstAdminAuthorizer.isBlank()
                    || firstAdminAuthorizerCert == null || firstAdminAuthorizerCert.isBlank()) {
                throw new RuntimeException("IGA admin-policy sign: tide-vendor-key component is missing "
                        + "firstAdmin authorizer material (authorizer/authorizerCertificate) for realm "
                        + realm.getName());
            }

            // Build the REAL Midgard admin-threshold Policy. Params + shape are
            // byte-identical to the gold reference (TideRoleRequests / IGAUtils):
            // contractId=GenericResourceAccessThresholdRole:1, modelId="any",
            // keyId=vvkId, EXPLICIT/PUBLIC, params{threshold, role, resource}.
            PolicyParameters params = new PolicyParameters();
            params.put("threshold", threshold);
            params.put("role", TIDE_REALM_ADMIN_ROLE);
            params.put("resource", POLICY_RESOURCE);
            Policy policy = new Policy(POLICY_TYPE, "any", vvkId,
                    ApprovalType.EXPLICIT, ExecutionType.PUBLIC, params);

            // PolicySignRequest stamps Name=Policy,Version=1; its byte[] payload is the
            // unsigned policy bytes (policy.ToBytes()) and its String arg is the VRK:1
            // auth-flow — exactly the gold reference's
            // `new PolicySignRequest(policy.ToBytes(), "VRK:1")`.
            PolicySignRequest req = new PolicySignRequest(policy.ToBytes(), VRK_AUTH_FLOW);

            // Override expiry BEFORE GetDataToAuthorize — match the firstAdmin ceremony's
            // +180s ORK round-trip headroom (the PolicySignRequest default is 30s).
            req.SetCustomExpiry((System.currentTimeMillis() / 1000) + FIRSTADMIN_SIGN_EXPIRY_SECONDS);

            // Attach the firstAdmin authorization triplet — authorization computed LAST
            // over GetDataToAuthorize, then the firstAdmin authorizer pack + its cert,
            // exactly as signFirstAdminUnitWithVvk / IGAUtils.signInitialTideAdmin.
            req.SetAuthorization(
                    Midgard.SignWithVrk(req.GetDataToAuthorize(), settings.VendorRotatingPrivateKey));
            req.SetAuthorizer(java.util.HexFormat.of().parseHex(firstAdminAuthorizer));
            req.SetAuthorizerCertificate(java.util.Base64.getDecoder().decode(firstAdminAuthorizerCert));

            SignatureResponse resp = Midgard.SignModel(settings, req);
            if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                    || resp.Signatures[0] == null) {
                throw new RuntimeException("IGA admin-policy sign: Midgard.SignModel returned no signature "
                        + "for realm " + realm.getName());
            }
            String vvkSig = resp.Signatures[0];
            // Attach the VVK signature onto the Policy so ToBytes() carries it (the
            // real signed artifact). Mirrors TideRoleRequests.commitRolePolicy
            // (policy.AddSignature(Base64.decode(signature))).
            policy.AddSignature(java.util.Base64.getDecoder().decode(vvkSig));
            log.infof("IGA admin threshold Policy signed via Midgard VVK ceremony (realm %s, threshold %d).",
                    realm.getName(), threshold);
            return new SignedPolicy(policy.ToBytes(), vvkSig);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned admin policy must not fall back to a
            // fake stub on a real signing failure.
            throw new RuntimeException("IGA admin-policy sign: Midgard VVK ceremony failed for realm "
                    + realm.getName() + ": " + e.getMessage(), e);
        }
    }

    /**
     * The steady-state (multiAdmin) admin-policy re-sign, routed
     * through the <b>Policy:1 quorum flow bootstrapped by the EXISTING M0 admin Policy</b>
     * instead of the firstAdmin AuthorizerPack.
     *
     * <h3>Why the firstAdmin pack cannot be used here</h3>
     * After the firstAdmin→multiAdmin flip, the ORK revokes the firstAdmin AuthorizerPack
     * ({@code PolicySignRequest.cs:102}). That pack was the ONLY VRK:1 authorizer for a
     * Policy sign, so {@link #signAdminPolicyWithVvk} (VRK:1 + firstAdmin pack) would be
     * rejected by the ORK on a provisioned multiAdmin realm — the latent M3 fail-closed bug.
     *
     * <h3>How the existing M0 policy bootstraps the re-sign</h3>
     * The EXISTING (current-threshold) M0 admin Policy authorizes a quorum of
     * {@code tide-realm-admin}s to perform admin operations. We build the UPDATED Policy
     * (at {@code newThreshold}), wrap it in a {@link PolicySignRequest} on the
     * {@code Policy:1} auth flow, and embed the CURRENT M0 policy via {@code SetPolicy} —
     * so the ORK's {@code PolicyAuthorizationFlow} authorizes the re-sign against the
     * EXISTING admin quorum (the same bootstrap the {@code AttestationUnit:1} multiAdmin
     * commit uses). OLD quorum installs the NEW threshold — no circular dependency.
     *
     * <h3>Coverage note (interactive ceremony)</h3>
     * The Policy:1 flow requires collected admin dokens authorizing THIS re-sign request.
     * Like the {@code AttestationUnit:1} multiAdmin commit, the live doken collection is the
     * interactive M3 piece (a 2-admin enclave round-trip). This method is the iga-half seam:
     * it routes the re-sign through the EXISTING-M0-policy Policy:1 flow (NOT the burned
     * firstAdmin pack), so the SIGNER is correct; wiring the per-membership-CR doken
     * collection for the regen is the remaining interactive step (see report). Fail-closed.
     *
     * @return the real Policy:1-signed {@link Policy#ToBytes()} + the Base64 VVK signature.
     * @throws RuntimeException if the existing M0 policy is missing or the Midgard sign fails.
     */
    private SignedPolicy signAdminPolicyViaPolicyFlow(KeycloakSession session, RealmModel realm,
                                                      int threshold, String vvkId) {
        // The EXISTING M0 admin Policy that authorizes the re-sign quorum.
        byte[] existingM0 = readM0AdminPolicyBytes(session, realm);
        if (existingM0 == null) {
            throw new RuntimeException("IGA admin-policy re-sign: realm " + realm.getName()
                    + " is multiAdmin but has no existing M0 admin Policy to bootstrap the "
                    + "Policy:1 threshold re-sign");
        }
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA admin-policy re-sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA admin-policy re-sign: tide-vendor-key component has no config "
                    + "(realm " + realm.getName() + ")");
        }
        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);

            // The UPDATED admin-threshold Policy (same shape as the firstAdmin path —
            // only the threshold parameter moves).
            PolicyParameters params = new PolicyParameters();
            params.put("threshold", threshold);
            params.put("role", TIDE_REALM_ADMIN_ROLE);
            params.put("resource", POLICY_RESOURCE);
            Policy policy = new Policy(POLICY_TYPE, "any", vvkId,
                    ApprovalType.EXPLICIT, ExecutionType.PUBLIC, params);

            // Policy:1 auth flow (admin quorum) — NOT VRK:1 (firstAdmin pack). The
            // existing M0 policy is embedded so the ORK authorizes the re-sign against
            // the CURRENT admin quorum (the policy bootstraps its own re-sign).
            PolicySignRequest req = new PolicySignRequest(policy.ToBytes(), POLICY_AUTH_FLOW);
            req.SetCustomExpiry((System.currentTimeMillis() / 1000) + FIRSTADMIN_SIGN_EXPIRY_SECONDS);
            req.SetPolicy(existingM0);
            // The collected admin dokens authorize this re-sign. On a provisioned realm
            // WITHOUT them the ORK's PolicyAuthorizationFlow rejects — fail-closed (the catch
            // below), so a fake re-signed admin policy is never stamped.

            SignatureResponse resp = Midgard.SignModel(settings, req);
            if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                    || resp.Signatures[0] == null) {
                throw new RuntimeException("IGA admin-policy re-sign: Midgard.SignModel returned no signature "
                        + "for realm " + realm.getName());
            }
            String vvkSig = resp.Signatures[0];
            policy.AddSignature(java.util.Base64.getDecoder().decode(vvkSig));
            log.infof("IGA admin threshold Policy RE-SIGNED via Midgard Policy:1 quorum ceremony "
                    + "(realm %s, threshold %d) — bootstrapped by the existing M0 policy.",
                    realm.getName(), threshold);
            return new SignedPolicy(policy.ToBytes(), vvkSig);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned multiAdmin admin policy must not fall back
            // to a fake stub on a real signing failure (incl. a burned firstAdmin pack).
            throw new RuntimeException("IGA admin-policy re-sign: Midgard Policy:1 ceremony failed for realm "
                    + realm.getName() + ": " + e.getMessage(), e);
        }
    }

    /**
     * COMMIT/DISPATCH of a {@link #ACTION_REGEN_ADMIN_POLICY} CR — the REAL Policy:1 quorum
     * re-sign with the NOW-COLLECTED admin dokens, then install the signed admin Policy (M0)
     * into {@code IGA_ROLE_POLICY} at the NEW threshold. Invoked from
     * {@code IgaReplayDispatcher.doReplay}'s {@code REGEN_ADMIN_POLICY} case.
     *
     * <h3>Steps</h3>
     * <ol>
     *   <li>Reload the doken-embedded carrier {@code cr.getRequestModel()} (the phase-1
     *       PolicySignRequest, now carrying the collected admin dokens). Fail-closed if null
     *       — a REGEN CR cannot commit without a phase-1 carrier.</li>
     *   <li>{@code Midgard.SignModel(settings, ModelRequest.FromBytes(carrier))} — the REAL
     *       Policy:1 sign (mirrors {@link #signMultiAdminUnitsViaPolicy}'s sign body).</li>
     *   <li>Rebuild the Policy from {@link #ROW_POLICY_BODY_UNSIGNED} (the EXACT unsigned bytes
     *       the admins approved) and {@code AddSignature(resp.Signatures[0])}, then
     *       {@link #upsertAdminPolicyRow} with {@code Base64(policy.ToBytes())}, the VVK sig,
     *       and {@link #ROW_NEW_THRESHOLD}. Sets STATUS=APPROVED on the managed CR.</li>
     * </ol>
     *
     * <p><b>OLD-POLICY REVOCATION was dropped entirely — there is NO revocation/retire step.</b>
     * The phase-1 rotation flag ({@code PolicySignRequest.SetRevokeAuthorizingPolicyOnSign} →
     * {@code Draft} index 2) is NOT set in {@link #buildPolicyResignApprovalModel} (burning the old
     * M0 the instant this re-sign succeeded broke the other CRs in the same bulk commit — they
     * present the same M0 as their authorizer → {@code AuthorizerNotAllowed} — and, being a
     * non-transactional per-ORK side effect, wedged the realm on rollback). This re-sign signs ONLY
     * the new M0 and stores it; the old M0 is simply superseded by the newly-stored M0.
     *
     * <p>Fail-closed: a missing carrier, missing material, or a real sign failure throws,
     * rolling back the commit tx — a real-provisioned realm never installs a fake-signed or
     * stale admin Policy.
     */
    public void replayRegenAdminPolicy(KeycloakSession session, RealmModel realm,
                                       IgaChangeRequestEntity cr) {
        String carrier = cr.getRequestModel();
        if (carrier == null || carrier.isBlank()) {
            throw new RuntimeException("IGA threshold-policy commit: CR " + cr.getId()
                    + " has no approval-model carrier (phase-1 buildPolicyResignApprovalModel never ran) "
                    + "— cannot Policy:1-sign the admin-policy re-sign");
        }
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA threshold-policy commit: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA threshold-policy commit: tide-vendor-key component has no "
                    + "config (realm " + realm.getName() + ")");
        }

        // The exact unsigned Policy bytes the admins approved + the final threshold to record.
        byte[] unsignedPolicy = readUnsignedPolicyBytesFromCr(cr);
        int newThreshold = readNewThresholdFromCr(cr);

        try {
            // REAL Policy:1 sign with the collected dokens (carrier verbatim — NO SetPolicy /
            // SetAuthorizer re-set, which would invalidate the doken-bound segments).
            ModelRequest req = ModelRequest.FromBytes(java.util.Base64.getDecoder().decode(carrier));
            if (req == null) {
                throw new RuntimeException("ModelRequest.FromBytes returned null for the CR carrier");
            }
            SignRequestSettingsMidgard settings = constructSignSettings(config);
            SignatureResponse resp = Midgard.SignModel(settings, req);
            if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                    || resp.Signatures[0] == null) {
                throw new RuntimeException("IGA threshold-policy commit: Midgard.SignModel returned no "
                        + "signature for realm " + realm.getName());
            }
            String vvkSig = resp.Signatures[0];

            // Rebuild the signed Policy from the EXACT approved bytes + attach the VVK sig, so
            // POLICY = Base64(signed Policy.ToBytes()) — byte-compatible with the M0 the rest of
            // the stack reads (readM0AdminPolicyBytes Base64-decodes it back).
            Policy policy = Policy.From(unsignedPolicy);
            policy.AddSignature(java.util.Base64.getDecoder().decode(vvkSig));
            String policyBody = java.util.Base64.getEncoder().encodeToString(policy.ToBytes());

            IgaRolePolicyEntity existing = findTideRealmAdminPolicy(session, realm);
            IgaRolePolicyEntity result = upsertAdminPolicyRow(session, realm, existing,
                    policyBody, vvkSig, newThreshold);
            if (result == null) {
                throw new RuntimeException("IGA threshold-policy commit: realm " + realm.getName()
                        + " has no tide-realm-admin role to key the admin Policy (M0) row");
            }
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            em.flush();

            // OLD-POLICY REVOCATION is NOT performed: the re-sign signs ONLY the new M0 and stores
            // it (upsert above) + updates IGA_ROLE_POLICY.threshold. The old M0 is superseded by the
            // newly-stored M0 — there is no burn/retire step.

            log.infof("IGA threshold-policy commit: realm %s tide-realm-admin admin Policy RE-SIGNED via "
                    + "Policy:1 quorum + installed at threshold %d (CR %s).",
                    realm.getName(), newThreshold, cr.getId());

            IgaChangeRequestEntity managed = em.find(IgaChangeRequestEntity.class, cr.getId());
            if (managed != null) {
                managed.setStatus("APPROVED");
                managed.setResolvedAt(System.currentTimeMillis());
            }
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("IGA threshold-policy commit: Policy:1 re-sign ceremony failed for "
                    + "realm " + realm.getName() + " (CR " + cr.getId() + "): " + e.getMessage(), e);
        }
    }

    /** Read {@link #ROW_NEW_THRESHOLD} from a REGEN CR's rows (fail-closed if absent/non-int). */
    private static int readNewThresholdFromCr(IgaChangeRequestEntity cr) {
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            Object v = row.get(ROW_NEW_THRESHOLD);
            if (v instanceof Number n) {
                return n.intValue();
            }
            if (v != null) {
                try {
                    return Integer.parseInt(v.toString());
                } catch (NumberFormatException ignore) {
                    // fall through to the throw
                }
            }
        }
        throw new RuntimeException("IGA threshold-policy CR " + cr.getId()
                + " carries no " + ROW_NEW_THRESHOLD + " (the final threshold to install)");
    }

    /**
     * Read an int row key from a REGEN CR's rows, or {@code null} when absent, unparseable, or
     * the CR has no rows at all. Total by design: its callers decide what an unknown means, and
     * {@code parseRows} throws on a null ROWS_JSON.
     */
    private static Integer readThresholdRow(IgaChangeRequestEntity cr, String key) {
        List<Map<String, Object>> rows;
        try {
            if (cr.getRowsJson() == null || cr.getRowsJson().isBlank()) return null;
            rows = parseRows(cr.getRowsJson());
        } catch (RuntimeException unreadable) {
            return null;
        }
        for (Map<String, Object> row : rows) {
            Object v = row.get(key);
            if (v instanceof Number n) {
                return n.intValue();
            }
            if (v != null) {
                try {
                    return Integer.parseInt(v.toString());
                } catch (NumberFormatException ignore) {
                    // try the next row
                }
            }
        }
        return null;
    }

    /**
     * Does committing this {@link #ACTION_REGEN_ADMIN_POLICY} CR RAISE the threshold?
     *
     * <p>This is the direction the commit-last ordering exists for. A rising threshold re-gates
     * every still-pending assignment CR upward the moment it lands, stranding change requests that
     * were signed under the old quorum, so the policy must go last. A FALLING threshold cannot
     * strand anything: it only ever makes a pending change request easier to commit. Holding a
     * lowering policy back is not a safeguard, it is the deadlock, because the revokes it waits on
     * are exactly what removes the approvers it needs.
     *
     * <p>Read from the CR's own pinned OLD/NEW rows rather than the live encoded threshold, so the
     * bulk comparator (which has no session) and the commit gate answer identically. OLD is
     * re-pinned on every fold and only one REGEN CR is ever pending at a time, so it tracks the
     * encoded value. Unreadable or ambiguous rows answer {@code true}: that keeps the guard firing
     * exactly as it did before, which is the safe side of this question.
     */
    public static boolean regenRaisesThreshold(IgaChangeRequestEntity cr) {
        if (cr == null || !ACTION_REGEN_ADMIN_POLICY.equals(cr.getActionType())) {
            return false;
        }
        Integer newThreshold = readThresholdRow(cr, ROW_NEW_THRESHOLD);
        Integer oldThreshold = readThresholdRow(cr, ROW_OLD_THRESHOLD);
        if (newThreshold == null || oldThreshold == null) {
            return true;
        }
        return newThreshold > oldThreshold;
    }

    /**
     * Read the threshold the current policy artifact encodes, for the IsEqualTo
     * short-circuit. Prefers the stored {@code IgaRolePolicyEntity.threshold}
     * column (authoritative + cheap); falls back to parsing {@code "threshold":N}
     * out of the {@code policy} body for rows whose column was never populated
     * (e.g. a bootstrap-only or externally-upserted policy). Returns {@code null}
     * if neither yields an int (then the regen does NOT skip — it rewrites).
     */
    private static Integer currentEncodedThreshold(IgaRolePolicyEntity policy) {
        if (policy.getThreshold() != null) {
            return policy.getThreshold();
        }
        String body = policy.getPolicy();
        if (body == null) return null;
        java.util.regex.Matcher m = THRESHOLD_IN_BODY.matcher(body);
        if (m.find()) {
            try {
                return Integer.valueOf(m.group(1));
            } catch (NumberFormatException ignore) {
                return null;
            }
        }
        return null;
    }

    /** Matches {@code "threshold": 7} (any surrounding whitespace) in a policy body. */
    private static final java.util.regex.Pattern THRESHOLD_IN_BODY =
            java.util.regex.Pattern.compile("\"threshold\"\\s*:\\s*(\\d+)");

    /** The realm's {@code vvkId} from its {@code tide-vendor-key} component, or null. */
    /**
     * The realm's Tide key id, for callers building a policy.
     *
     * A policy must name the key that signs it, and a policy is only ever signed against a vvk.
     * So this is the only value a policy's KeyId may take, whoever the grant is for.
     */
    public String realmVvkIdForPolicy(RealmModel realm) {
        return realmVvkId(realm);
    }

    private static String realmVvkId(RealmModel realm) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElse(null);
        if (vendorKey == null || vendorKey.getConfig() == null) return null;
        return vendorKey.getConfig().getFirst(CFG_VVK_ID);
    }

    /** Minimal JSON string escaping for the policy body's {@code vvkId} value. */
    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    // -------------------------------------------------------------------------
    // M1: multiAdmin two-phase approval ModelRequest (doken-collection seam)
    // -------------------------------------------------------------------------

    /**
     * <b>Phase 1</b> of the multiAdmin doken-collection ceremony: build the per-CR
     * {@code Policy:1} {@link ModelRequest} the admin's browser enclave (Heimdall)
     * approves, and persist its Base64 on the CR's {@code REQUEST_MODEL} carrier.
     *
     * <h3>What it assembles</h3>
     * <ol>
     *   <li><b>Draft</b> — the action's signing payload. For a steady-state
     *       {@code GRANT_ROLES} CR this is the EXACT same {@code user_role_mapping_set}
     *       unit-envelope CBOR the firstAdmin path signs ({@link #buildUserRoleMappingSetUnitCbor}),
     *       so the ork {@code TokenValidationEngine} re-derives identical bytes. Any
     *       other action falls back to the regular set/node canonical
     *       ({@link #canonicalForRegularCr}) — a dev carry-through (only GRANT_ROLES is
     *       exercised by the live Policy:1 round-trip).</li>
     *   <li><b>Request</b> — a Midgard {@link AttestationUnitSignRequest} (auth flow
     *       {@code Policy:1}), the SAME class the firstAdmin path uses
     *       ({@link #signFirstAdminUnitWithVvk}). {@code SetUnits(byte[][])} stores the
     *       unit CBOR VERBATIM and {@code SerializeDraft} frames it as the canonical
     *       TideMemory ({@code [LE version=1][LE len][unit]...}) the ork's
     *       {@code AttestationUnitSignRequest.Deserialize} reads via {@code Draft.TryGetValue(i)}
     *       — NOT a raw {@code ModelRequest.New} with the unit bytes as the Draft. The
     *       constructor stamps Name={@code AttestationUnit}, Version={@code 1}; {@code Policy:1}
     *       is the admin-quorum auth flow the ork's {@code AttestationUnit:1} accepts
     *       (its {@code AllowedAuthorizationFlows} include {@code Policy}).</li>
     *   <li><b>Policy</b> — {@code SetPolicy(<the M0 admin Policy bytes>)}: the genuine
     *       VVK-signed threshold {@link Policy} M0 installed on the tide-realm-admin
     *       {@link IgaRolePolicyEntity} (stored Base64 of {@code Policy.ToBytes()}). The
     *       enclave authorizes the request AGAINST this policy.</li>
     *   <li><b>Creation-auth</b> — {@code InitializeTideRequestWithVrk(...)}: the seg-7
     *       VRK signature proving this realm's vendor created the request, sourced from
     *       the SAME firstAdmin authorizer pack + settings the M0 / firstAdmin ceremonies
     *       use. Capability-gated: only attempted on a {@link #isRealSigningCapable} realm
     *       (dev/test realms get the un-initialized request, sufficient for the round-trip
     *       wiring M1 validates).</li>
     * </ol>
     *
     * <p><b>multiAdmin only.</b> Callers branch on {@link #resolveMode}; the firstAdmin
     * single-phase path never invokes this. The persisted Base64 is what the admin-UI
     * fetches (GET .../approval-model) and hands to the enclave.
     *
     * @return the Base64 of {@code ModelRequest.Encode()} (also persisted on the CR).
     * @throws RuntimeException if the realm has no M0 admin Policy to embed, or (on a
     *         real-signing-capable realm) the VRK creation-auth fails — fail-closed, so a
     *         provisioned realm never ships an un-authorized approval request.
     */
    public String buildMultiAdminApprovalModel(KeycloakSession session, RealmModel realm,
                                               IgaChangeRequestEntity cr) {
        // ---------------------------------------------------------------------
        // REQUEST_SERVER_CERT — SINGLE carrier, like every other action.
        //
        // This used to be the one multi-carrier action: three independent ServerCert:1 carriers
        // (leaf / CA / PK), each enclave-dokened separately over three GET+POST round-trips.
        // ResourceIdentity:1 collapses that — one carrier holds the CSRs and the ORK returns
        // three signatures from it — so the carrier selector is gone.
        // ---------------------------------------------------------------------
        if (ACTION_REQUEST_SERVER_CERT.equals(cr.getActionType())) {
            return buildServerCertApprovalCarrier(session, realm, cr);
        }
        // ---------------------------------------------------------------------
        // REQUEST_REALM_CERT — the same ResourceIdentity:1 request in its REALM mode. Separate
        // branch rather than a shared one because the two modes read different sidecars and set
        // different sub-requests; the carrier itself is built the same way.
        // ---------------------------------------------------------------------
        if (ACTION_REQUEST_REALM_CERT.equals(cr.getActionType())) {
            return buildRealmCertApprovalCarrier(session, realm, cr);
        }
        // ACCUMULATION SHORT-CIRCUIT (covers BOTH the producer-unit and REGEN_ADMIN_POLICY
        // paths — this is the ONE place both flow through). The build is invoked once
        // per admin who opens the approval popup. The enclave APPENDS its doken onto whatever
        // carrier it is handed (AddPolicyAuthorizationToSerializedRequest), so for the 2nd..Nth
        // approver this MUST return the ALREADY-ACCUMULATED carrier (prior dokens + the original
        // VRK creation-auth) — NOT a freshly vendor-initialized 0-doken carrier. Rebuilding
        // fresh on every open gives each admin a zero-doken carrier onto which they append only
        // their own, so the committed request carries 1 doken and the ORK rejects with
        // "Not enough approvals to meet threshold".
        //
        // First open (0 recorded approvals): fall through and build fresh (vendor-initialized,
        // 0 dokens).
        //
        // Interaction with the policy-CR fold (pendingPolicyCrIsUnchanged): when the policy content
        // is UNCHANGED the fold PRESERVES request_model + authorizations, so a re-open here finds
        // ≥1 approval + a non-blank carrier and ACCUMULATES (returns existing). When the policy
        // genuinely changes (re-pin) the fold CLEARS request_model + the authorizations (0
        // approvals) → this short-circuit does NOT fire → build fresh.
        //
        // Expiry edge: if the existing carrier's creation-auth has lapsed, returning it verbatim
        // is still correct — the embedded dokens cover their own signed bytes; re-initializing
        // would change those bytes and invalidate every prior doken. So it is returned untouched.
        //
        // FRAMING BATCH INTERACTION: this path must NOT re-frame, so a carrier's framing batch
        // is FROZEN by its first recorded approval. That is the sound rule, not a limitation:
        // re-framing would change the bytes the first admin's doken covers and invalidate it.
        // A change request filed later against the same owner therefore does NOT join this
        // batch; it forms its own (superset) batch and waits for this group to apply first,
        // which is what the commit-time ordering already expresses. What is NOT sound is
        // returning a carrier whose batch names a change request that has left the pool, since
        // its projection can then never be reproduced. Detect that HERE, while the admin has
        // the enclave open, and invalidate so they re-approve now instead of discovering it at
        // commit.
        String existingCarrier = cr.getRequestModel();
        if (existingCarrier != null && !existingCarrier.isBlank()
                && countRecordedApprovals(session, cr) >= 1) {
            List<String> unreachable = unreachableFramingBasis(session, realm, cr);
            if (unreachable.isEmpty()) {
                log.infof("IGA multiAdmin approval (phase 1): CR %s (action=%s) already has %d recorded "
                                + "approval(s) + a non-blank carrier (framing batch %s) - returning the "
                                + "ACCUMULATED carrier verbatim (the enclave appends the next doken) "
                                + "instead of rebuilding fresh.",
                        cr.getId(), cr.getActionType(), countRecordedApprovals(session, cr),
                        framingBatchIdOf(cr));
                return existingCarrier;
            }
            log.warnf("IGA multiAdmin approval (phase 1): CR %s carries an accumulated carrier framed "
                            + "over batch %s, but member(s) %s have left the approvable pool, so the "
                            + "state it was framed over can never be reached. Invalidating the group "
                            + "and re-framing against the current state; the collected approvals no "
                            + "longer describe this change and are cleared.",
                    cr.getId(), cr.getRequestBatchList(), unreachable);
            EntityManager batchEm = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            invalidateFramingBatch(session, realm, batchEm, cr);
        }

        // OFFBOARD_REALM is NON-producer (its own CR attestation stub-signs — no AttestationUnit
        // envelope), but the destructive Midgard.Offboard ORK ceremony ragnarok runs at commit
        // needs a quorum of admin DOKENS. iga-core doesn't know the Offboard:1 request shape —
        // ragnarok does — so on the FIRST open (no recorded approvals; the accumulation
        // short-circuit above did NOT fire) we ask the SPI to seed a vendor-initialized Offboard:1
        // carrier and persist it as the CR's REQUEST_MODEL. The two-phase enclave approval then
        // appends each admin's doken onto it (AddPolicyAuthorizationToSerializedRequest), and the
        // accumulation short-circuit above returns it verbatim for the 2nd..Nth approver so the
        // dokens stack. The accumulated carrier is handed to svc.offboardRealm(...,carrier) at
        // commit (IgaReplayDispatcher.replayOffboardRealm). This is the doken-carrier ONLY — the
        // CR's own ATTESTATION column still stub-signs in combineFinal (OFFBOARD_REALM is not a
        // producer-envelope action, so it never routes through signMultiAdminUnitsViaPolicy).
        // FAIL-CLOSED if the SPI is absent: an offboard can't be approved with no Offboard carrier.
        if (ACTION_OFFBOARD_REALM.equals(cr.getActionType())) {
            org.tidecloak.iga.providers.RagnarokOffboardService svc =
                    session.getProvider(org.tidecloak.iga.providers.RagnarokOffboardService.class);
            if (svc == null) {
                throw new RuntimeException("IGA OFFBOARD_REALM approval: no RagnarokOffboardService "
                        + "provider registered (ragnarok not deployed) — cannot build the Offboard:1 "
                        + "doken carrier for CR " + cr.getId() + ". An offboard cannot be approved "
                        + "without a real carrier to collect admin dokens into.");
            }
            String carrier;
            try {
                // Ragnarok builds the vendor-initialized Offboard:1 ModelRequest with a LONG expiry
                // (it MUST — the carrier is persisted and re-read at commit, hours/days later; a
                // short window would expire it mid-approval, "Expiry cannot be in the past"). The
                // SPI contract requires at least the MULTIADMIN_APPROVAL_EXPIRY_SECONDS (7d) window.
                carrier = svc.buildOffboardApprovalCarrier(session, realm);
            } catch (org.tidecloak.iga.providers.RagnarokOffboardException e) {
                throw new RuntimeException("IGA OFFBOARD_REALM approval: ragnarok failed to build the "
                        + "Offboard:1 doken carrier for CR " + cr.getId() + ": " + e.getMessage(), e);
            }
            if (carrier == null || carrier.isBlank()) {
                throw new RuntimeException("IGA OFFBOARD_REALM approval: ragnarok returned a null/blank "
                        + "Offboard:1 doken carrier for CR " + cr.getId() + " — fail-closed.");
            }
            // Attach the M0 tide-realm-admin threshold Policy to the ragnarok-built Offboard:1
            // carrier. The vendor-initialized carrier ragnarok returns has NO Policy segment, so
            // at commit the ORK's PolicyAuthorizationFlow throws "Model does not have a policy
            // passed with it" — it needs the carried Policy to validate the collected admin dokens
            // against the tide-realm-admin threshold. The unit/regen paths both do
            // req.SetPolicy(readM0AdminPolicyBytes(...)). Attach it iga-core-side rather than in
            // ragnarok because the FromBytes→SetPolicy→Encode round-trip is fully segment-faithful (all 10
            // TideMemory segments are preserved by ModelRequest.Encode) AND SetPolicy does NOT
            // disturb the creation-auth or any doken: ModelRequest.GetDataToAuthorize() hashes ONLY
            // [Id + SHA-512(Draft) + Expiry] — segment 9 (Policy) is NOT in that digest, and the
            // seg-7 vendor creation-auth + every appended doken sign over GetDataToAuthorize, so
            // attaching the Policy leaves them valid (the REGEN/unit paths do the same: SetPolicy
            // is part of the authorize-data-independent envelope).
            byte[] m0AdminPolicy = readM0AdminPolicyBytes(session, realm);
            if (m0AdminPolicy == null) {
                // Shouldn't happen post-flip (multiAdmin realms always have a committed M0), but
                // fail-closed with a clear message rather than seed a carrier the ORK will reject.
                throw new RuntimeException("IGA OFFBOARD_REALM approval: realm " + realm.getName()
                        + " has no established tide-realm-admin admin Policy (M0) to embed in the "
                        + "Offboard:1 carrier for CR " + cr.getId() + " — offboard requires an "
                        + "established admin policy. Fail-closed.");
            }
            ModelRequest offboardReq = ModelRequest.FromBytes(java.util.Base64.getDecoder().decode(carrier));
            offboardReq.SetPolicy(m0AdminPolicy);
            carrier = java.util.Base64.getEncoder().encodeToString(offboardReq.Encode());

            cr.setRequestModel(carrier);
            session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();
            log.infof("IGA OFFBOARD_REALM approval (phase 1): seeded the ragnarok-built Offboard:1 doken "
                    + "carrier for CR %s (realm %s) WITH the M0 admin Policy attached (%d-byte policy) — "
                    + "the enclave appends admin dokens; the ORK PolicyAuthorizationFlow validates them "
                    + "against the carried Policy; accumulated at commit by svc.offboardRealm(...,carrier).",
                    cr.getId(), realm.getName(), m0AdminPolicy.length);
            return carrier;
        }

        // The admin-policy threshold re-sign CR is NOT a producer-unit CR — its draft is the
        // NEW unsigned admin Policy itself (carried verbatim in ROWS_JSON), wrapped in a
        // Policy:1 PolicySignRequest with the EXISTING M0 policy embedded as the authorizer.
        if (ACTION_REGEN_ADMIN_POLICY.equals(cr.getActionType())) {
            return buildPolicyResignApprovalModel(session, realm, cr);
        }

        // A Tide policy create is the same shape: the draft is the unsigned Policy from
        // ROWS_JSON, authorized by the admin quorum against the M0 policy.
        if (ACTION_CREATE_TIDE_POLICY.equals(cr.getActionType())) {
            return buildTidePolicyApprovalModel(session, realm, cr);
        }

        // REQUEST_SERVER_CERT is multi-carrier and is handled up-front by
        // buildServerCertApprovalCarrier (routed at the top of this method via the
        // carrier-selector overload) — it never reaches this single-carrier body.

        // A per-grant JIT policy is approved the same way: the draft is the unsigned policy
        // itself, carried verbatim in ROWS_JSON, wrapped in a Policy:1 request the existing admin
        // quorum authorizes.
        if (ACTION_SIGN_JIT_POLICY.equals(cr.getActionType())) {
            byte[] policyBytes = readUnsignedPolicyBytesFromCr(cr);
            // Reuse the issued carrier even before the first approval is recorded. Rebuilding it
            // for a second admin who opens the popup while the first is still in the enclave would
            // replace the carrier the first admin is signing, and their doken would then be lost.
            String reusable = reusableJitCarrier(session, realm, cr, policyBytes);
            if (reusable != null) {
                log.infof("IGA jit-policy approval (phase 1): CR %s reuses its issued carrier.", cr.getId());
                return reusable;
            }
            return buildPolicySignCarrier(session, realm, cr, policyBytes, "jit-policy",
                    contractSourceFor(session, realm, policyBytes));
        }

        // The M0 admin Policy bytes to embed — the genuine VVK-signed threshold Policy.
        byte[] adminPolicyBytes = readM0AdminPolicyBytes(session, realm);
        if (adminPolicyBytes == null) {
            throw new RuntimeException("IGA multiAdmin approval: realm " + realm.getName()
                    + " has no signed tide-realm-admin admin Policy (M0) to embed in the "
                    + "Policy:1 approval request for CR " + cr.getId());
        }

        // The action's draft frames EVERY producer unit the CR touches, in the
        // deterministic order buildAllCrUnitCbor enumerates (edge-set unit at index 0,
        // then the CREATE_* node unit from REP_JSON). One GetDataToAuthorize hash thus
        // covers ALL framed units — the admins approve them in one round, and the ORK
        // returns one VVK sig per Draft segment (AmountOfSignaturesRequested = unitCount).
        // The same buildAllCrUnitCbor is re-run at commit so the i-th sig lines up with
        // the i-th unit's column (commit can't drift from the framing here). For a non-producer
        // action (dev/non-real-signing carry-through — never exercised by the live
        // Policy:1 round-trip) frame the single regular canonical so the carrier wiring
        // still round-trips.
        // DELETE_REALM is a non-producer, IRREVERSIBLE realm teardown that frames NO producer
        // unit. It MUST NOT be discovered via the scratch replay (buildAllCrUnitCbor): that path
        // runs the WHOLE CR replay — replayDeleteRealm → RealmManager.removeRealm — in a throwaway
        // tx, and removeRealm's RealmModel.RealmRemovedEvent publish + session.onRealmRemoved
        // cleanup are NON-transactional, so they would NOT roll back with the scratch tx — evicting
        // the REAL realm from cache and killing its sessions just to build an approval carrier.
        // Frame the plain canonical carrier DIRECTLY (the SAME non-unit carrier the 0-unit fallback
        // below builds), skipping the scratch replay — mirrors how OFFBOARD_REALM returns its own
        // carrier before ever reaching buildAllCrUnitCbor.
        //
        // FRAMING BATCH: a carrier freezes the bytes it frames, so framing a change request
        // against the model as it stands right now is only correct while it is the ONLY pending
        // change request perturbing its owner set. Frame instead over the state after EVERY
        // currently-approvable PENDING change request that perturbs the same owner set, replayed
        // in the deterministic bulk commit order, so two change requests against one owner frame
        // BYTE-IDENTICAL units for it, and the group can be committed in one operation without
        // either of them signing a partial set. resolveFramingBatch returns the change request
        // alone when nothing contends, which is the framing this path always did.
        List<IgaChangeRequestEntity> framingBatch = List.of(cr);
        byte[][] unitCbors;
        if (ACTION_DELETE_REALM.equals(cr.getActionType())) {
            unitCbors = new byte[][]{ canonicalForRegularCr(session, cr) };
        } else {
            framingBatch = resolveFramingBatch(session, realm, cr);
            unitCbors = buildAllCrUnitCbor(session, realm, cr, framingBatch);
        }
        // The digest the commit re-derives. Recorded ONLY for a carrier that actually frames
        // typed producer units: the non-unit canonical fallbacks below carry no unit for the
        // commit to rebuild, so there is nothing to compare and a recorded digest could only
        // ever fail closed on a change request that frames none.
        String framedUnitsDigest = unitCbors.length > 0 && !ACTION_DELETE_REALM.equals(cr.getActionType())
                ? framedUnitsHash(unitCbors)
                : null;
        if (framingBatch.size() > 1) {
            log.infof("IGA multiAdmin approval (phase 1): CR %s framed over batch %s of %d change "
                            + "request(s) sharing its owner set (%s). Every member frames identical "
                            + "bytes for that owner and the group commits in one operation.",
                    cr.getId(), framingBatchId(realm.getId(), framingBatchIds(framingBatch)),
                    framingBatch.size(), framingBatchIds(framingBatch));
        }
        // A producer CR (CREATE_USER / GRANT_ROLES / etc.) MUST frame ≥1 typed
        // AttestationUnit. unitCbors.length==0 means the scratch-replay enumeration found no
        // unit — the carrier would then fall back to canonicalForRegularCr (a NON-CBOR
        // canonical digest, NOT an AttestationUnit envelope), which the enclave cannot treat
        // as a unit → it self-closes on an "uninitialized request". Log at INFO so a
        // 0-unit regression on any producer actionType is immediately visible in the server
        // log next to the "built Policy:1 ModelRequest" line, instead of only surfacing as an
        // opaque enclave self-close on the client.
        log.infof("IGA multiAdmin approval (phase 1): CR %s action=%s framed %d producer unit(s)%s",
                cr.getId(), cr.getActionType(), unitCbors.length,
                unitCbors.length == 0 ? " — FALLING BACK to canonicalForRegularCr (non-unit carrier)" : "");
        if (unitCbors.length == 0) {
            unitCbors = new byte[][]{ canonicalForRegularCr(session, cr) };
        }

        // M2: frame the draft via the proper Midgard AttestationUnitSignRequest (NOT a raw
        // ModelRequest.New). SetUnits(byte[][]) stores the unit CBOR VERBATIM; SerializeDraft
        // then builds the canonical TideMemory framing ([LE version=1][LE len][unit]...) the
        // ork's AttestationUnitSignRequest.Deserialize reads via Draft.TryGetValue(i). This
        // mirrors signFirstAdminUnitWithVvk's request construction field-for-field, with the
        // ONLY differences being (a) the Policy:1 auth flow (admin-quorum) instead of VRK:1,
        // and (b) SetPolicy + InitializeTideRequestWithVrk creation-auth (vs. the firstAdmin
        // SignWithVrk authorizer triplet). The constructor stamps Name=AttestationUnit,
        // Version=1 (model id AttestationUnit:1).
        AttestationUnitSignRequest req = new AttestationUnitSignRequest(POLICY_AUTH_FLOW);
        // VERBATIM CBOR via the byte[][] overload (NOT List<?>/Object — those re-CBOR-wrap
        // each element through Jackson, corrupting the envelope).
        req.SetUnits(unitCbors);
        // LONG expiry — this carrier is PERSISTED and re-read (ModelRequest.FromBytes) at
        // commit, possibly hours/days after this first phase-1 build (admins sign asynchronously).
        // A 3-minute window expired the carrier before the quorum assembled ("Expiry cannot be
        // in the past"). Set the generous outer bound ONCE here; the accumulation short-circuit
        // returns this carrier verbatim for the 2nd..Nth admin, preserving this expiry (and the
        // dokens that cover it). Set BEFORE materializing the draft / creation-auth (Expiry folds
        // into both the data-to-authorize hash and InitializeTideRequestWithVrk's expireAtTime).
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + MULTIADMIN_APPROVAL_EXPIRY_SECONDS);
        // Embed the M0 admin Policy the enclave authorizes the request against.
        req.SetPolicy(adminPolicyBytes);

        // Materialize Draft (the TideMemory unit framing) BEFORE the VRK creation-auth and
        // Encode(): for an AttestationUnitSignRequest the units are lazily folded into Draft
        // by SerializeDraft, which only runs via GetDataToAuthorize/GetDraft. Without this,
        // InitializeTideRequestWithVrk would SHA512 an EMPTY Draft (seg-7 signed over nothing)
        // and Encode() would persist an empty seg-3 — both breaking the ork round-trip.
        try {
            // GetDraft() runs SerializeDraft and returns the framed bytes (we don't need the
            // return — the side effect of populating req.Draft is the point).
            req.GetDraft();
        } catch (Exception e) {
            throw new RuntimeException("IGA multiAdmin approval: failed to serialize the "
                    + "AttestationUnit draft framing for CR " + cr.getId() + ": " + e.getMessage(), e);
        }

        // seg-7 creation-authorization via the realm's VRK — only on a real-signing-capable
        // realm (dev/test realms carry no real VRK; the un-initialized request still
        // round-trips for the carrier/threshold wiring). Fail-closed once capable.
        if (approvalRequestNeedsVrkInit(realm)) {
            initializeApprovalRequestWithVrk(realm, req);
        }

        String encoded = java.util.Base64.getEncoder().encodeToString(req.Encode());
        cr.setRequestModel(encoded);
        // The provenance the commit reads back: WHICH change requests these frozen bytes assume
        // have applied, and WHAT the framed unit CBOR hashes to.
        cr.setRequestBatchList(framingBatchIds(framingBatch));
        cr.setRequestUnitsHash(framedUnitsDigest);
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();
        log.infof("IGA multiAdmin approval (phase 1): built Policy:1 ModelRequest for CR %s "
                + "(action=%s, realm=%s, creation-auth=%s).", cr.getId(), cr.getActionType(),
                realm.getName(), approvalRequestNeedsVrkInit(realm) ? "VRK" : "none(dev)");
        return encoded;
    }

    /**
     * Attach the seg-7 VRK creation-authorization to the phase-1 approval request — the
     * iga-core port of the gold-reference {@code MultiAdmin.signWithAuthorizer}'s
     * {@code ModelRequest.InitializeTideRequestWithVrk(req, settings, modelId, authorizerBytes, certBytes)}.
     * Uses the SAME settings build ({@link #constructSignSettings}) and the SAME firstAdmin
     * authorizer pack ({@code authorizer}/{@code authorizerCertificate}) the M0 /
     * firstAdmin unit ceremonies use, so the ORK's VRKAuthorizationFlow accepts the
     * {@code AttestationUnit:1} creation. Called only after {@link #isRealSigningCapable}
     * passed; fail-closed (throws) on any signing failure.
     */
    /**
     * Instance gate for "does this phase-1 approval carrier need the seg-7 VRK creation-auth?"
     * — a spyable wrapper over the static {@link #isRealSigningCapable} so BOTH approval-build
     * paths (producer-unit {@link #buildMultiAdminApprovalModel} and policy
     * {@link #buildPolicyResignApprovalModel}) gate the vendor-init identically and a test can
     * drive the capable branch deterministically (the static gate also reads {@code THRESHOLD_*}
     * env, which a unit test cannot control).
     */
    boolean approvalRequestNeedsVrkInit(RealmModel realm) {
        return isRealSigningCapable(realm);
    }

    void initializeApprovalRequestWithVrk(RealmModel realm, ModelRequest req) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA multiAdmin approval: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA multiAdmin approval: tide-vendor-key component has no config "
                    + "(realm " + realm.getName() + ")");
        }
        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);
            // The ORK's VRKAuthorizationFlow.AuthorizeAsync authorizes the OUTER request id
            // that InitializeTideRequestWithVrk builds — "TideRequestInitialization:1" — NOT the
            // inner request's modelId (folded as the seg-2 draft label over SHA512(req.Draft) and
            // merely existence-checked by the ORK's PolicyAuthorizedTideRequestInitializationSignRequest
            // — CheckModelIdExistsInAnyRegistry). We pass the request's OWN id (req.Id()) so the
            // label matches the carrier being created: "AttestationUnit:1" for the producer-unit
            // path, "Policy:1" for the REGEN_ADMIN_POLICY re-sign carrier (both are registered, so
            // both pass the existence check). The MAIN gVRK pack lists TideRequestInitialization:1
            // in its ModelIds; the firstAdmin pack does not. So the creation-auth wrapper must be
            // authorized by the MAIN gVRK pack, not the firstAdmin pack. (signUnitsWithFirstAdminVvk
            // stays on the firstAdmin pack — it signs a real AttestationUnit:1 OUTER request, which
            // the firstAdmin pack does allow.)
            String gVrk = config.getFirst(CFG_GVRK);
            String gVrkCert = config.getFirst(CFG_GVRK_CERTIFICATE);
            if (gVrk == null || gVrk.isBlank()
                    || gVrkCert == null || gVrkCert.isBlank()) {
                throw new RuntimeException("IGA multiAdmin approval: tide-vendor-key component is missing "
                        + "MAIN gVRK authorizer material (gVRK/gVRKCertificate) for realm "
                        + realm.getName());
            }
            ModelRequest.InitializeTideRequestWithVrk(req, settings, req.Id(),
                    java.util.HexFormat.of().parseHex(gVrk),
                    java.util.Base64.getDecoder().decode(gVrkCert));
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("IGA multiAdmin approval: VRK creation-auth failed for realm "
                    + realm.getName() + ": " + e.getMessage(), e);
        }
    }

    /**
     * Phase-1 approval-model build for a {@link #ACTION_REGEN_ADMIN_POLICY} CR: build the
     * {@code Policy:1} {@link PolicySignRequest} carrier the admin quorum's enclaves approve,
     * and persist its Base64 on the CR's {@code REQUEST_MODEL}.
     *
     * <p>Unlike the producer-unit path ({@link #buildMultiAdminApprovalModel}) the draft is
     * NOT a framed AttestationUnit — it is the NEW unsigned admin {@link Policy} itself,
     * carried VERBATIM in the CR's {@code ROWS_JSON} ({@link #ROW_POLICY_BODY_UNSIGNED}) so
     * the bytes the admins approve and the bytes the commit signs are identical (no recompute).
     * The EXISTING M0 admin Policy is embedded via {@code SetPolicy} so the ORK's
     * {@code PolicyAuthorizationFlow} authorizes the re-sign against the CURRENT admin quorum
     * (OLD quorum installs NEW threshold). Mirrors the request body of
     * {@link #signAdminPolicyViaPolicyFlow} but persists the carrier instead of signing it.
     *
     * <p>{@link #acceptMultiAdminApprovalModel} needs NO branch — a PolicySignRequest
     * round-trips through {@code ModelRequest.FromBytes} identically.
     */
    private String buildPolicyResignApprovalModel(KeycloakSession session, RealmModel realm,
                                                  IgaChangeRequestEntity cr) {
        // The NEW unsigned Policy bytes the admins approve — carried verbatim in ROWS_JSON,
        // NOT recomputed (so phase-1 / commit cannot drift on the threshold or shape).
        byte[] newPolicyBytes = readUnsignedPolicyBytesFromCr(cr);

        return buildPolicySignCarrier(session, realm, cr, newPolicyBytes, "threshold-policy");
    }

    /**
     * The Policy:1 carrier the admin quorum approves in order to sign ONE new policy.
     *
     * <p>Shared by every governed policy signature, so the admin-policy re-sign and a per-grant
     * JIT policy are approved through byte-identical machinery. Only the policy being signed
     * differs; the authorizing quorum, the expiry window, the draft materialisation and the seg-7
     * creation-authorisation are the same, and are the parts that were hard to get right.</p>
     *
     * @param policyBytes the UNSIGNED policy to be signed, carried verbatim so the bytes the
     *                    admins approve and the bytes the commit signs cannot drift apart
     * @param label       what this signature is for, for the log line only
     */
    private String buildPolicySignCarrier(KeycloakSession session, RealmModel realm,
                                          IgaChangeRequestEntity cr, byte[] policyBytes,
                                          String label) {
        return buildPolicySignCarrier(session, realm, cr, policyBytes, label, null);
    }

    /**
     * @param contractSource sent WITH the policy when the orks may not hold this contract yet.
     *                       Null when they certainly do.
     */
    private String buildPolicySignCarrier(KeycloakSession session, RealmModel realm,
                                          IgaChangeRequestEntity cr, byte[] policyBytes,
                                          String label, String contractSource) {
        // The EXISTING M0 admin Policy that authorizes the quorum.
        byte[] existingM0 = readM0AdminPolicyBytes(session, realm);
        if (existingM0 == null) {
            throw new RuntimeException("IGA " + label + " approval: realm " + realm.getName()
                    + " is multiAdmin but has no existing M0 admin Policy to authorize the "
                    + "Policy:1 signature for CR " + cr.getId());
        }

        // Policy:1 auth flow (admin quorum) over the NEW policy bytes; embed the EXISTING M0
        // policy. Mirrors signAdminPolicyViaPolicyFlow's request construction, but we persist
        // the carrier for the enclaves to approve rather than signing it here.
        PolicySignRequest req = new PolicySignRequest(policyBytes, POLICY_AUTH_FLOW);

        // A contract reaches the orks by travelling with the first policy that names it. Storing
        // it in TideCloak only records the source; a policy naming a contract the orks do not hold
        // is refused outright. Sending it again later is harmless - they already have it.
        if (contractSource != null && !contractSource.isBlank()) {
            req.AddContractToUpload(PolicySignRequest.ContractType.forseti,
                    buildContractPayload(contractSource));
        }
        // LONG expiry — like buildMultiAdminApprovalModel, this carrier is PERSISTED and re-read
        // (ModelRequest.FromBytes) at commit, hours/days after this first phase-1 build. The old
        // 3-minute window expired the re-sign carrier before the quorum assembled ("Expiry cannot
        // be in the past"). Set the generous outer bound ONCE here; the accumulation short-circuit
        // preserves it verbatim for later approvers (and the dokens that cover it).
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + MULTIADMIN_APPROVAL_EXPIRY_SECONDS);
        req.SetPolicy(existingM0);

        // OLD-POLICY REVOCATION WAS DROPPED ENTIRELY. We deliberately do NOT call
        // req.SetRevokeAuthorizingPolicyOnSign() here. Setting that flag made the ORK BURN the
        // old M0 admin Policy the instant this Policy:1 re-sign succeeded — which (a) broke the
        // OTHER CRs in the same bulk commit (the tide-realm-admin GRANT_ROLES present that same
        // M0 as their authorizer → AuthorizerNotAllowed once burned), and (b) is an irreversible
        // per-ORK side effect NOT transactional with TideCloak, so a rollback left the realm
        // WEDGED (old M0 burned on the ORKs, iga_role_policy still pointing at it). The re-sign
        // now ONLY signs the NEW M0 and stores it; the old M0 stays valid (superseded by the
        // newly-stored M0). The ORK reads an absent flag as "no burn" (back-compat). There is NO
        // revocation/retire step.

        // Materialize Draft (PolicySignRequest folds the policy payload into Draft lazily via
        // Serialize, invoked by GetDraft) BEFORE Encode() — else Encode() persists an EMPTY
        // seg-3 draft (the enclave would approve nothing). Mirrors the AttestationUnit path.
        // The materialized Draft contains policy@0 (no revoke flag@2 — burn is decoupled), then
        // covered by the seg-7 creation-auth's SHA512(Draft) AND the collected admin dokens.
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new RuntimeException("IGA threshold-policy approval: failed to serialize the Policy:1 "
                    + "re-sign draft for CR " + cr.getId() + ": " + e.getMessage(), e);
        }

        // seg-7 VRK creation-authorization — the SAME init step the
        // producer-unit path takes (buildMultiAdminApprovalModel → initializeApprovalRequestWithVrk).
        // Without it the carrier has an EMPTY AuthorizerSignatureOfThisRequest, so the enclave's
        // "approved initially by the vendor" check reads a 0-length buffer and self-closes
        // ("Insufficient data to read: buffer length is 0 ... Must initialize request to get
        // creation time"). InitializeTideRequestWithVrk requires AuthFlow=="Policy:1" (satisfied)
        // and gives the request a creation time + vendor auth. Gated on a real-signing-capable
        // realm (dev/test realms carry no real VRK; the un-initialized carrier still round-trips
        // for the threshold/carrier wiring). MUST run AFTER GetDraft() so the seg-7 signature
        // covers the materialized Draft (policy@0; no revoke-flag — burn decoupled) — never an
        // empty Draft.
        if (approvalRequestNeedsVrkInit(realm)) {
            initializeApprovalRequestWithVrk(realm, req);
        }

        String encoded = java.util.Base64.getEncoder().encodeToString(req.Encode());
        cr.setRequestModel(encoded);
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();
        log.infof("IGA %s approval (phase 1): built Policy:1 ModelRequest for "
                + "CR %s (realm %s, creation-auth=%s).", label, cr.getId(), realm.getName(),
                approvalRequestNeedsVrkInit(realm) ? "VRK" : "none(dev)");
        return encoded;
    }

    // -------------------------------------------------------------------------
    // Tide policy: approval carrier + signing ceremonies
    // -------------------------------------------------------------------------

    /**
     * Phase-1 approval-model build for a {@link #ACTION_CREATE_TIDE_POLICY} CR. Same
     * construction as {@link #buildPolicyResignApprovalModel} (see there for why each step is
     * ordered as it is): a {@code Policy:1} {@link PolicySignRequest} over the unsigned Policy
     * carried verbatim in ROWS_JSON, the M0 admin Policy embedded as the authorizer, the long
     * persisted-carrier expiry, and the seg-7 VRK creation-auth from the MAIN gVRK pack.
     */
    private String buildTidePolicyApprovalModel(KeycloakSession session, RealmModel realm,
                                                IgaChangeRequestEntity cr) {
        byte[] policyBytes = readUnsignedTidePolicyBytesFromCr(cr);

        byte[] m0AdminPolicy = readM0AdminPolicyBytes(session, realm);
        if (m0AdminPolicy == null) {
            throw new RuntimeException("IGA tide-policy approval: realm " + realm.getName()
                    + " has no signed tide-realm-admin admin Policy (M0) to authorize the "
                    + "Policy:1 sign for CR " + cr.getId());
        }

        PolicySignRequest req = new PolicySignRequest(policyBytes, POLICY_AUTH_FLOW);
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + MULTIADMIN_APPROVAL_EXPIRY_SECONDS);
        req.SetPolicy(m0AdminPolicy);

        // Materialize Draft BEFORE the creation-auth and Encode() — both cover it.
        try {
            req.GetDraft();
        } catch (Exception e) {
            throw new RuntimeException("IGA tide-policy approval: failed to serialize the Policy:1 "
                    + "draft for CR " + cr.getId() + ": " + e.getMessage(), e);
        }

        if (approvalRequestNeedsVrkInit(realm)) {
            initializeApprovalRequestWithVrk(realm, req);
        }

        String encoded = java.util.Base64.getEncoder().encodeToString(req.Encode());
        cr.setRequestModel(encoded);
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();
        log.infof("IGA tide-policy approval (phase 1): built Policy:1 ModelRequest for CR %s "
                + "(realm %s, creation-auth=%s).", cr.getId(), realm.getName(),
                approvalRequestNeedsVrkInit(realm) ? "VRK" : "none(dev)");
        return encoded;
    }

    /** The unsigned Policy bytes a {@link #ACTION_CREATE_TIDE_POLICY} CR carries (its single row). */
    private static byte[] readUnsignedTidePolicyBytesFromCr(IgaChangeRequestEntity cr) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        if (rows.size() != 1) {
            throw new RuntimeException("IGA tide-policy CR " + cr.getId() + " must carry exactly one "
                    + "policy row (found " + rows.size() + ")");
        }
        return org.tidecloak.iga.providers.TidePolicyService.decodeUnsignedPolicy(
                org.tidecloak.iga.providers.TidePolicyService.dataOf(rows.get(0)));
    }

    /**
     * COMMIT-time signing of a {@link #ACTION_CREATE_TIDE_POLICY} CR's Policy, called from
     * {@code IgaReplayDispatcher.replayCreateTidePolicy}. Returns the Base64 VVK signature over
     * the policy, or {@code null} when the realm is not on real Tide signing (Tideless, or a
     * dev/test tide realm) and the policy is therefore stored unsigned.
     *
     * <p>Only the multiAdmin Policy:1 quorum can sign it. The firstAdmin VRK:1 route is
     * deliberately NOT offered: the ORK revokes the authorizer of every VRK-authorized Policy
     * sign ({@code PolicySignRequest.UpdateAuthorization}), so signing an ordinary policy with
     * the firstAdmin pack would burn the pack before the M0 admin Policy exists and wedge the
     * realm. A provisioned firstAdmin realm is refused (see {@link #tidePolicyRequiresMultiAdmin}).
     */
    public static String signTidePolicy(KeycloakSession session, RealmModel realm,
                                        IgaChangeRequestEntity cr) {
        if (tidePolicyRequiresMultiAdmin(session, realm)) {
            throw new RuntimeException("IGA tide-policy commit refused: realm " + realm.getName()
                    + " is still in firstAdmin mode (CR " + cr.getId() + "). A policy can only be "
                    + "signed by the tide-realm-admin quorum; assign the first tide-realm-admin first.");
        }
        if (MODE_MULTI_ADMIN.equals(resolveMode(session, realm)) && isRealSigningCapable(realm)) {
            return signTidePolicyViaPolicyFlow(realm, cr);
        }
        return null;
    }

    /**
     * True iff the realm is Tide-provisioned but still firstAdmin, where a Tide policy cannot
     * be signed without burning the firstAdmin pack. Checked at draft and again at commit.
     */
    public static boolean tidePolicyRequiresMultiAdmin(KeycloakSession session, RealmModel realm) {
        return MODE_FIRST_ADMIN.equals(resolveMode(session, realm)) && isTideSigningProvisioned(realm);
    }

    /**
     * multiAdmin: the Policy:1 quorum sign over the doken-embedded phase-1 carrier, mirroring
     * {@link #replayRegenAdminPolicy}'s sign body. The carrier is reloaded verbatim — re-setting
     * any segment would invalidate the dokens.
     */
    private static String signTidePolicyViaPolicyFlow(RealmModel realm, IgaChangeRequestEntity cr) {
        String carrier = cr.getRequestModel();
        if (carrier == null || carrier.isBlank()) {
            throw new RuntimeException("IGA tide-policy commit: CR " + cr.getId()
                    + " has no approval-model carrier (phase-1 buildTidePolicyApprovalModel never ran) "
                    + "— cannot Policy:1-sign the policy");
        }
        MultivaluedHashMap<String, String> config = tidePolicyVendorKeyConfig(realm);
        try {
            ModelRequest req = ModelRequest.FromBytes(java.util.Base64.getDecoder().decode(carrier));
            if (req == null) {
                throw new RuntimeException("ModelRequest.FromBytes returned null for the CR carrier");
            }
            String vvkSig = firstTidePolicySignature(
                    Midgard.SignModel(constructSignSettings(config), req), realm);
            log.infof("IGA tide-policy signed via Midgard Policy:1 quorum ceremony (realm %s, CR %s).",
                    realm.getName(), cr.getId());
            return vvkSig;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("IGA tide-policy commit: Policy:1 ceremony failed for realm "
                    + realm.getName() + " (CR " + cr.getId() + "): " + e.getMessage(), e);
        }
    }

    private static MultivaluedHashMap<String, String> tidePolicyVendorKeyConfig(RealmModel realm) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA tide-policy sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        if (vendorKey.getConfig() == null) {
            throw new RuntimeException("IGA tide-policy sign: tide-vendor-key component has no config "
                    + "(realm " + realm.getName() + ")");
        }
        return vendorKey.getConfig();
    }

    private static String firstTidePolicySignature(SignatureResponse resp, RealmModel realm) {
        if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                || resp.Signatures[0] == null) {
            throw new RuntimeException("IGA tide-policy sign: Midgard.SignModel returned no signature "
                    + "for realm " + realm.getName());
        }
        return resp.Signatures[0];
    }

    /**
     * Raise the governed request to sign one JIT policy.
     *
     * <p>The policy arrives already built (by {@code IgaJitPolicyService}) and is carried verbatim,
     * so the bytes an admin approves are the bytes the commit signs. Nothing is stored in
     * IGA_ROLE_POLICY until the quorum has signed it: an unsigned JIT policy cannot mint anything,
     * and storing one early would put a row there that looks like a grant and is not.</p>
     */
    public IgaChangeRequestEntity requestJitPolicySignature(KeycloakSession session, RealmModel realm,
                                                            String policyName, byte[] unsignedPolicy,
                                                            String requestedBy) {
        if (policyName == null || policyName.isBlank())
            throw new IllegalArgumentException("policyName is required");
        if (unsignedPolicy == null || unsignedPolicy.length == 0)
            throw new IllegalArgumentException("unsignedPolicy is required");
        if (TIDE_REALM_ADMIN_POLICY_KEY.equals(policyName))
            throw new IllegalArgumentException("the reserved " + TIDE_REALM_ADMIN_POLICY_KEY
                    + " policy may not be written through the JIT path");

        // governed-release:<PlanId> names are single-use and must equal the plan's PlanId.
        requireGovernedReleaseNameUsable(session, realm, policyName, unsignedPolicy);
        // A plan naming a published test key is signable by anyone: refused unless the realm
        // explicitly allows test keys.
        String testKeys = publishedTestKeyRefusal(realm, policyName, unsignedPolicy);
        if (testKeys != null) throw new IllegalArgumentException(testKeys);

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        IgaChangeRequestService service = new IgaChangeRequestService(em, session);

        // One pending signature per policy name. A second would let two different policies race
        // for the same row, and whichever committed last would silently win.
        // ENTITY_ID is varchar(36), sized for a UUID, and a policy name is longer than that and
        // not a UUID. A name-based UUID keys the row deterministically, so the duplicate check
        // below still works, while the readable name travels in ROWS_JSON.
        String entityId = jitPolicyEntityId(policyName);

        IgaChangeRequestEntity pending =
                service.findPending(realm.getId(), ENTITY_TYPE_JIT_POLICY, entityId);
        if (pending != null) {
            throw new IgaConflictException("a signature for JIT policy '" + policyName
                    + "' is already pending approval (change request " + pending.getId() + ")",
                    pending.getId());
        }

        List<Map<String, Object>> rows = new ArrayList<>(1);
        Map<String, Object> row = new java.util.LinkedHashMap<>();
        row.put(ROW_JIT_POLICY_NAME, policyName);
        row.put(ROW_POLICY_BODY_UNSIGNED, java.util.Base64.getEncoder().encodeToString(unsignedPolicy));
        rows.add(row);

        IgaChangeRequestEntity created = service.create(realm, ENTITY_TYPE_JIT_POLICY, entityId,
                ACTION_SIGN_JIT_POLICY, rows, requestedBy == null ? "system" : requestedBy,
                new ArrayList<>());
        log.infof("IGA JIT-policy signature requested: realm %s policy '%s' CR %s.",
                realm.getName(), policyName, created.getId());
        return created;
    }

    /**
     * COMMIT of a {@link #ACTION_SIGN_JIT_POLICY} CR: the real Policy:1 quorum signature with the
     * collected admin dokens, then store the signed policy in IGA_ROLE_POLICY.
     *
     * <p>Mirrors {@link #replayRegenAdminPolicy}, minus the threshold bookkeeping, and stores
     * through {@code IgaRolePolicyService} so EXPIRY is derived from the signed bytes exactly as
     * the REST path derives it. Fail-closed: no carrier, no material or a failed signature throws
     * and rolls the commit back, so an unsigned or half-signed policy is never installed.</p>
     */
    public void replaySignJitPolicy(KeycloakSession session, RealmModel realm,
                                    IgaChangeRequestEntity cr) {
        String carrier = cr.getRequestModel();
        if (carrier == null || carrier.isBlank()) {
            throw new RuntimeException("IGA jit-policy commit: CR " + cr.getId()
                    + " has no approval-model carrier — cannot Policy:1-sign the JIT policy");
        }
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException("IGA jit-policy commit: realm "
                        + realm.getName() + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA jit-policy commit: tide-vendor-key component has no config "
                    + "(realm " + realm.getName() + ")");
        }

        // The exact unsigned bytes the admins approved, and the row to store under.
        byte[] unsignedPolicy = readUnsignedPolicyBytesFromCr(cr);
        String policyName = readJitPolicyNameFromCr(cr);

        // The carrier the orks sign must frame exactly the policy bytes in the rows, or the row
        // stored below would hold bytes the quorum never approved. Checked before any signing.
        requireCarrierBindsPolicy(java.util.Base64.getDecoder().decode(carrier), unsignedPolicy,
                cr.getId(), "commit");
        // Re-checked at commit: the name may have been used since this change request was filed.
        requireGovernedReleaseNameUsable(session, realm, policyName, unsignedPolicy);
        // Re-checked at commit: the realm may have stopped allowing test keys since it was filed.
        String testKeys = publishedTestKeyRefusal(realm, policyName, unsignedPolicy);
        if (testKeys != null) {
            throw new PolicyApprovalRefusedException(PolicyApprovalRefusedException.PUBLISHED_TEST_KEY,
                    cr.getId(), "IGA jit-policy commit: " + testKeys);
        }
        // The authorizing policy the carrier presents must be the realm's admin policy as it is
        // NOW. A carrier presenting any other policy would let the orks judge the admins' dokens
        // against a quorum this realm did not choose.
        requireCarrierPresentsAdminPolicy(java.util.Base64.getDecoder().decode(carrier),
                readM0AdminPolicyBytes(session, realm), cr.getId());

        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);

            // EVERY ork, not just a quorum, when this request carries the contract.
            //
            // A contract reaches the network by travelling with the first policy that names it, and
            // only the orks that take part in that signing round receive it. Sign at the threshold
            // and the ones left out never see it - so a later request routed to one of them fails
            // with "Contract does not exist in code store", which looks like an intermittent fault
            // and is not. This contract needed three separate signings before all five held it.
            //
            // Raising T to N makes the round wait for all of them. It is the same lever the browser
            // side exposes as waitForAll on executeSignRequest, and it changes only how many orks
            // must answer - the signature that comes out is the same ordinary Ed25519 signature.
            //
            // The cost is availability, and it is deliberate: one ork down means this policy cannot
            // be signed. That is better than signing it and discovering later that a fraction of
            // requests fail for a reason nothing reports. Only applied when a contract is actually
            // attached; a policy naming a contract the network already holds signs at threshold.
            boolean carriesContract = contractSourceFor(session, realm, unsignedPolicy) != null;
            if (carriesContract) {
                settings.Threshold_T = settings.Threshold_N;
                log.infof("IGA jit-policy commit: policy '%s' carries its contract, so signing "
                        + "requires all %d orks rather than %d - every ork must receive the "
                        + "contract or later requests routed to it will be refused.",
                        policyName, settings.Threshold_N,
                        Integer.parseInt(System.getenv(ENV_THRESHOLD_T)));
            }

            ModelRequest req = ModelRequest.FromBytes(java.util.Base64.getDecoder().decode(carrier));

            SignatureResponse resp = Midgard.SignModel(settings, req);
            if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                    || resp.Signatures[0] == null) {
                throw new RuntimeException("IGA jit-policy commit: Midgard.SignModel returned no "
                        + "signature for realm " + realm.getName() + " (CR " + cr.getId() + ")");
            }
            String vvkSig = resp.Signatures[0];

            // Rebuild from the EXACT approved bytes and attach the signature, so the stored body is
            // the one the quorum saw.
            Policy policy = Policy.From(unsignedPolicy);
            policy.AddSignature(java.util.Base64.getDecoder().decode(vvkSig));

            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            new IgaRolePolicyService(em).upsert(
                    realm.getId(), policyName,
                    java.util.Base64.getEncoder().encodeToString(policy.ToBytes()),
                    vvkSig, localContractRowId(session, realm, policy.getContractId()),
                    policy.getApprovalType().name(), policy.getExecutionType().name(),
                    null, null, policy.getExpiry());
            em.flush();

            cr.setStatus("APPROVED");
            cr.setResolvedAt(System.currentTimeMillis());
            em.flush();

            log.infof("IGA JIT policy '%s' signed via the Policy:1 admin quorum and stored "
                    + "(realm %s, CR %s, expiry %s).", policyName, realm.getName(), cr.getId(),
                    policy.getExpiry());
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("IGA jit-policy commit failed for realm " + realm.getName()
                    + " (CR " + cr.getId() + "): " + e.getMessage(), e);
        }
    }

    /**
     * Refuse a policy name the governed-release rules do not allow.
     *
     * <p>Applies to a {@code governed-release:} name (any case) and to any policy declaring a
     * {@code PlanKind}. The name must be exactly {@code governed-release:<PlanId>}
     * ({@link IllegalArgumentException}, a 400), and it is single-use: refused when a row with
     * that name is stored, or when an APPROVED change request for it exists, which keeps it
     * refused after the row is deleted or purged at expiry ({@link IgaConflictException}, a 409).
     * Names outside the namespace (an agent grant renewed under the same name each week, say) are
     * untouched.</p>
     */
    public static void requireGovernedReleaseNameUsable(KeycloakSession session, RealmModel realm,
                                                        String policyName, byte[] unsignedPolicy) {
        Policy parsed;
        try {
            parsed = Policy.From(unsignedPolicy);
        } catch (RuntimeException e) {
            parsed = null;
        }
        boolean rawPlan = GovernedReleasePlan.rawDeclaresPlan(unsignedPolicy);
        if (!GovernedReleasePlan.appliesTo(policyName, parsed) && !rawPlan) return;
        if (rawPlan && !GovernedReleasePlan.declaresPlan(parsed)) {
            // A PlanKind entry the parser never reached (behind an unknown type or a malformed
            // entry): the plan is hiding from every rule that reads the parsed params.
            throw new IllegalArgumentException("the policy carries a PlanKind parameter that cannot be "
                    + "parsed (an unknown type or malformed entry precedes it)");
        }
        // A plan must parse to exactly its own bytes: no duplicate or unknown-type params, exact
        // num/bln widths, strict UTF-8, no trailing bytes, params in ordinal order. The orks'
        // parser is lax in each of these places, so otherwise the approvers' summary and the
        // orks could read different plans. A plan must also not be an authorizer of new policies.
        if (parsed != null) {
            List<String> defects = GovernedReleasePlan.planIntegrityErrors(unsignedPolicy, parsed);
            if (!defects.isEmpty()) {
                throw new IllegalArgumentException("malformed governed-release plan: "
                        + String.join("; ", defects));
            }
        }
        String error = GovernedReleasePlan.nameBindingError(policyName, parsed);
        if (error != null) throw new IllegalArgumentException(error);

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        if (new IgaRolePolicyService(em).findByRealmAndName(realm.getId(), policyName) != null) {
            throw new GovernedReleaseNameUsedException(policyName, "governed-release plan names are "
                    + "single-use; '" + policyName + "' is already committed");
        }
        if (new IgaChangeRequestService(em, session).hasApproved(realm.getId(),
                ENTITY_TYPE_JIT_POLICY, jitPolicyEntityId(policyName))) {
            throw new GovernedReleaseNameUsedException(policyName, "governed-release plan names are "
                    + "single-use; '" + policyName + "' was already approved and committed once");
        }
    }

    /**
     * Why this realm refuses a governed-release plan that names a published test key, or null.
     *
     * <p>A published test key's seed is public, so anyone can sign as that agent, gateway or VVK.
     * Such a plan is refused unless the realm attribute
     * {@value GovernedReleasePlan#ATTR_ALLOW_TEST_KEYS} is {@code true}. Policies outside the
     * governed-release rules, and bytes that do not parse (refused elsewhere), return null.</p>
     */
    public static String publishedTestKeyRefusal(RealmModel realm, String policyName,
                                                 byte[] unsignedPolicy) {
        if (GovernedReleasePlan.testKeysAllowed(
                realm.getAttribute(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS))) {
            return null;
        }
        Policy parsed;
        try {
            parsed = Policy.From(unsignedPolicy);
        } catch (RuntimeException e) {
            return null;
        }
        if (!GovernedReleasePlan.appliesTo(policyName, parsed) || parsed.getParams() == null) return null;
        List<String> uses = GovernedReleasePlan.publishedTestKeyUses(parsed.getParams());
        if (uses.isEmpty()) return null;
        return String.join("; ", uses) + ". " + GovernedReleasePlan.TEST_KEY_REFUSAL;
    }

    /**
     * Require that a serialized Policy:1 carrier signs exactly {@code policyBytes}.
     *
     * <p>Checks the carrier is a {@code Policy}/{@code 1} request on the {@code Policy:1} flow whose
     * Draft is {@code [policyBytes]} or {@code [policyBytes, contract]}: Draft index 0 byte-equal to
     * the policy, no revoke flag at index 2, nothing past it, and any contract at index 1 being the
     * forseti source whose SHA-512 is the policy's ContractId. Throws on any difference.</p>
     */
    static void requireCarrierBindsPolicy(byte[] modelBytes, byte[] policyBytes, String crId,
                                          String stage) {
        String where = "IGA jit-policy " + stage + ": carrier for CR " + crId;
        if (modelBytes == null || policyBytes == null) {
            throw carrierMismatch(crId, where + " or its policy bytes are missing");
        }
        String name = utf8(org.midgard.Serialization.Tools.TryGetValue(modelBytes, 0));
        String version = utf8(org.midgard.Serialization.Tools.TryGetValue(modelBytes, 1));
        String flow = utf8(org.midgard.Serialization.Tools.TryGetValue(modelBytes, 4));
        if (!"Policy".equals(name) || !"1".equals(version) || !POLICY_AUTH_FLOW.equals(flow)) {
            throw carrierMismatch(crId, where + " is not a Policy:1 policy-sign request");
        }
        byte[] draft = org.midgard.Serialization.Tools.TryGetValue(modelBytes, 3);
        if (draft == null) throw carrierMismatch(crId, where + " has no Draft");
        byte[] framed = org.midgard.Serialization.Tools.TryGetValue(draft, 0);
        if (framed == null || !MessageDigest.isEqual(framed, policyBytes)) {
            throw carrierMismatch(crId, where + " frames different policy bytes than the change "
                    + "request carries (Draft does not match POLICY_BODY_UNSIGNED)");
        }
        if (org.midgard.Serialization.Tools.TryGetValue(draft, 2) != null
                || org.midgard.Serialization.Tools.TryGetValue(draft, 3) != null) {
            throw carrierMismatch(crId, where + " carries Draft fields beyond the policy and its "
                    + "contract (a revoke flag or unknown data)");
        }
        byte[] contract = org.midgard.Serialization.Tools.TryGetValue(draft, 1);
        if (contract != null && contract.length > 0) {
            String source = forsetiSourceFromUpload(contract);
            String contractId;
            try {
                contractId = Policy.From(policyBytes).getContractId();
            } catch (RuntimeException e) {
                throw carrierMismatch(crId, where + ": the policy bytes do not parse", e);
            }
            if (source == null || contractId == null
                    || !contractId.equalsIgnoreCase(orkContractId(source))) {
                throw carrierMismatch(crId, where + " uploads a contract that is not the one the "
                        + "policy names");
            }
        }
    }

    private static PolicyApprovalRefusedException carrierMismatch(String crId, String message) {
        return new PolicyApprovalRefusedException(
                PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, crId, message);
    }

    private static PolicyApprovalRefusedException carrierMismatch(String crId, String message,
                                                                  Throwable cause) {
        return new PolicyApprovalRefusedException(
                PolicyApprovalRefusedException.APPROVAL_CARRIER_MISMATCH, crId, message, cause);
    }

    /** ModelRequest segments an approver's enclave must hand back unchanged, Draft first. */
    private static final int[] CARRIER_FIXED_SEGMENTS = {3, 0, 1, 2, 4, 9};
    private static final String[] CARRIER_SEGMENT_NAMES = {"name", "version", "expiry", "Draft",
            "auth flow", "dynamic data", "dokens", "doken signatures", "authorizer certificate",
            "authorizing policy"};
    /** A reused phase-1 carrier must still have at least this long before it expires. */
    static final long JIT_CARRIER_REUSE_MIN_SECONDS = 3600;

    /**
     * Require a carrier returned by an approver's enclave to extend the issued one: every segment
     * except the dokens (6), their signatures (7), dynamic data (5) and the authorizer certificate
     * (8) byte-equal, and every doken already stored still present. The enclave only appends a
     * doken and its signature, so anything else changing means the approver signed, or someone
     * substituted, a different request. Throws {@link PolicyApprovalRefusedException}
     * ({@code APPROVAL_CARRIER_MISMATCH}).
     */
    static void requireReturnedCarrierExtendsStored(byte[] stored, byte[] returned, String crId) {
        String where = "IGA multiAdmin approval (phase 2): the returned model for CR " + crId;
        for (int seg : CARRIER_FIXED_SEGMENTS) {
            byte[] a = org.midgard.Serialization.Tools.TryGetValue(stored, seg);
            byte[] b = org.midgard.Serialization.Tools.TryGetValue(returned, seg);
            if (a == null || b == null || !MessageDigest.isEqual(a, b)) {
                throw carrierMismatch(crId, where + " does not carry the same "
                        + CARRIER_SEGMENT_NAMES[seg] + " as the carrier this change request issued");
            }
        }
        List<byte[]> before = dokensOf(stored);
        List<byte[]> after = dokensOf(returned);
        for (byte[] d : before) {
            boolean kept = false;
            for (byte[] e : after) {
                if (MessageDigest.isEqual(d, e)) {
                    kept = true;
                    break;
                }
            }
            if (!kept) {
                throw carrierMismatch(crId, where + " drops an admin approval (doken) the stored "
                        + "carrier already holds");
            }
        }
    }

    /** The dokens in a carrier's Authorizer segment (6), in order; empty when there are none. */
    static List<byte[]> dokensOf(byte[] carrier) {
        List<byte[]> out = new ArrayList<>();
        byte[] authorizer = org.midgard.Serialization.Tools.TryGetValue(carrier, 6);
        if (authorizer == null || authorizer.length == 0) return out;
        for (int i = 0; ; i++) {
            byte[] d = org.midgard.Serialization.Tools.TryGetValue(authorizer, i);
            if (d == null) break;
            out.add(d);
        }
        return out;
    }

    /**
     * Require the carrier's authorizing policy (segment 9) to be the realm's current admin policy.
     * Throws {@link PolicyApprovalRefusedException} ({@code ADMIN_POLICY_CHANGED}).
     */
    static void requireCarrierPresentsAdminPolicy(byte[] carrier, byte[] currentAdminPolicy, String crId) {
        byte[] presented = org.midgard.Serialization.Tools.TryGetValue(carrier, 9);
        if (currentAdminPolicy == null || presented == null
                || !MessageDigest.isEqual(presented, currentAdminPolicy)) {
            throw new PolicyApprovalRefusedException(PolicyApprovalRefusedException.ADMIN_POLICY_CHANGED,
                    crId, "IGA jit-policy commit: the carrier for CR " + crId
                    + " does not present the realm's current admin policy as its authorizer (it may "
                    + "have been re-signed since approval)");
        }
    }

    /**
     * The carrier already issued for a SIGN_JIT_POLICY change request, when it can be handed out
     * again: it frames exactly these policy bytes, presents the current admin policy, and has at
     * least {@link #JIT_CARRIER_REUSE_MIN_SECONDS} left before it expires. Null means build anew.
     */
    static String reusableJitCarrier(KeycloakSession session, RealmModel realm,
                                     IgaChangeRequestEntity cr, byte[] policyBytes) {
        String stored = cr.getRequestModel();
        if (stored == null || stored.isBlank()) return null;
        try {
            byte[] bytes = java.util.Base64.getDecoder().decode(stored);
            requireCarrierBindsPolicy(bytes, policyBytes, cr.getId(), "phase-1 reuse");
            requireCarrierPresentsAdminPolicy(bytes, readM0AdminPolicyBytes(session, realm), cr.getId());
            byte[] expiry = org.midgard.Serialization.Tools.TryGetValue(bytes, 2);
            if (expiry == null || expiry.length != 8) return null;
            long expiresAt = java.nio.ByteBuffer.wrap(expiry).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong();
            if (expiresAt - (System.currentTimeMillis() / 1000L) < JIT_CARRIER_REUSE_MIN_SECONDS) return null;
            return stored;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** The source inside a {@code ["forseti", [placeholder, [source]]]} upload, or null. */
    private static String forsetiSourceFromUpload(byte[] upload) {
        byte[] type = org.midgard.Serialization.Tools.TryGetValue(upload, 0);
        if (!"forseti".equals(utf8(type))) return null;
        byte[] payload = org.midgard.Serialization.Tools.TryGetValue(upload, 1);
        if (payload == null) return null;
        byte[] inner = org.midgard.Serialization.Tools.TryGetValue(payload, 1);
        if (inner == null) return null;
        byte[] source = org.midgard.Serialization.Tools.TryGetValue(inner, 0);
        return source == null ? null : utf8(source);
    }

    private static String utf8(byte[] b) {
        return b == null ? null : new String(b, StandardCharsets.UTF_8);
    }

    /**
     * The local name of the contract the orks know as {@code orkId} (the SHA-512 of its
     * source), or null when no stored contract matches. For the read-time policy summary.
     */
    public static String contractNameForOrkId(KeycloakSession session, RealmModel realm,
                                              String orkId) {
        if (orkId == null || orkId.isBlank()) return null;
        try {
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            for (IgaForsetiContractEntity contract : new IgaForsetiContractService(em).listByRealm(realm.getId())) {
                String source = contract.getContractCode();
                if (source == null || source.isBlank()) continue;
                if (orkId.equalsIgnoreCase(orkContractId(source))) {
                    return contract.getName() == null ? contract.getId() : contract.getName();
                }
            }
            return null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** A stable 36-char key for a policy name, so it fits ENTITY_ID and still dedups per policy. */
    static String jitPolicyEntityId(String policyName) {
        return java.util.UUID.nameUUIDFromBytes(
                policyName.getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString();
    }

    /**
     * The contract itself, packed the way a policy signature carries one.
     *
     * A contract reaches the ork network by travelling WITH the first policy that references it.
     * Storing it in TideCloak only records the source; the orks have never seen it, and a policy
     * naming a contract they do not hold is refused with "Policy referenced a contract which
     * doesn't exist".
     *
     * Only the first policy for a given contract needs to carry it. After that the orks hold it,
     * and a later policy simply names it - which is why this returns null when the contract is
     * already known to have been sent.
     *
     * PolicySignRequest.AddContractToUpload adds the outer ["forseti", ...] wrapper itself, so
     * this builds only what goes inside it. The nesting is fixed by what the ork unpacks:
     *   forsetiData  = [ placeholder, innerPayload ]
     *   innerPayload = [ sourceCode ]
     */
    private static byte[] buildContractPayload(String contractSource) {
        byte[] innerPayload = org.midgard.Serialization.Tools.CreateTideMemory(
                contractSource.getBytes(java.nio.charset.StandardCharsets.UTF_8));

        // The placeholder is what the ork's ForsetiContract reads past to reach the payload.
        return org.midgard.Serialization.Tools.CreateTideMemory(new byte[0], innerPayload);
    }

    /**
     * The source of the contract a policy names, so it can be sent along with it.
     *
     * Best effort: if it cannot be found, the policy is sent alone and the orks will refuse it if
     * they do not already hold the contract. That refusal is clearer than a guess here would be.
     */
    private static String contractSourceFor(KeycloakSession session, RealmModel realm, byte[] policyBytes) {
        try {
            String contractId = Policy.From(policyBytes).getContractId();
            if (contractId == null || contractId.isBlank()) return null;

            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();

            // Matched by recomputing the hash, because neither stored column is the id the orks
            // use. Our own id is a database uuid and our stored hash is a SHA-256; the orks name a
            // contract by the SHA-512 of its source. So the only way to find the contract a policy
            // refers to is to hash each one the way the orks would.
            for (IgaForsetiContractEntity contract : new IgaForsetiContractService(em).listByRealm(realm.getId())) {
                String source = contract.getContractCode();
                if (source == null || source.isBlank()) continue;
                if (contractId.equalsIgnoreCase(orkContractId(source))) return source;
            }
            return null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * The local contract row a policy names.
     *
     * CONTRACT_ID is a foreign key into IGA_FORSETI_CONTRACT, so what belongs in it is OUR row id,
     * a uuid. The id a policy carries is the orks' one - the SHA-512 of the source - which is not a
     * row id here; storing it verbatim breaks the foreign key, and the constraint violation reaches
     * the caller as an opaque 409 "Duplicate resource error". The two ids are matched by hashing
     * each stored contract the way the orks would.
     *
     * Null when nothing stored matches. The column is nullable, and the orks' id stays inside the
     * policy's own bytes either way, so the link is a convenience rather than the record.
     */
    private static String localContractRowId(KeycloakSession session, RealmModel realm,
                                             String contractId) {
        if (contractId == null || contractId.isBlank()) return null;
        try {
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            for (IgaForsetiContractEntity contract : new IgaForsetiContractService(em).listByRealm(realm.getId())) {
                String source = contract.getContractCode();
                if (source == null || source.isBlank()) continue;
                if (contractId.equalsIgnoreCase(orkContractId(source))) return contract.getId();
            }
            return null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * A contract's identity to the ork network: the SHA-512 of its source, upper-case hex.
     *
     * Confirmed against a live refusal, which named the hash it expected and matched this exactly.
     */
    private static String orkContractId(String contractSource) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-512")
                    .digest(contractSource.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) hex.append(String.format("%02X", b));
            return hex.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is unavailable", e);
        }
    }

    /** Decode {@link #ROW_JIT_POLICY_NAME} from a JIT-policy CR's rows. */
    private static String readJitPolicyNameFromCr(IgaChangeRequestEntity cr) {
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            String name = str(row, ROW_JIT_POLICY_NAME);
            if (name != null && !name.isBlank()) return name;
        }
        throw new RuntimeException("IGA jit-policy CR " + cr.getId()
                + " carries no " + ROW_JIT_POLICY_NAME);
    }

    /** Decode {@link #ROW_POLICY_BODY_UNSIGNED} (Base64 Policy.ToBytes()) from a REGEN CR's rows. */
    private static byte[] readUnsignedPolicyBytesFromCr(IgaChangeRequestEntity cr) {
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            String b64 = str(row, ROW_POLICY_BODY_UNSIGNED);
            if (b64 != null && !b64.isBlank()) {
                return java.util.Base64.getDecoder().decode(b64);
            }
        }
        throw new RuntimeException("IGA threshold-policy CR " + cr.getId()
                + " carries no " + ROW_POLICY_BODY_UNSIGNED + " (unsigned admin Policy bytes)");
    }

    /**
     * <b>Phase 2</b> of the multiAdmin doken-collection ceremony: accept the
     * doken-embedded serialized {@link ModelRequest} back from the admin's enclave,
     * validate it, persist it onto the CR carrier, and record the approving admin
     * toward threshold.
     *
     * <h3>What it does (mirrors the gold-reference {@code MultiAdmin.commit})</h3>
     * <ol>
     *   <li><b>Validate</b> — the returned Base64 must parse via {@link ModelRequest#FromBytes}.
     *       A malformed request is rejected (the enclave round-trip produced garbage).</li>
     *   <li><b>Dedup</b>: once-per-admin (mirrors the gold reference's already-approved
     *       guard). This runs BEFORE the carrier write, because an admin already in the
     *       accumulated carrier has appended a SECOND doken for themselves and that carrier
     *       must not be stored.</li>
     *   <li><b>Persist</b>: for a new approver, overwrite {@code REQUEST_MODEL} with the
     *       doken-embedded bytes. The policy is deliberately NOT re-set ({@code SetPolicy}
     *       would invalidate the embedded doken; gold reference {@code MultiAdmin.commit},
     *       the "would invalidate the doken" skip).</li>
     *   <li><b>Record</b>: persist the admin's {@link IgaAuthorizationEntity} toward the
     *       {@link #getThreshold} gate, reusing {@link #record}'s approver-role +
     *       persistence path. The commit gate ({@code IgaAdminResource.commit}) still does
     *       the actual threshold check + combineFinal/dispatch.</li>
     * </ol>
     *
     * <h3>Why the already-approved path does not save the returned carrier</h3>
     * The ORK requires every doken in a carrier to come from a DISTINCT user
     * ({@code PolicyAuthorizationFlow}) and refuses the whole commit at PreSign otherwise.
     * Phase 1 hands the 2nd..Nth approver the ACCUMULATED carrier and the enclave appends onto
     * whatever it is handed, so an admin who approves twice returns a carrier naming themselves
     * twice. Storing it satisfies the local threshold while guaranteeing the ORK refuses forever.
     * So the stored carrier wins, and only a CR holding an approval row with NO carrier at all
     * accepts the returned one: there the admin's doken is the only copy and dropping it would
     * strand the CR the other way. The real prevention is upstream in
     * {@code IgaAdminResource.approve}, which does not send an admin who has already approved
     * back through the enclave at all; this is the backstop for any other caller.
     *
     * <p>This (phase 2) only collects + persists the doken-embedded carrier and counts
     * the approval toward threshold; the actual {@code Midgard.SignModel(Policy:1)} over
     * the collected carrier runs at COMMIT time ({@link #signMultiAdminUnitViaPolicy},
     * reached from {@link #combineFinal} via {@link #sign}), capability-gated + fail-closed.
     *
     * @param dokenEmbeddedModelB64 the Base64 of the doken-embedded {@code ModelRequest.Encode()}.
     * @param admin the approving admin (whose distinct approval counts toward threshold).
     * @return {@code true} if this call recorded a NEW approval; {@code false} if the admin had
     *         already approved (idempotent dedup, the stored carrier is then left untouched
     *         unless there was none).
     * @throws RuntimeException if the returned bytes do not parse as a {@link ModelRequest}.
     */
    public boolean acceptMultiAdminApprovalModel(KeycloakSession session, RealmModel realm,
                                                 IgaChangeRequestEntity cr,
                                                 String dokenEmbeddedModelB64, UserModel admin) {
        if (dokenEmbeddedModelB64 == null || dokenEmbeddedModelB64.isBlank()) {
            throw new RuntimeException("IGA multiAdmin approval (phase 2): empty doken-embedded model "
                    + "for CR " + cr.getId());
        }
        // (1) Validate it parses as a ModelRequest (round-trip integrity).
        byte[] decoded;
        try {
            decoded = java.util.Base64.getDecoder().decode(dokenEmbeddedModelB64);
            ModelRequest parsed = ModelRequest.FromBytes(decoded);
            if (parsed == null) {
                throw new RuntimeException("ModelRequest.FromBytes returned null");
            }
        } catch (RuntimeException re) {
            throw re;
        } catch (Exception e) {
            throw new RuntimeException("IGA multiAdmin approval (phase 2): returned model for CR "
                    + cr.getId() + " is not a valid ModelRequest: " + e.getMessage(), e);
        }

        // (1b) A policy signature must approve exactly the policy bytes this change request
        // carries. Without this the server would store, and count an approval for, a carrier
        // framing some other policy, and a console could show one policy while the enclave
        // approved another. Checked against the rows AND against the stored carrier's Draft, so a
        // row edited after phase 1 is refused too.
        if (ACTION_SIGN_JIT_POLICY.equals(cr.getActionType())) {
            byte[] rowsPolicy = readUnsignedPolicyBytesFromCr(cr);
            requireCarrierBindsPolicy(decoded, rowsPolicy, cr.getId(), "phase-2 approval");
            String stored = cr.getRequestModel();
            if (stored != null && !stored.isBlank()) {
                byte[] storedBytes = java.util.Base64.getDecoder().decode(stored);
                requireCarrierBindsPolicy(storedBytes, rowsPolicy, cr.getId(), "stored carrier");
                requireReturnedCarrierExtendsStored(storedBytes, decoded, cr.getId());
            }
        }

        // (2) Once-per-admin dedup FIRST, because whether the carrier may be written depends on
        // the answer. An admin already in the accumulated carrier who returns another one has
        // appended a SECOND doken for themselves (the enclave appends onto whatever it is handed,
        // and phase 1 hands back the accumulated carrier). Saving that makes the carrier
        // non-distinct, every ORK refuses it at PreSign with "Not all dokens provided are
        // distinct. User repetitions found", and the CR is uncommittable for good.
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<IgaAuthorizationEntity> existing = em.createNamedQuery(
                        "IgaAuthorization.findByChangeRequest", IgaAuthorizationEntity.class)
                .setParameter("changeRequestId", cr.getId())
                .getResultList();
        for (IgaAuthorizationEntity a : existing) {
            if ((admin.getUsername() != null && admin.getUsername().equals(a.getApproval()))
                    || (admin.getId() != null && admin.getId().equals(a.getAuthorizedBy()))) {
                // The carrier write is kept for the ONE case that still needs it: an approval row
                // with no stored carrier, where this admin's doken is the only copy and dropping
                // it would leave the CR unable to commit for the opposite reason. A carrier that
                // is already stored is left exactly as it is.
                String stored = cr.getRequestModel();
                if (stored == null || stored.isBlank()) {
                    cr.setRequestModel(dokenEmbeddedModelB64);
                    em.flush();
                    log.infof("IGA multiAdmin approval (phase 2): admin %s already approved CR %s but "
                            + "it carried no model: storing theirs, no new approval recorded.",
                            admin.getUsername(), cr.getId());
                    return false;
                }
                log.infof("IGA multiAdmin approval (phase 2): admin %s already approved CR %s — "
                        + "KEEPING the stored carrier and discarding the returned one, which would "
                        + "carry this admin twice and make the change request uncommittable. No new "
                        + "approval recorded.", admin.getUsername(), cr.getId());
                return false;
            }
        }

        // (3) A genuinely new approver: persist the doken-embedded model back on the carrier, then
        // record toward threshold. NO re-SetPolicy: that would invalidate the embedded doken
        // (gold reference MultiAdmin.commit).
        cr.setRequestModel(dokenEmbeddedModelB64);
        // record() enforces the approver-role gate and persists the IgaAuthorizationEntity.
        record(session, cr, admin, null);
        em.flush();
        log.infof("IGA multiAdmin approval (phase 2): recorded approval by %s for CR %s "
                + "(doken-embedded model persisted).", admin.getUsername(), cr.getId());
        return true;
    }

    // -------------------------------------------------------------------------
    // REQUEST_SERVER_CERT approval carrier
    // -------------------------------------------------------------------------

    /** Load the single IGA_SERVER_CERT_DRAFT sidecar for a REQUEST_SERVER_CERT CR (throws if absent). */
    private static IgaServerCertDraftEntity loadServerCertDraft(KeycloakSession session,
                                                                IgaChangeRequestEntity cr) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<IgaServerCertDraftEntity> drafts = em.createNamedQuery(
                        "IgaServerCertDraft.findByChangeRequestId", IgaServerCertDraftEntity.class)
                .setParameter("crId", cr.getId())
                .getResultList();
        if (drafts.isEmpty()) {
            throw new RuntimeException("IGA server-cert approval: CR " + cr.getId()
                    + " has no IGA_SERVER_CERT_DRAFT sidecar — cannot build/persist the ServerCert:1 models");
        }
        return drafts.get(0);
    }

    /** Load the single IGA_REALM_CERT sidecar for a REQUEST_REALM_CERT CR (throws if absent). */
    private static IgaRealmCertEntity loadRealmCertRow(KeycloakSession session,
                                                       IgaChangeRequestEntity cr) {
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<IgaRealmCertEntity> rows = em.createNamedQuery(
                        "IgaRealmCert.findByChangeRequestId", IgaRealmCertEntity.class)
                .setParameter("crId", cr.getId())
                .getResultList();
        if (rows.isEmpty()) {
            throw new RuntimeException("IGA realm-cert approval: CR " + cr.getId()
                    + " has no IGA_REALM_CERT sidecar — cannot build the ResourceIdentity:1 carrier");
        }
        return rows.get(0);
    }

    /**
     * <b>Phase 1</b> for the REQUEST_SERVER_CERT carrier — CLIENT mode.
     *
     * <p>On the first open (0 recorded approvals) build a fresh vendor-initialized
     * {@code ResourceIdentity:1} carrier; on a 2nd..Nth open return the ALREADY-ACCUMULATED
     * carrier verbatim so the enclave stacks the next doken onto the prior ones rather than
     * starting from zero. That accumulation invariant is the same one every other action obeys,
     * and it is the reason a rebuild-on-every-open produces a 1-doken request the ORK rejects
     * with "Not enough approvals to meet threshold".
     *
     * <p>The certificate timestamp is NOT this method's problem: {@code ResourceIdentity:1} carries
     * it in dynamic data, outside the authorized bytes, and it is stamped at send time by
     * {@code ServerCertSigner.stampCertificateTimestamp}. So an approval window of any length is
     * fine here — the carrier built at approval time is still signable at commit.
     */
    private String buildServerCertApprovalCarrier(KeycloakSession session, RealmModel realm,
                                                  IgaChangeRequestEntity cr) {
        IgaServerCertDraftEntity draft = loadServerCertDraft(session, cr);

        // ACCUMULATION SHORT-CIRCUIT: once >=1 admin has approved, hand back the accumulated
        // carrier verbatim so the enclave appends rather than replaces.
        String existing = cr.getRequestModel();
        if (existing != null && !existing.isBlank() && countRecordedApprovals(session, cr) >= 1) {
            log.infof("IGA server-cert approval (phase 1): CR %s already has %d recorded approval(s) "
                            + "— returning the ACCUMULATED carrier verbatim.",
                    cr.getId(), countRecordedApprovals(session, cr));
            return existing;
        }

        // First open: build fresh. The M0 admin Policy rides along so the ORK's
        // PolicyAuthorizationFlow has something to validate the collected dokens against at commit
        // — without it the cohort throws "Model does not have a policy passed with it". Null on a
        // firstAdmin/dev realm with no policy row, which ServerCertSigner tolerates.
        String carrier = org.tidecloak.iga.crypto.ServerCertSigner.buildApprovalModel(
                session, realm, draft, readM0AdminPolicyBytes(session, realm));

        // PERSIST, as every other phase-1 branch does. The enclave appends its doken to whatever
        // it is handed and POSTs the result back (phase 2 overwrites this column with the
        // doken-embedded model), but the accumulation short-circuit above reads THIS column to
        // decide whether to rebuild — leaving it null makes every approver rebuild from zero.
        cr.setRequestModel(carrier);
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();

        log.infof("IGA server-cert approval (phase 1): built + persisted a FRESH ResourceIdentity:1 "
                        + "client-mode carrier for CR %s (client %s, realm %s).",
                cr.getId(), draft.getClientId(), realm.getName());
        return carrier;
    }

    /**
     * <b>Phase 1</b> for the REQUEST_REALM_CERT carrier — REALM mode.
     *
     * <p>Identical ceremony to {@link #buildServerCertApprovalCarrier}, including the accumulation
     * invariant; the difference is which sidecar is read and which sub-request
     * {@code ResourceIdentity:1} carries. One approved carrier yields BOTH realm certificates — the
     * P-256 server certificate and the Ed25519 root CA — so there is no second ceremony for the
     * anchor.
     */
    private String buildRealmCertApprovalCarrier(KeycloakSession session, RealmModel realm,
                                                 IgaChangeRequestEntity cr) {
        IgaRealmCertEntity realmCert = loadRealmCertRow(session, cr);

        String existing = cr.getRequestModel();
        if (existing != null && !existing.isBlank() && countRecordedApprovals(session, cr) >= 1) {
            log.infof("IGA realm-cert approval (phase 1): CR %s already has %d recorded approval(s) "
                            + "— returning the ACCUMULATED carrier verbatim.",
                    cr.getId(), countRecordedApprovals(session, cr));
            return existing;
        }

        String carrier = org.tidecloak.iga.crypto.ServerCertSigner.buildRealmApprovalModel(
                session, realm, realmCert, readM0AdminPolicyBytes(session, realm));

        // PERSIST — same reasoning as the client-mode branch.
        cr.setRequestModel(carrier);
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();

        log.infof("IGA realm-cert approval (phase 1): built + persisted a FRESH ResourceIdentity:1 "
                        + "realm-mode carrier for CR %s (realm %s).", cr.getId(), realm.getName());
        return carrier;
    }

    /**
     * The M0 admin Policy bytes to embed in the phase-1 approval request: the
     * tide-realm-admin {@link IgaRolePolicyEntity#getPolicy()} value. On a
     * real-signing-capable realm M0 stores {@code Base64(Policy.ToBytes())} of a genuine
     * VVK-signed {@link Policy}, so we Base64-decode to recover the raw {@code Policy.ToBytes()}.
     * If the stored value is NOT Base64 (a dev/test stub realm where M0 wrote the legacy
     * hand-rolled JSON body), we fall back to the verbatim UTF-8 bytes so the round-trip
     * still carries SOMETHING as the policy — the enclave/ORK only consumes it for real on
     * a provisioned realm. Returns {@code null} only when there is no admin policy row at all.
     */
    private static byte[] readM0AdminPolicyBytes(KeycloakSession session, RealmModel realm) {
        IgaRolePolicyEntity policy = findTideRealmAdminPolicy(session, realm);
        if (policy == null || policy.getPolicy() == null || policy.getPolicy().isBlank()) {
            return null;
        }
        String body = policy.getPolicy();
        try {
            // M0 real path persists Base64(Policy.ToBytes()) — decode to the raw Policy bytes.
            return java.util.Base64.getDecoder().decode(body);
        } catch (IllegalArgumentException notBase64) {
            // Dev/test stub realm: M0 wrote hand-rolled JSON. Carry it verbatim.
            return body.getBytes(StandardCharsets.UTF_8);
        }
    }

    // -------------------------------------------------------------------------
    // Canonicalization
    // -------------------------------------------------------------------------

    /**
     * Build the deterministic canonical form of an owner's POST-change set.
     *
     * <p>combineFinal runs BEFORE replay applies the change, so the DB still
     * holds the PRE-change set. We read the current member set per owner and
     * adjust by the CR's pending delta: an ADD action unions the new member(s);
     * a REMOVE action subtracts them. The canonical form is a sorted, stable
     * serialization of: table name, owner id, and the sorted member-key list —
     * so the same set always yields the same bytes regardless of insertion
     * order, and a changed set yields different bytes.
     */
    private byte[] canonicalizeLinkageSet(KeycloakSession session,
                                          IgaChangeRequestEntity cr,
                                          TideSetResolver.Linkage linkage,
                                          List<Map<String, Object>> rows,
                                          String actionType) {
        boolean isRemove = isRemoveAction(actionType);
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();

        // Group the CR's pending members by owner (a CR may touch >1 owner).
        // Owner value comes from the descriptor's ownerRowKey EXCEPT protocol_mapper,
        // whose owner can be a client OR a client_scope (resolved per row below).
        java.util.LinkedHashMap<String, LinkedHashSet<String>> deltaByOwner = new java.util.LinkedHashMap<>();
        java.util.LinkedHashMap<String, String> ownerFieldByOwner = new java.util.LinkedHashMap<>();
        for (Map<String, Object> row : rows) {
            String owner = resolveOwner(linkage, row);
            String ownerField = resolveOwnerField(linkage, row);
            String member = resolveMember(linkage, row);
            if (owner == null || member == null) continue;
            deltaByOwner.computeIfAbsent(owner, k -> new LinkedHashSet<>()).add(member);
            ownerFieldByOwner.putIfAbsent(owner, ownerField);
        }

        StringBuilder canon = new StringBuilder();
        canon.append("table=").append(linkage.table()).append('\n');
        // Owners sorted for determinism across multi-owner CRs.
        for (String owner : new TreeSet<>(deltaByOwner.keySet())) {
            String ownerField = ownerFieldByOwner.get(owner);
            // Current (PRE-change) member set for this owner.
            @SuppressWarnings("unchecked")
            List<Object> current = em.createQuery(
                            "SELECT e." + linkage.memberField() + " FROM " + linkage.entityName()
                                    + " e WHERE e." + ownerField + " = :owner")
                    .setParameter("owner", owner)
                    .getResultList();
            TreeSet<String> set = new TreeSet<>();
            for (Object o : current) {
                if (o != null) set.add(o.toString());
            }
            // Apply the pending delta to obtain the POST-change set.
            if (isRemove) {
                set.removeAll(deltaByOwner.get(owner));
            } else {
                set.addAll(deltaByOwner.get(owner));
            }
            canon.append("owner=").append(owner).append('\n');
            canon.append("members=");
            boolean first = true;
            for (String m : set) {
                if (!first) canon.append(',');
                canon.append(m);
                first = false;
            }
            canon.append('\n');
        }
        return canon.toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Per-entity canonical form for NODE / non-linkage actions: the entity's own
     * identity + the CR's row payload, deterministically serialized. This is the
     * single-row scope the per-row attestor stamps — there is no "set" to gather.
     */
    private byte[] canonicalizeNode(IgaChangeRequestEntity cr, List<Map<String, Object>> rows) {
        StringBuilder canon = new StringBuilder();
        canon.append("node=").append(cr.getActionType()).append('\n');
        canon.append("entityType=").append(String.valueOf(cr.getEntityType())).append('\n');
        canon.append("entityId=").append(String.valueOf(cr.getEntityId())).append('\n');
        // Sorted, stable rendering of each row's keys for determinism.
        List<String> rendered = new ArrayList<>();
        for (Map<String, Object> row : rows) {
            rendered.add(new TreeSet<>(row.keySet()).stream()
                    .map(k -> k + "=" + String.valueOf(row.get(k)))
                    .reduce((a, b) -> a + ";" + b).orElse(""));
        }
        java.util.Collections.sort(rendered);
        for (String r : rendered) {
            canon.append("row=").append(r).append('\n');
        }
        return canon.toString().getBytes(StandardCharsets.UTF_8);
    }

    // -------------------------------------------------------------------------
    // Owner / member resolution
    // -------------------------------------------------------------------------

    /** Resolve the owner VALUE for a CR row, handling protocol_mapper's dual parent. */
    private String resolveOwner(TideSetResolver.Linkage linkage, Map<String, Object> row) {
        if ("protocol_mapper".equals(linkage.table())) {
            String clientUuid = str(row, "CLIENT_UUID");
            if (clientUuid != null) return clientUuid;
            String clientId = str(row, "CLIENT_ID"); // human id; owner field switches below
            if (clientId != null) return clientId;
            return str(row, "CLIENT_SCOPE_ID");
        }
        return TideSetResolver.ownerValue(linkage, row);
    }

    /** Resolve the owner JPA FIELD for a CR row (protocol_mapper switches client vs scope). */
    private String resolveOwnerField(TideSetResolver.Linkage linkage, Map<String, Object> row) {
        if ("protocol_mapper".equals(linkage.table())) {
            String clientUuid = str(row, "CLIENT_UUID");
            String clientId = str(row, "CLIENT_ID");
            if (clientUuid != null || clientId != null) return linkage.ownerField(); // client.id
            return TideSetResolver.PROTOCOL_MAPPER_SCOPE_OWNER_FIELD; // clientScope.id
        }
        return linkage.ownerField();
    }

    /** Resolve the member VALUE for a CR row. */
    private String resolveMember(TideSetResolver.Linkage linkage, Map<String, Object> row) {
        return str(row, linkage.memberRowKey());
    }

    private static boolean isRemoveAction(String actionType) {
        if (actionType == null) return false;
        return actionType.endsWith("_REMOVE")
                || actionType.startsWith("REVOKE")
                || actionType.startsWith("LEAVE")
                || actionType.equals("GROUP_REVOKE_ROLES")
                || actionType.equals("REMOVE_COMPOSITE")
                || actionType.equals("REMOVE_SCOPE")
                || actionType.equals("SCOPE_REMOVE_ROLE")
                || actionType.equals("REALM_DEFAULT_SCOPE_REMOVE");
    }

    // -------------------------------------------------------------------------
    // Reusable set-sign compute (shared with the dispatcher's nested-child path)
    // -------------------------------------------------------------------------

    /**
     * Build the EXACT single-owner canonical form a linkage set commits to and
     * sign it via the single {@link #sign(byte[])} swap-point. This is the
     * reusable counterpart to {@link #canonicalizeLinkageSet} for the case where
     * the POST-change member set is already known (no PRE-change-plus-delta
     * reconstruction needed) — used by {@code IgaReplayDispatcher} to sign the
     * nested-child set of a node-create (e.g. a {@code CREATE_ROLE} that carried
     * {@code composites} inline) so those child rows become independently
     * re-derivable as a {@code (table, owner)} set, identical in form to the
     * dedicated linkage actions ({@code ADD_COMPOSITE}, ...).
     *
     * <p>The canonical is byte-for-byte the same form
     * {@link #canonicalizeLinkageSet} produces for a single owner:
     * <pre>table=&lt;table&gt;\nowner=&lt;owner&gt;\nmembers=&lt;sorted,comma-joined&gt;\n</pre>
     *
     * @param tableEntityName the linkage's physical table name (the value written
     *                        after {@code table=} — i.e. {@link TideSetResolver.Linkage#table()}).
     * @param ownerId         the owner (group-by) value.
     * @param memberIds       the POST-change member ids of the owner's set; sorted
     *                        deterministically here (TreeSet), so call order is
     *                        irrelevant.
     * @return the {@code TIDE-DUMMY-v1:...} signature over the set's canonical.
     */
    public String signSet(KeycloakSession session, String tableEntityName,
                          String ownerId, java.util.Collection<String> memberIds) {
        return sign(canonicalSet(tableEntityName, ownerId, memberIds));
    }

    /**
     * Deterministic single-owner canonical bytes for a linkage set — the EXACT
     * form {@link #canonicalizeLinkageSet} emits per owner. Members are sorted
     * (TreeSet) so call/insertion order never affects the signature.
     */
    private static byte[] canonicalSet(String table, String ownerId,
                                       java.util.Collection<String> memberIds) {
        TreeSet<String> set = new TreeSet<>();
        if (memberIds != null) {
            for (String m : memberIds) {
                if (m != null) set.add(m);
            }
        }
        StringBuilder canon = new StringBuilder();
        canon.append("table=").append(table).append('\n');
        canon.append("owner=").append(ownerId).append('\n');
        canon.append("members=");
        boolean first = true;
        for (String m : set) {
            if (!first) canon.append(',');
            canon.append(m);
            first = false;
        }
        canon.append('\n');
        return canon.toString().getBytes(StandardCharsets.UTF_8);
    }

    // -------------------------------------------------------------------------
    // The SINGLE crypto swap-point
    // -------------------------------------------------------------------------

    /**
     * Mode-aware signing swap-point.
     *
     * <p>The {@code firstAdmin} branch produces the REAL VVK → Midgard → ORK
     * ceremony for ANY producer-envelope-signed {@code GRANT_ROLES} CR
     * ({@code realCeremonyEligible}) — INCLUDING the flip-triggering tide-realm-admin
     * grant, whose {@code user_role_mapping_set} unit is signed REAL here (with the
     * still-alive firstAdmin pack) BEFORE {@code combineFinal} signs the M0 policy and
     * burns the pack — AND ONLY once the realm is established as
     * REAL-SIGNING-CAPABLE ({@link #isRealSigningCapable}). The ceremony signs the
     * producer's {@code user_role_mapping_set} unit-envelope CBOR (built from the
     * CR's POST-change role set), NOT the entity-state canonical, so the signed
     * bytes are byte-identical to what the ork TVE re-derives. It re-wraps the
     * returned Midgard signature with the existing {@link #FIRSTADMIN_SIG_PREFIX} so
     * the {@code TIDE-FIRSTADMIN-v1:} stamp shape the dispatcher fan-out depends on
     * is preserved.
     *
     * <p><b>Capability gate (graceful) vs fail-closed.</b> The real ceremony is
     * attempted only when {@link #isRealSigningCapable} confirms the realm has a
     * provisioned VRK ({@code tide-vendor-key} + {@code activeVrk}), the ork
     * endpoint settings, and the {@code THRESHOLD_T/N} env. If NOT capable (any
     * dev/test realm without real orks — {@code clientSecret='{}'}, no
     * {@code systemHomeOrk}/{@code vvkId}, no threshold env) the path falls back to
     * the firstAdmin {@link #FIRSTADMIN_SIG_PREFIX} STUB — no hard-fail. Once
     * capable, a ceremony ERROR (e.g. ORKs unreachable) is fail-closed (throws): a
     * real-provisioned firstAdmin GRANT_ROLES must never be stamped with a fake digest.
     *
     * <p>Every other path keeps the stub:
     * <ul>
     *   <li>{@code firstAdmin} non-eligible (any non-producer-envelope-signed CR — e.g.
     *       a node CREATE or a realm-config change) → {@link #FIRSTADMIN_SIG_PREFIX}
     *       stub. The tide-realm-admin POLICY bootstrap is NO LONGER non-eligible: its
     *       {@code user_role_mapping_set} now takes the real ceremony (the M0 policy bytes
     *       are signed separately in {@code combineFinal}).</li>
     *   <li>{@code multiAdmin} — when the CR is a PRODUCER-ENVELOPE-signed action AND the realm
     *       is REAL-SIGNING-CAPABLE, the collected-doken carrier ({@code cr.requestModel}) is
     *       reloaded and signed via the real {@code Midgard.SignModel(Policy:1)} ceremony
     *       ({@link #signMultiAdminUnitViaPolicy}), fail-closed; the stamped value is the real
     *       ORK signature, NOT the {@link #DUMMY_SIG_PREFIX} digest. A NON-producer-envelope CR
     *       (DISABLE_IGA / SET_REALM_ATTRIBUTE / SET_REALM_CONFIG / …) keeps the stub here — it
     *       has no producer carrier to Policy:1-sign, and any real per-unit column it owns is
     *       signed POST-replay in {@link #distributeMultiAdminUnitSigs} from committed state.
     *       A NON-capable dev/test realm also keeps the {@link #DUMMY_SIG_PREFIX} stub (no
     *       carrier / no orks). Any non-firstAdmin, non-multiAdmin mode also keeps the stub.</li>
     * </ul>
     * The distinction between modes is NOT local-vs-network — both ceremonies go
     * Midgard → ORK in production; it is (a) admin quorum and (b) key /
     * signing ceremony.
     *
     * @param realCeremonyEligible {@code true} iff this CR is a producer-envelope-signed
     *        action ({@link #isProducerEnvelopeSignedAction}, computed by
     *        {@link #combineFinal}) — INCLUDING the flip-triggering tide-realm-admin
     *        GRANT_ROLES, whose {@code user_role_mapping_set} must be signed real with the
     *        still-alive firstAdmin pack before the M0 policy sign / pack-burn / flip.
     * @param cr       the committing CR — the eligible firstAdmin ceremony rebuilds
     *        its OWN {@code user_role_mapping_set} unit CBOR from this; every other
     *        path ignores it and signs {@code canonical}.
     * @param canonical the entity-state canonical (the stub input for every
     *        non-eligible path AND the eligible path's capability-gate fallback).
     */
    private String sign(KeycloakSession session, RealmModel realm, String mode,
                        boolean realCeremonyEligible, IgaChangeRequestEntity cr, byte[] canonical) {
        if (MODE_FIRST_ADMIN.equals(mode)) {
            // GATE on PROVISIONED (realm-state only), NOT can-sign-now: a Tide-provisioned
            // realm ALWAYS takes the real lane. If it cannot complete the sign (ORKs down or
            // THRESHOLD_T/N unset) signFirstAdminUnitWithVvk → constructSignSettings throws
            // (fail-loud) instead of silently stamping a stub. A genuinely tideless/dev realm
            // (no vendor-key / no activeVrk) is NOT provisioned → keeps the stub.
            if (realCeremonyEligible && isTideSigningProvisioned(realm)) {
                return signFirstAdminUnitWithVvk(session, realm, cr);      // REAL VVK unit-CBOR ceremony (fail-closed)
            }
            return stubSign(FIRSTADMIN_SIG_PREFIX, canonical);             // firstAdmin stub (not provisioned / non-producer-envelope CRs)
        }
        // multiAdmin: ONLY producer-envelope-signed actions carry a real per-unit producer
        // carrier worth Policy:1-signing here. A NON-producer-envelope action (DISABLE_IGA and
        // the realm-config CRs SET_REALM_ATTRIBUTE / SET_REALM_CONFIG / REMOVE_REALM_ATTRIBUTE,
        // etc.) has NO producer attestation unit — its combineFinal value is a stub marker the
        // dispatcher fans onto the per-row attestation column (audit), while any real per-unit
        // producer column it DOES touch (e.g. the realm_config node for SET_REALM_ATTRIBUTE) is
        // signed POST-replay in distributeMultiAdminUnitSigs from committed live state, NOT here.
        // Gating on realCeremonyEligible (mirroring the firstAdmin branch above) keeps these
        // non-producer CRs OUT of signMultiAdminUnitsViaPolicy → ModelRequest.FromBytes, which
        // (a) is correct (DISABLE_IGA was designed to commit as a stub — OFF must never be blocked
        // by ORK reachability) and (b) avoids the "Expiry cannot be in the past" failure their
        // canonical-fallback carrier would otherwise hit at commit.
        if (MODE_MULTI_ADMIN.equals(mode) && realCeremonyEligible && isRealSigningCapable(realm)) {
            return signMultiAdminUnitViaPolicy(session, realm, cr);        // REAL Midgard.SignModel(Policy:1) over the collected-doken carrier (fail-closed)
        }
        // SECONDARY DEFENSE (fail-closed): a tide-multiAdmin CR that reaches the stub
        // fallback (a non-producer action such as DISABLE_IGA / SET_REALM_ATTRIBUTE /
        // REGEN_ADMIN_POLICY / OFFBOARD_REALM, or a not-yet-capable realm) is only
        // legitimate when the approval enclave actually ran: the two-phase /approve
        // ceremony ALWAYS persists the Policy:1 / Offboard:1 doken carrier onto
        // cr.getRequestModel() (buildMultiAdminApprovalModel / buildPolicyResignApprovalModel
        // / the ragnarok Offboard:1 seed). The LEGACY simple authorize/commit lane records
        // NO carrier, so a blank requestModel here means a single admin tried to stub-sign
        // a multiAdmin CR without the enclave quorum - refuse it. The REST authorize/commit
        // guard (refuseLegacyLaneForMultiAdmin) already blocks that lane at the endpoint;
        // this is the catch-all so even a direct/internal commit (e.g. bulkAuthorize) cannot
        // stub-bypass the quorum. EXEMPT the internal flows that drive CRs straight through:
        // replay (IGA_REPLAY_ACTIVE), vendor/system provisioning (IGA_VENDOR_PROVISIONING),
        // and ADOPT_* (toggle-on attestation, threshold-1, no producer quorum).
        // Scoped to NON-producer CRs (!realCeremonyEligible): a producer CR that falls through
        // here is a not-yet-capable dev/test realm, which legitimately stubs (the producer column
        // is real-signed once capable). A non-producer multiAdmin CR, by contrast, is ALWAYS
        // enclave-driven in production (it has no producer envelope, only the doken carrier the
        // enclave persists), so a missing carrier on one is the bypass signal.
        if (MODE_MULTI_ADMIN.equals(mode)
                && !realCeremonyEligible
                && !IgaReplayExtension.isAdoptAction(cr.getActionType())
                && !"true".equals(session.getAttribute("IGA_REPLAY_ACTIVE"))
                && !Boolean.TRUE.equals(session.getAttribute(IgaChangeRequestService.IGA_VENDOR_PROVISIONING))
                && !"true".equals(session.getAttribute(IgaChangeRequestService.IGA_VENDOR_PROVISIONING))) {
            String carrier = cr.getRequestModel();
            if (carrier == null || carrier.isBlank()) {
                throw new RuntimeException("IGA multiAdmin sign refused: CR " + cr.getId()
                        + " (action=" + cr.getActionType() + ", realm=" + realm.getName() + ") has no "
                        + "collected approval-enclave doken carrier - a multiAdmin change request cannot "
                        + "be stub-signed via the simple authorize/commit path. It must be approved through "
                        + "the approval enclave (POST /iga/change-requests/{id}/approve), which collects the "
                        + "admin doken quorum. Fail-closed.");
            }
        }
        return stubSign(DUMMY_SIG_PREFIX, canonical);                     // multiAdmin (not capable / non-producer-envelope) / non-firstAdmin stub
    }

    /**
     * Capability check (graceful) — is this realm REAL-SIGNING-CAPABLE? True iff the
     * realm carries everything the firstAdmin VVK ceremony needs to reach the ORK
     * network, so a NEGATIVE answer can safely fall back to the stub without
     * hard-failing (dev/test realms), while a POSITIVE answer commits the realm
     * to fail-closed real signing.
     *
     * <p>Probes, all NON-throwing (a malformed {@code clientSecret} is treated as
     * "not capable", not an error):
     * <ol>
     *   <li>a {@code tide-vendor-key} component with config exists;</li>
     *   <li>its {@code clientSecret} {@link SecretKeys} blob carries a non-blank
     *       {@code activeVrk} (the VRK private key to sign with) — a
     *       {@code clientSecret='{}'} fails here;</li>
     *   <li>the VRK authorizer material {@code gVRK}/{@code gVRKCertificate} is
     *       present;</li>
     *   <li>the ork-endpoint settings {@code systemHomeOrk} + {@code vvkId} are
     *       present;</li>
     *   <li>{@code THRESHOLD_T} and {@code THRESHOLD_N} env vars are set to non-zero
     *       ints.</li>
     * </ol>
     * This is the SAME material {@link #constructSignSettings} requires — the gate is
     * its non-fatal pre-flight, so "capable" ⇒ {@code constructSignSettings} will not
     * throw on the settings it builds. (It does not pre-dial the ORKs; an actually
     * unreachable ORK surfaces inside the ceremony and is fail-closed there.)
     */
    /**
     * Public façade over {@link #isRealSigningCapable} for the uniform Design B
     * toggle-on/ADOPT full-closure backfill (PR-B): the backfill only signs real
     * 64-byte VVK envelopes on a realm that carries the full firstAdmin signing
     * material, exactly the gate the per-CR-commit stampers use.
     */
    public static boolean isRealSigningCapableRealm(RealmModel realm) {
        return isRealSigningCapable(realm);
    }

    /**
     * Public façade over {@link #isTideSigningProvisioned} for the cross-class real-vs-stub
     * GATES (toggle-on backfill, post-commit converge, firstAdmin auto-commit sweep). Unlike
     * {@link #isRealSigningCapableRealm} this is realm-state-ONLY: it does NOT read the
     * {@code THRESHOLD_T/N} env, so a provisioned realm whose process is merely missing the
     * threshold env (or whose ORKs are down) still takes the real-signing lane and FAILS LOUD
     * at sign time instead of silently downgrading to a stub. A genuinely tideless/dev realm
     * is FALSE here and keeps stubbing.
     */
    public static boolean isTideSigningProvisionedRealm(RealmModel realm) {
        return isTideSigningProvisioned(realm);
    }

    /**
     * Is this realm in firstAdmin mode? Public façade over {@link #resolveMode} so
     * the toggle-on backfill (PR-B) signs only while the firstAdmin pack is ALIVE
     * (pre-flip) — once the realm flips to multiAdmin the firstAdmin pack is burned
     * and {@link #signEnvelopeWithFirstAdminVvk} would fail.
     */
    public static boolean isFirstAdminMode(KeycloakSession session, RealmModel realm) {
        return MODE_FIRST_ADMIN.equals(resolveMode(session, realm));
    }

    private static boolean isRealSigningCapable(RealmModel realm) {
        // (1-4) realm-state provisioning + (5) THRESHOLD env. The env check is the ONLY
        // difference between this "can sign right now" predicate and the realm-state-only
        // {@link #isTideSigningProvisioned} below.
        return isTideSigningProvisioned(realm)
                // (5) THRESHOLD_T / THRESHOLD_N env, non-zero ints.
                && thresholdEnv(ENV_THRESHOLD_T) > 0 && thresholdEnv(ENV_THRESHOLD_N) > 0;
    }

    /**
     * REALM-STATE-ONLY signing-provisioning predicate — TRUE iff the realm carries the
     * full firstAdmin Tide signing material (checks 1-4 of {@link #isRealSigningCapable}):
     * a {@code tide-vendor-key} component whose {@code clientSecret} parses to a non-blank
     * {@code activeVrk}, plus non-blank {@code gVRK} / {@code gVRKCertificate} /
     * {@code systemHomeOrk} / {@code vvkId}. It deliberately does NOT read the
     * {@code THRESHOLD_T/N} process env and does NOT pre-dial the ORKs.
     *
     * <p>This separates "provisioned for Tide signing" (a realm property the ORK being
     * off, or a missing threshold env, cannot change) from "able to complete a sign right
     * now" ({@link #isRealSigningCapable}). The real-vs-stub GATES use THIS predicate so a
     * provisioned realm ALWAYS takes the real-signing lane: if it then cannot complete the
     * sign (ORKs unreachable, or {@code THRESHOLD_T/N} unset), the ceremony FAILS LOUD at
     * sign time ({@link #constructSignSettings} throws) — it never silently downgrades to a
     * stub. A genuinely tideless/dev realm (no vendor-key / no activeVrk) is FALSE here and
     * keeps its stub behaviour (no fail-loud).
     */
    static boolean isTideSigningProvisioned(RealmModel realm) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst().orElse(null);
        if (vendorKey == null || vendorKey.getConfig() == null) {
            return false;
        }
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();

        // (2) activeVrk from the clientSecret blob — a malformed/empty blob → not provisioned.
        String clientSecret = config.getFirst(CFG_CLIENT_SECRET);
        if (clientSecret == null || clientSecret.isBlank()) {
            return false;
        }
        try {
            SecretKeys secretKeys = MAPPER.readValue(clientSecret, SecretKeys.class);
            if (secretKeys == null || secretKeys.activeVrk == null || secretKeys.activeVrk.isBlank()) {
                return false;
            }
        } catch (Exception parseFail) {
            return false; // unparseable clientSecret → treat as not-provisioned (stub).
        }

        // (3) VRK authorizer material + (4) ork-endpoint settings.
        return !isBlank(config.getFirst(CFG_GVRK)) && !isBlank(config.getFirst(CFG_GVRK_CERTIFICATE))
                && !isBlank(config.getFirst(CFG_HOME_ORK)) && !isBlank(config.getFirst(CFG_VVK_ID));
    }

    /** Parse a THRESHOLD_* env var to an int; 0 when unset/blank/non-numeric. */
    private static int thresholdEnv(String name) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) {
            return 0;
        }
        try {
            return Integer.parseInt(v.trim());
        } catch (NumberFormatException nfe) {
            return 0;
        }
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }

    /**
     * Reusable BATCH unit-signer — the generalized firstAdmin {@code AttestationUnit:1}
     * ceremony. Signs N verbatim CBOR attestation-unit envelopes under the firstAdmin
     * authorizer pack (VRK:1 / AuthorizerPack) in a SINGLE {@code Midgard.SignModel}
     * round-trip and returns the bare (prefix-free, Base64-decoded) 64-byte VVK
     * signatures, one per unit, in order.
     *
     * <h3>Why one round-trip yields N sigs (batch)</h3>
     * The ork {@code AttestationUnitSignRequest.Deserialize()} walks every Draft
     * TideMemory segment, adds one unit per segment, and sets
     * {@code AmountOfSignaturesRequested = <unit count>}; {@code PrepareDatasToSign()}
     * emits one {@code PlainSignatureFormat} per unit. So a request whose Draft frames
     * {@code units[0..N-1]} (via {@link AttestationUnitSignRequest#SetUnits(byte[][])})
     * comes back as {@code Signatures[0..N-1]}, {@code Signatures[i]} being the VVK
     * signature over {@code units[i]}'s verbatim CBOR. No per-unit loop needed.
     *
     * <h3>Verbatim-bytes contract</h3>
     * The envelopes are passed through the {@code byte[][]} overload (stores bytes
     * as-is); the {@code List<?>}/{@code Object} overloads MUST NOT be used (they
     * re-CBOR-wrap each element through Jackson, corrupting the wire shape). The caller
     * MUST sign and ship the SAME byte[] it serialized — the ork verifies over the
     * literal envelope bytes.
     *
     * @param unitEnvelopes          one verbatim CBOR unit-envelope per requested sig (>=1)
     * @param settings               the realm signing settings ({@link #constructSignSettings})
     * @param firstAdminAuthorizer   hex of the firstAdmin AuthorizerPack ({@code authorizer})
     * @param firstAdminAuthorizerCert Base64 of its VVK-signature cert ({@code authorizerCertificate})
     * @param realmName              for log/error context only
     * @return {@code byte[][]} of bare 64-byte VVK sigs, {@code sigs[i]} over {@code unitEnvelopes[i]}
     * @throws Exception fail-closed on a missing/short signature response
     */
    public static byte[][] signUnitsWithFirstAdminVvk(byte[][] unitEnvelopes,
                                                      SignRequestSettingsMidgard settings,
                                                      String firstAdminAuthorizer,
                                                      String firstAdminAuthorizerCert,
                                                      String realmName) throws Exception {
        if (unitEnvelopes == null || unitEnvelopes.length == 0) {
            return new byte[0][];
        }

        AttestationUnitSignRequest req = new AttestationUnitSignRequest(VRK_AUTH_FLOW);
        // VERBATIM CBOR via the byte[][] overload (NOT List<?>/Object — those re-CBOR-wrap
        // each element through Jackson, corrupting the envelope). One Draft segment per unit.
        req.SetUnits(unitEnvelopes);

        // Override expiry BEFORE GetDataToAuthorize — the 30s Midgard default is too short
        // for the ORK ceremony round-trip (+180s).
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + FIRSTADMIN_SIGN_EXPIRY_SECONDS);

        // Attach the firstAdmin authorization triplet (authorization computed LAST over
        // GetDataToAuthorize, then the firstAdmin authorizer pack + its cert) — exactly the
        // gold-reference ordering. The firstAdmin pack (AttestationUnit:1 in its ModelIds),
        // NOT the gVRK/gVRKCertificate MAIN pack which the ORK's VRKAuthorizationFlow
        // rejects for AttestationUnit:1.
        req.SetAuthorization(
                Midgard.SignWithVrk(req.GetDataToAuthorize(), settings.VendorRotatingPrivateKey));
        req.SetAuthorizer(java.util.HexFormat.of().parseHex(firstAdminAuthorizer));
        req.SetAuthorizerCertificate(java.util.Base64.getDecoder().decode(firstAdminAuthorizerCert));

        SignatureResponse resp = Midgard.SignModel(settings, req);
        if (resp == null || resp.Signatures == null || resp.Signatures.length < unitEnvelopes.length) {
            throw new RuntimeException("IGA unit sign: Midgard.SignModel returned "
                    + (resp == null || resp.Signatures == null ? "no" : String.valueOf(resp.Signatures.length))
                    + " signatures for " + unitEnvelopes.length + " unit(s) (realm " + realmName + ")");
        }
        byte[][] out = new byte[unitEnvelopes.length][];
        for (int i = 0; i < unitEnvelopes.length; i++) {
            if (resp.Signatures[i] == null) {
                throw new RuntimeException("IGA unit sign: null signature at index " + i
                        + " (realm " + realmName + ")");
            }
            // Signatures[i] is Base64 (same form ModelRequest decodes for creation-auth) —
            // decode to the bare 64-byte VVK sig the consumer ships verbatim.
            out[i] = java.util.Base64.getDecoder().decode(resp.Signatures[i]);
        }
        return out;
    }

    /**
     * <b>Self-registration {@code user_identity} signer (gVRK, direct VRK:1).</b> The
     * out-of-module entry point {@link org.tidecloak.iga.providers.IgaSystemProvisionerProvider#signAndStampUserIdentity}
     * delegates to. It signs ONE self-registered user's unsigned {@code user_identity}
     * attestation unit via the direct VRK:1 → Midgard → ORK ceremony, then persists the
     * resulting bare 64-byte VVK signature onto the user's {@code UserEntity.attestation}
     * column ({@link #FIRSTADMIN_SIG_PREFIX}+base64, the signer-agnostic replayable shape).
     *
     * <h3>Why gVRK, not the firstAdmin pack</h3>
     * Unlike {@link #signFirstAdminUnitWithVvk} (firstAdmin AuthorizerPack — burned at the
     * multiAdmin flip), self-registration runs in steady state, so it authorizes with the
     * PERSISTENT gVRK authorizer triplet ({@link #CFG_GVRK} / {@link #CFG_GVRK_CERTIFICATE},
     * AuthorizerPack-only — NO Policy / doken collection). The midgard
     * {@link UserIdentityAttestationUnitSignRequest} carries the model id
     * {@code UserIdentityAttestationUnit:1}, which the gVRK pack's ModelIds allow under the
     * direct {@code VRK:1} flow.
     *
     * <h3>What is signed</h3>
     * The bytes the ORK signs are the EXACT unsigned {@code user_identity} envelope CBOR the
     * producer ({@link RealmAttestationExporter#userIdentity}) emits and the ork TVE
     * re-derives — built here from the re-read user. The Tide blind-signature auth
     * ({@code authRequest} + {@code blindSig}) and the gVVK-signed VendorSettings
     * ({@code settingsSignedBlob} + {@code settingsSig}) are shipped verbatim as the request's
     * extra draft slots so the ORK can bind the signature to the self-reg proof.
     *
     * <p>Fail-closed: a missing vendor-key / gVRK material or any signing failure throws — a
     * self-reg user_identity must never be stamped with a fake signature.
     *
     * @param session            the Keycloak session (re-reads the user + persists the stamp)
     * @param realm              the IGA-enabled Tide realm
     * @param userId             the new user's id
     * @param tideAuthDataJson   the {@code TideAuthData} JSON note ({@code AuthRequest} +
     *                           base64 {@code BlindSig})
     * @param settingsSignedBlob the verbatim gVVK-signed VendorSettings JSON blob
     * @param settingsSigB64     base64 of the raw 64-byte settings signature
     * @return the stored bare 64-byte VVK signature bytes
     */
    public static byte[] signUserIdentityWithGVrk(KeycloakSession session, RealmModel realm,
                                                  String userId, String tideAuthDataJson,
                                                  String settingsSignedBlob, String settingsSigB64) {
        if (userId == null || userId.isBlank()) {
            throw new RuntimeException("IGA user_identity sign: null/blank userId (realm "
                    + realm.getName() + ")");
        }
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new RuntimeException("IGA user_identity sign: user " + userId
                    + " not found in realm " + realm.getName());
        }
        // Build the UNSIGNED user_identity envelope — the exact producer CBOR the ork
        // TVE re-derives (no trailing signature).
        byte[] userIdentityEnvelope = RealmAttestationExporter.userIdentity(user, realm.getId()).serialize();

        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA user_identity sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA user_identity sign: tide-vendor-key component has no config (realm "
                    + realm.getName() + ")");
        }

        try {
            // Parse the TideAuthData note: AuthRequest (String) + BlindSig (base64 -> 64B).
            org.midgard.models.TideAuthData authData = org.midgard.models.TideAuthData.From(tideAuthDataJson);
            if (authData == null || authData.AuthRequest == null || authData.AuthRequest.isBlank()
                    || authData.BlindSig == null || authData.BlindSig.isBlank()) {
                throw new RuntimeException("IGA user_identity sign: tideAuthDataJson is missing AuthRequest "
                        + "or BlindSig (realm " + realm.getName() + ")");
            }
            byte[] blindSig = java.util.Base64.getDecoder().decode(authData.BlindSig);
            if (settingsSignedBlob == null || settingsSignedBlob.isBlank()
                    || settingsSigB64 == null || settingsSigB64.isBlank()) {
                throw new RuntimeException("IGA user_identity sign: missing signed VendorSettings "
                        + "(settingsSignedBlob/settingsSig) for realm " + realm.getName());
            }
            byte[] settingsBlob = settingsSignedBlob.getBytes(StandardCharsets.UTF_8);
            byte[] settingsSig = java.util.Base64.getDecoder().decode(settingsSigB64);

            SignRequestSettingsMidgard settings = constructSignSettings(config);
            byte[] sig = signUserIdentityUnitWithGVrk(userIdentityEnvelope,
                    authData.AuthRequest, blindSig, settingsBlob, settingsSig,
                    settings, config, realm.getName());

            // Persist TIDE-FIRSTADMIN-v1:+base64(sig) onto UserEntity.attestation.
            String stored = FIRSTADMIN_SIG_PREFIX + java.util.Base64.getEncoder().encodeToString(sig);
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            em.createQuery("UPDATE UserEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", stored).setParameter("id", userId).executeUpdate();

            log.infof("IGA self-reg user_identity signed via Midgard gVRK ceremony + stamped (realm %s, user %s).",
                    realm.getName(), userId);
            return sig;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned self-reg user_identity must not fall back to a stub.
            throw new RuntimeException("IGA user_identity sign: Midgard gVRK ceremony failed for realm "
                    + realm.getName() + " user " + userId + ": " + e.getMessage(), e);
        }
    }

    /**
     * The gVRK ceremony core: build a {@link UserIdentityAttestationUnitSignRequest} over the
     * verbatim unsigned {@code user_identity} envelope, authorize it with the PERSISTENT gVRK
     * authorizer triplet ({@link #CFG_GVRK} / {@link #CFG_GVRK_CERTIFICATE}) under the direct
     * {@code VRK:1} flow, {@code Midgard.SignModel} it, and return the bare 64-byte VVK
     * signature over the envelope.
     *
     * <p>Mirrors {@link #signUnitsWithFirstAdminVvk}'s ordering — expiry override BEFORE
     * {@code GetDataToAuthorize}, authorization computed LAST over {@code GetDataToAuthorize},
     * then the authorizer pack + its cert — but (a) uses the user-identity request type with
     * its contract setters, and (b) uses the gVRK pack rather than the firstAdmin pack.
     *
     * @return the bare (prefix-free, base64-decoded) 64-byte VVK signature over the envelope
     */
    private static byte[] signUserIdentityUnitWithGVrk(byte[] userIdentityEnvelope,
                                                       String authRequest, byte[] blindSig,
                                                       byte[] settingsSignedBlob, byte[] settingsSig,
                                                       SignRequestSettingsMidgard settings,
                                                       MultivaluedHashMap<String, String> config,
                                                       String realmName) throws Exception {
        // seg-6 authorizer + seg-8 authorizer-certificate: the PERSISTENT gVRK AuthorizerPack
        // (UserIdentityAttestationUnit:1 in its allowed models) + its cert — AuthorizerPack-only,
        // NO Policy / doken collection. Sourced exactly as the firstAdmin path
        // (parseHex(authorizer) / Base64.decode(authorizerCertificate)).
        String gVrk = config.getFirst(CFG_GVRK);
        String gVrkCert = config.getFirst(CFG_GVRK_CERTIFICATE);
        if (gVrk == null || gVrk.isBlank() || gVrkCert == null || gVrkCert.isBlank()) {
            throw new RuntimeException("IGA user_identity sign: tide-vendor-key component is missing "
                    + "gVRK authorizer material (gVRK/gVRKCertificate) for realm " + realmName);
        }

        UserIdentityAttestationUnitSignRequest req = new UserIdentityAttestationUnitSignRequest();
        req.SetUserIdentityEnvelope(userIdentityEnvelope);
        req.SetTideAuth(authRequest, blindSig);
        req.SetSignedSettings(settingsSignedBlob, settingsSig);

        // Override expiry BEFORE GetDataToAuthorize — the 30s Midgard default is too short for
        // the ORK ceremony round-trip (+180s).
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + FIRSTADMIN_SIGN_EXPIRY_SECONDS);

        // Authorization computed LAST over GetDataToAuthorize, then the gVRK authorizer pack
        // + its cert (the direct VRK:1 signing path).
        req.SetAuthorization(
                Midgard.SignWithVrk(req.GetDataToAuthorize(), settings.VendorRotatingPrivateKey));
        req.SetAuthorizer(java.util.HexFormat.of().parseHex(gVrk));
        req.SetAuthorizerCertificate(java.util.Base64.getDecoder().decode(gVrkCert));

        SignatureResponse resp = Midgard.SignModel(settings, req);
        if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                || resp.Signatures[0] == null) {
            throw new RuntimeException("IGA user_identity sign: Midgard.SignModel returned no signature "
                    + "for realm " + realmName);
        }
        // Signatures[0] is Base64 — decode to the bare 64-byte VVK sig.
        return java.util.Base64.getDecoder().decode(resp.Signatures[0]);
    }

    /**
     * Invite-mode counterpart of {@link #signUserIdentityWithGVrk}: stamp an
     * EXISTING admin-approved invitable user's {@code user_identity} after it has just
     * gained {@code vuid}/{@code tideUserKey} via {@code LinkTideAccount}.
     *
     * <p>Unlike self-reg (which signs a single fresh envelope), the invite ceremony
     * ships the ORK TWO copies so it can prove the new unit is the admin-approved one
     * plus exactly the authenticated linkage. Both copies are the plain UNFILTERED
     * {@code userIdentity(user, realmId)} recompute — no attribute filtering, no sidecar
     * table — captured at two points of a REORDER ceremony around the link write:
     * <ul>
     *   <li><b>Unit A</b> — the plain unfiltered recompute of the user_identity envelope
     *       taken WHILE THE ROW IS STILL PRE-LINK (before {@code vuid}/{@code tideUserKey}
     *       are written), so it byte-matches the bytes the stored {@code UserEntity.attestation}
     *       signature was made over at the latest pre-link stamp. The stored signature is read
     *       FIRST (read-first, before any write to the row) and concatenated as
     *       {@code unitA ‖ storedSig} (the {@code UnlinkedSignedUserIdentityEnvelope} the ORK
     *       VVK-verifies). Because Unit A is captured from the still-pre-link row, the recompute
     *       reproduces the signed bytes exactly and the pairing verifies — no sidecar storage
     *       and no filtering needed.</li>
     *   <li><b>Unit B</b> — after Unit A is captured, this method WRITES the link attributes
     *       ({@code vuid == userId}, {@code tideUserKey == userPublic}) onto the row using the
     *       same attribute-write API/string forms {@code LinkTideAccount} used, then takes a
     *       second plain unfiltered {@code userIdentity(user, realmId)} recompute — now the
     *       CURRENT full state including {@code vuid}/{@code tideUserKey}. The ORK signs Unit B
     *       and we OVERWRITE {@code UserEntity.attestation} with its signature so the token-time
     *       exporter (which recomputes the FULL unit == Unit B) replays.</li>
     * </ul>
     *
     * <p><b>tideUserKey wire encoding.</b> The ORK self-reg path keys the blind-sig on
     * {@code TideKey.From(<tideUserKey STRING>)}, whose {@code Serialization.TryDecode}
     * tries HEX first then base64. The invite path keys on {@code TideKey.From(<wire bytes>)},
     * which does NO decode (raw component bytes). To produce the byte-identical key we DECODE
     * the {@code userPublic} string with the same hex-then-base64 rule
     * ({@link #decodeTideKeyMaterial}) and ship the decoded raw bytes — sourced directly from
     * the {@code userPublic} param (no attribute read-back).
     *
     * <p>Fail-closed: any missing material, missing stored Unit A sig, parse failure or
     * signing failure throws — an invitable user_identity must not be stamped with a
     * fake/partial signature. Does NOT mutate {@link #signUserIdentityWithGVrk}.
     *
     * @return the stored bare 64-byte VVK signature over Unit B (the value base64-wrapped
     *         into the persisted {@code TIDE-FIRSTADMIN-v1:} column)
     */
    public static byte[] signInvitableUserIdentityWithGVrk(KeycloakSession session, RealmModel realm,
                                                           String userId, String userPublic,
                                                           String tideAuthDataJson,
                                                           String settingsSignedBlob, String settingsSigB64) {
        if (userId == null || userId.isBlank()) {
            throw new RuntimeException("IGA invitable user_identity sign: null/blank userId (realm "
                    + realm.getName() + ")");
        }
        UserModel user = session.users().getUserById(realm, userId);
        if (user == null) {
            throw new RuntimeException("IGA invitable user_identity sign: user " + userId
                    + " not found in realm " + realm.getName());
        }

        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA invitable user_identity sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA invitable user_identity sign: tide-vendor-key component has no config (realm "
                    + realm.getName() + ")");
        }

        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        try {
            // (1) READ THE STORED UNIT A SIG FIRST — the VVK signature over the latest pre-link
            //     stamped envelope — BEFORE we write the link attributes or overwrite the column
            //     with Unit B's sig. The still-pre-link row recompute below (Unit A) byte-matches
            //     the envelope this sig was made over. Shape is TIDE-FIRSTADMIN-v1:+base64(64-byte sig).
            String storedAttestation = em.createQuery(
                            "SELECT e.attestation FROM UserEntity e WHERE e.id = :id", String.class)
                    .setParameter("id", userId)
                    .getResultStream().findFirst().orElse(null);
            if (storedAttestation == null || storedAttestation.isBlank()) {
                throw new RuntimeException("IGA invitable user_identity sign: user " + userId
                        + " has no stored CREATE_USER attestation to carry as Unit A (realm " + realm.getName() + ")");
            }
            if (!storedAttestation.startsWith(FIRSTADMIN_SIG_PREFIX)) {
                throw new RuntimeException("IGA invitable user_identity sign: stored attestation for user " + userId
                        + " is not a " + FIRSTADMIN_SIG_PREFIX + " signature (realm " + realm.getName() + ")");
            }
            byte[] storedUnitASig = java.util.Base64.getDecoder()
                    .decode(storedAttestation.substring(FIRSTADMIN_SIG_PREFIX.length()));
            if (storedUnitASig.length != 64) {
                throw new RuntimeException("IGA invitable user_identity sign: stored Unit A signature for user " + userId
                        + " is " + storedUnitASig.length + " bytes, expected 64 (realm " + realm.getName() + ")");
            }

            if (userPublic == null || userPublic.isBlank()) {
                throw new RuntimeException("IGA invitable user_identity sign: null/blank userPublic "
                        + "(tideUserKey) for user " + userId + " (realm " + realm.getName() + ")");
            }

            // (2) Capture Unit A = the plain UNFILTERED user_identity recompute WHILE THE ROW IS
            //     STILL PRE-LINK (before vuid/tideUserKey are written). Because the row is still in
            //     its latest-pre-link-stamp state, this recompute byte-matches the bytes the stored
            //     `attestation` sig (read above) was made over, so unlinkedSignedUnitA = unitA ‖
            //     storedSig passes the ORK's VVK verify — no sidecar table, no filtering.
            byte[] unitA = RealmAttestationExporter.userIdentity(user, realm.getId()).serialize();
            byte[] unlinkedSignedUnitA = new byte[unitA.length + storedUnitASig.length];
            System.arraycopy(unitA, 0, unlinkedSignedUnitA, 0, unitA.length);
            System.arraycopy(storedUnitASig, 0, unlinkedSignedUnitA, unitA.length, storedUnitASig.length);

            // (3a) Parse the TideAuthData note: AuthRequest (String) + BlindSig (base64 -> 64B) —
            //     identical to the self-reg path. Parsed BEFORE the vuid write because the invite
            //     ceremony injects the AUTHENTICATED Tide vuid (AuthRequest.User), not the KC row id.
            //     (KC getId() is a random UUID for an admin-invited user; the ORK's identity-binding
            //     check requires Unit B's injected vuid to equal AuthRequest.User.)
            org.midgard.models.TideAuthData authData = org.midgard.models.TideAuthData.From(tideAuthDataJson);
            if (authData == null || authData.AuthRequest == null || authData.AuthRequest.isBlank()
                    || authData.BlindSig == null || authData.BlindSig.isBlank()) {
                throw new RuntimeException("IGA invitable user_identity sign: tideAuthDataJson is missing AuthRequest "
                        + "or BlindSig (realm " + realm.getName() + ")");
            }
            byte[] blindSig = java.util.Base64.getDecoder().decode(authData.BlindSig);

            // (3b) Derive the authenticated Tide vuid from the (serialized) AuthRequest. This is the
            //     exact string the ORK parses as its authenticatedVuid from the SAME AuthRequest, so
            //     injecting it verbatim (no re-encoding) makes the Ordinal string equality hold by
            //     construction. Fail-closed if absent — never inject an empty/wrong vuid.
            String authVuid = org.midgard.models.AuthRequest.From(authData.AuthRequest).User;
            if (authVuid == null || authVuid.isBlank()) {
                throw new RuntimeException("IGA invitable user_identity sign: AuthRequest.User (authenticated vuid) "
                        + "is null/blank for user " + userId + " (realm " + realm.getName() + ")");
            }

            // (3) Write the link attributes onto the row, AFTER Unit A is captured. Use the SAME
            //     attribute-write API LinkTideAccount used (setSingleAttribute, tideUserKey ==
            //     userPublic). For the INVITE path the injected vuid is the authenticated Tide vuid
            //     (AuthRequest.User), NOT the KC row id, so Unit B's vuid matches AuthRequest.User.
            user.setSingleAttribute("vuid", authVuid);
            user.setSingleAttribute("tideUserKey", userPublic);

            // (4) Capture Unit B = the plain UNFILTERED user_identity recompute, now POST-LINK
            //     (includes vuid/tideUserKey), bare (no sig).
            byte[] unitB = RealmAttestationExporter.userIdentity(user, realm.getId()).serialize();

            // (5) Resolve the user's tideUserKey as RAW key bytes (hex-then-base64 decode of the
            //     userPublic string, matching the ORK self-reg TideKey.From(string) decode). Sourced
            //     directly from the userPublic param to drop the attribute read-back dependency.
            byte[] tideUserKeyBytes = decodeTideKeyMaterial(userPublic, realm.getName());
            if (settingsSignedBlob == null || settingsSignedBlob.isBlank()
                    || settingsSigB64 == null || settingsSigB64.isBlank()) {
                throw new RuntimeException("IGA invitable user_identity sign: missing signed VendorSettings "
                        + "(settingsSignedBlob/settingsSig) for realm " + realm.getName());
            }
            byte[] settingsBlob = settingsSignedBlob.getBytes(StandardCharsets.UTF_8);
            byte[] settingsSig = java.util.Base64.getDecoder().decode(settingsSigB64);

            SignRequestSettingsMidgard settings = constructSignSettings(config);
            byte[] unitBSig = signInvitableUserIdentityUnitWithGVrk(unlinkedSignedUnitA, tideUserKeyBytes, unitB,
                    authData.AuthRequest, blindSig, settingsBlob, settingsSig,
                    settings, config, realm.getName());

            // (7) OVERWRITE UserEntity.attestation with TIDE-FIRSTADMIN-v1:+base64(Unit B sig) so the
            //     token-time exporter (which recomputes the FULL unit == Unit B) replays correctly.
            String stored = FIRSTADMIN_SIG_PREFIX + java.util.Base64.getEncoder().encodeToString(unitBSig);
            em.createQuery("UPDATE UserEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", stored).setParameter("id", userId).executeUpdate();

            log.infof("IGA invite user_identity signed via Midgard gVRK ceremony (2-copy) + stamped (realm %s, user %s).",
                    realm.getName(), userId);
            return unitBSig;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned invite user_identity must not fall back to a stub.
            throw new RuntimeException("IGA invitable user_identity sign: Midgard gVRK ceremony failed for realm "
                    + realm.getName() + " user " + userId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Decode a {@code tideUserKey} attribute STRING to the raw component bytes the ORK
     * deserializes via {@code TideKey.From(ReadOnlyMemory<byte>)}. Mirrors the ORK's
     * {@code Serialization.TryDecode} (Cryptide) used by the self-reg
     * {@code TideKey.From(string)} path: try HEX first, then base64. Throwing if neither
     * parses keeps the resolve fail-closed.
     */
    private static byte[] decodeTideKeyMaterial(String s, String realmName) {
        try {
            return java.util.HexFormat.of().parseHex(s);
        } catch (IllegalArgumentException hexMiss) {
            try {
                return java.util.Base64.getDecoder().decode(s);
            } catch (IllegalArgumentException b64Miss) {
                throw new RuntimeException("IGA invitable user_identity sign: tideUserKey attribute is neither "
                        + "hex nor base64 decodable (realm " + realmName + ")");
            }
        }
    }

    /**
     * Invite-mode core: build a {@link UserIdentityAttestationUnitSignRequest} via
     * {@code SetInviteData(unlinkedSignedUnitA, tideUserKey, unitB)} + the same
     * {@code SetTideAuth}/{@code SetSignedSettings} draft slots and the SAME persistent
     * gVRK authorization path as {@link #signUserIdentityUnitWithGVrk}, then
     * {@code Midgard.SignModel} it. The ORK signs Unit B (slot-2), so the returned bare
     * 64-byte VVK signature is over the FULL current envelope.
     *
     * @return the bare (prefix-free, base64-decoded) 64-byte VVK signature over Unit B
     */
    private static byte[] signInvitableUserIdentityUnitWithGVrk(byte[] unlinkedSignedUnitA, byte[] tideUserKey,
                                                                byte[] unitB, String authRequest, byte[] blindSig,
                                                                byte[] settingsSignedBlob, byte[] settingsSig,
                                                                SignRequestSettingsMidgard settings,
                                                                MultivaluedHashMap<String, String> config,
                                                                String realmName) throws Exception {
        // The PERSISTENT gVRK AuthorizerPack (AuthorizerPack-only, NO Policy / doken) + its cert —
        // sourced exactly as the self-reg path (parseHex(gVRK) / Base64.decode(gVRKCertificate)).
        String gVrk = config.getFirst(CFG_GVRK);
        String gVrkCert = config.getFirst(CFG_GVRK_CERTIFICATE);
        if (gVrk == null || gVrk.isBlank() || gVrkCert == null || gVrkCert.isBlank()) {
            throw new RuntimeException("IGA invitable user_identity sign: tide-vendor-key component is missing "
                    + "gVRK authorizer material (gVRK/gVRKCertificate) for realm " + realmName);
        }

        UserIdentityAttestationUnitSignRequest req = new UserIdentityAttestationUnitSignRequest();
        req.SetInviteData(unlinkedSignedUnitA, tideUserKey, unitB);
        req.SetTideAuth(authRequest, blindSig);
        req.SetSignedSettings(settingsSignedBlob, settingsSig);

        // Override expiry BEFORE GetDataToAuthorize (same +180s as the self-reg/firstAdmin paths).
        req.SetCustomExpiry((System.currentTimeMillis() / 1000) + FIRSTADMIN_SIGN_EXPIRY_SECONDS);

        // Authorization computed LAST over GetDataToAuthorize, then the gVRK authorizer pack + cert.
        req.SetAuthorization(
                Midgard.SignWithVrk(req.GetDataToAuthorize(), settings.VendorRotatingPrivateKey));
        req.SetAuthorizer(java.util.HexFormat.of().parseHex(gVrk));
        req.SetAuthorizerCertificate(java.util.Base64.getDecoder().decode(gVrkCert));

        SignatureResponse resp = Midgard.SignModel(settings, req);
        if (resp == null || resp.Signatures == null || resp.Signatures.length == 0
                || resp.Signatures[0] == null) {
            throw new RuntimeException("IGA invitable user_identity sign: Midgard.SignModel returned no signature "
                    + "for realm " + realmName);
        }
        // Signatures[0] is Base64 — decode to the bare 64-byte VVK sig over Unit B.
        return java.util.Base64.getDecoder().decode(resp.Signatures[0]);
    }

    /**
     * The REAL firstAdmin signing ceremony — single-signer (1-of-1 ADMIN quorum)
     * VVK signature over the producer's {@code user_role_mapping_set} unit-envelope
     * CBOR, routed Midgard → native core → ORK network. The settings build +
     * VRK-authorizer triplet are copied field-for-field from the gold reference
     * {@code IGAUtils.signInitialTideAdmin} and {@code VendorResource.ConstructSignSettings};
     * the request triplet mirrors {@code TideChainOfTrustExchangeProvider}.
     *
     * <h3>What is signed: the unit CBOR, not the entity-state canonical</h3>
     * The bytes handed to Midgard are the EXACT {@code user_role_mapping_set}
     * unit-envelope CBOR the producer ({@link RealmAttestationExporter}) emits and
     * the ork {@code TokenValidationEngine} re-derives — built here from the CR's
     * POST-change role set via {@link #buildUserRoleMappingSetUnitCbor}. They are
     * passed VERBATIM through {@link AttestationUnitSignRequest#SetUnits(byte[][])}
     * (the 2-D byte[] overload that stores the bytes as-is); the {@code List<?>} /
     * {@code Object} overloads must NOT be used — they re-run the bytes through a
     * Jackson {@code writeValueAsBytes}, double-CBOR-wrapping the already-encoded
     * envelope into a byte-string and corrupting the wire shape. {@code Signatures[0]}
     * is the VVK signature over {@code units[0]}'s CBOR.
     *
     * <p><b>Wire shape preserved:</b> the return is {@code FIRSTADMIN_SIG_PREFIX +
     * <midgard-sig>}, byte-compatible with the prior stub's prefix so the
     * dispatcher's opaque fan-out and the prefix assertions are unaffected. Only
     * reached when {@link #isRealSigningCapable} already passed, so the
     * settings/material are present; an actual signing FAILURE is fail-closed.
     *
     * @throws RuntimeException if the unit cannot be built, or the Midgard sign
     *         fails (fail-closed — a real-provisioned firstAdmin GRANT_ROLES cannot
     *         be stamped with a fake signature).
     */
    private String signFirstAdminUnitWithVvk(KeycloakSession session, RealmModel realm,
                                             IgaChangeRequestEntity cr) {
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA firstAdmin sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA firstAdmin sign: tide-vendor-key component has no config (realm "
                    + realm.getName() + ")");
        }

        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);
            // seg-6 authorizer + seg-8 authorizer-certificate: the firstAdmin
            // AuthorizerPack (ModelIds include AttestationUnit:1) and its VVK-signature
            // cert — NOT the gVRK/gVRKCertificate MAIN pack (7 models, no
            // AttestationUnit:1, which the ORK's VRKAuthorizationFlow rejects with
            // "This authorizer has not allowed the model AttestationUnit:1 to be
            // authorized"). Sourced exactly as IGAUtils.signInitialTideAdmin
            // (parseHex(authorizer) / Base64.decode(authorizerCertificate)).
            String firstAdminAuthorizer = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER);
            String firstAdminAuthorizerCert = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER_CERTIFICATE);
            if (firstAdminAuthorizer == null || firstAdminAuthorizer.isBlank()
                    || firstAdminAuthorizerCert == null || firstAdminAuthorizerCert.isBlank()) {
                throw new RuntimeException("IGA firstAdmin sign: tide-vendor-key component is missing "
                        + "firstAdmin authorizer material (authorizer/authorizerCertificate) for realm "
                        + realm.getName());
            }

            // The producer's unit-envelope CBOR for the CR's affected owner
            // (POST-change set) — the exact bytes the ork TVE re-derives. This IS the
            // draft this ceremony attests. Dispatched per actionType
            // (user_role_mapping_set, user_group_membership_set, group_role_mapping_set,
            // role_composite_children_set), each reusing the producer's own builder.
            byte[] unitCbor = buildUnitCbor(session, realm, cr);

            // Delegate to the reusable batch unit-signer (single-unit case). It runs the
            // identical firstAdmin VRK:1 / AttestationUnit:1 ceremony and returns one bare
            // 64-byte VVK signature per unit (prefix-free). Signatures[0] is the VVK sig
            // over unit[0]'s verbatim CBOR.
            byte[][] sigs = signUnitsWithFirstAdminVvk(
                    new byte[][]{ unitCbor }, settings, firstAdminAuthorizer, firstAdminAuthorizerCert,
                    realm.getName());

            log.infof("IGA firstAdmin %s signed via Midgard VVK unit ceremony (realm %s).",
                    cr.getActionType(), realm.getName());
            // Preserve the firstAdmin stamp shape: prefix + the real ORK signature
            // (the VVK signature over unit[0]'s CBOR), Base64 of the bare sig bytes.
            return FIRSTADMIN_SIG_PREFIX + java.util.Base64.getEncoder().encodeToString(sigs[0]);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned firstAdmin GRANT_ROLES must not fall
            // back to a fake stub on a real signing failure.
            throw new RuntimeException("IGA firstAdmin sign: Midgard VVK unit ceremony failed for realm "
                    + realm.getName() + ": " + e.getMessage(), e);
        }
    }

    /**
     * <b>M2</b> — the REAL multiAdmin commit ceremony: sign the collected-doken
     * {@code Policy:1} carrier via {@code Midgard.SignModel}, yielding the genuine ORK
     * threshold signature over the attestation unit. This replaces the M1
     * {@link #DUMMY_SIG_PREFIX} stub for a REAL-SIGNING-CAPABLE realm.
     *
     * <h3>What it does</h3>
     * <ol>
     *   <li><b>Reload</b> the doken-embedded serialized {@link ModelRequest} from the CR
     *       carrier ({@link IgaChangeRequestEntity#getRequestModel()} — Base64 of
     *       {@code Encode()}). After phase-2 ({@link #acceptMultiAdminApprovalModel}) this
     *       carrier already holds the request the enclave authorized: seg-3 Draft = the
     *       {@link AttestationUnitSignRequest} TideMemory unit framing, seg-6/7 = the
     *       admin-quorum dokens + their Policy:1 approval signatures, seg-9 = the M0 admin
     *       Policy. {@code FromBytes} reconstructs all of it verbatim.</li>
     *   <li><b>Do NOT re-{@code SetPolicy}</b> (nor touch the authorizer/authorization) —
     *       the carrier IS the doken-bound request; re-setting any of those segments would
     *       invalidate the collected dokens (the same "would invalidate the doken" rule
     *       phase-2 follows on accept-back). We sign the request AS-RELOADED.</li>
     *   <li><b>{@code Midgard.SignModel}</b> with the realm's {@link #constructSignSettings}
     *       (same settings build the firstAdmin / M0 ceremonies use) → the ORK runs the
     *       {@code PolicyAuthorizationFlow} (verifying the embedded dokens against the M0
     *       Policy) and returns the VVK signature over the unit. The bare
     *       {@code Signatures[0]} is the stamped attestation — a REAL signature, distinct
     *       from {@link #DUMMY_SIG_PREFIX}, so {@code IgaReplayDispatcher} writes it onto
     *       the row's {@code attestation} column.</li>
     * </ol>
     *
     * <p><b>Capability + fail-closed.</b> Reached ONLY from {@link #sign} after
     * {@link #isRealSigningCapable} passed (a NON-capable dev/test realm keeps the
     * {@link #DUMMY_SIG_PREFIX} stub), so the settings/material are present. A missing
     * carrier (phase-1 never ran) or any signing FAILURE is fail-closed (throws) — a
     * real-provisioned multiAdmin commit must never be stamped with a fake digest.
     *
     * <p><b>Note (M3).</b> The LIVE Policy:1 round-trip (real ORKs + real enclave dokens)
     * is deferred to M3 — it needs the ork's {@code AttestationUnit:1} Policy-flow change,
     * a 2-admin realm, and the admin-UI. This method is the iga-half seam: capability-gated
     * and fail-closed, so on a provisioned realm it goes straight to the real ceremony.
     *
     * @throws RuntimeException if the carrier is absent/unparseable or the Midgard sign fails.
     */
    private String signMultiAdminUnitViaPolicy(KeycloakSession session, RealmModel realm,
                                               IgaChangeRequestEntity cr) {
        // The edge-set path signs ONE unit per CR (the post-change owner set), so the
        // sig the dispatcher fans out is unit index 0. The node/derived/realm units
        // (stamped POST-replay) read their own index via signMultiAdminUnitsViaPolicy.
        return signMultiAdminUnitsViaPolicy(session, realm, cr).get(0);
    }

    /**
     * <b>M2 (multi-unit).</b> Sign the collected-doken {@code Policy:1} carrier via
     * {@code Midgard.SignModel} and return the REPLAYABLE per-unit attestation strings
     * (one per unit the phase-1 carrier framed, in carrier order).
     *
     * <p>The ORK's {@code AttestationUnitSignRequest} signs ONE VVK signature per unit
     * (its {@code Deserialize} sets {@code AmountOfSignaturesRequested = unitCount}, and
     * {@code PrepareDatasToSign} adds one {@code PlainSignatureFormat} per unit), so for an
     * N-unit carrier {@code resp.Signatures} carries N entries in unit order —
     * {@code Signatures[i]} is the VVK sig over {@code unit[i]}'s verbatim CBOR. We wrap
     * each in the {@link #FIRSTADMIN_SIG_PREFIX}+b64(64B) shape the login read replays
     * ({@code IgaAttestationExporterProvider.decodeReplayableSig}) — the prefix is
     * SIGNER-AGNOSTIC (it marks "a real replayable 64-byte VVK sig", whether produced by
     * the firstAdmin VRK pack or the multiAdmin admin quorum), so a post-flip multiAdmin
     * column is byte-shape-identical to a pre-flip firstAdmin column and the uniform login
     * replay accepts both.
     *
     * <p>Reached ONLY from {@link #sign} / the multiAdmin column stampers after
     * {@link #isRealSigningCapable} passed; fail-closed (throws) on a missing carrier or
     * any signing failure.
     */
    private List<String> signMultiAdminUnitsViaPolicy(KeycloakSession session, RealmModel realm,
                                                      IgaChangeRequestEntity cr) {
        String carrier = cr.getRequestModel();
        if (carrier == null || carrier.isBlank()) {
            throw new RuntimeException("IGA multiAdmin sign: CR " + cr.getId() + " has no approval-model "
                    + "carrier (phase-1 buildMultiAdminApprovalModel never ran) — cannot Policy:1-sign");
        }
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException(
                        "IGA multiAdmin sign: realm " + realm.getName()
                                + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        if (config == null) {
            throw new RuntimeException("IGA multiAdmin sign: tide-vendor-key component has no config (realm "
                    + realm.getName() + ")");
        }
        try {
            // Reload the doken-embedded request verbatim. NO SetPolicy / SetAuthorizer /
            // SetAuthorization — the carrier already carries the doken-bound segments the
            // ORK's PolicyAuthorizationFlow consumes; re-setting any would invalidate them.
            ModelRequest req = ModelRequest.FromBytes(java.util.Base64.getDecoder().decode(carrier));
            if (req == null) {
                throw new RuntimeException("ModelRequest.FromBytes returned null for the CR carrier");
            }

            SignRequestSettingsMidgard settings = constructSignSettings(config);
            SignatureResponse resp = Midgard.SignModel(settings, req);
            if (resp == null || resp.Signatures == null || resp.Signatures.length == 0) {
                throw new RuntimeException("IGA multiAdmin sign: Midgard.SignModel returned no signature "
                        + "for realm " + realm.getName());
            }
            // One sig per unit, in carrier order. Wrap each in the replayable
            // FIRSTADMIN_SIG_PREFIX+b64(64B) shape so the uniform login replays it.
            List<String> out = new ArrayList<>(resp.Signatures.length);
            for (String sig : resp.Signatures) {
                if (sig == null) {
                    throw new RuntimeException("IGA multiAdmin sign: Midgard.SignModel returned a null "
                            + "per-unit signature for realm " + realm.getName());
                }
                out.add(FIRSTADMIN_SIG_PREFIX + sig);
            }
            log.infof("IGA multiAdmin commit signed via Midgard Policy:1 ceremony (realm %s, CR %s, %d unit(s)).",
                    realm.getName(), cr.getId(), out.size());
            return out;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            // Fail-closed: a real-provisioned multiAdmin commit must not fall back to a
            // fake stub on a real signing failure.
            throw new RuntimeException("IGA multiAdmin sign: Midgard Policy:1 ceremony failed for realm "
                    + realm.getName() + " (CR " + cr.getId() + "): " + e.getMessage(), e);
        }
    }

    /**
     * Build the producer's {@code user_role_mapping_set} unit-envelope CBOR for a
     * firstAdmin {@code GRANT_ROLES} CR. The bytes
     * are byte-identical to what {@link RealmAttestationExporter#userRoleMappingSet}
     * → {@link UserRoleMappingSetUnit#serialize()} emits for the affected user, so
     * the ork {@code TokenValidationEngine} re-derives the same envelope and the VVK
     * signature verifies.
     *
     * <h3>POST-change set, in PRODUCER RAW order (not sorted)</h3>
     * {@code combineFinal} runs BEFORE the dispatcher replays the grant, so the DB
     * still holds the PRE-change USER_ROLE_MAPPING set. We read it with the SAME
     * JPQL the producer uses ({@code SELECT urm.roleId FROM UserRoleMappingEntity urm
     * WHERE urm.user.id = :owner}) — preserving the RAW JPA result order into an
     * {@link ArrayList}, NOT a sorted {@link TreeSet} — then APPEND the CR's pending
     * grant role-id(s) iff not already present. The producer emits the raw stored
     * child set verbatim ({@code UserRoleMappingSetUnit} javadoc: "RAW stored
     * USER_ROLE_MAPPING child set"); a TreeSet here would reorder the ids and the
     * CBOR would NOT match the ork-side re-derivation. (Mirrors
     * {@link #canonicalizeLinkageSet}'s PRE-set + delta logic but for the ordered
     * producer set rather than the sorted canonical.)
     *
     * <p>A {@code GRANT_ROLES} CR is captured per single user+role
     * ({@code IgaUserAdapter.grantRole}: one row {@code {USER_ID, ROLE_ID}}); we
     * resolve that user from the rows (preferring {@code cr.getEntityId()}), apply
     * EVERY row's ROLE_ID to that user's set (defensive against a multi-row CR), and
     * serialize the one unit. The realm binding is the unit's {@code target_id ==
     * userId}; the realm id is {@code realm.getId()}.
     */
    private UserRoleMappingSetUnit buildUserRoleMappingSetUnit(KeycloakSession session, RealmModel realm,
                                                   IgaChangeRequestEntity cr) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        // ADD on GRANT_ROLES, SUBTRACT on REVOKE_ROLES — the same shrunken/grown
        // user_role_mapping_set unit, mirroring the JOIN/LEAVE + GROUP_GRANT/REVOKE builders.
        boolean addAction = ACTION_GRANT_ROLES.equals(cr.getActionType());

        // Resolve the affected user: prefer the CR's entityId (the grant/revoke subject —
        // IgaUserAdapter.grantRole/revokeRole sets entityId = userId), fall back to the first
        // row's USER_ID. Collect every pending role-id delta for that user.
        String userId = cr.getEntityId();
        LinkedHashSet<String> deltaRoleIds = new LinkedHashSet<>();
        for (Map<String, Object> row : rows) {
            String rowUser = str(row, ROW_USER_ID);
            if (userId == null) {
                userId = rowUser; // no entityId — adopt the first row's user.
            }
            if (rowUser != null && rowUser.equals(userId)) {
                String roleId = str(row, ROW_ROLE_ID);
                if (roleId != null) {
                    deltaRoleIds.add(roleId);
                }
            }
        }
        if (userId == null) {
            throw new RuntimeException("IGA firstAdmin sign: " + cr.getActionType() + " CR " + cr.getId()
                    + " carries no resolvable USER_ID for the user_role_mapping_set unit");
        }

        // D1b — EXCLUDE the realm default-role id, byte-IDENTICALLY to the producer's
        // RealmAttestationExporter#userRoleMappingSet (same AND urm.roleId <> :defaultRoleId
        // clause). Default roles are realm-level + identical for every user; the
        // realm_default_roles_set (unit 18) authority + universal-inherit covers them, so the
        // per-user default-role edge is NOT signed. The two queries MUST produce byte-identical
        // sets or the VVK verify breaks: applied to BOTH the PRE-set query AND the pending
        // grant/revoke delta below.
        String defaultRoleId = (realm.getDefaultRole() == null) ? null : realm.getDefaultRole().getId();

        // PRE-change RAW stored role-id set for the user, in producer JPA order
        // (UNFILTERED by attestation — onlyAttested=false on the producer's default export, so
        // the pending-but-unsigned grant we are about to add is included; we mirror the query
        // and append the grant ourselves), EXCLUDING the default-role id.
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        String preJpql = "SELECT urm.roleId FROM UserRoleMappingEntity urm WHERE urm.user.id = :owner";
        if (defaultRoleId != null) {
            preJpql += " AND urm.roleId <> :defaultRoleId";
        }
        preJpql += " ORDER BY urm.roleId";
        var preQuery = em.createQuery(preJpql).setParameter("owner", userId);
        if (defaultRoleId != null) {
            preQuery.setParameter("defaultRoleId", defaultRoleId);
        }
        @SuppressWarnings("unchecked")
        List<String> roleIds = new ArrayList<>(preQuery.getResultList());
        // EXCLUDE the realm default-role id from the delta so the ADD path never re-introduces
        // what the PRE-set query excluded (byte-identity with the producer helper). The REMOVE
        // path is unaffected — the pre-set never contains the default-role id, so subtracting it
        // is a no-op.
        if (defaultRoleId != null) {
            deltaRoleIds.remove(defaultRoleId);
        }
        // Apply the delta symmetrically (ADD on grant / SUBTRACT on revoke) over BOTH the
        // phase-1 PRE-change pre-set and the commit POST-change pre-set — idempotent, since an
        // already-present add or already-absent remove is a no-op, so framing == distribution.
        // applyMemberDelta sorts ascending. The VVK sig is verified over the LITERAL envelope
        // bytes (no re-canonicalization), so role_ids ORDER is load-bearing: the sorted assembled
        // set byte-matches the producer's emitted unit (RealmAttestationExporter#userRoleMappingSet,
        // ORDER BY urm.roleId): signer = sorted(pre-set ± delta) == producer = sorted(committed set).
        roleIds = applyMemberDelta(roleIds, deltaRoleIds, addAction);

        return new UserRoleMappingSetUnit(realm.getId(), userId, roleIds);
    }

    // -------------------------------------------------------------------------
    // Generalized producer-envelope CBOR builder (PR-A: SET units)
    // -------------------------------------------------------------------------

    /**
     * Is this actionType signed at commit by re-building + signing the PRODUCER's own
     * unit-envelope CBOR (so the ork TVE re-derives byte-identical bytes), rather than
     * by the legacy SHA-256 stub over a hand-rolled canonical?
     *
     * <p>Covered today (PR-A): the {@code user_role_mapping_set} template plus the three
     * SET units whose OWNER entity already exists at commit time (the edge is what the CR
     * adds/removes) — so the post-change member set is {@code pre-set ± delta}, exactly
     * like the proven {@code GRANT_ROLES} path. NODE creates (whose entity does NOT exist
     * until replay) and the DERIVED/realm-scoped sets are deferred to PR-A.2.
     */
    static boolean isProducerEnvelopeSignedAction(String actionType) {
        if (actionType == null) {
            return false;
        }
        switch (actionType) {
            case ACTION_GRANT_ROLES:            // user_role_mapping_set (add)
            case ACTION_REVOKE_ROLES:           // user_role_mapping_set (remove)
            case ACTION_JOIN_GROUPS:            // user_group_membership_set (add)
            case ACTION_LEAVE_GROUPS:           // user_group_membership_set (remove)
            case ACTION_GROUP_GRANT_ROLES:      // group_role_mapping_set (add)
            case ACTION_GROUP_REVOKE_ROLES:     // group_role_mapping_set (remove)
            case ACTION_ADD_COMPOSITE:          // role_composite_children_set (add)
            case ACTION_REMOVE_COMPOSITE:       // role_composite_children_set (remove)
                return true;
            default:
                return false;
        }
    }

    /**
     * Does this actionType perturb a DERIVED owner-set unit (a set keyed on an owner that
     * already exists, whose members the change request adds to or removes from) WITHOUT being
     * one of the eight {@link #isProducerEnvelopeSignedAction} edge actions?
     *
     * <p>These carry exactly the same frozen-carrier hazard as the edge actions and must be
     * visible to the same machinery. Two change requests against ONE owner each froze that
     * owner's set at approval as {@code pre + that change request's own delta}, so whichever
     * commits second leaves a quorum signature over a set the database no longer holds. The
     * eight-action predicate above cannot simply be widened to cover them: it ALSO gates
     * {@code buildEdgeSetUnit} (the index-0 carrier contract) and {@code realCeremonyEligible},
     * so widening it would change the carrier shape the ork already verifies.
     *
     * <p>Consumed by {@link #setUnitOwnerKey} (contested-owner detection, hence the framing
     * batches) and {@link #stampCoalescedSetUnits} (sign each owner set ONCE per batch). Before
     * this predicate existed, a bulk approve of two {@code ADD_PROTOCOL_MAPPER} change requests
     * against one client was invisible to both: neither was refused as contested, neither was
     * coalesced, and the second commit stamped {@code client_mapper_set} with a signature over
     * a set missing the sibling's mapper.
     */
    static boolean isDerivedOwnerSetAction(String actionType) {
        return actionType != null && DERIVED_OWNER_SET_ACTION_TYPES.contains(actionType);
    }

    /**
     * Build the producer unit-envelope CBOR for a producer-envelope-signed CR, reusing
     * the SAME {@link RealmAttestationExporter} builder the login/export path uses so the
     * bytes are byte-identical to the ork-side re-derivation. Dispatched per actionType.
     */
    byte[] buildUnitCbor(KeycloakSession session, RealmModel realm,
                                 IgaChangeRequestEntity cr) {
        return buildEdgeSetUnit(session, realm, cr).serialize();
    }

    /**
     * The edge-set producer {@link AttestationUnit} a producer-envelope-signed
     * (7-action) CR perturbs, built over the POST-change owner set. Returned as the
     * typed unit (not just bytes) so {@link #buildAllCrUnitCbor} can carry it as its
     * OWN column descriptor (index 0); {@link #buildUnitCbor} keeps the {@code byte[]}
     * contract for the existing edge-set carrier path.
     */
    private AttestationUnit buildEdgeSetUnit(KeycloakSession session, RealmModel realm,
                                             IgaChangeRequestEntity cr) {
        String actionType = cr.getActionType();
        switch (actionType) {
            case ACTION_GRANT_ROLES:
            case ACTION_REVOKE_ROLES:
                return buildUserRoleMappingSetUnit(session, realm, cr);
            case ACTION_JOIN_GROUPS:
            case ACTION_LEAVE_GROUPS:
                return buildUserGroupMembershipSetUnit(session, realm, cr);
            case ACTION_GROUP_GRANT_ROLES:
            case ACTION_GROUP_REVOKE_ROLES:
                return buildGroupRoleMappingSetUnit(session, realm, cr);
            case ACTION_ADD_COMPOSITE:
            case ACTION_REMOVE_COMPOSITE:
                return buildRoleCompositeChildrenSetUnit(session, realm, cr);
            default:
                throw new RuntimeException("IGA firstAdmin sign: actionType " + actionType
                        + " has no producer-envelope unit builder (CR " + cr.getId() + ")");
        }
    }

    /**
     * The DERIVED owner-set unit an {@link #isDerivedOwnerSetAction} change request perturbs,
     * built over the owner's CURRENT member set, or {@code null} when the owner cannot be
     * resolved. The mapper's parent is a client ({@code CLIENT_UUID}) or a client scope
     * ({@code CLIENT_SCOPE_ID}); exactly one is set on the row.
     *
     * <p>Deliberately the SINGLE place this unit is built, so the owner key
     * {@link #setUnitOwnerKey} groups on, the unit {@link #stampCoalescedSetUnits} signs, and
     * the unit {@link #enumerateLiveCrUnits} frames are the same unit by construction.
     */
    private AttestationUnit buildDerivedOwnerSetUnit(KeycloakSession session, RealmModel realm,
                                                     IgaChangeRequestEntity cr) {
        String realmId = realm.getId();
        switch (cr.getActionType()) {
            case "ADD_PROTOCOL_MAPPER":
            case "UPDATE_PROTOCOL_MAPPER":
            case "REMOVE_PROTOCOL_MAPPER": {
                String clientUuid = firstRowKey(cr, "CLIENT_UUID");
                if (clientUuid != null) {
                    ClientModel c = realm.getClientById(clientUuid);
                    return c == null ? null : RealmAttestationExporter.clientMapperSet(c, realmId);
                }
                String scopeId = firstRowKey(cr, "CLIENT_SCOPE_ID");
                if (scopeId != null) {
                    ClientScopeModel s = realm.getClientScopeById(scopeId);
                    return s == null ? null
                            : RealmAttestationExporter.clientScopeMapperSet(s, realmId);
                }
                return null;
            }
            case "ASSIGN_SCOPE":
            case "REMOVE_SCOPE": {
                String clientUuid = firstRowKey(cr, "CLIENT_UUID");
                ClientModel c = clientUuid == null ? null : realm.getClientById(clientUuid);
                return c == null ? null
                        : RealmAttestationExporter.clientScopeAssignmentSet(c, realmId);
            }
            case "SCOPE_MAPPING_ADD":
            case "SCOPE_MAPPING_REMOVE": {
                String clientUuid = firstRowKey(cr, "CLIENT_UUID");
                ClientModel c = clientUuid == null ? null : realm.getClientById(clientUuid);
                return c == null ? null : RealmAttestationExporter.scopeRoleAllowlistSet(
                        ParentType.client, c.getId(), c, realmId);
            }
            case "SCOPE_ADD_ROLE":
            case "SCOPE_REMOVE_ROLE": {
                String scopeId = firstRowKey(cr, "SCOPE_ID");
                ClientScopeModel s = scopeId == null ? null : realm.getClientScopeById(scopeId);
                return s == null ? null : RealmAttestationExporter.scopeRoleAllowlistSet(
                        ParentType.client_scope, s.getId(), s, realmId);
            }
            default:
                return null;
        }
    }

    /**
     * The owner-set unit a change request perturbs, edge or derived, or {@code null} when it
     * perturbs none. The single dispatch point shared by {@link #setUnitOwnerKey},
     * {@link #stampCoalescedSetUnits} and {@link #verifyStampedSetUnit}, so a new owner-set
     * action becomes visible to contested-owner detection, per-batch coalescing and the
     * post-stamp verification together rather than one at a time.
     */
    private AttestationUnit buildOwnerSetUnit(KeycloakSession session, RealmModel realm,
                                              IgaChangeRequestEntity cr) {
        if (cr == null) {
            return null;
        }
        if (isProducerEnvelopeSignedAction(cr.getActionType())) {
            return buildEdgeSetUnit(session, realm, cr);
        }
        if (isDerivedOwnerSetAction(cr.getActionType())) {
            return buildDerivedOwnerSetUnit(session, realm, cr);
        }
        return null;
    }

    /**
     * Frame the per-mapper {@code protocol_mapper} unit (unit 3) for each mapper an
     * {@code ADD_}/{@code UPDATE_PROTOCOL_MAPPER} change request touches.
     *
     * <p>Without this the change request framed ONLY its owner mapper-set, so the mapper's own
     * {@code ProtocolMapperEntity.attestation} column was never stamped by the commit that
     * created it. On firstAdmin the toggle-on convergence backfilled it later; on multiAdmin
     * there is no such backstop and the column stayed NULL or a {@code TIDE-DUMMY-v1} stub,
     * which the uniform login read rejects fail-closed.
     *
     * <p>{@code REMOVE_} frames nothing here: the row is gone from the post-change model, so
     * there is no column to carry a signature and the owner set alone describes the change.
     *
     * <p>Ordering is the ascending mapper-id order of
     * {@link RealmAttestationExporter#jwtRelevantMapperIds}, intersected with the ids THIS
     * change request touches. Deterministic and re-derivable identically at commit, which the
     * carrier contract requires: phase-1 framing and commit-time distribution both call
     * {@link #enumerateLiveCrUnits} and {@code sigs[i]} is stamped onto {@code units.get(i)}.
     * Intersecting with the change request's own rows (rather than taking the parent's whole
     * mapper list) keeps the list stable if an unrelated mapper is added to the same parent
     * between approval and commit.
     *
     * <p>The {@code jwtRelevantMapperIds} filter is what keeps a session-note-only mapper
     * factory correctly unemitted: the login read emits no unit for it, so framing one would
     * sign a unit nothing ever verifies.
     */
    private static void addOwnedMapperUnits(KeycloakSession session, List<AttestationUnit> units,
                                            RealmModel realm,
                                            IgaChangeRequestEntity cr, String action,
                                            String realmId) {
        if (!"ADD_PROTOCOL_MAPPER".equals(action) && !"UPDATE_PROTOCOL_MAPPER".equals(action)) {
            return;
        }
        java.util.Set<String> touched = rowValues(cr, "ID");
        if (touched.isEmpty()) {
            return;
        }
        org.keycloak.models.ProtocolMapperContainerModel parent;
        ParentType parentType;
        String parentId;
        String clientUuid = firstRowKey(cr, "CLIENT_UUID");
        if (clientUuid != null) {
            ClientModel c = realm.getClientById(clientUuid);
            if (c == null) return;
            parent = c;
            parentType = ParentType.client;
            parentId = c.getId();
        } else {
            String scopeId = firstRowKey(cr, "CLIENT_SCOPE_ID");
            if (scopeId == null) return;
            ClientScopeModel s = realm.getClientScopeById(scopeId);
            if (s == null) return;
            parent = s;
            parentType = ParentType.client_scope;
            parentId = s.getId();
        }
        for (String mapperId : RealmAttestationExporter.jwtRelevantMapperIds(
                parent.getProtocolMappersStream())) {
            if (!touched.contains(mapperId)) {
                continue;
            }
            org.keycloak.models.ProtocolMapperModel pm = parent.getProtocolMapperById(mapperId);
            if (pm != null) {
                units.add(RealmAttestationExporter.protocolMapperUnit(
                        session, pm, parentType, parentId, realmId));
            }
        }
    }

    /**
     * EVERY row's value for {@code key}, in row order, skipping rows that do not carry it.
     * {@link #firstRowKey} is not enough for the mapper actions: {@code coalesceOrCreate} folds
     * several same-request mapper adds into ONE change request carrying one row per mapper.
     */
    private static java.util.Set<String> rowValues(IgaChangeRequestEntity cr, String key) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        for (Map<String, Object> row : parseRows(cr.getRowsJson())) {
            String v = str(row, key);
            if (v != null) {
                out.add(v);
            }
        }
        return out;
    }

    // -------------------------------------------------------------------------
    // The full-CR unit enumerator (deterministic unit→column descriptor)
    // -------------------------------------------------------------------------

    /**
     * The ORDERED list of EVERY producer {@link AttestationUnit} a CR
     * touches, built over its POST-change state — the single shared enumerator used by
     * BOTH phase-1 multi-unit carrier framing ({@code buildMultiAdminApprovalModel} →
     * {@code SetUnits}) and commit-time per-unit sig distribution
     * ({@code stampProducerUnitColumns}'s multiAdmin branch). The two paths call THIS
     * one method so their unit set / order CANNOT diverge — the i-th carrier sig the
     * ORK returns lines up with the i-th unit here, and each unit IS its own column
     * descriptor ({@link UnitColumnMapping#stamp(EntityManager, AttestationUnit, String)}
     * resolves the column from {@code unit.type()}+{@code unit.targetId()}), so no
     * separate parallel descriptor list is needed.
     *
     * <h2>Order (deterministic, re-derivable identically at commit)</h2>
     * <ol>
     *   <li><b>index 0</b> — the edge-set unit for the 7 edge actions
     *       ({@link #isProducerEnvelopeSignedAction}), via {@link #buildEdgeSetUnit}.
     *       Preserves the {@code signMultiAdminUnitsViaPolicy().get(0)} edge contract:
     *       the edge unit stays at index 0 so the dispatcher's edge fan-out still reads
     *       sig[0].</li>
     *   <li><b>node / derived / realm / org units</b> — for EVERY other actionType, built
     *       from the POST-change live model by {@link #enumerateLiveCrUnits} (the shared
     *       affected-units mapping). At phase-1 the post-change model is reached via the
     *       generalized scratch-replay-and-read ({@link IgaScratchUnitBuilder}); at commit
     *       it is the already-applied live model.</li>
     * </ol>
     *
     * <h2>Byte-identity (the critical invariant)</h2>
     * Every unit here is produced by the SAME {@link RealmAttestationExporter} builder the
     * post-replay stamper / login-read uses, over a POST-change model. The phase-1 post-change
     * model is produced by the IDENTICAL {@code IgaReplayDispatcher.replay} the commit runs
     * (in a scratch rolled-back tx), so the scratch post-change model is bit-for-bit the
     * committed post-change model — the carrier-framed bytes equal the committed-login bytes by
     * construction for ALL actionTypes; the ORK signs the literal framed CBOR and the login
     * replay batch-verifies the same bytes against the realm VVK.
     *
     * <h2>Coverage (ALL 18 unit types post-flip)</h2>
     * The CREATE_* node units, the SET_* / UPDATE_* live-entity node units, the derived
     * owner-sets (mapper-set / allowlist-set / assignment-set), the realm-scoped units
     * (realm_config / realm_default_groups_set / org_domain_set), and the org node units are
     * ALL framed + Policy:1-signed post-flip via the scratch-replay-and-read — no per-type
     * {@code pre±delta} hand-coding. The {@link #DUMMY_SIG_PREFIX} stub in
     * {@link #signProducerEnvelope} remains ONLY as the not-real-signing-capable dev/test
     * fallback (and for ADOPT CRs, which have no phase-1 carrier). The only residual is an
     * actionType whose replay cannot be safely scratch-run (none identified — see
     * {@link IgaScratchUnitBuilder}).
     */
    List<AttestationUnit> buildAllCrUnits(KeycloakSession session, RealmModel realm,
                                          IgaChangeRequestEntity cr) {
        // Phase-1 (carrier framing) entry: the live model is PRE-change, so reach the
        // post-change state via the generalized scratch-replay-and-read.
        return buildAllCrUnits(session, realm, cr, /* modelAlreadyPostChange */ false);
    }

    /**
     * The ordered POST-change unit list for a CR, used by BOTH
     * phase-1 carrier framing and commit-time distribution.
     *
     * <p>The two call sites differ ONLY in the state of the live model when they call:
     * <ul>
     *   <li><b>Phase-1</b> ({@code buildMultiAdminApprovalModel} → {@link #buildAllCrUnitCbor})
     *       — the model is PRE-change (the CR's delta is pending in ROWS_JSON, not applied).
     *       {@code modelAlreadyPostChange=false}: we run the WHOLE CR replay in a scratch
     *       rolled-back tx ({@link IgaScratchUnitBuilder}) and enumerate over the post-change
     *       scratch model.</li>
     *   <li><b>Commit</b> ({@code distributeMultiAdminUnitSigs}, run AFTER
     *       {@code IgaReplayDispatcher.replay} has applied the change for real) — the model is
     *       ALREADY post-change. {@code modelAlreadyPostChange=true}: we enumerate DIRECTLY
     *       over the live model (a second scratch replay here would double-apply the delta).</li>
     * </ul>
     *
     * <h2>Byte-identity (framing == distribution, by construction)</h2>
     * BOTH paths funnel through the SAME enumerator {@link #enumerateLiveCrUnits} over a
     * POST-change model (scratch at phase-1, committed-live at commit). The scratch replay is
     * the IDENTICAL {@code IgaReplayDispatcher.replay} the commit ran, so the scratch
     * post-change model is bit-for-bit the committed post-change model — the i-th unit (and its
     * CBOR envelope) the carrier frames equals the i-th unit the distribution stamps, for ALL
     * actionTypes. The edge-set unit stays at index 0 (preserved by {@code enumerateLiveCrUnits}
     * placing it first), so the {@code signMultiAdminUnitsViaPolicy().get(0)} edge contract that
     * {@code combineFinal} relies on still holds.
     */
    List<AttestationUnit> buildAllCrUnits(KeycloakSession session, RealmModel realm,
                                          IgaChangeRequestEntity cr, boolean modelAlreadyPostChange) {
        if (modelAlreadyPostChange) {
            // Commit path: the dispatcher already applied the change; enumerate the live model.
            EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
            return enumerateLiveCrUnits(session, realm, em, cr);
        }
        // Phase-1 path: the live model is PRE-change. Reach POST-change via the generalized
        // scratch-replay-and-read, enumerating with the SAME enumerator the commit path uses.
        return IgaScratchUnitBuilder.unitsFromScratchReplay(session, realm, cr,
                this::enumerateLiveCrUnits);
    }

    /**
     * Phase-1 framing over a whole {@link #resolveFramingBatch framing batch}: reach the
     * post-BATCH model by scratch-replaying every member in the given order, then enumerate
     * {@code cr}'s units over it.
     *
     * <p>For a single-member batch this is exactly {@link #buildAllCrUnits(KeycloakSession,
     * RealmModel, IgaChangeRequestEntity)}. For a batch that shares an owner set it is what
     * makes every member frame BYTE-IDENTICAL bytes for that owner, which a per-request
     * frame cannot do once the carrier freezes them.
     */
    List<AttestationUnit> buildAllCrUnits(KeycloakSession session, RealmModel realm,
                                          IgaChangeRequestEntity cr,
                                          List<IgaChangeRequestEntity> framingBatch) {
        if (framingBatch == null || framingBatch.size() <= 1) {
            return buildAllCrUnits(session, realm, cr);
        }
        return IgaScratchUnitBuilder.unitsFromBatchScratchReplay(session, realm, framingBatch, cr,
                this::enumerateLiveCrUnits);
    }

    /**
     * The single shared affected-units enumerator. Given a model that is ALREADY
     * POST-change (the live committed model at commit, or the scratch model after a scratch
     * replay at phase-1), build EVERY producer {@link AttestationUnit} the CR's actionType
     * touches — node, derived owner-set, realm-scoped, and org units — from the live model via
     * the SAME {@link RealmAttestationExporter} builders the post-replay stampers and the login
     * read use, in a deterministic order (edge-set unit FIRST when present, to preserve the
     * {@code get(0)} edge contract).
     *
     * <p>This is THE mapping "which units does actionType X touch", used by BOTH
     * {@link #buildAllCrUnits} (phase-1 framing, via the scratch replay) AND
     * {@link #buildAllCrUnits} (commit distribution, directly) — so framing and distribution
     * CANNOT drift. It is the typed-unit twin of the {@code stampProducerUnitColumns} switch:
     * the same per-action set, same targets, same builders — but it RETURNS the units (the
     * caller signs + stamps them through the carrier) rather than signing them inline with the
     * legacy {@code signProducerEnvelope} stub.
     *
     * <p>Best-effort per unit type: an entity that does not resolve (e.g. a row id that points
     * to nothing in the post-change model) contributes no unit — the login won't emit it either,
     * so its absence is a coverage no-op, not an error.
     */
    List<AttestationUnit> enumerateLiveCrUnits(KeycloakSession session, RealmModel realm,
                                               EntityManager em, IgaChangeRequestEntity cr) {
        List<AttestationUnit> units = new ArrayList<>();
        String action = cr.getActionType();
        String realmId = realm.getId();

        // index 0: edge-set unit (the 7 edge actions). FIRST so the existing
        // signMultiAdminUnitsViaPolicy().get(0) edge contract is preserved. Built from the
        // POST-change owner set (buildEdgeSetUnit's pre±delta is idempotent post-replay: the
        // delta is already present/absent, so re-applying it is a no-op).
        if (isProducerEnvelopeSignedAction(action)) {
            addIfPresent(units, buildEdgeSetUnit(session, realm, cr));
        }

        switch (action) {
            // ---- NODE units (entity exists in the POST-change model) ----
            case "CREATE_CLIENT", "SET_CLIENT_ATTRIBUTE", "UPDATE_CLIENT_WEB_ORIGINS",
                 "UPDATE_CLIENT_REDIRECT_URIS", "UPDATE_CLIENT_PROPERTY" -> {
                ClientModel c = resolveClientForStamp(realm, cr);
                if (c != null) {
                    if ("CREATE_CLIENT".equals(action)) {
                        // COMPLETE BY CONSTRUCTION (mirrors the CREATE_USER branch below): a
                        // freshly-created client's LOGIN replay reads its WHOLE client-owned
                        // family, not just the client_config node. KC attaches the realm
                        // default/optional scopes during client creation and any rep-carried
                        // protocol mappers are FOLDED into this CR (isOnClientCreationPath),
                        // so NO separate ASSIGN_SCOPE / ADD_PROTOCOL_MAPPER CR is ever filed
                        // for them. This CR is therefore the ONLY signer of
                        // client_scope_assignment_set, client_mapper_set,
                        // scope_role_allowlist_set and each folded protocol_mapper unit.
                        // Framing only client_config left those columns NULL forever on
                        // multiAdmin realms (no convergeAfterCommit backstop) and the first
                        // login to the client fail-closed in replayOrFailClosed.
                        units.addAll(clientOwnedUnits(session, c, realmId,
                                /* includeOwnedMappers */ true));
                    } else {
                        // SET_* / UPDATE_*: only the client_config node changed. The derived
                        // owner-sets are already real (signed at create / their own CRs);
                        // re-framing them would needlessly re-sign already-attested units.
                        units.add(RealmAttestationExporter.clientConfig(session, c, realmId));
                    }
                    // Part C: post-flip the multiAdmin carrier is the ONLY signer of the SA user's
                    // user_identity, so frame its per-user units alongside the clientConfig node.
                    // Mirrors the CREATE_ORGANIZATION backing-group precedent below. perUserUnits
                    // self-gates the role/group set units (empty-set skip), so a roleless SA user
                    // frames just its user_identity — byte-identical to the Part-A-materialized SA
                    // user the scratch-replay framing pass and the live distribution pass both see.
                    if (c.isServiceAccountsEnabled()) {
                        UserModel sa = session.users().getServiceAccount(c);
                        if (sa != null) {
                            units.addAll(new RealmAttestationExporter().perUserUnits(em, sa, realmId));
                        }
                    }
                }
            }
            case "CREATE_CLIENT_SCOPE", "SET_CLIENT_SCOPE_ATTRIBUTE",
                 "UPDATE_CLIENT_SCOPE_PROPERTY" -> {
                String scopeId = firstRowKeyOr(cr, "SCOPE_ID", "ID");
                ClientScopeModel s = scopeId == null ? null : realm.getClientScopeById(scopeId);
                if (s != null) {
                    if ("CREATE_CLIENT_SCOPE".equals(action)) {
                        // COMPLETE BY CONSTRUCTION (mirrors the CREATE_CLIENT branch above): a scope
                        // created WITH inline protocol mappers FOLDS them into THIS CR — no separate
                        // ADD_PROTOCOL_MAPPER CR ever fires — so this commit is their ONLY signer. The
                        // dispatcher stamps those mapper rows with the DUMMY set stub at replay
                        // (signNestedChildSet) and there is NO multiAdmin convergence backstop, so
                        // framing only client_scope_config left client_scope_mapper_set + each
                        // protocol_mapper as TIDE-DUMMY-v1 and the first login whose active scopes
                        // include this one fail-closed in replayOrFailClosed. Frame the whole family.
                        units.addAll(clientScopeOwnedUnits(session, s, realmId, /* includeOwnedMappers */ true));
                    } else {
                        // SET_/UPDATE_: only the client_scope_config node changed; the derived
                        // mapper set/units are already real (signed at create / their own CRs).
                        units.add(RealmAttestationExporter.clientScopeConfig(s, realmId));
                    }
                }
            }
            case "CREATE_ROLE", "SET_ROLE_ATTRIBUTE" -> {
                String roleId = firstRowKeyOr(cr, "ROLE_ID", "ID");
                RoleModel r = roleId == null ? null : realm.getRoleById(roleId);
                if (r != null) {
                    if ("CREATE_ROLE".equals(action)) {
                        // COMPLETE BY CONSTRUCTION (mirrors the CREATE_CLIENT branch above): a role
                        // created WITH inline composites FOLDS them into THIS CR — no separate
                        // ADD_COMPOSITE CR ever fires — so this commit is their ONLY signer. The
                        // dispatcher stamps the composite_role rows with the DUMMY set stub at replay
                        // (signNestedChildSet) and there is NO multiAdmin convergence backstop, so
                        // framing only role_definition left role_composite_children_set as
                        // TIDE-DUMMY-v1 and every login whose closure expands this role (e.g. once it
                        // is added to default-roles-<realm>) fail-closed in replayOrFailClosed.
                        units.addAll(roleOwnedUnits(r, realmId));
                    } else {
                        // SET_ROLE_ATTRIBUTE: only the role_definition node changed; composites are
                        // governed by their own ADD/REMOVE_COMPOSITE CRs (framed as the edge-set unit).
                        units.add(RealmAttestationExporter.roleDefinition(r, realmId));
                    }
                }
            }
            case "CREATE_GROUP", "SET_GROUP_ATTRIBUTE" -> {
                String groupId = firstRowKeyOr(cr, "GROUP_ID", "ID");
                org.keycloak.models.GroupModel g = groupId == null ? null : realm.getGroupById(groupId);
                if (g != null) units.add(RealmAttestationExporter.groupDefinition(g, realmId));
            }
            case "CREATE_USER", "SET_USER_ATTRIBUTE" -> {
                String userId = firstRowKeyOr(cr, "USER_ID", "ID");
                UserModel u = userId == null ? null : session.users().getUserById(realm, userId);
                if (u != null) {
                    if ("CREATE_USER".equals(action)) {
                        // COMPLETE BY CONSTRUCTION: a freshly-created user's LOGIN replay
                        // reads its WHOLE per-user closure (user_identity + the RAW stored
                        // user_role_mapping_set + user_group_membership_set when the realm's
                        // default groups give it any). Rather than hand-listing those unit
                        // types (a maintained subset that silently misses any per-user unit
                        // the producer adds later → a new user's login fail-closes on a NULL
                        // column), DERIVE the carrier's units from the producer's OWN per-user
                        // closure — RealmAttestationExporter#perUserUnits, the SINGLE method
                        // export() itself calls to emit a user's units. So if the producer adds
                        // a per-user unit type, the carrier covers it automatically.
                        //
                        // Scope: perUserUnits returns ONLY the units whose target == THIS user
                        // (the ones that would be NULL for a fresh user); realm-metadata units
                        // are already signed and are NOT re-framed here. Built from the
                        // POST-change live model (enumerateLiveCrUnits runs post-commit) with
                        // the SAME builders + JPQL/order the login uses (default onlyAttested=
                        // false, matching the login + firstAdmin signer), so the quorum-signed
                        // CBOR is byte-identical to the login-emitted units and the VVK sig
                        // verifies over the literal envelope bytes.
                        units.addAll(new RealmAttestationExporter()
                                .perUserUnits(em, u, realmId));
                    } else {
                        // SET_USER_ATTRIBUTE: only the user_identity node changed. The
                        // user_role_mapping_set / user_group_membership_set are already real
                        // (signed at create/grant); re-framing them would needlessly re-sign
                        // already-attested units. Frame only the node that mutated.
                        units.add(RealmAttestationExporter.userIdentity(u, realmId));
                    }
                }
            }
            case "CREATE_ORGANIZATION", "UPDATE_ORGANIZATION" -> {
                AttestationUnit orgNode = buildOrganizationNodeUnit(session, realm, em, cr);
                addIfPresent(units, orgNode);
                // F10: the org node OWNS its backing group's units. Frame them with the node
                // so the carrier signs (and the distribution stamps) the SAME closure the
                // login's emitOrganizationClosure emits — post-flip these CRs are the ONLY
                // signer (no convergence backstop), so omitting them here leaves
                // GroupEntity.attestation NULL and fail-closes every member's login.
                // organization_definition.target_id == org id, so resolve the backing group
                // from the framed node's target.
                if (orgNode != null) {
                    units.addAll(orgBackingGroupUnits(realm, em, orgNode.targetId()));
                }
            }

            // ---- DERIVED owner-sets ----
            // These derived owner-sets are built by buildDerivedOwnerSetUnit, the same method
            // setUnitOwnerKey groups on and stampCoalescedSetUnits signs, so the unit framed
            // here and the unit those two act on cannot drift apart.
            case "ASSIGN_SCOPE", "REMOVE_SCOPE" ->
                    addIfPresent(units, buildDerivedOwnerSetUnit(session, realm, cr));
            case "ADD_PROTOCOL_MAPPER", "UPDATE_PROTOCOL_MAPPER", "REMOVE_PROTOCOL_MAPPER" -> {
                // The owner mapper-set FIRST (it is this action's owner-set unit, the one
                // setUnitOwnerKey groups on and stampCoalescedSetUnits signs once per batch),
                // then the per-mapper protocol_mapper unit for each mapper the change request
                // adds or updates. Framing only the set left each new mapper's own attestation
                // column unsigned, which the uniform login read rejects fail-closed.
                addIfPresent(units, buildDerivedOwnerSetUnit(session, realm, cr));
                addOwnedMapperUnits(session, units, realm, cr, action, realmId);
            }
            case "SCOPE_MAPPING_ADD", "SCOPE_MAPPING_REMOVE" ->
                    addIfPresent(units, buildDerivedOwnerSetUnit(session, realm, cr));
            case "SCOPE_ADD_ROLE", "SCOPE_REMOVE_ROLE" ->
                    addIfPresent(units, buildDerivedOwnerSetUnit(session, realm, cr));

            // ---- REALM-scoped units ----
            // REMOVE_REALM_ATTRIBUTE changes the SAME realm node a SET does (the post-change
            // realm has the attribute gone), so it must frame the SAME realm_config unit. Without
            // it the CR framed 0 units → the carrier fell back to canonicalForRegularCr's non-CBOR
            // canonical, which the ORK rejects as "envelope must be a CBOR map". Keycloak fires a
            // REMOVE_REALM_ATTRIBUTE CR when e.g. the user-registration toggle normalizes the
            // registration flow and clears the webAuthn passwordless policy attributes
            // (webAuthnPolicyAcceptableAaguids et al).
            case "SET_REALM_ATTRIBUTE", "SET_REALM_CONFIG", "REMOVE_REALM_ATTRIBUTE" ->
                    units.add(RealmAttestationExporter.realmConfig(realm, realmId));
            case "ADD_REALM_DEFAULT_GROUP", "REMOVE_REALM_DEFAULT_GROUP" ->
                    units.add(RealmAttestationExporter.realmDefaultGroupsSetStatic(realm, realmId));
            case "ORG_INVITE_MEMBER", "ORG_RESEND_INVITE" ->
                    addIfPresent(units, buildOrgDomainSetUnit(session, em, cr, realmId));

            default -> { /* edge-only actions already covered at index 0; nothing else to frame */ }
        }
        return units;
    }

    /** Resolve + build the {@code organization_definition} unit for a CREATE/UPDATE_ORGANIZATION CR. */
    private AttestationUnit buildOrganizationNodeUnit(KeycloakSession session, RealmModel realm,
                                                      EntityManager em, IgaChangeRequestEntity cr) {
        org.keycloak.organization.OrganizationProvider orgs =
                session.getProvider(org.keycloak.organization.OrganizationProvider.class);
        if (orgs == null) return null;
        String orgId = firstRowKey(cr, "ORG_ID");
        OrganizationModel org = orgId != null ? orgs.getById(orgId) : null;
        if (org == null) {
            String name = firstRowKey(cr, "ORG_NAME");
            if (name != null) {
                org = orgs.getAllStream().filter(o -> name.equals(o.getName())).findFirst().orElse(null);
            }
        }
        if (org == null) return null;
        String groupId = RealmAttestationExporter.organizationBackingGroupId(em, org.getId());
        return RealmAttestationExporter.organizationDefinition(org, groupId, realm.getId());
    }

    /**
     * The backing group's OWN producer units for an organization CR: {@code group_definition}
     * (unit 5) ALWAYS + {@code group_role_mapping_set} (unit 9) LEAF-GATED (only when the
     * group has a role-mapping row to carry the per-set sig) — EXACTLY the units the login's
     * org closure ({@code RealmAttestationExporter.emitOrganizationClosure}) emits for the
     * backing group of every org the user is a member of.
     *
     * <p>The org CR family is the ONLY stamp owner for these columns (gap analysis F10): the
     * backing group is created internally by {@code JpaOrganizationProvider}, hidden from the
     * admin group API (no CREATE_GROUP / SET_GROUP_ATTRIBUTE CR ever targets it), and
     * deliberately excluded from the ADOPT group scanner ({@code IgaUnsignedRowScanner.groups},
     * {@code g.type = 0} routes it to the ORGANIZATION path). Before this fix the org stampers
     * signed only units 16+17, so the backing group's {@code GroupEntity.attestation} stayed
     * NULL and every org member's login fail-closed on the uniform replay.
     */
    private static List<AttestationUnit> orgBackingGroupUnits(RealmModel realm, EntityManager em,
                                                              String orgId) {
        List<AttestationUnit> units = new ArrayList<>();
        String groupId = RealmAttestationExporter.organizationBackingGroupId(em, orgId);
        if (groupId == null) {
            return units;
        }
        org.keycloak.models.GroupModel backing = realm.getGroupById(groupId);
        if (backing == null) {
            return units;
        }
        units.add(RealmAttestationExporter.groupDefinition(backing, realm.getId()));
        GroupRoleMappingSetUnit roles =
                RealmAttestationExporter.groupRoleMappingSet(em, groupId, realm.getId());
        if (!roles.roleIds().isEmpty()) {
            units.add(roles);
        }
        return units;
    }

    /**
     * The FULL producer unit family a client OWNS, built from the (post-change) live model
     * via the SAME {@link RealmAttestationExporter} builders the login export uses:
     * {@code client_config} (1, first), {@code client_scope_assignment_set} (11),
     * {@code client_mapper_set} (12) and {@code scope_role_allowlist_set}/client (14),
     * plus, when {@code includeOwnedMappers}, one {@code protocol_mapper} (3) per
     * JWT-relevant mapper the client owns (the {@code jwtRelevantMapperIds} filter + sort,
     * exactly the login's emission set).
     *
     * <p>SINGLE source of truth for "what does a client own", shared by:
     * <ul>
     *   <li>{@code enumerateLiveCrUnits}' CREATE_CLIENT framing (multiAdmin lane, with
     *       mappers: the create rep's mappers are FOLDED into the CR, so no separate
     *       ADD_PROTOCOL_MAPPER CR ever signs them);</li>
     *   <li>{@code stampCreateClientUnitFamily} (firstAdmin lane, with mappers);</li>
     *   <li>{@code stampAdoptClient} (WITHOUT mappers: pre-existing mappers get their own
     *       ADOPT_PROTOCOL_MAPPER edge CRs, which stamp the per-mapper column).</li>
     * </ul>
     * so the two commit lanes and the ADOPT lane cannot drift on the client family list.
     *
     * <p>The three set units are emitted even when EMPTY: their columns live on the
     * always-present ClientEntity row (UnitColumnMapping 11/12/14), so an empty-set stamp
     * never dangles (unlike the row-carried user/group set units), and the login emits the
     * assignment/allowlist sets unconditionally.
     */
    private static List<AttestationUnit> clientOwnedUnits(KeycloakSession session, ClientModel client,
                                                          String realmId, boolean includeOwnedMappers) {
        List<AttestationUnit> units = new ArrayList<>();
        units.add(RealmAttestationExporter.clientConfig(session, client, realmId));
        units.add(RealmAttestationExporter.clientScopeAssignmentSet(client, realmId));
        units.add(RealmAttestationExporter.clientMapperSet(client, realmId));
        units.add(RealmAttestationExporter.scopeRoleAllowlistSet(
                ParentType.client, client.getId(), client, realmId));
        if (includeOwnedMappers) {
            // jwtRelevantMapperIds applies the login's JWT_BODY_IRRELEVANT_FACTORIES filter
            // AND sorts ascending, so the per-mapper unit order is deterministic across the
            // phase-1 scratch framing and the commit-time distribution (mapper ids are pinned
            // in the CR's REP_JSON, so both replays materialize identical mapper rows).
            for (String mapperId : RealmAttestationExporter.jwtRelevantMapperIds(
                    client.getProtocolMappersStream())) {
                org.keycloak.models.ProtocolMapperModel pm = client.getProtocolMapperById(mapperId);
                if (pm != null) {
                    units.add(RealmAttestationExporter.protocolMapperUnit(
                            session, pm, ParentType.client, client.getId(), realmId));
                }
            }
        }
        return units;
    }

    /**
     * A role's OWN producer units — the CREATE_ROLE parallel of {@link #clientOwnedUnits}.
     * {@code role_definition} (unit 4) ALWAYS + {@code role_composite_children_set} (unit 10)
     * LEAF-GATED: emitted only when the role is a real composite with ≥1 child, so we never frame
     * an orphan set unit with no {@code composite_role} row to stamp (byte-identical to the login
     * gate {@code RealmAttestationExporter#emitRoleCompositeChildrenSet}). A role created WITH
     * inline composites folds them into ONE CREATE_ROLE CR, so this commit is their ONLY signer;
     * framing this family is what lets the uniform login read replay the composite-children set.
     */
    private static List<AttestationUnit> roleOwnedUnits(RoleModel role, String realmId) {
        List<AttestationUnit> units = new ArrayList<>();
        units.add(RealmAttestationExporter.roleDefinition(role, realmId));
        RoleCompositeChildrenSetUnit children =
                RealmAttestationExporter.roleCompositeChildrenSet(role, realmId);
        if (!children.childRoleIds().isEmpty()) {
            units.add(children);
        }
        return units;
    }

    /**
     * A client scope's OWN producer units — the CREATE_CLIENT_SCOPE parallel of
     * {@link #clientOwnedUnits}. {@code client_scope_config} (unit 2) ALWAYS + (when
     * {@code includeOwnedMappers}) each JWT-relevant {@code protocol_mapper} (unit 3) and the
     * {@code client_scope_mapper_set} (unit 13). The mapper-set is LEAF-GATED to a non-empty
     * mapper list, byte-identical to the login gate {@code RealmAttestationExporter
     * #emitAllActiveMappers} (which emits it only when the scope has ≥1 JWT-relevant mapper). A
     * scope created WITH inline mappers folds them into ONE CREATE_CLIENT_SCOPE CR, so this commit
     * is their ONLY signer; framing this family is what lets the login read replay them.
     */
    private static List<AttestationUnit> clientScopeOwnedUnits(KeycloakSession session,
                                                               ClientScopeModel scope, String realmId,
                                                               boolean includeOwnedMappers) {
        List<AttestationUnit> units = new ArrayList<>();
        units.add(RealmAttestationExporter.clientScopeConfig(scope, realmId));
        if (includeOwnedMappers) {
            // jwtRelevantMapperIds applies the login's JWT_BODY_IRRELEVANT_FACTORIES filter AND
            // sorts ascending, so the per-mapper unit order is deterministic across the phase-1
            // scratch framing and the commit-time distribution (mapper ids are pinned in the CR's
            // REP_JSON, so both replays materialize identical mapper rows).
            List<String> mapperIds = RealmAttestationExporter.jwtRelevantMapperIds(
                    scope.getProtocolMappersStream());
            for (String mapperId : mapperIds) {
                org.keycloak.models.ProtocolMapperModel pm = scope.getProtocolMapperById(mapperId);
                if (pm != null) {
                    units.add(RealmAttestationExporter.protocolMapperUnit(
                            session, pm, ParentType.client_scope, scope.getId(), realmId));
                }
            }
            if (!mapperIds.isEmpty()) {
                units.add(RealmAttestationExporter.clientScopeMapperSet(scope, realmId));
            }
        }
        return units;
    }

    /** Resolve + build the {@code organization_domain_set} unit for an ORG_INVITE/RESEND CR. */
    private AttestationUnit buildOrgDomainSetUnit(KeycloakSession session, EntityManager em,
                                                  IgaChangeRequestEntity cr, String realmId) {
        String orgId = firstRowKey(cr, "ORG_ID");
        if (orgId == null) return null;
        org.keycloak.organization.OrganizationProvider orgs =
                session.getProvider(org.keycloak.organization.OrganizationProvider.class);
        if (orgs == null) return null;
        OrganizationModel org = orgs.getById(orgId);
        if (org == null) return null;
        return RealmAttestationExporter.organizationDomainSet(org, realmId);
    }

    private static void addIfPresent(List<AttestationUnit> units, AttestationUnit u) {
        if (u != null) units.add(u);
    }

    /**
     * Serialized form of {@link #buildAllCrUnits} — the ORDERED verbatim unit CBOR the
     * phase-1 carrier frames via {@code SetUnits(byte[][])}. Same order/length as the
     * unit list, so {@code sigs[i]} (carrier order) stamps {@code units.get(i)}'s column.
     */
    byte[][] buildAllCrUnitCbor(KeycloakSession session, RealmModel realm,
                                IgaChangeRequestEntity cr) {
        return buildAllCrUnitCbor(session, realm, cr, null);
    }

    /** {@link #buildAllCrUnitCbor} framed over a whole {@link #resolveFramingBatch} batch. */
    byte[][] buildAllCrUnitCbor(KeycloakSession session, RealmModel realm,
                                IgaChangeRequestEntity cr,
                                List<IgaChangeRequestEntity> framingBatch) {
        List<AttestationUnit> units = buildAllCrUnits(session, realm, cr, framingBatch);
        // BUILD-time gate. Every carrier, for every action type, is framed through here, so a
        // change request that could never be signed is refused at the enclave open, before any
        // admin spends an approval on it.
        requireCarrierUnitCountWithinBound(cr, units.size(), "framing");
        byte[][] out = new byte[units.size()][];
        for (int i = 0; i < units.size(); i++) {
            out[i] = units.get(i).serialize();
        }
        return out;
    }

    /**
     * Refuse a carrier that frames more units than the ork can sign in one request, naming the
     * change request, its action and the actual count so a field occurrence is immediately
     * actionable instead of an opaque {@code IndexOutOfRangeException} 500 from the ork.
     *
     * <p>Fail-closed by construction: this THROWS rather than truncating or splitting. See
     * {@link #MAX_CARRIER_UNITS} for why neither of those is available.
     *
     * @param phase {@code "framing"} when the carrier is being built, {@code "distribution"}
     *              when an already-frozen carrier is about to be signed
     */
    static void requireCarrierUnitCountWithinBound(IgaChangeRequestEntity cr,
                                                   int unitCount, String phase) {
        if (unitCount <= MAX_CARRIER_UNITS) {
            return;
        }
        throw new RuntimeException("IGA approval carrier (" + phase + "): change request "
                + cr.getId() + " (action " + cr.getActionType() + ") frames " + unitCount
                + " producer units, over the " + MAX_CARRIER_UNITS + "-unit limit for a single"
                + " signing request. The ork encodes the requested-signature count in one byte,"
                + " so a larger request cannot be signed, and the approval commits SHA-512 over"
                + " the whole draft, so the carrier cannot be split across requests either."
                + " Refusing rather than signing part of it. Split the underlying admin"
                + " operation into smaller change requests (for example add the protocol"
                + " mappers in several requests instead of one).");
    }

    /**
     * Apply the CR's per-row member delta to a pre-change owner set, in PRODUCER sort
     * order. {@code addAction=true} → JOIN/GRANT/ADD (member ids appended iff absent);
     * {@code addAction=false} → LEAVE/REVOKE/REMOVE (member ids dropped). The result is
     * sorted ascending to byte-match the producer's {@code ORDER BY} emission (the VVK
     * sig is verified over the LITERAL envelope bytes, so member ORDER is load-bearing).
     */
    private static List<String> applyMemberDelta(List<String> preSet,
                                                 LinkedHashSet<String> deltaMembers,
                                                 boolean addAction) {
        List<String> members = new ArrayList<>(preSet);
        if (addAction) {
            for (String m : deltaMembers) {
                if (!members.contains(m)) {
                    members.add(m);
                }
            }
        } else {
            members.removeAll(deltaMembers);
        }
        members.sort(Comparator.naturalOrder());
        return members;
    }

    /**
     * {@code user_group_membership_set} (unit 14) — owner = user; member = group id.
     * Pre-set read via {@link RealmAttestationExporter#userGroupMembershipSet} (unfiltered,
     * onlyAttested=false) ± the CR's JOIN/LEAVE delta, then re-serialized.
     */
    UserGroupMembershipSetUnit buildUserGroupMembershipSetUnit(KeycloakSession session, RealmModel realm,
                                                       IgaChangeRequestEntity cr) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        boolean addAction = ACTION_JOIN_GROUPS.equals(cr.getActionType());

        String userId = cr.getEntityId();
        LinkedHashSet<String> deltaGroups = new LinkedHashSet<>();
        for (Map<String, Object> row : rows) {
            String rowUser = str(row, ROW_USER);
            if (userId == null) {
                userId = rowUser;
            }
            if (rowUser != null && rowUser.equals(userId)) {
                String groupId = str(row, ROW_GROUP);
                if (groupId != null) {
                    deltaGroups.add(groupId);
                }
            }
        }
        if (userId == null) {
            throw new RuntimeException("IGA firstAdmin sign: " + cr.getActionType() + " CR "
                    + cr.getId() + " carries no resolvable USER for user_group_membership_set");
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<String> groupIds = applyMemberDelta(
                RealmAttestationExporter.userGroupMembershipSet(em, userId, false),
                deltaGroups, addAction);
        return new UserGroupMembershipSetUnit(realm.getId(), userId, groupIds);
    }

    /**
     * {@code group_role_mapping_set} (unit 10) — owner = group; member = role id.
     * Pre-set via {@link RealmAttestationExporter#groupRoleMappingSet} ± the CR's
     * GROUP_GRANT/REVOKE_ROLES delta, re-serialized.
     */
    GroupRoleMappingSetUnit buildGroupRoleMappingSetUnit(KeycloakSession session, RealmModel realm,
                                                    IgaChangeRequestEntity cr) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        boolean addAction = ACTION_GROUP_GRANT_ROLES.equals(cr.getActionType());

        String groupId = cr.getEntityId();
        LinkedHashSet<String> deltaRoles = new LinkedHashSet<>();
        for (Map<String, Object> row : rows) {
            String rowGroup = str(row, ROW_GROUP);
            if (groupId == null) {
                groupId = rowGroup;
            }
            if (rowGroup != null && rowGroup.equals(groupId)) {
                String roleId = str(row, ROW_ROLE);
                if (roleId != null) {
                    deltaRoles.add(roleId);
                }
            }
        }
        if (groupId == null) {
            throw new RuntimeException("IGA firstAdmin sign: " + cr.getActionType() + " CR "
                    + cr.getId() + " carries no resolvable GROUP for group_role_mapping_set");
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        GroupRoleMappingSetUnit preUnit = RealmAttestationExporter.groupRoleMappingSet(
                em, groupId, realm.getId());
        List<String> roleIds = applyMemberDelta(preUnit.roleIds(), deltaRoles, addAction);
        return new GroupRoleMappingSetUnit(realm.getId(), groupId, roleIds);
    }

    /**
     * {@code role_composite_children_set} (unit 9) — owner = parent (composite) role;
     * member = child role id. Pre-set read live from the model via
     * {@link RealmAttestationExporter#roleCompositeChildrenSet} ± the CR's
     * ADD/REMOVE_COMPOSITE delta, re-serialized. The parent role already exists at commit
     * time; only the composite edge is being added/removed, so the model read is valid.
     */
    RoleCompositeChildrenSetUnit buildRoleCompositeChildrenSetUnit(KeycloakSession session, RealmModel realm,
                                                         IgaChangeRequestEntity cr) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        boolean addAction = ACTION_ADD_COMPOSITE.equals(cr.getActionType());

        String parentRoleId = cr.getEntityId();
        LinkedHashSet<String> deltaChildren = new LinkedHashSet<>();
        for (Map<String, Object> row : rows) {
            String rowParent = str(row, ROW_COMPOSITE);
            if (parentRoleId == null) {
                parentRoleId = rowParent;
            }
            if (rowParent != null && rowParent.equals(parentRoleId)) {
                String childRoleId = str(row, ROW_CHILD_ROLE);
                if (childRoleId != null) {
                    deltaChildren.add(childRoleId);
                }
            }
        }
        if (parentRoleId == null) {
            throw new RuntimeException("IGA firstAdmin sign: " + cr.getActionType() + " CR "
                    + cr.getId() + " carries no resolvable COMPOSITE parent role for "
                    + "role_composite_children_set");
        }
        RoleModel parent = realm.getRoleById(parentRoleId);
        if (parent == null) {
            throw new RuntimeException("IGA firstAdmin sign: " + cr.getActionType() + " CR "
                    + cr.getId() + " parent role " + parentRoleId + " not found");
        }
        RoleCompositeChildrenSetUnit preUnit =
                RealmAttestationExporter.roleCompositeChildrenSet(parent, realm.getId());
        List<String> childIds = applyMemberDelta(preUnit.childRoleIds(), deltaChildren, addAction);
        return new RoleCompositeChildrenSetUnit(realm.getId(), parentRoleId, childIds);
    }

    // -------------------------------------------------------------------------
    // PR-A.2: POST-replay per-unit-type column stamping (uniform Design B)
    // -------------------------------------------------------------------------

    /**
     * <b>POST-replay producer-envelope column stamping.</b> Called from
     * {@code IgaAdminResource.commit} AFTER the dispatcher/extension has applied the CR
     * (the live entity now exists), in the SAME JPA transaction as the replay. For the
     * remaining producer attestation-unit types (the NODE units, the DERIVED owner-sets,
     * and the realm-scoped units), this signs the SAME shared
     * {@link RealmAttestationExporter} producer envelope the login/export path emits and
     * stamps it onto that unit type's DEDICATED attestation column (added in PR-A) —
     * so commit bytes == login bytes by construction and the ork TVE re-derives identical
     * bytes.
     *
     * <p>Distinct from {@link #combineFinal}, which runs PRE-replay and returns the ONE
     * signature the dispatcher fans onto the edge/node {@code ATTESTATION} column. The
     * node/derived/realm units have NO clean PRE-replay seam (a {@code CREATE_*} entity
     * does not exist yet, and a derived set's owner-side column is separate from the
     * edge), so they are stamped here instead, from the committed live state.
     *
     * <p>No-op unless the resolved attestor is set-signing (tide). Best-effort per unit
     * type — a build/stamp failure for one unit type is logged and skipped rather than
     * aborting an already-applied commit (the row simply keeps a NULL per-unit column),
     * EXCEPT a real-signing-capable VVK ceremony failure, which is fail-closed inside
     * {@link #signProducerEnvelope}.
     */
    public void stampProducerUnitColumns(KeycloakSession session, RealmModel realm,
                                         IgaChangeRequestEntity cr) {
        String mode = resolveMode(session, realm);
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        String action = cr.getActionType();

        // The admin-policy threshold re-sign CR touches NO producer attestation unit — its
        // commit Policy:1-signs the admin Policy and installs the IGA_ROLE_POLICY row
        // (replayRegenAdminPolicy), nothing more. It DOES carry a REQUEST_MODEL carrier, so
        // without this guard the multiAdmin-distribution branch below would wrongly treat that
        // carrier as a framed producer-unit request. No-op here.
        if (ACTION_REGEN_ADMIN_POLICY.equals(action)) {
            return;
        }
        // Same for a Tide policy create: its carrier is a PolicySignRequest, signed in the
        // replay (signTidePolicy), and it touches no producer unit.
        if (ACTION_CREATE_TIDE_POLICY.equals(action)) {
            return;
        }

        // CREATE_CLIENT mapper-visibility realignment. RepresentationToModel.createClient
        // (run by the replay above, in THIS commit tx) reads the client's protocol-mapper
        // stream to strip the built-in defaults BEFORE adding the CR's own mappers, so a
        // cached ClientAdapter in this session can still report ZERO protocol mappers. That
        // makes BOTH the multiAdmin phase-2 distribution (buildAllCrUnits over the live model)
        // and the firstAdmin clientOwnedUnits stamp below enumerate the client WITHOUT its
        // protocol_mapper units — diverging from the phase-1 SCRATCH carrier (a fresh nested
        // session that DID see the mappers and framed them). The fallout: the protocol_mapper
        // columns keep the DUMMY the replay's signNestedChildSet wrote, and (multiAdmin) the
        // shorter live list index-misaligns against the longer carrier. Invalidate the client
        // so every live read in this commit session (this method's stampers AND the trailing
        // convergeAfterCommit) re-reads its protocol mappers from the DB, where the replay
        // persisted them — realigning phase-2 with the phase-1 carrier. No-op on a non-cached
        // realm (the JPA model is already fresh).
        if ("CREATE_CLIENT".equals(action)) {
            org.keycloak.models.cache.CacheRealmProvider clientCache =
                    session.getProvider(org.keycloak.models.cache.CacheRealmProvider.class);
            if (clientCache != null) {
                ClientModel created = resolveClientForStamp(realm, cr);
                if (created != null) {
                    clientCache.registerClientInvalidation(
                            created.getId(), created.getClientId(), realm.getId());
                }
            }
        }

        // Same visibility realignment for the protocol-mapper CRs: the replay added/updated/
        // removed a mapper on the owner (client OR client_scope) in THIS commit tx, but a cached
        // owner adapter can report the STALE mapper set/config. Invalidate the owner so the live
        // stamp/distribution below (and the phase-2 enumeration) re-reads the current mappers
        // from the DB — matching the fresh phase-1 scratch carrier. No-op on a non-cached realm.
        if ("ADD_PROTOCOL_MAPPER".equals(action) || "UPDATE_PROTOCOL_MAPPER".equals(action)
                || "REMOVE_PROTOCOL_MAPPER".equals(action)) {
            org.keycloak.models.cache.CacheRealmProvider ownerCache =
                    session.getProvider(org.keycloak.models.cache.CacheRealmProvider.class);
            if (ownerCache != null) {
                String clientUuid = firstRowKey(cr, "CLIENT_UUID");
                String scopeId = firstRowKey(cr, "CLIENT_SCOPE_ID");
                if (clientUuid != null) {
                    ClientModel owner = realm.getClientById(clientUuid);
                    if (owner != null) {
                        ownerCache.registerClientInvalidation(
                                owner.getId(), owner.getClientId(), realm.getId());
                    }
                } else if (scopeId != null) {
                    ownerCache.registerClientScopeInvalidation(scopeId, realm.getId());
                }
            }
        }

        // multiAdmin distribution. Post-flip the firstAdmin pack is burned, so the
        // node/derived/realm/org stampers below would only stub (signProducerEnvelope's
        // multiAdmin branch → DUMMY_SIG_PREFIX). Instead, on a real-signing-capable
        // multiAdmin realm sign the phase-1 collected-doken carrier ONCE via the
        // Policy:1 quorum and distribute the per-unit sigs to each framed unit's column.
        // The unit set + order is RE-DERIVED from the SAME enumerateLiveCrUnits the phase-1
        // carrier framed (over the now-post-change live model), so sigs[i] (carrier order)
        // lands on units.get(i)'s column (each unit IS its own column descriptor via
        // UnitColumnMapping). Returns after distributing so the per-action stub stampers
        // never overwrite a real sig.
        //
        // GATED on a carrier being present (cr.getRequestModel() != null): this is the
        // two-phase Policy:1 commit path. ADOPT CRs (the toggle-on closure) are committed via
        // bulk-authorize WITHOUT a phase-1 carrier, so they are NOT Policy:1-signable here —
        // they fall through to their dedicated ADOPT stampers below (whose signProducerEnvelope
        // stub remains the not-yet-capable fallback for those).
        if (MODE_MULTI_ADMIN.equals(mode) && isRealSigningCapable(realm)
                && cr.getRequestModel() != null && !cr.getRequestModel().isBlank()
                && !action.startsWith("ADOPT_")) {
            distributeMultiAdminUnitSigs(session, realm, em, cr);
            return;
        }

        try {
            switch (action) {
                // ---- NODE units: re-stamp the owner's node column with the real envelope ----
                // CREATE_CLIENT stamps the client's FULL owned unit family (config + the three
                // derived owner-sets + each folded protocol_mapper), NOT just the node: the
                // default-scope attachments and any rep-carried mappers are FOLDED into this CR
                // (isOnClientCreationPath), so no ASSIGN_SCOPE / ADD_PROTOCOL_MAPPER CR ever
                // signs them and this commit is their ONLY signer. Same family the multiAdmin
                // lane frames (enumerateLiveCrUnits) via the shared clientOwnedUnits enumerator.
                case "CREATE_CLIENT" -> {
                        stampCreateClientUnitFamily(session, realm, mode, em, cr);
                        // Part B3: also stamp the SA user's user_identity when the client has
                        // serviceAccountsEnabled. Self-gates (no-op for non-SA clients), so safe
                        // to call unconditionally for every client CR.
                        stampServiceAccountUserIfPresent(session, realm, mode, em, cr);
                }
                case "SET_CLIENT_ATTRIBUTE", "UPDATE_CLIENT_WEB_ORIGINS",
                     "UPDATE_CLIENT_REDIRECT_URIS", "UPDATE_CLIENT_PROPERTY" -> {
                        stampClientConfig(session, realm, mode, em, cr);
                        // Part B3: also stamp the SA user's user_identity when the client has
                        // serviceAccountsEnabled. Self-gates (no-op for non-SA clients / SA-less
                        // UPDATE rows), so safe to call unconditionally for every client CR.
                        stampServiceAccountUserIfPresent(session, realm, mode, em, cr);
                }
                case "CREATE_CLIENT_SCOPE" ->
                        stampCreateClientScopeUnitFamily(session, realm, mode, em, cr);
                case "SET_CLIENT_SCOPE_ATTRIBUTE", "UPDATE_CLIENT_SCOPE_PROPERTY" ->
                        stampClientScopeConfig(session, realm, mode, em, cr);
                case "CREATE_ROLE" ->
                        stampCreateRoleUnitFamily(session, realm, mode, em, cr);
                case "SET_ROLE_ATTRIBUTE" ->
                        stampRoleDefinition(session, realm, mode, em, cr);
                case "CREATE_GROUP", "SET_GROUP_ATTRIBUTE" ->
                        stampGroupDefinition(session, realm, mode, em, cr);
                case "CREATE_USER", "SET_USER_ATTRIBUTE" ->
                        stampUserIdentity(session, realm, mode, em, cr);
                case "CREATE_ORGANIZATION", "UPDATE_ORGANIZATION" ->
                        stampOrganizationNode(session, realm, mode, em, cr);

                // ---- DERIVED sets: re-sign the owner's set into the owner's set column ----
                case "ASSIGN_SCOPE", "REMOVE_SCOPE" ->
                        stampClientScopeAssignmentSet(session, realm, mode, em, cr);
                case "ADD_PROTOCOL_MAPPER", "UPDATE_PROTOCOL_MAPPER" ->
                        stampMapperClosure(session, realm, mode, em, cr);
                case "REMOVE_PROTOCOL_MAPPER" ->
                        stampMapperSet(session, realm, mode, em, cr);
                case "SCOPE_MAPPING_ADD", "SCOPE_MAPPING_REMOVE" ->
                        stampScopeRoleAllowlistClient(session, realm, mode, em, cr);
                case "SCOPE_ADD_ROLE", "SCOPE_REMOVE_ROLE" ->
                        stampScopeRoleAllowlistScope(session, realm, mode, em, cr);

                // ---- REALM-scoped units ----
                // REMOVE_REALM_ATTRIBUTE re-signs/stamps the SAME realm_config column as a SET
                // (post-change realm node), keeping framing == distribution for the realm node.
                case "SET_REALM_ATTRIBUTE", "SET_REALM_CONFIG", "REMOVE_REALM_ATTRIBUTE" ->
                        stampRealmConfig(session, realm, mode, em, cr);
                case "ADD_REALM_DEFAULT_GROUP", "REMOVE_REALM_DEFAULT_GROUP" ->
                        stampRealmDefaultGroupsSet(session, realm, mode, em, cr);
                case "ORG_INVITE_MEMBER", "ORG_RESEND_INVITE" ->
                        stampOrgDomainSet(session, realm, mode, em, cr);

                // ---- ADOPT node CRs: stamp the producer column(s) the adopted entity OWNS ----
                // The manual-signing redesign (2026-06-06) makes the toggle-on ADOPT CRs the
                // ONLY path that signs the login closure (no toggle-time backfill). Committing an
                // ADOPT_<node> CR must therefore stamp the SAME producer per-unit columns the
                // uniform login read replays — for the entity that CR targets. Each node owns a
                // small, fixed family of producer units (its own columns); we build them from the
                // live (now-attested) entity via the shared RealmAttestationExporter helpers, sign
                // each envelope, and stamp via UnitColumnMapping (which fans the set columns across
                // every owner row, matching the dispatcher). Other entities' own units are stamped
                // by THEIR ADOPT CRs — a node ADOPT only stamps what the node owns.
                case "ADOPT_USER" -> stampAdoptUser(session, realm, mode, em, cr);
                case "ADOPT_ROLE" -> stampAdoptRole(session, realm, mode, em, cr);
                case "ADOPT_GROUP" -> stampAdoptGroup(session, realm, mode, em, cr);
                case "ADOPT_CLIENT" -> stampAdoptClient(session, realm, mode, em, cr);
                case "ADOPT_CLIENT_SCOPE" -> stampAdoptClientScope(session, realm, mode, em, cr);
                case "ADOPT_ORGANIZATION" -> stampAdoptOrganization(session, realm, mode, em, cr);
                // ADOPT_REALM stamps the realm-scoped producer columns (realm_config #0,
                // realm_default_groups_set #15, realm_default_roles_set #18). Deferred via
                // signAndStampUnit like the node ADOPTs — NOT the shared stampRealm* stampers,
                // which are also used by the live SET_REALM_CONFIG / ADD_REALM_DEFAULT_GROUP
                // commits and MUST keep real per-commit signing (no convergence backstop).
                case "ADOPT_REALM" -> {
                    String rid = realm.getId();
                    signAndStampUnit(session, realm, mode, em,
                            RealmAttestationExporter.realmConfig(realm, rid));
                    signAndStampUnit(session, realm, mode, em,
                            RealmAttestationExporter.realmDefaultGroupsSetStatic(realm, rid));
                    signAndStampUnit(session, realm, mode, em,
                            RealmAttestationExporter.realmDefaultRolesSetStatic(realm, rid));
                }
                // ADOPT_PROTOCOL_MAPPER: the only edge ADOPT that owns a dedicated producer column
                // (protocol_mapper, id=mapperId). The other edge ADOPTs (composite-role,
                // scope↔client, scope→role, default-scope, scope-mapping) feed into SET units
                // (role_composite_children_set / client_scope_assignment_set / scope_role_allowlist_set)
                // that are stamped by the OWNING node's ADOPT CR, so they need no separate stamp here.
                case "ADOPT_PROTOCOL_MAPPER" -> stampAdoptProtocolMapper(session, realm, mode, em, cr);

                default -> { /* edge sets already covered by combineFinal fan-out; no-op */ }
            }
        } catch (RuntimeException fatal) {
            // Fail-closed VVK ceremony failures (real-signing realm) propagate; everything
            // else was already swallowed inside the per-unit stampers.
            throw fatal;
        }
    }

    // -------------------------------------------------------------------------
    // Coalesced per-(unit type, owner) SET-unit stamp + post-stamp verification
    // -------------------------------------------------------------------------

    /**
     * <b>Coalesced edge-SET stamp.</b> Sign and stamp EXACTLY ONE signature per
     * {@code (unit type, owner)} over the owner's FINAL committed member set, for a whole
     * batch of already-replayed change requests.
     *
     * <p>The owner-keyed fan-out ({@code IgaReplayDispatcher#stampOwnerSetFanOut}) writes
     * one signature onto EVERY row sharing the owner key and carries no member predicate,
     * so a second CR against the same owner replaces the first CR's signature. Each CR's
     * own {@code combineFinal} signature is computed PRE-replay over {@code pre-set ±
     * that CR's delta}, so when a batch applies several CRs against one owner inside a
     * single transaction the surviving column commits to a set the database no longer
     * holds and the ork rejects the unit at token issue. Signing per-CR is therefore not
     * expressible for a batch; the set must be signed ONCE, after every replay, over the
     * post-batch state.
     *
     * <p>Runs AFTER the caller's replay loop. The pending writes are flushed first so the
     * owner-set reads observe every sibling CR's model write, then each CR's edge-set unit
     * is re-derived from the LIVE (post-batch) model ({@link #buildEdgeSetUnit}'s
     * {@code pre-set ± delta} is idempotent once the delta is applied) and grouped by
     * {@code unit.type()}+{@code unit.targetId()}. Every distinct owner set is signed in ONE
     * batched ceremony ({@link #signProducerEnvelopes}) and stamped through
     * {@link UnitColumnMapping} (the same owner fan-out the dispatcher and the login read
     * use), then verified via {@link #verifyStampedSetUnit}.
     *
     * <p>RE-SIGNS ONLY WHERE {@link #signProducerEnvelopes} IS THE AUTHORITATIVE SIGNER, i.e.
     * where it takes its REAL branch ({@link #MODE_FIRST_ADMIN} on a
     * {@link #isRealSigningCapable} realm) or where nothing real exists to overwrite (a
     * not-capable dev/test realm, where every signer stubs). On a real-signing-capable
     * multiAdmin realm the authoritative signer for these edge sets is the Policy:1 ceremony
     * {@link #sign} routes to ({@code signMultiAdminUnitViaPolicy}) and, for a carrier CR,
     * {@link #distributeMultiAdminUnitSigs}; both produce a real 64-byte VVK signature under
     * {@link #FIRSTADMIN_SIG_PREFIX}, whereas {@link #signProducerEnvelopes} would return the
     * {@link #DUMMY_SIG_PREFIX} stub. Re-signing there would DESTROY a valid signature and
     * break the next token mint, so that lane is audited ({@link #auditStampedSetUnits}) and
     * left alone. Non-edge action types carry no owner set and are ignored, so the caller may
     * pass its whole batch.
     */
    public void stampCoalescedSetUnits(KeycloakSession session, RealmModel realm,
                                       List<IgaChangeRequestEntity> crs) {
        if (crs == null || crs.isEmpty()) {
            return;
        }
        String mode = resolveMode(session, realm);
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        em.flush();

        java.util.LinkedHashMap<String, IgaChangeRequestEntity> crByOwner = new java.util.LinkedHashMap<>();
        java.util.LinkedHashMap<String, AttestationUnit> unitByOwner = new java.util.LinkedHashMap<>();
        for (IgaChangeRequestEntity cr : crs) {
            // Edge sets AND derived owner-sets (the mapper sets): both are owner-keyed fan-outs
            // with no member predicate, so both must be signed ONCE over the post-batch state
            // rather than once per contributing change request.
            AttestationUnit unit = buildOwnerSetUnit(session, realm, cr);
            if (unit == null) {
                continue;
            }
            String owner = unit.unitType() + '|' + unit.targetId();
            crByOwner.put(owner, cr);
            unitByOwner.put(owner, unit);
        }
        if (unitByOwner.isEmpty()) {
            return;
        }
        List<String> owners = new ArrayList<>(unitByOwner.keySet());

        if (!isAuthoritativeSetSigner(realm, mode)) {
            auditStampedSetUnits(em, realm, owners, unitByOwner, crByOwner);
            invalidateStaleSetUnitCarriers(session, realm, em, owners, framingBatchIds(crs));
            return;
        }

        byte[][] envelopes = new byte[owners.size()][];
        for (int i = 0; i < owners.size(); i++) {
            envelopes[i] = unitByOwner.get(owners.get(i)).serialize();
        }
        String[] sigs = signProducerEnvelopes(session, realm, mode, envelopes);
        for (int i = 0; i < owners.size(); i++) {
            String owner = owners.get(i);
            AttestationUnit unit = unitByOwner.get(owner);
            int rows = UnitColumnMapping.stamp(em, unit, sigs[i]);
            if (rows == 0) {
                // The owner set has no rows left to carry a signature (e.g. a revoke that
                // removed the last member). The login read emits no unit for it either, so a
                // 0-row stamp is a coverage no-op, not an error, and there is nothing to
                // verify. Matches UnitColumnMapping.stamp's contract and the identical
                // treatment in distributeMultiAdminUnitSigs.
                log.debugf("IGA set-unit coalescing: unit %s (target=%s) stamped 0 rows in realm %s",
                        unit.unitType(), unit.targetId(), realm.getName());
                continue;
            }
            verifyStampedSetUnit(session, realm, em, crByOwner.get(owner), envelopes[i], sigs[i]);
        }
        log.debugf("IGA set-unit coalescing: stamped %d owner set(s) from %d change request(s) "
                + "in realm %s.", owners.size(), crs.size(), realm.getName());
    }

    /**
     * Read-only pass for the lane this class does NOT sign (a real-signing-capable multiAdmin
     * realm, whose edge sets are signed by the Policy:1 ceremony). Re-reads each owner's
     * column through {@link UnitColumnMapping} and WARNS when it is not a replayable 64-byte
     * VVK signature, which is what {@code IgaAttestationExporterProvider.replayOrFailClosed}
     * will reject at the next token mint.
     *
     * <p>Deliberately does NOT throw: this commit did not write those values, so a stub there
     * is a pre-existing coverage gap in another signer (the class of defect fixed for
     * {@code REVOKE_ROLES} in 6ce18e5), not something this change introduced. Failing the
     * commit closed on it would block admins on a condition they cannot resolve from here.
     */
    /**
     * The eight edge actions whose commit signs a per-(table, owner) SET unit. Kept as a list
     * so the pending-CR lookups below can filter server-side; {@link #isProducerEnvelopeSignedAction}
     * remains the single predicate.
     */
    public static final List<String> EDGE_SET_ACTION_TYPES = List.of(
            ACTION_GRANT_ROLES, ACTION_REVOKE_ROLES,
            ACTION_JOIN_GROUPS, ACTION_LEAVE_GROUPS,
            ACTION_GROUP_GRANT_ROLES, ACTION_GROUP_REVOKE_ROLES,
            ACTION_ADD_COMPOSITE, ACTION_REMOVE_COMPOSITE);

    /**
     * The DERIVED owner-set actions: not edge actions, but they perturb an owner-keyed set the
     * same way, so they carry the same frozen-carrier hazard. THE single source of truth for
     * {@link #isDerivedOwnerSetAction}, so the predicate and the server-side action-type filter
     * below cannot drift apart.
     */
    public static final List<String> DERIVED_OWNER_SET_ACTION_TYPES = List.of(
            "ADD_PROTOCOL_MAPPER", "UPDATE_PROTOCOL_MAPPER", "REMOVE_PROTOCOL_MAPPER",
            "ASSIGN_SCOPE", "REMOVE_SCOPE",
            "SCOPE_MAPPING_ADD", "SCOPE_MAPPING_REMOVE",
            "SCOPE_ADD_ROLE", "SCOPE_REMOVE_ROLE");

    /**
     * EVERY action whose commit perturbs an owner set, edge or derived.
     *
     * <p>This is the list the PENDING-change-request lookups must filter on. Both of them
     * ({@link #resolveFramingBatch}, which decides what a phase-1 carrier is framed over, and
     * {@link #invalidateStaleSetUnitCarriers}, which clears a sibling's carrier after a commit
     * moved their shared owner) previously filtered on {@link #EDGE_SET_ACTION_TYPES} alone. A
     * pending mapper or scope change request was therefore never returned by either query, so
     * even once {@link #setUnitOwnerKey} resolved its owner it could not be batched with its
     * siblings and its stale carrier was never invalidated: it would still commit a quorum
     * signature over a member set the database no longer held.
     */
    public static final List<String> OWNER_SET_ACTION_TYPES =
            java.util.stream.Stream.concat(
                            EDGE_SET_ACTION_TYPES.stream(),
                            DERIVED_OWNER_SET_ACTION_TYPES.stream())
                    .collect(java.util.stream.Collectors.toUnmodifiableList());

    /**
     * Does this realm sign edge sets from a doken-bound approval carrier whose unit bytes are
     * FROZEN at approval time? True for a real-signing-capable multiAdmin realm, whose
     * {@code signMultiAdminUnitsViaPolicy} replays {@code ModelRequest.FromBytes(carrier)}
     * VERBATIM: the ORK signs the bytes the enclave framed, not the bytes the commit re-derives.
     * A carrier is therefore only valid while the owner's set is still what it was at approval.
     *
     * <p>The exact complement of {@link #isAuthoritativeSetSigner}: on every other realm this
     * class re-signs from committed state, so no approval-time freeze applies.
     */
    public static boolean usesFrozenApprovalCarrier(RealmModel realm, String mode) {
        return !isAuthoritativeSetSigner(realm, mode);
    }

    /** {@link #usesFrozenApprovalCarrier} for a caller that has not resolved the mode. */
    public static boolean usesFrozenApprovalCarrier(KeycloakSession session, RealmModel realm) {
        return usesFrozenApprovalCarrier(realm, resolveMode(session, realm));
    }

    /**
     * The {@code (unit type, owner)} key of the edge set a CR perturbs, or {@code null} when it
     * perturbs none or its owner cannot be resolved. Safe to call BEFORE the replay: the unit
     * builder is {@code pre-set ± delta}, which yields the same owner either way.
     */
    public String setUnitOwnerKey(KeycloakSession session, RealmModel realm,
                                  IgaChangeRequestEntity cr) {
        if (cr == null) {
            return null;
        }
        try {
            AttestationUnit unit = buildOwnerSetUnit(session, realm, cr);
            return unit == null ? null : unit.unitType() + '|' + unit.targetId();
        } catch (RuntimeException unresolvable) {
            // An owner we cannot resolve cannot be contested either; the CR will fail on its
            // own merits in the commit gate.
            log.debugf(unresolvable, "IGA set-unit owner unresolvable for CR %s (action %s)",
                    cr.getId(), cr.getActionType());
            return null;
        }
    }

    /**
     * Owners that MORE THAN ONE change request in {@code crs} would perturb, as
     * {@code owner key -> contributing CR ids} in batch order. Empty when every owner has a
     * single contributor.
     *
     * <p>On a {@link #usesFrozenApprovalCarrier} realm a contested owner CANNOT be committed as
     * a batch: every contributor's carrier froze the owner's set at approval time as
     * {@code pre + that CR's own delta}, so whichever commits second stamps a quorum signature
     * over a set the database no longer holds. No re-ordering, no session boundary and no
     * re-derivation at commit can repair that, because the signed bytes are not an input to the
     * commit; only a fresh approval over the projected final set can.
     */
    public Map<String, List<String>> findContestedSetOwners(KeycloakSession session, RealmModel realm,
                                                            List<IgaChangeRequestEntity> crs) {
        Map<String, List<String>> byOwner = new java.util.LinkedHashMap<>();
        for (IgaChangeRequestEntity cr : crs) {
            String owner = setUnitOwnerKey(session, realm, cr);
            if (owner != null) {
                byOwner.computeIfAbsent(owner, k -> new ArrayList<>()).add(cr.getId());
            }
        }
        Map<String, List<String>> contested = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, List<String>> e : byOwner.entrySet()) {
            if (e.getValue().size() > 1) {
                contested.put(e.getKey(), e.getValue());
            }
        }
        return contested;
    }

    // -------------------------------------------------------------------------
    // Framing batches: the approval-time answer to the frozen-carrier hazard
    // -------------------------------------------------------------------------

    /**
     * The deterministic order a batch of change requests commits in: DELETE_REALM strictly
     * last, a RAISING REGEN_ADMIN_POLICY last among the rest, every other change request keeping
     * its selection order (a STABLE sort). This is the order the bulk drain applies, and phase-1
     * framing replays the batch in the SAME order so the framed bytes are the bytes the
     * commit produces.
     *
     * <p>Only a RAISING policy needs to go last: it re-gates the pending assignments upward and
     * would strand them. A LOWERING policy sorts with everything else, because holding it behind
     * the revokes it accompanies is what strands the realm: the revokes remove the very approvers
     * the policy commit needs. See {@link #regenRaisesThreshold}.
     */
    public static final Comparator<IgaChangeRequestEntity> BULK_COMMIT_ORDER =
            Comparator.comparingInt(c -> {
                String at = c.getActionType();
                if (ACTION_DELETE_REALM.equals(at)) return 2;
                if (ACTION_REGEN_ADMIN_POLICY.equals(at) && regenRaisesThreshold(c)) return 1;
                return 0;
            });

    /**
     * The change requests whose replay a phase-1 carrier for {@code cr} must assume: every
     * currently-approvable PENDING change request that perturbs the SAME per-(unit type,
     * owner) set, {@code cr} included, in {@link #BULK_COMMIT_ORDER}.
     *
     * <p>Each edge change request perturbs exactly ONE owner set, so "shares an owner with"
     * partitions the pending pool into disjoint groups and the group of {@code cr} is simply
     * everything sharing its owner key, with no transitive closure to walk. Framing over the whole
     * group is what makes two change requests against one owner frame byte-identical units for
     * it; per-request framing cannot, because the carrier freezes what it framed.
     *
     * <p>Returns a single-element list for a change request that perturbs no owner set or has
     * no siblings, so the uncontested path frames exactly as before.
     */
    public List<IgaChangeRequestEntity> resolveFramingBatch(KeycloakSession session, RealmModel realm,
                                                            IgaChangeRequestEntity cr) {
        String owner = setUnitOwnerKey(session, realm, cr);
        if (owner == null) {
            return List.of(cr);
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<IgaChangeRequestEntity> pending = new IgaChangeRequestService(em, session)
                .listPendingByActionTypeIn(realm.getId(), OWNER_SET_ACTION_TYPES, null, CARRIER_SWEEP_LIMIT);
        List<IgaChangeRequestEntity> batch = new ArrayList<>();
        boolean selfIncluded = false;
        for (IgaChangeRequestEntity other : pending) {
            if (!owner.equals(setUnitOwnerKey(session, realm, other))) {
                continue;
            }
            batch.add(other);
            selfIncluded |= cr.getId().equals(other.getId());
        }
        if (!selfIncluded) {
            batch.add(cr);
        }
        if (batch.size() <= 1) {
            return List.of(cr);
        }
        batch.sort(BULK_COMMIT_ORDER);
        return batch;
    }

    /**
     * Members of {@code cr}'s recorded framing batch whose replay can never happen, so the
     * model state its carrier was framed over is unreachable: a member that no longer exists,
     * belongs to another realm, or was denied or cancelled. A member that is still PENDING or
     * already APPROVED is reachable (it will apply, or has).
     *
     * <p>Empty for a carrier with no framing batch, and empty in the ordinary case where a
     * change request filed later merely joined the owner: that newcomer frames its OWN
     * superset batch and waits, it does not move this one.
     */
    public List<String> unreachableFramingBasis(KeycloakSession session, RealmModel realm,
                                                IgaChangeRequestEntity cr) {
        List<String> memberIds = cr.getRequestBatchList();
        if (memberIds.isEmpty()) {
            return List.of();
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        List<String> unreachable = new ArrayList<>();
        for (String memberId : memberIds) {
            IgaChangeRequestEntity member = em.find(IgaChangeRequestEntity.class, memberId);
            if (member == null || !realm.getId().equals(member.getRealmId())
                    || !("PENDING".equals(member.getStatus()) || "APPROVED".equals(member.getStatus()))) {
                unreachable.add(memberId);
            }
        }
        if (!memberIds.contains(cr.getId())) {
            unreachable.add(cr.getId());
        }
        return unreachable;
    }

    /** The ordered member ids of a framing batch. */
    public static List<String> framingBatchIds(List<IgaChangeRequestEntity> batch) {
        List<String> ids = new ArrayList<>(batch.size());
        for (IgaChangeRequestEntity member : batch) {
            if (member != null && !ids.contains(member.getId())) {
                ids.add(member.getId());
            }
        }
        return ids;
    }

    /**
     * The identity of a framing batch: a name-based UUID over the realm and the SORTED member
     * ids. Deterministic in the member set, so two carriers framed against the same group carry
     * the same id with no cross-change-request write, and a group whose membership moved is
     * immediately distinguishable. Used for logs, error payloads and the group-equality check;
     * the authoritative membership is the persisted ordered list.
     */
    public static String framingBatchId(String realmId, List<String> memberIds) {
        if (memberIds == null || memberIds.isEmpty()) {
            return null;
        }
        List<String> sorted = new ArrayList<>(new TreeSet<>(memberIds));
        return UUID.nameUUIDFromBytes(("iga-framing-batch|" + realmId + "|" + String.join(",", sorted))
                .getBytes(StandardCharsets.UTF_8)).toString();
    }

    /** {@link #framingBatchId} of the batch a change request's carrier was framed with. */
    public static String framingBatchIdOf(IgaChangeRequestEntity cr) {
        return framingBatchId(cr.getRealmId(), cr.getRequestBatchList());
    }

    /**
     * Base64 SHA-256 over the ORDERED unit CBOR a carrier framed: the byte-provenance the
     * commit re-derives. Length-prefixed per unit so a different split of the same
     * concatenation cannot collide.
     */
    public static String framedUnitsHash(byte[][] unitCbors) {
        if (unitCbors == null || unitCbors.length == 0) {
            return null;
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] unit : unitCbors) {
                int len = unit == null ? 0 : unit.length;
                digest.update(new byte[]{
                        (byte) (len >>> 24), (byte) (len >>> 16), (byte) (len >>> 8), (byte) len});
                if (unit != null) {
                    digest.update(unit);
                }
            }
            return java.util.Base64.getEncoder().encodeToString(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * STRICT byte-provenance for the multiAdmin lane: re-derive {@code cr}'s producer units
     * from the FINAL committed model, hash them, and require the digest the phase-1 carrier
     * recorded. A match proves the frozen bytes the ork just signed are the bytes the login
     * read will re-derive; a mismatch means they are not, and stamping that quorum signature
     * would leave the owner set unverifiable at the next token mint.
     *
     * <p><b>When to call this.</b> A carrier is framed over the state after EVERY member of
     * its framing batch has applied, so this is only meaningful at the moment that basis is
     * EXACTLY applied. Calling it right after the change request's OWN replay is wrong for
     * every member of a multi-member batch except the one that replays last: the model is then
     * {@code pre + that member's delta} while the carrier described {@code pre + all deltas},
     * and the digest mismatches BY CONSTRUCTION. Callers must drive this through
     * {@link #verifyFramedUnitsWithAppliedBasis}, which fires each member exactly when
     * {@link #hasAppliedFramingBasis} first holds for it.
     *
     * <p>Costs no key material and no extra ork round-trip. Fail-closed: throws
     * {@link FramingBatchException}, so the commit transaction rolls back.
     *
     * <p>No-op for a carrier with no recorded digest (a legacy carrier, or a change request
     * that framed no producer unit) and on any lane this class signs itself, where the
     * signature is computed from committed state rather than frozen.
     */
    public void verifyFramedUnitHash(KeycloakSession session, RealmModel realm,
                                     IgaChangeRequestEntity cr) {
        String framed = cr.getRequestUnitsHash();
        if (framed == null || framed.isBlank()
                || !usesFrozenApprovalCarrier(realm, resolveMode(session, realm))) {
            return;
        }
        session.getProvider(JpaConnectionProvider.class).getEntityManager().flush();
        byte[][] committed;
        try {
            List<AttestationUnit> units =
                    buildAllCrUnits(session, realm, cr, /* modelAlreadyPostChange */ true);
            committed = new byte[units.size()][];
            for (int i = 0; i < units.size(); i++) {
                committed[i] = units.get(i).serialize();
            }
        } catch (RuntimeException unbuildable) {
            throw new FramingBatchException(FramingBatchException.CODE_UNIT_HASH_MISMATCH,
                    framingBatchIdOf(cr), cr.getId(),
                    "the committed model does not re-derive this change request's producer units ("
                            + unbuildable.getMessage() + ")");
        }
        requireFramedUnitHash(cr, framed, committed);
    }

    /**
     * The comparison half of {@link #verifyFramedUnitHash}, independent of the realm
     * capability gate: the units re-derived from the committed model must hash to what the
     * carrier framed. Throws {@link FramingBatchException} otherwise.
     */
    public static void requireFramedUnitHash(IgaChangeRequestEntity cr, String framed,
                                             byte[][] committed) {
        String actual = framedUnitsHash(committed);
        if (!framed.equals(actual)) {
            throw new FramingBatchException(FramingBatchException.CODE_UNIT_HASH_MISMATCH,
                    framingBatchIdOf(cr), cr.getId(),
                    "the approval carrier framed unit bytes hashing to " + framed
                            + " but the committed model re-derives " + actual
                            + ". The quorum signature would not verify against the committed set");
        }
    }

    /**
     * Has the model reached the state {@code cr}'s carrier was framed over, i.e. has EVERY
     * member of its framing batch applied?
     *
     * <p>A member counts as applied once its change request is APPROVED, which the replay sets
     * before the transaction completes, so this reads true for members applied earlier in the
     * SAME operation as well as for members committed in an earlier one. An empty framing
     * batch (a legacy carrier) is trivially satisfied.
     */
    public static boolean hasAppliedFramingBasis(EntityManager em, IgaChangeRequestEntity cr) {
        for (String memberId : cr.getRequestBatchList()) {
            IgaChangeRequestEntity member = em.find(IgaChangeRequestEntity.class, memberId);
            if (member == null || !"APPROVED".equals(member.getStatus())) {
                return false;
            }
        }
        return true;
    }

    /**
     * Verify every not-yet-verified change request in {@code members} whose framing basis has
     * just become fully applied, recording the ones checked in {@code verified}.
     *
     * <p>Call this after EACH member of an operation replays, not once at the end. The
     * verification point is per member: a carrier framed over {@code {A, B}} may only be
     * checked once both have applied, while one framed over {@code {A}} alone (filed before B
     * existed, then frozen by its first approval) must be checked as soon as A applies, since
     * a later replay of B moves the owner set past what that carrier described. Firing each
     * member at the moment its own basis is first satisfied is the only rule that is correct
     * for both.
     */
    public void verifyFramedUnitsWithAppliedBasis(KeycloakSession session, RealmModel realm,
                                                  List<IgaChangeRequestEntity> members,
                                                  Set<String> verified) {
        if (members == null || members.isEmpty()) {
            return;
        }
        EntityManager em = session.getProvider(JpaConnectionProvider.class).getEntityManager();
        for (IgaChangeRequestEntity member : members) {
            if (member == null || verified.contains(member.getId())
                    || !hasAppliedFramingBasis(em, member)) {
                continue;
            }
            verifyFramedUnitHash(session, realm, member);
            verified.add(member.getId());
        }
    }

    /**
     * Fail closed on any committed change request whose framing basis this operation never
     * reached, so a carrier can never slip through unverified because the group it was framed
     * with did not fully apply.
     */
    public void requireAllFramedUnitsVerified(List<IgaChangeRequestEntity> members,
                                              Set<String> verified) {
        if (members == null) {
            return;
        }
        for (IgaChangeRequestEntity member : members) {
            if (member == null || verified.contains(member.getId())) {
                continue;
            }
            throw new FramingBatchException(FramingBatchException.CODE_BATCH_BROKEN,
                    framingBatchIdOf(member), member.getId(),
                    "this operation committed the change request without ever reaching the model "
                            + "state its carrier was framed over (framing batch "
                            + member.getRequestBatchList() + " did not all apply)");
        }
    }

    /**
     * Single-change-request form for the lane that commits one at a time: verify now, and fail
     * closed if the basis is not applied (which for a one-member batch it always is, since the
     * change request has just replayed).
     */
    public void verifyFramedUnitHashWhenBasisApplied(KeycloakSession session, RealmModel realm,
                                                     IgaChangeRequestEntity cr) {
        List<IgaChangeRequestEntity> one = List.of(cr);
        Set<String> verified = new HashSet<>();
        verifyFramedUnitsWithAppliedBasis(session, realm, one, verified);
        requireAllFramedUnitsVerified(one, verified);
    }

    /**
     * Clear a change request's frozen approval carrier and everything derived from it, so the
     * next commit attempt fails closed on the missing carrier instead of stamping a signature
     * over bytes that no longer describe the model. The admin re-approves, which re-frames
     * against current state.
     */
    public static void clearFramingCarrier(EntityManager em, IgaChangeRequestEntity cr) {
        cr.setRequestModel(null);
        cr.setRequestBatch(null);
        cr.setRequestUnitsHash(null);
        clearAuthorizations(em, cr);
    }

    /**
     * Invalidate every PENDING change request whose framing batch contains {@code crId}: the
     * group whose carriers were framed assuming that change request would apply.
     *
     * <p>Called when a change request leaves the approvable pool (denied or blocked) and when a
     * commit refuses on a broken batch. Without it the survivors keep a quorum signature over a
     * projected set that will never exist; with it they simply need re-approval, which re-frames
     * them over the survivors alone. Returns how many carriers were cleared.
     */
    public int invalidateFramingBatchOf(KeycloakSession session, RealmModel realm,
                                        EntityManager em, String crId) {
        List<IgaChangeRequestEntity> pending = em.createNamedQuery(
                        "IgaChangeRequest.findPendingWithRequestBatch", IgaChangeRequestEntity.class)
                .setParameter("realmId", realm.getId())
                .setMaxResults(CARRIER_SWEEP_LIMIT)
                .getResultList();
        int invalidated = 0;
        for (IgaChangeRequestEntity other : pending) {
            if (crId.equals(other.getId()) || !other.getRequestBatchList().contains(crId)) {
                continue;
            }
            log.warnf("IGA framing batch invalidated: PENDING change request %s (action %s, batch %s) "
                            + "was framed assuming change request %s would apply in the same operation, "
                            + "which it no longer will. Its carrier is cleared; re-approve it to re-frame "
                            + "against the current state of realm %s.",
                    other.getId(), other.getActionType(), framingBatchIdOf(other), crId, realm.getName());
            clearFramingCarrier(em, other);
            invalidated++;
        }
        if (invalidated > 0) {
            em.flush();
        }
        return invalidated;
    }

    /**
     * Invalidate the carriers of an ENTIRE framing batch, including the change request that
     * refused. Used when the batch is found broken at commit: every member's bytes assumed a
     * group that no longer exists, so none of them may be committed as framed.
     */
    public int invalidateFramingBatch(KeycloakSession session, RealmModel realm,
                                      EntityManager em, IgaChangeRequestEntity cr) {
        int invalidated = 0;
        for (String memberId : cr.getRequestBatchList()) {
            IgaChangeRequestEntity member = em.find(IgaChangeRequestEntity.class, memberId);
            if (member == null || !"PENDING".equals(member.getStatus())) {
                continue;
            }
            clearFramingCarrier(em, member);
            invalidated++;
        }
        if (!cr.getRequestBatchList().contains(cr.getId()) && "PENDING".equals(cr.getStatus())) {
            clearFramingCarrier(em, cr);
            invalidated++;
        }
        em.flush();
        log.warnf("IGA framing batch %s invalidated in realm %s (%d carrier(s)) after change request %s "
                        + "refused: the group the carriers were framed with is no longer intact.",
                framingBatchIdOf(cr), realm.getName(), invalidated, cr.getId());
        return invalidated;
    }

    /**
     * Invalidate the frozen approval carrier of every OTHER still-PENDING change request that
     * shares an owner set this commit just changed, so it cannot later stamp a quorum signature
     * over the pre-commit member set.
     *
     * <p>Clears {@code REQUEST_MODEL} and the recorded authorizations, exactly as the
     * threshold-policy re-pin does when its signed content moves (the old approvals genuinely
     * signed different bytes). The next commit attempt then fails closed in
     * {@code signMultiAdminUnitsViaPolicy} with "has no approval-model carrier" instead of
     * corrupting the column, and re-opening the approval enclave re-frames the carrier against
     * the now-current set, which is correct by construction.
     *
     * <p>This is what closes the CROSS-REQUEST half of the hazard: two CRs approved in one
     * enclave session and committed one per request are just as stale as two committed in one
     * batch. Only runs on a {@link #usesFrozenApprovalCarrier} realm.
     */
    private void invalidateStaleSetUnitCarriers(KeycloakSession session, RealmModel realm,
                                                EntityManager em, List<String> owners,
                                                List<String> committedCrIds) {
        Set<String> committedOwners = new HashSet<>(owners);
        List<IgaChangeRequestEntity> pending = new IgaChangeRequestService(em, session)
                .listPendingByActionTypeIn(realm.getId(), OWNER_SET_ACTION_TYPES, null, CARRIER_SWEEP_LIMIT);
        int invalidated = 0;
        for (IgaChangeRequestEntity other : pending) {
            String carrier = other.getRequestModel();
            if (carrier == null || carrier.isBlank()) {
                continue;
            }
            String owner = setUnitOwnerKey(session, realm, other);
            if (owner == null || !committedOwners.contains(owner)) {
                continue;
            }
            // A carrier framed over a batch that ALREADY contains everything this operation
            // committed is not stale: its frozen bytes assumed exactly these applications, and
            // they just happened. Clearing it would force a re-approval that changes nothing.
            if (other.getRequestBatchList().containsAll(committedCrIds)) {
                continue;
            }
            clearFramingCarrier(em, other);
            invalidated++;
            log.warnf("IGA set-unit carrier invalidated: PENDING change request %s (action %s) shares "
                    + "owner set %s with a change request just committed in realm %s. Its approval "
                    + "froze the pre-commit member set, so its quorum signature would no longer match "
                    + "the committed set. Re-open the approval enclave to re-approve it.",
                    other.getId(), other.getActionType(), owner, realm.getName());
        }
        if (invalidated > 0) {
            em.flush();
        }
    }

    /** Upper bound on the pending-CR scan {@link #invalidateStaleSetUnitCarriers} performs. */
    private static final int CARRIER_SWEEP_LIMIT = 1000;

    private void auditStampedSetUnits(EntityManager em, RealmModel realm, List<String> owners,
                                      Map<String, AttestationUnit> unitByOwner,
                                      Map<String, IgaChangeRequestEntity> crByOwner) {
        for (String owner : owners) {
            AttestationUnit unit = unitByOwner.get(owner);
            String stored = UnitColumnMapping.readStored(em, unit);
            if (stored != null && !isReplayableVvkSig(stored)) {
                log.warnf("IGA set-unit audit: unit %s target %s in realm %s carries a "
                        + "non-replayable attestation after commit of change request %s. The "
                        + "next token mint will reject it in the uniform login replay.",
                        unit.unitType(), unit.targetId(), realm.getName(),
                        crByOwner.get(owner).getId());
            }
        }
    }

    /**
     * Post-stamp fail-closed invariant for ONE owner set: the signature now stored in the
     * owner's attestation column must be the signature this commit computed, and the bytes
     * it was computed over must still be what the committed model serializes to.
     *
     * <p>Re-derives the unit from the live model AFTER the stamp (a second, independent
     * read) rather than trusting the copy that was signed, so a model write that landed
     * between the sign and the stamp is caught. Then re-reads the column through
     * {@link UnitColumnMapping}, the SAME read the login performs, so a fan-out that
     * overwrote this owner's signature is caught at commit rather than at the next login.
     * On a real-signing-capable realm the stored value must additionally be a replayable
     * 64-byte VVK signature, never a stub the login read would reject.
     */
    private void verifyStampedSetUnit(KeycloakSession session, RealmModel realm, EntityManager em,
                                      IgaChangeRequestEntity cr, byte[] signedEnvelope,
                                      String stampedSig) {
        em.flush();
        AttestationUnit reDerived = buildOwnerSetUnit(session, realm, cr);
        if (reDerived == null) {
            // The owner vanished between the stamp and this re-read (the caller only reaches
            // here for a change request that DID build a unit). Nothing to verify against.
            return;
        }
        String unitType = reDerived.unitType();
        String targetId = reDerived.targetId();
        if (!java.util.Arrays.equals(signedEnvelope, reDerived.serialize())) {
            throw new SetUnitAttestationException(unitType, targetId, realm.getName(),
                    "the committed owner set no longer serializes to the envelope that was "
                            + "signed (change request " + cr.getId() + ")");
        }
        String stored = UnitColumnMapping.readStored(em, reDerived);
        if (stored == null || stored.isBlank()) {
            throw new SetUnitAttestationException(unitType, targetId, realm.getName(),
                    "the owner set carries no attestation after the stamp (change request "
                            + cr.getId() + ")");
        }
        if (!stored.equals(stampedSig)) {
            throw new SetUnitAttestationException(unitType, targetId, realm.getName(),
                    "the owner set's attestation is not the signature computed over the "
                            + "committed set; another write overwrote it (change request "
                            + cr.getId() + ")");
        }
        if (isRealSigningCapable(realm) && !isReplayableVvkSig(stored)) {
            throw new SetUnitAttestationException(unitType, targetId, realm.getName(),
                    "the owner set carries a stub attestation on a real-signing-capable realm "
                            + "(change request " + cr.getId() + ")");
        }
    }

    /**
     * May {@link #stampCoalescedSetUnits} overwrite an edge set's existing attestation on this
     * realm? Only where {@link #signProducerEnvelopes} is the AUTHORITATIVE signer, which is
     * exactly where it takes its real branch, plus the case where nothing real can be lost:
     *
     * <ul>
     *   <li>{@link #MODE_FIRST_ADMIN}: {@link #signProducerEnvelopes} runs the real firstAdmin
     *       VVK ceremony when capable, and the same stub every other signer on that realm would
     *       produce when not.</li>
     *   <li>NOT {@link #isRealSigningCapable}: a dev/test realm where every signer stubs, so no
     *       replayable signature exists to destroy.</li>
     * </ul>
     *
     * <p>Everything else (notably a real-signing-capable multiAdmin realm) is EXCLUDED. There
     * {@link #sign} routes an edge CR to {@code signMultiAdminUnitViaPolicy}, whose real 64-byte
     * VVK signature the dispatcher fans across the owner set; {@link #signProducerEnvelopes}
     * would return the {@link #DUMMY_SIG_PREFIX} stub and replacing a real signature with it
     * breaks the next token mint.
     *
     * <p>Keyed on mode + capability, NOT on whether the CR still carries a phase-1 doken carrier
     * ({@code getRequestModel}): the multiAdmin signer is selected by {@code realCeremonyEligible
     * && isRealSigningCapable} in {@link #sign}, and the carrier column is not a reliable proxy
     * for it (it is cleared on some paths), so a carrier-keyed test misses carrier-less edge CRs
     * that were nonetheless really signed.
     */
    private static boolean isAuthoritativeSetSigner(RealmModel realm, String mode) {
        return MODE_FIRST_ADMIN.equals(mode) || !isRealSigningCapable(realm);
    }

    /**
     * Does a stored attestation carry a replayable bare 64-byte VVK signature (the shape the
     * login read decodes), as opposed to the {@code base64(sha256(...))} stub?
     */
    private static boolean isReplayableVvkSig(String attestation) {
        if (attestation == null || !attestation.startsWith(FIRSTADMIN_SIG_PREFIX)) {
            return false;
        }
        try {
            return java.util.Base64.getDecoder()
                    .decode(attestation.substring(FIRSTADMIN_SIG_PREFIX.length())).length == 64;
        } catch (IllegalArgumentException notBase64) {
            return false;
        }
    }

    /**
     * Commit-time distribution (multiAdmin, real-signing-capable). Sign the
     * phase-1 collected-doken carrier ONCE via {@link #signMultiAdminUnitsViaPolicy}
     * (one Policy:1 {@code Midgard.SignModel} round-trip → N real 64B VVK sigs, in the
     * carrier's unit order), then distribute {@code sigs[i]} onto the column of the
     * i-th unit {@link #buildAllCrUnits} enumerates — the SAME enumerator (same order)
     * the phase-1 carrier framed, so the i-th sig matches the i-th unit by construction.
     *
     * <p>Each unit is its OWN column descriptor: {@link UnitColumnMapping#stamp} resolves
     * the column from {@code unit.type()}+{@code unit.targetId()} and (for set units) fans
     * the sig across every owner row, exactly mirroring the dispatcher / login read. The
     * stamped value is {@code FIRSTADMIN_SIG_PREFIX + b64(64B)} (returned by
     * {@code signMultiAdminUnitsViaPolicy}) — the signer-agnostic replayable marker, so a
     * post-flip multiAdmin column is byte-shape-identical to a pre-flip firstAdmin column.
     *
     * <p>Index 0 (the edge-set unit, when present) was already stamped by the dispatcher
     * fan-out from {@code combineFinal}'s sig; re-stamping it here is byte-identical
     * (same carrier, same unit, same VVK), so it is a harmless idempotent overwrite.
     * No-op (returns) when the CR frames no producer unit. Fail-closed: a carrier/sign
     * failure propagates out of {@code signMultiAdminUnitsViaPolicy}.
     */
    private void distributeMultiAdminUnitSigs(KeycloakSession session, RealmModel realm,
                                              EntityManager em, IgaChangeRequestEntity cr) {
        // Commit runs AFTER IgaReplayDispatcher.replay applied the change, so the live model is
        // ALREADY post-change — enumerate it DIRECTLY (no scratch replay, which would
        // double-apply). The SAME enumerateLiveCrUnits the phase-1 scratch path ran is used, so
        // sigs[i] (carrier order) lands on units.get(i)'s column by construction.
        List<AttestationUnit> units = buildAllCrUnits(session, realm, cr, /* modelAlreadyPostChange */ true);
        // SEND-time gate, for a carrier frozen BEFORE this bound existed (or by an older node
        // mid-upgrade). Refusing here still beats an ork 500: the commit fails closed with a
        // message naming the change request instead of half-stamping the columns.
        requireCarrierUnitCountWithinBound(cr, units.size(), "distribution");
        if (units.isEmpty()) {
            // No producer unit framed at phase-1 for this action — nothing to distribute.
            // (The carrier carried only the regular-canonical carry-through; no per-unit
            // column applies.)
            return;
        }
        List<String> sigs = signMultiAdminUnitsViaPolicy(session, realm, cr);
        // Fail-closed on ANY count mismatch, not just sigs < units. The carrier framed at
        // approval (phase-1 scratch) and the live commit enumeration (phase-2) MUST produce
        // the identical unit set/order (the "cannot drift by construction" contract). If the
        // carrier has MORE sigs than the live model enumerates — e.g. a CREATE_CLIENT whose
        // freshly-created protocol mappers the phase-1 fresh session saw but a stale cached
        // client at commit does not (now realigned by the invalidation above) — stamping the
        // shorter live prefix index-MISALIGNS sigs onto the wrong columns AND drops the
        // trailing units' columns on their replay stub. A sigs>units drift is therefore just
        // as corrupting as sigs<units and must fail loud, not silently mis-stamp.
        if (sigs.size() != units.size()) {
            throw new RuntimeException("IGA multiAdmin distribute: Policy:1 ceremony returned "
                    + sigs.size() + " sig(s) for CR " + cr.getId() + " but the live commit enumerated "
                    + units.size() + " unit(s) — phase-1/phase-2 framing drift, cannot align per-unit "
                    + "columns (fail-closed)");
        }
        for (int i = 0; i < units.size(); i++) {
            int rows = UnitColumnMapping.stamp(em, units.get(i), sigs.get(i));
            if (rows == 0) {
                // Owner row absent (e.g. the unit's target entity does not exist) — the
                // login won't emit that unit either, so a 0-row stamp is a coverage no-op,
                // not an error (matches UnitColumnMapping.stamp's contract).
                log.debugf("IGA multiAdmin distribute: unit %s (target=%s) for CR %s stamped 0 rows",
                        units.get(i).type(), units.get(i).targetId(), cr.getId());
            }
        }
        log.infof("IGA multiAdmin commit: distributed %d per-unit VVK sig(s) across producer "
                + "columns for CR %s (realm %s).", units.size(), cr.getId(), realm.getName());
    }

    /**
     * Sign a producer unit-envelope for the POST-replay column stampers (the NODE /
     * DERIVED / REALM units). firstAdmin + real-signing-capable → the REAL single-unit
     * VVK ceremony (fail-closed); every other case → the deterministic stub under the
     * mode-appropriate prefix (firstAdmin → {@link #FIRSTADMIN_SIG_PREFIX}, else
     * {@link #DUMMY_SIG_PREFIX}). Mirrors {@link #sign}'s mode dispatch but is
     * envelope-driven (no CR canonical), so the same byte-shape is produced for the
     * per-unit columns.
     *
     * <p>Post-flip multiAdmin REAL signing is wired
     * (via the phase-1 multi-unit carrier + {@code distributeMultiAdminUnitSigs}) for ALL
     * producer actionTypes — the EDGE-SET actions, the CREATE_* node units, the
     * SET_* / UPDATE_* live-entity node units, the derived owner-sets, the realm-scoped units,
     * and the org node units — because the phase-1 carrier frames every CR's full
     * post-change unit set via the scratch-replay-and-read ({@link IgaScratchUnitBuilder} +
     * {@link #enumerateLiveCrUnits}). For all those actions {@code stampProducerUnitColumns}
     * takes the multiAdmin distribution branch and NEVER reaches this method on a
     * real-signing-capable two-phase commit. The firstAdmin (pre-flip) real path here
     * remains; this multiAdmin-stub branch stays ONLY as (a) the not-real-signing-capable
     * dev/test fallback and (b) the ADOPT CRs (no phase-1 carrier — committed via
     * bulk-authorize), which keep the stub here.
     */
    String signProducerEnvelope(KeycloakSession session, RealmModel realm, String mode,
                                        byte[] envelope) {
        if (MODE_FIRST_ADMIN.equals(mode) && isRealSigningCapable(realm)) {
            return signEnvelopeWithFirstAdminVvk(realm, envelope);
        }
        String prefix = MODE_FIRST_ADMIN.equals(mode) ? FIRSTADMIN_SIG_PREFIX : DUMMY_SIG_PREFIX;
        return stubSign(prefix, envelope);
    }

    /**
     * BATCH form of {@link #signProducerEnvelope}: the identical mode dispatch, but a
     * real-signing-capable firstAdmin realm signs the WHOLE batch in one (chunked)
     * VVK ceremony round-trip via {@link #signEnvelopesWithFirstAdminVvk} instead of one
     * ceremony per envelope. {@code out[i]} is byte-identical to what
     * {@code signProducerEnvelope(session, realm, mode, envelopes[i])} would return
     * (same real sig bytes for the same envelope on the real path, same deterministic
     * stub on the stub path), so callers may batch freely. Fail-closed like the single
     * form: a real ceremony failure propagates.
     */
    String[] signProducerEnvelopes(KeycloakSession session, RealmModel realm, String mode,
                                   byte[][] envelopes) {
        if (MODE_FIRST_ADMIN.equals(mode) && isRealSigningCapable(realm)) {
            return signEnvelopesWithFirstAdminVvk(realm, envelopes);
        }
        String prefix = MODE_FIRST_ADMIN.equals(mode) ? FIRSTADMIN_SIG_PREFIX : DUMMY_SIG_PREFIX;
        String[] out = new String[envelopes.length];
        for (int i = 0; i < envelopes.length; i++) {
            out[i] = stubSign(prefix, envelopes[i]);
        }
        return out;
    }

    /**
     * Real single-unit firstAdmin VVK ceremony over an arbitrary producer envelope,
     * reusing {@link #signUnitsWithFirstAdminVvk} (the batch signer). Fail-closed.
     *
     * <p>{@code public static} so the uniform Design B toggle-on/ADOPT full-closure
     * backfill (PR-B) can sign every producer unit envelope with the firstAdmin pack
     * and stamp the same {@link #FIRSTADMIN_SIG_PREFIX}+b64(64B) shape the login read
     * replays. The returned string is byte-identical to what the per-CR-commit
     * stampers produce, so the column the backfill writes and the column a later
     * commit would write are interchangeable.
     */
    public static String signEnvelopeWithFirstAdminVvk(RealmModel realm, byte[] envelope) {
        return signEnvelopesWithFirstAdminVvk(realm, new byte[][]{ envelope })[0];
    }

    /**
     * BATCH firstAdmin VVK ceremony over MANY producer envelopes in ONE (or a few chunked)
     * {@link Midgard#SignModel} ORK round-trip(s) — the multi-unit form of
     * {@link #signEnvelopeWithFirstAdminVvk}. The ork's {@code AttestationUnit:1} request
     * already signs one VVK sig PER unit in a single multi-unit request (its
     * {@code Deserialize} sets {@code AmountOfSignaturesRequested = unitCount} and
     * {@code PrepareDatasToSign} emits one {@code PlainSignatureFormat} per Draft segment),
     * and {@link #signUnitsWithFirstAdminVvk} already accepts a {@code byte[][]} and returns
     * one sig per envelope in order — so a caller with N envelopes to sign should call THIS
     * once, not the single-envelope method N times (N ORK round-trips).
     *
     * <p>The vendor-key / settings / authorizer-triplet lookup is done ONCE (shared across
     * the whole batch). The envelopes are signed VERBATIM (same byte-for-byte contract as the
     * single method): {@code out[i]} is the {@link #FIRSTADMIN_SIG_PREFIX}+b64(64B) sig over
     * {@code envelopes[i]}, byte-identical to what {@link #signEnvelopeWithFirstAdminVvk}
     * would produce for that same envelope. Fail-closed: a real ceremony failure propagates.
     *
     * <p><b>Chunking.</b> The ork places no upper cap on the unit count of an
     * {@code AttestationUnitSignRequest} (only a {@code >= 1} minimum — see
     * {@code AttestationUnitSignRequest.cs} Validate). We still chunk at
     * {@link #FIRSTADMIN_SIGN_BATCH_MAX} as a defensive bound on a single request's size; with
     * the realm's ~dozens-of-units closure this is typically a single round-trip.
     *
     * @param envelopes one verbatim CBOR producer unit-envelope per requested sig (may be empty)
     * @return {@code String[]} of {@link #FIRSTADMIN_SIG_PREFIX}+b64(64B) sigs, {@code out[i]}
     *         over {@code envelopes[i]} (same length / order as {@code envelopes})
     */
    public static String[] signEnvelopesWithFirstAdminVvk(RealmModel realm, byte[][] envelopes) {
        if (envelopes == null || envelopes.length == 0) {
            return new String[0];
        }
        ComponentModel vendorKey = realm.getComponentsStream()
                .filter(c -> TIDE_VENDOR_KEY_PROVIDER_ID.equals(c.getProviderId()))
                .findFirst()
                .orElseThrow(() -> new RuntimeException("IGA unit-column stamp: realm "
                        + realm.getName() + " has no tide-vendor-key component (VRK not provisioned)"));
        MultivaluedHashMap<String, String> config = vendorKey.getConfig();
        try {
            SignRequestSettingsMidgard settings = constructSignSettings(config);
            String authorizer = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER);
            String authorizerCert = config.getFirst(CFG_FIRST_ADMIN_AUTHORIZER_CERTIFICATE);

            String[] out = new String[envelopes.length];
            // Chunk to stay under a defensive per-request bound; usually one round-trip.
            for (int start = 0; start < envelopes.length; start += FIRSTADMIN_SIGN_BATCH_MAX) {
                int end = Math.min(start + FIRSTADMIN_SIGN_BATCH_MAX, envelopes.length);
                byte[][] chunk = java.util.Arrays.copyOfRange(envelopes, start, end);
                byte[][] sigs = signUnitsWithFirstAdminVvk(chunk, settings,
                        authorizer, authorizerCert, realm.getName());
                for (int i = 0; i < chunk.length; i++) {
                    out[start + i] = FIRSTADMIN_SIG_PREFIX
                            + java.util.Base64.getEncoder().encodeToString(sigs[i]);
                }
            }
            return out;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new RuntimeException("IGA unit-column stamp: VVK ceremony failed for realm "
                    + realm.getName() + ": " + e.getMessage(), e);
        }
    }

    // ---- NODE stampers (owner exists post-replay; re-stamp the node ATTESTATION column) ----

    private void stampClientConfig(KeycloakSession session, RealmModel realm, String mode,
                                   EntityManager em, IgaChangeRequestEntity cr) {
        try {
            ClientModel client = resolveClientForStamp(realm, cr);
            if (client == null) return;
            byte[] env = RealmAttestationExporter.clientConfig(session, client, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE ClientEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", client.getId()).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    /**
     * firstAdmin-lane CREATE_CLIENT stamp: sign + stamp the client's FULL owned unit
     * family (the shared {@link #clientOwnedUnits} enumeration, WITH the folded per-mapper
     * units) instead of only the {@code client_config} node. Envelopes are the SAME
     * {@link RealmAttestationExporter} builder bytes the login read replays; the batch is
     * signed in ONE VVK ceremony round-trip via {@link #signProducerEnvelopes} (per-unit
     * byte-identical to a {@link #signProducerEnvelope} call), and each sig is stamped
     * through {@link UnitColumnMapping} exactly like the multiAdmin distribution and the
     * ADOPT stampers. Same fail-closed wrapping as the other stampers.
     */
    private void stampCreateClientUnitFamily(KeycloakSession session, RealmModel realm, String mode,
                                             EntityManager em, IgaChangeRequestEntity cr) {
        try {
            ClientModel client = resolveClientForStamp(realm, cr);
            if (client == null) return;
            List<AttestationUnit> units = clientOwnedUnits(session, client, realm.getId(),
                    /* includeOwnedMappers */ true);
            byte[][] envelopes = new byte[units.size()][];
            for (int i = 0; i < units.size(); i++) {
                envelopes[i] = units.get(i).serialize();
            }
            String[] sigs = signProducerEnvelopes(session, realm, mode, envelopes);
            for (int i = 0; i < units.size(); i++) {
                UnitColumnMapping.stamp(em, units.get(i), sigs[i]);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    /**
     * firstAdmin per-CR stamp for CREATE_ROLE — the role-family parallel of
     * {@link #stampCreateClientUnitFamily}. CREATE_ROLE folds inline composites into ONE CR, so
     * this commit is the ONLY per-CR signer of {@code role_composite_children_set}; stamping only
     * {@code role_definition} (the old {@code stampRoleDefinition}) left the composite-children
     * column a DUMMY stub that relied on the {@code convergeAfterCommit} backstop. Sign + stamp
     * the whole {@link #roleOwnedUnits} family (leaf-gated, so a non-composite role stamps only its
     * node). Defense-in-depth: the multiAdmin fix is the {@code enumerateLiveCrUnits} framing.
     */
    private void stampCreateRoleUnitFamily(KeycloakSession session, RealmModel realm, String mode,
                                           EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String roleId = firstRowKeyOr(cr, "ROLE_ID", "ID");
            if (roleId == null) return;
            RoleModel role = realm.getRoleById(roleId);
            if (role == null) return;
            List<AttestationUnit> units = roleOwnedUnits(role, realm.getId());
            byte[][] envelopes = new byte[units.size()][];
            for (int i = 0; i < units.size(); i++) {
                envelopes[i] = units.get(i).serialize();
            }
            String[] sigs = signProducerEnvelopes(session, realm, mode, envelopes);
            for (int i = 0; i < units.size(); i++) {
                UnitColumnMapping.stamp(em, units.get(i), sigs[i]);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    /**
     * firstAdmin per-CR stamp for CREATE_CLIENT_SCOPE — the scope-family parallel of
     * {@link #stampCreateClientUnitFamily}. CREATE_CLIENT_SCOPE folds inline protocol mappers into
     * ONE CR, so this commit is the ONLY per-CR signer of the scope's {@code client_scope_mapper_set}
     * + each {@code protocol_mapper}; stamping only {@code client_scope_config} (the old
     * {@code stampClientScopeConfig}) left those mapper columns a DUMMY stub that relied on the
     * {@code convergeAfterCommit} backstop. Sign + stamp the whole {@link #clientScopeOwnedUnits}
     * family (mapper-set leaf-gated). Defense-in-depth: the multiAdmin fix is the
     * {@code enumerateLiveCrUnits} framing.
     */
    private void stampCreateClientScopeUnitFamily(KeycloakSession session, RealmModel realm, String mode,
                                                  EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String scopeId = firstRowKeyOr(cr, "SCOPE_ID", "ID");
            if (scopeId == null) return;
            ClientScopeModel scope = realm.getClientScopeById(scopeId);
            if (scope == null) return;
            List<AttestationUnit> units = clientScopeOwnedUnits(session, scope, realm.getId(),
                    /* includeOwnedMappers */ true);
            byte[][] envelopes = new byte[units.size()][];
            for (int i = 0; i < units.size(); i++) {
                envelopes[i] = units.get(i).serialize();
            }
            String[] sigs = signProducerEnvelopes(session, realm, mode, envelopes);
            for (int i = 0; i < units.size(); i++) {
                UnitColumnMapping.stamp(em, units.get(i), sigs[i]);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampClientScopeConfig(KeycloakSession session, RealmModel realm, String mode,
                                        EntityManager em, IgaChangeRequestEntity cr) {
        try {
            // CREATE_CLIENT_SCOPE keys on ID; SET_CLIENT_SCOPE_ATTRIBUTE keys on SCOPE_ID.
            String scopeId = firstRowKeyOr(cr, "SCOPE_ID", "ID");
            if (scopeId == null) return;
            ClientScopeModel scope = realm.getClientScopeById(scopeId);
            if (scope == null) return;
            byte[] env = RealmAttestationExporter.clientScopeConfig(scope, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE ClientScopeEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", scopeId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampRoleDefinition(KeycloakSession session, RealmModel realm, String mode,
                                     EntityManager em, IgaChangeRequestEntity cr) {
        try {
            // CREATE_ROLE keys the new row on ID; SET_ROLE_ATTRIBUTE keys on ROLE_ID.
            String roleId = firstRowKeyOr(cr, "ROLE_ID", "ID");
            if (roleId == null) return;
            RoleModel role = realm.getRoleById(roleId);
            if (role == null) return;
            byte[] env = RealmAttestationExporter.roleDefinition(role, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE RoleEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", roleId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampGroupDefinition(KeycloakSession session, RealmModel realm, String mode,
                                      EntityManager em, IgaChangeRequestEntity cr) {
        try {
            // CREATE_GROUP keys on ID; SET_GROUP_ATTRIBUTE keys on GROUP_ID.
            String groupId = firstRowKeyOr(cr, "GROUP_ID", "ID");
            if (groupId == null) return;
            org.keycloak.models.GroupModel group = realm.getGroupById(groupId);
            if (group == null) return;
            byte[] env = RealmAttestationExporter.groupDefinition(group, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE GroupEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", groupId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampUserIdentity(KeycloakSession session, RealmModel realm, String mode,
                                   EntityManager em, IgaChangeRequestEntity cr) {
        // CREATE_USER keys on ID; SET_USER_ATTRIBUTE keys on USER_ID.
        String userId = firstRowKeyOr(cr, "USER_ID", "ID");
        stampUserIdentityFor(session, realm, mode, em, userId);
    }

    /**
     * Stamp the {@code user_identity} attestation column for an arbitrary user id. This is the
     * extracted, reusable body of {@link #stampUserIdentity} — the CR-driven path delegates here
     * after resolving the user id, and the service-account path (Part B2) calls it with the SA
     * user's id. Zero duplicated signing/stamping logic. Same fail-closed wrapping as the other
     * stampers (rethrowIfFailClosed) so a non-fail-closed runtime is swallowed identically.
     */
    void stampUserIdentityFor(KeycloakSession session, RealmModel realm, String mode,
                              EntityManager em, String userId) {
        try {
            if (userId == null) return;
            UserModel user = session.users().getUserById(realm, userId);
            if (user == null) return;
            byte[] env = RealmAttestationExporter.userIdentity(user, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE UserEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", userId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    /**
     * Part B2: when the CR's target client has serviceAccountsEnabled, stamp the
     * {@code service-account-<clientId>} user's {@code user_identity} column too. Self-gates on
     * the SA flag and on getServiceAccount != null, so it is a no-op for non-SA clients and for
     * UPDATE rows that did not touch the SA. Resolves the client via the SAME resolver
     * stampClientConfig uses.
     */
    void stampServiceAccountUserIfPresent(KeycloakSession session, RealmModel realm, String mode,
                                          EntityManager em, IgaChangeRequestEntity cr) {
        ClientModel c = resolveClientForStamp(realm, cr);
        if (c != null && c.isServiceAccountsEnabled()) {
            UserModel sa = session.users().getServiceAccount(c);
            if (sa != null) stampUserIdentityFor(session, realm, mode, em, sa.getId());
        }
    }

    private void stampOrganizationNode(KeycloakSession session, RealmModel realm, String mode,
                                       EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String orgId = firstRowKey(cr, "ORG_ID");
            org.keycloak.organization.OrganizationProvider orgs =
                    session.getProvider(org.keycloak.organization.OrganizationProvider.class);
            if (orgs == null) return;
            // CREATE_ORGANIZATION rows carry ORG_NAME not ORG_ID; resolve by name then.
            OrganizationModel org = orgId != null ? orgs.getById(orgId) : null;
            if (org == null) {
                String name = firstRowKey(cr, "ORG_NAME");
                if (name != null) {
                    org = orgs.getAllStream().filter(o -> name.equals(o.getName())).findFirst().orElse(null);
                }
            }
            if (org == null) return;
            String groupId = RealmAttestationExporter.organizationBackingGroupId(em, org.getId());
            byte[] env = RealmAttestationExporter.organizationDefinition(org, groupId, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE OrganizationEntity e SET e.attestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", org.getId()).executeUpdate();
            // F10: the org node owns its backing group's units — sign + stamp them with the
            // SAME real per-commit signing as the node (this live lane must not rely on the
            // convergence backstop; see the ADOPT_REALM comment in stampProducerUnitColumns).
            // group_definition always; group_role_mapping_set leaf-gated — exactly the login's
            // org-closure emission.
            for (AttestationUnit unit : orgBackingGroupUnits(realm, em, org.getId())) {
                String unitSig = signProducerEnvelope(session, realm, mode, unit.serialize());
                UnitColumnMapping.stamp(em, unit, unitSig);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    // ---- DERIVED set stampers (owner exists; re-sign owner set into owner set column) ----

    private void stampClientScopeAssignmentSet(KeycloakSession session, RealmModel realm, String mode,
                                               EntityManager em, IgaChangeRequestEntity cr) {
        // ASSIGN_SCOPE / REMOVE_SCOPE carry the owner under CLIENT_UUID.
        String clientUuid = firstRowKey(cr, "CLIENT_UUID");
        if (clientUuid == null) return;
        stampClientScopeAssignmentSetForClient(session, realm, mode, em, realm.getClientById(clientUuid));
    }

    /**
     * Sign + stamp a client's {@code client_scope_assignment_set} (unit 11) onto its
     * {@code ClientEntity.clientScopeAssignmentAttestation} column, resolving the scope
     * set from the live model. Split from {@link #stampClientScopeAssignmentSet} so the
     * CREATE_CLIENT commit (whose CR carries the owner under {@code ID}, not
     * {@code CLIENT_UUID}) can stamp unit 11 from an already-resolved client, reusing the
     * exact same sign+stamp path as ASSIGN_SCOPE/REMOVE_SCOPE. No-op on a null client.
     */
    private void stampClientScopeAssignmentSetForClient(KeycloakSession session, RealmModel realm,
                                                        String mode, EntityManager em, ClientModel client) {
        if (client == null) return;
        try {
            byte[] env = RealmAttestationExporter.clientScopeAssignmentSet(client, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE ClientEntity e SET e.clientScopeAssignmentAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", client.getId()).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampMapperSet(KeycloakSession session, RealmModel realm, String mode,
                                EntityManager em, IgaChangeRequestEntity cr) {
        try {
            // The mapper's parent is a client (CLIENT_UUID) OR a client_scope (CLIENT_SCOPE_ID).
            String clientUuid = firstRowKey(cr, "CLIENT_UUID");
            String scopeId = firstRowKey(cr, "CLIENT_SCOPE_ID");
            if (clientUuid != null) {
                ClientModel client = realm.getClientById(clientUuid);
                if (client == null) return;
                byte[] env = RealmAttestationExporter.clientMapperSet(client, realm.getId()).serialize();
                String sig = signProducerEnvelope(session, realm, mode, env);
                em.createQuery("UPDATE ClientEntity e SET e.clientMapperSetAttestation = :sig WHERE e.id = :id")
                        .setParameter("sig", sig).setParameter("id", clientUuid).executeUpdate();
            } else if (scopeId != null) {
                ClientScopeModel scope = realm.getClientScopeById(scopeId);
                if (scope == null) return;
                byte[] env = RealmAttestationExporter.clientScopeMapperSet(scope, realm.getId()).serialize();
                String sig = signProducerEnvelope(session, realm, mode, env);
                em.createQuery("UPDATE ClientScopeEntity e SET e.clientScopeMapperSetAttestation = :sig WHERE e.id = :id")
                        .setParameter("sig", sig).setParameter("id", scopeId).executeUpdate();
            }
            // MIRRORS the framing enumerator (enumerateLiveCrUnits): each mapper this change
            // request adds or updates owns a protocol_mapper column of its own that the login
            // read replays. Stamping only the owner set left that column NULL or stubbed.
            // Same builder, same jwt-relevance filter, same order as the framing side.
            List<AttestationUnit> mapperUnits = new ArrayList<>();
            addOwnedMapperUnits(session, mapperUnits, realm, cr, cr.getActionType(), realm.getId());
            for (AttestationUnit unit : mapperUnits) {
                UnitColumnMapping.stamp(em, unit,
                        signProducerEnvelope(session, realm, mode, unit.serialize()));
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    /**
     * ADD/UPDATE_PROTOCOL_MAPPER stamp: re-sign the owner's FULL mapper closure — the
     * mapper-SET unit (12 client / 13 scope) AND every owned mapper's INDIVIDUAL
     * {@code protocol_mapper} unit (3, column {@code ProtocolMapperEntity.attestation}) — not
     * just the changed mapper. The replay leaves each owned mapper's individual column on the
     * set fan-out's stub (an ADD fans that stub across EVERY sibling via
     * {@code stampOwnerSetFanOut}), and login reads each mapper's unit-3 column, so re-stamping
     * only the SET (the previous behaviour) left the individual columns on TIDE-DUMMY and
     * fail-closed the login. Real per-unit VVK sign (firstAdmin capable) / stub otherwise, the
     * SAME signProducerEnvelope + column-keyed stamp the other derived stampers use.
     */
    private void stampMapperClosure(KeycloakSession session, RealmModel realm, String mode,
                                    EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String clientUuid = firstRowKey(cr, "CLIENT_UUID");
            String scopeId = firstRowKey(cr, "CLIENT_SCOPE_ID");
            List<AttestationUnit> closure = null;
            if (clientUuid != null) {
                ClientModel client = realm.getClientById(clientUuid);
                if (client != null) {
                    closure = new RealmAttestationExporter().clientMapperUnits(session, client, realm.getId());
                }
            } else if (scopeId != null) {
                ClientScopeModel scope = realm.getClientScopeById(scopeId);
                if (scope != null) {
                    closure = new RealmAttestationExporter().clientScopeMapperUnits(session, scope, realm.getId());
                }
            }
            if (closure == null) return;
            for (AttestationUnit u : closure) {
                UnitColumnMapping.stamp(em, u, signProducerEnvelope(session, realm, mode, u.serialize()));
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampScopeRoleAllowlistClient(KeycloakSession session, RealmModel realm, String mode,
                                               EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String clientUuid = firstRowKey(cr, "CLIENT_UUID");
            if (clientUuid == null) return;
            ClientModel client = realm.getClientById(clientUuid);
            if (client == null) return;
            byte[] env = RealmAttestationExporter.scopeRoleAllowlistSet(
                    org.tidecloak.iga.producer.units.ParentType.client, client.getId(),
                    client, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE ClientEntity e SET e.scopeRoleAllowlistAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", clientUuid).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampScopeRoleAllowlistScope(KeycloakSession session, RealmModel realm, String mode,
                                              EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String scopeId = firstRowKey(cr, "SCOPE_ID");
            if (scopeId == null) return;
            ClientScopeModel scope = realm.getClientScopeById(scopeId);
            if (scope == null) return;
            byte[] env = RealmAttestationExporter.scopeRoleAllowlistSet(
                    org.tidecloak.iga.producer.units.ParentType.client_scope, scope.getId(),
                    scope, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE ClientScopeEntity e SET e.scopeRoleAllowlistAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", scopeId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    // ---- REALM-scoped stampers (forked RealmEntity fields in tidecloak-override) ----

    private void stampRealmConfig(KeycloakSession session, RealmModel realm, String mode,
                                  EntityManager em, IgaChangeRequestEntity cr) {
        try {
            byte[] env = RealmAttestationExporter.realmConfig(realm, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE RealmEntity e SET e.realmConfigAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", realm.getId()).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampRealmDefaultGroupsSet(KeycloakSession session, RealmModel realm, String mode,
                                            EntityManager em, IgaChangeRequestEntity cr) {
        try {
            byte[] env = RealmAttestationExporter.realmDefaultGroupsSetStatic(realm, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE RealmEntity e SET e.realmDefaultGroupsAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", realm.getId()).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampOrgDomainSet(KeycloakSession session, RealmModel realm, String mode,
                                   EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String orgId = firstRowKey(cr, "ORG_ID");
            if (orgId == null) return;
            org.keycloak.organization.OrganizationProvider orgs =
                    session.getProvider(org.keycloak.organization.OrganizationProvider.class);
            if (orgs == null) return;
            OrganizationModel org = orgs.getById(orgId);
            if (org == null) return;
            byte[] env = RealmAttestationExporter.organizationDomainSet(org, realm.getId()).serialize();
            String sig = signProducerEnvelope(session, realm, mode, env);
            em.createQuery("UPDATE OrganizationEntity e SET e.orgDomainAttestation = :sig WHERE e.id = :id")
                    .setParameter("sig", sig).setParameter("id", orgId).executeUpdate();
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    // ---- ADOPT node/edge stampers (manual-signing redesign, 2026-06-06) ----
    //
    // Each ADOPT_<node> CR carries the adopted entity's id under rowsJson key "ID".
    // On commit (post-replay, IGA_REPLAY_ACTIVE set) we build the producer units the
    // node OWNS from the live entity, sign each envelope, and stamp via UnitColumnMapping
    // (which fans the set columns across every owner row, matching the dispatcher /
    // login read). The whole point of routing BOTH the stamp here and the login read
    // through the producer + UnitColumnMapping is that they cannot drift.

    /**
     * Stamp one ADOPT-owned producer unit's column with a NON-REAL placeholder (the same
     * stub {@link #signProducerEnvelope} writes on a non-capable realm) instead of doing a
     * per-CR ORK VVK ceremony. The real 64B sig is produced once, batched, by
     * {@code IgaToggleOnBackfill.convergeAfterCommit} after the ADOPT set drains; the login
     * read fail-closes on the 32B stub until then, so no login can observe it.
     */
    private void signAndStampUnit(KeycloakSession session, RealmModel realm, String mode,
                                  EntityManager em, AttestationUnit unit) {
        if (unit == null) return;
        String prefix = MODE_FIRST_ADMIN.equals(mode) ? FIRSTADMIN_SIG_PREFIX : DUMMY_SIG_PREFIX;
        UnitColumnMapping.stamp(em, unit, stubSign(prefix, unit.serialize()));
    }

    private void stampAdoptUser(KeycloakSession session, RealmModel realm, String mode,
                                EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String userId = firstRowKey(cr, "ID");
            if (userId == null) return;
            UserModel user = session.users().getUserById(realm, userId);
            if (user == null) return;
            // user_identity (6), user_role_mapping_set (7), user_group_membership_set (8).
            // Single-sourced from the producer's per-user closure (perUserUnits) so the
            // firstAdmin ADOPT_USER stamp and the multiAdmin CREATE_USER carrier sign the
            // SAME set the login replay reads — complete by construction (a new per-user
            // unit type added to the producer is picked up here automatically).
            for (org.tidecloak.iga.producer.units.AttestationUnit unit :
                    new RealmAttestationExporter().perUserUnits(em, user, realm.getId())) {
                signAndStampUnit(session, realm, mode, em, unit);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptRole(KeycloakSession session, RealmModel realm, String mode,
                                EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String roleId = firstRowKey(cr, "ID");
            if (roleId == null) return;
            RoleModel role = realm.getRoleById(roleId);
            if (role == null) return;
            // role_definition (4), role_composite_children_set (10).
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.roleDefinition(role, realm.getId()));
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.roleCompositeChildrenSet(role, realm.getId()));
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptGroup(KeycloakSession session, RealmModel realm, String mode,
                                 EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String groupId = firstRowKey(cr, "ID");
            if (groupId == null) return;
            org.keycloak.models.GroupModel group = realm.getGroupById(groupId);
            if (group == null) return;
            // group_definition (5), group_role_mapping_set (9).
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.groupDefinition(group, realm.getId()));
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.groupRoleMappingSet(em, groupId, realm.getId()));
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptClient(KeycloakSession session, RealmModel realm, String mode,
                                  EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String clientUuid = firstRowKey(cr, "ID");
            if (clientUuid == null) return;
            ClientModel client = realm.getClientById(clientUuid);
            if (client == null) return;
            // client_config (1), client_scope_assignment_set (11), client_mapper_set (12),
            // scope_role_allowlist_set/client (14): the shared clientOwnedUnits family,
            // WITHOUT the per-mapper units: a pre-existing client's mappers get their own
            // ADOPT_PROTOCOL_MAPPER edge CRs (see stampAdoptProtocolMapper), unlike the
            // folded mappers of a governed CREATE_CLIENT.
            for (AttestationUnit unit : clientOwnedUnits(session, client, realm.getId(),
                    /* includeOwnedMappers */ false)) {
                signAndStampUnit(session, realm, mode, em, unit);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptClientScope(KeycloakSession session, RealmModel realm, String mode,
                                       EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String scopeId = firstRowKey(cr, "ID");
            if (scopeId == null) return;
            ClientScopeModel scope = realm.getClientScopeById(scopeId);
            if (scope == null) return;
            // client_scope_config (2), client_scope_mapper_set (13),
            // scope_role_allowlist_set/client_scope (14).
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.clientScopeConfig(scope, realm.getId()));
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.clientScopeMapperSet(scope, realm.getId()));
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.scopeRoleAllowlistSet(
                            ParentType.client_scope, scope.getId(), scope, realm.getId()));
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptOrganization(KeycloakSession session, RealmModel realm, String mode,
                                        EntityManager em, IgaChangeRequestEntity cr) {
        try {
            String orgId = firstRowKey(cr, "ID");
            if (orgId == null) return;
            org.keycloak.organization.OrganizationProvider orgs =
                    session.getProvider(org.keycloak.organization.OrganizationProvider.class);
            if (orgs == null) return;
            OrganizationModel org = orgs.getById(orgId);
            if (org == null) return;
            // organization_definition (16), organization_domain_set (17), and the backing
            // group's own units (F10: group_definition always, group_role_mapping_set
            // leaf-gated). The org node is the ONLY stamp owner for the backing group —
            // the ADOPT group scanner routes type=ORGANIZATION groups here by design, so
            // ADOPT_GROUP never covers them. Stub now (like the node units); the toggle-on
            // convergence upgrades member-surfaced units to the real 64B sig.
            String groupId = RealmAttestationExporter.organizationBackingGroupId(em, org.getId());
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.organizationDefinition(org, groupId, realm.getId()));
            signAndStampUnit(session, realm, mode, em,
                    RealmAttestationExporter.organizationDomainSet(org, realm.getId()));
            for (AttestationUnit unit : orgBackingGroupUnits(realm, em, org.getId())) {
                signAndStampUnit(session, realm, mode, em, unit);
            }
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    private void stampAdoptProtocolMapper(KeycloakSession session, RealmModel realm, String mode,
                                          EntityManager em, IgaChangeRequestEntity cr) {
        try {
            // Edge ADOPT rowsJson carries the mapper id under "ID" (see createAdoptEdgeCr).
            String mapperId = firstRowKey(cr, "ID");
            if (mapperId == null) return;
            ProtocolMapperUnit unit =
                    RealmAttestationExporter.protocolMapperUnitById(session, realm, mapperId);
            signAndStampUnit(session, realm, mode, em, unit);
        } catch (RuntimeException fatal) { rethrowIfFailClosed(fatal); }
    }

    // ---- small helpers for the stampers ----

    /** Re-throw only the fail-closed VVK ceremony failures; swallow build/lookup misses. */
    private static void rethrowIfFailClosed(RuntimeException e) {
        String m = e.getMessage();
        if (m != null && m.startsWith("IGA unit-column stamp: VVK ceremony failed")) {
            throw e;
        }
        log.warnf(e, "IGA unit-column stamp: skipped a per-unit-type column stamp (%s)", m);
    }

    /** The first row's value for {@code primary}, falling back to {@code secondary}, or null. */
    private static String firstRowKeyOr(IgaChangeRequestEntity cr, String primary, String secondary) {
        String v = firstRowKey(cr, primary);
        return v != null ? v : firstRowKey(cr, secondary);
    }

    /** The first row's value for {@code key}, or null. */
    private static String firstRowKey(IgaChangeRequestEntity cr, String key) {
        List<Map<String, Object>> rows = parseRows(cr.getRowsJson());
        for (Map<String, Object> row : rows) {
            String v = str(row, key);
            if (v != null) return v;
        }
        return null;
    }

    /** Resolve the client a CREATE_CLIENT / SET_CLIENT_ATTRIBUTE / web-origins CR targets. */
    private static ClientModel resolveClientForStamp(RealmModel realm, IgaChangeRequestEntity cr) {
        // CREATE_CLIENT carries ID (own UUID); attribute/web-origins CRs carry CLIENT_UUID.
        String uuid = firstRowKey(cr, "ID");
        if (uuid == null) uuid = firstRowKey(cr, "CLIENT_UUID");
        return uuid == null ? null : realm.getClientById(uuid);
    }

    /**
     * Build the {@link SignRequestSettingsMidgard} from the realm's
     * {@code tide-vendor-key} config — the iga-core port of
     * {@code VendorResource.ConstructSignSettings}, with the {@code activeVrk}
     * sourced from the {@code clientSecret} {@link SecretKeys} blob (as
     * {@code IGAUtils.signInitialTideAdmin} does). {@code THRESHOLD_T}/{@code THRESHOLD_N}
     * come from env vars; a missing/zero value is fatal (the ORK ceremony is
     * undefined without a real threshold).
     */
    public static SignRequestSettingsMidgard constructSignSettings(MultivaluedHashMap<String, String> config)
            throws Exception {
        String clientSecret = config.getFirst(CFG_CLIENT_SECRET);
        if (clientSecret == null || clientSecret.isBlank()) {
            throw new RuntimeException("IGA firstAdmin sign: tide-vendor-key component has no clientSecret "
                    + "(no activeVrk to sign with)");
        }
        SecretKeys secretKeys = MAPPER.readValue(clientSecret, SecretKeys.class);
        if (secretKeys.activeVrk == null || secretKeys.activeVrk.isBlank()) {
            throw new RuntimeException("IGA firstAdmin sign: clientSecret carries no activeVrk");
        }

        String tEnv = System.getenv(ENV_THRESHOLD_T);
        String nEnv = System.getenv(ENV_THRESHOLD_N);
        int threshold = (tEnv == null || tEnv.isBlank()) ? 0 : Integer.parseInt(tEnv);
        int max = (nEnv == null || nEnv.isBlank()) ? 0 : Integer.parseInt(nEnv);
        if (threshold == 0 || max == 0) {
            throw new RuntimeException("IGA firstAdmin sign: signing-threshold env vars not set "
                    + "(THRESHOLD_T=" + threshold + ", THRESHOLD_N=" + max + ")");
        }

        SignRequestSettingsMidgard settings = new SignRequestSettingsMidgard();
        settings.VVKId = config.getFirst(CFG_VVK_ID);
        settings.HomeOrkUrl = config.getFirst(CFG_HOME_ORK);
        settings.PayerPublicKey = config.getFirst(CFG_PAYER_PUBLIC);
        settings.ObfuscatedVendorPublicKey = config.getFirst(CFG_OBF_GVVK);
        settings.VendorRotatingPrivateKey = secretKeys.activeVrk;
        settings.Threshold_T = threshold;
        settings.Threshold_N = max;
        return settings;
    }

    /**
     * Sign the canonical bytes of a set (or node state) for the multiAdmin
     * set-signing path used by {@code IgaReplayDispatcher}'s nested-child fan-out
     * (see {@link #signSet}). Always the multiAdmin stub — the dispatcher's
     * set-signing model predates modes and is mode-agnostic.
     *
     * <p>TODO: replace with Midgard signClaims() — single crypto swap-point.
     */
    private String sign(byte[] canonical) {
        return stubSign(DUMMY_SIG_PREFIX, canonical);
    }

    /**
     * The deterministic SHA-256 stub: {@code <prefix> + base64(sha256(canonical))}.
     * Determinism (same set → same sig) is exactly what the set-signing model
     * relies on. Shared by both {@link #sign} overloads so the byte-shape is
     * identical across the mode branch and the dispatcher fan-out.
     */
    private static String stubSign(String prefix, byte[] canonical) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(canonical);
            return prefix + java.util.Base64.getEncoder().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 unavailable for TideAttestor dummy signing", e);
        }
    }

    // -------------------------------------------------------------------------
    // Utilities
    // -------------------------------------------------------------------------

    private static List<Map<String, Object>> parseRows(String rowsJson) {
        try {
            return MAPPER.readValue(rowsJson, LIST_MAP_REF);
        } catch (Exception e) {
            throw new RuntimeException("TideAttestor: failed to parse rowsJson", e);
        }
    }

    /** Serialize ROWS_JSON the same way {@code IgaChangeRequestService} does (for the fold path). */
    private static String serializeRows(List<Map<String, Object>> rows) {
        try {
            return MAPPER.writeValueAsString(rows);
        } catch (Exception e) {
            throw new RuntimeException("TideAttestor: failed to serialize rowsJson", e);
        }
    }

    private static String str(Map<String, Object> row, String key) {
        Object v = row.get(key);
        return v != null ? v.toString() : null;
    }

    @Override
    public void close() {
    }
}
