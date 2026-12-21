package org.tidecloak.iga.providers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.NOT_BEFORE;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/**
 * Cases where the summary could show approvers something other than what the orks parse: duplicate
 * or unknown-type params, look-alike characters, shared or published test keys. For a plan each of
 * these is a plan error (published test keys a warning only where the realm allows test keys).
 */
@SuppressWarnings("unchecked")
class PolicySummaryIntegrityTest {

    private static final long NOW = NOT_BEFORE - 60;

    private static Map<String, Object> summary(byte[] bytes, String name) {
        return PolicySummary.of(bytes, name, id -> "release_step", NOW);
    }

    private static String error(Map<String, Object> s) {
        return (String) s.get("error");
    }

    private static List<String> warnings(Map<String, Object> s) {
        return (List<String>) s.get("warnings");
    }

    // ---- what the parser cannot see ---------------------------------------------------------

    @Test
    void aDuplicateParamIsAPlanError() {
        // The Midgard parser keeps the LAST TargetEnv; another parser may keep the first.
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(plan));
        entries.add(ReleasePlanFixtures.strEntry(GovernedReleasePlan.P_TARGET_ENV, "production"));
        byte[] tampered = ReleasePlanFixtures.withParamEntries(plan, entries);

        Map<String, Object> s = summary(tampered, ReleasePlanFixtures.name(PLAN_ID));
        assertNotNull(error(s));
        assertTrue(error(s).contains("'TargetEnv' appears more than once"), error(s));
    }

    @Test
    void anUnknownTypeIsAPlanErrorAndCannotHideThePlan() {
        // An unknown-type entry first: the Midgard parser stops there and sees no params at all,
        // so neither the PlanKind nor the name rule would notice this is a plan.
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>();
        entries.add(ReleasePlanFixtures.paramEntry("Aaa", "xyz", new byte[]{1}));
        entries.addAll(ReleasePlanFixtures.paramEntries(plan));
        byte[] hidden = ReleasePlanFixtures.withParamEntries(plan, entries);

        assertTrue(GovernedReleasePlan.rawDeclaresPlan(hidden));
        Map<String, Object> s = summary(hidden, "innocent-looking");
        assertEquals(GovernedReleasePlan.PLAN_KIND, s.get("kind"), "detected from the raw entries");
        assertTrue(error(s).contains("unknown type 'xyz'"), error(s));
    }

    @Test
    void aNumOfTheWrongWidthIsAPlanError() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>();
        for (byte[] e : ReleasePlanFixtures.paramEntries(plan)) {
            String name = new String(org.midgard.Serialization.Tools.GetValue(e, 0));
            entries.add(name.equals(GovernedReleasePlan.P_MAX_SKEW)
                    ? ReleasePlanFixtures.paramEntry(name, "num", new byte[]{120, 0}) : e);
        }
        Map<String, Object> s = summary(ReleasePlanFixtures.withParamEntries(plan, entries),
                ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(error(s).contains("is a num of 2 bytes"), error(s));
    }

    @Test
    void aRoundTripMismatchIsAPlanErrorButOnlyAWarningOtherwise() {
        // A duplicate in a non-plan policy is still reported, but only as a warning.
        org.midgard.models.Policy.PolicyParameters p = new org.midgard.models.Policy.PolicyParameters();
        p.put("Grant", "x");
        byte[] ordinary = ReleasePlanFixtures.plan(p, NOT_BEFORE + 600).ToBytes();
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(ordinary));
        entries.add(ReleasePlanFixtures.paramEntry("Grant", "str", "y".getBytes()));
        Map<String, Object> s = summary(ReleasePlanFixtures.withParamEntries(ordinary, entries), "jit:x");
        assertEquals("policy", s.get("kind"));
        assertNull(error(s));
        assertTrue(warnings(s).stream().anyMatch(w -> w.contains("appears more than once")), warnings(s).toString());
    }

    @Test
    void theRawWalkSeesEveryEntry() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] dtv = org.midgard.Serialization.Tools.GetValue(plan, 0);
        GovernedReleasePlan.RawParams raw = GovernedReleasePlan.rawParams(dtv);
        assertEquals(GovernedReleasePlan.PLAN_PARAMS, raw.names());
        assertTrue(raw.defects().isEmpty(), raw.defects().toString());
        assertTrue(raw.orderDefects().isEmpty(), raw.orderDefects().toString());
        assertTrue(GovernedReleasePlan.structureDefects(plan).isEmpty());
        assertNull(GovernedReleasePlan.roundTripDefect(plan));
        assertTrue(GovernedReleasePlan.planIntegrityErrors(plan,
                org.midgard.models.Policy.Policy.From(plan)).isEmpty());
    }

    // ---- where the orks' parser is lax ------------------------------------------------------

    /** The plan with the entry named {@code name} replaced by {@code entry}. */
    private static byte[] withEntry(String name, byte[] entry) {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>();
        for (byte[] e : ReleasePlanFixtures.paramEntries(plan)) {
            String n = new String(org.midgard.Serialization.Tools.GetValue(e, 0));
            entries.add(n.equals(name) ? entry : e);
        }
        return ReleasePlanFixtures.withParamEntries(plan, entries);
    }

    @Test
    void aLongNumIsAPlanError() {
        byte[] b = withEntry(GovernedReleasePlan.P_MAX_SKEW,
                ReleasePlanFixtures.paramEntry(GovernedReleasePlan.P_MAX_SKEW, "num", new byte[]{120, 0, 0, 0, 9}));
        assertTrue(error(summary(b, ReleasePlanFixtures.name(PLAN_ID))).contains("is a num of 5 bytes"));
    }

    @Test
    void aBlnOtherThanZeroOrOneIsADefect() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(plan));
        entries.add(ReleasePlanFixtures.paramEntry("Zzz", "bln", new byte[]{2}));
        String e = error(summary(ReleasePlanFixtures.withParamEntries(plan, entries),
                ReleasePlanFixtures.name(PLAN_ID)));
        assertTrue(e.contains("'Zzz' is a bln that is not the single byte 0 or 1"), e);
    }

    @Test
    void invalidUtf8InAStrIsAPlanError() {
        // Decoded lossily, 0xC3 0x28 would show as U+FFFD followed by '('.
        byte[] b = withEntry(GovernedReleasePlan.P_REPO, ReleasePlanFixtures.paramEntry(
                GovernedReleasePlan.P_REPO, "str", new byte[]{'t', (byte) 0xC3, '('}));
        String e = error(summary(b, ReleasePlanFixtures.name(PLAN_ID)));
        assertTrue(e.contains("'Repo' is a str that is not valid UTF-8"), e);
    }

    @Test
    void anEntryWithExtraFieldsIsAPlanError() {
        byte[] extra = org.midgard.Serialization.Tools.CreateTideMemory(
                "TargetEnv".getBytes(), "str".getBytes(), "staging".getBytes(), "production".getBytes());
        String e = error(summary(withEntry(GovernedReleasePlan.P_TARGET_ENV, extra),
                ReleasePlanFixtures.name(PLAN_ID)));
        assertTrue(e.contains("is not exactly [name, type, value]"), e);
    }

    @Test
    void trailingBytesAfterThePolicyAreAPlanError() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        byte[] trailing = java.util.Arrays.copyOf(plan, plan.length + 3);
        String e = error(summary(trailing, ReleasePlanFixtures.name(PLAN_ID)));
        assertTrue(e.contains("the policy has bytes after its last entry"), e);
    }

    @Test
    void theStrictWalkRefusesBytesThatDoNotTile() {
        byte[] tm = org.midgard.Serialization.Tools.CreateTideMemory("a".getBytes(), "b".getBytes());
        assertEquals(2, GovernedReleasePlan.strictEntries(tm).size());
        assertNull(GovernedReleasePlan.strictEntries(java.util.Arrays.copyOf(tm, tm.length + 2)));
        byte[] tooLong = tm.clone();
        tooLong[tm.length - 5] = 9; // second entry's length now runs past the end
        assertNull(GovernedReleasePlan.strictEntries(tooLong));
        assertTrue(GovernedReleasePlan.strictEntries(new byte[0]).isEmpty(), "Midgard's empty record");
    }

    @Test
    void outOfOrderParamsAreAPlanErrorOnly() {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<byte[]> entries = new ArrayList<>(ReleasePlanFixtures.paramEntries(plan));
        java.util.Collections.swap(entries, 0, entries.size() - 1);
        String e = error(summary(ReleasePlanFixtures.withParamEntries(plan, entries),
                ReleasePlanFixtures.name(PLAN_ID)));
        assertTrue(e.contains("ordinal name order"), e);

        org.midgard.models.Policy.PolicyParameters p = new org.midgard.models.Policy.PolicyParameters();
        p.put("Zeta", "1");
        p.put("Alpha", "2");
        Map<String, Object> s = summary(ReleasePlanFixtures.plan(p, NOT_BEFORE + 600).ToBytes(), "jit:x");
        assertNull(error(s));
        assertTrue(warnings(s).stream().noneMatch(w -> w.contains("order")), warnings(s).toString());
    }

    // ---- authorizer ModelIds ---------------------------------------------------------------

    private static byte[] withModels(String[] models, org.midgard.models.Policy.PolicyParameters params) {
        return new org.midgard.models.Policy.Policy(ReleasePlanFixtures.CONTRACT_ID, models, "the-realms-vvk",
                org.midgard.models.Policy.ApprovalType.IMPLICIT, org.midgard.models.Policy.ExecutionType.PUBLIC,
                params, NOT_BEFORE + 600).ToBytes();
    }

    @Test
    void aPolicyThatCanAuthorizeNewPoliciesIsLoudlyWarned() {
        org.midgard.models.Policy.PolicyParameters p = new org.midgard.models.Policy.PolicyParameters();
        p.put("Grant", "x");
        for (String[] models : List.of(new String[]{"Policy:1"}, new String[]{"any"},
                new String[]{"Other:1", "Policy:1"})) {
            Map<String, Object> s = summary(withModels(models, p), "jit:x");
            assertEquals(true, s.get("authorizesNewPolicies"), String.join(",", models));
            assertTrue(warnings(s).get(0).startsWith("THIS POLICY CAN AUTHORIZE NEW POLICIES"), warnings(s).toString());
            assertNull(error(s), "a warning, not an error, outside the plan rules");
        }
        Map<String, Object> ordinary = summary(withModels(new String[]{"Other:1"}, p), "jit:x");
        assertEquals(false, ordinary.get("authorizesNewPolicies"));
        assertTrue(warnings(ordinary).stream().noneMatch(w -> w.contains("AUTHORIZE")));
    }

    @Test
    void aPlanThatCanAuthorizeNewPoliciesIsAPlanError() {
        Map<String, Object> s = summary(withModels(new String[]{"Policy:1"},
                ReleasePlanFixtures.params(PLAN_ID, null)), ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(error(s).contains("must not be able to authorize new policies"), error(s));
    }

    // ---- look-alike characters -------------------------------------------------------------

    @Test
    void nonAsciiInAPlanStrParamIsAPlanError() {
        String[][] cases = {
                {GovernedReleasePlan.P_REPO, "example-org/example-repі"},             // Cyrillic i
                {GovernedReleasePlan.P_TARGET_ENV, "stag​ing"},                      // zero-width space
                {GovernedReleasePlan.P_OWNER, "11111111-2222-4333-8444-‮555555555555"}, // RTL override
                {GovernedReleasePlan.P_REPO, "example-org/example-repo\n"},          // control char
        };
        for (String[] c : cases) {
            Map<String, Object> s = summary(ReleasePlanFixtures.planBytes(PLAN_ID, Map.of(c[0], c[1])),
                    ReleasePlanFixtures.name(PLAN_ID));
            assertNotNull(error(s), c[0]);
            assertTrue(error(s).contains("'" + c[0] + "' contains a character outside printable ASCII"),
                    error(s));
        }
    }

    // ---- keys ---------------------------------------------------------------------------------

    @Test
    void twoRolesSharingAKeyIsAPlanError() {
        Map<String, Object> s = summary(ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_GATEWAY_KEY, ReleasePlanFixtures.key(1))),
                ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(error(s).contains("AgentPublicKey and GatewayPublicKey are the same key"), error(s));

        s = summary(ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_VVK_KEY, ReleasePlanFixtures.key(2))),
                ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(error(s).contains("GatewayPublicKey and VvkPublicKey are the same key"), error(s));
    }

    private static final String PUBLISHED_OTHER_KEY = "0gU2ATbt8FcoQaSTFlJ0HvQSE4K38XCwg-QSaY53wpk";

    @Test
    void aPublishedTestKeyIsAPlanErrorByDefault() {
        Map<String, Object> s = summary(ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_AGENT_KEY, PUBLISHED_OTHER_KEY)),
                ReleasePlanFixtures.name(PLAN_ID));
        assertNotNull(error(s), "a realm that does not allow test keys shows an error");
        assertTrue(error(s).contains("AgentPublicKey is the published test key 'other'"), error(s));
        assertTrue(error(s).contains(GovernedReleasePlan.ATTR_ALLOW_TEST_KEYS + "=true"), error(s));
        assertFalse(warnings(s).stream().anyMatch(w -> w.contains("published test key")), warnings(s).toString());
    }

    @Test
    void aPublishedTestKeyIsOnlyWarnedWhereTheRealmAllowsTestKeys() {
        Map<String, Object> s = PolicySummary.of(ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_AGENT_KEY, PUBLISHED_OTHER_KEY)),
                ReleasePlanFixtures.name(PLAN_ID), id -> "release_step", NOW, true);
        assertNull(error(s), error(s));
        assertTrue(warnings(s).stream().anyMatch(w -> w.contains("AgentPublicKey is the published test key 'other'")),
                warnings(s).toString());
    }

    @Test
    void theAttributeMustBeTrue() {
        assertTrue(GovernedReleasePlan.testKeysAllowed("true"));
        assertTrue(GovernedReleasePlan.testKeysAllowed(" TRUE "));
        assertFalse(GovernedReleasePlan.testKeysAllowed(null));
        assertFalse(GovernedReleasePlan.testKeysAllowed(""));
        assertFalse(GovernedReleasePlan.testKeysAllowed("yes"));
        assertFalse(GovernedReleasePlan.testKeysAllowed("false"));
    }

    // ---- the release_step contract vector, end to end ----------------------------------------

    /**
     * Resource {@code release_step/release_step.v1.json}: a verbatim copy of the release_step
     * contract's published test vectors (v1), pinned by its SHA-256 below. Every value in it is a
     * placeholder (example repo, synthetic plan id and commit), and its keys are TEST-ONLY: their
     * seeds are published in the file. Re-copy it, and update the hash, when the contract's
     * vectors change.
     */
    private static JsonNode contractVector() throws Exception {
        byte[] raw;
        try (InputStream in = PolicySummaryIntegrityTest.class.getResourceAsStream(
                "/release_step/release_step.v1.json")) {
            assertNotNull(in);
            raw = in.readAllBytes();
        }
        assertEquals("608b18ea215b4e20ec4f1af5ec82e13ef12506b5c2244661dbeaae012f528531",
                HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw)));
        return new ObjectMapper().readTree(raw);
    }

    @Test
    void thePublishedTestKeysAreTheVectorsKeys() throws Exception {
        JsonNode keys = contractVector().get("keys");
        assertEquals(4, keys.size());
        java.util.Iterator<Map.Entry<String, JsonNode>> it = keys.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            assertEquals(e.getKey(), GovernedReleasePlan.PUBLISHED_TEST_KEYS.get(e.getValue().textValue()),
                    e.getKey());
        }
        assertEquals(4, GovernedReleasePlan.PUBLISHED_TEST_KEYS.size());
    }

    @Test
    void theContractVectorPlanIsAPlanErrorWhereTestKeysAreNotAllowed() throws Exception {
        JsonNode v = contractVector();
        byte[] unsigned = Base64.getDecoder().decode(v.get("policyUnsigned").textValue());
        String planId = v.get("params").get("PlanId").textValue();
        Map<String, Object> s = PolicySummary.of(unsigned, GovernedReleasePlan.NAME_PREFIX + planId,
                id -> "release_step", v.get("now").asLong());
        List<String> errors = (List<String>) s.get("errors");
        assertNotNull(errors);
        assertEquals(3, errors.stream().filter(x -> x.contains("published test key")).count(), errors.toString());
        assertFalse(errors.stream().anyMatch(x -> !x.contains("published test key")), errors.toString());
    }

    @Test
    void theContractVectorPlanSummarisesToTheSameHashesAndFingerprints() throws Exception {
        JsonNode v = contractVector();
        byte[] unsigned = Base64.getDecoder().decode(v.get("policyUnsigned").textValue());
        String planId = v.get("params").get("PlanId").textValue();
        Map<String, Object> s = PolicySummary.of(unsigned, GovernedReleasePlan.NAME_PREFIX + planId,
                id -> "release_step", v.get("now").asLong(), true);

        assertNull(error(s), error(s));
        assertEquals(v.get("policySha256").textValue(), s.get("policySha256"));
        assertEquals(v.get("pid").textValue(), s.get("pid"));
        Map<String, Object> keys = (Map<String, Object>) ((Map<String, Object>) s.get("release")).get("keys");
        for (String role : List.of("agent", "gateway", "vvk")) {
            String fp = (String) ((Map<String, Object>) keys.get(role)).get("fingerprint");
            assertEquals(v.get("fingerprints").get(role).textValue(), fp.replace(" ", ""), role);
        }
        // Its keys are the published test keys and this realm allows them: all three are warned,
        // nothing else is.
        List<String> w = warnings(s);
        assertEquals(3, w.stream().filter(x -> x.contains("published test key")).count(), w.toString());
        assertFalse(w.stream().anyMatch(x -> !x.contains("published test key")), w.toString());
    }
}
