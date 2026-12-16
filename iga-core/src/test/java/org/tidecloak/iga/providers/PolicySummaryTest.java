package org.tidecloak.iga.providers;

import org.junit.jupiter.api.Test;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.NOT_AFTER;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.NOT_BEFORE;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.OTHER_PLAN_ID;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/** The read-time summary approvers see for a SIGN_JIT_POLICY change request. */
@SuppressWarnings("unchecked")
class PolicySummaryTest {

    private static final long NOW = NOT_BEFORE - 60;

    private static Map<String, Object> summary(byte[] bytes, String name) {
        return PolicySummary.of(bytes, name, id -> "release_step", NOW);
    }

    private static List<String> warnings(Map<String, Object> s) {
        return (List<String>) s.get("warnings");
    }

    private static Map<String, Object> release(Map<String, Object> s) {
        return (Map<String, Object>) s.get("release");
    }

    @Test
    void aReleasePlanRendersEveryStepWindowAndKey() throws Exception {
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID);
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));

        assertEquals(GovernedReleasePlan.PLAN_KIND, s.get("kind"));
        assertNull(s.get("error"), String.valueOf(s.get("error")));
        assertTrue(warnings(s).isEmpty(), warnings(s).toString());

        byte[] dtv = Policy.From(bytes).getDataToVerify();
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(dtv));
        assertEquals(sha, s.get("policySha256"), "policySha256 is over dataToVerify");
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-512").digest(dtv)), s.get("pid"));

        Map<String, Object> r = release(s);
        assertEquals(PLAN_ID, r.get("planId"));
        assertEquals("staging", r.get("targetEnv"));
        assertEquals(sha, r.get("policySha256"));

        Map<String, Object> window = (Map<String, Object>) r.get("window");
        assertEquals(NOT_BEFORE, ((Map<String, Object>) window.get("notBefore")).get("epoch"));
        assertEquals(NOT_AFTER, ((Map<String, Object>) window.get("notAfter")).get("epoch"));
        assertEquals(6L * 3600, window.get("lengthSeconds"));
        assertEquals(120, window.get("maxSkewSeconds"));

        Map<String, Object> keys = (Map<String, Object>) r.get("keys");
        Map<String, Object> agent = (Map<String, Object>) keys.get("agent");
        assertEquals(ReleasePlanFixtures.key(1), agent.get("b64url"));
        assertEquals(GovernedReleasePlan.fingerprint(GovernedReleasePlan.decodeKey(ReleasePlanFixtures.key(1))),
                agent.get("fingerprint"));
        assertTrue(((String) agent.get("fingerprint")).matches("^[0-9a-f]{4}( [0-9a-f]{4}){3}$"));
        assertNotNull(((Map<String, Object>) keys.get("gateway")).get("fingerprint"));
        assertNotNull(((Map<String, Object>) keys.get("vvk")).get("fingerprint"));

        List<Map<String, Object>> steps = (List<Map<String, Object>>) r.get("steps");
        assertEquals(2, steps.size());
        Map<String, Object> s1 = steps.get(0);
        assertEquals("s1", s1.get("id"));
        assertEquals("S1-build.yml", s1.get("workflow"));
        assertEquals("refs/tags/plan/" + PLAN_ID, s1.get("ref"));
        assertEquals(ReleasePlanFixtures.SHA, s1.get("commit"));
        assertEquals(2, s1.get("maxAttempts"));
        assertEquals(1, s1.get("maxRetries"));
        Map<String, Object> pinned = (Map<String, Object>) s1.get("pinned");
        assertEquals("true", pinned.get("reset_staging"));
        assertEquals("false", pinned.get("deploy_vms"));
        assertEquals("0.14.51", pinned.get("npm_version"));
        assertEquals("26.7.5", pinned.get("kc_version"));
        assertEquals("staging", ((Map<String, Object>) s1.get("inputs")).get("target"),
                "the full inputs map is shown as well as the pinned ones");
        assertEquals(0, ((Map<String, Object>) steps.get(1).get("pinned")).size());
    }

    @Test
    void anInputsShaMismatchIsWarnedOnThatStep() {
        String tampered = ReleasePlanFixtures.stepsJson(PLAN_ID)
                .replace("\"reset_staging\":\"true\"", "\"reset_staging\":\"false\"");
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of(GovernedReleasePlan.P_STEPS, tampered));
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));

        assertTrue(warnings(s).stream().anyMatch(w -> w.startsWith("step s1: inputs_sha MISMATCH")),
                warnings(s).toString());
        List<Map<String, Object>> steps = (List<Map<String, Object>>) release(s).get("steps");
        assertFalse(((List<String>) steps.get(0).get("warnings")).isEmpty());
        assertTrue(((List<String>) steps.get(1).get("warnings")).isEmpty());
    }

    @Test
    void malformedStepsGiveAClearError() {
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of(GovernedReleasePlan.P_STEPS, "[{\"id\":"));
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));

        assertEquals(GovernedReleasePlan.PLAN_KIND, s.get("kind"));
        String error = (String) s.get("error");
        assertNotNull(error);
        assertTrue(error.startsWith("MALFORMED RELEASE PLAN"), error);
        assertTrue(error.contains("Steps is not valid JSON"), error);
        assertNull(release(s).get("steps"));
        // The rest of the plan is still shown.
        assertEquals(PLAN_ID, release(s).get("planId"));
    }

    @Test
    void aKeyStillSentAsBytIsAnError() {
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_AGENT_KEY, new byte[32]));
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(((String) s.get("error")).contains("AgentPublicKey must be a str"), (String) s.get("error"));
    }

    @Test
    void aMalformedKeyIsAnError() {
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_GATEWAY_KEY, "A".repeat(42) + "B"));
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));
        String error = (String) s.get("error");
        // Refused either by the decoder or by the canonical re-encode check.
        assertTrue(error.contains("GatewayPublicKey "), error);
        Map<String, Object> gw = (Map<String, Object>) ((Map<String, Object>) release(s).get("keys")).get("gateway");
        assertNull(gw.get("fingerprint"));
        assertNotNull(gw.get("error"));
    }

    @Test
    void aMissingParamIsAnError() {
        Map<String, Object> drop = new LinkedHashMap<>();
        drop.put(GovernedReleasePlan.P_VVK_KEY, null);
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID, drop);
        assertTrue(((String) summary(bytes, ReleasePlanFixtures.name(PLAN_ID)).get("error"))
                .contains("VvkPublicKey is missing"));
    }

    @Test
    void aNameThatIsNotThePlanIdIsAnError() {
        Map<String, Object> s = summary(ReleasePlanFixtures.planBytes(PLAN_ID), ReleasePlanFixtures.name(OTHER_PLAN_ID));
        String error = (String) s.get("error");
        assertNotNull(error);
        assertTrue(error.contains("must be named '" + ReleasePlanFixtures.name(PLAN_ID) + "'"), error);
    }

    @Test
    void anOverlongWindowIsAnError() {
        byte[] bytes = ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_NOT_AFTER, (int) (NOT_BEFORE + 86401)));
        String error = (String) summary(bytes, ReleasePlanFixtures.name(PLAN_ID)).get("error");
        assertTrue(error.contains("the limit is 86400"), error);
    }

    @Test
    void anExpiryThatIsNotNotAfterIsWarned() {
        byte[] bytes = ReleasePlanFixtures.plan(ReleasePlanFixtures.params(PLAN_ID, null), NOT_AFTER + 5).ToBytes();
        Map<String, Object> s = summary(bytes, ReleasePlanFixtures.name(PLAN_ID));
        assertTrue(warnings(s).stream().anyMatch(w -> w.contains("differs from NotAfter")), warnings(s).toString());
    }

    @Test
    void aGenericPolicyGetsTheGenericDumpOnly() {
        PolicyParameters p = new PolicyParameters();
        p.put("Blob", new byte[40]);
        p.put("Grant", "case:read");
        p.put("Tier", 3);
        byte[] bytes = ReleasePlanFixtures.plan(p, null).ToBytes();
        Map<String, Object> s = PolicySummary.of(bytes, "jit:myclient", id -> null, NOW);

        assertEquals("policy", s.get("kind"));
        assertNull(s.get("release"));
        Map<String, Object> params = (Map<String, Object>) s.get("params");
        assertEquals("case:read", ((Map<String, Object>) params.get("Grant")).get("value"));
        assertEquals(40, ((Map<String, Object>) params.get("Blob")).get("len"));
        assertEquals("num", ((Map<String, Object>) params.get("Tier")).get("type"));
        assertEquals("UNKNOWN", s.get("contractName"));
        assertTrue(warnings(s).contains("policy has no expiry"));
        assertTrue(warnings(s).stream().anyMatch(w -> w.contains("not uploaded")));
    }

    @Test
    void unparseableBytesGiveAnErrorSummary() {
        Map<String, Object> s = PolicySummary.of(new byte[]{1, 2, 3}, "x", null, NOW);
        assertEquals("error", s.get("kind"));
        assertNotNull(s.get("error"));
    }

    // ---- read-time application to rows -------------------------------------------------------

    private static List<Map<String, Object>> jitRows(byte[] policy, String name, Object storedSummary) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("JIT_POLICY_NAME", name);
        row.put("POLICY_BODY_UNSIGNED", Base64.getEncoder().encodeToString(policy));
        if (storedSummary != null) row.put(PolicySummary.ROW_KEY, storedSummary);
        List<Map<String, Object>> rows = new ArrayList<>();
        rows.add(row);
        return rows;
    }

    @Test
    void aStoredSummaryThatDisagreesWithThePolicyIsReplaced() {
        // A forged summary written into the rows claims a harmless plan. The policy bytes say
        // otherwise, and the bytes are what gets signed, so the bytes are what must be shown.
        Map<String, Object> forged = new LinkedHashMap<>();
        forged.put("kind", GovernedReleasePlan.PLAN_KIND);
        forged.put("policySha256", "00".repeat(32));
        forged.put("release", Map.of("planId", OTHER_PLAN_ID, "targetEnv", "nowhere"));
        byte[] policy = ReleasePlanFixtures.planBytes(PLAN_ID);
        List<Map<String, Object>> rows = jitRows(policy, ReleasePlanFixtures.name(PLAN_ID), forged);

        PolicySummary.applyToRows(rows, "SIGN_JIT_POLICY", id -> "release_step");

        Map<String, Object> shown = (Map<String, Object>) rows.get(0).get(PolicySummary.ROW_KEY);
        assertNotEquals(forged, shown);
        assertEquals(PLAN_ID, release(shown).get("planId"));
        assertEquals("staging", release(shown).get("targetEnv"));
        assertNotEquals("00".repeat(32), shown.get("policySha256"));
        assertEquals(summary(policy, ReleasePlanFixtures.name(PLAN_ID)).get("policySha256"), shown.get("policySha256"));
    }

    @Test
    void aStoredSummaryOnAnyOtherChangeRequestIsDropped() {
        List<Map<String, Object>> rows = jitRows(ReleasePlanFixtures.planBytes(PLAN_ID), "x", Map.of("kind", "forged"));
        PolicySummary.applyToRows(rows, "GRANT_ROLES", null);
        assertFalse(rows.get(0).containsKey(PolicySummary.ROW_KEY));
    }

    @Test
    void garbageInTheRowsNeverThrows() {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("POLICY_BODY_UNSIGNED", "%%% not base64 %%%");
        List<Map<String, Object>> rows = new ArrayList<>();
        rows.add(row);
        PolicySummary.applyToRows(rows, "SIGN_JIT_POLICY", null);
        assertEquals("error", ((Map<String, Object>) rows.get(0).get(PolicySummary.ROW_KEY)).get("kind"));
    }
}
