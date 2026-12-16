package org.tidecloak.iga.providers;

import org.junit.jupiter.api.Test;
import org.midgard.models.Policy.Policy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.OTHER_PLAN_ID;

/** Naming rules, strict key decoding, Steps parsing and the JCS / inputs_sha recomputation. */
class GovernedReleasePlanTest {

    private static Policy plan(String planId) {
        return Policy.From(ReleasePlanFixtures.planBytes(planId));
    }

    // ---- naming -----------------------------------------------------------------------------

    @Test
    void theNameMustEqualThePlanId() {
        assertNull(GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name(PLAN_ID), plan(PLAN_ID)));

        String err = GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name(OTHER_PLAN_ID), plan(PLAN_ID));
        assertNotNull(err, "a plan filed under another plan's name must be refused");
        assertTrue(err.contains(ReleasePlanFixtures.name(PLAN_ID)), err);
    }

    @Test
    void aPlanFiledOutsideTheNamespaceIsRefused() {
        // The rule applies to the policy as well as the name: a plan cannot dodge it by being filed
        // under an ordinary name.
        assertNotNull(GovernedReleasePlan.nameBindingError("eir-agent-a", plan(PLAN_ID)));
    }

    @Test
    void aDifferentlyCasedPrefixIsStillInTheNamespace() {
        assertTrue(GovernedReleasePlan.isGovernedReleaseName("Governed-Release:" + PLAN_ID));
        assertNotNull(GovernedReleasePlan.nameBindingError("GOVERNED-RELEASE:" + PLAN_ID, plan(PLAN_ID)));
    }

    @Test
    void anUppercaseOrNonUuidPlanIdIsRefused() {
        String upper = PLAN_ID.toUpperCase();
        Policy p = Policy.From(ReleasePlanFixtures.planBytes(upper));
        assertNotNull(GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name(upper), p));

        Policy q = Policy.From(ReleasePlanFixtures.planBytes("not-a-uuid"));
        assertNotNull(GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name("not-a-uuid"), q));
    }

    @Test
    void aGovernedReleaseNameOnANonPlanPolicyIsRefused() {
        Policy noKind = Policy.From(ReleasePlanFixtures.planBytes(PLAN_ID,
                Map.of(GovernedReleasePlan.P_PLAN_KIND, "something-else")));
        assertNotNull(GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name(PLAN_ID), noKind));
        assertNotNull(GovernedReleasePlan.nameBindingError(ReleasePlanFixtures.name(PLAN_ID), null));
    }

    @Test
    void ordinaryNamesAreUntouched() {
        // Eir renews its grants weekly under the same names; the rules must not reach them.
        Policy ordinary = ReleasePlanFixtures.plan(new org.midgard.models.Policy.PolicyParameters(), 1L);
        assertNull(GovernedReleasePlan.nameBindingError("eir-agent-a", ordinary));
        assertFalse(GovernedReleasePlan.appliesTo("eir-agent-b-rehearsal", ordinary));
    }

    // ---- keys -------------------------------------------------------------------------------

    @Test
    void aCanonicalKeyDecodesTo32Bytes() {
        byte[] raw = GovernedReleasePlan.decodeKey(ReleasePlanFixtures.key(7));
        assertEquals(32, raw.length);
        assertEquals(7, raw[0]);
    }

    @Test
    void malformedKeysAreRefused() {
        String good = ReleasePlanFixtures.key(1);
        assertThrows(IllegalArgumentException.class, () -> GovernedReleasePlan.decodeKey(null));
        assertThrows(IllegalArgumentException.class, () -> GovernedReleasePlan.decodeKey(good + "="),
                "padding is not allowed");
        assertThrows(IllegalArgumentException.class, () -> GovernedReleasePlan.decodeKey(good.substring(1)),
                "42 characters");
        assertThrows(IllegalArgumentException.class, () -> GovernedReleasePlan.decodeKey(good + "A"),
                "44 characters");
        assertThrows(IllegalArgumentException.class,
                () -> GovernedReleasePlan.decodeKey(good.substring(0, 42) + "+"), "standard alphabet");
        // Same 32 bytes as 43 'A's, but with a spare low bit set: not canonical.
        assertThrows(IllegalArgumentException.class,
                () -> GovernedReleasePlan.decodeKey("A".repeat(42) + "B"));
        // A raw 32-byte key sent as standard base64 with padding (the old byt-era habit).
        String std = Base64.getEncoder().encodeToString(new byte[32]);
        assertThrows(IllegalArgumentException.class, () -> GovernedReleasePlan.decodeKey(std));
    }

    @Test
    void fingerprintIsTheFirst16HexOfSha256GroupedInFours() {
        // SHA-256 of 32 zero bytes = 66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        byte[] zero = GovernedReleasePlan.decodeKey("A".repeat(43));
        assertEquals("6668 7aad f862 bd77", GovernedReleasePlan.fingerprint(zero));
    }

    // ---- JCS / inputs_sha -------------------------------------------------------------------

    @Test
    void jcsSortsKeysAndEscapesLikeJsonStringify() {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("b", "x");
        in.put("a", "q\"\\\n\u0001é/");
        assertEquals("{\"a\":\"q\\\"\\\\\\n\\u0001é/\",\"b\":\"x\"}", GovernedReleasePlan.jcs(in));
    }

    @Test
    void jcsSortsByUtf16CodeUnit() {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("a", "1");
        in.put("B", "2");
        in.put("_", "3");
        // 'B' (0x42) < '_' (0x5F) < 'a' (0x61)
        assertEquals("{\"B\":\"2\",\"_\":\"3\",\"a\":\"1\"}", GovernedReleasePlan.jcs(in));
    }

    @Test
    void inputsShaOfTheEmptyObjectMatchesTheKnownVector() {
        // SHA-256("{}") = 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a
        String sha = GovernedReleasePlan.inputsSha(Map.of());
        assertEquals(43, sha.length());
        assertEquals("44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
                HexFormat.of().formatHex(Base64.getUrlDecoder().decode(sha)));
    }

    @Test
    void loneSurrogatesAreRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> GovernedReleasePlan.jcs(Map.of("k", "\ud800")));
    }

    // ---- Steps ------------------------------------------------------------------------------

    @Test
    void aWellFormedStepsListParsesWithNoWarnings() {
        String json = ReleasePlanFixtures.stepsJson(PLAN_ID);
        List<GovernedReleasePlan.Step> steps = GovernedReleasePlan.parseSteps(json);
        assertEquals(2, steps.size());
        assertEquals("s1", steps.get(0).id());
        assertEquals("true", steps.get(0).inputs().get("reset_staging"));
        assertTrue(GovernedReleasePlan.stepWarnings(json, steps, PLAN_ID).isEmpty());
    }

    @Test
    void malformedStepsAreRefusedWithAClearMessage() {
        String good = ReleasePlanFixtures.stepsJson(PLAN_ID);
        assertMalformed("not valid JSON", "[{");
        assertMalformed("must be a JSON array", "{}");
        assertMalformed("is empty", "[]");
        assertMalformed("must be an object", "[1]");
        assertMalformed("exactly the keys", good.replace("\"wf\":\"S1-build.yml\"", "\"wf\":\"S1-build.yml\",\"x\":\"y\""));
        assertMalformed("exactly the keys", good.replace(",\"max\":2", ""));
        assertMalformed("max must be 1..5", good.replace("\"max\":2", "\"max\":6"));
        assertMalformed("max must be 1..5", good.replace("\"max\":2", "\"max\":0"));
        assertMalformed("max must be an integer", good.replace("\"max\":2", "\"max\":\"2\""));
        assertMalformed("max must be an integer", good.replace("\"max\":2", "\"max\":1.5"));
        assertMalformed("is repeated", good.replace("\"id\":\"s2\"", "\"id\":\"s1\""));
        assertMalformed(".wf must be", good.replace("S1-build.yml", "../x.sh"));
        assertMalformed(".sha must be", good.replaceFirst(ReleasePlanFixtures.SHA, "ABC"));
        assertMalformed(".inputs_sha must be", good.replaceFirst("\"inputs_sha\":\"[^\"]+\"", "\"inputs_sha\":\"short\""));
        assertMalformed("must be a string", good.replace("\"deploy_vms\":\"false\"", "\"deploy_vms\":false"));
        assertMalformed("not valid JSON", good.replace("\"id\":\"s1\"", "\"id\":\"s1\",\"id\":\"s9\""));
    }

    @Test
    void tooManyOrTooLargeStepsAreRefused() {
        StringBuilder many = new StringBuilder("[");
        for (int i = 0; i < GovernedReleasePlan.MAX_STEPS + 1; i++) {
            if (i > 0) many.append(',');
            many.append("{\"id\":\"s").append(i).append("\",\"inputs\":{},\"inputs_sha\":\"")
                    .append(GovernedReleasePlan.inputsSha(Map.of())).append("\",\"max\":1,\"ref\":\"r\",\"sha\":\"")
                    .append(ReleasePlanFixtures.SHA).append("\",\"wf\":\"a.yml\"}");
        }
        many.append(']');
        assertMalformed("the limit is 16", many.toString());

        String big = "[\"" + "x".repeat(GovernedReleasePlan.MAX_STEPS_BYTES) + "\"]";
        assertMalformed("the limit is 8192", big);
    }

    @Test
    void anInputsShaThatDoesNotMatchTheInputsIsFlagged() {
        String good = ReleasePlanFixtures.stepsJson(PLAN_ID);
        String tampered = good.replace("\"reset_staging\":\"true\"", "\"reset_staging\":\"false\"");
        List<GovernedReleasePlan.Step> steps = GovernedReleasePlan.parseSteps(tampered);
        Map<Integer, List<String>> w = GovernedReleasePlan.stepWarnings(tampered, steps, PLAN_ID);
        assertTrue(w.get(0).stream().anyMatch(x -> x.contains("inputs_sha MISMATCH")), w.toString());
        assertNull(w.get(1));
    }

    @Test
    void aRefNotBoundToThePlanIsFlagged() {
        String json = ReleasePlanFixtures.stepsJson(OTHER_PLAN_ID);
        List<GovernedReleasePlan.Step> steps = GovernedReleasePlan.parseSteps(json);
        Map<Integer, List<String>> w = GovernedReleasePlan.stepWarnings(json, steps, PLAN_ID);
        assertTrue(w.get(0).stream().anyMatch(x -> x.contains("refs/tags/plan/" + PLAN_ID)), w.toString());
    }

    @Test
    void aNonCanonicalStepsStringIsFlagged() {
        String spaced = ReleasePlanFixtures.stepsJson(PLAN_ID).replace(",\"max\"", ", \"max\"");
        List<GovernedReleasePlan.Step> steps = GovernedReleasePlan.parseSteps(spaced);
        Map<Integer, List<String>> w = GovernedReleasePlan.stepWarnings(spaced, steps, PLAN_ID);
        assertTrue(w.get(-1).stream().anyMatch(x -> x.contains("canonical")), w.toString());
    }

    @Test
    void theCanonicalEncodingRoundTrips() {
        String json = ReleasePlanFixtures.stepsJson(PLAN_ID);
        assertEquals(json, GovernedReleasePlan.canonicalSteps(GovernedReleasePlan.parseSteps(json)));
        assertArrayEquals(json.getBytes(StandardCharsets.UTF_8),
                GovernedReleasePlan.canonicalSteps(ReleasePlanFixtures.steps(PLAN_ID)).getBytes(StandardCharsets.UTF_8));
    }

    private static void assertMalformed(String expectedFragment, String steps) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> GovernedReleasePlan.parseSteps(steps));
        assertTrue(e.getMessage().contains(expectedFragment),
                "expected '" + expectedFragment + "' in: " + e.getMessage());
    }
}
