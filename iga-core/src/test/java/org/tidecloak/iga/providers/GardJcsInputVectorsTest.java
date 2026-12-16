package org.tidecloak.iga.providers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.tidecloak.iga.providers.ReleasePlanFixtures.PLAN_ID;

/**
 * The shared GARD JCS / inputs_sha vectors, the same file the C# contract tests and the JS verifier
 * tests run against, so the approver summary agrees with what the contract enforces.
 *
 * <p>Resource {@code gard/jcs-inputs.v1.json} is a verbatim copy of
 * {@code tide-foundation/gard} {@code vectors/jcs-inputs.v1.json} at commit 0812339,
 * SHA-256 e86c3e3b43b5ea370360884bec0e3fe6bb54582a62394bde329ebca6ae5fd61c. Re-copy it, and update
 * this note, whenever the gard file changes.</p>
 */
class GardJcsInputVectorsTest {

    private static final String RESOURCE = "/gard/jcs-inputs.v1.json";
    private static final String SOURCE_SHA256 =
            "e86c3e3b43b5ea370360884bec0e3fe6bb54582a62394bde329ebca6ae5fd61c";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static byte[] raw;
    private static JsonNode vectors;

    @BeforeAll
    static void load() throws Exception {
        try (InputStream in = GardJcsInputVectorsTest.class.getResourceAsStream(RESOURCE)) {
            assertNotNull(in, "missing test resource " + RESOURCE);
            raw = in.readAllBytes();
        }
        vectors = MAPPER.readTree(raw);
    }

    @Test
    void theCopyIsTheRecordedVersion() throws Exception {
        assertEquals(SOURCE_SHA256, HexFormat.of().formatHex(
                java.security.MessageDigest.getInstance("SHA-256").digest(raw)),
                "the vector file differs from the recorded gard copy; re-copy it and update the note");
        assertEquals(6, vectors.get("valid").size());
        assertEquals(13, vectors.get("invalid").size());
    }

    @Test
    void everyValidCaseMatchesJcsHexAndInputsSha() {
        for (JsonNode c : vectors.get("valid")) {
            String name = c.get("name").textValue();
            Map<String, String> inputs = stringInputs(c.get("inputs"));

            String jcs = GovernedReleasePlan.jcs(inputs);
            assertEquals(c.get("jcs").textValue(), jcs, name + ": jcs");
            assertEquals(c.get("jcs_hex").textValue(),
                    HexFormat.of().formatHex(jcs.getBytes(StandardCharsets.UTF_8)), name + ": jcs_hex");
            assertEquals(c.get("inputs_sha").textValue(), GovernedReleasePlan.inputsSha(inputs),
                    name + ": inputs_sha");
            assertTrue(GovernedReleasePlan.inputErrors(inputs).isEmpty(),
                    name + ": " + GovernedReleasePlan.inputErrors(inputs));

            // End to end: a plan carrying these inputs summarises with no error and no warning.
            Map<String, Object> s = summaryFor(canonicalStepsWith(inputs));
            assertNull(s.get("error"), name + ": " + s.get("error"));
            assertTrue(((List<?>) s.get("warnings")).isEmpty(), name + ": " + s.get("warnings"));
        }
    }

    @Test
    void everyInvalidCaseIsFlaggedAsAPlanError() {
        for (JsonNode c : vectors.get("invalid")) {
            String name = c.get("name").textValue();
            JsonNode inputsNode = c.get("inputs");

            String stepsJson;
            if (allTextual(inputsNode)) {
                Map<String, String> inputs = stringInputs(inputsNode);
                List<String> errors = GovernedReleasePlan.inputErrors(inputs);
                assertFalse(errors.isEmpty(), name + ": not refused");
                stepsJson = canonicalStepsWith(inputs);
            } else {
                stepsJson = rawStepsWith(inputsNode);
            }

            Map<String, Object> s = summaryFor(stepsJson);
            String error = (String) s.get("error");
            assertNotNull(error, name + ": the summary shows no plan error");
            assertTrue(error.startsWith("MALFORMED RELEASE PLAN"), name + ": " + error);
        }
    }

    @Test
    void reservedAndBadNamesSayWhy() {
        assertTrue(GovernedReleasePlan.inputErrors(Map.of("plan_receipt", "x")).get(0).contains("reserved"));
        assertTrue(GovernedReleasePlan.inputErrors(Map.of("plan_policy", "x")).get(0).contains("reserved"));
        assertTrue(GovernedReleasePlan.inputErrors(Map.of("1a", "x")).get(0).contains("must match"));
        assertTrue(GovernedReleasePlan.inputErrors(Map.of("a".repeat(65), "x")).get(0).contains("must match"));
        assertTrue(GovernedReleasePlan.inputErrors(Map.of("a".repeat(64), "x")).isEmpty());

        Map<String, String> many = new LinkedHashMap<>();
        for (int i = 0; i < GovernedReleasePlan.MAX_INPUTS + 1; i++) many.put("i" + i, "x");
        assertTrue(GovernedReleasePlan.inputErrors(many).get(0).contains("the limit is 32"));
    }

    // ---------------------------------------------------------------------------------------

    private static Map<String, Object> summaryFor(String stepsJson) {
        byte[] plan = ReleasePlanFixtures.planBytes(PLAN_ID, Map.of(GovernedReleasePlan.P_STEPS, stepsJson));
        return PolicySummary.of(plan, ReleasePlanFixtures.name(PLAN_ID), id -> "release_step",
                ReleasePlanFixtures.NOT_BEFORE - 60);
    }

    private static String canonicalStepsWith(Map<String, String> inputs) {
        return GovernedReleasePlan.canonicalSteps(List.of(new GovernedReleasePlan.Step("s1", "S1-build.yml",
                "refs/tags/plan/" + PLAN_ID, ReleasePlanFixtures.SHA, GovernedReleasePlan.inputsSha(inputs),
                1, inputs)));
    }

    /** A Steps string carrying {@code inputs} verbatim, for inputs that are not all strings. */
    private static String rawStepsWith(JsonNode inputs) {
        ObjectNode step = MAPPER.createObjectNode();
        step.put("id", "s1");
        step.set("inputs", inputs);
        step.put("inputs_sha", "A".repeat(43));
        step.put("max", 1);
        step.put("ref", "refs/tags/plan/" + PLAN_ID);
        step.put("sha", ReleasePlanFixtures.SHA);
        step.put("wf", "S1-build.yml");
        ArrayNode steps = MAPPER.createArrayNode();
        steps.add(step);
        return steps.toString();
    }

    private static boolean allTextual(JsonNode inputs) {
        Iterator<JsonNode> it = inputs.elements();
        while (it.hasNext()) if (!it.next().isTextual()) return false;
        return true;
    }

    private static Map<String, String> stringInputs(JsonNode inputs) {
        Map<String, String> out = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> it = inputs.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            out.put(e.getKey(), e.getValue().textValue());
        }
        return out;
    }
}
