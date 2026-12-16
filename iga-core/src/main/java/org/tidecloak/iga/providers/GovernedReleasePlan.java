package org.tidecloak.iga.providers;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * The governed-release plan ({@code PlanKind = governed-release/v1}): naming rules, strict key
 * decoding, the Steps parser and the JCS / {@code inputs_sha} recomputation.
 *
 * <p>Display and naming only. The release_step contract on the orks is what enforces a plan; this
 * class lets TideCloak show approvers what they are signing and refuse a plan filed under a name
 * that does not match it. Its limits mirror the contract's compiled constants.</p>
 */
public final class GovernedReleasePlan {

    /** Policy name prefix. The full name is {@code governed-release:<PlanId>}. */
    public static final String NAME_PREFIX = "governed-release:";
    /** Value of the {@code PlanKind} param that marks a release plan. */
    public static final String PLAN_KIND = "governed-release/v1";

    public static final int MAX_STEPS = 16;
    public static final int MAX_STEPS_BYTES = 8192;
    public static final long MAX_WINDOW_SECONDS = 86400;
    public static final int MIN_STEP_MAX = 1;
    public static final int MAX_STEP_MAX = 5;
    public static final int MAX_INPUT_VALUE_CHARS = 256;
    public static final int MAX_INPUTS = 32;
    /** Workflow inputs the gateway adds itself; a plan may not set them. */
    public static final Set<String> RESERVED_INPUT_NAMES = Set.of("plan_receipt", "plan_policy");

    public static final String P_AGENT_KEY = "AgentPublicKey";
    public static final String P_GATEWAY_KEY = "GatewayPublicKey";
    public static final String P_MAX_SKEW = "MaxSkewSeconds";
    public static final String P_NOT_AFTER = "NotAfter";
    public static final String P_NOT_BEFORE = "NotBefore";
    public static final String P_OWNER = "Owner";
    public static final String P_PLAN_ID = "PlanId";
    public static final String P_PLAN_KIND = "PlanKind";
    public static final String P_REPO = "Repo";
    public static final String P_STEPS = "Steps";
    public static final String P_TARGET_ENV = "TargetEnv";
    public static final String P_VVK_KEY = "VvkPublicKey";

    /** Every param a v1 plan carries, in sorted (wire) order. */
    public static final List<String> PLAN_PARAMS = List.of(
            P_AGENT_KEY, P_GATEWAY_KEY, P_MAX_SKEW, P_NOT_AFTER, P_NOT_BEFORE, P_OWNER,
            P_PLAN_ID, P_PLAN_KIND, P_REPO, P_STEPS, P_TARGET_ENV, P_VVK_KEY);

    /** Inputs that change what a step does to an environment; shown separately to approvers. */
    public static final List<String> PINNED_INPUTS =
            List.of("reset_staging", "deploy_vms", "npm_version", "kc_version");

    /** Exactly the keys of one Steps element, in JCS order. */
    static final List<String> STEP_KEYS =
            List.of("id", "inputs", "inputs_sha", "max", "ref", "sha", "wf");

    static final Pattern LOWER_UUID =
            Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    static final Pattern STEP_ID = Pattern.compile("^[a-z0-9-]{1,32}$");
    static final Pattern WORKFLOW = Pattern.compile("^[A-Za-z0-9._-]{1,64}\\.ya?ml$");
    static final Pattern COMMIT_SHA = Pattern.compile("^[0-9a-f]{40}$");
    static final Pattern B64URL_32 = Pattern.compile("^[A-Za-z0-9_-]{43}$");
    static final Pattern INPUT_NAME = Pattern.compile("^[A-Za-z_][A-Za-z0-9_-]{0,63}$");

    private static final ObjectMapper STRICT_JSON = new ObjectMapper()
            .configure(JsonParser.Feature.STRICT_DUPLICATE_DETECTION, true);

    private GovernedReleasePlan() {
    }

    // ---------------------------------------------------------------------------------------
    // Naming
    // ---------------------------------------------------------------------------------------

    /** True for a name in the governed-release namespace, compared case-insensitively. */
    public static boolean isGovernedReleaseName(String name) {
        return name != null && name.regionMatches(true, 0, NAME_PREFIX, 0, NAME_PREFIX.length());
    }

    /** True when the policy declares itself a release plan (any PlanKind param is present). */
    public static boolean declaresPlan(Policy policy) {
        return policy != null && policy.getParams() != null
                && policy.getParams().containsKey(P_PLAN_KIND);
    }

    /** True when the name or the policy puts this request under the governed-release rules. */
    public static boolean appliesTo(String name, Policy policy) {
        return isGovernedReleaseName(name) || declaresPlan(policy);
    }

    /**
     * Why {@code name} may not carry {@code policy}, or null when it may.
     *
     * <p>A governed-release name must be exactly {@code governed-release:<PlanId>} with PlanId a
     * lowercase uuid, and a policy that declares a plan must be filed under that name. This ties
     * the change-request name to the signed bytes, so a plan cannot be filed under another plan's
     * name.</p>
     */
    public static String nameBindingError(String name, Policy policy) {
        if (!appliesTo(name, policy)) return null;
        if (policy == null) return "a governed-release policy could not be parsed";
        PolicyParameters params = policy.getParams();
        Object kind = params == null ? null : params.get(P_PLAN_KIND);
        if (!(kind instanceof String) || !PLAN_KIND.equals(kind)) {
            return "a policy named '" + name + "' must carry PlanKind=\"" + PLAN_KIND + "\" (str)";
        }
        Object planId = params.get(P_PLAN_ID);
        if (!(planId instanceof String pid)) {
            return "a governed-release plan must carry a str PlanId param";
        }
        if (!LOWER_UUID.matcher(pid).matches()) {
            return "PlanId must be a lowercase uuid, got '" + truncate(pid, 64) + "'";
        }
        String expected = NAME_PREFIX + pid;
        if (!expected.equals(name)) {
            return "a governed-release plan must be named '" + expected + "' (its PlanId), not '"
                    + truncate(String.valueOf(name), 128) + "'";
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------
    // Raw parameter walk
    // ---------------------------------------------------------------------------------------

    /** Param types the policy format defines. */
    static final Set<String> KNOWN_PARAM_TYPES = Set.of("str", "num", "bnum", "bln", "byt");

    /** Names and defects found by walking a policy's parameter entries directly. */
    public record RawParams(List<String> names, List<String> defects) {
    }

    /**
     * Walk the parameter section (index 6 of dataToVerify) entry by entry, without the Midgard
     * parser. That parser keeps the LAST of two entries with one name and stops silently at the
     * first type it does not know, so neither a duplicate nor anything after an unknown type would
     * be visible in the parsed map. This walk sees every entry.
     */
    public static RawParams rawParams(byte[] dataToVerify) {
        List<String> names = new ArrayList<>();
        List<String> defects = new ArrayList<>();
        byte[] section = dataToVerify == null ? null
                : org.midgard.Serialization.Tools.TryGetValue(dataToVerify, 6);
        if (section == null) {
            defects.add("the policy has no parameter section");
            return new RawParams(names, defects);
        }
        if (section.length == 0) return new RawParams(names, defects);
        Set<String> seen = new HashSet<>();
        for (int i = 0; ; i++) {
            byte[] entry = org.midgard.Serialization.Tools.TryGetValue(section, i);
            if (entry == null) break;
            byte[] n = org.midgard.Serialization.Tools.TryGetValue(entry, 0);
            byte[] t = org.midgard.Serialization.Tools.TryGetValue(entry, 1);
            byte[] v = org.midgard.Serialization.Tools.TryGetValue(entry, 2);
            if (n == null || t == null || v == null) {
                defects.add("parameter entry " + i + " is malformed");
                continue;
            }
            String name = new String(n, StandardCharsets.UTF_8);
            String type = new String(t, StandardCharsets.UTF_8);
            names.add(name);
            String shown = "'" + truncate(name, 64) + "'";
            if (!seen.add(name)) defects.add("parameter " + shown + " appears more than once");
            if (!KNOWN_PARAM_TYPES.contains(type)) {
                defects.add("parameter " + shown + " has unknown type '" + truncate(type, 16) + "'");
            } else if (type.equals("num") && v.length != 4) {
                defects.add("parameter " + shown + " is a num of " + v.length + " bytes, not 4");
            } else if (type.equals("bln") && v.length != 1) {
                defects.add("parameter " + shown + " is a bln of " + v.length + " bytes, not 1");
            }
        }
        return new RawParams(names, defects);
    }

    /**
     * True when any raw parameter entry is named PlanKind, even one the Midgard parser would not
     * reach. Used so a plan cannot escape the governed-release rules by hiding its PlanKind.
     */
    public static boolean rawDeclaresPlan(byte[] policyBytes) {
        try {
            byte[] dtv = org.midgard.Serialization.Tools.TryGetValue(policyBytes, 0);
            return dtv != null && rawParams(dtv).names().contains(P_PLAN_KIND);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Index and code point of the first character outside printable ASCII (0x20-0x7E), or null.
     * Homoglyphs, bidi overrides and zero-width characters can make a value look like another.
     */
    public static String firstNonPrintableAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                return String.format("U+%04X at index %d", s.codePointAt(i), i);
            }
        }
        return null;
    }

    // ---------------------------------------------------------------------------------------
    // Keys and fingerprints
    // ---------------------------------------------------------------------------------------

    /**
     * The published gard TEST keys. Their seeds are public (SHA-256 of
     * {@code "gard-test-only:<label>"}), so a plan naming one is signable by anyone. Copied from
     * tide-foundation/gard {@code contracts/release_step/vectors/release_step.v1.json}
     * ({@code keys.agent/gateway/vvk/other}), gard commit 0812339, file SHA-256
     * 608b18ea215b4e20ec4f1af5ec82e13ef12506b5c2244661dbeaae012f528531.
     */
    public static final Map<String, String> GARD_TEST_KEYS = Map.of(
            "2gFi45x0sNwlwEr_tXpQyxNEZvcLeVzqrwEuPUt_UvQ", "agent",
            "iSjboATPJt3doGanR6Mjmp5ZnrLt1zYnyFi1kVo9mnE", "gateway",
            "6J404viBWsEfjOpcOU07FYOmDoLkkNlqrWklYdzXdyQ", "vvk",
            "0gU2ATbt8FcoQaSTFlJ0HvQSE4K38XCwg-QSaY53wpk", "other");

    /**
     * Strictly decode a key param: base64url without padding, exactly 43 characters, 32 bytes,
     * and canonical (re-encoding gives back the same text). A 43-character string carries 258 bits
     * for 256, so without the canonical check 4 different spellings would name the same key.
     */
    public static byte[] decodeKey(String b64url) {
        if (b64url == null) throw new IllegalArgumentException("is missing");
        if (!B64URL_32.matcher(b64url).matches()) {
            throw new IllegalArgumentException("must be 43 base64url characters without padding, got "
                    + b64url.length() + " characters");
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(b64url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("is not valid base64url");
        }
        if (raw.length != 32) {
            throw new IllegalArgumentException("must decode to 32 bytes, got " + raw.length);
        }
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(b64url)) {
            throw new IllegalArgumentException("is not canonical base64url (non-zero padding bits)");
        }
        return raw;
    }

    /**
     * Key fingerprint shown next to the full key: the first 16 lowercase hex characters of
     * SHA-256 over the raw 32-byte key, in four groups of four separated by a space,
     * e.g. {@code "3f9a 0c12 7be4 d5a8"}.
     */
    public static String fingerprint(byte[] rawKey) {
        String hex = hex(sha256(rawKey)).substring(0, 16);
        return hex.substring(0, 4) + " " + hex.substring(4, 8) + " "
                + hex.substring(8, 12) + " " + hex.substring(12, 16);
    }

    // ---------------------------------------------------------------------------------------
    // Steps
    // ---------------------------------------------------------------------------------------

    /** One parsed Steps element. {@code inputs} keeps the plan's own order. */
    public record Step(String id, String wf, String ref, String sha, String inputsSha, int max,
                       Map<String, String> inputs) {
    }

    /**
     * Parse and structurally validate the Steps param. Throws {@link IllegalArgumentException}
     * with a message naming the first defect. Semantic checks that do not stop the plan being
     * shown (ref, inputs_sha, canonical form) are left to {@link #stepWarnings}.
     */
    public static List<Step> parseSteps(String stepsJson) {
        if (stepsJson == null) throw new IllegalArgumentException("Steps is missing");
        int bytes = stepsJson.getBytes(StandardCharsets.UTF_8).length;
        if (bytes > MAX_STEPS_BYTES) {
            throw new IllegalArgumentException("Steps is " + bytes + " bytes; the limit is "
                    + MAX_STEPS_BYTES);
        }
        JsonNode root;
        try {
            root = STRICT_JSON.readTree(stepsJson);
        } catch (Exception e) {
            throw new IllegalArgumentException("Steps is not valid JSON: " + firstLine(e.getMessage()));
        }
        if (root == null || !root.isArray()) {
            throw new IllegalArgumentException("Steps must be a JSON array");
        }
        if (root.size() == 0) throw new IllegalArgumentException("Steps is empty");
        if (root.size() > MAX_STEPS) {
            throw new IllegalArgumentException("Steps has " + root.size() + " entries; the limit is "
                    + MAX_STEPS);
        }
        List<Step> steps = new ArrayList<>(root.size());
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < root.size(); i++) {
            JsonNode el = root.get(i);
            String at = "Steps[" + i + "]";
            if (!el.isObject()) throw new IllegalArgumentException(at + " must be an object");
            Set<String> keys = new java.util.TreeSet<>();
            el.fieldNames().forEachRemaining(keys::add);
            if (!keys.equals(new java.util.TreeSet<>(STEP_KEYS))) {
                throw new IllegalArgumentException(at + " must have exactly the keys " + STEP_KEYS
                        + ", has " + keys);
            }
            String id = text(el, "id", at);
            if (!STEP_ID.matcher(id).matches()) {
                throw new IllegalArgumentException(at + ".id must match [a-z0-9-]{1,32}");
            }
            if (!ids.add(id)) throw new IllegalArgumentException(at + ".id '" + id + "' is repeated");
            String wf = text(el, "wf", at);
            if (!WORKFLOW.matcher(wf).matches()) {
                throw new IllegalArgumentException(at + ".wf must be a workflow file name (*.yml/*.yaml)");
            }
            String ref = text(el, "ref", at);
            String sha = text(el, "sha", at);
            if (!COMMIT_SHA.matcher(sha).matches()) {
                throw new IllegalArgumentException(at + ".sha must be 40 lowercase hex characters");
            }
            String inputsSha = text(el, "inputs_sha", at);
            if (!B64URL_32.matcher(inputsSha).matches()) {
                throw new IllegalArgumentException(at + ".inputs_sha must be 43 base64url characters");
            }
            JsonNode maxNode = el.get("max");
            if (maxNode == null || !maxNode.isIntegralNumber() || !maxNode.canConvertToInt()) {
                throw new IllegalArgumentException(at + ".max must be an integer");
            }
            int max = maxNode.intValue();
            if (max < MIN_STEP_MAX || max > MAX_STEP_MAX) {
                throw new IllegalArgumentException(at + ".max must be " + MIN_STEP_MAX + ".."
                        + MAX_STEP_MAX + ", got " + max);
            }
            JsonNode inputsNode = el.get("inputs");
            if (inputsNode == null || !inputsNode.isObject()) {
                throw new IllegalArgumentException(at + ".inputs must be an object");
            }
            Map<String, String> inputs = new LinkedHashMap<>();
            Iterator<Map.Entry<String, JsonNode>> it = inputsNode.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                if (!e.getValue().isTextual()) {
                    throw new IllegalArgumentException(at + ".inputs." + e.getKey()
                            + " must be a string");
                }
                inputs.put(e.getKey(), e.getValue().textValue());
            }
            steps.add(new Step(id, wf, ref, sha, inputsSha, max, Collections.unmodifiableMap(inputs)));
        }
        return steps;
    }

    /**
     * Warnings for a structurally valid Steps list: ref not bound to the plan, steps that disagree
     * on ref/sha, an {@code inputs_sha} that does not match the inputs shown, input values the
     * tooling would refuse, and a Steps string that is not the canonical JCS of what it parses to.
     * Keyed by step index; index -1 holds plan-wide warnings.
     */
    public static Map<Integer, List<String>> stepWarnings(String stepsJson, List<Step> steps,
                                                          String planId) {
        Map<Integer, List<String>> out = new TreeMap<>();
        String expectedRef = planId == null ? null : "refs/tags/plan/" + planId;
        for (int i = 0; i < steps.size(); i++) {
            Step s = steps.get(i);
            List<String> w = new ArrayList<>();
            if (expectedRef != null && !expectedRef.equals(s.ref())) {
                w.add("ref '" + truncate(s.ref(), 80) + "' is not " + expectedRef);
            }
            if (i > 0) {
                Step first = steps.get(0);
                if (!first.ref().equals(s.ref())) w.add("ref differs from step " + first.id());
                if (!first.sha().equals(s.sha())) w.add("commit differs from step " + first.id());
            }
            String computed;
            try {
                computed = inputsSha(s.inputs());
                if (!computed.equals(s.inputsSha())) {
                    w.add("inputs_sha MISMATCH: the plan says " + s.inputsSha()
                            + " but the inputs shown hash to " + computed);
                }
            } catch (IllegalArgumentException e) {
                w.add("inputs_sha could not be recomputed: " + e.getMessage());
            }
            if (!w.isEmpty()) out.put(i, w);
        }
        try {
            if (!canonicalSteps(steps).equals(stepsJson)) {
                out.computeIfAbsent(-1, k -> new ArrayList<>())
                        .add("Steps is not in canonical JCS form; the contract may refuse it");
            }
        } catch (IllegalArgumentException e) {
            out.computeIfAbsent(-1, k -> new ArrayList<>())
                    .add("Steps could not be re-encoded as JCS: " + e.getMessage());
        }
        return out;
    }

    /**
     * Plan errors in a structurally valid Steps list: input names and values the release_step
     * contract and the verifier refuse. Each message is prefixed with the step id.
     */
    public static List<String> stepErrors(List<Step> steps) {
        List<String> out = new ArrayList<>();
        for (Step s : steps) {
            for (String e : inputErrors(s.inputs())) out.add("step " + s.id() + ": " + e);
        }
        return out;
    }

    /**
     * Why a step's inputs map would be refused, empty when it is acceptable: more than
     * {@value #MAX_INPUTS} inputs, a name outside {@code ^[A-Za-z_][A-Za-z0-9_-]{0,63}$} or one of
     * the reserved names, or a value outside printable ASCII 0x20-0x7E, containing {@code "} or
     * {@code \}, or longer than {@value #MAX_INPUT_VALUE_CHARS} characters.
     */
    public static List<String> inputErrors(Map<String, String> inputs) {
        List<String> out = new ArrayList<>();
        if (inputs.size() > MAX_INPUTS) {
            out.add("has " + inputs.size() + " inputs; the limit is " + MAX_INPUTS);
        }
        for (Map.Entry<String, String> in : inputs.entrySet()) {
            String name = in.getKey();
            String shown = "'" + truncate(name, 64) + "'";
            if (RESERVED_INPUT_NAMES.contains(name)) {
                out.add("input name " + shown + " is reserved");
            } else if (!INPUT_NAME.matcher(name).matches()) {
                out.add("input name " + shown + " must match " + INPUT_NAME.pattern());
            }
            if (!plainInputValue(in.getValue())) {
                out.add("input " + shown + " has a value outside printable ASCII, containing a quote "
                        + "or backslash, or longer than " + MAX_INPUT_VALUE_CHARS + " characters");
            }
        }
        return out;
    }

    /** The canonical JCS encoding of a Steps list (keys in JCS order, no whitespace). */
    public static String canonicalSteps(List<Step> steps) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < steps.size(); i++) {
            Step s = steps.get(i);
            if (i > 0) sb.append(',');
            sb.append("{\"id\":").append(jcsString(s.id()))
                    .append(",\"inputs\":").append(jcs(s.inputs()))
                    .append(",\"inputs_sha\":").append(jcsString(s.inputsSha()))
                    .append(",\"max\":").append(s.max())
                    .append(",\"ref\":").append(jcsString(s.ref()))
                    .append(",\"sha\":").append(jcsString(s.sha()))
                    .append(",\"wf\":").append(jcsString(s.wf()))
                    .append('}');
        }
        return sb.append(']').toString();
    }

    /** {@code b64url(SHA-256(UTF-8(JCS(inputs))))}, no padding. */
    public static String inputsSha(Map<String, String> inputs) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(sha256(jcs(inputs).getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * RFC 8785 JCS of a flat string-to-string map: keys sorted by UTF-16 code unit (Java's
     * {@code String.compareTo}), strings escaped as RFC 8785 / {@code JSON.stringify} writes them.
     */
    public static String jcs(Map<String, String> flat) {
        TreeMap<String, String> sorted = new TreeMap<>(flat);
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, String> e : sorted.entrySet()) {
            if (e.getValue() == null) throw new IllegalArgumentException("null value for " + e.getKey());
            if (!first) sb.append(',');
            first = false;
            sb.append(jcsString(e.getKey())).append(':').append(jcsString(e.getValue()));
        }
        return sb.append('}').toString();
    }

    /** One JSON string literal in RFC 8785 form. Lone surrogates are refused, as RFC 8785 does. */
    static String jcsString(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2).append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    throw new IllegalArgumentException("lone surrogate in string");
                }
                sb.append(c).append(s.charAt(++i));
                continue;
            }
            if (Character.isLowSurrogate(c)) throw new IllegalArgumentException("lone surrogate in string");
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
                }
            }
        }
        return sb.append('"').toString();
    }

    static boolean plainInputValue(String v) {
        if (v == null || v.length() > MAX_INPUT_VALUE_CHARS) return false;
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c < 0x20 || c > 0x7E || c == '"' || c == '\\') return false;
        }
        return true;
    }

    // ---------------------------------------------------------------------------------------
    // Small helpers
    // ---------------------------------------------------------------------------------------

    private static String text(JsonNode el, String key, String at) {
        JsonNode n = el.get(key);
        if (n == null || !n.isTextual()) throw new IllegalArgumentException(at + "." + key + " must be a string");
        return n.textValue();
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    static byte[] sha512(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is unavailable", e);
        }
    }

    static String hex(byte[] bytes) {
        return java.util.HexFormat.of().formatHex(bytes);
    }

    static String truncate(String s, int max) {
        if (s == null) return "null";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private static String firstLine(String s) {
        if (s == null) return "parse error";
        int nl = s.indexOf('\n');
        return nl < 0 ? s : s.substring(0, nl);
    }
}
