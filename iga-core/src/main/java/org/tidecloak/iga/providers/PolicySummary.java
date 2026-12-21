package org.tidecloak.iga.providers;

import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * A readable summary of an unsigned policy, for approvers.
 *
 * <p>COMPUTED AT READ TIME from the policy bytes a change request carries, never stored. Any
 * manage-realm admin can rewrite a pending change request's rows, so a stored summary could be
 * replaced with one that describes different bytes. {@link #applyToRows} drops any stored
 * {@value #ROW_KEY} before inserting the computed one.</p>
 *
 * <p>Display only: nothing here decides whether a policy is signed.</p>
 */
public final class PolicySummary {

    /** Row key under which the computed summary appears in a change request representation. */
    public static final String ROW_KEY = "POLICY_SUMMARY";

    /** Row keys of a SIGN_JIT_POLICY change request (mirrors TideAttestor's constants). */
    static final String ROW_POLICY_BODY_UNSIGNED = "POLICY_BODY_UNSIGNED";
    static final String ROW_JIT_POLICY_NAME = "JIT_POLICY_NAME";
    static final String ACTION_SIGN_JIT_POLICY = "SIGN_JIT_POLICY";

    /** A str param longer than this is shown as {len, sha256_16} in the generic dump. */
    static final int MAX_INLINE_STR = 512;

    private PolicySummary() {
    }

    /**
     * Replace any stored {@value #ROW_KEY} in {@code rows} with one computed from the row's own
     * {@code POLICY_BODY_UNSIGNED}. For other change requests a stored summary is removed.
     * Never throws: a failure becomes {@code {kind:"error", error}} on the row.
     *
     * @param contractNames maps an ork contract id to the local contract's name, or null when the
     *                      contract is not uploaded to this realm; may itself be null
     */
    public static void applyToRows(List<Map<String, Object>> rows, String actionType,
                                   Function<String, String> contractNames) {
        applyToRows(rows, actionType, contractNames, false);
    }

    /**
     * As {@link #applyToRows(List, String, Function)}, for a realm that does
     * ({@code allowTestKeys}) or does not allow published test keys in a plan; see
     * {@link GovernedReleasePlan#ATTR_ALLOW_TEST_KEYS}.
     */
    public static void applyToRows(List<Map<String, Object>> rows, String actionType,
                                   Function<String, String> contractNames, boolean allowTestKeys) {
        if (rows == null) return;
        boolean jit = ACTION_SIGN_JIT_POLICY.equals(actionType);
        for (Map<String, Object> row : rows) {
            if (row == null) continue;
            row.remove(ROW_KEY);
            if (!jit) continue;
            Object b64 = row.get(ROW_POLICY_BODY_UNSIGNED);
            if (b64 == null) continue;
            Object name = row.get(ROW_JIT_POLICY_NAME);
            Map<String, Object> summary;
            try {
                byte[] bytes = Base64.getDecoder().decode(b64.toString());
                summary = of(bytes, name == null ? null : name.toString(), contractNames,
                        System.currentTimeMillis() / 1000L, allowTestKeys);
            } catch (RuntimeException e) {
                summary = new LinkedHashMap<>();
                summary.put("kind", "error");
                summary.put("error", "policy summary failed: " + e.getMessage());
            }
            row.put(ROW_KEY, summary);
        }
    }

    /**
     * Summarise unsigned policy bytes.
     *
     * @param policyName    the change request's policy name, for the name/PlanId check
     * @param contractNames see {@link #applyToRows}
     * @param nowSeconds    current time, epoch seconds
     */
    public static Map<String, Object> of(byte[] policyBytes, String policyName,
                                         Function<String, String> contractNames, long nowSeconds) {
        return of(policyBytes, policyName, contractNames, nowSeconds, false);
    }

    /**
     * As {@link #of(byte[], String, Function, long)}. With {@code allowTestKeys} false (the
     * default) a plan key that is a published test key is a plan error; with it true, a warning.
     */
    public static Map<String, Object> of(byte[] policyBytes, String policyName,
                                         Function<String, String> contractNames, long nowSeconds,
                                         boolean allowTestKeys) {
        Map<String, Object> s = new LinkedHashMap<>();
        List<String> warnings = new ArrayList<>();

        Policy p;
        try {
            p = Policy.From(policyBytes);
        } catch (RuntimeException e) {
            s.put("kind", "error");
            s.put("error", "policy bytes could not be parsed: " + e.getMessage());
            s.put("bytesSha256", GovernedReleasePlan.hex(GovernedReleasePlan.sha256(policyBytes)));
            return s;
        }

        byte[] dtv = p.getDataToVerify();
        s.put("kind", "policy");
        // Over dataToVerify, not the whole bytes: the unsigned form is [dtv] and the committed one
        // [dtv, sig], so a hash over the whole bytes would change at commit.
        s.put("policySha256", GovernedReleasePlan.hex(GovernedReleasePlan.sha256(dtv)));
        s.put("pid", GovernedReleasePlan.hex(GovernedReleasePlan.sha512(dtv)));
        s.put("version", p.getVersion());
        s.put("contractId", p.getContractId());
        String contractName = null;
        if (contractNames != null && p.getContractId() != null) {
            try {
                contractName = contractNames.apply(p.getContractId());
            } catch (RuntimeException ignored) {
                // lookup is best effort
            }
        }
        s.put("contractName", contractName == null ? "UNKNOWN" : contractName);
        if (contractNames != null && contractName == null) {
            warnings.add("contract " + shortId(p.getContractId()) + " is not uploaded to this realm");
        }
        s.put("modelIds", p.getModelIds() == null ? List.of() : Arrays.asList(p.getModelIds()));
        s.put("keyId", p.getKeyId());
        s.put("approvalType", p.getApprovalType() == null ? null : p.getApprovalType().name());
        s.put("executionType", p.getExecutionType() == null ? null : p.getExecutionType().name());
        s.put("expiry", time(p.getExpiry()));
        if (p.getExpiry() == null) {
            warnings.add("policy has no expiry");
        } else if (p.getExpiry() < nowSeconds) {
            warnings.add("policy has already expired");
        } else if (p.getExpiry() - nowSeconds > GovernedReleasePlan.MAX_WINDOW_SECONDS) {
            warnings.add("policy expires more than 24h from now");
        }
        s.put("params", dumpParams(p.getParams()));

        // What the parsed map cannot show: the Midgard parser keeps the last of two same-named
        // params and stops silently at the first unknown type, so a duplicate, or anything after
        // an unknown type, would be invisible here while another parser reads it differently.
        // The raw walk sees every entry; the round-trip shows whether the view is complete.
        GovernedReleasePlan.RawParams raw = GovernedReleasePlan.rawParams(dtv);
        List<String> integrity = new ArrayList<>(raw.defects());
        integrity.addAll(GovernedReleasePlan.structureDefects(policyBytes));
        String roundTrip = GovernedReleasePlan.roundTripDefect(policyBytes);
        if (roundTrip != null) integrity.add(roundTrip);

        // A policy whose ModelIds name Policy:1 or any can, once signed, authorize Policy:1 signs
        // on the orks beside the realm's admin policy, and approver signatures do not bind which
        // authorizing policy is used. Signing one mints a new authority over the realm's policies.
        String authorizer = GovernedReleasePlan.authorizerModelIds(p.getModelIds());
        s.put("authorizesNewPolicies", authorizer != null);

        // A plan is recognised by its name, its parsed PlanKind, or a PlanKind the parser never
        // reached; for a plan every integrity defect is an error, for anything else a warning.
        boolean plan = GovernedReleasePlan.appliesTo(policyName, p)
                || raw.names().contains(GovernedReleasePlan.P_PLAN_KIND);
        if (!plan) {
            warnings.addAll(integrity);
            if (authorizer != null) {
                warnings.add(0, "THIS POLICY CAN AUTHORIZE NEW POLICIES: " + authorizer + ". Once "
                        + "signed, it can approve Policy:1 signs for this realm in place of the "
                        + "admin policy. Approve only if that is intended.");
            }
        }

        if (plan) {
            s.put("kind", GovernedReleasePlan.PLAN_KIND);
            List<String> errors = new ArrayList<>(integrity);
            // Order is a defect for a plan only: other policies are built in insertion order.
            errors.addAll(raw.orderDefects());
            if (authorizer != null) {
                errors.add("a release plan must not be able to authorize new policies, but "
                        + authorizer);
            }
            s.put("release", releaseView(p, policyName, errors, warnings, allowTestKeys));
            if (!errors.isEmpty()) {
                s.put("errors", errors);
                s.put("error", "MALFORMED RELEASE PLAN: " + String.join("; ", errors));
            }
        }
        s.put("warnings", warnings);
        return s;
    }

    // ---------------------------------------------------------------------------------------

    private static Map<String, Object> releaseView(Policy p, String policyName, List<String> errors,
                                                   List<String> warnings, boolean allowTestKeys) {
        PolicyParameters params = p.getParams();
        Map<String, Object> r = new LinkedHashMap<>();

        String nameError = GovernedReleasePlan.nameBindingError(policyName, p);
        if (nameError != null) errors.add(nameError);

        for (Map.Entry<String, Object> e : params.entrySet()) {
            String name = e.getKey();
            String shown = GovernedReleasePlan.firstNonPrintableAscii(name) == null
                    ? name : GovernedReleasePlan.hex(name.getBytes(StandardCharsets.UTF_8));
            if (!GovernedReleasePlan.PLAN_PARAMS.contains(name)) {
                warnings.add("unexpected plan parameter '" + GovernedReleasePlan.truncate(shown, 64) + "'");
            }
            // Steps is restricted by its own parser. Every other str param must be printable
            // ASCII, so a homoglyph, bidi override or zero-width character cannot make, say, the
            // repo or target environment read as something it is not.
            if (e.getValue() instanceof String v && !GovernedReleasePlan.P_STEPS.equals(name)) {
                String bad = GovernedReleasePlan.firstNonPrintableAscii(v);
                if (bad != null) {
                    errors.add("parameter '" + GovernedReleasePlan.truncate(shown, 64)
                            + "' contains a character outside printable ASCII (" + bad + ")");
                }
            }
        }

        String planId = str(params, GovernedReleasePlan.P_PLAN_ID, errors);
        r.put("planId", planId);
        r.put("planKind", str(params, GovernedReleasePlan.P_PLAN_KIND, errors));
        String owner = str(params, GovernedReleasePlan.P_OWNER, errors);
        r.put("owner", owner);
        if (owner != null && !GovernedReleasePlan.LOWER_UUID.matcher(owner).matches()) {
            warnings.add("Owner is not a lowercase uuid");
        }
        r.put("repo", str(params, GovernedReleasePlan.P_REPO, errors));
        r.put("targetEnv", str(params, GovernedReleasePlan.P_TARGET_ENV, errors));
        r.put("policySha256", GovernedReleasePlan.hex(GovernedReleasePlan.sha256(p.getDataToVerify())));

        // Window.
        Integer notBefore = num(params, GovernedReleasePlan.P_NOT_BEFORE, errors);
        Integer notAfter = num(params, GovernedReleasePlan.P_NOT_AFTER, errors);
        Integer skew = num(params, GovernedReleasePlan.P_MAX_SKEW, errors);
        Map<String, Object> window = new LinkedHashMap<>();
        window.put("notBefore", time(notBefore == null ? null : notBefore.longValue()));
        window.put("notAfter", time(notAfter == null ? null : notAfter.longValue()));
        if (notBefore != null && notAfter != null) {
            long length = (long) notAfter - notBefore;
            window.put("lengthSeconds", length);
            window.put("length", duration(length));
            if (length <= 0) errors.add("NotAfter is not after NotBefore");
            else if (length > GovernedReleasePlan.MAX_WINDOW_SECONDS) {
                errors.add("window is " + length + " s; the limit is "
                        + GovernedReleasePlan.MAX_WINDOW_SECONDS + " s");
            }
        }
        window.put("maxSkewSeconds", skew);
        r.put("window", window);
        if (notAfter != null && (p.getExpiry() == null || p.getExpiry() != notAfter.longValue())) {
            warnings.add("Policy.Expiry " + p.getExpiry() + " differs from NotAfter " + notAfter);
        }

        // Keys.
        Map<String, Object> keys = new LinkedHashMap<>();
        keys.put("agent", key(params, GovernedReleasePlan.P_AGENT_KEY, errors));
        keys.put("gateway", key(params, GovernedReleasePlan.P_GATEWAY_KEY, errors));
        keys.put("vvk", key(params, GovernedReleasePlan.P_VVK_KEY, errors));
        r.put("keys", keys);
        keyCrossChecks(params, errors, warnings, allowTestKeys);

        // Steps.
        String stepsJson = str(params, GovernedReleasePlan.P_STEPS, errors);
        if (stepsJson != null) {
            try {
                List<GovernedReleasePlan.Step> steps = GovernedReleasePlan.parseSteps(stepsJson);
                Map<Integer, List<String>> sw = GovernedReleasePlan.stepWarnings(stepsJson, steps, planId);
                List<Map<String, Object>> out = new ArrayList<>(steps.size());
                for (int i = 0; i < steps.size(); i++) {
                    GovernedReleasePlan.Step st = steps.get(i);
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("index", i + 1);
                    m.put("id", st.id());
                    m.put("workflow", st.wf());
                    m.put("ref", st.ref());
                    m.put("commit", st.sha());
                    m.put("maxAttempts", st.max());
                    m.put("maxRetries", st.max() - 1);
                    m.put("inputs", st.inputs());
                    m.put("inputsSha", st.inputsSha());
                    // Input names/values the contract refuses are plan errors, not warnings.
                    List<String> stepErrors = GovernedReleasePlan.inputErrors(st.inputs());
                    m.put("errors", stepErrors);
                    for (String x : stepErrors) errors.add("step " + st.id() + ": " + x);
                    List<String> w = sw.getOrDefault(i, List.of());
                    m.put("warnings", w);
                    for (String x : w) warnings.add("step " + st.id() + ": " + x);
                    out.add(m);
                }
                r.put("steps", out);
                for (String x : sw.getOrDefault(-1, List.of())) warnings.add(x);
            } catch (IllegalArgumentException e) {
                r.put("steps", null);
                errors.add(e.getMessage());
            }
        }
        return r;
    }

    /**
     * The three keys must be three different keys (one party holding two roles defeats the
     * separation the plan relies on). Only keys that decode strictly are compared; bad ones are
     * already errors. A published test key, whose seed is public, is an error unless the realm
     * allows test keys, and then a warning.
     */
    private static void keyCrossChecks(PolicyParameters params, List<String> errors, List<String> warnings,
                                       boolean allowTestKeys) {
        for (String use : GovernedReleasePlan.publishedTestKeyUses(params)) {
            if (allowTestKeys) {
                warnings.add(use + " (its seed is public; this realm allows test keys); never approve "
                        + "this outside a test realm");
            } else {
                errors.add(use + ". " + GovernedReleasePlan.TEST_KEY_REFUSAL);
            }
        }
        errors.addAll(GovernedReleasePlan.sharedKeyErrors(params));
    }

    private static Map<String, Object> key(PolicyParameters params, String name, List<String> errors) {
        Map<String, Object> k = new LinkedHashMap<>();
        Object v = params.get(name);
        if (v == null) {
            errors.add(name + " is missing");
            return k;
        }
        if (!(v instanceof String s)) {
            errors.add(name + " must be a str (base64url of 32 bytes), found " + typeOf(v));
            k.put("type", typeOf(v));
            return k;
        }
        k.put("b64url", GovernedReleasePlan.truncate(s, 64));
        try {
            k.put("fingerprint", GovernedReleasePlan.fingerprint(GovernedReleasePlan.decodeKey(s)));
        } catch (IllegalArgumentException e) {
            k.put("error", e.getMessage());
            errors.add(name + " " + e.getMessage());
        }
        return k;
    }

    private static String str(PolicyParameters params, String name, List<String> errors) {
        Object v = params.get(name);
        if (v == null) {
            errors.add(name + " is missing");
            return null;
        }
        if (!(v instanceof String s)) {
            errors.add(name + " must be a str, found " + typeOf(v));
            return null;
        }
        return s;
    }

    private static Integer num(PolicyParameters params, String name, List<String> errors) {
        Object v = params.get(name);
        if (v == null) {
            errors.add(name + " is missing");
            return null;
        }
        if (!(v instanceof Integer n)) {
            errors.add(name + " must be a num, found " + typeOf(v));
            return null;
        }
        return n;
    }

    private static Map<String, Object> dumpParams(PolicyParameters params) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (params == null) return out;
        for (Map.Entry<String, Object> e : params.entrySet()) {
            Object v = e.getValue();
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("type", typeOf(v));
            if (v instanceof String s) {
                if (s.length() > MAX_INLINE_STR) {
                    d.put("len", s.length());
                    d.put("sha256_16", GovernedReleasePlan.hex(
                            GovernedReleasePlan.sha256(s.getBytes(StandardCharsets.UTF_8))).substring(0, 16));
                } else {
                    d.put("value", s);
                }
            } else if (v instanceof byte[] b) {
                d.put("len", b.length);
                d.put("sha256_16", GovernedReleasePlan.hex(GovernedReleasePlan.sha256(b)).substring(0, 16));
            } else if (v instanceof BigInteger bn) {
                d.put("value", bn.toString());
            } else {
                d.put("value", v);
            }
            out.put(e.getKey(), d);
        }
        return out;
    }

    static String typeOf(Object v) {
        if (v instanceof String) return "str";
        if (v instanceof Integer) return "num";
        if (v instanceof BigInteger) return "bnum";
        if (v instanceof Boolean) return "bln";
        if (v instanceof byte[]) return "byt";
        return v == null ? "null" : v.getClass().getSimpleName();
    }

    private static Map<String, Object> time(Long epochSeconds) {
        if (epochSeconds == null) return null;
        Map<String, Object> t = new LinkedHashMap<>();
        t.put("epoch", epochSeconds);
        try {
            t.put("iso", Instant.ofEpochSecond(epochSeconds).toString());
        } catch (RuntimeException e) {
            t.put("iso", null);
        }
        return t;
    }

    private static String duration(long seconds) {
        if (seconds < 0) return "-" + duration(-seconds);
        long h = seconds / 3600;
        long m = (seconds % 3600) / 60;
        long s = seconds % 60;
        return h + "h" + (m < 10 ? "0" : "") + m + "m" + (s < 10 ? "0" : "") + s + "s";
    }

    private static String shortId(String id) {
        if (id == null) return "null";
        return id.length() <= 16 ? id : id.substring(0, 16) + "...";
    }
}
