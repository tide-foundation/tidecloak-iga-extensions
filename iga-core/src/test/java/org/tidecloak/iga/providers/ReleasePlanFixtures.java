package org.tidecloak.iga.providers;

import org.midgard.models.Policy.ApprovalType;
import org.midgard.models.Policy.ExecutionType;
import org.midgard.models.Policy.Policy;
import org.midgard.models.Policy.PolicyParameters;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Builds governed-release/v1 plan policies for tests. All values are synthetic. */
public final class ReleasePlanFixtures {

    public static final String PLAN_ID = "0f8e2c1a-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    public static final String OTHER_PLAN_ID = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d";
    public static final String OWNER = "11111111-2222-4333-8444-555555555555";
    public static final String SHA = "0123456789abcdef0123456789abcdef01234567";
    public static final String CONTRACT_ID = "C0FFEE";
    public static final long NOT_BEFORE = 1_900_000_000L;
    public static final long NOT_AFTER = NOT_BEFORE + 6 * 3600;

    private ReleasePlanFixtures() {
    }

    public static String name(String planId) {
        return GovernedReleasePlan.NAME_PREFIX + planId;
    }

    /** A canonical b64url 32-byte key whose bytes are seed, seed+1, ... */
    public static String key(int seed) {
        byte[] b = new byte[32];
        for (int i = 0; i < 32; i++) b[i] = (byte) (seed + i);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    public static Map<String, String> s1Inputs() {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("deploy_vms", "false");
        in.put("kc_version", "26.7.5");
        in.put("npm_version", "0.14.51");
        in.put("reset_staging", "true");
        in.put("target", "staging");
        return in;
    }

    public static Map<String, String> s2Inputs() {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("environment", "staging");
        return in;
    }

    public static List<GovernedReleasePlan.Step> steps(String planId) {
        String ref = "refs/tags/plan/" + planId;
        return List.of(
                new GovernedReleasePlan.Step("s1", "S1-build.yml", ref, SHA,
                        GovernedReleasePlan.inputsSha(s1Inputs()), 2, s1Inputs()),
                new GovernedReleasePlan.Step("s2", "S2-deploy.yaml", ref, SHA,
                        GovernedReleasePlan.inputsSha(s2Inputs()), 1, s2Inputs()));
    }

    public static String stepsJson(String planId) {
        return GovernedReleasePlan.canonicalSteps(steps(planId));
    }

    /** Params in sorted (wire) order. Overrides replace a value, or remove it when mapped to null. */
    public static PolicyParameters params(String planId, Map<String, Object> overrides) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put(GovernedReleasePlan.P_AGENT_KEY, key(1));
        v.put(GovernedReleasePlan.P_GATEWAY_KEY, key(2));
        v.put(GovernedReleasePlan.P_MAX_SKEW, 120);
        v.put(GovernedReleasePlan.P_NOT_AFTER, (int) NOT_AFTER);
        v.put(GovernedReleasePlan.P_NOT_BEFORE, (int) NOT_BEFORE);
        v.put(GovernedReleasePlan.P_OWNER, OWNER);
        v.put(GovernedReleasePlan.P_PLAN_ID, planId);
        v.put(GovernedReleasePlan.P_PLAN_KIND, GovernedReleasePlan.PLAN_KIND);
        v.put(GovernedReleasePlan.P_REPO, "tide-foundation/tidecloak-override");
        v.put(GovernedReleasePlan.P_STEPS, stepsJson(planId));
        v.put(GovernedReleasePlan.P_TARGET_ENV, "staging");
        v.put(GovernedReleasePlan.P_VVK_KEY, key(3));
        if (overrides != null) {
            for (Map.Entry<String, Object> e : overrides.entrySet()) {
                if (e.getValue() == null) v.remove(e.getKey());
                else v.put(e.getKey(), e.getValue());
            }
        }
        PolicyParameters p = new PolicyParameters();
        new java.util.TreeMap<>(v).forEach(p::put);
        return p;
    }

    public static Policy plan(PolicyParameters params, Long expiry) {
        return new Policy(CONTRACT_ID, new String[]{"BasicCustom<ReleaseStep>:BasicCustom<1>"},
                "the-realms-vvk", ApprovalType.IMPLICIT, ExecutionType.PUBLIC, params, expiry);
    }

    public static byte[] planBytes(String planId) {
        return plan(params(planId, null), NOT_AFTER).ToBytes();
    }

    public static byte[] planBytes(String planId, Map<String, Object> overrides) {
        return plan(params(planId, overrides), NOT_AFTER).ToBytes();
    }

    // ---- raw parameter surgery, for policies the Midgard builder would never produce ----------

    /** One raw parameter entry: TideMemory [name, type, value]. */
    public static byte[] paramEntry(String name, String type, byte[] value) {
        return org.midgard.Serialization.Tools.CreateTideMemory(
                name.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                type.getBytes(java.nio.charset.StandardCharsets.UTF_8), value);
    }

    public static byte[] strEntry(String name, String value) {
        return paramEntry(name, "str", value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    /** The raw parameter entries of an unsigned policy, in wire order. */
    public static List<byte[]> paramEntries(byte[] policyBytes) {
        byte[] dtv = org.midgard.Serialization.Tools.GetValue(policyBytes, 0);
        byte[] section = org.midgard.Serialization.Tools.GetValue(dtv, 6);
        List<byte[]> out = new java.util.ArrayList<>();
        for (int i = 0; ; i++) {
            byte[] e = org.midgard.Serialization.Tools.TryGetValue(section, i);
            if (e == null) break;
            out.add(e);
        }
        return out;
    }

    /** The same unsigned policy with its parameter section replaced by {@code entries}. */
    public static byte[] withParamEntries(byte[] policyBytes, List<byte[]> entries) {
        byte[] dtv = org.midgard.Serialization.Tools.GetValue(policyBytes, 0);
        List<byte[]> sections = new java.util.ArrayList<>();
        for (int i = 0; ; i++) {
            byte[] s = org.midgard.Serialization.Tools.TryGetValue(dtv, i);
            if (s == null) break;
            sections.add(s);
        }
        sections.set(6, org.midgard.Serialization.Tools.CreateTideMemory(entries.toArray(new byte[0][])));
        byte[] newDtv = org.midgard.Serialization.Tools.CreateTideMemory(sections.toArray(new byte[0][]));
        return org.midgard.Serialization.Tools.CreateTideMemory(newDtv);
    }
}
