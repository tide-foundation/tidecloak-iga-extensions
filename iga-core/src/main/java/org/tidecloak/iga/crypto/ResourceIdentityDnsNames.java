package org.tidecloak.iga.crypto;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * DNS SAN names a client may request on a resource identity certificate. The names are checked here at request time,
 * so a bad name fails before anything is filed, and the ORK checks them again before it signs. The two sets of rules must
 * stay identical: ResourceIdentityDnsPolicy in the ORK is the authority at signing time.
 *
 * <p>Suffixes come from the realm's {@code tideDnsSuffixes} attribute, which is also part of the realm's attested
 * {@code realm_config}. A realm that sets none gets no DNS names.
 */
public final class ResourceIdentityDnsNames {

    public static final int MAX_NAMES = 8;
    private static final int MAX_NAME_LENGTH = 253;
    private static final Pattern LABEL = Pattern.compile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$");

    private ResourceIdentityDnsNames() {
    }

    /**
     * The requested names, in the order given. Null or empty means none were requested.
     *
     * @throws IllegalArgumentException when a name is malformed, repeated, outside the realm's suffixes, or when the
     *                                  realm has no suffixes at all
     */
    public static List<String> parse(String raw, String realmSuffixes) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        List<String> allowed = parseRealmSuffixes(realmSuffixes);
        if (allowed.isEmpty()) {
            throw new IllegalArgumentException("This realm has no tideDnsSuffixes, so it certifies no DNS names");
        }
        String[] names = raw.split(",", -1);
        if (names.length > MAX_NAMES) {
            throw new IllegalArgumentException("At most " + MAX_NAMES + " DNS names may be requested");
        }
        Set<String> seen = new HashSet<>();
        List<String> out = new ArrayList<>();
        for (String name : names) {
            if (!isWellFormed(name)) {
                throw new IllegalArgumentException("DNS name '" + name + "' is not a well-formed lowercase DNS name");
            }
            if (!seen.add(name)) {
                throw new IllegalArgumentException("DNS name '" + name + "' is listed more than once");
            }
            boolean under = false;
            for (String suffix : allowed) {
                if (name.equals(suffix) || name.endsWith("." + suffix)) {
                    under = true;
                    break;
                }
            }
            if (!under) {
                throw new IllegalArgumentException("DNS name '" + name + "' is not under a tideDnsSuffixes entry of this realm");
            }
            out.add(name);
        }
        return out;
    }

    /** The realm's suffix list. Null or empty means none; a malformed entry is a configuration error. */
    public static List<String> parseRealmSuffixes(String attribute) {
        if (attribute == null || attribute.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String suffix : attribute.split(",", -1)) {
            if (!isWellFormed(suffix) || suffix.split("\\.", -1).length < 2) {
                throw new IllegalArgumentException("Realm attribute tideDnsSuffixes has an invalid suffix '" + suffix
                        + "': each must be a lowercase DNS name with at least two labels");
            }
            out.add(suffix);
        }
        return out;
    }

    /**
     * Lowercase, at least two labels, each 1-63 characters of letters, digits and inner hyphens, at most 253 characters
     * in total, with a non-numeric last label so a dotted quad is not mistaken for a name.
     */
    static boolean isWellFormed(String name) {
        if (name.isEmpty() || name.length() > MAX_NAME_LENGTH || name.endsWith(".")) {
            return false;
        }
        String[] labels = name.split("\\.", -1);
        if (labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (!LABEL.matcher(label).matches()) {
                return false;
            }
        }
        return !labels[labels.length - 1].chars().allMatch(c -> c >= '0' && c <= '9');
    }
}
