package org.tidecloak.iga.nginx;

import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.utils.Base32;
import org.keycloak.urls.UrlType;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/**
 * A realm's private (mTLS, {@code :8443}) hostname, which is also the SAN dNSName the ORK puts in
 * the realm server certificate: {@code {DomainSafeRealmName}.client.{host}}, where
 * DomainSafeRealmName = lowercase(base32-nopad(SHA-256(UTF-8 realm name, exact case))) and host is
 * the realm's frontend host, lowercased. The ORK (Cryptide RealmHostName), asgard and idp build the
 * same string: keep {@code PrivateHostnameTest}'s vectors in step with theirs.
 */
public final class PrivateHostname {

    /** Non-empty switches the private endpoint on. Its value is not used. */
    public static final String SWITCH_ENV = "TIDECLOAK_PRIVATE_DOMAIN_SUFFIX";

    private PrivateHostname() {
    }

    public static String domainSafeRealmName(String realmName) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(realmName.getBytes(StandardCharsets.UTF_8));
            return Base32.encode(digest).toLowerCase(Locale.ROOT);   // RFC 4648 alphabet, no padding
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** Refuses, as the ORK does, a host that is missing, not ASCII, or ends with a dot. */
    public static String of(String realmName, String host) {
        if (host == null || host.isEmpty() || host.endsWith(".") || !host.chars().allMatch(c -> c < 0x80)) {
            throw new IllegalArgumentException("frontend host '" + host
                    + "' is missing, not ASCII, or ends with a dot");
        }
        return domainSafeRealmName(realmName) + ".client." + host.toLowerCase(Locale.ROOT);
    }

    public static boolean isPrivateEndpointEnabled() {
        String value = System.getenv(SWITCH_ENV);
        return value != null && !value.isBlank();
    }

    /**
     * The realm's {@code frontendUrl} attribute host, else the host of Keycloak's frontend URL for
     * that realm. Null when neither resolves, e.g. with no HTTP request and KC_HOSTNAME not a full URL.
     */
    public static String frontendHost(KeycloakSession session, RealmModel realm) {
        try {
            String url = realm.getAttribute("frontendUrl");
            if (url == null || url.isBlank()) {
                KeycloakContext context = session.getContext();
                RealmModel previous = context.getRealm();
                context.setRealm(realm);
                try {
                    url = context.getUri(UrlType.FRONTEND).getBaseUri().toString();
                } finally {
                    context.setRealm(previous);
                }
            }
            return URI.create(url).getHost();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
