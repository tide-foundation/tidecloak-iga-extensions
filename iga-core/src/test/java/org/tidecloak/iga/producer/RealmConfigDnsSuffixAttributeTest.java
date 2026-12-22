package org.tidecloak.iga.producer;

import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Test;
import org.keycloak.models.RealmModel;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * The realm's tideDnsSuffixes attribute is signed into realm_config. Unset, it must leave the bytes exactly as they
 * were, so existing realm stamps stay valid; set, it must be present in the canonical attribute order the ORK expects.
 */
@ExtendWith(MockitoExtension.class)
class RealmConfigDnsSuffixAttributeTest {

    @Mock
    private RealmModel realm;

    private byte[] realmConfigWith(String dnsSuffixes) {
        when(realm.getName()).thenReturn("corp");
        // answer every key: the exporter reads the other realm attributes too, and they are absent here
        when(realm.getAttribute(anyString())).thenAnswer(inv ->
                RealmAttestationExporter.DNS_SUFFIXES_ATTR.equals(inv.getArgument(0)) ? dnsSuffixes : null);
        return RealmAttestationExporter.realmConfig(realm, "realm-1").serialize();
    }

    @Test
    void unsetAttributeLeavesRealmConfigBytesUnchanged() {
        byte[] unset = realmConfigWith(null);
        assertArrayEquals(unset, realmConfigWith(""));
        assertFalse(contains(unset, RealmAttestationExporter.DNS_SUFFIXES_ATTR));
    }

    @Test
    void setAttributeIsSignedIntoRealmConfigInOrdinalOrder() {
        byte[] unset = realmConfigWith(null);
        byte[] set = realmConfigWith("corp.internal");
        assertFalse(Arrays.equals(unset, set));
        assertTrue(contains(set, "corp.internal"));
        // canonical order is ordinal by name: tideDnsSuffixes sorts after organizationsEnabled
        assertTrue(indexOf(set, RealmAttestationExporter.DNS_SUFFIXES_ATTR)
                > indexOf(set, "organizationsEnabled"));
    }

    private static boolean contains(byte[] haystack, String needle) {
        return indexOf(haystack, needle) >= 0;
    }

    private static int indexOf(byte[] haystack, String needle) {
        byte[] n = needle.getBytes(StandardCharsets.UTF_8);
        outer:
        for (int i = 0; i + n.length <= haystack.length; i++) {
            for (int j = 0; j < n.length; j++) {
                if (haystack[i + j] != n[j]) continue outer;
            }
            return i;
        }
        return -1;
    }
}
