package org.tidecloak.iga.crypto;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResourceIdentityDnsNamesTest {

    private static final String REALM = "corp.internal";

    @Test
    void absentRequestAsksForNoNames() {
        assertEquals(List.of(), ResourceIdentityDnsNames.parse(null, REALM));
        assertEquals(List.of(), ResourceIdentityDnsNames.parse("", REALM));
    }

    @Test
    void namesUnderTheRealmsSuffixesAreKeptInOrder() {
        assertEquals(List.of("api.corp.internal", "corp.internal", "a-b.c1.corp.internal"),
                ResourceIdentityDnsNames.parse("api.corp.internal,corp.internal,a-b.c1.corp.internal", REALM));
    }

    @Test
    void realmWithSeveralSuffixesAcceptsNamesUnderAnyOfThem() {
        assertEquals(List.of("api.corp.internal", "svc.lab.example.net"),
                ResourceIdentityDnsNames.parse("api.corp.internal,svc.lab.example.net", "corp.internal,lab.example.net"));
    }

    @Test
    void realmWithoutSuffixesCertifiesNoDnsName() {
        assertRefused("api.corp.internal", null);
        assertRefused("api.corp.internal", "");
    }

    @Test
    void suffixMatchRespectsLabelBoundaries() {
        assertRefused("evilcorp.internal", REALM);
        assertRefused("corp.internal.evil.com", REALM);
    }

    @Test
    void wildcardsTrailingDotsIpsUppercaseAndMalformedLabelsAreRefused() {
        assertRefused("*.corp.internal", REALM);
        assertRefused("api.corp.internal.", REALM);
        assertRefused("10.0.0.1", REALM);
        assertRefused("API.corp.internal", REALM);
        assertRefused("-api.corp.internal", REALM);
        assertRefused("api..corp.internal", REALM);
        assertRefused("api_1.corp.internal", REALM);
    }

    @Test
    void duplicatesEmptyEntriesAndTooManyNamesAreRefused() {
        assertRefused("api.corp.internal,api.corp.internal", REALM);
        assertRefused("api.corp.internal,", REALM);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i <= ResourceIdentityDnsNames.MAX_NAMES; i++) {
            if (i > 0) sb.append(',');
            sb.append("h").append(i).append(".corp.internal");
        }
        assertRefused(sb.toString(), REALM);
    }

    @Test
    void malformedRealmAttributeIsAConfigurationError() {
        for (String bad : List.of("com", "Bad.Corp", "*.corp.internal", "corp.internal,", "a..b")) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> ResourceIdentityDnsNames.parseRealmSuffixes(bad), "expected refusal for " + bad);
            assertTrue(e.getMessage().contains("tideDnsSuffixes"));
        }
    }

    private static void assertRefused(String names, String realmSuffixes) {
        assertThrows(IllegalArgumentException.class,
                () -> ResourceIdentityDnsNames.parse(names, realmSuffixes), "expected refusal for " + names);
    }
}
