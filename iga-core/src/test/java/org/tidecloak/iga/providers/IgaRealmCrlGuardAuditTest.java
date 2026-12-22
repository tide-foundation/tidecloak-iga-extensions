package org.tidecloak.iga.providers;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

class IgaRealmCrlGuardAuditTest {

    @Test
    void serialsAreParsedWithoutRevocationTimesAndLowerCased() {
        assertEquals(Set.of("1cba", "12ffc9be"), IgaRealmCrlService.serialsOf("1CBA:1700000000,12ffc9be:1700000100"));
        assertEquals(Set.of(), IgaRealmCrlService.serialsOf(""));
        assertEquals(Set.of(), IgaRealmCrlService.serialsOf(null));
    }

    @Test
    void malformedStoredEntryIsRejected() {
        assertThrows(IllegalStateException.class, () -> IgaRealmCrlService.serialsOf("nocolon"));
    }

    @Test
    void addingRevocationsIsAllowed() {
        assertDoesNotThrow(() -> IgaRealmCrlService.requireAddOnly(
                3, Set.of("aa"), Set.of("aa", "bb")));
    }

    @Test
    void unchangedListIsAllowed() {
        assertDoesNotThrow(() -> IgaRealmCrlService.requireAddOnly(
                3, Set.of("aa", "bb"), Set.of("aa", "bb")));
    }

    @Test
    void dropping_a_revoked_serial_is_refused_and_named() {
        IllegalStateException refused = assertThrows(IllegalStateException.class, () ->
                IgaRealmCrlService.requireAddOnly(3, Set.of("aa", "bb"), Set.of("aa")));
        assertEquals(true, refused.getMessage().contains("bb"));
        assertEquals(true, refused.getMessage().contains("CRL 3"));
    }

    @Test
    void revokedHashIsIndependentOfOrder() {
        assertEquals(
                IgaRealmCrlService.revokedSha256("aa:1,bb:2"),
                IgaRealmCrlService.revokedSha256("bb:2,aa:1"));
    }

    @Test
    void revokedHashChangesWhenTheListChanges() {
        assertNotEquals(
                IgaRealmCrlService.revokedSha256("aa:1"),
                IgaRealmCrlService.revokedSha256("aa:1,bb:2"));
    }

    @Test
    void revokedHashIsSha256HexOfTheEmptyListForNoEntries() {
        // SHA-256 of the empty string
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                IgaRealmCrlService.revokedSha256(""));
    }
}
