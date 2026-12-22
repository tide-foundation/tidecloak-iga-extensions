package org.tidecloak.iga.providers;

import org.junit.jupiter.api.Test;
import org.tidecloak.iga.crypto.CertificateRevocationList;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IgaRealmCrlServiceTest {

    @Test
    void parsesTheFrozenListInStoredFormat() {
        // The form requestRefresh writes: lowercase serial hex, ':', Unix seconds, comma-separated.
        List<CertificateRevocationList.RevokedEntry> entries =
                IgaRealmCrlService.parseRevoked("123456:1766397180,7f01:1766397600");

        assertEquals(2, entries.size());
        assertArrayEquals(new byte[]{0x12, 0x34, 0x56}, entries.get(0).serial());
        assertEquals(Instant.ofEpochSecond(1766397180L), entries.get(0).revokedAt());
        assertArrayEquals(new byte[]{0x7f, 0x01}, entries.get(1).serial());
        assertEquals(Instant.ofEpochSecond(1766397600L), entries.get(1).revokedAt());
    }

    @Test
    void emptyOrNullListParsesToNothing() {
        assertTrue(IgaRealmCrlService.parseRevoked(null).isEmpty());
        assertTrue(IgaRealmCrlService.parseRevoked("").isEmpty());
    }

    @Test
    void refusesAMalformedEntry() {
        assertThrows(IllegalStateException.class, () -> IgaRealmCrlService.parseRevoked("1234"));
        assertThrows(IllegalStateException.class, () -> IgaRealmCrlService.parseRevoked(":1766397180"));
    }
}
