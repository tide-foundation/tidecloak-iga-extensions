package org.tidecloak.iga.tasks;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IgaCrlRefreshTaskTest {

    private static final long NOW = 1_800_000_000L;
    private static final long LEAD = IgaCrlRefreshTask.LEAD_SECONDS;

    @Test
    void noCrlAndNoRevocationsIsNotDue() {
        assertFalse(IgaCrlRefreshTask.refreshDue(null, false, NOW, LEAD));
    }

    @Test
    void noCrlButARevocationIsDue() {
        assertTrue(IgaCrlRefreshTask.refreshDue(null, true, NOW, LEAD));
    }

    @Test
    void crlWithLongerLeftIsNotDue() {
        assertFalse(IgaCrlRefreshTask.refreshDue(NOW + LEAD + 1, true, NOW, LEAD));
    }

    @Test
    void crlInsideTheLeadWindowIsDue() {
        assertTrue(IgaCrlRefreshTask.refreshDue(NOW + LEAD, true, NOW, LEAD));
    }

    @Test
    void expiredCrlIsDue() {
        assertTrue(IgaCrlRefreshTask.refreshDue(NOW - 60, false, NOW, LEAD));
    }
}
