package org.tidecloak.iga.rest;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Which realm attributes the remove-realm-attribute route refuses to remove. */
class TideAdminCompatRemovalRefusalTest {

    @Test
    void missingNameIsRefused() {
        assertEquals("name is required", TideAdminCompatResource.removalRefusal(null));
        assertEquals("name is required", TideAdminCompatResource.removalRefusal(""));
    }

    @ParameterizedTest
    @ValueSource(strings = {"iga", "igaEnabled", "isIGAEnabled", "tide-realm-admin"})
    void igaControlAttributesAreRefused(String name) {
        String refusal = TideAdminCompatResource.removalRefusal(name);
        assertNotNull(refusal);
        assertEquals("'" + name + "' is an IGA control attribute and cannot be removed here", refusal);
    }

    @ParameterizedTest
    @ValueSource(strings = {"tideDnsSuffixes", "frontendUrl", "custom-attribute"})
    void ordinaryAttributesMayBeRemoved(String name) {
        assertNull(TideAdminCompatResource.removalRefusal(name));
    }
}
