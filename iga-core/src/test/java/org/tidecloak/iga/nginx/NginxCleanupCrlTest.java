package org.tidecloak.iga.nginx;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Cleanup keeps the CRL file a retained config names and removes superseded ones. */
class NginxCleanupCrlTest {

    @TempDir
    Path root;

    @Test
    void removesOnlyCrlFilesNoRetainedConfigNames() throws IOException {
        String realmId = "r1";
        Path material = root.resolve("realm-material").resolve(realmId);
        Files.createDirectories(material);
        Path oldCrl = material.resolve("crl-1.pem");
        Path currentCrl = material.resolve("crl-2.pem");
        Files.writeString(oldCrl, "old");
        Files.writeString(currentCrl, "current");

        // Both files are well outside the safety window, so only the reference decides.
        Instant longAgo = Instant.now().minus(Duration.ofDays(30));
        Files.setLastModifiedTime(oldCrl, java.nio.file.attribute.FileTime.from(longAgo));
        Files.setLastModifiedTime(currentCrl, java.nio.file.attribute.FileTime.from(longAgo));

        Path generation = root.resolve("config-generations").resolve("5");
        Files.createDirectories(generation);
        Files.writeString(generation.resolve("manifest.json"), "{\"realms\":[]}");
        Files.writeString(generation.resolve("10-realms.conf"),
                "server {\n    ssl_crl " + currentCrl + ";\n}\n");

        NginxCleanup.clean(root, 5, -1);

        assertFalse(Files.exists(oldCrl), "superseded CRL should be removed");
        assertTrue(Files.exists(currentCrl), "CRL named by the retained config must be kept");
    }
}
