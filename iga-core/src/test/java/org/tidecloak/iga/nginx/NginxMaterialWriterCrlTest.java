package org.tidecloak.iga.nginx;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The CRL file nginx's ssl_crl reads: PEM with the X509 CRL label, the DER inside unchanged. */
class NginxMaterialWriterCrlTest {

    @Test
    void pemRoundTripsTheDerBytesUnderTheCrlLabel() {
        byte[] der = new byte[200];
        for (int i = 0; i < der.length; i++) {
            der[i] = (byte) (i * 31 + 7);
        }

        String pem = NginxMaterialWriter.derToCrlPem(der);

        assertTrue(pem.startsWith("-----BEGIN X509 CRL-----\n"), pem);
        assertTrue(pem.endsWith("\n-----END X509 CRL-----"), pem);
        String body = pem.substring("-----BEGIN X509 CRL-----\n".length(),
                pem.length() - "\n-----END X509 CRL-----".length());
        for (String line : body.split("\n")) {
            assertTrue(line.length() <= 64, "PEM lines are at most 64 columns: " + line);
        }
        assertArrayEquals(der, Base64.getMimeDecoder().decode(body));
    }

    @Test
    void crlFileNameIsUniquePerNumber() {
        assertEquals("crl-1.pem", NginxMaterialWriter.crlFileName(1));
        assertEquals("crl-42.pem", NginxMaterialWriter.crlFileName(42));
        assertTrue(!Arrays.asList(NginxMaterialWriter.crlFileName(1), NginxMaterialWriter.crlFileName(2))
                .get(0).equals(NginxMaterialWriter.crlFileName(2)));
    }
}
