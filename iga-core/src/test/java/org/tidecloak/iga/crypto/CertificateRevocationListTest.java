package org.tidecloak.iga.crypto;

import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1UTCTime;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.CertificateList;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.TBSCertList;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CertificateRevocationListTest {

    private static final X500Name ISSUER = new X500Name("CN=realm_corp_ca");
    private static final byte[] SKI = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20};
    private static final byte[] CRL_NUMBER = {1};
    private static final Instant THIS_UPDATE = Instant.parse("2026-12-22T10:00:00Z");
    private static final Instant NEXT_UPDATE = Instant.parse("2026-12-23T10:00:00Z");
    private static final ASN1ObjectIdentifier CRL_NUMBER_OID = new ASN1ObjectIdentifier("2.5.29.20");
    private static final ASN1ObjectIdentifier AKI_OID = new ASN1ObjectIdentifier("2.5.29.35");

    private static CertificateRevocationList.RevokedEntry revoked(int serial, Instant at) {
        return new CertificateRevocationList.RevokedEntry(
                java.math.BigInteger.valueOf(serial).toByteArray(), at);
    }

    // ---- input rules ---------------------------------------------------------------------------------------

    @Test
    void acceptsAWellFormedList() {
        CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(revoked(123456, THIS_UPDATE.minusSeconds(60))));
    }

    @Test
    void acceptsAnEmptyList() {
        CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, List.of());
    }

    @Test
    void refusesCrlNumberZero() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(new byte[]{0}, THIS_UPDATE, NEXT_UPDATE, List.of()));
    }

    @Test
    void refusesEmptyCrlNumber() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(new byte[0], THIS_UPDATE, NEXT_UPDATE, List.of()));
    }

    @Test
    void refusesCrlNumberWithLeadingZeroOctet() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(new byte[]{0, 5}, THIS_UPDATE, NEXT_UPDATE, List.of()));
    }

    @Test
    void refusesCrlNumberOverTwentyOctets() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(filled(21, 1), THIS_UPDATE, NEXT_UPDATE, List.of()));
    }

    @Test
    void acceptsTwentyOctetCrlNumber() {
        CertificateRevocationList.validate(filled(20, 1), THIS_UPDATE, NEXT_UPDATE, List.of());
    }

    @Test
    void refusesValidityShorterThanAnHour() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, THIS_UPDATE.plusSeconds(3599), List.of()));
    }

    @Test
    void refusesValidityLongerThanADay() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, THIS_UPDATE.plusSeconds(86401), List.of()));
    }

    @Test
    void refusesADuplicateSerial() {
        List<CertificateRevocationList.RevokedEntry> entries = List.of(
                revoked(7, THIS_UPDATE), revoked(7, THIS_UPDATE));
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, entries));
    }

    @Test
    void refusesARevocationDatedAfterTheList() {
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                        List.of(revoked(7, THIS_UPDATE.plusSeconds(1)))));
    }

    @Test
    void refusesMoreThanTheEntryLimit() {
        List<CertificateRevocationList.RevokedEntry> entries = new ArrayList<>();
        for (int i = 0; i <= CertificateRevocationList.MAX_REVOKED_ENTRIES; i++) {
            entries.add(revoked(i + 1, THIS_UPDATE));
        }
        assertThrows(IllegalArgumentException.class,
                () -> CertificateRevocationList.validate(CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, entries));
    }

    @Test
    void refusesASerialWithLeadingZeroOrOversize() {
        assertThrows(IllegalArgumentException.class, () -> CertificateRevocationList.validate(CRL_NUMBER,
                THIS_UPDATE, NEXT_UPDATE, List.of(new CertificateRevocationList.RevokedEntry(new byte[]{0, 9}, THIS_UPDATE))));
        assertThrows(IllegalArgumentException.class, () -> CertificateRevocationList.validate(CRL_NUMBER,
                THIS_UPDATE, NEXT_UPDATE, List.of(new CertificateRevocationList.RevokedEntry(filled(21, 1), THIS_UPDATE))));
    }

    // ---- DER structure ---------------------------------------------------------------------------------------

    @Test
    void tbsCarriesVersionIssuerRevokedEntriesAndExtensions() {
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(revoked(123456, THIS_UPDATE.minusSeconds(60)), revoked(0x7F01, THIS_UPDATE.minusSeconds(30))));

        TBSCertList parsed = TBSCertList.getInstance(tbs);
        // BouncyCastle reports the encoded version INTEGER 1 (v2) as 2.
        assertEquals(2, parsed.getVersionNumber(), "v2 CRL");
        assertEquals(ISSUER, parsed.getIssuer());
        assertEquals(2, parsed.getRevokedCertificates().length);
        assertEquals(new ASN1Integer(123456), parsed.getRevokedCertificates()[0].getUserCertificate());
        assertEquals(new ASN1Integer(0x7F01), parsed.getRevokedCertificates()[1].getUserCertificate());

        Extension crlNumber = parsed.getExtensions().getExtension(CRL_NUMBER_OID);
        assertEquals(new ASN1Integer(1), crlNumber.getParsedValue());
        Extension aki = parsed.getExtensions().getExtension(AKI_OID);
        assertArrayEquals(SKI, AuthorityKeyIdentifier.getInstance(aki.getParsedValue()).getKeyIdentifier());
        assertFalse(crlNumber.isCritical());
    }

    @Test
    void emptyListOmitsTheRevokedSequence() {
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, List.of());
        // version, signature, issuer, thisUpdate, nextUpdate, extensions: no revokedCertificates element.
        assertEquals(6, ASN1Sequence.getInstance(tbs).size());
        assertEquals(0, TBSCertList.getInstance(tbs).getRevokedCertificates().length);
    }

    @Test
    void revokedSequenceIsPresentOnlyWhenThereAreEntries() {
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(revoked(5, THIS_UPDATE)));
        assertEquals(7, ASN1Sequence.getInstance(tbs).size());
    }

    @Test
    void serialWithHighBitSetIsPaddedNotSigned() {
        byte[] serial = {(byte) 0x80, 0x01};
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(new CertificateRevocationList.RevokedEntry(serial, THIS_UPDATE)));
        TBSCertList parsed = TBSCertList.getInstance(tbs);
        assertEquals(new ASN1Integer(new java.math.BigInteger(1, serial)),
                parsed.getRevokedCertificates()[0].getUserCertificate());
    }

    @Test
    void timesUseUtcTimeBefore2050AndGeneralizedTimeFrom2050() {
        Instant before = Instant.parse("2049-12-31T23:00:00Z");
        byte[] early = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, before,
                before.plusSeconds(3600), List.of());
        assertInstanceOf(ASN1UTCTime.class, TBSCertList.getInstance(early).getThisUpdate().toASN1Primitive());

        Instant late = Instant.parse("2050-01-01T00:00:00Z");
        byte[] later = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, late,
                late.plusSeconds(3600), List.of());
        assertInstanceOf(ASN1GeneralizedTime.class, TBSCertList.getInstance(later).getThisUpdate().toASN1Primitive());
    }

    // ---- signing -----------------------------------------------------------------------------------------------

    @Test
    void assembledCrlVerifiesUnderTheCaKey() throws Exception {
        KeyPair ca = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(revoked(123456, THIS_UPDATE.minusSeconds(60))));

        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(ca.getPrivate());
        signer.update(tbs);
        byte[] sig = signer.sign();

        byte[] crl = CertificateRevocationList.assemble(tbs, sig);

        CertificateList parsed = CertificateList.getInstance(crl);
        assertArrayEquals(tbs, parsed.getTBSCertList().getEncoded("DER"));
        assertEquals(CertificateRevocationList.ED25519_OID, parsed.getSignatureAlgorithm().getAlgorithm());
        assertArrayEquals(sig, parsed.getSignature().getBytes());

        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(ca.getPublic());
        verifier.update(parsed.getTBSCertList().getEncoded("DER"));
        assertTrue(verifier.verify(parsed.getSignature().getBytes()));
    }

    @Test
    void aSignatureOverADifferentListDoesNotVerify() throws Exception {
        KeyPair ca = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, List.of());
        byte[] otherTbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE,
                List.of(revoked(9, THIS_UPDATE)));

        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(ca.getPrivate());
        signer.update(tbs);
        byte[] sig = signer.sign();

        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(ca.getPublic());
        verifier.update(otherTbs);
        assertFalse(verifier.verify(sig), "a revocation added after signing must not verify");
    }

    @Test
    void assembleRefusesASignatureOfTheWrongLength() {
        byte[] tbs = CertificateRevocationList.buildTbsCertList(ISSUER, SKI, CRL_NUMBER, THIS_UPDATE, NEXT_UPDATE, List.of());
        assertThrows(IllegalArgumentException.class, () -> CertificateRevocationList.assemble(tbs, new byte[63]));
    }

    private static byte[] filled(int length, int value) {
        byte[] out = new byte[length];
        java.util.Arrays.fill(out, (byte) value);
        return out;
    }
}
