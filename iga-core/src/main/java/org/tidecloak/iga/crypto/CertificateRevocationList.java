package org.tidecloak.iga.crypto;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Time;

import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Builds the X.509 certificate revocation list (RFC 5280 section 5) that a realm's Ed25519 root CA signs.
 *
 * <p>This is the TideCloak half of the CRL path. The ORK's {@code ResourceIdentityCrl:1} signing model writes the
 * TBSCertList with its own encoder and returns those bytes; this class must produce the same bytes for the same
 * inputs, and {@link #assemble} wraps the threshold signature the cohort returns for them. The input rules in
 * {@link #validate} are the same as the ORK's {@code CertificateRevocationList.Validate}, so that a list TideCloak
 * prepares is one the ORK will sign.
 *
 * <p>Each rule refuses a list a verifier would otherwise accept but that could hide or misdate a revocation: a
 * validity window that is too long, a revocation dated after the list, a serial that appears twice, or a CRL number
 * that is not a positive integer.
 */
public final class CertificateRevocationList {

    /** Longest validity a list may claim: nextUpdate may be at most this far after thisUpdate. */
    public static final Duration MAX_VALIDITY = Duration.ofHours(24);

    /** Shortest validity; a list must say when it expires. */
    public static final Duration MIN_VALIDITY = Duration.ofHours(1);

    /** Largest list accepted in one signature. */
    public static final int MAX_REVOKED_ENTRIES = 10_000;

    /** An X.509 serial number, and a CRL number, are at most 20 octets (RFC 5280 section 4.1.2.2). */
    public static final int MAX_SERIAL_OCTETS = 20;

    /** Ed25519 signature length (RFC 8410). */
    static final int ED25519_SIGNATURE_LENGTH = 64;

    /** id-Ed25519 (RFC 8410). */
    static final ASN1ObjectIdentifier ED25519_OID = new ASN1ObjectIdentifier("1.3.101.112");

    private static final ASN1ObjectIdentifier CRL_NUMBER_OID = new ASN1ObjectIdentifier("2.5.29.20");
    private static final ASN1ObjectIdentifier AUTHORITY_KEY_IDENTIFIER_OID = new ASN1ObjectIdentifier("2.5.29.35");

    private CertificateRevocationList() {
    }

    /** One revoked certificate: its serial number (unsigned big-endian), and when it was revoked. */
    public record RevokedEntry(byte[] serial, Instant revokedAt) {
        public RevokedEntry {
            serial = serial.clone();
        }

        @Override
        public byte[] serial() {
            return serial.clone();
        }
    }

    /**
     * Refuses any input the list must not be signed for.
     *
     * @throws IllegalArgumentException when a rule is broken
     */
    public static void validate(byte[] crlNumber, Instant thisUpdate, Instant nextUpdate, List<RevokedEntry> revoked) {
        if (!isPositiveSerial(crlNumber)) {
            throw new IllegalArgumentException(
                    "CRL number must be a positive integer of at most 20 octets, without leading zero octets");
        }
        Duration validity = Duration.between(thisUpdate, nextUpdate);
        if (validity.compareTo(MIN_VALIDITY) < 0 || validity.compareTo(MAX_VALIDITY) > 0) {
            throw new IllegalArgumentException("CRL validity must be between "
                    + MIN_VALIDITY.toHours() + " and " + MAX_VALIDITY.toHours() + " hours");
        }
        if (revoked.size() > MAX_REVOKED_ENTRIES) {
            throw new IllegalArgumentException("A CRL may list at most " + MAX_REVOKED_ENTRIES + " revoked certificates");
        }
        Set<String> seen = new HashSet<>();
        for (RevokedEntry entry : revoked) {
            if (!isPositiveSerial(entry.serial())) {
                throw new IllegalArgumentException(
                        "A revoked serial must be a positive integer of at most 20 octets, without leading zero octets");
            }
            if (!seen.add(hex(entry.serial()))) {
                throw new IllegalArgumentException("A revoked serial appears more than once");
            }
            if (entry.revokedAt().isAfter(thisUpdate)) {
                throw new IllegalArgumentException("A revocation cannot be dated after the list it appears in");
            }
        }
    }

    /**
     * The DER TBSCertList the realm CA's key signs. Callers must run {@link #validate} first.
     *
     * @param issuer              the realm CA's name, {@code CN=realm_<name>_ca}
     * @param issuerKeyIdentifier the CA's key identifier, the value its certificate carries as SKI
     */
    public static byte[] buildTbsCertList(X500Name issuer, byte[] issuerKeyIdentifier, byte[] crlNumber,
                                          Instant thisUpdate, Instant nextUpdate, List<RevokedEntry> revoked) {
        ASN1EncodableVector tbs = new ASN1EncodableVector();
        tbs.add(new ASN1Integer(1)); // version v2, the only version that carries extensions
        tbs.add(new AlgorithmIdentifier(ED25519_OID));
        tbs.add(issuer);
        tbs.add(time(thisUpdate));
        tbs.add(time(nextUpdate));

        if (!revoked.isEmpty()) {
            ASN1EncodableVector entries = new ASN1EncodableVector();
            for (RevokedEntry entry : revoked) {
                ASN1EncodableVector item = new ASN1EncodableVector();
                item.add(new ASN1Integer(new BigInteger(1, entry.serial())));
                item.add(time(entry.revokedAt()));
                entries.add(new DERSequence(item));
            }
            tbs.add(new DERSequence(entries));
        }

        ASN1EncodableVector extensions = new ASN1EncodableVector();
        extensions.add(extension(CRL_NUMBER_OID, new ASN1Integer(new BigInteger(1, crlNumber))));
        extensions.add(extension(AUTHORITY_KEY_IDENTIFIER_OID, new AuthorityKeyIdentifier(issuerKeyIdentifier)));
        // crlExtensions [0] EXPLICIT Extensions
        tbs.add(new DERTaggedObject(true, 0, new DERSequence(extensions)));

        return encode(new DERSequence(tbs));
    }

    /**
     * Wraps the TBSCertList with the CA's signature: {@code SEQUENCE { tbsCertList, signatureAlgorithm, BIT STRING }}.
     * The signature must be the Ed25519 signature over exactly these {@code tbs} bytes.
     */
    public static byte[] assemble(byte[] tbsCertList, byte[] signature) {
        if (signature == null || signature.length != ED25519_SIGNATURE_LENGTH) {
            throw new IllegalArgumentException("An Ed25519 signature is " + ED25519_SIGNATURE_LENGTH + " bytes");
        }
        ASN1Primitive tbs;
        try {
            tbs = ASN1Primitive.fromByteArray(tbsCertList);
        } catch (java.io.IOException e) {
            throw new IllegalArgumentException("The TBSCertList is not valid DER", e);
        }
        if (!(tbs instanceof ASN1Sequence)) {
            throw new IllegalArgumentException("The TBSCertList is not a SEQUENCE");
        }
        ASN1EncodableVector crl = new ASN1EncodableVector();
        crl.add(tbs);
        crl.add(new AlgorithmIdentifier(ED25519_OID));
        crl.add(new DERBitString(signature));
        return encode(new DERSequence(crl));
    }

    private static boolean isPositiveSerial(byte[] value) {
        return value.length >= 1 && value.length <= MAX_SERIAL_OCTETS && value[0] != 0;
    }

    private static ASN1Primitive time(Instant instant) {
        // RFC 5280 section 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050. Time(Date) makes that choice.
        return new Time(Date.from(instant)).toASN1Primitive();
    }

    private static Extension extension(ASN1ObjectIdentifier oid, org.bouncycastle.asn1.ASN1Encodable value) {
        return new Extension(oid, false, new DEROctetString(encode(value)));
    }

    private static byte[] encode(org.bouncycastle.asn1.ASN1Encodable value) {
        try {
            return value.toASN1Primitive().getEncoded("DER");
        } catch (java.io.IOException e) {
            throw new IllegalStateException("DER encoding failed", e);
        }
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
