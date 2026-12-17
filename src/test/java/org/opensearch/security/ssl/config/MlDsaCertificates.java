/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.ssl.config;

import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.Assume;

import org.opensearch.security.shaded.bouncycastle.asn1.ASN1EncodableVector;
import org.opensearch.security.shaded.bouncycastle.asn1.ASN1Encoding;
import org.opensearch.security.shaded.bouncycastle.asn1.ASN1Integer;
import org.opensearch.security.shaded.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.opensearch.security.shaded.bouncycastle.asn1.DERBitString;
import org.opensearch.security.shaded.bouncycastle.asn1.DERSequence;
import org.opensearch.security.shaded.bouncycastle.asn1.x500.X500Name;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.BasicConstraints;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.Extension;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.KeyPurposeId;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.KeyUsage;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.TBSCertificate;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.Time;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.V3TBSCertificateGenerator;

/**
 * Builds ML-DSA-65 and EC P-256 certificate authorities and node certificates for tests, with the relocated BouncyCastle
 * provider of the plugin, so no certificate builder outside the plugin is needed.
 */
public final class MlDsaCertificates {

    private static final AlgorithmIdentifier ML_DSA_65 = new AlgorithmIdentifier(new ASN1ObjectIdentifier("2.16.840.1.101.3.4.3.18"));
    private static final AlgorithmIdentifier ECDSA_SHA256 = new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.2.840.10045.4.3.2"));

    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis());

    /** A key pair and its certificate. */
    public record Issued(KeyPair keyPair, X509Certificate certificate) {
        public PrivateKey privateKey() {
            return keyPair.getPrivate();
        }
    }

    private MlDsaCertificates() {}

    /**
     * Skips the test on a JDK without ML-DSA: the plugin reads ML-DSA keys from key stores and PEM files with the JDK, which
     * implements ML-DSA from JDK 24 on.
     */
    public static void assumeJdkReadsMlDsaKeys() {
        Assume.assumeTrue("the JDK reads ML-DSA keys from JDK 24 on", Runtime.version().feature() >= 24);
    }

    public static KeyPair mlDsaKeyPair() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65", BouncyCastleJsse.get().cryptoProvider()).generateKeyPair();
    }

    public static KeyPair ecKeyPair() throws Exception {
        final KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    public static Issued mlDsaCa(final String dn) throws Exception {
        final KeyPair keyPair = mlDsaKeyPair();
        return new Issued(keyPair, certificate(dn, keyPair, new X500Name(dn), keyPair.getPrivate(), true));
    }

    public static Issued ecCa(final String dn) throws Exception {
        final KeyPair keyPair = ecKeyPair();
        return new Issued(keyPair, certificate(dn, keyPair, new X500Name(dn), keyPair.getPrivate(), true));
    }

    public static Issued mlDsaNode(final String dn, final Issued ca) throws Exception {
        final KeyPair keyPair = mlDsaKeyPair();
        return new Issued(keyPair, certificate(dn, keyPair, issuerName(ca), ca.privateKey(), false));
    }

    public static Issued ecNode(final String dn, final Issued ca) throws Exception {
        final KeyPair keyPair = ecKeyPair();
        return new Issued(keyPair, certificate(dn, keyPair, issuerName(ca), ca.privateKey(), false));
    }

    private static X500Name issuerName(final Issued ca) {
        return X500Name.getInstance(ca.certificate().getSubjectX500Principal().getEncoded());
    }

    private static X509Certificate certificate(
        final String subject,
        final KeyPair subjectKeyPair,
        final X500Name issuer,
        final PrivateKey issuerKey,
        final boolean ca
    ) throws Exception {
        final boolean mlDsaIssuer = BouncyCastleJsse.isMlDsaPrivateKey(issuerKey.getEncoded());
        final AlgorithmIdentifier signatureAlgorithm = mlDsaIssuer ? ML_DSA_65 : ECDSA_SHA256;
        final Instant now = Instant.now();
        final V3TBSCertificateGenerator tbs = new V3TBSCertificateGenerator();
        tbs.setSerialNumber(new ASN1Integer(BigInteger.valueOf(SERIAL.incrementAndGet())));
        tbs.setSignature(signatureAlgorithm);
        tbs.setIssuer(issuer);
        tbs.setSubject(new X500Name(subject));
        tbs.setStartDate(new Time(Date.from(now.minus(1, ChronoUnit.HOURS))));
        tbs.setEndDate(new Time(Date.from(now.plus(1, ChronoUnit.DAYS))));
        tbs.setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(subjectKeyPair.getPublic().getEncoded()));
        final ExtensionsGenerator extensions = new ExtensionsGenerator();
        extensions.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        if (ca) {
            extensions.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));
        } else {
            extensions.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature));
            extensions.addExtension(
                Extension.extendedKeyUsage,
                false,
                new ExtendedKeyUsage(new KeyPurposeId[] { KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth })
            );
        }
        tbs.setExtensions(extensions.generate());
        final TBSCertificate tbsCertificate = tbs.generateTBSCertificate();

        final Signature signature = Signature.getInstance(
            mlDsaIssuer ? "ML-DSA-65" : "SHA256withECDSA",
            BouncyCastleJsse.get().cryptoProvider()
        );
        signature.initSign(issuerKey);
        signature.update(tbsCertificate.getEncoded(ASN1Encoding.DER));
        final ASN1EncodableVector certificate = new ASN1EncodableVector();
        certificate.add(tbsCertificate);
        certificate.add(signatureAlgorithm);
        certificate.add(new DERBitString(signature.sign()));
        final byte[] der = new DERSequence(certificate).getEncoded(ASN1Encoding.DER);
        // Parsed by the JDK, as the plugin parses the certificates it reads.
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    }

    public static void writeCertificatesPem(final Path path, final X509Certificate... certificates) throws Exception {
        final StringBuilder pem = new StringBuilder();
        for (final X509Certificate certificate : certificates) {
            pem.append(pem("CERTIFICATE", certificate.getEncoded()));
        }
        Files.writeString(path, pem.toString(), StandardCharsets.US_ASCII);
    }

    public static void writePrivateKeyPem(final Path path, final PrivateKey key) throws Exception {
        Files.writeString(path, pem("PRIVATE KEY", key.getEncoded()), StandardCharsets.US_ASCII);
    }

    /** Writes a PKCS#12 key store with one key entry per issued certificate, each with the chain to its CA. */
    public static void writeKeyStore(final Path path, final char[] password, final Object... aliasIssuedCa) throws Exception {
        final KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        for (int i = 0; i < aliasIssuedCa.length; i += 3) {
            final Issued issued = (Issued) aliasIssuedCa[i + 1];
            final Issued ca = (Issued) aliasIssuedCa[i + 2];
            keyStore.setKeyEntry(
                (String) aliasIssuedCa[i],
                issued.privateKey(),
                password,
                new java.security.cert.Certificate[] { issued.certificate(), ca.certificate() }
            );
        }
        try (OutputStream out = Files.newOutputStream(path)) {
            keyStore.store(out, password);
        }
    }

    /** A JDK key store with the given certificates as trusted entries. */
    public static KeyStore trustStore(final X509Certificate... certificates) throws Exception {
        final KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        for (int i = 0; i < certificates.length; i++) {
            keyStore.setCertificateEntry("ca-" + i, certificates[i]);
        }
        return keyStore;
    }

    private static String pem(final String type, final byte[] der) {
        return "-----BEGIN "
            + type
            + "-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
            + "\n-----END "
            + type
            + "-----\n";
    }
}
