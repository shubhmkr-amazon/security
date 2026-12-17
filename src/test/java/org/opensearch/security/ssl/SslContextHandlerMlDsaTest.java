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

package org.opensearch.security.ssl;

import java.nio.file.Path;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.function.BooleanSupplier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import org.opensearch.OpenSearchException;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.config.BouncyCastleJsse;
import org.opensearch.security.ssl.config.CertType;
import org.opensearch.security.ssl.config.KeyStoreConfiguration;
import org.opensearch.security.ssl.config.MlDsaCertificates;
import org.opensearch.security.ssl.config.MlDsaCertificates.Issued;
import org.opensearch.security.ssl.config.SslParameters;
import org.opensearch.security.ssl.config.StorePassword;
import org.opensearch.security.ssl.config.TrustStoreConfiguration;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.startsWith;
import static org.opensearch.security.ssl.SslContextHandlerNamedGroupsTest.handshake;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_SIGNATURE_SCHEMES;
import static org.junit.Assert.assertThrows;

/**
 * TLS layers with ML-DSA certificates: they run on the relocated BouncyCastle JSSE provider, serve ML-DSA clients, and
 * with a second, classical certificate in the same key store also classical clients.
 */
public class SslContextHandlerMlDsaTest {

    private static final char[] PASSWORD = "changeit".toCharArray();

    private static final List<String> SCHEMES = List.of("mldsa65", "ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256");

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private Issued mlDsaCa;
    private Issued ecCa;
    private Issued mlDsaNode;
    private Issued ecNode;
    private Path trustedCas;

    @Before
    public void setUp() throws Exception {
        MlDsaCertificates.assumeJdkReadsMlDsaKeys();
        mlDsaCa = MlDsaCertificates.mlDsaCa("CN=ML-DSA test CA");
        ecCa = MlDsaCertificates.ecCa("CN=EC test CA");
        mlDsaNode = MlDsaCertificates.mlDsaNode("CN=node-1", mlDsaCa);
        ecNode = MlDsaCertificates.ecNode("CN=node-1", ecCa);
        trustedCas = folder.getRoot().toPath().resolve("cas.pem");
        MlDsaCertificates.writeCertificatesPem(trustedCas, mlDsaCa.certificate(), ecCa.certificate());
    }

    @Test
    public void layerWithoutMlDsaKeepsSunJsse() throws Exception {
        final var handler = handler(CertType.HTTP, Settings.EMPTY, pemKeyStore(ecNode, ecCa), false);
        assertThat(handler.jsseProviderName(), is("SunJSSE"));
        assertThat(handler.signatureSchemes(), is(List.of()));
        handshake(handler.createSSLEngine(), sunJsseClient(ecCa));
    }

    @Test
    public void mlDsaServerAcceptsAnMlDsaOnlyClient() throws Exception {
        final var handler = handler(
            CertType.HTTP,
            schemes(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES),
            pemKeyStore(mlDsaNode, mlDsaCa),
            false
        );
        assertThat(handler.jsseProviderName(), is("BCJSSE"));
        assertThat(handler.signatureSchemes(), is(SCHEMES));
        assertThat(List.of(handler.createSSLEngine().getSSLParameters().getSignatureSchemes()), is(SCHEMES));

        final SSLEngine client = bouncyCastleClient(List.of("mldsa65"), null, mlDsaCa);
        handshake(handler.createSSLEngine(), client);
        assertThat(peerKey(client), is("ML-DSA-65"));
        // A classical client cannot verify an ML-DSA certificate: the server has no certificate for its schemes.
        assertThrows(SSLException.class, () -> handshake(handler.createSSLEngine(), sunJsseClient(ecCa)));
    }

    @Test
    public void dualCertificateServerServesClassicalAndMlDsaClients() throws Exception {
        final var keyStore = dualKeyStore();
        final var handler = handler(CertType.HTTP, schemes(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES), keyStore, false);
        assertThat(handler.jsseProviderName(), is("BCJSSE"));
        assertThat(handler.keyMaterialCertificates().count(), is(2L));

        final SSLEngine mlDsaClient = bouncyCastleClient(List.of("mldsa65"), null, mlDsaCa);
        handshake(handler.createSSLEngine(), mlDsaClient);
        assertThat(peerKey(mlDsaClient), is("ML-DSA-65"));

        final SSLEngine classicalClient = sunJsseClient(ecCa);
        handshake(handler.createSSLEngine(), classicalClient);
        assertThat(peerKey(classicalClient), is("EC"));

        // A TLS 1.2 client gets the classical certificate as well.
        final SSLEngine tls12Client = sunJsseClient(ecCa);
        final SSLParameters tls12 = tls12Client.getSSLParameters();
        tls12.setProtocols(new String[] { "TLSv1.2" });
        tls12Client.setSSLParameters(tls12);
        handshake(handler.createSSLEngine(), tls12Client);
        assertThat(tls12Client.getSession().getProtocol(), is("TLSv1.2"));
        assertThat(peerKey(tls12Client), is("EC"));
    }

    @Test
    public void transportClientPicksTheCertificateTheServerAsksFor() throws Exception {
        // Transport requires client certificates. A dual-certificate client sends the ML-DSA one to a server that asks for
        // ML-DSA first and the classical one to a classical server.
        final var settings = schemes(SECURITY_SSL_TRANSPORT_ENABLED_SIGNATURE_SCHEMES);
        final var server = handler(CertType.TRANSPORT, settings, dualKeyStore(), false);
        final var client = handler(CertType.TRANSPORT_CLIENT, settings, dualKeyStore(), true);
        final SSLEngine clientEngine = client.createClientSSLEngine(null, 9300);
        final SSLEngine serverEngine = server.createSSLEngine();
        handshake(serverEngine, clientEngine);
        assertThat(peerKey(clientEngine), is("ML-DSA-65"));
        assertThat(
            ((X509Certificate) serverEngine.getSession().getPeerCertificates()[0]).getPublicKey().getAlgorithm(),
            startsWith("ML-DSA")
        );

        final var classicalServer = handler(CertType.TRANSPORT, Settings.EMPTY, pemKeyStore(ecNode, ecCa), false);
        assertThat(classicalServer.jsseProviderName(), is("SunJSSE"));
        final SSLEngine toClassical = client.createClientSSLEngine(null, 9300);
        final SSLEngine classicalServerEngine = classicalServer.createSSLEngine();
        handshake(classicalServerEngine, toClassical);
        assertThat(peerKey(toClassical), is("EC"));
        assertThat(((X509Certificate) classicalServerEngine.getSession().getPeerCertificates()[0]).getPublicKey().getAlgorithm(), is("EC"));
    }

    @Test
    public void hybridKeyExchangeWorksOnTheBouncyCastlePath() throws Exception {
        final var settings = Settings.builder()
            .put(schemes(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES))
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "x25519")
            .build();
        final var handler = handler(CertType.HTTP, settings, pemKeyStore(mlDsaNode, mlDsaCa), false);
        assertThat(handler.namedGroups(), is(List.of("X25519MLKEM768", "x25519")));
        final SSLParameters parameters = handler.createSSLEngine().getSSLParameters();
        assertThat(List.of(parameters.getNamedGroups()), is(List.of("X25519MLKEM768", "x25519")));
        assertThat(List.of(parameters.getSignatureSchemes()), is(SCHEMES));
        handshake(handler.createSSLEngine(), bouncyCastleClient(List.of("mldsa65"), List.of("X25519MLKEM768"), mlDsaCa));
    }

    @Test
    public void contextHandedToConsumersAppliesTheSchemes() throws Exception {
        final var handler = handler(
            CertType.HTTP,
            schemes(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES),
            pemKeyStore(mlDsaNode, mlDsaCa),
            false
        );
        final SSLContext context = handler.tryFetchSSLContext();
        assertThat(context.getProvider().getName(), is("BCJSSE"));
        assertThat(List.of(context.createSSLEngine().getSSLParameters().getSignatureSchemes()), is(SCHEMES));
        assertThat(List.of(context.getDefaultSSLParameters().getSignatureSchemes()), is(SCHEMES));
    }

    @Test
    public void mlDsaCertificateWithoutMlDsaSchemeFailsStartup() throws Exception {
        final var e = assertThrows(
            OpenSearchException.class,
            () -> handler(CertType.HTTP, Settings.EMPTY, pemKeyStore(mlDsaNode, mlDsaCa), false)
        );
        assertThat(e.getMessage(), containsString("has the ML-DSA certificates [CN=node-1]"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES + " contains no ML-DSA signature scheme"));
    }

    @Test
    public void mlDsaCertificateInFipsModeFailsStartup() throws Exception {
        final var sslParameters = SslParameters.loader(CertType.HTTP, Settings.EMPTY, () -> false).load();
        final BooleanSupplier fipsMode = () -> true;
        final var configuration = new SslConfiguration(
            sslParameters,
            new TrustStoreConfiguration.PemTrustStoreConfiguration(trustedCas),
            pemKeyStore(mlDsaNode, mlDsaCa),
            fipsMode
        );
        final var e = assertThrows(OpenSearchException.class, () -> new SslContextHandler(configuration));
        assertThat(e.getMessage(), containsString("has the ML-DSA certificates [CN=node-1], but FIPS mode is enabled"));
    }

    @Test
    public void dualCertificateKeyStoreReloads() throws Exception {
        final Path keyStorePath = folder.getRoot().toPath().resolve("reload.p12");
        MlDsaCertificates.writeKeyStore(keyStorePath, PASSWORD, "ec", ecNode, ecCa, "mldsa", mlDsaNode, mlDsaCa);
        final var keyStore = new KeyStoreConfiguration.JdkKeyStoreConfiguration(
            keyStorePath,
            "PKCS12",
            null,
            StorePassword.of(PASSWORD),
            StorePassword.of(PASSWORD)
        );
        final var handler = handler(CertType.HTTP, schemes(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES), keyStore, false);

        // Renewed certificates with the same subjects, issuers and SANs, as the DN check on reload requires.
        final Issued renewedMlDsa = MlDsaCertificates.mlDsaNode("CN=node-1", mlDsaCa);
        final Issued renewedEc = MlDsaCertificates.ecNode("CN=node-1", ecCa);
        MlDsaCertificates.writeKeyStore(keyStorePath, PASSWORD, "ec", renewedEc, ecCa, "mldsa", renewedMlDsa, mlDsaCa);
        assertThat(handler.reloadSslContext(), is(true));
        assertThat(handler.jsseProviderName(), is("BCJSSE"));

        final SSLEngine mlDsaClient = bouncyCastleClient(List.of("mldsa65"), null, mlDsaCa);
        handshake(handler.createSSLEngine(), mlDsaClient);
        assertThat(
            ((X509Certificate) mlDsaClient.getSession().getPeerCertificates()[0]).getSerialNumber(),
            is(renewedMlDsa.certificate().getSerialNumber())
        );
        final SSLEngine classicalClient = sunJsseClient(ecCa);
        handshake(handler.createSSLEngine(), classicalClient);
        assertThat(
            ((X509Certificate) classicalClient.getSession().getPeerCertificates()[0]).getSerialNumber(),
            is(renewedEc.certificate().getSerialNumber())
        );
    }

    private static Settings schemes(final String key) {
        return Settings.builder().putList(key, SCHEMES).build();
    }

    private KeyStoreConfiguration pemKeyStore(final Issued node, final Issued ca) throws Exception {
        final Path certificate = folder.newFile().toPath();
        final Path key = folder.newFile().toPath();
        MlDsaCertificates.writeCertificatesPem(certificate, node.certificate(), ca.certificate());
        MlDsaCertificates.writePrivateKeyPem(key, node.privateKey());
        return new KeyStoreConfiguration.PemKeyStoreConfiguration(certificate, key, StorePassword.NONE);
    }

    private KeyStoreConfiguration dualKeyStore() throws Exception {
        final Path path = folder.newFile().toPath();
        MlDsaCertificates.writeKeyStore(path, PASSWORD, "ec", ecNode, ecCa, "mldsa", mlDsaNode, mlDsaCa);
        return new KeyStoreConfiguration.JdkKeyStoreConfiguration(
            path,
            "PKCS12",
            null,
            StorePassword.of(PASSWORD),
            StorePassword.of(PASSWORD)
        );
    }

    private SslContextHandler handler(
        final CertType certType,
        final Settings settings,
        final KeyStoreConfiguration keyStore,
        final boolean client
    ) {
        final CertType parametersCertType = certType == CertType.TRANSPORT_CLIENT ? CertType.TRANSPORT : certType;
        final SslParameters sslParameters = SslParameters.loader(parametersCertType, settings, () -> false).load();
        final var configuration = new SslConfiguration(
            sslParameters,
            new TrustStoreConfiguration.PemTrustStoreConfiguration(trustedCas),
            keyStore,
            () -> false
        );
        return new SslContextHandler(configuration, client);
    }

    /** A client on the relocated BouncyCastle JSSE provider that offers only the given signature schemes and groups. */
    private static SSLEngine bouncyCastleClient(final List<String> schemes, final List<String> groups, final Issued trustedCa)
        throws Exception {
        final BouncyCastleJsse jsse = BouncyCastleJsse.get();
        final SSLContext context = SSLContext.getInstance("TLS", jsse.jsseProvider());
        context.init(null, jsse.trustManagerFactory(MlDsaCertificates.trustStore(trustedCa.certificate())).getTrustManagers(), null);
        final SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        final SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(new String[] { "TLSv1.3" });
        parameters.setSignatureSchemes(schemes.toArray(new String[0]));
        if (groups != null) {
            parameters.setNamedGroups(groups.toArray(new String[0]));
        }
        engine.setSSLParameters(parameters);
        return engine;
    }

    /** A SunJSSE client with its default signature schemes, which do not include ML-DSA. */
    private static SSLEngine sunJsseClient(final Issued trustedCa) throws Exception {
        final TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(MlDsaCertificates.trustStore(trustedCa.certificate()));
        final SSLContext context = SSLContext.getInstance("TLS", "SunJSSE");
        context.init(null, trust.getTrustManagers(), null);
        final SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        return engine;
    }

    private static String peerKey(final SSLEngine client) throws Exception {
        return ((X509Certificate) client.getSession().getPeerCertificates()[0]).getPublicKey().getAlgorithm();
    }
}
