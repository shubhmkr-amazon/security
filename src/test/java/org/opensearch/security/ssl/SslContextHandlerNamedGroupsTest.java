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

import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.time.temporal.ChronoUnit;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

import org.junit.Before;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;
import org.opensearch.security.ssl.config.CertType;
import org.opensearch.security.ssl.config.HybridGroups;
import org.opensearch.security.ssl.config.KeyStoreConfiguration;
import org.opensearch.security.ssl.config.SslParameters;
import org.opensearch.security.ssl.config.StorePassword;
import org.opensearch.security.ssl.config.TrustStoreConfiguration;

import io.netty.buffer.UnpooledByteBufAllocator;
import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.JdkSslContext;
import io.netty.handler.ssl.SupportedCipherSuiteFilter;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.opensearch.security.ssl.CertificatesUtils.privateKeyToPemObject;
import static org.opensearch.security.ssl.CertificatesUtils.writePemContent;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_CIPHERS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SSL_AUX_PREFIX;
import static org.junit.Assert.assertThrows;

public class SslContextHandlerNamedGroupsTest {

    // The protocols SecureNetty4GrpcServerTransport sets on its engines.
    private static final String[] GRPC_SSL_PROTOCOLS = { "TLSv1.3", "TLSv1.2", "TLSv1.1" };

    @ClassRule
    public static CertificatesRule certificatesRule = new CertificatesRule();

    private Path caCertificatePath;
    private Path accessCertificatePath;
    private Path accessCertificatePrivateKeyPath;

    @Before
    public void setUp() throws Exception {
        caCertificatePath = certificatesRule.configRootFolder().resolve("ca_certificate.pem");
        accessCertificatePath = certificatesRule.configRootFolder().resolve("access_certificate.pem");
        accessCertificatePrivateKeyPath = certificatesRule.configRootFolder().resolve("access_certificate_pk.pem");
        writePemContent(caCertificatePath, certificatesRule.caCertificateHolder());
        writePemContent(accessCertificatePath, certificatesRule.accessCertificateHolder());
        writePemContent(
            accessCertificatePrivateKeyPath,
            privateKeyToPemObject(certificatesRule.accessCertificatePrivateKey(), certificatesRule.privateKeyPassword())
        );
    }

    @Test
    public void enginesKeepTheProviderDefaultWithoutEnabledGroups() throws Exception {
        final var handler = sslContextHandler(CertType.HTTP, Settings.EMPTY, false);
        final String[] providerDefault = SSLContext.getDefault().createSSLEngine().getSSLParameters().getNamedGroups();
        assertThat(handler.createSSLEngine().getSSLParameters().getNamedGroups(), is(providerDefault));
        assertThat(handler.tryFetchSSLContext(), is(((JdkSslContext) handler.sslContext()).context()));
    }

    @Test
    public void serverEnginesGetTheGroupsAndKeepProtocolsCiphersAndAlpn() throws Exception {
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "secp384r1", "x25519").build();
        final var handler = sslContextHandler(CertType.HTTP, settings, false);
        final SSLParameters parameters = handler.createSSLEngine().getSSLParameters();
        assertThat(List.of(parameters.getNamedGroups()), is(List.of("secp384r1", "x25519")));
        assertThat(List.of(parameters.getProtocols()), is(handler.sslConfiguration().sslParameters().allowedProtocols()));
        assertThat(List.of(parameters.getCipherSuites()), is(handler.sslConfiguration().sslParameters().allowedCiphers()));

        // Netty selects the server's ALPN protocol in a callback, so check it with a handshake.
        final SSLEngine server = handler.createSSLEngine();
        final SSLEngine client = clientEngine("secp384r1");
        final SSLParameters clientParameters = client.getSSLParameters();
        clientParameters.setApplicationProtocols(new String[] { "h2", "http/1.1" });
        client.setSSLParameters(clientParameters);
        handshake(server, client);
        assertThat(server.getApplicationProtocol(), is("h2"));
    }

    @Test
    public void clientEnginesGetTheGroupsAndKeepHostnameVerificationAndSni() {
        final var settings = Settings.builder().putList(SECURITY_SSL_TRANSPORT_ENABLED_GROUPS, "secp256r1").build();
        final var handler = sslContextHandler(CertType.TRANSPORT_CLIENT, settings, true);
        final SSLParameters parameters = handler.createClientSSLEngine("localhost", 9300, "node-1").getSSLParameters();
        assertThat(List.of(parameters.getNamedGroups()), is(List.of("secp256r1")));
        assertThat(parameters.getEndpointIdentificationAlgorithm(), is("HTTPS"));
        assertThat(parameters.getServerNames().size(), is(1));
    }

    @Test
    public void contextHandedToConsumersAppliesTheGroups() {
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519").build();
        final SSLContext context = sslContextHandler(CertType.HTTP, settings, false).tryFetchSSLContext();
        assertThat(List.of(context.createSSLEngine().getSSLParameters().getNamedGroups()), is(List.of("x25519")));
        assertThat(List.of(context.createSSLEngine("localhost", 9200).getSSLParameters().getNamedGroups()), is(List.of("x25519")));
        assertThat(List.of(context.getDefaultSSLParameters().getNamedGroups()), is(List.of("x25519")));
        // Sockets from the delegate's factories would not get the groups.
        final var e = assertThrows(UnsupportedOperationException.class, context::getSocketFactory);
        assertThat(e.getMessage(), containsString("applies the TLS named groups [x25519]"));
        assertThrows(UnsupportedOperationException.class, context::getServerSocketFactory);
    }

    @Test
    public void groupsSurviveAConsumerThatWrapsTheContextLikeGrpc() {
        // As SecureNetty4GrpcServerTransport does: it wraps the context in a Netty JdkSslContext, which configures engines
        // read-modify-write, with the layer's cipher suites but with protocols of its own instead of enabled_protocols.
        final CertType grpc = new CertType(SSL_AUX_PREFIX + "secure-transport-grpc.");
        final var settings = Settings.builder()
            .putList(grpc.sslSettingPrefix() + ENABLED_GROUPS, "secp384r1")
            .putList(grpc.sslSettingPrefix() + ENABLED_PROTOCOLS, "TLSv1.3")
            .build();
        final var handler = sslContextHandler(grpc, settings, false);
        final var consumerContext = new JdkSslContext(
            handler.tryFetchSSLContext(),
            false,
            handler.sslConfiguration().sslParameters().allowedCiphers(),
            SupportedCipherSuiteFilter.INSTANCE,
            new ApplicationProtocolConfig(
                ApplicationProtocolConfig.Protocol.ALPN,
                ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                "h2"
            ),
            ClientAuth.REQUIRE,
            GRPC_SSL_PROTOCOLS,
            false
        );
        final SSLEngine engine = consumerContext.newEngine(UnpooledByteBufAllocator.DEFAULT);
        assertThat(List.of(engine.getSSLParameters().getNamedGroups()), is(List.of("secp384r1")));
        // The layer's enabled_protocols do not reach the engine: this is why auxiliary layers need a classical group.
        assertThat(List.of(engine.getEnabledProtocols()), hasItem("TLSv1.2"));
    }

    @Test
    public void postQuantumOnlyAuxiliaryLayerFailsStartup() {
        HybridGroups.assumeSupported();
        final CertType grpc = new CertType(SSL_AUX_PREFIX + "secure-transport-grpc.");
        final var settings = Settings.builder()
            .putList(grpc.sslSettingPrefix() + ENABLED_GROUPS, "X25519MLKEM768")
            .putList(grpc.sslSettingPrefix() + ENABLED_PROTOCOLS, "TLSv1.3")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> sslContextHandler(grpc, settings, false));
        assertThat(e.getMessage(), containsString("which auxiliary transports do not support yet"));
    }

    @Test
    public void groupsAreCheckedAgainstTheLayerOwnContext() {
        // The layer allows only an ECDHE cipher suite, so its engines cannot use a finite-field group.
        final var settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "ffdhe2048", "x25519")
            .putList(SECURITY_SSL_HTTP_ENABLED_CIPHERS, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
            .build();
        final var handler = sslContextHandler(CertType.HTTP, settings, false);
        assertThat(handler.namedGroups(), is(List.of("x25519")));
        assertThat(List.of(handler.createSSLEngine().getSSLParameters().getNamedGroups()), is(List.of("x25519")));
    }

    @Test
    public void groupsSurviveAReload() throws Exception {
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "secp521r1", "x25519").build();
        final var handler = sslContextHandler(CertType.HTTP, settings, false);
        final var contextBefore = handler.sslContext();

        final var keyPair = certificatesRule.generateKeyPair();
        final var newCaCertificate = certificatesRule.generateCaCertificate(keyPair);
        final var currentAccessCertificate = certificatesRule.x509AccessCertificate();
        final var newAccessCertificate = certificatesRule.generateAccessCertificate(
            keyPair,
            currentAccessCertificate.getNotBefore().toInstant(),
            currentAccessCertificate.getNotAfter().toInstant().plus(10, ChronoUnit.MINUTES)
        );
        writePemContent(caCertificatePath, newCaCertificate);
        writePemContent(accessCertificatePath, newAccessCertificate.v2());
        writePemContent(
            accessCertificatePrivateKeyPath,
            privateKeyToPemObject(newAccessCertificate.v1(), certificatesRule.privateKeyPassword())
        );

        assertThat(handler.reloadSslContext(), is(true));
        assertThat(handler.sslContext(), is(not(contextBefore)));
        assertThat(List.of(handler.createSSLEngine().getSSLParameters().getNamedGroups()), is(List.of("secp521r1", "x25519")));
    }

    @Test
    public void hybridClientConnectsToAHybridServer() throws Exception {
        HybridGroups.assumeSupported();
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "x25519").build();
        final var handler = sslContextHandler(CertType.HTTP, settings, false);
        handshake(handler.createSSLEngine(), clientEngine("X25519MLKEM768"));
        handshake(handler.createSSLEngine(), clientEngine("x25519"));
    }

    @Test
    public void postQuantumOnlyServerRejectsAClassicalClient() throws Exception {
        HybridGroups.assumeSupported();
        final var settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768")
            .putList(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS, "TLSv1.3")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        final var handler = sslContextHandler(CertType.HTTP, settings, false);
        handshake(handler.createSSLEngine(), clientEngine("X25519MLKEM768"));
        assertThrows(SSLException.class, () -> handshake(handler.createSSLEngine(), clientEngine("x25519")));
    }

    private SslContextHandler sslContextHandler(final CertType certType, final Settings settings, final boolean client) {
        final CertType parametersCertType = certType == CertType.TRANSPORT_CLIENT ? CertType.TRANSPORT : certType;
        final SslParameters sslParameters = SslParameters.loader(parametersCertType, settings).load();
        final var trustStoreConfiguration = new TrustStoreConfiguration.PemTrustStoreConfiguration(caCertificatePath);
        final var keyStoreConfiguration = new KeyStoreConfiguration.PemKeyStoreConfiguration(
            accessCertificatePath,
            accessCertificatePrivateKeyPath,
            StorePassword.of(certificatesRule.privateKeyPassword().toCharArray())
        );
        return new SslContextHandler(new SslConfiguration(sslParameters, trustStoreConfiguration, keyStoreConfiguration), client);
    }

    private SSLEngine clientEngine(final String... namedGroups) throws Exception {
        // The test access certificate is not issued for server authentication, and this test is about key exchange only.
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, InsecureTrustManagerFactory.INSTANCE.getTrustManagers(), null);
        final SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        final SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(new String[] { "TLSv1.3" });
        parameters.setNamedGroups(namedGroups);
        engine.setSSLParameters(parameters);
        return engine;
    }

    /** Runs a TLS handshake between two engines in memory; throws the SSLException of a failed handshake. */
    private static void handshake(final SSLEngine server, final SSLEngine client) throws SSLException {
        final int packetSize = Math.max(server.getSession().getPacketBufferSize(), client.getSession().getPacketBufferSize());
        final int appSize = Math.max(server.getSession().getApplicationBufferSize(), client.getSession().getApplicationBufferSize());
        final ByteBuffer empty = ByteBuffer.allocate(0);
        final ByteBuffer clientToServer = ByteBuffer.allocate(packetSize);
        final ByteBuffer serverToClient = ByteBuffer.allocate(packetSize);
        final ByteBuffer clientApp = ByteBuffer.allocate(appSize);
        final ByteBuffer serverApp = ByteBuffer.allocate(appSize);
        client.beginHandshake();
        server.beginHandshake();
        for (int i = 0; i < 100; i++) {
            if (isDone(client) && isDone(server)) {
                return;
            }
            step(client, empty, clientToServer, serverToClient, clientApp);
            step(server, empty, serverToClient, clientToServer, serverApp);
        }
        throw new AssertionError("The handshake did not finish");
    }

    private static boolean isDone(final SSLEngine engine) {
        final HandshakeStatus status = engine.getHandshakeStatus();
        return status == HandshakeStatus.NOT_HANDSHAKING || status == HandshakeStatus.FINISHED;
    }

    private static void step(
        final SSLEngine engine,
        final ByteBuffer empty,
        final ByteBuffer out,
        final ByteBuffer in,
        final ByteBuffer app
    ) throws SSLException {
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
        engine.wrap(empty, out);
        in.flip();
        try {
            engine.unwrap(in, app);
        } finally {
            in.compact();
        }
        while ((task = engine.getDelegatedTask()) != null) {
            task.run();
        }
    }
}
