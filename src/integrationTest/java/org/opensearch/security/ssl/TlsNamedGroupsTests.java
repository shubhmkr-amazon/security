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

import java.net.InetSocketAddress;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.List;
import java.util.Map;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

import org.junit.AssumptionViolatedException;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.function.ThrowingRunnable;
import org.junit.rules.RuleChain;
import org.junit.rules.TestRule;
import org.junit.runner.Description;
import org.junit.runners.model.Statement;

import org.opensearch.security.ssl.config.NamedGroupsProbe;
import org.opensearch.security.ssl.config.TlsNamedGroup;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.certificate.CertificateData;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import io.netty.handler.ssl.util.InsecureTrustManagerFactory;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.junit.Assert.assertThrows;

/**
 * Checks {@code enabled_groups} on running clusters: a hybrid post-quantum list with a classical fallback, and a
 * post-quantum-only list on HTTP and transport, which rejects classical groups and TLS 1.2. The clusters need a JDK whose JSSE provider supports X25519MLKEM768.
 */
public class TlsNamedGroupsTests {

    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);

    private static final String HYBRID = "X25519MLKEM768";
    private static final String CLASSICAL = "x25519";
    private static final List<String> CLASSICAL_GROUPS = List.of("x25519", "secp256r1");
    private static final String[] TLS_1_2_DHE_CIPHER_SUITES = {
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256" };

    private static final LocalCluster hybridCluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .nodeSettings(Map.of(SECURITY_SSL_HTTP_ENABLED_GROUPS, List.of(HYBRID, CLASSICAL)))
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN)
        .build();

    // Three nodes, so the cluster has to form over transport connections restricted to X25519MLKEM768.
    private static final LocalCluster postQuantumOnlyCluster = new LocalCluster.Builder().clusterManager(ClusterManager.DEFAULT)
        .anonymousAuth(false)
        .nodeSettings(
            Map.of(
                SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK,
                false,
                SECURITY_SSL_HTTP_ENABLED_GROUPS,
                List.of(HYBRID),
                SECURITY_SSL_HTTP_ENABLED_PROTOCOLS,
                List.of("TLSv1.3"),
                SECURITY_SSL_TRANSPORT_ENABLED_GROUPS,
                List.of(HYBRID),
                SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS,
                List.of("TLSv1.3")
            )
        )
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(ADMIN)
        .build();

    @ClassRule
    public static final TestRule clusters = RuleChain.outerRule(TlsNamedGroupsTests::requireHybridGroups)
        .around(hybridCluster)
        .around(postQuantumOnlyCluster);

    @Test
    public void hybridListAcceptsHybridAndClassicalClients() throws Exception {
        handshake(hybridCluster.getHttpAddress(), HYBRID);
        handshake(hybridCluster.getHttpAddress(), CLASSICAL);
    }

    @Test
    public void postQuantumOnlyAcceptsHybridClients() throws Exception {
        handshake(postQuantumOnlyCluster.getHttpAddress(), HYBRID);
    }

    @Test
    public void postQuantumOnlyRejectsClassicalClients() {
        for (String group : CLASSICAL_GROUPS) {
            assertRejectedForKeyExchange(group, () -> handshake(postQuantumOnlyCluster.getHttpAddress(), group));
        }
    }

    @Test
    public void postQuantumOnlyRejectsTls12Clients() {
        assertRejectedForProtocol(() -> tls12DheHandshake(postQuantumOnlyCluster.getHttpAddress(), null));
    }

    /**
     * The cluster forming shows that restricting transport to X25519MLKEM768 does not break node-to-node connections.
     * It does not show the restriction itself, because the JDK default already prefers X25519MLKEM768: the transport
     * tests below do.
     */
    @Test
    public void postQuantumOnlyClusterFormsOverTransport() {
        try (TestRestClient client = postQuantumOnlyCluster.getRestClient(ADMIN)) {
            final var response = client.get("_cluster/health");
            response.assertStatusCode(200);
            assertThat(response.getIntFromJsonBody("/number_of_nodes"), is(postQuantumOnlyCluster.nodes().size()));
        }
    }

    @Test
    public void postQuantumOnlyTransportAcceptsHybridNodeClients() throws Exception {
        handshake(transportAddress(), HYBRID, nodeKeyManagers());
    }

    @Test
    public void postQuantumOnlyTransportRejectsClassicalNodeClients() throws Exception {
        // The client presents a valid node certificate, so only the key exchange group can make the handshake fail.
        final KeyManager[] keyManagers = nodeKeyManagers();
        for (String group : CLASSICAL_GROUPS) {
            assertRejectedForKeyExchange(group, () -> handshake(transportAddress(), group, keyManagers));
        }
    }

    @Test
    public void postQuantumOnlyTransportRejectsTls12NodeClients() throws Exception {
        final KeyManager[] keyManagers = nodeKeyManagers();
        assertRejectedForProtocol(() -> tls12DheHandshake(transportAddress(), keyManagers));
    }

    /**
     * Asserts that the server ended the handshake with a fatal alert because the client offers only TLS 1.2, so a layer
     * with a post-quantum-only list cannot fall back to classical (finite-field) DHE.
     */
    private static void assertRejectedForProtocol(final ThrowingRunnable handshake) {
        final SSLException e = assertThrows(SSLException.class, handshake);
        assertThat(e.getMessage(), e.getMessage(), containsString("Received fatal alert: protocol_version"));
    }

    /**
     * Asserts that the server ended the handshake with a fatal alert because it shares no named group with the client.
     * SunJSSE sends unexpected_message for "No common named group"; handshake_failure is what RFC 8446 suggests, so a
     * different server may send that. Any other failure, such as a certificate or connection error, fails the test.
     */
    private static void assertRejectedForKeyExchange(final String group, final ThrowingRunnable handshake) {
        final SSLException e = assertThrows(group, SSLException.class, handshake);
        assertThat(
            group + ": " + e.getMessage(),
            e.getMessage(),
            anyOf(containsString("Received fatal alert: unexpected_message"), containsString("Received fatal alert: handshake_failure"))
        );
    }

    private static InetSocketAddress transportAddress() {
        return postQuantumOnlyCluster.nodes().get(0).getTransportAddress();
    }

    private static KeyManager[] nodeKeyManagers() throws Exception {
        final CertificateData node = postQuantumOnlyCluster.getTestCertificates().getNodeCertificateData(0);
        final KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry("node", node.getKey(), new char[0], new Certificate[] { node.certificate() });
        final KeyManagerFactory keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagerFactory.init(keyStore, new char[0]);
        return keyManagerFactory.getKeyManagers();
    }

    private static void handshake(final InetSocketAddress address, final String namedGroup) throws Exception {
        handshake(address, namedGroup, null);
    }

    /** Runs a TLS 1.3 handshake in which the client offers only the given group. */
    private static void handshake(final InetSocketAddress address, final String namedGroup, final KeyManager[] keyManagers)
        throws Exception {
        handshake(address, "TLSv1.3", null, new String[] { namedGroup }, keyManagers);
    }

    /** Runs a TLS 1.2 handshake in which the client offers only finite-field DHE cipher suites and the default groups. */
    private static void tls12DheHandshake(final InetSocketAddress address, final KeyManager[] keyManagers) throws Exception {
        handshake(address, "TLSv1.2", TLS_1_2_DHE_CIPHER_SUITES, null, keyManagers);
    }

    /**
     * Runs a handshake in which the client offers only the given protocol and, where not null, only the given cipher
     * suites and named groups.
     */
    private static void handshake(
        final InetSocketAddress address,
        final String protocol,
        final String[] cipherSuites,
        final String[] namedGroups,
        final KeyManager[] keyManagers
    ) throws Exception {
        final SSLContext context = SSLContext.getInstance("TLS");
        context.init(keyManagers, InsecureTrustManagerFactory.INSTANCE.getTrustManagers(), null);
        try (SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket(address.getHostString(), address.getPort())) {
            socket.setSoTimeout(10_000);
            final SSLParameters parameters = socket.getSSLParameters();
            parameters.setProtocols(new String[] { protocol });
            if (cipherSuites != null) {
                parameters.setCipherSuites(cipherSuites);
            }
            if (namedGroups != null) {
                parameters.setNamedGroups(namedGroups);
            }
            socket.setSSLParameters(parameters);
            socket.startHandshake();
            assertThat(socket.getSession().getProtocol(), is(protocol));
        }
    }

    private static Statement requireHybridGroups(final Statement base, final Description description) {
        return new Statement() {
            @Override
            public void evaluate() throws Throwable {
                if (NamedGroupsProbe.usableGroups(
                    SSLContext.getDefault(),
                    List.of(TlsNamedGroup.X25519MLKEM768),
                    List.of("TLSv1.3"),
                    List.of(SSLContext.getDefault().getDefaultSSLParameters().getCipherSuites())
                ).isEmpty()) {
                    throw new AssumptionViolatedException("The JSSE provider does not support " + HYBRID);
                }
                base.evaluate();
            }
        };
    }
}
