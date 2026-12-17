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

import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.security.ssl.config.Certificate;
import org.opensearch.security.ssl.config.NamedGroupsConfiguration;
import org.opensearch.security.ssl.config.SignatureSchemesConfiguration;
import org.opensearch.security.ssl.config.SslParameters;
import org.opensearch.transport.NettyAllocator;

import io.netty.handler.ssl.JdkSslContext;
import io.netty.handler.ssl.SslContext;

import static java.util.function.Predicate.not;

public class SslContextHandler {

    private final static Logger LOGGER = LogManager.getLogger(SslContextHandler.class);

    private SslContext sslContext;

    // The factories the current context was built from; read by the transport SPI from other threads.
    private volatile KeyManagerFactory keyManagerFactory;

    private volatile TrustManagerFactory trustManagerFactory;

    private final SslConfiguration sslConfiguration;

    // Readers retain an immutable snapshot while a reload publishes its replacement.
    private volatile List<Certificate> loadedCertificates;

    // The layer's enabled_groups as checked against its own SSL context; empty keeps the provider default.
    private final List<String> namedGroups;

    // The layer's enabled_signature_schemes as checked against its own SSL context; empty keeps the provider default.
    private final List<String> signatureSchemes;

    public SslContextHandler(final SslConfiguration sslConfiguration) {
        this(sslConfiguration, false);
    }

    public SslContextHandler(final SslConfiguration sslConfiguration, final boolean client) {
        this.sslConfiguration = sslConfiguration;
        setContext(client ? sslConfiguration.buildClientSslContext(true) : sslConfiguration.buildServerSslContext(true));
        this.loadedCertificates = List.copyOf(sslConfiguration.certificates());
        this.namedGroups = resolveNamedGroups();
        this.signatureSchemes = resolveSignatureSchemes();
    }

    private List<String> resolveSignatureSchemes() {
        final SslParameters sslParameters = sslConfiguration.sslParameters();
        final SignatureSchemesConfiguration configuration = sslParameters.signatureSchemes();
        if (!configuration.isSet()) {
            return List.of();
        }
        if (!(sslContext instanceof JdkSslContext)) {
            throw new OpenSearchSecurityException(
                configuration.settingKey() + " requires the JDK SSL provider, but the layer uses " + sslContext.getClass().getName()
            );
        }
        return configuration.resolve(
            ((JdkSslContext) sslContext).context(),
            sslParameters.allowedProtocols(),
            sslParameters.allowedCiphers()
        );
    }

    private List<String> resolveNamedGroups() {
        final SslParameters sslParameters = sslConfiguration.sslParameters();
        final NamedGroupsConfiguration configuration = sslParameters.namedGroups();
        if (!configuration.isSet()) {
            return List.of();
        }
        if (!(sslContext instanceof JdkSslContext)) {
            throw new OpenSearchSecurityException(
                configuration.settingKey() + " requires the JDK SSL provider, but the layer uses " + sslContext.getClass().getName()
            );
        }
        // Probe the context the layer's engines come from, so the answer is for its provider, protocols and cipher suites.
        return configuration.resolve(
            ((JdkSslContext) sslContext).context(),
            sslParameters.allowedProtocols(),
            sslParameters.allowedCiphers()
        );
    }

    /**
     * The TLS named groups set on the layer's engines, or an empty list when {@code enabled_groups} is not set and the
     * engines keep the provider default.
     */
    public List<String> namedGroups() {
        return namedGroups;
    }

    /** The named groups the layer's engines offer: {@link #namedGroups()}, or the provider default of the layer's context. */
    public List<String> effectiveNamedGroups() {
        if (!namedGroups.isEmpty()) {
            return namedGroups;
        }
        final String[] providerDefault = createSSLEngine().getSSLParameters().getNamedGroups();
        return providerDefault == null ? List.of() : List.of(providerDefault);
    }

    /**
     * The TLS signature schemes set on the layer's engines, or an empty list when {@code enabled_signature_schemes} is not
     * set and the engines keep the provider default.
     */
    public List<String> signatureSchemes() {
        return signatureSchemes;
    }

    /** The signature schemes the layer's engines offer: {@link #signatureSchemes()}, or the provider default if it reports one. */
    public List<String> effectiveSignatureSchemes() {
        if (!signatureSchemes.isEmpty()) {
            return signatureSchemes;
        }
        final String[] providerDefault = createSSLEngine().getSSLParameters().getSignatureSchemes();
        return providerDefault == null ? List.of() : List.of(providerDefault);
    }

    /** The name of the JSSE provider the layer's engines come from, for example SunJSSE or BCJSSE. */
    public String jsseProviderName() {
        return sslContext instanceof JdkSslContext ? ((JdkSslContext) sslContext).context().getProvider().getName() : "n/a";
    }

    /**
     * The name and description of the JSSE provider, which tell the plugin's relocated BouncyCastle JSSE provider apart from
     * the BouncyCastle FIPS JSSE provider of FIPS mode: both are named BCJSSE.
     */
    public String jsseProviderDescription() {
        if (!(sslContext instanceof JdkSslContext)) {
            return "n/a";
        }
        final var provider = ((JdkSslContext) sslContext).context().getProvider();
        return provider.getName() + " (" + provider.getInfo() + ", " + provider.getClass().getName() + ")";
    }

    public SSLEngine createSSLEngine() {
        return applyTlsParameters(sslContext.newEngine(NettyAllocator.getAllocator()));
    }

    /**
     * Creates a SSL engine for usage as a client. In this case, we can optionally perform hostname verification.
     */
    public SSLEngine createClientSSLEngine(final String hostname, final int port) {
        return createClientSSLEngine(hostname, port, null);
    }

    /**
     * Creates a SSL engine for usage as a client with a specified Server Name Indication (SNI).
     */
    public SSLEngine createClientSSLEngine(final String hostname, final int port, final String serverName) {
        SSLEngine sslEngine = sslContext.newEngine(NettyAllocator.getAllocator(), hostname, port);
        if (hostname != null || serverName != null) {
            SSLParameters sslParams = new SSLParameters();
            if (hostname != null) {
                sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            }
            if (serverName != null) {
                sslParams.setServerNames(List.of(new SNIHostName(serverName)));
            }
            sslEngine.setSSLParameters(sslParams);
        }
        return applyTlsParameters(sslEngine);
    }

    /**
     * Sets the layer's {@code enabled_groups} and {@code enabled_signature_schemes} on the engine. It reads the engine's
     * parameters and writes them back with the groups and schemes, so the protocols, cipher suites and ALPN settings
     * already on the engine stay as they are. Without either setting the engine is left unchanged.
     */
    private SSLEngine applyTlsParameters(final SSLEngine engine) {
        return TlsParametersSSLContext.apply(engine, namedGroups, signatureSchemes);
    }

    public SslConfiguration sslConfiguration() {
        return sslConfiguration;
    }

    /**
     * Attempt to fetch the underlying io.netty.handler.ssl.SslContext as a javax SSLContext.
     * As JDK is the only supported provider we expect sslContext is always of type JdkSslContext,
     * allowing us to extract the javax.net.ssl.SSLContext delegate. Providing a javax SSLContext is
     * desirable for dependencies which want to access security settings without taking on netty as a dependency.
     * @return null if context cannot be fetched as JdkSslContext.
     */
    public SSLContext tryFetchSSLContext() {
        if (sslContext instanceof JdkSslContext) {
            final SSLContext context = ((JdkSslContext) sslContext).context();
            // Consumers such as auxiliary transports create their engines from this context, so it applies the groups and schemes.
            return namedGroups.isEmpty() && signatureSchemes.isEmpty()
                ? context
                : new TlsParametersSSLContext(context, namedGroups, signatureSchemes);
        }
        return null;
    }

    // public for testing
    public SslContext sslContext() {
        return sslContext;
    }

    /**
     * The key manager factory the current context was built from. After a reload it holds the new key material, and it
     * needs no access to the key files, which may be gone by then.
     */
    public KeyManagerFactory keyManagerFactory() {
        return keyManagerFactory;
    }

    /** The trust manager factory the current context was built from. */
    public TrustManagerFactory trustManagerFactory() {
        return trustManagerFactory;
    }

    private void setContext(final SslConfiguration.BuiltContext built) {
        this.keyManagerFactory = built.keyManagerFactory();
        this.trustManagerFactory = built.trustManagerFactory();
        this.sslContext = built.sslContext();
    }

    public Stream<Certificate> certificates() {
        final var certificates = loadedCertificates;
        return Stream.concat(authorityCertificates(certificates), keyMaterialCertificates(certificates))
            .sorted((c1, c2) -> Boolean.compare(c1.hasPrivateKey(), c2.hasPrivateKey()));
    }

    public Stream<Certificate> authorityCertificates() {
        return authorityCertificates(loadedCertificates);
    }

    Stream<Certificate> authorityCertificates(final List<Certificate> certificates) {
        return certificates.stream().filter(not(Certificate::hasPrivateKey));
    }

    public Stream<Certificate> keyMaterialCertificates() {
        return keyMaterialCertificates(loadedCertificates);
    }

    Stream<Certificate> keyMaterialCertificates(final List<Certificate> certificates) {
        return certificates.stream().filter(Certificate::hasPrivateKey);
    }

    boolean reloadSslContext() throws CertificateException {
        final var previousCertificates = loadedCertificates;
        final var newCertificates = List.copyOf(sslConfiguration.certificates());

        boolean hasChanges = false;

        final var loadedAuthorityCertificates = authorityCertificates(previousCertificates).collect(Collectors.toList());
        final var loadedKeyMaterialCertificates = keyMaterialCertificates(previousCertificates).collect(Collectors.toList());
        final var newAuthorityCertificates = authorityCertificates(newCertificates).collect(Collectors.toList());
        final var newKeyMaterialCertificates = keyMaterialCertificates(newCertificates).collect(Collectors.toList());

        if (notSameCertificates(loadedAuthorityCertificates, newAuthorityCertificates)) {
            LOGGER.debug("Certification authority has changed");
            hasChanges = true;
            sslConfiguration.trustStoreFactory();
        }

        if (notSameCertificates(loadedKeyMaterialCertificates, newKeyMaterialCertificates)) {
            LOGGER.debug("Key material and access certificate has changed");
            hasChanges = true;
            validateNewKeyMaterialCertificates(
                loadedKeyMaterialCertificates,
                newKeyMaterialCertificates,
                sslConfiguration.sslParameters().shouldValidateNewCertDNs()
            );
        }
        if (hasChanges) {
            invalidateSessions();
            if (sslContext.isClient()) {
                setContext(sslConfiguration.buildClientSslContext(false));
            } else {
                setContext(sslConfiguration.buildServerSslContext(false));
            }
            loadedCertificates = newCertificates;
        }
        return hasChanges;
    }

    private boolean notSameCertificates(final List<Certificate> loadedCertificates, final List<Certificate> newCertificates) {
        final Set<String> currentCertSignatureSet = loadedCertificates.stream()
            .map(Certificate::x509Certificate)
            .map(X509Certificate::getSignature)
            .map(s -> new String(s, StandardCharsets.UTF_8))
            .collect(Collectors.toSet());
        final Set<String> newCertSignatureSet = newCertificates.stream()
            .map(Certificate::x509Certificate)
            .map(X509Certificate::getSignature)
            .map(s -> new String(s, StandardCharsets.UTF_8))
            .collect(Collectors.toSet());
        return !currentCertSignatureSet.equals(newCertSignatureSet);
    }

    private void validateDates(final List<Certificate> newCertificates) throws CertificateException {
        for (final var certificate : newCertificates) {
            certificate.x509Certificate().checkValidity();
        }
    }

    private void validateSubjectDns(final List<Certificate> loadedCertificates, final List<Certificate> newCertificates)
        throws CertificateException {
        final List<String> currentSubjectDNs = loadedCertificates.stream().map(Certificate::subject).sorted().collect(Collectors.toList());
        final List<String> newSubjectDNs = newCertificates.stream().map(Certificate::subject).sorted().collect(Collectors.toList());
        if (!currentSubjectDNs.equals(newSubjectDNs)) {
            throw new CertificateException(
                "New certificates do not have valid Subject DNs. Current Subject DNs "
                    + currentSubjectDNs
                    + " new Subject DNs "
                    + newSubjectDNs
            );
        }
    }

    private void validateIssuerDns(final List<Certificate> loadedCertificates, final List<Certificate> newCertificates)
        throws CertificateException {
        final List<String> currentIssuerDNs = loadedCertificates.stream().map(Certificate::issuer).sorted().collect(Collectors.toList());
        final List<String> newIssuerDNs = newCertificates.stream().map(Certificate::issuer).sorted().collect(Collectors.toList());
        if (!currentIssuerDNs.equals(newIssuerDNs)) {
            throw new CertificateException(
                "New certificates do not have valid Issuer DNs. Current Issuer DNs: "
                    + currentIssuerDNs
                    + " new Issuer DNs: "
                    + newIssuerDNs
            );
        }
    }

    private void validateSans(final List<Certificate> loadedCertificates, final List<Certificate> newCertificates)
        throws CertificateException {
        final List<String> currentSans = loadedCertificates.stream()
            .map(Certificate::subjectAlternativeNames)
            .sorted()
            .collect(Collectors.toList());
        final List<String> newSans = newCertificates.stream()
            .map(Certificate::subjectAlternativeNames)
            .sorted()
            .collect(Collectors.toList());
        if (!currentSans.equals(newSans)) {
            throw new CertificateException(
                "New certificates do not have valid SANs. Current SANs: " + currentSans + " new SANs: " + newSans
            );
        }
    }

    private void validateNewKeyMaterialCertificates(
        final List<Certificate> loadedCertificates,
        final List<Certificate> newCertificates,
        boolean shouldValidateNewCertDNs
    ) throws CertificateException {
        validateDates(newCertificates);
        if (shouldValidateNewCertDNs) {
            validateSubjectDns(loadedCertificates, newCertificates);
            validateIssuerDns(loadedCertificates, newCertificates);
            validateSans(loadedCertificates, newCertificates);
        }
    }

    private void invalidateSessions() {
        final var sessionContext = sslContext.sessionContext();
        if (sessionContext != null) {
            for (final var sessionId : Collections.list(sessionContext.getIds())) {
                final var session = sessionContext.getSession(sessionId);
                if (session != null) {
                    session.invalidate();
                }
            }
        }
    }

}
