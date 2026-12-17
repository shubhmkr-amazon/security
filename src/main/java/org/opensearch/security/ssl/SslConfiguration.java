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
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import javax.security.auth.x500.X500Principal;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchException;
import org.opensearch.secure_sm.AccessController;
import org.opensearch.security.ssl.config.BouncyCastleJsse;
import org.opensearch.security.ssl.config.Certificate;
import org.opensearch.security.ssl.config.KeyStoreConfiguration;
import org.opensearch.security.ssl.config.SignatureSchemesConfiguration;
import org.opensearch.security.ssl.config.SslParameters;
import org.opensearch.security.ssl.config.TrustStoreConfiguration;

import io.netty.handler.ssl.ApplicationProtocolConfig;
import io.netty.handler.ssl.ApplicationProtocolNames;
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SupportedCipherSuiteFilter;

import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_SIGNATURE_SCHEMES;

public class SslConfiguration {

    private final static Logger LOGGER = LogManager.getLogger(SslConfiguration.class);

    private final SslParameters sslParameters;

    private final TrustStoreConfiguration trustStoreConfiguration;

    private final KeyStoreConfiguration keyStoreConfiguration;

    private final BooleanSupplier fipsMode;

    public SslConfiguration(
        final SslParameters sslParameters,
        final TrustStoreConfiguration trustStoreConfiguration,
        final KeyStoreConfiguration keyStoreConfiguration
    ) {
        this(sslParameters, trustStoreConfiguration, keyStoreConfiguration, BouncyCastleJsse.FIPS_MODE);
    }

    /** A configuration that takes FIPS mode from {@code fipsMode} instead of the environment; for tests. */
    public SslConfiguration(
        final SslParameters sslParameters,
        final TrustStoreConfiguration trustStoreConfiguration,
        final KeyStoreConfiguration keyStoreConfiguration,
        final BooleanSupplier fipsMode
    ) {
        this.fipsMode = fipsMode;
        this.sslParameters = sslParameters;
        this.trustStoreConfiguration = trustStoreConfiguration;
        this.keyStoreConfiguration = keyStoreConfiguration;
    }

    public List<Path> dependentFiles() {
        return Stream.concat(keyStoreConfiguration.files().stream(), trustStoreConfiguration.files().stream()).collect(Collectors.toList());
    }

    public List<Certificate> certificates() {
        return Stream.concat(trustStoreConfiguration.loadCertificates().stream(), keyStoreConfiguration.loadCertificates().stream())
            .collect(Collectors.toList());
    }

    public KeyManagerFactory keyStoreFactory() {
        return keyStoreConfiguration.createKeyManagerFactory(sslParameters.shouldValidateNewCertDNs());
    }

    public TrustManagerFactory trustStoreFactory() {
        return trustStoreConfiguration.createTrustManagerFactory(
            sslParameters.shouldValidateNewCertDNs(),
            keyStoreConfiguration.getIssuerDns()
        );
    }

    public SslParameters sslParameters() {
        return sslParameters;
    }

    /**
     * A built context with the key and trust manager factories it was built from, so that the transport SPI can hand out
     * the key material of the current context without reading the files again.
     */
    record BuiltContext(SslContext sslContext, KeyManagerFactory keyManagerFactory, TrustManagerFactory trustManagerFactory) {
    }

    BuiltContext buildServerSslContext(final boolean validateCertificates) {
        try {
            return AccessController.doPrivilegedChecked(() -> {
                final Optional<BouncyCastleJsse> bouncyCastleJsse = bouncyCastleJsse();
                KeyManagerFactory kmFactory = createKeyManagerFactory(validateCertificates, bouncyCastleJsse);
                Set<X500Principal> issuerDns = keyStoreConfiguration.getIssuerDns();
                TrustManagerFactory tmFactory = createTrustManagerFactory(validateCertificates, issuerDns, bouncyCastleJsse);
                final SslContextBuilder builder = SslContextBuilder.forServer(kmFactory)
                    .sslProvider(sslParameters.provider())
                    .clientAuth(sslParameters.clientAuth())
                    .protocols(sslParameters.allowedProtocols().toArray(new String[0]))
                    .ciphers(sslParameters.allowedCiphers(), SupportedCipherSuiteFilter.INSTANCE)
                    .sessionCacheSize(0)
                    .sessionTimeout(0)
                    .applicationProtocolConfig(
                        new ApplicationProtocolConfig(
                            ApplicationProtocolConfig.Protocol.ALPN,
                            // NO_ADVERTISE is currently the only mode supported by both OpenSsl and JDK providers.
                            ApplicationProtocolConfig.SelectorFailureBehavior.NO_ADVERTISE,
                            // ACCEPT is currently the only mode supported by both OpenSsl and JDK providers.
                            ApplicationProtocolConfig.SelectedListenerFailureBehavior.ACCEPT,
                            ApplicationProtocolNames.HTTP_2,
                            ApplicationProtocolNames.HTTP_1_1
                        )
                    )
                    .trustManager(tmFactory);
                keyStoreConfiguration.configure(builder);
                bouncyCastleJsse.ifPresent(jsse -> builder.sslContextProvider(jsse.jsseProvider()));
                return new BuiltContext(builder.build(), kmFactory, tmFactory);
            });
        } catch (SSLException e) {
            throw new OpenSearchException("Failed to build server SSL context", e);
        }
    }

    BuiltContext buildClientSslContext(final boolean validateCertificates) {
        try {
            return AccessController.doPrivilegedChecked(() -> {
                final Optional<BouncyCastleJsse> bouncyCastleJsse = bouncyCastleJsse();
                KeyManagerFactory kmFactory = createKeyManagerFactory(validateCertificates, bouncyCastleJsse);
                Set<X500Principal> issuerDns = keyStoreConfiguration.getIssuerDns();
                TrustManagerFactory tmFactory = createTrustManagerFactory(validateCertificates, issuerDns, bouncyCastleJsse);
                final SslContextBuilder builder = SslContextBuilder.forClient()
                    .sslProvider(sslParameters.provider())
                    .protocols(sslParameters.allowedProtocols())
                    .ciphers(sslParameters.allowedCiphers())
                    .applicationProtocolConfig(ApplicationProtocolConfig.DISABLED)
                    .sessionCacheSize(0)
                    .sessionTimeout(0)
                    .sslProvider(sslParameters.provider())
                    .keyManager(kmFactory)
                    .trustManager(tmFactory)
                    .endpointIdentificationAlgorithm(null);
                keyStoreConfiguration.configure(builder);
                bouncyCastleJsse.ifPresent(jsse -> builder.sslContextProvider(jsse.jsseProvider()));
                return new BuiltContext(builder.build(), kmFactory, tmFactory);
            });
        } catch (Exception e) {
            throw new OpenSearchException("Failed to build client SSL context", e);
        }
    }

    /**
     * Returns the BouncyCastle JSSE provider when this layer uses ML-DSA, that is when its {@code enabled_signature_schemes}
     * contain an ML-DSA scheme or its key material has an ML-DSA certificate. Otherwise the layer keeps SunJSSE, and
     * nothing about it changes. Fails startup when the layer uses ML-DSA in FIPS mode, with a PKCS#11 key store, or with an
     * ML-DSA certificate but no ML-DSA signature scheme: the BouncyCastle JSSE provider offers ML-DSA only when it is
     * configured.
     */
    Optional<BouncyCastleJsse> bouncyCastleJsse() {
        final SignatureSchemesConfiguration signatureSchemes = sslParameters.signatureSchemes();
        final List<String> mlDsaCertificates = keyStoreConfiguration.loadCertificates()
            .stream()
            .filter(Certificate::hasPrivateKey)
            .map(Certificate::x509Certificate)
            .filter(BouncyCastleJsse::isMlDsa)
            .map(certificate -> certificate.getSubjectX500Principal().getName())
            .collect(Collectors.toList());
        if (!signatureSchemes.usesMlDsa() && mlDsaCertificates.isEmpty()) {
            return Optional.empty();
        }
        final String layer = signatureSchemes.settingKey().replace(ENABLED_SIGNATURE_SCHEMES, "");
        if (!mlDsaCertificates.isEmpty() && fipsMode.getAsBoolean()) {
            throw BouncyCastleJsse.mlDsaUnavailableInFipsMode(
                "The key material of the " + layer + " layer has the ML-DSA certificates " + mlDsaCertificates
            );
        }
        if (keyStoreConfiguration instanceof KeyStoreConfiguration.Pkcs11KeyStoreConfiguration) {
            throw new OpenSearchException(
                "The "
                    + layer
                    + " layer uses ML-DSA, which needs the BouncyCastle JSSE provider, but its key store is a PKCS#11 token:"
                    + " that provider cannot sign with non-exportable token keys"
            );
        }
        if (!signatureSchemes.usesMlDsa()) {
            throw new OpenSearchException(
                "The key material of the "
                    + layer
                    + " layer has the ML-DSA certificates "
                    + mlDsaCertificates
                    + ", but "
                    + signatureSchemes.settingKey()
                    + " contains no ML-DSA signature scheme, and the BouncyCastle JSSE provider does not offer ML-DSA by"
                    + " default. Set it, for example to [\"mldsa65\", \"ecdsa_secp256r1_sha256\", \"rsa_pss_rsae_sha256\"]"
            );
        }
        return Optional.of(BouncyCastleJsse.get());
    }

    private KeyManagerFactory createKeyManagerFactory(final boolean validateCertificates, final Optional<BouncyCastleJsse> jsse) {
        return jsse.map(bc -> keyStoreConfiguration.createKeyManagerFactory(validateCertificates, bc))
            .orElseGet(() -> keyStoreConfiguration.createKeyManagerFactory(validateCertificates));
    }

    private TrustManagerFactory createTrustManagerFactory(
        final boolean validateCertificates,
        final Set<X500Principal> issuerDns,
        final Optional<BouncyCastleJsse> jsse
    ) {
        return jsse.map(bc -> trustStoreConfiguration.createTrustManagerFactory(validateCertificates, issuerDns, bc))
            .orElseGet(() -> trustStoreConfiguration.createTrustManagerFactory(validateCertificates, issuerDns));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SslConfiguration that = (SslConfiguration) o;
        return Objects.equals(sslParameters, that.sslParameters)
            && Objects.equals(trustStoreConfiguration, that.trustStoreConfiguration)
            && Objects.equals(keyStoreConfiguration, that.keyStoreConfiguration);
    }

    @Override
    public int hashCode() {
        return Objects.hash(sslParameters, trustStoreConfiguration, keyStoreConfiguration);
    }
}
