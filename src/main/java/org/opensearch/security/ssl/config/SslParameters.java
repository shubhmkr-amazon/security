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

import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;

import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.SslProvider;

import static org.opensearch.security.ssl.util.SSLConfigConstants.ALLOWED_SSL_CIPHERS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ALLOWED_SSL_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.CLIENT_AUTH_MODE;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_CIPHERS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_SIGNATURE_SCHEMES;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENFORCE_CERT_RELOAD_DN_VERIFICATION;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK_DEFAULT;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_CLIENTAUTH_MODE_DEFAULT;

public class SslParameters {

    private final SslProvider provider;

    private final ClientAuth clientAuth;

    private final List<String> protocols;

    private final List<String> ciphers;

    private final NamedGroupsConfiguration namedGroups;

    private final SignatureSchemesConfiguration signatureSchemes;

    private final boolean validateCertDNsOnReload;

    private SslParameters(
        SslProvider provider,
        final ClientAuth clientAuth,
        List<String> protocols,
        List<String> ciphers,
        NamedGroupsConfiguration namedGroups,
        SignatureSchemesConfiguration signatureSchemes,
        boolean validateCertDNsOnReload
    ) {
        this.provider = provider;
        this.ciphers = ciphers;
        this.protocols = protocols;
        this.namedGroups = namedGroups;
        this.signatureSchemes = signatureSchemes;
        this.clientAuth = clientAuth;
        this.validateCertDNsOnReload = validateCertDNsOnReload;
    }

    public ClientAuth clientAuth() {
        return clientAuth;
    }

    public SslProvider provider() {
        return provider;
    }

    public List<String> allowedCiphers() {
        return ciphers;
    }

    public List<String> allowedProtocols() {
        return protocols;
    }

    /**
     * The layer's {@code enabled_groups}: the TLS named groups (key exchange groups) to set on its engines. They are
     * checked against the layer's own SSL context with {@link NamedGroupsConfiguration#resolve} once that is built.
     */
    public NamedGroupsConfiguration namedGroups() {
        return namedGroups;
    }

    /**
     * The layer's {@code enabled_signature_schemes}: the TLS signature schemes to set on its engines. They are checked
     * against the layer's own SSL context with {@link SignatureSchemesConfiguration#resolve} once that is built. An
     * ML-DSA scheme puts the layer on the BouncyCastle JSSE provider, see {@link BouncyCastleJsse}.
     */
    public SignatureSchemesConfiguration signatureSchemes() {
        return signatureSchemes;
    }

    public boolean shouldValidateNewCertDNs() {
        return validateCertDNsOnReload;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SslParameters that = (SslParameters) o;
        return provider == that.provider
            && Objects.equals(ciphers, that.ciphers)
            && Objects.equals(protocols, that.protocols)
            && Objects.equals(namedGroups, that.namedGroups)
            && Objects.equals(signatureSchemes, that.signatureSchemes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(provider, ciphers, protocols, namedGroups, signatureSchemes);
    }

    public static Loader loader(final CertType certType, final Settings settings) {
        return new Loader(certType, settings, BouncyCastleJsse.FIPS_MODE);
    }

    /** A loader that takes FIPS mode from {@code fipsMode} instead of the environment; for tests. */
    public static Loader loader(final CertType certType, final Settings settings, final BooleanSupplier fipsMode) {
        return new Loader(certType, settings, fipsMode);
    }

    public static final class Loader {
        private final static Logger LOGGER = LogManager.getLogger(SslParameters.class);

        private final CertType certType;
        private final Settings sslConfigSettings;
        private final boolean enforceClassicalFallback;
        private final BooleanSupplier fipsMode;

        public Loader(final CertType certType, final Settings settings) {
            this(certType, settings, BouncyCastleJsse.FIPS_MODE);
        }

        Loader(final CertType certType, final Settings settings, final BooleanSupplier fipsMode) {
            this.certType = certType;
            this.fipsMode = fipsMode;
            this.sslConfigSettings = settings.getByPrefix(certType.sslSettingPrefix());
            this.enforceClassicalFallback = settings.getAsBoolean(
                SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK,
                SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK_DEFAULT
            );
        }

        private SslProvider provider() {
            return SslProvider.JDK;
        }

        private boolean validateCertDNsOnReload(final Settings settings) {
            return settings.getAsBoolean(ENFORCE_CERT_RELOAD_DN_VERIFICATION, true);
        }

        private List<String> protocols(final Settings settings) {
            final var allowedProtocols = settings.getAsList(ENABLED_PROTOCOLS, List.of(ALLOWED_SSL_PROTOCOLS));
            return jdkProtocols(allowedProtocols);
        }

        private List<String> jdkProtocols(final List<String> allowedSslProtocols) {
            try {
                final var supportedProtocols = SSLContext.getDefault().getDefaultSSLParameters().getProtocols();
                LOGGER.debug("JVM supports the following {} protocols {}", supportedProtocols.length, supportedProtocols);
                return Stream.of(supportedProtocols).filter(allowedSslProtocols::contains).collect(Collectors.toList());
            } catch (final NoSuchAlgorithmException e) {
                throw new OpenSearchException("Unable to determine supported protocols", e);
            }
        }

        private List<String> ciphers(final Settings settings) {
            final var allowed = settings.getAsList(ENABLED_CIPHERS, List.of(ALLOWED_SSL_CIPHERS));
            final Stream<String> allowedCiphers;
            try {
                final var supportedCiphers = SSLContext.getDefault().getDefaultSSLParameters().getCipherSuites();
                LOGGER.debug("JVM supports the following {} ciphers {}", supportedCiphers.length, supportedCiphers);
                final var supported = Set.of(supportedCiphers);
                // Preserve the configured preference order, including the default ECDHE-GCM preference.
                allowedCiphers = allowed.stream().filter(supported::contains).distinct();
            } catch (final NoSuchAlgorithmException e) {
                throw new OpenSearchException("Unable to determine ciphers protocols", e);
            }
            return allowedCiphers.collect(Collectors.toList());
        }

        public SslParameters load() {
            ClientAuth clientAuth;
            if (certType == CertType.TRANSPORT || certType == CertType.TRANSPORT_CLIENT) {
                clientAuth = SECURITY_SSL_TRANSPORT_CLIENTAUTH_MODE_DEFAULT;
            } else {
                clientAuth = ClientAuth.valueOf(
                    sslConfigSettings.get(CLIENT_AUTH_MODE, ClientAuth.OPTIONAL.name()).toUpperCase(Locale.ROOT)
                );
            }

            final var provider = provider();
            final var protocols = protocols(sslConfigSettings);
            if (protocols.isEmpty()) {
                throw new OpenSearchSecurityException("No ssl protocols for " + certType.id() + " layer");
            }
            final var ciphers = ciphers(sslConfigSettings);
            if (ciphers.isEmpty()) {
                throw new OpenSearchSecurityException("No valid cipher suites for " + certType.id() + " layer");
            }
            final var signatureSchemes = SignatureSchemesConfiguration.parse(
                certType.sslSettingPrefix() + ENABLED_SIGNATURE_SCHEMES,
                sslConfigSettings.getAsList(ENABLED_SIGNATURE_SCHEMES, List.of()),
                enforceClassicalFallback
            );
            if (signatureSchemes.usesMlDsa() && fipsMode.getAsBoolean()) {
                throw BouncyCastleJsse.mlDsaUnavailableInFipsMode(
                    signatureSchemes.settingKey() + " contains the ML-DSA signature schemes " + signatureSchemes.mlDsaSchemes()
                );
            }
            return new SslParameters(
                provider,
                clientAuth,
                protocols,
                ciphers,
                NamedGroupsConfiguration.parse(
                    certType.sslSettingPrefix() + ENABLED_GROUPS,
                    sslConfigSettings.getAsList(ENABLED_GROUPS, List.of()),
                    enforceClassicalFallback
                ),
                signatureSchemes,
                validateCertDNsOnReload(sslConfigSettings)
            );
        }
    }
}
