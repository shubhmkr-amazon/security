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

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;

import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_SIGNATURE_SCHEMES;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;

/**
 * The {@code enabled_signature_schemes} of one TLS layer: the configured TLS signature schemes and the rules that turn
 * them into the schemes its engines use. The schemes are both the ones the layer accepts from peers and, in their
 * order, its preference when it picks its own certificate.
 *
 * @param settingKey the full key of the layer's {@code enabled_signature_schemes} setting, used in messages
 * @param configured the configured schemes in canonical spelling, without duplicates; empty when the setting is not set
 * @param enforceClassicalFallback the value of {@code plugins.security.ssl.enforce_classical_fallback}
 */
public record SignatureSchemesConfiguration(String settingKey, List<TlsSignatureScheme> configured, boolean enforceClassicalFallback) {

    private static final Logger LOGGER = LogManager.getLogger(SignatureSchemesConfiguration.class);

    private static final String TLS_1_3 = "TLSv1.3";

    public SignatureSchemesConfiguration {
        configured = List.copyOf(configured);
    }

    /**
     * Parses the configured names. An unknown name fails startup; names match case-insensitively.
     */
    static SignatureSchemesConfiguration parse(final String settingKey, final List<String> names, final boolean enforceClassicalFallback) {
        final List<TlsSignatureScheme> schemes = new ArrayList<>();
        for (final String name : names) {
            final TlsSignatureScheme scheme = TlsSignatureScheme.fromName(name)
                .orElseThrow(
                    () -> new OpenSearchSecurityException(
                        "Unknown TLS signature scheme ["
                            + name
                            + "] in "
                            + settingKey
                            + ". Known schemes: "
                            + List.of(TlsSignatureScheme.values())
                    )
                );
            if (!schemes.contains(scheme)) {
                schemes.add(scheme);
            }
        }
        return new SignatureSchemesConfiguration(settingKey, schemes, enforceClassicalFallback);
    }

    public boolean isSet() {
        return !configured.isEmpty();
    }

    /** Whether the configured schemes contain an ML-DSA scheme, which only the BouncyCastle JSSE provider implements. */
    public boolean usesMlDsa() {
        return configured.stream().anyMatch(TlsSignatureScheme::isMlDsa);
    }

    public List<TlsSignatureScheme> mlDsaSchemes() {
        return configured.stream().filter(TlsSignatureScheme::isMlDsa).collect(Collectors.toList());
    }

    /**
     * Returns the schemes that engines of {@code context} use, as JSSE names in preference order, or an empty list when the
     * setting is not set and engines keep the provider default. Fails startup when:
     * <ul>
     *   <li>the provider cannot be checked, or none of the schemes can be used with the layer's protocols and cipher
     *       suites; schemes it cannot use are dropped with a warning;</li>
     *   <li>the schemes contain an ML-DSA scheme but the layer does not enable TLS 1.3, or the provider can use none of
     *       the ML-DSA schemes;</li>
     *   <li>the remaining schemes are ML-DSA only while {@code enforce_classical_fallback} is true, because peers and
     *       clients without ML-DSA support could not connect.</li>
     * </ul>
     */
    public List<String> resolve(final SSLContext context, final List<String> protocols, final List<String> cipherSuites) {
        if (!isSet()) {
            return List.of();
        }
        if (usesMlDsa() && !protocols.contains(TLS_1_3)) {
            throw new OpenSearchSecurityException(
                "The ML-DSA signature schemes "
                    + mlDsaSchemes()
                    + " in "
                    + settingKey
                    + " are TLS 1.3 only, but the layer enables only "
                    + protocols
                    + ". Add TLSv1.3 to "
                    + settingKey.replace(ENABLED_SIGNATURE_SCHEMES, ENABLED_PROTOCOLS)
            );
        }
        final List<TlsSignatureScheme> usable;
        try {
            usable = SignatureSchemesProbe.usableSchemes(context, configured, protocols, cipherSuites);
        } catch (final SSLException | RuntimeException e) {
            throw new OpenSearchSecurityException(
                "Unable to use the TLS signature schemes "
                    + configured
                    + " in "
                    + settingKey
                    + " with protocols "
                    + protocols
                    + " and the JSSE provider "
                    + context.getProvider().getName()
                    + ": "
                    + e.getMessage(),
                e
            );
        }
        if (usable.isEmpty()) {
            throw new OpenSearchSecurityException(
                "None of the TLS signature schemes "
                    + configured
                    + " in "
                    + settingKey
                    + " can be used by the JSSE provider "
                    + context.getProvider().getName()
                    + " with protocols "
                    + protocols
            );
        }
        final List<TlsSignatureScheme> dropped = configured.stream()
            .filter(scheme -> !usable.contains(scheme))
            .collect(Collectors.toList());
        if (!dropped.isEmpty()) {
            LOGGER.warn(
                "Ignoring TLS signature schemes {} in {}: the JSSE provider {} cannot use them with protocols {}",
                dropped,
                settingKey,
                context.getProvider().getName(),
                protocols
            );
        }
        if (usesMlDsa() && usable.stream().noneMatch(TlsSignatureScheme::isMlDsa)) {
            throw new OpenSearchSecurityException(
                "The JSSE provider "
                    + context.getProvider().getName()
                    + " cannot use any of the ML-DSA signature schemes "
                    + mlDsaSchemes()
                    + " in "
                    + settingKey
                    + ", so the layer would use only the classical schemes "
                    + usable
            );
        }
        if (usable.stream().allMatch(TlsSignatureScheme::isMlDsa)) {
            if (enforceClassicalFallback) {
                throw new OpenSearchSecurityException(
                    "The TLS signature schemes "
                        + usable
                        + " in "
                        + settingKey
                        + " are ML-DSA only, so peers and clients without ML-DSA support cannot connect."
                        + " Add a classical scheme such as ecdsa_secp256r1_sha256 or rsa_pss_rsae_sha256, or set "
                        + SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK
                        + " to false to allow ML-DSA-only authentication"
                );
            }
            LOGGER.warn(
                "The TLS signature schemes {} in {} are ML-DSA only ({} is false): peers and clients without ML-DSA support cannot connect",
                usable,
                settingKey,
                SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK
            );
        }
        return usable.stream().map(TlsSignatureScheme::jsseName).collect(Collectors.toUnmodifiableList());
    }
}
