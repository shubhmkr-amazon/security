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

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Finds out which TLS signature schemes a JSSE provider can use, the same way {@link NamedGroupsProbe} does for named
 * groups: it produces a ClientHello from the layer's own {@link SSLContext} with the schemes set and reads the
 * signature_algorithms extension. Providers silently drop names they do not implement, as SunJSSE does with the ML-DSA
 * schemes, so the ClientHello is the provider's own answer.
 */
public final class SignatureSchemesProbe {

    private static final int EXTENSION_SIGNATURE_ALGORITHMS = 0x000d;

    private SignatureSchemesProbe() {}

    /**
     * Returns the subset of {@code schemes}, in the given order, that engines of {@code context} offer with the given
     * protocols and cipher suites.
     *
     * @throws SSLException if the provider cannot start a handshake with these parameters
     * @throws IllegalStateException if the ClientHello cannot be read, or offers a scheme that is not in {@code schemes}:
     *         the provider then ignores {@link SSLParameters#setSignatureSchemes}, and its engines would not be restricted
     */
    public static List<TlsSignatureScheme> usableSchemes(
        final SSLContext context,
        final List<TlsSignatureScheme> schemes,
        final List<String> protocols,
        final List<String> cipherSuites
    ) throws SSLException {
        final var clientHello = NamedGroupsProbe.clientHello(
            context,
            protocols,
            cipherSuites,
            parameters -> parameters.setSignatureSchemes(schemes.stream().map(TlsSignatureScheme::jsseName).toArray(String[]::new))
        );
        final Set<Integer> offered = NamedGroupsProbe.offeredCodePoints(clientHello, EXTENSION_SIGNATURE_ALGORITHMS)
            .orElseThrow(() -> new IllegalStateException("the ClientHello produced by the JSSE provider could not be read"));
        return usableSchemes(schemes, offered);
    }

    /**
     * Returns the subset of {@code schemes}, in the given order, whose code points are in {@code offered}.
     *
     * @throws IllegalStateException if {@code offered} contains a code point that is not in {@code schemes}
     */
    static List<TlsSignatureScheme> usableSchemes(final List<TlsSignatureScheme> schemes, final Set<Integer> offered) {
        final Set<Integer> configured = schemes.stream().map(TlsSignatureScheme::codePoint).collect(Collectors.toSet());
        final List<String> unexpected = offered.stream()
            .filter(codePoint -> !configured.contains(codePoint))
            .map(codePoint -> String.format(Locale.ROOT, "0x%04x", codePoint))
            .collect(Collectors.toList());
        if (!unexpected.isEmpty()) {
            throw new IllegalStateException(
                "the JSSE provider ignores the configured signature schemes: its ClientHello also offers the schemes "
                    + unexpected
                    + " (IANA code points)"
            );
        }
        return schemes.stream().filter(scheme -> offered.contains(scheme.codePoint())).collect(Collectors.toList());
    }
}
