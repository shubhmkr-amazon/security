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

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;

/**
 * Finds out which TLS named groups a JSSE provider can use.
 * <p>
 * A JSSE provider silently ignores the named groups it cannot use, and no JSSE API lists every group a provider
 * supports: SunJSSE, for example, supports SecP256r1MLKEM768 without listing it in its supported parameters. So the
 * probe builds a client engine from the layer's own {@link SSLContext} with the layer's protocols, cipher suites and the
 * groups, produces its ClientHello, and reads the groups it offers in the supported_groups extension. That is the
 * provider's own answer, for the provider the layer actually uses.
 */
public final class NamedGroupsProbe {

    private static final int TLS_RECORD_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SUPPORTED_GROUPS = 0x000a;

    private NamedGroupsProbe() {}

    /**
     * Returns the subset of {@code groups}, in the given order, that engines of {@code context} offer with the given
     * protocols and cipher suites.
     *
     * @throws SSLException if the provider cannot start a handshake with these parameters, which is what SunJSSE does
     *         when none of the groups can be used
     * @throws IllegalStateException if the ClientHello cannot be read, or offers a group that is not in {@code groups}:
     *         the provider then ignores {@link SSLParameters#setNamedGroups}, and its engines would not be restricted
     */
    public static List<TlsNamedGroup> usableGroups(
        final SSLContext context,
        final List<TlsNamedGroup> groups,
        final List<String> protocols,
        final List<String> cipherSuites
    ) throws SSLException {
        final ByteBuffer clientHello = clientHello(
            context,
            protocols,
            cipherSuites,
            parameters -> parameters.setNamedGroups(groups.stream().map(TlsNamedGroup::jsseName).toArray(String[]::new))
        );
        final Set<Integer> offered = offeredGroupCodePoints(clientHello).orElseThrow(
            () -> new IllegalStateException("the ClientHello produced by the JSSE provider could not be read")
        );
        return usableGroups(groups, offered);
    }

    /**
     * Produces the first TLS record of a client engine of {@code context} with the given protocols and cipher suites, after
     * {@code configure} changed its parameters: the ClientHello.
     */
    static ByteBuffer clientHello(
        final SSLContext context,
        final List<String> protocols,
        final List<String> cipherSuites,
        final Consumer<SSLParameters> configure
    ) throws SSLException {
        final SSLEngine engine = context.createSSLEngine();
        engine.setUseClientMode(true);
        final SSLParameters parameters = engine.getSSLParameters();
        parameters.setProtocols(protocols.toArray(new String[0]));
        parameters.setCipherSuites(cipherSuites.toArray(new String[0]));
        configure.accept(parameters);
        engine.setSSLParameters(parameters);
        final ByteBuffer clientHello = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
        try {
            engine.wrap(ByteBuffer.allocate(0), clientHello);
        } finally {
            engine.closeOutbound();
        }
        clientHello.flip();
        return clientHello;
    }

    /**
     * Returns the subset of {@code groups}, in the given order, whose code points are in {@code offered}, the
     * supported_groups of a ClientHello produced with {@code groups} set. A ClientHello without the extension offers no
     * group, as with a TLS 1.2 only layer without (EC)DHE cipher suites; that leaves no usable group.
     *
     * @throws IllegalStateException if {@code offered} contains a code point that is not in {@code groups}
     */
    static List<TlsNamedGroup> usableGroups(final List<TlsNamedGroup> groups, final Set<Integer> offered) {
        final Set<Integer> configured = groups.stream().map(TlsNamedGroup::codePoint).collect(Collectors.toSet());
        final List<String> unexpected = offered.stream()
            .filter(codePoint -> !configured.contains(codePoint))
            .map(codePoint -> String.format(Locale.ROOT, "0x%04x", codePoint))
            .collect(Collectors.toList());
        if (!unexpected.isEmpty()) {
            throw new IllegalStateException(
                "the JSSE provider ignores the configured named groups: its ClientHello also offers the groups "
                    + unexpected
                    + " (IANA code points)"
            );
        }
        return groups.stream().filter(group -> offered.contains(group.codePoint())).collect(Collectors.toList());
    }

    /**
     * Reads the code points of the supported_groups extension from a TLS record that carries a ClientHello. An empty
     * set means the ClientHello offers no groups; an empty optional means the record is not a ClientHello this
     * method can read.
     */
    static Optional<Set<Integer>> offeredGroupCodePoints(final ByteBuffer record) {
        return offeredCodePoints(record, EXTENSION_SUPPORTED_GROUPS);
    }

    /**
     * Reads the code points of a ClientHello extension that holds a list of 16-bit code points, such as supported_groups
     * or signature_algorithms. An empty set means the ClientHello does not carry the extension; an empty optional means
     * the record is not a ClientHello this method can read.
     */
    static Optional<Set<Integer>> offeredCodePoints(final ByteBuffer record, final int extensionType) {
        try {
            if (unsigned8(record) != TLS_RECORD_HANDSHAKE) {
                return Optional.empty();
            }
            skip(record, 2 + 2); // record version, record length
            if (unsigned8(record) != HANDSHAKE_CLIENT_HELLO) {
                return Optional.empty();
            }
            skip(record, 3 + 2 + 32); // handshake length, client version, random
            skip(record, unsigned8(record)); // session id
            skip(record, unsigned16(record)); // cipher suites
            skip(record, unsigned8(record)); // compression methods
            if (!record.hasRemaining()) {
                return Optional.of(Set.of());
            }
            final int extensionsEnd = unsigned16(record) + record.position();
            while (record.position() < extensionsEnd) {
                final int type = unsigned16(record);
                final int length = unsigned16(record);
                if (type != extensionType) {
                    skip(record, length);
                    continue;
                }
                final int listLength = unsigned16(record);
                final Set<Integer> codePoints = new LinkedHashSet<>();
                for (int i = 0; i < listLength / 2; i++) {
                    codePoints.add(unsigned16(record));
                }
                return Optional.of(codePoints);
            }
            return Optional.of(Set.of());
        } catch (final BufferUnderflowException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static int unsigned8(final ByteBuffer buffer) {
        return buffer.get() & 0xff;
    }

    private static int unsigned16(final ByteBuffer buffer) {
        return buffer.getShort() & 0xffff;
    }

    private static void skip(final ByteBuffer buffer, final int length) {
        buffer.position(buffer.position() + length);
    }
}
