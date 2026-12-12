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

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

/**
 * The TLS named groups (key exchange groups) that {@code enabled_groups} accepts, with their JSSE names and their code
 * points in the IANA TLS Supported Groups registry.
 */
public enum TlsNamedGroup {
    // Hybrid post-quantum groups: ML-KEM combined with a classical group. They are negotiated over TLS 1.3 only.
    X25519MLKEM768("X25519MLKEM768", 0x11ec, true),
    SECP256R1MLKEM768("SecP256r1MLKEM768", 0x11eb, true),
    SECP384R1MLKEM1024("SecP384r1MLKEM1024", 0x11ed, true),
    // Classical (EC)DHE groups.
    X25519("x25519", 0x001d, false),
    X448("x448", 0x001e, false),
    SECP256R1("secp256r1", 0x0017, false),
    SECP384R1("secp384r1", 0x0018, false),
    SECP521R1("secp521r1", 0x0019, false),
    FFDHE2048("ffdhe2048", 0x0100, false),
    FFDHE3072("ffdhe3072", 0x0101, false),
    FFDHE4096("ffdhe4096", 0x0102, false),
    FFDHE6144("ffdhe6144", 0x0103, false),
    FFDHE8192("ffdhe8192", 0x0104, false);

    private final String jsseName;
    private final int codePoint;
    private final boolean hybrid;

    TlsNamedGroup(final String jsseName, final int codePoint, final boolean hybrid) {
        this.jsseName = jsseName;
        this.codePoint = codePoint;
        this.hybrid = hybrid;
    }

    /** The name JSSE uses in {@code SSLParameters.setNamedGroups}, which is also the canonical spelling of the setting. */
    public String jsseName() {
        return jsseName;
    }

    public int codePoint() {
        return codePoint;
    }

    public boolean isHybrid() {
        return hybrid;
    }

    /** The group with the given name, matched case-insensitively, or empty if the name is not known. */
    public static Optional<TlsNamedGroup> fromName(final String name) {
        final String key = name.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(values()).filter(group -> group.jsseName.toLowerCase(Locale.ROOT).equals(key)).findFirst();
    }

    @Override
    public String toString() {
        return jsseName;
    }
}
