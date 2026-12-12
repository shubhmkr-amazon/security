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
import javax.net.ssl.SSLContext;

import static org.junit.Assume.assumeTrue;

/** Whether the JSSE provider of the test JDK supports the hybrid post-quantum groups the tests use. */
public final class HybridGroups {

    private static final List<TlsNamedGroup> USED_BY_TESTS = List.of(TlsNamedGroup.X25519MLKEM768, TlsNamedGroup.SECP256R1MLKEM768);

    private HybridGroups() {}

    /** Skips the test unless the default JSSE provider can use X25519MLKEM768 and SecP256r1MLKEM768 over TLS 1.3. */
    public static void assumeSupported() {
        assumeTrue("The JSSE provider does not support hybrid post-quantum groups", supported());
    }

    private static boolean supported() {
        try {
            final SSLContext context = SSLContext.getDefault();
            return NamedGroupsProbe.usableGroups(
                context,
                USED_BY_TESTS,
                List.of("TLSv1.3"),
                List.of(context.getDefaultSSLParameters().getCipherSuites())
            ).equals(USED_BY_TESTS);
        } catch (final Exception e) {
            return false;
        }
    }
}
