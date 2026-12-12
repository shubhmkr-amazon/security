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

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.net.ssl.SSLContext;

import org.junit.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

public class NamedGroupsProbeTest {

    private static final List<String> TLS_1_3_AND_1_2 = List.of("TLSv1.3", "TLSv1.2");

    @Test
    public void groupNamesMatchCaseInsensitively() {
        assertThat(TlsNamedGroup.fromName("x25519MLKEM768"), is(Optional.of(TlsNamedGroup.X25519MLKEM768)));
        assertThat(TlsNamedGroup.fromName("secp256r1mlkem768"), is(Optional.of(TlsNamedGroup.SECP256R1MLKEM768)));
        assertThat(TlsNamedGroup.fromName(" SECP384R1MLKEM1024 "), is(Optional.of(TlsNamedGroup.SECP384R1MLKEM1024)));
        assertThat(TlsNamedGroup.fromName("X25519"), is(Optional.of(TlsNamedGroup.X25519)));
        assertThat(TlsNamedGroup.fromName("FFDHE8192"), is(Optional.of(TlsNamedGroup.FFDHE8192)));
        assertThat(TlsNamedGroup.fromName("mlkem768"), is(Optional.empty()));
        assertThat(TlsNamedGroup.values().length, is(13));
        assertThat(TlsNamedGroup.SECP256R1MLKEM768.jsseName(), is("SecP256r1MLKEM768"));
    }

    @Test
    public void onlyTheMlKemGroupsAreHybrid() {
        for (TlsNamedGroup group : TlsNamedGroup.values()) {
            assertThat(group.jsseName(), group.isHybrid(), is(group.jsseName().contains("MLKEM")));
        }
    }

    @Test
    public void readsSupportedGroupsFromClientHello() {
        final ByteBuffer clientHello = clientHello(
            new byte[] { 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 },
            supportedGroups(0x11ec, 0x001d)
        );
        assertThat(NamedGroupsProbe.offeredGroupCodePoints(clientHello), is(Optional.of(Set.of(0x11ec, 0x001d))));
    }

    @Test
    public void clientHelloWithoutSupportedGroupsOffersNone() {
        final ByteBuffer clientHello = clientHello(new byte[] { 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04 });
        assertThat(NamedGroupsProbe.offeredGroupCodePoints(clientHello), is(Optional.of(Set.of())));
    }

    @Test
    public void unreadableRecordIsReported() {
        assertThat(NamedGroupsProbe.offeredGroupCodePoints(ByteBuffer.wrap(new byte[] { 0x17, 0x03, 0x03 })), is(Optional.empty()));
        final ByteBuffer truncated = clientHello(supportedGroups(0x11ec, 0x001d));
        truncated.limit(truncated.limit() - 3);
        assertThat(NamedGroupsProbe.offeredGroupCodePoints(truncated), is(Optional.empty()));
    }

    @Test
    public void usableGroupsKeepsTheConfiguredOrder() throws Exception {
        assertThat(
            NamedGroupsProbe.usableGroups(
                SSLContext.getDefault(),
                List.of(TlsNamedGroup.SECP384R1, TlsNamedGroup.X25519, TlsNamedGroup.SECP256R1),
                TLS_1_3_AND_1_2,
                defaultCipherSuites()
            ),
            is(List.of(TlsNamedGroup.SECP384R1, TlsNamedGroup.X25519, TlsNamedGroup.SECP256R1))
        );
    }

    @Test
    public void groupsTheProviderRejectsAreNotUsable() throws Exception {
        final SSLContext context = TestSSLContexts.rejectingGroups("x25519");
        assertThat(
            NamedGroupsProbe.usableGroups(
                context,
                List.of(TlsNamedGroup.X25519, TlsNamedGroup.SECP256R1),
                TLS_1_3_AND_1_2,
                defaultCipherSuites()
            ),
            is(List.of(TlsNamedGroup.SECP256R1))
        );
    }

    @Test
    public void hybridGroupsAreNotUsableWithoutTls13CipherSuites() throws Exception {
        // The probe uses the layer's cipher suites: without a TLS 1.3 suite, TLS 1.3 and its hybrid groups are off.
        assertThat(
            NamedGroupsProbe.usableGroups(
                SSLContext.getDefault(),
                List.of(TlsNamedGroup.X25519MLKEM768, TlsNamedGroup.X25519),
                TLS_1_3_AND_1_2,
                List.of("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
            ),
            is(List.of(TlsNamedGroup.X25519))
        );
    }

    @Test
    public void offeredGroupsMustBeConfigured() {
        final List<TlsNamedGroup> configured = List.of(TlsNamedGroup.SECP384R1, TlsNamedGroup.X25519);
        assertThat(NamedGroupsProbe.usableGroups(configured, Set.of(0x001d)), is(List.of(TlsNamedGroup.X25519)));
        // A TLS 1.2 only ClientHello without (EC)DHE cipher suites has no supported_groups: no group is usable.
        assertThat(NamedGroupsProbe.usableGroups(configured, Set.of()), is(List.of()));
        final var e = assertThrows(IllegalStateException.class, () -> NamedGroupsProbe.usableGroups(configured, Set.of(0x001d, 0x0017)));
        assertThat(e.getMessage(), containsString("ignores the configured named groups"));
        assertThat(e.getMessage(), containsString("[0x0017]"));
    }

    @Test
    public void providerThatIgnoresTheGroupsIsRejected() throws Exception {
        final SSLContext context = TestSSLContexts.ignoringNamedGroups();
        final var e = assertThrows(
            IllegalStateException.class,
            () -> NamedGroupsProbe.usableGroups(context, List.of(TlsNamedGroup.SECP384R1), TLS_1_3_AND_1_2, defaultCipherSuites())
        );
        assertThat(e.getMessage(), containsString("ignores the configured named groups"));
    }

    static List<String> defaultCipherSuites() throws Exception {
        return List.of(SSLContext.getDefault().getDefaultSSLParameters().getCipherSuites());
    }

    private static byte[] supportedGroups(final int... codePoints) {
        final ByteBuffer extension = ByteBuffer.allocate(6 + 2 * codePoints.length);
        extension.putShort((short) 0x000a).putShort((short) (2 + 2 * codePoints.length)).putShort((short) (2 * codePoints.length));
        for (int codePoint : codePoints) {
            extension.putShort((short) codePoint);
        }
        return extension.array();
    }

    private static ByteBuffer clientHello(final byte[]... extensions) {
        int extensionsLength = 0;
        for (byte[] extension : extensions) {
            extensionsLength += extension.length;
        }
        final byte[] sessionId = new byte[32];
        final byte[] cipherSuites = { 0x13, 0x01, 0x13, 0x02 };
        final int bodyLength = 2 + 32 + 1 + sessionId.length + 2 + cipherSuites.length + 2 + 2 + extensionsLength;
        final ByteBuffer record = ByteBuffer.allocate(5 + 4 + bodyLength);
        record.put((byte) 0x16).putShort((short) 0x0301).putShort((short) (4 + bodyLength));
        record.put((byte) 0x01).put((byte) 0).putShort((short) bodyLength);
        record.putShort((short) 0x0303).put(new byte[32]);
        record.put((byte) sessionId.length).put(sessionId);
        record.putShort((short) cipherSuites.length).put(cipherSuites);
        record.put((byte) 1).put((byte) 0);
        record.putShort((short) extensionsLength);
        for (byte[] extension : extensions) {
            record.put(extension);
        }
        record.flip();
        return record;
    }
}
