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

import org.junit.Test;

import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_CIPHERS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SSL_AUX_PREFIX;
import static org.junit.Assert.assertThrows;

public class SslParametersNamedGroupsTest {

    private static final CertType AUX_CERT_TYPE = new CertType(SSL_AUX_PREFIX + "foo.");

    @Test
    public void unsetGroupsKeepTheProviderDefault() throws Exception {
        for (CertType certType : List.of(CertType.HTTP, CertType.TRANSPORT, AUX_CERT_TYPE)) {
            final SslParameters sslParameters = SslParameters.loader(certType, Settings.EMPTY).load();
            assertThat(sslParameters.namedGroups().isSet(), is(false));
            assertThat(resolve(sslParameters, SSLContext.getDefault()), is(empty()));
        }
    }

    @Test
    public void classicalGroupsAreAppliedPerLayer() throws Exception {
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519", "secp256r1")
            .putList(SECURITY_SSL_TRANSPORT_ENABLED_GROUPS, "secp384r1")
            .putList(AUX_CERT_TYPE.sslSettingPrefix() + ENABLED_GROUPS, "secp521r1", "x25519")
            .build();
        assertThat(resolve(CertType.HTTP, settings), is(List.of("x25519", "secp256r1")));
        assertThat(resolve(CertType.TRANSPORT, settings), is(List.of("secp384r1")));
        assertThat(resolve(AUX_CERT_TYPE, settings), is(List.of("secp521r1", "x25519")));
        assertThat(
            SslParameters.loader(CertType.TRANSPORT, settings).load().namedGroups().settingKey(),
            is(SECURITY_SSL_TRANSPORT_ENABLED_GROUPS)
        );
    }

    @Test
    public void namesMatchCaseInsensitivelyAndKeepCanonicalSpelling() throws Exception {
        HybridGroups.assumeSupported();
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519mlkem768", "X25519", "SECP256R1", "x25519")
            .build();
        assertThat(resolve(CertType.HTTP, settings), is(List.of("X25519MLKEM768", "x25519", "secp256r1")));
    }

    @Test
    public void hybridAndClassicalGroupsAreAccepted() throws Exception {
        HybridGroups.assumeSupported();
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_TRANSPORT_ENABLED_GROUPS, "X25519MLKEM768", "SecP256r1MLKEM768", "x25519", "secp256r1")
            .build();
        assertThat(resolve(CertType.TRANSPORT, settings), is(List.of("X25519MLKEM768", "SecP256r1MLKEM768", "x25519", "secp256r1")));
    }

    @Test
    public void unknownGroupFailsStartup() {
        final Settings settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519", "kyber768").build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> SslParameters.loader(CertType.HTTP, settings).load());
        assertThat(e.getMessage(), containsString("Unknown TLS named group [kyber768]"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_GROUPS));
    }

    @Test
    public void postQuantumOnlyFailsWhileClassicalFallbackIsEnforced() {
        HybridGroups.assumeSupported();
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_TRANSPORT_ENABLED_GROUPS, "X25519MLKEM768")
            .putList(SECURITY_SSL_TRANSPORT_ENABLED_PROTOCOLS, "TLSv1.3")
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(CertType.TRANSPORT, settings));
        assertThat(e.getMessage(), containsString("contain no classical group"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK));
        assertThat(e.getMessage(), not(containsString("could not use")));
    }

    @Test
    public void classicalFallbackFailureNamesTheDroppedGroups() {
        HybridGroups.assumeSupported();
        // As with a FIPS provider, which cannot use x25519.
        final Settings settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "x25519").build();
        final var e = assertThrows(
            OpenSearchSecurityException.class,
            () -> resolve(SslParameters.loader(CertType.HTTP, settings).load(), TestSSLContexts.rejectingGroups("x25519"))
        );
        assertThat(e.getMessage(), containsString("The TLS named groups [X25519MLKEM768] left in " + SECURITY_SSL_HTTP_ENABLED_GROUPS));
        assertThat(e.getMessage(), containsString("could not use [x25519]"));
        assertThat(e.getMessage(), containsString("contain no classical group"));
    }

    @Test
    public void postQuantumOnlyIsAllowedWithoutClassicalFallbackOnTls13Only() throws Exception {
        HybridGroups.assumeSupported();
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "SecP256r1MLKEM768")
            .putList(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS, "TLSv1.3")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        assertThat(resolve(CertType.HTTP, settings), is(List.of("X25519MLKEM768", "SecP256r1MLKEM768")));
    }

    @Test
    public void postQuantumOnlyFailsWhenTls12IsEnabled() {
        HybridGroups.assumeSupported();
        // The default protocols are TLSv1.3 and TLSv1.2. TLS 1.2 would negotiate classical (finite-field) DHE.
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(CertType.HTTP, settings));
        assertThat(e.getMessage(), containsString("TLS 1.2 would negotiate classical (finite-field) DHE"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS));
    }

    @Test
    public void postQuantumOnlyFailsOnAuxiliaryLayersWhateverTheirProtocols() {
        HybridGroups.assumeSupported();
        // OpenSearch core sets the protocols of auxiliary transports such as gRPC itself and keeps TLS 1.2 enabled.
        for (boolean enforceClassicalFallback : List.of(true, false)) {
            final Settings settings = Settings.builder()
                .putList(AUX_CERT_TYPE.sslSettingPrefix() + ENABLED_GROUPS, "X25519MLKEM768")
                .putList(AUX_CERT_TYPE.sslSettingPrefix() + ENABLED_PROTOCOLS, "TLSv1.3")
                .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, enforceClassicalFallback)
                .build();
            final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(AUX_CERT_TYPE, settings));
            assertThat(e.getMessage(), containsString("contain no classical group, which auxiliary transports do not support yet"));
            assertThat(e.getMessage(), containsString("does not apply " + AUX_CERT_TYPE.sslSettingPrefix() + ENABLED_PROTOCOLS));
            assertThat(e.getMessage(), not(containsString(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK)));
        }
    }

    @Test
    public void hybridAndClassicalGroupsAreAcceptedOnAuxiliaryLayers() throws Exception {
        HybridGroups.assumeSupported();
        final Settings settings = Settings.builder()
            .putList(AUX_CERT_TYPE.sslSettingPrefix() + ENABLED_GROUPS, "X25519MLKEM768", "x25519")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        assertThat(resolve(AUX_CERT_TYPE, settings), is(List.of("X25519MLKEM768", "x25519")));
    }

    @Test
    public void classicalGroupsTheProviderCannotUseAreDropped() throws Exception {
        // As with a FIPS provider, which cannot use x25519.
        final Settings settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519", "secp256r1").build();
        assertThat(
            resolve(SslParameters.loader(CertType.HTTP, settings).load(), TestSSLContexts.rejectingGroups("x25519")),
            is(List.of("secp256r1"))
        );
    }

    @Test
    public void failsWhenEveryHybridGroupIsDropped() {
        // Hybrid groups are TLS 1.3 only, so a TLS 1.2 only layer cannot use them, whatever the JDK.
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "x25519", "secp256r1")
            .putList(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS, "TLSv1.2")
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(CertType.HTTP, settings));
        assertThat(e.getMessage(), containsString("cannot use any of the post-quantum TLS named groups [X25519MLKEM768]"));
        assertThat(e.getMessage(), containsString("would use only the classical groups [x25519, secp256r1]"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_GROUPS));
    }

    @Test
    public void probeUsesTheLayerCipherSuites() {
        // Without a TLS 1.3 cipher suite the layer cannot use TLS 1.3, so its hybrid groups are dropped.
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "x25519")
            .putList(SECURITY_SSL_HTTP_ENABLED_CIPHERS, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(CertType.HTTP, settings));
        assertThat(e.getMessage(), containsString("cannot use any of the post-quantum TLS named groups [X25519MLKEM768]"));
    }

    @Test
    public void failsWhenTheProviderIgnoresTheGroups() throws Exception {
        final Settings settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "secp384r1").build();
        final SslParameters sslParameters = SslParameters.loader(CertType.HTTP, settings).load();
        final SSLContext ignoring = TestSSLContexts.ignoringNamedGroups();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(sslParameters, ignoring));
        assertThat(e.getMessage(), containsString("Unable to use the TLS named groups [secp384r1]"));
        assertThat(e.getMessage(), containsString("the JSSE provider ignores the configured named groups"));
    }

    @Test
    public void failsWhenNoGroupIsUsable() {
        final Settings settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "X25519MLKEM768", "SecP384r1MLKEM1024")
            .putList(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS, "TLSv1.2")
            .put(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK, false)
            .build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(CertType.HTTP, settings));
        assertThat(e.getMessage(), containsString("[X25519MLKEM768, SecP384r1MLKEM1024]"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_GROUPS));
    }

    @Test
    public void failsClosedWhenTheProbeFails() throws Exception {
        final Settings settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519").build();
        final SslParameters sslParameters = SslParameters.loader(CertType.HTTP, settings).load();
        final SSLContext failing = TestSSLContexts.failing();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> resolve(sslParameters, failing));
        assertThat(e.getMessage(), containsString("Unable to use the TLS named groups [x25519]"));
        assertThat(e.getMessage(), containsString("provider failure"));
    }

    @Test
    public void namedGroupsTakePartInEquality() {
        final var withGroups = SslParameters.loader(
            CertType.HTTP,
            Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_GROUPS, "x25519").build()
        ).load();
        final var withoutGroups = SslParameters.loader(CertType.HTTP, Settings.EMPTY).load();
        assertThat(withGroups.equals(withoutGroups), is(false));
    }

    private static List<String> resolve(final CertType certType, final Settings settings) throws Exception {
        return resolve(SslParameters.loader(certType, settings).load(), SSLContext.getDefault());
    }

    private static List<String> resolve(final SslParameters sslParameters, final SSLContext context) {
        return sslParameters.namedGroups().resolve(context, sslParameters.allowedProtocols(), sslParameters.allowedCiphers());
    }
}
