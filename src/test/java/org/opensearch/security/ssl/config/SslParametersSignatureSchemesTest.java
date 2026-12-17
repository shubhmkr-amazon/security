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
import java.util.Set;
import javax.net.ssl.SSLContext;

import org.junit.Test;

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.common.settings.Settings;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_TRANSPORT_ENABLED_SIGNATURE_SCHEMES;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SSL_AUX_PREFIX;
import static org.junit.Assert.assertThrows;

public class SslParametersSignatureSchemesTest {

    private static final List<String> TLS_1_3 = List.of("TLSv1.3");
    private static final List<String> TLS_1_3_CIPHERS = List.of("TLS_AES_128_GCM_SHA256");

    @Test
    public void notSetByDefault() {
        final var parameters = SslParameters.loader(CertType.HTTP, Settings.EMPTY).load();
        assertThat(parameters.signatureSchemes().isSet(), is(false));
        assertThat(parameters.signatureSchemes().resolve(bouncyCastleContext(), TLS_1_3, TLS_1_3_CIPHERS), is(List.of()));
    }

    @Test
    public void namesMatchCaseInsensitivelyAndDuplicatesAreDropped() {
        final var settings = Settings.builder()
            .putList(SECURITY_SSL_TRANSPORT_ENABLED_SIGNATURE_SCHEMES, "MLDSA65", "Ecdsa_Secp256r1_Sha256", "mldsa65")
            .build();
        final var schemes = SslParameters.loader(CertType.TRANSPORT, settings, () -> false).load().signatureSchemes();
        assertThat(schemes.configured(), is(List.of(TlsSignatureScheme.MLDSA65, TlsSignatureScheme.ECDSA_SECP256R1_SHA256)));
        assertThat(schemes.usesMlDsa(), is(true));
        assertThat(schemes.settingKey(), is(SECURITY_SSL_TRANSPORT_ENABLED_SIGNATURE_SCHEMES));
    }

    @Test
    public void unknownNameFailsStartup() {
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES, "mldsa65", "mldsa66").build();
        final var e = assertThrows(OpenSearchSecurityException.class, () -> SslParameters.loader(CertType.HTTP, settings).load());
        assertThat(
            e.getMessage(),
            containsString("Unknown TLS signature scheme [mldsa66] in " + SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES)
        );
    }

    @Test
    public void auxiliaryLayersReadTheirOwnSetting() {
        final CertType grpc = new CertType(SSL_AUX_PREFIX + "secure-transport-grpc.");
        final var settings = Settings.builder().putList(grpc.sslSettingPrefix() + "enabled_signature_schemes", "ed25519").build();
        final var schemes = SslParameters.loader(grpc, settings).load().signatureSchemes();
        assertThat(schemes.configured(), is(List.of(TlsSignatureScheme.ED25519)));
    }

    @Test
    public void mlDsaInFipsModeFailsStartup() {
        final var settings = Settings.builder()
            .putList(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES, "mldsa65", "rsa_pss_rsae_sha256")
            .build();
        final var e = assertThrows(OpenSearchException.class, () -> SslParameters.loader(CertType.HTTP, settings, () -> true).load());
        assertThat(e.getMessage(), containsString("contains the ML-DSA signature schemes [mldsa65]"));
        assertThat(e.getMessage(), containsString("BouncyCastle FIPS provider (bc-fips), which does not implement ML-DSA"));
    }

    @Test
    public void classicalSchemesInFipsModeAreAllowed() {
        final var settings = Settings.builder().putList(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES, "rsa_pss_rsae_sha256").build();
        assertThat(SslParameters.loader(CertType.HTTP, settings, () -> true).load().signatureSchemes().usesMlDsa(), is(false));
    }

    @Test
    public void schemesTheProviderCannotUseAreDropped() throws Exception {
        final var schemes = schemes(true, "ecdsa_secp256r1_sha256", "ed448", "rsa_pss_rsae_sha256");
        // SunJSSE implements all three; check the order is kept.
        assertThat(
            schemes.resolve(SSLContext.getDefault(), TLS_1_3, TLS_1_3_CIPHERS),
            is(List.of("ecdsa_secp256r1_sha256", "ed448", "rsa_pss_rsae_sha256"))
        );
    }

    @Test
    public void mlDsaOnAProviderWithoutMlDsaFailsStartup() throws Exception {
        final var schemes = schemes(true, "mldsa65", "ecdsa_secp256r1_sha256");
        final var e = assertThrows(
            OpenSearchSecurityException.class,
            () -> schemes.resolve(SSLContext.getDefault(), TLS_1_3, TLS_1_3_CIPHERS)
        );
        assertThat(e.getMessage(), containsString("cannot use any of the ML-DSA signature schemes [mldsa65]"));
    }

    @Test
    public void mlDsaWithMlDsaProviderResolves() {
        final var schemes = schemes(true, "mldsa65", "ecdsa_secp256r1_sha256");
        assertThat(schemes.resolve(bouncyCastleContext(), TLS_1_3, TLS_1_3_CIPHERS), is(List.of("mldsa65", "ecdsa_secp256r1_sha256")));
    }

    @Test
    public void mlDsaOnlyFailsStartupWhileClassicalFallbackIsEnforced() {
        final var e = assertThrows(
            OpenSearchSecurityException.class,
            () -> schemes(true, "mldsa65").resolve(bouncyCastleContext(), TLS_1_3, TLS_1_3_CIPHERS)
        );
        assertThat(e.getMessage(), containsString("are ML-DSA only"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK));
        assertThat(schemes(false, "mldsa65").resolve(bouncyCastleContext(), TLS_1_3, TLS_1_3_CIPHERS), is(List.of("mldsa65")));
    }

    @Test
    public void mlDsaWithoutTls13FailsStartup() {
        final var e = assertThrows(
            OpenSearchSecurityException.class,
            () -> schemes(true, "mldsa65", "ecdsa_secp256r1_sha256").resolve(
                bouncyCastleContext(),
                List.of("TLSv1.2"),
                List.of("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
            )
        );
        assertThat(e.getMessage(), containsString("are TLS 1.3 only"));
        assertThat(e.getMessage(), containsString(SECURITY_SSL_HTTP_ENABLED_PROTOCOLS));
    }

    @Test
    public void probeRejectsAProviderThatIgnoresTheSchemes() {
        final var e = assertThrows(
            IllegalStateException.class,
            () -> SignatureSchemesProbe.usableSchemes(List.of(TlsSignatureScheme.MLDSA65), Set.of(0x0905, 0x0403))
        );
        assertThat(e.getMessage(), containsString("ignores the configured signature schemes"));
        assertThat(e.getMessage(), containsString("0x0403"));
        assertThat(
            SignatureSchemesProbe.usableSchemes(List.of(TlsSignatureScheme.MLDSA65, TlsSignatureScheme.ED25519), Set.of(0x0807)),
            is(List.of(TlsSignatureScheme.ED25519))
        );
    }

    private static SignatureSchemesConfiguration schemes(final boolean enforceClassicalFallback, final String... names) {
        return SignatureSchemesConfiguration.parse(SECURITY_SSL_HTTP_ENABLED_SIGNATURE_SCHEMES, List.of(names), enforceClassicalFallback);
    }

    private static SSLContext bouncyCastleContext() {
        try {
            final SSLContext context = SSLContext.getInstance("TLS", BouncyCastleJsse.get().jsseProvider());
            context.init(null, null, null);
            return context;
        } catch (final Exception e) {
            throw new AssertionError(e);
        }
    }
}
