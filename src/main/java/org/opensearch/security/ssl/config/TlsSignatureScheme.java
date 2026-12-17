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
 * The TLS signature schemes that {@code enabled_signature_schemes} accepts, with their JSSE names and their code points in
 * the IANA TLS SignatureScheme registry.
 */
public enum TlsSignatureScheme {
    // Post-quantum ML-DSA (FIPS 204). TLS 1.3 only. SunJSSE does not implement them; the BouncyCastle JSSE provider does.
    MLDSA44("mldsa44", 0x0904, true),
    MLDSA65("mldsa65", 0x0905, true),
    MLDSA87("mldsa87", 0x0906, true),
    // Classical schemes.
    ECDSA_SECP256R1_SHA256("ecdsa_secp256r1_sha256", 0x0403, false),
    ECDSA_SECP384R1_SHA384("ecdsa_secp384r1_sha384", 0x0503, false),
    ECDSA_SECP521R1_SHA512("ecdsa_secp521r1_sha512", 0x0603, false),
    ED25519("ed25519", 0x0807, false),
    ED448("ed448", 0x0808, false),
    RSA_PSS_RSAE_SHA256("rsa_pss_rsae_sha256", 0x0804, false),
    RSA_PSS_RSAE_SHA384("rsa_pss_rsae_sha384", 0x0805, false),
    RSA_PSS_RSAE_SHA512("rsa_pss_rsae_sha512", 0x0806, false),
    RSA_PSS_PSS_SHA256("rsa_pss_pss_sha256", 0x0809, false),
    RSA_PSS_PSS_SHA384("rsa_pss_pss_sha384", 0x080a, false),
    RSA_PSS_PSS_SHA512("rsa_pss_pss_sha512", 0x080b, false),
    RSA_PKCS1_SHA256("rsa_pkcs1_sha256", 0x0401, false),
    RSA_PKCS1_SHA384("rsa_pkcs1_sha384", 0x0501, false),
    RSA_PKCS1_SHA512("rsa_pkcs1_sha512", 0x0601, false),
    ECDSA_SHA1("ecdsa_sha1", 0x0203, false),
    RSA_PKCS1_SHA1("rsa_pkcs1_sha1", 0x0201, false);

    private final String jsseName;
    private final int codePoint;
    private final boolean mlDsa;

    TlsSignatureScheme(final String jsseName, final int codePoint, final boolean mlDsa) {
        this.jsseName = jsseName;
        this.codePoint = codePoint;
        this.mlDsa = mlDsa;
    }

    /** The name JSSE uses in {@code SSLParameters.setSignatureSchemes}, which is also the canonical spelling of the setting. */
    public String jsseName() {
        return jsseName;
    }

    public int codePoint() {
        return codePoint;
    }

    public boolean isMlDsa() {
        return mlDsa;
    }

    /** The scheme with the given name, matched case-insensitively, or empty if the name is not known. */
    public static Optional<TlsSignatureScheme> fromName(final String name) {
        final String key = name.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(values()).filter(scheme -> scheme.jsseName.equals(key)).findFirst();
    }

    @Override
    public String toString() {
        return jsseName;
    }
}
