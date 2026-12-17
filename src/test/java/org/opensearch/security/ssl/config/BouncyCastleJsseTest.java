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

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import javax.net.ssl.SSLContext;

import org.junit.Test;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.hamcrest.Matchers.startsWith;

/**
 * Checks that the relocated BouncyCastle in the plugin works: relocation rewrites the class names the providers register
 * as strings, so the services resolve to relocated classes, and the providers are not registered globally.
 */
public class BouncyCastleJsseTest {

    private static final String RELOCATED = "org.opensearch.security.shaded.bouncycastle.";

    private final Provider crypto = BouncyCastleJsse.get().cryptoProvider();
    private final Provider jsse = BouncyCastleJsse.get().jsseProvider();

    @Test
    public void providersAreRelocatedAndNotRegistered() {
        assertThat(crypto.getClass().getName(), startsWith(RELOCATED));
        assertThat(jsse.getClass().getName(), startsWith(RELOCATED));
        assertThat(crypto.getName(), is("BC"));
        assertThat(jsse.getName(), is("BCJSSE"));
        // A provider registered under these names would be the core's BC FIPS one or none, never the plugin's.
        assertThat(Security.getProvider("BC"), is(nullValue()));
        assertThat(Security.getProvider("BCJSSE"), is(nullValue()));
        assertThat(Arrays.asList(Security.getProviders()), not(org.hamcrest.Matchers.hasItem(sameInstance(crypto))));
    }

    @Test
    public void mlDsaServicesResolveToRelocatedClasses() {
        final List<String> classNames = List.of(
            crypto.getService("KeyPairGenerator", "ML-DSA-65").getClassName(),
            crypto.getService("KeyFactory", "ML-DSA-65").getClassName(),
            crypto.getService("Signature", "ML-DSA-65").getClassName(),
            crypto.getService("KEM", "ML-KEM-768") == null ? RELOCATED : crypto.getService("KEM", "ML-KEM-768").getClassName(),
            jsse.getService("SSLContext", "TLS").getClassName(),
            jsse.getService("KeyManagerFactory", "PKIX").getClassName(),
            jsse.getService("TrustManagerFactory", "PKIX").getClassName()
        );
        assertThat(classNames, everyItem(startsWith(RELOCATED)));
    }

    @Test
    public void mlDsaKeyGenerationSigningAndKeyFactoryWork() throws Exception {
        final KeyPair keyPair = MlDsaCertificates.mlDsaKeyPair();
        assertThat(keyPair.getPrivate().getClass().getName(), startsWith(RELOCATED));
        assertThat(keyPair.getPublic().getAlgorithm(), is("ML-DSA-65"));

        final byte[] message = "opensearch".getBytes(StandardCharsets.UTF_8);
        final Signature signer = Signature.getInstance("ML-DSA-65", crypto);
        signer.initSign(keyPair.getPrivate());
        signer.update(message);
        final byte[] signature = signer.sign();

        final KeyFactory keyFactory = KeyFactory.getInstance("ML-DSA", crypto);
        final var publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic().getEncoded()));
        keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()));
        final Signature verifier = Signature.getInstance("ML-DSA-65", crypto);
        verifier.initVerify(publicKey);
        verifier.update(message);
        assertThat(verifier.verify(signature), is(true));
        assertThat(BouncyCastleJsse.isMlDsa(publicKey), is(true));
        assertThat(BouncyCastleJsse.isMlDsaPrivateKey(keyPair.getPrivate().getEncoded()), is(true));
        assertThat(BouncyCastleJsse.isMlDsa(MlDsaCertificates.ecKeyPair().getPublic()), is(false));
    }

    @Test
    public void jsseOffersMlDsaAndHybridKeyExchangeWhenConfigured() throws Exception {
        final SSLContext context = SSLContext.getInstance("TLS", jsse);
        context.init(null, null, null);
        assertThat(
            SignatureSchemesProbe.usableSchemes(
                context,
                List.of(TlsSignatureScheme.MLDSA65, TlsSignatureScheme.ECDSA_SECP256R1_SHA256),
                List.of("TLSv1.3"),
                List.of("TLS_AES_128_GCM_SHA256")
            ),
            is(List.of(TlsSignatureScheme.MLDSA65, TlsSignatureScheme.ECDSA_SECP256R1_SHA256))
        );
        assertThat(
            NamedGroupsProbe.usableGroups(
                context,
                List.of(TlsNamedGroup.X25519MLKEM768, TlsNamedGroup.X25519),
                List.of("TLSv1.3"),
                List.of("TLS_AES_128_GCM_SHA256")
            ),
            is(List.of(TlsNamedGroup.X25519MLKEM768, TlsNamedGroup.X25519))
        );
    }

    @Test
    public void sunJsseDoesNotOfferMlDsa() throws Exception {
        final var usable = SignatureSchemesProbe.usableSchemes(
            SSLContext.getDefault(),
            List.of(TlsSignatureScheme.MLDSA65, TlsSignatureScheme.ECDSA_SECP256R1_SHA256),
            List.of("TLSv1.3"),
            List.of("TLS_AES_128_GCM_SHA256")
        );
        assertThat(Set.copyOf(usable), is(Set.of(TlsSignatureScheme.ECDSA_SECP256R1_SHA256)));
    }
}
