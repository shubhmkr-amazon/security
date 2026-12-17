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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collections;
import java.util.Set;
import java.util.function.BooleanSupplier;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.KeyManagerFactorySpi;
import javax.net.ssl.ManagerFactoryParameters;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManagerFactory;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchException;
import org.opensearch.common.crypto.FipsApprovedOnlyMode;
import org.opensearch.security.shaded.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.opensearch.security.shaded.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.opensearch.security.shaded.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.opensearch.security.shaded.bouncycastle.jce.provider.BouncyCastleProvider;
import org.opensearch.security.shaded.bouncycastle.jsse.BCX509ExtendedKeyManager;
import org.opensearch.security.shaded.bouncycastle.jsse.BCX509Key;
import org.opensearch.security.shaded.bouncycastle.jsse.provider.BouncyCastleJsseProvider;
import org.opensearch.security.support.FipsMode;

/**
 * The non-FIPS BouncyCastle JSSE provider that TLS layers using ML-DSA run on.
 * <p>
 * SunJSSE implements hybrid ML-KEM key exchange (JDK builds with JEP 527) but no ML-DSA TLS signature scheme, so a layer
 * that authenticates with ML-DSA certificates uses the BouncyCastle JSSE provider instead. The plugin carries
 * BouncyCastle relocated into its own package, because OpenSearch core ships the BouncyCastle FIPS jars in the
 * {@code org.bouncycastle} packages. The providers are instantiated here and never registered with
 * {@link java.security.Security}: the JSSE provider is handed to the TLS contexts of the layers that need it, and its
 * cryptography is pinned to the BouncyCastle provider instance, so neither the JDK's ML-KEM and ML-DSA nor any other
 * registered provider takes part in its handshakes. Every other layer keeps SunJSSE.
 * <p>
 * The key and trust material of such a layer is converted into BouncyCastle objects: BouncyCastle signs only with its
 * own ML-DSA keys, and its key manager selects certificates by the key algorithm names its own keys report.
 */
public final class BouncyCastleJsse {

    private static final Logger LOGGER = LogManager.getLogger(BouncyCastleJsse.class);

    private static final String STORE_TYPE = "PKCS12";

    // The SubjectPublicKeyInfo algorithms of ML-DSA keys (FIPS 204).
    private static final Set<String> ML_DSA_KEY_OIDS = Set.of(
        NISTObjectIdentifiers.id_ml_dsa_44.getId(),
        NISTObjectIdentifiers.id_ml_dsa_65.getId(),
        NISTObjectIdentifiers.id_ml_dsa_87.getId()
    );

    /** FIPS mode as the plugin and OpenSearch core see it: {@code OPENSEARCH_FIPS_MODE=true}, or BC FIPS in approved-only mode. */
    public static final BooleanSupplier FIPS_MODE = () -> FipsMode.isEnabled() || FipsApprovedOnlyMode.isActive();

    private static final class Holder {
        private static final BouncyCastleJsse INSTANCE = new BouncyCastleJsse();
    }

    private final Provider cryptoProvider;

    private final Provider jsseProvider;

    private BouncyCastleJsse() {
        this.cryptoProvider = new BouncyCastleProvider();
        this.jsseProvider = new BouncyCastleJsseProvider(cryptoProvider);
    }

    /** The provider instances, created on first use. Never call this in FIPS mode. */
    public static BouncyCastleJsse get() {
        return Holder.INSTANCE;
    }

    /** The relocated BouncyCastle JSSE provider, with its cryptography pinned to {@link #cryptoProvider()}. */
    public Provider jsseProvider() {
        return jsseProvider;
    }

    /** The relocated BouncyCastle provider that implements the JSSE provider's cryptography. */
    public Provider cryptoProvider() {
        return cryptoProvider;
    }

    /** Whether the certificate carries an ML-DSA public key. It reads the key's algorithm identifier, so any JDK can tell. */
    public static boolean isMlDsa(final X509Certificate certificate) {
        return isMlDsa(certificate.getPublicKey());
    }

    static boolean isMlDsa(final PublicKey publicKey) {
        final byte[] encoded = publicKey.getEncoded();
        if (encoded == null) {
            return false;
        }
        try {
            return ML_DSA_KEY_OIDS.contains(SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm().getAlgorithm().getId());
        } catch (final IllegalArgumentException e) {
            return false;
        }
    }

    /** Whether the DER bytes are a PKCS#8 ML-DSA private key. */
    static boolean isMlDsaPrivateKey(final byte[] pkcs8) {
        try {
            return ML_DSA_KEY_OIDS.contains(PrivateKeyInfo.getInstance(pkcs8).getPrivateKeyAlgorithm().getAlgorithm().getId());
        } catch (final IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * A BouncyCastle key manager factory for the key entries of {@code keyStore}, with keys and certificates converted to
     * BouncyCastle objects. Its key managers pick, for each handshake, the entry whose key fits the signature schemes the
     * peer offers, so a store with an RSA or EC entry and an ML-DSA entry serves classical and ML-DSA peers alike.
     */
    public KeyManagerFactory keyManagerFactory(final KeyStore keyStore, final char[] password) {
        try {
            final KeyStore converted = newStore();
            for (final String alias : Collections.list(keyStore.aliases())) {
                if (!keyStore.isKeyEntry(alias)) {
                    continue;
                }
                final Key key = keyStore.getKey(alias, password);
                final Certificate[] chain = keyStore.getCertificateChain(alias);
                if (!(key instanceof PrivateKey) || chain == null) {
                    continue;
                }
                converted.setKeyEntry(alias, convert((PrivateKey) key), password, convert(chain));
            }
            final KeyManagerFactory factory = KeyManagerFactory.getInstance("PKIX", jsseProvider);
            factory.init(converted, password);
            return new LoggingKeyManagerFactory(factory);
        } catch (final GeneralSecurityException | IOException e) {
            throw new OpenSearchException("Failed to create the BouncyCastle key manager factory", e);
        }
    }

    /**
     * A BouncyCastle trust manager factory for the certificates of {@code trustStore}, converted to BouncyCastle
     * objects, so certificate paths with ML-DSA signatures are verified by BouncyCastle. A {@code null} store leaves the
     * provider default trust.
     */
    public TrustManagerFactory trustManagerFactory(final KeyStore trustStore) {
        try {
            final TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX", jsseProvider);
            if (trustStore == null) {
                factory.init((KeyStore) null);
                return factory;
            }
            final KeyStore converted = newStore();
            for (final String alias : Collections.list(trustStore.aliases())) {
                final Certificate certificate = trustStore.getCertificate(alias);
                if (certificate != null) {
                    converted.setCertificateEntry(alias, convert(certificate));
                }
            }
            factory.init(converted);
            return factory;
        } catch (final GeneralSecurityException | IOException e) {
            throw new OpenSearchException("Failed to create the BouncyCastle trust manager factory", e);
        }
    }

    private KeyStore newStore() throws GeneralSecurityException, IOException {
        // The BouncyCastle PKCS12 store keeps the key and certificate objects it is given until it is written out,
        // which never happens here. A JDK store would encode them and hand back JDK keys again.
        final KeyStore store = KeyStore.getInstance(STORE_TYPE, cryptoProvider);
        store.load(null, null);
        return store;
    }

    private PrivateKey convert(final PrivateKey key) throws IOException {
        final byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new OpenSearchException(
                "The " + key.getAlgorithm() + " private key cannot be exported, so the BouncyCastle JSSE provider cannot sign with it"
            );
        }
        // The key converters belong to the BouncyCastle provider class and are registered by its constructor.
        final PrivateKey converted = BouncyCastleProvider.getPrivateKey(PrivateKeyInfo.getInstance(encoded));
        // BouncyCastle signs with the standard RSA and EC key interfaces of other providers as well.
        return converted != null ? converted : key;
    }

    private Certificate[] convert(final Certificate[] chain) throws GeneralSecurityException {
        final Certificate[] converted = new Certificate[chain.length];
        for (int i = 0; i < chain.length; i++) {
            converted[i] = convert(chain[i]);
        }
        return converted;
    }

    private Certificate convert(final Certificate certificate) throws GeneralSecurityException {
        return CertificateFactory.getInstance("X.509", cryptoProvider)
            .generateCertificate(new ByteArrayInputStream(certificate.getEncoded()));
    }

    /**
     * Hands out the key managers of a BouncyCastle key manager factory wrapped so that the certificate each handshake
     * uses is logged at debug level, which shows which entry of a dual-certificate store a peer got.
     */
    private static final class LoggingKeyManagerFactory extends KeyManagerFactory {
        LoggingKeyManagerFactory(final KeyManagerFactory delegate) {
            super(new LoggingKeyManagerFactorySpi(delegate), delegate.getProvider(), delegate.getAlgorithm());
        }
    }

    private static final class LoggingKeyManagerFactorySpi extends KeyManagerFactorySpi {
        private final KeyManager[] keyManagers;

        LoggingKeyManagerFactorySpi(final KeyManagerFactory delegate) {
            this.keyManagers = Arrays.stream(delegate.getKeyManagers())
                .map(km -> km instanceof BCX509ExtendedKeyManager bc ? new LoggingKeyManager(bc) : km)
                .toArray(KeyManager[]::new);
        }

        @Override
        protected void engineInit(final KeyStore ks, final char[] password) {
            throw new UnsupportedOperationException("already initialized");
        }

        @Override
        protected void engineInit(final ManagerFactoryParameters spec) {
            throw new UnsupportedOperationException("already initialized");
        }

        @Override
        protected KeyManager[] engineGetKeyManagers() {
            return keyManagers.clone();
        }
    }

    private static final class LoggingKeyManager extends BCX509ExtendedKeyManager {
        private final BCX509ExtendedKeyManager delegate;

        LoggingKeyManager(final BCX509ExtendedKeyManager delegate) {
            this.delegate = delegate;
        }

        private static BCX509Key logged(final String side, final BCX509Key key) {
            if (LOGGER.isDebugEnabled()) {
                if (key == null) {
                    LOGGER.debug("TLS {} found no certificate for the peer's signature schemes", side);
                } else {
                    final X509Certificate leaf = key.getCertificateChain()[0];
                    LOGGER.debug(
                        "TLS {} uses the {} certificate {} ({} key)",
                        side,
                        key.getKeyType(),
                        leaf.getSubjectX500Principal().getName(),
                        leaf.getPublicKey().getAlgorithm()
                    );
                }
            }
            return key;
        }

        @Override
        public BCX509Key chooseEngineServerKeyBC(final String[] keyTypes, final Principal[] issuers, final SSLEngine engine) {
            return logged("server", delegate.chooseEngineServerKeyBC(keyTypes, issuers, engine));
        }

        @Override
        public BCX509Key chooseEngineClientKeyBC(final String[] keyTypes, final Principal[] issuers, final SSLEngine engine) {
            return logged("client", delegate.chooseEngineClientKeyBC(keyTypes, issuers, engine));
        }

        @Override
        public BCX509Key chooseServerKeyBC(final String[] keyTypes, final Principal[] issuers, final Socket socket) {
            return logged("server", delegate.chooseServerKeyBC(keyTypes, issuers, socket));
        }

        @Override
        public BCX509Key chooseClientKeyBC(final String[] keyTypes, final Principal[] issuers, final Socket socket) {
            return logged("client", delegate.chooseClientKeyBC(keyTypes, issuers, socket));
        }

        @Override
        protected BCX509Key getKeyBC(final String keyType, final String alias) {
            final PrivateKey privateKey = delegate.getPrivateKey(alias);
            final X509Certificate[] chain = delegate.getCertificateChain(alias);
            if (privateKey == null || chain == null || chain.length == 0) {
                return null;
            }
            return new BCX509Key() {
                @Override
                public X509Certificate[] getCertificateChain() {
                    return chain.clone();
                }

                @Override
                public String getKeyType() {
                    return keyType;
                }

                @Override
                public PrivateKey getPrivateKey() {
                    return privateKey;
                }
            };
        }

        @Override
        public String[] getClientAliases(final String keyType, final Principal[] issuers) {
            return delegate.getClientAliases(keyType, issuers);
        }

        @Override
        public String chooseClientAlias(final String[] keyType, final Principal[] issuers, final Socket socket) {
            return delegate.chooseClientAlias(keyType, issuers, socket);
        }

        @Override
        public String[] getServerAliases(final String keyType, final Principal[] issuers) {
            return delegate.getServerAliases(keyType, issuers);
        }

        @Override
        public String chooseServerAlias(final String keyType, final Principal[] issuers, final Socket socket) {
            return delegate.chooseServerAlias(keyType, issuers, socket);
        }

        @Override
        public String chooseEngineClientAlias(final String[] keyType, final Principal[] issuers, final SSLEngine engine) {
            return delegate.chooseEngineClientAlias(keyType, issuers, engine);
        }

        @Override
        public String chooseEngineServerAlias(final String keyType, final Principal[] issuers, final SSLEngine engine) {
            return delegate.chooseEngineServerAlias(keyType, issuers, engine);
        }

        @Override
        public X509Certificate[] getCertificateChain(final String alias) {
            return delegate.getCertificateChain(alias);
        }

        @Override
        public PrivateKey getPrivateKey(final String alias) {
            return delegate.getPrivateKey(alias);
        }
    }

    /** Fails startup with the reason FIPS mode cannot use ML-DSA. */
    public static OpenSearchException mlDsaUnavailableInFipsMode(final String what) {
        return new OpenSearchException(
            what
                + ", but FIPS mode is enabled. FIPS mode runs TLS on the BouncyCastle FIPS provider (bc-fips), which does not"
                + " implement ML-DSA, and the security plugin uses its non-FIPS BouncyCastle provider only outside FIPS mode."
                + " Remove the ML-DSA configuration, or run without FIPS mode"
        );
    }
}
