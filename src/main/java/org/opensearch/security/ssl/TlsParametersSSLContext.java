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

package org.opensearch.security.ssl;

import java.security.KeyManagementException;
import java.security.SecureRandom;
import java.util.List;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

/**
 * An {@link SSLContext} that delegates to another context and sets TLS named groups and signature schemes on every
 * {@link SSLEngine} it creates and on its default parameters. It is handed to consumers that build their own engines from a context, such as
 * auxiliary transports and the Arrow Flight transport. It has no socket factories: sockets from the delegate's factories
 * would not get them, so asking for one throws {@link UnsupportedOperationException}.
 * <p>
 * The groups and schemes live in the engine's {@link SSLParameters}. A consumer that changes parameters with a read-modify-write
 * ({@code getSSLParameters()}, change, {@code setSSLParameters()}) keeps them, as Netty and the gRPC and Arrow Flight
 * transports do. A consumer that calls {@code setSSLParameters()} with a fresh {@code new SSLParameters()} replaces the
 * engine's named groups and signature schemes with the provider defaults: a fresh instance reports {@code null} for both,
 * and SunJSSE resets an engine to its defaults when given {@code null}. That removes the restriction for that engine, so
 * such a consumer must set them again after its own {@code setSSLParameters()} call, as
 * {@code SslContextHandler.createClientSSLEngine} does.
 */
final class TlsParametersSSLContext extends SSLContext {

    TlsParametersSSLContext(final SSLContext delegate, final List<String> namedGroups, final List<String> signatureSchemes) {
        super(new Spi(delegate, List.copyOf(namedGroups), List.copyOf(signatureSchemes)), delegate.getProvider(), delegate.getProtocol());
    }

    /**
     * Sets the named groups and signature schemes on the engine with a read-modify-write of its parameters. An empty list
     * leaves that parameter of the engine unchanged.
     */
    static SSLEngine apply(final SSLEngine engine, final List<String> namedGroups, final List<String> signatureSchemes) {
        if (!namedGroups.isEmpty() || !signatureSchemes.isEmpty()) {
            engine.setSSLParameters(apply(engine.getSSLParameters(), namedGroups, signatureSchemes));
        }
        return engine;
    }

    private static SSLParameters apply(
        final SSLParameters parameters,
        final List<String> namedGroups,
        final List<String> signatureSchemes
    ) {
        if (!namedGroups.isEmpty()) {
            parameters.setNamedGroups(namedGroups.toArray(new String[0]));
        }
        if (!signatureSchemes.isEmpty()) {
            parameters.setSignatureSchemes(signatureSchemes.toArray(new String[0]));
        }
        return parameters;
    }

    private static final class Spi extends SSLContextSpi {

        private final SSLContext delegate;
        private final List<String> namedGroups;
        private final List<String> signatureSchemes;

        private Spi(final SSLContext delegate, final List<String> namedGroups, final List<String> signatureSchemes) {
            this.delegate = delegate;
            this.namedGroups = namedGroups;
            this.signatureSchemes = signatureSchemes;
        }

        @Override
        protected void engineInit(final KeyManager[] km, final TrustManager[] tm, final SecureRandom sr) throws KeyManagementException {
            delegate.init(km, tm, sr);
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            throw socketsUnsupported();
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            throw socketsUnsupported();
        }

        private UnsupportedOperationException socketsUnsupported() {
            return new UnsupportedOperationException(
                "This SSL context applies the TLS named groups "
                    + namedGroups
                    + " and signature schemes "
                    + signatureSchemes
                    + " from enabled_groups and enabled_signature_schemes to SSL engines only and has no socket factories:"
                    + " create SSL engines instead"
            );
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return apply(delegate.createSSLEngine(), namedGroups, signatureSchemes);
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(final String host, final int port) {
            return apply(delegate.createSSLEngine(host, port), namedGroups, signatureSchemes);
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return delegate.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return delegate.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return apply(delegate.getDefaultSSLParameters(), namedGroups, signatureSchemes);
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }
    }
}
