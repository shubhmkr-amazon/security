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
 * An {@link SSLContext} that delegates to another context and sets TLS named groups on every {@link SSLEngine} it creates
 * and on its default parameters. It is handed to consumers that build their own engines from a context, such as
 * auxiliary transports and the Arrow Flight transport. It has no socket factories: sockets from the delegate's factories
 * would not get the named groups, so asking for one throws {@link UnsupportedOperationException}.
 * <p>
 * The groups live in the engine's {@link SSLParameters}. A consumer that changes parameters with a read-modify-write
 * ({@code getSSLParameters()}, change, {@code setSSLParameters()}) keeps them, as Netty and the gRPC and Arrow Flight
 * transports do. A consumer that calls {@code setSSLParameters()} with a fresh {@code new SSLParameters()} replaces the
 * engine's named groups with the provider defaults: a fresh instance reports {@code null} named groups, and SunJSSE
 * resets an engine to its default groups when given {@code null}. That removes the restriction for that engine, so such a
 * consumer must set the groups again after its own {@code setSSLParameters()} call, as
 * {@code SslContextHandler.createClientSSLEngine} does.
 */
final class NamedGroupsSSLContext extends SSLContext {

    NamedGroupsSSLContext(final SSLContext delegate, final List<String> namedGroups) {
        super(new Spi(delegate, List.copyOf(namedGroups)), delegate.getProvider(), delegate.getProtocol());
    }

    /**
     * Sets the named groups on the engine with a read-modify-write of its parameters. An empty list leaves the engine unchanged.
     */
    static SSLEngine applyNamedGroups(final SSLEngine engine, final List<String> namedGroups) {
        if (!namedGroups.isEmpty()) {
            final SSLParameters parameters = engine.getSSLParameters();
            parameters.setNamedGroups(namedGroups.toArray(new String[0]));
            engine.setSSLParameters(parameters);
        }
        return engine;
    }

    private static final class Spi extends SSLContextSpi {

        private final SSLContext delegate;
        private final List<String> namedGroups;

        private Spi(final SSLContext delegate, final List<String> namedGroups) {
            this.delegate = delegate;
            this.namedGroups = namedGroups;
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
                    + " from enabled_groups to SSL engines only and has no socket factories: create SSL engines instead"
            );
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return applyNamedGroups(delegate.createSSLEngine(), namedGroups);
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(final String host, final int port) {
            return applyNamedGroups(delegate.createSSLEngine(host, port), namedGroups);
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
            final SSLParameters parameters = delegate.getDefaultSSLParameters();
            parameters.setNamedGroups(namedGroups.toArray(new String[0]));
            return parameters;
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }
    }
}
