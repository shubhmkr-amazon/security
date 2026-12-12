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

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.OpenSearchSecurityException;

import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_GROUPS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.ENABLED_PROTOCOLS;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK;
import static org.opensearch.security.ssl.util.SSLConfigConstants.SSL_AUX_PREFIX;

/**
 * The {@code enabled_groups} of one TLS layer: the configured groups and the rules that turn them into the groups its
 * engines use.
 *
 * @param settingKey the full key of the layer's {@code enabled_groups} setting, used in messages
 * @param configured the configured groups in canonical spelling, without duplicates; empty when the setting is not set
 * @param enforceClassicalFallback the value of {@code plugins.security.ssl.enforce_classical_fallback}
 */
public record NamedGroupsConfiguration(String settingKey, List<TlsNamedGroup> configured, boolean enforceClassicalFallback) {

    private static final Logger LOGGER = LogManager.getLogger(NamedGroupsConfiguration.class);

    private static final String TLS_1_3 = "TLSv1.3";

    public NamedGroupsConfiguration {
        configured = List.copyOf(configured);
    }

    /**
     * Parses the configured names. An unknown name fails startup; names match case-insensitively.
     */
    static NamedGroupsConfiguration parse(final String settingKey, final List<String> names, final boolean enforceClassicalFallback) {
        final List<TlsNamedGroup> groups = new ArrayList<>();
        for (final String name : names) {
            final TlsNamedGroup group = TlsNamedGroup.fromName(name)
                .orElseThrow(
                    () -> new OpenSearchSecurityException(
                        "Unknown TLS named group [" + name + "] in " + settingKey + ". Known groups: " + List.of(TlsNamedGroup.values())
                    )
                );
            if (!groups.contains(group)) {
                groups.add(group);
            }
        }
        return new NamedGroupsConfiguration(settingKey, groups, enforceClassicalFallback);
    }

    public boolean isSet() {
        return !configured.isEmpty();
    }

    private boolean isAuxiliaryLayer() {
        return settingKey.startsWith(SSL_AUX_PREFIX);
    }

    /**
     * Returns the groups that engines of {@code context} use, as JSSE names in preference order, or an empty list when the
     * setting is not set and engines keep the provider default. Fails startup when:
     * <ul>
     *   <li>the provider cannot be checked, or none of the groups can be used with the layer's protocols and cipher
     *       suites; groups it cannot use are dropped with a warning;</li>
     *   <li>the groups contain a hybrid group but the provider can use none of them, so the layer would silently get no
     *       post-quantum key exchange;</li>
     *   <li>the remaining groups contain no classical group on an auxiliary layer: OpenSearch core sets the protocols of
     *       auxiliary transports itself and does not apply their {@code enabled_protocols}, so TLS 1.2 stays enabled and
     *       would negotiate classical (finite-field) DHE;</li>
     *   <li>the remaining groups contain no classical group while {@code enforce_classical_fallback} is true, because
     *       peers and clients without post-quantum support could not connect;</li>
     *   <li>the remaining groups contain no classical group and the layer enables a protocol other than TLS 1.3:
     *       hybrid groups are TLS 1.3 only, so TLS 1.2 would negotiate classical (finite-field) DHE.</li>
     * </ul>
     */
    public List<String> resolve(final SSLContext context, final List<String> protocols, final List<String> cipherSuites) {
        if (!isSet()) {
            return List.of();
        }
        final List<TlsNamedGroup> usable;
        try {
            usable = NamedGroupsProbe.usableGroups(context, configured, protocols, cipherSuites);
        } catch (final SSLException | RuntimeException e) {
            throw new OpenSearchSecurityException(
                "Unable to use the TLS named groups "
                    + configured
                    + " in "
                    + settingKey
                    + " with protocols "
                    + protocols
                    + " and the layer's cipher suites: "
                    + e.getMessage(),
                e
            );
        }
        if (usable.isEmpty()) {
            throw new OpenSearchSecurityException(
                "None of the TLS named groups "
                    + configured
                    + " in "
                    + settingKey
                    + " can be used by the JSSE provider with protocols "
                    + protocols
                    + " and the layer's cipher suites"
            );
        }
        final List<TlsNamedGroup> dropped = configured.stream().filter(group -> !usable.contains(group)).collect(Collectors.toList());
        if (!dropped.isEmpty()) {
            LOGGER.warn(
                "Ignoring TLS named groups {} in {}: the JSSE provider cannot use them with protocols {} and the layer's cipher suites",
                dropped,
                settingKey,
                protocols
            );
        }

        if (configured.stream().anyMatch(TlsNamedGroup::isHybrid) && usable.stream().noneMatch(TlsNamedGroup::isHybrid)) {
            throw new OpenSearchSecurityException(
                "The JSSE provider cannot use any of the post-quantum TLS named groups "
                    + dropped.stream().filter(TlsNamedGroup::isHybrid).collect(Collectors.toList())
                    + " in "
                    + settingKey
                    + " with protocols "
                    + protocols
                    + " and the layer's cipher suites, so the layer would use only the classical groups "
                    + usable
                    + ". Use a JDK whose JSSE provider supports them and enable TLSv1.3 with a TLS 1.3 cipher suite,"
                    + " or remove the post-quantum groups from "
                    + settingKey
            );
        }

        if (usable.stream().allMatch(TlsNamedGroup::isHybrid)) {
            final String droppedNote = dropped.isEmpty()
                ? ""
                : " after the JSSE provider could not use " + dropped + " with protocols " + protocols;
            if (isAuxiliaryLayer()) {
                throw new OpenSearchSecurityException(
                    "The TLS named groups "
                        + usable
                        + " left in "
                        + settingKey
                        + droppedNote
                        + " contain no classical group, which auxiliary transports do not support yet: OpenSearch core"
                        + " does not apply "
                        + settingKey.replace(ENABLED_GROUPS, ENABLED_PROTOCOLS)
                        + " to auxiliary transports and keeps TLS 1.2 enabled, and TLS 1.2 would negotiate classical"
                        + " (finite-field) DHE. Add a classical group to "
                        + settingKey
                );
            }
            if (enforceClassicalFallback) {
                throw new OpenSearchSecurityException(
                    "The TLS named groups "
                        + usable
                        + " left in "
                        + settingKey
                        + droppedNote
                        + " contain no classical group, so peers and clients without post-quantum support cannot connect."
                        + " Add a classical group that the JSSE provider supports, or set "
                        + SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK
                        + " to false to allow post-quantum-only key exchange"
                );
            }
            if (!protocols.equals(List.of(TLS_1_3))) {
                throw new OpenSearchSecurityException(
                    "The TLS named groups "
                        + usable
                        + " left in "
                        + settingKey
                        + droppedNote
                        + " are post-quantum only, but the layer also enables "
                        + protocols.stream().filter(protocol -> !TLS_1_3.equals(protocol)).collect(Collectors.toList())
                        + ". Post-quantum groups are TLS 1.3 only, and TLS 1.2 would negotiate classical (finite-field) DHE."
                        + " Set "
                        + settingKey.replace(ENABLED_GROUPS, ENABLED_PROTOCOLS)
                        + " to [\"TLSv1.3\"]"
                );
            }
            LOGGER.warn(
                "The TLS named groups {} in {} are post-quantum only ({} is false):"
                    + " peers and clients without post-quantum support cannot connect",
                usable,
                settingKey,
                SECURITY_SSL_ENFORCE_CLASSICAL_FALLBACK
            );
        }
        return usable.stream().map(TlsNamedGroup::jsseName).collect(Collectors.toUnmodifiableList());
    }
}
