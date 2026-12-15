/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file to be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security;

import java.util.Map;

import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;

import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.bulk.BulkRequestBuilder;
import org.opensearch.common.settings.Settings;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.opensearch.action.support.WriteRequest.RefreshPolicy.IMMEDIATE;
import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;

/**
 * Verifies that field masking is applied consistently across all query and aggregation paths that
 * resolve values through {@code lookupTerm} on doc-values wrappers, including {@code term} queries
 * on doc-values-only fields and {@code terms} aggregations with {@code global_ordinals} execution.
 */
public class FieldMaskingLookupTermIntegrationTest {

    static final String INDEX = "fmlookupterm";

    static final User FULL = new User("full_reader").roles(
        new Role("full_reader").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").on(INDEX)
    );

    static final User MASKED = new User("masked_reader").roles(
        new Role("masked_reader").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .maskedFields("secret_dv", "secret_idx")
            .on(INDEX)
    );

    @ClassRule
    public static final LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
        .anonymousAuth(false)
        .authc(AUTHC_HTTPBASIC_INTERNAL)
        .users(FULL, MASKED)
        .build();

    @BeforeClass
    public static void setupIndex() {
        try (Client client = cluster.getInternalNodeClient()) {
            client.admin()
                .indices()
                .create(
                    new CreateIndexRequest(INDEX).settings(
                        Settings.builder().put("index.number_of_shards", 1).put("index.number_of_replicas", 0)
                    ).mapping("""
                        {
                          "properties": {
                            "secret_dv":  {"type": "keyword", "index": false, "doc_values": true},
                            "secret_idx": {"type": "keyword"},
                            "name":       {"type": "keyword"}
                          }
                        }""")
                )
                .actionGet();
            BulkRequestBuilder bulk = client.prepareBulk().setRefreshPolicy(IMMEDIATE);
            for (String v : new String[] { "alice", "bob", "carol" }) {
                bulk.add(client.prepareIndex(INDEX).setId(v).setSource(Map.of("secret_dv", v, "secret_idx", v, "name", "n_" + v)));
            }
            assertThat(bulk.get().hasFailures(), equalTo(false));
        }
    }

    private static int hits(User user, String query) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            TestRestClient.HttpResponse r = client.postJson(INDEX + "/_search?size=0&track_total_hits=true", "{\"query\":" + query + "}");
            assertThat(r.getBody(), r.getStatusCode(), equalTo(200));
            return r.getIntFromJsonBody("/hits/total/value");
        }
    }

    private static String aggBody(User user, String body) {
        try (TestRestClient client = cluster.getRestClient(user)) {
            TestRestClient.HttpResponse r = client.postJson(INDEX + "/_search?size=0", body);
            assertThat(r.getBody(), r.getStatusCode(), equalTo(200));
            return r.getBody();
        }
    }

    // --- control: unrestricted user matches raw values ---

    @Test
    public void control_fullUserMatchesRawValues() {
        assertThat(hits(FULL, "{\"term\":{\"secret_dv\":\"alice\"}}"), equalTo(1));
        assertThat(hits(FULL, "{\"term\":{\"secret_idx\":\"alice\"}}"), equalTo(1));
    }

    // --- control: indexed masked field ---

    @Test
    public void control_masked_indexedField_termQuery() {
        assertThat(hits(MASKED, "{\"term\":{\"secret_idx\":\"alice\"}}"), equalTo(0));
    }

    @Test
    public void control_masked_indexedField_rangeQuery() {
        assertThat(hits(MASKED, "{\"range\":{\"secret_idx\":{\"gte\":\"a\",\"lt\":\"b\"}}}"), equalTo(0));
    }

    // --- doc-values-only masked field: lookupTerm path ---

    @Test
    public void masked_dvOnly_termQuery() {
        assertThat(hits(MASKED, "{\"term\":{\"secret_dv\":\"alice\"}}"), equalTo(0));
    }

    @Test
    public void masked_dvOnly_rangeQuery() {
        assertThat(hits(MASKED, "{\"range\":{\"secret_dv\":{\"gte\":\"a\",\"lt\":\"b\"}}}"), equalTo(0));
    }

    @Test
    public void masked_dvOnly_prefixQuery() {
        assertThat(hits(MASKED, "{\"prefix\":{\"secret_dv\":\"ali\"}}"), equalTo(0));
    }

    @Test
    public void masked_dvOnly_regexpQuery() {
        assertThat(hits(MASKED, "{\"regexp\":{\"secret_dv\":\"al.*\"}}"), equalTo(0));
    }

    // --- terms aggregation with include filter: global_ordinals uses lookupTerm to map include values ---

    @Test
    public void control_masked_topLevelTerms_includeRegex() {
        String body = aggBody(MASKED, """
            {"aggs":{"t":{"terms":{"field":"secret_idx","include":"al.*"}}}}""");
        assertThat(body, body.contains("\"doc_count\":1"), equalTo(false));
    }

    @Test
    public void masked_subAggTerms_globalOrdinals_includeRegex() {
        String body = aggBody(
            MASKED,
            """
                {"aggs":{"f":{"filter":{"match_all":{}},"aggs":{"t":{"terms":{"field":"secret_idx","include":"al.*","execution_hint":"global_ordinals"}}}}}}"""
        );
        assertThat(body, body.contains("\"buckets\":[]"), equalTo(true));
    }

    @Test
    public void masked_subAggTerms_globalOrdinals_includeExact() {
        String body = aggBody(
            MASKED,
            """
                {"aggs":{"f":{"filter":{"match_all":{}},"aggs":{"t":{"terms":{"field":"secret_idx","include":["alice"],"execution_hint":"global_ordinals"}}}}}}"""
        );
        assertThat(body, body.contains("\"buckets\":[]"), equalTo(true));
    }
}
