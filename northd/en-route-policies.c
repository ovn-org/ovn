/*
 * Copyright (c) 2026, Red Hat, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include <config.h>

#include "en-datapath-logical-router.h"
#include "en-route-policies.h"
#include "lflow-mgr.h"
#include "northd.h"
#include "ovn-nb-idl.h"

#include "openvswitch/vlog.h"

VLOG_DEFINE_THIS_MODULE(en_route_policies);

static struct route_policy *
route_policies_lookup(struct hmap *route_policies, size_t hash,
                      const struct nbrec_logical_router_policy *rule)
{
    struct route_policy *rp;
    HMAP_FOR_EACH_WITH_HASH (rp, key_node, hash, route_policies) {
        if (rp->rule == rule) {
            return rp;
        }
    }

    return NULL;
}

static bool
policy_chain_id(struct simap *chain_ids, const char *chain_name, uint32_t *id)
{
    if (chain_name && *chain_name) {
        *id = simap_get(chain_ids, chain_name);
        return true;
    }

    return false;
}

static void
policy_chain_add(struct simap *chain_ids, const char *chain_name)
{
    uint32_t id = simap_count(chain_ids) + 1;

    if (id == UINT16_MAX) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "Too many policy chains for Logical Router.");
        return;
    }

    if (!simap_put(chain_ids, chain_name, id)) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "Policy chain id unexpectedly appeared");
    }
}

/* Returns true if the output port to be used for forwarding traffic through
 * this policy could be determined.  Stores a pointer to the output port
 * in 'p_output_port' and a pointer to the router IP address to be used for
 * this policy, in 'p_lrp_addr_s'. */
static bool
find_policy_outport(struct ovn_datapath *od,
                    const struct nbrec_logical_router_policy *policy,
                    const char *nexthop, bool is_ipv4,
                    const char **p_lrp_addr_s, struct ovn_port **p_out_port)
{
    if (nexthop == NULL) {
        return false;
    }

    struct ovn_port *out_port = NULL;
    const char *lrp_addr_s = NULL;

    if (policy->output_port) {
        if (!find_route_outport(od, policy->output_port->name,
                                "policy", policy->match,
                                nexthop, is_ipv4, true, &out_port,
                                &lrp_addr_s)) {
            return false;
        }
    } else {
        /* If output_port is not specified, find the router port matching
         * the next hop. */
        HMAP_FOR_EACH (out_port, dp_node, &od->ports) {
            lrp_addr_s = lrp_find_member_ip(out_port, nexthop);
            if (lrp_addr_s) {
                break;
            }
        }
    }

    if (!out_port || !lrp_addr_s) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "Logical Router: %s, policy "
                          "(chain: '%s', match: '%s', priority %"PRId64"): "
                          "no path for next hop %s",
                     od->nbr->name,
                     policy->chain ? policy->chain : "<Default>",
                     policy->match, policy->priority, nexthop);
        return false;
    }
    if (p_out_port) {
        *p_out_port = out_port;
    }
    if (p_lrp_addr_s) {
        *p_lrp_addr_s = lrp_addr_s;
    }

    return true;
}

static bool
check_bfd_state(const struct nbrec_logical_router_policy *rule,
                struct ovn_port *out_port, const char *nexthop,
                struct uuidset *bfd_active_connections)
{
    struct in6_addr nexthop_v6;
    bool is_nexthop_v6 = ipv6_parse(nexthop, &nexthop_v6);

    for (size_t i = 0; i < rule->n_bfd_sessions; i++) {
        /* Check if there is a BFD session associated to the reroute
         * policy. */
        const struct nbrec_bfd *nb_bt = rule->bfd_sessions[i];
        struct in6_addr dst_ipv6;
        bool is_dst_v6 = ipv6_parse(nb_bt->dst_ip, &dst_ipv6);

        if (is_nexthop_v6 ^ is_dst_v6) {
            continue;
        }

        if ((is_nexthop_v6 && !ipv6_addr_equals(&nexthop_v6, &dst_ipv6)) ||
            strcmp(nb_bt->dst_ip, nexthop)) {
            continue;
        }

        if (strcmp(nb_bt->logical_port, out_port->key)) {
            continue;
        }

        uuidset_insert(bfd_active_connections, &nb_bt->header_.uuid);

        const char *nb_status = bfd_get_status(nb_bt->status);
        return strcmp(nb_status, "down") &&
               strcmp(nb_status, "admin_down");
    }

    return true;
}

static void
build_route_policies(struct ovn_datapath *od,
                     struct hmap *route_policies,
                     struct uuidset *bfd_active_connections,
                     struct simap *chain_ids,
                     struct hmap *ecmp_group_ids)
{
    /* Create chain numeric ids for policies with chain name set */
    for (int i = 0; i < od->nbr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = od->nbr->policies[i];
        uint32_t id;

        if (policy_chain_id(chain_ids, rule->chain, &id) && id == 0) {
            policy_chain_add(chain_ids, rule->chain);
        }
    }

    uint32_t last_ecmp_group_id = 0;
    for (int i = 0; i < od->nbr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = od->nbr->policies[i];

        if (rule->priority < 1) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_WARN_RL(&rl, "Logical router policy with match \"%s\" and "
                              "action \"%s\" has priority less than 1. "
                              "Ignoring.",
                         rule->match, rule->action);
            continue;
        }

        size_t hash = uuid_hash(&rule->header_.uuid);
        if (route_policies_lookup(route_policies, hash, rule)) {
            continue;
        }

        uint32_t chain_id = 0;
        uint32_t jump_chain_id = 0;
        const char *redirect_port_key = NULL;

        /* Skip policy if chain name is set but id was not created above */
        if (policy_chain_id(chain_ids, rule->chain, &chain_id)
            && chain_id == 0) {
            continue;
        }

        if (!strcmp(rule->action, "redirect")) {
            if (!rule->output_port) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl, "Router policies of type 'redirect' must "
                                  "specify an output_port");
                continue;
            }
            /* Verify that the port belongs to the router that the chain is
             * attached to.
             */
            if (!ovn_port_find_in_datapath(od, rule->output_port->name)) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl, "Router policy output_port '%s' does not "
                                  "belong to attached Logical Router '%s'",
                             rule->output_port->name, od->nbr->name);
                continue;
            }
            redirect_port_key = rule->output_port->name;
        }

        if (!strcmp(rule->action, "jump")) {
            /* Skip policy if action is 'jump' but no target chain is set */
            if (!policy_chain_id(chain_ids, rule->jump_chain,
                                 &jump_chain_id)) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl,
                         "Logical router: %s, policy action 'jump'"
                         " has empty target",
                         od->nbr->name);
                continue;
            }

            /* Skip policy if action is 'jump' but target chain name
               is not resolved to numeric id */
            if (jump_chain_id == 0) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl,
                         "Logical router: %s, policy action 'jump'"
                         " follows to non-existent chain %s",
                         od->nbr->name, rule->jump_chain);
                continue;
            }
        }

        if (simap_is_empty(chain_ids)) {
            chain_id = -1;
        }

        struct vector valid_nexthops =
            VECTOR_EMPTY_INITIALIZER(struct route_policy_nexthop);
        if (!strcmp(rule->action, "reroute")) {
            if (rule->nexthop && rule->nexthop[0]) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "Logical router: %s, policy uses deprecated"
                             " column \"nexthop\", this policy is skipped. "
                             "Please use \"nexthops\" column instead.",
                             od->nbr->name);
                continue;
            }

            if (rule->output_port && rule->n_nexthops != 1) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl,
                             "Logical router: %s, policy "
                             "(chain: '%s', match: '%s', priority %"PRId64"): "
                             "output_port only supported on non-ECMP "
                             "reroute policies",
                             od->nbr->name,
                             rule->chain ? rule->chain : "<Default>",
                             rule->match, rule->priority);
                continue;
            }

            /* Check that all the nexthops belong to the same addr family. */
            bool is_ipv4 = true;
            bool ips_match = true;
            for (size_t j = 0; j < rule->n_nexthops; j++) {
                const char *nexthop = rule->nexthops[j];
                if (!nexthop || !nexthop[0]) {
                    continue;
                }

                bool nexthop_is_ipv4 = !!strchr(nexthop, '.');

                if (j == 0) {
                    is_ipv4 = nexthop_is_ipv4;
                }

                if (nexthop_is_ipv4 != is_ipv4) {
                    static struct vlog_rate_limit rl =
                        VLOG_RATE_LIMIT_INIT(5, 1);
                    VLOG_WARN_RL(&rl, "nexthop [%s] of the router policy with "
                                 "the match [%s] does not belong to the same "
                                 "address family as other next hops",
                                 rule->nexthops[j], rule->match);
                    ips_match = false;
                    break;
                }
            }
            if (!ips_match) {
                continue;
            }

            vector_reserve(&valid_nexthops, rule->n_nexthops);
            for (size_t j = 0; j < rule->n_nexthops; j++) {
                char *nexthop = rule->nexthops[j];
                if (!nexthop || !nexthop[0]) {
                    continue;
                }

                struct ovn_port *out_port = NULL;
                const char *lrp_addr_s = NULL;

                if (!find_policy_outport(od, rule, nexthop, is_ipv4,
                                         &lrp_addr_s, &out_port)) {
                    continue;
                }
                if (!check_bfd_state(rule, out_port, nexthop,
                                     bfd_active_connections)) {
                    continue;
                }
                struct route_policy_nexthop policy_nexthop = {
                    .nexthop_addr = nexthop,
                    .outport_key = out_port->nbrp->name,
                };
                strncpy(policy_nexthop.src_addr, lrp_addr_s,
                        sizeof(policy_nexthop.src_addr) - 1);
                vector_push(&valid_nexthops, &policy_nexthop);
            }

            if (vector_len(&valid_nexthops) == 0) {
                vector_destroy(&valid_nexthops);
                continue;
            }
        }

        uint32_t ecmp_group_id = 0;
        if (vector_len(&valid_nexthops) > 1) {
            ecmp_group_id = ovn_allocate_tnlid(ecmp_group_ids, "route_policy",
                                               1, UINT16_MAX,
                                               &last_ecmp_group_id);
            if (ecmp_group_id == 0) {
                vector_destroy(&valid_nexthops);
                continue;
            }
        }

        struct route_policy *new_rp = xmalloc(sizeof *new_rp);
        *new_rp = (struct route_policy) {
            .rule = rule,
            .valid_nexthops = vector_steal(&valid_nexthops),
            .chain_id = chain_id,
            .jump_chain_id = jump_chain_id,
            .ecmp_group_id = ecmp_group_id,
            .redirect_port_key = redirect_port_key,
        };
        hmap_insert(route_policies, &new_rp->key_node, hash);
    }
}

static void
route_policies_tracking_data_init(struct route_policies_tracking_data *trk)
{
    *trk = (struct route_policies_tracking_data) {
        .has_tracked = false,
        .has_tracked_policies = false,
        .new_policies = HMAPX_INITIALIZER(&trk->new_policies),
        .deleted_policies = HMAPX_INITIALIZER(&trk->deleted_policies),
        .has_tracked_bfd = false,
        .new_bfd = HMAPX_INITIALIZER(&trk->new_bfd),
        .deleted_bfd = HMAPX_INITIALIZER(&trk->deleted_bfd),
    };
}

static void
route_policies_tracking_data_add_new_dp_policies(
    struct route_policies_tracking_data *trk,
    struct datapath_route_policies *dp_rp)
{
    hmapx_add(&trk->new_policies, dp_rp);
    trk->has_tracked_policies = true;
    trk->has_tracked = true;
}

static void
route_policies_tracking_data_add_deleted_dp_policies(
    struct route_policies_tracking_data *trk,
    struct datapath_route_policies *dp_rp)
{
    hmapx_add(&trk->deleted_policies, dp_rp);
    trk->has_tracked_policies = true;
    trk->has_tracked = true;
}

static void
route_policies_tracking_data_add_new_bfd(
    struct route_policies_tracking_data *trk,
    struct datapath_bfd_active_connections *dp_bfd)
{
    hmapx_add(&trk->new_bfd, dp_bfd);
    trk->has_tracked_bfd = true;
    trk->has_tracked = true;
}

static void
route_policies_tracking_data_add_deleted_bfd(
    struct route_policies_tracking_data *trk,
    struct datapath_bfd_active_connections *dp_bfd)
{
    hmapx_add(&trk->deleted_bfd, dp_bfd);
    trk->has_tracked_bfd = true;
    trk->has_tracked = true;
}

static void
route_policies_init(struct route_policies_data *data)
{
    sparse_array_init(&data->dp_route_policies, 0);
    sparse_array_init(&data->dp_bfd_active_connections, 0);
    route_policies_tracking_data_init(&data->trk);
}

static struct datapath_route_policies *
datapath_route_policies_alloc(const struct ovn_datapath *od)
{
    struct datapath_route_policies *dp_rp = xmalloc(sizeof *dp_rp);
    *dp_rp = (struct datapath_route_policies) {
        .chain_ids = SIMAP_INITIALIZER(&dp_rp->chain_ids),
        .route_policies = HMAP_INITIALIZER(&dp_rp->route_policies),
        .ecmp_group_ids = HMAP_INITIALIZER(&dp_rp->ecmp_group_ids),
        .dp_index = od->sdp->index,
        .lflow_ref = lflow_ref_create(),
    };

    return dp_rp;
}

static void
datapath_route_policies_destroy(struct datapath_route_policies *dp_rp)
{
    struct route_policy *rp;
    HMAP_FOR_EACH_POP (rp, key_node, &dp_rp->route_policies) {
        vector_destroy(&rp->valid_nexthops);
        free(rp);
    };
    hmap_destroy(&dp_rp->route_policies);
    ovn_destroy_tnlids(&dp_rp->ecmp_group_ids);
    simap_destroy(&dp_rp->chain_ids);
    lflow_ref_destroy(dp_rp->lflow_ref);
    free(dp_rp);
}

static struct datapath_bfd_active_connections *
dp_bfd_active_connections_alloc(void)
{
    struct datapath_bfd_active_connections *dp_bfd =
        xmalloc(sizeof *dp_bfd);

    *dp_bfd = (struct datapath_bfd_active_connections) {
        .active_connections = UUIDSET_INITIALIZER(&dp_bfd->active_connections),
    };

    return dp_bfd;
}

static void
dp_bfd_active_connections_destroy(
    struct datapath_bfd_active_connections *dp_bfd)
{
    uuidset_destroy(&dp_bfd->active_connections);
    free(dp_bfd);
}

static void
route_policies_tracking_data_destroy(struct route_policies_tracking_data *trk)
{
    hmapx_destroy(&trk->new_policies);
    hmapx_destroy(&trk->new_bfd);

    struct hmapx_node *node;
    HMAPX_FOR_EACH_SAFE (node, &trk->deleted_policies) {
        struct datapath_route_policies *dp_rp = node->data;
        datapath_route_policies_destroy(dp_rp);
        hmapx_delete(&trk->deleted_policies, node);
    }
    hmapx_destroy(&trk->deleted_policies);

    HMAPX_FOR_EACH_SAFE (node, &trk->deleted_bfd) {
        struct datapath_bfd_active_connections *dp_bfd = node->data;
        dp_bfd_active_connections_destroy(dp_bfd);
        hmapx_delete(&trk->deleted_bfd, node);
    }
    hmapx_destroy(&trk->deleted_bfd);
}

static void
route_policies_destroy(struct route_policies_data *data)
{
    struct datapath_route_policies *dp_rp;
    SPARSE_ARRAY_FOR_EACH (&data->dp_route_policies, dp_rp) {
        datapath_route_policies_destroy(dp_rp);
    }
    sparse_array_destroy(&data->dp_route_policies);

    struct datapath_bfd_active_connections *dp_bfd;
    SPARSE_ARRAY_FOR_EACH (&data->dp_bfd_active_connections, dp_bfd) {
        dp_bfd_active_connections_destroy(dp_bfd);
    }
    sparse_array_destroy(&data->dp_bfd_active_connections);

    route_policies_tracking_data_destroy(&data->trk);
}

static void
build_datapath_route_policies(
    struct ovn_datapath *od,
    struct route_policies_data *rp_data,
    struct datapath_route_policies **p_dp_rp,
    struct datapath_bfd_active_connections **p_dp_bfd)
{
    *p_dp_rp = NULL;
    *p_dp_bfd = NULL;
    struct datapath_route_policies *dp_rp = datapath_route_policies_alloc(od);
    struct datapath_bfd_active_connections *dp_bfd =
        dp_bfd_active_connections_alloc();

    build_route_policies(od, &dp_rp->route_policies,
                         &dp_bfd->active_connections,
                         &dp_rp->chain_ids,
                         &dp_rp->ecmp_group_ids);

    if (hmap_is_empty(&dp_rp->route_policies)) {
        datapath_route_policies_destroy(dp_rp);
    } else {
        sparse_array_add_at(&rp_data->dp_route_policies, dp_rp,
                            od->sdp->index);
        *p_dp_rp = dp_rp;
    }

    if (uuidset_is_empty(&dp_bfd->active_connections)) {
        dp_bfd_active_connections_destroy(dp_bfd);
    } else {
        sparse_array_add_at(&rp_data->dp_bfd_active_connections, dp_bfd,
                            od->sdp->index);
        *p_dp_bfd = dp_bfd;
    }
}

enum engine_node_state
en_route_policies_run(const struct engine_context *eng_ctx OVS_UNUSED,
                      struct engine_node *node, void *data)
{
    struct northd_data *northd_data = engine_get_input_data("northd", node);
    struct route_policies_data *route_policies_data = data;

    route_policies_destroy(data);
    route_policies_init(data);

    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, &northd_data->lr_datapaths.datapaths) {
        struct datapath_route_policies *dp_rp;
        struct datapath_bfd_active_connections *dp_bfd;
        build_datapath_route_policies(od, route_policies_data, &dp_rp,
                                      &dp_bfd);
    }

    return EN_UPDATED;
}

void
*en_route_policies_init(struct engine_node *node OVS_UNUSED,
                        struct engine_arg *arg OVS_UNUSED)
{
    struct route_policies_data *data = xzalloc(sizeof *data);

    route_policies_init(data);
    return data;
}

void
en_route_policies_cleanup(void *data)
{
    route_policies_destroy(data);
}

static bool
logical_router_policies_updated(const struct nbrec_logical_router *lr)
{
    if (nbrec_logical_router_is_updated(lr,
                                        NBREC_LOGICAL_ROUTER_COL_POLICIES)) {
        return true;
    }
    for (size_t i = 0; i < lr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = lr->policies[i];
        if (nbrec_logical_router_policy_row_get_seqno(
                rule, OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }

    return false;
}

static bool
logical_router_ports_updated(const struct nbrec_logical_router *lr)
{
    /* We only care if ports change if the lr has policies with a
     * "reroute" or "redirect" action. Otherwise, we don't care about
     * the ports.
     */
    bool has_reroute = false;
    bool has_redirect = false;
    for (size_t i = 0; i < lr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = lr->policies[i];
        if (!strcmp(rule->action, "reroute")) {
            has_reroute = true;
            break;
        }
        if (!strcmp(rule->action, "redirect")) {
            has_redirect = true;
            break;
        }
    }
    if (!has_reroute && !has_redirect) {
        return false;
    }

    if (nbrec_logical_router_is_updated(lr,
                                        NBREC_LOGICAL_ROUTER_COL_PORTS)) {
        return true;
    }
    for (size_t i = 0; i < lr->n_ports; i++) {
        const struct nbrec_logical_router_port *lrp = lr->ports[i];
        if (nbrec_logical_router_port_row_get_seqno(
                lrp, OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }

    return false;
}

enum engine_input_handler_result
route_policies_datapath_synced_logical_router_handler(
    const struct engine_context *eng_ctx OVS_UNUSED,
    struct engine_node *node, void *data)
{
    const struct ovn_synced_logical_router_map *synced_lrs =
        engine_get_input_data("datapath_synced_logical_router", node);
    const struct northd_data *northd_data =
        engine_get_input_data("northd", node);
    struct route_policies_data *rp_data = data;

    if (hmapx_is_empty(&synced_lrs->new) &&
        hmapx_is_empty(&synced_lrs->updated) &&
        hmapx_is_empty(&synced_lrs->deleted)) {
        return EN_UNHANDLED;
    }

    enum engine_input_handler_result result = EN_HANDLED_UNCHANGED;
    struct hmapx_node *lr_node;
    HMAPX_FOR_EACH (lr_node, &synced_lrs->deleted) {
        const struct ovn_synced_logical_router *lr = lr_node->data;
        struct datapath_route_policies *dp_rp =
            sparse_array_remove(&rp_data->dp_route_policies, lr->sdp->index);
        if (dp_rp) {
            route_policies_tracking_data_add_deleted_dp_policies(&rp_data->trk,
                                                                 dp_rp);
            result = EN_HANDLED_UPDATED;
        }
        struct datapath_bfd_active_connections *dp_bfd =
            sparse_array_remove(&rp_data->dp_bfd_active_connections,
                                lr->sdp->index);
        if (dp_bfd) {
            route_policies_tracking_data_add_deleted_bfd(&rp_data->trk,
                                                         dp_bfd);
            result = EN_HANDLED_UPDATED;
        }
    }

    HMAPX_FOR_EACH (lr_node, &synced_lrs->new) {
        const struct ovn_synced_logical_router *lr = lr_node->data;
        if (lr->nb->n_policies == 0) {
            continue;
        }
        struct datapath_route_policies *dp_rp =
            sparse_array_get(&rp_data->dp_route_policies, lr->sdp->index);
        struct datapath_bfd_active_connections *dp_bfd =
            sparse_array_get(&rp_data->dp_bfd_active_connections,
                             lr->sdp->index);
        if (dp_rp || dp_bfd) {
            /* This should never happen since the router is new, but just
             * in case, let's fall back to a recompute.
             */
            return EN_UNHANDLED;
        }
        struct ovn_datapath *od =
            ovn_datapaths_find_by_index(&northd_data->lr_datapaths,
                                        lr->sdp->index);
        if (!od) {
            return EN_UNHANDLED;
        }
        struct datapath_route_policies *rebuilt_dp_rp;
        struct datapath_bfd_active_connections *rebuilt_dp_bfd;
        build_datapath_route_policies(od, rp_data, &rebuilt_dp_rp,
                                      &rebuilt_dp_bfd);
        if (rebuilt_dp_rp) {
            route_policies_tracking_data_add_new_dp_policies(&rp_data->trk,
                                                             rebuilt_dp_rp);
            result = EN_HANDLED_UPDATED;
        }
        if (rebuilt_dp_bfd) {
            route_policies_tracking_data_add_new_bfd(&rp_data->trk,
                                                     rebuilt_dp_bfd);
            result = EN_HANDLED_UPDATED;
        }
    }

    HMAPX_FOR_EACH (lr_node, &synced_lrs->updated) {
        const struct ovn_synced_logical_router *lr = lr_node->data;

        if (!logical_router_policies_updated(lr->nb) &&
            !logical_router_ports_updated(lr->nb)) {
            continue;
        }
        struct ovn_datapath *od =
            ovn_datapaths_find_by_index(&northd_data->lr_datapaths,
                                        lr->sdp->index);
        if (!od) {
            return EN_UNHANDLED;
        }
        struct datapath_route_policies *dp_rp =
            sparse_array_remove(&rp_data->dp_route_policies, lr->sdp->index);
        struct datapath_bfd_active_connections *dp_bfd =
            sparse_array_remove(&rp_data->dp_bfd_active_connections,
                                lr->sdp->index);
        /* If we already have BFD connections or policies, mark them as
         * deleted, then rebuild them and add the rebuilt ones as new.
         */
        if (dp_bfd) {
            route_policies_tracking_data_add_deleted_bfd(&rp_data->trk,
                                                         dp_bfd);
            result = EN_HANDLED_UPDATED;
        }
        if (dp_rp) {
            route_policies_tracking_data_add_deleted_dp_policies(&rp_data->trk,
                                                                 dp_rp);
            result = EN_HANDLED_UPDATED;
        }
        struct datapath_route_policies *rebuilt_dp_rp;
        struct datapath_bfd_active_connections *rebuilt_dp_bfd;
        build_datapath_route_policies(od, rp_data, &rebuilt_dp_rp,
                                      &rebuilt_dp_bfd);
        if (rebuilt_dp_rp) {
            route_policies_tracking_data_add_new_dp_policies(&rp_data->trk,
                                                             rebuilt_dp_rp);
            result = EN_HANDLED_UPDATED;
        }
        if (rebuilt_dp_bfd) {
            route_policies_tracking_data_add_new_bfd(&rp_data->trk,
                                                     rebuilt_dp_bfd);
            result = EN_HANDLED_UPDATED;
        }
    }

    return result;
}

void
en_route_policies_clear_tracked_data(void *data)
{
    struct route_policies_data *rp_data = data;

    rp_data->trk.has_tracked = false;
    rp_data->trk.has_tracked_bfd = false;
    rp_data->trk.has_tracked_policies = false;
    hmapx_clear(&rp_data->trk.new_policies);
    hmapx_clear(&rp_data->trk.new_bfd);

    struct hmapx_node *node;
    HMAPX_FOR_EACH_SAFE (node, &rp_data->trk.deleted_policies) {
        struct datapath_route_policies *dp_rp = node->data;
        datapath_route_policies_destroy(dp_rp);
        hmapx_delete(&rp_data->trk.deleted_policies, node);
    }

    HMAPX_FOR_EACH_SAFE (node, &rp_data->trk.deleted_bfd) {
        struct datapath_bfd_active_connections *dp_bfd = node->data;
        dp_bfd_active_connections_destroy(dp_bfd);
        hmapx_delete(&rp_data->trk.deleted_bfd, node);
    }
}
