/* Copyright (c) 2015, 2016, 2017 Nicira, Inc.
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

#include "chassis.h"
#include "patch.h"
#include "ovsport.h"

#include "hash.h"
#include "lflow.h"
#include "lib/vswitch-idl.h"
#include "local_data.h"
#include "lport.h"
#include "openvswitch/hmap.h"
#include "openvswitch/vlog.h"
#include "ovn-controller.h"
#include "sset.h"

VLOG_DEFINE_THIS_MODULE(patch);

/* Contains list of physical bridges that were missing. */
static struct sset missed_bridges;

enum create_patch_port_result {
    PATCH_PORT_EXISTS,
    PATCH_PORT_INSERTED,
    PATCH_PORT_INSERTION_FAILED,
};

void
patch_init(void)
{
    sset_init(&missed_bridges);
}

void
patch_destroy(void)
{
    sset_destroy(&missed_bridges);
}

#define PATCH_PORT_MTU_MIN 68
#define PATCH_PORT_MTU_MAX 65535

/* Returns the chassis-wide mtu_request for OVN-created patch ports, from
 * external_ids:ovn-patch-port-mtu in the Open_vSwitch table (or its
 * chassis-specific variant external_ids:ovn-patch-port-mtu-<chassis-id>),
 * or 0 if unset or invalid.  0 means mtu_request is left unset on the
 * patch ports, which is the historical behavior. */
static int64_t
get_patch_port_mtu_request(const struct ovsrec_open_vswitch_table *ovs_table)
{
    const struct ovsrec_open_vswitch *cfg =
        ovsrec_open_vswitch_table_first(ovs_table);
    if (!cfg) {
        return 0;
    }

    const char *chassis_id = get_ovs_chassis_id(ovs_table);
    int mtu = get_chassis_external_id_value_int(
        &cfg->external_ids, chassis_id, "ovn-patch-port-mtu", 0);
    if (mtu && (mtu < PATCH_PORT_MTU_MIN || mtu > PATCH_PORT_MTU_MAX)) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
        VLOG_WARN_RL(&rl, "Invalid ovn-patch-port-mtu %d, ignoring", mtu);
        return 0;
    }
    return mtu;
}

static char *
patch_port_name(const char *src, const char *dst)
{
    return xasprintf("patch-%s-to-%s", src, dst);
}

/* Returns a map from the "peer" option of every patch interface in 'br' to
 * the port that contains it.  The map is built the first time it is requested
 * for 'br' and cached in 'peers_by_bridge', so that looking up a patch port
 * does not need to walk all the ports of the bridge.  If more than one port
 * has the same peer, the first one in 'br->ports' is kept. */
static struct shash *
get_patch_peers(struct shash *peers_by_bridge, const struct ovsrec_bridge *br)
{
    struct shash *peers = shash_find_data(peers_by_bridge, br->name);
    if (peers) {
        return peers;
    }

    peers = xmalloc(sizeof *peers);
    shash_init(peers);
    for (size_t i = 0; i < br->n_ports; i++) {
        const struct ovsrec_port *port = br->ports[i];
        for (size_t j = 0; j < port->n_interfaces; j++) {
            const struct ovsrec_interface *iface = port->interfaces[j];
            if (strcmp(iface->type, "patch")) {
                continue;
            }
            const char *peer = smap_get(&iface->options, "peer");
            if (peer) {
                shash_add_once(peers, peer, port);
            }
        }
    }
    shash_add(peers_by_bridge, br->name, peers);
    return peers;
}

static void
destroy_patch_peers(struct shash *peers_by_bridge)
{
    struct shash_node *node;
    SHASH_FOR_EACH (node, peers_by_bridge) {
        struct shash *peers = node->data;
        shash_destroy(peers);
        free(peers);
    }
    shash_destroy(peers_by_bridge);
}

/* Creates a patch port in bridge 'src' named 'src_name', whose peer is
 * 'dst_name' in bridge 'dst'.  Initializes the patch port's external-ids:'key'
 * to 'key'.
 *
 * If such a patch port already exists in 'src', removes it from
 * 'existing_ports' and returns PATCH_PORT_EXISTS.
 *
 * The port is only created if 'ovs_idl_txn' is non-NULL.  If NULL, returns
 * PATCH_PORT_INSERTION_FAILED.
 *
 * Otherwise, creates port and returns PATCH_PORT_INSERTED. */
static enum create_patch_port_result
create_patch_port(struct ovsdb_idl_txn *ovs_idl_txn,
                  const char *key, const char *value,
                  const struct ovsrec_bridge *src, const char *src_name,
                  const struct ovsrec_bridge *dst, const char *dst_name,
                  struct shash *existing_ports,
                  struct shash *peers_by_bridge,
                  int64_t mtu_request)
{
    const struct ovsrec_port *port =
        shash_find_data(get_patch_peers(peers_by_bridge, src), dst_name);
    if (port) {
        /* Patch port already exists on 'src'.  Converge its mtu_request
         * when configured, so that setting the option also fixes ports
         * created before it was set.  Only ports that OVN owns (they
         * carry external_ids:<key>, like every port this function
         * creates) are updated. */
        if (mtu_request > 0 && smap_get(&port->external_ids, key)) {
            for (size_t i = 0; i < port->n_interfaces; i++) {
                if (!strcmp(port->interfaces[i]->type, "patch")) {
                    ovsport_update_iface(port->interfaces[i], NULL, NULL,
                                         NULL, NULL, NULL, mtu_request);
                }
            }
        }
        shash_find_and_delete(existing_ports, port->name);
        return PATCH_PORT_EXISTS;
    }

    if (!ovs_idl_txn) {
        return PATCH_PORT_INSERTION_FAILED;
    }

    ovsdb_idl_txn_add_comment(ovs_idl_txn,
            "ovn-controller: creating patch port '%s' from '%s' to '%s'",
            src_name, src->name, dst->name);

    const struct smap if_options = SMAP_CONST1(&if_options, "peer", dst_name);
    const struct smap port_ids = SMAP_CONST1(&port_ids, key, value);
    ovsport_create(ovs_idl_txn, src, src_name, "patch", &port_ids, NULL,
                   &if_options, mtu_request);
    return PATCH_PORT_INSERTED;
}

static void
remove_port(const struct ovsrec_bridge_table *bridge_table,
            const struct ovsrec_port *port)
{
    const struct ovsrec_bridge *bridge;

    /* We know the port we want to delete, but we have to find the bridge its
     * on to do so.  Note this only runs on a config change that should be
     * pretty rare. */
    OVSREC_BRIDGE_TABLE_FOR_EACH (bridge, bridge_table) {
        size_t i;
        for (i = 0; i < bridge->n_ports; i++) {
            if (bridge->ports[i] != port) {
                continue;
            }
            ovsport_remove(bridge, port);
            return;
        }
    }
}

void
add_ovs_bridge_mappings(const struct ovsrec_open_vswitch_table *ovs_table,
                        const struct ovsrec_bridge_table *bridge_table,
                        struct shash *bridge_mappings)
{
    const struct ovsrec_open_vswitch *cfg;

    cfg = ovsrec_open_vswitch_table_first(ovs_table);
    if (cfg) {
        const char *mappings_cfg;
        char *cur, *next, *start;

        const char *chassis_id = get_ovs_chassis_id(ovs_table);
        mappings_cfg =
            get_chassis_external_id_value(
                &cfg->external_ids, chassis_id, "ovn-bridge-mappings", NULL);
        if (!mappings_cfg || !mappings_cfg[0]) {
            return;
        }

        next = start = xstrdup(mappings_cfg);
        while ((cur = strsep(&next, ",")) && *cur) {
            const struct ovsrec_bridge *ovs_bridge;
            char *network, *bridge = cur;

            network = strsep(&bridge, ":");
            if (!bridge || !*network || !*bridge) {
                VLOG_ERR("Invalid ovn-bridge-mappings configuration: '%s'",
                         mappings_cfg);
                break;
            }

            ovs_bridge = get_bridge(bridge_table, bridge);
            if (!ovs_bridge) {
                VLOG_WARN("Bridge '%s' not found for network '%s'",
                          bridge, network);
                continue;
            }

            shash_add(bridge_mappings, network, ovs_bridge);
        }
        free(start);
    }
}

/* Adds the patch ports needed by the port bindings of type 'pb_type' that are
 * local to this chassis.
 *
 * Returns true if all of those patch ports are already present in the
 * database. */
static bool
add_bridge_mappings_by_type(struct ovsdb_idl_txn *ovs_idl_txn,
                            struct ovsdb_idl_index *sbrec_port_binding_by_type,
                            const struct ovsrec_bridge *br_int,
                            struct shash *existing_ports,
                            const struct sbrec_chassis *chassis,
                            struct shash *bridge_mappings,
                            const char *pb_type, const char *patch_port_id,
                            const struct hmap *local_datapaths,
                            bool log_missing_bridge,
                            struct shash *peers_by_bridge,
                            int64_t mtu_request)
{
    struct sbrec_port_binding *target =
        sbrec_port_binding_index_init_row(sbrec_port_binding_by_type);
    bool synced = true;

    sbrec_port_binding_index_set_type(target, pb_type);

    const struct sbrec_port_binding *binding;
    SBREC_PORT_BINDING_FOR_EACH_EQUAL (binding, target,
                                       sbrec_port_binding_by_type) {
        /* When ovn-monitor-all is true, there can be port-bindings
         * on datapaths that are not related to this chassis. Ignore them. */
        if (!get_local_datapath(local_datapaths,
                                binding->datapath->tunnel_key)) {
            continue;
        }

        /* If needed, check if the port is bound to this chassis. */
        const struct sbrec_chassis *bchassis = binding->chassis;
        if (chassis && (!bchassis || strcmp(chassis->name, bchassis->name))) {
            continue;
        }

        const char *network = smap_get(&binding->options, "network_name");
        if (!network) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_ERR_RL(&rl, "%s port '%s' has no network name.",
                         binding->type, binding->logical_port);
            continue;
        }
        char *msg_key = xasprintf("%s;%s", binding->logical_port, network);
        struct ovsrec_bridge *br_ln = shash_find_data(bridge_mappings, network);
        if (!br_ln) {
            if (log_missing_bridge) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_ERR_RL(&rl, "bridge not found for %s port '%s' "
                            "with network name '%s'",
                            binding->type, binding->logical_port, network);
            } else if (!sset_contains(&missed_bridges, msg_key)) {
                VLOG_INFO("bridge not found for %s port '%s' with "
                          "network name '%s'; skipping",
                          binding->type, binding->logical_port, network);
                sset_add(&missed_bridges, msg_key);
            }
            free(msg_key);
            continue;
        }
        sset_find_and_delete(&missed_bridges, msg_key);
        free(msg_key);

        char *name1 = patch_port_name(br_int->name, binding->logical_port);
        char *name2 = patch_port_name(binding->logical_port, br_int->name);
        enum create_patch_port_result br_int_result;
        enum create_patch_port_result br_ln_result;
        br_int_result = create_patch_port(ovs_idl_txn, patch_port_id,
                                          binding->logical_port,
                                          br_int, name1, br_ln, name2,
                                          existing_ports, peers_by_bridge,
                                          mtu_request);
        br_ln_result = create_patch_port(ovs_idl_txn, patch_port_id,
                                         binding->logical_port,
                                         br_ln, name2, br_int, name1,
                                         existing_ports, peers_by_bridge,
                                         mtu_request);

        synced = synced && (br_int_result == PATCH_PORT_EXISTS) &&
                 (br_ln_result == PATCH_PORT_EXISTS);
        free(name1);
        free(name2);
    }
    sbrec_port_binding_index_destroy_row(target);
    return synced;
}

/* Obtains external-ids:ovn-bridge-mappings from OVSDB and adds patch ports for
 * the local bridge mappings.  Removes any patch ports for bridge mappings that
 * already existed from 'existing_ports'.
 *
 * Returns true if all of the required patch ports are already present in the
 * database. */
static bool
add_bridge_mappings(struct ovsdb_idl_txn *ovs_idl_txn,
                    struct ovsdb_idl_index *sbrec_port_binding_by_type,
                    const struct ovsrec_bridge_table *bridge_table,
                    const struct ovsrec_open_vswitch_table *ovs_table,
                    const struct ovsrec_bridge *br_int,
                    struct shash *existing_ports,
                    const struct sbrec_chassis *chassis,
                    const struct hmap *local_datapaths,
                    int64_t mtu_request)
{
    /* Get ovn-bridge-mappings. */
    struct shash bridge_mappings = SHASH_INITIALIZER(&bridge_mappings);

    add_ovs_bridge_mappings(ovs_table, bridge_table, &bridge_mappings);

    /* Patch ports of each bridge, indexed by peer name. */
    struct shash peers_by_bridge = SHASH_INITIALIZER(&peers_by_bridge);

    bool l2gateway_synced =
        add_bridge_mappings_by_type(ovs_idl_txn, sbrec_port_binding_by_type,
                                    br_int, existing_ports, chassis,
                                    &bridge_mappings, "l2gateway",
                                    "ovn-l2gateway-port", local_datapaths,
                                    true, &peers_by_bridge, mtu_request);

    /* Since having localnet ports that are not mapped on some chassis is a
     * supported configuration used to implement multisegment switches with
     * fabric L3 routing between segments, log the following message once per
     * run but don't unnecessarily pollute the log file; pass
     * 'log_missing_bridge = false'.
     */
    bool localnet_synced =
        add_bridge_mappings_by_type(ovs_idl_txn, sbrec_port_binding_by_type,
                                    br_int, existing_ports, NULL,
                                    &bridge_mappings, "localnet",
                                    "ovn-localnet-port", local_datapaths,
                                    false, &peers_by_bridge, mtu_request);

    destroy_patch_peers(&peers_by_bridge);
    shash_destroy(&bridge_mappings);
    return l2gateway_synced && localnet_synced;
}

static const struct ovsrec_port *
get_port(struct ovsdb_idl_index *ovsrec_port_by_name, const char *name)
{
    struct ovsrec_port *target =
        ovsrec_port_index_init_row(ovsrec_port_by_name);
    ovsrec_port_index_set_name(target, name);

    const struct ovsrec_port *port = NULL;
    OVSREC_PORT_FOR_EACH_EQUAL (port, target, ovsrec_port_by_name) {
    }
    ovsrec_port_index_destroy_row(target);
    return port;
}

/* Returns true if ovs-vswitchd has assigned an ofport number to every
 * interface in 'port'. */
static bool
patch_port_is_installed(const struct ovsrec_port *port)
{
    for (size_t i = 0; i < port->n_interfaces; i++) {
        const struct ovsrec_interface *iface = port->interfaces[i];

        /* An ofport of 0 means that it has not been assigned yet and
         * -1 means that ovs-vswitchd failed to add the interface. */
        if (!iface->n_ofport || *iface->ofport < 1) {
            return false;
        }
    }
    return true;
}

/* Adds to the local OVS database the patch ports required by the localnet
 * and l2gateway ports that are local to this chassis and removes the ones
 * that are no longer needed.  The database is only updated if 'ovs_idl_txn'
 * is non-NULL.
 *
 * Returns true if the database already reflects the required set of patch
 * ports and ovs-vswitchd has assigned an ofport number to each of them. */
bool
patch_run(struct ovsdb_idl_txn *ovs_idl_txn,
          struct ovsdb_idl_index *sbrec_port_binding_by_type,
          const struct ovsrec_bridge_table *bridge_table,
          const struct ovsrec_open_vswitch_table *ovs_table,
          struct ovsdb_idl_index *ovsrec_port_by_name,
          const struct ovsrec_bridge *br_int,
          const struct sbrec_chassis *chassis,
          const struct hmap *local_datapaths)
{
    /* Figure out what patch ports already exist.
     *
     * ovn-controller does not create or use ports of type "ovn-l3gateway-port"
     * or "ovn-logical-patch-port", but older version did.  We still recognize
     * them here, so that we delete them at the end of this function, to avoid
     * leaving useless ports on upgrade. */
    struct shash existing_ports = SHASH_INITIALIZER(&existing_ports);
    const struct ovsrec_port *port;
    for (size_t i = 0; i < br_int->n_ports; i++) {
        port = br_int->ports[i];
        if (smap_get(&port->external_ids, "ovn-localnet-port")
            || smap_get(&port->external_ids, "ovn-l2gateway-port")
            || smap_get(&port->external_ids, "ovn-l3gateway-port")
            || smap_get(&port->external_ids, "ovn-logical-patch-port")) {
            shash_add(&existing_ports, port->name, port);
            /* Also add peer ports to the list. */
            for (size_t j = 0; j < port->n_interfaces; j++) {
                struct ovsrec_interface *p_iface = port->interfaces[j];
                if (strcmp(p_iface->type, "patch")) {
                    continue;
                }
                const char *peer_name = smap_get(&p_iface->options, "peer");
                if (peer_name) {
                    const struct ovsrec_port *peer_port =
                        get_port(ovsrec_port_by_name, peer_name);
                    if (peer_port) {
                        shash_add(&existing_ports, peer_port->name, peer_port);
                    }
                }
            }
        }
    }

    /* The physical flows that use a patch port can't be installed until
     * ovs-vswitchd assigns it an ofport number, so the configuration is not
     * applied yet even though the port is already in the database. */
    bool ports_installed = true;
    struct shash_node *node;
    SHASH_FOR_EACH (node, &existing_ports) {
        if (!patch_port_is_installed(node->data)) {
            ports_installed = false;
            break;
        }
    }

    /* Create in the database any patch ports that should exist.  Remove from
     * 'existing_ports' any patch ports that do exist in the database and
     * should be there. */
    int64_t mtu_request = get_patch_port_mtu_request(ovs_table);
    bool synced = add_bridge_mappings(ovs_idl_txn, sbrec_port_binding_by_type,
                                      bridge_table, ovs_table, br_int,
                                      &existing_ports, chassis,
                                      local_datapaths, mtu_request);

    if (!ports_installed || !shash_is_empty(&existing_ports)) {
        synced = false;
    }

    /* Now 'existing_ports' only still contains patch ports that exist in the
     * database but shouldn't.  Delete them from the database. */
    struct shash_node *port_node;
    SHASH_FOR_EACH_SAFE (port_node, &existing_ports) {
        port = port_node->data;
        shash_delete(&existing_ports, port_node);
        /* Wait for some iterations before really deleting any patch ports,
         * because with conditional monitoring it is possible that related SB
         * data is not completely downloaded yet after last restart of
         * ovn-controller.  Otherwise it may cause unncessary dataplane
         * interruption during restart/upgrade. */
        if (!daemon_started_recently() && ovs_idl_txn) {
            remove_port(bridge_table, port);
        }
    }
    shash_destroy(&existing_ports);
    return synced;
}
