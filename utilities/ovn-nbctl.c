/*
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

#include <getopt.h>
#include <inttypes.h>
#include <stdlib.h>
#include <stdio.h>

#include "command-line.h"
#include "daemon.h"
#include "db-ctl-base.h"
#include "dirs.h"
#include "fatal-signal.h"
#include "jsonrpc.h"
#include "openvswitch/json.h"
#include "lib/acl-log.h"
#include "lib/copp.h"
#include "lib/lb.h"
#include "lib/ovn-nb-idl.h"
#include "lib/ovn-util.h"
#include "memory.h"
#include "ovn-dbctl.h"
#include "packets.h"
#include "openvswitch/poll-loop.h"
#include "process.h"
#include "simap.h"
#include "smap.h"
#include "sset.h"
#include "stream.h"
#include "stream-ssl.h"
#include "svec.h"
#include "table.h"
#include "timeval.h"
#include "timer.h"
#include "unixctl.h"
#include "util.h"
#include "openvswitch/vlog.h"
#include "bitmap.h"
#include "vec.h"
#include "uuidset.h"

VLOG_DEFINE_THIS_MODULE(nbctl);

/* Should we wait (if specified by 'wait_type') even if the commands don't
 * change the database at all? */
static bool force_wait = false;

static char *
string_ptr(char *ptr)
{
    static char *s = "";

    return (ptr) ? ptr : s;
}

static char *OVS_WARN_UNUSED_RESULT
parse_l4_port(const char *arg, uint16_t *port_p)
{
    int64_t port;
    if (!ovs_scan(arg, "%"SCNd64, &port)
        || port < 0 || port > UINT16_MAX) {
        return xasprintf("%s: port must in range 0...65535", arg);
    }
    *port_p = port;
    return NULL;
}

static void
nbctl_add_base_prerequisites(struct ovsdb_idl *idl,
                             enum nbctl_wait_type wait_type)
{
    force_wait = false;

    ovsdb_idl_add_table(idl, &nbrec_table_nb_global);
    if (wait_type != NBCTL_WAIT_NONE) {
        ovsdb_idl_add_column(idl, &nbrec_nb_global_col_nb_cfg_timestamp);
        ovsdb_idl_add_column(idl, &nbrec_nb_global_col_sb_cfg);
        ovsdb_idl_add_column(idl, &nbrec_nb_global_col_sb_cfg_timestamp);
        if (wait_type == NBCTL_WAIT_HV) {
            ovsdb_idl_add_column(idl, &nbrec_nb_global_col_hv_cfg);
            ovsdb_idl_add_column(idl, &nbrec_nb_global_col_hv_cfg_timestamp);
        }
    }
}

static void
nbctl_pre_execute(struct ovsdb_idl *idl, struct ovsdb_idl_txn *txn,
                  enum nbctl_wait_type wait_type)
{
    const struct nbrec_nb_global *nb = nbrec_nb_global_first(idl);
    if (!nb) {
        /* XXX add verification that table is empty */
        nb = nbrec_nb_global_insert(txn);
    }

    /* Deal with potential overflows. */
    if (nb->nb_cfg == INT64_MAX) {
        nbrec_nb_global_set_nb_cfg(nb, 0);
    }

    if (wait_type != NBCTL_WAIT_NONE) {
        ovsdb_idl_txn_increment(txn, &nb->header_, &nbrec_nb_global_col_nb_cfg,
                                force_wait);
    }
}

static char *
nbctl_post_execute(struct ovsdb_idl *idl, struct ovsdb_idl_txn *txn,
                   enum ovsdb_idl_txn_status status,
                   enum nbctl_wait_type wait_type,
                   const struct timer *wait_timeout, long long int start_time,
                   bool print_wait_time)
{
    if (wait_type == NBCTL_WAIT_NONE) {
        if (force_wait) {
            VLOG_INFO("\"sync\" command has no effect without --wait");
        }
        return NULL;
    }
    if (status == TXN_UNCHANGED) {
        return NULL;
    }

    ovs_assert(status == TXN_SUCCESS);
    int64_t next_cfg = ovsdb_idl_txn_get_increment_new_value(txn);
    ovsdb_idl_enable_reconnect(idl);
    for (;;) {
        ovsdb_idl_run(idl);

        const struct nbrec_nb_global *nb;
        NBREC_NB_GLOBAL_FOR_EACH (nb, idl) {
            int64_t cur_cfg = (wait_type == NBCTL_WAIT_SB
                               ? nb->sb_cfg
                               : MIN(nb->sb_cfg, nb->hv_cfg));
            /* Detect if overflows happened within the cfg update. */
            int64_t delta = cur_cfg - next_cfg;
            if (cur_cfg >= next_cfg && delta < INT32_MAX) {
                if (print_wait_time) {
                    printf("Time spent on processing nb_cfg %"PRId64":\n",
                           next_cfg);

                    long long int nb_timestamp = nb->nb_cfg_timestamp;
                    long long int sb_timestamp = nb->sb_cfg_timestamp;
                    long long int hv_timestamp = nb->hv_cfg_timestamp;
                    printf("\tovn-northd delay before processing:"
                           "\t%lldms\n", nb_timestamp - start_time);
                    printf("\tovn-northd completion:"
                           "\t\t\t%lldms\n", sb_timestamp - start_time);
                    if (wait_type == NBCTL_WAIT_HV) {
                        printf("\tovn-controller(s) completion:"
                               "\t\t%lldms\n", hv_timestamp - start_time);
                    }
                }
                return NULL;
            }
        }
        ovsdb_idl_wait(idl);
        if (wait_timeout) {
            timer_wait(wait_timeout);
        }
        poll_block();
        if (wait_timeout && timer_expired(wait_timeout)) {
            return xstrdup("timeout expired");
        }
    }
}

static int
get_inactivity_probe(struct ovsdb_idl *idl)
{
    const struct nbrec_nb_global *nb = nbrec_nb_global_first(idl);
    int interval = DEFAULT_UTILS_PROBE_INTERVAL_MSEC;

    if (nb) {
        interval = smap_get_int(&nb->options, "nbctl_probe_interval",
                                interval);
    }

    return interval;
}

static char * OVS_WARN_UNUSED_RESULT dhcp_options_get(
    struct ctl_context *ctx, const char *id, bool must_exist,
    const struct nbrec_dhcp_options **);

/* A context for keeping track of which switch/router certain ports are
 * connected to.
 *
 * It is required to track changes that we did within current set of commands
 * because partial updates of sets in database are not reflected in the idl
 * until transaction is committed and updates received from the server. */
struct nbctl_context {
    struct ctl_context base;

    bool context_valid;
    struct shash lsp_to_ls_map;
    struct shash lrp_to_lr_map;
};

static struct ctl_context *
nbctl_ctx_create(void)
{
    struct nbctl_context *nbctx = xmalloc(sizeof *nbctx);
    *nbctx = (struct nbctl_context) {
        .context_valid = false,
        .lsp_to_ls_map = SHASH_INITIALIZER(&nbctx->lsp_to_ls_map),
        .lrp_to_lr_map = SHASH_INITIALIZER(&nbctx->lrp_to_lr_map),
    };
    return &nbctx->base;
}

static void
nbctl_ctx_destroy(struct ctl_context *base)
{
    struct nbctl_context *nbctx
        = CONTAINER_OF(base, struct nbctl_context, base);
    nbctx->context_valid = false;
    shash_destroy(&nbctx->lsp_to_ls_map);
    shash_destroy(&nbctx->lrp_to_lr_map);
    free(nbctx);
}

static char * OVS_WARN_UNUSED_RESULT lrp_to_lr(struct ctl_context *,
                       const struct nbrec_logical_router_port *,
                       const struct nbrec_logical_router **);

static void
nbctl_pre_context(struct ctl_context *base)
{
    ovsdb_idl_add_column(base->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(base->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(base->idl, &nbrec_logical_switch_port_col_name);

    ovsdb_idl_add_column(base->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(base->idl, &nbrec_logical_router_col_ports);

    ovsdb_idl_add_column(base->idl, &nbrec_logical_router_port_col_name);
}

/* Casts 'base' into 'struct nbctl_context' and initializes it if needed. */
static struct nbctl_context *
nbctl_context_get(struct ctl_context *base)
{
    struct nbctl_context *nbctx
        = CONTAINER_OF(base, struct nbctl_context, base);
    if (nbctx->context_valid) {
        return nbctx;
    }

    const struct nbrec_logical_switch *ls;
    NBREC_LOGICAL_SWITCH_FOR_EACH (ls, base->idl) {
        for (size_t i = 0; i < ls->n_ports; i++) {
            shash_add_once(&nbctx->lsp_to_ls_map, ls->ports[i]->name, ls);
        }
    }

    const struct nbrec_logical_router *lr;
    NBREC_LOGICAL_ROUTER_FOR_EACH (lr, base->idl) {
        for (size_t i = 0; i < lr->n_ports; i++) {
            shash_add_once(&nbctx->lrp_to_lr_map, lr->ports[i]->name, lr);
        }
    }

    nbctx->context_valid = true;
    return nbctx;
}

static void
nbctl_usage(void)
{
    printf("\
%s: OVN northbound DB management utility\n\
usage: %s [OPTIONS] COMMAND [ARG...]\n\
\n\
General commands:\n\
  init                      initialize the database\n\
  show                      print overview of database contents\n\
  show SWITCH               print overview of database contents for SWITCH\n\
  show ROUTER               print overview of database contents for ROUTER\n\
\n\
Logical switch commands:\n\
  [--may-exist | --add-duplicate]\n\
  ls-add [SWITCH]           create a logical switch named SWITCH\n\
  [--if-exists]\n\
  ls-del SWITCH             delete SWITCH and all its ports\n\
  ls-list                   print the names of all logical switches\n\
\n\
ACL commands:\n\
  [--type={switch | port-group}] [--log] [--severity=SEVERITY]\n\
  [--name=NAME] [--meter=METER] [--label=LABEL] [--may-exist]\n\
  [--apply-after-lb] [--tier=TIER]\n\
  [--sample-new=COLLECTOR_SET_ID] [--sample-est=COLLECTOR_SET_ID]\n\
  acl-add {SWITCH | PORTGROUP} DIRECTION PRIORITY MATCH ACTION\n\
          [NETWORK-FUNCTION-GROUP]\n\
                            add an ACL to SWITCH/PORTGROUP\n\
  [--type={switch | port-group}] [--tier=TIER]\n\
  acl-del {SWITCH | PORTGROUP} [DIRECTION [PRIORITY MATCH]]\n\
                            remove ACLs from SWITCH/PORTGROUP\n\
  [--type={switch | port-group}] [--all]\n\
  acl-list {SWITCH | PORTGROUP}\n\
                            print ACLs for SWITCH/PORTGROUP\n\
\n\
QoS commands:\n\
  [--may-exist]\n\
  qos-add SWITCH DIRECTION PRIORITY MATCH [rate=RATE [burst=BURST]]\n\
          [dscp=DSCP] [mark=MARK]\n\
                            add a QoS rule to SWITCH\n\
  qos-del SWITCH [{DIRECTION | UUID} [PRIORITY MATCH]]\n\
                            remove QoS rules from SWITCH\n\
  qos-list SWITCH           print QoS rules for SWITCH\n\
\n\
Mirror commands:\n\
  [--may-exist]\n\
  mirror-add NAME TYPE [INDEX] FILTER DEST\n\
                            add a mirror with given name\n\
  mirror-del [NAME]         remove mirrors\n\
  mirror-list               print mirrors\n\
  mirror-rule-add MIRROR-NAME PRIORITY MATCH ACTION\n\
                            add a mirror rule to given mirror\n\
                            ACTION must be 'mirror' or 'skip'\n\
  mirror-rule-del MIRROR-NAME [PRIORITY MATCH]\n\
                            remove mirror rules from a mirror\n\
\n\
Meter commands:\n\
  [--fair] [--may-exist]\n\
  meter-add NAME ACTION RATE UNIT [BURST]\n\
                            add a meter\n\
  meter-del [NAME]          remove meters\n\
  meter-list                print meters\n\
\n\
Logical switch port commands:\n\
  [--may-exist]\n\
  lsp-add SWITCH PORT       add logical port PORT on SWITCH\n\
  lsp-add SWITCH PORT PARENT TAG\n\
                            add logical port PORT on SWITCH with PARENT\n\
                            on TAG\n\
  [--if-exists]\n\
  lsp-del PORT              delete PORT from its attached switch\n\
  lsp-list SWITCH           print the names of all logical ports on SWITCH\n\
  lsp-get-parent PORT       get the parent of PORT if set\n\
  lsp-get-tag PORT          get the PORT's tag if set\n\
  lsp-set-addresses PORT [ADDRESS]...\n\
                            set MAC or MAC+IP addresses for PORT.\n\
  lsp-get-addresses PORT    get a list of MAC or MAC+IP addresses on PORT\n\
  lsp-set-port-security PORT [ADDRS]...\n\
                            set port security addresses for PORT.\n\
  lsp-get-port-security PORT    get PORT's port security addresses\n\
  lsp-get-up PORT           get state of PORT ('up' or 'down')\n\
  lsp-set-enabled PORT STATE\n\
                            set administrative state PORT\n\
                            ('enabled' or 'disabled')\n\
  lsp-get-enabled PORT      get administrative state PORT\n\
                            ('enabled' or 'disabled')\n\
  lsp-set-type PORT TYPE [peer=PEER]\n\
                            set the type for PORT\n\
  lsp-get-type PORT         get the type for PORT\n\
  lsp-set-options PORT KEY=VALUE [KEY=VALUE]...\n\
                            set options related to the type of PORT\n\
  lsp-get-options PORT      get the type specific options for PORT\n\
  lsp-set-dhcpv4-options PORT [DHCP_OPTIONS_UUID]\n\
                            set dhcpv4 options for PORT\n\
  lsp-get-dhcpv4-options PORT  get the dhcpv4 options for PORT\n\
  lsp-set-dhcpv6-options PORT [DHCP_OPTIONS_UUID]\n\
                            set dhcpv6 options for PORT\n\
  lsp-get-dhcpv6-options PORT  get the dhcpv6 options for PORT\n\
  lsp-get-ls PORT           get the logical switch which the port belongs to\n\
  [--may-exist]\n\
  lsp-attach-mirror PORT MIRROR   attach source PORT to MIRROR\n\
  lsp-detach-mirror PORT MIRROR   detach source PORT from MIRROR\n\
  [--may-exist]\n\
  lsp-add-router-port SWITCH PORT LRP_PEER\n\
                            create LSP of type router with\n\
                            router-port set to LRP_PEER\n\
  [--may-exist]\n\
  lsp-add-localnet-port SWITCH PORT NETWORK\n\
                            create LSP of type localnet with\n\
                            network_name set to NETWORK\n\
\n\
Forwarding group commands:\n\
  [--liveness]\n\
  fwd-group-add GROUP SWITCH VIP VMAC PORTS...\n\
                            add a forwarding group on SWITCH\n\
  [--if-exists]\n\
  fwd-group-del GROUP       delete a forwarding group\n\
  fwd-group-list [GROUP]    print forwarding groups\n\
\n\
Network function group commands:\n\
  [--may-exist]\n\
  nfg-add NETWORK-FUNCTION-GROUP ID MODE [NETWORK-FUNCTION]...\n\
                            create a network-function-group\n\
  [--if-exists]\n\
  nfg-del NETWORK-FUNCTION-GROUP\n\
                            delete a network-function-group\n\
  nfg-list [NETWORK-FUNCTION-GROUP]\n\
                            print network-function-groups\n\
  [--may-exist]\n\
  nfg-add-nf NETWORK-FUNCTION-GROUP NETWORK-FUNCTION\n\
                            add a network-function to a\n\
                            network-function-group\n\
  [--if-exists]\n\
  nfg-del-nf NETWORK-FUNCTION-GROUP NETWORK-FUNCTION\n\
                            delete a network-function from a\n\
                            network-function-group\n\
\n\
Network function commands:\n\
  [--may-exist]\n\
  nf-add NETWORK-FUNCTION ID PORT-IN [PORT-OUT]\n\
                           create a network-function\n\
  [--if-exists]\n\
  nf-del NETWORK-FUNCTION  delete a network-function\n\
  nf-list                  print all network-functions\n\
\n\n",program_name, program_name);
    printf("\
Logical router commands:\n\
  [--may-exist | --add-duplicate]\n\
  lr-add [ROUTER]           create a logical router named ROUTER\n\
  [--if-exists]\n\
  lr-del ROUTER             delete ROUTER and all its ports\n\
  lr-list                   print the names of all logical routers\n\
\n\
Logical router port commands:\n\
  [--may-exist]\n\
  lrp-add ROUTER PORT MAC [NETWORK]... [COLUMN[:KEY]=VALUE]...\n\
                            add logical port PORT on ROUTER\n\
  [--may-exist]\n\
  lrp-set-gateway-chassis PORT CHASSIS [PRIORITY]\n\
                            set gateway chassis for port PORT\n\
  lrp-set-options PORT KEY=VALUE [KEY=VALUE]...\n\
                            set router port options\n\
  lrp-del-gateway-chassis PORT CHASSIS\n\
                            delete gateway chassis from port PORT\n\
  lrp-get-gateway-chassis PORT\n\
                            print the names of all gateway chassis on PORT\n\
                            with PRIORITY\n\
  [--if-exists]\n\
  lrp-del PORT              delete PORT from its attached router\n\
  lrp-list ROUTER           print the names of all ports on ROUTER\n\
  lrp-set-enabled PORT STATE\n\
                            set administrative state PORT\n\
                            ('enabled' or 'disabled')\n\
  lrp-get-enabled PORT      get administrative state PORT\n\
                            ('enabled' or 'disabled')\n\
  lrp-set-redirect-type PORT TYPE\n\
                            set whether redirected packet to gateway chassis\n\
                            of PORT will be encapsulated or not\n\
                            ('overlay' or 'bridged')\n\
  lrp-get-redirect-type PORT\n\
                            get whether redirected packet to gateway chassis\n\
                            of PORT will be encapsulated or not\n\
                            ('overlay' or 'bridged')\n\
\n\
Route commands:\n\
  [--may-exist] [--policy=POLICY] [--ecmp] [--ecmp-symmetric-reply]\n\
  [--override-connected] [--route-table=ROUTE_TABLE] [--bfd]\n\
  lr-route-add ROUTER PREFIX NEXTHOP [PORT]\n\
                            add a route to ROUTER\n\
  [--if-exists] [--policy=POLICY] [--route-table=ROUTE_TABLE]\n\
  lr-route-del ROUTER [PREFIX [NEXTHOP [PORT]]]\n\
                            remove routes from ROUTER\n\
  [--route-table=ROUTE_TABLE]\n\
  lr-route-list ROUTER      print routes for ROUTER\n\
\n\
Policy commands:\n\
  [--may-exist] [--bfd] [--chain=CHAIN] [--output-port=OUTPUT_PORT]\n\
  lr-policy-add ROUTER PRIORITY MATCH ACTION [NEXTHOP,[NEXTHOP,...]]\n\
                [OPTIONS KEY=VALUE ...]\n\
                            add a policy to ROUTER\n\
  [--if-exists] [--chain=CHAIN]\n\
  lr-policy-del ROUTER [{PRIORITY | UUID} [MATCH]]\n\
                            remove policies from ROUTER\n\
  lr-policy-list ROUTER     print policies for ROUTER\n\
\n\n");
    printf("\
NAT commands:\n\
  [--may-exist] [--stateless] [--portrange] [--add-route]\n\
  [--gateway-port=GATEWAY_PORT] [--priority=PRIORITY] [--match=MATCH]\n\
  [--name=NAME]\n\
  lr-nat-add ROUTER TYPE EXTERNAL_IP LOGICAL_IP\n\
             [LOGICAL_PORT EXTERNAL_MAC] [EXTERNAL_PORT_RANGE]\n\
                            add a NAT to ROUTER\n\
  [--if-exists] [--match=MATCH] [--name=NAME]\n\
  lr-nat-del ROUTER [TYPE [IP] [GATEWAY_PORT]]\n\
                            remove NATs from ROUTER\n\
  lr-nat-list ROUTER        print NATs for ROUTER\n\
  [--is-exempted]\n\
  lr-nat-update-ext-ip ROUTER TYPE IP ADDRESS_SET\n\
                            update external IP address set for a NAT rule\n\
\n\
LB commands:\n\
  [--may-exist | --add-duplicate] [--reject] [--event] [--template]\n\
  [--add-route]\n\
  lb-add LB VIP[:PORT] IP[:PORT]... [PROTOCOL] [ADDRESS_FAMILY]\n\
                            create a load-balancer or add a VIP to an\n\
                            existing load balancer\n\
  [--if-exists]\n\
  lb-del LB [VIP]           remove a load-balancer or just the VIP from\n\
                            the load balancer\n\
  lb-list [LB]              print load-balancers\n\
  [--may-exist]\n\
  lr-lb-add ROUTER LB       add a load-balancer to ROUTER\n\
  [--if-exists]\n\
  lr-lb-del ROUTER [LB]     remove load-balancers from ROUTER\n\
  lr-lb-list ROUTER         print load-balancers\n\
  [--may-exist]\n\
  ls-lb-add SWITCH LB       add a load-balancer to SWITCH\n\
  [--if-exists]\n\
  ls-lb-del SWITCH [LB]     remove load-balancers from SWITCH\n\
  ls-lb-list SWITCH         print load-balancers\n\
\n\
DHCP Options commands:\n\
  dhcp-options-create CIDR [EXTERNAL_IDS]\n\
                           create a DHCP options row with CIDR\n\
  dhcp-options-del DHCP_OPTIONS_UUID\n\
                           delete DHCP_OPTIONS_UUID\n\
  dhcp-options-list        lists the DHCP_Options rows\n\
  dhcp-options-set-options DHCP_OPTIONS_UUID KEY=VALUE [KEY=VALUE]...\n\
                           set DHCP options for DHCP_OPTIONS_UUID\n\
  dhcp-options-get-options DHCP_OPTIONS_UUID\n\
                           displays the DHCP options for DHCP_OPTIONS_UUID\n\
\n\
Connection commands:\n\
  get-connection             print the connections\n\
  del-connection             delete the connections\n\
  [--inactivity-probe=MSECS]\n\
  set-connection TARGET...   set the list of connections to TARGET...\n\
\n\
SSL/TLS commands:\n\
  get-ssl                     print the SSL/TLS configuration\n\
  del-ssl                     delete the SSL/TLS configuration\n\
  [--bootstrap]\n\
  set-ssl PRIV-KEY CERT CA-CERT [SSL-PROTOS [SSL-CIPHERS [SSL-CIPHERSUITES]]]\n\
                              set the SSL/TLS configuration\n\
\n\
Port group commands:\n\
  pg-add PG [PORTS]           create port group PG with optional PORTS\n\
  pg-set-ports PG PORTS       set PORTS on port group PG\n\
  pg-del PG                   delete port group PG\n\
  pg-get-ports PG             get PORTS on port group PG\n\
\n\
HA chassis group commands:\n\
  ha-chassis-group-add GRP    create an HA chassis group GRP\n\
  ha-chassis-group-del GRP    delete the HA chassis group GRP\n\
  ha-chassis-group-list [GRP] print the supplied HA chassis group or all\n\
                              if none supplied\n\
  ha-chassis-group-add-chassis GRP CHASSIS PRIORITY\n\
                              add an HA chassis with PRIORITY to GRP\n\
  ha-chassis-group-remove-chassis GRP CHASSIS\n\
                              remove the HA chassis CHASSIS from GRP\n\
  ha-chassis-group-set-chassis-prio GRP CHASSIS PRIORITY\n\
                              set PRIORITY of CHASSIS in GRP\n\
\n\
Control Plane Protection Policy commands:\n\
  copp-add NAME PROTO METER\n\
                            add a copp policy for PROTO packets on NAME\n\
                            CoPP policy based on an existing METER.\n\
  copp-del NAME [PROTO]\n\
                            delete the copp policy for PROTO packets for\n\
                            NAME copp. If PROTO is not specified, delete all\n\
                            copp policies defined for NAME.\n\
  copp-list NAME\n\
                            list all copp policies defined for control\n\
                            protocols NAME.\n\
  ls-copp-add NAME SWITCH\n\
                            add a NAME copp policy on SWITCH logical switch.\n\
  lr-copp-add NAME ROUTER\n\
                            add a NAME copp policy on ROUTER logical router.\n\
\n\
MAC_Binding commands:\n\
  [--may-exist]\n\
  static-mac-binding-add LOGICAL_PORT IP MAC\n\
                                    add a Static_MAC_Binding entry\n\
  [--if-exists]\n\
  static-mac-binding-del LOGICAL_PORT IP\n\
                                    delete Static_MAC_Binding entry\n\
  static-mac-binding-list           list all Static_MAC_Binding entries\n\
\n\
Logical Switch Port Health Check:\n\
  lsp-hc-add PORT PROTOCOL SOURCE_IP [DST_PORT] ADDRESS\n\
                            add health check monitoring for PORT\n\
  lsp-hc-del PORT [HC_UUID] delete health check monitoring for PORT\n\
  lsp-hc-list PORT          list health checks for PORT\n\
\n\
%s\
%s\
\n\
Synchronization command (use with --wait=sb|hv):\n\
  sync                     wait even for earlier changes to take effect\n\
\n\
Options:\n\
  --db=DATABASE               connect to DATABASE\n\
                              (default: %s)\n\
  --no-wait, --wait=none      do not wait for OVN reconfiguration (default)\n\
  --no-leader-only            accept any cluster member, not just the leader\n\
  --no-shuffle-remotes        do not shuffle the order of remotes\n\
  --wait=sb                   wait for southbound database update\n\
  --wait=hv                   wait for all chassis to catch up\n\
  --print-wait-time           print time spent on waiting\n\
  -t, --timeout=SECS          wait at most SECS seconds\n\
  --dry-run                   do not commit changes to database\n\
  --oneline                   print exactly one line of output per command\n",
           ctl_get_db_cmd_usage(),
           ctl_list_db_tables_usage(), default_nb_db());
    table_usage();
    daemon_usage();
    vlog_usage();
    printf("\
  --no-syslog             equivalent to --verbose=nbctl:syslog:warn\n");
    printf("\n\
Other options:\n\
  -h, --help                  display this help message\n\
  -V, --version               display version information\n");
    stream_usage("database", true, true, true);
    exit(EXIT_SUCCESS);
}

/* One should not use ctl_fatal() within commands because it will kill the
 * daemon if we're in daemon mode.  Use ctl_error() instead and return
 * gracefully.  */
#define ctl_fatal dont_use_ctl_fatal_use_ctl_error_and_return

/* Find a logical router given its id. */
static char * OVS_WARN_UNUSED_RESULT
lr_by_name_or_uuid(struct ctl_context *ctx, const char *id,
                   bool must_exist, const struct nbrec_logical_router **lr_p)
{
    const struct nbrec_logical_router *lr = NULL;
    bool is_uuid = false;
    struct uuid lr_uuid;

    *lr_p = NULL;
    if (uuid_from_string(&lr_uuid, id)) {
        is_uuid = true;
        lr = nbrec_logical_router_get_for_uuid(ctx->idl, &lr_uuid);
    }

    if (!lr) {
        const struct nbrec_logical_router *iter;

        NBREC_LOGICAL_ROUTER_FOR_EACH(iter, ctx->idl) {
            if (strcmp(iter->name, id)) {
                continue;
            }
            if (lr) {
                return xasprintf("Multiple logical routers named '%s'.  "
                                 "Use a UUID.", id);
            }
            lr = iter;
        }
    }

    if (!lr && must_exist) {
        return xasprintf("%s: router %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *lr_p = lr;
    return NULL;
}

/* Find an Address Set given its id. */
static char * OVS_WARN_UNUSED_RESULT
address_set_by_name_or_uuid(struct ctl_context *ctx,
                            const char *id, bool must_exist,
                            const struct nbrec_address_set **addr_set_p)
{
    const struct nbrec_address_set *addr_set = NULL;
    bool is_uuid = false;
    struct uuid addr_set_uuid;

    *addr_set_p = NULL;
    if (uuid_from_string(&addr_set_uuid, id)) {
        is_uuid = true;
        addr_set = nbrec_address_set_get_for_uuid(ctx->idl, &addr_set_uuid);
    }

    if (!addr_set) {
        const struct nbrec_address_set *iter;

        NBREC_ADDRESS_SET_FOR_EACH (iter, ctx->idl) {
            if (strcmp(iter->name, id)) {
                continue;
            }
            if (addr_set) {
                return xasprintf("Multiple Address Sets named '%s'.  "
                                 "Use a UUID.", id);
            }
            addr_set = iter;
        }
    }

    if (!addr_set && must_exist) {
        return xasprintf("%s: Address Set %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *addr_set_p = addr_set;
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
ls_by_name_or_uuid(struct ctl_context *ctx, const char *id, bool must_exist,
                   const struct nbrec_logical_switch **ls_p)
{
    const struct nbrec_logical_switch *ls = NULL;
    *ls_p = NULL;

    struct uuid ls_uuid;
    bool is_uuid = uuid_from_string(&ls_uuid, id);
    if (is_uuid) {
        ls = nbrec_logical_switch_get_for_uuid(ctx->idl, &ls_uuid);
    }

    if (!ls) {
        const struct nbrec_logical_switch *iter;

        NBREC_LOGICAL_SWITCH_FOR_EACH(iter, ctx->idl) {
            if (strcmp(iter->name, id)) {
                continue;
            }
            if (ls) {
                return xasprintf("Multiple logical switches named '%s'.  "
                                 "Use a UUID.", id);
            }
            ls = iter;
        }
    }

    if (!ls && must_exist) {
        return xasprintf("%s: switch %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *ls_p = ls;
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
lb_by_name_or_uuid(struct ctl_context *ctx, const char *id, bool must_exist,
                   const struct nbrec_load_balancer **lb_p)
{
    const struct nbrec_load_balancer *lb = NULL;

    struct uuid lb_uuid;
    bool is_uuid = uuid_from_string(&lb_uuid, id);
    if (is_uuid) {
        lb = nbrec_load_balancer_get_for_uuid(ctx->idl, &lb_uuid);
    }

    if (!lb) {
        const struct nbrec_load_balancer *iter;

        NBREC_LOAD_BALANCER_FOR_EACH(iter, ctx->idl) {
            if (strcmp(iter->name, id)) {
                continue;
            }
            if (lb) {
                return xasprintf("Multiple load balancers named '%s'.  "
                                 "Use a UUID.", id);
            }
            lb = iter;
        }
    }

    if (!lb && must_exist) {
        return xasprintf("%s: load balancer %s not found", id,
                         is_uuid ? "UUID" : "name");
    }

    if (lb_p) {
        *lb_p = lb;
    }
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
pg_by_name_or_uuid(struct ctl_context *ctx, const char *id, bool must_exist,
                   const struct nbrec_port_group **pg_p)
{
    const struct nbrec_port_group *pg = NULL;
    *pg_p = NULL;

    struct uuid pg_uuid;
    bool is_uuid = uuid_from_string(&pg_uuid, id);
    if (is_uuid) {
        pg = nbrec_port_group_get_for_uuid(ctx->idl, &pg_uuid);
    }

    if (!pg) {
        const struct nbrec_port_group *iter;

        NBREC_PORT_GROUP_FOR_EACH (iter, ctx->idl) {
            if (!strcmp(iter->name, id)) {
                pg = iter;
                break;
            }
        }
    }

    if (!pg && must_exist) {
        return xasprintf("%s: port group %s not found", id,
                         is_uuid ? "UUID" : "name");
    }

    *pg_p = pg;
    return NULL;
}

static void
print_alias(const struct smap *external_ids, const char *key, struct ds *s)
{
    const char *alias = smap_get(external_ids, key);
    if (alias && alias[0]) {
        ds_put_format(s, " (aka %s)", alias);
    }
}

/* gateway_chassis ordering
 *  */
static int
compare_chassis_prio_(const void *gc1_, const void *gc2_)
{
    const struct nbrec_gateway_chassis *const *gc1p = gc1_;
    const struct nbrec_gateway_chassis *const *gc2p = gc2_;
    const struct nbrec_gateway_chassis *gc1 = *gc1p;
    const struct nbrec_gateway_chassis *gc2 = *gc2p;

    int prio_diff = gc2->priority - gc1->priority;
    if (!prio_diff) {
        return strcmp(gc2->name, gc1->name);
    }
    return prio_diff;
}

static const struct nbrec_gateway_chassis **
get_ordered_gw_chassis_prio_list(const struct nbrec_logical_router_port *lrp)
{
    const struct nbrec_gateway_chassis **gcs;
    int i;

    gcs = xmalloc(sizeof *gcs * lrp->n_gateway_chassis);
    for (i = 0; i < lrp->n_gateway_chassis; i++) {
        gcs[i] = lrp->gateway_chassis[i];
    }

    qsort(gcs, lrp->n_gateway_chassis, sizeof *gcs, compare_chassis_prio_);
    return gcs;
}

/* Given pointer to logical router, this routine prints the router
 * information.  */
static void
print_lr(const struct nbrec_logical_router *lr, struct ds *s)
{
    ds_put_format(s, "router "UUID_FMT" (%s)",
                  UUID_ARGS(&lr->header_.uuid), lr->name);
    print_alias(&lr->external_ids, "neutron:router_name", s);
    ds_put_char(s, '\n');

    for (size_t i = 0; i < lr->n_ports; i++) {
        const struct nbrec_logical_router_port *lrp = lr->ports[i];
        ds_put_format(s, "    port %s\n", lrp->name);
        if (lrp->mac) {
            ds_put_cstr(s, "        mac: ");
            ds_put_format(s, "\"%s\"\n", lrp->mac);

            /* Have the mac address in an array. */
            struct eth_addr ea;
            eth_addr_from_string(lrp->mac, &ea);
            struct in6_addr lla;
            in6_generate_lla(ea, &lla);

            ds_put_cstr(s, "        ipv6-lla: \"");
            ipv6_format_addr(&lla, s);
            ds_put_cstr(s, "\"\n");
        }
        if (lrp->n_networks) {
            ds_put_cstr(s, "        networks: [");
            for (size_t j = 0; j < lrp->n_networks; j++) {
                ds_put_format(s, "%s\"%s\"",
                        j == 0 ? "" : ", ",
                        lrp->networks[j]);
            }
            ds_put_cstr(s, "]\n");
        }

        const char *route_table = smap_get(&lrp->options, "route_table");
        if (route_table) {
            ds_put_format(s, "        route-table: %s\n", route_table);
        }

        if (lrp->n_gateway_chassis) {
            const struct nbrec_gateway_chassis **gcs;

            gcs = get_ordered_gw_chassis_prio_list(lrp);
            ds_put_cstr(s, "        gateway chassis: [");
            for (size_t j = 0; j < lrp->n_gateway_chassis; j++) {
                const struct nbrec_gateway_chassis *gc = gcs[j];
                ds_put_format(s, "%s ", gc->chassis_name);
            }
            ds_chomp(s, ' ');
            ds_put_cstr(s, "]\n");
            free(gcs);
        }

        if (lrp->peer) {
            ds_put_format(s, "        peer: %s\n", lrp->peer);
        }
    }

    for (size_t i = 0; i < lr->n_nat; i++) {
        const struct nbrec_nat *nat = lr->nat[i];
        ds_put_format(s, "    nat "UUID_FMT"\n",
                  UUID_ARGS(&nat->header_.uuid));
        ds_put_cstr(s, "        external ip: ");
        ds_put_format(s, "\"%s\"\n", nat->external_ip);
        if (nat->external_port_range[0]) {
          ds_put_cstr(s, "        external port(s): ");
          ds_put_format(s, "\"%s\"\n", nat->external_port_range);
        }
        ds_put_cstr(s, "        logical ip: ");
        ds_put_format(s, "\"%s\"\n", nat->logical_ip);
        ds_put_cstr(s, "        type: ");
        ds_put_format(s, "\"%s\"\n", nat->type);
    }
}

static void
print_ls(const struct nbrec_logical_switch *ls, struct ds *s)
{
    ds_put_format(s, "switch "UUID_FMT" (%s)",
                  UUID_ARGS(&ls->header_.uuid), ls->name);
    print_alias(&ls->external_ids, "neutron:network_name", s);
    ds_put_char(s, '\n');

    for (size_t i = 0; i < ls->n_ports; i++) {
        const struct nbrec_logical_switch_port *lsp = ls->ports[i];

        ds_put_format(s, "    port %s", lsp->name);
        print_alias(&lsp->external_ids, "neutron:port_name", s);
        ds_put_char(s, '\n');

        if (lsp->type[0]) {
            ds_put_format(s, "        type: %s\n", lsp->type);
        }
        if (lsp->parent_name) {
            ds_put_format(s, "        parent: %s\n", lsp->parent_name);
        }
        if (lsp->n_tag) {
            ds_put_format(s, "        tag: %"PRIu64"\n", lsp->tag[0]);
        }

        /* Print the addresses, but not if there's just a single "router"
         * address because that's just clutter. */
        if (lsp->n_addresses
            && !(lsp->n_addresses == 1
                 && !strcmp(lsp->addresses[0], "router"))) {
            ds_put_cstr(s, "        addresses: [");
            for (size_t j = 0; j < lsp->n_addresses; j++) {
                ds_put_format(s, "%s\"%s\"",
                        j == 0 ? "" : ", ",
                        lsp->addresses[j]);
            }
            ds_put_cstr(s, "]\n");
        }

        const char *router_port = smap_get(&lsp->options, "router-port");
        if (router_port) {
            ds_put_format(s, "        router-port: %s\n", router_port);
        }
        if (lsp->peer) {
            ds_put_format(s, "        peer: %s\n", lsp->peer);
        }
    }
}

static void
nbctl_init(struct ctl_context *ctx OVS_UNUSED)
{
}

static void
nbctl_pre_sync(struct ctl_context *base OVS_UNUSED)
{
    force_wait = true;
    /* Monitor nb_cfg to detect and handle potential overflows. */
    ovsdb_idl_add_column(base->idl, &nbrec_nb_global_col_nb_cfg);
}

static void
nbctl_sync(struct ctl_context *ctx OVS_UNUSED)
{
}

static void
nbctl_pre_show(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_external_ids);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_external_ids);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_parent_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_peer);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_tag);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_addresses);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_options);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_external_ids);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_nat);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_networks);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_gateway_chassis);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_peer);

    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_chassis_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_port_range);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_type);
}

static void
nbctl_show(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;

    if (ctx->argc == 2) {
        char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], false, &ls);
        if (error) {
            ctx->error = error;
            return;
        }
        if (ls) {
            print_ls(ls, &ctx->output);
        }
    } else {
        NBREC_LOGICAL_SWITCH_FOR_EACH(ls, ctx->idl) {
            print_ls(ls, &ctx->output);
        }
    }
    const struct nbrec_logical_router *lr;

    if (ctx->argc == 2) {
        char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], false, &lr);
        if (error) {
            ctx->error = error;
            return;
        }
        if (lr) {
            print_lr(lr, &ctx->output);
        }
    } else {
        NBREC_LOGICAL_ROUTER_FOR_EACH(lr, ctx->idl) {
            print_lr(lr, &ctx->output);
        }
    }
}

static void
nbctl_pre_ls_add(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);
}

static void
nbctl_ls_add(struct ctl_context *ctx)
{
    const char *ls_name = ctx->argc == 2 ? ctx->argv[1] : NULL;

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool add_duplicate = shash_find(&ctx->options, "--add-duplicate") != NULL;
    if (may_exist && add_duplicate) {
        ctl_error(ctx, "--may-exist and --add-duplicate may not be used "
                  "together");
        return;
    }

    if (ls_name) {
        if (!add_duplicate) {
            const struct nbrec_logical_switch *ls;
            NBREC_LOGICAL_SWITCH_FOR_EACH (ls, ctx->idl) {
                if (!strcmp(ls->name, ls_name)) {
                    if (may_exist) {
                        return;
                    }
                    ctl_error(ctx, "%s: a switch with this name already "
                              "exists", ls_name);
                    return;
                }
            }
        }
    } else if (may_exist) {
        ctl_error(ctx, "--may-exist requires specifying a name");
        return;
    } else if (add_duplicate) {
        ctl_error(ctx, "--add-duplicate requires specifying a name");
        return;
    }

    struct nbrec_logical_switch *ls;
    ls = nbrec_logical_switch_insert(ctx->txn);
    if (ls_name) {
        nbrec_logical_switch_set_name(ls, ls_name);
    }
}

static void
nbctl_pre_ls_del(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);
}

static void
nbctl_ls_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    struct nbctl_context *nbctx = nbctl_context_get(ctx);
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch *ls = NULL;

    char *error = ls_by_name_or_uuid(ctx, id, must_exist, &ls);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!ls) {
        return;
    }

    /* Updating runtime cache. */
    for (size_t i = 0; i < ls->n_ports; i++) {
        shash_find_and_delete(&nbctx->lsp_to_ls_map, ls->ports[i]->name);
    }

    nbrec_logical_switch_delete(ls);
}

static void
nbctl_pre_ls_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
}

static void
nbctl_ls_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;
    struct smap switches;

    smap_init(&switches);
    NBREC_LOGICAL_SWITCH_FOR_EACH(ls, ctx->idl) {
        smap_add_format(&switches, ls->name, UUID_FMT " (%s)",
                        UUID_ARGS(&ls->header_.uuid), ls->name);
    }
    const struct smap_node **nodes = smap_sort(&switches);
    for (size_t i = 0; i < smap_count(&switches); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&switches);
    free(nodes);
}

static char * OVS_WARN_UNUSED_RESULT
lsp_by_name_or_uuid(struct ctl_context *ctx, const char *id,
                    bool must_exist,
                    const struct nbrec_logical_switch_port **lsp_p)
{
    const struct nbrec_logical_switch_port *lsp = NULL;
    *lsp_p = NULL;

    struct uuid lsp_uuid;
    bool is_uuid = uuid_from_string(&lsp_uuid, id);
    if (is_uuid) {
        lsp = nbrec_logical_switch_port_get_for_uuid(ctx->idl, &lsp_uuid);
    }

    if (!lsp) {
        NBREC_LOGICAL_SWITCH_PORT_FOR_EACH(lsp, ctx->idl) {
            if (!strcmp(lsp->name, id)) {
                break;
            }
        }
    }

    if (!lsp && must_exist) {
        return xasprintf("%s: port %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *lsp_p = lsp;
    return NULL;
}

/* Returns the logical switch that contains 'lsp'. */
static char * OVS_WARN_UNUSED_RESULT
lsp_to_ls(struct ctl_context *ctx,
          const struct nbrec_logical_switch_port *lsp,
          const struct nbrec_logical_switch **ls_p)
{
    struct nbctl_context *nbctx = nbctl_context_get(ctx);
    const struct nbrec_logical_switch *ls;
    *ls_p = NULL;

    ls = shash_find_data(&nbctx->lsp_to_ls_map, lsp->name);
    if (ls) {
        *ls_p = ls;
        return NULL;
    }
    /* Can't happen because of the database schema */
    return xasprintf("logical port %s is not part of any logical switch",
                     lsp->name);
}

static const char *
ls_get_name(const struct nbrec_logical_switch *ls,
                 char uuid_s[UUID_LEN + 1], size_t uuid_s_size)
{
    if (ls->name[0]) {
        return ls->name;
    }
    snprintf(uuid_s, uuid_s_size, UUID_FMT, UUID_ARGS(&ls->header_.uuid));
    return uuid_s;
}

static void
nbctl_pre_lsp_add(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_parent_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_tag_request);
}

static void
nbctl_lsp_add(struct ctl_context *ctx)
{
    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    struct nbctl_context *nbctx = nbctl_context_get(ctx);

    const struct nbrec_logical_switch *ls = NULL;
    char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *parent_name;
    int64_t tag;
    if (ctx->argc == 3) {
        parent_name = NULL;
        tag = -1;
    } else if (ctx->argc == 5) {
        /* Validate tag. */
        parent_name = ctx->argv[3];
        if (!ovs_scan(ctx->argv[4], "%"SCNd64, &tag)
            || tag < 0 || tag > 4095) {
            ctl_error(ctx, "%s: invalid tag (must be in range 0 to 4095)",
                      ctx->argv[4]);
            return;
        }
    } else {
        ctl_error(ctx, "lsp-add with parent must also specify a tag");
        return;
    }

    const char *lsp_name = ctx->argv[2];
    const struct nbrec_logical_switch_port *lsp;
    error = lsp_by_name_or_uuid(ctx, lsp_name, false, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lsp) {
        if (!may_exist) {
            ctl_error(ctx, "%s: a port with this name already exists",
                      lsp_name);
            return;
        }

        const struct nbrec_logical_switch *lsw;
        error = lsp_to_ls(ctx, lsp, &lsw);
        if (error) {
            ctx->error = error;
            return;
        }
        if (lsw != ls) {
            char uuid_s[UUID_LEN + 1];
            ctl_error(ctx, "%s: port already exists but in switch %s",
                      lsp_name, ls_get_name(lsw, uuid_s, sizeof uuid_s));
            return;
        }

        if (parent_name) {
            if (!lsp->parent_name) {
                ctl_error(ctx, "%s: port already exists but has no parent",
                          lsp_name);
                return;
            } else if (strcmp(parent_name, lsp->parent_name)) {
                ctl_error(ctx, "%s: port already exists with different parent "
                          "%s", lsp_name, lsp->parent_name);
                return;
            }

            if (!lsp->n_tag_request) {
                ctl_error(ctx, "%s: port already exists but has no "
                          "tag_request", lsp_name);
                return;
            } else if (lsp->tag_request[0] != tag) {
                ctl_error(ctx, "%s: port already exists with different "
                          "tag_request %"PRId64, lsp_name,
                          lsp->tag_request[0]);
                return;
            }
        } else {
            if (lsp->parent_name) {
                ctl_error(ctx, "%s: port already exists but has parent %s",
                          lsp_name, lsp->parent_name);
                return;
            }
        }

        return;
    }

    /* Create the logical port. */
    lsp = nbrec_logical_switch_port_insert(ctx->txn);
    nbrec_logical_switch_port_set_name(lsp, lsp_name);
    if (tag >= 0) {
        nbrec_logical_switch_port_set_parent_name(lsp, parent_name);
        nbrec_logical_switch_port_set_tag_request(lsp, &tag, 1);
    }

    /* Insert the logical port into the logical switch. */
    nbrec_logical_switch_update_ports_addvalue(ls, lsp);

    /* Updating runtime cache. */
    shash_add(&nbctx->lsp_to_ls_map, lsp_name, ls);
}

static void
nbctl_pre_lsp_del(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

/* Removes logical switch port 'lsp' from the logical switch 'ls'. */
static void
remove_lsp(struct ctl_context *ctx,
           const struct nbrec_logical_switch *ls,
           const struct nbrec_logical_switch_port *lsp)
{
    struct nbctl_context *nbctx = nbctl_context_get(ctx);

    /* Updating runtime cache. */
    shash_find_and_delete(&nbctx->lsp_to_ls_map, lsp->name);

    /* First remove 'lsp' from the array of ports.  This is what will
     * actually cause the logical port to be deleted when the transaction is
     * sent to the database server (due to garbage collection). */
    nbrec_logical_switch_update_ports_delvalue(ls, lsp);

    /* Delete 'lsp' from the IDL.  This won't have a real effect on the
     * database server (the IDL will suppress it in fact) but it means that it
     * won't show up when we iterate with NBREC_LOGICAL_SWITCH_PORT_FOR_EACH
     * later. */
    nbrec_logical_switch_port_delete(lsp);
}

static void
nbctl_lsp_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, ctx->argv[1], must_exist, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lsp) {
        return;
    }

    /* Find the switch that contains 'lsp', then delete it. */
    const struct nbrec_logical_switch *ls;

    error = lsp_to_ls(ctx, lsp, &ls);
    if (error) {
        ctx->error = error;
        return;
    }
    remove_lsp(ctx, ls, lsp);
}

static void
nbctl_pre_lsp_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
nbctl_lsp_list(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch *ls;
    struct smap lsps;
    size_t i;

    char *error = ls_by_name_or_uuid(ctx, id, true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    smap_init(&lsps);
    for (i = 0; i < ls->n_ports; i++) {
        const struct nbrec_logical_switch_port *lsp = ls->ports[i];
        smap_add_format(&lsps, lsp->name, UUID_FMT " (%s)",
                        UUID_ARGS(&lsp->header_.uuid), lsp->name);
    }
    const struct smap_node **nodes = smap_sort(&lsps);
    for (i = 0; i < smap_count(&lsps); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&lsps);
    free(nodes);
}

static void
nbctl_pre_lsp_get_parent(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_parent_name);
}

static void
nbctl_lsp_get_parent(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, ctx->argv[1], true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lsp->parent_name) {
        ds_put_format(&ctx->output, "%s\n", lsp->parent_name);
    }
}

static void
nbctl_pre_lsp_get_tag(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_tag);
}

static void
nbctl_lsp_get_tag(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, ctx->argv[1], true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lsp->n_tag > 0) {
        ds_put_format(&ctx->output, "%"PRId64"\n", lsp->tag[0]);
    }
}

static void
nbctl_pre_lsp_set_addresses(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_addresses);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_port_col_dynamic_addresses);
}

static char *
lsp_contains_duplicates(const struct nbrec_logical_switch *ls,
                        const struct nbrec_logical_switch_port *lsp,
                        const char *address)
{
    char *sub_error = NULL;
    struct lport_addresses laddrs;
    if (!extract_lsp_addresses(address, &laddrs)) {
        return NULL;
    }

    for (size_t i = 0; i < ls->n_ports; i++) {
        struct nbrec_logical_switch_port *lsp_test = ls->ports[i];
        if (lsp_test == lsp) {
            continue;
        }
        for (size_t j = 0; j < lsp_test->n_addresses; j++) {
            struct lport_addresses laddrs_test;
            char *addr = lsp_test->addresses[j];
            if (is_dynamic_lsp_address(addr) && lsp_test->dynamic_addresses) {
                addr = lsp_test->dynamic_addresses;
            }
            if (extract_lsp_addresses(addr, &laddrs_test)) {
                bool has_duplicate = port_contains_duplicate_ip(
                    &laddrs, &laddrs_test, lsp_test->name, &sub_error);
                destroy_lport_addresses(&laddrs_test);
                if (has_duplicate) {
                    goto err_out;
                }
            }
        }
    }

err_out: ;
    char *error = NULL;
    if (sub_error) {
        error = xasprintf("Error on switch %s: %s", ls->name, sub_error);
        free(sub_error);
    }
    destroy_lport_addresses(&laddrs);
    return error;
}

static void
nbctl_lsp_set_addresses(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    const struct nbrec_logical_switch *ls;
    error = lsp_to_ls(ctx, lsp, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    int i;
    for (i = 2; i < ctx->argc; i++) {
        char ipv6_s[IPV6_SCAN_LEN + 1];
        struct eth_addr ea;
        ovs_be32 ip;

        if (strcmp(ctx->argv[i], "unknown") && strcmp(ctx->argv[i], "dynamic")
            && strcmp(ctx->argv[i], "router")
            && !ovs_scan(ctx->argv[i], ETH_ADDR_SCAN_FMT,
                         ETH_ADDR_SCAN_ARGS(ea))
            && !ovs_scan(ctx->argv[i], "dynamic "IPV6_SCAN_FMT, ipv6_s)
            && !ovs_scan(ctx->argv[i], "dynamic "IP_SCAN_FMT,
                         IP_SCAN_ARGS(&ip))) {
            ctl_error(ctx, "%s: Invalid address format. See ovn-nb(5). "
                      "Hint: An Ethernet address must be "
                      "listed before an IP address, together as a single "
                      "argument.", ctx->argv[i]);
            return;
        }

        error = lsp_contains_duplicates(ls, lsp, ctx->argv[i]);
        if (error) {
            ctl_error(ctx, "%s", error);
            free(error);
            return;
        }
    }

    nbrec_logical_switch_port_set_addresses(lsp,
            (const char **) ctx->argv + 2, ctx->argc - 2);
}

static void
nbctl_pre_lsp_get_addresses(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_addresses);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_options);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_networks);
}

static char * OVS_WARN_UNUSED_RESULT
lrp_by_name_or_uuid(struct ctl_context *ctx, const char *id, bool must_exist,
                    const struct nbrec_logical_router_port **lrp_p);

static void
nbctl_lsp_get_addresses(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;
    struct svec addresses;
    const char *mac;
    size_t i;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *router_port = smap_get(&lsp->options, "router-port");
    if (lsp->n_addresses == 1 && !strcmp(lsp->addresses[0], "router") &&
        router_port) {
        const struct nbrec_logical_router_port *lrp;
        error = lrp_by_name_or_uuid(ctx, router_port, false, &lrp);
        if (lrp) {
            ds_put_format(&ctx->output, "%s", lrp->mac);
            for (size_t j = 0; j < lrp->n_networks; j++) {
                ds_put_format(&ctx->output, " %s", lrp->networks[j]);
            }
            ds_put_cstr(&ctx->output, "\n");
            return;
        }
    }

    svec_init(&addresses);
    for (i = 0; i < lsp->n_addresses; i++) {
        svec_add(&addresses, lsp->addresses[i]);
    }
    svec_sort(&addresses);
    SVEC_FOR_EACH(i, mac, &addresses) {
        ds_put_format(&ctx->output, "%s\n", mac);
    }
    svec_destroy(&addresses);
}

static void
nbctl_pre_lsp_port_security(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_port_col_port_security);
}

static void
nbctl_lsp_set_port_security(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    nbrec_logical_switch_port_set_port_security(lsp,
            (const char **) ctx->argv + 2, ctx->argc - 2);
}

static void
nbctl_lsp_get_port_security(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;
    struct svec addrs;
    const char *addr;
    size_t i;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    svec_init(&addrs);
    for (i = 0; i < lsp->n_port_security; i++) {
        svec_add(&addrs, lsp->port_security[i]);
    }
    svec_sort(&addrs);
    SVEC_FOR_EACH(i, addr, &addrs) {
        ds_put_format(&ctx->output, "%s\n", addr);
    }
    svec_destroy(&addrs);
}

static void
nbctl_pre_lsp_get_up(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_up);
}

static void
nbctl_lsp_get_up(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    ds_put_format(&ctx->output,
                  "%s\n", (lsp->up && *lsp->up) ? "up" : "down");
}

static void
nbctl_pre_lsp_enabled(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_enabled);
}

static char * OVS_WARN_UNUSED_RESULT
parse_enabled(const char *state, bool *enabled_p)
{
    ovs_assert(enabled_p);

    if (!strcasecmp(state, "enabled")) {
        *enabled_p = true;
    } else if (!strcasecmp(state, "disabled")) {
        *enabled_p = false;
    } else {
        return xasprintf("%s: state must be \"enabled\" or \"disabled\"",
                         state);
    }
    return NULL;
}

static void
nbctl_lsp_set_enabled(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const char *state = ctx->argv[2];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    bool enabled;
    error = parse_enabled(state, &enabled);
    if (error) {
        ctx->error = error;
        return;
    }
    nbrec_logical_switch_port_set_enabled(lsp, &enabled, 1);
}

static void
nbctl_lsp_get_enabled(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    ds_put_format(&ctx->output, "%s\n",
                  !lsp->enabled || *lsp->enabled ? "enabled" : "disabled");
}

static void
nbctl_pre_lsp_type(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_peer);
}

static void
nbctl_pre_lsp_mirror(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_port_col_mirror_rules);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
}

static int
mirror_cmp(const void *mirror1_, const void *mirror2_)
{
    const struct nbrec_mirror *const *mirror_1 = mirror1_;
    const struct nbrec_mirror *const *mirror_2 = mirror2_;

    const struct nbrec_mirror *mirror1 = *mirror_1;
    const struct nbrec_mirror *mirror2 = *mirror_2;

    return strcmp(mirror1->name, mirror2->name);
}

static char * OVS_WARN_UNUSED_RESULT
mirror_by_name_or_uuid(struct ctl_context *ctx, const char *id,
                    bool must_exist,
                    const struct nbrec_mirror **mirror_p)
{
    const struct nbrec_mirror *mirror = NULL;
    *mirror_p = NULL;

    struct uuid mirror_uuid;
    bool is_uuid = uuid_from_string(&mirror_uuid, id);
    if (is_uuid) {
        mirror = nbrec_mirror_get_for_uuid(ctx->idl, &mirror_uuid);
    }

    if (!mirror) {
        NBREC_MIRROR_FOR_EACH (mirror, ctx->idl) {
            if (!strcmp(mirror->name, id)) {
                break;
            }
        }
    }

    if (!mirror && must_exist) {
        return xasprintf("%s: mirror %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *mirror_p = mirror;
    return NULL;
}

static void
nbctl_lsp_attach_mirror(struct ctl_context *ctx)
{
    const char *port = ctx->argv[1];
    const char *mirror_name = ctx->argv[2];
    const struct nbrec_logical_switch_port *lsp = NULL;
    const struct nbrec_mirror *mirror;

    char *error;

    error = lsp_by_name_or_uuid(ctx, port, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    /*check if a mirror rule actually exists on that name or not*/
    error = mirror_by_name_or_uuid(ctx, mirror_name, true, &mirror);
    if (error) {
        ctx->error = error;
        return;
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    /* Check if same mirror rule already exists for the lsp */
    for (size_t i = 0; i < lsp->n_mirror_rules; i++) {
        if (uuid_equals(&lsp->mirror_rules[i]->header_.uuid,
                        &mirror->header_.uuid)) {
            if (!may_exist) {
                ctl_error(ctx, "mirror %s is already attached to the "
                          "logical port %s.",
                          lsp->mirror_rules[i]->name, ctx->argv[1]);
            }
            return;
        }
    }

    nbrec_logical_switch_port_update_mirror_rules_addvalue(lsp, mirror);
}

static void
nbctl_lsp_detach_mirror(struct ctl_context *ctx)
{
    const char *port = ctx->argv[1];
    const char *mirror_name = ctx->argv[2];
    const struct nbrec_logical_switch_port *lsp = NULL;
    const struct nbrec_mirror *mirror;

    char *error;

    error = lsp_by_name_or_uuid(ctx, port, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }


    /*check if a mirror rule actually exists on that name or not*/
    error = mirror_by_name_or_uuid(ctx, mirror_name, true, &mirror);
    if (error) {
        ctx->error = error;
        return;
    }

    nbrec_logical_switch_port_update_mirror_rules_delvalue(lsp, mirror);
}

static void
nbctl_lsp_set_type(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const char *type = ctx->argv[2];
    const char *peer = (ctx->argc < 4) ? NULL : ctx->argv[3];
    const struct nbrec_logical_switch_port *lsp = NULL;

    if (peer && strncmp(peer, "peer=", 5)) {
        ctl_error(ctx, "Unrecognized argument: %s\n", peer);
        return;
    }

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (ovn_is_known_nb_lsp_type(type)) {
        if (peer && strcmp(type, "switch")) {
            ctl_error(ctx, "Peer can only be set for a logical switch port "
                           "with type 'switch'.");
            return;
        }
        nbrec_logical_switch_port_set_type(lsp, type);
        if (peer) {
            nbrec_logical_switch_port_set_peer(lsp, peer + 5);
        }
    } else {
        ctl_error(ctx, "Logical switch port type '%s' is unrecognized. "
                  "Not setting type.", type);
        return;
    }
}

static void
nbctl_lsp_get_type(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    ds_put_format(&ctx->output, "%s\n", lsp->type);
}

static void
nbctl_pre_lsp_options(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_options);
}

static void
nbctl_lsp_set_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;
    size_t i;
    struct smap options = SMAP_INITIALIZER(&options);

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    for (i = 2; i < ctx->argc; i++) {
        char *key, *value;
        value = xstrdup(ctx->argv[i]);
        key = strsep(&value, "=");
        if (value) {
            smap_add(&options, key, value);
        }
        free(key);
    }

    nbrec_logical_switch_port_set_options(lsp, &options);

    smap_destroy(&options);
}

static void
nbctl_lsp_get_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;
    struct smap_node *node;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    SMAP_FOR_EACH(node, &lsp->options) {
        ds_put_format(&ctx->output, "%s=%s\n", node->key, node->value);
    }
}

static void
nbctl_pre_lsp_dhcpv4_options(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_port_col_dhcpv4_options);

    ovsdb_idl_add_column(ctx->idl, &nbrec_dhcp_options_col_cidr);
}

static void
nbctl_lsp_set_dhcpv4_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    const struct nbrec_dhcp_options *dhcp_opt = NULL;
    if (ctx->argc == 3 ) {
        error = dhcp_options_get(ctx, ctx->argv[2], true, &dhcp_opt);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    if (dhcp_opt) {
        ovs_be32 ip;
        unsigned int plen;
        error = ip_parse_cidr(dhcp_opt->cidr, &ip, &plen);
        if (error){
            free(error);
            ctl_error(ctx, "DHCP options cidr '%s' is not IPv4",
                      dhcp_opt->cidr);
            return;
        }
    }
    nbrec_logical_switch_port_set_dhcpv4_options(lsp, dhcp_opt);
}

static void
nbctl_pre_lsp_dhcpv6_options(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_port_col_dhcpv6_options);

    ovsdb_idl_add_column(ctx->idl, &nbrec_dhcp_options_col_cidr);
}

static void
nbctl_lsp_set_dhcpv6_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    const struct nbrec_dhcp_options *dhcp_opt = NULL;
    if (ctx->argc == 3) {
        error = dhcp_options_get(ctx, ctx->argv[2], true, &dhcp_opt);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    if (dhcp_opt) {
        struct in6_addr ip;
        unsigned int plen;
        error = ipv6_parse_cidr(dhcp_opt->cidr, &ip, &plen);
        if (error) {
            free(error);
            ctl_error(ctx, "DHCP options cidr '%s' is not IPv6",
                      dhcp_opt->cidr);
            return;
        }
    }
    nbrec_logical_switch_port_set_dhcpv6_options(lsp, dhcp_opt);
}

static void
nbctl_lsp_get_dhcpv4_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lsp->dhcpv4_options) {
        ds_put_format(&ctx->output, UUID_FMT " (%s)\n",
                      UUID_ARGS(&lsp->dhcpv4_options->header_.uuid),
                      lsp->dhcpv4_options->cidr);
    }
}

static void
nbctl_lsp_get_dhcpv6_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lsp->dhcpv6_options) {
        ds_put_format(&ctx->output, UUID_FMT " (%s)\n",
                      UUID_ARGS(&lsp->dhcpv6_options->header_.uuid),
                      lsp->dhcpv6_options->cidr);
    }
}

static void
nbctl_pre_lsp_get_ls(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
nbctl_lsp_get_ls(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_switch_port *lsp = NULL;

    char *error = lsp_by_name_or_uuid(ctx, id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    const struct nbrec_logical_switch *ls;
    NBREC_LOGICAL_SWITCH_FOR_EACH(ls, ctx->idl) {
        for (size_t i = 0; i < ls->n_ports; i++) {
            if (ls->ports[i] == lsp) {
                ds_put_format(&ctx->output, UUID_FMT " (%s)\n",
                      UUID_ARGS(&ls->header_.uuid), ls->name);
                break;
            }
        }
    }
}

static char * OVS_WARN_UNUSED_RESULT
nf_group_by_name_or_uuid(
    struct ctl_context *ctx, const char *id,
    bool must_exist,
    const struct nbrec_network_function_group **nf_group_p)
{
    struct uuid nf_group_uuid;
    bool is_uuid = uuid_from_string(&nf_group_uuid, id);

    *nf_group_p = NULL;
    if (is_uuid) {
        *nf_group_p =
            nbrec_network_function_group_get_for_uuid(ctx->idl,
                                                      &nf_group_uuid);
    }

    if (!*nf_group_p) {
        const struct nbrec_network_function_group *iter;
        NBREC_NETWORK_FUNCTION_GROUP_FOR_EACH (iter, ctx->idl) {
            if (!strcmp(iter->name, id)) {
                *nf_group_p = iter;
                break;
            }
        }
    }
    if (!*nf_group_p && must_exist) {
        return xasprintf("%s: network function group %s not found", id,
                         is_uuid ? "UUID" : "name");
    }
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
nf_by_name_or_uuid(
    struct ctl_context *ctx, const char *id,
    bool must_exist, const struct nbrec_network_function **nf_p)
{
    struct uuid nf_uuid;
    bool is_uuid = uuid_from_string(&nf_uuid, id);

    *nf_p = NULL;
    if (is_uuid) {
        *nf_p = nbrec_network_function_get_for_uuid(ctx->idl, &nf_uuid);
    }

    if (!*nf_p) {
        const struct nbrec_network_function *iter;
        NBREC_NETWORK_FUNCTION_FOR_EACH (iter, ctx->idl) {
            if (!strcmp(iter->name, id)) {
                *nf_p = iter;
                break;
            }
        }
    }
    if (!*nf_p && must_exist) {
        return xasprintf("%s: network function %s not found", id,
                         is_uuid ? "UUID" : "name");
    }
    return NULL;
}

/*
 *  Network Function Groups CLI Functions
 */
static void
nbctl_pre_nf_group_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_inport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_outport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_id);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_mode);
    ovsdb_idl_add_column(
        ctx->idl, &nbrec_network_function_group_col_network_function);
}

/* Validates that 'nf' is compatible with the given 'mode'.  In inline
 * mode both inport and outport must be set; in vtap mode only inport is
 * used and outport must not be set.  Returns NULL on success or a
 * dynamically allocated error string on failure. */
static char * OVS_WARN_UNUSED_RESULT
nf_check_mode_compatibility(const struct nbrec_network_function *nf,
                            const char *mode)
{
    if (!strcmp(mode, "vtap")) {
        if (nf->outport) {
            return xasprintf("network-function %s has outport set; outport "
                             "must not be set for vtap mode network "
                             "functions", nf->name);
        }
    } else { /* inline */
        if (!nf->outport) {
            return xasprintf("network-function %s has no outport set; "
                             "outport is required for inline mode network "
                             "functions", nf->name);
        }
    }
    return NULL;
}

static char *
set_network_function_in_network_function_group(
    struct ctl_context *ctx,
    const struct nbrec_network_function_group *nf_group,
    const char *mode,
    char **new_network_function, size_t num_new_network_function)
{
    struct nbrec_network_function **nfs =
        xmalloc(sizeof *nfs * num_new_network_function);

    for (size_t i = 0; i < num_new_network_function; i++) {
        const struct nbrec_network_function *nf;
        char *error = nf_by_name_or_uuid(ctx, new_network_function[i],
                                         true, &nf);
        if (error) {
            free(nfs);
            return error;
        }
        error = nf_check_mode_compatibility(nf, mode);
        if (error) {
            free(nfs);
            return error;
        }
        nfs[i] = CONST_CAST(struct nbrec_network_function *, nf);
    }
    nbrec_network_function_group_verify_network_function(nf_group);
    nbrec_network_function_group_set_network_function(
        nf_group, nfs, num_new_network_function);
    free(nfs);
    return NULL;
}

static void
nbctl_nf_group_add(struct ctl_context *ctx)
{
    const struct nbrec_network_function_group *nf_group;
    const char *nfg_name = ctx->argv[1];
    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;

    /* Check if group already exists */
    bool found = false;
    NBREC_NETWORK_FUNCTION_GROUP_FOR_EACH (nf_group, ctx->idl) {
        if (!strcmp(nf_group->name, nfg_name)) {
            found = true;
            if (!may_exist) {
                ctl_error(ctx, "%s: a network-function-group with this name "
                          "already exists", nfg_name);
                return;
            }
            break;
        }
    }

    /* Create new group if not found */
    if (!found) {
        nf_group = nbrec_network_function_group_insert(ctx->txn);
        nbrec_network_function_group_set_name(nf_group, nfg_name);
    }

    /* Validate and set ID */
    int64_t nfg_id = 0;
    if (!ovs_scan(ctx->argv[2], "%"SCNd64, &nfg_id)
            || nfg_id < 1 || nfg_id > 255) {
        ctl_error(ctx, "network-function-group id must be between 1 and 255");
        return;
    }
    nbrec_network_function_group_set_id(nf_group, nfg_id);

    /* Validate and set mode */
    const char *nfg_mode = ctx->argv[3];
    if (strcmp(nfg_mode, "inline") && strcmp(nfg_mode, "vtap")) {
        ctl_error(ctx, "Unsupported mode provided for "
                  "network-function-group:%s, supported values: inline, vtap",
                  nfg_name);
        return;
    }
    nbrec_network_function_group_set_mode(nf_group, nfg_mode);

    /* Set network functions if provided */
    if (ctx->argc > 4) {
        ctx->error = set_network_function_in_network_function_group(
            ctx, nf_group, nfg_mode, ctx->argv + 4, ctx->argc - 4);
    }
}

static void
nbctl_pre_nf_group_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
}

static void
nbctl_nf_group_del(struct ctl_context *ctx)
{
    const struct nbrec_network_function_group *nf_group;
    bool must_exist = !shash_find(&ctx->options, "--if-exists");

    char *error = nf_group_by_name_or_uuid(
        ctx, ctx->argv[1], must_exist, &nf_group);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!nf_group) {
        return;
    }

    nbrec_network_function_group_delete(nf_group);
}

static void
nbctl_pre_nf_group_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_network_function_group_col_network_function);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_mode);
}

static void
nbctl_nf_group_list(struct ctl_context *ctx)
{
    const struct nbrec_network_function_group *nf_group;
    struct smap nf_groups = SMAP_INITIALIZER(&nf_groups);

    NBREC_NETWORK_FUNCTION_GROUP_FOR_EACH (nf_group, ctx->idl) {
        smap_add_format(&nf_groups, nf_group->name,
                        UUID_FMT " (%s) mode:%s",
                        UUID_ARGS(&nf_group->header_.uuid),
                        nf_group->name,
                        nf_group->mode ? nf_group->mode : "inline");
    }
    const struct smap_node **nodes = smap_sort(&nf_groups);
    for (size_t i = 0; i < smap_count(&nf_groups); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&nf_groups);
    free(nodes);
}

static void
nbctl_pre_nf_group_add_network_function(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_network_function_group_col_network_function);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_mode);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_inport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_outport);
}

static void
nbctl_nf_group_add_network_function(struct ctl_context *ctx)
{
    const struct nbrec_network_function_group *nf_group;
    const struct nbrec_network_function *nf;
    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;

    char *error = nf_group_by_name_or_uuid(ctx, ctx->argv[1], true,
                                           &nf_group);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!nf_group) {
        return;
    }

    /* Check that network-function exists  */
    error = nf_by_name_or_uuid(ctx, ctx->argv[2], true, &nf);
    if (error) {
        ctx->error = error;
        return;
    }

    /* Validate mode compatibility of the network function. */
    const char *mode = nf_group->mode ? nf_group->mode : "inline";
    error = nf_check_mode_compatibility(nf, mode);
    if (error) {
        ctl_error(ctx, "%s", error);
        free(error);
        return;
    }

    /* Do not add network_function more than once in a given
     * network-function-group */
    for (size_t i = 0; i < nf_group->n_network_function; i++) {
        if (nf_group->network_function[i] == nf) {
            if (!may_exist) {
                ctl_error(ctx, "network-function %s is already added to "
                          "network-function-group %s",
                          ctx->argv[2], ctx->argv[1]);
                return;
            }
            return;
        }
    }

    /* Insert the logical network-function into the logical
     * network-function-group. */
    nbrec_network_function_group_verify_network_function(nf_group);
    nbrec_network_function_group_update_network_function_addvalue(nf_group,
                                                                  nf);
}

static void
nbctl_pre_nf_group_del_network_function(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_network_function_group_col_network_function);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
}

static void
nbctl_nf_group_del_network_function(struct ctl_context *ctx)
{
    const struct nbrec_network_function *nf;
    const struct nbrec_network_function_group *nf_group;
    bool must_exist = !shash_find(&ctx->options, "--if-exists");

    char * error = nf_group_by_name_or_uuid(ctx, ctx->argv[1], must_exist,
                                            &nf_group);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!nf_group) {
        return;
    }

    error = nf_by_name_or_uuid(ctx, ctx->argv[2], must_exist, &nf);
    if (error) {
        ctx->error = error;
        return;
    }

    /* Find the network-function_group that contains 'network-function',
     * then delete it. */
    for (size_t i = 0; i < nf_group->n_network_function; i++) {
        if (nf_group->network_function[i] == nf) {
            nbrec_network_function_group_verify_network_function(nf_group);
            nbrec_network_function_group_update_network_function_delvalue(
                nf_group, nf);
            return;
        }
    }
    if (must_exist) {
        ctl_error(ctx, "network-function %s is not part of any group",
                  ctx->argv[1]);
        return;
    }
}
/* End of network-function-group operations */

/*
 * network-function operations
 */
static void
nbctl_pre_nf_add(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_id);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_inport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_outport);
}

static void
nbctl_nf_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port *lsp_in, *lsp_out;
    const struct nbrec_network_function *nf;

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;

    char * error = lsp_by_name_or_uuid(ctx, ctx->argv[3], true, &lsp_in);
    if (error) {
        ctx->error = error;
        return;
    }
    if (ctx->argc == 5) {
        error = lsp_by_name_or_uuid(ctx, ctx->argv[4], true, &lsp_out);
        if (error) {
            ctx->error = error;
            return;
        }
    } else {
        lsp_out = NULL;
    }

    /* Validate and parse ID */
    int64_t nf_id = 0;
    if (!ovs_scan(ctx->argv[2], "%"SCNd64, &nf_id)
            || nf_id < 1 || nf_id > 255) {
        ctl_error(ctx, "network-function id must be between 1 and 255");
        return;
    }

    const char *nf_name = ctx->argv[1];

    /* Check if network function already exists */
    bool found = false;
    NBREC_NETWORK_FUNCTION_FOR_EACH (nf, ctx->idl) {
        if (!strcmp(nf->name, nf_name)) {
            found = true;
            if (!may_exist) {
                ctl_error(ctx, "%s: same name network-function already exists",
                          nf_name);
                return;
            }
            break;
        }
    }

    /* Create new network function if not found */
    if (!found) {
        nf = nbrec_network_function_insert(ctx->txn);
        nbrec_network_function_set_name(nf, nf_name);
    }

    /* Set ID */
    nbrec_network_function_set_id(nf, nf_id);

    /* Set/update the ports */
    nbrec_network_function_set_inport(nf, lsp_in);
    nbrec_network_function_set_outport(nf, lsp_out);
}

static void
nbctl_pre_nf_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
}

static void
nbctl_nf_del(struct ctl_context *ctx)
{
    const struct nbrec_network_function *nf;
    bool must_exist = !shash_find(&ctx->options, "--if-exists");

    char *error = nf_by_name_or_uuid(ctx, ctx->argv[1], must_exist, &nf);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!nf) {
        return;
    }
    nbrec_network_function_delete(nf);
}

static void
nbctl_pre_nf_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_id);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_inport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_col_outport);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
nbctl_nf_list(struct ctl_context *ctx)
{
    const struct nbrec_network_function *nf;
    struct smap nfs = SMAP_INITIALIZER(&nfs);

    NBREC_NETWORK_FUNCTION_FOR_EACH (nf, ctx->idl) {
        const struct nbrec_logical_switch_port *linport  = nf->inport;
        const struct nbrec_logical_switch_port *loutport = nf->outport;
        const char *linport_name = linport ? linport->name : "<not_set>";
        const char *loutport_name = loutport ? loutport->name : "<not_set>";
        smap_add_format(&nfs, nf->name,
                        UUID_FMT " (%s) id:%"PRId64" in:%s out:%s",
                        UUID_ARGS(&nf->header_.uuid),
                        nf->name, nf->id, linport_name, loutport_name);
    }
    const struct smap_node **nodes = smap_sort(&nfs);
    for (size_t i = 0; i < smap_count(&nfs); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&nfs);
    free(nodes);
}

/* End of network-function operations */


enum {
    DIR_FROM_LPORT,
    DIR_TO_LPORT
};

static int
dir_encode(const char *dir)
{
    if (!strcmp(dir, "from-lport")) {
        return DIR_FROM_LPORT;
    } else if (!strcmp(dir, "to-lport")) {
        return DIR_TO_LPORT;
    }

    OVS_NOT_REACHED();
}

static int
acl_cmp(const void *acl1_, const void *acl2_)
{
    const struct nbrec_acl *const *acl1p = acl1_;
    const struct nbrec_acl *const *acl2p = acl2_;
    const struct nbrec_acl *acl1 = *acl1p;
    const struct nbrec_acl *acl2 = *acl2p;

    int dir1 = dir_encode(acl1->direction);
    int dir2 = dir_encode(acl2->direction);
    bool after_lb1 = smap_get_bool(&acl1->options, "apply-after-lb", false);
    bool after_lb2 = smap_get_bool(&acl2->options, "apply-after-lb", false);

    if (dir1 != dir2) {
        return dir1 < dir2 ? -1 : 1;
    } else if (after_lb1 != after_lb2) {
        return after_lb2 ? -1 : 1;
    } else if (acl1->tier != acl2->tier) {
        return acl1->tier < acl2->tier ? -1 : 1;
    } else if (acl1->priority != acl2->priority) {
        return acl1->priority > acl2->priority ? -1 : 1;
    } else {
        return strcmp(acl1->match, acl2->match);
    }
}

static char * OVS_WARN_UNUSED_RESULT
acl_cmd_get_pg_or_ls(struct ctl_context *ctx,
                     const struct nbrec_logical_switch **ls,
                     const struct nbrec_port_group **pg)
{
    const char *opt_type = shash_find_data(&ctx->options, "--type");
    char *error;

    if (!opt_type) {
        error = pg_by_name_or_uuid(ctx, ctx->argv[1], false, pg);
        if (error) {
            return error;
        }
        error = ls_by_name_or_uuid(ctx, ctx->argv[1], false, ls);
        if (error) {
            return error;
        }
        if (*pg && *ls) {
            return xasprintf("Same name '%s' exists in both port-groups and "
                             "logical switches. Specify --type=port-group or "
                             "switch, or use a UUID.", ctx->argv[1]);
        }
        if (!*pg && !*ls) {
            return xasprintf("'%s' is not found for port-group or switch.",
                             ctx->argv[1]);
        }
    } else if (!strcmp(opt_type, "port-group")) {
        error = pg_by_name_or_uuid(ctx, ctx->argv[1], true, pg);
        if (error) {
            return error;
        }
        *ls = NULL;
    } else if (!strcmp(opt_type, "switch")) {
        error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, ls);
        if (error) {
            return error;
        }
        *pg = NULL;
    } else {
        return xasprintf("Invalid value '%s' for option --type", opt_type);
    }

    return NULL;
}

static void
nbctl_acl_print(struct ctl_context *ctx, const struct nbrec_acl **acls,
                size_t n_acls, const char *pg_name)
{
    for (size_t i = 0; i < n_acls; i++) {
        const struct nbrec_acl *acl = acls[i];
        ds_put_format(&ctx->output, "%10s %5"PRId64" (%s) %s",
                      acl->direction, acl->priority, acl->match,
                      acl->action);
        if (acl->network_function_group) {
            ds_put_format(&ctx->output, " network-function-group=%s",
                          acl->network_function_group->name);
        }
        if (acl->log) {
            ds_put_cstr(&ctx->output, " log(");
            if (acl->name) {
                ds_put_format(&ctx->output, "name=%s,", acl->name);
            }
            if (acl->severity) {
                ds_put_format(&ctx->output, "severity=%s,", acl->severity);
            }
            if (acl->meter) {
                ds_put_format(&ctx->output, "meter=\"%s\",", acl->meter);
            }
            ds_chomp(&ctx->output, ',');
            ds_put_cstr(&ctx->output, ")");
        }
        if (acl->label) {
          ds_put_format(&ctx->output, " label=%"PRId64, acl->label);
        }

        ds_put_format(&ctx->output, " [tier %"PRId64"]", acl->tier);

        if (smap_get_bool(&acl->options, "apply-after-lb", false)) {
            ds_put_cstr(&ctx->output, " [after-lb]");
        }
        if (pg_name) {
            ds_put_format(&ctx->output, " [%s]", pg_name);
        }
        ds_put_cstr(&ctx->output, "\n");
    }
}

static void
nbctl_acl_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls = NULL;
    const struct nbrec_port_group *pg = NULL;

    char *error = acl_cmd_get_pg_or_ls(ctx, &ls, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    size_t n_acls = pg ? pg->n_acls : ls->n_acls;
    struct nbrec_acl **nb_acls = pg ? pg->acls : ls->acls;
    const struct nbrec_acl **acls = xmalloc(sizeof *acls * n_acls);
    for (size_t i = 0; i < n_acls; i++) {
        acls[i] = nb_acls[i];
    }

    qsort(acls, n_acls, sizeof *acls, acl_cmp);
    nbctl_acl_print(ctx, acls, n_acls, NULL);
    free(acls);

    if (shash_find(&ctx->options, "--all") && ls) {
        struct uuidset ports = UUIDSET_INITIALIZER(&ports);
        for (size_t i = 0; i < ls->n_ports; i++) {
            uuidset_insert(&ports, &ls->ports[i]->header_.uuid);
        }

        struct shash pg_map = SHASH_INITIALIZER(&pg_map);
        const struct nbrec_port_group *iter;
        NBREC_PORT_GROUP_FOR_EACH (iter, ctx->idl) {
            for (size_t i = 0; i < iter->n_ports; i++) {
                if (uuidset_find(&ports, &iter->ports[i]->header_.uuid)) {
                    shash_add(&pg_map, iter->name, iter);
                    break;
                }
            }
        }

        const struct shash_node **pg_nodes = shash_sort(&pg_map);
        for (size_t i = 0; i < shash_count(&pg_map); i++) {
            iter = pg_nodes[i]->data;
            acls = xmalloc(sizeof *acls * iter->n_acls);
            for (size_t j = 0; j < iter->n_acls; j++) {
                acls[j] = iter->acls[j];
            }

            qsort(acls, iter->n_acls, sizeof *acls, acl_cmp);
            nbctl_acl_print(ctx, acls, iter->n_acls, iter->name);
            free(acls);
        }

        uuidset_destroy(&ports);
        shash_destroy(&pg_map);
        free(pg_nodes);
    }
}

static int
qos_cmp(const void *qos1_, const void *qos2_)
{
    const struct nbrec_qos *const *qos1p = qos1_;
    const struct nbrec_qos *const *qos2p = qos2_;
    const struct nbrec_qos *qos1 = *qos1p;
    const struct nbrec_qos *qos2 = *qos2p;

    int dir1 = dir_encode(qos1->direction);
    int dir2 = dir_encode(qos2->direction);

    if (dir1 != dir2) {
        return dir1 < dir2 ? -1 : 1;
    } else if (qos1->priority != qos2->priority) {
        return qos1->priority > qos2->priority ? -1 : 1;
    } else {
        return strcmp(qos1->match, qos2->match);
    }
}

static char * OVS_WARN_UNUSED_RESULT
parse_direction(const char *arg, const char **direction_p)
{
    /* Validate direction.  Only require the first letter. */
    if (arg[0] == 't') {
        *direction_p = "to-lport";
    } else if (arg[0] == 'f') {
        *direction_p = "from-lport";
    } else {
        *direction_p = NULL;
        return xasprintf("%s: direction must be \"to-lport\" or "
                         "\"from-lport\"", arg);
    }
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
parse_priority(const char *arg, int64_t *priority_p)
{
    /* Validate priority. */
    int64_t priority;
    if (!ovs_scan(arg, "%"SCNd64, &priority)
        || priority < 0 || priority > 32767) {
        /* Priority_p could be uninitialized as no valid priority was
         * input, initialize it to a valid value of 0 before returning */
        *priority_p = 0;
        return xasprintf("%s: priority must in range 0...32767", arg);
    }
    *priority_p = priority;
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
parse_acl_label(const char *arg, int64_t *label_p)
{
    /* Validate label. */
    int64_t label;
    if (!ovs_scan(arg, "%"SCNd64, &label)
        || label < 0 || label > UINT32_MAX) {
        return xasprintf("%s: label must in range 0...4294967295", arg);
    }
    *label_p = label;
    return NULL;
}

static void
nbctl_pre_acl(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_acls);
    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_acls);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_direction);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_tier);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_sample_new);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_sample_est);

    ovsdb_idl_add_table(ctx->idl, &nbrec_table_sample_collector);
    ovsdb_idl_add_table(ctx->idl, &nbrec_table_sample);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_network_function_group);
    ovsdb_idl_add_column(ctx->idl, &nbrec_network_function_group_col_name);
}

static void
nbctl_pre_acl_list(struct ctl_context *ctx)
{
    nbctl_pre_acl(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_log);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_severity);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_meter);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_label);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_sample_new);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_sample_est);
    ovsdb_idl_add_column(ctx->idl, &nbrec_acl_col_options);
}

static void
nbctl_acl_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls = NULL;
    const struct nbrec_port_group *pg = NULL;
    const char *action = ctx->argv[5];

    char *error = acl_cmd_get_pg_or_ls(ctx, &ls, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *direction;
    error = parse_direction(ctx->argv[2], &direction);
    if (error) {
        ctx->error = error;
        return;
    }
    int64_t priority;
    error = parse_priority(ctx->argv[3], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    /* Validate action. */
    if (strcmp(action, "allow") && strcmp(action, "allow-related")
        && strcmp(action, "allow-stateless") && strcmp(action, "drop")
        && strcmp(action, "reject") && strcmp(action, "pass")) {
        ctl_error(ctx, "%s: action must be one of \"allow\", "
                  "\"allow-related\", \"allow-stateless\", \"drop\", "
                  "and \"reject\"", action);
        return;
    }

    /* Create the acl. */
    struct nbrec_acl *acl = nbrec_acl_insert(ctx->txn);
    const struct nbrec_network_function_group *network_function_group = NULL;
    nbrec_acl_set_priority(acl, priority);
    nbrec_acl_set_direction(acl, direction);
    nbrec_acl_set_match(acl, ctx->argv[4]);
    nbrec_acl_set_action(acl, action);
    if (ctx->argc > 6) {
        error = nf_group_by_name_or_uuid(ctx, ctx->argv[6], true,
                                          &network_function_group);
        if (error) {
            ctx->error = error;
            return;
        }

        nbrec_acl_set_network_function_group(acl, network_function_group);
    }

    /* Logging options. */
    bool log = shash_find(&ctx->options, "--log") != NULL;
    const char *severity = shash_find_data(&ctx->options, "--severity");
    const char *name = shash_find_data(&ctx->options, "--name");
    const char *meter = shash_find_data(&ctx->options, "--meter");
    const char *sample_new = shash_find_data(&ctx->options, "--sample-new");
    const char *sample_est = shash_find_data(&ctx->options, "--sample-est");
    if (log || severity || name || meter) {
        nbrec_acl_set_log(acl, true);
    }
    if (severity) {
        if (log_severity_from_string(severity) == UINT8_MAX) {
            ctl_error(ctx, "bad severity: %s", severity);
            return;
        }
        nbrec_acl_set_severity(acl, severity);
    }
    if (name) {
        nbrec_acl_set_name(acl, name);
    }
    if (meter) {
        nbrec_acl_set_meter(acl, meter);
    }

    if (sample_new) {
        char *sample_setting = xasprintf("sample_new=%s", sample_new);
        error = ctl_set_column("ACL", &acl->header_, sample_setting,
                               ctx->symtab);
        free(sample_setting);
        if (error) {
            ctl_error(ctx, "invalid --sample-new: %s", error);
            free(error);
            return;
        }
    }

    if (sample_est) {
        char *sample_setting = xasprintf("sample_est=%s", sample_est);
        error = ctl_set_column("ACL", &acl->header_, sample_setting,
                               ctx->symtab);
        free(sample_setting);
        if (error) {
            ctl_error(ctx, "invalid --sample-est: %s", error);
            free(error);
            return;
        }
    }

    /* Set the ACL label */
    const char *label = shash_find_data(&ctx->options, "--label");
    if (label) {
      /* Ensure that the action is either allow or allow-related */
      if (strcmp(action, "allow") && strcmp(action, "allow-related")) {
        ctl_error(ctx, "label can only be set with actions \"allow\" or "
                  "\"allow-related\"");
        return;
      }

      int64_t label_value = 0;
      error = parse_acl_label(label, &label_value);
      if (error) {
        ctx->error = error;
        return;
      }
      nbrec_acl_set_label(acl, label_value);
    }

    if (!strcmp(direction, "from-lport") &&
        (shash_find(&ctx->options, "--apply-after-lb") != NULL)) {
        const struct smap options = SMAP_CONST1(&options, "apply-after-lb",
                                                "true");
        nbrec_acl_set_options(acl, &options);
    }

    const char *tier_s = shash_find_data(&ctx->options, "--tier");
    if (tier_s) {
        long tier;
        if (!str_to_long(tier_s, 10, &tier)) {
            ctl_error(ctx, "Invalid tier %s", tier_s);
            return;
        }
        nbrec_acl_set_tier(acl, tier);
    }

    /* Check if same acl already exists for the ls/portgroup */
    size_t n_acls = pg ? pg->n_acls : ls->n_acls;
    struct nbrec_acl **acls = pg ? pg->acls : ls->acls;
    for (size_t i = 0; i < n_acls; i++) {
        if (!acl_cmp(&acls[i], &acl)) {
            bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
            if (!may_exist) {
                ctl_error(ctx, "Same ACL already existed on the ls %s.",
                          ctx->argv[1]);
                return;
            }
            return;
        }
    }

    /* Insert the acl into the logical switch/port group. */
    if (pg) {
        nbrec_port_group_update_acls_addvalue(pg, acl);
    } else {
        nbrec_logical_switch_update_acls_addvalue(ls, acl);
    }
}

static void
nbctl_acl_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls = NULL;
    const struct nbrec_port_group *pg = NULL;
    const char *tier_s = shash_find_data(&ctx->options, "--tier");
    long tier;
    unsigned long *bitmaps[3];
    size_t n_bitmaps = 0;

    char *error = acl_cmd_get_pg_or_ls(ctx, &ls, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    if (tier_s && !str_to_long(tier_s, 10, &tier)) {
        ctl_error(ctx, "Invalid tier %s", tier_s);
        return;
    }

    if (ctx->argc == 2 && !tier_s) {
        /* If direction, priority, tier, and match are not specified, delete
         * all ACLs. */
        if (pg) {
            nbrec_port_group_verify_acls(pg);
            nbrec_port_group_set_acls(pg, NULL, 0);
        } else {
            nbrec_logical_switch_verify_acls(ls);
            nbrec_logical_switch_set_acls(ls, NULL, 0);
        }
        return;
    }

    size_t n_acls = pg ? pg->n_acls : ls->n_acls;
    struct nbrec_acl **acls = pg ? pg->acls : ls->acls;

    if (tier_s) {
        bitmaps[n_bitmaps] = bitmap_allocate(n_acls);
        for (size_t i = 0; i < n_acls; i++) {
            if (acls[i]->tier == tier) {
                bitmap_set1(bitmaps[n_bitmaps], i);
            }
        }
        n_bitmaps++;
    }

    if (ctx->argc >= 3) {
        const char *direction;
        error = parse_direction(ctx->argv[2], &direction);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }

        /* If priority and match are not specified, delete all ACLs with the
         * specified direction. */
        bitmaps[n_bitmaps] = bitmap_allocate(n_acls);
        for (size_t i = 0; i < n_acls; i++) {
            if (!strcmp(direction, acls[i]->direction)) {
                bitmap_set1(bitmaps[n_bitmaps], i);
            }
        }
        n_bitmaps++;
    }

    if (ctx->argc >= 4) {
        int64_t priority;
        error = parse_priority(ctx->argv[3], &priority);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }

        if (ctx->argc == 4) {
            ctl_error(ctx, "cannot specify priority without match");
            goto cleanup;
        }

        /* Remove the matching rule. */
        bitmaps[n_bitmaps] = bitmap_allocate(n_acls);
        for (size_t i = 0; i < n_acls; i++) {
            struct nbrec_acl *acl = acls[i];

            if (priority == acl->priority &&
                !strcmp(ctx->argv[4], acl->match)) {
                bitmap_set1(bitmaps[n_bitmaps], i);
            }
        }
        n_bitmaps++;
    }

    unsigned long *bitmap_result = bitmap_allocate1(n_acls);
    for (size_t i = 0; i < n_bitmaps; i++) {
        bitmap_result = bitmap_and(bitmap_result, bitmaps[i], n_acls);
    }

    size_t index;
    BITMAP_FOR_EACH_1 (index, n_acls, bitmap_result) {
        if (pg) {
            nbrec_port_group_update_acls_delvalue(pg, acls[index]);
        } else {
            nbrec_logical_switch_update_acls_delvalue(ls, acls[index]);
        }
    }

    free(bitmap_result);

cleanup:
    for (size_t i = 0; i < n_bitmaps; i++) {
        free(bitmaps[i]);
    }
}

static void
nbctl_pre_qos_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_qos_rules);

    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_direction);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_bandwidth);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_action);
}

static void
nbctl_qos_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;
    const struct nbrec_qos **qos_rules;
    size_t i;

    char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    qos_rules = xmalloc(sizeof *qos_rules * ls->n_qos_rules);
    for (i = 0; i < ls->n_qos_rules; i++) {
        qos_rules[i] = ls->qos_rules[i];
    }

    qsort(qos_rules, ls->n_qos_rules, sizeof *qos_rules, qos_cmp);

    for (i = 0; i < ls->n_qos_rules; i++) {
        const struct nbrec_qos *qos_rule = qos_rules[i];
        ds_put_format(&ctx->output, "%10s %5"PRId64" (%s)",
                      qos_rule->direction, qos_rule->priority,
                      qos_rule->match);
        for (size_t j = 0; j < qos_rule->n_bandwidth; j++) {
            if (!strcmp(qos_rule->key_bandwidth[j], "rate")) {
                ds_put_format(&ctx->output, " rate=%"PRId64"",
                              qos_rule->value_bandwidth[j]);
            }
        }
        for (size_t j = 0; j < qos_rule->n_bandwidth; j++) {
            if (!strcmp(qos_rule->key_bandwidth[j], "burst")) {
                ds_put_format(&ctx->output, " burst=%"PRId64"",
                              qos_rule->value_bandwidth[j]);
            }
        }
        for (size_t j = 0; j < qos_rule->n_action; j++) {
            if (!strcmp(qos_rule->key_action[j], "dscp")) {
                ds_put_format(&ctx->output, " dscp=%"PRId64"",
                              qos_rule->value_action[j]);
            } else if (!strcmp(qos_rule->key_action[j], "mark")) {
                ds_put_format(&ctx->output, " mark=%"PRId64"",
                              qos_rule->value_action[j]);
            }
        }
        ds_put_cstr(&ctx->output, "\n");
    }

    free(qos_rules);
}

static void
nbctl_pre_qos_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_qos_rules);

    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_direction);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_action);
}

static void
nbctl_qos_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;
    const char *direction;
    int64_t priority;
    int64_t dscp = -1;
    int64_t mark = 0;
    int64_t rate = 0;
    int64_t burst = 0;
    char *error;

    error = parse_direction(ctx->argv[2], &direction);
    if (error) {
        ctx->error = error;
        return;
    }
    error = parse_priority(ctx->argv[3], &priority);
    if (error) {
        ctx->error = error;
        return;
    }
    error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    for (int i = 5; i < ctx->argc; i++) {
        if (!strncmp(ctx->argv[i], "dscp=", 5)) {
            if (!ovs_scan(ctx->argv[i] + 5, "%"SCNd64, &dscp)
                || dscp < 0 || dscp > 63) {
                ctl_error(ctx, "%s: dscp must be in the range 0...63",
                          ctx->argv[i] + 5);
                return;
            }
        }
        else if (!strncmp(ctx->argv[i], "mark=", 5)) {
            if (!ovs_scan(ctx->argv[i] + 5, "%"SCNd64, &mark) || mark < 0) {
                ctl_error(ctx, "%s: mark must be a positive integer",
                          ctx->argv[i] + 5);
                return;
            }
        }
        else if (!strncmp(ctx->argv[i], "rate=", 5)) {
            if (!ovs_scan(ctx->argv[i] + 5, "%"SCNd64, &rate)
                || rate < 1 || rate > UINT32_MAX) {
                ctl_error(ctx, "%s: rate must be in the range 1...4294967295",
                          ctx->argv[i] + 5);
                return;
            }
        }
        else if (!strncmp(ctx->argv[i], "burst=", 6)) {
            if (!ovs_scan(ctx->argv[i] + 6, "%"SCNd64, &burst)
                || burst < 1 || burst > UINT32_MAX) {
                ctl_error(ctx, "%s: burst must be in the range 1...4294967295",
                          ctx->argv[i] + 6);
                return;
            }
        } else {
            ctl_error(ctx, "%s: supported arguments are \"dscp=\", \"rate=\", "
                      "\"burst=\" and \"mark=\"", ctx->argv[i]);
            return;
        }
    }

    /* Validate rate and dscp. */
    if (-1 == dscp && !rate && !mark) {
        ctl_error(ctx, "Either \"mark\", \"rate\" and/or \"dscp\" must be "
                       "specified");
        return;
    }

    /* Create the qos. */
    struct nbrec_qos *qos = nbrec_qos_insert(ctx->txn);
    nbrec_qos_set_priority(qos, priority);
    nbrec_qos_set_direction(qos, direction);
    nbrec_qos_set_match(qos, ctx->argv[4]);
    if (mark) {
        nbrec_qos_update_action_setkey(qos, "mark", mark);
    }
    if (-1 != dscp) {
        nbrec_qos_update_action_setkey(qos, "dscp", dscp);
    }
    if (rate) {
        const char *bandwidth_key[2] = {"rate", "burst"};
        const int64_t bandwidth_value[2] = {rate, burst};
        size_t n_bandwidth = 1;
        if (burst) {
            n_bandwidth = 2;
        }
        nbrec_qos_set_bandwidth(qos, bandwidth_key, bandwidth_value,
                                n_bandwidth);
    }

    /* Check if same qos rule already exists for the ls */
    for (size_t i = 0; i < ls->n_qos_rules; i++) {
        if (!qos_cmp(&ls->qos_rules[i], &qos)) {
            bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
            if (!may_exist) {
                ctl_error(ctx, "Same qos already existed on the ls %s.",
                          ctx->argv[1]);
                return;
            }
            return;
        }
    }

    /* Insert the qos rule the logical switch. */
    nbrec_logical_switch_update_qos_rules_addvalue(ls, qos);
}

static void
nbctl_pre_qos_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_qos_rules);

    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_direction);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_qos_col_match);
}

static void
nbctl_qos_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;
    char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 2) {
        /* If direction, priority, and match are not specified, delete
         * all QoS rules. */
        nbrec_logical_switch_verify_qos_rules(ls);
        nbrec_logical_switch_set_qos_rules(ls, NULL, 0);
        return;
    }

    const char *direction;
    const struct uuid *qos_rule_uuid = NULL;
    struct uuid uuid_from_cmd;
    if (uuid_from_string(&uuid_from_cmd, ctx->argv[2])) {
        qos_rule_uuid = &uuid_from_cmd;
    } else {
        error = parse_direction(ctx->argv[2], &direction);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    /* If uuid was specified, delete qos_rule with the
     * specified uuid. */
    if (ctx->argc == 3) {
        size_t i;

        if (qos_rule_uuid) {
            for (i = 0; i < ls->n_qos_rules; i++) {
                if (uuid_equals(qos_rule_uuid,
                                &(ls->qos_rules[i]->header_.uuid))) {
                    nbrec_logical_switch_update_qos_rules_delvalue(
                        ls, ls->qos_rules[i]);
                    break;
                }
            }
            if (i == ls->n_qos_rules) {
                ctl_error(ctx, "uuid is not found");
            }

        /* If priority and match are not specified, delete all qos_rules
         * with the specified direction. */
        } else {
            for (i = 0; i < ls->n_qos_rules; i++) {
                if (!strcmp(direction, ls->qos_rules[i]->direction)) {
                    nbrec_logical_switch_update_qos_rules_delvalue(
                        ls, ls->qos_rules[i]);
                }
            }
        }
        return;
    }

    if (qos_rule_uuid) {
        ctl_error(ctx, "uuid must be the only argument");
        return;
    }

    int64_t priority;
    error = parse_priority(ctx->argv[3], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 4) {
        ctl_error(ctx, "cannot specify priority without match");
        return;
    }

    /* Remove the matching rule. */
    for (size_t i = 0; i < ls->n_qos_rules; i++) {
        struct nbrec_qos *qos = ls->qos_rules[i];

        if (priority == qos->priority && !strcmp(ctx->argv[4], qos->match) &&
             !strcmp(direction, qos->direction)) {
            nbrec_logical_switch_update_qos_rules_delvalue(ls, qos);
            return;
        }
    }
}

static int
meter_cmp(const void *meter1_, const void *meter2_)
{
    struct nbrec_meter *const *meter1p = meter1_;
    struct nbrec_meter *const *meter2p = meter2_;
    const struct nbrec_meter *meter1 = *meter1p;
    const struct nbrec_meter *meter2 = *meter2p;

    return strcmp(meter1->name, meter2->name);
}

static void
nbctl_pre_meter_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_fair);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_bands);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_unit);

    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_rate);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_burst_size);
}

static void
nbctl_meter_list(struct ctl_context *ctx)
{
    struct vector meters =
        VECTOR_EMPTY_INITIALIZER(const struct nbrec_meter *);
    const struct nbrec_meter *meter;

    NBREC_METER_FOR_EACH (meter, ctx->idl) {
        vector_push(&meters, &meter);
    }
    vector_qsort(&meters, meter_cmp);

    VECTOR_FOR_EACH (&meters, meter) {
        ds_put_format(&ctx->output, "%s:", meter->name);
        if (meter->fair) {
            ds_put_format(&ctx->output, " (%s)",
                          *meter->fair ? "fair" : "shared");
        }
        ds_put_format(&ctx->output, " bands:\n");

        for (size_t j = 0; j < meter->n_bands; j++) {
            const struct nbrec_meter_band *band = meter->bands[j];

            ds_put_format(&ctx->output, "  %s: %"PRId64" %s",
                          band->action, band->rate, meter->unit);
            if (band->burst_size) {
                ds_put_format(&ctx->output, ", %"PRId64" %s burst",
                              band->burst_size,
                              !strcmp(meter->unit, "kbps") ? "kb" : "packet" );
            }
        }

        ds_put_cstr(&ctx->output, "\n");
    }

    vector_destroy(&meters);
}

static void
nbctl_pre_meter_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_fair);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_bands);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_unit);

    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_rate);
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_band_col_burst_size);
}

static void
nbctl_meter_add(struct ctl_context *ctx)
{
    const struct nbrec_meter *meter = NULL, *iter;
    struct nbrec_meter_band *band = NULL;

    const char *name = ctx->argv[1];
    NBREC_METER_FOR_EACH (iter, ctx->idl) {
        if (!strcmp(iter->name, name)) {
            if (!shash_find(&ctx->options, "--may-exist")) {
                ctl_error(ctx, "meter with name \"%s\" already exists", name);
                return;
            } else {
                meter = iter;
                if (meter->n_bands) {
                    band = meter->bands[0];
                }
                break;
            }
        }
    }

    if (!strncmp(name, "__", 2)) {
        ctl_error(ctx, "meter names that begin with \"__\" are reserved");
        return;
    }

    const char *action = ctx->argv[2];
    if (strcmp(action, "drop")) {
        ctl_error(ctx, "action must be \"drop\"");
        return;
    }

    int64_t rate;
    if (!ovs_scan(ctx->argv[3], "%"SCNd64, &rate)
        || rate < 1 || rate > UINT32_MAX) {
        ctl_error(ctx, "rate must be in the range 1...4294967295");
        return;
    }

    const char *unit = ctx->argv[4];
    if (strcmp(unit, "kbps") && strcmp(unit, "pktps")) {
        ctl_error(ctx, "unit must be \"kbps\" or \"pktps\"");
        return;
    }

    int64_t burst = 0;
    if (ctx->argc > 5) {
        if (!ovs_scan(ctx->argv[5], "%"SCNd64, &burst)
            || burst < 0 || burst > UINT32_MAX) {
            ctl_error(ctx, "burst must be in the range 0...4294967295");
            return;
        }
    }

    /* Create the band.  We only support adding a single band. */
    if (!band) {
        band = nbrec_meter_band_insert(ctx->txn);
    }
    nbrec_meter_band_set_action(band, action);
    nbrec_meter_band_set_rate(band, rate);
    nbrec_meter_band_set_burst_size(band, burst);

    /* Create the meter. */
    if (!meter) {
        meter = nbrec_meter_insert(ctx->txn);
    }
    nbrec_meter_set_name(meter, name);
    nbrec_meter_set_unit(meter, unit);
    nbrec_meter_set_bands(meter, &band, 1);

    /* Fair option */
    bool fair = shash_find(&ctx->options, "--fair") != NULL;
    if (fair) {
        nbrec_meter_set_fair(meter, &fair, 1);
    }
}

static void
nbctl_pre_meter_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_meter_col_name);
}

static void
nbctl_meter_del(struct ctl_context *ctx)
{
    const struct nbrec_meter *meter;

    /* If a name is not specified, delete all meters. */
    if (ctx->argc == 1) {
        NBREC_METER_FOR_EACH_SAFE (meter, ctx->idl) {
            nbrec_meter_delete(meter);
        }
        return;
    }

    /* Remove the matching meter. */
    NBREC_METER_FOR_EACH (meter, ctx->idl) {
        if (strcmp(ctx->argv[1], meter->name)) {
            continue;
        }

        nbrec_meter_delete(meter);
        return;
    }
}

static void
nbctl_pre_lb_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_protocol);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_vips);
}

static void
nbctl_lb_add(struct ctl_context *ctx)
{
    const char *lb_name = ctx->argv[1];
    const char *lb_vip = ctx->argv[2];
    char *lb_ips = ctx->argv[3];

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool add_duplicate = shash_find(&ctx->options, "--add-duplicate") != NULL;
    bool empty_backend_rej = shash_find(&ctx->options, "--reject") != NULL;
    bool empty_backend_event = shash_find(&ctx->options, "--event") != NULL;
    bool add_route = shash_find(&ctx->options, "--add-route") != NULL;
    bool template = shash_find(&ctx->options, "--template") != NULL;

    if (empty_backend_event && empty_backend_rej) {
            ctl_error(ctx,
                      "--reject and --event can't specified at the same time");
            return;
    }

    int lb_address_family = AF_INET;
    const char *lb_proto;
    bool is_update_proto = false;

    if (ctx->argc <= 4) {
        /* Default protocol. */
        lb_proto = "tcp";
    } else {
        /* Validate protocol. */
        lb_proto = ctx->argv[4];
        is_update_proto = true;
        if (strcmp(lb_proto, "tcp") &&
            strcmp(lb_proto, "udp") &&
            strcmp(lb_proto, "sctp")) {
            ctl_error(ctx, "%s: protocol must be one of \"tcp\", \"udp\", "
                      " or \"sctp\".", lb_proto);
            return;
        }
    }

    if (ctx->argc > 5) {
        lb_address_family = !strcmp(ctx->argv[5], "ipv4") ? AF_INET : AF_INET6;

    }

    struct ds lb_vip_normalized = DS_EMPTY_INITIALIZER;
    struct ds lb_ips_new = DS_EMPTY_INITIALIZER;
    struct ovn_lb_vip lb_vip_parsed;

    char *error = ovn_lb_vip_init(&lb_vip_parsed, lb_vip, lb_ips, template,
                                  lb_address_family);
    if (error) {
        ctl_error(ctx, "%s", error);
        ovn_lb_vip_destroy(&lb_vip_parsed);
        free(error);
        return;
    }

    if (is_update_proto && !lb_vip_parsed.port_str) {
        ctl_error(ctx, "Protocol is unnecessary when no port of vip is "
                       "given.");
        ovn_lb_vip_destroy(&lb_vip_parsed);
        return;
    }

    ovn_lb_vip_format(&lb_vip_parsed, &lb_vip_normalized, template);
    ovn_lb_vip_backends_format(&lb_vip_parsed, &lb_ips_new);
    ovn_lb_vip_destroy(&lb_vip_parsed);

    const struct nbrec_load_balancer *lb = NULL;
    if (!add_duplicate) {
        error = lb_by_name_or_uuid(ctx, lb_name, false, &lb);
        if (error) {
            ctx->error = error;
            goto out;
        }
        if (lb) {
            if (smap_get(&lb->vips, ds_cstr(&lb_vip_normalized))) {
                if (!may_exist) {
                    ctl_error(ctx, "%s: a load balancer with this vip (%s) "
                              "already exists", lb_name,
                              ds_cstr(&lb_vip_normalized));
                    goto out;
                }
                /* Update the vips. */
                smap_replace(CONST_CAST(struct smap *, &lb->vips),
                             ds_cstr(&lb_vip_normalized),
                             ds_cstr(&lb_ips_new));
            } else {
                /* Add the new vips. */
                smap_add(CONST_CAST(struct smap *, &lb->vips),
                         ds_cstr(&lb_vip_normalized),
                         ds_cstr(&lb_ips_new));
            }

            /* Update the load balancer. */
            if (is_update_proto) {
                nbrec_load_balancer_verify_protocol(lb);
                nbrec_load_balancer_set_protocol(lb, lb_proto);
            }
            nbrec_load_balancer_verify_vips(lb);
            nbrec_load_balancer_set_vips(lb, &lb->vips);
            goto out;
        }
    }

    /* Create the load balancer. */
    lb = nbrec_load_balancer_insert(ctx->txn);
    nbrec_load_balancer_set_name(lb, lb_name);
    nbrec_load_balancer_set_protocol(lb, lb_proto);
    smap_add(CONST_CAST(struct smap *, &lb->vips),
             ds_cstr(&lb_vip_normalized), ds_cstr(&lb_ips_new));
    nbrec_load_balancer_set_vips(lb, &lb->vips);
    struct smap options = SMAP_INITIALIZER(&options);
    if (empty_backend_rej) {
        smap_add(&options, "reject", "true");
    }
    if (empty_backend_event) {
        smap_add(&options, "event", "true");
    }
    if (add_route) {
        smap_add(&options, "add_route", "true");
    }
    if (template) {
        smap_add(&options, "template", "true");
        smap_add(&options, "address-family",
                 lb_address_family == AF_INET ? "ipv4" : "ipv6");
    }
    nbrec_load_balancer_set_options(lb, &options);
    smap_destroy(&options);
out:
    ds_destroy(&lb_ips_new);

    ds_destroy(&lb_vip_normalized);
}

static void
nbctl_pre_lb_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_vips);
}

static void
nbctl_lb_del(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_load_balancer *lb = NULL;
    bool must_exist = !shash_find(&ctx->options, "--if-exists");

    char *error = lb_by_name_or_uuid(ctx, id, false, &lb);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lb) {
        return;
    }

    if (ctx->argc == 3) {
        const char *lb_vip = ctx->argv[2];
        if (smap_get(&lb->vips, lb_vip)) {
            smap_remove(CONST_CAST(struct smap *, &lb->vips), lb_vip);
            if (smap_is_empty(&lb->vips)) {
                nbrec_load_balancer_delete(lb);
                return;
            }

            /* Delete the vip of the load balancer. */
            nbrec_load_balancer_verify_vips(lb);
            nbrec_load_balancer_set_vips(lb, &lb->vips);
            return;
        }
        if (must_exist) {
            ctl_error(ctx, "vip %s is not part of the load balancer.",
                      lb_vip);
            return;
        }
        return;
    }
    nbrec_load_balancer_delete(lb);
}

static void
nbctl_pre_lb_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_protocol);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_vips);
}

static void
lb_info_add_smap(const struct nbrec_load_balancer *lb,
                 struct smap *lbs, int vip_width)
{
    bool template = smap_get_bool(&lb->options, "template", false);
    const struct smap_node **nodes = smap_sort(&lb->vips);
    if (!nodes) {
        return;
    }

    struct ds val = DS_EMPTY_INITIALIZER;
    for (size_t i = 0; i < smap_count(&lb->vips); i++) {
        const struct smap_node *node = nodes[i];
        const char *protocol = lb->protocol;

        if (!template) {
            struct sockaddr_storage ss;
            if (!inet_parse_active(node->key, 0, &ss, false, NULL)) {
                continue;
            }
            protocol = ss_get_port(&ss) ? lb->protocol : "";
        } else {
            if (!lb->protocol) {
                VLOG_WARN("Load Balancer "UUID_FMT" (%s) is a template and "
                          "misses protocol", UUID_ARGS(&lb->header_.uuid),
                          lb->name);
                continue;
            }
            protocol = lb->protocol;
        }

        if (i == 0) {
            ds_put_format(&val, UUID_FMT "    %-20.16s%-11.7s%-*.*s%s",
                          UUID_ARGS(&lb->header_.uuid),
                          lb->name, protocol, vip_width + 4, vip_width,
                          node->key, node->value);
        } else {
            ds_put_format(&val, "\n%60s%-11.7s%-*.*s%s",
                          "", protocol, vip_width + 4, vip_width,
                          node->key, node->value);
        }
    }
    smap_add_nocopy(lbs, xasprintf("%-20.16s", lb->name),
                    ds_steal_cstr(&val));

    free(nodes);
}

static void
lb_info_print(struct ctl_context *ctx, struct smap *lbs, int vip_width)
{
    const struct smap_node **nodes = smap_sort(lbs);
    if (nodes) {
        ds_put_format(&ctx->output, "%-40.36s%-20.16s%-11.7s%-*.*s%s\n",
                "UUID", "LB", "PROTO", vip_width + 4, vip_width, "VIP", "IPs");
        for (size_t i = 0; i < smap_count(lbs); i++) {
            const struct smap_node *node = nodes[i];
            ds_put_format(&ctx->output, "%s\n", node->value);
        }

        free(nodes);
    }
}

static int
lb_get_max_vip_length(const struct nbrec_load_balancer *lb, int vip_width)
{
    const struct smap_node *node;
    int max_length = vip_width;

    SMAP_FOR_EACH (node, &lb->vips) {
        size_t keylen = strlen(node->key);
        if (max_length < keylen) {
            max_length = keylen;
        }
    }

    return max_length;
}

static void
lb_info_list_all(struct ctl_context *ctx,
                 const char *lb_name, bool lb_check)
{
    const struct nbrec_load_balancer *lb;
    struct smap lbs = SMAP_INITIALIZER(&lbs);
    int vip_width = 0;

    NBREC_LOAD_BALANCER_FOR_EACH (lb, ctx->idl) {
        if (lb_check && strcmp(lb->name, lb_name)) {
            continue;
        }
        vip_width = lb_get_max_vip_length(lb, vip_width);
    }

    NBREC_LOAD_BALANCER_FOR_EACH(lb, ctx->idl) {
        if (lb_check && strcmp(lb->name, lb_name)) {
            continue;
        }
        lb_info_add_smap(lb, &lbs, vip_width);
    }

    lb_info_print(ctx, &lbs, vip_width);
    smap_destroy(&lbs);
}

static void
nbctl_lb_list(struct ctl_context *ctx)
{
    if (ctx->argc == 1) {
        lb_info_list_all(ctx, NULL, false);
    } else if (ctx->argc == 2) {
        lb_info_list_all(ctx, ctx->argv[1], true);
    }
}

static void
nbctl_pre_lr_lb_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_load_balancer);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
}

static void
nbctl_lr_lb_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    const struct nbrec_load_balancer *new_lb;

    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    error = lb_by_name_or_uuid(ctx, ctx->argv[2], true, &new_lb);
    if (error) {
        ctx->error = error;
        return;
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    for (int i = 0; i < lr->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = lr->load_balancer[i];

        if (uuid_equals(&new_lb->header_.uuid, &lb->header_.uuid)) {
            if (may_exist) {
                return;
            }
            ctl_error(ctx, UUID_FMT " : a load balancer with this UUID "
                      "already exists", UUID_ARGS(&lb->header_.uuid));
            return;
        }
    }

    /* Insert the load balancer into the logical router. */
    nbrec_logical_router_update_load_balancer_addvalue(lr, new_lb);
}

static void
nbctl_pre_lr_lb_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_load_balancer);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
}

static void
nbctl_lr_lb_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    const struct nbrec_load_balancer *del_lb;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 2) {
        /* If load-balancer is not specified, remove
         * all load-balancers from the logical router. */
        nbrec_logical_router_verify_load_balancer(lr);
        nbrec_logical_router_set_load_balancer(lr, NULL, 0);
        return;
    }

    error = lb_by_name_or_uuid(ctx, ctx->argv[2], true, &del_lb);
    if (error) {
        ctx->error = error;
        return;
    }
    for (size_t i = 0; i < lr->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = lr->load_balancer[i];

        if (uuid_equals(&del_lb->header_.uuid, &lb->header_.uuid)) {
            /* Remove the matching rule. */
            nbrec_logical_router_update_load_balancer_delvalue(lr, lb);
            return;
        }
    }

    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    if (must_exist) {
        ctl_error(ctx, "load balancer %s is not part of any logical router.",
                  del_lb->name);
        return;
    }
}

static void
nbctl_pre_lr_lb_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_load_balancer);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_col_load_balancer_group);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_protocol);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_vips);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_group_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_load_balancer_group_col_load_balancer);
}

static void
nbctl_lr_lb_list(struct ctl_context *ctx)
{
    const char *lr_name = ctx->argv[1];
    const struct nbrec_logical_router *lr;
    struct smap lbs = SMAP_INITIALIZER(&lbs);
    int vip_width = 0;

    char *error = lr_by_name_or_uuid(ctx, lr_name, true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    for (int i = 0; i < lr->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = lr->load_balancer[i];
        vip_width = lb_get_max_vip_length(lb, vip_width);
    }
    for (int i = 0; i < lr->n_load_balancer_group; i++) {
        const struct nbrec_load_balancer_group *lbg
            = lr->load_balancer_group[i];
        for (int j = 0; j < lbg->n_load_balancer; j++) {
            const struct nbrec_load_balancer *lb
                = lbg->load_balancer[j];
            vip_width = lb_get_max_vip_length(lb, vip_width);
        }
    }

    for (int i = 0; i < lr->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = lr->load_balancer[i];
        lb_info_add_smap(lb, &lbs, vip_width);
    }
    /* Add load balancer groups. */
    for (int i = 0; i < lr->n_load_balancer_group; i++) {
        const struct nbrec_load_balancer_group *lbg
            = lr->load_balancer_group[i];
        for (int j = 0; j < lbg->n_load_balancer; j++) {
            const struct nbrec_load_balancer *lb
                = lbg->load_balancer[j];
            lb_info_add_smap(lb, &lbs, vip_width);
        }
    }

    lb_info_print(ctx, &lbs, vip_width);
    smap_destroy(&lbs);
}

static void
nbctl_pre_ls_lb_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_load_balancer);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
}

static void
nbctl_ls_lb_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls = NULL;
    const struct nbrec_load_balancer *new_lb;

    char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }
    error = lb_by_name_or_uuid(ctx, ctx->argv[2], true, &new_lb);
    if (error) {
        ctx->error = error;
        return;
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    for (int i = 0; i < ls->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = ls->load_balancer[i];

        if (uuid_equals(&new_lb->header_.uuid, &lb->header_.uuid)) {
            if (may_exist) {
                return;
            }
            ctl_error(ctx, UUID_FMT " : a load balancer with this UUID "
                      "already exists", UUID_ARGS(&lb->header_.uuid));
            return;
        }
    }

    /* Insert the load balancer into the logical switch. */
    nbrec_logical_switch_update_load_balancer_addvalue(ls, new_lb);
}

static void
nbctl_pre_ls_lb_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_load_balancer);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
}

static void
nbctl_ls_lb_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls;
    const struct nbrec_load_balancer *del_lb;
    char *error = ls_by_name_or_uuid(ctx, ctx->argv[1], true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 2) {
        /* If load-balancer is not specified, remove
         * all load-balancers from the logical switch. */
        nbrec_logical_switch_verify_load_balancer(ls);
        nbrec_logical_switch_set_load_balancer(ls, NULL, 0);
        return;
    }

    error = lb_by_name_or_uuid(ctx, ctx->argv[2], true, &del_lb);
    if (error) {
        ctx->error = error;
        return;
    }
    for (size_t i = 0; i < ls->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = ls->load_balancer[i];

        if (uuid_equals(&del_lb->header_.uuid, &lb->header_.uuid)) {
            /* Remove the matching rule. */
            nbrec_logical_switch_update_load_balancer_delvalue(ls, lb);
            return;
        }
    }

    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    if (must_exist) {
        ctl_error(ctx, "load balancer %s is not part of any logical switch.",
                  del_lb->name);
        return;
    }
}

static void
nbctl_pre_ls_lb_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_load_balancer);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_col_load_balancer_group);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_protocol);
    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_col_vips);

    ovsdb_idl_add_column(ctx->idl, &nbrec_load_balancer_group_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_load_balancer_group_col_load_balancer);
}

static void
nbctl_ls_lb_list(struct ctl_context *ctx)
{
    const char *ls_name = ctx->argv[1];
    const struct nbrec_logical_switch *ls;
    struct smap lbs = SMAP_INITIALIZER(&lbs);
    int vip_width = 0;

    char *error = ls_by_name_or_uuid(ctx, ls_name, true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    for (int i = 0; i < ls->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = ls->load_balancer[i];
        vip_width = lb_get_max_vip_length(lb, vip_width);
    }
    for (int i = 0; i < ls->n_load_balancer_group; i++) {
        const struct nbrec_load_balancer_group *lbg
            = ls->load_balancer_group[i];
        for (int j = 0; j < lbg->n_load_balancer; j++) {
            const struct nbrec_load_balancer *lb
                = lbg->load_balancer[j];
            vip_width = lb_get_max_vip_length(lb, vip_width);
        }
    }

    for (int i = 0; i < ls->n_load_balancer; i++) {
        const struct nbrec_load_balancer *lb
            = ls->load_balancer[i];
        lb_info_add_smap(lb, &lbs, vip_width);
    }
    /* Add load balancer groups. */
    for (int i = 0; i < ls->n_load_balancer_group; i++) {
        const struct nbrec_load_balancer_group *lbg
            = ls->load_balancer_group[i];
        for (int j = 0; j < lbg->n_load_balancer; j++) {
            const struct nbrec_load_balancer *lb
                = lbg->load_balancer[j];
            lb_info_add_smap(lb, &lbs, vip_width);
        }
    }

    lb_info_print(ctx, &lbs, vip_width);
    smap_destroy(&lbs);
}

static void
nbctl_pre_lr_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
}

static void
nbctl_lr_add(struct ctl_context *ctx)
{
    const char *lr_name = ctx->argc == 2 ? ctx->argv[1] : NULL;

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool add_duplicate = shash_find(&ctx->options, "--add-duplicate") != NULL;
    if (may_exist && add_duplicate) {
        ctl_error(ctx, "--may-exist and --add-duplicate may not be used "
                  "together");
        return;
    }

    if (lr_name) {
        if (!add_duplicate) {
            const struct nbrec_logical_router *lr;
            NBREC_LOGICAL_ROUTER_FOR_EACH (lr, ctx->idl) {
                if (!strcmp(lr->name, lr_name)) {
                    if (may_exist) {
                        return;
                    }
                    ctl_error(ctx, "%s: a router with this name already "
                              "exists", lr_name);
                    return;
                }
            }
        }
    } else if (may_exist) {
        ctl_error(ctx, "--may-exist requires specifying a name");
        return;
    } else if (add_duplicate) {
        ctl_error(ctx, "--add-duplicate requires specifying a name");
        return;
    }

    struct nbrec_logical_router *lr;
    lr = nbrec_logical_router_insert(ctx->txn);
    if (lr_name) {
        nbrec_logical_router_set_name(lr, lr_name);
    }
}

static void
nbctl_pre_lr_del(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
}

static void
nbctl_lr_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    struct nbctl_context *nbctx = nbctl_context_get(ctx);
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router *lr = NULL;

    char *error = lr_by_name_or_uuid(ctx, id, must_exist, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lr) {
        return;
    }

    /* Updating runtime cache. */
    for (size_t i = 0; i < lr->n_ports; i++) {
        shash_find_and_delete(&nbctx->lrp_to_lr_map, lr->ports[i]->name);
    }

    nbrec_logical_router_delete(lr);
}

static void
nbctl_pre_lr_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
}

static void
nbctl_lr_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    struct smap lrs;

    smap_init(&lrs);
    NBREC_LOGICAL_ROUTER_FOR_EACH(lr, ctx->idl) {
        smap_add_format(&lrs, lr->name, UUID_FMT " (%s)",
                        UUID_ARGS(&lr->header_.uuid), lr->name);
    }
    const struct smap_node **nodes = smap_sort(&lrs);
    for (size_t i = 0; i < smap_count(&lrs); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&lrs);
    free(nodes);
}

static char *
dhcp_options_get(struct ctl_context *ctx, const char *id, bool must_exist,
                 const struct nbrec_dhcp_options **dhcp_opts_p)
{
    struct uuid dhcp_opts_uuid;
    const struct nbrec_dhcp_options *dhcp_opts = NULL;
    if (uuid_from_string(&dhcp_opts_uuid, id)) {
        dhcp_opts = nbrec_dhcp_options_get_for_uuid(ctx->idl, &dhcp_opts_uuid);
    }

    *dhcp_opts_p = dhcp_opts;
    if (!dhcp_opts && must_exist) {
        return xasprintf("%s: dhcp options UUID not found", id);
    }

    return NULL;
}

static void
nbctl_dhcp_options_create(struct ctl_context *ctx)
{
    /* Validate the cidr */
    ovs_be32 ip;
    unsigned int plen;
    char *error = ip_parse_cidr(ctx->argv[1], &ip, &plen);
    if (error){
        /* check if its IPv6 cidr */
        free(error);
        struct in6_addr ipv6;
        error = ipv6_parse_cidr(ctx->argv[1], &ipv6, &plen);
        if (error) {
            free(error);
            ctl_error(ctx, "Invalid cidr format '%s'", ctx->argv[1]);
            return;
        }
    }

    struct nbrec_dhcp_options *dhcp_opts = nbrec_dhcp_options_insert(ctx->txn);
    nbrec_dhcp_options_set_cidr(dhcp_opts, ctx->argv[1]);

    struct smap ext_ids = SMAP_INITIALIZER(&ext_ids);
    for (size_t i = 2; i < ctx->argc; i++) {
        char *key, *value;
        value = xstrdup(ctx->argv[i]);
        key = strsep(&value, "=");
        if (value) {
            smap_add(&ext_ids, key, value);
        }
        free(key);
    }

    nbrec_dhcp_options_set_external_ids(dhcp_opts, &ext_ids);
    smap_destroy(&ext_ids);
}

static void
nbctl_pre_dhcp_options_options(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_dhcp_options_col_options);
}

static void
nbctl_dhcp_options_set_options(struct ctl_context *ctx)
{
    const struct nbrec_dhcp_options *dhcp_opts;
    char *error = dhcp_options_get(ctx, ctx->argv[1], true, &dhcp_opts);
    if (error) {
        ctx->error = error;
        return;
    }

    struct smap dhcp_options = SMAP_INITIALIZER(&dhcp_options);
    for (size_t i = 2; i < ctx->argc; i++) {
        char *key, *value;
        value = xstrdup(ctx->argv[i]);
        key = strsep(&value, "=");
        if (value) {
            smap_add(&dhcp_options, key, value);
        }
        free(key);
    }

    nbrec_dhcp_options_set_options(dhcp_opts, &dhcp_options);
    smap_destroy(&dhcp_options);
}

static void
nbctl_dhcp_options_get_options(struct ctl_context *ctx)
{
    const struct nbrec_dhcp_options *dhcp_opts;
    char *error = dhcp_options_get(ctx, ctx->argv[1], true, &dhcp_opts);
    if (error) {
        ctx->error = error;
        return;
    }

    struct smap_node *node;
    SMAP_FOR_EACH(node, &dhcp_opts->options) {
        ds_put_format(&ctx->output, "%s=%s\n", node->key, node->value);
    }
}

static void
nbctl_pre_dhcp_options_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_table(ctx->idl, &nbrec_table_dhcp_options);
}

static void
nbctl_dhcp_options_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    const char *id = ctx->argv[1];
    const struct nbrec_dhcp_options *dhcp_opts;

    char *error = dhcp_options_get(ctx, id, must_exist, &dhcp_opts);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!dhcp_opts) {
        return;
    }

    nbrec_dhcp_options_delete(dhcp_opts);
}

static void
nbctl_pre_dhcp_options_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_dhcp_options_col_cidr);
}

static void
nbctl_dhcp_options_list(struct ctl_context *ctx)
{
    const struct nbrec_dhcp_options *dhcp_opts;
    struct smap dhcp_options;

    smap_init(&dhcp_options);
    NBREC_DHCP_OPTIONS_FOR_EACH(dhcp_opts, ctx->idl) {
        smap_add_format(&dhcp_options, dhcp_opts->cidr, UUID_FMT,
                        UUID_ARGS(&dhcp_opts->header_.uuid));
    }
    const struct smap_node **nodes = smap_sort(&dhcp_options);
    for (size_t i = 0; i < smap_count(&dhcp_options); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&dhcp_options);
    free(nodes);
}

static bool
ip_in_lrp_networks(const struct nbrec_logical_router_port *lrp,
                   const char *ip_s);

static void
nbctl_pre_lr_policy_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_policies);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_networks);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_chain);

    ovsdb_idl_add_column(ctx->idl, &nbrec_bfd_col_dst_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_bfd_col_logical_port);
}

static void
nbctl_lr_policy_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    int64_t priority = 0;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    error = parse_priority(ctx->argv[2], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    if (priority == 0) {
        ctl_error(ctx, "Priority 0 is not allowed for logical router "
                  "policies");
        return;
    }
    const char *action = ctx->argv[4];
    struct vector nexthops = VECTOR_EMPTY_INITIALIZER(char *);
    const struct nbrec_bfd **bfd_sessions = NULL;
    char *chain_s = shash_find_data(&ctx->options, "--chain");

    const char *output_port = shash_find_data(&ctx->options, "--output-port");
    const struct nbrec_logical_router_port *out_lrp = NULL;

    bool reroute = false;
    bool jump = false;

    /* Validate action. */
    if (strcmp(action, "allow") && strcmp(action, "drop")
        && strcmp(action, "jump") && strcmp(action, "reroute")
        && strcmp(action, "redirect")) {
        ctl_error(ctx, "%s: action must be one of \"allow\", \"drop\", "
                  "\"reroute\", \"jump\", \"redirect\"", action);
        return;
    }
    if (!strcmp(action, "reroute")) {
        if (ctx->argc < 6) {
            ctl_error(ctx, "Nexthop is required when action is reroute.");
            return;
        }
        reroute = true;
    }
    if (output_port) {
        if (strcmp(action, "reroute") && strcmp(action, "redirect")) {
            ctl_error(ctx, "Specifying output-port is only allowed for "
                           "reroute and redirect policies.");
            return;
        }
    } else if (!strcmp(action, "redirect")) {
        ctl_error(ctx, "An output-port must be specified for redirect "
                       "policies");
        return;
    }

    if (!strcmp(action, "jump")) {
        if (ctx->argc < 6) {
            ctl_error(ctx, "Chain name is required when action is jump.");
            return;
        }
        jump = true;
    }

    /* Check if same routing policy already exists.
     * A policy is uniquely identified by priority and match */
    bool may_exist = !!shash_find(&ctx->options, "--may-exist");
    size_t i;
    for (i = 0; i < lr->n_policies; i++) {
        const struct nbrec_logical_router_policy *policy = lr->policies[i];
        if (policy->priority == priority
            && !strcmp(policy->match, ctx->argv[3])
            && !strcmp(string_ptr(policy->chain), string_ptr(chain_s))) {
            if (!may_exist) {
                ctl_error(ctx, "Same routing policy already existed on the "
                          "logical router %s.", ctx->argv[1]);
            }
            return;
        }
    }

    if (reroute) {
        char *nexthops_arg = xstrdup(ctx->argv[5]);
        char *save_ptr, *next_hop, *token;

        bool nexthops_is_ipv4 = true;
        for (token = strtok_r(nexthops_arg, ",", &save_ptr);
            token != NULL; token = strtok_r(NULL, ",", &save_ptr)) {
            next_hop = normalize_addr_str(token);

            if (!next_hop) {
                ctl_error(ctx, "bad next hop argument: %s", ctx->argv[5]);
                free(nexthops_arg);
                goto free_nexthops;
            }

            bool is_ipv4 = strchr(next_hop, '.') ? true : false;
            if (vector_is_empty(&nexthops)) {
                nexthops_is_ipv4 = is_ipv4;
            }

            if (is_ipv4 != nexthops_is_ipv4) {
                ctl_error(ctx, "bad next hops argument, not in the same "
                          "addr family : %s", ctx->argv[5]);
                free(nexthops_arg);
                free(next_hop);
                goto free_nexthops;
            }

            vector_push(&nexthops, &next_hop);
        }

        free(nexthops_arg);

        if (output_port && vector_len(&nexthops) != 1) {
            ctl_error(ctx, "output-port option is supported only for "
                           "policies with a single reroute next hop");
            goto free_nexthops;
        }
    }

    if (output_port) {
        error = lrp_by_name_or_uuid(ctx, output_port, true, &out_lrp);
        if (error) {
            ctl_error(ctx, "unknown output-port: %s", output_port);
            free(error);
            goto free_nexthops;
        }
        const struct nbrec_logical_router *owner;
        error = lrp_to_lr(ctx, out_lrp, &owner);
        if (error) {
            ctx->error = error;
            goto free_nexthops;
        }
        if (lr != owner) {
            ctl_error(ctx, "Logical router port %s does not belong to logical "
                           "router %s", out_lrp->name, lr->name);
            goto free_nexthops;
        }
    }

    struct nbrec_logical_router_policy *policy;
    policy = nbrec_logical_router_policy_insert(ctx->txn);
    nbrec_logical_router_policy_set_priority(policy, priority);
    nbrec_logical_router_policy_set_match(policy, ctx->argv[3]);
    nbrec_logical_router_policy_set_action(policy, action);

    if (chain_s) {
        nbrec_logical_router_policy_set_chain(policy, chain_s);
    }

    if (jump) {
        nbrec_logical_router_policy_set_jump_chain(policy, ctx->argv[5]);
    }

    if (reroute) {
        nbrec_logical_router_policy_set_nexthops(
            policy, vector_get_array(&nexthops), vector_len(&nexthops));
    }

    nbrec_logical_router_policy_set_output_port(policy, out_lrp);

    /* Parse the options. */
    struct smap options = SMAP_INITIALIZER(&options);
    for (i = (reroute || jump) ? 6 : 5; i < ctx->argc; i++) {
        char *key, *value;
        value = xstrdup(ctx->argv[i]);
        key = strsep(&value, "=");
        if (value && value[0]) {
            smap_add(&options, key, value);
        } else {
            ctl_error(ctx, "No value specified for the option : %s", key);
            smap_destroy(&options);
            free(key);
            goto free_nexthops;
        }
        free(key);
    }
    nbrec_logical_router_policy_set_options(policy, &options);
    smap_destroy(&options);

    nbrec_logical_router_update_policies_addvalue(lr, policy);

    struct shash_node *bfd = shash_find(&ctx->options, "--bfd");

    if (bfd) {
        if (!reroute) {
            ctl_error(ctx, "BFD is valid only with reroute action.");
            goto free_nexthops;
        }

        bfd_sessions = xcalloc(vector_len(&nexthops), sizeof *bfd_sessions);
        size_t j, n_bfd_sessions = 0;

        const char *nexthop;
        VECTOR_FOR_EACH (&nexthops, nexthop) {
            for (j = 0; j < lr->n_ports; j++) {
                if (ip_in_lrp_networks(lr->ports[j], nexthop)) {
                    break;
                }
            }

            if (j == lr->n_ports) {
                ctl_error(ctx, "out lrp not found for %s nexthop", nexthop);
                goto free_nexthops;
            }

            struct in6_addr nexthop_v6;
            bool is_nexthop_v6 = ipv6_parse(nexthop, &nexthop_v6);
            const struct nbrec_bfd *iter, *nb_bt = NULL;

            NBREC_BFD_FOR_EACH (iter, ctx->idl) {
                struct in6_addr dst_ipv6;
                bool is_dst_v6 = ipv6_parse(iter->dst_ip, &dst_ipv6);

                if (is_nexthop_v6 ^ is_dst_v6) {
                    continue;
                }

                /* match endpoint ip. */
                if ((is_nexthop_v6 &&
                     !ipv6_addr_equals(&nexthop_v6, &dst_ipv6)) ||
                    strcmp(iter->dst_ip, nexthop)) {
                    continue;
                }

                /* match outport. */
                if (strcmp(iter->logical_port, lr->ports[j]->name)) {
                    continue;
                }

                nb_bt = iter;
                break;
            }

            /* Create the BFD session if it does not already exist. */
            if (!nb_bt) {
                nb_bt = nbrec_bfd_insert(ctx->txn);
                nbrec_bfd_set_dst_ip(nb_bt, nexthop);
                nbrec_bfd_set_logical_port(nb_bt, lr->ports[j]->name);
            }

            for (j = 0; j < n_bfd_sessions; j++) {
                if (bfd_sessions[j] == nb_bt) {
                    break;
                }
            }
            if (j == n_bfd_sessions) {
                bfd_sessions[n_bfd_sessions++] = nb_bt;
            }
        }
        nbrec_logical_router_policy_set_bfd_sessions(
                policy, (struct nbrec_bfd **) bfd_sessions, n_bfd_sessions);
    }

free_nexthops:
    free(bfd_sessions);
    char *nexthop;
    VECTOR_FOR_EACH (&nexthops, nexthop) {
        free(nexthop);
    }
    vector_destroy(&nexthops);
}

static void
nbctl_pre_lr_policy_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_policies);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_chain);
}

static void
nbctl_lr_policy_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);

    if (error) {
        ctx->error = error;
        return;
    }

    const char *chain = string_ptr(shash_find_data(&ctx->options, "--chain"));

    /* An uuid or priority either chain are not specified.
       Delete all policies for lr */
    if (ctx->argc == 2 && !*chain) {
        nbrec_logical_router_set_policies(lr, NULL, 0);
        return;
    }

    int64_t priority = 0;
    struct uuid uuid_from_cmd;
    bool if_exists = shash_find(&ctx->options, "--if-exists");

    /* An uuid is specified, delete the policy with uuid only */
    if (ctx->argc == 3 && uuid_from_string(&uuid_from_cmd, ctx->argv[2])) {
        for (int i = 0; i < lr->n_policies; i++) {
            if (uuid_equals(&uuid_from_cmd,
                            &(lr->policies[i]->header_.uuid))) {
                nbrec_logical_router_update_policies_delvalue(
                lr, lr->policies[i]);
                return;
            }
        }

        if (!if_exists) {
            ctl_error(ctx, "Logical router policy uuid is not found.");
        }

        return;
    }

    if (ctx->argc >= 3) {
        error = parse_priority(ctx->argv[2], &priority);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    char *match = (ctx->argc == 4) ? ctx->argv[3] : NULL;

    bool removed = false;
    for (int i = 0; i < lr->n_policies; i++) {
        struct nbrec_logical_router_policy *policy = lr->policies[i];

        /* Delete policies selected by chain, priority (if set),
           match (if set). Sure, at least one option is set here */
        if ((!priority || priority == policy->priority)
            && (!*chain || !strcmp(chain, string_ptr(policy->chain)))
            && (!match || !strcmp(match, policy->match))) {
            nbrec_logical_router_update_policies_delvalue(lr, policy);
            removed = true;
        }
    }

    if (!removed && !if_exists) {
        ctl_error(ctx, "No matching logical router policies found "
                  "(match: %s, priority %"PRId64", chain %s)",
                  match ? match : "None", priority, *chain ? chain : "None");
    }
}

struct routing_policy {
    int priority;
    char *match;
    char *chain;
    const struct nbrec_logical_router_policy *policy;
};

static int
routing_policy_cmp(const void *policy1_, const void *policy2_)
{
    const struct routing_policy *policy1p = policy1_;
    const struct routing_policy *policy2p = policy2_;
    int chain_match = strcmp(policy1p->chain, policy2p->chain);

    if (chain_match) {
        return chain_match;
    }

    if (policy1p->priority != policy2p->priority) {
        return policy1p->priority > policy2p->priority ? -1 : 1;
    } else {
        return strcmp(policy1p->match, policy2p->match);
    }
}

static void
print_routing_policy(const struct nbrec_logical_router_policy *policy,
                     struct ds *s)
{
    ds_put_format(s, "%10"PRId64" %50s %15s",
                  policy->priority, policy->match, policy->action);

    if (strcmp(policy->action, "jump") == 0
        && policy->jump_chain && *policy->jump_chain) {
        ds_put_format(s, " -> %s", policy->jump_chain);
    }

    for (int i = 0; i < policy->n_nexthops; i++) {
        char *next_hop = normalize_prefix_str(policy->nexthops[i]);
        ds_put_format(s, i ? ", %s" : " %25s", next_hop ? next_hop : "");
        free(next_hop);
    }

    if (policy->output_port) {
        ds_put_format(s, " %s", policy->output_port->name);
    }

    if (!smap_is_empty(&policy->options) || policy->n_bfd_sessions) {
        ds_put_format(s, "%15s", "");
        if (policy->n_bfd_sessions) {
            ds_put_cstr(s, "bfd,");
        }
        struct smap_node *node;
        SMAP_FOR_EACH (node, &policy->options) {
            ds_put_format(s, "%s=%s,", node->key, node->value);
        }
        ds_chomp(s, ',');
    }

    ds_put_char(s, '\n');
}

static void
nbctl_pre_lr_policy_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_policies);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_nexthops);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_action);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_policy_col_output_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_options);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_policy_col_bfd_sessions);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_policy_col_chain);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_policy_col_jump_chain);
}

static void
nbctl_lr_policy_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    struct routing_policy *policies;
    size_t n_policies = 0;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    policies = xmalloc(sizeof *policies * lr->n_policies);
    for (int i = 0; i < lr->n_policies; i++) {
        const struct nbrec_logical_router_policy *policy
            = lr->policies[i];
        policies[n_policies].priority = policy->priority;
        policies[n_policies].match = policy->match;
        policies[n_policies].chain = string_ptr(policy->chain);
        policies[n_policies].policy = policy;
        n_policies++;
    }
    qsort(policies, n_policies, sizeof *policies, routing_policy_cmp);
    if (n_policies) {
        ds_put_cstr(&ctx->output, "Routing Policies\n");
    }

    /* Print chain headings only if there are non-default chains.
       Otherwise print format will be fully backward compatible.
       Note that at this point policies are sorted out by chain names too.
    */
    char *chain_current;
    char *chain_prev = NULL;
    int  print_chain_head = (n_policies
                             && policies[n_policies - 1].chain[0]);

    for (int i = 0; i < n_policies; i++) {
        chain_current = policies[i].chain;
        /* Print chain heading */
        if (print_chain_head
            && (!chain_prev || strcmp(chain_prev, chain_current))) {
            chain_prev = policies[i].chain;
            if (*chain_current) {
                ds_put_format(&ctx->output, "\nChain %s:\n", chain_current);
            } else {
                ds_put_format(&ctx->output, "Chain <Default>:\n");
            }
        }

        print_routing_policy(policies[i].policy, &ctx->output);
    }

    free(policies);
}

static struct nbrec_logical_router_static_route *
nbctl_lr_get_route(const struct nbrec_logical_router *lr, char *prefix,
                   char *next_hop, bool is_src_route, bool ecmp,
                   char *route_table)
{
    for (int i = 0; i < lr->n_static_routes; i++) {
        struct nbrec_logical_router_static_route *route = lr->static_routes[i];

        /* Strict compare for route_table.
         * If route_table was not specified,
         * lookup for routes with empty route_table value. */
        if (strcmp(route->route_table, route_table ? route_table : "")) {
            continue;
        }

        /* Compare route policy. */
        char *nb_policy = route->policy;
        bool nb_is_src_route = false;
        if (nb_policy && !strcmp(nb_policy, "src-ip")) {
                nb_is_src_route = true;
        }
        if (is_src_route != nb_is_src_route) {
            continue;
        }

        /* Compare route prefix. */
        char *rt_prefix = normalize_prefix_str(route->ip_prefix);
        if (!rt_prefix) {
            /* Ignore existing prefix we couldn't parse. */
            continue;
        }

        if (strcmp(rt_prefix, prefix)) {
            free(rt_prefix);
            continue;
        }

        if (ecmp && strcmp(next_hop, route->nexthop)) {
            free(rt_prefix);
            continue;
        }

        free(rt_prefix);
        return route;
    }
    return NULL;
}

static void
nbctl_pre_lr_route_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_static_routes);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_bfd_col_dst_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_bfd_col_logical_port);

    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_ip_prefix);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_nexthop);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_output_port);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_policy);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_bfd);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_options);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_route_table);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_external_ids);
}

static void
nbctl_lr_route_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    const struct nbrec_logical_router_port *out_lrp = NULL;
    char *prefix = NULL, *next_hop = NULL;

    const char *policy = shash_find_data(&ctx->options, "--policy");
    bool is_src_route = false;

    if (policy) {
        if (!strcmp(policy, "src-ip")) {
            is_src_route = true;
        } else if (strcmp(policy, "dst-ip")) {
            ctl_error(ctx, "bad policy: %s", policy);
            return;
        }
    }

    char *route_table = shash_find_data(&ctx->options, "--route-table");
    prefix = normalize_ipv4_prefix_str(ctx->argv[2]);
    if (!prefix) {
        prefix = normalize_ipv6_prefix_str(ctx->argv[2]);
    }
    if (!prefix) {
        ctl_error(ctx, "bad prefix argument: %s", ctx->argv[2]);
        return;
    }

    bool is_discard_route = !strcmp(ctx->argv[3], "discard");
    if (is_discard_route) {
        next_hop = xasprintf("discard");
    } else {
        next_hop = normalize_ipv4_addr_str(ctx->argv[3]);
        if (!next_hop) {
            next_hop = normalize_ipv6_addr_str(ctx->argv[3]);
        }
        if (!next_hop) {
            /* check if it is a output port. */
            error = lrp_by_name_or_uuid(ctx, ctx->argv[3], true, &out_lrp);
            if (error) {
                ctl_error(ctx, "bad nexthop argument: %s", ctx->argv[3]);
                free(error);
                goto cleanup;
            }
            next_hop = "";
        }
    }

    if (ctx->argc == 5) {
        /* validate output port. */
        error = lrp_by_name_or_uuid(ctx, ctx->argv[4], true, &out_lrp);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }
    }

    struct shash_node *bfd = shash_find(&ctx->options, "--bfd");
    const struct nbrec_bfd *nb_bt = NULL;
    if (bfd) {
        if (bfd->data) {
            struct uuid bfd_uuid;
            if (uuid_from_string(&bfd_uuid, bfd->data)) {
                nb_bt = nbrec_bfd_get_for_uuid(ctx->idl, &bfd_uuid);
            }
            if (!nb_bt) {
                ctl_error(ctx, "no entry found in the BFD table");
                goto cleanup;
            }
        } else {
            const struct nbrec_bfd *iter;
            NBREC_BFD_FOR_EACH (iter, ctx->idl) {
                /* match endpoint ip. */
                if (strcmp(iter->dst_ip, next_hop)) {
                    continue;
                }
                /* match outport. */
                if (out_lrp && strcmp(iter->logical_port, out_lrp->name)) {
                    continue;
                }

                nb_bt = iter;
                break;
            }
        }
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool ecmp_symmetric_reply = shash_find(&ctx->options,
                                           "--ecmp-symmetric-reply") != NULL;
    bool ecmp = shash_find(&ctx->options, "--ecmp") != NULL ||
                ecmp_symmetric_reply;
    bool override_connected = shash_find(&ctx->options,
                                         "--override-connected") != NULL;
    struct nbrec_logical_router_static_route *route =
        nbctl_lr_get_route(lr, prefix, next_hop, is_src_route, ecmp,
                           route_table);

    /* Validations for nexthop = "discard" */
    if (is_discard_route) {
        if (ecmp) {
            ctl_error(ctx, "ecmp is not valid for discard routes.");
            goto cleanup;
        }
        if (bfd) {
            ctl_error(ctx, "bfd dst_ip cannot be discard.");
            goto cleanup;
        }
        if (out_lrp) {
            if (is_discard_route) {
                ctl_error(ctx, "outport is not valid for discard routes.");
                goto cleanup;
            }
        }
    }

    if (!ecmp) {
        if (route && !smap_get(&route->external_ids, "ic-learned-route")) {
            if (!may_exist) {
                ctl_error(ctx, "duplicate prefix: %s (policy: %s). Use option"
                          " --ecmp to allow this for ECMP routing.",
                          prefix, is_src_route ? "src-ip" : "dst-ip");
                goto cleanup;
            }

            /* Update the next hop for an existing route. */
            nbrec_logical_router_verify_static_routes(lr);
            nbrec_logical_router_static_route_verify_ip_prefix(route);
            nbrec_logical_router_static_route_verify_nexthop(route);
            nbrec_logical_router_static_route_set_ip_prefix(route, prefix);
            nbrec_logical_router_static_route_set_nexthop(route, next_hop);
            if (out_lrp) {
                nbrec_logical_router_static_route_set_output_port(
                    route, out_lrp->name);
            }
            if (policy) {
                 nbrec_logical_router_static_route_set_policy(route, policy);
            }
            if (bfd) {
                if (!nb_bt) {
                    if (!out_lrp) {
                        ctl_error(ctx, "insert entry in the BFD table failed");
                        goto cleanup;
                    }
                    nb_bt = nbrec_bfd_insert(ctx->txn);
                    nbrec_bfd_set_dst_ip(nb_bt, next_hop);
                    nbrec_bfd_set_logical_port(nb_bt, out_lrp->name);
                }
                nbrec_logical_router_static_route_set_bfd(route, nb_bt);
            }
            goto cleanup;
        }
    } else if (route) {
        if (!may_exist) {
            ctl_error(ctx, "duplicate nexthop for the same ECMP route");
        }
        goto cleanup;
    }

    struct nbrec_logical_router_static_route *discard_route =
        nbctl_lr_get_route(lr, prefix, "discard", is_src_route, true,
                           route_table);
    if (discard_route) {
        ctl_error(ctx, "discard nexthop for the same ECMP route exists.");
        goto cleanup;
    }

    route = nbrec_logical_router_static_route_insert(ctx->txn);
    nbrec_logical_router_static_route_set_ip_prefix(route, prefix);
    nbrec_logical_router_static_route_set_nexthop(route, next_hop);
    if (out_lrp) {
        nbrec_logical_router_static_route_set_output_port(route,
                                                          out_lrp->name);
    }
    if (policy) {
        nbrec_logical_router_static_route_set_policy(route, policy);
    }
    if (route_table) {
        nbrec_logical_router_static_route_set_route_table(route, route_table);
    }

    if (ecmp_symmetric_reply || override_connected) {
        struct smap options = SMAP_INITIALIZER(&options);

        if (ecmp_symmetric_reply) {
            smap_add(&options, "ecmp_symmetric_reply", "true");
        }

        if (override_connected) {
            smap_add(&options, ROUTE_OVERRIDE_CONNECTED, "true");
        }

        nbrec_logical_router_static_route_set_options(route, &options);

        smap_destroy(&options);
    }

    nbrec_logical_router_update_static_routes_addvalue(lr, route);
    if (bfd) {
        if (!nb_bt) {
            if (!out_lrp) {
                ctl_error(ctx, "insert entry in the BFD table failed");
                goto cleanup;
            }
            nb_bt = nbrec_bfd_insert(ctx->txn);
            nbrec_bfd_set_dst_ip(nb_bt, next_hop);
            nbrec_bfd_set_logical_port(nb_bt, out_lrp->name);
        }
        nbrec_logical_router_static_route_set_bfd(route, nb_bt);
    }

cleanup:
    if (next_hop && next_hop[0]) {
        free(next_hop);
    }
    free(prefix);
}

static void
nbctl_pre_lr_route_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_static_routes);

    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_policy);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_bfd);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_ip_prefix);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_nexthop);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_output_port);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_route_table);

}

static void
 nbctl_lr_route_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *route_table = shash_find_data(&ctx->options, "--route-table");
    const char *policy = shash_find_data(&ctx->options, "--policy");
    bool is_src_route = false;
    if (policy) {
        if (!strcmp(policy, "src-ip")) {
            is_src_route = true;
        } else if (strcmp(policy, "dst-ip")) {
            ctl_error(ctx, "bad policy: %s", policy);
            return;
        }
    }

    if (ctx->argc == 2 && !policy) {
        /* If neither prefix nor policy is specified, delete all routes. */
        nbrec_logical_router_set_static_routes(lr, NULL, 0);
        return;
    }

    char *prefix = NULL;
    if (ctx->argc >= 3) {
        prefix = normalize_prefix_str(ctx->argv[2]);
        if (!prefix) {
            ctl_error(ctx, "bad prefix argument: %s", ctx->argv[2]);
            return;
        }
    }

    char *nexthop = NULL;
    if (ctx->argc >= 4) {
        if (!strcmp(ctx->argv[3], "discard")) {
            nexthop = xasprintf("discard");
        } else {
            nexthop = normalize_prefix_str(ctx->argv[3]);
            if (!nexthop) {
                ctl_error(ctx, "bad nexthop argument: %s", ctx->argv[3]);
                free(prefix);
                return;
            }
        }
    }

    char *output_port = NULL;
    if (ctx->argc == 5) {
        output_port = ctx->argv[4];
    }

    size_t n_removed = 0;
    for (size_t i = 0; i < lr->n_static_routes; i++) {
        /* Compare route policy, if specified. */
        if (policy) {
            char *nb_policy = lr->static_routes[i]->policy;
            bool nb_is_src_route = false;
            if (nb_policy && !strcmp(nb_policy, "src-ip")) {
                    nb_is_src_route = true;
            }
            if (is_src_route != nb_is_src_route) {
                continue;
            }
        }

        /* Compare route prefix, if specified. */
        if (prefix) {
            char *rt_prefix =
                normalize_prefix_str(lr->static_routes[i]->ip_prefix);
            if (!rt_prefix) {
                /* Ignore existing prefix we couldn't parse. */
                continue;
            }

            int ret = strcmp(prefix, rt_prefix);
            free(rt_prefix);
            if (ret) {
                continue;
            }
        }

        /* Compare nexthop, if specified. */
        if (nexthop) {
            char *rt_nexthop = !strcmp(lr->static_routes[i]->nexthop, "discard")
                ? xasprintf("discard")
                : normalize_prefix_str(lr->static_routes[i]->nexthop);
            if (!rt_nexthop) {
                /* Ignore existing nexthop we couldn't parse. */
                continue;
            }
            int ret = strcmp(nexthop, rt_nexthop);
            free(rt_nexthop);
            if (ret) {
                continue;
            }
        }

        /* Strict compare for route_table.
         * If route_table was not specified,
         * lookup for routes with empty route_table value. */
        if (strcmp(lr->static_routes[i]->route_table,
                   route_table ? route_table : "")) {
            continue;
        }

        /* Compare output_port, if specified. */
        if (output_port) {
            char *rt_output_port = lr->static_routes[i]->output_port;
            if (!rt_output_port || strcmp(output_port, rt_output_port)) {
                continue;
            }
        }

        /* Everything matched. Removing. */
        if (lr->static_routes[i]->bfd) {
            nbrec_bfd_delete(lr->static_routes[i]->bfd);
        }

        nbrec_logical_router_update_static_routes_delvalue(
            lr, lr->static_routes[i]);
        n_removed++;
    }

    if (!n_removed && !shash_find(&ctx->options, "--if-exists")) {
        ctl_error(ctx, "no matching route: policy '%s', prefix '%s', nexthop "
                  "'%s', output_port '%s'.",
                  policy ? policy : "any",
                  prefix,
                  nexthop ? nexthop : "any",
                  output_port ? output_port : "any");
    }

    free(prefix);
    free(nexthop);
}

static bool
is_valid_port_range(const char *port_range)
{
    int range_lo_int, range_hi_int;
    bool ret = false;

    if (!port_range) {
        return false;
    }

    char *save_ptr = NULL;
    char *tokstr = xstrdup(port_range);
    char *range_lo = strtok_r(tokstr, "-", &save_ptr);
    if (!range_lo) {
        goto done;
    }
    range_lo_int = strtol(range_lo, NULL, 10);
    if (errno == EINVAL || range_lo_int <= 0) {
        goto done;
    }

    if (!strchr(port_range, '-')) {
        ret = true;
        goto done;
    }

    char *range_hi = strtok_r(NULL, "-", &save_ptr);
    if (!range_hi) {
        goto done;
    }
    range_hi_int = strtol(range_hi, NULL, 10);
    if (errno == EINVAL) {
        goto done;
    }

    /* Check that there is nothing after range_hi. */
    if (strtok_r(NULL, "", &save_ptr)) {
        goto done;
    }

    if (range_lo_int >= range_hi_int) {
        goto done;
    }

    if (range_hi_int > 65535) {
        goto done;
    }

    ret = true;

done:
    free(tokstr);
    return ret;
}

static bool
ip_in_lrp_networks(const struct nbrec_logical_router_port *lrp,
                   const char *ip_s) {
    struct lport_addresses lrp_networks;
    extract_lrp_networks(lrp, &lrp_networks);

    bool retval = find_lport_address(&lrp_networks, ip_s) ? true : false;
    destroy_lport_addresses(&lrp_networks);
    return retval;
}

static void
nbctl_pre_lr_nat_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_nat);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_gateway_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_networks);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_port_col_gateway_chassis);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_port_col_ha_chassis_group);
}

static void
nbctl_lr_nat_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    const char *nat_type = ctx->argv[2];
    const char *external_ip = ctx->argv[3];
    const char *logical_ip = ctx->argv[4];
    char *new_logical_ip = NULL;
    char *new_external_ip = NULL;
    bool is_portrange = shash_find(&ctx->options, "--portrange") != NULL;
    bool add_route = shash_find(&ctx->options, "--add-route") != NULL;
    const char *name = shash_find_data(&ctx->options, "--name");

    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    if (strcmp(nat_type, "dnat") && strcmp(nat_type, "snat")
            && strcmp(nat_type, "dnat_and_snat")) {
        ctl_error(ctx, "%s: type must be one of \"dnat\", \"snat\" and "
                  "\"dnat_and_snat\".", nat_type);
        return;
    }

    bool is_v6 = false;

    new_external_ip = normalize_ipv4_addr_str(external_ip);
    if (!new_external_ip) {
        new_external_ip = normalize_ipv6_addr_str(external_ip);
        is_v6 = true;
    }
    if (!new_external_ip) {
        ctl_error(ctx, "%s: Not a valid IPv4 or IPv6 address.",
                  external_ip);
        return;
    }

    if (strcmp("snat", nat_type)) {
        new_logical_ip = is_v6
            ? normalize_ipv6_addr_str(logical_ip)
            : normalize_ipv4_addr_str(logical_ip);
        if (!new_logical_ip) {
            ctl_error(ctx, "%s: Not a valid %s address.", logical_ip,
                      is_v6 ? "IPv6" : "IPv4");
        }
    } else {
        new_logical_ip = is_v6
            ? normalize_ipv6_prefix_str(logical_ip)
            : normalize_ipv4_prefix_str(logical_ip);
        if (!new_logical_ip) {
            ctl_error(ctx, "%s: should be an %s address or network.",
                      logical_ip, is_v6 ? "IPv6" : "IPv4");
        }
    }

    if (!new_logical_ip) {
        goto cleanup;
    }

    const char *logical_port = NULL;
    const char *external_mac = NULL;
    const char *port_range = NULL;

    if (ctx->argc == 6) {
        if (!is_portrange) {
            ctl_error(ctx, "lr-nat-add with logical_port "
                      "must also specify external_mac.");
            goto cleanup;
        }
        port_range = ctx->argv[5];
        if (!is_valid_port_range(port_range)) {
            ctl_error(ctx, "invalid port range %s.", port_range);
            goto cleanup;
        }

    } else if (ctx->argc >= 7) {
        if (strcmp(nat_type, "dnat_and_snat")) {
            ctl_error(ctx, "logical_port and external_mac are only valid when "
                      "type is \"dnat_and_snat\".");
            goto cleanup;
        }

        if (ctx->argc == 7 && is_portrange) {
            ctl_error(ctx, "lr-nat-add with logical_port "
                      "must also specify external_mac.");
            goto cleanup;
        }

        logical_port = ctx->argv[5];
        const struct nbrec_logical_switch_port *lsp;
        error = lsp_by_name_or_uuid(ctx, logical_port, true, &lsp);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }

        external_mac = ctx->argv[6];
        struct eth_addr ea;
        if (!eth_addr_from_string(external_mac, &ea)) {
            ctl_error(ctx, "invalid mac address %s.", external_mac);
            goto cleanup;
        }

        if (ctx->argc > 7) {
            port_range = ctx->argv[7];
            if (!is_valid_port_range(port_range)) {
                ctl_error(ctx, "invalid port range %s.", port_range);
                goto cleanup;
            }
        }

    } else {
        port_range = NULL;
        logical_port = NULL;
        external_mac = NULL;
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool stateless = shash_find(&ctx->options, "--stateless") != NULL;

    if (strcmp(nat_type, "dnat_and_snat") && stateless) {
        ctl_error(ctx, "stateless is not applicable to dnat or snat types");
        goto cleanup;
    }

    int is_snat = !strcmp("snat", nat_type);

    if (is_snat && add_route) {
        ctl_error(ctx, "routes cannot be added for snat types.");
        goto cleanup;
    }

    const char *dgw_port_name = shash_find_data(&ctx->options,
                                                "--gateway-port");
    const struct nbrec_logical_router_port *dgw_port = NULL;
    size_t num_l3dgw_ports = 0;

    if (dgw_port_name) {
        error = lrp_by_name_or_uuid(ctx, dgw_port_name,
                                    true, &dgw_port);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }

        bool is_lr_port = false;
        for (size_t i = 0; i < lr->n_ports; i++) {
            const struct nbrec_logical_router_port *lrp = lr->ports[i];
            if (lrp->ha_chassis_group || lrp->n_gateway_chassis) {
                num_l3dgw_ports++;
            }
            if (lrp == dgw_port) {
                is_lr_port = true;
            }
        }
        if (!is_lr_port) {
            ctl_error(ctx, "%s is not a router port of logical router: %s.",
                      dgw_port_name, ctx->argv[1]);
            goto cleanup;
        }

        if (!dgw_port->ha_chassis_group && !dgw_port->n_gateway_chassis) {
            ctl_error(ctx, "%s is not a distributed gateway router port.",
                      dgw_port_name);
            goto cleanup;
        }
    } else {
        for (size_t i = 0; i < lr->n_ports; i++) {
            const struct nbrec_logical_router_port *lrp = lr->ports[i];
            if (lrp->ha_chassis_group || lrp->n_gateway_chassis) {
                num_l3dgw_ports++;
                if (ip_in_lrp_networks(lrp, new_external_ip)) {
                    dgw_port = lrp;
                }
            }
        }
        if (num_l3dgw_ports > 1 && !dgw_port) {
            ctl_error(ctx, "logical router: %s has multiple distributed "
                      "gateway ports and gateway_port can not be determined "
                      "from external IP of NAT rule.", ctx->argv[1]);
            goto cleanup;
        }
    }

    int64_t priority = 0;
    const char *match = shash_find_data(&ctx->options, "--match");
    const char *priority_opt = shash_find_data(&ctx->options, "--priority");

    if (!match && priority_opt) {
        ctl_error(ctx, "priority can be set only with --match option.");
        goto cleanup;
    } else if (match && priority_opt) {
        error = parse_priority(priority_opt, &priority);
        if (error) {
            ctx->error = error;
            goto cleanup;
        }
    }

    for (size_t i = 0; i < lr->n_nat; i++) {
        const struct nbrec_nat *nat = lr->nat[i];

        char *old_external_ip;
        char *old_logical_ip;
        bool should_return = false;
        old_external_ip = normalize_prefix_str(nat->external_ip);
        if (!old_external_ip) {
            continue;
        }
        old_logical_ip = normalize_prefix_str(nat->logical_ip);
        if (!old_logical_ip) {
            free(old_external_ip);
            continue;
        }

        if (!strcmp(nat_type, nat->type)
            && (num_l3dgw_ports <= 1
                || (nat->gateway_port && nat->gateway_port == dgw_port)
                || (!nat->gateway_port
                    && ip_in_lrp_networks(dgw_port, old_external_ip)))) {
            if (!strcmp(is_snat ? new_logical_ip : new_external_ip,
                        is_snat ? old_logical_ip : old_external_ip)) {
                if (!strcmp(is_snat ? new_external_ip : new_logical_ip,
                            is_snat ? old_external_ip : old_logical_ip)) {
                        if (may_exist) {
                            nbrec_nat_verify_logical_port(nat);
                            nbrec_nat_verify_external_mac(nat);
                            nbrec_nat_set_logical_port(nat, logical_port);
                            nbrec_nat_set_external_mac(nat, external_mac);
                            if (match) {
                                nbrec_nat_set_match(nat, match);
                                nbrec_nat_set_priority(nat, priority);
                            }
                            if (name) {
                                nbrec_nat_set_name(nat, name);
                            }
                            should_return = true;
                        } else {
                            ctl_error(ctx, "%s, %s: a NAT with this "
                                      "external_ip and logical_ip already "
                                      "exists", new_external_ip,
                                      new_logical_ip);
                            should_return = true;
                        }
                } else if (!match || !strcmp(nat->match, match)) {
                    if (match) {
                        ctl_error(ctx, "a NAT with this type (%s), %s (%s) "
                                   "and match \"%s\" already exists", nat_type,
                                  is_snat ? "logical_ip" : "external_ip",
                                  is_snat ? new_logical_ip : new_external_ip,
                                  match);
                    } else {
                        ctl_error(ctx, "a NAT with this type (%s), %s (%s) "
                                       "already exists", nat_type,
                                  is_snat ? "logical_ip" : "external_ip",
                                  is_snat ? new_logical_ip : new_external_ip);
                    }
                    should_return = true;
                }
            }
        }
        if (!strcmp(nat_type, "dnat_and_snat") ||
            !strcmp(nat->type, "dnat_and_snat")) {

            if (!strcmp(old_external_ip, new_external_ip)) {
                struct smap nat_options = SMAP_INITIALIZER(&nat_options);
                if (!strcmp(smap_get(&nat->options, "stateless"),
                            "true") || stateless) {
                    if (!may_exist) {
                        ctl_error(ctx, "%s, %s: External ip cannot be shared "
                                  "across stateless and stateful NATs",
                                  new_external_ip, new_logical_ip);
                    }
                    should_return = true;
                }
            }
        }
        free(old_external_ip);
        free(old_logical_ip);
        if (should_return) {
            goto cleanup;
        }
    }

    /* Create the NAT. */
    struct smap nat_options = SMAP_INITIALIZER(&nat_options);
    struct nbrec_nat *nat = nbrec_nat_insert(ctx->txn);
    nbrec_nat_set_type(nat, nat_type);
    nbrec_nat_set_external_ip(nat, external_ip);
    nbrec_nat_set_logical_ip(nat, new_logical_ip);
    if (logical_port && external_mac) {
        nbrec_nat_set_logical_port(nat, logical_port);
        nbrec_nat_set_external_mac(nat, external_mac);
    }

    if (port_range) {
        nbrec_nat_set_external_port_range(nat, port_range);
    }

    smap_add(&nat_options, "stateless", stateless ? "true":"false");
    if (add_route) {
        smap_add(&nat_options, "add_route", "true");
    }

    if (dgw_port_name) {
        nbrec_nat_update_gateway_port_addvalue(nat, dgw_port);
    }
    nbrec_nat_set_options(nat, &nat_options);

    if (match) {
        nbrec_nat_set_match(nat, match);
        nbrec_nat_set_priority(nat, priority);
    }

    if (name) {
        nbrec_nat_set_name(nat, name);
    }

    smap_destroy(&nat_options);

    /* Insert the NAT into the logical router. */
    nbrec_logical_router_update_nat_addvalue(lr, nat);

cleanup:
    free(new_logical_ip);
    free(new_external_ip);
}

static void
nbctl_pre_lr_nat_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_nat);

    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_gateway_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
}

static size_t
lr_nat_del_matching(const struct nbrec_logical_router *lr, const char *type,
                    const char *ip,
                    const struct nbrec_logical_router_port *dgw_port,
                    const char *match, const char *name, bool is_snat)
{
    size_t n_deleted = 0;

    for (size_t i = 0; i < lr->n_nat; i++) {
        struct nbrec_nat *nat = lr->nat[i];

        bool delete = true;

        if (type && strcmp(type, nat->type)) {
            delete = false;
        }

        if (dgw_port && nat->gateway_port != dgw_port) {
            delete = false;
        }

        if (match && strcmp(match, nat->match)) {
            delete = false;
        }

        if (name && strcmp(name, nat->name)) {
            delete = false;
        }

        if (ip) {
            char *old_ip = normalize_prefix_str(is_snat
                                                ? nat->logical_ip
                                                : nat->external_ip);
            if (!old_ip) {
                continue;
            }

            if (strcmp(ip, old_ip)) {
                delete = false;
            }

            free(old_ip);
        }

        if (delete) {
            nbrec_logical_router_update_nat_delvalue(lr, nat);
            n_deleted++;
        }
    }

    return n_deleted;
}

static void
nbctl_lr_nat_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    const char *match = shash_find_data(&ctx->options, "--match");
    const char *name = shash_find_data(&ctx->options, "--name");
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 2 && !match && !name) {
        /* If type, external_ip, logical_ip and match are not specified,
         * delete all NATs. */
        if (!lr->n_nat && must_exist) {
            ctl_error(ctx, "Logical router %s has no NATs", lr->name);
            return;
        }
        nbrec_logical_router_verify_nat(lr);
        nbrec_logical_router_set_nat(lr, NULL, 0);
        return;
    }

    const char *nat_type = ctx->argc > 2 ? ctx->argv[2] : NULL;
    bool is_snat = nat_type && !strcmp("snat", nat_type);
    if (nat_type && strcmp(nat_type, "dnat")
                 && strcmp(nat_type, "snat")
                 && strcmp(nat_type, "dnat_and_snat")) {
        ctl_error(ctx, "%s: type must be one of \"dnat\", \"snat\" and "
                  "\"dnat_and_snat\".", nat_type);
        return;
    }

    char *nat_ip = NULL;
    const struct nbrec_logical_router_port *dgw_port = NULL;
    if (ctx->argc > 3) {
        nat_ip = normalize_prefix_str(ctx->argv[3]);
        if (!nat_ip && ctx->argc == 4) {
            error = lrp_by_name_or_uuid(ctx, ctx->argv[3], true, &dgw_port);
            if (error) {
                ctx->error = error;
                return;
            }
        }
    }

    if (ctx->argc > 4) {
        if (!nat_ip) {
            ctl_error(ctx, "%s: Invalid IP address or CIDR", ctx->argv[3]);
            return;
        }
        error = lrp_by_name_or_uuid(ctx, ctx->argv[4], true, &dgw_port);
        if (error) {
            ctx->error = error;
            free(nat_ip);
            return;
        }
    }

    bool deleted = lr_nat_del_matching(lr, nat_type, nat_ip, dgw_port, match,
                                       name, is_snat);
    if (must_exist && !deleted) {
        struct ds ds = DS_EMPTY_INITIALIZER;
        ds_put_cstr(&ds, "no matching NAT with the ");
        if (nat_type) {
            ds_put_format(&ds, "type (%s), ", nat_type);
        }
        if (nat_ip) {
            ds_put_format(&ds, "%s (%s), ",
                          is_snat ? "logical_ip" : "external_ip", nat_ip);
        }
        if (dgw_port) {
            ds_put_format(&ds, "gateway_port (%s), ", dgw_port->name);
        }
        if (name) {
            ds_put_format(&ds, "name (%s), ", name);
        }
        if (match) {
            ds_put_format(&ds, "match (%s)", match);
        } else {
            ds_chomp(&ds, ' ');
            ds_chomp(&ds, ',');
        }

        ctx->error = xstrdup(ds_cstr_ro(&ds));
        ds_destroy(&ds);
    }

    free(nat_ip);
}

static void
nbctl_pre_lr_nat_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_nat);

    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_port_range);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_gateway_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
}

static void
nbctl_lr_nat_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

#define TYPE_FMT "%-17.13s"
#define GATEWAY_PORT_FMT "%-22.18s"
#define MATCH_FMT "%-22.18s"
#define EXTERNAL_IP_FMT "%-19.15s"
#define EXTERNAL_PORT_FMT "%-17.13s"
#define LOGICAL_IP_FMT "%-20.16s"
#define NAME_FMT "%-21.17s"
#define EXTERNAL_MAC_FMT "%-21.17s"
#define FINAL_FMT "%s"

    struct smap lr_nats = SMAP_INITIALIZER(&lr_nats);
    for (size_t i = 0; i < lr->n_nat; i++) {
        const struct nbrec_nat *nat = lr->nat[i];
        char *key = xasprintf(TYPE_FMT GATEWAY_PORT_FMT MATCH_FMT
                              EXTERNAL_IP_FMT,
                              nat->type,
                              nat->gateway_port
                              ? nat->gateway_port->name
                              : "",
                              nat->match,
                              nat->external_ip);
        if (nat->external_mac && nat->logical_port) {
            smap_add_format(&lr_nats, key,
                            EXTERNAL_PORT_FMT LOGICAL_IP_FMT NAME_FMT
                            EXTERNAL_MAC_FMT FINAL_FMT,
                            nat->external_port_range,
                            nat->logical_ip,
                            nat->name,
                            nat->external_mac,
                            nat->logical_port);
        } else if (*nat->name) {
            smap_add_format(&lr_nats, key, EXTERNAL_PORT_FMT LOGICAL_IP_FMT
                            FINAL_FMT,
                            nat->external_port_range,
                            nat->logical_ip,
                            nat->name);
        } else {
            smap_add_format(&lr_nats, key, EXTERNAL_PORT_FMT FINAL_FMT,
                            nat->external_port_range,
                            nat->logical_ip);
        }
        free(key);
    }

    const struct smap_node **nodes = smap_sort(&lr_nats);
    if (nodes) {
        ds_put_format(&ctx->output,
                TYPE_FMT GATEWAY_PORT_FMT MATCH_FMT EXTERNAL_IP_FMT
                EXTERNAL_PORT_FMT LOGICAL_IP_FMT NAME_FMT EXTERNAL_MAC_FMT
                FINAL_FMT "\n",
                "TYPE", "GATEWAY_PORT", "MATCH", "EXTERNAL_IP",
                "EXTERNAL_PORT", "LOGICAL_IP", "NAME", "EXTERNAL_MAC",
                "LOGICAL_PORT");
        for (size_t i = 0; i < smap_count(&lr_nats); i++) {
            const struct smap_node *node = nodes[i];
            ds_put_format(&ctx->output, "%-80.86s%s\n",
                          node->key, node->value);
        }
        free(nodes);
    }
    smap_destroy(&lr_nats);
}

static void
nbctl_pre_lr_nat_set_ext_ips(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_nat);

    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_logical_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_external_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_exempted_ext_ips);
    ovsdb_idl_add_column(ctx->idl, &nbrec_nat_col_allowed_ext_ips);

    ovsdb_idl_add_column(ctx->idl, &nbrec_address_set_col_name);
}

static void
nbctl_lr_nat_set_ext_ips(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    const struct nbrec_address_set *addr_set = NULL;
    bool is_exempted = shash_find(&ctx->options, "--is-exempted");
    bool nat_found = false;

    if (ctx->argc < 5) {
        ctl_error(ctx, "Incomplete input, Required arguments are: "
                  "ROUTER TYPE IP ADDRESS_SET");
        return;
    }

    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *nat_type = ctx->argv[2];
    if (strcmp(nat_type, "dnat") && strcmp(nat_type, "snat")
            && strcmp(nat_type, "dnat_and_snat")) {
        ctl_error(ctx, "%s: type must be one of \"dnat\", \"snat\" and "
                  "\"dnat_and_snat\".", nat_type);
        return;
    }

    error = address_set_by_name_or_uuid(ctx, ctx->argv[4], true, &addr_set);
    if (error) {
        ctx->error = error;
        return;
    }

    char *nat_ip = normalize_prefix_str(ctx->argv[3]);
    if (!nat_ip) {
        ctl_error(ctx, "%s: Invalid IP address or CIDR", ctx->argv[3]);
        return;
    }

    int is_snat = !strcmp("snat", nat_type);

    /* Update the matching NAT. */
    for (size_t i = 0; i < lr->n_nat; i++) {
        struct nbrec_nat *nat = lr->nat[i];
        char *old_ip = normalize_prefix_str(is_snat
                                            ? nat->logical_ip
                                            : nat->external_ip);

        if (!old_ip) {
            continue;
        }

        if (!strcmp(nat_type, nat->type) && !strcmp(nat_ip, old_ip)) {
            nat_found = true;
            nbrec_logical_router_verify_nat(lr);
            if (is_exempted) {
                nbrec_nat_set_exempted_ext_ips(nat, addr_set);
            } else {
                nbrec_nat_set_allowed_ext_ips(nat, addr_set);
            }
            free(nat_ip);
            free(old_ip);
            return;
        }
        free(old_ip);
    }

    if (!nat_found) {
        ctl_error(ctx, "%s: Could not locate nat rule for: %s.",
                  nat_type, nat_ip);
    }

    free(nat_ip);
}


static char * OVS_WARN_UNUSED_RESULT
lrp_by_name_or_uuid(struct ctl_context *ctx, const char *id, bool must_exist,
                    const struct nbrec_logical_router_port **lrp_p)
{
    const struct nbrec_logical_router_port *lrp = NULL;
    *lrp_p = NULL;

    struct uuid lrp_uuid;
    bool is_uuid = uuid_from_string(&lrp_uuid, id);
    if (is_uuid) {
        lrp = nbrec_logical_router_port_get_for_uuid(ctx->idl, &lrp_uuid);
    }

    if (!lrp) {
        NBREC_LOGICAL_ROUTER_PORT_FOR_EACH(lrp, ctx->idl) {
            if (!strcmp(lrp->name, id)) {
                break;
            }
        }
    }

    if (!lrp && must_exist) {
        return xasprintf("%s: port %s not found",
                         id, is_uuid ? "UUID" : "name");
    }

    *lrp_p = lrp;
    return NULL;
}

/* Returns the logical router that contains 'lrp'. */
static char * OVS_WARN_UNUSED_RESULT
lrp_to_lr(struct ctl_context *ctx,
          const struct nbrec_logical_router_port *lrp,
          const struct nbrec_logical_router **lr_p)
{
    struct nbctl_context *nbctx = nbctl_context_get(ctx);
    const struct nbrec_logical_router *lr;
    *lr_p = NULL;

    lr = shash_find_data(&nbctx->lrp_to_lr_map, lrp->name);
    if (lr) {
        *lr_p = lr;
        return NULL;
    }

    /* Can't happen because of the database schema */
    return xasprintf("port %s is not part of any logical router",
                     lrp->name);
}

static const char *
lr_get_name(const struct nbrec_logical_router *lr, char uuid_s[UUID_LEN + 1],
            size_t uuid_s_size)
{
    if (lr->name[0]) {
        return lr->name;
    }
    snprintf(uuid_s, uuid_s_size, UUID_FMT, UUID_ARGS(&lr->header_.uuid));
    return uuid_s;
}

static char * OVS_WARN_UNUSED_RESULT
gc_by_chassis_name_or_uuid(struct ctl_context *ctx,
                           const char *id, bool must_exist,
                           const struct nbrec_gateway_chassis **gc_p,
                           const struct nbrec_logical_router_port *lrp)
{
    const struct nbrec_gateway_chassis *gc = NULL;
    *gc_p = NULL;

    for (size_t i = 0; i < lrp->n_gateway_chassis; i++) {
        if (!strcmp(lrp->gateway_chassis[i]->chassis_name, id)) {
            *gc_p = lrp->gateway_chassis[i];
            return NULL;
        }
    }

    struct uuid gc_uuid;
    bool is_uuid = uuid_from_string(&gc_uuid, id);
    if (is_uuid) {
        gc = nbrec_gateway_chassis_get_for_uuid(ctx->idl, &gc_uuid);
    }

    if (!gc && must_exist) {
        return xasprintf("%s: gateway chassis %s not found", id,
                         is_uuid ? "UUID" : "name");
    }

    *gc_p = gc;
    return NULL;
}

static void
nbctl_pre_lrp_set_gateway_chassis(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_port_col_gateway_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_chassis_name);
}

static void
nbctl_lrp_set_gateway_chassis(struct ctl_context *ctx)
{
    char *gc_name;
    int64_t priority = 0;
    const char *lrp_name = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp = NULL;
    char *error = lrp_by_name_or_uuid(ctx, lrp_name, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lrp) {
        ctl_error(ctx, "router port %s is required", lrp_name);
        return;
    }

    const char *chassis_name = ctx->argv[2];
    if (ctx->argc == 4) {
        error = parse_priority(ctx->argv[3], &priority);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    gc_name = xasprintf("%s-%s", lrp_name, chassis_name);
    const struct nbrec_gateway_chassis *gc;
    error = gc_by_chassis_name_or_uuid(ctx, chassis_name, false, &gc, lrp);
    if (error) {
        ctx->error = error;
        free(gc_name);
        return;
    }

    if (!gc) {
        /* Create the logical gateway chassis. */
        gc = nbrec_gateway_chassis_insert(ctx->txn);
        nbrec_gateway_chassis_set_name(gc, gc_name);
        nbrec_gateway_chassis_set_chassis_name(gc, chassis_name);
    }

    nbrec_gateway_chassis_set_priority(gc, priority);

    /* Insert the logical gateway chassis into the logical router port. */
    nbrec_logical_router_port_update_gateway_chassis_addvalue(lrp, gc);
    free(gc_name);
}

static void
nbctl_pre_lrp_del_gateway_chassis(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_port_col_gateway_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_chassis_name);
}

static void
nbctl_pre_lrp_options(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_options);
}

static void
nbctl_lrp_set_options(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp = NULL;
    size_t i;
    struct smap options = SMAP_INITIALIZER(&options);

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    for (i = 2; i < ctx->argc; i++) {
        char *key, *value;
        value = xstrdup(ctx->argv[i]);
        key = strsep(&value, "=");
        if (value) {
            smap_add(&options, key, value);
        }
        free(key);
    }

    nbrec_logical_router_port_set_options(lrp, &options);

    smap_destroy(&options);
}

/* Removes logical router port 'lrp->gateway_chassis[idx]'. */
static void
remove_gc(const struct nbrec_logical_router_port *lrp, size_t idx)
{
    const struct nbrec_gateway_chassis *gc = lrp->gateway_chassis[idx];

    if (lrp->n_gateway_chassis == 1) {
        nbrec_logical_router_port_set_gateway_chassis(lrp, NULL, 0);
    } else {
        /* First remove 'gc' from the array of gateway_chassis.  This is what
         * will actually cause the gateway chassis to be deleted when the
         * transaction is sent to the database server (due to garbage
         * collection). */
        nbrec_logical_router_port_update_gateway_chassis_delvalue(lrp, gc);
    }

    /* Delete 'gc' from the IDL.  This won't have a real effect on
     * the database server (the IDL will suppress it in fact) but it
     * means that it won't show up when we iterate with
     * NBREC_GATEWAY_CHASSIS_FOR_EACH later. */
    nbrec_gateway_chassis_delete(gc);
}

static void
nbctl_lrp_del_gateway_chassis(struct ctl_context *ctx)
{
    const struct nbrec_logical_router_port *lrp = NULL;
    char *error = lrp_by_name_or_uuid(ctx, ctx->argv[1], true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lrp) {
        return;
    }
    /* Find the lrp that contains 'gc', then delete it. */
    const char *chassis_name = ctx->argv[2];
    for (size_t i = 0; i < lrp->n_gateway_chassis; i++) {
        if (!strncmp(lrp->gateway_chassis[i]->chassis_name,
                    chassis_name,
                    strlen(lrp->gateway_chassis[i]->chassis_name))) {
            remove_gc(lrp, i);
            return;
        }
    }

    /* Can't happen because of the database schema. */
    ctl_error(ctx, "chassis %s is not added to logical port %s",
              chassis_name, ctx->argv[1]);
}

static void
nbctl_pre_lrp_get_gateway_chassis(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_port_col_gateway_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_gateway_chassis_col_priority);
}

/* Print a list of gateway chassis. */
static void
nbctl_lrp_get_gateway_chassis(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp = NULL;
    const struct nbrec_gateway_chassis **gcs;
    size_t i;

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    gcs = get_ordered_gw_chassis_prio_list(lrp);

    for (i = 0; i < lrp->n_gateway_chassis; i++) {
        const struct nbrec_gateway_chassis *gc = gcs[i];
        ds_put_format(&ctx->output, "%s %5"PRId64"\n",
                      gc->name, gc->priority);
    }

    free(gcs);
}

static void
nbctl_pre_lrp_add(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_networks);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_mac);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_peer);
}

static void
nbctl_lrp_add(struct ctl_context *ctx)
{
    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    struct nbctl_context *nbctx = nbctl_context_get(ctx);

    const struct nbrec_logical_router *lr = NULL;
    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *lrp_name = ctx->argv[2];
    const char *mac = ctx->argv[3];
    const char **networks = (const char **) &ctx->argv[4];

    int n_networks = ctx->argc - 4;
    for (int i = 4; i < ctx->argc; i++) {
        if (strchr(ctx->argv[i], '=')) {
            n_networks = i - 4;
            break;
        }
    }
    char **settings = (char **) &ctx->argv[n_networks + 4];
    int n_settings = ctx->argc - 4 - n_networks;

    struct eth_addr ea;
    if (!eth_addr_from_string(mac, &ea)) {
        ctl_error(ctx, "%s: invalid mac address %s", lrp_name, mac);
        return;
    }

    const struct nbrec_logical_router_port *lrp;
    error = lrp_by_name_or_uuid(ctx, lrp_name, false, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (lrp) {
        if (!may_exist) {
            ctl_error(ctx, "%s: a port with this name already exists",
                      lrp_name);
            return;
        }

        const struct nbrec_logical_router *bound_lr;
        error = lrp_to_lr(ctx, lrp, &bound_lr);
        if (error) {
            ctx->error = error;
            return;
        }
        if (bound_lr != lr) {
            char uuid_s[UUID_LEN + 1];
            ctl_error(ctx, "%s: port already exists but in router %s",
                      lrp_name, lr_get_name(bound_lr, uuid_s, sizeof uuid_s));
            return;
        }

        struct eth_addr lrp_ea;
        eth_addr_from_string(lrp->mac, &lrp_ea);
        if (!eth_addr_equals(ea, lrp_ea)) {
            ctl_error(ctx, "%s: port already exists with mac %s", lrp_name,
                      lrp->mac);
            return;
        }

        struct sset *new_networks = lrp_network_sset(networks, n_networks);
        if (!new_networks) {
            ctl_error(ctx, "%s: Invalid networks configured", lrp_name);
            return;
        }
        struct sset *orig_networks = lrp_network_sset(
            (const char **)lrp->networks, lrp->n_networks);
        if (!orig_networks) {
            ctl_error(ctx, "%s: Existing port has invalid networks configured",
                      lrp_name);
            sset_destroy(new_networks);
            free(new_networks);
            return;
        }

        bool same_networks = sset_equals(orig_networks, new_networks);
        sset_destroy(orig_networks);
        free(orig_networks);
        sset_destroy(new_networks);
        free(new_networks);
        if (!same_networks) {
            ctl_error(ctx, "%s: port already exists with different network",
                      lrp_name);
            return;
        }

        /* Special-case coherance-check of peer ports. */
        const char *peer = NULL;
        for (int i = 0; i < n_settings; i++) {
            if (!strncmp(settings[i], "peer=", 5)) {
                peer = settings[i] + 5;
                break;
            }
        }

        if ((!peer != !lrp->peer) ||
                (lrp->peer && strcmp(peer, lrp->peer))) {
            ctl_error(ctx, "%s: port already exists with mismatching peer",
                      lrp_name);
            return;
        }

        return;
    }

    for (int i = 0; i < n_networks; i++) {
        ovs_be32 ipv4;
        unsigned int plen;
        error = ip_parse_cidr(networks[i], &ipv4, &plen);
        if (error) {
            free(error);
            struct in6_addr ipv6;
            error = ipv6_parse_cidr(networks[i], &ipv6, &plen);
            if (error) {
                free(error);
                ctl_error(ctx, "%s: invalid network address: %s", lrp_name,
                          networks[i]);
                return;
            }
        }
    }

    /* Create the logical port. */
    lrp = nbrec_logical_router_port_insert(ctx->txn);
    nbrec_logical_router_port_set_name(lrp, lrp_name);
    nbrec_logical_router_port_set_mac(lrp, mac);
    nbrec_logical_router_port_set_networks(lrp, networks, n_networks);

    for (int i = 0; i < n_settings; i++) {
        error = ctl_set_column("Logical_Router_Port", &lrp->header_,
                               settings[i], ctx->symtab);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    /* Insert the logical port into the logical router. */
    nbrec_logical_router_update_ports_addvalue(lr, lrp);

    /* Updating runtime cache. */
    shash_add(&nbctx->lrp_to_lr_map, lrp->name, lr);
}

/* Removes logical router port 'lrp' from logical router 'lr'. */
static void
remove_lrp(struct ctl_context *ctx,
           const struct nbrec_logical_router *lr,
           const struct nbrec_logical_router_port *lrp)
{
    struct nbctl_context *nbctx = nbctl_context_get(ctx);

    /* Updating runtime cache. */
    shash_find_and_delete(&nbctx->lrp_to_lr_map, lrp->name);

    /* First remove 'lrp' from the array of ports.  This is what will
     * actually cause the logical port to be deleted when the transaction is
     * sent to the database server (due to garbage collection). */
    nbrec_logical_router_update_ports_delvalue(lr, lrp);

    /* Delete 'lrp' from the IDL.  This won't have a real effect on
     * the database server (the IDL will suppress it in fact) but it
     * means that it won't show up when we iterate with
     * NBREC_LOGICAL_ROUTER_PORT_FOR_EACH later. */
    nbrec_logical_router_port_delete(lrp);
}

static void
nbctl_pre_lrp_del(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);
}

static void
nbctl_lrp_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    const struct nbrec_logical_router_port *lrp = NULL;

    char *error = lrp_by_name_or_uuid(ctx, ctx->argv[1], must_exist, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lrp) {
        return;
    }

    /* Find the router that contains 'lrp', then delete it. */
    const struct nbrec_logical_router *lr;

    error = lrp_to_lr(ctx, lrp, &lr);
    if (error) {
        ctx->error = error;
        return;
    }
    remove_lrp(ctx, lr, lrp);
}

static void
nbctl_pre_lrp_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_ports);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
}

/* Print a list of logical router ports. */
static void
nbctl_lrp_list(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router *lr;
    struct smap lrps;
    size_t i;

    char *error = lr_by_name_or_uuid(ctx, id, true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    smap_init(&lrps);
    for (i = 0; i < lr->n_ports; i++) {
        const struct nbrec_logical_router_port *lrp = lr->ports[i];
        smap_add_format(&lrps, lrp->name, UUID_FMT " (%s)",
                        UUID_ARGS(&lrp->header_.uuid), lrp->name);
    }
    const struct smap_node **nodes = smap_sort(&lrps);
    for (i = 0; i < smap_count(&lrps); i++) {
        const struct smap_node *node = nodes[i];
        ds_put_format(&ctx->output, "%s\n", node->value);
    }
    smap_destroy(&lrps);
    free(nodes);
}

static void
nbctl_pre_lrp_enabled(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_enabled);
}

/* Set the logical router port admin-enabled state. */
static void
nbctl_lrp_set_enabled(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const char *state = ctx->argv[2];
    const struct nbrec_logical_router_port *lrp = NULL;

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lrp) {
        return;
    }

    bool enabled;
    error = parse_enabled(state, &enabled);
    if (error) {
        ctx->error = error;
        return;
    }
    nbrec_logical_router_port_set_enabled(lrp, &enabled, 1);
}

/* Print admin-enabled state for logical router port. */
static void
nbctl_lrp_get_enabled(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp = NULL;

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }
    if (!lrp) {
        return;
    }

    ds_put_format(&ctx->output, "%s\n",
                  !lrp->enabled ||
                  *lrp->enabled ? "enabled" : "disabled");
}

static void
nbctl_pre_lrp_redirect_type(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_options);
}

/* Set the logical router port redirect type. */
static void
nbctl_lrp_set_redirect_type(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const char *type = ctx->argv[2];
    const struct nbrec_logical_router_port *lrp = NULL;
    struct smap lrp_options;

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }

    if (strcasecmp(type, "bridged") && strcasecmp(type, "overlay")) {
        error = xasprintf("Invalid redirect type: %s", type);
        ctx->error = error;
        return;
    }

    smap_init(&lrp_options);
    smap_clone(&lrp_options, &lrp->options);

    if (smap_get(&lrp_options, "redirect-type")) {
        smap_replace(&lrp_options, "redirect-type", type);
    } else {
        smap_add(&lrp_options, "redirect-type", type);
    }

    nbrec_logical_router_port_set_options(lrp, &lrp_options);

    smap_destroy(&lrp_options);
}

static void
nbctl_lrp_get_redirect_type(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp = NULL;

    char *error = lrp_by_name_or_uuid(ctx, id, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *redirect_type = smap_get(&lrp->options, "redirect-type");
    ds_put_format(&ctx->output, "%s\n",
                  !redirect_type ? "overlay": redirect_type);
}

static const struct nbrec_static_mac_binding *
static_mac_binding_by_port_ip(struct ctl_context *ctx,
                              const char *logical_port, const char *ip)
{
    const struct nbrec_static_mac_binding *nb_smb = NULL;

    NBREC_STATIC_MAC_BINDING_FOR_EACH (nb_smb, ctx->idl) {
        if (!strcmp(nb_smb->logical_port, logical_port) &&
            !strcmp(nb_smb->ip, ip)) {
            break;
        }
    }

    return nb_smb;
}

static void
nbctl_pre_static_mac_binding(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_static_mac_binding_col_logical_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_static_mac_binding_col_ip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_static_mac_binding_col_mac);
}

static void
nbctl_static_mac_binding_add(struct ctl_context *ctx)
{
    const char *logical_port = ctx->argv[1];
    const char *ip = ctx->argv[2];
    const char *mac = ctx->argv[3];
    char *new_ip = NULL;

    const struct nbrec_logical_router_port *lrp;
    char *error = lrp_by_name_or_uuid(ctx, logical_port, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }

    new_ip = normalize_addr_str(ip);
    if (!new_ip) {
        ctl_error(ctx, "%s: Not a valid IPv4 or IPv6 address.", ip);
        return;
    }

    struct eth_addr ea;
    if (!eth_addr_from_string(mac, &ea)) {
        ctl_error(ctx, "invalid mac address %s.", mac);
        goto cleanup;
    }

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    const struct nbrec_static_mac_binding *nb_smb =
        static_mac_binding_by_port_ip(ctx, logical_port, ip);
    if (nb_smb) {
        if (may_exist) {
            if (strcmp(nb_smb->mac, mac)) {
                nbrec_static_mac_binding_verify_mac(nb_smb);
                nbrec_static_mac_binding_set_mac(nb_smb, mac);
            }
        } else {
            ctl_error(ctx, "%s, %s: a Static_MAC_Binding with this "
                      "logical_port and ip already exists",
                      logical_port, new_ip);
        }
        goto cleanup;
    }

    /* Create Static_MAC_Binding entry */
    nb_smb = nbrec_static_mac_binding_insert(ctx->txn);
    nbrec_static_mac_binding_set_logical_port(nb_smb, logical_port);
    nbrec_static_mac_binding_set_ip(nb_smb, new_ip);
    nbrec_static_mac_binding_set_mac(nb_smb, mac);

cleanup:
    free(new_ip);
}

static void
nbctl_static_mac_binding_del(struct ctl_context *ctx)
{
    bool must_exist = !shash_find(&ctx->options, "--if-exists");
    const char *logical_port = ctx->argv[1];
    const struct nbrec_logical_router_port *lrp;
    char *error = lrp_by_name_or_uuid(ctx, logical_port, true, &lrp);
    if (error) {
        ctx->error = error;
        return;
    }

    char *ip = normalize_addr_str(ctx->argv[2]);
    if (!ip) {
        ctl_error(ctx, "%s: Not a valid IPv4 or IPv6 address.", ctx->argv[2]);
        return;
    }

    const struct nbrec_static_mac_binding *nb_smb =
        static_mac_binding_by_port_ip(ctx, logical_port, ip);

    if (nb_smb) {
        /* Remove the matching Static_MAC_Binding. */
        nbrec_static_mac_binding_delete(nb_smb);
        goto cleanup;
    }

    if (must_exist) {
        ctl_error(ctx, "no matching Static_MAC_Binding with port %s and ip %s",
                  logical_port, ip);
    }

cleanup:
    free(ip);
}

static void
nbctl_static_mac_binding_list(struct ctl_context *ctx)
{
    struct smap lr_mac_bindings = SMAP_INITIALIZER(&lr_mac_bindings);
    const struct nbrec_static_mac_binding *nb_smb = NULL;
    NBREC_STATIC_MAC_BINDING_FOR_EACH (nb_smb, ctx->idl) {
        char *key = xasprintf("%-25s%-25s", nb_smb->logical_port, nb_smb->ip);
        smap_add_format(&lr_mac_bindings, key, "%s", nb_smb->mac);
        free(key);
    }

    const struct smap_node **nodes = smap_sort(&lr_mac_bindings);
    if (nodes) {
        ds_put_format(&ctx->output, "%-25s%-25s%s\n",
                      "LOGICAL_PORT", "IP", "MAC");
        for (size_t i = 0; i < smap_count(&lr_mac_bindings); i++) {
            const struct smap_node *node = nodes[i];
            ds_put_format(&ctx->output, "%-25s%s\n", node->key, node->value);
        }
    }
    smap_destroy(&lr_mac_bindings);
    free(nodes);
}

static const struct nbrec_forwarding_group *
fwd_group_by_name_or_uuid(struct ctl_context *ctx, const char *id)
{
    const struct nbrec_forwarding_group *fwd_group = NULL;
    struct uuid fwd_uuid;

    bool is_uuid = uuid_from_string(&fwd_uuid, id);
    if (is_uuid) {
        fwd_group = nbrec_forwarding_group_get_for_uuid(ctx->idl, &fwd_uuid);
    }

    if (!fwd_group) {
        NBREC_FORWARDING_GROUP_FOR_EACH (fwd_group, ctx->idl) {
            if (!strcmp(fwd_group->name, id)) {
                break;
            }
        }
    }

    return fwd_group;
}

static const struct nbrec_logical_switch *
fwd_group_to_logical_switch(struct ctl_context *ctx,
                            const struct nbrec_forwarding_group *fwd_group)
{
    if (!fwd_group) {
        return NULL;
    }

    const struct nbrec_logical_switch_port *lsp;
    char *error = lsp_by_name_or_uuid(ctx, fwd_group->child_port[0],
                                      false, &lsp);
    if (error) {
        ctx->error = error;
        return NULL;
    }
    if (!lsp) {
        return NULL;
    }

    const struct nbrec_logical_switch *ls;
    error = lsp_to_ls(ctx, lsp, &ls);
    if (error) {
        ctx->error = error;
        return NULL;
    }

    if (!ls) {
        return NULL;
    }

    return ls;
}

static void
nbctl_pre_fwd_group_add(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_col_forwarding_groups);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
nbctl_fwd_group_add(struct ctl_context *ctx)
{
    if (ctx->argc <= 5) {
        ctl_error(ctx, "Usage : ovn-nbctl fwd-group-add group switch vip vmac "
                  "child_ports...");
        return;
    }

    /* Check if the forwarding group already exists */
    const char *fwd_group_name = ctx->argv[1];
    if (fwd_group_by_name_or_uuid(ctx, fwd_group_name)) {
        ctl_error(ctx, "%s: a forwarding group by this name already exists",
                  fwd_group_name);
        return;
    }

    /* Check if the logical switch exists */
    const char *ls_name = ctx->argv[2];
    const struct nbrec_logical_switch *ls = NULL;
    char *error = ls_by_name_or_uuid(ctx, ls_name, true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    /* Virtual IP for the group */
    ovs_be32 ipv4 = 0;
    const char *fwd_group_vip = ctx->argv[3];
    if (!ip_parse(fwd_group_vip, &ipv4)) {
        ctl_error(ctx, "invalid ip address %s", fwd_group_vip);
        return;
    }

    /* Virtual MAC for the group */
    const char *fwd_group_vmac = ctx->argv[4];
    struct eth_addr ea;
    if (!eth_addr_from_string(fwd_group_vmac, &ea)) {
        ctl_error(ctx, "invalid mac address %s", fwd_group_vmac);
        return;
    }

    /* Create the forwarding group */
    struct nbrec_forwarding_group *fwd_group = NULL;
    fwd_group = nbrec_forwarding_group_insert(ctx->txn);
    nbrec_forwarding_group_set_name(fwd_group, fwd_group_name);
    nbrec_forwarding_group_set_vip(fwd_group, fwd_group_vip);
    nbrec_forwarding_group_set_vmac(fwd_group, fwd_group_vmac);

    int n_child_port = ctx->argc - 5;
    const char **child_port = (const char **)&ctx->argv[5];

    /* Verify that child ports belong to the logical switch specified */
    for (int i = 5; i < ctx->argc; ++i) {
        const struct nbrec_logical_switch_port *lsp;
        const char *lsp_name = ctx->argv[i];
        error = lsp_by_name_or_uuid(ctx, lsp_name, false, &lsp);
        if (error) {
            ctx->error = error;
            return;
        }
        if (lsp) {
            error = lsp_to_ls(ctx, lsp, &ls);
            if (error) {
                ctx->error = error;
                return;
            }
            if (strcmp(ls->name, ls_name)) {
                ctl_error(ctx, "%s: port already exists but in logical "
                          "switch %s", lsp_name, ls->name);
                return;
            }
        } else {
            ctl_error(ctx, "%s: logical switch port does not exist", lsp_name);
            return;
        }
    }
    nbrec_forwarding_group_set_child_port(fwd_group, child_port, n_child_port);

    /* Liveness option */
    bool liveness = shash_find(&ctx->options, "--liveness") != NULL;
    if (liveness) {
      nbrec_forwarding_group_set_liveness(fwd_group, true);
    }

    nbrec_logical_switch_update_forwarding_groups_addvalue(ls, fwd_group);
}

static void
nbctl_pre_fwd_group_del(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_child_port);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_switch_col_forwarding_groups);
}

static void
nbctl_fwd_group_del(struct ctl_context *ctx)
{
    const char *id = ctx->argv[1];
    const struct nbrec_forwarding_group *fwd_group = NULL;

    fwd_group = fwd_group_by_name_or_uuid(ctx, id);
    if (!fwd_group) {
        return;
    }

    const struct nbrec_logical_switch *ls = NULL;
    ls = fwd_group_to_logical_switch(ctx, fwd_group);
    if (!ls) {
      return;
    }

    for (int i = 0; i < ls->n_forwarding_groups; ++i) {
        if (!strcmp(ls->forwarding_groups[i]->name, fwd_group->name)) {
            nbrec_logical_switch_update_forwarding_groups_delvalue(
                ls, ls->forwarding_groups[i]);
            nbrec_forwarding_group_delete(fwd_group);
            return;
        }
    }
}

static void
nbctl_pre_fwd_group_list(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_child_port);
    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_vip);
    ovsdb_idl_add_column(ctx->idl, &nbrec_forwarding_group_col_vmac);
}

static void
fwd_group_list_all(struct ctl_context *ctx, const char *ls_name)
{
    const struct nbrec_logical_switch *ls;
    struct ds *s = &ctx->output;
    const struct nbrec_forwarding_group *fwd_group = NULL;

    if (ls_name) {
        char *error = ls_by_name_or_uuid(ctx, ls_name, true, &ls);
        if (error) {
            ctx->error = error;
            return;
        }
        if (!ls) {
            ctl_error(
                ctx, "%s: a logical switch with this name does not exist",
                ls_name);
            return;
        }
    }

    ds_put_format(s, "%-16.16s%-14.16s%-16.7s%-22.21s%s\n",
                  "FWD_GROUP", "LS", "VIP", "VMAC", "CHILD_PORTS");

    NBREC_FORWARDING_GROUP_FOR_EACH (fwd_group, ctx->idl) {
        ls = fwd_group_to_logical_switch(ctx, fwd_group);
        if (!ls) {
            continue;
        }

        if (ls_name && (strcmp(ls->name, ls_name))) {
            continue;
        }

        ds_put_format(s, "%-16.16s%-14.18s%-15.16s%-9.18s     ",
                      fwd_group->name, ls->name,
                      fwd_group->vip, fwd_group->vmac);
        for (int i = 0; i < fwd_group->n_child_port; ++i) {
            ds_put_format(s, " %s", fwd_group->child_port[i]);
        }
        ds_put_char(s, '\n');
    }
}

static void
nbctl_fwd_group_list(struct ctl_context *ctx)
{
    if (ctx->argc == 1) {
        fwd_group_list_all(ctx, NULL);
    } else if (ctx->argc == 2) {
        fwd_group_list_all(ctx, ctx->argv[1]);
    }
}


static int
route_cmp_details(const struct nbrec_logical_router_static_route *r1,
                  const struct nbrec_logical_router_static_route *r2)
{
    int ret = strcmp(r1->nexthop, r2->nexthop);
    if (ret) {
        return ret;
    }
    if (r1->output_port && r2->output_port) {
        ret = strcmp(r1->output_port, r2->output_port);
        if (ret) {
            return ret;
        }
        return 0;
    }
    if (!r1->output_port && !r2->output_port) {
        return 0;
    }
    return r1->output_port ? 1 : -1;
}

struct ipv4_route {
    int priority;
    ovs_be32 addr;
    const struct nbrec_logical_router_static_route *route;
};

static int
__ipv4_route_cmp(const struct ipv4_route *r1, const struct ipv4_route *r2)
{
    int rtb_cmp = strcmp(r1->route->route_table,
                         r2->route->route_table);
    if (rtb_cmp) {
        return rtb_cmp;
    }
    if (r1->priority != r2->priority) {
        return r1->priority > r2->priority ? -1 : 1;
    }
    if (r1->addr != r2->addr) {
        return ntohl(r1->addr) < ntohl(r2->addr) ? -1 : 1;
    }
    return 0;
}

static int
ipv4_route_cmp(const void *route1_, const void *route2_)
{
    const struct ipv4_route *route1p = route1_;
    const struct ipv4_route *route2p = route2_;

    int ret = __ipv4_route_cmp(route1p, route2p);
    if (ret) {
        return ret;
    }
    return route_cmp_details(route1p->route, route2p->route);
}

struct ipv6_route {
    int priority;
    struct in6_addr addr;
    const struct nbrec_logical_router_static_route *route;
};

static int
__ipv6_route_cmp(const struct ipv6_route *r1, const struct ipv6_route *r2)
{
    int rtb_cmp = strcmp(r1->route->route_table,
                         r2->route->route_table);
    if (rtb_cmp) {
        return rtb_cmp;
    }
    if (r1->priority != r2->priority) {
        return r1->priority > r2->priority ? -1 : 1;
    }
    return memcmp(&r1->addr, &r2->addr, sizeof(r1->addr));
}

static int
ipv6_route_cmp(const void *route1_, const void *route2_)
{
    const struct ipv6_route *route1p = route1_;
    const struct ipv6_route *route2p = route2_;

    int ret = __ipv6_route_cmp(route1p, route2p);
    if (ret) {
        return ret;
    }
    return route_cmp_details(route1p->route, route2p->route);
}

static void
print_route(const struct nbrec_logical_router_static_route *route,
            struct ds *s, bool ecmp)
{

    char *prefix = normalize_prefix_str(route->ip_prefix);
    char *next_hop = NULL;

    if (!strcmp(route->nexthop, "discard")) {
        next_hop = xasprintf("discard");
    } else if (route->nexthop[0]) {
        next_hop = normalize_prefix_str(route->nexthop);
    }
    ds_put_format(s, "%25s %25s", prefix ? prefix : "",
                  next_hop ? next_hop : "");
    free(prefix);
    free(next_hop);

    if (route->policy) {
        ds_put_format(s, " %s", route->policy);
    } else {
        ds_put_format(s, " %s", "dst-ip");
    }

    if (route->output_port) {
        ds_put_format(s, " %s", route->output_port);
    }

    if (smap_get(&route->external_ids, "ic-learned-route")) {
        const char *origin = smap_get(&route->options, "origin");
        if (origin) {
            ds_put_format(s, " (learned, %s)", origin);
        } else {
            ds_put_cstr(s, " (learned)");
        }
    }

    if (ecmp) {
        ds_put_cstr(s, " ecmp");
    }

    if (smap_get_bool(&route->options, "ecmp_symmetric_reply", false)) {
        ds_put_cstr(s, " ecmp-symmetric-reply");
    }

    if (smap_get_bool(&route->options, ROUTE_OVERRIDE_CONNECTED, false)) {
        ds_put_cstr(s, " override-connected");
    }

    if (route->bfd) {
        ds_put_cstr(s, " bfd");
    }

    ds_put_char(s, '\n');
}

static void
nbctl_pre_lr_route_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_static_routes);

    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_policy);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_ip_prefix);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_nexthop);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_output_port);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_external_ids);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_options);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_bfd);
    ovsdb_idl_add_column(ctx->idl,
                         &nbrec_logical_router_static_route_col_route_table);
}

static void
nbctl_lr_route_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr;
    struct ipv4_route *ipv4_routes;
    struct ipv6_route *ipv6_routes;
    size_t n_ipv4_routes = 0;
    size_t n_ipv6_routes = 0;

    char *error = lr_by_name_or_uuid(ctx, ctx->argv[1], true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    char *route_table = shash_find_data(&ctx->options, "--route-table");

    ipv4_routes = xmalloc(sizeof *ipv4_routes * lr->n_static_routes);
    ipv6_routes = xmalloc(sizeof *ipv6_routes * lr->n_static_routes);

    for (int i = 0; i < lr->n_static_routes; i++) {
        const struct nbrec_logical_router_static_route *route
            = lr->static_routes[i];
        if (route_table && strcmp(route->route_table, route_table)) {
            continue;
        }
        unsigned int plen;
        ovs_be32 ipv4;
        const char *policy = route->policy ? route->policy : "dst-ip";
        error = ip_parse_cidr(route->ip_prefix, &ipv4, &plen);
        if (!error) {
            ipv4_routes[n_ipv4_routes].priority = !strcmp(policy, "dst-ip")
                                                    ? (2 * plen) + 1
                                                    : 2 * plen;
            ipv4_routes[n_ipv4_routes].addr = ipv4;
            ipv4_routes[n_ipv4_routes].route = route;
            n_ipv4_routes++;
        } else {
            free(error);

            struct in6_addr ipv6;
            error = ipv6_parse_cidr(route->ip_prefix, &ipv6, &plen);
            if (!error) {
                ipv6_routes[n_ipv6_routes].priority = !strcmp(policy, "dst-ip")
                                                        ? (2 * plen) + 1
                                                        : 2 * plen;
                ipv6_routes[n_ipv6_routes].addr = ipv6;
                ipv6_routes[n_ipv6_routes].route = route;
                n_ipv6_routes++;
            } else {
                /* Invalid prefix. */
                VLOG_WARN("router "UUID_FMT" (%s) has invalid prefix: %s",
                          UUID_ARGS(&lr->header_.uuid), lr->name,
                          route->ip_prefix);
                free(error);
                continue;
            }
        }
    }

    qsort(ipv4_routes, n_ipv4_routes, sizeof *ipv4_routes, ipv4_route_cmp);
    qsort(ipv6_routes, n_ipv6_routes, sizeof *ipv6_routes, ipv6_route_cmp);

    if (n_ipv4_routes) {
        ds_put_cstr(&ctx->output, "IPv4 Routes\n");
    }
    const struct nbrec_logical_router_static_route *route;
    for (int i = 0; i < n_ipv4_routes; i++) {
        bool ecmp = false;
        if (i < n_ipv4_routes - 1 &&
            !__ipv4_route_cmp(&ipv4_routes[i], &ipv4_routes[i + 1])) {
            ecmp = true;
        } else if (i > 0 &&
                   !__ipv4_route_cmp(&ipv4_routes[i],
                                     &ipv4_routes[i - 1])) {
            ecmp = true;
        }

        route = ipv4_routes[i].route;
        if (!i || (i > 0 && strcmp(route->route_table,
                                   ipv4_routes[i - 1].route->route_table))) {
            ds_put_format(&ctx->output, "%sRoute Table %s:\n", i ? "\n" : "",
                          route->route_table[0] ? route->route_table
                                                : "<main>");
        }

        print_route(ipv4_routes[i].route, &ctx->output, ecmp);
    }

    if (n_ipv6_routes) {
        ds_put_format(&ctx->output, "%sIPv6 Routes\n",
                      n_ipv4_routes ?  "\n" : "");
    }
    for (int i = 0; i < n_ipv6_routes; i++) {
        bool ecmp = false;
        if (i < n_ipv6_routes - 1 &&
            !__ipv6_route_cmp(&ipv6_routes[i], &ipv6_routes[i + 1])) {
            ecmp = true;
        } else if (i > 0 &&
                   !__ipv6_route_cmp(&ipv6_routes[i],
                                     &ipv6_routes[i - 1])) {
            ecmp = true;
        }

        route = ipv6_routes[i].route;
        if (!i || (i > 0 && strcmp(route->route_table,
                                   ipv6_routes[i - 1].route->route_table))) {
            ds_put_format(&ctx->output, "%sRoute Table %s:\n", i ? "\n" : "",
                          route->route_table[0] ? route->route_table
                                                : "<main>");
        }

        print_route(ipv6_routes[i].route, &ctx->output, ecmp);
    }

    free(ipv4_routes);
    free(ipv6_routes);
}

static void
nbctl_pre_copp(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);
    ovsdb_idl_add_column(ctx->idl, &nbrec_copp_col_meters);
    ovsdb_idl_add_column(ctx->idl, &nbrec_copp_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_col_copp);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_router_col_copp);
}

static void
nbctl_copp_add(struct ctl_context *ctx)
{
    const char *proto_name = ctx->argv[2];
    const char *meter = ctx->argv[3];
    const struct nbrec_copp *copp;
    struct uuid uuid;

    char *error = copp_proto_validate(proto_name);
    if (error) {
        ctx->error = error;
        return;
    }

    bool is_uuid = uuid_from_string(&uuid, ctx->argv[1]);
    error = copp_by_name_or_uuid(ctx, ctx->argv[1], is_uuid, &copp);
    if (error) {
        ctx->error = error;
        return;
    }
    copp = copp_meter_add(ctx, copp, proto_name, meter);
    if (!is_uuid) {
        nbrec_copp_set_name(copp, ctx->argv[1]);
    }
}

static void
nbctl_copp_del(struct ctl_context *ctx)
{
    const char *proto_name = NULL;
    const struct nbrec_copp *copp;
    char *error;

    if (ctx->argc == 3) {
        proto_name = ctx->argv[2];
        error = copp_proto_validate(proto_name);
        if (error) {
            ctx->error = error;
            return;
        }
    }

    error = copp_by_name_or_uuid(ctx, ctx->argv[1], false, &copp);
    if (error) {
        ctx->error = error;
        return;
    }

    copp_meter_del(copp, proto_name);
}

static void
nbctl_copp_list(struct ctl_context *ctx)
{
    const struct nbrec_copp *copp;

    char *error = copp_by_name_or_uuid(ctx, ctx->argv[1], false, &copp);
    if (error) {
        ctx->error = error;
        return;
    }

    copp_meter_list(ctx, copp);
}

static void
nbctl_ls_copp_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch *ls = NULL;
    const char *ls_name = ctx->argv[2];
    const struct nbrec_copp *copp;

    char *error = ls_by_name_or_uuid(ctx, ls_name, true, &ls);
    if (error) {
        ctx->error = error;
        return;
    }

    error = copp_by_name_or_uuid(ctx, ctx->argv[1], true, &copp);
    if (error) {
        ctx->error = error;
        return;
    }
    nbrec_logical_switch_set_copp(ls, copp);
}

static void
nbctl_lr_copp_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_router *lr = NULL;
    const char *lr_name = ctx->argv[2];
    const struct nbrec_copp *copp;

    char *error = lr_by_name_or_uuid(ctx, lr_name, true, &lr);
    if (error) {
        ctx->error = error;
        return;
    }

    error = copp_by_name_or_uuid(ctx, ctx->argv[1], true, &copp);
    if (error) {
        ctx->error = error;
        return;
    }
    nbrec_logical_router_set_copp(lr, copp);
}

static void
verify_connections(struct ctl_context *ctx)
{
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    const struct nbrec_connection *conn;

    nbrec_nb_global_verify_connections(nb_global);

    NBREC_CONNECTION_FOR_EACH(conn, ctx->idl) {
        nbrec_connection_verify_target(conn);
    }
}

static void
pre_connection(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_nb_global_col_connections);
    ovsdb_idl_add_column(ctx->idl, &nbrec_connection_col_target);
    ovsdb_idl_add_column(ctx->idl, &nbrec_connection_col_inactivity_probe);
}

static void
cmd_get_connection(struct ctl_context *ctx)
{
    const struct nbrec_connection *conn;
    struct svec targets;
    size_t i;

    verify_connections(ctx);

    /* Print the targets in sorted order for reproducibility. */
    svec_init(&targets);

    NBREC_CONNECTION_FOR_EACH(conn, ctx->idl) {
        svec_add(&targets, conn->target);
    }

    svec_sort_unique(&targets);
    for (i = 0; i < targets.n; i++) {
        ds_put_format(&ctx->output, "%s\n", targets.names[i]);
    }
    svec_destroy(&targets);
}

static void
delete_connections(struct ctl_context *ctx)
{
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    const struct nbrec_connection *conn;

    /* Delete Manager rows pointed to by 'connection_options' column. */
    NBREC_CONNECTION_FOR_EACH_SAFE (conn, ctx->idl) {
        nbrec_connection_delete(conn);
    }

    /* Delete 'Manager' row refs in 'manager_options' column. */
    nbrec_nb_global_set_connections(nb_global, NULL, 0);
}

static void
cmd_del_connection(struct ctl_context *ctx)
{
    verify_connections(ctx);
    delete_connections(ctx);
}

static void
insert_connections(struct ctl_context *ctx, char *targets[], size_t n)
{
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    struct nbrec_connection **connections;
    size_t i, conns=0;
    const char *inactivity_probe = shash_find_data(&ctx->options,
                                                   "--inactivity-probe");

    /* Insert each connection in a new row in Connection table. */
    connections = xmalloc(n * sizeof *connections);
    for (i = 0; i < n; i++) {
        if (stream_verify_name(targets[i]) &&
                   pstream_verify_name(targets[i])) {
            VLOG_WARN("target type \"%s\" is possibly erroneous", targets[i]);
        }

        connections[conns] = nbrec_connection_insert(ctx->txn);
        nbrec_connection_set_target(connections[conns], targets[i]);
        if (inactivity_probe) {
            int64_t msecs = atoll(inactivity_probe);
            nbrec_connection_set_inactivity_probe(connections[conns],
                                                  &msecs, 1);
        }
        conns++;
    }

    /* Store uuids of new connection rows in 'connection' column. */
    nbrec_nb_global_set_connections(nb_global, connections, conns);
    free(connections);
}

static void
cmd_set_connection(struct ctl_context *ctx)
{
    const size_t n = ctx->argc - 1;

    verify_connections(ctx);
    delete_connections(ctx);
    insert_connections(ctx, &ctx->argv[1], n);
}

static void
pre_cmd_get_ssl(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_nb_global_col_ssl);

    ovsdb_idl_add_column(ctx->idl, &nbrec_ssl_col_private_key);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ssl_col_certificate);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ssl_col_ca_cert);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ssl_col_bootstrap_ca_cert);
}

static void
cmd_get_ssl(struct ctl_context *ctx)
{
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    const struct nbrec_ssl *ssl = nbrec_ssl_first(ctx->idl);

    nbrec_nb_global_verify_ssl(nb_global);
    if (ssl) {
        nbrec_ssl_verify_private_key(ssl);
        nbrec_ssl_verify_certificate(ssl);
        nbrec_ssl_verify_ca_cert(ssl);
        nbrec_ssl_verify_bootstrap_ca_cert(ssl);

        ds_put_format(&ctx->output, "Private key: %s\n", ssl->private_key);
        ds_put_format(&ctx->output, "Certificate: %s\n", ssl->certificate);
        ds_put_format(&ctx->output, "CA Certificate: %s\n", ssl->ca_cert);
        ds_put_format(&ctx->output, "Bootstrap: %s\n",
                ssl->bootstrap_ca_cert ? "true" : "false");
    }
}

static void
pre_cmd_del_ssl(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_nb_global_col_ssl);
}

static void
cmd_del_ssl(struct ctl_context *ctx)
{
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    const struct nbrec_ssl *ssl = nbrec_ssl_first(ctx->idl);

    if (ssl) {
        nbrec_nb_global_verify_ssl(nb_global);
        nbrec_ssl_delete(ssl);
        nbrec_nb_global_set_ssl(nb_global, NULL);
    }
}

static void
pre_cmd_set_ssl(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_nb_global_col_ssl);
}

static void
cmd_set_ssl(struct ctl_context *ctx)
{
    bool bootstrap = shash_find(&ctx->options, "--bootstrap");
    const struct nbrec_nb_global *nb_global = nbrec_nb_global_first(ctx->idl);
    const struct nbrec_ssl *ssl = nbrec_ssl_first(ctx->idl);

    nbrec_nb_global_verify_ssl(nb_global);
    if (ssl) {
        nbrec_ssl_delete(ssl);
    }
    ssl = nbrec_ssl_insert(ctx->txn);

    nbrec_ssl_set_private_key(ssl, ctx->argv[1]);
    nbrec_ssl_set_certificate(ssl, ctx->argv[2]);
    nbrec_ssl_set_ca_cert(ssl, ctx->argv[3]);

    nbrec_ssl_set_bootstrap_ca_cert(ssl, bootstrap);

    if (ctx->argc >= 5) {
        nbrec_ssl_set_ssl_protocols(ssl, ctx->argv[4]);
        if (ctx->argc >= 6) {
            nbrec_ssl_set_ssl_ciphers(ssl, ctx->argv[5]);
            if (ctx->argc == 7) {
                nbrec_ssl_set_ssl_ciphersuites(ssl, ctx->argv[6]);
            }
        }
    }

    nbrec_nb_global_set_ssl(nb_global, ssl);
}

static char *
set_ports_on_pg(struct ctl_context *ctx, const struct nbrec_port_group *pg,
                char **new_ports, size_t num_new_ports)
{
    struct nbrec_logical_switch_port **lports;
    lports = xmalloc(sizeof *lports * num_new_ports);

    size_t i;
    char *error = NULL;
    for (i = 0; i < num_new_ports; i++) {
        const struct nbrec_logical_switch_port *lsp;
        error = lsp_by_name_or_uuid(ctx, new_ports[i], true, &lsp);
        if (error) {
            goto out;
        }
        lports[i] = (struct nbrec_logical_switch_port *) lsp;
    }

    nbrec_port_group_set_ports(pg, lports, num_new_ports);

out:
    free(lports);
    return error;
}

static void
cmd_pre_pg_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
cmd_pg_add(struct ctl_context *ctx)
{
    const struct nbrec_port_group *pg;

    pg = nbrec_port_group_insert(ctx->txn);
    nbrec_port_group_set_name(pg, ctx->argv[1]);
    if (ctx->argc > 2) {
        ctx->error = set_ports_on_pg(ctx, pg, ctx->argv + 2, ctx->argc - 2);
    }
}

static void
cmd_pre_pg_set_get_ports(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);

    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_ports);
}

static void
cmd_pg_set_ports(struct ctl_context *ctx)
{
    const struct nbrec_port_group *pg;

    char *error;
    error = pg_by_name_or_uuid(ctx, ctx->argv[1], true, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    ctx->error = set_ports_on_pg(ctx, pg, ctx->argv + 2, ctx->argc - 2);
}

static void
cmd_pre_pg_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_port_group_col_name);
}

static void
cmd_pg_del(struct ctl_context *ctx)
{
    const struct nbrec_port_group *pg;

    char *error;
    error = pg_by_name_or_uuid(ctx, ctx->argv[1], true, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    nbrec_port_group_delete(pg);
}

static void
cmd_pg_get_ports(struct ctl_context *ctx)
{
    const struct nbrec_port_group *pg;

    char *error = pg_by_name_or_uuid(ctx, ctx->argv[1], true, &pg);
    if (error) {
        ctx->error = error;
        return;
    }

    if (!pg->n_ports) {
        return;
    }

    char **port_names = xmalloc(sizeof *port_names * pg->n_ports);
    for (size_t i = 0; i < pg->n_ports; i++) {
        port_names[i] = pg->ports[i]->name;
    }

    qsort(port_names, pg->n_ports, sizeof *port_names, name_cmp);

    ds_put_format(&ctx->output, "%s", port_names[0]);
    for (size_t i = 1; i < pg->n_ports; i++) {
        ds_put_format(&ctx->output, " %s", port_names[i]);
    }
    ds_put_format(&ctx->output, "\n");

    free(port_names);
}

static const struct nbrec_ha_chassis_group*
ha_chassis_group_by_name_or_uuid(struct ctl_context *ctx, const char *id,
                                 bool must_exist)
{
    struct uuid ch_grp_uuid;
    const struct nbrec_ha_chassis_group *ha_ch_grp = NULL;
    bool is_uuid = uuid_from_string(&ch_grp_uuid, id);
    if (is_uuid) {
        ha_ch_grp = nbrec_ha_chassis_group_get_for_uuid(ctx->idl,
                                                        &ch_grp_uuid);
    }

    if (!ha_ch_grp) {
        const struct nbrec_ha_chassis_group *iter;
        NBREC_HA_CHASSIS_GROUP_FOR_EACH (iter, ctx->idl) {
            if (!strcmp(iter->name, id)) {
                ha_ch_grp = iter;
                break;
            }
        }
    }

    if (!ha_ch_grp && must_exist) {
        ctx->error = xasprintf("%s: ha_chassis_group %s not found",
                               id, is_uuid ? "UUID" : "name");
    }

    return ha_ch_grp;
}

static void
cmd_ha_ch_grp_add(struct ctl_context *ctx)
{
    const char *name = ctx->argv[1];
    struct nbrec_ha_chassis_group *ha_ch_grp =
        nbrec_ha_chassis_group_insert(ctx->txn);
    nbrec_ha_chassis_group_set_name(ha_ch_grp, name);
}

static void
pre_ha_ch_grp_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_name);
}

static void
cmd_ha_ch_grp_del(struct ctl_context *ctx)
{
    const char *name_or_id = ctx->argv[1];

    const struct nbrec_ha_chassis_group *ha_ch_grp =
        ha_chassis_group_by_name_or_uuid(ctx, name_or_id, true);

    if (ha_ch_grp) {
        nbrec_ha_chassis_group_delete(ha_ch_grp);
    }
}

static void
pre_ha_ch_grp_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_ha_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_chassis_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_priority);
}

static void
ha_ch_grp_info_print(struct ctl_context *ctx,
                     const struct nbrec_ha_chassis_group *ha_ch_grp)
{
    ds_put_format(&ctx->output, UUID_FMT " (%s)\n",
                  UUID_ARGS(&ha_ch_grp->header_.uuid), ha_ch_grp->name);
    const struct nbrec_ha_chassis *ha_ch;
    for (size_t i = 0; i < ha_ch_grp->n_ha_chassis; i++) {
        ha_ch = ha_ch_grp->ha_chassis[i];
        ds_put_format(&ctx->output,
                      "    "UUID_FMT " (%s)\n"
                      "    priority %"PRId64"\n\n",
                      UUID_ARGS(&ha_ch->header_.uuid), ha_ch->chassis_name,
                      ha_ch->priority);
    }
    ds_put_cstr(&ctx->output, "\n");
}

static void
ha_ch_grp_list_all(struct ctl_context *ctx)
{
    const struct nbrec_ha_chassis_group *ha_ch_grp;

    NBREC_HA_CHASSIS_GROUP_FOR_EACH (ha_ch_grp, ctx->idl) {
        ha_ch_grp_info_print(ctx, ha_ch_grp);
    }
}

static void
cmd_ha_ch_grp_list(struct ctl_context *ctx)
{
    if (ctx->argc == 1) {
        ha_ch_grp_list_all(ctx);
    } else if (ctx->argc == 2) {
        const char *name_or_id = ctx->argv[1];
        const struct nbrec_ha_chassis_group *ha_ch_grp =
            ha_chassis_group_by_name_or_uuid(ctx, name_or_id, true);
        if (ha_ch_grp) {
            ha_ch_grp_info_print(ctx, ha_ch_grp);
        }
    }
}

static void
pre_ha_ch_grp_add_chassis(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_ha_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_chassis_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_priority);
}

static void
cmd_ha_ch_grp_add_chassis(struct ctl_context *ctx)
{
    const struct nbrec_ha_chassis_group *ha_ch_grp =
        ha_chassis_group_by_name_or_uuid(ctx, ctx->argv[1], true);

    if (!ha_ch_grp) {
        return;
    }

    const char *chassis_name = ctx->argv[2];
    int64_t priority;
    char *error = parse_priority(ctx->argv[3], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    struct nbrec_ha_chassis *ha_chassis = NULL;
    for (size_t i = 0; i < ha_ch_grp->n_ha_chassis; i++) {
        if (!strcmp(ha_ch_grp->ha_chassis[i]->chassis_name, chassis_name)) {
            ha_chassis = ha_ch_grp->ha_chassis[i];
            break;
        }
    }

    if (ha_chassis) {
        nbrec_ha_chassis_set_priority(ha_chassis, priority);
        return;
    }

    ha_chassis = nbrec_ha_chassis_insert(ctx->txn);
    nbrec_ha_chassis_set_chassis_name(ha_chassis, chassis_name);
    nbrec_ha_chassis_set_priority(ha_chassis, priority);

    nbrec_ha_chassis_group_update_ha_chassis_addvalue(ha_ch_grp, ha_chassis);
}

static void
pre_ha_ch_grp_remove_chassis(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_ha_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_chassis_name);
}

static void
cmd_ha_ch_grp_remove_chassis(struct ctl_context *ctx)
{
    const struct nbrec_ha_chassis_group *ha_ch_grp =
        ha_chassis_group_by_name_or_uuid(ctx, ctx->argv[1], true);

    if (!ha_ch_grp) {
        return;
    }

    const char *chassis_name = ctx->argv[2];
    struct nbrec_ha_chassis *ha_chassis = NULL;
    for (size_t i = 0; i < ha_ch_grp->n_ha_chassis; i++) {
        if (!strcmp(ha_ch_grp->ha_chassis[i]->chassis_name, chassis_name)) {
            ha_chassis = ha_ch_grp->ha_chassis[i];
            break;
        }
    }

    if (!ha_chassis) {
        ctx->error = xasprintf("%s: ha chassis not found in %s ha "
                               "chassis group", chassis_name, ctx->argv[1]);
        return;
    }

    nbrec_ha_chassis_group_update_ha_chassis_delvalue(ha_ch_grp, ha_chassis);
    nbrec_ha_chassis_delete(ha_chassis);
}

static void
pre_ha_ch_grp_set_chassis_prio(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_group_col_ha_chassis);

    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_chassis_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_ha_chassis_col_priority);
}

static void
cmd_ha_ch_grp_set_chassis_prio(struct ctl_context *ctx)
{
    const struct nbrec_ha_chassis_group *ha_ch_grp =
        ha_chassis_group_by_name_or_uuid(ctx, ctx->argv[1], true);

    if (!ha_ch_grp) {
        return;
    }

    int64_t priority;
    char *error = parse_priority(ctx->argv[3], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *chassis_name = ctx->argv[2];
    struct nbrec_ha_chassis *ha_chassis = NULL;

    for (size_t i = 0; i < ha_ch_grp->n_ha_chassis; i++) {
        if (!strcmp(ha_ch_grp->ha_chassis[i]->chassis_name, chassis_name)) {
            ha_chassis = ha_ch_grp->ha_chassis[i];
            break;
        }
    }

    if (!ha_chassis) {
        ctx->error = xasprintf("%s: ha chassis not found in %s ha "
                               "chassis group", chassis_name, ctx->argv[1]);
        return;
    }

    nbrec_ha_chassis_set_priority(ha_chassis, priority);
}

static char * OVS_WARN_UNUSED_RESULT
parse_mirror_filter(const char *arg, const char **selection_p)
{
    /* Validate selection.  Only require the first letter. */
    if (arg[0] == 't') {
        *selection_p = "to-lport";
    } else if (arg[0] == 'f') {
        *selection_p = "from-lport";
    } else if (arg[0] == 'b') {
        *selection_p = "both";
    } else {
        *selection_p = NULL;
        return xasprintf("%s: selection must be \"to-lport\", "
                         "\"from-lport\", or \"both\"", arg);
    }
    return NULL;
}

static char * OVS_WARN_UNUSED_RESULT
parse_mirror_type(const char *arg, const char **type_p)
{
    /* Validate type.  Only require the first letter. */
    if (!strcmp(arg, "gre")) {
        *type_p = "gre";
    } else if (!strcmp(arg, "erspan")) {
        *type_p = "erspan";
    } else if (!strcmp(arg, "local")) {
        *type_p = "local";
    } else if (!strcmp(arg, "lport")) {
        *type_p = "lport";
    } else {
        *type_p = NULL;
        return xasprintf("%s: type must be \"gre\", "
                         "\"erspan\", or \"local\" or \"lport\"", arg);
    }
    return NULL;
}

static void
nbctl_pre_mirror_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_filter);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_index);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_sink);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
}

static void
nbctl_mirror_add(struct ctl_context *ctx)
{
    const char *filter = NULL;
    const char *sink = NULL;
    const char *type = NULL;
    const char *name = NULL;
    int64_t index = -1;
    char *error = NULL;
    const struct nbrec_mirror *mirror_check = NULL;
    int pos = 1;

    /* Mirror Name */
    name = ctx->argv[pos++];
    NBREC_MIRROR_FOR_EACH (mirror_check, ctx->idl) {
        if (!strcmp(mirror_check->name, name)) {
            ctl_error(ctx, "Mirror with %s name already exists.",
                      name);
            return;
        }
    }

    /* Type - gre/erspan/local/lport */
    error = parse_mirror_type(ctx->argv[pos++], &type);
    if (error) {
        ctx->error = error;
        return;
    }

    int is_local = !strcmp(type, "local");
    int is_lport = !strcmp(type, "lport");

    if (!is_local && !is_lport) {
        /* tunnel index / GRE key / ERSPAN idx */
        if (!str_to_long(ctx->argv[pos++], 10, (long int *) &index)) {
            ctl_error(ctx, "Invalid Index");
            return;
        }
    }

    /* Filter for mirroring */
    error = parse_mirror_filter(ctx->argv[pos++], &filter);
    if (error) {
        ctx->error = error;
        return;
    }

    /* Destination / Sink details */
    sink = ctx->argv[pos++];

    /* check if it is a valid ip unless it is type 'local' */
    if (!is_local && !is_lport) {
        char *new_sink_ip = normalize_ipv4_addr_str(sink);
        if (!new_sink_ip) {
            new_sink_ip = normalize_ipv6_addr_str(sink);
        }

        if (!new_sink_ip) {
            ctl_error(ctx, "Invalid sink ip: %s", sink);
            return;
        }
        free(new_sink_ip);
    }

    /* Check if it is an existing port for lport mirror type. */
    if (is_lport) {
        const struct nbrec_logical_switch_port *lsp;
        error = lsp_by_name_or_uuid(ctx, sink, false, &lsp);
        if (error) {
            ctx->error = error;
            return;
        }

        if (!lsp) {
            VLOG_WARN("Attaching target to non existing port with name %s.",
                      sink);
        }
    }

    /* Create the mirror. */
    struct nbrec_mirror *mirror = nbrec_mirror_insert(ctx->txn);
    nbrec_mirror_set_name(mirror, name);
    nbrec_mirror_set_index(mirror, index);
    nbrec_mirror_set_filter(mirror, filter);
    nbrec_mirror_set_type(mirror, type);
    nbrec_mirror_set_sink(mirror, sink);

}

static void
nbctl_pre_mirror_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
}

static void
nbctl_mirror_del(struct ctl_context *ctx)
{
    const struct nbrec_mirror *mirror, *next;

    /* If a name is not specified, delete all mirrors. */
    if (ctx->argc == 1) {
        NBREC_MIRROR_FOR_EACH_SAFE (mirror, next, ctx->idl) {
            nbrec_mirror_delete(mirror);
        }
        return;
    }

    /* Remove the matching mirror. */
    NBREC_MIRROR_FOR_EACH (mirror, ctx->idl) {
        if (strcmp(ctx->argv[1], mirror->name)) {
            continue;
        }
        nbrec_mirror_delete(mirror);
        return;
    }
}

static int
rule_cmp(const void *mirror1_, const void *mirror2_)
{
    const struct nbrec_mirror_rule *const *mirror_1 = mirror1_;
    const struct nbrec_mirror_rule *const *mirror_2 = mirror2_;

    const struct nbrec_mirror_rule *mirror1 = *mirror_1;
    const struct nbrec_mirror_rule *mirror2 = *mirror_2;

    int result =  mirror1->priority - mirror2->priority;
    if (result) {
        return result;
    }

    result = strcmp(mirror1->match, mirror2->match);
    if (result) {
        return result;
    }

    return strcmp(mirror1->action, mirror2->action);
}

static void
nbctl_pre_mirror_rule_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_mirror_rules);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_priority);
}

static void
nbctl_mirror_rule_add(struct ctl_context *ctx)
{
    const struct nbrec_mirror_rule *mirror_rule;
    const struct nbrec_mirror *mirror;
    int64_t priority = 0;
    char *error;

    error = mirror_by_name_or_uuid(ctx, ctx->argv[1], true, &mirror);
    if (error) {
        ctx->error = error;
        return;
    }

    error = parse_priority(ctx->argv[2], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    const char *action = ctx->argv[4];
    if (strcmp(action, "mirror") && strcmp(action, "skip")) {
        ctl_error(ctx, "%s: action must be one of \"mirror\", \"skip\"",
                  action);
    }

    mirror_rule = nbrec_mirror_rule_insert(ctx->txn);
    nbrec_mirror_rule_set_match(mirror_rule, ctx->argv[3]);
    nbrec_mirror_rule_set_action(mirror_rule, action);
    nbrec_mirror_rule_set_priority(mirror_rule, priority);

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    /* Check if same mirror rule exists for this mirror. */
    for (size_t i = 0; i < mirror->n_mirror_rules; i++) {
        if (!rule_cmp(&mirror_rule, &mirror->mirror_rules[i])) {
            if (!may_exist) {
                ctl_error(ctx, "Same mirror-rule already exists on the "
                          "mirror %s.", ctx->argv[1]);
            } else {
                nbrec_mirror_rule_delete(mirror_rule);
            }
            return;
        }
    }

    /* Insert mirror rule to mirror. */
    nbrec_mirror_update_mirror_rules_addvalue(mirror, mirror_rule);
}

static void
nbctl_pre_mirror_rule_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_mirror_rules);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_priority);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_match);
}

static void
nbctl_mirror_rule_del(struct ctl_context *ctx)
{
    const struct nbrec_mirror *mirror = NULL;
    int64_t priority = 0;
    char *error = NULL;

    error = mirror_by_name_or_uuid(ctx, ctx->argv[1], true, &mirror);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 2) {
        for (size_t i = 0; i < mirror->n_mirror_rules; i++) {
            nbrec_mirror_update_mirror_rules_delvalue(mirror,
                                    mirror->mirror_rules[i]);
        }
        return;
    }

    error = parse_priority(ctx->argv[2], &priority);
    if (error) {
        ctx->error = error;
        return;
    }

    if (ctx->argc == 3) {
        for (size_t i = 0; i < mirror->n_mirror_rules; i++) {
            struct nbrec_mirror_rule *rule = mirror->mirror_rules[i];
            if (priority == rule->priority) {
                nbrec_mirror_update_mirror_rules_delvalue(mirror, rule);
                return;
            }
        }
    }

    for (size_t i = 0; i < mirror->n_mirror_rules; i++) {
        struct nbrec_mirror_rule *rule = mirror->mirror_rules[i];
        if (priority == rule->priority && !strcmp(ctx->argv[3],
            rule->match)) {
            nbrec_mirror_update_mirror_rules_delvalue(mirror, rule);
        }
    }
}

static void
nbctl_pre_mirror_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_name);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_filter);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_index);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_sink);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_col_mirror_rules);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_action);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_match);
    ovsdb_idl_add_column(ctx->idl, &nbrec_mirror_rule_col_priority);
}

static void
nbctl_mirror_list(struct ctl_context *ctx)
{

    struct vector mirrors =
        VECTOR_EMPTY_INITIALIZER(const struct nbrec_mirror *);
    const struct nbrec_mirror *mirror;

    NBREC_MIRROR_FOR_EACH (mirror, ctx->idl) {
        vector_push(&mirrors, &mirror);
    }
    vector_qsort(&mirrors, mirror_cmp);

    VECTOR_FOR_EACH (&mirrors, mirror) {
        bool is_lport = !strcmp(mirror->type, "lport");
        bool is_local = !strcmp(mirror->type, "local");

        ds_put_format(&ctx->output, "%s:\n", mirror->name);
        /* print all the values */
        ds_put_format(&ctx->output, "  Type     :  %s\n", mirror->type);
        ds_put_format(&ctx->output, "  Sink     :  %s\n", mirror->sink);
        ds_put_format(&ctx->output, "  Filter   :  %s\n", mirror->filter);
        if (!is_local && !is_lport) {
            ds_put_format(&ctx->output, "  Index/Key:  %"PRId64"\n",
                          mirror->index);
        }
        if (mirror->n_mirror_rules) {
            struct vector mirror_rules =
                VECTOR_EMPTY_INITIALIZER(const struct nbrec_mirror_rule *);
            const struct nbrec_mirror_rule *mirror_rule;

            for (size_t i = 0; i < mirror->n_mirror_rules; i++) {
                vector_push(&mirror_rules, &mirror->mirror_rules[i]);
            }
            vector_qsort(&mirror_rules, rule_cmp);

            ds_put_cstr(&ctx->output, "  Rules    :\n");
            VECTOR_FOR_EACH (&mirror_rules, mirror_rule) {
                ds_put_format(&ctx->output, "       %5"PRId64" %30s %15s\n",
                              mirror_rule->priority,
                              mirror_rule->match,
                              mirror_rule->action);
            }
            vector_destroy(&mirror_rules);
        }
        ds_put_cstr(&ctx->output, "\n");
    }

    vector_destroy(&mirrors);
}

static void
nbctl_pre_lsp_add_misc_port(struct ctl_context *ctx)
{
    nbctl_pre_context(ctx);

    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_type);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_options);
    ovsdb_idl_add_column(ctx->idl, &nbrec_logical_switch_port_col_addresses);
}

static void
nbctl_lsp_add_misc_port(struct ctl_context *ctx)
{
    struct nbctl_context *nbctx = nbctl_context_get(ctx);

    bool may_exist = shash_find(&ctx->options, "--may-exist") != NULL;
    bool router_port = !strcmp(ctx->argv[0], "lsp-add-router-port");
    const char *ls_name = ctx->argv[1];
    const char *lsp_name = ctx->argv[2];
    const char *option = ctx->argv[3];
    const char *type = router_port ? "router" : "localnet";
    const char *option_name = router_port ? "router-port" : "network_name";

    const struct nbrec_logical_switch *ls;
    ctx->error = ls_by_name_or_uuid(ctx, ls_name, true, &ls);
    if (ctx->error) {
        return;
    }

    const struct nbrec_logical_switch_port *lsp;
    ctx->error = lsp_by_name_or_uuid(ctx, lsp_name, false, &lsp);
    if (ctx->error) {
        return;
    }

    if (lsp) {
        if (!may_exist) {
            ctl_error(ctx, "%s: a port with this name already exists",
                      lsp_name);
            return;
        }

        const struct nbrec_logical_switch *lsw;
        ctx->error = lsp_to_ls(ctx, lsp, &lsw);
        if (ctx->error) {
            return;
        }

        if (lsw != ls) {
            char uuid_s[UUID_LEN + 1];
            ctl_error(ctx, "%s: a port already exists but in switch %s",
                      lsp_name, ls_get_name(lsw, uuid_s, sizeof uuid_s));
            return;
        }

        if (strcmp(lsp->type, type)) {
            ctl_error(ctx, "%s: a port already exists but with different"
                      " type \"%s\"", lsp_name, lsp->type);
            return;
        }

        const char *lsp_option =
            smap_get_def(&lsp->options, option_name, "");
        if (strcmp(lsp_option, option)) {
            ctl_error(ctx, "%s: a port already exists but with different"
                      " %s \"%s\"", lsp_name, option_name, lsp_option);
            return;
        }

        return;
    }

    lsp = nbrec_logical_switch_port_insert(ctx->txn);
    nbrec_logical_switch_port_set_name(lsp, lsp_name);
    nbrec_logical_switch_port_set_type(lsp, type);

    const char *addresses[] = { router_port ? "router": "unknown" };
    nbrec_logical_switch_port_set_addresses(lsp, addresses, 1);

    struct smap options = SMAP_CONST1(&options, option_name, option);
    nbrec_logical_switch_port_set_options(lsp, &options);

    /* Insert the logical port into the logical switch. */
    nbrec_logical_switch_update_ports_addvalue(ls, lsp);

    /* Updating runtime cache. */
    shash_add(&nbctx->lsp_to_ls_map, lsp_name, ls);
}

/* Logical Switch Port Health Check Functions. */
enum health_check_protocol {
    LSP_ICMP_HEALTH_CHECK,
    LSP_TCP_HEALTH_CHECK,
    LSP_UDP_HEALTH_CHECK,
};

static char *
lsp_health_check_parse_protocol(const char *type,
                                enum health_check_protocol *protocol)
{
    char *error = NULL;

    if (!strcmp(type, "icmp")) {
        *protocol = LSP_ICMP_HEALTH_CHECK;
    } else if (!strcmp(type, "tcp")) {
        *protocol = LSP_TCP_HEALTH_CHECK;
    } else if (!strcmp(type, "udp")) {
        *protocol = LSP_UDP_HEALTH_CHECK;
    } else {
        error = xasprintf("%s: Type must be icmp, tcp, or udp.", type);
    }

    return error;
}

static char *
lsp_health_check_parse_dst_port(struct ctl_context *ctx,
                                enum health_check_protocol protocol,
                                const char *protocol_str,
                                uint16_t *destination_port,
                                int *target_ip_index)
{
    char *error;

    switch (protocol) {
    case LSP_TCP_HEALTH_CHECK:
    case LSP_UDP_HEALTH_CHECK:
        if (ctx->argc < 5) {
            error = xasprintf("Destination port required for "
                              "%s health check.", protocol_str);
            return error;
        }

        error = parse_l4_port(ctx->argv[4], destination_port);
        if (error) {
            return error;
        }

        *target_ip_index = 5;
        break;

    case LSP_ICMP_HEALTH_CHECK:
        *target_ip_index = 4;
        break;

    default:
        OVS_NOT_REACHED();
    }

    return NULL;
}

static bool
lsp_health_check_get_duplicate_record(
    int64_t destination_port, const char *protocol_str,
    const char *source_ip_str, const char *target_ip_str,
    const struct nbrec_logical_switch_port *lsp)
{
    for (size_t i = 0; i < lsp->n_health_checks; i++) {
        const struct nbrec_logical_switch_port_health_check *lsp_hc_p =
            lsp->health_checks[i];

        if (!strcmp(lsp_hc_p->src_ip, source_ip_str) &&
            !strcmp(lsp_hc_p->protocol, protocol_str)) {

            if (strcmp(protocol_str, "icmp") &&
                lsp_hc_p->port != destination_port) {
                continue;
            }

            if (strcmp(lsp_hc_p->address, target_ip_str) == 0) {
                return true;
            }
        }
    }

    return false;
}

static char *
lsp_health_check_parse_target_address(
    const char *target_ip_str, const char *protocol_str,
    const char *source_ip_str, const int64_t destination_port,
    const struct nbrec_logical_switch_port *lsp)
{
    bool ip_found_on_port = false;
    char *error = NULL;

    struct lport_addresses target_address;
    if (!extract_ip_address(target_ip_str, &target_address)) {
        error = xasprintf("Not a valid IPv4 or IPv6 address %s.",
                          target_ip_str);
        return error;
    }

    struct lport_addresses lsp_address;
    for (size_t i = 0; i < lsp->n_addresses; i++) {
        if (!extract_lsp_addresses(lsp->addresses[i], &lsp_address)) {
            error = xasprintf("Error extracting logical switch port address.");
            goto cleanup;
        }

        if (port_contains_duplicate_ip(&target_address, &lsp_address,
                                       lsp->name, NULL)) {
            ip_found_on_port = true;
        }

        destroy_lport_addresses(&lsp_address);

        if (ip_found_on_port) {
            break;
        }
    }

    if (!ip_found_on_port) {
        error = xasprintf("Address %s not configured on port %s.",
                          target_ip_str, lsp->name);
        goto cleanup;
    }

    if (lsp_health_check_get_duplicate_record(destination_port,
                                              protocol_str,
                                              source_ip_str,
                                              target_ip_str, lsp)) {
        error = xasprintf("Health check with address %s already exists "
                          "on port %s.", target_ip_str, lsp->name);
        goto cleanup;
    }

cleanup:
    destroy_lport_addresses(&target_address);
    return error;
}

static void
nbctl_pre_lsp_health_check_add(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_type);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_addresses);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_health_checks);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_port);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_protocol);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_src_ip);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_address);
}

static void
nbctl_lsp_health_check_add(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port *lsp = NULL;
    const struct nbrec_logical_switch_port_health_check *lsp_hc = NULL;

    const char *lsp_port_name = ctx->argv[1];
    const char *protocol_str = ctx->argv[2];
    const char *src_ip_str = ctx->argv[3];
    char *error = NULL;

    error = lsp_by_name_or_uuid(ctx, lsp_port_name, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    if (lsp->type && lsp->type[0]) {
        ctl_error(ctx, "%s: Health check monitoring supported only for"
                  " port with vif type.", lsp->type);
        return;
    }

    char *src_ip = normalize_addr_str(src_ip_str);
    if (!src_ip) {
        ctl_error(ctx, "%s: Not a valid IPv4 or IPv6 address.", src_ip_str);
        goto cleanup;
    }

    enum health_check_protocol protocol;
    error = lsp_health_check_parse_protocol(protocol_str, &protocol);
    if (error) {
        ctx->error = error;
        goto cleanup;
    }

    uint16_t destination_port = 0;
    int target_ip_index = 0;
    error = lsp_health_check_parse_dst_port(ctx, protocol,
                                            protocol_str,
                                            &destination_port,
                                            &target_ip_index);
    if (error) {
        ctx->error = error;
        goto cleanup;
    }

    if (target_ip_index == ctx->argc) {
        ctx->error = xasprintf("No addresses specified for health checking.");
        goto cleanup;
    }

    const char *hc_address = ctx->argv[target_ip_index];
    error = lsp_health_check_parse_target_address(hc_address,
                                                  protocol_str,
                                                  src_ip,
                                                  destination_port,
                                                  lsp);
    if (error) {
        ctx->error = error;
        goto cleanup;
    }

    lsp_hc = nbrec_logical_switch_port_health_check_insert(ctx->txn);

    nbrec_logical_switch_port_health_check_set_protocol(lsp_hc, protocol_str);
    nbrec_logical_switch_port_health_check_set_src_ip(lsp_hc, src_ip);
    nbrec_logical_switch_port_health_check_set_port(lsp_hc, destination_port);
    nbrec_logical_switch_port_health_check_set_address(lsp_hc, hc_address);
    nbrec_logical_switch_port_verify_health_checks(lsp);
    nbrec_logical_switch_port_update_health_checks_addvalue(lsp, lsp_hc);

cleanup:
    free(src_ip);
}

static char * OVS_WARN_UNUSED_RESULT
logical_switch_port_health_check_by_uuid(
    struct ctl_context *ctx,
    const char *id,
    const struct nbrec_logical_switch_port_health_check **lsp_hc_p)
{
    const struct nbrec_logical_switch_port_health_check *lsp_hc;
    *lsp_hc_p = NULL;

    struct uuid lsp_hc_uuid;
    bool is_uuid = uuid_from_string(&lsp_hc_uuid, id);
    if (!is_uuid) {
        return xasprintf("%s: Invalid UUID format.", id);
    }

    lsp_hc = nbrec_logical_switch_port_health_check_get_for_uuid(
                    ctx->idl, &lsp_hc_uuid);
    if (!lsp_hc) {
        return xasprintf("%s: Logical Switch Port Health Check "
                         "not found.", id);
    }

    *lsp_hc_p = lsp_hc;

    return NULL;
}

static void
nbctl_pre_lsp_health_check_del(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_health_checks);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_protocol);
}

static void
nbctl_lsp_health_check_del(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port_health_check *lsp_hc = NULL;
    const struct nbrec_logical_switch_port *lsp = NULL;
    const char *port_id = ctx->argv[1];
    const char *hc_uuid = ctx->argv[2];

    char *error;
    error = lsp_by_name_or_uuid(ctx, port_id, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    if (hc_uuid) {
        error = logical_switch_port_health_check_by_uuid(ctx, hc_uuid,
                                                         &lsp_hc);
        if (error) {
            ctx->error = error;
            return;
        }

        nbrec_logical_switch_port_update_health_checks_delvalue(lsp, lsp_hc);
        nbrec_logical_switch_port_health_check_delete(lsp_hc);
        return;
    }

    for (size_t i = 0; i < lsp->n_health_checks; i++) {
        nbrec_logical_switch_port_update_health_checks_delvalue(
            lsp, lsp->health_checks[i]);
        nbrec_logical_switch_port_health_check_delete(lsp->health_checks[i]);
    }
}

static int
lsp_health_check_cmp(const void *lsp_hc_1_, const void *lsp_hc_2_)
{
    const struct nbrec_logical_switch_port_health_check *const *lsp_hc_1p =
        lsp_hc_1_;
    const struct nbrec_logical_switch_port_health_check *const *lsp_hc_2p =
        lsp_hc_2_;
    const struct nbrec_logical_switch_port_health_check *lsp_hc_1 =
        *lsp_hc_1p;
    const struct nbrec_logical_switch_port_health_check *lsp_hc_2 =
        *lsp_hc_2p;

    int src_ip_cmp = strcmp(lsp_hc_1->src_ip, lsp_hc_2->src_ip);
    if (src_ip_cmp) {
        return src_ip_cmp;
    }

    int protocol_cmp = strcmp(lsp_hc_1->protocol, lsp_hc_2->protocol);
    if (protocol_cmp) {
        return protocol_cmp;
    }

    if (strcmp(lsp_hc_1->protocol, "icmp")) {
        if (lsp_hc_1->port != lsp_hc_2->port) {
            return lsp_hc_1->port < lsp_hc_2->port ? -1 : 1;
        }
    }

    int ip_cmp = strcmp(lsp_hc_1->address, lsp_hc_2->address);
    if (ip_cmp) {
        return ip_cmp;
    }

    return 0;
}

static void
nbctl_pre_lsp_health_check_list(struct ctl_context *ctx)
{
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_name);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_col_health_checks);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_port);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_protocol);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_src_ip);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_address);
    ovsdb_idl_add_column(ctx->idl,
        &nbrec_logical_switch_port_health_check_col_options);
}

static void
nbctl_lsp_health_check_list(struct ctl_context *ctx)
{
    const struct nbrec_logical_switch_port_health_check **lsp_hcs;
    const struct nbrec_logical_switch_port *lsp = NULL;
    const char *port = ctx->argv[1];

    char *error;
    error = lsp_by_name_or_uuid(ctx, port, true, &lsp);
    if (error) {
        ctx->error = error;
        return;
    }

    if (!lsp->n_health_checks) {
        return;
    }

    lsp_hcs = xmalloc(sizeof *lsp_hcs * lsp->n_health_checks);
    memcpy(lsp_hcs, lsp->health_checks,
           lsp->n_health_checks * sizeof(*lsp_hcs));

    qsort(lsp_hcs, lsp->n_health_checks, sizeof *lsp_hcs,
          lsp_health_check_cmp);

    ds_put_format(&ctx->output, "Logical Switch Port %s:\n", port);
    for (size_t i = 0; i < lsp->n_health_checks; i++) {
        const struct nbrec_logical_switch_port_health_check *hc = lsp_hcs[i];

        ds_put_format(&ctx->output, "  Protocol      :  %s\n",
                      hc->protocol);
        ds_put_format(&ctx->output, "  Source IP     :  %s\n",
                      hc->src_ip);

        if (strcmp(hc->protocol, "icmp")) {
            ds_put_format(&ctx->output, "  Port          :  %"PRId64"\n",
                          hc->port);
        }

        ds_put_format(&ctx->output, "  Address       :  ");
        ds_put_format(&ctx->output, "%s", hc->address);
        ds_put_format(&ctx->output, "\n");

        int interval = smap_get_int(&hc->options, "interval", 0);
        int timeout = smap_get_int(&hc->options, "timeout", 0);
        int success_count = smap_get_int(&hc->options, "success_count", 0);
        int failure_count = smap_get_int(&hc->options, "failure_count", 0);
        if (interval) {
            ds_put_format(&ctx->output, "  Interval      :  %d\n",
                          interval);
        }
        if (timeout) {
            ds_put_format(&ctx->output, "  Timeout       :  %d\n",
                          timeout);
        }
        if (success_count) {
            ds_put_format(&ctx->output, "  Success count :  %d\n",
                          success_count);
        }
        if (failure_count) {
            ds_put_format(&ctx->output, "  Failure count :  %d\n",
                          failure_count);
        }
        if (i < lsp->n_health_checks - 1) {
            ds_put_format(&ctx->output, "\n");
        }
    }
    free(lsp_hcs);
}

static const struct ctl_table_class tables[NBREC_N_TABLES] = {
    [NBREC_TABLE_DHCP_OPTIONS].row_ids
    = {{&nbrec_logical_switch_port_col_name, NULL,
        &nbrec_logical_switch_port_col_dhcpv4_options},
       {&nbrec_logical_switch_port_col_external_ids,
        "neutron:port_name", &nbrec_logical_switch_port_col_dhcpv4_options},
       {&nbrec_logical_switch_port_col_name, NULL,
        &nbrec_logical_switch_port_col_dhcpv6_options},
       {&nbrec_logical_switch_port_col_external_ids,
        "neutron:port_name", &nbrec_logical_switch_port_col_dhcpv6_options}},

    [NBREC_TABLE_LOGICAL_SWITCH].row_ids
    = {{&nbrec_logical_switch_col_name, NULL, NULL},
       {&nbrec_logical_switch_col_external_ids, "neutron:network_name", NULL}},

    [NBREC_TABLE_LOGICAL_SWITCH_PORT].row_ids
    = {{&nbrec_logical_switch_port_col_name, NULL, NULL},
       {&nbrec_logical_switch_port_col_external_ids,
        "neutron:port_name", NULL}},

    [NBREC_TABLE_LOGICAL_ROUTER].row_ids
    = {{&nbrec_logical_router_col_name, NULL, NULL},
       {&nbrec_logical_router_col_external_ids, "neutron:router_name", NULL}},

    [NBREC_TABLE_LOGICAL_ROUTER_PORT].row_ids[0]
    = {&nbrec_logical_router_port_col_name, NULL, NULL},

    [NBREC_TABLE_ADDRESS_SET].row_ids[0]
    = {&nbrec_address_set_col_name, NULL, NULL},

    [NBREC_TABLE_PORT_GROUP].row_ids[0]
    = {&nbrec_port_group_col_name, NULL, NULL},

    [NBREC_TABLE_ACL].row_ids[0] = {&nbrec_acl_col_name, NULL, NULL},

    [NBREC_TABLE_HA_CHASSIS].row_ids[0]
    = {&nbrec_ha_chassis_col_chassis_name, NULL, NULL},

    [NBREC_TABLE_HA_CHASSIS_GROUP].row_ids[0]
    = {&nbrec_ha_chassis_group_col_name, NULL, NULL},

    [NBREC_TABLE_LOAD_BALANCER].row_ids[0]
    = {&nbrec_load_balancer_col_name, NULL, NULL},

    [NBREC_TABLE_LOAD_BALANCER_GROUP].row_ids[0]
    = {&nbrec_load_balancer_group_col_name, NULL, NULL},

    [NBREC_TABLE_LOAD_BALANCER_HEALTH_CHECK].row_ids[0]
    = {&nbrec_load_balancer_health_check_col_vip, NULL, NULL},

    [NBREC_TABLE_FORWARDING_GROUP].row_ids[0]
    = {&nbrec_forwarding_group_col_name, NULL, NULL},

    [NBREC_TABLE_METER].row_ids[0]
    = {&nbrec_meter_col_name, NULL, NULL},

    [NBREC_TABLE_NAT].row_ids[0]
    = {&nbrec_nat_col_external_ip, NULL, NULL},

    [NBREC_TABLE_CHASSIS_TEMPLATE_VAR].row_ids[0]
    = {&nbrec_chassis_template_var_col_chassis, NULL, NULL},

    [NBREC_TABLE_CONNECTION].row_ids[0]
    = {&nbrec_connection_col_target, NULL, NULL},
};

static const struct ctl_command_syntax nbctl_commands[] = {
    { "init", 0, 0, "", NULL, nbctl_init, NULL, "", RW },
    { "sync", 0, 0, "", nbctl_pre_sync, nbctl_sync, NULL, "", RO },
    { "show", 0, 1, "[SWITCH]", nbctl_pre_show, nbctl_show, NULL, "", RO },

    /* logical switch commands. */
    { "ls-add", 0, 1, "[SWITCH]", nbctl_pre_ls_add, nbctl_ls_add, NULL,
      "--may-exist,--add-duplicate", RW },
    { "ls-del", 1, 1, "SWITCH", nbctl_pre_ls_del, nbctl_ls_del, NULL, "--if-exists", RW },
    { "ls-list", 0, 0, "", nbctl_pre_ls_list, nbctl_ls_list, NULL, "", RO },

    /* acl commands. */
    { "acl-add", 5, 7,
      "{SWITCH | PORTGROUP} DIRECTION PRIORITY MATCH ACTION [NETWORK-FUNCTION-GROUP]",
      nbctl_pre_acl, nbctl_acl_add, NULL,
      "--log,--may-exist,--type=,--name=,--severity=,--meter=,--label=,"
      "--apply-after-lb,--tier=,--sample-new=,--sample-est=", RW },
    { "acl-del", 1, 4, "{SWITCH | PORTGROUP} [DIRECTION [PRIORITY MATCH]]",
      nbctl_pre_acl, nbctl_acl_del, NULL, "--type=,--tier=", RW },
    { "acl-list", 1, 2, "{SWITCH | PORTGROUP}",
      nbctl_pre_acl_list, nbctl_acl_list, NULL, "--all,--type=", RO },

    /* qos commands. */
    { "qos-add", 5, 7,
      "SWITCH DIRECTION PRIORITY MATCH [rate=RATE [burst=BURST]] [dscp=DSCP]",
      nbctl_pre_qos_add, nbctl_qos_add, NULL, "--may-exist", RW },
    { "qos-del", 1, 4, "SWITCH [{DIRECTION | UUID} [PRIORITY MATCH]]",
      nbctl_pre_qos_del, nbctl_qos_del, NULL, "", RW },
    { "qos-list", 1, 1, "SWITCH", nbctl_pre_qos_list, nbctl_qos_list,
      NULL, "", RO },

    /* mirror commands. */
    { "mirror-add", 4, 5,
      "NAME TYPE INDEX FILTER SINK",
      nbctl_pre_mirror_add, nbctl_mirror_add, NULL, "--may-exist", RW },
    { "mirror-del", 0, 1, "[NAME]",
      nbctl_pre_mirror_del, nbctl_mirror_del, NULL, "", RW },
    { "mirror-list", 0, 0, "", nbctl_pre_mirror_list, nbctl_mirror_list,
      NULL, "", RO },

    /* Mirror rule commands. */
    { "mirror-rule-add", 4, 4, "MIRROR-NAME PRIORITY MATCH ACTION",
      nbctl_pre_mirror_rule_add, nbctl_mirror_rule_add, NULL, "", RW},
    { "mirror-rule-del", 1, 3, "MIRROR-NAME [PRIORITY MATCH]",
      nbctl_pre_mirror_rule_del, nbctl_mirror_rule_del, NULL, "", RW },

    /* meter commands. */
    { "meter-add", 4, 5, "NAME ACTION RATE UNIT [BURST]", nbctl_pre_meter_add,
      nbctl_meter_add, NULL, "--fair,--may-exist", RW },
    { "meter-del", 0, 1, "[NAME]", nbctl_pre_meter_del, nbctl_meter_del,
      NULL, "", RW },
    { "meter-list", 0, 0, "", nbctl_pre_meter_list, nbctl_meter_list,
      NULL, "", RO },

    /* logical switch port commands. */
    { "lsp-add", 2, 4, "SWITCH PORT [PARENT] [TAG]",
      nbctl_pre_lsp_add, nbctl_lsp_add, NULL, "--may-exist", RW },
    { "lsp-del", 1, 1, "PORT", nbctl_pre_lsp_del, nbctl_lsp_del,
      NULL, "--if-exists", RW },
    { "lsp-list", 1, 1, "SWITCH", nbctl_pre_lsp_list, nbctl_lsp_list,
      NULL, "", RO },
    { "lsp-get-parent", 1, 1, "PORT", nbctl_pre_lsp_get_parent,
      nbctl_lsp_get_parent, NULL, "", RO },
    { "lsp-get-tag", 1, 1, "PORT", nbctl_pre_lsp_get_tag, nbctl_lsp_get_tag,
      NULL, "", RO },
    { "lsp-set-addresses", 1, INT_MAX, "PORT [ADDRESS]...",
      nbctl_pre_lsp_set_addresses, nbctl_lsp_set_addresses, NULL, "", RW },
    { "lsp-get-addresses", 1, 1, "PORT", nbctl_pre_lsp_get_addresses,
      nbctl_lsp_get_addresses, NULL, "", RO },
    { "lsp-set-port-security", 0, INT_MAX, "PORT [ADDRS]...",
      nbctl_pre_lsp_port_security, nbctl_lsp_set_port_security,
      NULL, "", RW },
    { "lsp-get-port-security", 1, 1, "PORT", nbctl_pre_lsp_port_security,
      nbctl_lsp_get_port_security, NULL, "", RO },
    { "lsp-get-up", 1, 1, "PORT", nbctl_pre_lsp_get_up, nbctl_lsp_get_up,
      NULL, "", RO },
    { "lsp-set-enabled", 2, 2, "PORT STATE", nbctl_pre_lsp_enabled,
      nbctl_lsp_set_enabled, NULL, "", RW },
    { "lsp-get-enabled", 1, 1, "PORT", nbctl_pre_lsp_enabled,
      nbctl_lsp_get_enabled, NULL, "", RO },
    { "lsp-set-type", 2, 3, "PORT TYPE [peer=PEER]", nbctl_pre_lsp_type,
      nbctl_lsp_set_type, NULL, "", RW },
    { "lsp-get-type", 1, 1, "PORT", nbctl_pre_lsp_type,
      nbctl_lsp_get_type, NULL, "", RO },
    { "lsp-set-options", 1, INT_MAX, "PORT KEY=VALUE [KEY=VALUE]...",
      nbctl_pre_lsp_options, nbctl_lsp_set_options, NULL, "", RW },
    { "lsp-get-options", 1, 1, "PORT", nbctl_pre_lsp_options,
      nbctl_lsp_get_options, NULL, "", RO },
    { "lsp-set-dhcpv4-options", 1, 2, "PORT [DHCP_OPT_UUID]",
      nbctl_pre_lsp_dhcpv4_options, nbctl_lsp_set_dhcpv4_options,
      NULL, "", RW },
    { "lsp-get-dhcpv4-options", 1, 1, "PORT", nbctl_pre_lsp_dhcpv4_options,
      nbctl_lsp_get_dhcpv4_options, NULL, "", RO },
    { "lsp-set-dhcpv6-options", 1, 2, "PORT [DHCP_OPT_UUID]",
      nbctl_pre_lsp_dhcpv6_options, nbctl_lsp_set_dhcpv6_options,
      NULL, "", RW },
    { "lsp-get-dhcpv6-options", 1, 1, "PORT", nbctl_pre_lsp_dhcpv6_options,
      nbctl_lsp_get_dhcpv6_options, NULL, "", RO },
    { "lsp-get-ls", 1, 1, "PORT", nbctl_pre_lsp_get_ls, nbctl_lsp_get_ls,
      NULL, "", RO },
    { "lsp-attach-mirror", 2, 2, "PORT MIRROR", nbctl_pre_lsp_mirror,
      nbctl_lsp_attach_mirror, NULL, "--may-exist", RW },
    { "lsp-detach-mirror", 2, 2, "PORT MIRROR", nbctl_pre_lsp_mirror,
      nbctl_lsp_detach_mirror, NULL, "", RW },
    { "lsp-add-router-port", 3, 3, "LOGICAL_SWITCH PORT LRP_PEER",
      nbctl_pre_lsp_add_misc_port, nbctl_lsp_add_misc_port, NULL,
      "--may-exist", RW },
    { "lsp-add-localnet-port", 3, 3, "LOGICAL_SWITCH PORT NETWORK",
      nbctl_pre_lsp_add_misc_port, nbctl_lsp_add_misc_port, NULL,
      "--may-exist", RW },

    /* network-function-group commands. */
    { "nfg-add", 3, INT_MAX,
      "NETWORK-FUNCTION-GROUP ID MODE [NETWORK-FUNCTION]",
      nbctl_pre_nf_group_add,
      nbctl_nf_group_add, NULL, "--may-exist", RW },
    { "nfg-del", 1, 1, "NETWORK-FUNCTION-GROUP",
      nbctl_pre_nf_group_del,
      nbctl_nf_group_del,
      NULL, "--if-exists", RW },
    { "nfg-list", 0, 1, "[NETWORK-FUNCTION-GROUP]",
      nbctl_pre_nf_group_list,
      nbctl_nf_group_list,
      NULL, "", RO },
    { "nfg-add-nf", 2, 2,
      "NETWORK-FUNCTION-GROUP NETWORK-FUNCTION",
      nbctl_pre_nf_group_add_network_function,
      nbctl_nf_group_add_network_function, NULL, "--may-exist", RW },
    { "nfg-del-nf", 2, 2,
      "NETWORK-FUNCTION-GROUP NETWORK-FUNCTION",
      nbctl_pre_nf_group_del_network_function,
      nbctl_nf_group_del_network_function, NULL, "--if-exists", RW },

    /* network-function commands. */
    { "nf-add", 3, 4, "NETWORK-FUNCTION ID PORT-IN [PORT-OUT]",
      nbctl_pre_nf_add,
      nbctl_nf_add,
      NULL, "--may-exist", RW },
    { "nf-del", 1, 1, "NETWORK-FUNCTION", nbctl_pre_nf_del,
      nbctl_nf_del,
      NULL, "--if-exists", RW },
    { "nf-list", 0, 0, "", nbctl_pre_nf_list,
      nbctl_nf_list, NULL, "", RO },

    /* forwarding group commands. */
    { "fwd-group-add", 4, INT_MAX, "SWITCH GROUP VIP VMAC PORT...",
      nbctl_pre_fwd_group_add, nbctl_fwd_group_add, NULL, "--liveness", RW },
    { "fwd-group-del", 1, 1, "GROUP", nbctl_pre_fwd_group_del,
      nbctl_fwd_group_del, NULL, "--if-exists", RW },
    { "fwd-group-list", 0, 1, "[GROUP]", nbctl_pre_fwd_group_list,
      nbctl_fwd_group_list, NULL, "", RO },

    /* logical router commands. */
    { "lr-add", 0, 1, "[ROUTER]", nbctl_pre_lr_add, nbctl_lr_add, NULL,
      "--may-exist,--add-duplicate", RW },
    { "lr-del", 1, 1, "ROUTER", nbctl_pre_lr_del, nbctl_lr_del,
      NULL, "--if-exists", RW },
    { "lr-list", 0, 0, "", nbctl_pre_lr_list, nbctl_lr_list, NULL, "", RO },

    /* logical router port commands. */
    { "lrp-add", 3, INT_MAX,
      "ROUTER PORT MAC [NETWORK]... [COLUMN[:KEY]=VALUE]...",
      nbctl_pre_lrp_add, nbctl_lrp_add, NULL, "--may-exist", RW },
    { "lrp-set-gateway-chassis", 2, 3,
      "PORT CHASSIS [PRIORITY]",
      nbctl_pre_lrp_set_gateway_chassis, nbctl_lrp_set_gateway_chassis,
      NULL, "--may-exist", RW },
    { "lrp-set-options", 1, INT_MAX, "PORT KEY=VALUE [KEY=VALUE]...",
      nbctl_pre_lrp_options, nbctl_lrp_set_options, NULL, "", RW },
    { "lrp-del-gateway-chassis", 2, 2, "PORT CHASSIS",
      nbctl_pre_lrp_del_gateway_chassis, nbctl_lrp_del_gateway_chassis,
      NULL, "", RW },
    { "lrp-get-gateway-chassis", 1, 1, "PORT",
      nbctl_pre_lrp_get_gateway_chassis, nbctl_lrp_get_gateway_chassis,
      NULL, "", RO },
    { "lrp-del", 1, 1, "PORT", nbctl_pre_lrp_del, nbctl_lrp_del,
      NULL, "--if-exists", RW },
    { "lrp-list", 1, 1, "ROUTER", nbctl_pre_lrp_list, nbctl_lrp_list,
      NULL, "", RO },
    { "lrp-set-enabled", 2, 2, "PORT STATE", nbctl_pre_lrp_enabled,
      nbctl_lrp_set_enabled, NULL, "", RW },
    { "lrp-get-enabled", 1, 1, "PORT", nbctl_pre_lrp_enabled,
      nbctl_lrp_get_enabled, NULL, "", RO },
    { "lrp-set-redirect-type", 2, 2, "PORT TYPE",
      nbctl_pre_lrp_redirect_type, nbctl_lrp_set_redirect_type,
      NULL, "", RW },
    { "lrp-get-redirect-type", 1, 1, "PORT", nbctl_pre_lrp_redirect_type,
      nbctl_lrp_get_redirect_type, NULL, "", RO },

    /* logical router route commands. */
    { "lr-route-add", 3, 4, "ROUTER PREFIX NEXTHOP [PORT]",
      nbctl_pre_lr_route_add, nbctl_lr_route_add, NULL,
      "--may-exist,--ecmp,--ecmp-symmetric-reply,--override-connected,"
      "--policy=,--route-table=,--bfd?", RW },
    { "lr-route-del", 1, 4, "ROUTER [PREFIX [NEXTHOP [PORT]]]",
      nbctl_pre_lr_route_del, nbctl_lr_route_del, NULL,
      "--if-exists,--policy=,--route-table=", RW },
    { "lr-route-list", 1, 1, "ROUTER", nbctl_pre_lr_route_list,
      nbctl_lr_route_list, NULL, "--route-table=", RO },

    /* Policy commands */
    { "lr-policy-add", 4, INT_MAX,
     "ROUTER PRIORITY MATCH ACTION [NEXTHOP] [OPTIONS - KEY=VALUE ...]",
     nbctl_pre_lr_policy_add, nbctl_lr_policy_add, NULL,
     "--may-exist,--bfd?,--chain=,--output-port=", RW },
    { "lr-policy-del", 1, 3, "ROUTER [{PRIORITY | UUID} [MATCH]]",
      nbctl_pre_lr_policy_del, nbctl_lr_policy_del, NULL,
      "--if-exists,--chain=", RW },
    { "lr-policy-list", 1, 1, "ROUTER", nbctl_pre_lr_policy_list,
      nbctl_lr_policy_list, NULL, "", RO },

    /* NAT commands. */
    { "lr-nat-add", 4, 7,
      "ROUTER TYPE EXTERNAL_IP LOGICAL_IP"
      "[LOGICAL_PORT EXTERNAL_MAC] [EXTERNAL_PORT_RANGE]",
      nbctl_pre_lr_nat_add, nbctl_lr_nat_add,
      NULL, "--name=,--may-exist,--stateless,--portrange,--add-route,"
      "--gateway-port=,--priority=,--match=", RW },
    { "lr-nat-del", 1, 4, "ROUTER [TYPE [IP] [GATEWAY_PORT]]",
      nbctl_pre_lr_nat_del, nbctl_lr_nat_del, NULL,
      "--if-exists,--match=,--name=", RW },
    { "lr-nat-list", 1, 1, "ROUTER", nbctl_pre_lr_nat_list,
      nbctl_lr_nat_list, NULL, "", RO },
    { "lr-nat-update-ext-ip", 4, 4, "ROUTER TYPE IP ADDRESS_SET",
      nbctl_pre_lr_nat_set_ext_ips, nbctl_lr_nat_set_ext_ips,
      NULL, "--is-exempted", RW},
    /* load balancer commands. */
    { "lb-add", 3, 5, "LB VIP[:PORT] IP[:PORT]... [PROTOCOL] [ADDRESS_FAMILY]",
      nbctl_pre_lb_add, nbctl_lb_add, NULL,
      "--may-exist,--add-duplicate,--reject,--event,--add-route,--template",
      RW },
    { "lb-del", 1, 2, "LB [VIP]", nbctl_pre_lb_del, nbctl_lb_del, NULL,
        "--if-exists", RW },
    { "lb-list", 0, 1, "[LB]", nbctl_pre_lb_list, nbctl_lb_list, NULL, "", RO },
    { "lr-lb-add", 2, 2, "ROUTER LB", nbctl_pre_lr_lb_add,
      nbctl_lr_lb_add, NULL, "--may-exist", RW },
    { "lr-lb-del", 1, 2, "ROUTER [LB]", nbctl_pre_lr_lb_del,
      nbctl_lr_lb_del, NULL, "--if-exists", RW },
    { "lr-lb-list", 1, 1, "ROUTER", nbctl_pre_lr_lb_list,
      nbctl_lr_lb_list, NULL, "", RO },
    { "ls-lb-add", 2, 2, "SWITCH LB", nbctl_pre_ls_lb_add,
      nbctl_ls_lb_add, NULL, "--may-exist", RW },
    { "ls-lb-del", 1, 2, "SWITCH [LB]", nbctl_pre_ls_lb_del,
      nbctl_ls_lb_del, NULL, "--if-exists", RW },
    { "ls-lb-list", 1, 1, "SWITCH", nbctl_pre_ls_lb_list, nbctl_ls_lb_list,
      NULL, "", RO },

    /* DHCP_Options commands */
    {"dhcp-options-create", 1, INT_MAX, "CIDR [EXTERNAL:IDS]",
     NULL, nbctl_dhcp_options_create, NULL, "", RW },
    {"dhcp-options-del", 1, 1, "DHCP_OPT_UUID", nbctl_pre_dhcp_options_del,
     nbctl_dhcp_options_del, NULL, "", RW},
    {"dhcp-options-list", 0, 0, "", nbctl_pre_dhcp_options_list,
     nbctl_dhcp_options_list, NULL, "", RO},
    {"dhcp-options-set-options", 1, INT_MAX, "DHCP_OPT_UUID KEY=VALUE [KEY=VALUE]...",
    nbctl_pre_dhcp_options_options, nbctl_dhcp_options_set_options,
    NULL, "", RW },
    {"dhcp-options-get-options", 1, 1, "DHCP_OPT_UUID",
     nbctl_pre_dhcp_options_options, nbctl_dhcp_options_get_options,
     NULL, "", RO },

    /* Control plane protection commands */
    {"copp-add", 3, 3, "NAME PROTO METER", nbctl_pre_copp,
      nbctl_copp_add, NULL, "", RW},
    {"copp-del", 1, 2, "NAME [PROTO]", nbctl_pre_copp,
      nbctl_copp_del, NULL, "", RW},
    {"copp-list", 1, 1, "NAME", nbctl_pre_copp, nbctl_copp_list,
      NULL, "", RO},
    {"ls-copp-add", 2, 2, "NAME SWITCH", nbctl_pre_copp,
      nbctl_ls_copp_add, NULL, "", RW},
    {"lr-copp-add", 2, 2, "NAME ROUTER", nbctl_pre_copp,
     nbctl_lr_copp_add, NULL, "", RW},

    /* Connection commands. */
    {"get-connection", 0, 0, "", pre_connection, cmd_get_connection, NULL, "", RO},
    {"del-connection", 0, 0, "", pre_connection, cmd_del_connection, NULL, "", RW},
    {"set-connection", 1, INT_MAX, "TARGET...", pre_connection, cmd_set_connection,
     NULL, "--inactivity-probe=", RW},

    /* SSL/TLS commands. */
    {"get-ssl", 0, 0, "", pre_cmd_get_ssl, cmd_get_ssl, NULL, "", RO},
    {"del-ssl", 0, 0, "", pre_cmd_del_ssl, cmd_del_ssl, NULL, "", RW},
    {"set-ssl", 3, 6,
        "PRIVATE-KEY CERTIFICATE CA-CERT"
        " [SSL-PROTOS [SSL-CIPHERS [SSL-CIPHERSUITES]]]",
        pre_cmd_set_ssl, cmd_set_ssl, NULL, "--bootstrap", RW},

    /* Port Group Commands */
    {"pg-add", 1, INT_MAX, "", cmd_pre_pg_add, cmd_pg_add, NULL, "", RW },
    {"pg-set-ports", 2, INT_MAX, "", cmd_pre_pg_set_get_ports,
     cmd_pg_set_ports, NULL, "", RW },
    {"pg-del", 1, 1, "", cmd_pre_pg_del, cmd_pg_del, NULL, "", RW },
    {"pg-get-ports", 1, 1, "PORT_GROUP", cmd_pre_pg_set_get_ports,
     cmd_pg_get_ports, NULL, "", RO },

    /* HA chassis group commands. */
    {"ha-chassis-group-add", 1, 1, "[CHASSIS GROUP]",
     NULL, cmd_ha_ch_grp_add, NULL, "", RW },
    {"ha-chassis-group-del", 1, 1, "[CHASSIS GROUP]",
     pre_ha_ch_grp_del, cmd_ha_ch_grp_del, NULL, "", RW },
    {"ha-chassis-group-list", 0, 1, "[CHASSIS GROUP]",
     pre_ha_ch_grp_list, cmd_ha_ch_grp_list, NULL, "", RO },
    {"ha-chassis-group-add-chassis", 3, 3, "[CHASSIS GROUP]",
     pre_ha_ch_grp_add_chassis, cmd_ha_ch_grp_add_chassis, NULL, "", RW },
    {"ha-chassis-group-remove-chassis", 2, 2, "[CHASSIS GROUP]",
     pre_ha_ch_grp_remove_chassis, cmd_ha_ch_grp_remove_chassis, NULL, "", RW },
    {"ha-chassis-group-set-chassis-prio", 3, 3, "[CHASSIS GROUP]",
     pre_ha_ch_grp_set_chassis_prio, cmd_ha_ch_grp_set_chassis_prio, NULL,
     "", RW },

    /* Static_MAC_Binding commands */
    { "static-mac-binding-add", 3, 3, "LOGICAL_PORT IP MAC",
      nbctl_pre_static_mac_binding, nbctl_static_mac_binding_add, NULL,
      "--may-exist", RW },
    { "static-mac-binding-del", 2, 2, "LOGICAL_PORT IP",
      nbctl_pre_static_mac_binding, nbctl_static_mac_binding_del, NULL,
      "--if-exists", RW },
    { "static-mac-binding-list", 0, 0, "",
      nbctl_pre_static_mac_binding, nbctl_static_mac_binding_list, NULL,
      "", RO },

    /* Health Check commands */
    {"lsp-hc-add", 4, 5, "PORT PROTOCOL SRC_IP [DST_PORT] ADDRESS",
     nbctl_pre_lsp_health_check_add, nbctl_lsp_health_check_add,
     NULL, "", RW },
    {"lsp-hc-del", 1, INT_MAX, "PORT [HC_UUID]",
     nbctl_pre_lsp_health_check_del, nbctl_lsp_health_check_del,
     NULL, "", RW },
    {"lsp-hc-list", 1, 1, "PORT", nbctl_pre_lsp_health_check_list,
     nbctl_lsp_health_check_list, NULL, "", RW },

    {NULL, 0, 0, NULL, NULL, NULL, NULL, "", RO},
};

int
main(int argc, char *argv[])
{
    struct ovn_dbctl_options dbctl_options = {
        .db_version = nbrec_get_db_version(),
        .default_db = default_nb_db(),
        .allow_wait = true,

        .options_env_var_name = "OVN_NBCTL_OPTIONS",
        .daemon_env_var_name = "OVN_NB_DAEMON",

        .idl_class = &nbrec_idl_class,
        .tables = tables,
        .cmd_show_table = NULL,
        .commands = nbctl_commands,

        .usage = nbctl_usage,
        .add_base_prerequisites = nbctl_add_base_prerequisites,
        .pre_execute = nbctl_pre_execute,
        .post_execute = nbctl_post_execute,
        .get_inactivity_probe = get_inactivity_probe,

        .ctx_create = nbctl_ctx_create,
        .ctx_destroy = nbctl_ctx_destroy,
    };

    return ovn_dbctl_main(argc, argv, &dbctl_options);
}
