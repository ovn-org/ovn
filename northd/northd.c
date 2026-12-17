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

#include <stdlib.h>
#include <stdio.h>

#include "aging.h"
#include "debug.h"
#include "bitmap.h"
#include "coverage.h"
#include "dirs.h"
#include "en-meters.h"
#include "en-port-group.h"
#include "ipam.h"
#include "openvswitch/dynamic-string.h"
#include "hash.h"
#include "hmapx.h"
#include "openvswitch/hmap.h"
#include "openvswitch/json.h"
#include "ovn/lex.h"
#include "lb.h"
#include "lib/chassis-index.h"
#include "lib/ip-mcast-index.h"
#include "lib/copp.h"
#include "lib/mcast-group-index.h"
#include "lib/ovn-l7.h"
#include "lib/ovn-nb-idl.h"
#include "lib/ovn-sb-idl.h"
#include "lib/ovn-util.h"
#include "lib/lb.h"
#include "lflow-mgr.h"
#include "memory.h"
#include "northd.h"
#include "en-global-config.h"
#include "en-group-ecmp-route.h"
#include "en-lb-data.h"
#include "en-lr-nat.h"
#include "en-lr-stateful.h"
#include "en-ls-stateful.h"
#include "en-multicast.h"
#include "en-sampling-app.h"
#include "en-datapath-logical-switch.h"
#include "en-datapath-logical-router.h"
#include "lib/ovn-parallel-hmap.h"
#include "ovn/actions.h"
#include "ovn/features.h"
#include "ovn/logical-fields.h"
#include "packets.h"
#include "simap.h"
#include "smap.h"
#include "sset.h"
#include "svec.h"
#include "stopwatch.h"
#include "lib/stopwatch-names.h"
#include "stream.h"
#include "timeval.h"
#include "util.h"
#include "uuid.h"
#include "ovs-thread.h"
#include "openvswitch/vlog.h"

VLOG_DEFINE_THIS_MODULE(northd);

static bool controller_event_en;


static bool check_lsp_is_up;

static bool install_ls_lb_from_router;

/* Use common zone for SNAT and DNAT if this option is set to "true". */
static bool use_common_zone = false;

/* If this option is 'true' northd will make use of ct.inv match fields.
 * Otherwise, it will avoid using it.  The default is true. */
static bool use_ct_inv_match = true;

/* If this option is 'true' northd will flag the related ACL flows to use
 * connection tracking fields to properly handle IP fragments. By default this
 * option is set to 'false'.
 */
static bool acl_ct_translation = false;

/* If this option is 'true' northd will implicitly add a lowest-priority
 * drop rule in the ACL stage of logical switches that have at least one
 * ACL.
 */
static bool default_acl_drop;

/* If this option is 'true' northd will use limited 24-bit space for datapath
 * and ports tunnel key allocation (12 bits for each instead of default 16). */
static bool vxlan_mode;

#define MAX_OVN_TAGS 4096

#define MAX_OVN_NF_GROUP_IDS 256

/* Due to various hard-coded priorities need to implement ACLs, the
 * northbound database supports a smaller range of ACL priorities than
 * are available to logical flows.  This value is added to an ACL
 * priority to determine the ACL's logical flow priority. */
#define OVN_ACL_PRI_OFFSET 1000

/* Default logical flows for mirroring are added with the priority described
 * below, in the case of mirroring rules specified in the northbound database
 * this value will also be added to the priority. */
#define OVN_LPORT_MIRROR_OFFSET 100

/* Register definitions specific to switches. */
#define REGBIT_CONNTRACK_DEFRAG   "reg0[0]"
#define REGBIT_CONNTRACK_COMMIT   "reg0[1]"
#define REGBIT_CONNTRACK_NAT      "reg0[2]"
#define REGBIT_DHCP_OPTS_RESULT   "reg0[3]"
#define REGBIT_DNS_LOOKUP_RESULT  "reg0[4]"
#define REGBIT_ND_RA_OPTS_RESULT  "reg0[5]"
#define REGBIT_HAIRPIN            "reg0[6]"
#define REGBIT_ACL_HINT_ALLOW_NEW "reg0[7]"
#define REGBIT_ACL_HINT_ALLOW     "reg0[8]"
#define REGBIT_ACL_HINT_DROP      "reg0[9]"
#define REGBIT_ACL_HINT_BLOCK     "reg0[10]"
#define REGBIT_LKUP_FDB           "reg0[11]"
#define REGBIT_HAIRPIN_REPLY      "reg0[12]"
#define REGBIT_ACL_LABEL          "reg0[13]"
#define REGBIT_FROM_RAMP          "reg0[14]"
#define REGBIT_PORT_SEC_DROP      "reg0[15]"
#define REGBIT_ACL_STATELESS      "reg0[16]"
#define REGBIT_ACL_HINT_ALLOW_REL "reg0[17]"
#define REGBIT_FROM_ROUTER_PORT   "reg0[18]"
#define REGBIT_IP_FRAG            "reg0[19]"
#define REGBIT_ACL_PERSIST_ID     "reg0[20]"
#define REGBIT_ACL_HINT_ALLOW_PERSISTED "reg0[21]"
#define REGBIT_LKUP_FDB_DL_INNER  "reg0[22]"

/* Register definitions for switches and routers. */

/* Registers used for LB Affinity.
 * These registers contain different values depending on the context.
 *
 * On new sessions, these registers contain:
 * - REG_LB_IPV4: The load balancer IPv4 VIP.
 * - REG_LB_IPV6: The load balancer IPv6 VIP.
 * - REG_LB_PORT: The load balancer VIP port.
 *
 * On established sessions, these registers contain:
 * - REG_LB_IPV4: The selected load balancer backend IPv4 address.
 * - REG_LB_IPV6: The selected load balancer backend IPv6 address.
 * - REG_LB_PORT: The selected load balancer backend port.
 * */
#define REG_LB_IPV4 "reg4"
#define REG_LB_IPV6 "xxreg1"
#define REG_LB_PORT "reg2[0..15]"
#define REG_CT_TP_DST "reg1[0..15]"
#define REG_CT_PROTO "reg1[16..23]"
#define REG_IDX_LB_STATELESS "reg1[0..15]"

/* Registers for ACL evaluation */
#define REGBIT_ACL_VERDICT_ALLOW "reg8[16]"
#define REGBIT_ACL_VERDICT_DROP "reg8[17]"
#define REGBIT_ACL_VERDICT_REJECT "reg8[18]"
#define REGBIT_ACL_OBS_STAGE "reg8[19..20]"
#define REG_ACL_TIER "reg8[30..31]"

/* Logical switch registers for network function */
#define REGBIT_NF_ENABLED         "reg8[21]"
#define REGBIT_NF_ORIG_DIR        "reg8[22]"
#define REGBIT_NF_EGRESS_LOOPBACK "reg8[23]"
/* Set on a post-NF packet flowing back out its original ingress port;
 * such packets are dropped. */
#define REGBIT_NF_LOOKUP_HIT      "reg8[24]"
/* Register to store the network function group id */
#define REG_NF_GROUP_ID           "reg0[22..29]"
/* REG_NF_ID overrides REG_NF_GROUP_ID in the pre_network_function stage. */
#define REG_NF_ID                 "reg0[22..29]"

enum acl_observation_stage {
    ACL_OBS_FROM_LPORT          = 0,
    ACL_OBS_FROM_LPORT_AFTER_LB = 1,
    ACL_OBS_TO_LPORT            = 2,
    ACL_OBS_STAGE_MAX
};

/* enum acl_observation_stage_t values must fit in the 2 bits of
 * REGBIT_ACL_OBS_STAGE .*/
BUILD_ASSERT_DECL(ACL_OBS_STAGE_MAX < (1 << 2));

/* Indicate that this packet has been recirculated using egress
 * loopback.  This allows certain checks to be bypassed, such as a
 * logical router dropping packets with source IP address equals
 * one of the logical router's own IP addresses. */
#define REGBIT_EGRESS_LOOPBACK  "reg9[0]"
/* Register to store the result of check_pkt_larger action. */
/* This register is also used by ovn-controller in
 * OFTABLE_OUTPUT_LARGE_PKT_DETECT table, for a similar goal. */
#define REGBIT_PKT_LARGER        "reg9[1]"
#define REGBIT_LOOKUP_NEIGHBOR_RESULT "reg9[2]"
#define REGBIT_LOOKUP_NEIGHBOR_IP_RESULT "reg9[3]"
#define REGBIT_DST_NAT_IP_LOCAL "reg9[4]"
#define REGBIT_EVPN_LOOKUP_MAC "reg9[5]"
#define REGBIT_KNOWN_LB_SESSION "reg9[6]"
#define REGBIT_DHCP_RELAY_REQ_CHK "reg9[7]"
#define REGBIT_DHCP_RELAY_RESP_CHK "reg9[8]"
#define REGBIT_NEXTHOP_IS_IPV4    "reg9[9]"
/* Register bit to store whether we need to commit this ECMP symmetric
 * reply processed packet after resolving its next-hop MAC address. */
#define REGBIT_NEEDS_ECMP_STATEFUL_COMMIT "reg9[10]"

/* Register to store the eth address associated to a router port for packets
 * received in S_ROUTER_IN_ADMISSION.
 */
#define REG_INPORT_ETH_ADDR "xreg0[0..47]"

/* Register for ECMP bucket selection. */
#define REG_ECMP_GROUP_ID       "reg8[0..15]"
#define REG_ECMP_MEMBER_ID      "reg8[16..31]"

/* Registers used for routing. */
#define REG_NEXT_HOP_IPV4 "reg0"
#define REG_NEXT_HOP_IPV6 "xxreg0"
#define REG_SRC_IPV4 "reg5"
#define REG_SRC_IPV6 "xxreg1"
#define REG_DHCP_RELAY_DIP_IPV4 "reg2"
#define REG_POLICY_CHAIN_ID "reg9[16..31]"
#define REG_ROUTE_TABLE_ID "reg7"

/* Registers used for pasing observability information for switches:
 * domain and point ID. */
#define REG_OBS_POINT_ID_NEW "reg3"
#define REG_OBS_POINT_ID_EST "reg9"
#define REG_OBS_COLLECTOR_ID_NEW "reg8[0..7]"
#define REG_OBS_COLLECTOR_ID_EST "reg8[8..15]"

/* Register used for storing persistent ACL IDs */
#define REG_ACL_ID "reg2[16..31]"

/* Register used for storing the ct_state in the router pipeline and
 * ct_saved_state helpers, matching the ct_state bits definitions from
 * ovs-fields(7). */
#define REG_CT_STATE "reg4[0..7]"

static const char *reg_ct_state[] = {
#define CS_STATE(ENUM, INDEX, NAME) \
    [CS_##ENUM] = "reg4[" #INDEX "]",

    CS_STATES
#undef CS_STATE
};

/* Register used for storing tunnel openflow interface id, in a Logical Switch.
 * Must match the MFF_LOG_TUN_OFPORT in logical-fields.h */
#define REG_TUN_OFPORT "reg5[16..31]"

/* Register used for temporarily store ECMP eth.src to avoid masked ct_label
 * access. It doesn't really occupy registers because the content of the
 * register is saved to stack and then restored in the same flow.
 * Note: the bits must match ct_label.ecmp_reply_eth defined in
 * logical-fields.c */
#define REG_ECMP_ETH_FULL "xxreg1"
#define REG_ECMP_ETH_FIELD REG_ECMP_ETH_FULL "[" \
    OVN_CT_STR(OVN_CT_ECMP_ETH_1ST_BIT) \
    ".." \
    OVN_CT_STR(OVN_CT_ECMP_ETH_END_BIT) "]"

#define FLAGBIT_NOT_VXLAN "flags[1] == 0"

/*
 * OVS register usage:
 *
 * Logical Switch pipeline:
 * +----+----------------------------------------------+---+-----------------------------------+
 * | R0 |     REGBIT_{CONNTRACK/DHCP/DNS}              |   |                                   |
 * |    |     REGBIT_{HAIRPIN/HAIRPIN_REPLY}           |   |                                   |
 * |    | REGBIT_ACL_HINT_{ALLOW_NEW/ALLOW/DROP/BLOCK} |   |                                   |
 * |    |     REGBIT_ACL_{LABEL/STATELESS}             |   |                                   |
 * |    |     REG_NF_GROUP_ID (22..29)                 |   |                                   |
 * |    |     (>= ACL_EVAL* && <= PRE_NF*)             |   |                                   |
 * |    |     REG_NF_ID (22..29)                       |   |                                   |
 * |    |     (> PRE_NF* && <= NF*)                    |   |                                   |
 * +----+----------------------------------------------+   |                                   |
 * | R1 |       REG_CT_TP_DST (0..15)                  |   |                                   |
 * |    |       REG_CT_PROTO (16..23)                  |   |                                   |
 * |    |   (>= IN_CT_EXTRACT && <= IN_LB_AFF_LEARN)   | X |                                   |
 * |    |       remote_outport                         | X |                                   |
 * |    |   (>= L2_LKUP && <= L2_UNKNOWN)              | R |                                   |
 * +----+----------------------------------------------+ E |                                   |
 * | R2 |                 REG_LB_PORT                  | G |                                   |
 * |    |  (>= IN_PRE_STATEFUL && <= IN_LB_AFF_LEARN)  | 0 |                                   |
 * |    |                 REG_ACL_ID                   |   |                                   |
 * |    |      (>= ACL_IN_EVAL && <= IN_STATEFUL)      |   |                                   |
 * |    |     (>= ACL_OUT_EVAL && <= OUT_STATEFUL)     |   |                                   |
 * +----+----------------------------------------------+   |                                   |
 * | R3 |             OBS_POINT_ID_NEW                 |   |                                   |
 * |    |       (>= ACL_EVAL* && <= ACL_ACTION*)       |   |                                   |
 * +----+----------------------------------------------+---+-----------------------------------+
 * | R4 |                 REG_LB_IPV4                  |   |                                   |
 * | R4 |    (>= IN_PRE_STATEFUL && <= IN_HAIRPIN)     | X |                                   |
 * +----+----------------------------------------------+ X |           REG_LB_IPV6             |
 * | R5 |           REG_TUN_OFPORT (16..31)            | R |      (>= IN_PRE_STATEFUL &&       |
 * +----+----------------------------------------------+ E |       <= IN_HAIRPIN)              |
 * | R6 |                   UNUSED                     | G |                                   |
 * +----+----------------------------------------------+ 1 |                                   |
 * | R7 |                   UNUSED                     |   |                                   |
 * +----+----------------------------------------------+---+-----------------------------------+
 * | R8 |           REG_OBS_COLLECTOR_ID_NEW           | X |                                   |
 * |    |           REG_OBS_COLLECTOR_ID_EST           | R |                                   |
 * |    |       (>= ACL_EVAL* && <= ACL_ACTION*)       | E |                                   |
 * |    | REGBIT_NF_{ENABLED/ORIG_DIR/                 | G |                                   |
 * |    |            EGRESS_LOOPBACK}                  | 4 |                                   |
 * |    |       (>= ACL_EVAL* && <= NF*)               |   |                                   |
 * |    | REGBIT_NF_LOOKUP_HIT                         |   |                                   |
 * |    |     (>= OUT_PRE_ACL && <= OUT_CHECK_PORT_SEC)|   |                                   |
 * +----+----------------------------------------------+   +-----------------------------------+
 * | R9 |              OBS_POINT_ID_EST                |   |                                   |
 * |    |       (>= ACL_EVAL* && <= ACL_ACTION*)       |   |                                   |
 * +----+----------------------------------------------+---+-----------------------------------+
 *
 * Logical Router pipeline:
 * +-----+---------------------------+---+-----------------+---+------------------------------------+
 * | R0  | REGBIT_ND_RA_OPTS_RESULT  |   |                 |   |                                    |
 * |     |   (= IN_ND_RA_OPTIONS)    | X |                 |   |                                    |
 * |     |      NEXT_HOP_IPV4        | R |                 |   |                                    |
 * |     |   (>= IN_IP_ROUTING)      | E | INPORT_ETH_ADDR | X |                                    |
 * +-----+---------------------------+ G |   (< IP_INPUT)  | X |                                    |
 * | R1  |     REG_CT_TP_DST (0..15) | 0 |                 | R |                                    |
 * |     |     REG_CT_PROTO (16..23) |   |                 | E |  NEXT_HOP_IPV6 (>= IN_IP_ROUTING)  |
 * |     |   (>= IN_CT_EXTRACT &&    |   |                 | G |                                    |
 * |     |    <= IN_LB_AFF_LEARN)    |   |                 |   |                                    |
 * +-----+---------------------------+---+-----------------+---+------------------------------------+
 * | R2  |  REG_DHCP_RELAY_DIP_IPV4  |   |                 | 0 |                                    |
 * |     |       REG_LB_PORT         | X |                 | 0 |                                    |
 * |     | (>= IN_LB_AFF_CHECK       | R |                 |   |                                    |
 * |     |  <= IN_LB_AFF_LEARN)      | E |                 |   |                                    |
 * +-----+---------------------------+ G |     UNUSED      |   |                                    |
 * | R3  |        UNUSED             | 1 |                 |   |                                    |
 * |     |                           |   |                 |   |                                    |
 * +-----+---------------------------+---+-----------------+---+------------------------------------+
 * |     |        REG_LB_IPV4        |   |                 |   |                                    |
 * | R4  |  (>= IN_LB_AFF_CHECK &&   |   |                 |   |                                    |
 * |     |   <= IN_LB_AFF_LEARN)     |   |                 |   |                                    |
 * |     |        REG_CT_STATE       | X |                 |   |                                    |
 * |     |  (>= IN_CHK_PKT_LEN &&    | R |     UNUSED      |   |                                    |
 * |     |   <= IN_LARGER_PKTS)      | R |                 |   |                                    |
 * +-----+---------------------------+ E |                 | X |                                    |
 * | R5  |  SRC_IPV4 for ARP-REQ     | G |                 | X |            REG_LB_IPV6             |
 * |     |      (>= IP_INPUT)        | 2 |                 | R |        (>= IN_LB_AFF_CHECK &&      |
 * +-----+---------------------------+---+-----------------+ E |         <= IN_LB_AFF_LEARN)        |
 * | R6  |        UNUSED             | X |                 | G |                                    |
 * |     |                           | R |                 | 1 |                                    |
 * +-----+---------------------------+ E |     UNUSED      |   |                                    |
 * | R7  |      ROUTE_TABLE_ID       | G |                 |   |                                    |
 * |     | (>= IN_IP_ROUTING_PRE &&  | 3 |                 |   |                                    |
 * |     |  <= IN_IP_ROUTING)        |   |                 |   |                                    |
 * +-----+---------------------------+---+-----------------+---+------------------------------------+
 * | R8  |     ECMP_GROUP_ID         |   |                 |
 * |     |     ECMP_MEMBER_ID        |   |                 |
 * |     |                           | X |                 |
 * +-----+---------------------------+ R |                 |
 * |     | REGBIT_{                  | E |                 |
 * |     |   EGRESS_LOOPBACK/        | G |     UNUSED      |
 * | R9  |   PKT_LARGER/             | 4 |                 |
 * |     |   LOOKUP_NEIGHBOR_RESULT/ |   |                 |
 * |     |   SKIP_LOOKUP_NEIGHBOR/   |   |                 |
 * |     |REGBIT_DHCP_RELAY_REQ_CHK/ |   |                 |
 * |     |REGBIT_DHCP_RELAY_RESP_CHK |   |                 |
 * |     |REGBIT_NEXTHOP_IS_IPV4}    |   |                 |
 * +-----+---------------------------+---+-----------------+
 *
 */

/*
 * Route offsets implement logic to prioritize traffic for routes with
 * same ip_prefix values:
 *  1. High-priority static routes,
 *     (override-connected option is set), including ic-learned with
 *     override-connected option set to true.
 *  2. ic-learned connected routes with route_table set.
 *  3. connected routes, including ic-learned.
 *  4. static routes, including ic-learned.
 *  5. routes synthesized from connected-neighbour
 *     dynamic-routing-redistribute={lb,nat}.
 *  6. routes learned from the outside via ovn-controller (e.g. bgp)
 *  7. (lowest priority) src-ip routes */
#define ROUTE_PRIO_OFFSET_MULTIPLIER 12
#define ROUTE_PRIO_OFFSET_PRIORITY_STATIC 10
#define ROUTE_PRIO_OFFSET_IC_LEARNED_CONNECTED_WITH_TABLEID 8
#define ROUTE_PRIO_OFFSET_CONNECTED 6
#define ROUTE_PRIO_OFFSET_STATIC 4
#define ROUTE_PRIO_OFFSET_REDISTRIBUTE 3
#define ROUTE_PRIO_OFFSET_LEARNED 2

#define ROUTE_PRIO_BASE_SHIFT ((MAX_PREFIX_LEN + 1) * \
                              ROUTE_PRIO_OFFSET_MULTIPLIER)

/* ovn_stages used by northd for logical switches and logical routers.
 * The first three components are combined to form the constant stage's
 * struct name, e.g. S_SWITCH_IN_PORT_SEC_L2, S_ROUTER_OUT_DELIVERY.
 */
#define PIPELINE_STAGE(DP_TYPE, PIPELINE, STAGE, TABLE, NAME)   \
    static const struct ovn_stage T_##DP_TYPE##_##PIPELINE##_##STAGE = {   \
        DP_##DP_TYPE, P_##PIPELINE, TABLE, NAME                       \
    };                                                                \
    static const struct ovn_stage *S_##DP_TYPE##_##PIPELINE##_##STAGE = \
        &T_##DP_TYPE##_##PIPELINE##_##STAGE;
    PIPELINE_STAGES
#undef PIPELINE_STAGE

/* Count how many switch/router pipeline stages we have and check
 * that LOG_PIPELINE_INGRESS_LEN and LOG_PIPELINE_EGRESS_LEN
 * reflect reality. */
#define PIPELINE_STAGE(DP_TYPE, PIPELINE, STAGE, TABLE, NAME) \
    _COUNTER_##DP_TYPE##_##PIPELINE##_##STAGE,

#define PIPELINE_LEN_COUNTER(DP_TYPE, PIPELINE) \
    enum {                                      \
        DP_TYPE##_##PIPELINE##_PIPELINE_STAGES  \
        DP_TYPE##_##PIPELINE##_N_STAGES         \
    };

PIPELINE_LEN_COUNTER(SWITCH, IN)
PIPELINE_LEN_COUNTER(SWITCH, OUT)
PIPELINE_LEN_COUNTER(ROUTER, IN)
PIPELINE_LEN_COUNTER(ROUTER, OUT)
#undef PIPELINE_STAGE

BUILD_ASSERT_DECL(
    (size_t) SWITCH_IN_N_STAGES > (size_t) ROUTER_IN_N_STAGES
    ? LOG_PIPELINE_INGRESS_LEN == SWITCH_IN_N_STAGES
    : LOG_PIPELINE_INGRESS_LEN == ROUTER_IN_N_STAGES
);

BUILD_ASSERT_DECL(
    (size_t) SWITCH_OUT_N_STAGES > (size_t) ROUTER_OUT_N_STAGES
    ? LOG_PIPELINE_EGRESS_LEN == SWITCH_OUT_N_STAGES
    : LOG_PIPELINE_EGRESS_LEN == ROUTER_OUT_N_STAGES
);

BUILD_ASSERT_DECL(
    LOG_PIPELINE_EGRESS_LEN == SWITCH_OUT_N_STAGES ||
    LOG_PIPELINE_EGRESS_LEN == ROUTER_OUT_N_STAGES);

bool
ovn_stage_equal(const struct ovn_stage *a, const struct ovn_stage *b)
{
    return a->dp_type == b->dp_type &&
           a->pipeline == b->pipeline &&
           a->table == b->table;
}

static uint32_t
allocate_queueid(unsigned long *queue_id_bitmap)
{
    uint32_t queue_id = bitmap_scan(queue_id_bitmap, 0, 1,
                                    QDISC_MAX_QUEUE_ID + 1);
    if (queue_id == QDISC_MAX_QUEUE_ID + 1) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
        VLOG_WARN_RL(&rl, "all queue ids exhausted");
        return 0;
    }
    bitmap_set1(queue_id_bitmap, queue_id);

    return queue_id;
}

static inline bool
port_has_qos_params(const struct smap *opts)
{
    return (smap_get(opts, "qos_max_rate") || smap_get(opts, "qos_min_rate") ||
            smap_get(opts, "qos_burst"));
}


static void
init_mcast_port_info(struct mcast_port_info *mcast_info,
                     const struct nbrec_logical_switch_port *nbsp,
                     const struct nbrec_logical_router_port *nbrp)
{
    if (nbsp) {
        mcast_info->flood =
            smap_get_bool(&nbsp->options, "mcast_flood", false);
        mcast_info->flood_reports =
            smap_get_bool(&nbsp->options, "mcast_flood_reports",
                          false);
    } else if (nbrp) {
        /* We don't process multicast reports in any special way on logical
         * routers so just treat them as regular multicast traffic.
         */
        mcast_info->flood =
            smap_get_bool(&nbrp->options, "mcast_flood", false);
        mcast_info->flood_reports = mcast_info->flood;
    }
}

static bool
lb_has_vip(const struct nbrec_load_balancer *lb)
{
    return !smap_is_empty(&lb->vips);
}

static bool
lb_group_has_vip(const struct nbrec_load_balancer_group *lb_group)
{
    for (size_t i = 0; i < lb_group->n_load_balancer; i++) {
        if (lb_has_vip(lb_group->load_balancer[i])) {
            return true;
        }
    }
    return false;
}

static bool
ls_has_lb_vip(const struct ovn_datapath *od)
{
    for (size_t i = 0; i < od->nbs->n_load_balancer; i++) {
        if (lb_has_vip(od->nbs->load_balancer[i])) {
            return true;
        }
    }

    for (size_t i = 0; i < od->nbs->n_load_balancer_group; i++) {
        if (lb_group_has_vip(od->nbs->load_balancer_group[i])) {
            return true;
        }
    }
    return false;
}

static bool
lr_has_lb_vip(const struct ovn_datapath *od)
{
    for (size_t i = 0; i < od->nbr->n_load_balancer; i++) {
        if (lb_has_vip(od->nbr->load_balancer[i])) {
            return true;
        }
    }

    for (size_t i = 0; i < od->nbr->n_load_balancer_group; i++) {
        if (lb_group_has_vip(od->nbr->load_balancer_group[i])) {
            return true;
        }
    }
    return false;
}

bool
od_has_lb_vip(const struct ovn_datapath *od)
{
    if (od->nbs) {
        return ls_has_lb_vip(od);
    } else {
        return lr_has_lb_vip(od);
    }
}

static const char *
ovn_datapath_name(const struct sbrec_datapath_binding *sb)
{
    return smap_get_def(&sb->external_ids, "name", "");
}

/* Convert protocol string to protocol number string.
 * Returns the protocol number as a string for use in logical flows.
 * Valid protocol strings are "tcp", "udp", and "sctp".
 */
static const char *
get_protocol_number_str(const char *proto_str)
{
    if (!proto_str) {
        return "0";
    }

    if (!strcmp(proto_str, "tcp")) {
        return "6";    /* IPPROTO_TCP */
    } else if (!strcmp(proto_str, "udp")) {
        return "17";   /* IPPROTO_UDP */
    } else if (!strcmp(proto_str, "sctp")) {
        return "132";  /* IPPROTO_SCTP */
    }

    /* Default to 0 for unknown protocols */
    return "0";
}

/* A group of logical router datapaths which are connected - either
 * directly or indirectly.
 * Each logical router can belong to only one group. */
struct lrouter_group {
    struct ovn_datapath **router_dps;
    int n_router_dps;
    /* Set of ha_chassis_groups which are associated with the router dps. */
    struct sset ha_chassis_groups;
    /* Temporary storage for chassis references while computing HA groups. */
    struct hmapx tmp_ha_ref_chassis;
};

static void init_mcast_info_for_datapath(struct ovn_datapath *od);

static struct ovn_datapath *
ovn_datapath_create(struct hmap *datapaths, const struct uuid *key,
                    const struct nbrec_logical_switch *nbs,
                    const struct nbrec_logical_router *nbr,
                    const struct ovn_synced_datapath *sdp)
{
    struct ovn_datapath *od = xzalloc(sizeof *od);
    od->key = *key;
    od->sdp = sdp;
    od->nbs = nbs;
    od->nbr = nbr;
    hmap_init(&od->fdb_ports_tnlids);
    hmap_init(&od->port_tnlids);
    od->port_key_hint = 0;
    hmap_insert(datapaths, &od->key_node, uuid_hash(&od->key));
    od->lr_group = NULL;
    hmap_init(&od->ports);
    sset_init(&od->router_ips);
    od->ls_peers = VECTOR_EMPTY_INITIALIZER(struct ovn_datapath *);
    od->router_ports = VECTOR_EMPTY_INITIALIZER(struct ovn_port *);
    od->switch_ports = VECTOR_EMPTY_INITIALIZER(struct ovn_port *);
    od->l3dgw_ports = VECTOR_EMPTY_INITIALIZER(struct ovn_port *);
    od->localnet_ports = VECTOR_EMPTY_INITIALIZER(struct ovn_port *);
    od->lb_with_stateless_mode = false;
    od->ipam_info_initialized = false;
    od->is_distributed = false;
    od->tunnel_key = sdp->sb_dp->tunnel_key;
    init_mcast_info_for_datapath(od);
    od->datapath_lflows = lflow_ref_create();
    return od;
}

static void destroy_mcast_info_for_datapath(struct ovn_datapath *od);

static void
destroy_ports_for_datapath(struct ovn_datapath *od)
{
    ovs_assert(hmap_is_empty(&od->ports));
    hmap_destroy(&od->ports);
}

static void
ovn_datapath_destroy(struct ovn_datapath *od)
{
    if (od) {
        /* Don't remove od->list.  It is used within build_datapaths() as a
         * private list and once we've exited that function it is not safe to
         * use it. */
        ovn_destroy_tnlids(&od->fdb_ports_tnlids);
        ovn_destroy_tnlids(&od->port_tnlids);
        destroy_ipam_info(&od->ipam_info);
        vector_destroy(&od->router_ports);
        vector_destroy(&od->switch_ports);
        vector_destroy(&od->ls_peers);
        vector_destroy(&od->localnet_ports);
        vector_destroy(&od->l3dgw_ports);
        destroy_mcast_info_for_datapath(od);
        destroy_ports_for_datapath(od);
        sset_destroy(&od->router_ips);
        lflow_ref_destroy(od->datapath_lflows);
        free(od);
    }
}

static struct ovn_datapath *
ovn_datapath_find_(const struct hmap *datapaths,
                   const struct uuid *uuid)
{
    struct ovn_datapath *od;

    HMAP_FOR_EACH_WITH_HASH (od, key_node, uuid_hash(uuid), datapaths) {
        if (uuid_equals(uuid, &od->key)) {
            return od;
        }
    }
    return NULL;
}

const struct ovn_datapath *
ovn_datapath_find(const struct hmap *datapaths,
                  const struct uuid *uuid)
{
    return ovn_datapath_find_(datapaths, uuid);
}

struct ovn_datapath *
ovn_datapath_find_by_key(struct hmap *datapaths, uint32_t dp_key)
{
    struct ovn_datapath *od;

    HMAP_FOR_EACH (od, key_node, datapaths) {
        if (od->tunnel_key == dp_key) {
            return od;
        }
    }

    return NULL;
}

struct ovn_datapath *
ovn_datapath_from_sbrec_(const struct hmap *datapaths,
                         const struct sbrec_datapath_binding *sb)
{
    struct uuid key;

    if (!datapath_get_nb_uuid(sb, &key)) {
        return NULL;
    }

    struct ovn_datapath *od = ovn_datapath_find_(datapaths, &key);
    if (od && (od->sdp->sb_dp == sb)) {
        return od;
    }

    return NULL;
}

struct ovn_datapath *
ovn_datapath_from_sbrec(const struct hmap *ls_datapaths,
                        const struct hmap *lr_datapaths,
                        const struct sbrec_datapath_binding *sb)
{
    const struct hmap *dps;
    struct uuid key;
    const char *type;
    if (!datapath_get_nb_uuid_and_type(sb, &key, &type)) {
        return NULL;
    }

    if (!strcmp(type, "logical-switch")) {
        dps = ls_datapaths;
    } else if (!strcmp(type, "logical-router")) {
        dps = lr_datapaths;
    } else {
        return NULL;
    }

    if (!dps) {
        return NULL;
    }

    struct ovn_datapath *od = ovn_datapath_find_(dps, &key);
    if (od && (od->sdp->sb_dp == sb)) {
        return od;
    }

    return NULL;
}

static void
init_mcast_info_for_router_datapath(struct ovn_datapath *od)
{
    struct mcast_router_info *mcast_rtr_info = &od->mcast_info.rtr;

    mcast_rtr_info->relay = smap_get_bool(&od->nbr->options, "mcast_relay",
                                          false);
}

static void
init_mcast_info_for_switch_datapath(struct ovn_datapath *od)
{
    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;

    mcast_sw_info->enabled =
        smap_get_bool(&od->nbs->other_config, "mcast_snoop", false);
    mcast_sw_info->querier =
        smap_get_bool(&od->nbs->other_config, "mcast_querier", true);
    mcast_sw_info->flood_unregistered =
        smap_get_bool(&od->nbs->other_config, "mcast_flood_unregistered",
                      false);

    mcast_sw_info->table_size =
        smap_get_ullong(&od->nbs->other_config, "mcast_table_size",
                        OVN_MCAST_DEFAULT_MAX_ENTRIES);

    uint32_t idle_timeout =
        smap_get_ullong(&od->nbs->other_config, "mcast_idle_timeout",
                        OVN_MCAST_DEFAULT_IDLE_TIMEOUT_S);
    if (idle_timeout < OVN_MCAST_MIN_IDLE_TIMEOUT_S) {
        idle_timeout = OVN_MCAST_MIN_IDLE_TIMEOUT_S;
    } else if (idle_timeout > OVN_MCAST_MAX_IDLE_TIMEOUT_S) {
        idle_timeout = OVN_MCAST_MAX_IDLE_TIMEOUT_S;
    }
    mcast_sw_info->idle_timeout = idle_timeout;

    uint32_t query_interval =
        smap_get_ullong(&od->nbs->other_config, "mcast_query_interval",
                        mcast_sw_info->idle_timeout / 2);
    if (query_interval < OVN_MCAST_MIN_QUERY_INTERVAL_S) {
        query_interval = OVN_MCAST_MIN_QUERY_INTERVAL_S;
    } else if (query_interval > OVN_MCAST_MAX_QUERY_INTERVAL_S) {
        query_interval = OVN_MCAST_MAX_QUERY_INTERVAL_S;
    }
    mcast_sw_info->query_interval = query_interval;

    mcast_sw_info->eth_src =
        nullable_xstrdup(smap_get(&od->nbs->other_config, "mcast_eth_src"));
    mcast_sw_info->ipv4_src =
        nullable_xstrdup(smap_get(&od->nbs->other_config, "mcast_ip4_src"));
    mcast_sw_info->ipv6_src =
        nullable_xstrdup(smap_get(&od->nbs->other_config, "mcast_ip6_src"));

    mcast_sw_info->query_max_response =
        smap_get_ullong(&od->nbs->other_config, "mcast_query_max_response",
                        OVN_MCAST_DEFAULT_QUERY_MAX_RESPONSE_S);
}

static void
init_mcast_info_for_datapath(struct ovn_datapath *od)
{
    if (!od->nbr && !od->nbs) {
        return;
    }

    hmap_init(&od->mcast_info.group_tnlids);
    /* allocations start from hint + 1 */
    od->mcast_info.group_tnlid_hint = OVN_MIN_IP_MULTICAST - 1;

    if (od->nbs) {
        init_mcast_info_for_switch_datapath(od);
    } else {
        init_mcast_info_for_router_datapath(od);
    }
}

struct svc_monitors_map_data
svc_monitors_map_data_init(const struct hmap *local_svc_monitors_map,
                           const struct hmap *ic_learned_svc_monitors_map,
                           struct lflow_ref *ic_learned_svc_monitors_lflow_ref)
{
    return (struct svc_monitors_map_data) {
        .local_svc_monitors_map = local_svc_monitors_map,
        .ic_learned_svc_monitors_map = ic_learned_svc_monitors_map,
        .lflow_ref = ic_learned_svc_monitors_lflow_ref,
    };
}

static void
destroy_mcast_info_for_switch_datapath(struct ovn_datapath *od)
{
    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;

    free(mcast_sw_info->eth_src);
    free(mcast_sw_info->ipv4_src);
    free(mcast_sw_info->ipv6_src);
}

static void
destroy_mcast_info_for_datapath(struct ovn_datapath *od)
{
    if (!od->nbr && !od->nbs) {
        return;
    }

    if (od->nbs) {
        destroy_mcast_info_for_switch_datapath(od);
    }

    ovn_destroy_tnlids(&od->mcast_info.group_tnlids);
}

static void
store_mcast_info_for_switch_datapath(const struct sbrec_ip_multicast *sb,
                                     struct ovn_datapath *od)
{
    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;

    sbrec_ip_multicast_set_datapath(sb, od->sdp->sb_dp);
    sbrec_ip_multicast_set_enabled(sb, &mcast_sw_info->enabled, 1);
    sbrec_ip_multicast_set_querier(sb, &mcast_sw_info->querier, 1);
    sbrec_ip_multicast_set_table_size(sb, &mcast_sw_info->table_size, 1);
    sbrec_ip_multicast_set_idle_timeout(sb, &mcast_sw_info->idle_timeout, 1);
    sbrec_ip_multicast_set_query_interval(sb,
                                          &mcast_sw_info->query_interval, 1);
    sbrec_ip_multicast_set_query_max_resp(sb,
                                          &mcast_sw_info->query_max_response,
                                          1);

    if (mcast_sw_info->eth_src) {
        sbrec_ip_multicast_set_eth_src(sb, mcast_sw_info->eth_src);
    }

    if (mcast_sw_info->ipv4_src) {
        sbrec_ip_multicast_set_ip4_src(sb, mcast_sw_info->ipv4_src);
    }

    if (mcast_sw_info->ipv6_src) {
        sbrec_ip_multicast_set_ip6_src(sb, mcast_sw_info->ipv6_src);
    }
}

static enum dynamic_routing_redistribute_mode
parse_dynamic_routing_redistribute(
    const struct smap *options,
    enum dynamic_routing_redistribute_mode default_dynamic_mode,
    const char *nb_entity_name)
{
    char *save_ptr = NULL;
    enum dynamic_routing_redistribute_mode out = DRRM_NONE;

    const char *dynamic_routing_redistribute = smap_get(
        options, "dynamic-routing-redistribute");
    if (!dynamic_routing_redistribute) {
        return default_dynamic_mode;
    }

    char *tokstr = xstrdup(dynamic_routing_redistribute);
    for (char *token = strtok_r(tokstr, ",", &save_ptr);
         token != NULL;
         token = strtok_r(NULL, ",", &save_ptr)) {

        if (!strcmp(token, "connected")) {
            out |= DRRM_CONNECTED;
            continue;
        }
        if (!strcmp(token, "connected-as-host")) {
            /* Setting connected-as-host implies connected. */
            out |= DRRM_CONNECTED | DRRM_CONNECTED_AS_HOST;
            continue;
        }
        if (!strcmp(token, "static")) {
            out |= DRRM_STATIC;
            continue;
        }
        if (!strcmp(token, "nat")) {
            out |= DRRM_NAT;
            continue;
        }
        if (!strcmp(token, "lb")) {
            out |= DRRM_LB;
            continue;
        }
        if (!strcmp(token, "hub-spoke")) {
            out |= DRRM_IC_DYNAMIC;
            continue;
        }
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl,
                     "unknown dynamic-routing-redistribute option '%s' on %s",
                     token, nb_entity_name);
    }

    free(tokstr);
    return out;
}

static void
ods_build_array_index(struct ovn_datapaths *datapaths)
{
    sparse_array_init(&datapaths->dps, hmap_count(&datapaths->datapaths));
    /* Assign unique sequential indexes to all datapaths.  These are not
     * visible outside of the northd loop, so, unlike the tunnel keys, it
     * doesn't matter if they are different on every iteration. */
    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, &datapaths->datapaths) {
        ovs_assert(!sparse_array_add_at(&datapaths->dps, od, od->sdp->index));
        od->datapaths = datapaths;
    }
}

static void
ods_assign_array_index(struct ovn_datapaths *datapaths,
                       struct ovn_datapath *od)
{
    ovs_assert(!sparse_array_add_at(&datapaths->dps, od, od->sdp->index));
    od->datapaths = datapaths;
}

static void
init_ls_other_config(struct ovn_datapath *od)
{
    od->lb_with_stateless_mode =
        smap_get_bool(&od->nbs->other_config,
                      "enable-stateless-acl-with-lb", false);

    int64_t vni = ovn_smap_get_llong(&od->nbs->other_config,
                                     "dynamic-routing-vni", -1);
    od->has_evpn_vni = ovn_is_valid_vni(vni);
}

/* Initializes 'ls_datapaths' to contain a "struct ovn_datapath" for every
 * logical switch, and initializes 'lr_datapaths' to contain a
 * "struct ovn_datapath" for every logical router.
 */
static void
build_datapaths(const struct ovn_synced_logical_switch_map *ls_map,
                const struct ovn_synced_logical_router_map *lr_map,
                struct ovn_datapaths *ls_datapaths,
                struct ovn_datapaths *lr_datapaths)
{
    struct ovn_synced_logical_switch *ls;
    HMAP_FOR_EACH (ls, hmap_node, &ls_map->synced_switches) {
        struct ovn_datapath *od =
            ovn_datapath_create(&ls_datapaths->datapaths,
                                &ls->nb->header_.uuid,
                                ls->nb, NULL, ls->sdp);
        init_ipam_info_for_datapath(od);
        init_ls_other_config(od);
    }

    struct ovn_synced_logical_router *lr;
    HMAP_FOR_EACH (lr, hmap_node, &lr_map->synced_routers) {
        struct ovn_datapath *od =
            ovn_datapath_create(&lr_datapaths->datapaths,
                                &lr->nb->header_.uuid,
                                NULL, lr->nb, lr->sdp);
        if (smap_get(&od->nbr->options, "chassis")) {
            od->is_gw_router = true;
        }
        od->dynamic_routing = smap_get_bool(&od->nbr->options,
                                            "dynamic-routing", false);
        od->dynamic_routing_redistribute =
            parse_dynamic_routing_redistribute(&od->nbr->options, DRRM_NONE,
                                               od->nbr->name);
    }

    ods_build_array_index(ls_datapaths);
    ods_build_array_index(lr_datapaths);
}

static bool lsp_can_be_inc_processed(const struct nbrec_logical_switch_port *);

/* This function returns true if 'op' is a chassis resident
 * derived port. False otherwise.
 * There are 2 ways to check if 'op' is chassis resident port.
 *  1. op->sb->type is "chassisredirect"
 *  2. op->primary_port is not NULL.  If op->primary_port is set,
 *     it means 'op' is derived from the ovn_port op->primary_port.
 *
 * This function uses the (2) method as it doesn't involve strcmp().
 */
static bool
is_cr_port(const struct ovn_port *op)
{
    return op->primary_port;
}

/* Returns true for remote transit router bindings.  A patch binding may
 * retain its old remote chassis after requested-chassis changes, so the
 * binding type must also be checked. */
static bool
is_transit_router_port(const struct ovn_port *op)
{
    return op->nbrp &&
           !strcmp(op->sb->type, "remote") &&
           op->sb->chassis &&
           smap_get_bool(&op->sb->chassis->other_config, "is-remote", false);
}

static bool
is_mp_port(const struct ovn_port *op)
{
    return op->mirror_target_port;
}

void
destroy_routable_addresses(struct ovn_port_routable_addresses *ra)
{
    for (size_t i = 0; i < ra->n_addrs; i++) {
        destroy_lport_addresses(&ra->laddrs[i]);
    }
    free(ra->laddrs);
}

static char **get_nat_addresses(const struct ovn_port *op, size_t *n,
                                bool routable_only, bool include_lb_ips,
                                const struct lr_stateful_record *);

struct ovn_port_routable_addresses
get_op_addresses(const struct ovn_port *op,
                 const struct lr_stateful_record *lr_stateful_rec,
                 bool routable_only)
{
    size_t n;
    char **nats = get_nat_addresses(op, &n, routable_only, true,
                                    lr_stateful_rec);

    if (!nats) {
        return (struct ovn_port_routable_addresses) {
            .laddrs = NULL,
            .n_addrs = 0,
        };
    }

    struct lport_addresses *laddrs = xcalloc(n, sizeof(*laddrs));
    size_t n_addrs = 0;
    for (size_t i = 0; i < n; i++) {
        int ofs;
        if (!extract_addresses(nats[i], &laddrs[n_addrs], &ofs)) {
            free(nats[i]);
            continue;
        }
        n_addrs++;
        free(nats[i]);
    }
    free(nats);

    if (!n_addrs) {
        free(laddrs);
        laddrs = NULL;
    }

    return (struct ovn_port_routable_addresses) {
        .laddrs = laddrs,
        .n_addrs = n_addrs,
    };
}

static struct ovn_port_routable_addresses
get_op_routable_addresses(struct ovn_port *op,
                          const struct lr_stateful_record *lr_stateful_rec)
{
    return get_op_addresses(op, lr_stateful_rec, true);
}


static void
ovn_port_set_nb(struct ovn_port *op,
                const struct nbrec_logical_switch_port *nbsp,
                const struct nbrec_logical_router_port *nbrp)
{
    op->nbsp = nbsp;
    if (nbsp) {
        op->lsp_can_be_inc_processed = lsp_can_be_inc_processed(nbsp);
    }
    op->nbrp = nbrp;
    init_mcast_port_info(&op->mcast_info, op->nbsp, op->nbrp);
}

static struct ovn_port *
ovn_port_create(struct hmap *ports, const char *key,
                const struct nbrec_logical_switch_port *nbsp,
                const struct nbrec_logical_router_port *nbrp,
                const struct sbrec_port_binding *sb)
{
    struct ovn_port *op = xzalloc(sizeof *op);

    struct ds json_key = DS_EMPTY_INITIALIZER;
    json_string_escape(key, &json_key);
    op->json_key = ds_steal_cstr(&json_key);

    op->key = xstrdup(key);
    op->sb = sb;
    ovn_port_set_nb(op, nbsp, nbrp);
    op->primary_port = op->cr_port = NULL;
    hmap_insert(ports, &op->key_node, hash_string(op->key, 0));
    op->has_attached_lport_mirror = false;

    op->lflow_ref = lflow_ref_create();
    op->stateful_lflow_ref = lflow_ref_create();

    return op;
}

static void
ovn_port_cleanup(struct ovn_port *port)
{
    if (port->tunnel_key) {
        ovs_assert(port->od);
        ovn_free_tnlid(&port->od->port_tnlids, port->tunnel_key);
        ovn_free_tnlid(&port->od->fdb_ports_tnlids, port->tunnel_key);
        port->tunnel_key = 0;
    }
    for (int i = 0; i < port->n_lsp_addrs; i++) {
        destroy_lport_addresses(&port->lsp_addrs[i]);
    }
    free(port->lsp_addrs);
    port->n_lsp_addrs = 0;
    port->lsp_addrs = NULL;
    port->has_unknown = false;

    if (port->peer) {
        port->peer->peer = NULL;
    }

    destroy_lport_addresses(&port->lrp_networks);
    destroy_lport_addresses(&port->proxy_arp_addrs);
}

static void
ovn_port_destroy_orphan(struct ovn_port *port)
{
    ovn_port_cleanup(port);
    free(port->json_key);
    free(port->key);
    lflow_ref_destroy(port->lflow_ref);
    lflow_ref_destroy(port->stateful_lflow_ref);

    free(port);
}

static void
ovn_port_destroy(struct hmap *ports, struct ovn_port *port)
{
    if (port) {
        /* Don't remove port->list. The node should be removed from such lists
         * before calling this function. */
        hmap_remove(ports, &port->key_node);
        if (port->od && !is_mp_port(port) && !port->primary_port) {
            hmap_remove(&port->od->ports, &port->dp_node);
        }
        ovn_port_destroy_orphan(port);
    }
}

/* Returns the ovn_port that matches 'name'.  If multiple ports share the
 * same name, gives precendence to ports bound to an ovn_datapath.
 */
struct ovn_port *
ovn_port_find(const struct hmap *ports, const char *name)
{
    struct ovn_port *matched_op = NULL;
    struct ovn_port *op;

    HMAP_FOR_EACH_WITH_HASH (op, key_node, hash_string(name, 0), ports) {
        if (!strcmp(op->key, name)) {
            matched_op = op;
            if (op->od) {
                return op;
            }
        }
    }
    return matched_op;
}

static bool
lsp_is_clone_to_unknown(const struct nbrec_logical_switch_port *nbsp)
{
    if (!nbsp->type[0]) {
        /* Check this option only for VIF logical port. */
        const char *pkt_clone_type = smap_get(&nbsp->options,
                                              "pkt_clone_type");
        if (pkt_clone_type && !strcasecmp(pkt_clone_type, "mc_unknown")) {
            return true;
        }
    }
    return false;
}

/* For a given port name and a given logical_switch datapath, search for a
 * logical-switch-port with that name or a logical-switch-port that has this
 * port as parent. Return the port found.
 *
 * NOTE: This function could be optimized in future by using a hmap indexed
 * by parent_name for optimal lookups. */
static struct ovn_port *
ovn_port_find_port_or_child(const struct ovn_datapath *od, const char *name)
{
    struct ovn_port *op;
    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        ovs_assert(op->nbsp);
        if (!strcmp(op->nbsp->name, name) ||
            (op->nbsp->parent_name && !strcmp(op->nbsp->parent_name, name))) {
            return op;
        }
    }
    return NULL;
}

/* Returns true only if the logical switch port 'up' column is set to true.
 * Otherwise, if the column is not set or set to false, returns false. */
static bool
lsp_is_up(const struct nbrec_logical_switch_port *lsp)
{
    return lsp->n_up && *lsp->up;
}

static bool
lsp_is_external(const struct nbrec_logical_switch_port *nbsp)
{
    return !strcmp(nbsp->type, "external");
}

static bool
lsp_is_switch(const struct nbrec_logical_switch_port *nbsp)
{
    return !strcmp(nbsp->type, "switch");
}

static bool
lsp_is_remote(const struct nbrec_logical_switch_port *nbsp)
{
    return !strcmp(nbsp->type, "remote");
}

static bool
lsp_is_localnet(const struct nbrec_logical_switch_port *nbsp)
{
    return !strcmp(nbsp->type, "localnet");
}

static bool
lsp_is_vtep(const struct nbrec_logical_switch_port *nbsp)
{
    return !strcmp(nbsp->type, "vtep");
}

static bool
localnet_can_learn_mac(const struct nbrec_logical_switch_port *nbsp)
{
    return smap_get_bool(&nbsp->options, "localnet_learn_fdb", false);
}

static bool
lsp_disable_arp_nd_rsp(const struct nbrec_logical_switch_port *nbsp)
{
    return smap_get_bool(&nbsp->options, "disable_arp_nd_rsp", false);
}

static bool
port_can_learn_fdb(const struct ovn_port *op)
{
    return op->nbsp && lsp_is_enabled(op->nbsp) &&
           (op->has_unknown || lsp_is_vtep(op->nbsp));
 }

static bool
lsp_is_type_changed(const struct sbrec_port_binding *sb,
                const struct nbrec_logical_switch_port *nbsp,
                bool *update_sbrec)
{
    *update_sbrec = false;
    if (!sb || !nbsp) {
        return false;
    }

    if (!sb->type[0] && !nbsp->type[0]) {
        /* Two "VIF's" interface make sure both have parent_port
         * or mirror_port set or both have parent_port/mirror_port
         * unset, otherwisre they are different ports type.
         */
        if ((!sb->parent_port && nbsp->parent_name) ||
                        (sb->parent_port && !nbsp->parent_name)) {
            *update_sbrec = true;
            return true;
        } else {
            return false;
        }
    }

    /* Cover cases where port changed to/from virtual port */
    if (!strcmp(sb->type, "virtual") ||
                !strcmp(nbsp->type, "virtual")) {
        *update_sbrec = true;
    }

    /* Both lports are not "VIF's" it is safe to use strcmp. */
    if (sb->type[0] && nbsp->type[0]) {
        return strcmp(sb->type, nbsp->type);
    }

    return true;
}

static bool
lsp_force_fdb_lookup(const struct ovn_port *op)
{
    /* To enable FDB Table lookup on a logical switch port, it has to be
     * of 'type' empty_string and "addresses" must have "unknown".
     */
    return !op->nbsp->type[0] && op->has_unknown &&
        smap_get_bool(&op->nbsp->options, "force_fdb_lookup", false);
}

static struct ovn_port *
ovn_port_get_peer(const struct hmap *lr_ports, struct ovn_port *op)
{
    if (!op->nbsp || (!lsp_is_router(op->nbsp) && !lsp_is_switch(op->nbsp))
        || is_cr_port(op)) {
        return NULL;
    }

    if (op->peer) {
        return op->peer;
    }

    const char *peer_name = smap_get(&op->nbsp->options, "router-port");
    if (!peer_name) {
        return NULL;
    }

    return ovn_port_find(lr_ports, peer_name);
}



/* Returns true if the given router port 'op' (assumed to be a distributed
 * gateway port) is the relevant DGP where the NAT rule of the router needs to
 * be applied. */
static bool
is_nat_gateway_port(const struct nbrec_nat *nat, const struct ovn_port *op)
{
    if (vector_len(&op->od->l3dgw_ports) > 1
        && ((!nat->gateway_port && !lrp_find_member_ip(op, nat->external_ip))
            || (nat->gateway_port && nat->gateway_port != op->nbrp))) {
        return false;
    }
    return true;
}


static void
build_ipam(struct hmap *ls_datapaths)
{
    /* IPAM generally stands for IP address management.  In non-virtualized
     * world, MAC addresses come with the hardware.  But, with virtualized
     * workloads, they need to be assigned and managed.  This function
     * does both IP address management (ipam) and MAC address management
     * (macam). */
    struct vector updates =
        VECTOR_EMPTY_INITIALIZER(struct dynamic_address_update);

    /* If the switch's other_config:subnet is set, allocate new addresses for
     * ports that have the "dynamic" keyword in their addresses column. */
    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, ls_datapaths) {
        update_ipam_ls(od, &updates, true);
    }
    /* After retaining all unchanged dynamic addresses, now assign
     * new ones.
     */
    struct dynamic_address_update *update;
    VECTOR_FOR_EACH_PTR (&updates, update) {
        update_dynamic_addresses(update);
        destroy_lport_addresses(&update->current_addresses);
    }
    vector_destroy(&updates);
}

/* Tag allocation for nested containers.
 *
 * For a logical switch port with 'parent_name' and a request to allocate tags,
 * keeps a track of all allocated tags. */
struct tag_alloc_node {
    struct hmap_node hmap_node;
    char *parent_name;
    unsigned long *allocated_tags;  /* A bitmap to track allocated tags. */
};

static void
tag_alloc_destroy(struct hmap *tag_alloc_table)
{
    struct tag_alloc_node *node;
    HMAP_FOR_EACH_POP (node, hmap_node, tag_alloc_table) {
        bitmap_free(node->allocated_tags);
        free(node->parent_name);
        free(node);
    }
    hmap_destroy(tag_alloc_table);
}

static struct tag_alloc_node *
tag_alloc_get_node(struct hmap *tag_alloc_table, const char *parent_name)
{
    /* If a node for the 'parent_name' exists, return it. */
    struct tag_alloc_node *tag_alloc_node;
    HMAP_FOR_EACH_WITH_HASH (tag_alloc_node, hmap_node,
                             hash_string(parent_name, 0),
                             tag_alloc_table) {
        if (!strcmp(tag_alloc_node->parent_name, parent_name)) {
            return tag_alloc_node;
        }
    }

    /* Create a new node. */
    tag_alloc_node = xmalloc(sizeof *tag_alloc_node);
    tag_alloc_node->parent_name = xstrdup(parent_name);
    tag_alloc_node->allocated_tags = bitmap_allocate(MAX_OVN_TAGS);
    /* Tag 0 is invalid for nested containers. */
    bitmap_set1(tag_alloc_node->allocated_tags, 0);
    hmap_insert(tag_alloc_table, &tag_alloc_node->hmap_node,
                hash_string(parent_name, 0));

    return tag_alloc_node;
}

static void
tag_alloc_add_existing_tags(struct hmap *tag_alloc_table,
                            const struct nbrec_logical_switch_port *nbsp)
{
    /* Add the tags of already existing nested containers.  If there is no
     * 'nbsp->parent_name', no 'nbsp->tag', or no 'nbsp->tag_request' that
     * still owns the tag, there is nothing to do. */
    if (!nbsp->parent_name || !nbsp->parent_name[0] || !nbsp->tag ||
        !nbsp->tag_request) {
        return;
    }

    struct tag_alloc_node *tag_alloc_node;
    tag_alloc_node = tag_alloc_get_node(tag_alloc_table, nbsp->parent_name);
    bitmap_set1(tag_alloc_node->allocated_tags, *nbsp->tag);
}

static void
tag_alloc_create_new_tag(struct hmap *tag_alloc_table,
                         const struct nbrec_logical_switch_port *nbsp)
{
    if (!nbsp->tag_request) {
        /* 'tag' is derived from 'tag_request'.  If the request is gone,
         * clear any previously derived tag. */
        if (nbsp->tag) {
            nbrec_logical_switch_port_set_tag(nbsp, NULL, 0);
        }
        return;
    }

    if (nbsp->parent_name && nbsp->parent_name[0]
        && *nbsp->tag_request == 0) {
        /* For nested containers that need allocation, do the allocation. */

        if (nbsp->tag) {
            /* This has already been allocated. */
            return;
        }

        struct tag_alloc_node *tag_alloc_node;
        int64_t tag;
        tag_alloc_node = tag_alloc_get_node(tag_alloc_table,
                                            nbsp->parent_name);
        tag = bitmap_scan(tag_alloc_node->allocated_tags, 0, 1, MAX_OVN_TAGS);
        if (tag == MAX_OVN_TAGS) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_ERR_RL(&rl, "out of vlans for logical switch ports with "
                        "parent %s", nbsp->parent_name);
            return;
        }
        bitmap_set1(tag_alloc_node->allocated_tags, tag);
        nbrec_logical_switch_port_set_tag(nbsp, &tag, 1);
    } else if (*nbsp->tag_request != 0) {
        /* For everything else, copy the contents of 'tag_request' to 'tag'. */
        nbrec_logical_switch_port_set_tag(nbsp, nbsp->tag_request, 1);
    } else if (nbsp->tag) {
        /* tag_request == 0 with no parent: clear any previously set tag. */
        nbrec_logical_switch_port_set_tag(nbsp, NULL, 0);
    }
}


static void
parse_lsp_addrs(struct ovn_port *op)
{
    const struct nbrec_logical_switch_port *nbsp = op->nbsp;
    ovs_assert(nbsp);
    op->lsp_addrs
        = xmalloc(sizeof *op->lsp_addrs * nbsp->n_addresses);
    for (size_t j = 0; j < nbsp->n_addresses; j++) {
        if (!strcmp(nbsp->addresses[j], "unknown")) {
            op->has_unknown = true;
            continue;
        }
        if (!strcmp(nbsp->addresses[j], "router")) {
            continue;
        }
        if (is_dynamic_lsp_address(nbsp->addresses[j])) {
            continue;
        } else if (!extract_lsp_addresses(nbsp->addresses[j],
                               &op->lsp_addrs[op->n_lsp_addrs])) {
            static struct vlog_rate_limit rl
                = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_INFO_RL(&rl, "invalid syntax '%s' in logical "
                              "switch port addresses. No MAC "
                              "address found",
                              op->nbsp->addresses[j]);
            continue;
        }
        op->n_lsp_addrs++;
    }
    op->n_lsp_non_router_addrs = op->n_lsp_addrs;

    /* Addresses are not leaked between directly connected switches, so
     * we should expect unknown addresses behind the port. */
    if (lsp_is_switch(nbsp)) {
        op->has_unknown = true;
    }
}

static void
create_mirror_port(struct ovn_port *op, struct hmap *ports,
                   struct ovs_list *both_dbs, struct ovs_list *nb_only,
                   const struct nbrec_mirror *nb_mirror)
{
    char *mp_name = ovn_mirror_port_name(ovn_datapath_name(op->od->sdp->sb_dp),
                                         nb_mirror->sink);
    struct ovn_port *mp = ovn_port_find(ports, mp_name);
    struct ovn_port *target_port = ovn_port_find(ports, nb_mirror->sink);

    if (!target_port) {
        goto clear;
    }

    if (!mp) {
        mp = ovn_port_create(ports, mp_name, op->nbsp, NULL, NULL);
        ovs_list_push_back(nb_only, &mp->list);
    } else if (mp->sb) {
        ovn_port_set_nb(mp, op->nbsp, NULL);
        ovs_list_remove(&mp->list);
        ovs_list_push_back(both_dbs, &mp->list);
    } else {
        goto clear;
    }

    mp->mirror_target_port = target_port;
    mp->od = op->od;

    op->has_attached_lport_mirror = true;
clear:
    free(mp_name);
}

static struct ovn_port *
join_logical_ports_lsp(struct hmap *ports,
                       struct ovs_list *nb_only, struct ovs_list *both,
                       struct ovn_datapath *od,
                       const struct nbrec_logical_switch_port *nbsp,
                       const char *name,
                       unsigned long *queue_id_bitmap,
                       struct hmap *tag_alloc_table,
                       struct hmapx *mirror_attached_ports)
{
    struct ovn_port *op = ovn_port_find(ports, name);
    if (op && (op->od || op->nbsp || op->nbrp)) {
        static struct vlog_rate_limit rl
            = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "duplicate logical port %s", name);
        return NULL;
    } else if (op && (!op->sb || op->sb->datapath == od->sdp->sb_dp)) {
        /*
         * Handle cases where lport type was explicitly changed
         * in the NBDB, in such cases:
         * 1. remove the current sbrec of the affected lport from
         *    the port_binding table.
         *
         * 2. create a new sbrec with the same logical_port as the
         *    deleted lport and add it to the nb_only list which
         *    will make the northd handle this lport as a new
         *    created one and recompute everything that is needed
         *    for this lport.
         *
         * This change will affect container/virtual lport type
         * changes only for now, this change is needed in
         * contaier/virtual lport cases to avoid port type
         * conflicts in the ovn-controller when the user clears
         * the parent_port field in the container lport or updated
         * the lport type.
         *
         */
        bool update_sbrec = false;
        if (op->sb && lsp_is_type_changed(op->sb, nbsp,
                                          &update_sbrec)
                       && update_sbrec) {
            ovs_list_remove(&op->list);
            sbrec_port_binding_delete(op->sb);
            ovn_port_destroy(ports, op);
            op = ovn_port_create(ports, name, nbsp,
                                 NULL, NULL);
            ovs_list_push_back(nb_only, &op->list);
        } else {
            ovn_port_set_nb(op, nbsp, NULL);
            ovs_list_remove(&op->list);

            uint32_t queue_id = smap_get_int(&op->sb->options,
                                             "qdisc_queue_id", 0);
            if (queue_id) {
                bitmap_set1(queue_id_bitmap, queue_id);
            }

            ovs_list_push_back(both, &op->list);

            /* This port exists due to a SB binding, but should
             * not have been initialized fully. */
            ovs_assert(!op->n_lsp_addrs);
        }
    } else {
        op = ovn_port_create(ports, name, nbsp, NULL, NULL);
        ovs_list_push_back(nb_only, &op->list);
    }

    if (lsp_is_localnet(nbsp)) {
        vector_push(&od->localnet_ports, &op);
    }

    if (lsp_is_switch(nbsp)) {
        vector_push(&od->switch_ports, &op);
    }

    if (lsp_is_vtep(nbsp)) {
        od->has_vtep_lports = true;
    }

    parse_lsp_addrs(op);

    op->od = od;
    if (op->has_unknown) {
        od->has_unknown = true;
    }
    hmap_insert(&od->ports, &op->dp_node,
                hmap_node_hash(&op->key_node));

    if (nbsp->n_mirror_rules) {
        hmapx_add(mirror_attached_ports, op);
    }

    tag_alloc_add_existing_tags(tag_alloc_table, nbsp);
    return op;
}

static struct ovn_port*
join_logical_ports_lrp(struct hmap *ports,
                       struct ovs_list *nb_only, struct ovs_list *both,
                       struct hmapx *dgps,
                       struct ovn_datapath *od,
                       const struct nbrec_logical_router_port *nbrp,
                       const char *name, struct lport_addresses *lrp_networks)
{
    if (!lrp_networks->n_ipv4_addrs && !lrp_networks->n_ipv6_addrs) {
      return NULL;
    }

    struct ovn_port *op = ovn_port_find(ports, name);
    if (op && (op->od || op->nbsp || op->nbrp)) {
        static struct vlog_rate_limit rl
            = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "duplicate logical router port %s",
                     name);
        destroy_lport_addresses(lrp_networks);
        return NULL;
    } else if (op && (!op->sb || op->sb->datapath == od->sdp->sb_dp)) {
        ovn_port_set_nb(op, NULL, nbrp);
        ovs_list_remove(&op->list);
        ovs_list_push_back(both, &op->list);

        /* This port exists but should not have been
         * initialized fully. */
        ovs_assert(!op->lrp_networks.n_ipv4_addrs
                   && !op->lrp_networks.n_ipv6_addrs);
    } else {
        op = ovn_port_create(ports, name, NULL, nbrp, NULL);
        ovs_list_push_back(nb_only, &op->list);
    }

    op->lrp_networks = *lrp_networks;
    op->od = od;

    op->prefix_delegation = smap_get_bool(&op->nbrp->options,
                                          "prefix_delegation", false);
    op->dynamic_routing_redistribute =
        parse_dynamic_routing_redistribute(&op->nbrp->options,
                                           od->dynamic_routing_redistribute,
                                           op->nbrp->name);

    for (size_t j = 0; j < op->lrp_networks.n_ipv4_addrs; j++) {
        sset_add(&op->od->router_ips,
                 op->lrp_networks.ipv4_addrs[j].addr_s);
    }
    for (size_t j = 0; j < op->lrp_networks.n_ipv6_addrs; j++) {
        /* Exclude the LLA. */
        if (!in6_is_lla(&op->lrp_networks.ipv6_addrs[j].addr)) {
            sset_add(&op->od->router_ips,
                     op->lrp_networks.ipv6_addrs[j].addr_s);
        }
    }

    hmap_insert(&od->ports, &op->dp_node,
                hmap_node_hash(&op->key_node));

    if (!od->redirect_bridged) {
        const char *redirect_type =
            smap_get(&nbrp->options, "redirect-type");
        od->redirect_bridged =
            redirect_type && !strcasecmp(redirect_type, "bridged");
    }

    if (op->nbrp->ha_chassis_group || op->nbrp->n_gateway_chassis) {
        const char *gw_chassis = smap_get(&op->od->nbr->options,
                                       "chassis");
        if (gw_chassis) {
            static struct vlog_rate_limit rl
                = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Bad configuration: distributed "
                         "gateway port configured on port %s "
                         "on L3 gateway router", name);
            return NULL;
        } else {
            hmapx_add(dgps, op);
        }

    }
    return op;
}


static struct ovn_port *
create_cr_port(struct ovn_port *op, struct hmap *ports,
               struct ovs_list *both_dbs, struct ovs_list *nb_only)
{
    char *redirect_name = ovn_chassis_redirect_name(
        op->nbsp ? op->nbsp->name : op->nbrp->name);

    struct ovn_port *crp = ovn_port_find(ports, redirect_name);
    if (crp && crp->sb && crp->sb->datapath == op->od->sdp->sb_dp) {
        ovn_port_set_nb(crp, op->nbsp, op->nbrp);
        ovs_list_remove(&crp->list);
        ovs_list_push_back(both_dbs, &crp->list);
    } else {
        crp = ovn_port_create(ports, redirect_name,
                              op->nbsp, op->nbrp, NULL);
        ovs_list_push_back(nb_only, &crp->list);
    }

    crp->primary_port = op;
    op->cr_port = crp;
    crp->od = op->od;
    free(redirect_name);

    return crp;
}

/* Returns true if chassis resident port needs to be created for
 * op's peer logical switch.  False otherwise.
 *
 * Chassis resident port needs to be created if the following
 * conditionsd are met:
 *   - op is a distributed gateway port
 *   - op is the only distributed gateway port attached to its
 *     router
 *   - op's peer logical switch has no localnet ports.
 */
static bool
peer_needs_cr_port_creation(struct ovn_port *op)
{
    if ((op->nbrp->n_gateway_chassis || op->nbrp->ha_chassis_group)
        && vector_len(&op->od->l3dgw_ports) == 1 && op->peer && op->peer->nbsp
        && !ls_has_localnet_port(op->peer->od)) {
        return true;
    }

    return false;
}

static void
join_mirror_ports(struct ovn_port *op,
                  const struct nbrec_logical_switch_port *nbsp,
                  struct hmap *ports, struct ovs_list *both,
                  struct ovs_list *nb_only)
{
    /* Create mirror targets port bindings if there any mirror
     * with lport type attached to this port. */
    for (size_t j = 0; j < op->nbsp->n_mirror_rules; j++) {
        struct nbrec_mirror *mirror = nbsp->mirror_rules[j];
        if (!strcmp(mirror->type, "lport")) {
            create_mirror_port(op, ports, both, nb_only, mirror);
        }
    }
}

static void
join_logical_ports(const struct sbrec_port_binding_table *sbrec_pb_table,
                   struct hmap *ls_datapaths, struct hmap *lr_datapaths,
                   struct hmap *ports, unsigned long *queue_id_bitmap,
                   struct hmap *tag_alloc_table, struct ovs_list *sb_only,
                   struct ovs_list *nb_only, struct ovs_list *both)
{
    ovs_list_init(sb_only);
    ovs_list_init(nb_only);
    ovs_list_init(both);

    const struct sbrec_port_binding *sb;
    SBREC_PORT_BINDING_TABLE_FOR_EACH (sb, sbrec_pb_table) {
        struct ovn_port *op = ovn_port_create(ports, sb->logical_port,
                                              NULL, NULL, sb);
        ovs_list_push_back(sb_only, &op->list);
    }

    struct ovn_datapath *od;
    struct hmapx dgps = HMAPX_INITIALIZER(&dgps);
    struct hmapx mirror_attached_ports =
                    HMAPX_INITIALIZER(&mirror_attached_ports);
    HMAP_FOR_EACH (od, key_node, lr_datapaths) {
        ovs_assert(od->nbr);
        for (size_t i = 0; i < od->nbr->n_ports; i++) {
            const struct nbrec_logical_router_port *nbrp
                = od->nbr->ports[i];

            struct lport_addresses lrp_networks;
            if (!extract_lrp_networks(nbrp, &lrp_networks)) {
                static struct vlog_rate_limit rl
                    = VLOG_RATE_LIMIT_INIT(5, 1);
                VLOG_WARN_RL(&rl, "bad 'mac' %s", nbrp->mac);
                continue;
            }
            join_logical_ports_lrp(ports, nb_only, both, &dgps,
                                   od, nbrp,
                                   nbrp->name, &lrp_networks);
        }
    }

    HMAP_FOR_EACH (od, key_node, ls_datapaths) {
        ovs_assert(od->nbs);
        for (size_t i = 0; i < od->nbs->n_ports; i++) {
            const struct nbrec_logical_switch_port *nbsp
                = od->nbs->ports[i];
            join_logical_ports_lsp(ports, nb_only, both, od, nbsp,
                                   nbsp->name, queue_id_bitmap,
                                   tag_alloc_table, &mirror_attached_ports);
        }
    }

    /* Connect logical router ports, and logical switch ports of type "router",
     * to their peers.  As well as logical switch ports of type "switch" to
     * theirs. */
    struct ovn_port *op;
    HMAP_FOR_EACH (op, key_node, ports) {
        if (op->nbsp && lsp_is_router(op->nbsp) && !op->primary_port) {
            struct ovn_port *peer = ovn_port_get_peer(ports, op);
            if (!peer || !peer->nbrp) {
                continue;
            }

            if (peer->nbrp->peer) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
                VLOG_WARN_RL(&rl, "Bad configuration: The peer of the switch "
                             "port '%s' (LRP peer: '%s') has its own peer "
                             "configuration: '%s'", op->key, peer->key,
                             peer->nbrp->peer);
                continue;
            }

            vector_push(&op->od->router_ports, &op);
            vector_push(&peer->od->ls_peers, &op->od);
            peer->peer = op;
            op->peer = peer;

            /* Fill op->lsp_addrs for op->nbsp->addresses[] with
             * contents "router", which was skipped in the loop above. */
            for (size_t j = 0; j < op->nbsp->n_addresses; j++) {
                if (!strcmp(op->nbsp->addresses[j], "router")) {
                    if (extract_lrp_networks(peer->nbrp,
                                            &op->lsp_addrs[op->n_lsp_addrs])) {
                        op->n_lsp_addrs++;
                    }
                    break;
                }
            }

            /* If the router is multicast enabled then set relay on the switch
             * datapath.
             */
            if (peer->od->mcast_info.rtr.relay) {
                op->od->mcast_info.sw.flood_relay = true;
            }

            /* For LSP of router type arp proxy can be activated so
             * it needs to be parsed
             * either takes "MAC IP1 IP2" or "IP1 IP2"
             */
            const char *arp_proxy = smap_get(&op->nbsp->options,"arp_proxy");
            int ofs = 0;
            if (arp_proxy) {
                if (extract_addresses(arp_proxy, &op->proxy_arp_addrs, &ofs) ||
                    extract_ip_addresses(arp_proxy, &op->proxy_arp_addrs)) {
                    op->od->has_arp_proxy_port = true;
                } else {
                    static struct vlog_rate_limit rl =
                        VLOG_RATE_LIMIT_INIT(1, 5);
                    VLOG_WARN_RL(&rl,
                        "Invalid arp_proxy option: '%s' at lsp '%s'",
                        arp_proxy, op->nbsp->name);
                }
            }
        } else if (op->nbsp && op->nbsp->peer && lsp_is_switch(op->nbsp)) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            struct ovn_port *peer = ovn_port_find(ports, op->nbsp->peer);

            if (!peer) {
                continue;
            }

            if (peer->nbrp || (peer->nbsp && lsp_is_router(peer->nbsp))) {
                VLOG_WARN_RL(&rl, "Bad configuration: The peer of switch "
                                  "port %s is a router port", op->key);
                continue;
            }

            if (!peer->nbsp || !lsp_is_switch(peer->nbsp)) {
                /* Common case.  Likely the manual configuration is not
                 * finished yet. */
                continue;
            }

            if (!peer->nbsp->peer || strcmp(op->key, peer->nbsp->peer)) {
                VLOG_WARN_RL(&rl, "Bad configuration: '%s' is a switch port "
                                  "with peer '%s', but '%s' is a switch "
                                  "port with peer '%s'", op->key, peer->key,
                                  peer->key, peer->nbsp->peer);
                continue;
            }

            op->peer = peer;
        } else if (op->nbrp && op->nbrp->peer && !is_cr_port(op)) {
            struct ovn_port *peer = ovn_port_find(ports, op->nbrp->peer);
            if (peer) {
                if (peer->nbrp && peer->nbrp->peer &&
                        !strcmp(op->nbrp->name, peer->nbrp->peer)) {
                    /* We only configure LRP peers if each LRP has the other as
                     * its peer. */
                    op->peer = peer;
                } else if (peer->nbsp) {
                    /* An ovn_port for a switch port of type "router" does have
                     * a router port as its peer (see the case above for
                     * "router" ports), but this is set via options:router-port
                     * in Logical_Switch_Port and does not involve the
                     * Logical_Router_Port's 'peer' column. */
                    static struct vlog_rate_limit rl =
                            VLOG_RATE_LIMIT_INIT(5, 1);
                    VLOG_WARN_RL(&rl, "Bad configuration: The peer of router "
                                 "port %s is a switch port", op->key);
                }
            }
        }
    }

    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH (hmapx_node, &dgps) {
        op = hmapx_node->data;
        od = op->od;
        ovs_assert(op->nbrp);
        ovs_assert(op->nbrp->ha_chassis_group || op->nbrp->n_gateway_chassis);

        /* Additional "derived" ovn_port crp represents the instance of op on
         * the gateway chassis. */
        struct ovn_port *crp = create_cr_port(op, ports, both, nb_only);
        ovs_assert(crp);

        /* Add to l3dgw_ports in od, for later use during flow creation. */
        vector_push(&od->l3dgw_ports, &op);

        if (op->peer && op->peer->nbsp) {
            /* Only used for the router type LSP whose peer is l3dgw_port */
            op->peer->enable_router_port_acl = smap_get_bool(
                    &op->peer->nbsp->options, "enable_router_port_acl", false);
        }
    }


    /* Create chassisredirect port for the distributed gateway port's (DGP)
     * peer if
     *  - DGP's router has only one DGP and
     *  - Its peer is a logical switch port and
     *  - Its peer's logical switch has no localnet ports
     *
     * This is required to support
     *   - NAT via geneve (for the overlay provider networks) and
     *   - to centralize routing on the gateway chassis for the traffic
     *     destined to the DGP's networks.
     *
     * Future enhancement: Support 'centralizerouting' for all the DGP's
     * of a logical router.
     * */
    HMAPX_FOR_EACH (hmapx_node, &dgps) {
        op = hmapx_node->data;
        if (peer_needs_cr_port_creation(op)) {
            create_cr_port(op->peer, ports, both, nb_only);
        }
    }
    hmapx_destroy(&dgps);

    HMAPX_FOR_EACH (hmapx_node, &mirror_attached_ports) {
        op = hmapx_node->data;
        if (op && op->nbsp) {
            join_mirror_ports(op, op->nbsp, ports, both, nb_only);
        }
    }
    hmapx_destroy(&mirror_attached_ports);

    /* Wait until all ports have been connected to add to IPAM since
     * it relies on proper peers to be set
     */
    HMAP_FOR_EACH (op, key_node, ports) {
        if (op->nbsp) {
            ipam_add_lsp_port_addresses(op, true);
        } else if (op->nbrp) {
            ipam_add_lrp_port_addresses(op);
        }
    }
}

static bool
is_nat_distributed(const struct nbrec_nat *nat,
                   const struct ovn_datapath *od)
{
    return !vector_is_empty(&od->l3dgw_ports)
           && nat->logical_port && nat->external_mac
           && !strcmp(nat->type, "dnat_and_snat");
}

/* Returns an array of strings, each consisting of a MAC address followed
 * by one or more IP addresses, and if the port is a distributed gateway
 * port, followed by 'is_chassis_resident("LPORT_NAME")', where the
 * LPORT_NAME is the name of the L3 redirect port or the name of the
 * logical_port specified in a NAT rule. These strings include the
 * external IP addresses of NAT rules defined on that router whose
 * gateway_port is router port 'op', and all of the IP addresses used in
 * load balancer VIPs defined on that router.
 *
 * The caller must free each of the n returned strings with free(),
 * and must free the returned array when it is no longer needed. */
static char **
get_nat_addresses(const struct ovn_port *op, size_t *n, bool routable_only,
                  bool include_lb_ips,
                  const struct lr_stateful_record *lr_stateful_rec)
{
    size_t n_nats = 0;
    struct eth_addr mac;
    if (!op || !op->nbrp || !op->od || !op->od->nbr
        || (!op->od->nbr->n_nat
            && !lr_stateful_rec_has_lb_vip(lr_stateful_rec))
        || !eth_addr_from_string(op->nbrp->mac, &mac)) {
        *n = n_nats;
        return NULL;
    }

    struct ds c_addresses = DS_EMPTY_INITIALIZER;
    ds_put_format(&c_addresses, ETH_ADDR_FMT, ETH_ADDR_ARGS(mac));
    bool central_ip_address = false;

    char **addresses;
    addresses = xmalloc(sizeof *addresses * (op->od->nbr->n_nat + 1));

    /* Get NAT IP addresses. */
    for (size_t i = 0; i < op->od->nbr->n_nat; i++) {
        const struct nbrec_nat *nat = op->od->nbr->nat[i];
        ovs_be32 ip, mask;

        if (routable_only &&
            (!strcmp(nat->type, "snat") ||
             !smap_get_bool(&nat->options, "add_route", false))) {
            continue;
        }

        char *error = ip_parse_masked(nat->external_ip, &ip, &mask);
        if (error || mask != OVS_BE32_MAX) {
            free(error);
            continue;
        }

        /* Not including external IP of NAT rules whose gateway_port is
         * not 'op'. */
        if (!is_nat_gateway_port(nat, op)) {
            continue;
        }

        /* Determine whether this NAT rule satisfies the conditions for
         * distributed NAT processing. */
        if (is_nat_distributed(nat, op->od)) {
            /* Distributed NAT rule. */
            if (eth_addr_from_string(nat->external_mac, &mac)) {
                struct ds address = DS_EMPTY_INITIALIZER;
                ds_put_format(&address, ETH_ADDR_FMT, ETH_ADDR_ARGS(mac));
                ds_put_format(&address, " %s", nat->external_ip);
                ds_put_format(&address, " is_chassis_resident(\"%s\")",
                              nat->logical_port);
                addresses[n_nats++] = ds_steal_cstr(&address);
            }
        } else {
            /* Centralized NAT rule, either on gateway router or distributed
             * router.
             * Check if external_ip is same as router ip. If so, then there
             * is no need to add this to the nat_addresses. The router IPs
             * will be added separately. */
            bool is_router_ip = false;
            for (size_t j = 0; j < op->lrp_networks.n_ipv4_addrs; j++) {
                if (!strcmp(nat->external_ip,
                            op->lrp_networks.ipv4_addrs[j].addr_s)) {
                    is_router_ip = true;
                    break;
                }
            }
            if (!is_router_ip) {
                for (size_t j = 0; j < op->lrp_networks.n_ipv6_addrs; j++) {
                    if (!strcmp(nat->external_ip,
                                op->lrp_networks.ipv6_addrs[j].addr_s)) {
                        is_router_ip = true;
                        break;
                    }
                }
            }

            if (!is_router_ip) {
                ds_put_format(&c_addresses, " %s", nat->external_ip);
                central_ip_address = true;
            }
        }
    }

    if (include_lb_ips && lr_stateful_rec) {
        const char *ip_address;
        if (routable_only) {
            SSET_FOR_EACH (ip_address,
                           &lr_stateful_rec->lb_ips->ips_v4_routable) {
                ds_put_format(&c_addresses, " %s", ip_address);
                central_ip_address = true;
            }
            SSET_FOR_EACH (ip_address,
                           &lr_stateful_rec->lb_ips->ips_v6_routable) {
                ds_put_format(&c_addresses, " %s", ip_address);
                central_ip_address = true;
            }
        } else {
            SSET_FOR_EACH (ip_address, &lr_stateful_rec->lb_ips->ips_v4) {
                ds_put_format(&c_addresses, " %s", ip_address);
                central_ip_address = true;
            }
            SSET_FOR_EACH (ip_address, &lr_stateful_rec->lb_ips->ips_v6) {
                ds_put_format(&c_addresses, " %s", ip_address);
                central_ip_address = true;
            }
        }
    }

    if (central_ip_address) {
        /* Gratuitous ARP for centralized NAT rules on distributed gateway
         * ports should be restricted to the gateway chassis. */
        if (lrp_is_l3dgw(op)) {
            ds_put_format(&c_addresses, " is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        addresses[n_nats++] = ds_steal_cstr(&c_addresses);
    }

    *n = n_nats;
    ds_destroy(&c_addresses);

    return addresses;
}

static bool
sbpb_gw_chassis_needs_update(
    const struct sbrec_port_binding *pb,
    const struct nbrec_logical_router_port *lrp,
    struct ovsdb_idl_index *sbrec_chassis_by_name)
{
    if (!lrp || !pb) {
        return false;
    }

    if (lrp->n_gateway_chassis && !pb->ha_chassis_group) {
        /* If there are gateway chassis in the NB DB, but there is
         * no corresponding HA chassis group in SB DB we need to
         * create the HA chassis group in SB DB for this lrp. */
        return true;
    }

    if (strcmp(pb->ha_chassis_group->name, lrp->name)) {
        /* Name doesn't match. */
        return true;
    }

    if (lrp->n_gateway_chassis != pb->ha_chassis_group->n_ha_chassis) {
        return true;
    }

    for (size_t i = 0; i < lrp->n_gateway_chassis; i++) {
        struct nbrec_gateway_chassis *nbgw_ch = lrp->gateway_chassis[i];
        bool found = false;
        for (size_t j = 0; j < pb->ha_chassis_group->n_ha_chassis; j++) {
            struct sbrec_ha_chassis *sbha_ch =
                pb->ha_chassis_group->ha_chassis[j];
            const char *chassis_name = smap_get(&sbha_ch->external_ids,
                                                "chassis-name");
            if (!chassis_name) {
                return true;
            }

            if (strcmp(chassis_name, nbgw_ch->chassis_name)) {
                continue;
            }

            found = true;

            if (nbgw_ch->priority != sbha_ch->priority) {
                return true;
            }

            if (sbha_ch->chassis &&
                strcmp(nbgw_ch->chassis_name, sbha_ch->chassis->name)) {
                /* sbha_ch->chassis's name is different from the one
                 * in sbha_ch->external_ids:chassis-name. */
                return true;
            }

            if (!sbha_ch->chassis &&
                chassis_lookup_by_name(sbrec_chassis_by_name,
                                       nbgw_ch->chassis_name)) {
                /* sbha_ch->chassis is NULL, but the chassis is
                 * present in Chassis table. */
                return true;
            }
        }

        if (!found) {
            return true;
        }
    }

    /* No need to update SB DB. Its in sync. */
    return false;
}

static struct sbrec_ha_chassis *
create_sb_ha_chassis(struct ovsdb_idl_txn *ovnsb_txn,
                     const struct sbrec_chassis *chassis,
                     const char *chassis_name, int priority)
{
    struct sbrec_ha_chassis *sb_ha_chassis =
        sbrec_ha_chassis_insert(ovnsb_txn);
    sbrec_ha_chassis_set_chassis(sb_ha_chassis, chassis);
    sbrec_ha_chassis_set_priority(sb_ha_chassis, priority);
    /* Store the chassis_name in external_ids. If the chassis
     * entry doesn't exist in the Chassis table then we can
     * figure out the chassis to which this ha_chassis
     * maps to. */
    const struct smap external_ids =
        SMAP_CONST1(&external_ids, "chassis-name", chassis_name);
    sbrec_ha_chassis_set_external_ids(sb_ha_chassis, &external_ids);
    return sb_ha_chassis;
}

static bool
chassis_group_list_changed(
    const struct nbrec_ha_chassis_group *nb_ha_grp,
    const struct sbrec_ha_chassis_group *sb_ha_grp,
    struct ovsdb_idl_index *sbrec_chassis_by_name)
{
    if (nb_ha_grp->n_ha_chassis != sb_ha_grp->n_ha_chassis) {
        return true;
    }

    struct shash nb_ha_chassis_list = SHASH_INITIALIZER(&nb_ha_chassis_list);
    for (size_t i = 0; i < nb_ha_grp->n_ha_chassis; i++) {
        shash_add(&nb_ha_chassis_list,
                  nb_ha_grp->ha_chassis[i]->chassis_name,
                  nb_ha_grp->ha_chassis[i]);
    }

    bool changed = false;
    const struct sbrec_ha_chassis *sb_ha_chassis;
    const struct nbrec_ha_chassis *nb_ha_chassis;
    for (size_t i = 0; i < sb_ha_grp->n_ha_chassis; i++) {
        sb_ha_chassis = sb_ha_grp->ha_chassis[i];
        const char *chassis_name = smap_get(&sb_ha_chassis->external_ids,
                                            "chassis-name");

        if (!chassis_name) {
            changed = true;
            break;
        }

        nb_ha_chassis = shash_find_and_delete(&nb_ha_chassis_list,
                                              chassis_name);
        if (!nb_ha_chassis ||
            nb_ha_chassis->priority != sb_ha_chassis->priority) {
            changed = true;
            break;
        }

        if (sb_ha_chassis->chassis &&
            strcmp(sb_ha_chassis->chassis->name, chassis_name)) {
            /* sb_ha_chassis->chassis's name is different from the one
             * in sb_ha_chassis->external_ids:chassis-name. */
            changed = true;
            break;
        }

        if (!sb_ha_chassis->chassis &&
            chassis_lookup_by_name(sbrec_chassis_by_name,
                                   chassis_name)) {
            /* sb_ha_chassis->chassis is NULL, but the chassis is
             * present in Chassis table. */
            changed = true;
            break;
        }
    }

    struct shash_node *node;
    SHASH_FOR_EACH_SAFE (node, &nb_ha_chassis_list) {
        shash_delete(&nb_ha_chassis_list, node);
        changed = true;
    }
    shash_destroy(&nb_ha_chassis_list);

    return changed;
}

static void
sync_ha_chassis_group_for_sbpb(
    struct ovsdb_idl_txn *ovnsb_txn,
    struct ovsdb_idl_index *sbrec_chassis_by_name,
    struct ovsdb_idl_index *sbrec_ha_chassis_grp_by_name,
    const struct nbrec_ha_chassis_group *nb_ha_grp,
    const struct sbrec_port_binding *pb)
{
    bool new_sb_chassis_group = false;
    const struct sbrec_ha_chassis_group *sb_ha_grp =
        ha_chassis_group_lookup_by_name(
            sbrec_ha_chassis_grp_by_name, nb_ha_grp->name);

    if (!sb_ha_grp) {
        sb_ha_grp = sbrec_ha_chassis_group_insert(ovnsb_txn);
        sbrec_ha_chassis_group_set_name(sb_ha_grp, nb_ha_grp->name);
        new_sb_chassis_group = true;
    }

    if (new_sb_chassis_group ||
        chassis_group_list_changed(nb_ha_grp, sb_ha_grp,
                                   sbrec_chassis_by_name)) {
        struct sbrec_ha_chassis **sb_ha_chassis = NULL;
        size_t n_ha_chassis = nb_ha_grp->n_ha_chassis;
        sb_ha_chassis = xcalloc(n_ha_chassis, sizeof *sb_ha_chassis);
        for (size_t i = 0; i < nb_ha_grp->n_ha_chassis; i++) {
            const struct nbrec_ha_chassis *nb_ha_chassis
                = nb_ha_grp->ha_chassis[i];
            const struct sbrec_chassis *chassis =
                chassis_lookup_by_name(sbrec_chassis_by_name,
                                       nb_ha_chassis->chassis_name);
            sb_ha_chassis[i] = sbrec_ha_chassis_insert(ovnsb_txn);
            /* It's perfectly ok if the chassis is NULL. This could
             * happen when ovn-controller exits and removes its row
             * from the chassis table in OVN SB DB. */
            sbrec_ha_chassis_set_chassis(sb_ha_chassis[i], chassis);
            sbrec_ha_chassis_set_priority(sb_ha_chassis[i],
                                          nb_ha_chassis->priority);
            const struct smap external_ids =
                SMAP_CONST1(&external_ids, "chassis-name",
                            nb_ha_chassis->chassis_name);
            sbrec_ha_chassis_set_external_ids(sb_ha_chassis[i], &external_ids);
        }
        sbrec_ha_chassis_group_set_ha_chassis(sb_ha_grp, sb_ha_chassis,
                                              n_ha_chassis);
        free(sb_ha_chassis);
    }

    sbrec_port_binding_set_ha_chassis_group(pb, sb_ha_grp);
}

/* This functions translates the gw chassis on the nb database
 * to HA chassis group in the sb database entries.
 */
static void
copy_gw_chassis_from_nbrp_to_sbpb(
        struct ovsdb_idl_txn *ovnsb_txn,
        struct ovsdb_idl_index *sbrec_chassis_by_name,
        struct ovsdb_idl_index *sbrec_ha_chassis_grp_by_name,
        const struct nbrec_logical_router_port *lrp,
        const struct sbrec_port_binding *port_binding)
{

    /* Make use of the new HA chassis group table to support HA
     * for the distributed gateway router port. */
    const struct sbrec_ha_chassis_group *sb_ha_chassis_group =
        ha_chassis_group_lookup_by_name(
            sbrec_ha_chassis_grp_by_name, lrp->name);
    if (!sb_ha_chassis_group) {
        sb_ha_chassis_group = sbrec_ha_chassis_group_insert(ovnsb_txn);
        sbrec_ha_chassis_group_set_name(sb_ha_chassis_group, lrp->name);
    }

    struct sbrec_ha_chassis **sb_ha_chassis = xcalloc(lrp->n_gateway_chassis,
                                                      sizeof *sb_ha_chassis);
    size_t n_sb_ha_ch = 0;
    for (size_t n = 0; n < lrp->n_gateway_chassis; n++) {
        struct nbrec_gateway_chassis *lrp_gwc = lrp->gateway_chassis[n];
        if (!lrp_gwc->chassis_name) {
            continue;
        }

        const struct sbrec_chassis *chassis =
            chassis_lookup_by_name(sbrec_chassis_by_name,
                                   lrp_gwc->chassis_name);

        sb_ha_chassis[n_sb_ha_ch] =
            create_sb_ha_chassis(ovnsb_txn, chassis, lrp_gwc->chassis_name,
                                 lrp_gwc->priority);
        n_sb_ha_ch++;
    }

    sbrec_ha_chassis_group_set_ha_chassis(sb_ha_chassis_group,
                                          sb_ha_chassis, n_sb_ha_ch);
    sbrec_port_binding_set_ha_chassis_group(port_binding, sb_ha_chassis_group);
    free(sb_ha_chassis);
}

static const char*
op_get_name(const struct ovn_port *op)
{
    ovs_assert(op->nbsp || op->nbrp);
    const char *name = op->nbsp ? op->nbsp->name
                                : op->nbrp->name;
    return name;
}

static void
ovn_update_ipv6_prefix(struct hmap *lr_ports)
{
    const struct ovn_port *op;
    HMAP_FOR_EACH (op, key_node, lr_ports) {
        ovs_assert(op->nbrp);

        if (!smap_get_bool(&op->nbrp->options, "prefix", false)) {
            continue;
        }

        char prefix[IPV6_SCAN_LEN + 6];
        unsigned aid;
        const char *ipv6_pd_list = smap_get(&op->sb->options,
                                            "ipv6_ra_pd_list");
        if (!ipv6_pd_list ||
            !ovs_scan(ipv6_pd_list, "%u:%s", &aid, prefix)) {
            continue;
        }

        const char *prefix_ptr = prefix;
        nbrec_logical_router_port_set_ipv6_prefix(op->nbrp, &prefix_ptr, 1);
    }
}

static const struct sbrec_chassis *
chassis_lookup(struct ovsdb_idl_index *sbrec_chassis_by_name,
               struct ovsdb_idl_index *sbrec_chassis_by_hostname,
               const char *name_or_hostname)
{
    const struct sbrec_chassis *chassis; /* May be NULL. */
    chassis = chassis_lookup_by_name(sbrec_chassis_by_name,
                                     name_or_hostname);
    return chassis ? chassis : chassis_lookup_by_hostname(
                    sbrec_chassis_by_hostname, name_or_hostname);
}

static void
ovn_port_update_sbrec_chassis(
        struct ovsdb_idl_index *sbrec_chassis_by_name,
        struct ovsdb_idl_index *sbrec_chassis_by_hostname,
        const struct ovn_port *op)
{
    const char *requested_chassis; /* May be NULL. */

    size_t n_requested_chassis = 0;
    struct sbrec_chassis **requested_chassis_sb = xcalloc(
        n_requested_chassis, sizeof *requested_chassis_sb);

    requested_chassis = smap_get(&op->nbsp->options,
                                 "requested-chassis");
    if (requested_chassis) {
        char *tokstr = xstrdup(requested_chassis);
        char *save_ptr = NULL;
        char *chassis;
        for (chassis = strtok_r(tokstr, ",", &save_ptr); chassis != NULL;
             chassis = strtok_r(NULL, ",", &save_ptr)) {
            const struct sbrec_chassis *chassis_sb = chassis_lookup(
                sbrec_chassis_by_name, sbrec_chassis_by_hostname, chassis);
            if (chassis_sb) {
                requested_chassis_sb = xrealloc(
                    requested_chassis_sb,
                    ++n_requested_chassis * (sizeof *requested_chassis_sb));
                requested_chassis_sb[n_requested_chassis - 1] = (
                    (struct sbrec_chassis *) chassis_sb);
            } else {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(
                    1, 1);
                VLOG_WARN_RL(
                    &rl,
                    "Unknown chassis '%s' set in "
                    "options:requested-chassis on LSP '%s'.",
                    chassis, op->nbsp->name);
            }
        }
        free(tokstr);
    }

    if (n_requested_chassis > 0) {
        sbrec_port_binding_set_requested_chassis(op->sb,
                                                 *requested_chassis_sb);
    } else {
        sbrec_port_binding_set_requested_chassis(op->sb, NULL);
    }
    if (n_requested_chassis > 1) {
        sbrec_port_binding_set_requested_additional_chassis(
            op->sb, &requested_chassis_sb[1], n_requested_chassis - 1);
    } else {
        sbrec_port_binding_set_requested_additional_chassis(op->sb, NULL, 0);
    }
    free(requested_chassis_sb);
}

static const struct sbrec_encap *
encap_lookup_by_ip(struct ovsdb_idl_index *sbrec_encap_by_ip,
                   const char *ip, const char *requested_chassis)
{
    struct sbrec_encap *key =
        sbrec_encap_index_init_row(sbrec_encap_by_ip);
    sbrec_encap_index_set_ip(key, ip);

    const struct sbrec_encap *best = NULL;
    const struct sbrec_encap *encap;
    SBREC_ENCAP_FOR_EACH_EQUAL (encap, key, sbrec_encap_by_ip) {
        if (requested_chassis &&
            strcmp(encap->chassis_name, requested_chassis)) {
            continue;
        }

        enum chassis_tunnel_type tun_type = get_tunnel_type(encap->type);
        if (tun_type == TUNNEL_TYPE_INVALID) {
            continue;
        }
        /* Pick the highest-preference tunnel type (geneve > vxlan)
         * when multiple encap types share the same IP. */
        if (!best || get_tunnel_type(best->type) < tun_type) {
            best = encap;
        }
    }
    sbrec_encap_index_destroy_row(key);

    return best;
}

static void
ovn_port_update_requested_encap(
    struct ovsdb_idl_index *sbrec_encap_by_ip,
    const struct ovn_port *op,
    bool was_requested_encap_ip)
{
    if (is_cr_port(op)) {
        return;
    }

    const struct smap *options = op->nbsp ? &op->nbsp->options
                                          : &op->nbrp->options;
    const char *requested_ip = smap_get(options, "requested-encap-ip");
    if (!requested_ip || !requested_ip[0]) {
        if (was_requested_encap_ip) {
            if (op->sb->encap) {
                sbrec_port_binding_set_encap(op->sb, NULL);
            }
            sbrec_port_binding_update_options_delkey(op->sb,
                                                     "requested-encap-ip");
        }
        return;
    }

    const char *requested_chassis = op->sb->requested_chassis
                                    ? op->sb->requested_chassis->name
                                    : NULL;
    const struct sbrec_encap *encap = encap_lookup_by_ip(sbrec_encap_by_ip,
                                                          requested_ip,
                                                          requested_chassis);
    if (!encap) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        if (requested_chassis) {
            VLOG_WARN_RL(&rl,
                         "No Encap matches options requested-encap-ip=\"%s\" "
                         "and requested-chassis=\"%s\" for logical port %s; "
                         "clearing Port_Binding.encap.",
                         requested_ip, requested_chassis, op->key);
        } else {
            VLOG_WARN_RL(&rl,
                         "No Encap matches option requested-encap-ip=\"%s\" "
                         "for logical port %s; clearing Port_Binding.encap.",
                         requested_ip, op->key);
        }
    }

    if (op->sb->encap != encap) {
        sbrec_port_binding_set_encap(op->sb, encap);
    }
    sbrec_port_binding_update_options_setkey(op->sb, "requested-encap-ip",
                                             requested_ip);
}

static void
check_and_do_sb_mirror_deletion(const struct ovn_port *op)
{
    size_t i = 0;
    struct shash nb_mirror_rules = SHASH_INITIALIZER(&nb_mirror_rules);

    for (i = 0; i < op->nbsp->n_mirror_rules; i++) {
        shash_add(&nb_mirror_rules,
                  op->nbsp->mirror_rules[i]->name,
                  op->nbsp->mirror_rules[i]);
    }

    for (i = 0; i < op->sb->n_mirror_rules; i++) {
        if (!shash_find(&nb_mirror_rules,
                        op->sb->mirror_rules[i]->name)) {
            /* Delete from SB since its not present in NB*/
            sbrec_port_binding_update_mirror_rules_delvalue(op->sb,
                                             op->sb->mirror_rules[i]);
        }
    }

    struct shash_node *node, *next;
    SHASH_FOR_EACH_SAFE (node, next, &nb_mirror_rules) {
        shash_delete(&nb_mirror_rules, node);
    }
    shash_destroy(&nb_mirror_rules);
}

static void
check_and_do_sb_mirror_addition(
    const struct sbrec_mirror_table *sbrec_mirror_table,
    const struct ovn_port *op)
{
    for (size_t i = 0; i < op->nbsp->n_mirror_rules; i++) {
        const struct sbrec_mirror *sb_mirror;
        SBREC_MIRROR_TABLE_FOR_EACH (sb_mirror,
                                     sbrec_mirror_table) {
            if (!strcmp(sb_mirror->name,
                        op->nbsp->mirror_rules[i]->name)) {
                /* Add the value to SB */
                sbrec_port_binding_update_mirror_rules_addvalue(op->sb,
                                                                sb_mirror);
            }
        }
    }
}

static void
sbrec_port_binding_update_mirror_rules(
    const struct sbrec_mirror_table *sbrec_mirror_table,
    const struct ovn_port *op)
{
    check_and_do_sb_mirror_deletion(op);
    check_and_do_sb_mirror_addition(sbrec_mirror_table, op);
}

/* Return true if given ovn_port has peer and this peer's ovn_datapath
 * has_vtep_lports set to true. False otherwise. */
static bool
l3dgw_port_has_associated_vtep_lports(const struct ovn_port *op)
{
    return op->peer && op->peer->od->has_vtep_lports;
}

static void
ovn_port_update_sbrec(struct ovsdb_idl_txn *ovnsb_txn,
                      struct ovsdb_idl_index *sbrec_chassis_by_name,
                      struct ovsdb_idl_index *sbrec_chassis_by_hostname,
                      struct ovsdb_idl_index *sbrec_ha_chassis_grp_by_name,
                      const struct sbrec_mirror_table *sbrec_mirror_table,
                      struct ovsdb_idl_index *sbrec_encap_by_ip,
                      const struct ovn_port *op,
                      unsigned long *queue_id_bitmap,
                      struct sset *active_ha_chassis_grps)
{
    sbrec_port_binding_set_datapath(op->sb, op->od->sdp->sb_dp);
    const char *sb_requested_encap_ip = smap_get(&op->sb->options,
                                                 "requested-encap-ip");
    bool was_requested_encap_ip = sb_requested_encap_ip &&
                                  sb_requested_encap_ip[0];
    if (op->nbrp) {
        /* Note: SB port binding options for router ports are set in
         * sync_pbs(). */

        /* If the router is for l3 gateway, it resides on a chassis
         * and its port type is "l3gateway". */
        const char *lr_chassis = smap_get(&op->od->nbr->options, "chassis");

        /* If the LRP has requested chassis, that is remote, set the type to
         * remote and add the appropriate chassis. */
        const char *req_chassis = smap_get(&op->nbrp->options,
                                           "requested-chassis");
        const struct sbrec_chassis *sb_chassis = NULL;
        const char *type = "patch";
        if (is_cr_port(op)) {
            type = "chassisredirect";
        } else if (lr_chassis) {
            type = "l3gateway";
        } else if (req_chassis) {
            const struct sbrec_chassis *tr_chassis = chassis_lookup(
                sbrec_chassis_by_name, sbrec_chassis_by_hostname, req_chassis);
            bool trp = tr_chassis && smap_get_bool(&tr_chassis->other_config,
                                                   "is-remote", false);
            sb_chassis = trp ? tr_chassis : NULL;
            type = trp ? "remote" : "patch";
        }

        sbrec_port_binding_set_type(op->sb, type);
        sbrec_port_binding_set_requested_chassis(op->sb, sb_chassis);
        if (sb_chassis) {
            sbrec_port_binding_set_chassis(op->sb, sb_chassis);
        }

        if (is_cr_port(op)) {
            ovs_assert(sbrec_chassis_by_name);
            ovs_assert(sbrec_chassis_by_hostname);
            ovs_assert(sbrec_ha_chassis_grp_by_name);
            ovs_assert(active_ha_chassis_grps);

            if (op->nbrp->ha_chassis_group) {
                if (op->nbrp->n_gateway_chassis) {
                    static struct vlog_rate_limit rl
                        = VLOG_RATE_LIMIT_INIT(1, 1);
                    VLOG_WARN_RL(&rl, "Both ha_chassis_group and "
                                 "gateway_chassis configured on port %s; "
                                 "ignoring the latter.", op->nbrp->name);
                }

                /* HA Chassis group is set. Ignore 'gateway_chassis'. */
                sync_ha_chassis_group_for_sbpb(ovnsb_txn,
                                               sbrec_chassis_by_name,
                                               sbrec_ha_chassis_grp_by_name,
                                               op->nbrp->ha_chassis_group,
                                               op->sb);
                sset_add(active_ha_chassis_grps,
                         op->nbrp->ha_chassis_group->name);
            } else if (op->nbrp->n_gateway_chassis) {
                /* Legacy gateway_chassis support.
                 * Create ha_chassis_group for the Northbound gateway_chassis
                 * associated with the lrp. */
                if (sbpb_gw_chassis_needs_update(op->sb, op->nbrp,
                                                 sbrec_chassis_by_name)) {
                    copy_gw_chassis_from_nbrp_to_sbpb(
                        ovnsb_txn, sbrec_chassis_by_name,
                        sbrec_ha_chassis_grp_by_name, op->nbrp, op->sb);
                }

                sset_add(active_ha_chassis_grps, op->nbrp->name);
            } else {
                /* Nothing is set. Clear ha_chassis_group  from pb. */
                if (op->sb->ha_chassis_group) {
                    sbrec_port_binding_set_ha_chassis_group(op->sb, NULL);
                }
            }

            if (op->sb->n_gateway_chassis) {
                /* Delete the legacy gateway_chassis from the pb. */
                sbrec_port_binding_set_gateway_chassis(op->sb, NULL, 0);
            }
        }

        sbrec_port_binding_set_parent_port(op->sb, NULL);
        sbrec_port_binding_set_tag(op->sb, NULL, 0);

        struct ds s = DS_EMPTY_INITIALIZER;
        lrp_network_to_string(op->primary_port
                              ? &op->primary_port->lrp_networks
                              : &op->lrp_networks,
                              &s, false);
        const char *addresses = ds_cstr(&s);
        sbrec_port_binding_set_mac(op->sb, &addresses, 1);
        ds_destroy(&s);

        sbrec_port_binding_set_external_ids(op->sb, &op->nbrp->external_ids);
    } else {
        if (op->mirror_target_port) {
            /* In case of using a lport mirror, we establish a port binding
             * with mirror target port to act it like container port without
             * tag it by vlan tag. */
            sbrec_port_binding_set_type(op->sb, "mirror");
            sbrec_port_binding_set_mirror_port(op->sb,
                                               op->mirror_target_port->key);
            goto common;
        }

        if (!lsp_is_router(op->nbsp)) {
            uint32_t queue_id = smap_get_int(
                    &op->sb->options, "qdisc_queue_id", 0);
            bool has_qos = port_has_qos_params(&op->nbsp->options);
            struct smap options;

            if (has_qos && !queue_id) {
                ovs_assert(queue_id_bitmap);
                queue_id = allocate_queueid(queue_id_bitmap);
            } else if (!has_qos && queue_id) {
                ovs_assert(queue_id_bitmap);
                bitmap_set0(queue_id_bitmap, queue_id);
                queue_id = 0;
            }

            smap_clone(&options, &op->nbsp->options);

            if (queue_id) {
                if (ls_has_localnet_port(op->od)) {
                    struct ovn_port *port = vector_get(&op->od->localnet_ports,
                                                       0, struct ovn_port *);
                    const char *physical_network = smap_get(
                            &port->nbsp->options, "network_name");
                    if (physical_network) {
                        smap_add(&options, "qos_physical_network",
                                 physical_network);
                    }
                }
                smap_add_format(&options,
                                "qdisc_queue_id", "%d", queue_id);
            }

            if (smap_get_bool(&op->od->nbs->other_config, "vlan-passthru", false)) {
                smap_add(&options, "vlan-passthru", "true");
            }

            ovn_port_update_sbrec_chassis(sbrec_chassis_by_name,
                                          sbrec_chassis_by_hostname, op);

            /* Retain activated chassis flags. */
            if (op->sb->requested_additional_chassis) {
                const char *activated_str = smap_get(
                    &op->sb->options, "additional-chassis-activated");
                if (activated_str) {
                    smap_add(&options, "additional-chassis-activated",
                             activated_str);
                }
            }

            /* Preserve virtual port options. */
            if (!strcmp(op->nbsp->type, "virtual")) {
                const char *last_claim = smap_get(&op->sb->options,
                                                  "vport-last-claim");
                if (last_claim) {
                    smap_add(&options, "vport-last-claim", last_claim);
                }

                const char *backoff = smap_get(&op->sb->options,
                                               "vport-backoff");
                if (backoff) {
                    smap_add(&options, "vport-backoff", backoff);
                }
            }

            if (lsp_is_remote(op->nbsp) ||
                op->sb->requested_additional_chassis) {
                /* ovn-northd is supposed to set port_binding for remote ports
                 * if requested chassis is marked as remote. In addition,
                 * if the primary chassis is remote bind it.*/
                if (op->sb->requested_chassis &&
                    smap_get_bool(&op->sb->requested_chassis->other_config,
                                  "is-remote", false)) {
                    sbrec_port_binding_set_chassis(op->sb,
                                                   op->sb->requested_chassis);
                    smap_add(&options, "is-remote-nb-bound", "true");
                } else if (smap_get_bool(&op->sb->options,
                                         "is-remote-nb-bound", false)) {
                    sbrec_port_binding_set_chassis(op->sb, NULL);
                    smap_add(&options, "is-remote-nb-bound", "false");
                }
            } else if (op->sb->chassis &&
                       smap_get_bool(&op->sb->chassis->other_config,
                                     "is-remote", false)) {
                /* It's not a remote port but if the chassis is set and if
                 * it's a remote chassis, and we don't have any additional
                 * chassis then clear it. */
                sbrec_port_binding_set_chassis(op->sb, NULL);
            }

            if (lsp_is_switch(op->nbsp) && op->peer) {
                smap_add(&options, "peer", op->peer->key);
            }

            sbrec_port_binding_set_options(op->sb, &options);
            smap_destroy(&options);
            if (lsp_is_switch(op->nbsp)) {
                sbrec_port_binding_set_type(op->sb, "patch");
            } else if (ovn_is_known_nb_lsp_type(op->nbsp->type)) {
                sbrec_port_binding_set_type(op->sb, op->nbsp->type);
            } else {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(
                    &rl, "Unknown port type '%s' set on logical switch '%s'.",
                    op->nbsp->type, op->nbsp->name);
            }

            sbrec_port_binding_set_nat_addresses(op->sb, NULL, 0);

            if (!strcmp(op->nbsp->type, "external")) {
                ovs_assert(sbrec_chassis_by_name);
                ovs_assert(sbrec_chassis_by_hostname);
                ovs_assert(sbrec_ha_chassis_grp_by_name);
                ovs_assert(active_ha_chassis_grps);
                if (op->nbsp->ha_chassis_group) {
                    sync_ha_chassis_group_for_sbpb(
                        ovnsb_txn, sbrec_chassis_by_name,
                        sbrec_ha_chassis_grp_by_name,
                        op->nbsp->ha_chassis_group,
                        op->sb);
                    sset_add(active_ha_chassis_grps,
                             op->nbsp->ha_chassis_group->name);
                } else {
                    sbrec_port_binding_set_ha_chassis_group(op->sb, NULL);
                }
            } else if (op->sb->ha_chassis_group) {
                /* Clear the port bindings ha_chassis_group if the type is
                 * not external and if this column is set.  This can happen
                 * when an external port is reset to type normal and
                 * ha_chassis_group cleared in the same transaction. */
                sbrec_port_binding_set_ha_chassis_group(op->sb, NULL);
            }
        } else {
            if (op->sb->chassis &&
                smap_get_bool(&op->sb->chassis->other_config,
                              "is-remote", false)) {
                sbrec_port_binding_set_chassis(op->sb, NULL);
            }

            const char *chassis = NULL;
            if (op->peer && op->peer->od && op->peer->od->nbr) {
                chassis = smap_get(&op->peer->od->nbr->options, "chassis");
            }

            /* A switch port connected to a gateway router is also of
             * type "l3gateway". */
            if (chassis) {
                sbrec_port_binding_set_type(op->sb, "l3gateway");
            } else if (is_cr_port(op)) {
                sbrec_port_binding_set_type(op->sb, "chassisredirect");
                ovs_assert(op->primary_port->peer);
                ovs_assert(op->primary_port->peer->cr_port);
                ovs_assert(op->primary_port->peer->cr_port->sb);
                sbrec_port_binding_set_ha_chassis_group(
                    op->sb,
                    op->primary_port->peer->cr_port->sb->ha_chassis_group);

            } else {
                sbrec_port_binding_set_type(op->sb, "patch");
            }

            const char *router_port = smap_get(&op->nbsp->options,
                                               "router-port");
            if (router_port || chassis || is_cr_port(op)) {
                struct smap new;
                smap_init(&new);

                if (is_cr_port(op)) {
                    smap_add(&new, "distributed-port", op->primary_port->key);
                } else if (router_port) {
                    /* op->peer can be null if the peer is disabed. In this
                     * case we fall back to the router_port string which
                     * might be wrong, but since the port does not exist that
                     * does not matter. */
                    if (op->peer) {
                        smap_add(&new, "peer", op->peer->key);
                    } else {
                        smap_add(&new, "peer", router_port);
                    }
                    /* Add enable_router_port_acl option for CT zone alloc
                     * to patch ports that need ACL processing. */
                    if (op->enable_router_port_acl) {
                        smap_add(&new, "enable_router_port_acl", "true");
                    }
                }
                if (chassis) {
                    smap_add(&new, "l3gateway-chassis", chassis);
                }
                sbrec_port_binding_set_options(op->sb, &new);
                smap_destroy(&new);
            } else {
                sbrec_port_binding_set_options(op->sb, NULL);
            }
        }

        sbrec_port_binding_set_parent_port(op->sb, op->nbsp->parent_name);
        sbrec_port_binding_set_tag(op->sb, op->nbsp->tag, op->nbsp->n_tag);
        sbrec_port_binding_set_mac(op->sb, (const char **) op->nbsp->addresses,
                                   op->nbsp->n_addresses);
        sbrec_port_binding_set_port_security(
            op->sb, (const char **) op->nbsp->port_security,
            op->nbsp->n_port_security);

        struct smap ids = SMAP_INITIALIZER(&ids);
        smap_clone(&ids, &op->nbsp->external_ids);
        const char *name = smap_get(&ids, "neutron:port_name");
        if (name && name[0]) {
            smap_add(&ids, "name", name);
        }
        sbrec_port_binding_set_external_ids(op->sb, &ids);
        smap_destroy(&ids);

        if (!op->nbsp->n_mirror_rules) {
            /* Nothing is set. Clear mirror_rules from pb. */
            sbrec_port_binding_set_mirror_rules(op->sb, NULL, 0);
        } else {
            /* Check if SB DB update needed */
            sbrec_port_binding_update_mirror_rules(sbrec_mirror_table, op);
        }

    }

common:
    if (op->tunnel_key != op->sb->tunnel_key) {
        sbrec_port_binding_set_tunnel_key(op->sb, op->tunnel_key);
    }

    ovn_port_update_requested_encap(sbrec_encap_by_ip, op,
                                    was_requested_encap_ip);

    /* ovn-controller will update 'Port_Binding.up' only if it was explicitly
     * set to 'false'.
     */
    if (!op->sb->n_up) {
        bool up = false;
        sbrec_port_binding_set_up(op->sb, &up, 1);
    }
}

/* Remove mac_binding entries that refer to logical_ports which are
 * deleted. */
static void
cleanup_mac_bindings(
    const struct sbrec_mac_binding_table *sbrec_mac_binding_table,
    struct hmap *lr_datapaths, struct hmap *lr_ports)
{
    const struct sbrec_mac_binding *b;
    SBREC_MAC_BINDING_TABLE_FOR_EACH_SAFE (b, sbrec_mac_binding_table) {
        const struct ovn_datapath *od =
            ovn_datapath_from_sbrec_(lr_datapaths, b->datapath);

        if (!od || ovn_datapath_is_stale(od) ||
            !ovn_port_find(lr_ports, b->logical_port)) {
            sbrec_mac_binding_delete(b);
        }
    }
}

static void
cleanup_sb_ha_chassis_groups(
    const struct sbrec_ha_chassis_group_table *sbrec_ha_chassis_group_table,
    struct sset *active_ha_chassis_groups)
{
    const struct sbrec_ha_chassis_group *b;
    SBREC_HA_CHASSIS_GROUP_TABLE_FOR_EACH_SAFE (b,
                                sbrec_ha_chassis_group_table) {
        if (!sset_contains(active_ha_chassis_groups, b->name)) {
            sbrec_ha_chassis_group_delete(b);
        }
    }
}

static void
cleanup_stale_fdb_entries(const struct sbrec_fdb_table *sbrec_fdb_table,
                          struct hmap *ls_datapaths)
{
    const struct sbrec_fdb *fdb_e;
    SBREC_FDB_TABLE_FOR_EACH_SAFE (fdb_e, sbrec_fdb_table) {
        struct ovn_datapath *od =
            ovn_datapath_find_by_key(ls_datapaths, fdb_e->dp_key);
        if (!od || ovn_datapath_is_stale(od) ||
            !ovn_tnlid_present(&od->fdb_ports_tnlids, fdb_e->port_key)) {
            sbrec_fdb_delete(fdb_e);
        }
    }
}

static void
delete_fdb_entries(struct ovsdb_idl_index *sbrec_fdb_by_dp_and_port,
                 uint32_t dp_key, uint32_t port_key)
{
    struct sbrec_fdb *target =
        sbrec_fdb_index_init_row(sbrec_fdb_by_dp_and_port);
    sbrec_fdb_index_set_dp_key(target, dp_key);
    sbrec_fdb_index_set_port_key(target, port_key);

    struct sbrec_fdb *fdb_e;
    SBREC_FDB_FOR_EACH_EQUAL (fdb_e, target, sbrec_fdb_by_dp_and_port) {
        sbrec_fdb_delete(fdb_e);
    }
    sbrec_fdb_index_destroy_row(target);
}

struct service_monitor_info {
    struct hmap_node hmap_node;
    const struct sbrec_service_monitor *sbrec_mon;
    bool required;
};


static inline bool
monitor_info_matches(const struct service_monitor_info *mon_info,
                     const char *ip, const char *logical_port,
                     uint16_t service_port, const char *protocol)
{
    return (mon_info->sbrec_mon->port == service_port &&
            !strcmp(mon_info->sbrec_mon->ip, ip) &&
            !strcmp(mon_info->sbrec_mon->protocol, protocol) &&
            !strcmp(mon_info->sbrec_mon->logical_port, logical_port));
}

static struct service_monitor_info *
get_service_mon(const struct hmap *local_svc_monitors_map,
                const struct hmap *ic_learned_svc_monitors_map,
                const char *ip, const char *logical_port,
                uint16_t service_port, const char *protocol)
{
    if (!ip || !logical_port || !protocol) {
        return NULL;
    }
    uint32_t hash = service_port;
    hash = hash_string(ip, hash);
    hash = hash_string(logical_port, hash);

    struct service_monitor_info *mon_info;
    for (const struct hmap *map = local_svc_monitors_map; ;
         map = (map == local_svc_monitors_map)
         ? ic_learned_svc_monitors_map : NULL) {
        if (!map) {
            break;
        }
        HMAP_FOR_EACH_WITH_HASH (mon_info, hmap_node, hash, map) {
            if (monitor_info_matches(mon_info, ip, logical_port,
                                     service_port, protocol)) {
                return mon_info;
            }
        }
    }

    return NULL;
}

static void
set_service_mon_options(const struct sbrec_service_monitor *sbrec_mon,
                        const struct smap *nb_hc_options,
                        const char *target_az_name)
{
    struct smap sb_svc_options = SMAP_INITIALIZER(&sb_svc_options);

    smap_clone(&sb_svc_options, nb_hc_options);
    if (target_az_name) {
        smap_add(&sb_svc_options, "az-name", target_az_name);
    }
    sbrec_service_monitor_set_options(sbrec_mon, &sb_svc_options);
    smap_destroy(&sb_svc_options);
}

static struct service_monitor_info *
create_or_get_service_mon(struct ovsdb_idl_txn *ovnsb_txn,
                          struct hmap *local_svc_monitors_map,
                          struct hmap *ic_learned_svc_monitors_map,
                          const char *type, const char *ip,
                          const char *logical_port,
                          const char *logical_input_port,
                          uint16_t service_port, const char *protocol,
                          bool remote_backend)
{
    struct service_monitor_info *mon_info =
        get_service_mon(local_svc_monitors_map,
                        ic_learned_svc_monitors_map,
                        ip, logical_port, service_port, protocol);

    if (mon_info) {
        /*
         * if a similar record was created by the interconet database,
         * then we transfer ownership rights to delete to northd:
         * northd will create logical flows and delete the entry
         * when the backend is no longer used locally.
         */
        sbrec_service_monitor_set_ic_learned(mon_info->sbrec_mon,
                                             false);
        mon_info->required = true;
        return mon_info;
    }

    /* get_service_mon() also calculates the hash the same way. */
    uint32_t hash = service_port;
    hash = hash_string(ip, hash);
    hash = hash_string(logical_port, hash);

    struct sbrec_service_monitor *sbrec_mon =
        sbrec_service_monitor_insert(ovnsb_txn);
    sbrec_service_monitor_set_type(sbrec_mon, type);
    sbrec_service_monitor_set_ip(sbrec_mon, ip);
    sbrec_service_monitor_set_port(sbrec_mon, service_port);
    sbrec_service_monitor_set_logical_port(sbrec_mon, logical_port);
    if (logical_input_port) {
        sbrec_service_monitor_set_logical_input_port(sbrec_mon,
                                                     logical_input_port);
    }
    sbrec_service_monitor_set_protocol(sbrec_mon, protocol);
    sbrec_service_monitor_set_remote(sbrec_mon, remote_backend);
    sbrec_service_monitor_set_ic_learned(sbrec_mon, false);

    /* A freshly created monitor has not been probed yet.  Start it as
     * "offline" so that traffic is not forwarded to a backend whose health
     * is still unknown.  ovn-controller updates the status to "online" once
     * the first health check probe succeeds. */
    sbrec_service_monitor_set_status(sbrec_mon, "offline");

    mon_info = xzalloc(sizeof *mon_info);
    mon_info->sbrec_mon = sbrec_mon;
    mon_info->required = true;
    hmap_insert(local_svc_monitors_map, &mon_info->hmap_node, hash);

    return mon_info;
}

enum nf_port_binding_state {
    NF_PORT_STATE_UNKNOWN,
    NF_PORT_STATE_CHASSIS_INVALID,
    NF_PORT_STATE_DOWN,
    NF_PORT_STATE_UP
};

static enum nf_port_binding_state
network_function_port_binding_state(const char **ports, size_t n_ports,
                                    struct hmap *ls_ports,
                                    const char **chassis_name_pptr)
{
    const char *chassis_name = NULL;
    size_t n_port_up = 0;

    for (size_t i = 0; i < n_ports; i++) {
        const char *port = ports[i];
        struct ovn_port *op = ovn_port_find(ls_ports, port);
        if (op == NULL) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_ERR_RL(&rl, "NetworkFunction: skip health check, port:%s "
                        "not found",  port);
            return NF_PORT_STATE_UNKNOWN;
        }
        if (op->sb && op->sb->chassis) {
            if (chassis_name == NULL) {
                chassis_name = op->sb->chassis->name;
            } else if (strcmp(chassis_name, op->sb->chassis->name)) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_ERR_RL(&rl, "NetworkFunction: chassis mismatch "
                            "for port:%s chassis:%s peer_port_chassis:%s",
                            port, op->sb->chassis->name, chassis_name);
                return NF_PORT_STATE_CHASSIS_INVALID;
            }
            if (op->sb->n_up && op->sb->up[0]) {
                n_port_up++;
            }
        } else {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_ERR_RL(&rl, "NetworkFunction: chassis not set for port:%s",
                        port);
            return NF_PORT_STATE_CHASSIS_INVALID;
        }
    }

    if (chassis_name_pptr) {
        *chassis_name_pptr = chassis_name;
    }

    return n_port_up == n_ports ? NF_PORT_STATE_UP : NF_PORT_STATE_DOWN;
}

static void
ovn_nf_svc_create(struct ovsdb_idl_txn *ovnsb_txn,
                  const struct nbrec_network_function *nbrec_nf,
                  const struct svc_monitor_addresses *svc_global_addresses,
                  struct hmap *local_svc_monitors_map,
                  struct hmap *ic_learned_svc_monitors_map,
                  struct sset *svc_monitor_lsps,
                  struct hmap *ls_ports)
{
    static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);

    if (!svc_global_addresses->ip_src || !svc_global_addresses->ip_dst) {
        VLOG_ERR_RL(&rl, "NetworkFunction %s: invalid service monitor",
                         nbrec_nf->name);
        return;
    }

    const char *ports[] = {nbrec_nf->outport->name, nbrec_nf->inport->name};
    size_t n_ports = ARRAY_SIZE(ports);
    const char *chassis_name = NULL;

    for (size_t i = 0; i < n_ports; i++) {
        const char *port = ports[i];
        sset_add(svc_monitor_lsps, port);
    }

    enum nf_port_binding_state port_state =
        network_function_port_binding_state(ports, n_ports, ls_ports,
                                            &chassis_name);
    if (port_state == NF_PORT_STATE_UNKNOWN) {
        return;
    }

    struct service_monitor_info *mon_info =
        create_or_get_service_mon(ovnsb_txn,
                                  local_svc_monitors_map,
                                  ic_learned_svc_monitors_map,
                                  "network-function",
                                  svc_global_addresses->ip_dst,
                                  nbrec_nf->outport->name,
                                  nbrec_nf->inport->name,
                                  0, "icmp", false);

    set_service_mon_options(mon_info->sbrec_mon,
                            &nbrec_nf->health_check->options, NULL);

    if (!mon_info->sbrec_mon->src_mac ||
        strcmp(mon_info->sbrec_mon->src_mac, svc_global_addresses->mac_src)) {
        sbrec_service_monitor_set_src_mac(mon_info->sbrec_mon,
                                          svc_global_addresses->mac_src);
    }

    if (!mon_info->sbrec_mon->mac ||
        strcmp(mon_info->sbrec_mon->mac, svc_global_addresses->mac_dst)) {
        sbrec_service_monitor_set_mac(mon_info->sbrec_mon,
                                      svc_global_addresses->mac_dst);
    }

    if (!mon_info->sbrec_mon->src_ip ||
        strcmp(mon_info->sbrec_mon->src_ip, svc_global_addresses->ip_src)) {
        sbrec_service_monitor_set_src_ip(mon_info->sbrec_mon,
                                         svc_global_addresses->ip_src);
    }

    if (!mon_info->sbrec_mon->ip ||
        strcmp(mon_info->sbrec_mon->ip, svc_global_addresses->ip_dst)) {
        sbrec_service_monitor_set_ip(mon_info->sbrec_mon,
                                     svc_global_addresses->ip_dst);
    }

    if (port_state != NF_PORT_STATE_UP && mon_info->sbrec_mon->status
        && !strcmp(mon_info->sbrec_mon->status, "online")) {
        sbrec_service_monitor_set_status(mon_info->sbrec_mon, "offline");
    }

    if (chassis_name && strcmp(mon_info->sbrec_mon->chassis_name,
                               chassis_name)) {
        sbrec_service_monitor_set_chassis_name(mon_info->sbrec_mon,
                                               chassis_name);
    }
}

static void
ovn_lb_svc_create(struct ovsdb_idl_txn *ovnsb_txn,
                  const struct ovn_lb_datapaths *lb_dps,
                  const struct svc_monitor_addresses *svc_global_addresses,
                  struct hmap *ls_ports,
                  struct sset *svc_monitor_lsps,
                  struct hmap *local_svc_monitors_map,
                  struct hmap *ic_learned_svc_monitors_map)
{
    const struct ovn_northd_lb *lb = lb_dps->lb;

    if (lb->template) {
        return;
    }

    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb->vips[i];
        struct ovn_northd_lb_vip *lb_vip_nb = &lb->vips_nb[i];

        for (size_t j = 0; j < vector_len(&lb_vip->backends); j++) {
            const struct ovn_lb_backend *backend =
                vector_get_ptr(&lb_vip->backends, j);
            struct ovn_northd_lb_backend *backend_nb =
                &lb_vip_nb->backends_nb[j];

            if (!backend_nb->health_check) {
                continue;
            }

            sset_add(svc_monitor_lsps, backend_nb->logical_port);
            struct ovn_port *op = ovn_port_find(ls_ports,
                                                backend_nb->logical_port);

            if (!backend_nb->remote_backend &&
                (!op || !lsp_is_enabled(op->nbsp))) {
                continue;
            }

            ovn_northd_lb_backend_set_mon_port(lb_dps, op, backend_nb);

            /* If the service monitor is backed by a real port, use its MAC
             * address instead of the default service check MAC. */
            const struct eth_addr *source_mac_ea;
            const char *source_mac;
            if (backend_nb->svc_mon_lrp) {
                source_mac_ea = &backend_nb->svc_mon_lrp->lrp_networks.ea;
                source_mac = backend_nb->svc_mon_lrp->lrp_networks.ea_s;
            } else {
                source_mac_ea = &svc_global_addresses->mac_ea_src;
                source_mac = svc_global_addresses->mac_src;
            }

            const char *protocol = lb->nlb->protocol;
            if (!protocol || !protocol[0]) {
                protocol = "tcp";
            }

            struct service_monitor_info *mon_info =
                create_or_get_service_mon(ovnsb_txn,
                                          local_svc_monitors_map,
                                          ic_learned_svc_monitors_map,
                                          "load-balancer",
                                          backend->ip_str,
                                          backend_nb->logical_port,
                                          NULL,
                                          backend->port,
                                          protocol,
                                          backend_nb->remote_backend);

            set_service_mon_options(mon_info->sbrec_mon,
                                    &lb_vip_nb->lb_health_check->options,
                                    backend_nb->az_name);
            struct eth_addr ea;
            if (!mon_info->sbrec_mon->src_mac ||
                !eth_addr_from_string(mon_info->sbrec_mon->src_mac, &ea) ||
                !eth_addr_equals(ea, *source_mac_ea)) {
                sbrec_service_monitor_set_src_mac(mon_info->sbrec_mon,
                                                  source_mac);
            }

            if (!mon_info->sbrec_mon->src_ip ||
                strcmp(mon_info->sbrec_mon->src_ip,
                       backend_nb->svc_mon_src_ip)) {
                sbrec_service_monitor_set_src_ip(
                    mon_info->sbrec_mon,
                    backend_nb->svc_mon_src_ip);
            }

            /* Unbound ports are not probed by any chassis: fail closed. */
            if (!backend_nb->remote_backend &&
                (!op->sb->chassis || !op->sb->n_up || !op->sb->up[0])
                && mon_info->sbrec_mon->status
                && !strcmp(mon_info->sbrec_mon->status, "online")) {
                sbrec_service_monitor_set_status(mon_info->sbrec_mon,
                                                 "offline");
            }

            if (!backend_nb->remote_backend) {
                const char *chassis_name = op->sb->chassis
                                           ? op->sb->chassis->name : "";
                if (strcmp(mon_info->sbrec_mon->chassis_name, chassis_name)) {
                    sbrec_service_monitor_set_chassis_name(mon_info->sbrec_mon,
                                                           chassis_name);
                }
            }
        }
    }
}

static bool
backend_is_available(const struct ovn_northd_lb *lb,
                     const struct ovn_lb_backend *backend,
                     const struct ovn_northd_lb_backend *backend_nb,
                     const struct svc_monitors_map_data *svc_mons_data)
{
    char *protocol = lb->nlb->protocol;
    if (!protocol || !protocol[0]) {
        protocol = "tcp";
    }

    struct service_monitor_info *mon_info =
        get_service_mon(svc_mons_data->local_svc_monitors_map,
                        svc_mons_data->ic_learned_svc_monitors_map,
                        backend->ip_str,
                        backend_nb->logical_port,
                        backend->port,
                        protocol);

    if (!mon_info) {
        return false;
    }

    ovs_assert(mon_info->sbrec_mon);

    return (mon_info->sbrec_mon->status &&
           strcmp(mon_info->sbrec_mon->status, "online")) ?
           false : true;
}

static bool
build_lb_vip_actions(const struct ovn_northd_lb *lb,
                     const struct ovn_lb_vip *lb_vip,
                     const struct ovn_northd_lb_vip *lb_vip_nb,
                     struct ds *action, char *selection_fields,
                     struct ds *skip_snat_action,
                     struct ds *force_snat_action,
                     const struct svc_monitors_map_data *svc_mons_data,
                     bool ls_dp)
{
    bool reject =
        vector_is_empty(&lb_vip->backends) && lb_vip->empty_backend_rej;
    bool drop =
        vector_is_empty(&lb_vip->backends) && !lb_vip->empty_backend_rej;

    if (ls_dp || lb->affinity_timeout) {
        const char *ip_reg =
            lb_vip->address_family == AF_INET ? REG_LB_IPV4 : REG_LB_IPV6;
        ds_put_format(action, "%s = %s; ", ip_reg, lb_vip->vip_str);

        if (lb_vip->port_str) {
            ds_put_format(action, REG_LB_PORT" = %s; ", lb_vip->port_str);
        }
    }

    ds_put_format(action, "%s", lb->is_distributed
                  ? "ct_lb_mark_local(backends="
                  : "ct_lb_mark(backends=");

    if (lb_vip_nb->lb_health_check || lb->is_distributed) {
        size_t i = 0;
        size_t n_active_backends = 0;
        const struct ovn_lb_backend *backend;
        VECTOR_FOR_EACH_PTR (&lb_vip->backends, backend) {
            struct ovn_northd_lb_backend *backend_nb =
                &lb_vip_nb->backends_nb[i++];
            bool ipv6_backend = !IN6_IS_ADDR_V4MAPPED(&backend->ip);

            /* XXX: Remove these checks: by changing the iteration
             * only for selected backends. */
            if (lb_vip_nb->lb_health_check &&
                !backend_nb->health_check) {
                continue;
            }

            if (lb->is_distributed &&
                !backend_nb->distributed_backend) {
                continue;
            }

            if (backend_nb->health_check &&
                !backend_is_available(lb,
                                      backend,
                                      backend_nb,
                                      svc_mons_data)) {
                continue;
            }

            if (backend_nb->distributed_backend) {
                ds_put_format(action, "\"%s\":", backend_nb->logical_port);
            }
            ds_put_format(action,
                          ipv6_backend ? "[%s]:%"PRIu16"," : "%s:%"PRIu16",",
                          backend->ip_str, backend->port);
            n_active_backends++;
        }
        ds_chomp(action, ',');

        drop = !n_active_backends && !lb_vip->empty_backend_rej;
        reject = !n_active_backends && lb_vip->empty_backend_rej;
    } else {
        ds_put_format(action, "%s", lb_vip_nb->backend_ips);
    }

    if (reject) {
        int stage = ls_dp ? ovn_stage_get_table(S_SWITCH_OUT_QOS)
                          : ovn_stage_get_table(S_ROUTER_OUT_SNAT);
        ds_clear(action);
        ds_put_format(action, "reg0 = 0; reject { outport <-> inport; "
                              "next(pipeline=egress,table=%d);};", stage);
    } else if (drop) {
        ds_clear(action);
        ds_put_cstr(action, debug_drop_action());
    } else if (selection_fields && selection_fields[0]) {
        ds_put_format(action, "; hash_fields=\"%s\"", selection_fields);
    }

    bool is_lb_action = !(reject || drop);
    const char *enclose = is_lb_action ? ");" : "";

    if (!ls_dp) {
        if (!drop) {
            ds_put_cstr(skip_snat_action, "flags.skip_snat_for_lb = 1; ");
            ds_put_cstr(force_snat_action, "flags.force_snat_for_lb = 1; ");
        }
        ds_put_format(skip_snat_action, "%s%s",
                      ds_cstr(action),
                      is_lb_action ? "; skip_snat);" : enclose);
        ds_put_format(force_snat_action, "%s%s",
                      ds_cstr(action),
                      is_lb_action ? "; force_snat);" : enclose);
    }

    ds_put_cstr(action, enclose);

    return reject;
}

static inline void
handle_od_lb_datapath_modes(struct ovn_datapath *od,
                            struct ovn_lb_datapaths *lb_dps)
{
    if (od->nbs && od->lb_with_stateless_mode) {
        hmapx_add(&lb_dps->ls_lb_with_stateless_mode, od);
    }

    if (od->nbr && lb_dps->lb->is_distributed) {
        od->is_distributed = true;
    }
}

static void
build_lb_datapaths(const struct hmap *lbs, const struct hmap *lb_groups,
                   struct ovn_datapaths *ls_datapaths,
                   struct ovn_datapaths *lr_datapaths,
                   struct hmap *lb_datapaths_map,
                   struct hmap *lb_group_datapaths_map)
{
    const struct nbrec_load_balancer_group *nbrec_lb_group;
    struct ovn_lb_group_datapaths *lb_group_dps;
    const struct ovn_lb_group *lb_group;
    struct ovn_lb_datapaths *lb_dps;
    const struct ovn_northd_lb *lb;

    hmap_init(lb_datapaths_map);
    hmap_init(lb_group_datapaths_map);

    HMAP_FOR_EACH (lb, hmap_node, lbs) {
        lb_dps = ovn_lb_datapaths_create(lb, ods_size(ls_datapaths),
                                         ods_size(lr_datapaths));
        hmap_insert(lb_datapaths_map, &lb_dps->hmap_node,
                    uuid_hash(&lb->nlb->header_.uuid));
    }

    HMAP_FOR_EACH (lb_group, hmap_node, lb_groups) {
        lb_group_dps = ovn_lb_group_datapaths_create(
            lb_group, ods_size(ls_datapaths), ods_size(lr_datapaths));
        hmap_insert(lb_group_datapaths_map, &lb_group_dps->hmap_node,
                    uuid_hash(&lb_group->uuid));
    }

    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, &ls_datapaths->datapaths) {
        if (!od->nbs) {
            continue;
        }

        for (size_t i = 0; i < od->nbs->n_load_balancer; i++) {
            const struct uuid *lb_uuid =
                &od->nbs->load_balancer[i]->header_.uuid;
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
            ovs_assert(lb_dps);
            ovn_lb_datapaths_add_ls(lb_dps, 1, &od, ods_size(ls_datapaths));
            handle_od_lb_datapath_modes(od, lb_dps);
        }

        for (size_t i = 0; i < od->nbs->n_load_balancer_group; i++) {
            nbrec_lb_group = od->nbs->load_balancer_group[i];
            const struct uuid *lb_group_uuid = &nbrec_lb_group->header_.uuid;
            lb_group_dps =
                ovn_lb_group_datapaths_find(lb_group_datapaths_map,
                                            lb_group_uuid);
            ovs_assert(lb_group_dps);
            ovn_lb_group_datapaths_add_ls(lb_group_dps, 1, &od);
        }
    }

    HMAP_FOR_EACH (od, key_node, &lr_datapaths->datapaths) {
        ovs_assert(od->nbr);

        for (size_t i = 0; i < od->nbr->n_load_balancer_group; i++) {
            nbrec_lb_group = od->nbr->load_balancer_group[i];
            const struct uuid *lb_group_uuid = &nbrec_lb_group->header_.uuid;

            lb_group_dps =
                ovn_lb_group_datapaths_find(lb_group_datapaths_map,
                                            lb_group_uuid);
            ovs_assert(lb_group_dps);
            ovn_lb_group_datapaths_add_lr(lb_group_dps, od);
        }

        for (size_t i = 0; i < od->nbr->n_load_balancer; i++) {
            const struct uuid *lb_uuid =
                &od->nbr->load_balancer[i]->header_.uuid;
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
            ovs_assert(lb_dps);
            ovn_lb_datapaths_add_lr(lb_dps, 1, &od, ods_size(lr_datapaths));
            handle_od_lb_datapath_modes(od, lb_dps);
        }
    }

    HMAP_FOR_EACH (lb_group_dps, hmap_node, lb_group_datapaths_map) {
        for (size_t j = 0; j < lb_group_dps->lb_group->n_lbs; j++) {
            const struct uuid *lb_uuid =
                &lb_group_dps->lb_group->lbs[j]->nlb->header_.uuid;
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
            ovs_assert(lb_dps);
            ovn_lb_datapaths_add_ls(lb_dps, vector_len(&lb_group_dps->ls),
                                    vector_get_array(&lb_group_dps->ls),
                                    ods_size(ls_datapaths));
            ovn_lb_datapaths_add_lr(lb_dps, vector_len(&lb_group_dps->lr),
                                    vector_get_array(&lb_group_dps->lr),
                                    ods_size(lr_datapaths));

            struct ovn_datapath *grp_od;
            VECTOR_FOR_EACH (&lb_group_dps->lr, grp_od) {
                handle_od_lb_datapath_modes(grp_od, lb_dps);
            }

            VECTOR_FOR_EACH (&lb_group_dps->ls, grp_od) {
                handle_od_lb_datapath_modes(grp_od, lb_dps);
            }
        }
    }
}

static void
ovn_lsp_svc_monitors_process_port(
    struct ovsdb_idl_txn *ovnsb_txn,
    const struct ovn_port *op,
    const struct svc_monitor_addresses *svc_global_addresses,
    struct hmap *local_svc_monitors_map,
    struct sset *svc_monitor_lsps)
{
    sset_add(svc_monitor_lsps, op->key);

    for (size_t i = 0; i < op->nbsp->n_health_checks; i++) {
        struct nbrec_logical_switch_port_health_check *lsp_hc =
            op->nbsp->health_checks[i];
        struct service_monitor_info *mon_info = NULL;

        /* Check if this address is still on the port */
        bool lsp_contain_ip =
            lport_addresses_contains_ip(op->lsp_addrs, op->n_lsp_addrs,
                                        lsp_hc->address);

        /* Remove outdated records */
        if (!lsp_contain_ip) {
            mon_info = get_service_mon(local_svc_monitors_map,
                                       NULL, lsp_hc->address,
                                       op->key, lsp_hc->port,
                                       lsp_hc->protocol);
            if (mon_info) {
                sbrec_service_monitor_delete(mon_info->sbrec_mon);
                hmap_remove(local_svc_monitors_map, &mon_info->hmap_node);
                free(mon_info);
            }
            continue;
        }

        mon_info = create_or_get_service_mon(ovnsb_txn,
                                             local_svc_monitors_map,
                                             NULL, "logical-switch-port",
                                             lsp_hc->address, op->key, NULL,
                                             lsp_hc->port, lsp_hc->protocol,
                                             false);

        set_service_mon_options(mon_info->sbrec_mon, &lsp_hc->options, NULL);

        struct eth_addr ea;
        if (!mon_info->sbrec_mon->src_mac ||
            !eth_addr_from_string(mon_info->sbrec_mon->src_mac, &ea) ||
            !eth_addr_equals(ea, svc_global_addresses->mac_ea_src)) {
            sbrec_service_monitor_set_src_mac(mon_info->sbrec_mon,
                                              svc_global_addresses->mac_src);
        }

        if (!mon_info->sbrec_mon->src_ip ||
            strcmp(mon_info->sbrec_mon->src_ip, lsp_hc->src_ip)) {
            sbrec_service_monitor_set_src_ip(mon_info->sbrec_mon,
                                             lsp_hc->src_ip);
        }

        /* Unbound ports are not probed by any chassis: fail closed. */
        if ((!op->sb->chassis || !op->sb->n_up || !op->sb->up[0]) &&
            mon_info->sbrec_mon->status &&
            !strcmp(mon_info->sbrec_mon->status, "online")) {
            sbrec_service_monitor_set_status(mon_info->sbrec_mon, "offline");
        }

        const char *chassis_name = op->sb->chassis ? op->sb->chassis->name
                                                   : "";
        if (strcmp(mon_info->sbrec_mon->chassis_name, chassis_name)) {
            sbrec_service_monitor_set_chassis_name(mon_info->sbrec_mon,
                                                   chassis_name);
        }
    }
}

static void
build_svc_monitors_data(
    struct ovsdb_idl_txn *ovnsb_txn,
    struct ovsdb_idl_index *sbrec_service_monitor_by_learned_type,
    const struct svc_monitor_addresses *svc_global_addresses,
    struct hmap *ls_ports, struct hmap *lb_dps_map,
    const struct nbrec_network_function_table *nbrec_network_function_table,
    struct sset *svc_monitor_lsps,
    struct hmap *local_svc_monitors_map,
    struct hmap *ic_learned_svc_monitors_map,
    struct hmapx *monitored_ports_map)
{
    const struct sbrec_service_monitor *sbrec_mon;
    struct sbrec_service_monitor *key =
        sbrec_service_monitor_index_init_row(
            sbrec_service_monitor_by_learned_type);

    sbrec_service_monitor_index_set_ic_learned(key, false);

    SBREC_SERVICE_MONITOR_FOR_EACH_EQUAL (sbrec_mon, key,
        sbrec_service_monitor_by_learned_type) {
        uint32_t hash = sbrec_mon->port;
        hash = hash_string(sbrec_mon->ip, hash);
        hash = hash_string(sbrec_mon->logical_port, hash);
        struct service_monitor_info *mon_info = xzalloc(sizeof *mon_info);
        mon_info->sbrec_mon = sbrec_mon;
        mon_info->required = false;
        hmap_insert(local_svc_monitors_map,
                    &mon_info->hmap_node, hash);
    }

    sbrec_service_monitor_index_destroy_row(key);

    struct ovn_lb_datapaths *lb_dps;
    HMAP_FOR_EACH (lb_dps, hmap_node, lb_dps_map) {
        ovn_lb_svc_create(ovnsb_txn, lb_dps,
                          svc_global_addresses,
                          ls_ports,
                          svc_monitor_lsps,
                          local_svc_monitors_map,
                          ic_learned_svc_monitors_map);
    }

    const struct nbrec_network_function *nbrec_nf;
    NBREC_NETWORK_FUNCTION_TABLE_FOR_EACH (nbrec_nf,
                            nbrec_network_function_table) {
        if (nbrec_nf->health_check) {
            /* For Network Function, health check requires both
             * inport and outport to be set.
             */
            if (!nbrec_nf->inport || !nbrec_nf->outport) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "NetworkFunction: health_check requires "
                             "both inport and outport, skipping health_check "
                             "for network_function:%s", nbrec_nf->name);
                continue;
            }
            ovn_nf_svc_create(ovnsb_txn,
                              nbrec_nf,
                              svc_global_addresses,
                              local_svc_monitors_map,
                              ic_learned_svc_monitors_map,
                              svc_monitor_lsps,
                              ls_ports);
        }
    }

    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH (hmapx_node, monitored_ports_map) {
        const struct ovn_port *op = hmapx_node->data;
        ovn_lsp_svc_monitors_process_port(ovnsb_txn, op,
                                          svc_global_addresses,
                                          local_svc_monitors_map,
                                          svc_monitor_lsps);
    }

    struct service_monitor_info *mon_info;
    HMAP_FOR_EACH_SAFE (mon_info, hmap_node, local_svc_monitors_map) {
        if (!mon_info->required) {
            sbrec_service_monitor_delete(mon_info->sbrec_mon);
            hmap_remove(local_svc_monitors_map, &mon_info->hmap_node);
            free(mon_info);
        }
    }
}

static void
build_lswitch_lbs_from_lrouter(struct ovn_datapaths *lr_datapaths,
                               struct ovn_datapaths *ls_datapaths,
                               struct hmap *lb_dps_map,
                               struct hmap *lb_group_dps_map)
{
    if (!install_ls_lb_from_router) {
        return;
    }

    struct ovn_lb_datapaths *lb_dps;
    size_t index;

    HMAP_FOR_EACH (lb_dps, hmap_node, lb_dps_map) {
        DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
            struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps,
                                                       index);
            ovn_lb_datapaths_add_ls(lb_dps, vector_len(&od->ls_peers),
                                    vector_get_array(&od->ls_peers),
                                    ods_size(ls_datapaths));
        }
    }

    struct ovn_lb_group_datapaths *lb_group_dps;
    HMAP_FOR_EACH (lb_group_dps, hmap_node, lb_group_dps_map) {
        struct ovn_datapath *od;
        VECTOR_FOR_EACH (&lb_group_dps->lr, od) {
            ovn_lb_group_datapaths_add_ls(lb_group_dps,
                                          vector_len(&od->ls_peers),
                                          vector_get_array(&od->ls_peers));
            for (size_t j = 0; j < lb_group_dps->lb_group->n_lbs; j++) {
                const struct uuid *lb_uuid =
                    &lb_group_dps->lb_group->lbs[j]->nlb->header_.uuid;
                lb_dps = ovn_lb_datapaths_find(lb_dps_map, lb_uuid);
                ovs_assert(lb_dps);
                ovn_lb_datapaths_add_ls(lb_dps, vector_len(&od->ls_peers),
                                        vector_get_array(&od->ls_peers),
                                        ods_size(ls_datapaths));
            }
        }
    }
}

static void
build_lb_count_dps(struct hmap *lb_dps_map)
{
    struct ovn_lb_datapaths *lb_dps;

    HMAP_FOR_EACH (lb_dps, hmap_node, lb_dps_map) {
        lb_dps->nb_lr_map.n_elems = dynamic_bitmap_get_n_elems(
                &lb_dps->nb_lr_map);
        lb_dps->nb_ls_map.n_elems = dynamic_bitmap_get_n_elems(
                &lb_dps->nb_ls_map);
    }
}

/* This must be called after all ports have been processed, i.e., after
 * build_ports() because the reachability check requires the router ports
 * networks to have been parsed.
 */
static void
build_lb_port_related_data(
    struct ovn_datapaths *lr_datapaths,
    struct ovn_datapaths *ls_datapaths,
    struct hmap *lb_dps_map, struct hmap *lb_group_dps_map)
{
    build_lswitch_lbs_from_lrouter(lr_datapaths, ls_datapaths, lb_dps_map,
                                   lb_group_dps_map);
}

/* Returns true if the peer port IPs of op should be added in the nat_addresses
 * column of Port_Binding of op or not.
 *
 * Returns false, if the options:exclude-router-ips-from-garp is set to true.
 *
 * Otherwise, return true if:
 *  - op->peer has 'reside-on-redirect-chassis' set and the
 *    the logical router datapath has distributed router port.
 *
 * -  op->peer is distributed gateway router port.
 *
 * -  op->peer's router is a gateway router and op has a localnet
 *    port.
 *
 * else, false.
 */
static bool
should_add_router_port_garp(const struct ovn_port *op, const char *chassis)
{
    if (smap_get_bool(&op->nbsp->options, "exclude-router-ips-from-garp",
                      false)) {
        return false;
    }

    bool add_router_port_garp = false;
    if (op->peer && op->peer->nbrp &&
        !vector_is_empty(&op->peer->od->l3dgw_ports)) {
        if (lrp_is_l3dgw(op->peer)) {
            add_router_port_garp = true;
        } else if (smap_get_bool(&op->peer->nbrp->options,
                                 "reside-on-redirect-chassis", false)) {
            if (vector_len(&op->peer->od->l3dgw_ports) == 1) {
                add_router_port_garp = true;
            } else {
                static struct vlog_rate_limit rl =
                    VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "\"reside-on-redirect-chassis\" is "
                                "set on logical router port %s, which "
                                "is on logical router %s, which has %"
                                PRIuSIZE" distributed gateway ports. This"
                                "option can only be used when there is "
                                "a single distributed gateway port.",
                                op->peer->key, op->peer->od->nbr->name,
                                vector_len(&op->peer->od->l3dgw_ports));
            }
        }
    } else if (chassis && ls_has_localnet_port(op->od)) {
        add_router_port_garp = true;
    }

    return add_router_port_garp;
}

/* Syncs the SB port binding for the ovn_port 'op' of a logical switch port.
 * Caller should make sure that the OVN SB IDL txn is not NULL.  Presently it
 * only syncs the nat column of port binding corresponding to the 'op->nbsp' */
static void
sync_pb_for_lsp(struct ovn_port *op,
                const struct lr_stateful_table *lr_stateful_table)
{
    ovs_assert(op->nbsp);

    if (lsp_is_router(op->nbsp)) {
        const char *chassis = NULL;
        if (op->peer && op->peer->od && op->peer->od->nbr) {
            chassis = smap_get(&op->peer->od->nbr->options, "chassis");
        }

        const char *nat_addresses = smap_get(&op->nbsp->options,
                                                "nat-addresses");
        size_t n_nats = 0;
        char **nats = NULL;
        bool l3dgw_ports = op->peer && op->peer->od &&
                           !vector_is_empty(&op->peer->od->l3dgw_ports);
        if (nat_addresses && !strcmp(nat_addresses, "router")) {
            if (op->peer && op->peer->od
                && (chassis || !vector_is_empty(&op->peer->od->l3dgw_ports))) {
                bool include_lb_vips = !smap_get_bool(&op->nbsp->options,
                        "exclude-lb-vips-from-garp", false);

                const struct lr_stateful_record *lr_stateful_rec = NULL;

                if (include_lb_vips) {
                    lr_stateful_rec = lr_stateful_table_find_by_uuid(
                        lr_stateful_table, op->peer->od->key);
                }
                nats = get_nat_addresses(op->peer, &n_nats, false,
                                         include_lb_vips, lr_stateful_rec);
            }
        } else if (nat_addresses && (chassis || l3dgw_ports)) {
            struct lport_addresses laddrs;
            if (!extract_lsp_addresses(nat_addresses, &laddrs)) {
                static struct vlog_rate_limit rl =
                    VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "Error extracting nat-addresses.");
            } else {
                destroy_lport_addresses(&laddrs);
                n_nats = 1;
                nats = xcalloc(1, sizeof *nats);
                struct ds nat_addr = DS_EMPTY_INITIALIZER;
                ds_put_format(&nat_addr, "%s", nat_addresses);
                if (l3dgw_ports) {
                    const struct ovn_port *l3dgw_port = (
                        lrp_is_l3dgw(op->peer)
                        ? op->peer
                        : vector_get(&op->peer->od->l3dgw_ports, 0,
                                     struct ovn_port *));
                    ds_put_format(&nat_addr, " is_chassis_resident(%s)",
                        l3dgw_port->cr_port->json_key);
                }
                nats[0] = xstrdup(ds_cstr(&nat_addr));
                ds_destroy(&nat_addr);
            }
        }

        /* Add the router mac and IPv4 addresses to
         * Port_Binding.nat_addresses so that GARP is sent for these
         * IPs by the ovn-controller on which the distributed gateway
         * router port resides if:
         *
         * -  options:exclude-router-ips-from-garp is not set to true for op.
         *
         * -  op->peer has 'reside-on-redirect-chassis' set and the
         *    the logical router datapath has distributed router port.
         *
         * -  op->peer is distributed gateway router port.
         *
         * -  op->peer's router is a gateway router and op has a localnet
         *    port.
         *
         * Note: Port_Binding.nat_addresses column is also used for
         * sending the GARPs for the router port IPs.
        * */
        if (should_add_router_port_garp(op, chassis)) {
            struct ds garp_info = DS_EMPTY_INITIALIZER;
            ds_put_format(&garp_info, "%s", op->peer->lrp_networks.ea_s);

            for (size_t i = 0; i < op->peer->lrp_networks.n_ipv4_addrs;
                    i++) {
                ds_put_format(&garp_info, " %s",
                                op->peer->lrp_networks.ipv4_addrs[i].addr_s);
            }

            if (!vector_is_empty(&op->peer->od->l3dgw_ports)) {
                const struct ovn_port *l3dgw_port = (
                    lrp_is_l3dgw(op->peer)
                    ? op->peer
                    : vector_get(&op->peer->od->l3dgw_ports, 0,
                                 struct ovn_port *));
                ds_put_format(&garp_info, " is_chassis_resident(%s)",
                                l3dgw_port->cr_port->json_key);
            }

            n_nats++;
            nats = xrealloc(nats, (n_nats * sizeof *nats));
            nats[n_nats - 1] = ds_steal_cstr(&garp_info);
            ds_destroy(&garp_info);
        }
        sbrec_port_binding_set_nat_addresses(op->sb,
                                             (const char **) nats, n_nats);
        for (size_t i = 0; i < n_nats; i++) {
            free(nats[i]);
        }
        free(nats);
    } else {
        sbrec_port_binding_set_nat_addresses(op->sb, NULL, 0);
    }
}

/* Syncs the SB port binding for the ovn_port 'op' of a logical router port.
 * Caller should make sure that the OVN SB IDL txn is not NULL.  Presently it
 * only sets the port binding options column for the router ports */
static void
sync_pb_for_lrp(struct ovn_port *op,
                const struct lr_stateful_table *lr_stateful_table)
{
    ovs_assert(op->nbrp);

    struct smap new;
    smap_init(&new);

    const char *chassis_name = smap_get(&op->od->nbr->options, "chassis");
    if (is_cr_port(op)) {
        const struct lr_stateful_record *lr_stateful_rec =
            lr_stateful_table_find_by_uuid(lr_stateful_table, op->od->key);
        ovs_assert(lr_stateful_rec);

        smap_add(&new, "distributed-port", op->primary_port->key);

        bool always_redirect =
            !lr_stateful_rec->has_distributed_lb &&
            !lr_stateful_rec->lrnat_rec->has_distributed_nat &&
            !l3dgw_port_has_associated_vtep_lports(op->primary_port);

        const char *redirect_type = smap_get(&op->nbrp->options,
                                            "redirect-type");
        if (redirect_type) {
            smap_add(&new, "redirect-type", redirect_type);
            /* Note: Why can't we enable always-redirect when redirect-type
             * is bridged? */
            if (!strcmp(redirect_type, "bridged")) {
                always_redirect = false;
            }
        }

        if (always_redirect) {
            smap_add(&new, "always-redirect", "true");
        }
    } else {
        if (op->peer) {
            smap_add(&new, "peer", op->peer->key);
            /* Even if the router port has ha_chassis_group or
             * gateway_chassis configured, don't assume that its
             * chassis-redirect port is created.
             * Check op->cr_port for NULL before accessing. */
            if (op->cr_port && (op->nbrp->ha_chassis_group ||
                op->nbrp->n_gateway_chassis)) {
                smap_add(&new, "chassis-redirect-port", op->cr_port->key);
            }
        }
        if (chassis_name) {
            smap_add(&new, "l3gateway-chassis", chassis_name);
        }
    }

    if (op->od->dynamic_routing) {
        if (is_cr_port(op) || chassis_name) {
            smap_add(&new, "dynamic-routing", "true");
            if (smap_get_bool(&op->nbrp->options,
                              "dynamic-routing-maintain-vrf", false)) {
                smap_add(&new, "dynamic-routing-maintain-vrf", "true");
            }
            const char *vrfname = smap_get(&op->od->nbr->options,
                                           "dynamic-routing-vrf-name");
            if (vrfname) {
                smap_add(&new, "dynamic-routing-vrf-name", vrfname);
            }
            const char *portname = smap_get(&op->nbrp->options,
                                            "dynamic-routing-port-name");
            if (portname) {
                smap_add(&new, "dynamic-routing-port-name", portname);
            }
            const char *redirect_port = smap_get(&op->nbrp->options,
                                                 "routing-protocol-redirect");
            if (redirect_port) {
                smap_add(&new, "routing-protocol-redirect", redirect_port);
            }
        }

        const char *redistribute_local_only_name =
            "dynamic-routing-redistribute-local-only";
        bool redistribute_local_only_val =
            smap_get_bool(&op->nbrp->options,
                          redistribute_local_only_name,
                          smap_get_bool(&op->od->nbr->options,
                                        redistribute_local_only_name,
                                        false));
        if (redistribute_local_only_val) {
            smap_add(&new, redistribute_local_only_name, "true");
        }

        /* Set no-learning on ports based on NB router/router port config */
        const char *no_learn_name = "dynamic-routing-no-learning";
        bool no_learning = smap_get_bool(&op->nbrp->options, no_learn_name,
                                         smap_get_bool(&op->od->nbr->options,
                                                       no_learn_name, false));
        if (no_learning) {
            smap_add(&new, "dynamic-routing-no-learning", "true");
        }
    }

    const char *ipv6_pd_list = smap_get(&op->sb->options, "ipv6_ra_pd_list");
    if (ipv6_pd_list) {
        smap_add(&new, "ipv6_ra_pd_list", ipv6_pd_list);
    }

    sbrec_port_binding_set_options(op->sb, &new);
    smap_destroy(&new);
}

static void ovn_update_ipv6_options(struct hmap *lr_ports);
static void ovn_update_ipv6_opt_for_op(struct ovn_port *op);

/* Sync the SB Port bindings which needs to be updated.
 * Presently it syncs the nat column of port bindings corresponding to
 * the logical switch ports. */
void
sync_pbs(struct ovsdb_idl_txn *ovnsb_idl_txn, struct hmap *ls_ports,
         struct hmap *lr_ports,
         const struct lr_stateful_table *lr_stateful_table)
{
    ovs_assert(ovnsb_idl_txn);

    struct ovn_port *op;
    HMAP_FOR_EACH (op, key_node, ls_ports) {
        sync_pb_for_lsp(op, lr_stateful_table);
    }

    HMAP_FOR_EACH (op, key_node, lr_ports) {
        sync_pb_for_lrp(op, lr_stateful_table);
    }

    ovn_update_ipv6_options(lr_ports);
}

/* Sync the SB Port bindings for the added and updated logical switch ports
 * of the tracked northd engine data. */
void
sync_pbs_for_northd_changed_ovn_ports(
    struct tracked_ovn_ports *trk_ovn_ports,
    const struct lr_stateful_table *lr_stateful_table)
{
    struct hmapx_node *hmapx_node;

    HMAPX_FOR_EACH (hmapx_node, &trk_ovn_ports->created) {
        sync_pb_for_lsp(hmapx_node->data, lr_stateful_table);
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_ovn_ports->updated) {
        sync_pb_for_lsp(hmapx_node->data, lr_stateful_table);
    }
}

void
sync_pbs_for_lr_stateful_changes(const struct ovn_datapath *od,
                                 const struct lr_stateful_table *lr_stateful)
{
    struct ovn_port *op;
    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        sync_pb_for_lrp(op, lr_stateful);
        ovn_update_ipv6_opt_for_op(op);

        if (op->peer && op->peer->nbsp) {
            sync_pb_for_lsp(op->peer, lr_stateful);
        }

        if (op->cr_port) {
            sync_pb_for_lrp(op->cr_port, lr_stateful);
        }
    }
}

static bool
ovn_port_add_tnlid(struct ovn_port *op, uint32_t tunnel_key)
{
    bool added = ovn_add_tnlid(&op->od->port_tnlids, tunnel_key);
    if (added) {
        op->tunnel_key = tunnel_key;
        if (tunnel_key > op->od->port_key_hint) {
            op->od->port_key_hint = tunnel_key;
        }

        if (port_can_learn_fdb(op)) {
            ovs_assert(ovn_add_tnlid(&op->od->fdb_ports_tnlids, tunnel_key));
        }
    }
    return added;
}

/* Returns false if the requested key is confict with another allocated key, so
 * that the I-P engine can fallback to recompute if needed; otherwise return
 * true (even if the key is not allocated). */
static bool
ovn_port_assign_requested_tnl_id(struct ovn_port *op)
{
    /* Skip the assignment for CR port, as it references the same nbrp as the
     * LRP and the tunnel key should be reserved by the original port only. */
    if (is_cr_port(op)) {
        return true;
    }

    const struct smap *options = (op->nbsp
                                  ? &op->nbsp->options
                                  : &op->nbrp->options);
    uint32_t tunnel_key = smap_get_int(options, "requested-tnl-key", 0);
    if (tunnel_key) {
        if (vxlan_mode && tunnel_key >= OVN_VXLAN_MIN_MULTICAST) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Tunnel key %"PRIu32" for port %s "
                         "is incompatible with VXLAN",
                         tunnel_key, op_get_name(op));
            return true;
        }
        if (!ovn_port_add_tnlid(op, tunnel_key)) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Logical %s port %s requests same tunnel key "
                         "%"PRIu32" as another LSP or LRP",
                         op->nbsp ? "switch" : "router",
                         op_get_name(op), tunnel_key);
            op->od->port_key_conflict = true;
            return false;
        }
    }
    return true;
}

static bool
ovn_port_allocate_key(struct ovn_port *op)
{
    if (!op->tunnel_key) {
        uint8_t key_bits = vxlan_mode ? 12 : 16;
        op->tunnel_key = ovn_allocate_tnlid(&op->od->port_tnlids, "port",
                                            1, (1u << (key_bits - 1)) - 1,
                                            &op->od->port_key_hint);
        if (!op->tunnel_key) {
            return false;
        }

        if (port_can_learn_fdb(op)) {
            ovs_assert(ovn_add_tnlid(&op->od->fdb_ports_tnlids,
                                     op->tunnel_key));
        }
    }
    return true;
}

static void
add_hc_monitored_port(struct ovn_port *op, struct hmapx *monitored_ports_map)
{
    if (op->nbsp && op->nbsp->n_health_checks && lsp_is_enabled(op->nbsp)) {
        hmapx_add(monitored_ports_map, op);
    }
}

/* Updates the southbound Port_Binding table so that it contains the logical
 * switch ports specified by the northbound database.
 *
 * Initializes 'ports' to contain a "struct ovn_port" for every logical port,
 * using the "struct ovn_datapath"s in 'datapaths' to look up logical
 * datapaths. */
static void
build_ports(struct ovsdb_idl_txn *ovnsb_txn,
    const struct sbrec_port_binding_table *sbrec_port_binding_table,
    const struct sbrec_mirror_table *sbrec_mirror_table,
    const struct sbrec_mac_binding_table *sbrec_mac_binding_table,
    const struct sbrec_ha_chassis_group_table *sbrec_ha_chassis_group_table,
    struct ovsdb_idl_index *sbrec_chassis_by_name,
    struct ovsdb_idl_index *sbrec_chassis_by_hostname,
    struct ovsdb_idl_index *sbrec_encap_by_ip,
    struct ovsdb_idl_index *sbrec_ha_chassis_grp_by_name,
    struct hmap *ls_datapaths, struct hmap *lr_datapaths,
    struct hmap *ls_ports, struct hmap *lr_ports,
    struct hmapx *monitored_ports_map)
{
    struct ovs_list sb_only, nb_only, both;
    /* XXX: Add tag_alloc_table and queue_id_bitmap as part of northd_data
     * to improve I-P. */
    struct hmap tag_alloc_table = HMAP_INITIALIZER(&tag_alloc_table);
    unsigned long *queue_id_bitmap = bitmap_allocate(QDISC_MAX_QUEUE_ID + 1);
    bitmap_set1(queue_id_bitmap, 0);

    /* sset which stores the set of ha chassis group names used. */
    struct sset active_ha_chassis_grps =
        SSET_INITIALIZER(&active_ha_chassis_grps);

    /* Borrow ls_ports for joining NB and SB for both LSPs and LRPs.
     * We will split them later. */
    struct hmap *ports = ls_ports;
    join_logical_ports(sbrec_port_binding_table, ls_datapaths, lr_datapaths,
                       ports, queue_id_bitmap,
                       &tag_alloc_table, &sb_only, &nb_only, &both);

    /* Purge stale Mac_Bindings if ports are deleted. */
    bool remove_mac_bindings = !ovs_list_is_empty(&sb_only);

    /* Assign explicitly requested tunnel ids first. */
    struct ovn_port *op;
    LIST_FOR_EACH (op, list, &both) {
        ovn_port_assign_requested_tnl_id(op);
    }
    LIST_FOR_EACH (op, list, &nb_only) {
        ovn_port_assign_requested_tnl_id(op);
    }

    /* Keep nonconflicting tunnel IDs that are already assigned. */
    LIST_FOR_EACH (op, list, &both) {
        if (!op->tunnel_key) {
            ovn_port_add_tnlid(op, op->sb->tunnel_key);
        }
    }

    /* Assign new tunnel ids where needed. */
    LIST_FOR_EACH_SAFE (op, list, &both) {
        if (!ovn_port_allocate_key(op)) {
            sbrec_port_binding_delete(op->sb);
            ovs_list_remove(&op->list);
            ovn_port_destroy(ports, op);
        }
    }
    LIST_FOR_EACH_SAFE (op, list, &nb_only) {
        if (!ovn_port_allocate_key(op)) {
            ovs_list_remove(&op->list);
            ovn_port_destroy(ports, op);
        }
    }

    /* For logical ports that are in both databases, update the southbound
     * record based on northbound data.
     * For logical ports that are in NB database, do any tag allocation
     * needed. */
    LIST_FOR_EACH_SAFE (op, list, &both) {
        /* When reusing stale Port_Bindings, make sure that stale
         * Mac_Bindings are purged.
         */
        if (op->od->sdp->sb_dp != op->sb->datapath) {
            remove_mac_bindings = true;
        }
        if (op->nbsp) {
            tag_alloc_create_new_tag(&tag_alloc_table, op->nbsp);
        }
        ovn_port_update_sbrec(ovnsb_txn, sbrec_chassis_by_name,
                              sbrec_chassis_by_hostname,
                              sbrec_ha_chassis_grp_by_name,
                              sbrec_mirror_table,
                              sbrec_encap_by_ip,
                              op, queue_id_bitmap,
                              &active_ha_chassis_grps);
        op->od->is_transit_router |= is_transit_router_port(op);
        add_hc_monitored_port(op, monitored_ports_map);
        ovs_list_remove(&op->list);
    }

    /* Add southbound record for each unmatched northbound record. */
    LIST_FOR_EACH_SAFE (op, list, &nb_only) {
        op->sb = sbrec_port_binding_insert(ovnsb_txn);
        ovn_port_update_sbrec(ovnsb_txn, sbrec_chassis_by_name,
                              sbrec_chassis_by_hostname,
                              sbrec_ha_chassis_grp_by_name,
                              sbrec_mirror_table,
                              sbrec_encap_by_ip,
                              op, queue_id_bitmap,
                              &active_ha_chassis_grps);
        sbrec_port_binding_set_logical_port(op->sb, op->key);
        op->od->is_transit_router |= is_transit_router_port(op);
        add_hc_monitored_port(op, monitored_ports_map);
        ovs_list_remove(&op->list);
    }

    /* Delete southbound records without northbound matches. */
    if (!ovs_list_is_empty(&sb_only)) {
        LIST_FOR_EACH_SAFE (op, list, &sb_only) {
            ovs_list_remove(&op->list);
            sbrec_port_binding_delete(op->sb);
            ovn_port_destroy(ports, op);
        }
    }

    /* Move logical router ports to lr_ports, and logical switch ports will
     * remain in ports/ls_ports. */
    HMAP_FOR_EACH_SAFE (op, key_node, ports) {
        if (!op->nbrp) {
            continue;
        }
        hmap_remove(ports, &op->key_node);
        hmap_insert(lr_ports, &op->key_node, op->key_node.hash);
    }

    if (remove_mac_bindings) {
        cleanup_mac_bindings(sbrec_mac_binding_table, lr_datapaths, lr_ports);
    }

    tag_alloc_destroy(&tag_alloc_table);
    bitmap_free(queue_id_bitmap);
    cleanup_sb_ha_chassis_groups(sbrec_ha_chassis_group_table,
                                 &active_ha_chassis_grps);
    sset_destroy(&active_ha_chassis_grps);
}

static void
destroy_tracked_deleted_dps(struct tracked_dps *trk_dps)
{
    struct hmapx_node *n;
    HMAPX_FOR_EACH_SAFE (n, &trk_dps->deleted) {
        ovn_datapath_destroy(n->data);
        hmapx_delete(&trk_dps->deleted, n);
    }
}

static void
destroy_tracked_dps(struct tracked_dps *trk_dps)
{
    hmapx_clear(&trk_dps->crupdated);
    destroy_tracked_deleted_dps(trk_dps);
}

static void
destroy_tracked_ovn_ports(struct tracked_ovn_ports *trk_ovn_ports)
{
    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH_SAFE (hmapx_node, &trk_ovn_ports->deleted) {
        ovn_port_destroy_orphan(hmapx_node->data);
        hmapx_delete(&trk_ovn_ports->deleted, hmapx_node);
    }

    hmapx_clear(&trk_ovn_ports->created);
    hmapx_clear(&trk_ovn_ports->updated);
}

static void
destroy_tracked_lbs(struct tracked_lbs *trk_lbs)
{
    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH_SAFE (hmapx_node, &trk_lbs->deleted) {
        ovn_lb_datapaths_destroy(hmapx_node->data);
        hmapx_delete(&trk_lbs->deleted, hmapx_node);
    }

    hmapx_clear(&trk_lbs->crupdated);
}

static void
add_op_to_northd_tracked_ports(struct hmapx *tracked_ovn_ports,
                               struct ovn_port *op)
{
    hmapx_add(tracked_ovn_ports, op);
}

void
destroy_northd_data_tracked_changes(struct northd_data *nd)
{
    struct northd_tracked_data *trk_changes = &nd->trk_data;
    destroy_tracked_ovn_ports(&trk_changes->trk_lsps);
    destroy_tracked_lbs(&trk_changes->trk_lbs);
    hmapx_clear(&trk_changes->trk_nat_lrs);
    hmapx_clear(&trk_changes->trk_lrs_routes);
    hmapx_clear(&trk_changes->ls_with_changed_lbs);
    hmapx_clear(&trk_changes->ls_with_changed_acls);
    hmapx_clear(&trk_changes->ls_with_changed_ipam);
    destroy_tracked_dps(&trk_changes->trk_switches);
    destroy_tracked_dps(&trk_changes->trk_routers);
    trk_changes->type = NORTHD_TRACKED_NONE;
}

static void
init_northd_tracked_data(struct northd_data *nd)
{
    struct northd_tracked_data *trk_data = &nd->trk_data;
    trk_data->type = NORTHD_TRACKED_NONE;
    hmapx_init(&trk_data->trk_routers.crupdated);
    hmapx_init(&trk_data->trk_routers.deleted);
    hmapx_init(&trk_data->trk_switches.crupdated);
    hmapx_init(&trk_data->trk_switches.deleted);
    hmapx_init(&trk_data->trk_lsps.created);
    hmapx_init(&trk_data->trk_lsps.updated);
    hmapx_init(&trk_data->trk_lsps.deleted);
    hmapx_init(&trk_data->trk_lbs.crupdated);
    hmapx_init(&trk_data->trk_lbs.deleted);
    hmapx_init(&trk_data->trk_nat_lrs);
    hmapx_init(&trk_data->trk_lrs_routes);
    hmapx_init(&trk_data->ls_with_changed_lbs);
    hmapx_init(&trk_data->ls_with_changed_acls);
    hmapx_init(&trk_data->ls_with_changed_ipam);
}

static void
destroy_northd_tracked_data(struct northd_data *nd)
{
    struct northd_tracked_data *trk_data = &nd->trk_data;
    trk_data->type = NORTHD_TRACKED_NONE;
    hmapx_destroy(&trk_data->trk_switches.crupdated);
    hmapx_destroy(&trk_data->trk_lsps.created);
    hmapx_destroy(&trk_data->trk_switches.deleted);
    hmapx_destroy(&trk_data->trk_lsps.updated);
    hmapx_destroy(&trk_data->trk_lsps.deleted);
    hmapx_destroy(&trk_data->trk_lbs.crupdated);
    hmapx_destroy(&trk_data->trk_lbs.deleted);
    hmapx_destroy(&trk_data->trk_nat_lrs);
    hmapx_destroy(&trk_data->trk_lrs_routes);
    hmapx_destroy(&trk_data->ls_with_changed_lbs);
    hmapx_destroy(&trk_data->ls_with_changed_acls);
    hmapx_destroy(&trk_data->ls_with_changed_ipam);
    hmapx_destroy(&trk_data->trk_routers.crupdated);
    hmapx_destroy(&trk_data->trk_routers.deleted);
}

/* Check if a changed LSP can be handled incrementally within the I-P engine
 * node en_northd.
 */
static bool
lsp_can_be_inc_processed(const struct nbrec_logical_switch_port *nbsp)
{
    /* Support only normal VIF and remote ports for now. */
    if (nbsp->type[0] && !lsp_is_remote(nbsp)) {
        return false;
    }

    /* Tag allocation is not supported for now. */
    if ((nbsp->parent_name && nbsp->parent_name[0]) || nbsp->tag ||
        nbsp->tag_request) {
        return false;
    }

    /* Port with qos settings is not supported for now (need special handling
     * for qdisc_queue_id sync). */
    if (port_has_qos_params(&nbsp->options)) {
        return false;
    }

    for (size_t j = 0; j < nbsp->n_addresses; j++) {
        /* Dynamic address was assigned in the last iteration. */
        if (is_dynamic_lsp_address(nbsp->addresses[j]) &&
            nbsp->dynamic_addresses) {
            return false;
        }
        /* "unknown" address handling is not supported for now.  XXX: Need to
         * handle od->has_unknown change and track it when the first LSP with
         * 'unknown' is added or when the last one is removed. */
        if (!strcmp(nbsp->addresses[j], "unknown")) {
            return false;
        }
    }

    /* Attaching lport mirror is not supported for now. */
    for (size_t i = 0; i < nbsp->n_mirror_rules; i++) {
        if (!strcmp("lport", nbsp->mirror_rules[i]->type)) {
            return false;
        }
    }

     /* Attaching health check to port is not supported for now. */
    if (nbsp->n_health_checks) {
        return false;
    }

    return true;
}

static bool
ls_port_has_changed(const struct nbrec_logical_switch_port *new)
{
    /* XXX: Need a better OVSDB IDL interface for this check. */
    return (nbrec_logical_switch_port_row_get_seqno(new,
                                OVSDB_IDL_CHANGE_MODIFY) > 0);
}

static struct ovn_port *
ovn_port_find_in_datapath(struct ovn_datapath *od,
                          const struct nbrec_logical_switch_port *nbsp)
{
    struct ovn_port *op;
    HMAP_FOR_EACH_WITH_HASH (op, dp_node, hash_string(nbsp->name, 0),
                             &od->ports) {
        if (!strcmp(op->key, nbsp->name) && op->nbsp == nbsp) {
            return op;
        }
    }
    return NULL;
}

static bool
ls_port_init(struct ovn_port *op, struct ovsdb_idl_txn *ovnsb_txn,
             struct ovn_datapath *od,
             const struct sbrec_port_binding *sb,
             const struct sbrec_mirror_table *sbrec_mirror_table,
             struct ovsdb_idl_index *sbrec_chassis_by_name,
             struct ovsdb_idl_index *sbrec_chassis_by_hostname,
             struct ovsdb_idl_index *sbrec_encap_by_ip)
{
    op->od = od;
    parse_lsp_addrs(op);
    /* Assign explicitly requested tunnel ids first. */
    if (!ovn_port_assign_requested_tnl_id(op)) {
        return false;
    }
    /* Keep nonconflicting tunnel IDs that are already assigned. */
    if (sb) {
        if (!op->tunnel_key) {
            ovn_port_add_tnlid(op, sb->tunnel_key);
        }
    }
    /* Assign new tunnel ids where needed. */
    if (!ovn_port_allocate_key(op)) {
        return false;
    }
    /* Create new binding, if needed. */
    if (sb) {
        op->sb = sb;
    } else {
        /* XXX: the new SB port_binding will change in IDL, so need to handle
         * SB port_binding updates incrementally to achieve end-to-end
         * incremental processing. */
        op->sb = sbrec_port_binding_insert(ovnsb_txn);
        sbrec_port_binding_set_logical_port(op->sb, op->key);
    }
    ovn_port_update_sbrec(ovnsb_txn, sbrec_chassis_by_name,
                          sbrec_chassis_by_hostname, NULL, sbrec_mirror_table,
                          sbrec_encap_by_ip,
                          op, NULL, NULL);
    return true;
}

static struct ovn_port *
ls_port_create(struct ovsdb_idl_txn *ovnsb_txn, struct hmap *ls_ports,
               const char *key, const struct nbrec_logical_switch_port *nbsp,
               struct ovn_datapath *od,
               const struct sbrec_mirror_table *sbrec_mirror_table,
               struct ovsdb_idl_index *sbrec_chassis_by_name,
               struct ovsdb_idl_index *sbrec_chassis_by_hostname,
               struct ovsdb_idl_index *sbrec_encap_by_ip)
{
    struct ovn_port *op = ovn_port_create(ls_ports, key, nbsp, NULL,
                                          NULL);
    hmap_insert(&od->ports, &op->dp_node, hmap_node_hash(&op->key_node));
    if (!ls_port_init(op, ovnsb_txn, od, NULL, sbrec_mirror_table,
                      sbrec_chassis_by_name, sbrec_chassis_by_hostname,
                      sbrec_encap_by_ip)) {
        ovn_port_destroy(ls_ports, op);
        return NULL;
    }

    return op;
}

static bool
ls_port_reinit(struct ovn_port *op, struct ovsdb_idl_txn *ovnsb_txn,
                const struct nbrec_logical_switch_port *nbsp,
                struct ovn_datapath *od,
                const struct sbrec_port_binding *sb,
                const struct sbrec_mirror_table *sbrec_mirror_table,
                struct ovsdb_idl_index *sbrec_chassis_by_name,
                struct ovsdb_idl_index *sbrec_chassis_by_hostname,
                struct ovsdb_idl_index *sbrec_encap_by_ip)
{
    ovn_port_cleanup(op);
    op->sb = sb;
    ovn_port_set_nb(op, nbsp, NULL);
    op->primary_port = op->cr_port = NULL;
    return ls_port_init(op, ovnsb_txn, od, sb, sbrec_mirror_table,
                        sbrec_chassis_by_name, sbrec_chassis_by_hostname,
                        sbrec_encap_by_ip);
}

/* Returns true if the logical switch has changes which can be
 * incrementally handled.
 * Presently supports i-p for the below changes:
 *    - logical switch ports.
 *    - load balancers.
 *    - load balancer groups.
 *    - ACLs
 */
static bool
ls_changes_can_be_handled(
    const struct nbrec_logical_switch *ls)
{
    /* Check if the columns are changed in this row. */
    enum nbrec_logical_switch_column_id col;
    for (col = 0; col < NBREC_LOGICAL_SWITCH_N_COLUMNS; col++) {
        if (nbrec_logical_switch_is_updated(ls, col)) {
            if (col == NBREC_LOGICAL_SWITCH_COL_ACLS ||
                col == NBREC_LOGICAL_SWITCH_COL_PORTS ||
                col == NBREC_LOGICAL_SWITCH_COL_LOAD_BALANCER ||
                col == NBREC_LOGICAL_SWITCH_COL_LOAD_BALANCER_GROUP) {
                continue;
            }
            return false;
        }
    }

    /* Check if the referenced rows are changed.
       XXX: Need a better OVSDB IDL interface for this check. */
    if (ls->copp && nbrec_copp_row_get_seqno(ls->copp,
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
        return false;
    }
    for (size_t i = 0; i < ls->n_dns_records; i++) {
        if (nbrec_dns_row_get_seqno(ls->dns_records[i],
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return false;
        }
    }
    for (size_t i = 0; i < ls->n_forwarding_groups; i++) {
        if (nbrec_forwarding_group_row_get_seqno(ls->forwarding_groups[i],
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return false;
        }
    }
    for (size_t i = 0; i < ls->n_qos_rules; i++) {
        if (nbrec_qos_row_get_seqno(ls->qos_rules[i],
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return false;
        }
    }
    return true;
}

static bool
check_lsp_changes_other_than_up(const struct nbrec_logical_switch_port *nbsp)
{
    /* Check if the columns are changed in this row. */
    enum nbrec_logical_switch_port_column_id col;
    for (col = 0; col < NBREC_LOGICAL_SWITCH_PORT_N_COLUMNS; col++) {
        if (nbrec_logical_switch_port_is_updated(nbsp, col) &&
            col != NBREC_LOGICAL_SWITCH_PORT_COL_UP) {
            return true;
        }
    }

    /* Check if the referenced rows are changed.
       XXX: Need a better OVSDB IDL interface for this check. */
    if (nbsp->dhcpv4_options &&
        nbrec_dhcp_options_row_get_seqno(nbsp->dhcpv4_options,
                                         OVSDB_IDL_CHANGE_MODIFY) > 0) {
        return true;
    }
    if (nbsp->dhcpv6_options &&
        nbrec_dhcp_options_row_get_seqno(nbsp->dhcpv6_options,
                                         OVSDB_IDL_CHANGE_MODIFY) > 0) {
        return true;
    }
    if (nbsp->ha_chassis_group &&
        nbrec_ha_chassis_group_row_get_seqno(nbsp->ha_chassis_group,
                                             OVSDB_IDL_CHANGE_MODIFY) > 0) {
        return true;
    }
    for (size_t i = 0; i < nbsp->n_mirror_rules; i++) {
        if (nbrec_mirror_row_get_seqno(nbsp->mirror_rules[i],
                                       OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }
    return false;
}

static bool
is_lsp_mirror_target_port(
    struct ovsdb_idl_index *nbrec_mirror_by_type_and_sink,
    struct ovn_port *port)
{
    struct nbrec_mirror *target =
        nbrec_mirror_index_init_row(nbrec_mirror_by_type_and_sink);
    nbrec_mirror_index_set_type(target, "lport");
    nbrec_mirror_index_set_sink(target, port->key);

    const struct nbrec_mirror *nb_mirror =
        nbrec_mirror_index_find(nbrec_mirror_by_type_and_sink, target);

    nbrec_mirror_index_destroy_row(target);

    if (nb_mirror) {
        return true;
    }

    return false;
}

static bool
lsp_handle_mirror_rules_changes(const struct ovn_port *op)
{
    if (!op->has_attached_lport_mirror) {
        return true;
    }

    if (nbrec_logical_switch_port_is_updated(op->nbsp,
        NBREC_LOGICAL_SWITCH_PORT_COL_MIRROR_RULES)) {
        return false;
    }

    return true;
}

static bool
lsp_handle_health_check_changes(const struct ovn_port *op)
{
    /* Changes to health check configuration cannot be incrementally
     * processed. */
    return !nbrec_logical_switch_port_is_updated(
        op->nbsp,
        NBREC_LOGICAL_SWITCH_PORT_COL_HEALTH_CHECKS);
}

/* Handles logical switch port changes of a changed logical switch.
 * Returns false, if any logical port can't be incrementally handled.
 */
static bool
ls_handle_lsp_changes(struct ovsdb_idl_txn *ovnsb_idl_txn,
                      const struct nbrec_logical_switch *changed_ls,
                      const struct northd_input *ni,
                      struct northd_data *nd,
                      struct ovn_datapath *od,
                      struct tracked_ovn_ports *trk_lsps)
{
    bool ls_deleted = nbrec_logical_switch_is_deleted(changed_ls);
    bool ls_ports_changed = ls_deleted;
    if (!nbrec_logical_switch_is_updated(changed_ls,
                                         NBREC_LOGICAL_SWITCH_COL_PORTS)) {

        for (size_t i = 0; i < changed_ls->n_ports; i++) {
            if (nbrec_logical_switch_port_row_get_seqno(
                changed_ls->ports[i], OVSDB_IDL_CHANGE_MODIFY) > 0 ||
                !ovn_port_find_in_datapath(od, changed_ls->ports[i])) {
                ls_ports_changed = true;
                break;
            }
        }
    } else {
        ls_ports_changed = true;
    }

    if (!ls_ports_changed) {
        return true;
    }

    bool ls_had_only_router_ports = (!vector_is_empty(&od->router_ports)
            && (vector_len(&od->router_ports) == hmap_count(&od->ports)));

    struct ovs_list existing_virtual_ports;
    struct ovn_port *op;

    ovs_list_init(&existing_virtual_ports);
    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        op->visited = false;
    }

    /* If ls is deleted, no need to update/create ports */
    if (!ls_deleted) {
        /* Compare the individual ports in the old and new Logical Switches */
        for (size_t j = 0; j < changed_ls->n_ports; ++j) {
            struct nbrec_logical_switch_port *new_nbsp = changed_ls->ports[j];
            op = ovn_port_find_in_datapath(od, new_nbsp);

            if (!op) {
                if (!lsp_can_be_inc_processed(new_nbsp)) {
                    goto fail;
                }
                op = ls_port_create(ovnsb_idl_txn, &nd->ls_ports,
                                    new_nbsp->name, new_nbsp, od,
                                    ni->sbrec_mirror_table,
                                    ni->sbrec_chassis_by_name,
                                    ni->sbrec_chassis_by_hostname,
                                    ni->sbrec_encap_by_ip);
                if (!op) {
                    goto fail;
                }
                add_op_to_northd_tracked_ports(&trk_lsps->created, op);
            } else if (ls_port_has_changed(new_nbsp)) {
                /* Existing port updated */
                bool temp = false;
                if (lsp_is_type_changed(op->sb, new_nbsp, &temp) ||
                    !op->lsp_can_be_inc_processed ||
                    !lsp_can_be_inc_processed(new_nbsp)) {
                    goto fail;
                }
                const struct sbrec_port_binding *sb = op->sb;
                if (sset_contains(&nd->svc_monitor_lsps, new_nbsp->name)) {
                    /* This port is used for svc monitor, which may be impacted
                     * by this change. Fallback to recompute. */
                    goto fail;
                }
                if (!lsp_handle_mirror_rules_changes(op) ||
                     is_lsp_mirror_target_port(
                         ni->nbrec_mirror_by_type_and_sink, op)) {
                    /* Fallback to recompute. */
                    goto fail;
                }
                if (!lsp_handle_health_check_changes(op)) {
                    /* Fallback to recompute. */
                    goto fail;
                }
                if (!check_lsp_is_up &&
                    !check_lsp_changes_other_than_up(new_nbsp)) {
                    /* If the only change is the "up" column while the
                     * "ignore_lsp_down" is set to true, just ignore this
                     * change. */
                    op->visited = true;
                    continue;
                }

                uint32_t old_tunnel_key = op->tunnel_key;
                if (!ls_port_reinit(op, ovnsb_idl_txn,
                                    new_nbsp,
                                    od, sb, ni->sbrec_mirror_table,
                                    ni->sbrec_chassis_by_name,
                                    ni->sbrec_chassis_by_hostname,
                                    ni->sbrec_encap_by_ip)) {
                    if (sb) {
                        sbrec_port_binding_delete(sb);
                    }
                    ovn_port_destroy(&nd->ls_ports, op);
                    goto fail;
                }
                add_op_to_northd_tracked_ports(&trk_lsps->updated, op);

                if (old_tunnel_key != op->tunnel_key ||
                    !lsp_is_enabled(op->nbsp) ||
                    !op->has_unknown) {
                    delete_fdb_entries(ni->sbrec_fdb_by_dp_and_port,
                                       od->tunnel_key, old_tunnel_key);
                }
            } else if (!strcmp(op->nbsp->type, "virtual")) {
                ovs_list_push_back(&existing_virtual_ports, &op->list);
            }
            op->visited = true;
        }
    }

    /* Check for deleted ports */
    HMAP_FOR_EACH_SAFE (op, dp_node, &od->ports) {
        if (!op->visited) {
            if (!op->lsp_can_be_inc_processed) {
                goto fail;
            }
            if (sset_contains(&nd->svc_monitor_lsps, op->key)) {
                /* This port was used for svc monitor, which may be
                 * impacted by this deletion. Fallback to recompute. */
                goto fail;
            }
            if (od->port_key_conflict &&
                    smap_get_int(&op->nbsp->options, "requested-tnl-key", 0)) {
                /* Some port in this datapath had a requested-tnl-key
                 * that couldn't be satisfied due to a conflict.  Now
                 * that a port is being deleted the conflict may be
                 * resolved; fall back to recompute. */
                goto fail;
            }
            add_op_to_northd_tracked_ports(&trk_lsps->deleted, op);
            hmap_remove(&nd->ls_ports, &op->key_node);
            hmap_remove(&od->ports, &op->dp_node);
            sbrec_port_binding_delete(op->sb);
            delete_fdb_entries(ni->sbrec_fdb_by_dp_and_port, od->tunnel_key,
                                op->tunnel_key);
            if (op->has_attached_lport_mirror ||
                is_lsp_mirror_target_port(ni->nbrec_mirror_by_type_and_sink,
                                          op)) {
                /* This port was used as target/source mirror port,
                 * fallback to recompute. */
                goto fail;
            }
        }
    }

    bool ls_has_only_router_ports = (!vector_is_empty(&od->router_ports)
            && (vector_len(&od->router_ports)  == hmap_count(&od->ports)));

    /* There are lflows related to router ports that depend on whether
     * there are switch ports on the logical switch (see
     * build_lswitch_rport_arp_req_flow() for more details). Check if this
     * dependency has changed and if it has, then add the router ports
     * to the tracked 'updated' ovn ports so that lflow engine can
     * regenerate lflows for these router ports. */
    if (ls_had_only_router_ports != ls_has_only_router_ports) {
        VECTOR_FOR_EACH (&od->router_ports, op) {
            add_op_to_northd_tracked_ports(&trk_lsps->updated, op);
        }
    }

    /* Update old virtual ports that have newly created or newly deleted
     * VIF as parent port. This code handles cases where the virtual port was
     * created before the parent port or when the parent port was recreated.
     */
    struct hmapx_node *hmapx_node;

    struct sset created_or_deleted_ports;
    sset_init(&created_or_deleted_ports);

    HMAPX_FOR_EACH (hmapx_node, &trk_lsps->created) {
        op = hmapx_node->data;
        sset_add(&created_or_deleted_ports, op->nbsp->name);
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_lsps->deleted) {
        op = hmapx_node->data;
        sset_add(&created_or_deleted_ports, op->nbsp->name);
    }

    if (!sset_is_empty(&created_or_deleted_ports)) {
        LIST_FOR_EACH_POP (op, list, &existing_virtual_ports) {
            const char *virtual_parents =
                smap_get_def(&op->nbsp->options, "virtual-parents", "");
            char *tokstr = xstrdup(virtual_parents);
            char *save_ptr = NULL;
            char *vparent;

            for (vparent = strtok_r(tokstr, ",", &save_ptr); vparent != NULL;
                 vparent = strtok_r(NULL, ",", &save_ptr)) {
                if (sset_find(&created_or_deleted_ports, vparent)) {
                    add_op_to_northd_tracked_ports(&trk_lsps->updated, op);
                    break;
                }
            }
            free(tokstr);
        }
    }
    sset_destroy(&created_or_deleted_ports);

    return true;

fail:
    destroy_tracked_ovn_ports(trk_lsps);
    return false;
}

static bool
is_acls_seqno_changed(struct nbrec_acl **nb_acls, size_t n_nb_acls)
{
    for (size_t i = 0; i < n_nb_acls; i++) {
        if (nbrec_acl_row_get_seqno(nb_acls[i],
                                    OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }

    return false;
}

static bool
is_ls_acls_changed(const struct nbrec_logical_switch *nbs) {
    return (nbrec_logical_switch_is_updated(nbs, NBREC_LOGICAL_SWITCH_COL_ACLS)
            || is_acls_seqno_changed(nbs->acls, nbs->n_acls));
}

/* Return true if changes are handled incrementally, false otherwise.
 * When there are any changes, try to track what's exactly changed and set
 * northd_data->trk_data accordingly.
 *
 * Note: Changes to load balancer and load balancer groups associated with
 * the logical switches are handled separately in the lb_data change handlers.
 * */
bool
northd_handle_ls_changes(struct ovsdb_idl_txn *ovnsb_idl_txn,
                         const struct northd_input *ni,
                         struct northd_data *nd)
{
    struct northd_tracked_data *trk_data = &nd->trk_data;
    nd->trk_data.type = NORTHD_TRACKED_NONE;

    if (hmapx_is_empty(&ni->synced_lses->new) &&
        hmapx_is_empty(&ni->synced_lses->deleted) &&
        hmapx_is_empty(&ni->synced_lses->updated)) {
        goto fail;
    }

    struct hmapx_node *node;
    HMAPX_FOR_EACH (node, &ni->synced_lses->new) {
        const struct ovn_synced_logical_switch *synced = node->data;
        const struct nbrec_logical_switch *new_ls = synced->nb;

        /* If a logical switch is created with the below columns set,
         * then we can't handle this yet. Goto fail. */
        if (new_ls->copp || new_ls->n_dns_records ||
            new_ls->n_forwarding_groups || new_ls->n_qos_rules) {
            goto fail;
        }

        if (sparse_array_get(&nd->ls_datapaths.dps, synced->sdp->index)) {
            goto fail;
        }
        struct ovn_datapath *od = ovn_datapath_create(
            &nd->ls_datapaths.datapaths, &new_ls->header_.uuid, new_ls,
            NULL, synced->sdp);

        ods_assign_array_index(&nd->ls_datapaths, od);
        init_ipam_info_for_datapath(od);
        init_ls_other_config(od);

        /* Create SB:IP_Multicast for the logical switch. */
        const struct sbrec_ip_multicast *ip_mcast =
            sbrec_ip_multicast_insert(ovnsb_idl_txn);
        store_mcast_info_for_switch_datapath(ip_mcast, od);

        if (!ls_handle_lsp_changes(ovnsb_idl_txn, new_ls,
                                   ni, nd, od, &trk_data->trk_lsps)) {
            goto fail;
        }

        if (new_ls->n_acls) {
            hmapx_add(&trk_data->ls_with_changed_acls, od);
        }
        hmapx_add(&trk_data->trk_switches.crupdated, od);
        bool ls_has_ipam = od->ipam_info.allocated_ipv4s ||
                           od->ipam_info.ipv6_prefix_set ||
                           od->ipam_info.mac_only;
        if (ls_has_ipam) {
            hmapx_add(&trk_data->ls_with_changed_ipam, od);
        }
    }

    HMAPX_FOR_EACH (node, &ni->synced_lses->updated) {
        const struct ovn_synced_logical_switch *synced = node->data;
        const struct nbrec_logical_switch *changed_ls = synced->nb;

        struct ovn_datapath *od = ovn_datapath_find_(
                                    &nd->ls_datapaths.datapaths,
                                    &changed_ls->header_.uuid);
        if (!od) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Internal error: a tracked updated LS doesn't "
                         "exist in ls_datapaths: "UUID_FMT,
                         UUID_ARGS(&changed_ls->header_.uuid));
            goto fail;
        }

        /* Check if the ls changes can be handled or not. */
        if (!ls_changes_can_be_handled(changed_ls)) {
            goto fail;
        }

        if (!ls_handle_lsp_changes(ovnsb_idl_txn, changed_ls,
                                   ni, nd, od, &trk_data->trk_lsps)) {
            goto fail;
        }

        if (is_ls_acls_changed(changed_ls)) {
            hmapx_add(&trk_data->ls_with_changed_acls, od);
        }
        init_ipam_info_for_datapath(od);
        bool ls_has_ipam = od->ipam_info.allocated_ipv4s ||
                           od->ipam_info.ipv6_prefix_set ||
                           od->ipam_info.mac_only;
        if (ls_has_ipam) {
            hmapx_add(&trk_data->ls_with_changed_ipam, od);
        }
    }

    HMAPX_FOR_EACH (node, &ni->synced_lses->deleted) {
        const struct ovn_synced_logical_switch *synced = node->data;
        const struct nbrec_logical_switch *deleted_ls = synced->nb;

        struct ovn_datapath *od = ovn_datapath_find_(
                                    &nd->ls_datapaths.datapaths,
                                    &deleted_ls->header_.uuid);
        if (!od) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Internal error: a tracked deleted LS doesn't "
                         "exist in ls_datapaths: "UUID_FMT,
                         UUID_ARGS(&deleted_ls->header_.uuid));
            goto fail;
        }

        if (deleted_ls->copp || deleted_ls->n_dns_records ||
            deleted_ls->n_forwarding_groups || deleted_ls->n_qos_rules ||
            deleted_ls->n_load_balancer || deleted_ls->n_load_balancer_group) {
            goto fail;
        }

        if (!ls_handle_lsp_changes(ovnsb_idl_txn, deleted_ls,
                                   ni, nd, od, &trk_data->trk_lsps)) {
            goto fail;
        }

        hmap_remove(&nd->ls_datapaths.datapaths, &od->key_node);
        sparse_array_remove(&nd->ls_datapaths.dps, od->sdp->index);

        const struct sbrec_ip_multicast *ip_mcast =
            ip_mcast_lookup(ni->sbrec_ip_mcast_by_dp, od->sdp->sb_dp);
        if (ip_mcast) {
            sbrec_ip_multicast_delete(ip_mcast);
        }

        if (is_ls_acls_changed(deleted_ls)) {
            hmapx_add(&trk_data->ls_with_changed_acls, od);
        }
        hmapx_add(&trk_data->trk_switches.deleted, od);
    }

    if (!hmapx_is_empty(&trk_data->trk_switches.crupdated) ||
        !hmapx_is_empty(&trk_data->trk_switches.deleted)) {
        trk_data->type |= NORTHD_TRACKED_SWITCHES;
    }

    if (!hmapx_is_empty(&trk_data->trk_lsps.created)
        || !hmapx_is_empty(&trk_data->trk_lsps.updated)
        || !hmapx_is_empty(&trk_data->trk_lsps.deleted)) {
        trk_data->type |= NORTHD_TRACKED_PORTS;
    }

    if (!hmapx_is_empty(&trk_data->ls_with_changed_acls)) {
        trk_data->type |= NORTHD_TRACKED_LS_ACLS;
    }

    return true;

fail:
    destroy_northd_data_tracked_changes(nd);
    return false;
}

static bool
is_pg_acls_changed(const struct nbrec_port_group *npg) {

    return (nbrec_port_group_is_updated(npg, NBREC_PORT_GROUP_COL_ACLS)
            || is_acls_seqno_changed(npg->acls, npg->n_acls));
}

bool
northd_handle_pgs_acl_changes(const struct northd_input *ni,
                              struct northd_data *nd)
{
    const struct nbrec_port_group *nb_pg;
    struct northd_tracked_data *trk_data = &nd->trk_data;

    NBREC_PORT_GROUP_TABLE_FOR_EACH_TRACKED (nb_pg,
                                             ni->nbrec_port_group_table) {
        /* The PG addition/deletion is handled by port_group node. */
        if (nbrec_port_group_is_new(nb_pg) ||
            nbrec_port_group_is_deleted(nb_pg)) {
            continue;
        }

        if (!is_pg_acls_changed(nb_pg)) {
            continue;
        }

        for (size_t i = 0; i < nb_pg->n_ports; i++) {
            const char *port_name = nb_pg->ports[i]->name;
            const struct ovn_datapath *od =
                northd_get_datapath_for_port(&nd->ls_ports, port_name);

            if (!od) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_ERR_RL(&rl, "lport %s in port group %s not found.",
                            port_name, nb_pg->name);
                goto fail;
            }

            if (!od->nbs) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "lport %s in port group %s has no lswitch.",
                             nb_pg->ports[i]->name,
                             nb_pg->name);
                goto fail;
            }

            hmapx_add(&trk_data->ls_with_changed_acls,
                      CONST_CAST(struct ovn_datapath *, od));
        }
    }

    if (!hmapx_is_empty(&trk_data->ls_with_changed_acls)) {
        trk_data->type |= NORTHD_TRACKED_LS_ACLS;
    }

    return true;

fail:
    destroy_northd_data_tracked_changes(nd);
    return false;
}

bool northd_handle_ipam_changes(struct northd_data *nd)
{
    struct northd_tracked_data *nd_changes = &nd->trk_data;
    if (hmapx_is_empty(&nd_changes->ls_with_changed_ipam)) {
        return false;
    }

    struct vector updates =
        VECTOR_EMPTY_INITIALIZER(struct dynamic_address_update);

    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH (hmapx_node, &nd_changes->ls_with_changed_ipam) {
        struct ovn_datapath *od = hmapx_node->data;
        if (od->ipam_info_initialized) {
            destroy_ipam_info(&od->ipam_info);
            od->ipam_info_initialized = false;
        }
        init_ipam_info_for_datapath(od);

        struct ovn_port *op;
        HMAP_FOR_EACH (op, dp_node, &od->ports) {
            ipam_add_lsp_port_addresses(op, false);
        }

        update_ipam_ls(od, &updates, false);
    }

    bool lsps_changed = false;
    struct dynamic_address_update *update;
    VECTOR_FOR_EACH_PTR (&updates, update) {
        if (hmapx_find(&nd_changes->trk_lsps.updated, update->op) ||
            hmapx_find(&nd_changes->trk_lsps.created, update->op)) {
            update_dynamic_addresses(update);
            lsps_changed = true;
        }
        destroy_lport_addresses(&update->current_addresses);
    }
    vector_destroy(&updates);

    return lsps_changed;
}

/* Returns true if the logical router has changes which can be
 * incrementally handled.
 * Presently supports i-p for the below changes:
 *    - load balancers and load balancer groups.
 *    - NAT changes
 */
static bool
lr_changes_can_be_handled(const struct nbrec_logical_router *lr)
{
    /* We can't do I-P processing when the router is disabled. */
    if (!lrouter_is_enabled(lr)) {
        return false;
    }

    /* Check if the columns are changed in this row. */
    enum nbrec_logical_router_column_id col;
    for (col = 0; col < NBREC_LOGICAL_ROUTER_N_COLUMNS; col++) {
        if (nbrec_logical_router_is_updated(lr, col)) {
            if (col == NBREC_LOGICAL_ROUTER_COL_LOAD_BALANCER
                || col == NBREC_LOGICAL_ROUTER_COL_LOAD_BALANCER_GROUP
                || col == NBREC_LOGICAL_ROUTER_COL_NAT
                || col == NBREC_LOGICAL_ROUTER_COL_STATIC_ROUTES) {
                continue;
            }
            return false;
        }
    }

    /* Check if the referenced rows are changed.
       XXX: Need a better OVSDB IDL interface for this check. */
    for (size_t i = 0; i < lr->n_ports; i++) {
        if (nbrec_logical_router_port_row_get_seqno(lr->ports[i],
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return false;
        }
    }
    if (lr->copp && nbrec_copp_row_get_seqno(lr->copp,
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
        return false;
    }
    for (size_t i = 0; i < lr->n_policies; i++) {
        if (nbrec_logical_router_policy_row_get_seqno(lr->policies[i],
                                OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return false;
        }
    }

    return true;
}

static bool
is_lr_nats_seqno_changed(const struct nbrec_logical_router *nbr)
{
    for (size_t i = 0; i < nbr->n_nat; i++) {
        if (nbrec_nat_row_get_seqno(nbr->nat[i],
                                    OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }

    return false;
}

static bool
is_lr_nats_changed(const struct nbrec_logical_router *nbr) {
    return (nbrec_logical_router_is_updated(nbr,
                                            NBREC_LOGICAL_ROUTER_COL_NAT)
            || nbrec_logical_router_is_updated(
                nbr, NBREC_LOGICAL_ROUTER_COL_OPTIONS)
            || is_lr_nats_seqno_changed(nbr));
}

static bool
is_lr_static_routes_seqno_changed(const struct nbrec_logical_router *nbr)
{
    for (size_t i = 0; i < nbr->n_static_routes; i++) {
        if (nbrec_logical_router_static_route_row_get_seqno(
                        nbr->static_routes[i], OVSDB_IDL_CHANGE_MODIFY) > 0) {
            return true;
        }
    }

    return false;
}

static bool
is_lr_static_routes_changed(const struct nbrec_logical_router *nbr)
{
    return nbrec_logical_router_is_updated(nbr,
                                   NBREC_LOGICAL_ROUTER_COL_STATIC_ROUTES)
           || is_lr_static_routes_seqno_changed(nbr);
}

/* Return true if changes are handled incrementally, false otherwise.
 *
 * Note: Changes to load balancer and load balancer groups associated with
 * the logical routers are handled separately in the lb_data change
 * handler -  northd_handle_lb_data_changes().
 * */
bool
northd_handle_lr_changes(const struct northd_input *ni,
                         struct northd_data *nd)
{
    const struct nbrec_logical_router *changed_lr;

    if (hmapx_is_empty(&ni->synced_lrs->new) &&
        hmapx_is_empty(&ni->synced_lrs->updated) &&
        hmapx_is_empty(&ni->synced_lrs->deleted)) {
        goto fail;
    }

    struct hmapx_node *node;
    HMAPX_FOR_EACH (node, &ni->synced_lrs->new) {
        const struct ovn_synced_logical_router *synced = node->data;
        const struct nbrec_logical_router *new_lr = synced->nb;

        /* If the logical router is create with the below columns set,
         * then we can't handle it in the incremental processor goto fail. */
        if (new_lr->copp || (new_lr->n_ports > 0)) {
            goto fail;
        }
        if (sparse_array_get(&nd->lr_datapaths.dps, synced->sdp->index)) {
            goto fail;
        }
        struct ovn_datapath *od = ovn_datapath_create(
            &nd->lr_datapaths.datapaths, &new_lr->header_.uuid,
            NULL, new_lr, synced->sdp);
        ods_assign_array_index(&nd->lr_datapaths, od);

        od->is_gw_router = !!smap_get(&od->nbr->options, "chassis");
        od->dynamic_routing = smap_get_bool(&od->nbr->options,
                                            "dynamic-routing", false);
        od->dynamic_routing_redistribute =
            parse_dynamic_routing_redistribute(&od->nbr->options, DRRM_NONE,
                                               od->nbr->name);
        hmapx_add(&nd->trk_data.trk_nat_lrs,od);
        hmapx_add(&nd->trk_data.trk_routers.crupdated, od);
    }

    HMAPX_FOR_EACH (node, &ni->synced_lrs->updated) {
        const struct ovn_synced_logical_router *synced = node->data;
        changed_lr = synced->nb;

        /* Presently only able to handle load balancer,
         * load balancer group changes and NAT changes. */
        if (!lr_changes_can_be_handled(changed_lr)) {
            goto fail;
        }

        if (is_lr_nats_changed(changed_lr)) {
            struct ovn_datapath *od = ovn_datapath_find_(
                                    &nd->lr_datapaths.datapaths,
                                    &changed_lr->header_.uuid);

            if (!od) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "Internal error: a tracked updated LR "
                            "doesn't exist in lr_datapaths: "UUID_FMT,
                            UUID_ARGS(&changed_lr->header_.uuid));
                goto fail;
            }

            hmapx_add(&nd->trk_data.trk_nat_lrs, od);
        }

        /* Static Route was added or deleted. */
        if (is_lr_static_routes_changed(changed_lr)) {
            struct ovn_datapath *od = ovn_datapath_find_(
                                    &nd->lr_datapaths.datapaths,
                                    &changed_lr->header_.uuid);

            if (!od) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "Internal error: a tracked updated LR "
                            "doesn't exist in lr_datapaths: "UUID_FMT,
                            UUID_ARGS(&changed_lr->header_.uuid));
                goto fail;
            }
            hmapx_add(&nd->trk_data.trk_lrs_routes, od);
        }
    }

    HMAPX_FOR_EACH (node, &ni->synced_lrs->deleted) {
        const struct ovn_synced_logical_router *synced = node->data;
        const struct nbrec_logical_router *deleted_lr = synced->nb;

        struct ovn_datapath *od = ovn_datapath_find_(
                                    &nd->lr_datapaths.datapaths,
                                    &deleted_lr->header_.uuid);
        if (!od) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Internal error: a tracked deleted LR doesn't "
                         "exist in lr_datapaths: "UUID_FMT,
                         UUID_ARGS(&deleted_lr->header_.uuid));
            goto fail;
        }

        if (deleted_lr->copp ||
            !hmap_is_empty(&od->ports) ||
            deleted_lr->n_ports > 0 ||
            deleted_lr->n_policies > 0 ||
            deleted_lr->n_static_routes > 0) {
            goto fail;
        }
        /* Since there are no ports the lr_group should be empty. If
         * a logical router is deleted before the db gets
         * recalculated nothing will create the lr_group. */
        if (od->lr_group) {
            free(od->lr_group->router_dps);
            free(od->lr_group);
        }

        hmap_remove(&nd->lr_datapaths.datapaths, &od->key_node);
        sparse_array_remove(&nd->lr_datapaths.dps, od->sdp->index);

        hmapx_add(&nd->trk_data.trk_routers.deleted, od);
    }

    if (!hmapx_is_empty(&nd->trk_data.trk_nat_lrs)) {
        nd->trk_data.type |= NORTHD_TRACKED_LR_NATS;
    }
    if (!hmapx_is_empty(&nd->trk_data.trk_lrs_routes)) {
        nd->trk_data.type |= NORTHD_TRACKED_LR_ROUTES;
    }
    if (!hmapx_is_empty(&nd->trk_data.trk_routers.crupdated) ||
        !hmapx_is_empty(&nd->trk_data.trk_routers.deleted)) {
        nd->trk_data.type |= NORTHD_TRACKED_ROUTERS;
    }

    return true;
fail:
    destroy_northd_data_tracked_changes(nd);
    return false;
}

bool
northd_handle_sb_port_binding_changes(
    const struct sbrec_port_binding_table *sbrec_port_binding_table,
    struct hmap *ls_ports, struct hmap *lr_ports)
{
    const struct sbrec_port_binding *pb;
    static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
    SBREC_PORT_BINDING_TABLE_FOR_EACH_TRACKED (pb, sbrec_port_binding_table) {
        /* "New" + "Deleted" is a no-op. */
        if (sbrec_port_binding_is_new(pb) &&
            sbrec_port_binding_is_deleted(pb)) {
            continue;
        }

        bool is_lrp =
            !strcmp(datapath_get_nb_type(pb->datapath),
                    ovn_datapath_type_to_string(DP_ROUTER));
        struct ovn_port *op =
            ovn_port_find(is_lrp ? lr_ports : ls_ports, pb->logical_port);

        if (sbrec_port_binding_is_new(pb)) {
            /* Most likely the PB was created by northd and this is the
             * notification of that trasaction. So we just update the sb
             * pointer in northd data. Fallback to recompute otherwise. */
            if (!op) {
                VLOG_WARN_RL(&rl, "A port-binding for %s is created but the "
                            "%s is not found.", pb->logical_port,
                            is_lrp ? "LRP" : "LSP");
                return false;
            }
            op->sb = pb;
        } else if (sbrec_port_binding_is_deleted(pb)) {
            /* Most likely the PB was deleted by northd and this is the
             * notification of that transaction, and we can ignore in this
             * case. Fallback to recompute otherwise, to avoid dangling
             * sb idl pointers and other unexpected behavior. */
            if (op && op->sb == pb) {
                VLOG_WARN_RL(&rl, "A port-binding for %s is deleted but the "
                            "LSP/LRP still exists.", pb->logical_port);
                return false;
            }
        } else {
            /* The PB is updated.
             * For an LSP PB it is most likely because of
             * binding/unbinding to/from a chassis, and we can ignore the
             * change (updating NB "up" will be handled in the engine node
             * "sync_from_sb").
             *
             * For an LRP PB, it is most likely because of
             *   - IPv6 prefix delagation updates from ovn-controller.
             *     This update is handled in "sync_from_sb" node.
             *   - ha chassis group and this can be ignored.
             *
             * All other changes can be ignored.
             *
             * Fallback to recompute for anything unexpected. */
            if (!op) {
                VLOG_WARN_RL(&rl, "A port-binding for %s is updated but the "
                            "%s is not found.", pb->logical_port,
                            is_lrp ? "LRP" : "LSP");
                return false;
            }
            if (op->sb != pb) {
                VLOG_WARN_RL(&rl, "A port-binding for %s is updated with a new"
                             "IDL row, which is unusual.", pb->logical_port);
                return false;
            }
        }
    }
    return true;
}

/* Handler for lb_data engine changes.  It does the following
 * For every tracked 'lb' and 'lb_group'
 *  - it creates or deletes the ovn_lb_datapaths/ovn_lb_group_datapaths
 *    from the lb_datapaths hmap and lb_group_datapaths hmap.
 *
 *  - For any changes to a logical switch (in 'trk_lb_data->crupdated_ls_lbs')
 *    due to association of a load balancer (eg. ovn-nbctl ls-lb-add sw0 lb1),
 *    the logical switch datapath is added to the load balancer (represented
 *    by 'struct ovn_lb_datapaths') by calling ovn_lb_datapaths_add_ls().
 * */

static void
lr_distributed_snapshot_add(struct dynamic_bitmap *affected_lrs,
                            const struct ovn_datapath *od)
{
    dynamic_bitmap_set1(affected_lrs, od->sdp->index);
}

static bool
lr_has_distributed_lb(const struct od_lb_data *lr_lb,
                      const struct hmap *lb_datapaths_map,
                      const struct hmap *lbgrp_datapaths_map)
{
    struct uuidset_node *un;
    UUIDSET_FOR_EACH (un, lr_lb->lbs) {
        struct ovn_lb_datapaths *lb_dps =
            ovn_lb_datapaths_find(lb_datapaths_map, &un->uuid);
        if (lb_dps && lb_dps->lb->is_distributed) {
            return true;
        }
    }
    UUIDSET_FOR_EACH (un, lr_lb->lbgrps) {
        struct ovn_lb_group_datapaths *lbgrp_dps =
            ovn_lb_group_datapaths_find(lbgrp_datapaths_map, &un->uuid);
        if (lbgrp_dps && lbgrp_dps->lb_group->has_distributed_lb) {
            return true;
        }
    }
    return false;
}

static bool
lr_distributed_snapshot_has_transition(
    const struct dynamic_bitmap *affected_lrs,
    const struct dynamic_bitmap *distributed_lrs,
    const struct hmap *lr_lb_map,
    struct ovn_datapaths *lr_datapaths,
    struct hmap *lb_datapaths_map,
    struct hmap *lbgrp_datapaths_map)
{
    size_t lr_idx;
    DYNAMIC_BITMAP_FOR_EACH_1 (lr_idx, affected_lrs) {
        const struct ovn_datapath *od =
            sparse_array_get(&lr_datapaths->dps, lr_idx);
        ovs_assert(od);

        const struct od_lb_data *lr_lb =
            find_od_lb_data(lr_lb_map, &od->key);
        bool is_distributed = lr_lb && lr_has_distributed_lb(
            lr_lb, lb_datapaths_map, lbgrp_datapaths_map);

        if (is_distributed
            != dynamic_bitmap_is_set(distributed_lrs, lr_idx)) {
            return true;
        }
    }

    return false;
}

static void
lr_distributed_snapshot_collect(struct dynamic_bitmap *affected_lrs,
                                struct dynamic_bitmap *distributed_lrs,
                                struct tracked_lb_data *trk_lb_data,
                                struct ovn_datapaths *lr_datapaths,
                                struct hmap *lb_datapaths_map,
                                struct hmap *lbgrp_datapaths_map)
{
    struct crupdated_od_lb_data *codlb;
    LIST_FOR_EACH (codlb, list_node, &trk_lb_data->crupdated_lr_lbs) {
        struct ovn_datapath *od = ovn_datapath_find_(
            &lr_datapaths->datapaths, &codlb->od_uuid);
        ovs_assert(od);
        lr_distributed_snapshot_add(affected_lrs, od);
    }

    struct crupdated_lb *clb;
    HMAP_FOR_EACH (clb, hmap_node, &trk_lb_data->crupdated_lbs) {
        struct ovn_lb_datapaths *lb_dps = ovn_lb_datapaths_find(
            lb_datapaths_map, &clb->lb->nlb->header_.uuid);
        if (!lb_dps) {
            continue;
        }
        size_t lr_idx;
        DYNAMIC_BITMAP_FOR_EACH_1 (lr_idx, &lb_dps->nb_lr_map) {
            dynamic_bitmap_set1(affected_lrs, lr_idx);
        }
    }

    struct crupdated_lbgrp *crupdated_lbgrp;
    HMAP_FOR_EACH (crupdated_lbgrp, hmap_node,
                   &trk_lb_data->crupdated_lbgrps) {
        struct ovn_lb_group_datapaths *lbgrp_dps =
            ovn_lb_group_datapaths_find(lbgrp_datapaths_map,
                                        &crupdated_lbgrp->lbgrp->uuid);
        if (!lbgrp_dps) {
            continue;
        }
        struct ovn_datapath *grp_od;
        VECTOR_FOR_EACH (&lbgrp_dps->lr, grp_od) {
            lr_distributed_snapshot_add(affected_lrs, grp_od);
        }
    }

    size_t lr_idx;
    DYNAMIC_BITMAP_FOR_EACH_1 (lr_idx, affected_lrs) {
        const struct ovn_datapath *od =
            sparse_array_get(&lr_datapaths->dps, lr_idx);
        ovs_assert(od);
        if (od->is_distributed) {
            dynamic_bitmap_set1(distributed_lrs, lr_idx);
        }
    }
}

bool
northd_handle_lb_data_changes(struct tracked_lb_data *trk_lb_data,
                              struct ovn_datapaths *ls_datapaths,
                              struct ovn_datapaths *lr_datapaths,
                              struct hmap *lb_datapaths_map,
                              struct hmap *lbgrp_datapaths_map,
                              const struct hmap *lr_lb_map,
                              struct northd_tracked_data *nd_changes)
{
    if (trk_lb_data->has_health_checks) {
        /* Fall back to recompute since a tracked load balancer
         * has health checks configured and I-P is not yet supported
         * for such load balancers. */
        return false;
    }

    /* Fall back to recompute if any load balancer was dissociated from
     * a load balancer group (but not deleted). */
    if (trk_lb_data->has_dissassoc_lbs_from_lbgrps) {
        return false;
    }

    /* Fall back to recompute if load balancer groups are deleted. */
    if (!hmapx_is_empty(&trk_lb_data->deleted_lbgrps)) {
        return false;
    }

    /* Fall back to recompute if any load balancer has been disassociated from
     * a logical switch or router. */
    if (trk_lb_data->has_dissassoc_lbs_from_od) {
        return false;
    }

    /* Fall back to recompute if any logical switch or router was deleted which
     * had load balancer or lb group association. */
    if (!hmapx_is_empty(&trk_lb_data->deleted_od_lb_data)) {
        return false;
    }

    /* Fall back to recompute if any load balancer group has been disassociated
     * from a logical switch or router. */
    if (trk_lb_data->has_dissassoc_lbgrps_from_od) {
        return false;
    }

    if (trk_lb_data->has_routable_lb) {
        return false;
    }

    /* If any deleted LB was distributed, fall back to recompute.
     * The deleted-lb path removes lb_dps from lb_datapaths_map before
     * the transition check runs, so the post-check would not see the
     * removed LB and could miss an is_distributed false transition. */
    if (trk_lb_data->has_distributed_lb
        && !hmapx_is_empty(&trk_lb_data->deleted_lbs)) {
        struct hmapx_node *hmapx_node;
        HMAPX_FOR_EACH (hmapx_node, &trk_lb_data->deleted_lbs) {
            struct ovn_northd_lb *lb = hmapx_node->data;
            if (lb->is_distributed) {
                return false;
            }
        }
    }

    struct dynamic_bitmap affected_lrs = {0};
    struct dynamic_bitmap distributed_lrs = {0};

    if (trk_lb_data->has_distributed_lb) {
        size_t n_lr_datapaths = ods_size(lr_datapaths);
        dynamic_bitmap_alloc(&affected_lrs, n_lr_datapaths);
        dynamic_bitmap_alloc(&distributed_lrs, n_lr_datapaths);
        lr_distributed_snapshot_collect(
            &affected_lrs, &distributed_lrs, trk_lb_data, lr_datapaths,
            lb_datapaths_map, lbgrp_datapaths_map);
    }

    struct ovn_lb_datapaths *lb_dps;
    struct ovn_northd_lb *lb;
    struct ovn_datapath *od;
    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH (hmapx_node, &trk_lb_data->deleted_lbs) {
        lb = hmapx_node->data;
        const struct uuid *lb_uuid = &lb->nlb->header_.uuid;

        lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
        ovs_assert(lb_dps);

        SPARSE_ARRAY_FOR_EACH (&ls_datapaths->dps, od) {
            /* Add the ls datapath to the northd tracked data. */
            hmapx_add(&nd_changes->ls_with_changed_lbs, od);
        }

        hmap_remove(lb_datapaths_map, &lb_dps->hmap_node);

        /* Add the deleted lb to the northd tracked data. */
        hmapx_add(&nd_changes->trk_lbs.deleted, lb_dps);
    }

    /* Create the 'lb_dps' if not already created for each
     * 'lb' in the trk_lb_data->crupdated_lbs. */
    struct crupdated_lb *clb;
    HMAP_FOR_EACH (clb, hmap_node, &trk_lb_data->crupdated_lbs) {
        lb = clb->lb;
        const struct uuid *lb_uuid = &lb->nlb->header_.uuid;

        lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
        if (!lb_dps) {
            lb_dps = ovn_lb_datapaths_create(lb, ods_size(ls_datapaths),
                                             ods_size(lr_datapaths));
            hmap_insert(lb_datapaths_map, &lb_dps->hmap_node,
                        uuid_hash(lb_uuid));
        }

        /* Add the updated lb to the northd tracked data. */
        hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
    }

    struct ovn_lb_group_datapaths *lbgrp_dps;
    struct ovn_lb_group *lbgrp;
    struct crupdated_lbgrp *crupdated_lbgrp;
    HMAP_FOR_EACH (crupdated_lbgrp, hmap_node,
                   &trk_lb_data->crupdated_lbgrps) {
        lbgrp = crupdated_lbgrp->lbgrp;
        const struct uuid *lb_uuid = &lbgrp->uuid;

        lbgrp_dps = ovn_lb_group_datapaths_find(lbgrp_datapaths_map,
                                                lb_uuid);
        if (!lbgrp_dps) {
            lbgrp_dps = ovn_lb_group_datapaths_create(
                lbgrp, ods_size(ls_datapaths), ods_size(lr_datapaths));
            hmap_insert(lbgrp_datapaths_map, &lbgrp_dps->hmap_node,
                        uuid_hash(lb_uuid));
        }
    }

    struct crupdated_od_lb_data *codlb;
    LIST_FOR_EACH (codlb, list_node, &trk_lb_data->crupdated_ls_lbs) {
        od = ovn_datapath_find_(&ls_datapaths->datapaths, &codlb->od_uuid);
        ovs_assert(od);

        struct uuidset_node *uuidnode;
        UUIDSET_FOR_EACH (uuidnode, &codlb->assoc_lbs) {
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, &uuidnode->uuid);
            ovs_assert(lb_dps);
            ovn_lb_datapaths_add_ls(lb_dps, 1, &od, ods_size(ls_datapaths));
            handle_od_lb_datapath_modes(od, lb_dps);

            /* Add the lb to the northd tracked data. */
            hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
        }

        UUIDSET_FOR_EACH (uuidnode, &codlb->assoc_lbgrps) {
            lbgrp_dps = ovn_lb_group_datapaths_find(lbgrp_datapaths_map,
                                                    &uuidnode->uuid);
            ovs_assert(lbgrp_dps);
            ovn_lb_group_datapaths_add_ls(lbgrp_dps, 1, &od);

            /* Associate all the lbs of the lbgrp to the datapath 'od' */
            for (size_t j = 0; j < lbgrp_dps->lb_group->n_lbs; j++) {
                const struct uuid *lb_uuid
                    = &lbgrp_dps->lb_group->lbs[j]->nlb->header_.uuid;
                lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
                ovs_assert(lb_dps);
                ovn_lb_datapaths_add_ls(lb_dps, 1, &od,
                                        ods_size(ls_datapaths));
                handle_od_lb_datapath_modes(od, lb_dps);

                /* Add the lb to the northd tracked data. */
                hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
            }
        }

        /* Add the ls datapath to the northd tracked data. */
        hmapx_add(&nd_changes->ls_with_changed_lbs, od);
    }

    LIST_FOR_EACH (codlb, list_node, &trk_lb_data->crupdated_lr_lbs) {
        od = ovn_datapath_find_(&lr_datapaths->datapaths, &codlb->od_uuid);
        ovs_assert(od);

        struct uuidset_node *uuidnode;
        UUIDSET_FOR_EACH (uuidnode, &codlb->assoc_lbs) {
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, &uuidnode->uuid);
            ovs_assert(lb_dps);
            ovn_lb_datapaths_add_lr(lb_dps, 1, &od, ods_size(lr_datapaths));
            handle_od_lb_datapath_modes(od, lb_dps);

            /* Add the lb to the northd tracked data. */
            hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
        }

        UUIDSET_FOR_EACH (uuidnode, &codlb->assoc_lbgrps) {
            lbgrp_dps = ovn_lb_group_datapaths_find(lbgrp_datapaths_map,
                                                    &uuidnode->uuid);
            ovs_assert(lbgrp_dps);
            ovn_lb_group_datapaths_add_lr(lbgrp_dps, od);

            /* Associate all the lbs of the lbgrp to the datapath 'od' */
            for (size_t j = 0; j < lbgrp_dps->lb_group->n_lbs; j++) {
                const struct uuid *lb_uuid
                    = &lbgrp_dps->lb_group->lbs[j]->nlb->header_.uuid;
                lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
                ovs_assert(lb_dps);
                ovn_lb_datapaths_add_lr(lb_dps, 1, &od,
                                        ods_size(lr_datapaths));
                handle_od_lb_datapath_modes(od, lb_dps);

                /* Add the lb to the northd tracked data. */
                hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
            }
        }
    }

    HMAP_FOR_EACH (clb, hmap_node, &trk_lb_data->crupdated_lbs) {
        lb = clb->lb;
        const struct uuid *lb_uuid = &lb->nlb->header_.uuid;

        lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
        ovs_assert(lb_dps);
        size_t index;
        BITMAP_FOR_EACH_1 (index, ods_size(ls_datapaths),
                           lb_dps->nb_ls_map.map) {
            od = sparse_array_get(&ls_datapaths->dps, index);

            /* Add the ls datapath to the northd tracked data. */
            hmapx_add(&nd_changes->ls_with_changed_lbs, od);
        }
    }

    HMAP_FOR_EACH (crupdated_lbgrp, hmap_node,
                   &trk_lb_data->crupdated_lbgrps) {
        lbgrp = crupdated_lbgrp->lbgrp;
        const struct uuid *lb_uuid = &lbgrp->uuid;

        lbgrp_dps = ovn_lb_group_datapaths_find(lbgrp_datapaths_map,
                                                lb_uuid);
        ovs_assert(lbgrp_dps);

        struct hmapx_node *hnode;
        HMAPX_FOR_EACH (hnode, &crupdated_lbgrp->assoc_lbs) {
            lb = hnode->data;
            lb_uuid = &lb->nlb->header_.uuid;
            lb_dps = ovn_lb_datapaths_find(lb_datapaths_map, lb_uuid);
            ovs_assert(lb_dps);
            VECTOR_FOR_EACH (&lbgrp_dps->lr, od) {
                ovn_lb_datapaths_add_lr(lb_dps, 1, &od,
                                        ods_size(lr_datapaths));
                handle_od_lb_datapath_modes(od, lb_dps);
            }

            VECTOR_FOR_EACH (&lbgrp_dps->ls, od) {
                ovn_lb_datapaths_add_ls(lb_dps, 1, &od,
                                        ods_size(ls_datapaths));
                handle_od_lb_datapath_modes(od, lb_dps);

                /* Add the ls datapath to the northd tracked data. */
                hmapx_add(&nd_changes->ls_with_changed_lbs, od);
            }

            /* Add the lb to the northd tracked data. */
            hmapx_add(&nd_changes->trk_lbs.crupdated, lb_dps);
        }
    }

    if (!hmapx_is_empty(&nd_changes->trk_lbs.crupdated)
        || !hmapx_is_empty(&nd_changes->trk_lbs.deleted)) {
        nd_changes->type |= NORTHD_TRACKED_LBS;
    }

    if (!hmapx_is_empty(&nd_changes->ls_with_changed_lbs)) {
        nd_changes->type |= NORTHD_TRACKED_LS_LBS;
    }

    if (trk_lb_data->has_distributed_lb) {
        bool transition = lr_distributed_snapshot_has_transition(
            &affected_lrs, &distributed_lrs, lr_lb_map, lr_datapaths,
            lb_datapaths_map, lbgrp_datapaths_map);
        dynamic_bitmap_free(&affected_lrs);
        dynamic_bitmap_free(&distributed_lrs);
        if (transition) {
            return false;
        }
    }

    return true;
}

/* Logical flow generation.
 *
 * This code generates the Logical_Flow table in the southbound database, as a
 * function of most of the northbound database.
 */

int parallelization_state = STATE_NULL;


/* This thread-local var is used for parallel lflow building when dp-groups is
 * enabled. It maintains the number of lflows inserted by the current thread to
 * the shared lflow hmap in the current iteration. It is needed because the
 * lflow_hash_lock cannot protect current update of the hmap's size (hmap->n)
 * by different threads.
 *
 * When all threads complete the tasks of an iteration, the counters of all the
 * threads are collected to fix the lflow hmap's size (by the function
 * fix_flow_map_size()).
 * */
thread_local size_t thread_lflow_counter = 0;

static bool
build_dhcpv4_action(struct ovn_port *op, ovs_be32 offer_ip,
                    struct ds *options_action, struct ds *response_action,
                    struct ds *ipv4_addr_match)
{
    if (!op->nbsp->dhcpv4_options) {
        /* CMS has disabled native DHCPv4 for this lport. */
        return false;
    }

    ovs_be32 host_ip, mask;
    char *error = ip_parse_masked(op->nbsp->dhcpv4_options->cidr, &host_ip,
                                  &mask);
    if (error || ((offer_ip ^ host_ip) & mask)) {
       /* Either
        *  - cidr defined is invalid or
        *  - the offer ip of the logical port doesn't belong to the cidr
        *    defined in the DHCPv4 options.
        *  */
        free(error);
        return false;
    }

    const char *server_ip = smap_get(
        &op->nbsp->dhcpv4_options->options, "server_id");
    const char *server_mac = smap_get(
        &op->nbsp->dhcpv4_options->options, "server_mac");
    const char *lease_time = smap_get(
        &op->nbsp->dhcpv4_options->options, "lease_time");

    if (!(server_ip && server_mac && lease_time)) {
        /* "server_id", "server_mac" and "lease_time" should be
         * present in the dhcp_options. */
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Required DHCPv4 options not defined for lport - %s",
                     op->json_key);
        return false;
    }

    struct smap dhcpv4_options = SMAP_INITIALIZER(&dhcpv4_options);
    smap_clone(&dhcpv4_options, &op->nbsp->dhcpv4_options->options);

    /* server_mac is not DHCPv4 option, delete it from the smap. */
    smap_remove(&dhcpv4_options, "server_mac");
    char *netmask = xasprintf(IP_FMT, IP_ARGS(mask));
    smap_add(&dhcpv4_options, "netmask", netmask);
    free(netmask);

    ds_put_format(options_action,
                  REGBIT_DHCP_OPTS_RESULT" = put_dhcp_opts(offerip = "
                  IP_FMT", ", IP_ARGS(offer_ip));

    /* Try to get hostname DHCP option from ovn_port as it can be passed there
     * instead of DHCP_Options set. Logical_Switch_Port options:hostname takes
     precedence over DHCP_Options options:hostname. */
    const char *hostname = smap_get(&op->nbsp->options, "hostname");
    if (hostname) {
        smap_replace(&dhcpv4_options, "hostname", hostname);
    }

    /* We're not using SMAP_FOR_EACH because we want a consistent order of the
     * options on different architectures (big or little endian, SSE4.2) */
    const struct smap_node **sorted_opts = smap_sort(&dhcpv4_options);
    for (size_t i = 0; i < smap_count(&dhcpv4_options); i++) {
        const struct smap_node *node = sorted_opts[i];
        ds_put_format(options_action, "%s = %s, ", node->key, node->value);
    }
    free(sorted_opts);

    ds_chomp(options_action, ' ');
    ds_chomp(options_action, ',');
    ds_put_cstr(options_action, "); next;");

    ds_put_format(response_action, "eth.dst = eth.src; eth.src = %s; "
                  "ip4.src = %s; udp.src = 67; udp.dst = 68; "
                  "outport = inport; flags.loopback = 1; output;",
                  server_mac, server_ip);

    ds_put_format(ipv4_addr_match,
                  "(ip4.src == {"IP_FMT", 0.0.0.0} "
                  "&& ip4.dst == {%s, 255.255.255.255})",
                  IP_ARGS(offer_ip), server_ip);
    smap_destroy(&dhcpv4_options);
    return true;
}

static bool
build_dhcpv6_action(struct ovn_port *op, struct in6_addr *offer_ip,
                    struct ds *options_action, struct ds *response_action)
{
    if (!op->nbsp->dhcpv6_options) {
        /* CMS has disabled native DHCPv6 for this lport. */
        return false;
    }

    struct in6_addr host_ip, mask;

    char *error = ipv6_parse_masked(op->nbsp->dhcpv6_options->cidr, &host_ip,
                                        &mask);
    if (error) {
        free(error);
        return false;
    }
    struct in6_addr ip6_mask = ipv6_addr_bitxor(offer_ip, &host_ip);
    ip6_mask = ipv6_addr_bitand(&ip6_mask, &mask);
    if (!ipv6_mask_is_any(&ip6_mask)) {
        /* offer_ip doesn't belongs to the cidr defined in lport's DHCPv6
         * options.*/
        return false;
    }

    const struct smap *options_map = &op->nbsp->dhcpv6_options->options;
    /* "server_id" should be the MAC address. */
    const char *server_mac = smap_get(options_map, "server_id");
    struct eth_addr ea;
    if (!server_mac || !eth_addr_from_string(server_mac, &ea)) {
        /* "server_id" should be present in the dhcpv6_options. */
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "server_id not present in the DHCPv6 options"
                          " for lport %s", op->json_key);
        return false;
    }

    /* Get the link local IP of the DHCPv6 server from the server MAC. */
    struct in6_addr lla;
    in6_generate_lla(ea, &lla);

    char server_ip[INET6_ADDRSTRLEN + 1];
    ipv6_string_mapped(server_ip, &lla);

    char ia_addr[INET6_ADDRSTRLEN + 1];
    ipv6_string_mapped(ia_addr, offer_ip);

    ds_put_format(options_action,
                  REGBIT_DHCP_OPTS_RESULT" = put_dhcpv6_opts(");

    /* Check whether the dhcpv6 options should be configured as stateful.
     * Only reply with ia_addr option for dhcpv6 stateful address mode. */
    if (!smap_get_bool(options_map, "dhcpv6_stateless", false)) {
        ipv6_string_mapped(ia_addr, offer_ip);
        ds_put_format(options_action, "ia_addr = %s, ", ia_addr);
    }

    /* We're not using SMAP_FOR_EACH because we want a consistent order of the
     * options on different architectures (big or little endian, SSE4.2) */
    const struct smap_node **sorted_opts = smap_sort(options_map);
    for (size_t i = 0; i < smap_count(options_map); i++) {
        const struct smap_node *node = sorted_opts[i];
        if (strcmp(node->key, "dhcpv6_stateless")) {
            ds_put_format(options_action, "%s = %s, ", node->key, node->value);
        }
    }
    free(sorted_opts);

    ds_chomp(options_action, ' ');
    ds_chomp(options_action, ',');
    ds_put_cstr(options_action, "); next;");

    ds_put_format(response_action, "eth.dst = eth.src; eth.src = %s; "
                  "ip6.dst = ip6.src; ip6.src = %s; udp.src = 547; "
                  "udp.dst = 546; outport = inport; flags.loopback = 1; "
                  "output;",
                  server_mac, server_ip);

    return true;
}

enum mirror_filter {
    IN_MIRROR,
    OUT_MIRROR,
    BOTH_MIRROR,
};

static void
build_mirror_default_lflow(struct ovn_datapath *od,
                           struct lflow_table *lflows)
{
    ovn_lflow_add(lflows, od, S_SWITCH_IN_MIRROR, 0, "1", "next;", NULL);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_MIRROR, 0, "1", "output;", NULL);
}

static void
build_mirror_lflow(struct ovn_port *op,
                   struct ovn_port *serving_port,
                   struct lflow_table *lflows,
                   struct nbrec_mirror_rule *rule, bool egress)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds action = DS_EMPTY_INITIALIZER;
    const struct ovn_stage *stage;
    const char *dir;
    uint32_t priority = OVN_LPORT_MIRROR_OFFSET + rule->priority;

    if (!strcmp(rule->action, "mirror")) {
        ds_put_format(&action, "mirror(%s); ", serving_port->json_key);
    }

    if (egress) {
        dir = "outport";
        stage = S_SWITCH_OUT_MIRROR;
    } else {
        dir = "inport";
        stage = S_SWITCH_IN_MIRROR;
    }

    ds_put_cstr(&action, egress ? "output;" : "next;");
    ds_put_format(&match, "%s == %s && (%s)", dir, op->json_key, rule->match);
    ovn_lflow_add(lflows, op->od, stage, priority, ds_cstr(&match),
                  ds_cstr(&action), op->lflow_ref);

    ds_destroy(&match);
    ds_destroy(&action);
}

static void
build_mirror_pass_lflow(struct ovn_port *op,
                        struct ovn_port *serving_port,
                        struct lflow_table *lflows, bool egress)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds action = DS_EMPTY_INITIALIZER;
    const struct ovn_stage *stage;
    const char *dir;

    if (egress) {
        dir = "outport";
        stage = S_SWITCH_OUT_MIRROR;
    } else {
        dir = "inport";
        stage = S_SWITCH_IN_MIRROR;
    }

    ds_put_format(&action, "mirror(%s); %s", serving_port->json_key,
                  egress ? "output;" : "next;");
    ds_put_format(&match, "%s == %s", dir, op->json_key);
    ovn_lflow_add(lflows, op->od, stage, OVN_LPORT_MIRROR_OFFSET,
                  ds_cstr(&match), ds_cstr(&action), op->lflow_ref);

    ds_clear(&match);
    ds_clear(&action);

    /* We need to skip conntrack for all trafic directed to target port.*/
    ds_put_format(&action, "next(pipeline=egress, table=%d);",
                  ovn_stage_get_table(S_SWITCH_OUT_APPLY_PORT_SEC));
    ds_put_format(&match,  "outport == %s", serving_port->json_key);

    ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_PRE_ACL, UINT16_MAX,
                  ds_cstr(&match), ds_cstr(&action), op->lflow_ref);

    ds_destroy(&match);
    ds_destroy(&action);
}

static void
build_mirror_lflows(struct ovn_port *op,
                    const struct hmap *ls_ports,
                    struct lflow_table *lflows)
{
    enum mirror_filter filter;

    for (size_t i = 0; i < op->nbsp->n_mirror_rules; i++) {
        struct nbrec_mirror *mirror = op->nbsp->mirror_rules[i];

        if (strcmp(mirror->type, "lport")) {
            continue;
        }

        char *serving_port_name = ovn_mirror_port_name(
                                        ovn_datapath_name(op->od->sdp->sb_dp),
                                        mirror->sink);

        struct ovn_port *serving_port = ovn_port_find(ls_ports,
                                        serving_port_name);

        /* Mirror serving port wasn't created
         * because the target port doesn't exist. */
        if (!serving_port) {
            free(serving_port_name);
            continue;
        }

        filter = !strcmp(mirror->filter, "from-lport") ? IN_MIRROR :
                 !strcmp(mirror->filter, "to-lport") ? OUT_MIRROR
                 : BOTH_MIRROR;

        if (filter == IN_MIRROR || filter ==  BOTH_MIRROR) {
            build_mirror_pass_lflow(op, serving_port, lflows, false);
        }
        if (filter == OUT_MIRROR || filter == BOTH_MIRROR) {
            build_mirror_pass_lflow(op, serving_port, lflows, true);
        }

        for (size_t j = 0; j < mirror->n_mirror_rules; j++) {
            struct nbrec_mirror_rule *rule = mirror->mirror_rules[j];

            if (filter == IN_MIRROR || filter ==  BOTH_MIRROR) {
                build_mirror_lflow(op, serving_port, lflows, rule, false);
            }
            if (filter == OUT_MIRROR || filter == BOTH_MIRROR) {
                build_mirror_lflow(op, serving_port, lflows, rule, true);
            }
        }

        free(serving_port_name);
    }
}

/* Adds the logical flows in the (in/out) check port sec stage only if
 *   - the lport is disabled or
 *   - lport is of type vtep - to skip the ingress pipeline.
 *   - lport has qdisc queue id is configured.
 *
 * For all the other logical ports,  generic flow added in
 * build_lswitch_lflows_admission_control() handles the port security.
 */
static void
build_lswitch_port_sec_op(struct ovn_port *op, struct lflow_table *lflows,
                          struct ds *actions, struct ds *match)
{
    ovs_assert(op->nbsp);

    if (lsp_is_external(op->nbsp)) {
        return;
    }

    ds_clear(match);
    ds_clear(actions);
    ds_put_format(match, "inport == %s", op->json_key);
    if (!lsp_is_enabled(op->nbsp)) {
        /* Drop packets from disabled logical ports. */
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC,
            100, ds_cstr(match), REGBIT_PORT_SEC_DROP" = 1; next;",
            op->lflow_ref, WITH_IO_PORT(op->key),
            WITH_HINT(&op->nbsp->header_));

        ds_clear(match);
        ds_put_format(match, "outport == %s", op->json_key);
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_L2_UNKNOWN, 50,
                      ds_cstr(match), debug_drop_action(), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));
        return;
    }

    const char *queue_id = smap_get(&op->sb->options, "qdisc_queue_id");
    if (queue_id) {
        ds_put_format(actions, "set_queue(%s); ", queue_id);
    }

    if (lsp_is_vtep(op->nbsp)) {
        ds_put_format(actions, REGBIT_FROM_RAMP" = 1; ");
        ds_put_format(actions, "next(pipeline=ingress, table=%d);",
                      ovn_stage_get_table(S_SWITCH_IN_HAIRPIN));
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 70,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));
    } else if (queue_id) {
        ds_put_cstr(actions,
                    REGBIT_PORT_SEC_DROP" = check_in_port_sec(); next;");
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 70,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        if (!lsp_is_localnet(op->nbsp) &&
            !ls_has_localnet_port(op->od)) {
            return;
        }

        ds_clear(actions);
        ds_put_format(actions, "set_queue(%s); next;", queue_id);

        ds_clear(match);
        if (lsp_is_localnet(op->nbsp)) {
            ds_put_format(match, "outport == %s", op->json_key);
            ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_APPLY_PORT_SEC, 100,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_IO_PORT(op->key),
                          WITH_HINT(&op->nbsp->header_));
        } else if (ls_has_localnet_port(op->od)) {
            const struct ovn_port *lp = vector_get(&op->od->localnet_ports, 0,
                                                   struct ovn_port *);
            ds_put_format(match, "outport == %s && inport == %s",
                          lp->json_key, op->json_key);
            ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_APPLY_PORT_SEC, 110,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_IO_PORT(lp->key),
                          WITH_HINT(&lp->nbsp->header_));
        }
    } else if (lsp_is_router(op->nbsp)) {
        ds_put_format(actions, REGBIT_FROM_ROUTER_PORT" = 1; next;");
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 70,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));
    }
}

static void
build_lswitch_learn_fdb_op(
    struct ovn_port *op, struct lflow_table *lflows,
    struct ds *actions, struct ds *match)
{
    ovs_assert(op->nbsp);

    if (!op->has_unknown) {
        return;
    }

    /* For non-ARP, non-ND Ethernet packets lookup their eth.src and learn
     * it if not already known.
     *
     * For ARP packets, also look up arp.sha in the FDB.  For ND packets,
     * look up nd.tll (NA) or nd.sll (NS).  They may differ from eth.src
     * in specific cases.
     *
     * ND packets may lack the optional SLLAO/TLLAO option, in which case
     * nd.sll/nd.tll is all-zeros so they need even more special attention.
     */
    bool remote = lsp_is_remote(op->nbsp);
    const struct ovn_stage *lkup_stage = remote ? S_SWITCH_OUT_LOOKUP_FDB
                                                : S_SWITCH_IN_LOOKUP_FDB;
    const struct ovn_stage *put_stage = remote ? S_SWITCH_OUT_PUT_FDB
                                               : S_SWITCH_IN_PUT_FDB;

    if (remote || (!strcmp(op->nbsp->type, "") && lsp_can_learn_mac(op->nbsp))
        || lsp_is_switch(op->nbsp)
        || (lsp_is_localnet(op->nbsp) && localnet_can_learn_mac(op->nbsp))) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match, "inport == %s", op->json_key);
        if (lsp_is_localnet(op->nbsp)) {
            ds_put_cstr(actions, "flags.localnet = 1; ");
        }
        size_t match_len = match->length;
        size_t actions_len = actions->length;

        /* Lookup: Prio: 120, match: arp.sha == 0,
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src);
         *                            REGBIT_LKUP_FDB_DL_INNER = 1;
         * Put:    Prio: 120, match: arp.sha == 0 && REGBIT_LKUP_FDB == 0,
         *                    action: put_fdb(eth.src).
         */
        ds_put_cstr(match, " && arp.sha == 00:00:00:00:00:00");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER " = 1; next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 120,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && "REGBIT_LKUP_FDB" == 0");
        ovn_lflow_add(lflows, op->od, put_stage, 120,
                      ds_cstr(match), "put_fdb(inport, eth.src); next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 110, match: arp (i.e, arp.sha != 0)
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src);
         *                            REGBIT_LKUP_FDB_DL_INNER
         *                              = lookup_fdb(arp.sha);
         * Put:    Prio: 110, match: arp && (REGBIT_LKUP_FDB == 0
         *                                   || REGBIT_LKUP_FDB_DL_INNER == 0)
         *                    action: put_fdb(eth.src); put_fdb(arp.sha).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_cstr(match, " && arp");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER
                        " = lookup_fdb(inport, arp.sha); next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 110,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && ("REGBIT_LKUP_FDB" == 0 "
                                 "|| " REGBIT_LKUP_FDB_DL_INNER " == 0)");
        ovn_lflow_add(lflows, op->od, put_stage, 110,
                      ds_cstr(match), "put_fdb(inport, eth.src); "
                                      "put_fdb(inport, arp.sha); "
                                      "next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 120, match: nd.tll == 0,
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src).
         *                            REGBIT_LKUP_FDB_DL_INNER = 1;
         * Put:    Prio: 120, match: nd.tll == 0 && REGBIT_LKUP_FDB == 0,
         *                    action: put_fdb(eth.src).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_cstr(match, " && nd.tll == 00:00:00:00:00:00");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER " = 1; next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 120,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && "REGBIT_LKUP_FDB" == 0");
        ovn_lflow_add(lflows, op->od, put_stage, 120,
                      ds_cstr(match), "put_fdb(inport, eth.src); next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 110, match: nd_na (i.e, nd_na.tll != 0)
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src);
         *                            REGBIT_LKUP_FDB_DL_INNER
         *                              = lookup_fdb(nd_na.tll);
         * Put:    Prio: 110, match: nd_na
         *                              && (REGBIT_LKUP_FDB == 0
         *                                  || REGBIT_LKUP_FDB_DL_INNER == 0)
         *                    action: put_fdb(eth.src); put_fdb(nd_na.tll).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_cstr(match, " && nd_na");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER
                        "= lookup_fdb(inport, nd.tll); next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 110,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && ("REGBIT_LKUP_FDB" == 0 "
                                 "|| " REGBIT_LKUP_FDB_DL_INNER " == 0)");
        ovn_lflow_add(lflows, op->od, put_stage, 110,
                      ds_cstr(match), "put_fdb(inport, eth.src); "
                                      "put_fdb(inport, nd.tll); "
                                      "next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 120, match: nd.sll == 0,
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src).
         *                            REGBIT_LKUP_FDB_DL_INNER = 1;
         * Put:    Prio: 120, match: nd.sll == 0 && REGBIT_LKUP_FDB == 0,
         *                    action: put_fdb(eth.src).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_cstr(match, " && nd.sll == 00:00:00:00:00:00");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER " = 1; next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 120,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && "REGBIT_LKUP_FDB" == 0");
        ovn_lflow_add(lflows, op->od, put_stage, 120,
                      ds_cstr(match), "put_fdb(inport, eth.src); next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 110, match: nd_ns (i.e, nd.sll != 0)
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src);
         *                            REGBIT_LKUP_FDB_DL_INNER
         *                              = lookup_fdb(nd.sll);
         * Put:    Prio: 110, match: nd_ns
         *                              && (REGBIT_LKUP_FDB == 0
         *                                  || REGBIT_LKUP_FDB_DL_INNER == 0)
         *                    action: put_fdb(eth.src); put_fdb(nd.sll).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_cstr(match, " && nd_ns");
        ds_put_format(actions,
                      REGBIT_LKUP_FDB " = lookup_fdb(inport, eth.src); "
                      REGBIT_LKUP_FDB_DL_INNER
                        "= lookup_fdb(inport, nd.sll); next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 110,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && ("REGBIT_LKUP_FDB" == 0 "
                                 "|| " REGBIT_LKUP_FDB_DL_INNER " == 0)");
        ovn_lflow_add(lflows, op->od, put_stage, 110,
                      ds_cstr(match), "put_fdb(inport, eth.src); "
                                      "put_fdb(inport, nd.sll); "
                                      "next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));

        /* Lookup: Prio: 100, match: any eth packet,
         *                    action: REGBIT_LKUP_FDB = lookup_fdb(eth.src).
         * Put:    Prio: 100, match: any eth packet && REGBIT_LKUP_FDB == 0,
         *                    action: put_fdb(eth.src).
         */
        ds_truncate(match, match_len);
        ds_truncate(actions, actions_len);
        ds_put_format(actions, REGBIT_LKUP_FDB
                      " = lookup_fdb(inport, eth.src); next;");
        ovn_lflow_add(lflows, op->od, lkup_stage, 100,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                      WITH_IO_PORT(op->key), WITH_HINT(&op->nbsp->header_));

        ds_put_cstr(match, " && "REGBIT_LKUP_FDB" == 0");
        ovn_lflow_add(lflows, op->od, put_stage, 100,
                      ds_cstr(match), "put_fdb(inport, eth.src); next;",
                      op->lflow_ref, WITH_IO_PORT(op->key),
                      WITH_HINT(&op->nbsp->header_));
    }
}

static void
build_lswitch_learn_fdb_od(
    struct ovn_datapath *od, struct lflow_table *lflows,
    struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    const char *lkp_action = od->has_evpn_vni
        ? "outport = get_fdb(eth.dst); "
          "remote_outport = get_remote_fdb(eth.dst); next;"
        : "outport = get_fdb(eth.dst); next;";

    ovn_lflow_add(lflows, od, S_SWITCH_IN_LOOKUP_FDB, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PUT_FDB, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 0, "1",
                  lkp_action, lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_OUT_LOOKUP_FDB, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PUT_FDB, 0, "1", "next;",
                  lflow_ref);
}

/* Egress table 12: Egress port security - IP (priority 0)
 * Egress table 13: Egress port security L2 - multicast/broadcast
 *                 (priority 100). */
static void
build_lswitch_output_port_sec_od(struct ovn_datapath *od,
                                 struct lflow_table *lflows,
                                 struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_CHECK_PORT_SEC, 100,
                  "eth.mcast", REGBIT_PORT_SEC_DROP" = 0; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_CHECK_PORT_SEC, 0, "1",
                  REGBIT_PORT_SEC_DROP" = check_out_port_sec(); next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_OUT_APPLY_PORT_SEC, 50,
                  REGBIT_PORT_SEC_DROP" == 1", debug_drop_action(), lflow_ref,
                  WITH_DESC("Packet does not follow port security rules"));
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_APPLY_PORT_SEC, 0,
                  "1", "next;", lflow_ref);
}

static void
skip_port_from_conntrack(const struct ovn_datapath *od, struct ovn_port *op,
                         bool has_stateful_acl,
                         const struct ovn_stage *in_stage,
                         const struct ovn_stage *out_stage, uint16_t priority,
                         struct lflow_table *lflows,
                         struct lflow_ref *lflow_ref)
{
    /* Can't use ct() for router ports. Consider the following configuration:
     * lp1(10.0.0.2) on hostA--ls1--lr0--ls2--lp2(10.0.1.2) on hostB, For a
     * ping from lp1 to lp2, First, the response will go through ct() with a
     * zone for lp2 in the ls2 ingress pipeline on hostB.  That ct zone knows
     * about this connection. Next, it goes through ct() with the zone for the
     * router port in the egress pipeline of ls2 on hostB.  This zone does not
     * know about the connection, as the icmp request went through the logical
     * router on hostA, not hostB. This would only work with distributed
     * conntrack state across all chassis. */

    /* Clear the ct_state for packets egressing through localnet ports to
     * prevent them from matching flows in ls_out_acl_eval stage based on
     * ct_state carried over from ingress pipeline */
    const char *ingress_action = "next;";
    const char *egress_action =
        (has_stateful_acl && !lsp_is_localnet(op->nbsp))
        ? "next;"
        : "flags.pkt_sampled = 0; ct_clear; next;";

    char *ingress_match = xasprintf("ip && inport == %s", op->json_key);
    char *egress_match = xasprintf("ip && outport == %s", op->json_key);

    ovn_lflow_add(lflows, od, in_stage, priority, ingress_match,
                  ingress_action, lflow_ref, WITH_IO_PORT(op->key),
                  WITH_HINT(&op->nbsp->header_));
    ovn_lflow_add(lflows, od, out_stage, priority, egress_match, egress_action,
                  lflow_ref, WITH_IO_PORT(op->key),
                  WITH_HINT(&op->nbsp->header_));

    free(ingress_match);
    free(egress_match);
}

/* Skip conntrack for traffic from/to EVPN remote VTEPs.
 * Remote VTEPs do not have conntrack zones assigned, so
 * conntrack lookups would return +trk+inv and cause drops. */
static void
skip_evpn_from_conntrack(const struct ovn_datapath *od,
                         bool has_stateful_acl,
                         const struct ovn_stage *in_stage,
                         const struct ovn_stage *out_stage, uint16_t priority,
                         struct lflow_table *lflows,
                         struct lflow_ref *lflow_ref)
{
    if (!od->has_evpn_vni) {
        return;
    }

    const char *egress_action = has_stateful_acl
                                ? "next;"
                                : "flags.pkt_sampled = 0; ct_clear; next;";

    ovn_lflow_add(lflows, od, in_stage, priority,
                  "from_evpn_vtep", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, out_stage, priority,
                  "to_evpn_vtep", egress_action, lflow_ref);
}

static void
build_stateless_filter(const struct ovn_datapath *od,
                       const struct nbrec_acl *acl,
                       struct lflow_table *lflows,
                       struct lflow_ref *lflow_ref)
{
    const char *action = REGBIT_ACL_STATELESS" = 1; next;";
    if (!strcmp(acl->direction, "from-lport")) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL,
                      acl->priority + OVN_ACL_PRI_OFFSET, acl->match, action,
                      lflow_ref, WITH_HINT(&acl->header_));
    } else {
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL,
                      acl->priority + OVN_ACL_PRI_OFFSET, acl->match, action,
                      lflow_ref, WITH_HINT(&acl->header_));
    }
}

static void
build_stateless_filters(const struct ovn_datapath *od,
                        const struct ls_port_group_table *ls_port_groups,
                        struct lflow_table *lflows,
                        struct lflow_ref *lflow_ref)
{
    for (size_t i = 0; i < od->nbs->n_acls; i++) {
        const struct nbrec_acl *acl = od->nbs->acls[i];
        if (!strcmp(acl->action, "allow-stateless")) {
            build_stateless_filter(od, acl, lflows, lflow_ref);
        }
    }

    const struct ls_port_group *ls_pg =
        ls_port_group_table_find(ls_port_groups, od->nbs);
    if (!ls_pg) {
        return;
    }

    const struct ls_port_group_record *ls_pg_rec;
    HMAP_FOR_EACH (ls_pg_rec, key_node, &ls_pg->nb_pgs) {
        for (size_t i = 0; i < ls_pg_rec->nb_pg->n_acls; i++) {
            const struct nbrec_acl *acl = ls_pg_rec->nb_pg->acls[i];

            if (!strcmp(acl->action, "allow-stateless")) {
                build_stateless_filter(od, acl, lflows, lflow_ref);
            }
        }
    }
}

static void
build_pre_acls(struct ovn_datapath *od, struct lflow_table *lflows,
               struct lflow_ref *lflow_ref)
{
    /* Ingress and Egress Pre-ACL Table (Priority 0): Packets are
     * allowed by default. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 0, "1", "next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 110,
                  "eth.dst == $svc_monitor_mac", "next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 110,
                  "eth.src == $svc_monitor_mac", "next;",
                  lflow_ref);
}

static void
build_ls_stateful_rec_pre_acls(
    const struct ls_stateful_record *ls_stateful_rec,
    const struct ovn_datapath *od,
    const struct ls_port_group_table *ls_port_groups,
    struct lflow_table *lflows,
    struct lflow_ref *lflow_ref)
{
    /* If there are any stateful ACL rules in this datapath, we may
     * send IP packets for some (allow) filters through the conntrack action,
     * which handles defragmentation, in order to match L4 headers. */
    if (ls_stateful_rec->has_stateful_acl) {
        struct ovn_port *op;
        VECTOR_FOR_EACH (&od->router_ports, op) {
            if (op->enable_router_port_acl) {
                continue;
            }
            skip_port_from_conntrack(od, op, true,
                                     S_SWITCH_IN_PRE_ACL, S_SWITCH_OUT_PRE_ACL,
                                     110, lflows, lflow_ref);
        }
        VECTOR_FOR_EACH (&od->switch_ports, op) {
            skip_port_from_conntrack(od, op, true,
                                     S_SWITCH_IN_PRE_ACL, S_SWITCH_OUT_PRE_ACL,
                                     110, lflows, lflow_ref);
        }
        struct ovn_port *lp;
        VECTOR_FOR_EACH (&od->localnet_ports, lp) {
            skip_port_from_conntrack(od, lp, true, S_SWITCH_IN_PRE_ACL,
                                     S_SWITCH_OUT_PRE_ACL, 110, lflows,
                                     lflow_ref);
        }

        skip_evpn_from_conntrack(od, true,
                                 S_SWITCH_IN_PRE_ACL, S_SWITCH_OUT_PRE_ACL,
                                 110, lflows, lflow_ref);

        /* stateless filters always take precedence over stateful ACLs. */
        build_stateless_filters(od, ls_port_groups, lflows, lflow_ref);

        /* Ingress and Egress Pre-ACL Table (Priority 110).
         *
         * Not to do conntrack on ND and ICMP destination
         * unreachable packets. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 110,
                      "nd || nd_rs || nd_ra || mldv1 || mldv2 || "
                      "(udp && udp.src == 546 && udp.dst == 547)", "next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 110,
                      "nd || nd_rs || nd_ra || mldv1 || mldv2 || "
                      "(udp && udp.src == 546 && udp.dst == 547)", "next;",
                      lflow_ref);

        /* Do not send multicast packets to conntrack unless ACL CT
         * translation is enabled.  When translation is active, L4 port
         * fields are rewritten to their CT equivalents (e.g. udp.dst ->
         * ct_udp.dst), which requires ct.trk to be set.  Skipping CT
         * for multicast would leave ct.trk unset and cause all
         * CT-translated ACL matches to fail for multicast traffic
         * (including DHCP). */
        if (!acl_ct_translation) {
            ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 110, "eth.mcast",
                          "next;", lflow_ref);
            ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 110, "eth.mcast",
                          "next;", lflow_ref);
        }

        /* Ingress and Egress Pre-ACL Table (Priority 100).
         *
         * Regardless of whether the ACL is "from-lport" or "to-lport",
         * we need rules in both the ingress and egress table, because
         * the return traffic needs to be followed.
         *
         * 'REGBIT_CONNTRACK_DEFRAG' is set to let the pre-stateful table send
         * it to conntrack for tracking and defragmentation. */

        /* We do not want icmp type=3 code=4 (packet too big) to go to ct */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 110,
                      "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                      " (ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                      " flags.tunnel_rx == 1",
                      "next;", lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_ACL, 100, "ip",
                      REGBIT_CONNTRACK_DEFRAG" = 1; next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 100, "ip",
                      REGBIT_CONNTRACK_DEFRAG" = 1; next;",
                      lflow_ref);
    } else if (ls_stateful_rec->has_lb_vip) {
        /* We'll build stateless filters if there are LB rules so that
         * the stateless flows are not tracked in pre-lb. */
         build_stateless_filters(od, ls_port_groups, lflows, lflow_ref);
    }
}

/*
 * Returns true if logical switch is configured with DNS records, false
 * otherwise.
 */
static bool
ls_has_dns_records(const struct nbrec_logical_switch *nbs)
{
    for (size_t i = 0; i < nbs->n_dns_records; i++) {
        if (!smap_is_empty(&nbs->dns_records[i]->records)) {
            return true;
        }
    }

    return false;
}

static bool
build_empty_lb_event_flow(struct ovn_lb_vip *lb_vip,
                          const struct ovn_northd_lb *lb,
                          struct ds *match, struct ds *action)
{
    bool controller_event = lb->controller_event ||
                            controller_event_en; /* deprecated */
    if (!controller_event || !vector_is_empty(&lb_vip->backends) ||
        lb_vip->empty_backend_rej) {
        return false;
    }

    ds_clear(action);
    ds_clear(match);

    bool ipv4 = lb_vip->address_family == AF_INET;

    ds_put_format(match, "ip%s.dst == %s && %s",
                  ipv4 ? "4": "6", lb_vip->vip_str, lb->proto);

    char *vip = lb_vip->vip_str;
    if (lb_vip->port_str) {
        ds_put_format(match, " && %s.dst == %s", lb->proto, lb_vip->port_str);
        vip = xasprintf("%s%s%s:%s", ipv4 ? "" : "[", lb_vip->vip_str,
                        ipv4 ? "" : "]", lb_vip->port_str);
    }

    ds_put_format(action,
                  "trigger_event(event = \"%s\", "
                  "vip = \"%s\", "
                  "protocol = \"%s\", "
                  "load_balancer = \"" UUID_FMT "\");",
                  event_to_string(OVN_EVENT_EMPTY_LB_BACKENDS),
                  vip, lb->proto,
                  UUID_ARGS(&lb->nlb->header_.uuid));
    if (lb_vip->port_str) {
        free(vip);
    }
    return true;
}

static void
build_interconn_mcast_snoop_flows(struct ovn_datapath *od,
                                  const struct shash *meter_groups,
                                  struct lflow_table *lflows,
                                  struct lflow_ref *lflow_ref)
{
    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;
    if (!mcast_sw_info->enabled
        || !smap_get(&od->nbs->other_config, "interconn-ts")) {
        return;
    }

    struct ovn_port *op;

    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        if (!lsp_is_remote(op->nbsp)) {
            continue;
        }
        /* Punt IGMP traffic to controller. */
        char *match = xasprintf("inport == %s && igmp && "
                                "flags.igmp_loopback == 0", op->json_key);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 120, match,
                      "clone { igmp; }; next;", lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_IGMP,
                                                     od->nbs->copp,
                                                     meter_groups)));
        free(match);

        /* Punt MLD traffic to controller. */
        match = xasprintf("inport == %s && (mldv1 || mldv2) && "
                          "flags.igmp_loopback == 0", op->json_key);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 120, match,
                      "clone { igmp; }; next;", lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_IGMP,
                                                     od->nbs->copp,
                                                     meter_groups)));
        free(match);
    }
}

static void
build_pre_lb(struct ovn_datapath *od, const struct shash *meter_groups,
             struct lflow_table *lflows, struct lflow_ref *lflow_ref)
{
    /* Handle IGMP/MLD packets crossing AZs. */
    build_interconn_mcast_snoop_flows(od, meter_groups, lflows, lflow_ref);

    /* Do not send multicast packets to conntrack */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 110, "eth.mcast", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 110, "eth.mcast", "next;",
                  lflow_ref);

    /* Do not send ND packets to conntrack */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 110,
                  "nd || nd_rs || nd_ra || mldv1 || mldv2",
                  "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 110,
                  "nd || nd_rs || nd_ra || mldv1 || mldv2",
                  "next;", lflow_ref);
    /* Do not send icmp packet too big to conntrack in ingress */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 110,
                  "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                  "(ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                  " flags.tunnel_rx == 1",
                  "next;", lflow_ref);

    /* Do not send service monitor packets to conntrack. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 110,
                  "eth.dst == $svc_monitor_mac", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 110,
                  "eth.src == $svc_monitor_mac", "next;", lflow_ref);

    /* Allow all packets to go to next tables by default. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 0, "1", "next;", lflow_ref);

    /* Do not send statless flows via conntrack */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 110,
                  REGBIT_ACL_STATELESS" == 1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 110,
                  REGBIT_ACL_STATELESS" == 1", "next;", lflow_ref);
}

static void
build_ls_stateful_rec_pre_lb(const struct ls_stateful_record *ls_stateful_rec,
                             const struct ovn_datapath *od,
                             struct lflow_table *lflows,
                             struct lflow_ref *lflow_ref)
{
    struct ovn_port *op;
    VECTOR_FOR_EACH (&od->router_ports, op) {
        skip_port_from_conntrack(od, op, ls_stateful_rec->has_stateful_acl,
                                 S_SWITCH_IN_PRE_LB, S_SWITCH_OUT_PRE_LB,
                                 110, lflows, lflow_ref);
    }
    VECTOR_FOR_EACH (&od->switch_ports, op) {
        skip_port_from_conntrack(od, op, true,
                                 S_SWITCH_IN_PRE_LB, S_SWITCH_OUT_PRE_LB,
                                 110, lflows, lflow_ref);
    }

    /* Localnet ports have no need for going through conntrack, unless
     * the logical switch has a load balancer. Then, conntrack is necessary
     * so that traffic arriving via the localnet port can be load
     * balanced.
     */
    if (!ls_stateful_rec->has_lb_vip) {
        struct ovn_port *lp;
        VECTOR_FOR_EACH (&od->localnet_ports, lp) {
            skip_port_from_conntrack(od, lp, ls_stateful_rec->has_stateful_acl,
                                     S_SWITCH_IN_PRE_LB, S_SWITCH_OUT_PRE_LB,
                                     110, lflows, lflow_ref);
        }
    }

    /* EVPN remote VTEPs do not have conntrack zones, so their traffic
     * must always skip conntrack regardless of whether LB VIPs are
     * configured.  This differs from localnet ports which DO have
     * conntrack zones and can participate in load balancing. */
    skip_evpn_from_conntrack(od, ls_stateful_rec->has_stateful_acl,
                             S_SWITCH_IN_PRE_LB, S_SWITCH_OUT_PRE_LB,
                             110, lflows, lflow_ref);

    /* 'REGBIT_CONNTRACK_NAT' is set to let the pre-stateful table send
     * packet to conntrack for defragmentation and possibly for unNATting.
     *
     * Send all the packets to conntrack in the ingress pipeline if the
     * logical switch has a load balancer with VIP configured. Earlier
     * we used to set the REGBIT_CONNTRACK_DEFRAG flag in the ingress
     * pipeline if the IP destination matches the VIP. But this causes
     * few issues when a logical switch has no ACLs configured with
     * allow-related.
     * To understand the issue, lets a take a TCP load balancer -
     * 10.0.0.10:80=10.0.0.3:80.
     * If a logical port - p1 with IP - 10.0.0.5 opens a TCP connection
     * with the VIP - 10.0.0.10, then the packet in the ingress pipeline
     * of 'p1' is sent to the p1's conntrack zone id and the packet is
     * load balanced to the backend - 10.0.0.3. For the reply packet from
     * the backend lport, it is not sent to the conntrack of backend
     * lport's zone id. This is fine as long as the packet is valid.
     * Suppose the backend lport sends an invalid TCP packet (like
     * incorrect sequence number), the packet gets * delivered to the
     * lport 'p1' without unDNATing the packet to the VIP - 10.0.0.10.
     * And this causes the connection to be reset by the lport p1's VIF.
     *
     * We can't fix this issue by adding a logical flow to drop ct.inv
     * packets in the egress pipeline since it will drop all other
     * connections not destined to the load balancers.
     *
     * To fix this issue, we send all the packets to the conntrack in the
     * ingress pipeline if a load balancer is configured. We can now
     * add a lflow to drop ct.inv packets.
     */
    if (ls_stateful_rec->has_lb_vip) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB,
                      100, "ip", REGBIT_CONNTRACK_NAT" = 1; next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB,
                      100, "ip", REGBIT_CONNTRACK_NAT" = 1; next;",
                      lflow_ref);
    }
}

static void
build_pre_stateful(struct ovn_datapath *od,
                   struct lflow_table *lflows,
                   struct lflow_ref *lflow_ref)
{
    /* Ingress and Egress pre-stateful Table (Priority 0): Packets are
     * allowed by default. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_STATEFUL, 0, "1", "next;",
                  lflow_ref);

    /* Note: priority-120 flows are added in build_lb_rules_pre_stateful(). */

    /* If the packet is fragmented, set the REGBIT_IP_FRAG reg bit to 1
     * as ip.is_frag will not be preserved after conntrack recirculation. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 115,
                  REGBIT_CONNTRACK_NAT" == 1 && ip.is_frag",
                  REGBIT_IP_FRAG" = 1; ct_lb_mark;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 110,
                  REGBIT_CONNTRACK_NAT" == 1", "ct_lb_mark;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_STATEFUL, 110,
                  REGBIT_CONNTRACK_NAT" == 1", "ct_lb_mark;",
                  lflow_ref);

    /* If REGBIT_CONNTRACK_DEFRAG is set as 1, then the packets should be
     * sent to conntrack for tracking and defragmentation. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 100,
                  REGBIT_CONNTRACK_DEFRAG" == 1", "ct_next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_STATEFUL, 100,
                  REGBIT_CONNTRACK_DEFRAG" == 1", "ct_next;",
                  lflow_ref);

}

static void
build_acl_hints(const struct ls_stateful_record *ls_stateful_rec,
                const struct ovn_datapath *od,
                struct lflow_table *lflows,
                struct lflow_ref *lflow_ref)
{
    /* This stage builds hints for the IN/OUT_ACL stage. Based on various
     * combinations of ct flags packets may hit only a subset of the logical
     * flows in the IN/OUT_ACL stage.
     *
     * Populating ACL hints first and storing them in registers simplifies
     * the logical flow match expressions in the IN/OUT_ACL stage and
     * generates less openflows.
     *
     * Certain combinations of ct flags might be valid matches for multiple
     * types of ACL logical flows (e.g., allow/drop). In such cases hints
     * corresponding to all potential matches are set.
     */

    const struct ovn_stage *stages[] = {
        S_SWITCH_IN_ACL_HINT,
        S_SWITCH_OUT_ACL_HINT,
    };

    for (size_t i = 0; i < ARRAY_SIZE(stages); i++) {
        const struct ovn_stage *stage = stages[i];

        /* In any case, advance to the next stage. */
        if (!ls_stateful_rec->has_acls && !ls_stateful_rec->has_lb_vip) {
            ovn_lflow_add(lflows, od, stage, UINT16_MAX, "1", "next;",
                          lflow_ref);
        } else {
            ovn_lflow_add(lflows, od, stage, 0, "1", "next;", lflow_ref);
        }

        if (!ls_stateful_rec->has_stateful_acl
            && !ls_stateful_rec->has_lb_vip) {
            continue;
        }

        /* New, not already established connections, may hit either allow
         * or drop ACLs. For allow ACLs, the connection must also be committed
         * to conntrack so we set REGBIT_ACL_HINT_ALLOW_NEW.
         *
         * All new traffic should be committed to conntrack if there are
         * stateful ACLs present, so set REGBIT_CONNTRACK_COMMIT here to
         * ensure that the traffic is committed to conntrack in the STATEFUL
         * stage.
         */
        ovn_lflow_add(lflows, od, stage, 7, "ct.new && !ct.est",
                      REGBIT_ACL_HINT_ALLOW_NEW " = 1; "
                      REGBIT_ACL_HINT_DROP " = 1; "
                      REGBIT_CONNTRACK_COMMIT " = 1; "
                      "next;", lflow_ref);

        /* Already established connections in the "request" direction that
         * are already marked as "blocked" may hit either:
         * - allow ACLs for connections that were previously allowed by a
         *   policy that was deleted and is being readded now. In this case
         *   the connection should be recommitted so we set
         *   REGBIT_ACL_HINT_ALLOW_NEW. Since we want traffic recommitted
         *   in this case, we also set REGBIT_CONNTRACK_COMMIT.
         * - drop ACLs.
         */
        ovn_lflow_add(lflows, od, stage, 6,
                      "!ct.new && ct.est && !ct.rpl && ct_mark.blocked == 1",
                      REGBIT_ACL_HINT_ALLOW_NEW " = 1; "
                      REGBIT_ACL_HINT_DROP " = 1; "
                      REGBIT_CONNTRACK_COMMIT " = 1; "
                      "next;", lflow_ref);

        /* Not tracked traffic can either be allowed or dropped. */
        ovn_lflow_add(lflows, od, stage, 5, "!ct.trk",
                      REGBIT_ACL_HINT_ALLOW " = 1; "
                      REGBIT_ACL_HINT_DROP " = 1; "
                      "next;", lflow_ref);

        /* Already established connections in the "request" direction may hit
         * either:
         * - allow ACLs in which case the traffic should be allowed so we set
         *   REGBIT_ACL_HINT_ALLOW.
         * - drop ACLs in which case the traffic should be blocked and the
         *   connection must be committed with ct_mark.blocked set so we set
         *   REGBIT_ACL_HINT_BLOCK.
         */
        ovn_lflow_add(lflows, od, stage, 4,
                      "!ct.new && ct.est && !ct.rpl && ct_mark.blocked == 0",
                      REGBIT_ACL_HINT_ALLOW " = 1; "
                      REGBIT_ACL_HINT_BLOCK " = 1; "
                      "next;", lflow_ref);

        /* Not established or established and already blocked connections may
         * hit drop ACLs.
         */
        ovn_lflow_add(lflows, od, stage, 3, "!ct.est",
                      REGBIT_ACL_HINT_DROP " = 1; "
                      "next;", lflow_ref);
        ovn_lflow_add(lflows, od, stage, 2,
                      "ct.est && ct_mark.blocked == 1",
                      REGBIT_ACL_HINT_DROP " = 1; "
                      "next;", lflow_ref);

        /* Established connections that were previously allowed might hit
         * drop ACLs in which case the connection must be committed with
         * ct_mark.blocked set.
         */
        ovn_lflow_add(lflows, od, stage, 1,
                      "ct.est && ct_mark.blocked == 0",
                      REGBIT_ACL_HINT_BLOCK " = 1; "
                      "next;", lflow_ref);
    }
}

static void
build_acl_log_meter(struct ds *actions, const struct nbrec_acl *acl,
                    const struct shash *meter_groups)
{
    if (!acl->meter) {
        return;
    }

    /* If ACL log meter uses a fair meter, use unique Meter name. */
    if (fair_meter_lookup_by_name(meter_groups, acl->meter)) {
        char *meter_name = alloc_acl_log_unique_meter_name(acl);
        ds_put_format(actions, "meter=\"%s\", ", meter_name);
        free(meter_name);
    } else {
        ds_put_format(actions, "meter=\"%s\", ", acl->meter);
    }
}

static void
build_acl_log(struct ds *actions, const struct nbrec_acl *acl,
              const struct shash *meter_groups)
{
    if (!acl->log) {
        return;
    }

    ds_put_cstr(actions, "log(");

    if (acl->name) {
        ds_put_format(actions, "name=\"%s\", ", acl->name);
    }

    /* If a severity level isn't specified, default to "info". */
    if (acl->severity) {
        ds_put_format(actions, "severity=%s, ", acl->severity);
    } else {
        ds_put_format(actions, "severity=info, ");
    }

    if (!strcmp(acl->action, "drop")) {
        ds_put_cstr(actions, "verdict=drop, ");
    } else if (!strcmp(acl->action, "reject")) {
        ds_put_cstr(actions, "verdict=reject, ");
    } else if (!strcmp(acl->action, "pass")) {
        ds_put_cstr(actions, "verdict=pass, ");
    } else if (!strcmp(acl->action, "allow")
        || !strcmp(acl->action, "allow-related")
        || !strcmp(acl->action, "allow-stateless")) {
        ds_put_cstr(actions, "verdict=allow, ");
    }

    build_acl_log_meter(actions, acl, meter_groups);

    ds_chomp(actions, ' ');
    ds_chomp(actions, ',');
    ds_put_cstr(actions, "); ");
}

/* This builds an ACL specific sample action.
 * If the ACL has a label configured the label itself is used as sample
 * observation point ID.  Otherwise the configured 'sample->metadata'
 * is passed as observation point ID. */
static void
build_acl_sample_action(struct ds *actions, const struct nbrec_acl *acl,
                        const struct nbrec_sample *sample,
                        uint8_t sample_domain_id)
{
    if (!sample || sample_domain_id == SAMPLING_APP_ID_NONE) {
        return;
    }

    uint32_t domain_id = 0;
    uint32_t point_id = 0;

    if (acl->label) {
        domain_id = 0;
        point_id = acl->label;
    } else if (sample) {
        domain_id = sample_domain_id;
        point_id = sample->metadata;
    }

    if (sample->n_collectors) {
        ds_put_cstr(actions, "flags.pkt_sampled = 1; ");
    }

    for (size_t i = 0; i < sample->n_collectors; i++) {
        ds_put_format(actions, "sample(probability=%"PRIu16","
                               "collector_set=%"PRIu32","
                               "obs_domain=%"PRIu32","
                               "obs_point=%"PRIu32");",
                               (uint16_t) sample->collectors[i]->probability,
                               (uint32_t) sample->collectors[i]->set_id,
                               domain_id, point_id);
    }
    ds_put_cstr(actions, " next;");
}

/* This builds an ACL logical flow specific action that stores the observation
 * point IDs to be used for samples generated for traffic that hits the ACL.
 * Two observation point IDs are stored in registers, the one for traffic
 * that creates new connections and the one for traffic that's part of an
 * existing connection.
 */
static void
build_acl_sample_label_action(struct ds *actions, const struct nbrec_acl *acl,
                              const struct nbrec_sample *sample_new,
                              const struct nbrec_sample *sample_est,
                              enum acl_observation_stage obs_stage)
{
    if (!acl->label && !sample_new && !sample_est) {
        return;
    }

    uint32_t point_id_new = 0;
    uint32_t point_id_est = 0;
    uint8_t collector_id_new = 0;
    uint8_t collector_id_est = 0;

    if (acl->label) {
        point_id_new = acl->label;
        point_id_est = acl->label;
    } else {
        if (sample_new) {
            point_id_new = sample_new->metadata;
            if (sample_new->n_collectors == 1) {
                collector_id_new = sample_new->collectors[0]->id;
            }
        }
        if (sample_est) {
            point_id_est = sample_est->metadata;
            if (sample_est->n_collectors == 1) {
                collector_id_est = sample_est->collectors[0]->id;
            }
        }
    }

    ds_put_format(actions, REGBIT_ACL_LABEL" = 1; "
                           REG_OBS_POINT_ID_NEW " = %"PRIu32"; "
                           REG_OBS_POINT_ID_EST " = %"PRIu32"; "
                           REG_OBS_COLLECTOR_ID_NEW " = %"PRIu8"; "
                           REG_OBS_COLLECTOR_ID_EST " = %"PRIu8"; "
                           REGBIT_ACL_OBS_STAGE " = %"PRIu8"; ",
                  point_id_new, point_id_est,
                  collector_id_new, collector_id_est,
                  (uint8_t) obs_stage);
}

/* This builds an ACL logical flow specific match that selects traffic
 * with an associated observation point ID register equal to that of the
 * ACL label (if configured) or sample->metadata.
 */
static void
build_acl_sample_register_match(struct ds *match, const struct nbrec_acl *acl,
                                const struct nbrec_sample *sample)
{
    uint32_t point_id = 0;

    if (acl->label) {
        point_id = acl->label;
    } else if (sample) {
        point_id = sample->metadata;
    }

    ds_put_format(match, REG_OBS_POINT_ID_NEW " == %"PRIu32, point_id);
}

/* This builds an ACL logical flow specific match that selects conntracked
 * traffic whose associated ct_label.obs_point ID is equal to that of the
 * ACL label (if configured) or sample->metadata.  The match also ensures
 * that the observation domain ID stored in the ct_label is also equal to
 * 'sample_domain_id'.
 */
static void
build_acl_sample_label_match(struct ds *match, const struct nbrec_acl *acl,
                             const struct nbrec_sample *sample)
{
    uint32_t point_id = 0;

    if (acl->label) {
        point_id = acl->label;
    } else if (sample) {
        point_id = sample->metadata;
    }

    /* Match on the complete ct_label to avoid masked access to it in the
     * datapath.  Some NICs do not support HW offloading when masked-access
     * of ct_label is used in the datapath. */
    ds_put_format(match, "ct_label.obs_point_id == %"PRIu32" && "
                         "ct_label.obs_unused == 0", point_id);
}

/* This builds a logical flow that samples and forwards/drops traffic
 * that hit a stateless/stateful ACL that has sampling enabled.
 */
static void
build_acl_sample_new_flows(const struct ovn_datapath *od,
                           struct lflow_table *lflows,
                           const struct ovn_stage *stage,
                           struct ds *match, struct ds *actions,
                           const struct nbrec_acl *acl,
                           uint8_t sample_domain_id, bool stateful,
                           struct lflow_ref *lflow_ref)
{
    if (!acl->sample_new) {
        return;
    }

    ds_clear(actions);
    ds_clear(match);

    /* Match on new connections.  However, for stateful to-lport ACLs, due to
     * skip_port_from_conntrack() conntrack state might be cleared, so
     * take that into account too. */
    if (!stateful) {
        ds_put_format(match, "ip && ");
    } else if (stage != S_SWITCH_OUT_ACL_SAMPLE) {
        ds_put_format(match, "ip && ct.new && ");
    } else {
        ds_put_format(match, "ip && (ct.new || !ct.trk) && ");
    }
    build_acl_sample_register_match(match, acl, acl->sample_new);

    build_acl_sample_action(actions, acl, acl->sample_new, sample_domain_id);

    ovn_lflow_add(lflows, od, stage, 1100, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);
}

/* This builds a logical flow that samples and forwards traffic
 * that is part of an existing connection (in the original direction) created
 * by traffic allowed by a stateful ACL that has sampling enabled.
 */
static void
build_acl_sample_est_orig_stateful_flows(const struct ovn_datapath *od,
                                         struct lflow_table *lflows,
                                         const struct ovn_stage *stage,
                                         struct ds *match, struct ds *actions,
                                         const struct nbrec_acl *acl,
                                         uint8_t sample_domain_id,
                                         struct lflow_ref *lflow_ref)
{
    ds_clear(actions);
    ds_clear(match);

    ds_put_cstr(match, "flags.pkt_sampled == 0 && "
                       "ip && ct.trk && "
                       "(ct.est || ct.rel) && "
                       "!ct.rpl && ");
    build_acl_sample_label_match(match, acl, acl->sample_est);

    build_acl_sample_action(actions, acl, acl->sample_est, sample_domain_id);

    ovn_lflow_add(lflows, od, stage, 1200, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);
}

/* This builds a logical flow that samples and forwards traffic
 * that is part of an existing connection (in the reply direction) created
 * by traffic allowed by a stateful ACL that has sampling enabled.
 *
 * NOTE: unlike for traffic in the original direction, this logical flow must
 * be installed in the "opposite" pipeline.  That is, for "from-lport" ACLs
 * the conntrack entry is created in the ingress logical port zone and will be
 * hit by reply traffic in the egress pipeline (before being sent out that
 * logical port).
 */
static void
build_acl_sample_est_rpl_stateful_flows(const struct ovn_datapath *od,
                                        struct lflow_table *lflows,
                                        const struct ovn_stage *rpl_stage,
                                        struct ds *match, struct ds *actions,
                                        const struct nbrec_acl *acl,
                                        uint8_t sample_domain_id,
                                        struct lflow_ref *lflow_ref)
{
    ds_clear(actions);
    ds_clear(match);

    ds_put_cstr(match, "flags.pkt_sampled == 0 && "
                       "ip && ct.trk && "
                       "(ct.est || ct.rel) && "
                       "ct.rpl && ");
    build_acl_sample_label_match(match, acl, acl->sample_est);

    build_acl_sample_action(actions, acl, acl->sample_est, sample_domain_id);

    ovn_lflow_add(lflows, od, rpl_stage, 1200, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);
}

/* This builds logical flows that sample and forward traffic
 * that is part of an existing connection (both in the original and in the
 * reply direction) created by traffic allowed by a stateful ACL that has
 * sampling enabled.
 */
static void
build_acl_sample_est_stateful_flows(const struct ovn_datapath *od,
                                    struct lflow_table *lflows,
                                    const struct ovn_stage *stage,
                                    struct ds *match, struct ds *actions,
                                    const struct nbrec_acl *acl,
                                    uint8_t sample_domain_id,
                                    struct lflow_ref *lflow_ref)
{
    if (!acl->sample_est) {
        return;
    }
    build_acl_sample_est_orig_stateful_flows(od, lflows, stage, match, actions,
                                             acl, sample_domain_id, lflow_ref);

    /* Install flows in the "opposite" pipeline direction to handle reply
     * traffic on established connections. */
    const struct ovn_stage *rpl_stage = (stage == S_SWITCH_OUT_ACL_SAMPLE
                                         ? S_SWITCH_IN_ACL_SAMPLE
                                         : S_SWITCH_OUT_ACL_SAMPLE);
    build_acl_sample_est_rpl_stateful_flows(od, lflows, rpl_stage,
                                            match, actions,
                                            acl, sample_domain_id, lflow_ref);
}

static void build_acl_reject_action(struct ds *actions, bool is_ingress);

/* This builds a generic logical flow that samples traffic
 * that hit a stateless/stateful ACL that has sampling enabled with
 * single collector and all chassis supporting the sample with match action.
 */
static void
build_acl_sample_generic_new_flows(const struct ovn_datapath *od,
                                   struct lflow_table *lflows,
                                   const struct ovn_stage *stage,
                                   enum acl_observation_stage obs_stage,
                                   struct ds *match, struct ds *actions,
                                   const struct nbrec_sample_collector *coll,
                                   uint8_t sample_domain_id, bool stateful,
                                   struct lflow_ref *lflow_ref)
{
    ds_clear(match);
    ds_clear(actions);

    /* Match on new connections.  However, for stateful to-lport ACLs, due to
     * skip_port_from_conntrack() conntrack state might be cleared, so
     * take that into account too. */
    const char *new_conn_match = "ip";
    if (stateful) {
        if (stage != S_SWITCH_OUT_ACL_SAMPLE) {
            new_conn_match = "ip && ct.new";
        } else {
            new_conn_match = "ip && (ct.new || !ct.trk)";
        }
    }

    ds_put_format(match, "%s && "REG_OBS_COLLECTOR_ID_NEW" == %"PRIu8" && "
                         REGBIT_ACL_OBS_STAGE " == %"PRIu8, new_conn_match,
                         (uint8_t) coll->id,
                         (uint8_t) obs_stage);

    ds_put_format(actions, "flags.pkt_sampled = 1; "
                           "sample(probability=%"PRIu16","
                           "collector_set=%"PRIu32","
                           "obs_domain=%"PRIu32","
                           "obs_point="REG_OBS_POINT_ID_NEW");"
                           " next;",
                           (uint16_t) coll->probability,
                           (uint32_t) coll->set_id,
                           sample_domain_id);

    ovn_lflow_add(lflows, od, stage, stateful ? 1000 : 900, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);
}

/* This builds a generic logical flow that samples established traffic
 * that hit a stateful ACL that has sampling enabled with
 * single collector and all chassis supporting the sample with match action.
 */
static void
build_acl_sample_generic_est_flows(const struct ovn_datapath *od,
                                   struct lflow_table *lflows,
                                   const struct ovn_stage *stage,
                                   enum acl_observation_stage obs_stage,
                                   struct ds *match, struct ds *actions,
                                   const struct nbrec_sample_collector *coll,
                                   uint8_t sample_domain_id,
                                   struct lflow_ref *lflow_ref)
{
    ds_clear(match);
    ds_clear(actions);

    ds_put_cstr(match, "flags.pkt_sampled == 0 && "
                       "ip && ct.trk && (ct.est || ct.rel) && "
                       "ct_label.obs_unused == 0 && ");

    size_t match_len = match->length;
    ds_put_format(match, "!ct.rpl && ct_mark.obs_collector_id == %"PRIu8" && "
                         "ct_mark.obs_stage == %"PRIu8,
                         (uint8_t) coll->id,
                         (uint8_t) obs_stage);

    ds_put_format(actions, "flags.pkt_sampled = 1; "
                           "sample(probability=%"PRIu16","
                           "collector_set=%"PRIu32","
                           "obs_domain=%"PRIu32","
                           "obs_point=ct_label.obs_point_id);"
                           " next;",
                           (uint16_t) coll->probability,
                           (uint32_t) coll->set_id,
                           sample_domain_id);

    ovn_lflow_add(lflows, od, stage, 1000, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);

    const struct ovn_stage *rpl_stage = (stage == S_SWITCH_OUT_ACL_SAMPLE
                                         ? S_SWITCH_IN_ACL_SAMPLE
                                         : S_SWITCH_OUT_ACL_SAMPLE);

    ds_truncate(match, match_len);
    ds_put_format(match, "ct.rpl && ct_mark.obs_collector_id == %"PRIu8,
                  (uint8_t) coll->id);

    ovn_lflow_add(lflows, od, rpl_stage, 1000, ds_cstr(match),
                  ds_cstr(actions), lflow_ref);
}

/* Check if the smaple has only single collector and the sample action
 * with registers is supported. */
static bool
acl_use_generic_sample_flows(const struct nbrec_sample *sample,
                             const struct chassis_features *features)
{
    return sample && sample->n_collectors == 1 && features->sample_with_reg;
}

/* This builds all ACL sampling related logical flows:
 * - for packets creating new connections
 * - for packets that are part of an existing connection
 */
static void
build_acl_sample_flows(const struct ls_stateful_record *ls_stateful_rec,
                       const struct ovn_datapath *od,
                       struct lflow_table *lflows,
                       const struct nbrec_acl *acl,
                       struct ds *match, struct ds *actions,
                       const struct sampling_app_table *sampling_apps,
                       const struct chassis_features *features,
                       struct lflow_ref *lflow_ref)
{
    bool should_sample_established =
        ls_stateful_rec->has_stateful_acl
        && acl->sample_est
        && !strcmp(acl->action, "allow-related");

    bool stateful_match =
        ls_stateful_rec->has_stateful_acl
        && strcmp(acl->action, "allow-stateless");

    /* Only sample if:
     * - sampling is enabled for traffic creating new connections
     * OR
     * - sampling is enabled for traffic on established sessions and the
     *   switch has stateful ACLs.
     */
    if (!acl->sample_new && !should_sample_established) {
        return;
    }

    bool ingress = !strcmp(acl->direction, "from-lport") ? true : false;
    const struct ovn_stage *stage;
    enum acl_observation_stage obs_stage;

    if (ingress && smap_get_bool(&acl->options, "apply-after-lb", false)) {
        stage = S_SWITCH_IN_ACL_AFTER_LB_SAMPLE;
        obs_stage = ACL_OBS_FROM_LPORT_AFTER_LB;
    } else if (ingress) {
        stage = S_SWITCH_IN_ACL_SAMPLE;
        obs_stage = ACL_OBS_FROM_LPORT;
    } else {
        stage = S_SWITCH_OUT_ACL_SAMPLE;
        obs_stage = ACL_OBS_TO_LPORT;
    }

    uint8_t sample_new_domain_id = sampling_app_get_id(sampling_apps,
                                                       SAMPLING_APP_ACL_NEW);
    uint8_t sample_est_domain_id = sampling_app_get_id(sampling_apps,
                                                       SAMPLING_APP_ACL_EST);

    if (acl_use_generic_sample_flows(acl->sample_new, features)) {
        build_acl_sample_generic_new_flows(od, lflows, stage, obs_stage,
                                           match, actions,
                                           acl->sample_new->collectors[0],
                                           sample_new_domain_id,
                                           stateful_match, lflow_ref);
    } else {
        build_acl_sample_new_flows(od, lflows, stage, match, actions,
                                   acl, sample_new_domain_id, stateful_match,
                                   lflow_ref);
    }

    if (!stateful_match) {
        return;
    }

    if (acl_use_generic_sample_flows(acl->sample_est, features)) {
        build_acl_sample_generic_est_flows(od, lflows, stage, obs_stage,
                                           match, actions,
                                           acl->sample_est->collectors[0],
                                           sample_est_domain_id, lflow_ref);
    } else {
        build_acl_sample_est_stateful_flows(od, lflows, stage, match, actions,
                                            acl, sample_est_domain_id,
                                            lflow_ref);
    }
}

/* This builds all default ACL sampling related logical flows. */
static void
build_acl_sample_default_flows(const struct ovn_datapath *od,
                               struct lflow_table *lflows,
                               struct lflow_ref *lflow_ref)
{
    /* Rules at priority 1 is added below to pass the packet into next table
     * if there isn't any match. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_SAMPLE, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_SAMPLE, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_SAMPLE, 0, "1",
                  "next;", lflow_ref);
}

static void
consider_acl(struct lflow_table *lflows, const struct ovn_datapath *od,
             const struct nbrec_acl *acl, bool has_stateful,
             const struct shash *meter_groups, uint64_t max_acl_tier,
             struct ds *match, struct ds *actions,
             struct lflow_ref *lflow_ref,
             const struct chassis_features *features,
             const struct sbrec_acl_id_table *sbrec_acl_id_table)
{
    bool ingress = !strcmp(acl->direction, "from-lport") ? true :false;
    const struct ovn_stage *stage;
    enum acl_observation_stage obs_stage;

    if (ingress && smap_get_bool(&acl->options, "apply-after-lb", false)) {
        stage = S_SWITCH_IN_ACL_AFTER_LB_EVAL;
        obs_stage = ACL_OBS_FROM_LPORT_AFTER_LB;
    } else if (ingress) {
        stage = S_SWITCH_IN_ACL_EVAL;
        obs_stage = ACL_OBS_FROM_LPORT;
    } else {
        stage = S_SWITCH_OUT_ACL_EVAL;
        obs_stage = ACL_OBS_TO_LPORT;
    }

    const char *verdict;
    if (!strcmp(acl->action, "drop")) {
        verdict = REGBIT_ACL_VERDICT_DROP " = 1; ";
    } else if (!strcmp(acl->action, "reject")) {
        verdict = REGBIT_ACL_VERDICT_REJECT " = 1; ";
    } else if (!strcmp(acl->action, "pass")) {
        verdict = "";
    } else {
        verdict = REGBIT_ACL_VERDICT_ALLOW " = 1; ";
    }

    ds_clear(actions);
    /* All ACLs will have the same actions as a basis. */
    build_acl_log(actions, acl, meter_groups);
    ds_put_cstr(actions, verdict);
    size_t log_verdict_len = actions->length;
    uint16_t priority = acl->priority + OVN_ACL_PRI_OFFSET;

    /* All ACLS will start by matching on their respective tier. */
    size_t match_tier_len = 0;
    ds_clear(match);
    if (max_acl_tier) {
        ds_put_format(match, REG_ACL_TIER " == %"PRId64" && ", acl->tier);
        match_tier_len = match->length;
    }

    /* Check if this ACL needs CT translation for fragment handling.
     * All stateful ACLs are marked when the option is enabled; the actual
     * translation only affects L4 port fields in ovn-controller. */
    bool needs_ct_trans = has_stateful && acl_ct_translation;

    if (!has_stateful
        || !strcmp(acl->action, "pass")
        || !strcmp(acl->action, "allow-stateless")) {

        if (acl->network_function_group) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_ERR_RL(&rl, "ACL action %s does not support "
                        "network-function-group", acl->action);
            return;
        }

        /* For stateless ACLs just sample "new" packets. */
        build_acl_sample_label_action(actions, acl, acl->sample_new, NULL,
                                      obs_stage);

        ds_put_cstr(actions, "next;");
        ds_put_format(match, "(%s)", acl->match);
        /* Stateless ACLs don't need CT translation. */
        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(match),
                      ds_cstr(actions), lflow_ref, WITH_HINT(&acl->header_));
        return;
    }

    if (!strcmp(acl->action, "allow")
        || !strcmp(acl->action, "allow-related")) {
        /* If there are any stateful flows, we must even commit "allow"
         * actions.  This is because, while the initiater's
         * direction may not have any stateful rules, the server's
         * may and then its return traffic would not have an
         * associated conntrack entry and would return "+invalid". */

        /* Commit the connection tracking entry if it's a new
         * connection that matches this ACL.  After this commit,
         * the reply traffic is allowed by a flow we create at
         * priority 65535, defined earlier.
         *
         * It's also possible that a known connection was marked for
         * deletion after a policy was deleted, but the policy was
         * re-added while that connection is still known.  We catch
         * that case here and un-set ct_mark.blocked (which will be done
         * by ct_commit in the "stateful" stage) to indicate that the
         * connection should be allowed to resume.
         */
        ds_truncate(match, match_tier_len);
        ds_put_format(match, REGBIT_ACL_HINT_ALLOW_NEW " == 1 && (%s)",
                      acl->match);

        ds_truncate(actions, log_verdict_len);

        if (smap_get_bool(&acl->options, "persist-established", false)) {
            const struct sbrec_acl_id *sb_id;
            sb_id = sbrec_acl_id_table_get_for_uuid(sbrec_acl_id_table,
                                                    &acl->header_.uuid);
            if (!features->ct_label_flush) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "OVS does not support CT label flush. "
                             "persist-established option cannot "
                             "be honored for ACL "UUID_FMT".",
                             UUID_ARGS(&acl->header_.uuid));
            } else if (!sb_id) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_WARN_RL(&rl, "No ID found for ACL "UUID_FMT" (%s)",
                             UUID_ARGS(&acl->header_.uuid), acl->match);
            } else {
                ds_put_format(actions,
                              REG_ACL_ID " = %"PRId64 "; "
                              REGBIT_ACL_PERSIST_ID " = 1; ",
                              sb_id->id);
            }
        }

        /* For stateful ACLs sample "new" and "established" packets. */
        build_acl_sample_label_action(actions, acl, acl->sample_new,
                                      acl->sample_est, obs_stage);

        /* If ACL has network-function-group configured, populate registers
         * That will be used later in the network_function stage for packet
         * redirection. Also, the nfg id from the register setting here, is
         * copied over to CT label in the stateful stage. */
        if (acl->network_function_group) {
            ds_put_format(actions, REGBIT_NF_ENABLED" = 1; "
                                   REGBIT_NF_ORIG_DIR" = 1; "
                                   REG_NF_GROUP_ID" = %"PRIu8"; ",
                          (uint8_t) acl->network_function_group->id);
        }
        ds_put_cstr(actions, "next;");
        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(match),
                      ds_cstr(actions), lflow_ref,
                      WITH_HINT(&acl->header_),
                      WITH_CT_TRANSLATION(needs_ct_trans));

        /* Match on traffic in the request direction for an established
         * connection tracking entry that has not been marked for
         * deletion. We use this to ensure that this
         * connection is still allowed by the currently defined
         * policy. Match untracked packets too.
         * Commit the connection only if the ACL has a label or nfg. This is
         * done to update the connection tracking entry label or nfg config
         * in case the ACL allowing the connection changes. */
        ds_truncate(match, match_tier_len);
        ds_truncate(actions, log_verdict_len);
        ds_put_format(match, REGBIT_ACL_HINT_ALLOW " == 1 && (%s)",
                      acl->match);
        if (acl->label || acl->sample_est || acl->network_function_group) {
            ds_put_cstr(actions, REGBIT_CONNTRACK_COMMIT" = 1; ");
        }

        /* For stateful ACLs sample "new" and "established" packets. */
        build_acl_sample_label_action(actions, acl, acl->sample_new,
                                      acl->sample_est, obs_stage);

        if (acl->network_function_group) {
            ds_put_format(actions, REGBIT_NF_ENABLED" = 1; "
                                   REGBIT_NF_ORIG_DIR" = 1; "
                                   REG_NF_GROUP_ID" = %"PRIu8"; ",
                          (uint8_t) acl->network_function_group->id);
        }
        ds_put_cstr(actions, "next;");
        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(match),
                      ds_cstr(actions), lflow_ref,
                      WITH_HINT(&acl->header_),
                      WITH_CT_TRANSLATION(needs_ct_trans));
    } else if (!strcmp(acl->action, "drop")
               || !strcmp(acl->action, "reject")) {
        if (acl->network_function_group) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_ERR_RL(&rl, "Acl action %s does not support "
                        "network-function-group", acl->action);
            return;
        }
        /* The implementation of "drop" differs if stateful ACLs are in
         * use for this datapath.  In that case, the actions differ
         * depending on whether the connection was previously committed
         * to the connection tracker with ct_commit. */
        /* If the packet is not tracked or not part of an established
         * connection, then we can simply reject/drop it. */
        ds_truncate(match, match_tier_len);
        ds_put_cstr(match, REGBIT_ACL_HINT_DROP " == 1");
        ds_put_format(match, " && (%s)", acl->match);

        ds_truncate(actions, log_verdict_len);

        /* For drop ACLs just sample all packets as "new" packets. */
        build_acl_sample_label_action(actions, acl, acl->sample_new, NULL,
                                      obs_stage);
        ds_put_cstr(actions, "next;");
        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(match),
                      ds_cstr(actions), lflow_ref,
                      WITH_HINT(&acl->header_),
                      WITH_CT_TRANSLATION(needs_ct_trans));
        /* For an existing connection without ct_mark.blocked set, we've
         * encountered a policy change. ACLs previously allowed
         * this connection and we committed the connection tracking
         * entry.  Current policy says that we should drop this
         * connection.  First, we set ct_mark.blocked to indicate
         * that this connection is set for deletion.  By not
         * specifying "next;", we implicitly drop the packet after
         * updating conntrack state.  We would normally defer
         * ct_commit to the "stateful" stage, but since we're
         * rejecting/dropping the packet, we go ahead and do it here.
         */
        ds_truncate(match, match_tier_len);
        ds_put_cstr(match, REGBIT_ACL_HINT_BLOCK " == 1");
        ds_put_format(match, " && (%s)", acl->match);

        ds_truncate(actions, log_verdict_len);

        /* For drop ACLs just sample all packets as "new" packets. */
        build_acl_sample_label_action(actions, acl, acl->sample_new, NULL,
                                      obs_stage);
        uint32_t obs_pid = acl->sample_est ? acl->sample_est->metadata : 0;
        ds_put_format(actions,
                      "ct_commit { ct_mark.blocked = 1; "
                      "ct_label.obs_point_id = %"PRIu32"; }; next;", obs_pid);
        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(match),
                      ds_cstr(actions), lflow_ref,
                      WITH_HINT(&acl->header_),
                      WITH_CT_TRANSLATION(needs_ct_trans));
    }
}

static void
copy_ra_to_sb(struct ovn_port *op, const char *address_mode);

static void
ovn_update_ipv6_opt_for_op(struct ovn_port *op)
{
    ovs_assert(op->nbrp);

    if (op->nbrp->peer || !op->peer) {
        return;
    }

    if (!op->lrp_networks.n_ipv6_addrs) {
        return;
    }

    struct smap options;
    smap_clone(&options, &op->sb->options);

    /* enable IPv6 prefix delegation */
    bool prefix_delegation = op->prefix_delegation;

    if (!lrport_is_enabled(op->nbrp)) {
        prefix_delegation = false;
    }
    if (smap_get_bool(&options, "ipv6_prefix_delegation",
                      false) != prefix_delegation) {
        smap_add(&options, "ipv6_prefix_delegation",
                 prefix_delegation ? "true" : "false");
    }

    bool ipv6_prefix = smap_get_bool(&op->nbrp->options, "prefix", false);
    if (!lrport_is_enabled(op->nbrp)) {
        ipv6_prefix = false;
    }
    if (smap_get_bool(&options, "ipv6_prefix", false) != ipv6_prefix) {
        smap_add(&options, "ipv6_prefix", ipv6_prefix ? "true" : "false");
    }
    sbrec_port_binding_set_options(op->sb, &options);

    smap_destroy(&options);

    const char *address_mode = smap_get(&op->nbrp->ipv6_ra_configs,
                                        "address_mode");

    if (!address_mode) {
        return;
    }
    if (strcmp(address_mode, "slaac") &&
        strcmp(address_mode, "dhcpv6_stateful") &&
        strcmp(address_mode, "dhcpv6_stateless")) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Invalid address mode [%s] defined",
                     address_mode);
        return;
    }

    if (smap_get_bool(&op->nbrp->ipv6_ra_configs, "send_periodic", false)) {
        copy_ra_to_sb(op, address_mode);
    }
}

static void
ovn_update_ipv6_options(struct hmap *lr_ports)
{
    struct ovn_port *op;
    HMAP_FOR_EACH (op, key_node, lr_ports) {
        ovn_update_ipv6_opt_for_op(op);
    }
}

#define IPV6_CT_OMIT_MATCH "nd || nd_ra || nd_rs || mldv1 || mldv2"

static void
build_acl_reject_action(struct ds *actions, bool is_ingress)
{
    ds_put_format(
        actions, "reg0 = 0; "
        "reject { "
          "/* eth.dst <-> eth.src; ip.dst <-> ip.src; is implicit. */ "
          "outport <-> inport; next(pipeline=%s,table=%d); "
        "};",
        is_ingress ? "egress" : "ingress",
        is_ingress ? ovn_stage_get_table(S_SWITCH_OUT_QOS)
            : ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
}

static void
build_acl_action_lflows(const struct ls_stateful_record *ls_stateful_rec,
                        const struct ovn_datapath *od,
                        struct lflow_table *lflows,
                        const char *default_acl_action,
                        const struct shash *meter_groups,
                        struct ds *match,
                        struct ds *actions,
                        struct lflow_ref *lflow_ref)
{
    const struct ovn_stage *stages [] = {
        S_SWITCH_IN_ACL_ACTION,
        S_SWITCH_IN_ACL_AFTER_LB_ACTION,
        S_SWITCH_OUT_ACL_ACTION,
    };

    const struct ovn_stage *eval_stages[] = {
        S_SWITCH_IN_ACL_EVAL,
        S_SWITCH_IN_ACL_AFTER_LB_EVAL,
        S_SWITCH_OUT_ACL_EVAL,
    };

    uint64_t max_acl_tiers[] = {
        ls_stateful_rec->max_acl_tier.ingress_pre_lb,
        ls_stateful_rec->max_acl_tier.ingress_post_lb,
        ls_stateful_rec->max_acl_tier.egress,
    };

    ds_clear(actions);
    ds_put_cstr(actions, REGBIT_ACL_VERDICT_ALLOW " = 0; "
                        REGBIT_ACL_VERDICT_DROP " = 0; "
                        REGBIT_ACL_VERDICT_REJECT " = 0; ");

    size_t verdict_len = actions->length;
    for (size_t i = 0; i < ARRAY_SIZE(stages); i++) {
        const struct ovn_stage *stage = stages[i];
        if (max_acl_tiers[i]) {
            ds_put_cstr(actions, REG_ACL_TIER " = 0; ");
        }
        size_t verdict_tier_len = actions->length;
        if (!ls_stateful_rec->has_acls) {
            ovn_lflow_add(lflows, od, stage, 0, "1", "next;", lflow_ref);
            continue;
        }
        ds_truncate(actions, verdict_tier_len);
        ds_put_cstr(actions, "next;");
        ovn_lflow_add(lflows, od, stage, 1000,
                      REGBIT_ACL_VERDICT_ALLOW " == 1", ds_cstr(actions),
                      lflow_ref);
        ds_truncate(actions, verdict_tier_len);
        ds_put_cstr(actions, debug_implicit_drop_action());
        ovn_lflow_add(lflows, od, stage, 1000,
                      REGBIT_ACL_VERDICT_DROP " == 1",
                      ds_cstr(actions),
                      lflow_ref);
        bool ingress = ovn_stage_get_pipeline(stage) == P_IN;

        ds_truncate(actions, verdict_tier_len);
        build_acl_reject_action(actions, ingress);

        ovn_lflow_add(lflows, od, stage, 1000, REGBIT_ACL_VERDICT_REJECT
                      " == 1", ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_REJECT,
                                                     od->nbs->copp,
                                                     meter_groups)));

        ds_truncate(actions, verdict_tier_len);
        ds_put_cstr(actions, default_acl_action);
        ovn_lflow_add(lflows, od, stage, 0, "1", ds_cstr(actions), lflow_ref);

        struct ds tier_actions = DS_EMPTY_INITIALIZER;
        for (size_t j = 0; j < max_acl_tiers[i]; j++) {
            ds_clear(match);
            ds_put_format(match, REG_ACL_TIER " == %"PRIuSIZE, j);
            ds_clear(&tier_actions);
            ds_put_format(&tier_actions, REG_ACL_TIER " = %"PRIuSIZE"; "
                          "next(pipeline=%s,table=%d);",
                          j + 1, ingress ? "ingress" : "egress",
                          ovn_stage_get_table(eval_stages[i]));
            ovn_lflow_add(lflows, od, stage, 500, ds_cstr(match),
                         ds_cstr(&tier_actions), lflow_ref);
        }
        ds_destroy(&tier_actions);
        ds_truncate(actions, verdict_len);
    }
}

static void
build_acl_log_related_flows(const struct ovn_datapath *od,
                            struct lflow_table *lflows,
                            const struct nbrec_acl *acl, bool has_stateful,
                            const struct shash *meter_groups,
                            struct ds *match, struct ds *actions,
                            struct lflow_ref *lflow_ref)
{
    /* Related and reply traffic are universally allowed by priority
     * 65532 flows created in build_acls(). If logging is enabled on
     * the ACL, then we need to ensure that the related and reply
     * traffic is logged, so we install a slightly higher-priority
     * flow that matches the ACL, allows the traffic, and logs it.
     */
    bool ingress = !strcmp(acl->direction, "from-lport") ? true :false;
    bool log_related = smap_get_bool(&acl->options, "log-related",
                                     false);

    if (!strcmp(acl->action, "allow-stateless") || !has_stateful) {
        /* Not stateful */
        return;
    }

    if (strcmp(acl->action, "allow") && strcmp(acl->action, "allow-related")) {
        /* Not an allow ACL */
        return;
    }

    if (!acl->log || !acl->label || !log_related) {
        /* Missing requirements for logging related ACLs */
        return;
    }

    ds_clear(actions);
    build_acl_log(actions, acl, meter_groups);
    ds_put_cstr(actions, REGBIT_NF_ENABLED" = ct_label.nf; ");
    ds_put_cstr(actions, REGBIT_ACL_VERDICT_ALLOW" = 1; next;");
    /* Related/reply flows need to be set on the opposite pipeline
     * from where the ACL itself is set.
     */
    const struct ovn_stage *log_related_stage = ingress ?
        S_SWITCH_OUT_ACL_EVAL :
        S_SWITCH_IN_ACL_EVAL;
    ds_clear(match);
    ds_put_format(match, "ct.est && !ct.rel && ct.rpl && "
                         "ct_mark.blocked == 0 && "
                         "ct_label.label == %" PRId64,
                  acl->label);
    ovn_lflow_add(lflows, od, log_related_stage, UINT16_MAX - 2,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&acl->header_));

    ds_clear(match);
    ds_put_format(match, "!ct.est && ct.rel && !ct.new && "
                         "ct_mark.blocked == 0 && "
                         "ct_label.label == %" PRId64,
                  acl->label);
    ovn_lflow_add(lflows, od, log_related_stage, UINT16_MAX - 2,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&acl->header_));
}

static uint64_t
choose_max_acl_tier(const struct ls_stateful_record *ls_stateful_rec,
                    const struct nbrec_acl *acl)
{
    if (!strcmp(acl->direction, "from-lport")) {
        if (smap_get_bool(&acl->options, "apply-after-lb", false)) {
            return ls_stateful_rec->max_acl_tier.ingress_post_lb;
        } else {
            return ls_stateful_rec->max_acl_tier.ingress_pre_lb;
        }
    } else {
        return ls_stateful_rec->max_acl_tier.egress;
    }
}

static void
build_acls(const struct ls_stateful_record *ls_stateful_rec,
           const struct ovn_datapath *od,
           struct lflow_table *lflows,
           const struct ls_port_group_table *ls_port_groups,
           const struct shash *meter_groups,
           const struct sampling_app_table *sampling_apps,
           const struct chassis_features *features,
           struct lflow_ref *lflow_ref,
           const struct sbrec_acl_id_table *sbrec_acl_id_table)
{
    const char *default_acl_action = default_acl_drop
                                     ? debug_implicit_drop_action()
                                     : "next;";
    bool has_stateful = (ls_stateful_rec->has_stateful_acl
                         || ls_stateful_rec->has_lb_vip);
    struct ds match   = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    /* Ingress and Egress ACL Table (Priority 0): Packets are allowed by
     * default.  If the logical switch has no ACLs or no load balancers,
     * then add 65535-priority flow to advance the packet to next
     * stage.
     *
     * A related rule at priority 1 is added below if there
     * are any stateful ACLs in this datapath. */
    if (!ls_stateful_rec->has_acls) {
        if (!ls_stateful_rec->has_lb_vip) {
            ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX, "1",
                          "next;", lflow_ref);
            ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX, "1",
                          "next;", lflow_ref);
        } else {
            ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, 0, "1", "next;",
                          lflow_ref);
            ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, 0, "1", "next;",
                          lflow_ref);
        }
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_EVAL, 0, "1",
                      "next;", lflow_ref);
    } else {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, 0, "1", "next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, 0, "1", "next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_EVAL, 0, "1",
                      "next;", lflow_ref);
    }


    if (has_stateful) {
        /* Ingress and Egress ACL Table (Priority 1).
         *
         * By default, traffic is allowed (if default_acl_drop is 'false') or
         * dropped (if default_acl_drop is 'true').  This is partially
         * handled by the Priority 0 ACL flows added earlier, but we also
         * need to commit IP flows.  This is because, while the initiater's
         * direction may not have any stateful rules, the server's may
         * and then its return traffic would not have an associated
         * conntrack entry and would return "+invalid".
         *
         * We use "ct_commit" for a connection that is not already known
         * by the connection tracker.  Once a connection is committed,
         * subsequent packets will hit the flow at priority 0 that just
         * uses "next;"
         *
         * We also check for established connections that have ct_mark.blocked
         * set on them.  That's a connection that was disallowed, but is
         * now allowed by policy again since it hit this default-allow flow.
         * We need to set ct_mark.blocked=0 to let the connection continue,
         * which will be done by ct_commit in the "stateful" stage.
         * Subsequent packets will hit the flow at priority 0 that just
         * uses "next;".
         *
         * When tiered ACLs are configured, this default-allow must only
         * be hit after the tier loop has reached the highest configured
         * tier; otherwise a drop ACL at a higher tier would be bypassed
         * for an already-blocked connection (it would short-circuit on
         * the first tier-0 visit, set VERDICT_ALLOW, and skip the rest
         * of the tier loop).  Gate the match on REG_ACL_TIER == max_tier
         * so the rule only matches once every tier has been evaluated. */
        ds_clear(&match);
        ds_put_cstr(&match, "ip && ct.est && ct_mark.blocked == 1");
        if (ls_stateful_rec->max_acl_tier.ingress_pre_lb) {
            ds_put_format(&match, " && " REG_ACL_TIER " == %"PRIu64,
                          ls_stateful_rec->max_acl_tier.ingress_pre_lb);
        }
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, 1,
                      ds_cstr(&match),
                      REGBIT_ACL_VERDICT_ALLOW" = 1; next;",
                      lflow_ref);

        ds_clear(&match);
        ds_put_cstr(&match, "ip && ct.est && ct_mark.blocked == 1");
        if (ls_stateful_rec->max_acl_tier.egress) {
            ds_put_format(&match, " && " REG_ACL_TIER " == %"PRIu64,
                          ls_stateful_rec->max_acl_tier.egress);
        }
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, 1,
                      ds_cstr(&match),
                      REGBIT_ACL_VERDICT_ALLOW" = 1; next;",
                      lflow_ref);

        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, 1, "ip && !ct.est",
                      "next;" , lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, 1, "ip && !ct.est",
                      "next;", lflow_ref);

        /* Ingress and Egress ACL Table (Priority 65532).
         *
         * Always drop traffic that's in an invalid state.  Also drop
         * reply direction packets for connections that have been marked
         * for deletion (ct_mark.blocked is set).
         *
         * This is enforced at a higher priority than ACLs can be defined. */
        ds_clear(&match);

        if (use_ct_inv_match && !od->lb_with_stateless_mode) {
            ds_put_cstr(&match, "ct.inv || (ct.est && ct.rpl && "
                                "ct_mark.blocked == 1)");
        } else {
            ds_put_cstr(&match, "(ct.est && ct.rpl && ct_mark.blocked == 1)");
        }

        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match), REGBIT_ACL_VERDICT_DROP " = 1; next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match), REGBIT_ACL_VERDICT_DROP " = 1; next;",
                      lflow_ref);

        /* Ingress and Egress ACL Table (Priority 65535 - 3).
         *
         * Allow reply traffic that is part of an established
         * conntrack entry that has not been marked for deletion
         * (ct_mark.blocked).  We only match traffic in the
         * reply direction because we want traffic in the request
         * direction to hit the currently defined policy from ACLs.
         *
         * This is enforced at a higher priority than ACLs can be defined. */
        ds_clear(&match);
        ds_put_cstr(&match, "ct.est && !ct.rel && ct.rpl && "
                            "ct_mark.blocked == 0");
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match), REGBIT_ACL_HINT_DROP" = 0; "
                      REGBIT_ACL_HINT_BLOCK" = 0; "
                      REGBIT_ACL_HINT_ALLOW_REL" = 1; "
                      REGBIT_NF_ENABLED" = ct_label.nf; "
                      REGBIT_ACL_VERDICT_ALLOW" = 1; next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match),
                      REGBIT_NF_ENABLED" = ct_label.nf; "
                      REGBIT_ACL_VERDICT_ALLOW " = 1; next;",
                      lflow_ref);

        /* Ingress and Egress ACL Table (Priority 65535).
         *
         * Allow traffic that is related to an existing conntrack entry that
         * has not been marked for deletion (ct_mark.blocked). At the same
         * time apply NAT on this traffic.
         *
         * This is enforced at a higher priority than ACLs can be defined.
         *
         * NOTE: This does not support related data sessions (eg,
         * a dynamically negotiated FTP data channel), but will allow
         * related traffic such as an ICMP Port Unreachable through
         * that's generated from a non-listening UDP port.  */
        const char *ct_in_acl_action =
            REGBIT_ACL_HINT_ALLOW_REL" = 1; "
            REGBIT_NF_ENABLED" = ct_label.nf; "
            REGBIT_ACL_VERDICT_ALLOW" = 1; ct_commit_nat;";
        const char *ct_out_acl_action =
            REGBIT_NF_ENABLED" = ct_label.nf; "
            REGBIT_ACL_VERDICT_ALLOW" = 1; ct_commit_nat;";
        ds_clear(&match);
        ds_put_cstr(&match, "!ct.est && ct.rel && !ct.new && "
                            "ct_mark.blocked == 0");
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match), ct_in_acl_action, lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match), ct_out_acl_action, lflow_ref);
        /* Reply and related traffic matched by an "allow-related" ACL
         * should be allowed in the ls_in_acl_after_lb stage too. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_EVAL,
                      UINT16_MAX - 3,
                      REGBIT_ACL_HINT_ALLOW_REL" == 1",
                      REGBIT_ACL_VERDICT_ALLOW " = 1; next;",
                      lflow_ref);

        /* Ingress and egress ACL Table (Priority 65532).
         *
         * Allow traffic that is established if the ACL has a persistent
         * conntrack ID configured.
         */
        ds_clear(&match);
        const char *pre_lb_persisted_acl_action =
            REGBIT_ACL_HINT_ALLOW_PERSISTED" = 1; "
            REGBIT_NF_ENABLED" = ct_label.nf; "
            REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
        const char *post_lb_persisted_acl_action =
            REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
        const char *persisted_acl_action =
            REGBIT_NF_ENABLED" = ct_label.nf; "
            REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
        ds_put_format(&match, "ct.est && ct_mark.allow_established == 1");
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match),
                      pre_lb_persisted_acl_action,
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX - 3,
                      ds_cstr(&match),
                      persisted_acl_action,
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_EVAL,
                      UINT16_MAX - 3,
                      REGBIT_ACL_HINT_ALLOW_PERSISTED" == 1",
                      post_lb_persisted_acl_action,
                      lflow_ref);
    }

    /* Ingress and Egress ACL Table (Priority 65532).
     *
     * Always allow service IPv6 protocols regardless of other ACLs defined.
     *
     * Also, don't send them to conntrack because session tracking
     * for these protocols is not working properly:
     * https://bugzilla.kernel.org/show_bug.cgi?id=11797. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, UINT16_MAX - 3,
                  IPV6_CT_OMIT_MATCH,
                  REGBIT_ACL_VERDICT_ALLOW " = 1; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, UINT16_MAX - 3,
                  IPV6_CT_OMIT_MATCH,
                  REGBIT_ACL_VERDICT_ALLOW " = 1; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_AFTER_LB_EVAL, UINT16_MAX - 3,
                  IPV6_CT_OMIT_MATCH,
                  REGBIT_ACL_VERDICT_ALLOW " = 1; next;",
                  lflow_ref);

    build_acl_sample_default_flows(od, lflows, lflow_ref);

    /* Ingress or Egress ACL Table (Various priorities). */
    /* In case network-function insertion is being used in any of these ACLs,
     * that ACL will allow the matching packets to proceed
     * to network-function table to be redirected. As for the same packets then
     * emerging from the other port of the network-function, the CMS needs to
     * ensure that the acl_eval stage allows those. For example, if
     * default_acl_drop is set, there needs to be a rule configured to allow
     * the packets from network-functions. */
    for (size_t i = 0; i < od->nbs->n_acls; i++) {
        struct nbrec_acl *acl = od->nbs->acls[i];
        build_acl_log_related_flows(od, lflows, acl, has_stateful,
                                    meter_groups, &match, &actions,
                                    lflow_ref);
        uint64_t max_acl_tier = choose_max_acl_tier(ls_stateful_rec, acl);
        consider_acl(lflows, od, acl, has_stateful,
                     meter_groups, max_acl_tier,
                     &match, &actions, lflow_ref, features,
                     sbrec_acl_id_table);
        build_acl_sample_flows(ls_stateful_rec, od, lflows, acl,
                               &match, &actions, sampling_apps,
                               features, lflow_ref);
    }

    const struct ls_port_group *ls_pg =
        ls_port_group_table_find(ls_port_groups, od->nbs);
    if (ls_pg) {
        const struct ls_port_group_record *ls_pg_rec;
        HMAP_FOR_EACH (ls_pg_rec, key_node, &ls_pg->nb_pgs) {
            for (size_t i = 0; i < ls_pg_rec->nb_pg->n_acls; i++) {
                const struct nbrec_acl *acl = ls_pg_rec->nb_pg->acls[i];

                build_acl_log_related_flows(od, lflows, acl, has_stateful,
                                            meter_groups, &match, &actions,
                                            lflow_ref);
                uint64_t max_acl_tier = choose_max_acl_tier(ls_stateful_rec,
                                                            acl);
                consider_acl(lflows, od, acl, has_stateful,
                             meter_groups, max_acl_tier,
                             &match, &actions, lflow_ref, features,
                             sbrec_acl_id_table);
                build_acl_sample_flows(ls_stateful_rec, od, lflows, acl,
                                       &match, &actions, sampling_apps,
                                       features, lflow_ref);
            }
        }
    }

    /* Add a 34000 priority flow to advance the DNS reply from ovn-controller,
     * if the CMS has configured DNS records for the datapath.
     */
    if (ls_has_dns_records(od->nbs)) {
        const char *dns_actions =
            has_stateful ? REGBIT_ACL_VERDICT_ALLOW" = 1; "
                           "ct_commit; next;"
                         : REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
        ovn_lflow_add(
            lflows, od, S_SWITCH_OUT_ACL_EVAL, 34000,
            "flags.from_ctrl && udp.src == 53",
            dns_actions, lflow_ref);
    }

    if (ls_stateful_rec->has_acls || ls_stateful_rec->has_lb_vip) {
        /* Add a 34000 priority flow to advance the service monitor reply
        * packets to skip applying ingress ACLs. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_ACL_EVAL, 34000,
                    "eth.dst == $svc_monitor_mac",
                    REGBIT_ACL_VERDICT_ALLOW" = 1; next;",
                    lflow_ref);

        /* Add a 34000 priority flow to advance the service monitor packets
        * generated by ovn-controller to skip applying egress ACLs. */
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_ACL_EVAL, 34000,
                    "eth.src == $svc_monitor_mac",
                    REGBIT_ACL_VERDICT_ALLOW" = 1; next;",
                    lflow_ref);
    }

    build_acl_action_lflows(ls_stateful_rec, od, lflows, default_acl_action,
                            meter_groups, &match, &actions, lflow_ref);

    ds_destroy(&match);
    ds_destroy(&actions);
}

#define QOS_MAX_DSCP 63

static void
build_qos(struct ovn_datapath *od, struct lflow_table *lflows,
          struct lflow_ref *lflow_ref) {
    struct ds action = DS_EMPTY_INITIALIZER;

    ovn_lflow_add(lflows, od, S_SWITCH_IN_QOS, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_QOS, 0, "1", "next;",
                  lflow_ref);

    for (size_t i = 0; i < od->nbs->n_qos_rules; i++) {
        struct nbrec_qos *qos = od->nbs->qos_rules[i];
        bool ingress = !strcmp(qos->direction, "from-lport") ? true :false;
        const struct ovn_stage *stage = ingress
            ? S_SWITCH_IN_QOS
            : S_SWITCH_OUT_QOS;
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        int64_t rate = 0;
        int64_t burst = 0;

        ds_clear(&action);
        for (size_t n = 0; n < qos->n_bandwidth; n++) {
            if (!strcmp(qos->key_bandwidth[n], "rate")) {
                rate = qos->value_bandwidth[n];
            } else if (!strcmp(qos->key_bandwidth[n], "burst")) {
                burst = qos->value_bandwidth[n];
            }
        }
        if (rate) {
            if (burst) {
                ds_put_format(&action,
                              "set_meter(%"PRId64", %"PRId64"); ",
                              rate, burst);
            } else {
                ds_put_format(&action,
                              "set_meter(%"PRId64"); ",
                              rate);
            }
        }
        for (size_t j = 0; j < qos->n_action; j++) {
            if (!strcmp(qos->key_action[j], "dscp")) {
                if (qos->value_action[j] > QOS_MAX_DSCP) {
                    VLOG_WARN_RL(&rl, "Bad 'dscp' value %"PRId64" in qos "
                                      UUID_FMT, qos->value_action[j],
                                      UUID_ARGS(&qos->header_.uuid));
                    continue;
                }

                ds_put_format(&action, "ip.dscp = %"PRId64"; ",
                              qos->value_action[j]);
            } else if (!strcmp(qos->key_action[j], "mark")) {
                ds_put_format(&action, "pkt.mark = %"PRId64"; ",
                              qos->value_action[j]);
            }
        }
        ds_put_cstr(&action, "next;");
        ovn_lflow_add(lflows, od, stage, qos->priority, qos->match,
                      ds_cstr(&action), lflow_ref, WITH_HINT(&qos->header_));
    }
    ds_destroy(&action);
}

static void
build_lb_rules_pre_stateful(struct lflow_table *lflows,
                            struct ovn_lb_datapaths *lb_dps,
                            const struct ovn_datapaths *ls_datapaths,
                            struct ds *match, struct ds *action)
{
    if (dynamic_bitmap_is_empty(&lb_dps->nb_ls_map)) {
        return;
    }

    const struct ovn_northd_lb *lb = lb_dps->lb;
    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb->vips[i];
        ds_clear(action);
        ds_clear(match);
        const char *ip_match = NULL;

        /* Store the original destination IP to be used when generating
         * hairpin flows.
         */
        if (lb->vips[i].address_family == AF_INET) {
            ip_match = "ip4";
            ds_put_format(action, REG_LB_IPV4 " = %s; ",
                          lb_vip->vip_str);
        } else {
            ip_match = "ip6";
            ds_put_format(action, REG_LB_IPV6 " = %s; ",
                          lb_vip->vip_str);
        }

        if (lb_vip->port_str) {
            /* Store the original destination port to be used when generating
             * hairpin flows.
             */
            ds_put_format(action, REG_LB_PORT " = %s; ",
                          lb_vip->port_str);
        }
        ds_put_cstr(action, "ct_lb_mark;");

        ds_put_format(match, REGBIT_CONNTRACK_NAT" == 1 && %s.dst == %s",
                      ip_match, lb_vip->vip_str);
        if (lb_vip->port_str) {
            ds_put_format(match, " && %s.dst == %s", lb->proto,
                          lb_vip->port_str);
        }

        ovn_lflow_add_with_dp_group(lflows, lb_dps->nb_ls_map.map,
                                    ods_size(ls_datapaths),
                                    S_SWITCH_IN_PRE_STATEFUL, 120,
                                    ds_cstr(match), ds_cstr(action),
                                    lb_dps->lflow_ref,
                                    WITH_HINT(&lb->nlb->header_));

        struct lflow_ref *lflow_ref = lb_dps->lflow_ref;
        struct hmapx_node *hmapx_node;
        struct ovn_datapath *od;
        HMAPX_FOR_EACH (hmapx_node, &lb_dps->ls_lb_with_stateless_mode) {
            od = hmapx_node->data;

            ds_clear(action);
            ds_clear(match);

            ds_put_format(match, "%s.dst == %s", ip_match, lb_vip->vip_str);

            if (lb_vip->port_str) {
                ds_put_format(match, " && %s.dst == %s", lb->proto,
                              lb_vip->port_str);
            }

            if (lb->vips[i].address_family == AF_INET) {
                ds_put_format(action, REG_LB_IPV4 " = %s; ", lb_vip->vip_str);
            } else {
                ds_put_format(action, REG_LB_IPV6 " = %s; ", lb_vip->vip_str);
            }
            if (lb_vip->port_str) {
                ds_put_format(action, REG_LB_PORT " = %s; ", lb_vip->port_str);
            }

            ds_put_cstr(action, "ct_lb_mark;");

            ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 150,
                          ds_cstr(match), ds_cstr(action), lflow_ref);

            if (lb->hairpin_snat_ip || lb_vip->port_str) {
                ds_clear(action);
                ds_clear(match);

                ds_put_format(match, "%s && %s.dst == %s", lb->proto, ip_match,
                                     lb->hairpin_snat_ip
                                     ? lb->hairpin_snat_ip
                                     : lb_vip->vip_str);
                ds_put_cstr(action, "ct_lb_mark;");

                ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_STATEFUL, 105,
                              ds_cstr(match), ds_cstr(action), lflow_ref);
            }
        }
    }
}

/* Builds the logical router flows related to load balancer affinity.
 * For a LB configured with 'vip=V:VP' and backends 'B1:BP1,B2:BP2' and
 * affinity timeout set to T, it generates the following logical flows:
 * - load balancing affinity check:
 *   table=lr_in_lb_aff_check, priority=100
 *      match=(new_lb_match)
 *      action=(REGBIT_KNOWN_LB_SESSION = chk_lb_aff(); next;)
 *
 * - load balancing:
 *   table=lr_in_dnat, priority=150
 *      match=(REGBIT_KNOWN_LB_SESSION == 1 && ct.new && ip4.dst == V
 *             && REG_LB_IPV4 == B1 && REG_LB_PORT == BP1)
 *      action=(lb_action; ct_lb_mark(backends=B1:BP1; ct_flag);)
 *   table=lr_in_dnat, priority=150
 *      match=(REGBIT_KNOWN_LB_SESSION == 1 && ct.new && ip4.dst == V
 *             && REG_LB_IPV4 == B2 && REG_LB_PORT == BP2)
 *      action=(lb_action; ct_lb_mark(backends=B2:BP2; ct_flag);)
 *
 * - load balancing affinity learn:
 *   table=lr_in_lb_aff_learn, priority=100
 *      match=(REGBIT_KNOWN_LB_SESSION == 0
 *             && ct.new && ip4
 *             && REG_LB_IPV4 == V && REG_LB_PORT = VP
 *             && ip4.dst == B1 && tcp.dst == BP1)
 *      action=(commit_lb_aff(vip = "V:VP", backend = "B1:BP1",
 *                            proto = tcp, timeout = T));
 *   table=lr_in_lb_aff_learn, priority=100
 *      match=(REGBIT_KNOWN_LB_SESSION == 0
 *             && ct.new && ip4
 *             && REG_LB_IPV4 == V && REG_LB_PORT = VP
 *             && ip4.dst == B2 && tcp.dst == BP2)
 *      action=(commit_lb_aff(vip = "V:VP", backend = "B2:BP2",
 *                            proto = tcp, timeout = T));
 *
 */
static void
build_lb_affinity_lr_flows(struct lflow_table *lflows,
                           const struct ovn_northd_lb *lb,
                           struct ovn_lb_vip *lb_vip, char *new_lb_match,
                           char *lb_action, const unsigned long *dp_bitmap,
                           const struct ovn_datapaths *lr_datapaths,
                           struct lflow_ref *lflow_ref)
{
    if (!lb->affinity_timeout ||
        bitmap_is_all_zeros(dp_bitmap, ods_size(lr_datapaths))) {
        return;
    }

    struct ds aff_action = DS_EMPTY_INITIALIZER;
    struct ds aff_action_learn = DS_EMPTY_INITIALIZER;
    struct ds aff_match = DS_EMPTY_INITIALIZER;
    struct ds aff_match_learn = DS_EMPTY_INITIALIZER;

    bool ipv6 = !IN6_IS_ADDR_V4MAPPED(&lb_vip->vip);
    const char *ip_match = ipv6 ? "ip6" : "ip4";

    const char *reg_ip = ipv6 ? REG_LB_IPV6 : REG_LB_IPV4;
    const char *ct_flag = NULL;
    if (lb_action && !strcmp(lb_action, "flags.skip_snat_for_lb = 1; ")) {
        ct_flag = "; skip_snat";
    } else if (lb_action &&
               !strcmp(lb_action, "flags.force_snat_for_lb = 1; ")) {
        ct_flag = "; force_snat";
    }

    /* Create affinity check flow. */
    ovn_lflow_add_with_dp_group(lflows, dp_bitmap, ods_size(lr_datapaths),
                                S_ROUTER_IN_LB_AFF_CHECK, 100, new_lb_match,
                                REGBIT_KNOWN_LB_SESSION
                                " = chk_lb_aff(); next;",
                                lflow_ref, WITH_HINT(&lb->nlb->header_));

    /* Prepare common part of affinity LB and affinity learn action. */
    ds_put_cstr(&aff_action_learn, "commit_lb_aff(vip = \"");

    if (lb_vip->port_str) {
        ds_put_format(&aff_action_learn, ipv6 ? "[%s]:%s" : "%s:%s",
                      lb_vip->vip_str, lb_vip->port_str);
    } else {
        ds_put_cstr(&aff_action_learn, lb_vip->vip_str);
    }

    if (lb_action) {
        ds_put_cstr(&aff_action, lb_action);
    }
    ds_put_cstr(&aff_action, "ct_lb_mark(backends=");
    ds_put_cstr(&aff_action_learn, "\", backend = \"");

    /* Prepare common part of affinity learn match. */
    if (lb_vip->port_str) {
        ds_put_format(&aff_match_learn, REGBIT_KNOWN_LB_SESSION" == 0 && "
                      "ct.new && %s && %s == %s && "
                      REG_LB_PORT " == %s && "
                      "%s.dst == ", ip_match, reg_ip, lb_vip->vip_str,
                      lb_vip->port_str, ip_match);
    } else {
        ds_put_format(&aff_match_learn, REGBIT_KNOWN_LB_SESSION" == 0 && "
                      "ct.new && %s && %s == %s && %s.dst == ", ip_match,
                      reg_ip, lb_vip->vip_str, ip_match);
    }

    /* Prepare common part of affinity match. */
    ds_put_format(&aff_match, REGBIT_KNOWN_LB_SESSION" == 1 && "
                  "ct.new && %s.dst == %s && %s == ", ip_match,
                  lb_vip->vip_str, reg_ip);

    /* Store the common part length. */
    size_t aff_action_len = aff_action.length;
    size_t aff_action_learn_len = aff_action_learn.length;
    size_t aff_match_len = aff_match.length;
    size_t aff_match_learn_len = aff_match_learn.length;


    struct ovn_lb_backend *backend;
    VECTOR_FOR_EACH_PTR (&lb_vip->backends, backend) {
        ds_put_cstr(&aff_match_learn, backend->ip_str);
        ds_put_cstr(&aff_match, backend->ip_str);

        if (backend->port) {
            ds_put_format(&aff_action, ipv6 ? "[%s]:%d" : "%s:%d",
                          backend->ip_str, backend->port);
            ds_put_format(&aff_action_learn, ipv6 ? "[%s]:%d" : "%s:%d",
                          backend->ip_str, backend->port);

            ds_put_format(&aff_match_learn, " && %s.dst == %d",
                          lb->proto, backend->port);
            ds_put_format(&aff_match, " && "REG_LB_PORT" == %d",
                          backend->port);
        } else {
            ds_put_cstr(&aff_action, backend->ip_str);
            ds_put_cstr(&aff_action_learn, backend->ip_str);
        }

        if (ct_flag) {
            ds_put_cstr(&aff_action, ct_flag);
        }

        ds_put_cstr(&aff_action, ");");
        ds_put_char(&aff_action_learn, '"');

        if (lb_vip->port_str) {
            ds_put_format(&aff_action_learn, ", proto = %s", lb->proto);
        }

        ds_put_format(&aff_action_learn, ", timeout = %d); /* drop */",
                      lb->affinity_timeout);

        /* Forward to OFTABLE_CHK_LB_AFFINITY table to store flow tuple. */
        ovn_lflow_add_with_dp_group(lflows, dp_bitmap, ods_size(lr_datapaths),
                                    S_ROUTER_IN_LB_AFF_LEARN, 100,
                                    ds_cstr(&aff_match_learn),
                                    ds_cstr(&aff_action_learn),
                                    lflow_ref, WITH_HINT(&lb->nlb->header_));

        /* Use already selected backend within affinity timeslot. */
        ovn_lflow_add_with_dp_group(lflows, dp_bitmap, ods_size(lr_datapaths),
                                    S_ROUTER_IN_DNAT, 150, ds_cstr(&aff_match),
                                    ds_cstr(&aff_action), lflow_ref,
                                    WITH_HINT(&lb->nlb->header_));

        ds_truncate(&aff_action, aff_action_len);
        ds_truncate(&aff_action_learn, aff_action_learn_len);
        ds_truncate(&aff_match, aff_match_len);
        ds_truncate(&aff_match_learn, aff_match_learn_len);
    }

    ds_destroy(&aff_action);
    ds_destroy(&aff_action_learn);
    ds_destroy(&aff_match);
    ds_destroy(&aff_match_learn);
}

/* Builds the logical switch flows related to load balancer affinity.
 * For a LB configured with 'vip=V:VP' and backends 'B1:BP1,B2:BP2' and
 * affinity timeout set to T, it generates the following logical flows:
 * - load balancing affinity check:
 *   table=ls_in_lb_aff_check, priority=100
 *      match=(ct.new && ip4 && ip4.dst == V && PROTO && PROTO.dst == VP)
 *      action=(REGBIT_KNOWN_LB_SESSION = chk_lb_aff(); next;)
 *
 * - load balancing:
 *   table=ls_in_lb, priority=150
 *      match=(REGBIT_KNOWN_LB_SESSION == 1 && ct.new && ip4.dst == V
 *             && PROTO && PROTO.dst == VP)
 *      action=(REG_LB_IPV4 = V; REG_LB_PORT = VP;
 *              ct_lb_mark(backends=B1:BP1);)
 *   table=ls_in_lb, priority=150
 *      match=(REGBIT_KNOWN_LB_SESSION == 1 && ct.new && ip4.dst == V
 *             && PROTO && PROTO.dst == VP)
 *      action=(REG_LB_IPV4 = V; REG_LB_PORT = VP;
 *              ct_lb_mark(backends=B1:BP2);)
 *
 * - load balancing affinity learn:
 *   table=ls_in_lb_aff_learn, priority=100
 *      match=(REGBIT_KNOWN_LB_SESSION == 0
 *             && ct.new && ip4
 *             && REG_LB_IPV4 == V && REG_LB_PORT == VP
 *             && ip4.dst == B1 && tcp.dst == BP1)
 *      action=(commit_lb_aff(vip = "V:VP", backend = "B1:BP1",
 *                            proto = tcp, timeout = T));
 *   table=ls_in_lb_aff_learn, priority=100
 *      match=(REGBIT_KNOWN_LB_SESSION == 0
 *             && ct.new && ip4
 *             && REG_LB_IPV4 == V && REG_LB_PORT == VP
 *             && ip4.dst == B2 && tcp.dst == BP2)
 *      action=(commit_lb_aff(vip = "V:VP", backend = "B2:BP2",
 *                            proto = tcp, timeout = T));
 *
 */
static void
build_lb_affinity_ls_flows(struct lflow_table *lflows,
                           struct ovn_lb_datapaths *lb_dps,
                           struct ovn_lb_vip *lb_vip,
                           const struct ovn_datapaths *ls_datapaths,
                           struct lflow_ref *lflow_ref)
{
    if (!lb_dps->lb->affinity_timeout ||
        dynamic_bitmap_is_empty(&lb_dps->nb_ls_map)) {
        return;
    }

    const struct ovn_northd_lb *lb = lb_dps->lb;
    struct ds new_lb_match = DS_EMPTY_INITIALIZER;
    bool ipv6 = lb_vip->address_family == AF_INET6;
    const char *ip_match = ipv6 ? "ip6" : "ip4";
    const char *reg_ip = ipv6 ? REG_LB_IPV6 : REG_LB_IPV4;

    ds_put_format(&new_lb_match, "ct.new && %s && %s.dst == %s",
                  ip_match, ip_match, lb_vip->vip_str);

    if (lb_vip->port_str) {
        ds_put_format(&new_lb_match, " && "REG_CT_PROTO" == %s && "
                      REG_CT_TP_DST" == %s",
                      get_protocol_number_str(lb->proto), lb_vip->port_str);
    }

    static char *aff_check = REGBIT_KNOWN_LB_SESSION" = chk_lb_aff(); next;";

    ovn_lflow_add_with_dp_group(lflows, lb_dps->nb_ls_map.map,
                                ods_size(ls_datapaths),
                                S_SWITCH_IN_LB_AFF_CHECK, 100,
                                ds_cstr(&new_lb_match), aff_check, lflow_ref,
                                WITH_HINT(&lb_dps->lb->nlb->header_));
    ds_destroy(&new_lb_match);

    struct ds aff_action = DS_EMPTY_INITIALIZER;
    struct ds aff_action_learn = DS_EMPTY_INITIALIZER;
    struct ds aff_match = DS_EMPTY_INITIALIZER;
    struct ds aff_match_learn = DS_EMPTY_INITIALIZER;

    /* Prepare common part of affinity LB and affinity learn action. */
    ds_put_format(&aff_action, "%s = %s; ", reg_ip, lb_vip->vip_str);
    ds_put_cstr(&aff_action_learn, "commit_lb_aff(vip = \"");

    if (lb_vip->port_str) {
        ds_put_format(&aff_action, REG_LB_PORT" = %s; ",
                      lb_vip->port_str);
        ds_put_format(&aff_action_learn, ipv6 ? "[%s]:%s" : "%s:%s",
                      lb_vip->vip_str, lb_vip->port_str);
    } else {
        ds_put_cstr(&aff_action_learn, lb_vip->vip_str);
    }

    ds_put_cstr(&aff_action, "ct_lb_mark(backends=");
    ds_put_cstr(&aff_action_learn, "\", backend = \"");

    /* Prepare common part of affinity learn match. */
    if (lb_vip->port_str) {
        ds_put_format(&aff_match_learn, REGBIT_KNOWN_LB_SESSION" == 0 && "
                      "ct.new && %s && %s == %s && "
                      REG_LB_PORT" == %s && %s.dst == ",
                      ip_match, reg_ip, lb_vip->vip_str,
                      lb_vip->port_str, ip_match);
    } else {
        ds_put_format(&aff_match_learn, REGBIT_KNOWN_LB_SESSION" == 0 && "
                      "ct.new && %s && %s == %s && %s.dst == ",
                      ip_match, reg_ip, lb_vip->vip_str, ip_match);
    }

    /* Prepare common part of affinity match. */
    ds_put_format(&aff_match, REGBIT_KNOWN_LB_SESSION" == 1 && "
                  "ct.new && %s.dst == %s && %s == ", ip_match,
                  lb_vip->vip_str, reg_ip);

    /* Store the common part length. */
    size_t aff_action_len = aff_action.length;
    size_t aff_action_learn_len = aff_action_learn.length;
    size_t aff_match_len = aff_match.length;
    size_t aff_match_learn_len = aff_match_learn.length;

    const struct ovn_lb_backend *backend;
    VECTOR_FOR_EACH_PTR (&lb_vip->backends, backend) {
        ds_put_cstr(&aff_match_learn, backend->ip_str);
        ds_put_cstr(&aff_match, backend->ip_str);

        if (backend->port) {
            ds_put_format(&aff_action, ipv6 ? "[%s]:%d" : "%s:%d",
                          backend->ip_str, backend->port);
            ds_put_format(&aff_action_learn, ipv6 ? "[%s]:%d" : "%s:%d",
                          backend->ip_str, backend->port);

            ds_put_format(&aff_match_learn, " && %s.dst == %d",
                          lb->proto, backend->port);
            ds_put_format(&aff_match, " && "REG_LB_PORT" == %d",
                          backend->port);
        } else {
            ds_put_cstr(&aff_action, backend->ip_str);
            ds_put_cstr(&aff_action_learn, backend->ip_str);
        }

        ds_put_cstr(&aff_action, ");");
        ds_put_char(&aff_action_learn, '"');

        if (lb_vip->port_str) {
            ds_put_format(&aff_action_learn, ", proto = %s", lb->proto);
        }

        ds_put_format(&aff_action_learn, ", timeout = %d); /* drop */",
                      lb->affinity_timeout);

        /* Forward to OFTABLE_CHK_LB_AFFINITY table to store flow tuple. */
        ovn_lflow_add_with_dp_group(lflows, lb_dps->nb_ls_map.map,
                                    ods_size(ls_datapaths),
                                    S_SWITCH_IN_LB_AFF_LEARN, 100,
                                    ds_cstr(&aff_match_learn),
                                    ds_cstr(&aff_action_learn), lflow_ref,
                                    WITH_HINT(&lb->nlb->header_));

        /* Use already selected backend within affinity timeslot. */
        ovn_lflow_add_with_dp_group(lflows, lb_dps->nb_ls_map.map,
                                    ods_size(ls_datapaths), S_SWITCH_IN_LB,
                                    150, ds_cstr(&aff_match),
                                    ds_cstr(&aff_action), lflow_ref,
                                    WITH_HINT(&lb->nlb->header_));

        ds_truncate(&aff_action, aff_action_len);
        ds_truncate(&aff_action_learn, aff_action_learn_len);
        ds_truncate(&aff_match, aff_match_len);
        ds_truncate(&aff_match_learn, aff_match_learn_len);
    }

    ds_destroy(&aff_action);
    ds_destroy(&aff_action_learn);
    ds_destroy(&aff_match);
    ds_destroy(&aff_match_learn);
}

static void
build_lswitch_lb_affinity_default_flows(struct ovn_datapath *od,
                                        struct lflow_table *lflows,
                                        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_LB_AFF_CHECK, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_LB_AFF_LEARN, 0, "1", "next;",
                  lflow_ref);
}



static void
build_lrouter_lb_affinity_default_flows(struct ovn_datapath *od,
                                        struct lflow_table *lflows,
                                        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LB_AFF_CHECK, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LB_AFF_LEARN, 0, "1", "next;",
                  lflow_ref);
}

static void
build_lb_rules_for_stateless_acl(struct lflow_table *lflows,
                                 struct ovn_lb_datapaths *lb_dps)
{
    /* When enable-stateless-acl-with-lb is enabled:
     * 1. All stateless traffic must first pass through connection tracker
     * in egress.
     * 2. New connections (ct.new) will bypass commit phase.
     */
    struct hmapx_node *hmapx_node;
    struct ovn_datapath *od;

    HMAPX_FOR_EACH (hmapx_node, &lb_dps->ls_lb_with_stateless_mode) {
        od = hmapx_node->data;
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_LB, 115,
                      REGBIT_ACL_STATELESS" == 1",
                      REGBIT_CONNTRACK_NAT" = 1; next;", lb_dps->lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 110,
                      REGBIT_ACL_STATELESS " == 1 && ct.new",
                      "next;", lb_dps->lflow_ref);
    }
}

static void
build_lb_health_check_response_lflows(
    struct lflow_table *lflows,
    const struct ovn_northd_lb *lb,
    const struct ovn_lb_vip *lb_vip,
    const struct ovn_northd_lb_vip *lb_vip_nb,
    const struct ovn_lb_datapaths *lb_dps,
    const struct ovn_datapaths *lr_datapaths,
    const struct hmap *ls_ports,
    const struct shash *meter_groups,
    struct ds *match,
    struct ds *action)
{
    /* For each LB backend that is monitored by a source_ip belonging
     * to a real LRP, install rule that punts service check replies to the
     * controller. */
    const struct ovn_lb_backend *backend;
    struct ds probe_match = DS_EMPTY_INITIALIZER;
    size_t j = 0;

    VECTOR_FOR_EACH_PTR (&lb_vip->backends, backend) {
        struct ovn_northd_lb_backend *backend_nb =
            &lb_vip_nb->backends_nb[j++];

        if (!backend_nb->health_check || !backend_nb->svc_mon_lrp) {
            continue;
        }

        const char *protocol = lb->nlb->protocol;
        if (!protocol || !protocol[0]) {
            protocol = "tcp";
        }

        /* A type=external backend has no VIF of its own.  Its replies reach
         * br-int through one of the switch's localnet ports, so they need
         * additional lflows, see below. */
        const struct ovn_port *backend_op =
            ovn_port_find(ls_ports, backend_nb->logical_port);
        bool external_backend = backend_op && backend_op->nbsp &&
                                lsp_is_external(backend_op->nbsp);

        size_t index;
        DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
            struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps,
                                                       index);
            if (!od) {
                continue;
            }

            /* Check if the "service monitor source" LRP belongs to this
             * router. */
            if (backend_nb->svc_mon_lrp->od != od) {
                continue;
            }

            /* Get the peer switch datapath where the backend is located. */
            struct ovn_datapath *peer_switch_od = NULL;
            if (backend_nb->svc_mon_lrp->peer) {
                peer_switch_od = backend_nb->svc_mon_lrp->peer->od;
            }

            if (!peer_switch_od
                || ovn_datapath_get_type(peer_switch_od) != DP_SWITCH) {
                continue;
            }

            ds_clear(match);
            ds_clear(action);
            ds_clear(&probe_match);

            /* Everything but the inport is identical for every copy of the
             * lflow, so build that part once.
             *
             * icmp6 type 1 and icmp4 type 3 are included in the match, because
             * the controller is using them to detect unreachable ports. */
            if (addr_is_ipv6(backend_nb->svc_mon_src_ip)) {
                ds_put_format(&probe_match, "ip6.dst == %s && "
                              "ip6.src == %s && eth.dst == %s && ",
                              backend_nb->svc_mon_src_ip,
                              backend->ip_str,
                              backend_nb->svc_mon_lrp->lrp_networks.ea_s);
                if (!strcmp(protocol, "tcp")) {
                    ds_put_format(&probe_match, "tcp.src == %s",
                                  backend->port_str);
                } else {
                    ds_put_cstr(&probe_match, "icmp6.type == 1");
                }
            } else {
                ds_put_format(&probe_match, "ip4.dst == %s && "
                              "ip4.src == %s && eth.dst == %s && ",
                              backend_nb->svc_mon_src_ip,
                              backend->ip_str,
                              backend_nb->svc_mon_lrp->lrp_networks.ea_s);
                if (!strcmp(protocol, "tcp")) {
                    ds_put_format(&probe_match, "tcp.src == %s",
                                  backend->port_str);
                } else {
                    ds_put_cstr(&probe_match, "icmp4.type == 3");
                }
            }

            /* ovn-controller expects health check responses from the LS
             * datapath in which the backend is located. That's why we
             * install the response lflow into the peer's datapath. */
            const char *meter = copp_meter_get(COPP_SVC_MONITOR,
                                               peer_switch_od->nbs->copp,
                                               meter_groups);
            ds_put_format(match, "inport == \"%s\" && %s",
                          backend_nb->logical_port, ds_cstr(&probe_match));
            ovn_lflow_add(lflows, peer_switch_od, S_SWITCH_IN_L2_LKUP, 110,
                          ds_cstr(match), "handle_svc_check(inport);",
                          lb_dps->lflow_ref, WITH_CTRL_METER(meter));

            if (!external_backend) {
                continue;
            }

            /* The reply from a type=external backend enters br-int through a
             * localnet port, so 'inport' is equal to that port and the lflow
             * above never matches.
             *
             * For these ports add a copy of the lflow that restores the
             * backend's inport before punting.  The rewrite is confined to
             * this lflow, the action list ends with handle_svc_check() and
             * carries no next;, so no later table can observe it. */
            ds_put_format(action, "inport = \"%s\"; handle_svc_check(inport);",
                          backend_nb->logical_port);

            struct ovn_port *lp;
            VECTOR_FOR_EACH (&peer_switch_od->localnet_ports, lp) {
                ds_clear(match);
                ds_put_format(match, "inport == %s && %s",
                              lp->json_key, ds_cstr(&probe_match));
                ovn_lflow_add(lflows, peer_switch_od, S_SWITCH_IN_L2_LKUP, 110,
                              ds_cstr(match), ds_cstr(action),
                              lb_dps->lflow_ref, WITH_CTRL_METER(meter));
            }
        }
    }

    ds_destroy(&probe_match);
}

static void
build_lb_rules(struct lflow_table *lflows, struct ovn_lb_datapaths *lb_dps,
               const struct ovn_datapaths *ls_datapaths,
               struct ds *match, struct ds *action,
               const struct shash *meter_groups,
               const struct svc_monitors_map_data *svc_mons_data)
{
    const struct ovn_northd_lb *lb = lb_dps->lb;
    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb->vips[i];
        struct ovn_northd_lb_vip *lb_vip_nb = &lb->vips_nb[i];
        const char *ip_match =
            lb_vip->address_family == AF_INET ? "ip4" : "ip6";

        ds_clear(action);
        ds_clear(match);

        /* New connections in Ingress table. */
        const char *meter = NULL;
        bool reject = build_lb_vip_actions(lb, lb_vip, lb_vip_nb, action,
                                           lb->selection_fields,
                                           NULL, NULL,
                                           svc_mons_data, true);

        ds_put_format(match, "ct.new && %s.dst == %s", ip_match,
                      lb_vip->vip_str);
        int priority = 110;
        if (lb_vip->port_str) {
            ds_put_format(match, " && "REG_CT_PROTO" == %s && "REG_CT_TP_DST
                          " == %s", get_protocol_number_str(lb->proto),
                          lb_vip->port_str);
            priority = 120;
        }

        build_lb_affinity_ls_flows(lflows, lb_dps, lb_vip, ls_datapaths,
                                   lb_dps->lflow_ref);

        unsigned long *dp_non_meter = NULL;
        bool build_non_meter = false;
        if (reject) {
            size_t index;

            dp_non_meter = dynamic_bitmap_clone_map(&lb_dps->nb_ls_map);
            DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_ls_map) {
                struct ovn_datapath *od = sparse_array_get(&ls_datapaths->dps,
                                                           index);

                meter = copp_meter_get(COPP_REJECT, od->nbs->copp,
                                       meter_groups);
                if (!meter) {
                    build_non_meter = true;
                    continue;
                }
                bitmap_set0(dp_non_meter, index);
                ovn_lflow_add(lflows, od, S_SWITCH_IN_LB, priority,
                              ds_cstr(match), ds_cstr(action),
                              lb_dps->lflow_ref, WITH_CTRL_METER(meter),
                              WITH_HINT(&lb->nlb->header_));
            }
        }
        if (!reject || build_non_meter) {
            ovn_lflow_add_with_dp_group(lflows,
                                        dp_non_meter
                                            ? dp_non_meter
                                            : lb_dps->nb_ls_map.map,
                                        ods_size(ls_datapaths), S_SWITCH_IN_LB,
                                        priority, ds_cstr(match),
                                        ds_cstr(action), lb_dps->lflow_ref,
                                        WITH_HINT(&lb->nlb->header_));
        }
        bitmap_free(dp_non_meter);
    }
}

static void
build_stateful(struct ovn_datapath *od, struct lflow_table *lflows,
               struct lflow_ref *lflow_ref)
{
    struct ds actions = DS_EMPTY_INITIALIZER;

    /* Ingress LB, Ingress and Egress stateful Table (Priority 0): Packets are
     * allowed by default. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_LB, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_STATEFUL, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 0, "1", "next;",
                  lflow_ref);

    /* If REGBIT_CONNTRACK_COMMIT is set as 1 and
     * REGBIT_CONNTRACK_SET_LABEL is set to 1, then the packets should be
     * committed to conntrack.
     * We always set ct_mark.blocked to 0 here as
     * any packet that makes it this far is part of a connection we
     * want to allow to continue. */
    ds_put_cstr(&actions,
                 "ct_commit { "
                    "ct_mark.blocked = 0; "
                    "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                    "ct_mark.obs_stage = " REGBIT_ACL_OBS_STAGE "; "
                    "ct_mark.obs_collector_id = " REG_OBS_COLLECTOR_ID_EST "; "
                    "ct_label.obs_point_id = " REG_OBS_POINT_ID_EST "; "
                    "ct_label.acl_id = " REG_ACL_ID "; "
                    "ct_label.nf = 0; "
                    "ct_label.nf_id = 0; "
                  "}; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_STATEFUL, 100,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 1",
                  ds_cstr(&actions),
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 100,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 1",
                  ds_cstr(&actions),
                  lflow_ref);

    /* If REGBIT_CONNTRACK_COMMIT is set as 1, then the packets should be
     * committed to conntrack. We always set ct_mark.blocked to 0 here as
     * any packet that makes it this far is part of a connection we
     * want to allow to continue. */
    ds_clear(&actions);
    ds_put_cstr(&actions,
                "ct_commit { "
                   "ct_mark.blocked = 0; "
                   "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                   "ct_label.acl_id = " REG_ACL_ID "; "
                   "ct_label.nf = 0; "
                   "ct_label.nf_id = 0; "
                "}; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_STATEFUL, 100,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 0",
                  ds_cstr(&actions),
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 100,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 0",
                  ds_cstr(&actions),
                  lflow_ref);

    /* If REGBIT_CONNTRACK_COMMIT is 1 and REGBIT_NF_ENABLED is 1 add
     * nf_group id to ct label.
     */
    ds_clear(&actions);
    ds_put_cstr(&actions,
                 "ct_commit { "
                    "ct_mark.blocked = 0; "
                    "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                    "ct_label.acl_id = " REG_ACL_ID "; "
                    "ct_label.nf = 1; "
                    "ct_label.nf_id = " REG_NF_ID "; }; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_STATEFUL, 110,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 0 && "
                  REGBIT_NF_ENABLED" == 1",
                  ds_cstr(&actions),
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 110,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 0 && "
                  REGBIT_NF_ENABLED" == 1",
                  ds_cstr(&actions),
                  lflow_ref);

    /* If REGBIT_CONNTRACK_COMMIT is 1, REGBIT_ACL_LABEL is 1 and
     * REGBIT_NF_ENABLED is 1, add nf_group id to ct label and also populate
     * ct_label.label.
     */
    ds_clear(&actions);
    ds_put_cstr(&actions,
                 "ct_commit { "
                    "ct_mark.blocked = 0; "
                    "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                    "ct_mark.obs_stage = " REGBIT_ACL_OBS_STAGE "; "
                    "ct_mark.obs_collector_id = " REG_OBS_COLLECTOR_ID_EST "; "
                    "ct_label.obs_point_id = " REG_OBS_POINT_ID_EST "; "
                    "ct_label.acl_id = " REG_ACL_ID "; "
                    "ct_label.nf = 1; "
                    "ct_label.nf_id = " REG_NF_ID "; }; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_STATEFUL, 110,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 1 && "
                  REGBIT_NF_ENABLED" == 1",
                  ds_cstr(&actions),
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_STATEFUL, 110,
                  REGBIT_CONNTRACK_COMMIT" == 1 && "
                  REGBIT_ACL_LABEL" == 1 && "
                  REGBIT_NF_ENABLED" == 1",
                  ds_cstr(&actions),
                  lflow_ref);

    ds_destroy(&actions);
}

static void
build_lb_hairpin(const struct ls_stateful_record *ls_stateful_rec,
                 const struct ovn_datapath *od,
                 struct lflow_table *lflows,
                 struct lflow_ref *lflow_ref)
{
    /* Ingress Pre-Hairpin/Nat-Hairpin/Hairpin tabled (Priority 0).
     * Packets that don't need hairpinning should continue processing.
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_HAIRPIN, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NAT_HAIRPIN, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_HAIRPIN, 0, "1", "next;",
                  lflow_ref);

    if (ls_stateful_rec->has_lb_vip) {
        /* Check if the packet needs to be hairpinned. */

        /* In order to check if the fragmented packets needs to be
         * hairpinned we need to save the ct tuple original IPv4/v6
         * destination and L4 destination port in the registers after
         * the conntrack recirculation.
         *
         * Note: We are assuming that sending the packets to conntrack
         * will reassemble the packet and L4 fields will be available.
         * It is a risky assumption as ovs-vswitchd doesn't guarantee it
         * and userspace datapath doesn't reassemble the fragmented packets
         * after conntrack.  It is the kernel datapath conntrack behavior.
         * We need to find a better way to handle the fragmented packets.
         * */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_LB, 110,
                      "ct.trk && ct.est && !ct.rpl && "REGBIT_IP_FRAG
                      " == 1 && ip4",
                      REG_LB_IPV4 " = ct_nw_dst(); "
                      REG_LB_PORT " = ct_tp_dst(); next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_LB, 110,
                      "ct.trk && ct.est && !ct.rpl && "REGBIT_IP_FRAG
                      " == 1 && ip6",
                      REG_LB_IPV6 " = ct_ip6_dst(); "
                      REG_LB_PORT " = ct_tp_dst(); next;",
                      lflow_ref);

        /* Set REGBIT_HAIRPIN in the original direction and
         * REGBIT_HAIRPIN_REPLY in the reply direction.
         */
        ovn_lflow_add(
            lflows, od, S_SWITCH_IN_PRE_HAIRPIN, 100, "ip && ct.trk",
            REGBIT_HAIRPIN " = chk_lb_hairpin(); "
            REGBIT_HAIRPIN_REPLY " = chk_lb_hairpin_reply(); "
            "next;", lflow_ref, WITH_HINT(&od->nbs->header_));

        /* If packet needs to be hairpinned, snat the src ip with the VIP
         * for new sessions. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_NAT_HAIRPIN, 100,
                      "ip && ct.new && ct.trk"
                      " && "REGBIT_HAIRPIN " == 1", "ct_snat_to_vip; next;",
                      lflow_ref, WITH_HINT(&od->nbs->header_));

        /* If packet needs to be hairpinned, for established sessions there
         * should already be an SNAT conntrack entry.
         */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_NAT_HAIRPIN, 100,
                      "ip && ct.est && ct.trk && "REGBIT_HAIRPIN " == 1",
                      "ct_snat;", lflow_ref, WITH_HINT(&od->nbs->header_));

        /* For the reply of hairpinned traffic, snat the src ip to the VIP. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_NAT_HAIRPIN, 90,
                      "ip && "REGBIT_HAIRPIN_REPLY " == 1", "ct_snat;",
                      lflow_ref, WITH_HINT(&od->nbs->header_));

        /* Ingress Hairpin table.
        * - Priority 1: Packets that were SNAT-ed for hairpinning should be
        *   looped back (i.e., swap ETH addresses and send back on inport).
        */
        ovn_lflow_add(
            lflows, od, S_SWITCH_IN_HAIRPIN, 1,
            "("REGBIT_HAIRPIN " == 1 || " REGBIT_HAIRPIN_REPLY " == 1)",
            "eth.dst <-> eth.src; outport = inport; flags.loopback = 1; "
            "output;", lflow_ref);
    }
}

static void
build_vtep_hairpin(struct ovn_datapath *od, struct lflow_table *lflows,
                   struct lflow_ref *lflow_ref)
{
    if (!od->has_vtep_lports) {
        /* There is no need in these flows if datapath has no vtep lports. */
        return;
    }

    /* Ingress Pre-ARP flows for VTEP hairpining traffic. Priority 1000:
     * Packets received from VTEP ports must go directly to L2LKP table.
     */
    char *action = xasprintf("next(pipeline=ingress, table=%d);",
                             ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    ovn_lflow_add(lflows, od, S_SWITCH_IN_HAIRPIN, 1000,
                  REGBIT_FROM_RAMP" == 1", action, lflow_ref);
    free(action);

    /* Ingress pre-arp flow for traffic from VTEP (ramp) switch.
    * Priority 2000: Packets, that were received from VTEP (ramp) switch and
    * router ports of current datapath are l3dgw ports and they reside on
    * current chassis, should be passed to next table for ARP/ND hairpin
    * processing. */
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ovn_port *rp;
    VECTOR_FOR_EACH (&od->router_ports, rp) {
        struct ovn_port *op = rp->peer;
        if (lrp_is_l3dgw(op)) {
            ds_clear(&match);
            ds_put_format(&match,
                          REGBIT_FROM_RAMP" == 1 && is_chassis_resident(%s)",
                          op->cr_port->json_key);
            ovn_lflow_add(lflows, od, S_SWITCH_IN_HAIRPIN, 2000,
                          ds_cstr(&match), "next;", lflow_ref);
        }
    }

    /* ARP/Neighbor Solicitation requests must skip ls_in_arp_rsp table for
     * packets arrived from HW VTEP (ramp) switch.
     * Neighbor resolution for router ports is done in logical router ingress
     * pipeline.  ARP resolution for vif lports is done directly by vif ports.
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_RSP, 65535,
                  REGBIT_FROM_RAMP" == 1 && (arp || nd_ns)",
                  "flags.loopback = 1; next;", lflow_ref);

    ds_destroy(&match);
}

/* Build logical flows for the forwarding groups */
static void
build_fwd_group_lflows(struct ovn_datapath *od, struct lflow_table *lflows,
                       struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    if (!od->nbs->n_forwarding_groups) {
        return;
    }
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;
    struct ds group_ports = DS_EMPTY_INITIALIZER;

    for (size_t i = 0; i < od->nbs->n_forwarding_groups; ++i) {
        const struct nbrec_forwarding_group *fwd_group = NULL;
        fwd_group = od->nbs->forwarding_groups[i];
        if (!fwd_group->n_child_port) {
            continue;
        }

        ds_clear(&match);
        ds_clear(&actions);

        /* ARP responder for the forwarding group's virtual IP */
        ds_put_format(&match, "arp.tpa == %s && arp.op == 1",
                      fwd_group->vip);
        ds_put_format(&actions,
            "eth.dst = eth.src; "
            "eth.src = %s; "
            "arp.op = 2; /* ARP reply */ "
            "arp.tha = arp.sha; "
            "arp.sha = %s; "
            "arp.tpa = arp.spa; "
            "arp.spa = %s; "
            "outport = inport; "
            "flags.loopback = 1; "
            "output;",
            fwd_group->vmac, fwd_group->vmac, fwd_group->vip);

        ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_RSP, 50, ds_cstr(&match),
                      ds_cstr(&actions), lflow_ref,
                      WITH_HINT(&fwd_group->header_));

        /* L2 lookup for the forwarding group's virtual MAC */
        ds_clear(&match);
        ds_put_format(&match, "eth.dst == %s", fwd_group->vmac);

        /* Create a comma separated string of child ports */
        ds_clear(&group_ports);
        if (fwd_group->liveness) {
            ds_put_cstr(&group_ports, "liveness=\"true\",");
        }
        ds_put_cstr(&group_ports, "childports=");
        for (size_t j = 0; j < (fwd_group->n_child_port - 1); ++j) {
            ds_put_format(&group_ports, "\"%s\",",
                          fwd_group->child_port[j]);
        }
        ds_put_format(&group_ports, "\"%s\"",
                      fwd_group->child_port[fwd_group->n_child_port - 1]);

        ds_clear(&actions);
        ds_put_format(&actions, "fwd_group(%s);", ds_cstr(&group_ports));
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 50, ds_cstr(&match),
                      ds_cstr(&actions), lflow_ref,
                      WITH_HINT(&fwd_group->header_));
    }

    ds_destroy(&match);
    ds_destroy(&actions);
    ds_destroy(&group_ports);
}

static void
build_lrouter_groups__(struct hmap *lr_ports, struct ovn_datapath *od)
{
    ovs_assert((od && od->nbr && od->lr_group));

    /* For logical router with distributed gateway ports. If it
     * has HA_Chassis_Group associated to it in SB DB, then store the
     * ha chassis group name. */
    struct ovn_port *dgp;
    VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
        struct ovn_port *crp = dgp->cr_port;
        if (crp->sb->ha_chassis_group &&
            crp->sb->ha_chassis_group->n_ha_chassis > 1) {
            sset_add(&od->lr_group->ha_chassis_groups,
                     crp->sb->ha_chassis_group->name);
        }
    }

    for (size_t i = 0; i < od->nbr->n_ports; i++) {
        struct ovn_port *router_port =
            ovn_port_find(lr_ports, od->nbr->ports[i]->name);

        if (!router_port || !router_port->peer) {
            continue;
        }

        /* Get the peer logical switch/logical router datapath. */
        struct ovn_datapath *peer_dp = router_port->peer->od;
        if (peer_dp->nbr) {
            if (!peer_dp->lr_group) {
                peer_dp->lr_group = od->lr_group;
                od->lr_group->router_dps[od->lr_group->n_router_dps++]
                    = peer_dp;
                build_lrouter_groups__(lr_ports, peer_dp);
            }
        } else {
            struct ovn_port *op;
            VECTOR_FOR_EACH (&peer_dp->router_ports, op) {
                if (!op->peer) {
                    /* If there is no peer port connecting to the
                    * router port, ignore it. */
                    continue;
                }

                struct ovn_datapath *router_dp;
                router_dp = op->peer->od;
                if (router_dp == od) {
                    continue;
                }

                if (router_dp->lr_group == od->lr_group) {
                    /* 'router_dp' and 'od' already belong to the same
                    * lrouter group. Nothing to be done. */
                    continue;
                }

                router_dp->lr_group = od->lr_group;
                od->lr_group->router_dps[od->lr_group->n_router_dps++]
                    = router_dp;
                build_lrouter_groups__(lr_ports, router_dp);
            }
        }
    }
}

/* Adds each logical router into a logical router group. All the
 * logical routers which belong to a group are connected to
 * each other either directly or indirectly (via transit logical switches
 * in between).
 *
 * Suppose if 'lr_datapaths' has lr0, lr1, lr2, lr3, lr4, lr5
 * and the topology is like
 *  sw0 <-> lr0 <-> sw1 <-> lr1 <->sw2 <-> lr2
 *  sw3 <-> lr3 <-> lr4 <-> sw5
 *  sw6 <-> lr5 <-> sw7
 * Then 3 groups are created.
 * Group 1 -> lr0, lr1 and lr2
 *            lr0, lr1 and lr2's ovn_datapath->lr_group will point to this
 *            group. This means sw0's logical ports can send packets to sw2's
 *            logical ports if proper static route's are added.
 * Group 2 -> lr3 and lr4
 *            lr3 and lr4's ovn_datapath->lr_group will point to this group.
 * Group 3 -> lr5
 *
 * Each logical router can belong to only one group.
 */
static void
build_lrouter_groups(struct hmap *lr_ports, struct ovn_datapaths *lr_datapaths)
{
    struct ovn_datapath *od;
    size_t n_router_dps = hmap_count(&lr_datapaths->datapaths);

    HMAP_FOR_EACH (od, key_node, &lr_datapaths->datapaths) {
        if (!od->lr_group) {
            od->lr_group = xzalloc(sizeof *od->lr_group);
            /* Each logical router group can have max
             * 'n_router_dps'. So allocate enough memory. */
            od->lr_group->router_dps =
                xcalloc(n_router_dps, sizeof *od->lr_group->router_dps);
            od->lr_group->router_dps[0] = od;
            od->lr_group->n_router_dps = 1;
            sset_init(&od->lr_group->ha_chassis_groups);
            hmapx_init(&od->lr_group->tmp_ha_ref_chassis);
            build_lrouter_groups__(lr_ports, od);
        }
    }
}

/*
 * Ingress table 30: Flows that flood self originated ARP/RARP/ND packets in
 * the switching domain.
 */
static void
build_lswitch_rport_arp_req_self_orig_flow(struct ovn_port *op,
                                        uint32_t priority,
                                        const struct ovn_datapath *od,
                                        const struct lr_nat_record *lrnat_rec,
                                        struct lflow_table *lflows,
                                        struct lflow_ref *lflow_ref)
{
    struct ds eth_src = DS_EMPTY_INITIALIZER;
    struct ds match = DS_EMPTY_INITIALIZER;

    /* Self originated ARP requests/RARP/ND need to be flooded to the L2 domain
     * (except on router ports).  Determine that packets are self originated
     * by also matching on source MAC. Matching on ingress port is not
     * reliable in case this is a VLAN-backed network.
     * Priority: 75.
     */
    const char *eth_addr;

    ds_put_format(&eth_src, "{%s, ", op->lrp_networks.ea_s);
    SSET_FOR_EACH (eth_addr, &lrnat_rec->external_macs) {
        ds_put_format(&eth_src, "%s, ", eth_addr);
    }
    ds_chomp(&eth_src, ' ');
    ds_chomp(&eth_src, ',');
    ds_put_cstr(&eth_src, "}");

    ds_put_format(&match,
                  "eth.src == %s && eth.dst == ff:ff:ff:ff:ff:ff && "
                  "(arp.op == 1 || rarp.op == 3 || nd_ns)",
                  ds_cstr(&eth_src));
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority, ds_cstr(&match),
                  "outport = \""MC_FLOOD_L2"\"; output;", lflow_ref);

    ds_destroy(&eth_src);
    ds_destroy(&match);
}

static void
arp_nd_ns_match(const char *ips, int addr_family, struct ds *match)
{
    /* Packets received from VXLAN tunnels have already been through the
     * router pipeline so we should skip them. Normally this is done by the
     * multicast_group implementation (VXLAN packets skip table 32 which
     * delivers to patch ports) but we're bypassing multicast_groups.
     */
    ds_put_cstr(match, FLAGBIT_NOT_VXLAN " && ");

    if (addr_family == AF_INET) {
        ds_put_format(match,
                      "eth.dst == ff:ff:ff:ff:ff:ff && "
                      "arp.op == 1 && arp.tpa == %s", ips);
    } else {
        ds_put_format(match,
                      "eth.mcast && nd_ns && nd.target == %s", ips);
    }
}

/* Returns 'true' if the IPv4 'addr' is on the same subnet with one of the
 * IPs configured on the router port.
 */
bool
lrouter_port_ipv4_reachable(const struct ovn_port *op, ovs_be32 addr)
{
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        struct ipv4_netaddr *op_addr = &op->lrp_networks.ipv4_addrs[i];

        if ((addr & op_addr->mask) == op_addr->network) {
            return true;
        }
    }
    return false;
}

/* Returns 'true' if the IPv6 'addr' is on the same subnet with one of the
 * IPs configured on the router port.
 */
bool
lrouter_port_ipv6_reachable(const struct ovn_port *op,
                            const struct in6_addr *addr)
{
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        struct ipv6_netaddr *op_addr = &op->lrp_networks.ipv6_addrs[i];

        struct in6_addr nat_addr6_masked =
            ipv6_addr_bitand(addr, &op_addr->mask);

        if (ipv6_addr_equals(&nat_addr6_masked, &op_addr->network)) {
            return true;
        }
    }
    return false;
}

/*
 * Ingress table 30: Flows that forward ARP/ND requests only to the routers
 * that own the addresses. Other ARP/ND packets are still flooded in the
 * switching domain as regular broadcast.
 */
static void
build_lswitch_rport_arp_req_flow(
    const char *ips, int addr_family, struct ovn_port *patch_op,
    const struct ovn_datapath *od, uint32_t priority,
    struct lflow_table *lflows, const struct ovsdb_idl_row *stage_hint,
    struct lflow_ref *lflow_ref)
{
    struct ds match   = DS_EMPTY_INITIALIZER;
    struct ds m       = DS_EMPTY_INITIALIZER;
    struct ds m_garp  = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    arp_nd_ns_match(ips, addr_family, &m);
    ds_clone(&match, &m);

    bool has_cr_port = patch_op->cr_port;

    /* If the patch_op has a chassis resident port, it means
     *    - its peer is a distributed gateway port (DGP) and
     *    - routing is centralized for the DGP's networks on
     *      the configured gateway chassis.
     *
     * If that's the case, make sure that the packets destined to
     * the DGP's MAC are sent to the chassis where the DGP resides.
     * */

    if (has_cr_port) {
        ds_put_format(&match, " && is_chassis_resident(%s)",
                      patch_op->cr_port->json_key);
    }

    if (addr_family == AF_INET) {
        ds_clone(&m_garp, &m);
        ds_put_format(&m_garp, " && arp.spa == %s", ips);
    }

    /* Send a the packet to the router pipeline.  If the switch has non-router
     * ports then flood it there as well.
     */
    if (vector_len(&od->router_ports) != od->nbs->n_ports) {
        ds_put_format(&actions, "clone {outport = %s; output; }; "
                                "outport = \""MC_UNKNOWN"\"; output;",
                      patch_op->json_key);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority,
                      ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                      WITH_HINT(stage_hint));
        if (addr_family == AF_INET) {
            ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority + 10,
                          ds_cstr(&m_garp),
                          "outport = \""MC_FLOOD_L2"\"; output;",
                          lflow_ref, WITH_HINT(stage_hint));
        }
    } else {
        ds_put_format(&actions, "outport = %s; output;", patch_op->json_key);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority,
                      ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                      WITH_HINT(stage_hint));
    }

    if (has_cr_port) {
        ds_clear(&match);
        ds_put_format(&match, "%s && !is_chassis_resident(%s)", ds_cstr(&m),
                      patch_op->cr_port->json_key);
        ds_clear(&actions);
        if (vector_len(&od->router_ports) != od->nbs->n_ports) {
            ds_put_format(&actions, "clone {outport = %s; output; }; "
                                    "outport = \""MC_UNKNOWN"\"; output;",
                          patch_op->cr_port->json_key);
            ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority,
                          ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                          WITH_HINT(stage_hint));
        } else {
            ds_put_format(&actions, "outport = %s; output;",
                          patch_op->cr_port->json_key);
            ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, priority,
                          ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                          WITH_HINT(stage_hint));
        }
    }

    ds_destroy(&m);
    ds_destroy(&match);
    ds_destroy(&m_garp);
    ds_destroy(&actions);
}

/*
 * Ingress table 30: Flows that forward ARP/ND requests only to the routers
 * that own the addresses.
 * Priorities:
 * - 80: self originated GARPs that need to follow regular processing.
 * - 75: ARP requests to router owned IPs (interface IP/LB/NAT).
 */
static void
build_lswitch_rport_arp_req_flows(struct ovn_port *op,
                                  struct ovn_datapath *sw_od,
                                  struct ovn_port *sw_op,
                                  struct lflow_table *lflows,
                                  const struct ovsdb_idl_row *stage_hint)
{
    if (!op || !op->nbrp) {
        return;
    }

    if (!lrport_is_enabled(op->nbrp)) {
        return;
    }

    /* Forward ARP requests for owned IP addresses (L3, VIP, NAT) only to this
     * router port.
     * Priority: 80.
     */
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        build_lswitch_rport_arp_req_flow(
            op->lrp_networks.ipv4_addrs[i].addr_s, AF_INET, sw_op, sw_od, 80,
            lflows, stage_hint, sw_op->lflow_ref);
    }
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        build_lswitch_rport_arp_req_flow(
            op->lrp_networks.ipv6_addrs[i].addr_s, AF_INET6, sw_op, sw_od, 80,
            lflows, stage_hint, sw_op->lflow_ref);
    }
}

/*
 * Ingress table 30: Flows that forward ARP/ND requests only to the routers
 * that own the addresses.
 * Priorities:
 * - 80: self originated GARPs that need to follow regular processing.
 * - 75: ARP requests to router owned IPs (interface IP/LB/NAT).
 */
static void
build_lswitch_rport_arp_req_flows_for_lbnats(
    struct ovn_port *op, const struct lr_stateful_record *lr_stateful_rec,
    const struct ovn_datapath *sw_od, struct ovn_port *sw_op,
    struct lflow_table *lflows, const struct ovsdb_idl_row *stage_hint,
    struct lflow_ref *lflow_ref)
{
    if (!op || !op->nbrp) {
        return;
    }

    if (!lrport_is_enabled(op->nbrp)) {
        return;
    }

    ovs_assert(uuid_equals(&op->od->nbr->header_.uuid,
                           &lr_stateful_rec->nbr_uuid));

    /* Forward ARP requests for owned IP addresses (L3, VIP, NAT) only to this
     * router port.
     * Priority: 80.
     */
    if (op->od->nbr->n_load_balancer || op->od->nbr->n_load_balancer_group) {
        const char *ip_addr;
        SSET_FOR_EACH (ip_addr, &lr_stateful_rec->lb_ips->ips_v4_reachable) {
            ovs_be32 ipv4_addr;

            /* Check if the ovn port has a network configured on which we could
             * expect ARP requests for the LB VIP.
             */
            if (ip_parse(ip_addr, &ipv4_addr) &&
                lrouter_port_ipv4_reachable(op, ipv4_addr)) {
                build_lswitch_rport_arp_req_flow(
                    ip_addr, AF_INET, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        }
        SSET_FOR_EACH (ip_addr, &lr_stateful_rec->lb_ips->ips_v6_reachable) {
            struct in6_addr ipv6_addr;

            /* Check if the ovn port has a network configured on which we could
             * expect NS requests for the LB VIP.
             */
            if (ipv6_parse(ip_addr, &ipv6_addr) &&
                lrouter_port_ipv6_reachable(op, &ipv6_addr)) {
                build_lswitch_rport_arp_req_flow(
                    ip_addr, AF_INET6, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        }
    }

    /* Self originated ARP requests/RARP/ND need to be flooded as usual.
     *
     * However, if the switch doesn't have any non-router ports we shouldn't
     * even try to flood.
     *
     * Priority: 75.
     */
    if (vector_len(&sw_od->router_ports) != sw_od->nbs->n_ports) {
        build_lswitch_rport_arp_req_self_orig_flow(op, 75, sw_od,
                                                   lr_stateful_rec->lrnat_rec,
                                                   lflows, lflow_ref);
    }

    for (size_t i = 0; i < lr_stateful_rec->lrnat_rec->n_nat_entries; i++) {
        struct ovn_nat *nat_entry =
            &lr_stateful_rec->lrnat_rec->nat_entries[i];
        const struct nbrec_nat *nat = nat_entry->nb;

        if (!nat_entry->is_valid) {
            continue;
        }

        if (nat_entry->type == SNAT) {
            continue;
        }

        if (nat->gateway_port && nat->gateway_port != op->nbrp) {
            continue;
        }

        /* Check if the ovn port has a network configured on which we could
         * expect ARP requests/NS for the DNAT external_ip.
         */
        if (nat_entry_is_v6(nat_entry)) {
            if (!sset_contains(&lr_stateful_rec->lb_ips->ips_v6_reachable,
                               nat->external_ip)) {
                build_lswitch_rport_arp_req_flow(
                    nat->external_ip, AF_INET6, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        } else {
            if (!sset_contains(&lr_stateful_rec->lb_ips->ips_v4_reachable,
                               nat->external_ip)) {
                build_lswitch_rport_arp_req_flow(
                    nat->external_ip, AF_INET, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        }
    }

    struct shash_node *snat_snode;
    SHASH_FOR_EACH (snat_snode, &lr_stateful_rec->lrnat_rec->snat_ips) {
        struct ovn_snat_ip *snat_ip = snat_snode->data;

        if (ovs_list_is_empty(&snat_ip->snat_entries)) {
            continue;
        }

        struct ovn_nat *nat_entry =
            CONTAINER_OF(ovs_list_front(&snat_ip->snat_entries),
                         struct ovn_nat, ext_addr_list_node);
        if (nat_entry->is_router_ip) {
            /* If its a router ip, then there is no need to add the ARP
             * request forwarder flows as it will be added by
             * build_lswitch_rport_arp_req_flows(). */
            continue;
        }

        const struct nbrec_nat *nat = nat_entry->nb;

        if (nat->gateway_port && nat->gateway_port != op->nbrp) {
            continue;
        }

        /* Check if the ovn port has a network configured on which we could
         * expect ARP requests/NS for the SNAT external_ip.
         */
        if (nat_entry_is_v6(nat_entry)) {
            if (!sset_contains(&lr_stateful_rec->lb_ips->ips_v6_reachable,
                               nat->external_ip)) {
                build_lswitch_rport_arp_req_flow(
                    nat->external_ip, AF_INET6, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        } else {
            if (!sset_contains(&lr_stateful_rec->lb_ips->ips_v4_reachable,
                               nat->external_ip)) {
                build_lswitch_rport_arp_req_flow(
                    nat->external_ip, AF_INET, sw_op, sw_od, 80, lflows,
                    stage_hint, lflow_ref);
            }
        }
    }
}

static void
build_dhcpv4_options_flows(struct ovn_port *op,
                           struct lport_addresses *lsp_addrs,
                           struct ovn_port *inport, bool is_external,
                           const struct shash *meter_groups,
                           struct lflow_table *lflows,
                           struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;

    for (size_t j = 0; j < lsp_addrs->n_ipv4_addrs; j++) {
        struct ds options_action = DS_EMPTY_INITIALIZER;
        struct ds response_action = DS_EMPTY_INITIALIZER;
        struct ds ipv4_addr_match = DS_EMPTY_INITIALIZER;
        if (build_dhcpv4_action(
                op, lsp_addrs->ipv4_addrs[j].addr,
                &options_action, &response_action, &ipv4_addr_match)) {
            ds_clear(&match);

            /* Allow ip4.src = OFFER_IP and
             * ip4.dst = {SERVER_IP, 255.255.255.255} for the below
             * cases
             *  -  When the client wants to renew the IP by sending
             *     the DHCPREQUEST to the server ip.
             *  -  When the client wants to renew the IP by
             *     broadcasting the DHCPREQUEST.
             */
            ds_put_format(
                &match, "inport == %s && eth.src == %s && "
                "%s && udp.src == 68 && udp.dst == 67",
                inport->json_key, lsp_addrs->ea_s, ds_cstr(&ipv4_addr_match));

            if (is_external) {
                ds_put_format(&match, " && is_chassis_resident(%s)",
                              op->json_key);
            }

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_DHCP_OPTIONS, 100,
                          ds_cstr(&match), ds_cstr(&options_action), lflow_ref,
                          WITH_IO_PORT(inport->key),
                          WITH_CTRL_METER(copp_meter_get(COPP_DHCPV4_OPTS,
                                                         op->od->nbs->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbsp->dhcpv4_options->header_));
            ds_clear(&match);

            /* If REGBIT_DHCP_OPTS_RESULT is set, it means the
             * put_dhcp_opts action is successful. */
            ds_put_format(
                &match, "inport == %s && eth.src == %s && "
                "ip4 && udp.src == 68 && udp.dst == 67"
                " && "REGBIT_DHCP_OPTS_RESULT,
                inport->json_key, lsp_addrs->ea_s);

            if (is_external) {
                ds_put_format(&match, " && is_chassis_resident(%s)",
                              op->json_key);
            }

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_DHCP_RESPONSE, 100,
                          ds_cstr(&match), ds_cstr(&response_action),
                          lflow_ref, WITH_IO_PORT(inport->key),
                          WITH_HINT(&op->nbsp->dhcpv4_options->header_));
            ds_destroy(&options_action);
            ds_destroy(&response_action);
            ds_destroy(&ipv4_addr_match);

            /* Add 34000 priority flow to allow DHCP reply from ovn-controller
             * to the ogical port of the datapath if the CMS has configured
             * DHCPv4 options.
             * */
            if (!is_external) {
                const char *server_id = smap_get(
                    &op->nbsp->dhcpv4_options->options, "server_id");
                const char *server_mac = smap_get(
                    &op->nbsp->dhcpv4_options->options, "server_mac");
                const char *lease_time = smap_get(
                    &op->nbsp->dhcpv4_options->options, "lease_time");
                ovs_assert(server_id && server_mac && lease_time);
                const char *dhcp_actions =
                    REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
                ds_clear(&match);
                ds_put_format(&match, "outport == %s && eth.src == %s "
                              "&& ip4.src == %s && udp && udp.src == 67 "
                              "&& udp.dst == 68",op->json_key,
                              server_mac, server_id);
                ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_ACL_EVAL, 34000,
                              ds_cstr(&match),dhcp_actions, lflow_ref,
                              WITH_IO_PORT(op->key),
                              WITH_HINT(&op->nbsp->dhcpv4_options->header_));
            }
            break;
        }
    }
    ds_destroy(&match);
}

static void
build_dhcpv6_options_flows(struct ovn_port *op,
                           struct lport_addresses *lsp_addrs,
                           struct ovn_port *inport, bool is_external,
                           const struct shash *meter_groups,
                           struct lflow_table *lflows,
                           struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;

    for (size_t j = 0; j < lsp_addrs->n_ipv6_addrs; j++) {
        struct ds options_action = DS_EMPTY_INITIALIZER;
        struct ds response_action = DS_EMPTY_INITIALIZER;
        if (build_dhcpv6_action(
                op, &lsp_addrs->ipv6_addrs[j].addr,
                &options_action, &response_action)) {
            ds_clear(&match);
            ds_put_format(
                &match, "inport == %s && eth.src == %s"
                " && ip6.mcast && ip6.dst == ff02::1:2"
                " && udp.src == 546 && udp.dst == 547",
                inport->json_key, lsp_addrs->ea_s);

            if (is_external) {
                ds_put_format(&match, " && is_chassis_resident(%s)",
                              op->json_key);
            }

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_DHCP_OPTIONS, 100,
                          ds_cstr(&match), ds_cstr(&options_action), lflow_ref,
                          WITH_IO_PORT(inport->key),
                          WITH_CTRL_METER(copp_meter_get(COPP_DHCPV6_OPTS,
                                                         op->od->nbs->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbsp->dhcpv6_options->header_));

            /* If REGBIT_DHCP_OPTS_RESULT is set to 1, it means the
             * put_dhcpv6_opts action is successful */
            ds_put_cstr(&match, " && "REGBIT_DHCP_OPTS_RESULT);
            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_DHCP_RESPONSE, 100,
                          ds_cstr(&match), ds_cstr(&response_action),
                          lflow_ref, WITH_IO_PORT(inport->key),
                          WITH_HINT(&op->nbsp->dhcpv6_options->header_));
            ds_destroy(&options_action);
            ds_destroy(&response_action);

            /* Add 34000 priority flow to allow DHCP reply from ovn-controller
             * to the ogical port of the datapath if the CMS has configured
             * DHCPv6 options.
             * */
            if (!is_external) {
                const char *server_mac = smap_get(
                    &op->nbsp->dhcpv6_options->options, "server_id");
                struct eth_addr ea;
                ovs_assert(server_mac &&
                           eth_addr_from_string(server_mac, &ea));
                /* Get the link local IP of the DHCPv6 server from the
                * server MAC. */
                struct in6_addr lla;
                in6_generate_lla(ea, &lla);

                char server_ip[INET6_ADDRSTRLEN + 1];
                ipv6_string_mapped(server_ip, &lla);

                const char *dhcp6_actions =
                    REGBIT_ACL_VERDICT_ALLOW" = 1; next;";
                ds_clear(&match);
                ds_put_format(&match, "outport == %s && eth.src == %s "
                              "&& ip6.src == %s && udp && udp.src == 547 "
                              "&& udp.dst == 546", op->json_key,
                              server_mac, server_ip);
                ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_ACL_EVAL, 34000,
                              ds_cstr(&match),dhcp6_actions, lflow_ref,
                              WITH_IO_PORT(op->key),
                              WITH_HINT(&op->nbsp->dhcpv6_options->header_));
            }
            break;
        }
    }
    ds_destroy(&match);
}

static const char *
ls_dhcp_relay_port(const struct ovn_datapath *od)
{
    return smap_get(&od->nbs->other_config, "dhcp_relay_port");
}

static const struct ipv4_netaddr *lrp_get_dhcpv4_primary_ip(
    const struct ovn_port *op);

static void
build_lswitch_dhcp_relay_flows(struct ovn_port *op,
                               const struct hmap *ls_ports,
                               struct lflow_table *lflows,
                               struct ds *match,
                               struct ds *actions)
{
    if (op->nbrp || !op->nbsp) {
        return;
    }

    /* consider only ports attached to VMs */
    if (strcmp(op->nbsp->type, "")) {
        return;
    }

    if (!op->od || vector_is_empty(&op->od->router_ports) || !op->od->nbs) {
        return;
    }

    /* configure dhcp relay flows only when peer router  has
     * relay config enabled */
    const char *dhcp_relay_port = ls_dhcp_relay_port(op->od);
    if (!dhcp_relay_port) {
        return;
    }

    struct ovn_port *sp = ovn_port_find(ls_ports, dhcp_relay_port);

    if (!sp || !sp->nbsp || !sp->peer) {
        return;
    }

    struct ovn_port *rp = sp->peer;
    if (!rp || !rp->nbrp || !rp->nbrp->dhcp_relay || rp->peer != sp ||
        !rp->lrp_networks.n_ipv4_addrs) {
        return;
    }

    /* Resolve the LRP's DHCPv4 primary IP (giaddr). */
    const struct ipv4_netaddr *lrp_ipv4_addr = lrp_get_dhcpv4_primary_ip(rp);
    if (!lrp_ipv4_addr) {
        return;
    }

    char *server_ip_str = NULL;
    uint16_t port;
    int addr_family;
    struct in6_addr server_ip;
    struct nbrec_dhcp_relay *dhcp_relay = rp->nbrp->dhcp_relay;

    if (!ip_address_and_port_from_lb_key(dhcp_relay->servers, &server_ip_str,
                                         &server_ip, &port, &addr_family)) {
        return;
    }

    if (server_ip_str == NULL) {
        return;
    }

    ds_clear(match);
    ds_clear(actions);

    ds_put_format(
        match, "inport == %s && eth.src == %s && "
        "ip4.src == {0.0.0.0, %s/%u} && ip4.dst == 255.255.255.255 && "
        "udp.src == 68 && udp.dst == 67",
        op->json_key, op->lsp_addrs[0].ea_s,
        lrp_ipv4_addr->network_s, lrp_ipv4_addr->plen);
    ds_put_format(actions,
                  "eth.dst = %s; outport = %s; next; /* DHCP_RELAY_REQ */",
                  rp->lrp_networks.ea_s, sp->json_key);
    ovn_lflow_add(lflows, op->od,
                  S_SWITCH_IN_L2_LKUP, 100,
                  ds_cstr(match),
                  ds_cstr(actions),
                  op->lflow_ref,
                  WITH_IO_PORT(op->key),
                  WITH_HINT(&op->nbsp->header_));
    ds_clear(match);
    ds_clear(actions);
    free(server_ip_str);
}

static void
build_drop_arp_nd_flows_for_unbound_router_ports(struct ovn_port *op,
                                                 const struct ovn_port *port,
                                                 struct lflow_table *lflows,
                                                 struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;

    for (size_t i = 0; i < op->n_lsp_addrs; i++) {
        struct ovn_port *rp;
        VECTOR_FOR_EACH (&op->od->router_ports, rp) {
            for (size_t k = 0; k < rp->n_lsp_addrs; k++) {
                for (size_t l = 0; l < rp->lsp_addrs[k].n_ipv4_addrs; l++) {
                    ds_clear(&match);
                    ds_put_format(
                        &match, "inport == %s && eth.src == %s"
                        " && !is_chassis_resident(%s)"
                        " && arp.tpa == %s && arp.op == 1",
                        port->json_key,
                        op->lsp_addrs[i].ea_s, op->json_key,
                        rp->lsp_addrs[k].ipv4_addrs[l].addr_s);
                    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_EXTERNAL_PORT,
                                  100, ds_cstr(&match), debug_drop_action(),
                                  lflow_ref, WITH_IO_PORT(port->key),
                                  WITH_HINT(&op->nbsp->header_),
                                  WITH_DESC("Drop ARP for unknown "
                                            "router ports"));
                }
                for (size_t l = 0; l < rp->lsp_addrs[k].n_ipv6_addrs; l++) {
                    ds_clear(&match);
                    ds_put_format(
                        &match, "inport == %s && eth.src == %s"
                        " && !is_chassis_resident(%s)"
                        " && nd_ns && ip6.dst == {%s, %s} && nd.target == %s",
                        port->json_key,
                        op->lsp_addrs[i].ea_s, op->json_key,
                        rp->lsp_addrs[k].ipv6_addrs[l].addr_s,
                        rp->lsp_addrs[k].ipv6_addrs[l].sn_addr_s,
                        rp->lsp_addrs[k].ipv6_addrs[l].addr_s);
                    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_EXTERNAL_PORT,
                                  100, ds_cstr(&match), debug_drop_action(),
                                  lflow_ref, WITH_IO_PORT(port->key),
                                  WITH_HINT(&op->nbsp->header_),
                                  WITH_DESC("Drop ND for unbound router "
                                            "ports"));
                }

                ds_clear(&match);
                ds_put_format(
                    &match, "inport == %s && eth.src == %s"
                    " && eth.dst == %s"
                    " && !is_chassis_resident(%s)",
                    port->json_key,
                    op->lsp_addrs[i].ea_s, rp->lsp_addrs[k].ea_s,
                    op->json_key);
                ovn_lflow_add(lflows, op->od, S_SWITCH_IN_EXTERNAL_PORT, 100,
                              ds_cstr(&match), debug_drop_action(), lflow_ref,
                              WITH_IO_PORT(port->key),
                              WITH_HINT(&op->nbsp->header_),
                              WITH_DESC("Packet does not come from a chassis "
                                        "resident"));
            }
        }
    }
    ds_destroy(&match);
}

static bool
is_vlan_transparent(const struct ovn_datapath *od)
{
    return smap_get_bool(&od->nbs->other_config, "vlan-passthru", false);
}

static void
build_lswitch_lflows_evpn_l2_unknown(struct ovn_datapath *od,
                                     struct lflow_table *lflows,
                                     struct lflow_ref *lflow_ref)
{
    if (od->has_unknown) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 50,
                      "outport == \"none\" && remote_outport == \"none\"",
                      "outport = \""MC_UNKNOWN "\"; output;", lflow_ref);
    } else {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 50,
                      "outport == \"none\" && remote_outport == \"none\"",
                      debug_drop_action(), lflow_ref,
                      WITH_DESC("No L2 destination"));
    }

    if (smap_get_bool(&od->nbs->other_config,
                  "dynamic-routing-fdb-prefer-local", false)) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 25,
                      "outport == \"none\"",
                      "outport = remote_outport; output;", lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 0, "1",
                      "output;", lflow_ref);
    } else {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 25,
                      "remote_outport == \"none\"", "output;", lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 0, "1",
                      "outport = remote_outport; output;", lflow_ref);
    }
}

static void
build_lswitch_lflows_l2_unknown(struct ovn_datapath *od,
                                struct lflow_table *lflows,
                                struct lflow_ref *lflow_ref)
{
    /* Ingress table 31: Destination lookup for unknown MACs. */
    if (od->has_unknown) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 50,
                      "outport == \"none\"",
                      "outport = \""MC_UNKNOWN "\"; output;",
                      lflow_ref);
    } else {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 50,
                      "outport == \"none\"", debug_drop_action(), lflow_ref,
                      WITH_DESC("No L2 destination"));
    }
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_UNKNOWN, 0, "1",
                  "output;", lflow_ref);
}

/* Build LB, ACL, QOS related flows for logical switch pipeline stages:
 * - Ingress: tables 5-12, 17-19, 23
 * - Egress: tables 2-8, 10-11
 */
static void
build_lswitch_lflows_pre_acl_and_acl(
    struct ovn_datapath *od,
    struct lflow_table *lflows,
    const struct shash *meter_groups,
    struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    build_pre_acls(od, lflows, lflow_ref);
    build_pre_lb(od, meter_groups, lflows, lflow_ref);
    build_pre_stateful(od, lflows, lflow_ref);
    build_qos(od, lflows, lflow_ref);
    build_stateful(od, lflows, lflow_ref);
    build_vtep_hairpin(od, lflows, lflow_ref);
}

/* Logical switch ingress table 0: Admission control framework (priority
 * 100). */
static void
build_lswitch_lflows_admission_control(struct ovn_datapath *od,
                                       struct lflow_table *lflows,
                                       struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);

    /* Default action for recirculated ICMP error 'packet too big'. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_CHECK_PORT_SEC, 105,
                  "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                  " (ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                  " flags.tunnel_rx == 1", debug_drop_action(), lflow_ref,
                  WITH_DESC("ICMP: packet too big"));

    /* Logical VLANs not supported. */
    if (!is_vlan_transparent(od)) {
        /* Block logical VLANs. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_CHECK_PORT_SEC, 100,
                      "vlan.present", debug_drop_action(), lflow_ref,
                      WITH_DESC("VLANs blocked due to vlan-passthru option"));
    }

    /* Broadcast/multicast source address is invalid. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_CHECK_PORT_SEC, 100, "eth.src[40]",
                  debug_drop_action(), lflow_ref,
                  WITH_DESC("Incoming Broadcast/multicast source"
                            "address is invalid"));

    ovn_lflow_add(lflows, od, S_SWITCH_IN_CHECK_PORT_SEC, 50, "1",
                  REGBIT_PORT_SEC_DROP" = check_in_port_sec(); next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_SWITCH_IN_APPLY_PORT_SEC, 50,
                  REGBIT_PORT_SEC_DROP" == 1", debug_drop_action(), lflow_ref,
                  WITH_DESC("Broadcast/multicast port security invalid"));

    ovn_lflow_add(lflows, od, S_SWITCH_IN_APPLY_PORT_SEC, 0, "1", "next;",
                  lflow_ref);
}

static void
build_arp_nd_service_monitor_lflow(const char *svc_monitor_mac,
                                   const char *svc_src_ip,
                                   struct ds *action,
                                   struct ds *match,
                                   bool is_ipv4)
{
    if (is_ipv4) {
        ds_put_format(match, "arp.tpa == %s && arp.op == 1",
                      svc_src_ip);
        ds_put_format(action,
            "eth.dst = eth.src; "
            "eth.src = %s; "
            "arp.op = 2; /* ARP reply */ "
            "arp.tha = arp.sha; "
            "arp.sha = %s; "
            "arp.tpa = arp.spa; "
            "arp.spa = %s; "
            "outport = inport; "
            "flags.loopback = 1; "
            "output;",
            svc_monitor_mac, svc_monitor_mac,
            svc_src_ip);
    } else {
        ds_put_format(match, "nd_ns && nd.target == %s",
                      svc_src_ip);
        ds_put_format(action,
            "nd_na { "
            "eth.dst = eth.src; "
            "eth.src = %s; "
            "ip6.src = %s; "
            "nd.target = %s; "
            "nd.tll = %s; "
            "outport = inport; "
            "flags.loopback = 1; "
            "output; "
            "};",
            svc_monitor_mac, svc_src_ip,
            svc_src_ip, svc_monitor_mac);
    }
}

/* Ingress table: Lookup FDB.  Set flags.localnet for packets arriving from
 * localnet ports so that downstream stages (e.g., ARP/ND responder) can
 * condition their behavior on whether the packet came from localnet. */
static void
build_lswitch_from_localnet_op(struct ovn_port *op,
                               struct lflow_table *lflows,
                               struct ds *match)
{
    ovs_assert(op->nbsp);
    if (!lsp_is_localnet(op->nbsp)) {
        return;
    }
    ds_clear(match);
    ds_put_format(match, "inport == %s", op->json_key);
    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_LOOKUP_FDB, 50,
                  ds_cstr(match), "flags.localnet = 1; next;",
                  op->lflow_ref, WITH_IO_PORT(op->key),
                  WITH_HINT(&op->nbsp->header_));
}

/* On switches with localnet ports, restrict ARP/ND replies for
 * localnet-sourced requests to the chassis hosting the target VIF
 * (preventing duplicate replies from every hypervisor).  Non-localnet
 * requests (VIF-to-VIF) are answered unconditionally as before. */
static void
build_lswitch_arp_nd_local_resp_match(struct ds *match,
                                      const struct ovn_port *op)
{
    if (!ls_has_localnet_port(op->od)) {
        return;
    }

    ds_put_format(match,
        " && ((flags.localnet == 1 && is_chassis_resident(%s))"
            " || flags.localnet == 0)", op->json_key);
}

/* Ingress table 24: ARP/ND responder, reply for known IPs.
 * (priority 50). */
static void
build_lswitch_arp_nd_responder_known_ips(struct ovn_port *op,
                                         struct lflow_table *lflows,
                                         const struct hmap *ls_ports,
                                         const struct shash *meter_groups,
                                         struct ds *actions,
                                         struct ds *match)
{
    ovs_assert(op->nbsp);
    if (!strcmp(op->nbsp->type, "virtual")) {
        /* Handle
         *  - GARPs for virtual ip which belongs to a logical port
         *    of type 'virtual' and bind that port.
         *
         *  - ARP reply from the virtual ip which belongs to a logical
         *    port of type 'virtual' and bind that port.
         *
         *  - IPv6 Neighbor Solicitations requests that targets virtual
         *    ip which belongs to a logical port of type 'virtual' and
         *    bind that port.
         *
         *  - IPv6 unsolicited Neighbor Advertisements that targets
         *    ip which belongs to a logical port of type 'virtual'
         *    and bind that port.
         * */
        struct in6_addr ip;

        const char *virtual_ip = smap_get(&op->nbsp->options,
                                          "virtual-ip");
        const char *virtual_parents = smap_get(&op->nbsp->options,
                                               "virtual-parents");
        if (!virtual_ip || !virtual_parents) {
            return;
        }

        if (!ip46_parse(virtual_ip, &ip)) {
            return;
        }

        char *tokstr = xstrdup(virtual_parents);
        char *save_ptr = NULL;
        char *vparent;
        for (vparent = strtok_r(tokstr, ",", &save_ptr); vparent != NULL;
             vparent = strtok_r(NULL, ",", &save_ptr)) {
            struct ovn_port *vp = ovn_port_find(ls_ports, vparent);
            if (!vp || vp->od != op->od) {
                /* vparent name should be valid and it should belong
                 * to the same logical switch. */
                continue;
            }

            if (!addr_is_ipv6(virtual_ip)) {
                ds_clear(match);
                ds_put_format(match, "inport == \"%s\" && "
                        "((arp.op == 1 && arp.spa == %s && "
                        "arp.tpa == %s) || (arp.op == 2 && "
                        "arp.spa == %s))",
                        vparent, virtual_ip, virtual_ip,
                        virtual_ip);
            } else {
                struct ipv6_netaddr na;
                /* Find VIP multicast group */
                in6_addr_solicited_node(&na.sn_addr, &ip);
                inet_ntop(AF_INET6, &na.sn_addr, na.sn_addr_s,
                          sizeof na.sn_addr_s);

                ds_clear(match);
                ds_put_format(match, "inport == \"%s\" && "
                        "((nd_ns && ip6.dst == {%s, %s} && "
                        "nd.target == %s) ||"
                        "(nd_na && nd.target == %s))",
                        vparent,
                        virtual_ip,
                        na.sn_addr_s,
                        virtual_ip,
                        virtual_ip);
            }

            ds_clear(actions);
            ds_put_format(actions,
                "bind_vport(%s, inport); "
                "next;",
                op->json_key);
            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 100,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_IO_PORT(vparent),
                          WITH_HINT(&vp->nbsp->header_));
        }

        free(tokstr);
    } else {
        /*
         * Add ARP/ND reply flows if either the
         *  - port is up and it doesn't have 'unknown' address defined or it
         *    doesn't have the option disable_arp_nd_rsp=true.
         *  - port type is router or
         *  - port type is localport
         */
        if (check_lsp_is_up &&
            !lsp_is_up(op->nbsp) && !lsp_is_router(op->nbsp) &&
            strcmp(op->nbsp->type, "localport")) {
            return;
        }

        if (lsp_is_external(op->nbsp) || op->has_unknown ||
           (!op->nbsp->type[0] && lsp_disable_arp_nd_rsp(op->nbsp))) {
            return;
        }

        if (is_vlan_transparent(op->od)) {
            return;
        }

        for (size_t i = 0; i < op->n_lsp_addrs; i++) {
            for (size_t j = 0; j < op->lsp_addrs[i].n_ipv4_addrs; j++) {
                ds_clear(match);
                ds_put_format(match,
                    "arp.tpa == %s && "
                    "arp.op == 1", op->lsp_addrs[i].ipv4_addrs[j].addr_s);

                /* Do not reply on unicast ARPs, forward them to the target
                 * to have ability to monitor target liveness via unicast
                 * ARP requests. If proxy arp is configured, then we need
                 * to set up flows to forward the packets. Otherwise, we
                 * could end up replying with the proxy ARP erroneously.
                 * Without proxy arp configured, these flows are
                 * unnecessary since the packets will hit the default
                 * "next" flow at priority 0.
                 */
                if (op->od->has_arp_proxy_port) {
                    size_t match_len = match->length;
                    ds_put_format(match, " && eth.dst == %s",
                                  op->lsp_addrs[i].ea_s);
                    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 50,
                                  ds_cstr(match), "next;", op->lflow_ref,
                                  WITH_HINT(&op->nbsp->header_));
                    ds_truncate(match, match_len);
                }
                ds_put_cstr(match, " && eth.dst == ff:ff:ff:ff:ff:ff");
                size_t match_arp_len = match->length;
                build_lswitch_arp_nd_local_resp_match(match, op);

                ds_clear(actions);
                ds_put_format(actions,
                    "eth.dst = eth.src; "
                    "eth.src = %s; "
                    "arp.op = 2; /* ARP reply */ "
                    "arp.tha = arp.sha; "
                    "arp.sha = %s; "
                    "arp.tpa = arp.spa; "
                    "arp.spa = %s; "
                    "outport = inport; "
                    "flags.loopback = 1; "
                    "output;",
                    op->lsp_addrs[i].ea_s, op->lsp_addrs[i].ea_s,
                    op->lsp_addrs[i].ipv4_addrs[j].addr_s);
                ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 50,
                              ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                              WITH_HINT(&op->nbsp->header_));

                /* Do not reply to an ARP request from the port that owns
                 * the address (otherwise a DHCP client that ARPs to check
                 * for a duplicate address will fail).  Instead, forward
                 * it the usual way.
                 *
                 * (Another alternative would be to simply drop the packet.
                 * If everything is working as it is configured, then this
                 * would produce equivalent results, since no one should
                 * reply to the request.  But ARPing for one's own IP
                 * address is intended to detect situations where the
                 * network is not working as configured, so dropping the
                 * request would frustrate that intent.) */
                ds_truncate(match, match_arp_len);
                ds_put_format(match, " && inport == %s", op->json_key);
                ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 100,
                              ds_cstr(match), "next;", op->lflow_ref,
                              WITH_IO_PORT(op->key),
                              WITH_HINT(&op->nbsp->header_));
            }

            /* For ND solicitations:
             *   - Reply only for the all-nodes multicast address(es) of the
             *     logical port IPv6 address(es).
             *
             *   - Do not reply for unicast ND solicitations.  Let the target
             *     reply to it, so that the sender has the ability to monitor
             *     the target liveness via the unicast ND solicitations. Like
             *     with IPv4, if proxy ARP is configured, then we need to
             *     install unicast nd_ns flows that allow the packet to reach
             *     its target as intended.
             */
            for (size_t j = 0; j < op->lsp_addrs[i].n_ipv6_addrs; j++) {
                if (op->od->has_arp_proxy_port) {
                    ds_clear(match);
                    ds_put_format(match,
                                  "nd_ns && ip6.dst == %s && nd.target == %s",
                                  op->lsp_addrs[i].ipv6_addrs[j].addr_s,
                                  op->lsp_addrs[i].ipv6_addrs[j].addr_s);
                    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 50,
                                  ds_cstr(match), "next;", op->lflow_ref,
                                  WITH_CTRL_METER(
                                      copp_meter_get(COPP_ND_NA,
                                                     op->od->nbs->copp,
                                                     meter_groups)),
                                  WITH_HINT(&op->nbsp->header_));
                }
                ds_clear(match);
                ds_put_format(
                    match,
                    "nd_ns_mcast && ip6.dst == %s && nd.target == %s",
                    op->lsp_addrs[i].ipv6_addrs[j].sn_addr_s,
                    op->lsp_addrs[i].ipv6_addrs[j].addr_s);
                size_t match_nd_len = match->length;
                build_lswitch_arp_nd_local_resp_match(match, op);

                ds_clear(actions);
                ds_put_format(actions,
                        "%s { "
                        "eth.src = %s; "
                        "ip6.src = %s; "
                        "nd.target = %s; "
                        "nd.tll = %s; "
                        "outport = inport; "
                        "flags.loopback = 1; "
                        "output; "
                        "};",
                        lsp_is_router(op->nbsp) ? "nd_na_router" : "nd_na",
                        op->lsp_addrs[i].ea_s,
                        op->lsp_addrs[i].ipv6_addrs[j].addr_s,
                        op->lsp_addrs[i].ipv6_addrs[j].addr_s,
                        op->lsp_addrs[i].ea_s);
                ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 50,
                              ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                              WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                             op->od->nbs->copp,
                                                             meter_groups)),
                              WITH_HINT(&op->nbsp->header_));

                /* Do not reply to a solicitation from the port that owns
                 * the address (otherwise DAD detection will fail). */
                ds_truncate(match, match_nd_len);
                ds_put_format(match, " && inport == %s", op->json_key);
                ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 100,
                              ds_cstr(match), "next;", op->lflow_ref,
                              WITH_IO_PORT(op->key),
                              WITH_HINT(&op->nbsp->header_));
            }
        }
    }
    if (op->proxy_arp_addrs.n_ipv4_addrs ||
        op->proxy_arp_addrs.n_ipv6_addrs) {
        /* Select the mac address to answer the proxy ARP/NDP */
        char *ea_s = NULL;
        if (!eth_addr_is_zero(op->proxy_arp_addrs.ea)) {
            ea_s = op->proxy_arp_addrs.ea_s;
        } else if (op->peer) {
            ea_s = op->peer->lrp_networks.ea_s;
        } else {
            return;
        }

        int i = 0;
        /* Add IPv4 responses for ARP proxies. */
        if (op->proxy_arp_addrs.n_ipv4_addrs) {
            /* Match rule on all proxy ARP IPs. */
            ds_clear(match);
            ds_put_cstr(match,
                        REGBIT_FROM_ROUTER_PORT" == 0 "
                        "&& arp.op == 1 && arp.tpa == {");

            for (i = 0; i < op->proxy_arp_addrs.n_ipv4_addrs; i++) {
                ds_put_format(match, "%s/%u,",
                              op->proxy_arp_addrs.ipv4_addrs[i].addr_s,
                              op->proxy_arp_addrs.ipv4_addrs[i].plen);
            }

            ds_chomp(match, ',');
            ds_put_cstr(match, "}");

            ds_clear(actions);
            ds_put_format(actions,
                "eth.dst = eth.src; "
                "eth.src = %s; "
                "arp.op = 2; /* ARP reply */ "
                "arp.tha = arp.sha; "
                "arp.sha = %s; "
                "arp.tpa <-> arp.spa; "
                "outport = inport; "
                "flags.loopback = 1; "
                "output;",
                ea_s,
                ea_s);

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 30,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_HINT(&op->nbsp->header_));
        }

        /* Add IPv6 NDP responses.
         * For ND solicitations, we need to listen for both the
         * unicast IPv6 address and its all-nodes multicast address,
         * but always respond with the unicast IPv6 address. */
        if (op->proxy_arp_addrs.n_ipv6_addrs) {
            struct ds ip6_dst_match = DS_EMPTY_INITIALIZER;
            struct ds nd_target_match = DS_EMPTY_INITIALIZER;
            for (size_t j = 0; j < op->proxy_arp_addrs.n_ipv6_addrs; j++) {
                ds_put_format(&ip6_dst_match, "%s/%u, %s/%u, ",
                        op->proxy_arp_addrs.ipv6_addrs[j].addr_s,
                        op->proxy_arp_addrs.ipv6_addrs[j].plen,
                        op->proxy_arp_addrs.ipv6_addrs[j].sn_addr_s,
                        op->proxy_arp_addrs.ipv6_addrs[j].plen);
                ds_put_format(&nd_target_match, "%s/%u, ",
                        op->proxy_arp_addrs.ipv6_addrs[j].addr_s,
                        op->proxy_arp_addrs.ipv6_addrs[j].plen);
            }
            ds_truncate(&ip6_dst_match, ip6_dst_match.length - 2);
            ds_truncate(&nd_target_match, nd_target_match.length - 2);
            ds_clear(match);
            ds_put_format(match,
                          REGBIT_FROM_ROUTER_PORT" == 0 "
                          "&& nd_ns "
                          "&& ip6.dst == { %s } "
                          "&& nd.target == { %s }",
                          ds_cstr(&ip6_dst_match),
                          ds_cstr(&nd_target_match));
            ds_clear(actions);
            ds_put_format(actions,
                    "%s { "
                    "eth.src = %s; "
                    "ip6.src = nd.target; "
                    "nd.target = nd.target; "
                    "nd.tll = %s; "
                    "outport = inport; "
                    "flags.loopback = 1; "
                    "output; "
                    "};",
                    lsp_is_router(op->nbsp) ? "nd_na_router" : "nd_na",
                    ea_s,
                    ea_s);
            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 30,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                         op->od->nbs->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbsp->header_));
            ds_destroy(&ip6_dst_match);
            ds_destroy(&nd_target_match);
        }
    }
}

/* Ingress table 24: ARP/ND responder, by default goto next.
 * (priority 0)*/
static void
build_lswitch_arp_nd_responder_default(struct ovn_datapath *od,
                                       struct lflow_table *lflows,
                                       struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_RSP, 0, "1", "next;",
                  lflow_ref);
}

/* Ingress tables:
 * - ls_in_arp_nd_pre_lookup: EVPN ARP/ND pre-lookup
 * - ls_in_arp_rsp: EVPN ARP/ND suppression response flows
 *
 * For EVPN-enabled switches, calls chk_evpn_arp() to look up the
 * IP in the EVPN ARP side table.  On a hit, the resolved MAC is
 * stored in eth.dst and REGBIT_EVPN_LOOKUP_MAC is set.  The
 * response flow in ls_in_arp_rsp reads the MAC from eth.dst.
 *
 * It also adds flows that proxy-reply to ARP/ND when
 * chk_evpn_arp found a match (REGBIT_EVPN_LOOKUP_MAC == 1).
 * The resolved MAC is already in eth.dst (loaded by the side table).
 */
static void
build_lswitch_arp_nd_evpn_responder(struct ovn_datapath *od,
                                    struct lflow_table *lflows,
                                    const struct shash *meter_groups,
                                    struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);

    /* Default: pass through. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_PRE_LOOKUP, 0, "1",
                  "next;", lflow_ref);

    if (!od->has_evpn_vni) {
        return;
    }

    /* IPv4: broadcast ARP requests only. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_PRE_LOOKUP, 5,
                  "from_evpn_vtep == 0 && arp.op == 1 && eth.bcast",
                  REGBIT_EVPN_LOOKUP_MAC " = chk_evpn_arp(arp.tpa); next;",
                  lflow_ref);

    /* ARP reply (priority 40): ARP request with EVPN hit.
     * eth.dst holds the resolved MAC (loaded by chk_evpn_arp). */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_RSP, 40,
                  "arp.op == 1 && " REGBIT_EVPN_LOOKUP_MAC " == 1",
                  "eth.dst <-> eth.src; "
                  "arp.op = 2; "
                  "arp.tha = arp.sha; "
                  "arp.sha = eth.src; "
                  "arp.tpa <-> arp.spa; "
                  "outport = inport; "
                  "flags.loopback = 1; "
                  "output;",
                  lflow_ref);

    /* IPv6: multicast ND solicitations only. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_PRE_LOOKUP, 5,
                  "from_evpn_vtep == 0 && nd_ns_mcast",
                  REGBIT_EVPN_LOOKUP_MAC " = chk_evpn_arp(nd.target); next;",
                  lflow_ref);

    /* ND NA reply (priority 40): ND NS with EVPN hit.
     * eth.dst holds the resolved MAC (loaded by chk_evpn_arp);
     * compose_nd_na() uses ip_flow->dl_dst for eth.src and nd.tll. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_ARP_ND_RSP, 40,
                  "nd_ns && " REGBIT_EVPN_LOOKUP_MAC " == 1",
                  "nd_na { outport = inport; flags.loopback = 1; output; };",
                  lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                 od->nbs->copp,
                                                 meter_groups)));
}

/* Ingress table 24: ARP/ND responder for service monitor source ip.
 * (priority 110)*/
static void
build_lswitch_arp_nd_local_svc_mon(const struct ovn_lb_datapaths *lb_dps,
                                   const struct hmap *ls_ports,
                                   const char *svc_monitor_mac,
                                   struct lflow_table *lflows,
                                   struct ds *actions,
                                   struct ds *match)
{
    const struct ovn_northd_lb *lb = lb_dps->lb;
    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_northd_lb_vip *lb_vip_nb = &lb->vips_nb[i];
        if (!lb_vip_nb->lb_health_check) {
            continue;
        }

        struct ovn_lb_vip *lb_vip = &lb->vips[i];
        for (size_t j = 0; j < lb_vip_nb->n_backends; j++) {
            struct ovn_northd_lb_backend *backend_nb =
                &lb_vip_nb->backends_nb[j];

            if (!backend_nb->health_check) {
                continue;
            }

            struct ovn_port *op = ovn_port_find(ls_ports,
                                                backend_nb->logical_port);
            if (!op || !backend_nb->svc_mon_src_ip) {
                continue;
            }

            /* ARP responder is only needed if the service check is NOT
             * backed by a real LRP (i.e., using a reserved IP). */
            if (backend_nb->svc_mon_lrp) {
                continue;
            }

            ds_clear(match);
            ds_clear(actions);

            build_arp_nd_service_monitor_lflow(svc_monitor_mac,
                backend_nb->svc_mon_src_ip, actions, match,
                IN6_IS_ADDR_V4MAPPED(&lb_vip->vip) ? true : false);

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 110,
                          ds_cstr(match), ds_cstr(actions), lb_dps->lflow_ref,
                          WITH_HINT(&lb->nlb->header_));
        }
    }
}

void
build_lswitch_arp_nd_ic_learned_svc_mon(
    struct svc_monitors_map_data *svc_mons_data,
    const struct hmap *ls_ports,
    const char *svc_monitor_mac,
    struct lflow_table *lflows)
{
    struct ds action = DS_EMPTY_INITIALIZER;
    struct ds match = DS_EMPTY_INITIALIZER;

    struct service_monitor_info *mon_info;
    HMAP_FOR_EACH (mon_info, hmap_node,
        svc_mons_data->ic_learned_svc_monitors_map) {
        struct ovn_port *op = ovn_port_find(ls_ports,
                                            mon_info->sbrec_mon->logical_port);

        if (!op || !mon_info->sbrec_mon->src_ip) {
            continue;
        }

        bool is_ipv4 = strchr(mon_info->sbrec_mon->ip, '.') ? true : false;

        build_arp_nd_service_monitor_lflow(svc_monitor_mac,
                                           mon_info->sbrec_mon->src_ip,
                                           &action, &match, is_ipv4);

        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP,
                      110, ds_cstr(&match), ds_cstr(&action),
                      svc_mons_data->lflow_ref);

        ds_clear(&match);
        ds_clear(&action);
    }

    ds_destroy(&match);
    ds_destroy(&action);
}

/* Logical switch ingress table 25 and 26: DHCP options and response
 * priority 100 flows. */
static void
build_lswitch_dhcp_options_and_response(struct ovn_port *op,
                                        struct lflow_table *lflows,
                                        const struct shash *meter_groups)
{
    ovs_assert(op->nbsp);
    if (!lsp_is_enabled(op->nbsp) || lsp_is_router(op->nbsp)) {
        /* Don't add the DHCP flows if the port is not enabled or if the
         * port is a router port. */
        return;
    }

    if (!op->nbsp->dhcpv4_options && !op->nbsp->dhcpv6_options) {
        /* CMS has disabled both native DHCPv4 and DHCPv6 for this lport.
         */
        return;
    }

    if (ls_dhcp_relay_port(op->od)) {
        /* Don't add the DHCP server flows if DHCP Relay is enabled on the
         * logical switch. */
        return;
    }

    bool is_external = lsp_is_external(op->nbsp);
    if (is_external && (!ls_has_localnet_port(op->od) ||
                        !op->nbsp->ha_chassis_group)) {
        /* If it's an external port and there are no localnet ports
         * and if it doesn't belong to an HA chassis group ignore it. */
        return;
    }

    for (size_t i = 0; i < op->n_lsp_addrs; i++) {
        if (is_external) {
            struct ovn_port *lp;
            VECTOR_FOR_EACH (&op->od->localnet_ports, lp) {
                build_dhcpv4_options_flows(
                    op, &op->lsp_addrs[i], lp, is_external,
                    meter_groups, lflows, op->lflow_ref);
                build_dhcpv6_options_flows(
                    op, &op->lsp_addrs[i], lp, is_external,
                    meter_groups, lflows, op->lflow_ref);
            }
        } else {
            build_dhcpv4_options_flows(op, &op->lsp_addrs[i], op,
                                       is_external, meter_groups,
                                       lflows, op->lflow_ref);
            build_dhcpv6_options_flows(op, &op->lsp_addrs[i], op,
                                       is_external, meter_groups,
                                       lflows, op->lflow_ref);
        }
    }
}

/* Ingress table 25 and 26: DHCP options and response, by default goto
 * next. (priority 0).
 * Ingress table 27 and 28: DNS lookup and response, by default goto next.
 * (priority 0).
 * Ingress table 29 - External port handling, by default goto next.
 * (priority 0). */
static void
build_lswitch_dhcp_and_dns_defaults(struct ovn_datapath *od,
                                    struct lflow_table *lflows,
                                    struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DHCP_OPTIONS, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DHCP_RESPONSE, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DNS_LOOKUP, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DNS_RESPONSE, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_EXTERNAL_PORT, 0, "1", "next;",
                  lflow_ref);
}

/* Logical switch ingress table 22 and 23: DNS lookup and response
* priority 100 flows.
*/
static void
build_lswitch_dns_lookup_and_response(struct ovn_datapath *od,
                                      struct lflow_table *lflows,
                                      const struct shash *meter_groups,
                                      struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    if (!ls_has_dns_records(od->nbs)) {
        return;
    }
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DNS_LOOKUP, 100,
                  "udp.dst == 53",
                  REGBIT_DNS_LOOKUP_RESULT" = dns_lookup(); next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_DNS,
                                                            od->nbs->copp,
                                                            meter_groups)));
    const char *dns_action = "eth.dst <-> eth.src; ip4.src <-> ip4.dst; "
                  "udp.dst = udp.src; udp.src = 53; outport = inport; "
                  "flags.loopback = 1; output;";
    const char *dns_match = "udp.dst == 53 && "REGBIT_DNS_LOOKUP_RESULT;
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DNS_RESPONSE, 100,
                  dns_match, dns_action, lflow_ref);
    dns_action = "eth.dst <-> eth.src; ip6.src <-> ip6.dst; "
                  "udp.dst = udp.src; udp.src = 53; outport = inport; "
                  "flags.loopback = 1; output;";
    ovn_lflow_add(lflows, od, S_SWITCH_IN_DNS_RESPONSE, 100,
                  dns_match, dns_action, lflow_ref);
}

/* Table 22: DNS lookup, priority 200 flow that skips the lookup for the
 * packets entering the logical switch through a router port, so that
 * unsolicited DNS traffic coming from the routed side never reaches
 * ovn-controller, and is subject to the ACLs like any other UDP traffic. */
static void
build_lswitch_dns_lookup_skip_router_port(struct ovn_port *op,
                                          struct lflow_table *lflows,
                                          struct ds *match)
{
    ovs_assert(op->nbsp);
    if (!lsp_is_router(op->nbsp) || !ls_has_dns_records(op->od->nbs)) {
        return;
    }
    ds_clear(match);
    ds_put_format(match, "inport == %s", op->json_key);
    ovn_lflow_add(lflows, op->od, S_SWITCH_IN_DNS_LOOKUP, 200,
                  ds_cstr(match), "next;", op->lflow_ref);
}

/* Table 24: External port. Drop ARP request for router ips from
 * external ports  on chassis not binding those ports.
 * This makes the router pipeline to be run only on the chassis
 * binding the external ports. */
static void
build_lswitch_external_port(struct ovn_port *op,
                            struct lflow_table *lflows)
{
    ovs_assert(op->nbsp);
    if (!lsp_is_external(op->nbsp)) {
        return;
    }
    struct ovn_port *lp;
    VECTOR_FOR_EACH (&op->od->localnet_ports, lp) {
        build_drop_arp_nd_flows_for_unbound_router_ports(op, lp, lflows,
                                                         op->lflow_ref);
    }
}

/* Ingress table 30: Destination lookup, broadcast and multicast handling
 * (priority 70 - 100). */
static void
build_lswitch_destination_lookup_bmcast(struct ovn_datapath *od,
                                        struct lflow_table *lflows,
                                        struct ds *actions,
                                        const struct shash *meter_groups,
                                        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);

    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 110,
                  "eth.dst == $svc_monitor_mac && (tcp || icmp || icmp6)",
                  "handle_svc_check(inport);", lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_SVC_MONITOR,
                                                 od->nbs->copp,
                                                 meter_groups)));

    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;

    if (mcast_sw_info->enabled) {
        ds_clear(actions);
        ds_put_cstr(actions, "igmp;");
        /* Punt IGMP traffic to controller. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 100,
                      "flags.igmp_loopback == 0 && igmp", ds_cstr(actions),
                      lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_IGMP,
                                                     od->nbs->copp,
                                                     meter_groups)));

        /* Punt MLD traffic to controller. */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 100,
                      "flags.igmp_loopback == 0 && (mldv1 || mldv2)",
                      ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_IGMP,
                                                     od->nbs->copp,
                                                     meter_groups)));

        /* Flood all IP multicast traffic destined to 224.0.0.X to all
         * ports - RFC 4541, section 2.1.2, item 2.
         */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 85,
                      "ip4.mcast && ip4.dst == 224.0.0.0/24",
                      "outport = \""MC_FLOOD_L2"\"; output;",
                      lflow_ref);

        /* Flood all IPv6 multicast traffic destined to reserved
         * multicast IPs (RFC 4291, 2.7.1).
         */
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 85,
                      "ip6.mcast_flood",
                      "outport = \""MC_FLOOD"\"; output;",
                      lflow_ref);
    }

    if (!smap_get_bool(&od->nbs->other_config,
                       "broadcast-arps-to-all-routers", true)) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 72,
                      "eth.mcast && (arp.op == 1 || nd_ns)",
                      "outport = \""MC_UNKNOWN"\"; output;",
                      lflow_ref);
    }

    /* ND NA, Router Solicitation and Router Advertisement should be
     * flooded to all ports including routers.  ND NA is needed for
     * neighbor learning; ND RS must reach routers so they can respond
     * with Router Advertisements; ND RA must reach routers for proper
     * IPv6 network operation.
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 72,
                  "eth.mcast && (nd_na || nd_rs || nd_ra)",
                  "outport = \""MC_FLOOD"\"; output;", lflow_ref);

    /* ARP multicast should be flooded to all ports including routers. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 71,
                  "eth.mcast && arp",
                  "outport = \""MC_FLOOD"\"; output;", lflow_ref);

    /* IP multicast should not be forwarded to routers that don't have
     * IGMP relay enabled (mcast_relay=true).  Such routers will always
     * drop IP multicast in lr_in_ip_input anyway.
     */
    ds_clear(actions);
    if (mcast_sw_info->flood_relay) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport = \""MC_MROUTER_FLOOD"\"; "
                        "output; "
                    "}; ");
    }
    if (mcast_sw_info->flood_static) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport = \""MC_STATIC"\"; "
                        "output; "
                    "}; ");
    }
    ds_put_cstr(actions, "outport = \""MC_FLOOD_L2"\"; output;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 71,
                  "eth.mcast && ip",
                  ds_cstr(actions), lflow_ref);

    /* Non-{arp,ip} L2 multicast traffic should not be sent to router
     * ports since these packets will be discarded in the router pipeline.
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 70, "eth.mcast",
                  "outport = \""MC_FLOOD_L2"\"; output;", lflow_ref);
}

/* Ingress table 30: destination lookup, multicast handling (priority 80). */
static void
build_mcast_flood_lswitch(struct ovn_datapath *od, struct lflow_table *lflows,
                          struct ds *actions, struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbs);
    struct mcast_switch_info *mcast_sw_info = &od->mcast_info.sw;
    if (!mcast_sw_info->enabled || mcast_sw_info->flood_unregistered) {
        return;
    }

    ds_clear(actions);

    /* Forward unregistered IP multicast to routers with relay enabled
     * and to any ports configured to flood IP multicast traffic.
     * If configured to flood unregistered traffic this will be
     * handled by the L2 multicast flow.
     */
    if (mcast_sw_info->flood_relay) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport = \""MC_MROUTER_FLOOD"\"; "
                        "output; "
                    "}; ");
    }

    if (mcast_sw_info->flood_static) {
        ds_put_cstr(actions, "outport =\""MC_STATIC"\"; output;");
    }

    /* Explicitly drop the traffic if relay or static flooding
     * is not configured.
     */
    if (!mcast_sw_info->flood_relay &&
        !mcast_sw_info->flood_static) {
        ds_put_cstr(actions, debug_drop_action());
    }

    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 80,
                  "ip4.mcast || ip6.mcast", ds_cstr(actions), lflow_ref);
}


/* Ingress table 30: Add IP multicast flows learnt from IGMP/MLD
 * (priority 90). */
static void
build_lswitch_ip_mcast_igmp_mld(struct ovn_igmp_group *igmp_group,
                                struct lflow_table *lflows,
                                struct ovn_mcast_sw_stats *stats,
                                struct ds *actions,
                                struct ds *match,
                                struct lflow_ref *lflow_ref)
{
    ovs_assert(igmp_group->datapath->nbs);

    ds_clear(match);
    ds_clear(actions);

    struct mcast_switch_info *mcast_sw_info =
        &igmp_group->datapath->mcast_info.sw;

    if (IN6_IS_ADDR_V4MAPPED(&igmp_group->address)) {
        /* RFC 4541, section 2.1.2, item 2: Skip groups in the 224.0.0.X
         * range.
         */
        ovs_be32 group_address =
            in6_addr_get_mapped_ipv4(&igmp_group->address);
        if (ip_is_local_multicast(group_address)) {
            return;
        }
        if (stats->active_v4_flows++ >= mcast_sw_info->table_size) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);

            VLOG_INFO_RL(&rl, "Too many active IPv4 mcast flows: %"PRIu64,
                         mcast_sw_info->table_size);
            return;
        }
        ds_put_format(match, "eth.mcast && ip4 && ip4.dst == %s ",
                      igmp_group->mcgroup.name);
    } else {
        /* RFC 4291, section 2.7.1: Skip groups that correspond to all
         * hosts, all link-local routers and all site routers.
         */
        if (ipv6_is_all_hosts(&igmp_group->address) ||
            ipv6_is_all_router(&igmp_group->address) ||
            ipv6_is_all_site_router(&igmp_group->address)) {
            return;
        }
        if (stats->active_v6_flows++ >= mcast_sw_info->table_size) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);

            VLOG_INFO_RL(&rl, "Too many active IPv6 mcast flows: %"PRIu64,
                         mcast_sw_info->table_size);
            return;
        }
        ds_put_format(match, "eth.mcast && ip6 && ip6.dst == %s ",
                      igmp_group->mcgroup.name);
    }

    /* Also flood traffic to all multicast routers with relay enabled. */
    if (mcast_sw_info->flood_relay) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport = \""MC_MROUTER_FLOOD "\"; "
                        "output; "
                    "};");
    }
    if (mcast_sw_info->flood_static) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport =\""MC_STATIC"\"; "
                        "output; "
                    "};");
    }
    ds_put_format(actions, "outport = \"%s\"; output; ",
                  igmp_group->mcgroup.name);

    ovn_lflow_add(lflows, igmp_group->datapath, S_SWITCH_IN_L2_LKUP,
                  90, ds_cstr(match), ds_cstr(actions), lflow_ref);
}

static void
add_lrp_chassis_resident_check(struct ovn_port *op,
                               struct ds *match)
{
    bool add_chassis_resident_check = false;
    const char *json_key;

    if (lrp_is_l3dgw(op)) {
        /* The peer of this port represents a distributed
         * gateway port. The destination lookup flow for the
         * router's distributed gateway port MAC address should
         * only be programmed on the gateway chassis. */
        add_chassis_resident_check = true;
        json_key = op->cr_port->json_key;
    } else {
        /* Check if the option 'reside-on-redirect-chassis'
         * is set to true on the peer port. If set to true
         * and if the logical switch has a localnet port, it
         * means the router pipeline for the packets from
         * this logical switch should be run on the chassis
         * hosting the gateway port.
         */
        add_chassis_resident_check = smap_get_bool(
            &op->nbrp->options,
            "reside-on-redirect-chassis", false) &&
            vector_len(&op->od->l3dgw_ports) == 1;
        json_key = vector_get(&op->od->l3dgw_ports, 0,
                              struct ovn_port *)->cr_port->json_key;
    }

    if (add_chassis_resident_check) {
        ds_put_format(match, " && is_chassis_resident(%s)", json_key);
    }
}

/* Ingress table 25: Destination lookup, unicast handling (priority 50), */
static void
build_lswitch_ip_unicast_lookup(struct ovn_port *op,
                                struct lflow_table *lflows,
                                struct ds *actions, struct ds *match)
{
    ovs_assert(op->nbsp);

    /* Note: A switch port can also have a chassis resident derived port.
     * Check if 'op' is a chassis resident dervied port. If so, skip
     * adding unicast lookup flows for this port. */
    if (lsp_is_external(op->nbsp) || is_cr_port(op)) {
        return;
    }

    /* Skip adding the unicast lookup flows if force FDB Lookup is enabled
     * on the lsp. */
    if (lsp_force_fdb_lookup(op)) {
        return;
    }

    bool lsp_clone_to_unknown = lsp_is_clone_to_unknown(op->nbsp);
    bool lsp_enabled = lsp_is_enabled(op->nbsp);
    const char *action = lsp_enabled
                         ? ((lsp_clone_to_unknown && op->od->has_unknown)
                         ? "clone {outport = %s; output; };"
                           "outport = \""MC_UNKNOWN "\"; output;"
                         : "outport = %s; output;")
                         : debug_drop_action();

    if (lsp_is_router(op->nbsp) && op->peer && op->peer->nbrp) {
        /* Distributed gateway ports default to centralized mode.
         * They operate in distributed mode only when configured
         * on their bound router. */
        bool peer_lrp_is_centralized = od_is_centralized(op->peer->od);

        /* For ports connected to logical routers add flows to bypass the
         * broadcast flooding of ARP/ND requests in table 22. We direct the
         * requests only to the router port that owns the IP address.
         */
        build_lswitch_rport_arp_req_flows(op->peer, op->od, op, lflows,
                                          &op->nbsp->header_);

        ds_clear(match);
        if (!eth_addr_is_zero(op->proxy_arp_addrs.ea)) {
            ds_put_format(match, "eth.dst == { %s, %s }",
                          op->proxy_arp_addrs.ea_s,
                          op->peer->lrp_networks.ea_s);
        } else {
            ds_put_format(match, "eth.dst == %s", op->peer->lrp_networks.ea_s);
        }


        if (peer_lrp_is_centralized &&
            !vector_is_empty(&op->peer->od->l3dgw_ports) &&
            ls_has_localnet_port(op->od)) {
            add_lrp_chassis_resident_check(op->peer, match);
        } else if (op->cr_port) {
            /* If the op has a chassis resident port, it means
             *   - its peer is a distributed gateway port (DGP) and
             *   - routing is centralized for the DGP's networks on
             *     the configured gateway chassis.
             *
             * If that's the case, make sure that the packets destined to
             * the DGP's MAC are sent to the chassis where the DGP resides.
             * */
            ds_clear(actions);
            ds_put_format(actions, action, op->cr_port->json_key);

            struct ds m = DS_EMPTY_INITIALIZER;
            ds_put_format(&m, "eth.dst == %s && !is_chassis_resident(%s)",
                          op->peer->lrp_networks.ea_s,
                          op->cr_port->json_key);

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_L2_LKUP, 50, ds_cstr(&m),
                          ds_cstr(actions), op->lflow_ref,
                          WITH_HINT(&op->nbsp->header_));
            ds_destroy(&m);
            ds_put_format(match, " && is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        ds_clear(actions);
        ds_put_format(actions, action, op->json_key);
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_L2_LKUP, 50, ds_cstr(match),
                      ds_cstr(actions), op->lflow_ref,
                      WITH_HINT(&op->nbsp->header_));
    } else {
        ds_clear(actions);
        ds_put_format(actions, action, op->json_key);
        for (size_t i = 0; i < op->n_lsp_addrs; i++) {
            ds_clear(match);
            ds_put_format(match, "eth.dst == %s", op->lsp_addrs[i].ea_s);

            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_L2_LKUP, 50,
                          ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                          WITH_HINT(&op->nbsp->header_));
        }
    }
}

/* Ingress table 25: Destination lookup, unicast handling (priority 50), */
static void
build_lswitch_ip_unicast_lookup_for_nats(
    struct ovn_port *op, const struct lr_stateful_record *lr_stateful_rec,
    struct lflow_table *lflows, struct ds *match, struct ds *actions,
    struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbsp);

    if (!op->peer || !lrp_is_l3dgw(op->peer)) {
        return;
    }

    /* Make sure the lr_stateful_rec belongs to the peer port's
     * logical router. */
    ovs_assert(uuid_equals(&op->peer->od->nbr->header_.uuid,
                           &lr_stateful_rec->nbr_uuid));

    const char *action = lsp_is_enabled(op->nbsp) ?
                         "outport = %s; output;" :
                         debug_drop_action();
    struct eth_addr mac;

    /* Add ethernet addresses specified in NAT rules on
     * distributed logical routers. */
    for (size_t i = 0; i < lr_stateful_rec->lrnat_rec->n_nat_entries; i++) {
        const struct ovn_nat *nat =
            &lr_stateful_rec->lrnat_rec->nat_entries[i];

        if (nat->type == DNAT_AND_SNAT && nat->nb->logical_port
            && nat->nb->external_mac
            && eth_addr_from_string(nat->nb->external_mac, &mac)) {

            ds_clear(match);
            ds_put_format(match, "eth.dst == "ETH_ADDR_FMT
                                 " && is_chassis_resident(\"%s\")",
                          ETH_ADDR_ARGS(mac),
                          nat->nb->logical_port);

            ds_clear(actions);
            ds_put_format(actions, action, op->json_key);
            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_L2_LKUP, 50,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&op->nbsp->header_));
        }
    }
}

struct bfd_entry {
    struct hmap_node hmap_node;

    const struct nbrec_bfd *nb_bt;
    const struct sbrec_bfd *sb_bt;

    char *logical_port;
    char *dst_ip;
    char *status;
    bool stale;
};

static struct bfd_entry *
bfd_alloc_entry(struct hmap *bfd_connections,
                const char *logical_port, const char *dst_ip,
                const char *status)
{
    struct bfd_entry *bfd_e = xzalloc(sizeof *bfd_e);
    bfd_e->logical_port = xstrdup(logical_port);
    bfd_e->dst_ip = xstrdup(dst_ip);
    bfd_e->status = xstrdup(status);
    uint32_t hash = hash_string(dst_ip, 0);
    hash = hash_string(logical_port, hash);
    hmap_insert(bfd_connections, &bfd_e->hmap_node, hash);

    return bfd_e;
}

static void
bfd_erase_entry(struct bfd_entry *bfd_e)
{
    free(bfd_e->logical_port);
    free(bfd_e->dst_ip);
    free(bfd_e->status);
    free(bfd_e);
}

static void
bfd_set_status(struct bfd_entry *bfd_e, const char *status)
{
    free(bfd_e->status);
    bfd_e->status = xstrdup(status);
}

static struct bfd_entry *
bfd_port_lookup(const struct hmap *bfd_map, const char *logical_port,
                const char *dst_ip)
{
    struct bfd_entry *bfd_e;
    uint32_t hash;

    hash = hash_string(dst_ip, 0);
    hash = hash_string(logical_port, hash);
    HMAP_FOR_EACH_WITH_HASH (bfd_e, hmap_node, hash, bfd_map) {
        if (!strcmp(bfd_e->logical_port, logical_port) &&
            !strcmp(bfd_e->dst_ip, dst_ip)) {
            return bfd_e;
        }
    }

    return NULL;
}

static bool
bfd_is_port_running(const struct sset *bfd_ports, const char *port)
{
    return !!sset_find(bfd_ports, port);
}

#define BFD_DEF_MINTX       1000 /* 1s */
#define BFD_DEF_MINRX       1000 /* 1s */
#define BFD_DEF_DETECT_MULT 5

static void
build_bfd_update_sb_conf(const struct nbrec_bfd *nb_bt,
                         const struct sbrec_bfd *sb_bt)
{
    if (strcmp(nb_bt->dst_ip, sb_bt->dst_ip)) {
        sbrec_bfd_set_dst_ip(sb_bt, nb_bt->dst_ip);
    }

    if (strcmp(nb_bt->logical_port, sb_bt->logical_port)) {
        sbrec_bfd_set_logical_port(sb_bt, nb_bt->logical_port);
    }

    if (strcmp(nb_bt->status, sb_bt->status)) {
        sbrec_bfd_set_status(sb_bt, nb_bt->status);
    }

    int detect_mult = nb_bt->n_detect_mult ? nb_bt->detect_mult[0]
                                           : BFD_DEF_DETECT_MULT;
    if (detect_mult != sb_bt->detect_mult) {
        sbrec_bfd_set_detect_mult(sb_bt, detect_mult);
    }

    int min_tx = nb_bt->n_min_tx ? nb_bt->min_tx[0] : BFD_DEF_MINTX;
    if (min_tx != sb_bt->min_tx) {
        sbrec_bfd_set_min_tx(sb_bt, min_tx);
    }

    int min_rx = nb_bt->n_min_rx ? nb_bt->min_rx[0] : BFD_DEF_MINRX;
    if (min_rx != sb_bt->min_rx) {
        sbrec_bfd_set_min_rx(sb_bt, min_rx);
    }
}

/* RFC 5881 section 4
 * The source port MUST be in the range 49152 through 65535.
 * The same UDP source port number MUST be used for all BFD
 * Control packets associated with a particular session.
 * The source port number SHOULD be unique among all BFD
 * sessions on the system
 */
#define BFD_UDP_SRC_PORT_START  49152
#define BFD_UDP_SRC_PORT_LEN    (65535 - BFD_UDP_SRC_PORT_START)

static int bfd_get_unused_port(unsigned long *bfd_src_ports)
{
    int port;

    port = bitmap_scan(bfd_src_ports, 0, 0, BFD_UDP_SRC_PORT_LEN);
    if (port == BFD_UDP_SRC_PORT_LEN) {
        return -ENOSPC;
    }
    bitmap_set1(bfd_src_ports, port);

    return port + BFD_UDP_SRC_PORT_START;
}

static char *
bfd_get_connection_status(const struct nbrec_bfd *nb_bt,
                          const struct hmap *rp_bfd_connections,
                          const struct hmap *sr_bfd_connections)
{
    struct bfd_entry *bfd_rp, *bfd_sr;

    bfd_rp = bfd_port_lookup(rp_bfd_connections, nb_bt->logical_port,
                             nb_bt->dst_ip);
    if (!bfd_rp) {
        bfd_sr = bfd_port_lookup(sr_bfd_connections, nb_bt->logical_port,
                                 nb_bt->dst_ip);
        if (!bfd_sr) {
            return "admin_down";
        }
    }

    return bfd_rp ? bfd_rp->status : bfd_sr->status;
}

void
bfd_table_sync(struct ovsdb_idl_txn *ovnsb_txn,
               const struct nbrec_bfd_table *nbrec_bfd_table,
               const struct hmap *lr_ports,
               const struct hmap *bfd_connections,
               const struct hmap *rp_bfd_connections,
               const struct hmap *sr_bfd_connections,
               struct sset *bfd_ports)
{
    unsigned long *bfd_src_ports = bitmap_allocate(BFD_UDP_SRC_PORT_LEN);
    struct hmap sync_bfd_connections = HMAP_INITIALIZER(&sync_bfd_connections);

    struct bfd_entry *bfd_e;
    HMAP_FOR_EACH (bfd_e, hmap_node, bfd_connections) {
        struct bfd_entry *e = bfd_alloc_entry(&sync_bfd_connections,
                                              bfd_e->logical_port,
                                              bfd_e->dst_ip, bfd_e->status);
        e->nb_bt = bfd_e->nb_bt;
        e->sb_bt = bfd_e->sb_bt;
        e->stale = true;
        /* we need to check if this entry is even in the BFD nb db table */
        if (bfd_e->sb_bt) {
            bitmap_set1(bfd_src_ports,
                        bfd_e->sb_bt->src_port - BFD_UDP_SRC_PORT_START);
        }
    }

    const struct nbrec_bfd *nb_bt;
    NBREC_BFD_TABLE_FOR_EACH (nb_bt, nbrec_bfd_table) {
        bfd_e = bfd_port_lookup(&sync_bfd_connections, nb_bt->logical_port,
                                nb_bt->dst_ip);
        if (!bfd_e) {
            continue;
        }

        struct ovn_port *op = ovn_port_find(lr_ports, nb_bt->logical_port);
        if (!op || !op->sb) {
            /* skip not bounded ports */
            continue;
        }

        nbrec_bfd_set_status(nb_bt,
                             bfd_get_connection_status(nb_bt,
                                                       rp_bfd_connections,
                                                       sr_bfd_connections));
        if (!bfd_e->sb_bt) {
            int udp_src = bfd_get_unused_port(bfd_src_ports);
            if (udp_src < 0) {
                continue;
            }

            /* Add entry to bfd sb table. */
            const struct sbrec_bfd *sb_bt = sbrec_bfd_insert(ovnsb_txn);
            sbrec_bfd_set_logical_port(sb_bt, nb_bt->logical_port);
            sbrec_bfd_set_dst_ip(sb_bt, nb_bt->dst_ip);
            sbrec_bfd_set_disc(sb_bt, 1 + random_uint32());
            sbrec_bfd_set_src_port(sb_bt, udp_src);
            sbrec_bfd_set_status(sb_bt, nb_bt->status);
            if (op->sb->chassis) {
                sbrec_bfd_set_chassis_name(sb_bt, op->sb->chassis->name);
            }

            int min_tx = nb_bt->n_min_tx ? nb_bt->min_tx[0] : BFD_DEF_MINTX;
            sbrec_bfd_set_min_tx(sb_bt, min_tx);
            int min_rx = nb_bt->n_min_rx ? nb_bt->min_rx[0] : BFD_DEF_MINRX;
            sbrec_bfd_set_min_rx(sb_bt, min_rx);
            int d_mult = nb_bt->n_detect_mult ? nb_bt->detect_mult[0]
                                              : BFD_DEF_DETECT_MULT;
            sbrec_bfd_set_detect_mult(sb_bt, d_mult);
        } else {
            if (strcmp(bfd_e->sb_bt->status, nb_bt->status)) {
                if (!strcmp(nb_bt->status, "admin_down") ||
                    !strcmp(bfd_e->sb_bt->status, "admin_down")) {
                    sbrec_bfd_set_status(bfd_e->sb_bt, nb_bt->status);
                } else {
                    nbrec_bfd_set_status(nb_bt, bfd_e->sb_bt->status);
                }
            }

            build_bfd_update_sb_conf(nb_bt, bfd_e->sb_bt);
            if (op->sb->chassis && !strcmp(op->sb->chassis->name,
                                           bfd_e->sb_bt->chassis_name)) {
                sbrec_bfd_set_chassis_name(bfd_e->sb_bt,
                                           op->sb->chassis->name);
            }
        }

        sset_add(bfd_ports, nb_bt->logical_port);
        bfd_e->stale = false;
    }

    HMAP_FOR_EACH_POP (bfd_e, hmap_node, &sync_bfd_connections) {
        if (bfd_e->stale && bfd_e->sb_bt) {
            sbrec_bfd_delete(bfd_e->sb_bt);
        }
        bfd_erase_entry(bfd_e);
    }
    hmap_destroy(&sync_bfd_connections);

    bitmap_free(bfd_src_ports);
}

void
build_bfd_map(const struct nbrec_bfd_table *nbrec_bfd_table,
              const struct sbrec_bfd_table *sbrec_bfd_table,
              struct hmap *bfd_connections)
{
    struct bfd_entry *bfd_e;

    /* align bfd_map to sb db */
    const struct sbrec_bfd *sb_bt;
    SBREC_BFD_TABLE_FOR_EACH (sb_bt, sbrec_bfd_table) {
        bfd_e = bfd_port_lookup(bfd_connections, sb_bt->logical_port,
                                sb_bt->dst_ip);
        if (!bfd_e) {
            bfd_e = bfd_alloc_entry(bfd_connections, sb_bt->logical_port,
                                    sb_bt->dst_ip,  sb_bt->status);
        }
        bfd_e->sb_bt = sb_bt;
    }

    const struct nbrec_bfd *nb_bt;
    NBREC_BFD_TABLE_FOR_EACH (nb_bt, nbrec_bfd_table) {
        bfd_e = bfd_port_lookup(bfd_connections, nb_bt->logical_port,
                                nb_bt->dst_ip);
        if (!bfd_e) {
            /* brand new entry. */
            bfd_e = bfd_alloc_entry(bfd_connections, nb_bt->logical_port,
                                    nb_bt->dst_ip, "admin_down");
        }
        bfd_e->nb_bt = nb_bt;
    }
}

void
build_ic_learned_svc_monitors_map(
    struct hmap *ic_learned_svc_monitors_map,
    struct ovsdb_idl_index *sbrec_service_monitor_by_learned_type)
{
    struct sbrec_service_monitor *key;

    key = sbrec_service_monitor_index_init_row(
        sbrec_service_monitor_by_learned_type);

    sbrec_service_monitor_index_set_ic_learned(key, true);

    const struct sbrec_service_monitor *sbrec_mon;
    SBREC_SERVICE_MONITOR_FOR_EACH_EQUAL (sbrec_mon, key,
        sbrec_service_monitor_by_learned_type) {
        uint32_t hash = sbrec_mon->port;
        hash = hash_string(sbrec_mon->ip, hash);
        hash = hash_string(sbrec_mon->logical_port, hash);
        struct service_monitor_info *mon_info = xzalloc(sizeof *mon_info);
        mon_info->sbrec_mon = sbrec_mon;
        mon_info->required = true;
        hmap_insert(ic_learned_svc_monitors_map,
                    &mon_info->hmap_node, hash);
    }

    sbrec_service_monitor_index_destroy_row(key);
}

/* Returns a string of the IP address of the router port 'op' that
 * overlaps with 'ip_s".  If one is not found, returns NULL.
 *
 * The caller must not free the returned string. */
const char *
lrp_find_member_ip(const struct ovn_port *op, const char *ip_s)
{
    return find_lport_address(&op->lrp_networks, ip_s);
}

/* Returns true if the output port to be used for forwarding traffic through
 * this policy could be determined.  Stores a pointer to the output port
 * in 'p_output_port' and a pointer to the router IP address to be used for
 * this policy, in 'p_lrp_addr_s'. */
static bool
find_policy_outport(struct ovn_datapath *od, const struct hmap *lr_ports,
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
        if (!find_route_outport(lr_ports, policy->output_port->name,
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

static bool check_bfd_state(const struct nbrec_logical_router_policy *rule,
                            struct ovn_port *out_port, const char *nexthop,
                            const struct hmap *bfd_connections,
                            struct hmap *bfd_active_connections)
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

        struct bfd_entry *bfd_e = bfd_port_lookup(bfd_connections,
                                                  nb_bt->logical_port,
                                                  nb_bt->dst_ip);
        if (!bfd_e) {
            continue;
        }

        /* This route policy is linked to an active bfd session. */
        struct bfd_entry *bfd_rp = bfd_port_lookup(bfd_active_connections,
                                                   nb_bt->logical_port,
                                                   nb_bt->dst_ip);
        if (!bfd_rp) {
            bfd_rp = bfd_alloc_entry(bfd_active_connections,
                                     nb_bt->logical_port, nb_bt->dst_ip,
                                     bfd_e->status);
        }

        if (!strcmp(bfd_e->status, "admin_down")) {
            bfd_set_status(bfd_rp, "down");
        }

        return strcmp(bfd_rp->status, "down");
    }

    return true;
}

static void
build_routing_policy_flow(struct lflow_table *lflows, struct ovn_datapath *od,
                          const struct hmap *lr_ports, struct route_policy *rp,
                          const struct ovsdb_idl_row *stage_hint,
                          struct lflow_ref *lflow_ref)
{
    const struct nbrec_logical_router_policy *rule = rp->rule;
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    if (!strcmp(rule->action, "reroute")) {
        ovs_assert(rule->n_nexthops <= 1);

        if (!rp->n_valid_nexthops) {
            return;
        }

        char *nexthop = rp->valid_nexthops[0];
        bool is_ipv4 = strchr(nexthop, '.') ? true : false;
        const char *lrp_addr_s = NULL;
        struct ovn_port *out_port = NULL;

        if (!find_policy_outport(od, lr_ports, rule, nexthop, is_ipv4,
                                 &lrp_addr_s, &out_port)) {
            return;
        }

        uint32_t pkt_mark = smap_get_uint(&rule->options, "pkt_mark", 0);
        if (pkt_mark) {
            ds_put_format(&actions, "pkt.mark = %u; ", pkt_mark);
        }

        ds_put_format(&actions, "%s = %s; "
                      "%s = %s; "
                      "eth.src = %s; "
                      "outport = %s; "
                      "flags.loopback = 1; "
                      REG_ECMP_GROUP_ID" = 0; "
                      REGBIT_NEXTHOP_IS_IPV4" = %d; "
                      "next;",
                      is_ipv4 ? REG_NEXT_HOP_IPV4 : REG_NEXT_HOP_IPV6,
                      nexthop,
                      is_ipv4 ? REG_SRC_IPV4 : REG_SRC_IPV6,
                      lrp_addr_s,
                      out_port->lrp_networks.ea_s,
                      out_port->json_key,
                      is_ipv4);
    } else if (!strcmp(rule->action, "jump")) {
        ds_put_format(&actions, REG_POLICY_CHAIN_ID
                      "=%d; next(pipeline=ingress, table=%d);",
                      rp->jump_chain_id,
                      ovn_stage_get_table(S_ROUTER_IN_POLICY));
    } else if (!strcmp(rule->action, "drop")) {
        ds_put_cstr(&actions, debug_drop_action());
    } else if (!strcmp(rule->action, "allow")) {
        uint32_t pkt_mark = smap_get_uint(&rule->options, "pkt_mark", 0);
        if (pkt_mark) {
            ds_put_format(&actions, "pkt.mark = %u; ", pkt_mark);
        }
        ds_put_cstr(&actions, REG_ECMP_GROUP_ID" = 0; next;");
    }

    if (rp->chain_id == -1) {
        ds_put_format(&match, "%s", rule->match);
    } else {
        ds_put_format(&match, REG_POLICY_CHAIN_ID" == %d && (%s)",
                      rp->chain_id, rule->match);
    }

    ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY, rule->priority,
                 ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                 WITH_HINT(stage_hint));
    ds_destroy(&match);
    ds_destroy(&actions);
}

static void
build_ecmp_routing_policy_flows(struct lflow_table *lflows,
                                struct ovn_datapath *od,
                                const struct hmap *lr_ports,
                                struct route_policy *rp,
                                uint16_t ecmp_group_id,
                                struct lflow_ref *lflow_ref)
{
    bool nexthops_is_ipv4 = true;
    const struct nbrec_logical_router_policy *rule = rp->rule;
    ovs_assert(rule->n_nexthops > 1);

    /* Check that all the nexthops belong to the same addr family before
     * adding logical flows. */
    for (uint16_t i = 0; i < rp->n_valid_nexthops; i++) {
        bool is_ipv4 = strchr(rp->valid_nexthops[i], '.') ? true : false;

        if (i == 0) {
            nexthops_is_ipv4 = is_ipv4;
        }

        if (is_ipv4 != nexthops_is_ipv4) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_WARN_RL(&rl, "nexthop [%s] of the router policy with "
                         "the match [%s] do not belong to the same address "
                         "family as other next hops",
                         rp->valid_nexthops[i], rule->match);
            return;
        }
    }

    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    for (size_t i = 0; i < rp->n_valid_nexthops; i++) {
        bool is_ipv4 = strchr(rp->valid_nexthops[i], '.') ? true : false;
        const char *lrp_addr_s = NULL;
        struct ovn_port *out_port = NULL;

        if (!find_policy_outport(od, lr_ports, rule, rp->valid_nexthops[i],
                                 is_ipv4, &lrp_addr_s, &out_port)) {
            goto cleanup;
        }

        ds_clear(&actions);
        uint32_t pkt_mark = smap_get_uint(&rule->options, "pkt_mark", 0);
        if (pkt_mark) {
            ds_put_format(&actions, "pkt.mark = %u; ", pkt_mark);
        }


        ds_put_format(&actions, "%s = %s; "
                      "%s = %s; "
                      "eth.src = %s; "
                      "outport = %s; "
                      "flags.loopback = 1; "
                      REGBIT_NEXTHOP_IS_IPV4" = %d; "
                      "next;",
                      is_ipv4 ? REG_NEXT_HOP_IPV4 : REG_NEXT_HOP_IPV6,
                      rp->valid_nexthops[i],
                      is_ipv4 ? REG_SRC_IPV4 : REG_SRC_IPV6,
                      lrp_addr_s,
                      out_port->lrp_networks.ea_s,
                      out_port->json_key,
                      is_ipv4);

        ds_clear(&match);
        ds_put_format(&match, REG_ECMP_GROUP_ID" == %"PRIu16" && "
                      REG_ECMP_MEMBER_ID" == %"PRIuSIZE,
                      ecmp_group_id, i + 1);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY_ECMP, 100,
                      ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                      WITH_HINT(&rule->header_));
    }

    ds_clear(&actions);
    if (rp->n_valid_nexthops > 1) {
        ds_put_format(&actions, "%s = %"PRIu16
                      "; %s = select(", REG_ECMP_GROUP_ID, ecmp_group_id,
                      REG_ECMP_MEMBER_ID);

        for (size_t i = 0; i < rp->n_valid_nexthops; i++) {
            if (i > 0) {
                ds_put_cstr(&actions, ", ");
            }

            ds_put_format(&actions, "%"PRIuSIZE, i + 1);
        }
        ds_put_cstr(&actions, ");");
    } else {
        ds_put_format(&actions, "%s = %"PRIu16
                      "; %s = 1; next;", REG_ECMP_GROUP_ID,
                      ecmp_group_id, REG_ECMP_MEMBER_ID);
    }
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY, rule->priority, rule->match,
                  ds_cstr(&actions), lflow_ref, WITH_HINT(&rule->header_));
cleanup:
    ds_destroy(&match);
    ds_destroy(&actions);
}

static uint32_t
route_table_add(struct simap *route_tables, const char *route_table_name)
{
    /* route table ids start from 1 */
    uint32_t rtb_id = simap_count(route_tables) + 1;

    if (rtb_id == UINT16_MAX) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "too many route tables for Logical Router.");
        return 0;
    }

    if (!simap_put(route_tables, route_table_name, rtb_id)) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "Route table id unexpectedly appeared");
    }

    return rtb_id;
}

uint32_t
get_route_table_id(struct simap *route_tables, const char *route_table_name)
{
    if (!route_table_name || !route_table_name[0]) {
        return 0;
    }

    uint32_t rtb_id = simap_get(route_tables, route_table_name);
    if (!rtb_id) {
        rtb_id = route_table_add(route_tables, route_table_name);
    }

    return rtb_id;
}

static void
build_route_table_lflow(struct ovn_port *op, struct lflow_table *lflows,
                        struct simap *route_tables,
                        struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    const char *route_table_name = smap_get(&op->nbrp->options, "route_table");
    uint32_t rtb_id = get_route_table_id(route_tables, route_table_name);
    if (!rtb_id || is_transit_router_port(op)) {
        return;
    }

    ds_put_format(&match, "inport == %s", op->json_key);
    ds_put_format(&actions, "%s = %d; next;",
                  REG_ROUTE_TABLE_ID, rtb_id);

    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_ROUTING_PRE, 100,
                  ds_cstr(&match), ds_cstr(&actions), lflow_ref);

    ds_destroy(&match);
    ds_destroy(&actions);
}

static uint32_t
route_hash(const struct parsed_route *route)
{
    return hash_bytes(&route->prefix, sizeof route->prefix,
                      (uint32_t)route->plen);
}

static bool
find_static_route_outport(const struct ovn_datapath *od,
    const struct hmap *lr_ports,
    const struct nbrec_logical_router_static_route *route, bool is_ipv4,
    const char **p_lrp_addr_s, struct ovn_port **p_out_port);

/* Parse and validate the route. Return the parsed route if successful.
 * Otherwise return NULL. */

struct parsed_route *
parsed_route_lookup(struct hmap *routes, size_t hash,
                    struct parsed_route *new_pr)
{
    struct parsed_route *pr;
    HMAP_FOR_EACH_WITH_HASH (pr, key_node, hash, routes) {
        if (pr->plen != new_pr->plen) {
            continue;
        }

        if (pr->source != new_pr->source) {
            continue;
        }

        /* Check if both parsed_route have nexthop set to NULL or non-NULL. */
        if ((pr->nexthop == NULL && new_pr->nexthop != NULL)
            || (pr->nexthop != NULL && new_pr->nexthop == NULL)) {
            continue;
        }

        if (pr->nexthop && !ipv6_addr_equals(pr->nexthop, new_pr->nexthop)) {
            continue;
        }

        if (!ipv6_addr_equals(&pr->prefix, &new_pr->prefix)) {
            continue;
        }

        if (pr->is_src_route != new_pr->is_src_route) {
            continue;
        }

        if (pr->route_table_id != new_pr->route_table_id) {
            continue;
        }

        if (pr->source_hint != new_pr->source_hint) {
            continue;
        }

        if (pr->ecmp_symmetric_reply != new_pr->ecmp_symmetric_reply) {
            continue;
        }

        if (pr->override_connected != new_pr->override_connected) {
            continue;
        }

        if (pr->is_discard_route != new_pr->is_discard_route) {
            continue;
        }

        if (pr->out_port != new_pr->out_port) {
            continue;
        }

        if (!nullable_string_is_equal(pr->lrp_addr_s,
                                      new_pr->lrp_addr_s)) {
            continue;
        }

        if (pr->od != new_pr->od) {
            continue;
        }

        if (!sset_equals(&pr->ecmp_selection_fields,
                         &new_pr->ecmp_selection_fields)) {
            continue;
        }

        if (pr->tracked_port != new_pr->tracked_port) {
            continue;
        }

        if (pr->dynamic_routing_advertise !=
            new_pr->dynamic_routing_advertise) {
            continue;
        }

        return pr;
    }

    return NULL;
}

static struct parsed_route *
parsed_route_init(const struct ovn_datapath *od,
                  struct in6_addr *nexthop,
                  const struct in6_addr prefix,
                  unsigned int plen,
                  bool is_discard_route,
                  const char *lrp_addr_s,
                  const struct ovn_port *out_port,
                  uint32_t route_table_id,
                  bool is_src_route,
                  bool ecmp_symmetric_reply,
                  bool override_connected,
                  const struct sset *ecmp_selection_fields,
                  enum route_source source,
                  bool dynamic_routing_advertise,
                  const struct ovn_port *tracked_port,
                  const struct ovsdb_idl_row *source_hint)
{

    struct parsed_route *new_pr = xzalloc(sizeof *new_pr);

    new_pr->prefix = prefix;
    new_pr->plen = plen;
    new_pr->nexthop = nexthop;
    new_pr->route_table_id = route_table_id;
    new_pr->is_src_route = is_src_route;
    new_pr->od = od;
    new_pr->ecmp_symmetric_reply = ecmp_symmetric_reply;
    new_pr->override_connected = override_connected;
    new_pr->is_discard_route = is_discard_route;
    new_pr->lrp_addr_s = nullable_xstrdup(lrp_addr_s);
    new_pr->out_port = out_port;
    new_pr->tracked_port = tracked_port;
    new_pr->dynamic_routing_advertise = dynamic_routing_advertise;
    new_pr->source = source;
    if (ecmp_selection_fields) {
        sset_clone(&new_pr->ecmp_selection_fields, ecmp_selection_fields);
    } else {
        sset_init(&new_pr->ecmp_selection_fields);
    }
    new_pr->source_hint = source_hint;

    return new_pr;
}

/* Returns an independent clone of the provided parsed_route. The returned
 * parsed_route will need to be freed using parsed_route_free. */
struct parsed_route *
parsed_route_clone(const struct parsed_route *pr)
{
    struct in6_addr *nexthop = NULL;
    if (pr->nexthop) {
        nexthop = xmemdup(pr->nexthop, sizeof *pr->nexthop);
    }

    struct parsed_route *new_pr = parsed_route_init(
        pr->od, nexthop, pr->prefix, pr->plen, pr->is_discard_route,
        pr->lrp_addr_s, pr->out_port, pr->route_table_id, pr->is_src_route,
        pr->ecmp_symmetric_reply, pr->override_connected,
        &pr->ecmp_selection_fields, pr->source, pr->dynamic_routing_advertise,
        pr->tracked_port, pr->source_hint);

    new_pr->hash = pr->hash;
    return new_pr;
}

/* Searches for a parsed_route in a hmap based on source and
 * source_hint. */
struct parsed_route *
parsed_route_lookup_by_source(enum route_source source,
                              const struct ovsdb_idl_row *source_hint,
                              const struct hmap *routes)
{
    size_t hash = uuid_hash(&source_hint->uuid);
    struct parsed_route *route;
    HMAP_FOR_EACH_WITH_HASH (route, key_node, hash, routes) {
        if (route->source == source &&
                uuid_equals(&route->source_hint->uuid,
                            &source_hint->uuid)) {
            return route;
        }
    }
    return NULL;
}

/* This hash needs to be equal to the one used in
 * build_route_flows_for_lrouter to iterate over all routes of a datapath.
 * This is distinct from route_hash which is stored in parsed_route->hash. */
size_t
parsed_route_hash(const struct parsed_route *pr) {
    return uuid_hash(&pr->source_hint->uuid);
}

void
parsed_route_free(struct parsed_route *pr) {
    if (!pr) {
        return;
    }
    free(pr->lrp_addr_s);
    free(pr->nexthop);
    sset_destroy(&pr->ecmp_selection_fields);
    free(pr);
}

/* Adds a parsed_route to the provided routes hmap if it is not already
 * in there.
 * Takes ownership of the provided nexthop. All other parameters are cloned.
 * Elements of the routes hmap need to be freed using parsed_route_free. */
struct parsed_route *
parsed_route_add(const struct ovn_datapath *od,
                 struct in6_addr *nexthop,
                 const struct in6_addr *prefix,
                 unsigned int plen,
                 bool is_discard_route,
                 const char *lrp_addr_s,
                 const struct ovn_port *out_port,
                 uint32_t route_table_id,
                 bool is_src_route,
                 bool ecmp_symmetric_reply,
                 bool override_connected,
                 const struct sset *ecmp_selection_fields,
                 enum route_source source,
                 bool dynamic_routing_advertise,
                 const struct ovsdb_idl_row *source_hint,
                 const struct ovn_port *tracked_port,
                 struct hmap *routes)
{

    struct parsed_route *new_pr
        = parsed_route_init(od, nexthop, *prefix, plen, is_discard_route,
                            lrp_addr_s, out_port, route_table_id,
                            is_src_route, ecmp_symmetric_reply,
                            override_connected, ecmp_selection_fields,
                            source, dynamic_routing_advertise,
                            tracked_port, source_hint);

    new_pr->hash = route_hash(new_pr);

    size_t hash = parsed_route_hash(new_pr);
    struct parsed_route *pr = parsed_route_lookup(routes, hash, new_pr);
    if (!pr) {
        hmap_insert(routes, &new_pr->key_node, hash);
        return new_pr;
    } else {
        parsed_route_free(new_pr);
        return pr;
    }
}

struct parsed_route *
parsed_routes_add_static(const struct ovn_datapath *od,
                         const struct hmap *lr_ports,
                         const struct nbrec_logical_router_static_route *route,
                         const struct hmap *bfd_connections,
                         struct hmap *routes, struct simap *route_tables,
                         struct hmap *bfd_active_connections)
{
    /* Verify that the next hop is an IP address with an all-ones mask. */
    struct in6_addr *nexthop = NULL;
    unsigned int plen;
    bool is_discard_route = !strcmp(route->nexthop, "discard");
    bool valid_nexthop = route->nexthop[0] && !is_discard_route;
    if (valid_nexthop) {
        nexthop = xmalloc(sizeof *nexthop);
        if (!ip46_parse_cidr(route->nexthop, nexthop, &plen)) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_WARN_RL(&rl, "bad 'nexthop' %s in static route "
                         UUID_FMT, route->nexthop,
                         UUID_ARGS(&route->header_.uuid));
            free(nexthop);
            return NULL;
        }

        if ((IN6_IS_ADDR_V4MAPPED(nexthop) && plen != 32) ||
            (!IN6_IS_ADDR_V4MAPPED(nexthop) && plen != 128)) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_WARN_RL(&rl, "bad next hop mask %s in static route "
                         UUID_FMT, route->nexthop,
                         UUID_ARGS(&route->header_.uuid));
            free(nexthop);
            return NULL;
        }
    }

    /* Parse ip_prefix */
    struct in6_addr prefix;
    if (!ip46_parse_cidr(route->ip_prefix, &prefix, &plen)) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "bad 'ip_prefix' %s in static route "
                     UUID_FMT, route->ip_prefix,
                     UUID_ARGS(&route->header_.uuid));
        free(nexthop);
        return NULL;
    }

    /* Verify that ip_prefix and nexthop are on the same network. */
    const char *lrp_addr_s = NULL;
    struct ovn_port *out_port = NULL;
    if (!is_discard_route &&
        !find_static_route_outport(od, lr_ports, route,
                                   nexthop ? IN6_IS_ADDR_V4MAPPED(nexthop)
                                   : IN6_IS_ADDR_V4MAPPED(&prefix),
                                   &lrp_addr_s, &out_port)) {
        free(nexthop);
        return NULL;
    }

    const struct nbrec_bfd *nb_bt = route->bfd;
    if (nb_bt && !strcmp(nb_bt->dst_ip, route->nexthop)) {
        struct bfd_entry *bfd_e = bfd_port_lookup(bfd_connections,
                                                  nb_bt->logical_port,
                                                  nb_bt->dst_ip);
        if (!bfd_e) {
            free(nexthop);
            return NULL;
        }

        /* This static route is linked to an active bfd session. */
        struct bfd_entry *bfd_sr = bfd_port_lookup(bfd_active_connections,
                                                   nb_bt->logical_port,
                                                   nb_bt->dst_ip);
        if (!bfd_sr) {
            bfd_sr = bfd_alloc_entry(bfd_active_connections,
                                     nb_bt->logical_port, nb_bt->dst_ip,
                                     bfd_e->status);
        }

        if (!strcmp(bfd_e->status, "admin_down")) {
            bfd_set_status(bfd_sr, "down");
        }

        if (!strcmp(bfd_sr->status, "down")) {
            free(nexthop);
            return NULL;
        }
    }

    struct sset ecmp_selection_fields =
        SSET_INITIALIZER(&ecmp_selection_fields);

    /* If tp_src or tp_dst is included in the selection_fields, implicitly
     * include match on ip_proto. */
    if (route->n_selection_fields) {
        struct sset field_set = SSET_INITIALIZER(&field_set);
        for (size_t i = 0; i < route->n_selection_fields; i++) {
            char *field = route->selection_fields[i];
            if (!strcmp(field, "tp_src") || !strcmp(field, "tp_dst")) {
                sset_add(&field_set, "ip_proto");
            }
            sset_add(&field_set, field);
        }
        sset_clone(&ecmp_selection_fields, &field_set);
        sset_destroy(&field_set);
    }

    uint32_t route_table_id = get_route_table_id(route_tables,
                                        route->route_table);
    bool is_src_route = (route->policy && !strcmp(route->policy, "src-ip"));
    bool ecmp_symmetric_reply = smap_get_bool(&route->options,
                                         "ecmp_symmetric_reply",
                                         false);
    bool override_connected = smap_get_bool(&route->options,
                                            ROUTE_OVERRIDE_CONNECTED, false);

    const char *origin = smap_get_def(&route->options, "origin", "");
    enum route_source source;
    if (!strcmp(origin, ROUTE_ORIGIN_CONNECTED)) {
        source = ROUTE_SOURCE_CONNECTED;
    } else if (!strcmp(origin, ROUTE_ORIGIN_CONNECTED_DYNAMIC)) {
        source = ROUTE_SOURCE_IC_DYNAMIC;
    } else {
        source = ROUTE_SOURCE_STATIC;
    }

    bool dynamic_routing_advertise = smap_get_bool(&route->options,
                                                   "dynamic-routing-advertise",
                                                   true);
    struct parsed_route *pr = parsed_route_add(od, nexthop, &prefix, plen,
                                               is_discard_route, lrp_addr_s,
                                               out_port, route_table_id,
                                               is_src_route,
                                               ecmp_symmetric_reply,
                                               override_connected,
                                               &ecmp_selection_fields, source,
                                               dynamic_routing_advertise,
                                               &route->header_, NULL, routes);
    sset_destroy(&ecmp_selection_fields);
    return pr;
}

static void
parsed_routes_add_connected(const struct ovn_datapath *od,
                            const struct ovn_port *op,
                            struct hmap *routes)
{
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        const struct ipv4_netaddr *addr = &op->lrp_networks.ipv4_addrs[i];
        struct in6_addr prefix;

        in6_addr_set_mapped_ipv4(&prefix, addr->network);
        parsed_route_add(od, NULL, &prefix, addr->plen,
                         false, addr->addr_s, op, 0, false, false,
                         false, NULL, ROUTE_SOURCE_CONNECTED,
                         true, &op->nbrp->header_, NULL, routes);
    }

    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        const struct ipv6_netaddr *addr = &op->lrp_networks.ipv6_addrs[i];

        parsed_route_add(od, NULL, &addr->network, addr->plen, false,
                         addr->addr_s, op, 0, false, false, false,
                         NULL, ROUTE_SOURCE_CONNECTED, true,
                         &op->nbrp->header_, NULL, routes);
    }
}

void
build_parsed_routes(const struct ovn_datapath *od, const struct hmap *lr_ports,
                    const struct hmap *bfd_connections, struct hmap *routes,
                    struct simap *route_tables,
                    struct hmap *bfd_active_connections)
{
    for (size_t i = 0; i < od->nbr->n_static_routes; i++) {
        parsed_routes_add_static(od, lr_ports, od->nbr->static_routes[i],
                                 bfd_connections, routes, route_tables,
                                 bfd_active_connections);
    }

    const struct ovn_port *op;
    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        parsed_routes_add_connected(od, op, routes);
    }
}

static char *
build_route_prefix_s(const struct in6_addr *prefix, unsigned int plen)
{
    char *prefix_s;
    if (IN6_IS_ADDR_V4MAPPED(prefix)) {
        prefix_s = xasprintf(IP_FMT, IP_ARGS(in6_addr_get_mapped_ipv4(prefix) &
                                             be32_prefix_mask(plen)));
    } else {
        struct in6_addr mask = ipv6_create_mask(plen);
        struct in6_addr network = ipv6_addr_bitand(prefix, &mask);
        prefix_s = xmalloc(INET6_ADDRSTRLEN);
        inet_ntop(AF_INET6, &network, prefix_s, INET6_ADDRSTRLEN);
    }
    return prefix_s;
}

static int
get_route_offset(enum route_source source,
                 bool override_connected)
{
    switch (source) {
    case ROUTE_SOURCE_CONNECTED:
    case ROUTE_SOURCE_IC_DYNAMIC:
        return override_connected
               ? ROUTE_PRIO_OFFSET_IC_LEARNED_CONNECTED_WITH_TABLEID
               : ROUTE_PRIO_OFFSET_CONNECTED;

    case ROUTE_SOURCE_STATIC:
        return override_connected
               ? ROUTE_PRIO_OFFSET_PRIORITY_STATIC
               : ROUTE_PRIO_OFFSET_STATIC;

    case ROUTE_SOURCE_NAT:
    case ROUTE_SOURCE_LB:
        /* Priority offset for forwarding routes installed by
         * redistribute={lb,nat}. Placed above LEARNED so dynamically
         * learned routes for the same prefix cannot displace the locally
         * known nexthop, and below STATIC so operator-installed routes
         * still win. */
        return ROUTE_PRIO_OFFSET_REDISTRIBUTE;

    case ROUTE_SOURCE_LEARNED:
        return ROUTE_PRIO_OFFSET_LEARNED;

    /* connected-as-host advertisements don't produce forwarding routes. */
    case ROUTE_SOURCE_CONNECTED_AS_HOST:
    default:
        OVS_NOT_REACHED();
    }
}

static uint16_t
calc_priority(int plen,
              enum route_source source,
              bool override_connected,
              bool is_src_route,
              bool has_protocol_match)
{
    int priority = is_src_route ? 0 :
                   get_route_offset(source, override_connected);

    priority += (plen * ROUTE_PRIO_OFFSET_MULTIPLIER) + has_protocol_match;

    return priority + ROUTE_PRIO_BASE_SHIFT;
}

bool
find_route_outport(const struct hmap *lr_ports, const char *output_port,
                   const char *route_type, const char *route_desc,
                   const char *nexthop, bool is_ipv4,
                   bool force_out_port,
                   struct ovn_port **out_port, const char **lrp_addr_s)
{
    *out_port = ovn_port_find(lr_ports, output_port);
    if (!*out_port) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "Bad out port %s for %s %s",
                     output_port, route_type, route_desc);
        return false;
    }
    if (nexthop[0]) {
        *lrp_addr_s = lrp_find_member_ip(*out_port, nexthop);
    }
    if (!*lrp_addr_s) {
        if (!force_out_port) {
            return false;
        }
        /* There are no IP networks configured on the router's port via
         * which 'route->nexthop' is theoretically reachable.  But since
         * 'out_port' has been specified, we honor it by trying to reach
         * 'route->nexthop' via the first IP address of 'out_port'.
         * (There are cases, e.g in GCE, where each VM gets a /32 IP
         * address and the default gateway is still reachable from it.) */
        if (is_ipv4) {
            if ((*out_port)->lrp_networks.n_ipv4_addrs) {
                *lrp_addr_s = (*out_port)->lrp_networks.ipv4_addrs[0].addr_s;
            }
        } else {
            if ((*out_port)->lrp_networks.n_ipv6_addrs) {
                *lrp_addr_s = (*out_port)->lrp_networks.ipv6_addrs[0].addr_s;
            }
        }
    }
    return true;
}

/* Output: p_lrp_addr_s and p_out_port. */
static bool
find_static_route_outport(const struct ovn_datapath *od,
    const struct hmap *lr_ports,
    const struct nbrec_logical_router_static_route *route, bool is_ipv4,
    const char **p_lrp_addr_s, struct ovn_port **p_out_port)
{
    const char *lrp_addr_s = NULL;
    struct ovn_port *out_port = NULL;
    if (route->output_port) {
        /* XXX: we should be able to use &od->ports instead of lr_ports. */
        if (!find_route_outport(lr_ports, route->output_port,
                                "static route", route->ip_prefix,
                                route->nexthop, is_ipv4, true, &out_port,
                                &lrp_addr_s)) {
            return false;
        }
    } else {
        /* output_port is not specified, find the
         * router port matching the next hop. */
        HMAP_FOR_EACH (out_port, dp_node, &od->ports) {
            if (route->nexthop[0]) {
                lrp_addr_s = lrp_find_member_ip(out_port, route->nexthop);
            }
            if (lrp_addr_s) {
                break;
            }
        }
    }
    if (!out_port || !lrp_addr_s) {
        /* There is no matched out port. */
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "No path for static route %s on router %s; next hop"
                     " %s", route->ip_prefix, od->nbr->name, route->nexthop);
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

static void
add_ecmp_symmetric_reply_flows(struct lflow_table *lflows,
                               const struct ovn_datapath *od,
                               const char *port_ip,
                               bool is_ipv4_nexthop,
                               const struct ovn_port *out_port,
                               const struct parsed_route *route,
                               struct ds *route_match,
                               struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;
    struct ds ecmp_reply = DS_EMPTY_INITIALIZER;
    char *cidr = normalize_v46_prefix(&route->prefix, route->plen);

    /* If symmetric ECMP replies are enabled, then packets that arrive over
     * an ECMP route need to go through conntrack.
     */
    ds_put_format(&match, "inport == %s && ip%s.%s == %s",
                  out_port->json_key,
                  IN6_IS_ADDR_V4MAPPED(&route->prefix) ? "4" : "6",
                  route->is_src_route ? "dst" : "src",
                  cidr);
    free(cidr);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DEFRAG, 100, ds_cstr(&match),
                  "ct_next;", lflow_ref, WITH_HINT(route->source_hint));

    /* And packets that go out over an ECMP route need conntrack */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DEFRAG, 100, ds_cstr(route_match),
                  "ct_next;", lflow_ref, WITH_HINT(route->source_hint));

    /* Save src eth and inport in ct_label for packets that arrive over
     * an ECMP route.
     *
     * NOTE: we purposely are not clearing match before this
     * ds_put_cstr() call. The previous contents are needed.
     */
    ds_put_cstr(&match, " && (ct.new || ct.est)");
    ds_put_format(&actions,
            "ct_commit { ct_label.ecmp_reply_eth = eth.src; "
            "ct_mark.ecmp_reply_port = %" PRId64 ";}; "
            "next;",
            out_port->sb->tunnel_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ECMP_STATEFUL, 100, ds_cstr(&match),
                  ds_cstr(&actions), lflow_ref, WITH_HINT(route->source_hint));

    /* Bypass ECMP selection if we already have ct_label information
     * for where to route the packet.
     */
    ds_put_format(&ecmp_reply,
                  "ct_mark.ecmp_reply_port == %"PRId64,
                  out_port->sb->tunnel_key);
    ds_clear(&match);
    ds_put_format(&match, "%s && %s", ds_cstr(&ecmp_reply),
                  ds_cstr(route_match));
    ds_clear(&actions);
    ds_put_format(&actions, "ip.ttl--; flags.loopback = 1; "
                  "eth.src = %s; ",
                  out_port->lrp_networks.ea_s);
    if (port_ip) {
        ds_put_format(&actions, "%s = %s; ",
                      is_ipv4_nexthop ? REG_SRC_IPV4 : REG_SRC_IPV6,
                      port_ip);
    }
    ds_put_format(&actions, "outport = %s; next;",
                  out_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10300, ds_cstr(&match),
                  ds_cstr(&actions), lflow_ref, WITH_HINT(route->source_hint));

    /* Egress reply traffic for symmetric ECMP routes skips router policies. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY, 65535, ds_cstr(&ecmp_reply),
                  "next;", lflow_ref, WITH_HINT(route->source_hint));

    /* Use REG_ECMP_ETH_FULL to pass the eth field from ct_label to eth.dst to
     * avoid masked access to ct_label. Otherwise it may prevent OVS flow
     * HW offloading to work for some NICs because masked-access of ct_label is
     * not supported on those NICs due to HW limitations.
     *
     * Use push/pop to save the value of the register before using it and
     * restore it immediately afterwards, so that the use of the register is
     * temporary and doesn't interfere with other stages. */
    const char *action = "push(" REG_ECMP_ETH_FULL "); "
                         REG_ECMP_ETH_FULL " = ct_label;"
                         " eth.dst = " REG_ECMP_ETH_FIELD ";"
                         " pop(" REG_ECMP_ETH_FULL "); next;";
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 200,
                  ds_cstr(&ecmp_reply), action, lflow_ref,
                  WITH_HINT(route->source_hint));

    ds_destroy(&match);
    ds_destroy(&actions);
    ds_destroy(&ecmp_reply);
}

static void
build_ecmp_route_flow(struct lflow_table *lflows,
                      const struct ovn_datapath *od,
                      struct ecmp_groups_node *eg, struct lflow_ref *lflow_ref,
                      const char *protocol)

{
    bool is_ipv4_prefix = IN6_IS_ADDR_V4MAPPED(&eg->prefix);
    uint16_t priority;
    const struct ecmp_route_list_node *er;
    struct ds route_match = DS_EMPTY_INITIALIZER;

    char *prefix_s = build_route_prefix_s(&eg->prefix, eg->plen);

    if (eg->route_table_id || eg->source == ROUTE_SOURCE_STATIC
        || eg->source == ROUTE_SOURCE_LEARNED) {
        ds_put_format(&route_match, "%s == %d && ", REG_ROUTE_TABLE_ID,
                      eg->route_table_id);
    }

    ds_put_format(&route_match, "ip%s.%s == %s/%d",
                  is_ipv4_prefix ? "4" : "6",
                  eg->is_src_route ? "src" : "dst",
                  prefix_s, eg->plen);

    priority = calc_priority(eg->plen, eg->source, false,
                             eg->is_src_route, protocol != NULL);
    free(prefix_s);

    struct ds actions = DS_EMPTY_INITIALIZER;
    ds_put_format(&actions, "ip.ttl--; flags.loopback = 1; %s = %"PRIu16
                  "; %s = ", REG_ECMP_GROUP_ID, eg->id, REG_ECMP_MEMBER_ID);

    if (vector_len(&eg->route_list) > 1) {
        if (protocol && !sset_is_empty(&eg->selection_fields)) {
            ds_put_format(&route_match, " && %s", protocol);
        }

        struct ds values = DS_EMPTY_INITIALIZER;
        bool is_first = true;

        VECTOR_FOR_EACH_PTR (&eg->route_list, er) {
            if (is_first) {
                is_first = false;
            } else {
                ds_put_cstr(&values, ", ");
            }
            ds_put_format(&values, "%"PRIu16, er->id);
        }

        if (!sset_is_empty(&eg->selection_fields)) {
            struct sset field_set = SSET_INITIALIZER(&field_set);
            sset_clone(&field_set, &eg->selection_fields);

            /* If tp_src and tp_dst is specified in selection_fields, replace it
             * with protocol specific src and dst port fields */
            if (sset_find_and_delete(&field_set, "tp_src") && protocol) {
                sset_add_and_free(&field_set, xasprintf("%s_src", protocol));
            }
            if (sset_find_and_delete(&field_set, "tp_dst") && protocol) {
                sset_add_and_free(&field_set, xasprintf("%s_dst", protocol));
            }

            char *hash_fields = sset_join(&field_set, ",", "");
            ds_put_format(&actions, "select(values=(%s); hash_fields=\"%s\"",
                          ds_cstr(&values), hash_fields);

            free(hash_fields);
            sset_destroy(&field_set);
        } else {
            ds_put_format(&actions, "select(%s", ds_cstr(&values));
        }
        ds_put_cstr(&actions, ");");
        ds_destroy(&values);
    } else {
        er = vector_get_ptr(&eg->route_list, 0);
        ds_put_format(&actions, "%"PRIu16"; next;", er->id);
    }

    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, priority,
                  ds_cstr(&route_match), ds_cstr(&actions),
                  lflow_ref);

    /* Add per member flow */
    struct ds match = DS_EMPTY_INITIALIZER;
    struct sset visited_ports = SSET_INITIALIZER(&visited_ports);
    VECTOR_FOR_EACH_PTR (&eg->route_list, er) {
        const struct parsed_route *route = er->route;

        ds_clear(&match);
        ds_put_format(&match, REG_ECMP_GROUP_ID" == %"PRIu16" && "
                      REG_ECMP_MEMBER_ID" == %"PRIu16,
                      eg->id, er->id);
        ds_clear(&actions);

        if (eg->has_discard_route) {
            ds_put_cstr(&actions, debug_drop_action());
            ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING_ECMP, 100,
                          ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                          WITH_HINT(route->source_hint));
            continue;
        }

        bool is_ipv4_nexthop = IN6_IS_ADDR_V4MAPPED(route->nexthop);

        /* Symmetric ECMP reply is only usable on gateway routers.
         * It is NOT usable on distributed routers with a gateway port.
         */
        if (smap_get(&od->nbr->options, "chassis") &&
            route->ecmp_symmetric_reply && sset_add(&visited_ports,
                                                    route->out_port->key)) {
            add_ecmp_symmetric_reply_flows(lflows, od, route->lrp_addr_s,
                                           is_ipv4_nexthop,
                                           route->out_port,
                                           route, &route_match,
                                           lflow_ref);
        }

        ds_put_format(&actions, "%s = ",
                      is_ipv4_nexthop ? REG_NEXT_HOP_IPV4 : REG_NEXT_HOP_IPV6);
        ipv6_format_mapped(route->nexthop, &actions);
        if (route->lrp_addr_s) {
            ds_put_format(&actions, "; %s = %s",
                          is_ipv4_nexthop ? REG_SRC_IPV4 : REG_SRC_IPV6,
                          route->lrp_addr_s);
        }
        ds_put_format(&actions,
                      "; eth.src = %s; "
                      "outport = %s; "
                      REGBIT_NEXTHOP_IS_IPV4" = %d; ",
                      route->out_port->lrp_networks.ea_s,
                      route->out_port->json_key,
                      is_ipv4_nexthop);
        if (route->ecmp_symmetric_reply) {
            ds_put_cstr(&actions, REGBIT_NEEDS_ECMP_STATEFUL_COMMIT " = 1; ");
        }
        ds_put_cstr(&actions, "next;");
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING_ECMP, 100,
                      ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                      WITH_HINT(route->source_hint));
    }
    sset_destroy(&visited_ports);
    ds_destroy(&match);
    ds_destroy(&route_match);
    ds_destroy(&actions);
}

static void
add_route(struct lflow_table *lflows, const struct ovn_datapath *od,
          const struct ovn_port *op, const char *lrp_addr_s,
          const char *network_s, int plen, const struct in6_addr *gateway,
          bool is_src_route, const uint32_t rtb_id,
          const struct sset *bfd_ports,
          const struct ovsdb_idl_row *stage_hint, bool is_discard_route,
          enum route_source source, struct lflow_ref *lflow_ref,
          bool is_ipv4_prefix, bool is_ipv4_nexthop,
          bool override_connected)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    uint16_t priority = calc_priority(plen, source, override_connected,
                                      is_src_route, false);
    const struct ovn_port *op_inport = NULL;

    /* IPv6 link-local addresses must be scoped to the local router port. */
    if (!is_ipv4_prefix) {
        struct in6_addr network;
        ovs_assert(ipv6_parse(network_s, &network));
        if (in6_is_lla(&network)) {
            op_inport = op;
        }
    }

    if (op_inport && is_transit_router_port(op_inport)) {
        return;
    }

    if (op_inport) {
        ds_put_format(&match, "inport == %s && ", op_inport->json_key);
    }
    if (rtb_id || source == ROUTE_SOURCE_STATIC ||
        source == ROUTE_SOURCE_LEARNED) {
        ds_put_format(&match, "%s == %d && ", REG_ROUTE_TABLE_ID, rtb_id);
    }

    ds_put_format(&match, "ip%s.%s == %s/%d",
                  is_ipv4_prefix ? "4" : "6",
                  is_src_route ? "src" : "dst",
                  network_s, plen);

    struct ds common_actions = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;
    if (is_discard_route) {
        ds_put_cstr(&actions, debug_drop_action());
    } else {
        ds_put_format(&common_actions, REG_ECMP_GROUP_ID" = 0; ");
        if (gateway) {
            ds_put_format(&common_actions, "%s = ",
                          is_ipv4_nexthop ? REG_NEXT_HOP_IPV4 :
                                            REG_NEXT_HOP_IPV6);
            ipv6_format_mapped(gateway, &common_actions);
        } else {
            ds_put_format(&common_actions, "%s = ip%s.dst",
                          is_ipv4_prefix ? REG_NEXT_HOP_IPV4 :
                                           REG_NEXT_HOP_IPV6,
                          is_ipv4_prefix ? "4" : "6");
        }
        if (lrp_addr_s) {
            ds_put_format(&common_actions, "; %s = %s",
                          is_ipv4_nexthop ? REG_SRC_IPV4 : REG_SRC_IPV6,
                          lrp_addr_s);
        }
        ds_put_format(&common_actions,
                      "; eth.src = %s; "
                      "outport = %s; "
                      "flags.loopback = 1; "
                      REGBIT_NEXTHOP_IS_IPV4" = %d; "
                      "next;",
                      op->lrp_networks.ea_s,
                      op->json_key,
                      is_ipv4_nexthop);
        ds_put_format(&actions, "ip.ttl--; %s", ds_cstr(&common_actions));
    }

    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, priority,
                  ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                  WITH_HINT(stage_hint));
    if (op && !is_transit_router_port(op) &&
        bfd_is_port_running(bfd_ports, op->key)) {
        /* BFD packets generated by ovn-controller are injected with their
         * logical router port set as the logical inport.  Scope this helper
         * route to that port so LRPs sharing a connected prefix do not
         * generate conflicting flows with identical matches. */
        if (!op_inport) {
            ds_put_format(&match, " && inport == %s", op->json_key);
        }
        ds_put_format(&match, " && udp.dst == 3784");
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_ROUTING, priority + 1,
                      ds_cstr(&match), ds_cstr(&common_actions), lflow_ref,
                      WITH_HINT(stage_hint));
    }
    ds_destroy(&match);
    ds_destroy(&common_actions);
    ds_destroy(&actions);
}

static void
build_route_flow(struct lflow_table *lflows, const struct ovn_datapath *od,
                 const struct parsed_route *route,
                 const struct sset *bfd_ports, struct lflow_ref *lflow_ref)
{
    bool is_ipv4_prefix = IN6_IS_ADDR_V4MAPPED(&route->prefix);
    bool is_ipv4_nexthop = route->nexthop
                           ? IN6_IS_ADDR_V4MAPPED(route->nexthop)
                           : is_ipv4_prefix;

    char *prefix_s = build_route_prefix_s(&route->prefix, route->plen);
    add_route(lflows, route->is_discard_route ? od : route->out_port->od,
              route->out_port, route->lrp_addr_s, prefix_s,
              route->plen, route->nexthop, route->is_src_route,
              route->route_table_id, bfd_ports,
              route->source_hint,
              route->is_discard_route, route->source, lflow_ref,
              is_ipv4_prefix, is_ipv4_nexthop, route->override_connected);

    free(prefix_s);
}

static void
op_put_v4_networks(struct ds *ds, const struct ovn_port *op, bool add_bcast)
{
    if (!add_bcast && op->lrp_networks.n_ipv4_addrs == 1) {
        ds_put_format(ds, "%s", op->lrp_networks.ipv4_addrs[0].addr_s);
        return;
    }

    ds_put_cstr(ds, "{");
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        ds_put_format(ds, "%s, ", op->lrp_networks.ipv4_addrs[i].addr_s);
        /* A /31 point-to-point link (RFC 3021) has no broadcast address:
         * both addresses in the range are usable hosts.  Including the
         * computed "broadcast" here would drop legitimate traffic from the
         * /31 peer, so skip it for /31 networks. */
        if (add_bcast && op->lrp_networks.ipv4_addrs[i].plen != 31) {
            ds_put_format(ds, "%s, ", op->lrp_networks.ipv4_addrs[i].bcast_s);
        }
    }
    ds_chomp(ds, ' ');
    ds_chomp(ds, ',');
    ds_put_cstr(ds, "}");
}

static void
op_put_v6_networks(struct ds *ds, const struct ovn_port *op)
{
    if (op->lrp_networks.n_ipv6_addrs == 1) {
        ds_put_format(ds, "%s", op->lrp_networks.ipv6_addrs[0].addr_s);
        return;
    }

    ds_put_cstr(ds, "{");
    for (int i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        ds_put_format(ds, "%s, ", op->lrp_networks.ipv6_addrs[i].addr_s);
    }
    ds_chomp(ds, ' ');
    ds_chomp(ds, ',');
    ds_put_cstr(ds, "}");
}


enum lrouter_nat_lb_flow_type {
    LROUTER_NAT_LB_FLOW_NORMAL = 0,
    LROUTER_NAT_LB_FLOW_SKIP_SNAT,
    LROUTER_NAT_LB_FLOW_FORCE_SNAT,
    LROUTER_NAT_LB_FLOW_MAX,
};

struct lrouter_nat_lb_flows_ctx {
    const char *new_action[LROUTER_NAT_LB_FLOW_MAX];

    struct ds *new_match;
    struct ds *undnat_match;
    struct ds *gw_redir_action;

    struct ovn_lb_vip *lb_vip;
    const struct ovn_northd_lb *lb;
    bool reject;

    int prio;

    struct lflow_table *lflows;
    const struct shash *meter_groups;
};

static inline bool
lrouter_use_common_zone(const struct ovn_datapath *od)
{
    return !od->is_gw_router && use_common_zone;
}

static void
build_lrouter_flows_for_lb_stateless(struct lrouter_nat_lb_flows_ctx *ctx,
                                     struct ovn_datapath *od,
                                     struct lflow_ref *lflow_ref,
                                     struct ovn_port *dgp,
                                     const char *meter)
{
    /* (NOTE) dnat_action: Add a new rule lr_in_dnat with backend IP
     * and port action to skip conntrack completely. It is based on
     * REG_IDX_LB_STATELESS which was calculated in lr_in_ct_extract.
     * So, if the packet has VIP IP destination and port
     * (if port was configured), it selects a backend based on
     * REG_IDX_LB_STATELESS. It works to multi-chassis and avoid to
     * sync conntrack between them.
     */
    struct ds new_action_stateless_nat = DS_EMPTY_INITIALIZER;
    struct ds new_match_stateless_nat = DS_EMPTY_INITIALIZER;
    if (!vector_is_empty(&ctx->lb_vip->backends) ||
        !ctx->lb_vip->empty_backend_rej) {
        ds_put_format(&new_match_stateless_nat, "is_chassis_resident(%s)",
                      dgp->cr_port->json_key);
    }

    bool ipv4 = ctx->lb_vip->address_family == AF_INET;
    const char *ip_match = ipv4 ? "ip4" : "ip6";
    ds_put_format(&new_match_stateless_nat, " && %s && %s.dst == %s",
                  ip_match, ip_match, ctx->lb_vip->vip_str);
    if (ctx->lb_vip->port_str) {
        ds_put_format(&new_match_stateless_nat,
                      " && %s && %s.dst == %s",
                      ctx->lb->proto, ctx->lb->proto,
                      ctx->lb_vip->port_str);
    }

    const struct ovn_lb_backend *backend;
    if (vector_len(&ctx->lb_vip->backends) == 1) {
        backend = vector_get_ptr(&ctx->lb_vip->backends, 0);
        ds_put_format(&new_action_stateless_nat, "%s.dst = %s; ",
                      ip_match, backend->ip_str);
        if (ctx->lb_vip->port_str) {
            ds_put_format(&new_action_stateless_nat, "%s.dst = %s; ",
                          ctx->lb->proto, backend->port_str);
        }
        ds_put_format(&new_action_stateless_nat, "next;");
        ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_DNAT, ctx->prio,
                      ds_cstr(&new_match_stateless_nat),
                      ds_cstr(&new_action_stateless_nat),
                      lflow_ref, WITH_CTRL_METER(meter),
                      WITH_HINT(&ctx->lb->nlb->header_));
    }
    size_t match_len = new_match_stateless_nat.length;
    size_t i = 0;
    VECTOR_FOR_EACH_PTR (&ctx->lb_vip->backends, backend) {
        if (vector_len(&ctx->lb_vip->backends) <= 1) {
            break;
        }
        ds_put_format(&new_match_stateless_nat, " && "
            REG_IDX_LB_STATELESS" == ""%"PRIuSIZE, i++);
        ds_put_format(&new_action_stateless_nat, "%s.dst = %s; ",
                      ip_match, backend->ip_str);
        if (ctx->lb_vip->port_str) {
            ds_put_format(&new_action_stateless_nat, "%s.dst = %s; ",
                          ctx->lb->proto, backend->port_str);
        }
        ds_put_format(&new_action_stateless_nat, "next;");
        ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_DNAT, ctx->prio,
                    ds_cstr(&new_match_stateless_nat),
                    ds_cstr(&new_action_stateless_nat),
                    lflow_ref, WITH_CTRL_METER(meter),
                    WITH_HINT(&ctx->lb->nlb->header_));
        ds_clear(&new_action_stateless_nat);
        ds_truncate(&new_match_stateless_nat, match_len);
    }

    ds_destroy(&new_match_stateless_nat);
    ds_destroy(&new_action_stateless_nat);

    if (vector_is_empty(&ctx->lb_vip->backends)) {
        return;
    }

    size_t undnat_match_len = ctx->undnat_match->length;
    struct ds snat_action = DS_EMPTY_INITIALIZER;


    /* We need to centralize the LB traffic to properly perform
     * the undnat stage.
     */
    ds_put_format(ctx->undnat_match, ") && outport == %s", dgp->json_key);
    ds_clear(ctx->gw_redir_action);
    ds_put_format(ctx->gw_redir_action, "outport = %s; next;",
                  dgp->cr_port->json_key);

    ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_GW_REDIRECT, 200,
                  ds_cstr(ctx->undnat_match), ds_cstr(ctx->gw_redir_action),
                  lflow_ref, WITH_HINT(&ctx->lb->nlb->header_));
    ds_truncate(ctx->undnat_match, undnat_match_len);

    ds_put_format(ctx->undnat_match, ") && (inport == %s || outport == %s)"
                                     " && is_chassis_resident(%s)",
                  dgp->json_key, dgp->json_key,
                  dgp->cr_port->json_key);

    /* Use the LB protocol as matching criteria for out undnat and snat when
     * creating LBs with stateless NAT. */
    ds_put_format(ctx->undnat_match, " && %s", ctx->lb->proto);

    /* undnat_action: Just follows the pipeline in the lr_out_undenat NAT rule.
     */
    ovn_lflow_add(ctx->lflows, od, S_ROUTER_OUT_UNDNAT, 120,
                  ds_cstr(ctx->undnat_match), "next;",
                  lflow_ref, WITH_HINT(&ctx->lb->nlb->header_));

    /* (NOTE) snat_action: Add a new rule lr_out_snat with LB VIP as source
     * IP action to perform stateless NAT pipeline completely when the
     * outgoing packet is redirected to a chassis that does not have an
     * active conntrack entry. Otherwise, it will not be SNATed by the
     * ct_lb_mark action because it does not refer to a valid created flow. The
     * use case for responding to a packet in different chassis is multipath
     * via ECMP. So, the LB lr_out_snat is created with a lower priority than
     * the other router pipeline entries, in this case, if the packet is not
     * SNATed by ct_lb_mark (conntrack lost), it will be SNATed by the LB
     * stateless NAT rule. Also, SNAT is performed only when the packet
     * matches the configured LB backend IPs, ports and protocols. Otherwise,
     * the packet will be forwarded without being SNATed.
     */
    if (ctx->lb_vip->port_str) {
        ds_put_format(&snat_action, "%s.src = %s; %s.src = %s; next;",
                      ip_match, ctx->lb_vip->vip_str, ctx->lb->proto,
                      ctx->lb_vip->port_str);
    } else {
        ds_put_format(&snat_action, "%s.src = %s; next;",
                      ip_match, ctx->lb_vip->vip_str);
    }
    ovn_lflow_add(ctx->lflows, od, S_ROUTER_OUT_SNAT, 160,
                  ds_cstr(ctx->undnat_match), ds_cstr(&snat_action),
                  lflow_ref, WITH_HINT(&ctx->lb->nlb->header_));

    ds_truncate(ctx->undnat_match, undnat_match_len);
    ds_destroy(&snat_action);
}

static void
build_distr_lrouter_nat_flows_for_lb(struct lrouter_nat_lb_flows_ctx *ctx,
                                     enum lrouter_nat_lb_flow_type type,
                                     struct ovn_datapath *od,
                                     struct lflow_ref *lflow_ref,
                                     struct ovn_port *dgp,
                                     bool stateless_nat)
{
    /* Store the match lengths, so we can reuse the ds buffer. */
    size_t new_match_len = ctx->new_match->length;
    size_t undnat_match_len = ctx->undnat_match->length;

    bool lb_is_centralized = !ctx->lb->is_distributed;

    /* If load balancer is distributed, then the response traffic
     * must be returned through the distributed port.*/
    const char *gw_outport = lb_is_centralized ? dgp->cr_port->json_key
                                               : dgp->json_key;

    const char *meter = NULL;

    if (ctx->reject) {
        meter = copp_meter_get(COPP_REJECT, od->nbr->copp, ctx->meter_groups);
    }

    if (stateless_nat) {
        return build_lrouter_flows_for_lb_stateless(ctx, od, lflow_ref,
                                                    dgp, meter);
    }

    if (lb_is_centralized &&
        (!vector_is_empty(&ctx->lb_vip->backends) ||
        !ctx->lb_vip->empty_backend_rej)) {
        ds_put_format(ctx->new_match, " && is_chassis_resident(%s)",
                      dgp->cr_port->json_key);
    }

    ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_DNAT, ctx->prio,
                  ds_cstr(ctx->new_match), ctx->new_action[type],
                  lflow_ref, WITH_CTRL_METER(meter),
                  WITH_HINT(&ctx->lb->nlb->header_));

    ds_truncate(ctx->new_match, new_match_len);

    if (vector_is_empty(&ctx->lb_vip->backends)) {
        return;
    }

    struct ds undnat_action = DS_EMPTY_INITIALIZER;

    switch (type) {
    case LROUTER_NAT_LB_FLOW_SKIP_SNAT:
        ds_put_cstr(&undnat_action, "flags.skip_snat_for_lb = 1; ");
        break;
    case LROUTER_NAT_LB_FLOW_FORCE_SNAT:
    case LROUTER_NAT_LB_FLOW_NORMAL:
    case LROUTER_NAT_LB_FLOW_MAX:
        break;
    }
    ds_put_cstr(&undnat_action, lrouter_use_common_zone(od)
                                ? "ct_dnat_in_czone;" : "ct_dnat;");

    /* We need to centralize the LB traffic to properly perform
     * the undnat stage.
     */
    ds_put_format(ctx->undnat_match, ") && outport == %s", dgp->json_key);
    ds_clear(ctx->gw_redir_action);
    ds_put_format(ctx->gw_redir_action,
                  "outport = %s; next;", gw_outport);

    ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_GW_REDIRECT, 200,
                  ds_cstr(ctx->undnat_match), ds_cstr(ctx->gw_redir_action),
                  lflow_ref, WITH_HINT(&ctx->lb->nlb->header_));
    ds_truncate(ctx->undnat_match, undnat_match_len);

    ds_put_format(ctx->undnat_match, ") && (inport == %s || outport == %s)",
                  dgp->json_key, dgp->json_key);

    if (lb_is_centralized) {
        ds_put_format(ctx->undnat_match, " && is_chassis_resident(%s)",
                      dgp->cr_port->json_key);
    }
    ovn_lflow_add(ctx->lflows, od, S_ROUTER_OUT_UNDNAT, 120,
                  ds_cstr(ctx->undnat_match), ds_cstr(&undnat_action),
                  lflow_ref, WITH_HINT(&ctx->lb->nlb->header_));

    ds_truncate(ctx->undnat_match, undnat_match_len);
    ds_destroy(&undnat_action);
}

static void
build_gw_lrouter_nat_flows_for_lb(struct lrouter_nat_lb_flows_ctx *ctx,
                                  enum lrouter_nat_lb_flow_type type,
                                  const struct ovn_datapaths *lr_datapaths,
                                  const unsigned long *dp_bitmap,
                                  struct lflow_ref *lflow_ref)
{
    unsigned long *dp_non_meter = NULL;
    bool build_non_meter = false;
    size_t index;
    size_t bitmap_len = ods_size(lr_datapaths);

    if (bitmap_is_all_zeros(dp_bitmap, bitmap_len)) {
        return;
    }

    if (ctx->reject) {
        dp_non_meter = bitmap_clone(dp_bitmap, bitmap_len);
        BITMAP_FOR_EACH_1 (index, bitmap_len, dp_bitmap) {
            struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps,
                                                       index);
            const char *meter;

            meter = copp_meter_get(COPP_REJECT, od->nbr->copp,
                                   ctx->meter_groups);
            if (!meter) {
                build_non_meter = true;
                continue;
            }
            bitmap_set0(dp_non_meter, index);
            ovn_lflow_add(ctx->lflows, od, S_ROUTER_IN_DNAT, ctx->prio,
                          ds_cstr(ctx->new_match), ctx->new_action[type],
                          lflow_ref, WITH_CTRL_METER(meter),
                          WITH_HINT(&ctx->lb->nlb->header_));
        }
    }
    if (!ctx->reject || build_non_meter) {
        ovn_lflow_add_with_dp_group(ctx->lflows,
                                    dp_non_meter ? dp_non_meter : dp_bitmap,
                                    ods_size(lr_datapaths), S_ROUTER_IN_DNAT,
                                    ctx->prio, ds_cstr(ctx->new_match),
                                    ctx->new_action[type], lflow_ref,
                                    WITH_HINT(&ctx->lb->nlb->header_));
    }
    bitmap_free(dp_non_meter);
}

static bool
lrouter_lb_vip_is_unsnat_ip(const struct ovn_datapath *od,
                            const struct lr_nat_record *lrnat_rec,
                            const struct ovn_lb_vip *lb_vip)
{
    const char *vip = lb_vip->vip_str;

    if (sset_contains(&lrnat_rec->external_ips, vip)) {
        return true;
    }

    /* A port-less bypass would also match replies sent to a force-SNAT
     * address and prevent them from reaching the UNSNAT flow. */
    return lb_vip->port_str
           && (lport_addresses_contains_ip(
                   &lrnat_rec->dnat_force_snat_addrs, 1, vip)
               || lport_addresses_contains_ip(
                      &lrnat_rec->lb_force_snat_addrs, 1, vip)
               || (lrnat_rec->lb_force_snat_router_ip
                   && sset_contains(&od->router_ips, vip)));
}

static void
build_lrouter_nat_flows_for_lb(
    struct ovn_lb_vip *lb_vip,
    struct ovn_lb_datapaths *lb_dps,
    struct ovn_northd_lb_vip *vips_nb,
    const struct ovn_datapaths *lr_datapaths,
    const struct lr_stateful_table *lr_stateful_table,
    struct lflow_table *lflows,
    struct ds *match, struct ds *action,
    const struct shash *meter_groups,
    const struct svc_monitors_map_data *svc_mons_data)
{
    const struct ovn_northd_lb *lb = lb_dps->lb;
    bool ipv4 = lb_vip->address_family == AF_INET;
    const char *ip_match = ipv4 ? "ip4" : "ip6";
    char *aff_action[LROUTER_NAT_LB_FLOW_MAX] = {
        [LROUTER_NAT_LB_FLOW_SKIP_SNAT]  = "flags.skip_snat_for_lb = 1; ",
        [LROUTER_NAT_LB_FLOW_FORCE_SNAT] = "flags.force_snat_for_lb = 1; ",
    };

    int prio = 110;

    struct ds skip_snat_act = DS_EMPTY_INITIALIZER;
    struct ds force_snat_act = DS_EMPTY_INITIALIZER;
    struct ds undnat_match = DS_EMPTY_INITIALIZER;
    struct ds unsnat_match = DS_EMPTY_INITIALIZER;
    struct ds gw_redir_action = DS_EMPTY_INITIALIZER;

    ds_clear(match);
    ds_clear(action);

    bool reject = build_lb_vip_actions(lb, lb_vip, vips_nb, action,
                                       lb->selection_fields,
                                       &skip_snat_act,
                                       &force_snat_act,
                                       svc_mons_data,
                                       false);

    /* Higher priority rules are added for load-balancing in DNAT
     * table.  For every match (on a VIP[:port]), we add two flows.
     * One flow is for specific matching on ct.new with an action
     * of "ct_lb_mark($targets);". The other flow is for ct.est with
     * an action of "next;".
     */
    ds_put_format(match, "ct.new && !ct.rel && %s && %s.dst == %s",
                  ip_match, ip_match, lb_vip->vip_str);
    if (lb_vip->port_str) {
        prio = 120;
        ds_put_format(match,
                      " && "REG_CT_PROTO" == %s && "REG_CT_TP_DST" == %s",
                      get_protocol_number_str(lb->proto), lb_vip->port_str);
    }

    /* Add logical flows to UNDNAT the load balanced reverse traffic in
     * the router egress pipleine stage - S_ROUTER_OUT_UNDNAT if the logical
     * router has a gateway router port associated.
     */
    ds_put_format(&undnat_match, "%s && (", ip_match);

    const struct ovn_lb_backend *backend;
    VECTOR_FOR_EACH_PTR (&lb_vip->backends, backend) {
        ds_put_format(&undnat_match, "(%s.src == %s", ip_match,
                      backend->ip_str);

        if (backend->port_str) {
            ds_put_format(&undnat_match, " && %s.src == %s) || ",
                          lb->proto, backend->port_str);
        } else {
            ds_put_cstr(&undnat_match, ") || ");
        }
    }
    /* Remove the trailing " || ". */
    ds_truncate(&undnat_match, undnat_match.length - 4);

    ds_put_format(&unsnat_match, "%s && %s.dst == %s && %s",
                  ip_match, ip_match, lb_vip->vip_str, lb->proto);
    if (lb_vip->port_str) {
        ds_put_format(&unsnat_match, " && %s.dst == %s", lb->proto,
                      lb_vip->port_str);
    }

    struct lrouter_nat_lb_flows_ctx ctx = {
        .lb_vip = lb_vip,
        .lb = lb,
        .reject = reject,
        .prio = prio,
        .lflows = lflows,
        .meter_groups = meter_groups,
        .new_match = match,
        .undnat_match = &undnat_match,
        .gw_redir_action = &gw_redir_action,
    };

    ctx.new_action[LROUTER_NAT_LB_FLOW_NORMAL] = ds_cstr(action);
    ctx.new_action[LROUTER_NAT_LB_FLOW_SKIP_SNAT] = ds_cstr(&skip_snat_act);
    ctx.new_action[LROUTER_NAT_LB_FLOW_FORCE_SNAT] = ds_cstr(&force_snat_act);

    unsigned long *gw_dp_bitmap[LROUTER_NAT_LB_FLOW_MAX];
    unsigned long *aff_dp_bitmap[LROUTER_NAT_LB_FLOW_MAX];

    size_t bitmap_len = ods_size(lr_datapaths);
    for (size_t i = 0; i < LROUTER_NAT_LB_FLOW_MAX; i++) {
        gw_dp_bitmap[i] = bitmap_allocate(bitmap_len);
        aff_dp_bitmap[i] = bitmap_allocate(bitmap_len);
    }

    /* Group gw router since we do not have datapath dependency in
     * lflow generation for them.
     */
    size_t index;
    bool use_stateless_nat = lb->use_stateless_nat;
    DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
        struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps, index);
        enum lrouter_nat_lb_flow_type type;

        const struct lr_stateful_record *lr_stateful_rec =
            lr_stateful_table_find_by_uuid(lr_stateful_table, od->key);
        ovs_assert(lr_stateful_rec);

        const struct lr_nat_record *lrnat_rec = lr_stateful_rec->lrnat_rec;
        if (lb->skip_snat) {
            type = LROUTER_NAT_LB_FLOW_SKIP_SNAT;
        } else if (!lport_addresses_is_empty(&lrnat_rec->lb_force_snat_addrs)
                   || lrnat_rec->lb_force_snat_router_ip) {
            type = LROUTER_NAT_LB_FLOW_FORCE_SNAT;
        } else {
            type = LROUTER_NAT_LB_FLOW_NORMAL;
        }

        if (vector_is_empty(&od->l3dgw_ports)) {
            bitmap_set1(gw_dp_bitmap[type], index);
        } else {
            /* Create stateless LB NAT rules when using multiple DGPs and
             * use_stateless_nat is true.
             */
            bool stateless_nat = (vector_len(&od->l3dgw_ports) > 1)
                ? use_stateless_nat : false;
            struct ovn_port *dgp;
            VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
                build_distr_lrouter_nat_flows_for_lb(&ctx, type, od,
                                                     lb_dps->lflow_ref, dgp,
                                                     stateless_nat);
            }
        }

        if (lb->affinity_timeout) {
            bitmap_set1(aff_dp_bitmap[type], index);
        }

        if (lrouter_lb_vip_is_unsnat_ip(od, lrnat_rec, lb_vip)) {
            /* The load balancer VIP is also present in an UNSNAT flow.
             * Add a high priority lflow to advance packets destined to the
             * VIP (and the VIP port if defined) in S_ROUTER_IN_UNSNAT.
             * There seems to be an issue with ovs-vswitchd. When the new
             * connection packet destined for the LB VIP is received,
             * it is DNATed in the S_ROUTER_IN_DNAT stage in the DNAT
             * conntrack zone. For the next packet, if it goes through
             * UNSNAT stage, the conntrack flags are not set properly, and
             * it doesn't hit the established state flows in
             * S_ROUTER_IN_DNAT stage. */
            ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, 120,
                          ds_cstr(&unsnat_match), "next;", lb_dps->lflow_ref,
                          WITH_HINT(&lb->nlb->header_));
        }
    }

    for (size_t type = 0; type < LROUTER_NAT_LB_FLOW_MAX; type++) {
        build_gw_lrouter_nat_flows_for_lb(&ctx, type, lr_datapaths,
                                          gw_dp_bitmap[type],
                                          lb_dps->lflow_ref);
        build_lb_affinity_lr_flows(lflows, lb, lb_vip, ds_cstr(match),
                                   aff_action[type], aff_dp_bitmap[type],
                                   lr_datapaths, lb_dps->lflow_ref);
    }

    ds_destroy(&unsnat_match);
    ds_destroy(&undnat_match);
    ds_destroy(&skip_snat_act);
    ds_destroy(&force_snat_act);
    ds_destroy(&gw_redir_action);

    for (size_t i = 0; i < LROUTER_NAT_LB_FLOW_MAX; i++) {
        bitmap_free(gw_dp_bitmap[i]);
        bitmap_free(aff_dp_bitmap[i]);
    }
}

static void
build_lswitch_flows_for_lb(struct ovn_lb_datapaths *lb_dps,
                           struct lflow_table *lflows,
                           const struct shash *meter_groups,
                           const struct ovn_datapaths *ls_datapaths,
                           const struct svc_monitors_map_data *svc_mons_data,
                           struct ds *match, struct ds *action)
{
    if (dynamic_bitmap_is_empty(&lb_dps->nb_ls_map)) {
        return;
    }

    const struct ovn_northd_lb *lb = lb_dps->lb;
    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb->vips[i];

        /* pre-stateful lb */
        if (!build_empty_lb_event_flow(lb_vip, lb, match, action)) {
            continue;
        }

        size_t index;
        DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_ls_map) {
            struct ovn_datapath *od = sparse_array_get(&ls_datapaths->dps,
                                                       index);

            ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_LB, 130, ds_cstr(match),
                          ds_cstr(action), lb_dps->lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_EVENT_ELB,
                                                         od->nbs->copp,
                                                         meter_groups)),
                          WITH_HINT(&lb->nlb->header_));
        }
        /* Ignore L4 port information in the key because fragmented packets
         * may not have L4 information.  The pre-stateful table will send
         * the packet through ct() action to de-fragment. In stateful
         * table, we will eventually look at L4 information. */
    }

    /* stateful lb
     * Load balancing rules for new connections get committed to conntrack
     * table.  So even if REGBIT_CONNTRACK_COMMIT is set in a previous table
     * a higher priority rule for load balancing below also commits the
     * connection, so it is okay if we do not hit the above match on
     * REGBIT_CONNTRACK_COMMIT. */
    build_lb_rules_pre_stateful(lflows, lb_dps, ls_datapaths, match, action);
    build_lb_rules(lflows, lb_dps, ls_datapaths, match, action,
                   meter_groups, svc_mons_data);
    build_lb_rules_for_stateless_acl(lflows, lb_dps);
}

static void
build_lrouter_defrag_actions_for_lb_stateless(const struct ovn_northd_lb *lb,
                                              const struct ovn_lb_vip *lb_vip,
                                              struct ds *action)
{
    ovs_assert(lb && lb_vip && action);

    if (vector_len(&lb_vip->backends) > 1) {
        ds_put_format(action, REG_IDX_LB_STATELESS" = select(");
        if (lb->selection_fields) {
            ds_put_format(action, "values=(");
        }
        for (size_t idx_backend = 0; idx_backend <
             vector_len(&lb_vip->backends);
             idx_backend++) {
            ds_put_format(action, "%"PRIuSIZE",", idx_backend);
        }
        ds_truncate(action, action->length - 1);
        if (lb->selection_fields) {
            ds_put_format(action, "); hash_fields=\"%s\"",
                          lb->selection_fields);
        }
        ds_put_format(action, ");");
    } else {
        ds_put_format(action, "next;");
    }
}

/* If there are any load balancing rules, we should send the packet to
 * conntrack for defragmentation and tracking, unless LB is stateless.
 * This helps with two things.
 *
 * 1. With tracking, we can send only new connections to pick a DNAT ip address
 *    from a group.
 * 2. If there are L4 ports in load balancing rules, we need the
 *    defragmentation to match on L4 ports.
 *
 * If load balancer is stateless, conntrack must not be used.
 * A hash is calculated then to select the backend.
 */
static void
build_lrouter_defrag_flows_for_lb(struct ovn_lb_datapaths *lb_dps,
                                  struct lflow_table *lflows,
                                  const struct ovn_datapaths *lr_datapaths,
                                  struct ds *match)
{
    if (dynamic_bitmap_is_empty(&lb_dps->nb_lr_map)) {
        return;
    }

    struct ds action = DS_EMPTY_INITIALIZER;
    for (size_t i = 0; i < lb_dps->lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb_dps->lb->vips[i];
        bool ipv6 = lb_vip->address_family == AF_INET6;
        int prio = 100;

        const struct ovn_stage *stage;
        ds_clear(match);
        ds_put_format(match, "ip && ip%c.dst == %s", ipv6 ? '6' : '4',
                      lb_vip->vip_str);
        if (lb_dps->lb->use_stateless_nat) {
            stage = S_ROUTER_IN_CT_EXTRACT;
            prio = 120;
            build_lrouter_defrag_actions_for_lb_stateless(lb_dps->lb, lb_vip,
                                                          &action);
        } else {
            stage = S_ROUTER_IN_DEFRAG;
            ds_put_format(&action, "ct_dnat;");
        }

        ovn_lflow_add_with_dp_group(lflows, lb_dps->nb_lr_map.map,
                                    ods_size(lr_datapaths), stage,
                                    prio, ds_cstr(match), ds_cstr(&action),
                                    lb_dps->lflow_ref,
                                    WITH_HINT(&lb_dps->lb->nlb->header_));
        ds_clear(&action);
    }
    ds_destroy(&action);
}

static void
build_lrouter_allow_vip_traffic_template(struct lflow_table *lflows,
                                         struct ovn_lb_datapaths *lb_dps,
                                         struct ovn_lb_vip *lb_vip,
                                         const struct ovn_northd_lb *lb,
                                         const struct ovn_datapaths *lr_dps)
{
    if (!lb_vip->template_vips) {
        return;
    }

    struct ds match = DS_EMPTY_INITIALIZER;

    size_t index;
    DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
        struct ovn_datapath *od = sparse_array_get(&lr_dps->dps, index);
        /* Do not drop ip traffic with destination the template VIP. */
        ds_clear(&match);
        ds_put_format(&match, "ip%d.dst == %s",
                      lb_vip->address_family == AF_INET ? 4 : 6,
                      lb_vip->vip_str);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 100, ds_cstr(&match),
                      "next;", lb_dps->lflow_ref,
                      WITH_HINT(&lb->nlb->header_));
    }

    ds_destroy(&match);
}

/* Routers with distributed gateway ports shift their lr_out_snat NAT
 * priorities up by this offset.  Other lr_out_snat flows that have to keep a
 * fixed ordering relative to the NAT flows must apply the same offset. */
#define NAT_PRIORITY_DGP_OFFSET 128

static void
build_lrouter_flows_for_lb(struct ovn_lb_datapaths *lb_dps,
                           struct lflow_table *lflows,
                           const struct shash *meter_groups,
                           const struct ovn_datapaths *lr_datapaths,
                           const struct lr_stateful_table *lr_stateful_table,
                           const struct hmap *ls_ports,
                           const struct svc_monitors_map_data *svc_mons_data,
                           struct ds *match, struct ds *action)
{
    size_t index;

    if (dynamic_bitmap_is_empty(&lb_dps->nb_lr_map)) {
        return;
    }

    const struct ovn_northd_lb *lb = lb_dps->lb;
    for (size_t i = 0; i < lb->n_vips; i++) {
        struct ovn_lb_vip *lb_vip = &lb->vips[i];

        build_lrouter_nat_flows_for_lb(lb_vip, lb_dps, &lb->vips_nb[i],
                                       lr_datapaths, lr_stateful_table, lflows,
                                       match, action, meter_groups,
                                       svc_mons_data);

        build_lrouter_allow_vip_traffic_template(lflows, lb_dps, lb_vip, lb,
                                                 lr_datapaths);

        build_lb_health_check_response_lflows(
            lflows, lb, lb_vip, &lb->vips_nb[i], lb_dps, lr_datapaths,
            ls_ports, meter_groups, match, action);

        if (!build_empty_lb_event_flow(lb_vip, lb, match, action)) {
            continue;
        }

        DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
            struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps,
                                                       index);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 130, ds_cstr(match),
                          ds_cstr(action), lb_dps->lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_EVENT_ELB,
                                                         od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&lb->nlb->header_));
        }
    }

    if (lb->skip_snat) {
        DYNAMIC_BITMAP_FOR_EACH_1 (index, &lb_dps->nb_lr_map) {
            struct ovn_datapath *od = sparse_array_get(&lr_datapaths->dps,
                                                       index);
            uint16_t prio = 120;
            if (!od->is_gw_router && !vector_is_empty(&od->l3dgw_ports)) {
                prio += NAT_PRIORITY_DGP_OFFSET;
            }
            ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, prio,
                          "flags.skip_snat_for_lb == 1 && ip", "next;",
                          lb_dps->lflow_ref);
        }
    }
}

#define ND_RA_MAX_INTERVAL_MAX 1800
#define ND_RA_MAX_INTERVAL_MIN 4

#define ND_RA_MIN_INTERVAL_MAX(max) ((max) * 3 / 4)
#define ND_RA_MIN_INTERVAL_MIN 3

static void
copy_ra_to_sb(struct ovn_port *op, const char *address_mode)
{
    struct smap options;
    smap_clone(&options, &op->sb->options);

    smap_add(&options, "ipv6_ra_send_periodic", "true");
    smap_add(&options, "ipv6_ra_address_mode", address_mode);

    int max_interval = smap_get_int(&op->nbrp->ipv6_ra_configs,
            "max_interval", ND_RA_MAX_INTERVAL_DEFAULT);
    if (max_interval > ND_RA_MAX_INTERVAL_MAX) {
        max_interval = ND_RA_MAX_INTERVAL_MAX;
    }
    if (max_interval < ND_RA_MAX_INTERVAL_MIN) {
        max_interval = ND_RA_MAX_INTERVAL_MIN;
    }
    smap_add_format(&options, "ipv6_ra_max_interval", "%d", max_interval);

    int min_interval = smap_get_int(&op->nbrp->ipv6_ra_configs,
            "min_interval", nd_ra_min_interval_default(max_interval));
    if (min_interval > ND_RA_MIN_INTERVAL_MAX(max_interval)) {
        min_interval = ND_RA_MIN_INTERVAL_MAX(max_interval);
    }
    if (min_interval < ND_RA_MIN_INTERVAL_MIN) {
        min_interval = ND_RA_MIN_INTERVAL_MIN;
    }
    smap_add_format(&options, "ipv6_ra_min_interval", "%d", min_interval);

    int mtu = smap_get_int(&op->nbrp->ipv6_ra_configs, "mtu", ND_MTU_DEFAULT);
    /* RFC 2460 requires the MTU for IPv6 to be at least 1280 */
    if (mtu && mtu >= 1280) {
        smap_add_format(&options, "ipv6_ra_mtu", "%d", mtu);
    }

    struct ds s = DS_EMPTY_INITIALIZER;
    for (int i = 0; i < op->lrp_networks.n_ipv6_addrs; ++i) {
        struct ipv6_netaddr *addrs = &op->lrp_networks.ipv6_addrs[i];
        if (in6_is_lla(&addrs->network)) {
            smap_add(&options, "ipv6_ra_src_addr", addrs->addr_s);
            continue;
        }
        ds_put_format(&s, "%s/%u ", addrs->network_s, addrs->plen);
    }

    for (size_t i = 0; i < op->nbrp->n_ipv6_prefix; i++) {
        ds_put_cstr(&s, op->nbrp->ipv6_prefix[i]);
        ds_put_char(&s, ' ');
    }

    /* Remove trailing space */
    ds_chomp(&s, ' ');
    smap_add(&options, "ipv6_ra_prefixes", ds_cstr(&s));
    ds_destroy(&s);

    const char *rdnss = smap_get(&op->nbrp->ipv6_ra_configs, "rdnss");
    if (rdnss) {
        smap_add(&options, "ipv6_ra_rdnss", rdnss);
    }
    const char *dnssl = smap_get(&op->nbrp->ipv6_ra_configs, "dnssl");
    if (dnssl) {
        smap_add(&options, "ipv6_ra_dnssl", dnssl);
    }

    smap_add(&options, "ipv6_ra_src_eth", op->lrp_networks.ea_s);

    const char *prf = smap_get(&op->nbrp->ipv6_ra_configs,
                               "router_preference");
    if (!prf || (strcmp(prf, "HIGH") && strcmp(prf, "LOW"))) {
        smap_add(&options, "ipv6_ra_prf", "MEDIUM");
    } else {
        smap_add(&options, "ipv6_ra_prf", prf);
    }

    const char *route_info = smap_get(&op->nbrp->ipv6_ra_configs,
                                      "route_info");
    if (route_info) {
        smap_add(&options, "ipv6_ra_route_info", route_info);
    }

    sbrec_port_binding_set_options(op->sb, &options);
    smap_destroy(&options);
}

static inline bool
lrouter_dnat_and_snat_is_stateless(const struct ovn_nat *nat)
{
    return smap_get_bool(&nat->nb->options, "stateless", false) &&
           nat->type == DNAT_AND_SNAT;
}

#define NAT_PRIORITY_MATCH_OFFSET 300

static inline uint16_t
lrouter_nat_get_priority(const struct ovn_datapath *od,
                         const struct nbrec_nat *nat, bool is_dnat,
                         uint16_t prefix_len)
{
    if (nat->match[0]) {
        return NAT_PRIORITY_MATCH_OFFSET + nat->priority;
    }

    if (is_dnat) {
        return 100;
    }

    /* The priority here is calculated such that the
     * nat->logical_ip with the longest mask gets a higher
     * priority. */
    uint16_t priority = prefix_len + 1;
    if (!od->is_gw_router && !vector_is_empty(&od->l3dgw_ports)) {
        priority += NAT_PRIORITY_DGP_OFFSET;
    }

    return priority;
}

/* Handles the match criteria and actions in logical flow
 * based on external ip based NAT rule filter.
 *
 * For ALLOWED_EXT_IPs, we will add an additional match criteria
 * of comparing ip*.src/dst with the allowed external ip address set.
 *
 * For EXEMPTED_EXT_IPs, we will have an additional logical flow
 * where we compare ip*.src/dst with the exempted external ip address set
 * and action says "next" instead of ct*.
 */
static inline void
lrouter_nat_add_ext_ip_match(const struct ovn_datapath *od,
                             struct lflow_table *lflows, struct ds *match,
                             const struct nbrec_nat *nat,
                             bool is_v6, bool is_src, int cidr_bits,
                             struct lflow_ref *lflow_ref)
{
    struct nbrec_address_set *allowed_ext_ips = nat->allowed_ext_ips;
    struct nbrec_address_set *exempted_ext_ips = nat->exempted_ext_ips;

    ovs_assert(allowed_ext_ips || exempted_ext_ips);

    if (allowed_ext_ips) {
        ds_put_format(match, " && ip%s.%s == $%s",
                      is_v6 ? "6" : "4",
                      is_src ? "src" : "dst",
                      allowed_ext_ips->name);
    } else if (exempted_ext_ips) {
        struct ds match_exempt = DS_EMPTY_INITIALIZER;
        const struct ovn_stage *stage = is_src
            ? S_ROUTER_IN_DNAT
            : S_ROUTER_OUT_SNAT;

        /* Priority of logical flows corresponding to exempted_ext_ips is
         * +2 of the corresponding regular NAT rule.
         * For example, if we have following NAT rule and we associate
         * exempted external ips to it:
         * "ovn-nbctl lr-nat-add router dnat_and_snat 10.15.24.139 50.0.0.11"
         *
         * And now we associate exempted external ip address set to it.
         * Now corresponding to above rule we will have following logical
         * flows:
         * lr_out_snat...priority=163, match=(..ip4.dst == $exempt_range),
         *                             action=(next;)
         * lr_out_snat...priority=161, match=(..), action=(ct_snat(....);)
         *
         */
        uint16_t priority =
                lrouter_nat_get_priority(od, nat, is_src, cidr_bits) + 2;

        ds_clone(&match_exempt, match);
        ds_put_format(&match_exempt, " && ip%s.%s == $%s",
                      is_v6 ? "6" : "4",
                      is_src ? "src" : "dst",
                      exempted_ext_ips->name);

        ovn_lflow_add(lflows, od, stage, priority, ds_cstr(&match_exempt),
                      "next;", lflow_ref, WITH_HINT(&nat->header_));
        ds_destroy(&match_exempt);
    }
}

/* Builds the logical flow that replies to ARP requests for an 'ip_address'
 * owned by the router. The flow is inserted in table S_ROUTER_IN_IP_INPUT
 * with the given priority.
 */
static void
build_lrouter_arp_flow(const struct ovn_datapath *od, struct ovn_port *op,
                       const char *ip_address, const char *eth_addr,
                       struct ds *extra_match, uint16_t priority,
                       const struct ovsdb_idl_row *hint,
                       struct lflow_table *lflows,
                       struct lflow_ref *lflow_ref)
{
    if (op && is_transit_router_port(op)) {
        return;
    }

    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    if (op) {
        ds_put_format(&match, "inport == %s && ", op->json_key);
    }

    ds_put_format(&match, "arp.op == 1 && arp.tpa == %s", ip_address);

    if (extra_match && ds_last(extra_match) != EOF) {
        ds_put_format(&match, " && %s", ds_cstr(extra_match));
    }

    ds_put_format(&actions,
                  "eth.dst = eth.src; "
                  "eth.src = %s; "
                  "arp.op = 2; /* ARP reply */ "
                  "arp.tha = arp.sha; "
                  "arp.sha = %s; "
                  "arp.tpa <-> arp.spa; "
                  "outport = inport; "
                  "flags.loopback = 1; "
                  "output;",
                  eth_addr,
                  eth_addr);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, priority, ds_cstr(&match),
                  ds_cstr(&actions), lflow_ref, WITH_HINT(hint));

    ds_destroy(&match);
    ds_destroy(&actions);
}

/* Builds the logical flow that replies to NS requests for an 'ip_address'
 * owned by the router. The flow is inserted in table S_ROUTER_IN_IP_INPUT
 * with the given priority. If 'sn_ip_address' is non-NULL, requests are
 * restricted only to packets with IP destination 'ip_address' or
 * 'sn_ip_address'.
 */
static void
build_lrouter_nd_flow(const struct ovn_datapath *od, struct ovn_port *op,
                      const char *action, const char *ip_address,
                      const char *sn_ip_address, const char *eth_addr,
                      struct ds *extra_match, uint16_t priority,
                      const struct ovsdb_idl_row *hint,
                      struct lflow_table *lflows,
                      const struct shash *meter_groups,
                      struct lflow_ref *lflow_ref)
{
    if (op && is_transit_router_port(op)) {
        return;
    }

    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;

    if (op) {
        ds_put_format(&match, "inport == %s && ", op->json_key);
    }

    if (sn_ip_address) {
        ds_put_format(&match, "ip6.dst == {%s, %s} && ",
                      ip_address, sn_ip_address);
    }

    ds_put_format(&match, "nd_ns && nd.target == %s", ip_address);

    if (extra_match && ds_last(extra_match) != EOF) {
        ds_put_format(&match, " && %s", ds_cstr(extra_match));
    }


    ds_put_format(&actions,
                  "%s { "
                    "eth.src = %s; "
                    "ip6.src = nd.target; "
                    "nd.tll = %s; "
                    "outport = inport; "
                    "flags.loopback = 1; "
                    "output; "
                  "};",
                  action,
                  eth_addr,
                  eth_addr);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, priority,
                  ds_cstr(&match), ds_cstr(&actions), lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                 od->nbr->copp,
                                                 meter_groups)),
                  WITH_HINT(hint));


    ds_destroy(&match);
    ds_destroy(&actions);
}

static void
build_lrouter_nat_arp_nd_flow(const struct ovn_datapath *od,
                              struct ovn_port *op,
                              struct ovn_nat *nat_entry,
                              struct lflow_table *lflows,
                              const struct shash *meter_groups,
                              struct lflow_ref *lflow_ref)
{
    struct lport_addresses *ext_addrs = &nat_entry->ext_addrs;
    const struct nbrec_nat *nat = nat_entry->nb;
    if (op && lrp_is_l3dgw(op) && (!op->peer || !op->peer->cr_port)) {
        return;
    }

    if (nat_entry_is_v6(nat_entry)) {
        build_lrouter_nd_flow(od, NULL, "nd_na",
                              ext_addrs->ipv6_addrs[0].addr_s,
                              ext_addrs->ipv6_addrs[0].sn_addr_s,
                              REG_INPORT_ETH_ADDR, NULL, 90,
                              &nat->header_, lflows, meter_groups,
                              lflow_ref);
    } else {
        build_lrouter_arp_flow(od, NULL,
                               ext_addrs->ipv4_addrs[0].addr_s,
                               REG_INPORT_ETH_ADDR, NULL, 90,
                               &nat->header_, lflows,
                               lflow_ref);
    }
}

static void
build_lrouter_port_nat_arp_nd_flow(struct ovn_port *op,
                                   struct ovn_nat *nat_entry,
                                   struct lflow_table *lflows,
                                   const struct shash *meter_groups,
                                   struct lflow_ref *lflow_ref)
{
    struct lport_addresses *ext_addrs = &nat_entry->ext_addrs;
    const struct nbrec_nat *nat = nat_entry->nb;
    struct ds match = DS_EMPTY_INITIALIZER;

    /* ARP/ND should be sent from distributed gateway port where the NAT rule
     * will be applied. */
    if (!is_nat_gateway_port(nat, op)) {
        return;
    }

    if (op->peer && op->peer->cr_port) {
        /* We don't add the below flows if the router port's peer has
         * a chassisredirect port.  That's because routing is centralized on
         * the gateway chassis for the router port networks/subnets.
         */
        return;
    }

    /* Mac address to use when replying to ARP/NS. */
    const char *mac_s = REG_INPORT_ETH_ADDR;
    struct eth_addr mac;

    if (nat->external_mac &&
        eth_addr_from_string(nat->external_mac, &mac)
        && nat->logical_port) {
        /* distributed NAT case, use nat->external_mac */
        mac_s = nat->external_mac;
        /* Traffic with eth.src = nat->external_mac should only be
         * sent from the chassis where nat->logical_port is
         * resident, so that upstream MAC learning points to the
         * correct chassis.  Also need to avoid generation of
         * multiple ARP responses from different chassis. */
        ds_put_format(&match, "is_chassis_resident(\"%s\")",
                      nat->logical_port);
    } else {
        mac_s = REG_INPORT_ETH_ADDR;
        /* Traffic with eth.src = l3dgw_port->lrp_networks.ea_s
         * should only be sent from the gateway chassis, so that
         * upstream MAC learning points to the gateway chassis.
         * Also need to avoid generation of multiple ARP responses
         * from different chassis. */
        ovs_assert(lrp_is_l3dgw(op));
        ds_put_format(&match, "is_chassis_resident(%s)",
                      op->cr_port->json_key);
    }

    /* Respond to ARP/NS requests on the chassis that binds the gw port. */
    if (nat_entry_is_v6(nat_entry)) {
        build_lrouter_nd_flow(op->od, op, "nd_na",
                              ext_addrs->ipv6_addrs[0].addr_s,
                              ext_addrs->ipv6_addrs[0].sn_addr_s,
                              mac_s, &match, 92,
                              &nat->header_, lflows, meter_groups,
                              lflow_ref);
    } else {
        build_lrouter_arp_flow(op->od, op,
                               ext_addrs->ipv4_addrs[0].addr_s,
                               mac_s, &match, 92,
                               &nat->header_, lflows,
                               lflow_ref);
    }

    ds_destroy(&match);
}

static void
build_lrouter_drop_own_dest(struct ovn_port *op,
                            const struct lr_stateful_record *lr_stateful_rec,
                            const struct ovn_stage *stage,
                            uint16_t priority, bool drop_snat_ip,
                            struct lflow_table *lflows,
                            struct lflow_ref *lflow_ref)
{
    struct ds match_ips = DS_EMPTY_INITIALIZER;

    if (op->lrp_networks.n_ipv4_addrs) {
        for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
            const char *ip = op->lrp_networks.ipv4_addrs[i].addr_s;

            bool router_ip_in_snat_ips =
                !!shash_find(&lr_stateful_rec->lrnat_rec->snat_ips, ip);
            bool router_ip_in_lb_ips =
                !!sset_find(&lr_stateful_rec->lb_ips->ips_v4, ip);
            bool drop_router_ip = (drop_snat_ip == (router_ip_in_snat_ips ||
                                                    router_ip_in_lb_ips));

            if (drop_router_ip) {
                ds_put_format(&match_ips, "%s, ", ip);
            }
        }

        if (ds_last(&match_ips) != EOF) {
            ds_chomp(&match_ips, ' ');
            ds_chomp(&match_ips, ',');

            char *match = xasprintf("ip4.dst == {%s}", ds_cstr(&match_ips));
            ovn_lflow_add(lflows, op->od, stage, priority, match,
                          debug_drop_action(), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
            free(match);
        }
    }

    if (op->lrp_networks.n_ipv6_addrs) {
        ds_clear(&match_ips);

        for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
            const char *ip = op->lrp_networks.ipv6_addrs[i].addr_s;

            bool router_ip_in_snat_ips =
                !!shash_find(&lr_stateful_rec->lrnat_rec->snat_ips, ip);
            bool router_ip_in_lb_ips =
                !!sset_find(&lr_stateful_rec->lb_ips->ips_v6, ip);
            bool drop_router_ip = (drop_snat_ip == (router_ip_in_snat_ips ||
                                                    router_ip_in_lb_ips));

            if (drop_router_ip) {
                ds_put_format(&match_ips, "%s, ", ip);
            }
        }

        if (ds_last(&match_ips) != EOF) {
            ds_chomp(&match_ips, ' ');
            ds_chomp(&match_ips, ',');

            char *match = xasprintf("ip6.dst == {%s}", ds_cstr(&match_ips));
            ovn_lflow_add(lflows, op->od, stage, priority, match,
                          debug_drop_action(), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
            free(match);
        }
    }
    ds_destroy(&match_ips);
}

static void
build_lrouter_force_snat_flows(struct lflow_table *lflows,
                               const struct ovn_datapath *od,
                               const char *ip_version, const char *ip_addr,
                               const char *context,
                               const struct ovn_port *l3dgw_port,
                               struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds actions = DS_EMPTY_INITIALIZER;
    ds_put_format(&match, "ip%s && ip%s.dst == %s",
                  ip_version, ip_version, ip_addr);
    if (l3dgw_port) {
        /* Distributed router: only unSNAT on the chassis where the
         * gateway port is resident. */
        ds_put_format(&match, " && inport == %s && is_chassis_resident("
                      "\"%s\")", l3dgw_port->json_key,
                      l3dgw_port->cr_port->key);
    }
    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, 110,
                  ds_cstr(&match), "ct_snat;", lflow_ref);

    /* Higher priority rules to force SNAT with the configured IP
     * addresses.  This only takes effect when the packet has already been
     * DNATed or load balanced once. */
    ds_clear(&match);
    ds_put_format(&match, "flags.force_snat_for_%s == 1 && ip%s",
                  context, ip_version);
    uint16_t snat_prio = 100;
    if (l3dgw_port) {
        /* Distributed router: force SNAT is applied on the chassis
         * where the gateway port is resident, consistent with how
         * regular SNAT entries are handled for such routers.
         *
         * The NAT flows of such a router are shifted up by
         * NAT_PRIORITY_DGP_OFFSET, so shift this flow as well to keep the
         * same ordering it has on a gateway router.  Without the shift
         * even a plain subnet SNAT entry would outrank it and the forced
         * SNAT would never be applied. */
        ds_put_format(&match, " && outport == %s && is_chassis_resident("
                      "\"%s\")", l3dgw_port->json_key,
                      l3dgw_port->cr_port->key);
        snat_prio += NAT_PRIORITY_DGP_OFFSET;
    }
    ds_put_format(&actions, "ct_snat(%s);", ip_addr);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, snat_prio,
                  ds_cstr(&match), ds_cstr(&actions),
                  lflow_ref);

    ds_destroy(&match);
    ds_destroy(&actions);
}

/* Following flows are used to manage traffic redirected by the kernel
 * (e.g. ICMP errors packets) that enter the cluster from the geneve ports
 */
static void
build_lrouter_icmp_packet_toobig_admin_flows(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);

    if (!lrp_is_l3dgw(op)) {
        return;
    }

    ds_clear(match);
    ds_put_format(match,
                  "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                  " (ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                  " eth.dst == %s && !is_chassis_resident(%s) &&"
                  " flags.tunnel_rx == 1",
                  op->nbrp->mac, op->cr_port->json_key);
    ds_clear(actions);
    ds_put_format(actions, "outport <-> inport; inport = %s; next;",
                  op->json_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ADMISSION, 120,
                  ds_cstr(match), ds_cstr(actions), lflow_ref);
}

static void
build_lswitch_icmp_packet_toobig_admin_flows(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions)
{
    ovs_assert(op->nbsp);

    if (!lsp_is_router(op->nbsp)) {
        for (size_t i = 0; i < op->n_lsp_addrs; i++) {
            ds_clear(match);
            ds_put_format(match,
                          "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                          " (ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                          " eth.src == %s && outport == %s &&"
                          " !is_chassis_resident(%s) && flags.tunnel_rx == 1",
                          op->lsp_addrs[i].ea_s, op->json_key,
                          op->json_key);
            ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 110,
                          ds_cstr(match), "outport <-> inport; next;",
                          op->lflow_ref);
        }
        return;
    }

    struct ovn_port *peer = op->peer;
    if (!peer) {
        return;
    }

    ds_clear(match);
    if (peer->od->is_gw_router) {
        ds_put_format(match,
                      "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                      " (ip6 && icmp6.type == 2 && icmp6.code == 0)) && "
                      "eth.src == %s && outport == %s && flags.tunnel_rx == 1",
                      peer->nbrp->mac, op->json_key);
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 120,
                      ds_cstr(match), "outport <-> inport; next;",
                      op->lflow_ref);
    } else {
        ds_put_format(match,
                      "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                      " (ip6 && icmp6.type == 2 && icmp6.code == 0)) && "
                      "eth.dst == %s && flags.tunnel_rx == 1",
                      peer->nbrp->mac);
        ds_clear(actions);
        ds_put_format(actions,
                      "outport <-> inport; next(pipeline=ingress,table=%d);",
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_CHECK_PORT_SEC, 120,
                      ds_cstr(match), ds_cstr(actions), op->lflow_ref);
    }
}

static void
build_lrouter_force_snat_flows_op(struct ovn_port *op,
                                  const struct lr_nat_record *lrnat_rec,
                                  struct lflow_table *lflows,
                                  struct ds *match, struct ds *actions,
                                  struct lflow_ref *lflow_ref)
{
    size_t network_id;

    ovs_assert(op->nbrp);
    if (is_transit_router_port(op) || !op->peer ||
        !lrnat_rec->lb_force_snat_router_ip) {
        return;
    }

    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        ds_clear(match);
        ds_clear(actions);

        ds_put_format(match, "inport == %s && ip4.dst == %s",
                      op->json_key, op->lrp_networks.ipv4_addrs[i].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_UNSNAT, 110,
                      ds_cstr(match), "ct_snat;", lflow_ref);
        ds_clear(match);

        if (i > OVN_MAX_NETWORK_ID) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
            VLOG_WARN_RL(&rl, "Logical router port %s already has the max of "
                              "%d networks configured, so for network "
                              "\"%s/%d\" the first IP [%s] will be considered "
                              "as SNAT for load balancer.", op->json_key,
                              OVN_MAX_NETWORK_ID + 1,
                              op->lrp_networks.ipv4_addrs[i].addr_s,
                              op->lrp_networks.ipv4_addrs[i].plen,
                              op->lrp_networks.ipv4_addrs[0].addr_s);
            network_id = 0;
        } else {
            network_id = i;
        }

        /* Higher priority rules to force SNAT with the router port ip.
         * This only takes effect when the packet has already been
         * load balanced once. */
        ds_put_format(match, "flags.force_snat_for_lb == 1 && "
                      "flags.network_id == %"PRIuSIZE" && ip4 && "
                      "outport == %s", network_id, op->json_key);
        ds_put_format(actions, "ct_snat(%s);",
                      op->lrp_networks.ipv4_addrs[network_id].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_SNAT, 110,
                      ds_cstr(match), ds_cstr(actions),
                      lflow_ref);
    }

    /* op->lrp_networks.ipv6_addrs will always have LLA and that will be
     * last in the list. So loop to add flows n_ipv6_addrs - 1 times. */
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs - 1; i++) {
        ds_clear(match);
        ds_clear(actions);

        ds_put_format(match, "inport == %s && ip6.dst == %s",
                      op->json_key, op->lrp_networks.ipv6_addrs[i].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_UNSNAT, 110,
                      ds_cstr(match), "ct_snat;", lflow_ref);
        ds_clear(match);

        if (i > OVN_MAX_NETWORK_ID) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
            VLOG_WARN_RL(&rl, "Logical router port %s already has the max of "
                              "%d networks configured, so for network "
                              "\"%s/%d\" the first IP [%s] will be considered "
                              "as SNAT for load balancer.", op->json_key,
                              OVN_MAX_NETWORK_ID + 1,
                              op->lrp_networks.ipv6_addrs[i].addr_s,
                              op->lrp_networks.ipv6_addrs[i].plen,
                              op->lrp_networks.ipv6_addrs[0].addr_s);
            network_id = 0;
        } else {
            network_id = i;
        }

        /* Higher priority rules to force SNAT with the router port ip.
         * This only takes effect when the packet has already been
         * load balanced once. */
        ds_put_format(match, "flags.force_snat_for_lb == 1 && "
                      "flags.network_id == %"PRIuSIZE" && ip6 && "
                      "outport == %s", network_id, op->json_key);
        ds_put_format(actions, "ct_snat(%s);",
                      op->lrp_networks.ipv6_addrs[network_id].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_SNAT, 110,
                      ds_cstr(match), ds_cstr(actions),
                      lflow_ref);
    }

    /* This lower-priority flow matches the old behavior for if northd is
     * upgraded before controller and flags.network_id is not recognized. */
    if (op->lrp_networks.n_ipv4_addrs > 0) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match, "flags.force_snat_for_lb == 1 && ip4 && "
                      "outport == %s", op->json_key);
        ds_put_format(actions, "ct_snat(%s);",
                      op->lrp_networks.ipv4_addrs[0].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_SNAT, 105,
                      ds_cstr(match), ds_cstr(actions), lflow_ref);
    }

    /* op->lrp_networks.ipv6_addrs will always have LLA, so only add flow if
     * there is more than 1. */
    if (op->lrp_networks.n_ipv6_addrs > 1) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match, "flags.force_snat_for_lb == 1 && ip6 && "
                      "outport == %s", op->json_key);
        ds_put_format(actions, "ct_snat(%s);",
                      op->lrp_networks.ipv6_addrs[0].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_SNAT, 105,
                      ds_cstr(match), ds_cstr(actions), lflow_ref);
    }
}

static void
build_lrouter_bfd_flows(struct lflow_table *lflows, struct ovn_port *op,
                        const struct shash *meter_groups,
                        const struct sset *bfd_ports,
                        struct lflow_ref *lflow_ref)
{
    if (!bfd_is_port_running(bfd_ports, op->key)) {
        return;
    }

    struct ds ip_list = DS_EMPTY_INITIALIZER;
    struct ds match = DS_EMPTY_INITIALIZER;

    if (op->lrp_networks.n_ipv4_addrs) {
        op_put_v4_networks(&ip_list, op, false);
        ds_put_format(&match, "ip4.src == %s && udp.dst == 3784",
                      ds_cstr(&ip_list));
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                      ds_cstr(&match), "next; ", lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
        ds_clear(&match);
        ds_put_format(&match, "ip4.dst == %s && udp.dst == 3784",
                      ds_cstr(&ip_list));
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                      ds_cstr(&match), "handle_bfd_msg(); ", lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_BFD,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
    }
    if (op->lrp_networks.n_ipv6_addrs) {
        ds_clear(&ip_list);
        ds_clear(&match);

        op_put_v6_networks(&ip_list, op);
        ds_put_format(&match, "ip6.src == %s && udp.dst == 3784",
                      ds_cstr(&ip_list));
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                      ds_cstr(&match), "next; ", lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
        ds_clear(&match);
        ds_put_format(&match, "ip6.dst == %s && udp.dst == 3784",
                      ds_cstr(&ip_list));
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                      ds_cstr(&match), "handle_bfd_msg(); ", lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_BFD,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
    }

    ds_destroy(&ip_list);
    ds_destroy(&match);
}

/* Logical router ingress Table 0: L2 Admission Control
 * Generic admission control flows (without inport check).
 */
static void
build_adm_ctrl_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);

    /* Default action for recirculated ICMP error 'packet too big'. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ADMISSION, 110,
                  "((ip4 && icmp4.type == 3 && icmp4.code == 4) ||"
                  " (ip6 && icmp6.type == 2 && icmp6.code == 0)) &&"
                  " flags.tunnel_rx == 1", debug_drop_action(), lflow_ref);

    /* Logical VLANs not supported.
     * Broadcast/multicast source address is invalid. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ADMISSION, 100,
                  "vlan.present || eth.src[40]", debug_drop_action(),
                  lflow_ref);

    if (od->is_transit_router) {
        /* Flooded replies reenter ingress with a remote inport to learn
         * neighbor bindings.  They need not target that port's MAC. */
        ovn_lflow_add(lflows, od, S_ROUTER_IN_ADMISSION, 40,
                      "flags.tunnel_rx == 1 && (arp.op == 2 || nd_na)",
                      "next;", lflow_ref);
    }

    /* Default action for L2 security is to drop. */
    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_ADMISSION,
                               lflow_ref);
}

static int
build_gateway_get_l2_hdr_size(struct ovn_port *op)
{
    struct ovn_port *peer = op->peer;

    if (peer && peer->od && peer->od->nbs) {
        /* Check if vlans are enabled on a localnet port running the logical
         * switch connected to this logical router.
         */
        struct ovn_port *lp;
        VECTOR_FOR_EACH (&peer->od->localnet_ports, lp) {
            const struct nbrec_logical_switch_port *nbsp = lp->nbsp;

            if (!nbsp || !nbsp->tag_request) {
                continue;
            }

            if (nbsp->tag_request[0] ||
                (nbsp->parent_name && nbsp->parent_name[0])) {
                /* Valid tag. */
                return VLAN_ETH_HEADER_LEN;
            }
        }
    }

    return ETH_HEADER_LEN;
}

/* All 'gateway_mtu' and 'gateway_mtu_bypass' flows should be built with this
 * function.
 */
static void OVS_PRINTF_FORMAT(10, 11)
build_gateway_mtu_flow(struct lflow_table *lflows, struct ovn_port *op,
                       const struct ovn_stage *stage, uint16_t prio_low,
                       uint16_t prio_high, struct ds *match,
                       struct ds *actions, const struct ovsdb_idl_row *hint,
                       struct lflow_ref *lflow_ref,
                       const char *extra_actions_fmt, ...)
{
    int gw_mtu = smap_get_int(&op->nbrp->options, "gateway_mtu", 0);

    va_list extra_actions_args;
    va_start(extra_actions_args, extra_actions_fmt);

    ds_clear(actions);
    if (gw_mtu > 0) {
        int l2_hdr_size = build_gateway_get_l2_hdr_size(op);
        ds_put_format(actions, REGBIT_PKT_LARGER" = check_pkt_larger(%d); ",
                      gw_mtu + l2_hdr_size);
    }

    ds_put_format_valist(actions, extra_actions_fmt, extra_actions_args);
    ovn_lflow_add(lflows, op->od, stage, prio_low, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(hint));

    if (gw_mtu > 0) {
        ds_clear(actions);
        ds_put_format_valist(actions, extra_actions_fmt,
                             extra_actions_args);
        ds_put_cstr(match, " && (arp");

        const char *gw_mtu_bypass = smap_get(&op->nbrp->options,
                                             "gateway_mtu_bypass");
        if (gw_mtu_bypass) {
            ds_put_format(match, " || %s", gw_mtu_bypass);
        }

        ds_put_char(match, ')');

        ovn_lflow_add(lflows, op->od, stage, prio_high, ds_cstr(match),
                      ds_cstr(actions), lflow_ref, WITH_HINT(hint));
    }
    va_end(extra_actions_args);
}

static bool
consider_l3dgw_port_is_centralized(struct ovn_port *op)
{
    if (!od_is_centralized(op->od)) {
        return false;
    }

    if (l3dgw_port_has_associated_vtep_lports(op)) {
        return false;
    }

    if (lrp_is_l3dgw(op)) {
        /* Traffic with eth.dst = l3dgw_port->lrp_networks.ea_s
         * should only be received on the gateway chassis. */
        return true;
    }

    return false;
}

/* Logical router ingress Table 0: L2 Admission Control
 * This table drops packets that the router shouldn’t see at all based
 * on their Ethernet headers.
 */
static void
build_adm_ctrl_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);

    if (!lrport_is_enabled(op->nbrp)) {
        /* Override shared reply admission on transit routers.  Other
         * routers reject disabled inports through the default drop. */
        if (op->od->is_transit_router) {
            ds_clear(match);
            ds_put_format(match, "inport == %s", op->json_key);
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ADMISSION, 60,
                          ds_cstr(match), debug_drop_action(), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }
        return;
    }

    if (is_transit_router_port(op)) {
        /* Tunneled replies use the shared transit-router admission rule. */
        return;
    }

    if (is_cr_port(op)) {
        /* No ingress packets should be received on a chassisredirect
         * port. */
        return;
    }

    /* Store the ethernet address of the port receiving the packet.
     * This will save us from having to match on inport further down in
     * the pipeline.
     */
    ds_clear(match);
    ds_put_format(match, "eth.mcast && inport == %s", op->json_key);
    ds_clear(actions);
    ds_put_format(actions, REG_INPORT_ETH_ADDR " = %s; next;",
                  op->lrp_networks.ea_s);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ADMISSION, 50, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&op->nbrp->header_));

    ds_clear(match);
    ds_put_cstr(match, "eth.dst == ");
    if (op->peer && !eth_addr_is_zero(op->peer->proxy_arp_addrs.ea)) {
        ds_put_format(match,
                      "{ %s, %s }",
                      op->peer->proxy_arp_addrs.ea_s,
                      op->lrp_networks.ea_s);
    } else {
        ds_put_format(match, "%s", op->lrp_networks.ea_s);
    }
    ds_put_format(match, " && inport == %s", op->json_key);
    if (consider_l3dgw_port_is_centralized(op)) {
        ds_put_format(match, " && is_chassis_resident(%s)",
                      op->cr_port->json_key);
    }
    build_gateway_mtu_flow(lflows, op, S_ROUTER_IN_ADMISSION, 50, 55,
                           match, actions, &op->nbrp->header_,
                           lflow_ref,
                           REG_INPORT_ETH_ADDR " = %s; next;",
                           op->lrp_networks.ea_s);
}


/* Logical router ingress Table 1 and 2: Neighbor lookup and learning
 * lflows for logical routers. */
static void
build_neigh_learning_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        const struct shash *meter_groups,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);

    /* Learn MAC bindings from ARP/IPv6 ND.
     *
     * For ARP packets, table LOOKUP_NEIGHBOR does a lookup for the
     * (arp.spa, arp.sha) in the mac binding table using the 'lookup_arp'
     * action and stores the result in REGBIT_LOOKUP_NEIGHBOR_RESULT bit.
     * If "always_learn_from_arp_request" is set to false, it will also
     * lookup for the (arp.spa) in the mac binding table using the
     * "lookup_arp_ip" action for ARP request packets, and stores the
     * result in REGBIT_LOOKUP_NEIGHBOR_IP_RESULT bit; or set that bit
     * to "1" directly for ARP response packets.
     *
     * For IPv6 ND NA packets, table LOOKUP_NEIGHBOR does a lookup
     * for the (nd.target, nd.tll) in the mac binding table using the
     * 'lookup_nd' action and stores the result in
     * REGBIT_LOOKUP_NEIGHBOR_RESULT bit. If
     * "always_learn_from_arp_request" is set to false,
     * REGBIT_LOOKUP_NEIGHBOR_IP_RESULT bit is set.
     * The lookup backs up to eth.src in case when nd.tll == 0.
     *
     * For IPv6 ND NS packets, table LOOKUP_NEIGHBOR does a lookup
     * for the (ip6.src, nd.sll) in the mac binding table using the
     * 'lookup_nd' action and stores the result in
     * REGBIT_LOOKUP_NEIGHBOR_RESULT bit. If
     * "always_learn_from_arp_request" is set to false, it will also lookup
     * for the (ip6.src) in the mac binding table using the "lookup_nd_ip"
     * action and stores the result in REGBIT_LOOKUP_NEIGHBOR_IP_RESULT
     * bit.
     *
     * Table LEARN_NEIGHBOR learns the mac-binding using the action
     * - 'put_arp/put_nd'. Learning mac-binding is skipped if
     *   REGBIT_LOOKUP_NEIGHBOR_RESULT bit is set or
     *   REGBIT_LOOKUP_NEIGHBOR_IP_RESULT is not set.
     *
     * */

    /* Flows for LOOKUP_NEIGHBOR. */
    const char *flood = od->is_transit_router ? "flood_remote; " : "";
    bool learn_from_arp_request = smap_get_bool(&od->nbr->options,
        "always_learn_from_arp_request", true);
    ds_clear(actions);
    ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                  " = lookup_arp(inport, arp.spa, arp.sha); %s%snext;",
                  learn_from_arp_request ? "" :
                  REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" = 1; ", flood);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 100,
                  "arp.op == 2", ds_cstr(actions), lflow_ref);

    ds_clear(actions);
    ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                  " = lookup_nd(inport, nd.target, nd.tll); %s%snext;",
                  learn_from_arp_request ? "" :
                  REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" = 1; ", flood);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 100, "nd_na",
                  ds_cstr(actions), lflow_ref);

    ds_clear(actions);
    ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                  " = lookup_nd(inport, nd.target, eth.src); %s%snext;",
                  learn_from_arp_request ? "" :
                  REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" = 1; ", flood);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 105,
                  "nd_na && nd.tll == 0", ds_cstr(actions), lflow_ref);

    if (!learn_from_arp_request) {
        /* Add flow to skip GARP LLA if we don't know it already.
         * From RFC 2461, section 4.4, Neighbor Advertisement Message
         * Format, the Destination Address should be:
         *   For solicited advertisements, the Source Address of
         *   an invoking Neighbor Solicitation or, if the
         *   solicitation's Source Address is the unspecified
         *   address, the all-nodes multicast address. */
        ds_clear(actions);
        ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                               " = lookup_nd(inport, nd.target, nd.tll); "
                               REGBIT_LOOKUP_NEIGHBOR_IP_RESULT
                               " = lookup_nd_ip(inport, nd.target); %snext;",
                               flood);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 110,
                      "nd_na && ip6.src == fe80::/10 && ip6.dst == ff00::/8",
                      ds_cstr(actions), lflow_ref);

        ds_clear(actions);
        ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                               " = lookup_nd(inport, nd.target, eth.src); "
                               REGBIT_LOOKUP_NEIGHBOR_IP_RESULT
                               " = lookup_nd_ip(inport, nd.target); %snext;",
                               flood);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 115,
                      "nd_na && nd.tll == 0 && "
                      "ip6.src == fe80::/10 && ip6.dst == ff00::/8",
                      ds_cstr(actions), lflow_ref);
    }

    /* For other packet types, we can skip neighbor learning.
     * So set REGBIT_LOOKUP_NEIGHBOR_RESULT to 1. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 0, "1",
                  REGBIT_LOOKUP_NEIGHBOR_RESULT" = 1; next;",
                  lflow_ref);

    /* Flows for LEARN_NEIGHBOR. */
    /* Skip Neighbor learning if not required. */
    ds_clear(match);
    ds_put_format(match, REGBIT_LOOKUP_NEIGHBOR_RESULT" == 1%s",
                  learn_from_arp_request ? "" :
                  " || "REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" == 0");
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 100,
                  ds_cstr(match), "mac_cache_use; next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 90, "arp",
                  "put_arp(inport, arp.spa, arp.sha); next;", lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_ARP,
                                                 od->nbr->copp,
                                                 meter_groups)));

    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 95,
                  "nd_ns && (ip6.src == 0 || nd.sll == 0)", "next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 95,
                  "nd_na && nd.tll == 0",
                  "put_nd(inport, nd.target, eth.src); next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                            od->nbr->copp,
                                                            meter_groups)));

    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 90,
                  "nd_na", "put_nd(inport, nd.target, nd.tll); next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_ND_NA,
                                                            od->nbr->copp,
                                                            meter_groups)));

    ovn_lflow_add(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR, 90,
                  "nd_ns", "put_nd(inport, ip6.src, nd.sll); next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_ND_NS,
                                                            od->nbr->copp,
                                                            meter_groups)));

    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_LEARN_NEIGHBOR,
                               lflow_ref);
}

/* Logical router ingress Table 1: Neighbor lookup lflows
 * for logical router ports. */
static void
build_neigh_learning_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);

    if (is_transit_router_port(op)) {
        return;
    }

    bool learn_from_arp_request = smap_get_bool(&op->od->nbr->options,
        "always_learn_from_arp_request", true);

    /* Check if we need to learn mac-binding from ARP requests. */
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        if (!learn_from_arp_request) {
            /* ARP request to this address should always get learned,
             * so add a priority-110 flow to set
             * REGBIT_LOOKUP_NEIGHBOR_IP_RESULT to 1. */
            ds_clear(match);
            ds_put_format(match,
                          "inport == %s && arp.spa == %s/%u && "
                          "arp.tpa == %s && arp.op == 1",
                          op->json_key,
                          op->lrp_networks.ipv4_addrs[i].network_s,
                          op->lrp_networks.ipv4_addrs[i].plen,
                          op->lrp_networks.ipv4_addrs[i].addr_s);
            if (lrp_is_l3dgw(op)) {
                ds_put_format(match, " && is_chassis_resident(%s)",
                              op->cr_port->json_key);
            }
            const char *actions_s = REGBIT_LOOKUP_NEIGHBOR_RESULT
                              " = lookup_arp(inport, arp.spa, arp.sha); "
                              REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" = 1;"
                              " next;";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 110,
                          ds_cstr(match), actions_s, lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }
        ds_clear(match);
        ds_put_format(match,
                      "inport == %s && arp.spa == %s/%u && arp.op == 1",
                      op->json_key,
                      op->lrp_networks.ipv4_addrs[i].network_s,
                      op->lrp_networks.ipv4_addrs[i].plen);
        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, " && is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }
        ds_clear(actions);
        ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                      " = lookup_arp(inport, arp.spa, arp.sha); %snext;",
                      learn_from_arp_request ? "" :
                      REGBIT_LOOKUP_NEIGHBOR_IP_RESULT
                      " = lookup_arp_ip(inport, arp.spa); ");
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 100,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }

    /* Check if we need to learn mac-binding from ND NS. */
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        if (in6_is_lla(&op->lrp_networks.ipv6_addrs[i].addr)) {
            continue;
        }

        if (!learn_from_arp_request) {
            /* ND NS request to this address should always get learned,
             * so add a priority-110 flow to set
             * REGBIT_LOOKUP_NEIGHBOR_IP_RESULT to 1. */
            ds_clear(match);
            ds_put_format(match,
                          "inport == %s && ip6.src == %s/%u && "
                          "nd.target == %s && nd_ns",
                          op->json_key,
                          op->lrp_networks.ipv6_addrs[i].network_s,
                          op->lrp_networks.ipv6_addrs[i].plen,
                          op->lrp_networks.ipv6_addrs[i].addr_s);
            if (lrp_is_l3dgw(op)) {
                ds_put_format(match, " && is_chassis_resident(%s)",
                              op->cr_port->json_key);
            }
            const char *actions_s = REGBIT_LOOKUP_NEIGHBOR_RESULT
                              " = lookup_nd(inport, ip6.src, nd.sll); "
                              REGBIT_LOOKUP_NEIGHBOR_IP_RESULT" = 1;"
                              " next;";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 110,
                          ds_cstr(match), actions_s, lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }
        ds_clear(match);
        ds_put_format(match,
                      "inport == %s && ip6.src == %s/%u && nd_ns",
                      op->json_key,
                      op->lrp_networks.ipv6_addrs[i].network_s,
                      op->lrp_networks.ipv6_addrs[i].plen);
        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, " && is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }
        ds_clear(actions);
        ds_put_format(actions, REGBIT_LOOKUP_NEIGHBOR_RESULT
                      " = lookup_nd(inport, ip6.src, nd.sll); %snext;",
                      learn_from_arp_request ? "" :
                      REGBIT_LOOKUP_NEIGHBOR_IP_RESULT
                      " = lookup_nd_ip(inport, ip6.src); ");
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 100,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }

    if (lrp_is_l3dgw(op)) {
        ds_clear(match);
        ds_put_format(match, "inport == %s && (nd_na || nd_ns) && "
                             "eth.mcast && "
                             "!is_chassis_resident(%s)", op->json_key,
                             op->cr_port->json_key);
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_LOOKUP_NEIGHBOR, 120,
                      ds_cstr(match), REGBIT_LOOKUP_NEIGHBOR_RESULT" = 1; "
                      "next;", lflow_ref, WITH_HINT(&op->nbrp->header_));
    }
}

/* Logical router ingress table ND_RA_OPTIONS & ND_RA_RESPONSE: IPv6 Router
 * Adv (RA) options and response. */
static void
build_ND_RA_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        const struct shash *meter_groups,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    if (is_transit_router_port(op) || op->nbrp->peer || !op->peer) {
        return;
    }

    if (!op->lrp_networks.n_ipv6_addrs) {
        return;
    }

    const char *address_mode = smap_get(
        &op->nbrp->ipv6_ra_configs, "address_mode");

    if (!address_mode) {
        return;
    }
    if (strcmp(address_mode, "slaac") &&
        strcmp(address_mode, "dhcpv6_stateful") &&
        strcmp(address_mode, "dhcpv6_stateless")) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Invalid address mode [%s] defined",
                     address_mode);
        return;
    }

    ds_clear(match);
    ds_put_format(match, "inport == %s && ip6.dst == ff02::2 && nd_rs",
                          op->json_key);
    ds_clear(actions);

    const char *mtu_s = smap_get(
        &op->nbrp->ipv6_ra_configs, "mtu");

    /* As per RFC 2460, 1280 is minimum IPv6 MTU. */
    uint32_t mtu = (mtu_s && atoi(mtu_s) >= 1280) ? atoi(mtu_s) : 0;

    ds_put_format(actions, REGBIT_ND_RA_OPTS_RESULT" = put_nd_ra_opts("
                  "addr_mode = \"%s\", slla = %s",
                  address_mode, op->lrp_networks.ea_s);
    if (mtu > 0) {
        ds_put_format(actions, ", mtu = %u", mtu);
    }

    const char *prf = smap_get_def(
        &op->nbrp->ipv6_ra_configs, "router_preference", "MEDIUM");
    if (strcmp(prf, "MEDIUM")) {
        ds_put_format(actions, ", router_preference = \"%s\"", prf);
    }

    const char *ra_rdnss = smap_get(&op->nbrp->ipv6_ra_configs, "rdnss");
    if (ra_rdnss) {
        ds_put_format(actions, ", rdnss = %s", ra_rdnss);
    }

    const char *ra_dnssl = smap_get(&op->nbrp->ipv6_ra_configs, "dnssl");
    if (ra_dnssl) {
        ds_put_format(actions, ", dnssl = \"%s\"", ra_dnssl);
    }

    const char *route_info = smap_get(&op->nbrp->ipv6_ra_configs,
                                      "route_info");
    if (route_info) {
        ds_put_format(actions, ", route_info = \"%s\"", route_info);
    }

    bool add_rs_response_flow = false;

    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        if (in6_is_lla(&op->lrp_networks.ipv6_addrs[i].network)) {
            continue;
        }

        ds_put_format(actions, ", prefix = %s/%u",
                      op->lrp_networks.ipv6_addrs[i].network_s,
                      op->lrp_networks.ipv6_addrs[i].plen);

        add_rs_response_flow = true;
    }

    if (add_rs_response_flow) {
        ds_put_cstr(actions, "); next;");
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ND_RA_OPTIONS, 50,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_ND_RA_OPTS,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
        ds_clear(actions);
        ds_clear(match);
        ds_put_format(match, "inport == %s && ip6.dst == ff02::2 && "
                      "nd_ra && "REGBIT_ND_RA_OPTS_RESULT, op->json_key);

        char ip6_str[INET6_ADDRSTRLEN + 1];
        struct in6_addr lla;
        in6_generate_lla(op->lrp_networks.ea, &lla);
        memset(ip6_str, 0, sizeof(ip6_str));
        ipv6_string_mapped(ip6_str, &lla);
        ds_put_format(actions, "eth.dst = eth.src; eth.src = %s; "
                      "ip6.dst = ip6.src; ip6.src = %s; "
                      "outport = inport; flags.loopback = 1; "
                      "output;",
                      op->lrp_networks.ea_s, ip6_str);
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ND_RA_RESPONSE, 50,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }
}

/* Logical router ingress table ND_RA_OPTIONS & ND_RA_RESPONSE: RS
 * responder, by default goto next. (priority 0). */
static void
build_ND_RA_flows_for_lrouter(struct ovn_datapath *od,
                              struct lflow_table *lflows,
                              struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ND_RA_OPTIONS, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ND_RA_RESPONSE, 0, "1", "next;",
                  lflow_ref);
}

/* Logical router ingress table IP_ROUTING_PRE:
 * by default goto next. (priority 0). */
static void
build_ip_routing_pre_flows_for_lrouter(struct ovn_datapath *od,
                                       struct lflow_table *lflows,
                                       struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING_PRE, 0, "1",
                  REG_ROUTE_TABLE_ID" = 0; next;", lflow_ref);
}

static void
build_default_route_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct simap *route_tables, const struct hmap *lr_ports)
{
    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_IP_ROUTING_ECMP,
                               od->datapath_lflows);
    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_IP_ROUTING,
                               od->datapath_lflows);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING_ECMP, 150,
                  REG_ECMP_GROUP_ID" == 0", "next;",
                  od->datapath_lflows);

    for (int i = 0; i < od->nbr->n_ports; i++) {
        struct ovn_port *op = ovn_port_find(lr_ports, od->nbr->ports[i]->name);
        if (op) {
            build_route_table_lflow(op, lflows, route_tables, NULL);
        }
    }

}

void
build_route_data_flows_for_lrouter(
        const struct ovn_datapath *od, struct lflow_table *lflows,
        const struct group_ecmp_datapath *route_node,
        const struct sset *bfd_ports)
{
    struct ecmp_groups_node *group;
    HMAP_FOR_EACH (group, hmap_node, &route_node->ecmp_groups) {
        /* add a flow in IP_ROUTING, and one flow for each member in
         * IP_ROUTING_ECMP. */
        build_ecmp_route_flow(lflows, od, group, route_node->lflow_ref, NULL);

        /* If src or dst port is specified for selection_fields, install
         * separate ECMP flows with protocol match of TCP, UDP and SCTP */
        if (sset_contains(&group->selection_fields, "tp_src") ||
            sset_contains(&group->selection_fields, "tp_dst")) {
            build_ecmp_route_flow(lflows, od, group,
                                  route_node->lflow_ref, "tcp");
            build_ecmp_route_flow(lflows, od, group,
                                  route_node->lflow_ref, "udp");
            build_ecmp_route_flow(lflows, od, group,
                                  route_node->lflow_ref, "sctp");
        }
    }
    const struct unique_routes_node *ur;
    HMAP_FOR_EACH (ur, hmap_node, &route_node->unique_routes) {
        build_route_flow(lflows, od, ur->route, bfd_ports,
                         route_node->lflow_ref);
    }
}

static void
build_route_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        const struct group_ecmp_route_data *route_data,
        struct simap *route_tables, const struct sset *bfd_ports,
        const struct hmap *lr_ports)
{
    ovs_assert(od->nbr);
    build_default_route_flows_for_lrouter(od, lflows, route_tables, lr_ports);

    const struct group_ecmp_datapath *datapath_node =
        group_ecmp_datapath_lookup(route_data, od);
    if (!datapath_node) {
        return;
    }
    build_route_data_flows_for_lrouter(od, lflows, datapath_node, bfd_ports);
}

static void
build_lrouter_ip_mcast_igmp_mld(struct ovn_igmp_group *igmp_group,
                                struct lflow_table *lflows,
                                struct ds *actions, struct ds *match,
                                struct lflow_ref *lflow_ref)
{
    ovs_assert(igmp_group->datapath->nbr);

    if (!igmp_group->datapath->mcast_info.rtr.relay) {
        return;
    }

    ds_clear(match);
    ds_clear(actions);
    if (IN6_IS_ADDR_V4MAPPED(&igmp_group->address)) {
        ds_put_format(match, "ip4 && ip4.dst == %s ",
                      igmp_group->mcgroup.name);
    } else {
        ds_put_format(match, "ip6 && ip6.dst == %s ",
                      igmp_group->mcgroup.name);
    }
    if (igmp_group->datapath->mcast_info.rtr.flood_static) {
        ds_put_cstr(actions,
                    "clone { "
                        "outport = \""MC_STATIC"\"; "
                        "ip.ttl--; "
                        "next; "
                    "};");
    }
    ds_put_format(actions, "outport = \"%s\"; ip.ttl--; next;",
                  igmp_group->mcgroup.name);
    ovn_lflow_add(lflows, igmp_group->datapath, S_ROUTER_IN_IP_ROUTING, 10500,
                  ds_cstr(match), ds_cstr(actions),
                  lflow_ref);
}

/* IP Multicast lookup. Here we set the output port, adjust TTL and
 * advance to next table (priority 500).
 */
static void
build_mcast_lookup_flows_for_lrouter(struct ovn_datapath *od,
                                     struct lflow_table *lflows,
                                     struct ds *match,
                                     struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);

    /* Drop IPv6 multicast traffic that shouldn't be forwarded,
     * i.e., router solicitation and router advertisement.
     */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10550,
                  "nd_rs || nd_ra", debug_drop_action(),
                  lflow_ref);
    if (!od->mcast_info.rtr.relay) {
        return;
    }

    /* If needed, flood unregistered multicast on statically configured
     * ports. Otherwise drop any multicast traffic.
     */
    if (od->mcast_info.rtr.flood_static) {
        /* MLD and IGMP packets that need to be flooded statically
         * should be flooded without decrementing TTL (it's always
         * 1).  To prevent packets looping for ever (to some extent),
         * drop IGMP/MLD packets that are received from the router's
         * own mac addresses.
         */
        struct ovn_port *op;
        HMAP_FOR_EACH (op, dp_node, &od->ports) {
            ds_clear(match);
            ds_put_format(match, "eth.src == %s && igmp",
                          op->lrp_networks.ea_s);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10550,
                          ds_cstr(match), debug_drop_action(),
                          lflow_ref);

            ds_clear(match);
            ds_put_format(match, "eth.src == %s && (mldv1 || mldv2)",
                          op->lrp_networks.ea_s);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10550,
                          ds_cstr(match), debug_drop_action(),
                          lflow_ref);
        }

        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10460,
                      "igmp",
                      "clone { "
                            "outport = \""MC_STATIC"\"; "
                            "next; "
                      "};",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10460,
                      "mldv1 || mldv2",
                      "clone { "
                            "outport = \""MC_STATIC"\"; "
                            "next; "
                      "};",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10450,
                      "ip4.mcast || ip6.mcast",
                      "clone { "
                            "outport = \""MC_STATIC"\"; "
                            "ip.ttl--; "
                            "next; "
                      "};",
                      lflow_ref);
    } else {
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_ROUTING, 10450,
                      "ip4.mcast || ip6.mcast", debug_drop_action(),
                      lflow_ref);
    }
}

static struct route_policy *
route_policies_lookup(struct hmap *route_policies, size_t hash,
                      struct route_policy *new_rp)
{
    struct route_policy *rp;
    HMAP_FOR_EACH_WITH_HASH (rp, key_node, hash, route_policies) {
        if (rp->rule != new_rp->rule) {
            continue;
        }

        if (rp->chain_id != new_rp->chain_id) {
            continue;
        }

        if (rp->jump_chain_id != new_rp->jump_chain_id) {
            continue;
        }

        if (rp->n_valid_nexthops != new_rp->n_valid_nexthops) {
            continue;
        }

        size_t i;
        for (i = 0; i < new_rp->n_valid_nexthops; i++) {
            size_t j;

            for (j = 0; j < rp->n_valid_nexthops; j++) {
                if (!strcmp(new_rp->valid_nexthops[i],
                            rp->valid_nexthops[j])) {
                    break;
                }
            }

            if (j == rp->n_valid_nexthops) {
                break;
            }
        }

        if (i == new_rp->n_valid_nexthops) {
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

void
build_route_policies(struct ovn_datapath *od, const struct hmap *lr_ports,
                     const struct hmap *bfd_connections,
                     struct hmap *route_policies,
                     struct hmap *bfd_active_connections,
                     struct simap *chain_ids)
{
    struct route_policy *rp;

    /* Create chain numeric ids for policies with chain name set */
    for (int i = 0; i < od->nbr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = od->nbr->policies[i];
        uint32_t id;

        if (policy_chain_id(chain_ids, rule->chain, &id) && id == 0) {
            policy_chain_add(chain_ids, rule->chain);
        }
    }

    for (int i = 0; i < od->nbr->n_policies; i++) {
        const struct nbrec_logical_router_policy *rule = od->nbr->policies[i];

        if (rule->nexthop && rule->nexthop[0]) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
            VLOG_WARN_RL(&rl, "Logical router: %s, policy uses deprecated"
                         " column \"nexthop\", this column is ignored. Please"
                         "use \"nexthops\" column instead.", od->nbr->name);
            continue;
        }

        size_t n_valid_nexthops = 0;
        char **valid_nexthops = NULL;
        uint32_t chain_id = 0;
        uint32_t jump_chain_id = 0;

        /* Skip policy if chain name is set but id was not created above */
        if (policy_chain_id(chain_ids, rule->chain, &chain_id)
            && chain_id == 0) {
            continue;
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

        if (!strcmp(rule->action, "reroute")) {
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

            valid_nexthops = xcalloc(rule->n_nexthops, sizeof *valid_nexthops);
            for (size_t j = 0; j < rule->n_nexthops; j++) {
                char *nexthop = rule->nexthops[j];
                if (!nexthop || !nexthop[0]) {
                    continue;
                }

                struct ovn_port *out_port = NULL;
                bool is_ipv4 = strchr(nexthop, '.') ? true : false;

                if (!find_policy_outport(od, lr_ports, rule, nexthop, is_ipv4,
                                         NULL, &out_port)) {
                    continue;
                }
                if (!check_bfd_state(rule, out_port, nexthop,
                                     bfd_connections,
                                     bfd_active_connections)) {
                    continue;
                }
                valid_nexthops[n_valid_nexthops++] = nexthop;
            }

            if (!n_valid_nexthops) {
                free(valid_nexthops);
                continue;
            }
        }

        struct route_policy *new_rp = xzalloc(sizeof *new_rp);
        new_rp->rule = rule;
        new_rp->n_valid_nexthops = n_valid_nexthops;
        new_rp->valid_nexthops = valid_nexthops;
        new_rp->chain_id = chain_id;
        new_rp->jump_chain_id = jump_chain_id;

        size_t hash = uuid_hash(&od->key);
        rp = route_policies_lookup(route_policies, hash, new_rp);
        if (!rp) {
            hmap_insert(route_policies, &new_rp->key_node, hash);
        } else {
            free(valid_nexthops);
            free(new_rp);
        }
    }
}

/* Logical router ingress table POLICY: Policy.
 *
 * A packet that arrives at this table is an IP packet that should be
 * permitted/denied/rerouted to the address in the rule's nexthop.
 * This table sets outport to the correct out_port,
 * eth.src to the output port's MAC address,
 * and REG_NEXT_HOP_IPV4/REG_NEXT_HOP_IPV6 to the next-hop IP address
 * (leaving 'ip[46].dst', the packet’s final destination, unchanged), and
 * advances to the next table for ARP/ND resolution. */
static void
build_ingress_policy_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        const struct hmap *lr_ports,
        struct hmap *route_policies,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    /* This is a catch-all rule. It has the lowest priority (0)
     * does a match-all("1") and pass-through (next) */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY, 0, "1",
                  REG_ECMP_GROUP_ID" = 0; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POLICY_ECMP, 150,
                  REG_ECMP_GROUP_ID" == 0", "next;",
                  lflow_ref);
    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_POLICY_ECMP,
                               lflow_ref);

    /* Convert routing policies to flows. */
    uint16_t ecmp_group_id = 1;
    struct route_policy *rp;
    HMAP_FOR_EACH_WITH_HASH (rp, key_node, uuid_hash(&od->key),
                             route_policies) {
        const struct nbrec_logical_router_policy *rule = rp->rule;
        bool is_ecmp_reroute =
            (!strcmp(rule->action, "reroute") && rule->n_nexthops > 1);

        if (is_ecmp_reroute) {
            build_ecmp_routing_policy_flows(lflows, od, lr_ports, rp,
                                            ecmp_group_id, lflow_ref);
            ecmp_group_id++;
        } else {
            build_routing_policy_flow(lflows, od, lr_ports, rp,
                                      &rule->header_, lflow_ref);
        }
    }
}

/* Local router ingress table ARP_RESOLVE: ARP Resolution. */
static void
build_arp_resolve_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    /* Multicast packets already have the outport set so just advance to
     * next table (priority 500). */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 500,
                  "ip4.mcast || ip6.mcast", "next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 1,
                  REGBIT_NEXTHOP_IS_IPV4 " == 1",
                  "get_arp(outport, " REG_NEXT_HOP_IPV4 "); next;",
                  lflow_ref);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 1,
                  REGBIT_NEXTHOP_IS_IPV4 " == 0",
                  "get_nd(outport, " REG_NEXT_HOP_IPV6 "); next;",
                  lflow_ref);

    ovn_lflow_add_default_drop(lflows, od, S_ROUTER_IN_ARP_RESOLVE,
                               lflow_ref);
}

/* Local router ingress table ARP_RESOLVE: ARP Resolution.
 *
 * Any unicast packet that reaches this table is an IP packet whose
 * next-hop IP address is in REG_NEXT_HOP_IPV4/REG_NEXT_HOP_IPV6
 * (ip4.dst/ipv6.dst is the final destination).
 * This table resolves the IP address in
 * REG_NEXT_HOP_IPV4/REG_NEXT_HOP_IPV6 into an output port in outport and
 * an Ethernet address in eth.dst.
 */

/* This function adds ARP resolve flows related to a LRP. */
static void
build_arp_resolve_flows_for_lrp(struct ovn_port *op,
                                struct lflow_table *lflows,
                                struct ds *match, struct ds *actions,
                                struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    /* This is a logical router port. If next-hop IP address in
     * REG_NEXT_HOP_IPV4/REG_NEXT_HOP_IPV6 matches IP address of this
     * router port, then the packet is intended to eventually be sent
     * to this logical port. Set the destination mac address using
     * this port's mac address.
     *
     * The packet is still in peer's logical pipeline. So the match
     * should be on peer's outport. */
    if (op->peer && op->nbrp->peer) {
        if (op->lrp_networks.n_ipv4_addrs) {
            ds_clear(match);
            ds_put_format(match, "outport == %s && "
                          REG_NEXT_HOP_IPV4 "== ",
                          op->peer->json_key);
            op_put_v4_networks(match, op, false);

            ds_clear(actions);
            ds_put_format(actions, "eth.dst = %s; next;",
                          op->lrp_networks.ea_s);
            ovn_lflow_add(lflows, op->peer->od, S_ROUTER_IN_ARP_RESOLVE, 100,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }

        if (op->lrp_networks.n_ipv6_addrs) {
            ds_clear(match);
            ds_put_format(match, "outport == %s && "
                          REG_NEXT_HOP_IPV6 " == ",
                          op->peer->json_key);
            op_put_v6_networks(match, op);

            ds_clear(actions);
            ds_put_format(actions, "eth.dst = %s; next;",
                          op->lrp_networks.ea_s);
            ovn_lflow_add(lflows, op->peer->od, S_ROUTER_IN_ARP_RESOLVE, 100,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }
    }

    if (lrp_is_l3dgw(op)) {
        const char *redirect_type = smap_get(&op->nbrp->options,
                                             "redirect-type");
        if (redirect_type && !strcasecmp(redirect_type, "bridged")) {
            /* Packet is on a non gateway chassis and
             * has an unresolved ARP on a network behind gateway
             * chassis attached router port. Since, redirect type
             * is "bridged", instead of calling "get_arp"
             * on this node, we will redirect the packet to gateway
             * chassis, by setting destination mac router port mac.*/
            ds_clear(match);
            ds_put_format(match, "outport == %s && "
                          "!is_chassis_resident(%s)", op->json_key,
                          op->cr_port->json_key);
            ds_clear(actions);
            ds_put_format(actions, "eth.dst = %s; next;",
                          op->lrp_networks.ea_s);

            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ARP_RESOLVE, 50,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&op->nbrp->header_));
        }
    }
}

static void
build_routing_protocols_redirect_rule__(
        const char *s_addr, const char *redirect_port_name, int protocol_port,
        const char *proto, bool is_ipv6, struct ovn_port *ls_peer,
        struct lflow_table *lflows, struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref, bool clone)
{
    int ip_ver = is_ipv6 ? 6 : 4;
    ds_clear(actions);
    if (clone) {
        ds_put_format(actions,
                      "clone { outport = \"%s\"; output; }; "
                      "outport = %s; output;",
                      redirect_port_name, ls_peer->json_key);
    } else {
        ds_put_format(actions, "outport = \"%s\"; output;",
                      redirect_port_name);
    }

    /* Redirect packets in the input pipeline destined for LR's IP
     * and the routing protocol's port to the LSP specified in
     * 'routing-protocol-redirect' option.*/
    ds_clear(match);
    ds_put_format(match, "ip%d.dst == %s && %s.dst == %d", ip_ver, s_addr,
                  proto, protocol_port);
    ovn_lflow_add(lflows, ls_peer->od, S_SWITCH_IN_L2_LKUP, 100,
                  ds_cstr(match),
                  ds_cstr(actions),
                  lflow_ref);

    /* To accomodate "peer" nature of the routing daemons, redirect also
     * replies to the daemons' client requests. */
    ds_clear(match);
    ds_put_format(match, "ip%d.dst == %s && %s.src == %d", ip_ver, s_addr,
                  proto, protocol_port);
    ovn_lflow_add(lflows, ls_peer->od, S_SWITCH_IN_L2_LKUP, 100,
                  ds_cstr(match),
                  ds_cstr(actions),
                  lflow_ref);
}

static void
apply_routing_protocols_redirect__(
        const char *s_addr, const char *redirect_port_name, int protocol_flags,
        bool is_ipv6, struct ovn_port *ls_peer, struct lflow_table *lflows,
        struct ds *match, struct ds *actions, struct lflow_ref *lflow_ref,
        bool clone_bfd_traffic)
{
    if (protocol_flags & REDIRECT_BGP) {
        build_routing_protocols_redirect_rule__(s_addr, redirect_port_name,
                                                179, "tcp", is_ipv6, ls_peer,
                                                lflows, match, actions,
                                                lflow_ref, false);
    }

    if (protocol_flags & REDIRECT_BFD) {
        build_routing_protocols_redirect_rule__(s_addr, redirect_port_name,
                                                3784, "udp", is_ipv6, ls_peer,
                                                lflows, match, actions,
                                                lflow_ref, clone_bfd_traffic);
    }

    /* Because the redirected port shares IP and MAC addresses with the LRP,
     * special consideration needs to be given to the signaling protocols. */
    ds_clear(actions);
    ds_put_format(actions,
                 "clone { outport = \"%s\"; output; }; "
                 "outport = %s; output;",
                  redirect_port_name, ls_peer->json_key);
    if (is_ipv6) {
        /* Ensure that redirect port receives copy of NA messages destined to
         * its IP.*/
        ds_clear(match);
        ds_put_format(match, "ip6.dst == %s && nd_na", s_addr);
        ovn_lflow_add(lflows, ls_peer->od, S_SWITCH_IN_L2_LKUP, 100,
                      ds_cstr(match),
                      ds_cstr(actions),
                      lflow_ref);
    } else {
        /* Ensure that redirect port receives copy of ARP replies destined to
         * its IP */
        ds_clear(match);
        ds_put_format(match, "arp.op == 2 && arp.tpa == %s", s_addr);
        ovn_lflow_add(lflows, ls_peer->od, S_SWITCH_IN_L2_LKUP, 100,
                      ds_cstr(match),
                      ds_cstr(actions),
                      lflow_ref);
    }
}

static int
parse_redirected_routing_protocols(struct ovn_port *lrp) {
    int redirected_protocol_flags = 0;
    const char *redirect_protocols = smap_get(&lrp->nbrp->options,
                                              "routing-protocols");
    if (!redirect_protocols) {
        return redirected_protocol_flags;
    }

    char *proto;
    char *save_ptr = NULL;
    char *tokstr = xstrdup(redirect_protocols);
    for (proto = strtok_r(tokstr, ",", &save_ptr); proto != NULL;
         proto = strtok_r(NULL, ",", &save_ptr)) {
        if (!strcmp(proto, "BGP")) {
            redirected_protocol_flags |= REDIRECT_BGP;
            continue;
        }

        if (!strcmp(proto, "BFD")) {
            redirected_protocol_flags |= REDIRECT_BFD;
            continue;
        }

        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Option 'routing-protocols' encountered unknown "
                          "value %s",
                          proto);
    }
    free(tokstr);
    return redirected_protocol_flags;
}

static void
build_lrouter_routing_protocol_redirect(
        struct ovn_port *op, struct lflow_table *lflows, struct ds *match,
        struct ds *actions, struct lflow_ref *lflow_ref,
        const struct hmap *ls_ports, const struct sset *bfd_ports)
{
    /* LRP has to have a peer.*/
    if (!op->peer) {
        return;
    }

    /* LRP has to have NB record.*/
    if (!op->nbrp) {
        return;
    }

    /* Proceed only for LRPs that have 'routing-protocol-redirect' option set.
     * Value of this option is the name of LSP to which the routing protocol
     * traffic will be redirected. */
    const char *redirect_port_name = smap_get(&op->nbrp->options,
                                              "routing-protocol-redirect");
    if (!redirect_port_name) {
        return;
    }

    /* Ensure that LSP, to which the routing protocol traffic is redirected,
     * exists. */
    struct ovn_port *lsp_in_peer = ovn_port_find(ls_ports,
                                                 redirect_port_name);
    if (!lsp_in_peer) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Option 'routing-protocol-redirect' set on Logical "
                          "Router Port '%s' refers to non-existent Logical "
                          "Switch Port. Routing protocol redirecting won't be "
                          "configured.",
                          op->key);
        return;
    }
    if (lsp_in_peer->od != op->peer->od) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Logical Router Port '%s' is connected to a "
                          "different switch than the Logical Switch Port "
                          "'%s' defined in its 'routing-protocol-redirect' "
                          "option. Routing protocol redirecting won't be "
                          "configured.",
                          op->key, redirect_port_name);
        return;
    }

    int redirected_protocols = parse_redirected_routing_protocols(op);
    if (!redirected_protocols) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
        VLOG_WARN_RL(&rl, "Option 'routing-protocol-redirect' is set on "
                          "Logical Router Port '%s' but no known protocols "
                          "were set via 'routing-protocols' options. This "
                          "configuration has no effect.",
                          op->key);
        return;
    }

    /* If BFD support is enabled in OVN we need to forward it to router
     * pipeline.
     */
    bool clone_bfd_traffic = (redirected_protocols & REDIRECT_BFD) &&
                             bfd_is_port_running(bfd_ports, op->key);
    /* Redirect traffic destined for LRP's IPs and the specified routing
     * protocol ports to the port defined in 'routing-protocol-redirect'
     * option.*/
    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        const char *ip_s = op->lrp_networks.ipv4_addrs[i].addr_s;
        apply_routing_protocols_redirect__(ip_s, redirect_port_name,
                                           redirected_protocols, false,
                                           op->peer, lflows, match, actions,
                                           lflow_ref, clone_bfd_traffic);
    }
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        const char *ip_s = op->lrp_networks.ipv6_addrs[i].addr_s;
        apply_routing_protocols_redirect__(ip_s, redirect_port_name,
                                           redirected_protocols, true,
                                           op->peer, lflows, match, actions,
                                           lflow_ref, clone_bfd_traffic);
    }

    /* Drop ARP replies and IPv6 RA/NA packets originating from
     * 'routing-protocol-redirect' LSP. As this port shares IP and MAC
     * addresses with LRP, we don't want to create duplicates.*/
    ds_clear(match);
    ds_put_format(match, "inport == \"%s\" && arp.op == 2",
                  redirect_port_name);
    ovn_lflow_add(lflows, op->peer->od, S_SWITCH_IN_CHECK_PORT_SEC, 80,
                  ds_cstr(match),
                  REGBIT_PORT_SEC_DROP " = 1; next;",
                  lflow_ref);

    ds_clear(match);
    ds_put_format(match, "inport == \"%s\" && nd_na",
                  redirect_port_name);
    ovn_lflow_add(lflows, op->peer->od, S_SWITCH_IN_CHECK_PORT_SEC, 80,
                  ds_cstr(match),
                  REGBIT_PORT_SEC_DROP " = 1; next;",
                  lflow_ref);

    ds_clear(match);
    ds_put_format(match, "inport == \"%s\" && nd_ra",
                  redirect_port_name);
    ovn_lflow_add(lflows, op->peer->od, S_SWITCH_IN_CHECK_PORT_SEC, 80,
                  ds_cstr(match),
                  REGBIT_PORT_SEC_DROP " = 1; next;",
                  lflow_ref);
}

/* This function adds ARP resolve flows related to a LSP. */
static void
build_arp_resolve_flows_for_lsp(
        struct ovn_port *op, struct lflow_table *lflows,
        const struct hmap *lr_ports,
        struct ds *match, struct ds *actions)
{
    ovs_assert(op->nbsp);
    if (!lsp_is_enabled(op->nbsp)) {
        return;
    }

    struct ovn_port *rp;
    if (!vector_is_empty(&op->od->router_ports) && !lsp_is_router(op->nbsp)
        && strcmp(op->nbsp->type, "virtual")) {
        /* This is a logical switch port that backs a VM or a container.
         * Extract its addresses. For each of the address, go through all
         * the router ports attached to the switch (to which this port
         * connects) and if the address in question is reachable from the
         * router port, add an ARP/ND entry in that router's pipeline. */

        for (size_t i = 0; i < op->n_lsp_addrs; i++) {
            const char *ea_s = op->lsp_addrs[i].ea_s;
            for (size_t j = 0; j < op->lsp_addrs[i].n_ipv4_addrs; j++) {
                const char *ip_s = op->lsp_addrs[i].ipv4_addrs[j].addr_s;
                VECTOR_FOR_EACH (&op->od->router_ports, rp) {
                    /* Get the Logical_Router_Port that the
                     * Logical_Switch_Port is connected to, as
                     * 'peer'. */
                    struct ovn_port *peer = ovn_port_get_peer(lr_ports, rp);
                    if (!peer || !peer->nbrp) {
                        continue;
                    }

                    if (lrp_is_l3dgw(peer)) {
                        const char *redirect_type =
                            smap_get(&peer->nbrp->options, "redirect-type");
                        if (redirect_type &&
                            !strcasecmp(redirect_type, "bridged")) {
                            continue;
                        }
                    }

                    if (!lrp_find_member_ip(peer, ip_s)) {
                        continue;
                    }

                    ds_clear(match);
                    ds_put_format(match, "outport == %s && "
                                  REG_NEXT_HOP_IPV4 " == %s",
                                  peer->json_key, ip_s);

                    ds_clear(actions);
                    ds_put_format(actions, "eth.dst = %s; next;", ea_s);
                    ovn_lflow_add(lflows, peer->od, S_ROUTER_IN_ARP_RESOLVE,
                                  100, ds_cstr(match), ds_cstr(actions),
                                  op->lflow_ref,
                                  WITH_HINT(&op->nbsp->header_));
                }
            }

            for (size_t j = 0; j < op->lsp_addrs[i].n_ipv6_addrs; j++) {
                const char *ip_s = op->lsp_addrs[i].ipv6_addrs[j].addr_s;
                VECTOR_FOR_EACH (&op->od->router_ports, rp) {
                    /* Get the Logical_Router_Port that the
                     * Logical_Switch_Port is connected to, as
                     * 'peer'. */
                    struct ovn_port *peer = ovn_port_get_peer(lr_ports, rp);
                    if (!peer || !peer->nbrp) {
                        continue;
                    }

                    if (!lrp_find_member_ip(peer, ip_s)) {
                        continue;
                    }

                    ds_clear(match);
                    ds_put_format(match, "outport == %s && "
                                  REG_NEXT_HOP_IPV6 " == %s",
                                  peer->json_key, ip_s);

                    ds_clear(actions);
                    ds_put_format(actions, "eth.dst = %s; next;", ea_s);
                    ovn_lflow_add(lflows, peer->od, S_ROUTER_IN_ARP_RESOLVE,
                                  100, ds_cstr(match), ds_cstr(actions),
                                  op->lflow_ref,
                                  WITH_HINT(&op->nbsp->header_));
                }
            }
        }
    } else if (lsp_is_router(op->nbsp)) {
        /* This is a logical switch port that connects to a router. */

        /* The peer of this switch port is the router port for which
         * we need to add logical flows such that it can resolve
         * ARP entries for all the other router ports connected to
         * the switch in question. */
        struct ovn_port *peer = ovn_port_get_peer(lr_ports, op);
        if (!peer || !peer->nbrp) {
            return;
        }

        if (peer->od->nbr &&
            smap_get_bool(&peer->od->nbr->options,
                          "dynamic_neigh_routers", false)) {
            return;
        }
        VECTOR_FOR_EACH (&op->od->router_ports, rp) {
            struct ovn_port *router_port = ovn_port_get_peer(lr_ports,  rp);
            if (!router_port || !router_port->nbrp) {
                continue;
            }

            /* Skip the router port under consideration. */
            if (router_port == peer) {
               continue;
            }

            if (router_port->lrp_networks.n_ipv4_addrs) {
                ds_clear(match);
                ds_put_format(match, "outport == %s && "
                              REG_NEXT_HOP_IPV4 " == ",
                              peer->json_key);
                op_put_v4_networks(match, router_port, false);

                ds_clear(actions);
                ds_put_format(actions, "eth.dst = %s; next;",
                                          router_port->lrp_networks.ea_s);
                ovn_lflow_add(lflows, peer->od, S_ROUTER_IN_ARP_RESOLVE, 100,
                              ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                              WITH_HINT(&op->nbsp->header_));
            }

            if (router_port->lrp_networks.n_ipv6_addrs) {
                ds_clear(match);
                ds_put_format(match, "outport == %s && "
                              REG_NEXT_HOP_IPV6 " == ",
                              peer->json_key);
                op_put_v6_networks(match, router_port);

                ds_clear(actions);
                ds_put_format(actions, "eth.dst = %s; next;",
                              router_port->lrp_networks.ea_s);
                ovn_lflow_add(lflows, peer->od, S_ROUTER_IN_ARP_RESOLVE, 100,
                              ds_cstr(match), ds_cstr(actions), op->lflow_ref,
                              WITH_HINT(&op->nbsp->header_));
            }
        }
    }
}

static void
build_arp_nd_lflow_for_lsp_svc_hc(struct ovn_port *op,
                                  const char *svc_monitor_mac,
                                  struct lflow_table *lflows,
                                  struct ds *match,
                                  struct ds *actions)
{
    const struct nbrec_logical_switch_port *nbsp = op->nbsp;
    for (size_t i = 0; i < nbsp->n_health_checks; i++) {
        struct nbrec_logical_switch_port_health_check *lsp_hc =
            nbsp->health_checks[i];

        /* Check if this address is still on the port */
        if (!lport_addresses_contains_ip(op->lsp_addrs, op->n_lsp_addrs,
                                         lsp_hc->address)) {
            continue;
        }

        ds_clear(match);
        ds_clear(actions);

        bool is_ipv4 = strchr(lsp_hc->src_ip, '.') ? true : false;

        build_arp_nd_service_monitor_lflow(svc_monitor_mac, lsp_hc->src_ip,
                                           actions, match, is_ipv4);

        ovn_lflow_add(lflows, op->od, S_SWITCH_IN_ARP_ND_RSP, 110,
                      ds_cstr(match), ds_cstr(actions),
                      op->lflow_ref,
                      WITH_HINT(&op->nbsp->header_));
    }
}

#define ICMP4_NEED_FRAG_FORMAT                           \
    "icmp4_error {"                                      \
    "%s"                                                 \
    REGBIT_EGRESS_LOOPBACK" = 1; "                       \
    REGBIT_PKT_LARGER" = 0; "                            \
    "eth.dst = %s; "                                     \
    "ip4.dst = ip4.src; "                                \
    "ip4.src = %s; "                                     \
    "ip.ttl = 255; "                                     \
    "icmp4.type = 3; /* Destination Unreachable. */ "    \
    "icmp4.code = 4; /* Frag Needed and DF was Set. */ " \
    "icmp4.frag_mtu = %d; "                              \
    "next(pipeline=ingress, table=%d); };"               \

#define ICMP6_NEED_FRAG_FORMAT               \
    "icmp6_error {"                          \
    "%s"                                     \
    REGBIT_EGRESS_LOOPBACK" = 1; "           \
    REGBIT_PKT_LARGER" = 0; "                \
    "eth.dst = %s; "                         \
    "ip6.dst = ip6.src; "                    \
    "ip6.src = %s; "                         \
    "ip.ttl = 255; "                         \
    "icmp6.type = 2; /* Packet Too Big. */ " \
    "icmp6.code = 0; "                       \
    "icmp6.frag_mtu = %d; "                  \
    "next(pipeline=ingress, table=%d); };"

static void
create_icmp_need_frag_lflow(const struct ovn_port *op, int mtu,
                            struct ds *actions, struct ds *match,
                            const char *meter, struct lflow_table *lflows,
                            struct lflow_ref *lflow_ref,
                            const struct ovn_stage *stage, uint16_t priority,
                            bool is_ipv6, const char *extra_match,
                            const char *extra_action)
{
    if ((is_ipv6 && !op->lrp_networks.ipv6_addrs) ||
        (!is_ipv6 && !op->lrp_networks.ipv4_addrs)) {
        return;
    }

    const char *ip = is_ipv6
                     ? op->lrp_networks.ipv6_addrs[0].addr_s
                     : op->lrp_networks.ipv4_addrs[0].addr_s;
    size_t match_len = match->length;

    ds_put_format(match, " && ip%c && "REGBIT_PKT_LARGER
                  " && "REGBIT_EGRESS_LOOPBACK" == 0", is_ipv6 ? '6' : '4');

    if (*extra_match) {
        ds_put_format(match, " && %s", extra_match);
    }

    ds_clear(actions);
    ds_put_format(actions,
                  is_ipv6 ? ICMP6_NEED_FRAG_FORMAT : ICMP4_NEED_FRAG_FORMAT,
                  extra_action, op->lrp_networks.ea_s, ip,
                  mtu, ovn_stage_get_table(S_ROUTER_IN_ADMISSION));

    ovn_lflow_add(lflows, op->od, stage, priority, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_CTRL_METER(meter),
                  WITH_HINT(&op->nbrp->header_));

    ds_truncate(match, match_len);
}

static void
build_icmperr_pkt_big_flows(struct ovn_port *op, int mtu,
                            struct lflow_table *lflows,
                            const struct shash *meter_groups, struct ds *match,
                            struct ds *actions, const struct ovn_stage *stage,
                            struct ovn_port *outport,
                            const char *ct_state_match,
                            struct lflow_ref *lflow_ref)
{
    const char *ipv4_meter = copp_meter_get(COPP_ICMP4_ERR, op->od->nbr->copp,
                                            meter_groups);
    const char *ipv6_meter = copp_meter_get(COPP_ICMP6_ERR, op->od->nbr->copp,
                                            meter_groups);

    ds_clear(match);
    ds_put_format(match, "inport == %s", op->json_key);

    if (outport) {
        ovs_assert(ct_state_match);

        ds_put_format(match, " && outport == %s", outport->json_key);

        create_icmp_need_frag_lflow(op, mtu, actions, match, ipv4_meter,
                                    lflows, lflow_ref, stage, 160, false,
                                    ct_state_match,
                                    "flags.icmp_snat = 1; ");
        create_icmp_need_frag_lflow(op, mtu, actions, match, ipv6_meter,
                                    lflows, lflow_ref, stage, 160, true,
                                    ct_state_match,
                                    "flags.icmp_snat = 1; ");
    }

    create_icmp_need_frag_lflow(op, mtu, actions, match, ipv4_meter, lflows,
                                lflow_ref, stage, 150, false, "", "");
    create_icmp_need_frag_lflow(op, mtu, actions, match, ipv6_meter, lflows,
                                lflow_ref, stage, 150, true, "", "");
}

static void
build_check_pkt_len_flows_for_lrp(struct ovn_port *op,
                                  struct lflow_table *lflows,
                                  const struct hmap *lr_ports,
                                  const struct shash *meter_groups,
                                  struct ds *match, struct ds *actions,
                                  struct lflow_ref *lflow_ref,
                                  const struct chassis_features *features)
{
    int gw_mtu = smap_get_int(&op->nbrp->options, "gateway_mtu", 0);
    if (gw_mtu <= 0) {
        return;
    }

    ds_clear(match);
    ds_put_format(match, "outport == %s", op->json_key);
    const char *mtu_flow_action = features->ct_state_save
                                  ? REG_CT_STATE " = ct_state_save(); next;"
                                  : "next;";
    build_gateway_mtu_flow(lflows, op, S_ROUTER_IN_CHK_PKT_LEN, 50, 55,
                           match, actions, &op->nbrp->header_, lflow_ref,
                           "%s", mtu_flow_action);

    /* Ingress errors are local, but the remote-outport size check above
     * still runs before tunneling. */
    if (!is_transit_router_port(op)) {
        build_icmperr_pkt_big_flows(op, gw_mtu, lflows, meter_groups,
                                    match, actions, S_ROUTER_IN_IP_INPUT,
                                    NULL, NULL, lflow_ref);
    }

    /* Additional match at egress on tracked and reply and dnat-ed traffic. */
    char *ct_match = features->ct_state_save
                     ? xasprintf("%s && %s && %s",
                                 reg_ct_state[CS_TRACKED],
                                 reg_ct_state[CS_REPLY_DIR],
                                 reg_ct_state[CS_DST_NAT])
                     : xstrdup("ct.trk && ct.rpl && ct.dnat");
    for (size_t i = 0; i < op->od->nbr->n_ports; i++) {
        struct ovn_port *rp = ovn_port_find(lr_ports,
                                            op->od->nbr->ports[i]->name);
        if (!rp || rp == op || is_transit_router_port(rp)) {
            continue;
        }

        /* egress traffic */
        build_icmperr_pkt_big_flows(rp, gw_mtu, lflows, meter_groups,
                                    match, actions, S_ROUTER_IN_LARGER_PKTS,
                                    op, ct_match, lflow_ref);
    }
    free(ct_match);

    if (features->ct_commit_nat_v2) {
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_POST_SNAT, 100,
                      "icmp && flags.icmp_snat == 1",
                      "ct_commit_nat(snat);", lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }
}

/* Local router ingress table CHK_PKT_LEN: Check packet length.
 *
 * Any IPv4 packet with outport set to the distributed gateway
 * router port, check the packet length and store the result in the
 * 'REGBIT_PKT_LARGER' register bit.
 *
 * Local router ingress table LARGER_PKTS: Handle larger packets.
 *
 * Any IPv4 packet with outport set to the distributed gateway
 * router port and the 'REGBIT_PKT_LARGER' register bit is set,
 * generate ICMPv4 packet with type 3 (Destination Unreachable) and
 * code 4 (Fragmentation needed).
 * */
static void
build_check_pkt_len_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        const struct hmap *lr_ports,
        struct ds *match, struct ds *actions,
        const struct shash *meter_groups,
        struct lflow_ref *lflow_ref,
        const struct chassis_features *features)
{
    ovs_assert(od->nbr);

    /* Packets are allowed by default. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CHK_PKT_LEN, 0, "1",
                  "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_LARGER_PKTS, 0, "1",
                  "next;", lflow_ref);

    for (size_t i = 0; i < od->nbr->n_ports; i++) {
        struct ovn_port *rp = ovn_port_find(lr_ports,
                                            od->nbr->ports[i]->name);
        if (!rp || !rp->nbrp) {
            continue;
        }
        build_check_pkt_len_flows_for_lrp(rp, lflows, lr_ports, meter_groups,
                                          match, actions, lflow_ref, features);
    }
}

/* Logical router ingress table GW_REDIRECT: Gateway redirect. */
static void
build_gateway_redirect_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    const struct ovn_port *dgp;
    VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
        if (l3dgw_port_has_associated_vtep_lports(dgp)) {
            /* Skip adding redirect lflow for vtep-enabled l3dgw ports.
             * Traffic from hypervisor to VTEP (ramp) switch should go in
             * distributed manner. Only returning routed traffic must go
             * through centralized gateway (or ha-chassis-group).
             * This assumes that attached logical switch with vtep lport(s) has
             * no localnet port(s) for NAT. Otherwise centralized NAT will not
             * work. */
            continue;
        }

        const struct ovsdb_idl_row *stage_hint = NULL;

        if (dgp->nbrp) {
            stage_hint = &dgp->nbrp->header_;
        }

        /* For traffic with outport == l3dgw_port, if the
         * packet did not match any higher priority redirect
         * rule, then the traffic is redirected to the central
         * instance of the l3dgw_port. */
        ds_clear(match);
        ds_put_format(match, "outport == %s", dgp->json_key);
        ds_clear(actions);
        ds_put_format(actions, "outport = %s; next;", dgp->cr_port->json_key);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 50, ds_cstr(match),
                      ds_cstr(actions), lflow_ref, WITH_HINT(stage_hint));
    }

    /* Packets are allowed by default. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 0, "1", "next;",
                  lflow_ref);
}

/* Logical router ingress table GW_REDIRECT: Gateway redirect. */
static void
build_lr_gateway_redirect_flows_for_nats(
        const struct ovn_datapath *od, const struct lr_nat_record *lrnat_rec,
        struct lflow_table *lflows, struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    const struct ovn_port *dgp;
    VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
        if (l3dgw_port_has_associated_vtep_lports(dgp)) {
            /* Skip adding redirect lflow for vtep-enabled l3dgw ports.
             * Traffic from hypervisor to VTEP (ramp) switch should go in
             * distributed manner. Only returning routed traffic must go
             * through centralized gateway (or ha-chassis-group).
             * This assumes that attached logical switch with vtep lport(s) has
             * no localnet port(s) for NAT. Otherwise centralized NAT will not
             * work. */
            continue;
        }

        bool add_def_flow = true;

        for (int j = 0; j < lrnat_rec->n_nat_entries; j++) {
            const struct ovn_nat *nat = &lrnat_rec->nat_entries[j];

            if (!lrouter_dnat_and_snat_is_stateless(nat) ||
                (!nat->nb->allowed_ext_ips && !nat->nb->exempted_ext_ips)) {
                continue;
            }

            const struct ovsdb_idl_row *stage_hint = NULL;

            if (dgp->nbrp) {
                stage_hint = &dgp->nbrp->header_;
            }

            struct ds match_ext = DS_EMPTY_INITIALIZER;
            struct nbrec_address_set  *as = nat->nb->allowed_ext_ips
                ? nat->nb->allowed_ext_ips : nat->nb->exempted_ext_ips;
            ds_put_format(&match_ext, "%s && ip%s.src == $%s",
                          ds_cstr(match), nat_entry_is_v6(nat) ? "6" : "4",
                          as->name);

            if (nat->nb->allowed_ext_ips) {
                ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 75,
                              ds_cstr(&match_ext), ds_cstr(actions), lflow_ref,
                              WITH_HINT(stage_hint));
                if (add_def_flow) {
                    ds_clear(&match_ext);
                    ds_put_format(&match_ext, "ip && ip%s.dst == %s",
                                  nat_entry_is_v6(nat) ? "6" : "4",
                                  nat->nb->external_ip);
                    ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 70,
                                  ds_cstr(&match_ext), debug_drop_action(),
                                  lflow_ref);
                    add_def_flow = false;
                }
            } else if (nat->nb->exempted_ext_ips) {
                ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 75,
                              ds_cstr(&match_ext), debug_drop_action(),
                              lflow_ref, WITH_HINT(stage_hint));
            }
            ds_destroy(&match_ext);
        }
    }
}

/* Local router ingress table ARP_REQUEST: ARP request.
 *
 * In the common case where the Ethernet destination has been resolved,
 * this table outputs the packet (priority 0).  Otherwise, it composes
 * and sends an ARP/IPv6 NA request (priority 100). */
static void
build_arp_request_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        const struct shash *meter_groups,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_REQUEST, 100,
                  "eth.dst == 00:00:00:00:00:00 && "
                  REGBIT_NEXTHOP_IS_IPV4" == 1",
                  "arp { "
                  "eth.dst = ff:ff:ff:ff:ff:ff; "
                  "arp.spa = " REG_SRC_IPV4 "; "
                  "arp.tpa = " REG_NEXT_HOP_IPV4 "; "
                  "arp.op = 1; " /* ARP request */
                  "output; "
                  "}; next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_ARP_RESOLVE,
                                                            od->nbr->copp,
                                                            meter_groups)));
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_REQUEST, 100,
                  "eth.dst == 00:00:00:00:00:00 && "
                  REGBIT_NEXTHOP_IS_IPV4" == 0",
                  "nd_ns { "
                  "nd.target = " REG_NEXT_HOP_IPV6 "; "
                  "output; "
                  "}; next;",
                  lflow_ref, WITH_CTRL_METER(copp_meter_get(COPP_ND_NS_RESOLVE,
                                                            od->nbr->copp,
                                                            meter_groups)));
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_REQUEST, 0, "1", "next;",
                  lflow_ref);
}

static void
build_ecmp_stateful_egr_flows_for_lrouter_port(
    struct ovn_port *op, struct lflow_table *lflows,
    struct ds *match,  struct ds *actions,
    struct lflow_ref *lflow_ref)
{
    ds_clear(match);
    ds_put_format(match, REGBIT_NEEDS_ECMP_STATEFUL_COMMIT " == 1 && ip && "
                  "outport == %s", op->json_key);

    ds_clear(actions);
    ds_put_format(actions,
                  "ct_commit { ct_label.ecmp_reply_eth = eth.dst; "
                              "ct_mark.ecmp_reply_port = %" PRId64 ";}; "
                  "output;",
                  op->sb->tunnel_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_ECMP_STATEFUL_EGR, 100,
                  ds_cstr(match), ds_cstr(actions), lflow_ref);
}

static void
build_ecmp_stateful_egr_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct lflow_ref *lflow_ref)
{
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ECMP_STATEFUL_EGR, 0, "1", "output;",
                  lflow_ref);
}

static void
build_lrouter_network_id_flows(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct ds *match, struct ds *actions, struct lflow_ref *lflow_ref)
{
    const struct ovn_port *op;
    size_t network_id;

    HMAP_FOR_EACH (op, dp_node, &od->ports) {
        /* The ID is consumed only by egress SNAT and is not carried over
         * the tunnel.  Assigning it for a remote outport is redundant. */
        if (is_transit_router_port(op)) {
            continue;
        }

        for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
            if (i > OVN_MAX_NETWORK_ID) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
                VLOG_WARN_RL(&rl, "Logical router port %s already has the max "
                                  "of %d networks configured, so network "
                                  "\"%s/%d\" is assigned "
                                  "flags.network_id = 0.", op->json_key,
                                  OVN_MAX_NETWORK_ID + 1,
                                  op->lrp_networks.ipv4_addrs[i].addr_s,
                                  op->lrp_networks.ipv4_addrs[i].plen);
                network_id = 0;
            } else {
                network_id = i;
            }

            ds_clear(match);
            ds_clear(actions);

            ds_put_format(match, "outport == %s && ip4 && "
                          REG_NEXT_HOP_IPV4 " == %s/%d", op->json_key,
                          op->lrp_networks.ipv4_addrs[i].addr_s,
                          op->lrp_networks.ipv4_addrs[i].plen);

            ds_put_format(actions, "flags.network_id = %"PRIuSIZE"; next;",
                          network_id);

            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_NETWORK_ID, 110,
                          ds_cstr(match), ds_cstr(actions),
                          lflow_ref);
        }

        /* op->lrp_networks.ipv6_addrs will always have LLA and that will be
         * last in the list. So add the flows only if n_ipv6_addrs > 1, and
         * loop n_ipv6_addrs - 1 times. */
        for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs - 1; i++) {
            if (i > OVN_MAX_NETWORK_ID) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 5);
                VLOG_WARN_RL(&rl, "Logical router port %s already has the max "
                                  "of %d networks configured, so network "
                                  "\"%s/%d\" is assigned "
                                  "flags.network_id = 0.", op->json_key,
                                  OVN_MAX_NETWORK_ID + 1,
                                  op->lrp_networks.ipv6_addrs[i].addr_s,
                                  op->lrp_networks.ipv6_addrs[i].plen);
                network_id = 0;
            } else {
                network_id = i;
            }

            ds_clear(match);
            ds_clear(actions);

            ds_put_format(match, "outport == %s && ip6 && "
                          REG_NEXT_HOP_IPV6 " == %s/%d", op->json_key,
                          op->lrp_networks.ipv6_addrs[i].addr_s,
                          op->lrp_networks.ipv6_addrs[i].plen);

            ds_put_format(actions, "flags.network_id = %"PRIuSIZE"; next;",
                          network_id);

            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_NETWORK_ID, 110,
                          ds_cstr(match), ds_cstr(actions), lflow_ref);
        }
    }

    /* Lower-priority flow for the case the next-hop doesn't belong to
     * any of the port networks.  In this case, setting network id to zero
     * explicitly. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_NETWORK_ID, 105, "1",
                  "flags.network_id = 0; next;", lflow_ref);

    /* This lower-priority flow is for the case where northd is upgraded before
     * controller and flags.network_id is not recognized. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_NETWORK_ID, 0,
                  "1", "next;", lflow_ref);
}

/* Logical router egress table DELIVERY: Delivery (priority 100-110).
 *
 * Priority 100 rules deliver packets to enabled logical ports.
 * Priority 110 rules match multicast packets and update the source
 * mac before delivering to enabled logical ports. IP multicast traffic
 * bypasses S_ROUTER_IN_IP_ROUTING route lookups.
 */
static void
build_egress_delivery_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    if (is_transit_router_port(op)) {
        return;
    }

    if (!lrport_is_enabled(op->nbrp)) {
        /* Drop packets to disabled logical ports (since logical flow
         * tables are default-drop). */
        return;
    }

    if (is_cr_port(op)) {
        /* No egress packets should be processed in the context of
         * a chassisredirect port.  The chassisredirect port should
         * be replaced by the l3dgw port in the local output
         * pipeline stage before egress processing. */
        return;
    }

    /* If multicast relay is enabled then also adjust source mac for IP
     * multicast traffic.
     */
    if (op->od->mcast_info.rtr.relay) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match, "(ip4.mcast || ip6.mcast) && outport == %s",
                      op->json_key);
        ds_put_format(actions, "eth.src = %s; output;",
                      op->lrp_networks.ea_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_DELIVERY, 110,
                      ds_cstr(match), ds_cstr(actions),
                      lflow_ref);
    }

    ds_clear(match);
    ds_put_format(match, "outport == %s", op->json_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_OUT_DELIVERY, 100,
                  ds_cstr(match), "output;", lflow_ref);
}

static void
build_misc_local_traffic_drop_flows_for_lrouter(
        struct ovn_datapath *od, struct lflow_table *lflows,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    /* Allow IGMP and MLD packets (with TTL = 1) if the router is
     * configured to flood them statically on some ports.
     */
    if (od->mcast_info.rtr.flood_static) {
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 120,
                      "igmp && ip.ttl == 1", "next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 120,
                      "(mldv1 || mldv2) && ip.ttl == 1", "next;",
                      lflow_ref);
    }

    /* L3 admission control: drop multicast and broadcast source, localhost
     * source or destination, and zero network source or destination
     * (priority 100). */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 100,
                  "ip4.src_mcast ||"
                  "ip4.src == 255.255.255.255 || "
                  "ip4.src == 127.0.0.0/8 || "
                  "ip4.dst == 127.0.0.0/8 || "
                  "ip4.src == 0.0.0.0/8 || "
                  "ip4.dst == 0.0.0.0/8",
                  debug_drop_action(),
                  lflow_ref);

    /* Drop ARP packets (priority 85). ARP request packets for router's own
     * IPs are handled with priority-90 flows.
     * Drop IPv6 ND packets (priority 85). ND NA packets for router's own
     * IPs are handled with priority-90 flows.
     */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 85,
                  "arp || nd", debug_drop_action(),
                  lflow_ref);

    /* Allow IPv6 multicast traffic that's supposed to reach the
     * router pipeline (e.g., router solicitations).
     */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 84, "nd_rs || nd_ra",
                  "next;", lflow_ref);

    /* Drop other reserved multicast. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 83,
                  "ip6.mcast_rsvd", debug_drop_action(),
                  lflow_ref);

    /* Allow other multicast if relay enabled (priority 82). */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 82,
                  "ip4.mcast || ip6.mcast",
                  (od->mcast_info.rtr.relay ? "next;" :
                                              debug_drop_action()),
                  lflow_ref);

    /* Drop Ethernet local broadcast.  By definition this traffic should
     * not be forwarded.*/
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 50,
                  "eth.bcast", debug_drop_action(),
                  lflow_ref);

    /* Avoid ICMP time exceeded for multicast, silent drop instead.
     * See RFC1812 section 5.3.1:
     *  If the TTL is reduced to zero (or less), the packet MUST be discarded,
     *  and if the destination is NOT A MULTICAST address the router MUST send
     *  an ICMP Time Exceeded message ...
     *
     * The reason behind is that TTL has special meanings for multicast. For
     * example, TTL = 1 means restricted to the same subnet, not forwarded by
     * the router. So it is very common to see multicast packets with ttl = 1,
     * and generating ICMP for such packets is harmful from both slowpath
     * performance and functionality point of view.
     *
     * (priority-31 flows will send ICMP time exceeded) */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 32,
                  "ip.ttl == {0, 1} && !ip.later_frag && "
                  "(ip4.mcast || ip6.mcast)", debug_drop_action(),
                  lflow_ref);

    /* TTL discard */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 29,
                  "ip.ttl == {0, 1}", debug_drop_action(),
                  lflow_ref);

    /* Pass other traffic not already handled to the next table for
     * routing. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 0, "1", "next;",
                  lflow_ref);
}

static void
build_dhcpv6_reply_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    if (!op->prefix_delegation || is_cr_port(op)) {
        return;
    }
    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        ds_clear(match);
        ds_put_format(match, "ip6.dst == %s && udp.src == 547 &&"
                      " udp.dst == 546",
                      op->lrp_networks.ipv6_addrs[i].addr_s);
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 100,
                      ds_cstr(match),
                      "reg0 = 0; handle_dhcpv6_reply;",
                      lflow_ref);
    }
}

/* Resolve the LRP's DHCPv4 "primary" IPv4 address - the address used
 * by DHCP relay as the relay agent address (giaddr) in relayed DHCP
 * packets on this port.
 *
 * If 'options:dhcpv4_primary_ip' is set, returns the entry from
 * 'lrp_networks' whose address matches it.  If the option is unset,
 * returns lrp_networks.ipv4_addrs[0] - the first address from
 * 'networks' in OVSDB sort order (set members are sorted by strcmp()
 * on their string form).
 *
 * Returns NULL when the port has no IPv4 address at all, or when
 * 'options:dhcpv4_primary_ip' is set but is not a valid IPv4 address
 * or does not match any address on the port.  Callers must skip
 * emitting DHCP relay flows in those cases.
 */
static const struct ipv4_netaddr *
lrp_get_dhcpv4_primary_ip(const struct ovn_port *op)
{
    if (!op->lrp_networks.n_ipv4_addrs) {
        return NULL;
    }

    const char *primary_ip = smap_get(&op->nbrp->options,
                                      "dhcpv4_primary_ip");

    if (!primary_ip || !primary_ip[0]) {
        return &op->lrp_networks.ipv4_addrs[0];
    }

    ovs_be32 primary_ip4;
    if (!ip_parse(primary_ip, &primary_ip4)) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl,
                     "Logical_Router_Port %s: options:dhcpv4_primary_ip=%s "
                     "is not a valid IPv4 address.",
                     op->nbrp->name, primary_ip);
        return NULL;
    }

    for (size_t i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        if (op->lrp_networks.ipv4_addrs[i].addr == primary_ip4) {
            return &op->lrp_networks.ipv4_addrs[i];
        }
    }

    static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
    VLOG_WARN_RL(&rl,
                 "Logical_Router_Port %s: options:dhcpv4_primary_ip=%s "
                 "does not match any address in 'networks'.",
                 op->nbrp->name, primary_ip);
    return NULL;
}

static void
build_dhcp_relay_flows_for_lrouter_port(struct ovn_port *op,
                                        struct lflow_table *lflows,
                                        struct ds *match, struct ds *actions,
                                        struct lflow_ref *lflow_ref,
                                        const struct shash *meter_groups)
{
    if (!op->nbrp || !op->nbrp->dhcp_relay || !op->lrp_networks.n_ipv4_addrs) {
        return;
    }

    /* configure dhcp relay flows only when peer switch has
     * relay config enabled */
    struct ovn_port *sp = op->peer;
    if (!sp || !sp->nbsp || sp->peer != op ||
        !sp->od || !ls_dhcp_relay_port(sp->od)) {
        return;
    }

    struct nbrec_dhcp_relay *dhcp_relay = op->nbrp->dhcp_relay;
    if (!dhcp_relay->servers) {
        return;
    }

    /* Resolve the LRP's DHCPv4 primary IP (giaddr). */
    const struct ipv4_netaddr *lrp_ipv4_addr = lrp_get_dhcpv4_primary_ip(op);
    if (!lrp_ipv4_addr) {
        return;
    }

    int addr_family;
    /* currently not supporting custom port,
     * dhcp server port is always set to 67 when installing flows */
    uint16_t port;
    char *server_ip_str = NULL;
    struct in6_addr server_ip;

    if (!ip_address_and_port_from_lb_key(dhcp_relay->servers, &server_ip_str,
                                         &server_ip, &port, &addr_family)) {
        return;
    }

    if (server_ip_str == NULL) {
        return;
    }

    if (!is_transit_router_port(op)) {
        ds_clear(match);
        ds_clear(actions);

        ds_put_format(
            match, "inport == %s && "
            "ip4.src == {0.0.0.0, %s/%u} && ip4.dst == 255.255.255.255 && "
            "ip.frag == 0 && udp.src == 68 && udp.dst == 67",
            op->json_key, lrp_ipv4_addr->network_s, lrp_ipv4_addr->plen);
        ds_put_format(actions,
                      REGBIT_DHCP_RELAY_REQ_CHK
                      " = dhcp_relay_req_chk(%s, %s);"
                      "next; /* DHCP_RELAY_REQ */",
                      lrp_ipv4_addr->addr_s, server_ip_str);

        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_DHCPV4_RELAY,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
    }

    if (!is_transit_router_port(op)) {
        ds_clear(match);
        ds_clear(actions);

        ds_put_format(
            match, "inport == %s && "
            "ip4.src == {0.0.0.0, %s/%u} && ip4.dst == 255.255.255.255 && "
            "udp.src == 68 && udp.dst == 67 && "
            REGBIT_DHCP_RELAY_REQ_CHK,
            op->json_key, lrp_ipv4_addr->network_s, lrp_ipv4_addr->plen);
        ds_put_format(actions,
                      "ip4.src = %s; ip4.dst = %s; udp.src = 67; next; "
                      "/* DHCP_RELAY_REQ */",
                      lrp_ipv4_addr->addr_s, server_ip_str);

        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_DHCP_RELAY_REQ, 100,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }

    if (!is_transit_router_port(op)) {
        ds_clear(match);
        ds_clear(actions);

        ds_put_format(
            match, "inport == %s && "
            "ip4.src == {0.0.0.0, %s/%u} && ip4.dst == 255.255.255.255 && "
            "udp.src == 68 && udp.dst == 67 && "
            REGBIT_DHCP_RELAY_REQ_CHK" == 0",
            op->json_key, lrp_ipv4_addr->network_s, lrp_ipv4_addr->plen);
        ds_put_format(actions, "drop; /* DHCP_RELAY_REQ */");

        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_DHCP_RELAY_REQ, 1,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }

    ds_clear(match);
    ds_clear(actions);

    ds_put_format(
        match, "ip4.src == %s && ip4.dst == %s && "
        "ip.frag == 0 && udp.src == 67 && udp.dst == 67",
        server_ip_str, lrp_ipv4_addr->addr_s);
    ds_put_format(actions, "next; /* DHCP_RELAY_RESP */");
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 110,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&op->nbrp->header_));

    ds_clear(match);
    ds_clear(actions);

    ds_put_format(
        match, "ip4.src == %s && ip4.dst == %s && "
        "udp.src == 67 && udp.dst == 67",
        server_ip_str, lrp_ipv4_addr->addr_s);
    ds_put_format(actions,
          REG_DHCP_RELAY_DIP_IPV4" = ip4.dst; "
          REGBIT_DHCP_RELAY_RESP_CHK
          " = dhcp_relay_resp_chk(%s, %s); next; /* DHCP_RELAY_RESP */",
          lrp_ipv4_addr->addr_s, server_ip_str);

    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_DHCP_RELAY_RESP_CHK, 100,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_DHCPV4_RELAY,
                                                 op->od->nbr->copp,
                                                 meter_groups)),
                  WITH_HINT(&op->nbrp->header_));


    ds_clear(match);
    ds_clear(actions);

    ds_put_format(
        match, "ip4.src == %s && "
        REG_DHCP_RELAY_DIP_IPV4" == %s && "
        "udp.src == 67 && udp.dst == 67 && "
        REGBIT_DHCP_RELAY_RESP_CHK,
        server_ip_str, lrp_ipv4_addr->addr_s);
    ds_put_format(actions,
                  "ip4.src = %s; udp.dst = 68; "
                  "outport = %s; output; /* DHCP_RELAY_RESP */",
                  lrp_ipv4_addr->addr_s, op->json_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_DHCP_RELAY_RESP, 100,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&op->nbrp->header_));

    ds_clear(match);
    ds_clear(actions);

    ds_put_format(match, "ip4.src == %s && "
                  REG_DHCP_RELAY_DIP_IPV4" == %s && "
                  "udp.src == 67 && udp.dst == 67 && "
                  REGBIT_DHCP_RELAY_RESP_CHK" == 0",
                  server_ip_str, lrp_ipv4_addr->addr_s);
    ds_put_format(actions, "drop; /* DHCP_RELAY_RESP */");
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_DHCP_RELAY_RESP, 1,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&op->nbrp->header_));
    ds_clear(match);
    ds_clear(actions);
    free(server_ip_str);
}

static void
build_lrouter_ipv4_default_ttl_expired_flows(
    struct ovn_port *op, struct lflow_table *lflows,
    struct ds *match, struct ds *actions,
    const struct shash *meter_groups,
    struct lflow_ref *lflow_ref)
{
    if (is_transit_router_port(op) || !op->lrp_networks.n_ipv4_addrs) {
        return;
    }

    for (int i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match,
                      "inport == %s && ip4 && "
                      "ip4.src == %s/%d && "
                      "ip.ttl == {0, 1} && !ip.later_frag",
                      op->json_key,
                      op->lrp_networks.ipv4_addrs[i].network_s,
                      op->lrp_networks.ipv4_addrs[i].plen);
        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, " && is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        ds_put_format(actions,
                      "icmp4 {"
                      "eth.dst = eth.src; eth.src = %s; "
                      "icmp4.type = 11; /* Time exceeded */ "
                      "icmp4.code = 0; /* TTL exceeded in transit */ "
                      "ip4.dst = ip4.src; ip4.src = %s; ip.ttl = 254; "
                      "outport = %s; flags.loopback = 1; output; };",
                      op->lrp_networks.ea_s,
                      op->lrp_networks.ipv4_addrs[i].addr_s, op->json_key);

        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 31,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_ICMP4_ERR,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
    }
    ds_clear(match);
    ds_clear(actions);

    /* Default flow for IPv4 packets with expired TTL (0 or 1).
     * Generate ICMPv4 Time Exceeded reply using the first IPv4 address
     * of the logical router port as source address. */
    ds_put_format(match,
                  "inport == %s && ip4 && "
                  "ip.ttl == {0, 1} && !ip.later_frag",
                  op->json_key);
    if (lrp_is_l3dgw(op)) {
        ds_put_format(match, " && is_chassis_resident(%s)",
                      op->cr_port->json_key);
    }
    ds_put_format(actions,
                  "icmp4 {"
                  "eth.dst = eth.src; eth.src = %s; "
                  "icmp4.type = 11; /* Time exceeded */ "
                  "icmp4.code = 0; /* TTL exceeded in transit */ "
                  "ip4.dst = ip4.src; ip4.src = %s; ip.ttl = 254; "
                  "outport = %s; flags.loopback = 1; output; };",
                  op->lrp_networks.ea_s, op->lrp_networks.ipv4_addrs[0].addr_s,
                  op->json_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 30,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_ICMP4_ERR,
                                                 op->od->nbr->copp,
                                                 meter_groups)),
                  WITH_HINT(&op->nbrp->header_));
}

static void
build_lrouter_ipv6_default_ttl_expired_flows(
    struct ovn_port *op, struct lflow_table *lflows,
    struct ds *match, struct ds *actions,
    const struct shash *meter_groups,
    struct lflow_ref *lflow_ref)
{
    /* Early return if no IPv6 addresses are configured.
     * Note: op->lrp_networks.ipv6_addrs will always have LLA and that
     * will be last in the list. */
    if (is_transit_router_port(op) || op->lrp_networks.n_ipv6_addrs < 1) {
        return;
    }

    for (size_t i = 0; i < op->lrp_networks.n_ipv6_addrs - 1; i++) {
        ds_clear(match);
        ds_clear(actions);
        ds_put_format(match,
                      "inport == %s && ip6 && "
                      "ip6.src == %s/%d && "
                      "ip.ttl == {0, 1} && !ip.later_frag",
                      op->json_key,
                      op->lrp_networks.ipv6_addrs[i].network_s,
                      op->lrp_networks.ipv6_addrs[i].plen);
        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, " && is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }
        ds_put_format(actions,
                      "icmp6 {"
                      "eth.dst = eth.src; eth.src = %s; "
                      "ip6.dst = ip6.src; ip6.src = %s; ip.ttl = 254; "
                      "icmp6.type = 3; /* Time exceeded */ "
                      "icmp6.code = 0; /* TTL exceeded in transit */ "
                      "outport = %s; flags.loopback = 1; output; };",
                      op->lrp_networks.ea_s,
                      op->lrp_networks.ipv6_addrs[i].addr_s, op->json_key);

        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 31,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_CTRL_METER(copp_meter_get(COPP_ICMP6_ERR,
                                                     op->od->nbr->copp,
                                                     meter_groups)),
                      WITH_HINT(&op->nbrp->header_));
    }
    ds_clear(match);
    ds_clear(actions);

    /* Default flow for IPv6 packets with expired TTL (0 or 1).
     * Generate ICMPv6 Time Exceeded reply using the first IPv6 address
     * of the logical router port as source address. */
    ds_put_format(match,
                  "inport == %s && ip6 && "
                  "ip.ttl == {0, 1} && !ip.later_frag",
                  op->json_key);
    if (lrp_is_l3dgw(op)) {
        ds_put_format(match, " && is_chassis_resident(%s)",
                      op->cr_port->json_key);
    }
    ds_put_format(actions,
                  "icmp6 {"
                  "eth.dst = eth.src; eth.src = %s; "
                  "ip6.dst = ip6.src; ip6.src = %s; "
                  "ip.ttl = 254; icmp6.type = 3; /* Time exceeded */ "
                  "icmp6.code = 0; /* TTL exceeded in transit */ "
                  "outport = %s; flags.loopback = 1; output; };",
                  op->lrp_networks.ea_s, op->lrp_networks.ipv6_addrs[0].addr_s,
                  op->json_key);
    ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 30,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_CTRL_METER(copp_meter_get(COPP_ICMP6_ERR,
                                                 op->od->nbr->copp,
                                                 meter_groups)),
                  WITH_HINT(&op->nbrp->header_));
}

static void
build_ipv6_input_flows_for_lrouter_port(
        struct ovn_port *op, struct lflow_table *lflows,
        struct ds *match, struct ds *actions,
        const struct shash *meter_groups,
        struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    if (is_cr_port(op)) {
        return;
    }
    /* No ingress packets are accepted on a chassisredirect
     * port, so no need to program flows for that port. */
    if (op->lrp_networks.n_ipv6_addrs) {
        /* ICMPv6 echo reply.  These flows reply to echo requests
         * received for the router's IP address. */
        ds_clear(match);
        ds_put_cstr(match, "ip6.dst == ");
        op_put_v6_networks(match, op);
        ds_put_cstr(match, " && icmp6.type == 128 && icmp6.code == 0");

        const char *lrp_actions =
                    "ip6.dst <-> ip6.src; "
                    "ip.ttl = 255; "
                    "icmp6.type = 129; "
                    "flags.loopback = 1; "
                    "next; ";
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 90,
                      ds_cstr(match), lrp_actions, lflow_ref,
                      WITH_HINT(&op->nbrp->header_));
    }

    /* ND reply.  These flows reply to ND solicitations for the
     * router's own IP address. */
    for (int i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
        ds_clear(match);
        if (lrp_is_l3dgw(op) && od_is_centralized(op->od)) {
            /* Traffic with eth.src = l3dgw_port->lrp_networks.ea_s
             * should only be sent from the gateway chassi, so that
             * upstream MAC learning points to the gateway chassis.
             * Also need to avoid generation of multiple ND replies
             * from different chassis. */
            ds_put_format(match, "is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        build_lrouter_nd_flow(op->od, op, "nd_na_router",
                              op->lrp_networks.ipv6_addrs[i].addr_s,
                              op->lrp_networks.ipv6_addrs[i].sn_addr_s,
                              REG_INPORT_ETH_ADDR, match, 90,
                              &op->nbrp->header_, lflows, meter_groups,
                              lflow_ref);
    }

    /* UDP/TCP/SCTP port unreachable */
    if (!op->od->is_gw_router && vector_is_empty(&op->od->l3dgw_ports)) {
        for (int i = 0; i < op->lrp_networks.n_ipv6_addrs; i++) {
            ds_clear(match);
            ds_put_format(match,
                          "ip6 && ip6.dst == %s && !ip.later_frag && tcp",
                          op->lrp_networks.ipv6_addrs[i].addr_s);
            const char *action = "tcp_reset {"
                                 "eth.dst <-> eth.src; "
                                 "ip6.dst <-> ip6.src; "
                                 "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_TCP_RESET,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip6 && ip6.dst == %s && !ip.later_frag && sctp",
                          op->lrp_networks.ipv6_addrs[i].addr_s);
            action = "sctp_abort {"
                     "eth.dst <-> eth.src; "
                     "ip6.dst <-> ip6.src; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_TCP_RESET,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip6 && ip6.dst == %s && !ip.later_frag && udp",
                          op->lrp_networks.ipv6_addrs[i].addr_s);
            action = "icmp6 {"
                     "eth.dst <-> eth.src; "
                     "ip6.dst <-> ip6.src; "
                     "ip.ttl = 255; "
                     "icmp6.type = 1; "
                     "icmp6.code = 4; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP6_ERR,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip6 && ip6.dst == %s && !ip.later_frag",
                          op->lrp_networks.ipv6_addrs[i].addr_s);
            action = "icmp6 {"
                     "eth.dst <-> eth.src; "
                     "ip6.dst <-> ip6.src; "
                     "ip.ttl = 255; "
                     "icmp6.type = 1; "
                     "icmp6.code = 3; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 70,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP6_ERR,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));
        }
    }

    /* ICMPv6 time exceeded */
    build_lrouter_ipv6_default_ttl_expired_flows(op, lflows,
                                                 match, actions,
                                                 meter_groups, lflow_ref);
}

static void
build_lrouter_arp_nd_for_datapath(const struct ovn_datapath *od,
                                  const struct lr_nat_record *lrnat_rec,
                                  struct lflow_table *lflows,
                                  const struct shash *meter_groups,
                                  struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);
    if (!od->nbr->n_nat) {
        return;
    }

     /* Priority-90 and priority-92 flows handle ARP requests and ND
      * packets for NAT addresses.  Priority-90 flows are added per
      * datapath for DNAT addresses on non-gateway router ports.
      *
      * Priority-92 flows are added per gateway router port with an
      * is_chassis_resident() match (see build_lrouter_port_nat_arp_nd_flow).
      * For ports where those priority-92 flows exist, the priority-85
      * catch-all "arp || nd" drop flow handles non-resident chassis.
      */
    for (size_t i = 0; i < lrnat_rec->n_nat_entries; i++) {
        struct ovn_nat *nat_entry = &lrnat_rec->nat_entries[i];

        /* Skip entries we failed to parse. */
        if (!nat_entry->is_valid) {
            continue;
        }

        /* Skip SNAT entries for now, we handle unique SNAT IPs separately
        * below.
        */
        if (nat_entry->type == SNAT) {
            continue;
        }

        build_lrouter_nat_arp_nd_flow(od, nat_entry->l3dgw_port, nat_entry,
                                      lflows, meter_groups, lflow_ref);
    }

    /* Now handle SNAT entries too, one per unique SNAT IP. */
    struct shash_node *snat_snode;
    SHASH_FOR_EACH (snat_snode, &lrnat_rec->snat_ips) {
        struct ovn_snat_ip *snat_ip = snat_snode->data;

        if (ovs_list_is_empty(&snat_ip->snat_entries)) {
            continue;
        }

        struct ovn_nat *nat_entry =
            CONTAINER_OF(ovs_list_front(&snat_ip->snat_entries),
                         struct ovn_nat, ext_addr_list_node);

        build_lrouter_nat_arp_nd_flow(od, nat_entry->l3dgw_port, nat_entry,
                                      lflows, meter_groups, lflow_ref);
    }
}

/* Logical router ingress table 3: IP Input for IPv4. */
static void
build_lrouter_ipv4_ip_input(struct ovn_port *op,
                            struct lflow_table *lflows,
                            struct ds *match, struct ds *actions,
                            const struct shash *meter_groups,
                            const struct sset *bfd_ports,
                            struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    /* No ingress packets are accepted on a chassisredirect
     * port, so no need to program flows for that port. */
    if (is_cr_port(op)) {
        return;
    }
    if (op->lrp_networks.n_ipv4_addrs) {
        /* L3 admission control: drop packets that originate from an
         * IPv4 address owned by the router or a broadcast address
         * known to the router (priority 100). */
        ds_clear(match);
        ds_put_cstr(match, "ip4.src == ");
        op_put_v4_networks(match, op, true);
        ds_put_cstr(match, " && "REGBIT_EGRESS_LOOPBACK" == 0");
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 100,
                      ds_cstr(match), debug_drop_action(), lflow_ref,
                      WITH_HINT(&op->nbrp->header_));

        /* ICMP echo reply.  These flows reply to ICMP echo requests
         * received for the router's IP address. Since packets only
         * get here as part of the logical router datapath, the inport
         * (i.e. the incoming locally attached net) does not matter.
         * The ip.ttl also does not matter (RFC1812 section 4.2.2.9) */
        ds_clear(match);
        ds_put_cstr(match, "ip4.dst == ");
        op_put_v4_networks(match, op, false);
        ds_put_cstr(match, " && icmp4.type == 8 && icmp4.code == 0");

        const char * icmp_actions = "ip4.dst <-> ip4.src; "
                      "ip.ttl = 255; "
                      "icmp4.type = 0; "
                      "flags.loopback = 1; "
                      "next; ";
        ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 90, ds_cstr(match),
                      icmp_actions, lflow_ref, WITH_HINT(&op->nbrp->header_));
    }

    /* BFD msg handling */
    build_lrouter_bfd_flows(lflows, op, meter_groups, bfd_ports, lflow_ref);

    /* ICMP time exceeded */
    build_lrouter_ipv4_default_ttl_expired_flows(op, lflows,
                                                 match, actions,
                                                 meter_groups, lflow_ref);

    /* ARP reply.  These flows reply to ARP requests for the router's own
     * IP address. */
    for (int i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
        ds_clear(match);
        ds_put_format(match, "arp.spa == %s/%u",
                      op->lrp_networks.ipv4_addrs[i].network_s,
                      op->lrp_networks.ipv4_addrs[i].plen);

        if (od_is_centralized(op->od) &&
            !vector_is_empty(&op->od->l3dgw_ports) && op->peer
            && ls_has_localnet_port(op->peer->od)) {
            add_lrp_chassis_resident_check(op, match);
        }

        build_lrouter_arp_flow(op->od, op,
                               op->lrp_networks.ipv4_addrs[i].addr_s,
                               REG_INPORT_ETH_ADDR, match, 90,
                               &op->nbrp->header_, lflows, lflow_ref);
    }

    if (!op->od->is_gw_router && vector_is_empty(&op->od->l3dgw_ports)) {
        /* UDP/TCP/SCTP port unreachable. */
        for (int i = 0; i < op->lrp_networks.n_ipv4_addrs; i++) {
            ds_clear(match);
            ds_put_format(match,
                          "ip4 && ip4.dst == %s && !ip.later_frag && udp",
                          op->lrp_networks.ipv4_addrs[i].addr_s);
            const char *action = "icmp4 {"
                                 "eth.dst <-> eth.src; "
                                 "ip4.dst <-> ip4.src; "
                                 "ip.ttl = 255; "
                                 "icmp4.type = 3; "
                                 "icmp4.code = 3; "
                                 "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP4_ERR,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip4 && ip4.dst == %s && !ip.later_frag && tcp",
                          op->lrp_networks.ipv4_addrs[i].addr_s);
            action = "tcp_reset {"
                     "eth.dst <-> eth.src; "
                     "ip4.dst <-> ip4.src; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_TCP_RESET,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip4 && ip4.dst == %s && !ip.later_frag && sctp",
                          op->lrp_networks.ipv4_addrs[i].addr_s);
            action = "sctp_abort {"
                     "eth.dst <-> eth.src; "
                     "ip4.dst <-> ip4.src; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 80,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_TCP_RESET,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));

            ds_clear(match);
            ds_put_format(match,
                          "ip4 && ip4.dst == %s && !ip.later_frag",
                          op->lrp_networks.ipv4_addrs[i].addr_s);
            action = "icmp4 {"
                     "eth.dst <-> eth.src; "
                     "ip4.dst <-> ip4.src; "
                     "ip.ttl = 255; "
                     "icmp4.type = 3; "
                     "icmp4.code = 2; "
                     "next; };";
            ovn_lflow_add(lflows, op->od, S_ROUTER_IN_IP_INPUT, 70,
                          ds_cstr(match), action, lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP4_ERR,
                                                         op->od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&op->nbrp->header_));
        }
    }
}

/* Logical router ingress table 3: IP Input for IPv4. */
static void
build_lrouter_ipv4_ip_input_for_lbnats(
    struct ovn_port *op, struct lflow_table *lflows,
    const struct lr_stateful_record *lr_stateful_rec,
    struct ds *match, const struct shash *meter_groups,
    struct lflow_ref *lflow_ref)
{
    ovs_assert(op->nbrp);
    /* No ingress packets are accepted on a chassisredirect
     * port, so no need to program flows for that port. */
    if (is_cr_port(op)) {
        return;
    }

    if (sset_count(&lr_stateful_rec->lb_ips->ips_v4_reachable)) {
        ds_clear(match);
        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, "is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        /* Create a single ARP rule for all IPs that are used as VIPs. */
        char *lb_ips_v4_as = lr_lb_address_set_ref(op->od->tunnel_key,
                                                   AF_INET);
        build_lrouter_arp_flow(op->od, op, lb_ips_v4_as,
                               REG_INPORT_ETH_ADDR,
                               match, 90, NULL, lflows, lflow_ref);
        free(lb_ips_v4_as);
    }

    if (sset_count(&lr_stateful_rec->lb_ips->ips_v6_reachable)) {
        ds_clear(match);

        if (lrp_is_l3dgw(op)) {
            ds_put_format(match, "is_chassis_resident(%s)",
                          op->cr_port->json_key);
        }

        /* Create a single ND rule for all IPs that are used as VIPs. */
        char *lb_ips_v6_as = lr_lb_address_set_ref(op->od->tunnel_key,
                                                   AF_INET6);
        build_lrouter_nd_flow(op->od, op, "nd_na", lb_ips_v6_as, NULL,
                              REG_INPORT_ETH_ADDR, match, 90,
                              NULL, lflows, meter_groups, lflow_ref);
        free(lb_ips_v6_as);
    }

    /* ARP / ND handling for external IP addresses.
     *
     * DNAT and SNAT IP addresses are external IP addresses that need ARP
     * handling.
     *
     * These are already taken care globally, per router. The only
     * exception is on the l3dgw_port where we might need to use a
     * different ETH address.
     */
    if (!lrp_is_l3dgw(op)) {
        return;
    }

    for (size_t i = 0; i < lr_stateful_rec->lrnat_rec->n_nat_entries; i++) {
        struct ovn_nat *nat_entry =
            &lr_stateful_rec->lrnat_rec->nat_entries[i];

        /* Skip entries we failed to parse. */
        if (!nat_entry->is_valid) {
            continue;
        }

        /* Skip SNAT entries for now, we handle unique SNAT IPs separately
        * below.
        */
        if (nat_entry->type == SNAT) {
            continue;
        }
        build_lrouter_port_nat_arp_nd_flow(op, nat_entry, lflows,
                                        meter_groups, lflow_ref);
    }

    /* Now handle SNAT entries too, one per unique SNAT IP. */
    struct shash_node *snat_snode;
    SHASH_FOR_EACH (snat_snode, &lr_stateful_rec->lrnat_rec->snat_ips) {
        struct ovn_snat_ip *snat_ip = snat_snode->data;

        if (ovs_list_is_empty(&snat_ip->snat_entries)) {
            continue;
        }

        struct ovn_nat *nat_entry =
            CONTAINER_OF(ovs_list_front(&snat_ip->snat_entries),
                        struct ovn_nat, ext_addr_list_node);
        build_lrouter_port_nat_arp_nd_flow(op, nat_entry, lflows,
                                        meter_groups, lflow_ref);
    }
}

static void
build_lrouter_in_unsnat_match(const struct ovn_datapath *od,
                              const struct nbrec_nat *nat, struct ds *match,
                              bool distributed_nat, bool is_v6,
                              struct ovn_port *l3dgw_port)
{
    ds_clear(match);

    ds_put_format(match, "ip && ip%c.dst == %s",
                  is_v6 ? '6' : '4', nat->external_ip);

    if (!od->is_gw_router) {
        /* Distributed router. */

        /* Traffic received on l3dgw_port is subject to NAT. */
        ds_put_format(match, " && inport == %s", l3dgw_port->json_key);

        if (!distributed_nat && !vector_is_empty(&od->l3dgw_ports)) {
            /* Flows for NAT rules that are centralized are only
             * programmed on the gateway chassis. */
            ds_put_format(match, " && is_chassis_resident(%s)",
                          l3dgw_port->cr_port->json_key);
        }
    }
}

static void
build_lrouter_in_unsnat_stateless_flow(struct lflow_table *lflows,
                                       const struct ovn_datapath *od,
                                       const struct ovn_nat *nat_entry,
                                       struct ds *match,
                                       bool distributed_nat, bool is_v6,
                                       struct ovn_port *l3dgw_port,
                                       struct lflow_ref *lflow_ref)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    const struct nbrec_nat *nat = nat_entry->nb;
    uint16_t priority = od->is_gw_router ? 90 : 100;

    build_lrouter_in_unsnat_match(od, nat, match, distributed_nat, is_v6,
                                  l3dgw_port);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, priority, ds_cstr(match),
                  "next;", lflow_ref, WITH_HINT(&nat->header_));
}

static void
build_lrouter_in_unsnat_in_czone_flow(struct lflow_table *lflows,
                                      const struct ovn_datapath *od,
                                      const struct ovn_nat *nat_entry,
                                      struct ds *match, bool distributed_nat,
                                      bool is_v6, struct ovn_port *l3dgw_port,
                                      struct lflow_ref *lflow_ref)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    const struct nbrec_nat *nat = nat_entry->nb;
    build_lrouter_in_unsnat_match(od, nat, match, distributed_nat, is_v6,
                                  l3dgw_port);

    /* We're adding two flows: one matching on "M1 && flags.loopback == 0" and
     * the second one matching on "M1 && flags.loopback == 1 && M2".
     * Reuse the common part of the match string.
     */
    size_t common_match_len = match->length;

    ds_put_cstr(match, " && flags.loopback == 0");
    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, 100, ds_cstr(match),
                  "ct_snat_in_czone;", lflow_ref, WITH_HINT(&nat->header_));

    ds_truncate(match, common_match_len);
    /* Update common zone match for the hairpin traffic. */
    ds_put_cstr(match, " && flags.loopback == 1 && flags.use_snat_zone == 1");

    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, 100, ds_cstr(match),
                  "ct_snat;", lflow_ref, WITH_HINT(&nat->header_));
}

static void
build_lrouter_in_unsnat_flow(struct lflow_table *lflows,
                             const struct ovn_datapath *od,
                             const struct ovn_nat *nat_entry, struct ds *match,
                             bool distributed_nat, bool is_v6,
                             struct ovn_port *l3dgw_port,
                             struct lflow_ref *lflow_ref)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    const struct nbrec_nat *nat = nat_entry->nb;
    uint16_t priority = od->is_gw_router ? 90 : 100;

    build_lrouter_in_unsnat_match(od, nat, match, distributed_nat, is_v6,
                                  l3dgw_port);

    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, priority, ds_cstr(match),
                  "ct_snat;", lflow_ref, WITH_HINT(&nat->header_));
}

static void
build_lrouter_in_dnat_flow(struct lflow_table *lflows,
                           const struct ovn_datapath *od,
                           const struct lr_nat_record *lrnat_rec,
                           const struct ovn_nat *nat_entry,
                           const struct shash *meter_groups,
                           struct ds *match,
                           struct ds *actions, bool distributed_nat,
                           int cidr_bits, bool is_v6,
                           struct ovn_port *l3dgw_port, bool stateless,
                           struct lflow_ref *lflow_ref)
{
    /* Ingress DNAT table: Packets enter the pipeline with destination
    * IP address that needs to be DNATted from a external IP address
    * to a logical IP address. */
    if (!(nat_entry->type == DNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    ds_clear(match);
    ds_clear(actions);

    const struct nbrec_nat *nat = nat_entry->nb;
    const char *nat_action = lrouter_use_common_zone(od)
                             ? "ct_dnat_in_czone"
                             : "ct_dnat";
    uint16_t priority = lrouter_nat_get_priority(od, nat, true, cidr_bits);

    ds_put_format(match, "ip && ip%c.dst == %s", is_v6 ? '6' : '4',
                  nat->external_ip);

    if (od->is_gw_router) {
        if (!lport_addresses_is_empty(&lrnat_rec->dnat_force_snat_addrs)) {
            /* Indicate to the future tables that a DNAT has taken
             * place and a force SNAT needs to be done in the
             * Egress SNAT table. */
            ds_put_cstr(actions, "flags.force_snat_for_dnat = 1; ");
        }

        /* Packet when it goes from the initiator to destination.
        * We need to set flags.loopback because the router can
        * send the packet back through the same interface. */
        ds_put_cstr(actions, "flags.loopback = 1; ");
    } else {
        /* Distributed router. */

        /* Traffic received on l3dgw_port is subject to NAT. */
        ds_put_format(match, " && inport == %s", l3dgw_port->json_key);
        if (!distributed_nat && !vector_is_empty(&od->l3dgw_ports)) {
            /* Flows for NAT rules that are centralized are only
            * programmed on the gateway chassis. */
            ds_put_format(match, " && is_chassis_resident(%s)",
                          l3dgw_port->cr_port->json_key);
        }
    }

    if (nat->allowed_ext_ips || nat->exempted_ext_ips) {
        lrouter_nat_add_ext_ip_match(od, lflows, match, nat,
                                     is_v6, true, cidr_bits,
                                     lflow_ref);
    }

    if (stateless) {
        ds_put_format(actions, "ip%c.dst=%s; next;",
                      is_v6 ? '6' : '4', nat->logical_ip);
    } else {
        ds_put_format(actions, "%s(%s", nat_action, nat->logical_ip);
        if (nat->external_port_range[0]) {
            ds_put_format(actions, ",%s", nat->external_port_range);
        }
        ds_put_format(actions, ");");
    }

    /* For stateless DNAT, the action above only rewrites the outer IPv4
     * destination.  An inbound ICMPv4 error (RFC 792 / RFC 1191) carries
     * the original (post-NAT) packet inside its payload, whose source is
     * the external (post-SNAT) IP.  The conntrack-based ACL check in the
     * downstream logical switch zone uses that inner tuple to match the
     * reverse direction of the tracked outgoing flow; without un-NATing
     * the inner ip4.src back to the logical IP, that lookup fails and the
     * error is dropped as ct.inv.
     *
     * Emit a higher-priority flow that matches the same external IP plus
     * any ICMPv4 error that quotes the original datagram - Destination
     * Unreachable (type 3, which includes code 4 Fragmentation Needed for
     * PMTUD), Time Exceeded (type 11, used by traceroute) and Parameter
     * Problem (type 12) - and rewrites the outer ip4.dst and the embedded
     * inner ip4.src to the logical IP.  The inner-source un-NAT is correct
     * for every such error, so PMTUD, traceroute and the other ICMP errors
     * all work end-to-end through stateless NAT.  Redirect (type 5) is
     * intentionally excluded: it has special NAT semantics and is not an
     * error that needs flow correlation. */
    if (stateless && !is_v6 &&
        smap_get_bool(&nat_entry->nb->options, "stateless_icmp_helper",
                      true)) {
        const char *icmp4_meter = copp_meter_get(COPP_ICMP4_ERR,
                                                 od->nbr->copp,
                                                 meter_groups);
        size_t match_len = match->length;

        ds_put_cstr(match,
                    " && icmp4 && icmp4.type == {3, 11, 12}");

        struct ds icmp_err_acts = DS_EMPTY_INITIALIZER;
        ds_put_format(&icmp_err_acts,
                      "ip4.dst=%s; icmp4.inner_ip4.src = %s; next;",
                      nat->logical_ip, nat->logical_ip);

        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, priority + 1,
                      ds_cstr(match), ds_cstr(&icmp_err_acts), lflow_ref,
                      WITH_CTRL_METER(icmp4_meter),
                      WITH_HINT(&nat->header_));

        ds_truncate(match, match_len);
        ds_destroy(&icmp_err_acts);
    }

    if (nat->match[0]) {
        ds_put_format(match, " && (%s)", nat->match);
    }

    ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, priority, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&nat->header_));

}

static void
build_lrouter_in_ct_extract_flows(struct lflow_table *lflows,
                                         const struct ovn_datapath *od,
                                         struct lflow_ref *lflow_ref)
{
    /* Ingress CT_EXTRACT table: Extract connection tracking fields for new
     * connections. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CT_EXTRACT, 100,
                  "ct.new && ip && ip.is_frag",
                  REG_CT_PROTO " = ct_proto(); "
                  REG_CT_TP_DST " = ct_tp_dst(); next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CT_EXTRACT, 100,
                  "ct.new && ip && tcp && !ip.is_frag",
                  REG_CT_PROTO " = ip.proto; "
                  REG_CT_TP_DST " = tcp.dst; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CT_EXTRACT, 100,
                  "ct.new && ip && udp && !ip.is_frag",
                  REG_CT_PROTO " = ip.proto; "
                  REG_CT_TP_DST " = udp.dst; next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CT_EXTRACT, 100,
                  "ct.new && ip && sctp && !ip.is_frag",
                  REG_CT_PROTO " = ip.proto; "
                  REG_CT_TP_DST " = sctp.dst; next;",
                  lflow_ref);
}

static void
build_lrouter_out_undnat_flow(struct lflow_table *lflows,
                              const struct ovn_datapath *od,
                              const struct ovn_nat *nat_entry,
                              struct ds *match, struct ds *actions,
                              bool distributed_nat, struct eth_addr mac,
                              bool is_v6, struct ovn_port *l3dgw_port,
                              bool stateless, struct lflow_ref *lflow_ref)
{
    /* Egress UNDNAT table: It is for already established connections'
    * reverse traffic. i.e., DNAT has already been done in ingress
    * pipeline and now the packet has entered the egress pipeline as
    * part of a reply. We undo the DNAT here.
    *
    * Note that this only applies for NAT on a distributed router.
    */
    if (vector_is_empty(&od->l3dgw_ports) ||
        !(nat_entry->type == DNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    ds_clear(match);
    ds_clear(actions);

    const struct nbrec_nat *nat = nat_entry->nb;
    ds_put_format(match, "ip && ip%c.src == %s && outport == %s",
                  is_v6 ? '6' : '4', nat->logical_ip,
                  l3dgw_port->json_key);
    if (!distributed_nat && !vector_is_empty(&od->l3dgw_ports)) {
        /* Flows for NAT rules that are centralized are only
        * programmed on the gateway chassis. */
        ds_put_format(match, " && is_chassis_resident(%s)",
                      l3dgw_port->cr_port->json_key);
    }

    if (distributed_nat) {
        ds_put_format(actions, "eth.src = "ETH_ADDR_FMT"; ",
                      ETH_ADDR_ARGS(mac));
    }

    if (stateless) {
        ds_put_format(actions, "next;");
    } else {
        ds_put_cstr(actions, lrouter_use_common_zone(od)
                    ? "ct_dnat_in_czone;"
                    : "ct_dnat;");
    }

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_UNDNAT, 100, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&nat->header_));
}

static void
build_lrouter_out_is_dnat_local(struct lflow_table *lflows,
                                const struct ovn_datapath *od,
                                const struct nbrec_nat *nat, struct ds *match,
                                struct ds *actions, bool distributed_nat,
                                bool is_v6, struct ovn_port *l3dgw_port,
                                struct lflow_ref *lflow_ref)
{
    /* Note that this only applies for NAT on a distributed router.
     */
    if (vector_is_empty(&od->l3dgw_ports)) {
        return;
    }

    ds_clear(match);
    ds_put_format(match, "ip && ip%s.dst == %s && ",
                  is_v6 ? "6" : "4", nat->external_ip);
    if (distributed_nat) {
        ds_put_format(match, "is_chassis_resident(\"%s\")", nat->logical_port);
    } else {
        ds_put_format(match, "is_chassis_resident(%s)",
                      l3dgw_port->cr_port->json_key);
    }

    ds_clear(actions);
    ds_put_cstr(actions, REGBIT_DST_NAT_IP_LOCAL" = 1; next;");

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_CHECK_DNAT_LOCAL, 50,
                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                  WITH_HINT(&nat->header_));
}

static void
build_lrouter_out_snat_match(struct lflow_table *lflows,
                             const struct ovn_datapath *od,
                             const struct nbrec_nat *nat,
                             struct ds *match,
                             bool distributed_nat, int cidr_bits,
                             bool is_v6,
                             struct ovn_port *l3dgw_port,
                             struct lflow_ref *lflow_ref,
                             bool is_reverse)
{
    ds_clear(match);

    ds_put_format(match, "ip && ip%c.%s == %s",
                  is_v6 ? '6' : '4',
                  is_reverse ? "dst" : "src",
                  nat->logical_ip);

    if (!od->is_gw_router) {
        /* Distributed router. */
        ds_put_format(match, " && %s == %s",
                      is_reverse ? "inport" : "outport",
                      l3dgw_port->json_key);
        if (!vector_is_empty(&od->l3dgw_ports)) {
            ds_put_format(match, " && is_chassis_resident(\"%s\")",
                          distributed_nat
                          ? nat->logical_port
                          : l3dgw_port->cr_port->key);
        }
    }

    if (nat->allowed_ext_ips || nat->exempted_ext_ips) {
        lrouter_nat_add_ext_ip_match(od, lflows, match, nat,
                                     is_v6, is_reverse, cidr_bits,
                                     lflow_ref);
    }

    if (nat->match[0]) {
        ds_put_format(match, " && (%s)", nat->match);
    }
}

static void
build_lrouter_out_snat_stateless_flow(struct lflow_table *lflows,
                                      const struct ovn_datapath *od,
                                      const struct ovn_nat *nat_entry,
                                      struct ds *match, struct ds *actions,
                                      bool distributed_nat,
                                      struct eth_addr mac, int cidr_bits,
                                      bool is_v6, struct ovn_port *l3dgw_port,
                                      struct lflow_ref *lflow_ref)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    ds_clear(actions);

    const struct nbrec_nat *nat = nat_entry->nb;
    uint16_t priority = lrouter_nat_get_priority(od, nat, false, cidr_bits);
    build_lrouter_out_snat_match(lflows, od, nat, match, distributed_nat,
                                 cidr_bits, is_v6, l3dgw_port, lflow_ref,
                                 false);

    if (!od->is_gw_router && distributed_nat) {
        ds_put_format(actions, "eth.src = "ETH_ADDR_FMT"; ",
                      ETH_ADDR_ARGS(mac));
    }

    ds_put_format(actions, "ip%c.src=%s; next;",
                  is_v6 ? '6' : '4', nat->external_ip);

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, priority, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&nat->header_));
}

static void
build_lrouter_out_snat_in_czone_flow(struct lflow_table *lflows,
                                     const struct ovn_datapath *od,
                                     const struct ovn_nat *nat_entry,
                                     struct ds *match,
                                     struct ds *actions, bool distributed_nat,
                                     struct eth_addr mac, int cidr_bits,
                                     bool is_v6, struct ovn_port *l3dgw_port,
                                     struct lflow_ref *lflow_ref)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    ds_clear(actions);

    const struct nbrec_nat *nat = nat_entry->nb;
    uint16_t priority = lrouter_nat_get_priority(od, nat, false, cidr_bits);
    struct ds zone_actions = DS_EMPTY_INITIALIZER;

    build_lrouter_out_snat_match(lflows, od, nat, match, distributed_nat,
                                 cidr_bits, is_v6, l3dgw_port,
                                 lflow_ref, false);

    if (distributed_nat) {
        ds_put_format(actions, "eth.src = "ETH_ADDR_FMT"; ",
                      ETH_ADDR_ARGS(mac));
        ds_put_format(&zone_actions, "eth.src = "ETH_ADDR_FMT"; ",
                      ETH_ADDR_ARGS(mac));
    }
    ds_put_format(match, " && (!ct.trk || !ct.rpl)");

    ds_put_cstr(&zone_actions, REGBIT_DST_NAT_IP_LOCAL" = 0; ");

    ds_put_format(actions, "ct_snat_in_czone(%s", nat->external_ip);
    ds_put_format(&zone_actions, "ct_snat(%s", nat->external_ip);

    if (nat->external_port_range[0]) {
        ds_put_format(actions, ",%s", nat->external_port_range);
        ds_put_format(&zone_actions, ",%s", nat->external_port_range);
    }

    ds_put_cstr(actions, ");");
    ds_put_cstr(&zone_actions, ");");

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, priority, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&nat->header_));

    ds_put_cstr(match, " && "REGBIT_DST_NAT_IP_LOCAL" == 1");

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, priority + 1, ds_cstr(match),
                  ds_cstr(&zone_actions), lflow_ref, WITH_HINT(&nat->header_));

    ds_destroy(&zone_actions);
}

static void
build_lrouter_out_snat_flow(struct lflow_table *lflows,
                            const struct ovn_datapath *od,
                            const struct ovn_nat *nat_entry, struct ds *match,
                            struct ds *actions, bool distributed_nat,
                            struct eth_addr mac, int cidr_bits, bool is_v6,
                            struct ovn_port *l3dgw_port,
                            struct lflow_ref *lflow_ref, bool commit_all,
                            const struct chassis_features *features)
{
    if (!(nat_entry->type == SNAT || nat_entry->type == DNAT_AND_SNAT)) {
        return;
    }

    ds_clear(actions);

    const struct nbrec_nat *nat = nat_entry->nb;
    uint16_t priority = lrouter_nat_get_priority(od, nat, false, cidr_bits);

    build_lrouter_out_snat_match(lflows, od, nat, match, distributed_nat,
                                 cidr_bits, is_v6, l3dgw_port, lflow_ref,
                                 false);

    if (!od->is_gw_router && distributed_nat) {
        ds_put_format(actions, "eth.src = "ETH_ADDR_FMT"; ",
                      ETH_ADDR_ARGS(mac));
    }
    ds_put_cstr(match, " && (!ct.trk || !ct.rpl)");

    ds_put_format(actions, "ct_snat(%s", nat->external_ip);
    if (nat->external_port_range[0]) {
        ds_put_format(actions, ",%s", nat->external_port_range);
    }
    ds_put_format(actions, ");");

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, priority, ds_cstr(match),
                  ds_cstr(actions), lflow_ref, WITH_HINT(&nat->header_));

    /* For the SNAT networks, we need to make sure that connections are
     * properly tracked so we can decide whether to perform SNAT on traffic
     * exiting the network. */
    if (features->ct_commit_to_zone && features->ct_next_zone &&
        !od->is_gw_router && !commit_all) {
        const char *zone;
        uint16_t prio_offset;
        if (nat_entry->type == SNAT) {
            /* Traffic to/from hosts behind SNAT is tracked through the
             * SNAT CT zone.*/
            zone = "snat";
            prio_offset = 0;
        } else {
            /* Traffic to/from hosts behind DNAT_AND_SNAT is tracked through
             * the DNAT CT zone with slightly higher priority flows.*/
            zone = "dnat";
            prio_offset = 5;
        }

        /* For traffic that comes from the SNAT network, initiate CT state
         * from the correct zone, before entering S_ROUTER_OUT_SNAT to allow
         * matching on various CT states.*/
        ds_clear(actions);
        ds_put_format(actions, "ct_next(%s);", zone);
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 70 + prio_offset,
                      ds_cstr(match), ds_cstr(actions),
                      lflow_ref);

        build_lrouter_out_snat_match(lflows, od, nat, match,
                                     distributed_nat, cidr_bits, is_v6,
                                     l3dgw_port, lflow_ref, true);
        size_t match_any_state_len = match->length;
        ds_put_cstr(match, " && (!ct.trk || !ct.rpl)");
        ds_clear(actions);
        ds_put_format(actions, "ct_%s;", zone);
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, priority + prio_offset,
                      ds_cstr(match), ds_cstr(actions),
                      lflow_ref);

        /* New traffic that goes into the SNAT network is committed to the
         * correct CT zone to avoid SNAT-ing replies.*/
        ds_truncate(match, match_any_state_len);
        ds_put_cstr(match, " && ct.new");
        ds_clear(actions);
        ds_put_format(actions, "ct_commit_to_zone(%s);", zone);
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_SNAT,
                      priority + prio_offset, ds_cstr(match), ds_cstr(actions),
                      lflow_ref);
    }
}

static void
build_lrouter_ingress_nat_check_pkt_len(struct lflow_table *lflows,
                                        const struct nbrec_nat *nat,
                                        const struct ovn_datapath *od,
                                        bool is_v6, struct ds *match,
                                        struct ds *actions, int mtu,
                                        struct ovn_port *l3dgw_port,
                                        const struct shash *meter_groups,
                                        struct lflow_ref *lflow_ref)
{
        ds_clear(match);
        ds_put_format(match, "inport == %s && "REGBIT_PKT_LARGER
                      " && "REGBIT_EGRESS_LOOPBACK" == 0",
                      l3dgw_port->json_key);

        ds_clear(actions);
        if (!is_v6) {
            ds_put_format(match, " && ip4 && ip4.dst == %s", nat->external_ip);
            /* Set icmp4.frag_mtu to gw_mtu */
            ds_put_format(actions,
                "icmp4_error {"
                REGBIT_EGRESS_LOOPBACK" = 1; "
                REGBIT_PKT_LARGER" = 0; "
                "eth.dst = eth.src; "
                "eth.src = %s; "
                "ip4.dst = ip4.src; "
                "ip4.src = %s; "
                "ip.ttl = 254; "
                "icmp4.type = 3; /* Destination Unreachable. */ "
                "icmp4.code = 4; /* Frag Needed and DF was Set. */ "
                "icmp4.frag_mtu = %d; "
                "outport = %s; flags.loopback = 1; output; };",
                nat->external_mac,
                nat->external_ip,
                mtu, l3dgw_port->json_key);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 160,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP4_ERR,
                                                         od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&nat->header_));
        } else {
            ds_put_format(match, " && ip6 && ip6.dst == %s", nat->external_ip);
            /* Set icmp6.frag_mtu to gw_mtu */
            ds_put_format(actions,
                "icmp6_error {"
                REGBIT_EGRESS_LOOPBACK" = 1; "
                REGBIT_PKT_LARGER" = 0; "
                "eth.dst = eth.src; "
                "eth.src = %s; "
                "ip6.dst = ip6.src; "
                "ip6.src = %s; "
                "ip.ttl = 254; "
                "icmp6.type = 2; /* Packet Too Big. */ "
                "icmp6.code = 0; "
                "icmp6.frag_mtu = %d; "
                "outport = %s; flags.loopback = 1; output; };",
                nat->external_mac,
                nat->external_ip,
                mtu, l3dgw_port->json_key);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 160,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_CTRL_METER(copp_meter_get(COPP_ICMP6_ERR,
                                                         od->nbr->copp,
                                                         meter_groups)),
                          WITH_HINT(&nat->header_));
        }
}

static void
build_lrouter_ingress_flow(struct lflow_table *lflows,
                           const struct ovn_datapath *od,
                           const struct ovn_nat *nat_entry, struct ds *match,
                           struct ds *actions, struct eth_addr mac,
                           bool distributed_nat, bool is_v6,
                           struct ovn_port *l3dgw_port,
                           const struct shash *meter_groups,
                           struct lflow_ref *lflow_ref)
{
    const struct nbrec_nat *nat = nat_entry->nb;
    if (!vector_is_empty(&od->l3dgw_ports) && nat_entry->type == SNAT) {
        ds_clear(match);
        ds_put_format(
            match, "inport == %s && %s == %s",
            l3dgw_port->json_key,
            is_v6 ? "ip6.src" : "ip4.src", nat->external_ip);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_IP_INPUT, 120, ds_cstr(match),
                      "next;", lflow_ref, WITH_HINT(&nat->header_));
    }
    /* Logical router ingress table 0:
    * For NAT on a distributed router, add rules allowing
    * ingress traffic with eth.dst matching nat->external_mac
    * on the l3dgw_port instance where nat->logical_port is
    * resident. */
    if (distributed_nat) {
        /* Store the ethernet address of the port receiving the packet.
        * This will save us from having to match on inport further
        * down in the pipeline.
        */
        int gw_mtu = smap_get_int(&l3dgw_port->nbrp->options,
                                  "gateway_mtu", 0);
        ds_clear(match);
        ds_put_format(match,
                      "eth.dst == "ETH_ADDR_FMT" && inport == %s"
                      " && is_chassis_resident(\"%s\")",
                      ETH_ADDR_ARGS(mac),
                      l3dgw_port->json_key,
                      nat->logical_port);
        build_gateway_mtu_flow(lflows, l3dgw_port,
                               S_ROUTER_IN_ADMISSION, 50, 55,
                               match, actions, &nat->header_,
                               lflow_ref,
                               REG_INPORT_ETH_ADDR " = %s; next;",
                               l3dgw_port->lrp_networks.ea_s);
        if (gw_mtu) {
            build_lrouter_ingress_nat_check_pkt_len(lflows, nat, od, is_v6,
                                                    match, actions, gw_mtu,
                                                    l3dgw_port, meter_groups,
                                                    lflow_ref);
        }
    }
}

/* NAT, Defrag and load balancing. */
static void build_lr_nat_defrag_and_lb_default_flows(
    struct ovn_datapath *od, struct lflow_table *lflows,
    struct lflow_ref *lflow_ref)
{
    ovs_assert(od->nbr);

    /* Packets are allowed by default. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DEFRAG, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_UNSNAT, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POST_UNSNAT, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_CHECK_DNAT_LOCAL, 0, "1",
                  REGBIT_DST_NAT_IP_LOCAL" = 0; next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_CT_EXTRACT, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_UNDNAT, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_SNAT, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_EGR_LOOP, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_ECMP_STATEFUL, 0, "1", "next;",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DHCP_RELAY_REQ, 0, "1",
                  "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DHCP_RELAY_RESP_CHK, 0, "1",
                  "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DHCP_RELAY_RESP, 0, "1",
                  "next;", lflow_ref);


    /* Send the IPv6 NS packets to next table. When ovn-controller
     * generates IPv6 NS (for the action - nd_ns{}), the injected
     * packet would go through conntrack - which is not required. */
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 120, "nd_ns", "next;",
                  lflow_ref);
}

static void
build_gw_lrouter_commit_all(const struct ovn_datapath *od,
                            struct lflow_table *lflows,
                            const struct chassis_features *features,
                            struct lflow_ref *lflow_ref)
{
    ovs_assert(od->is_gw_router);
    if (!(features->ct_commit_to_zone && features->ct_next_zone)) {
        return;
    }

    /* Note: We can use match on "!ct.rpl" as optimization here, even if the
     * previous state is from different zone. The packet that is already reply
     * should be reply in both zones. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DEFRAG, 10,
                  "ip && (!ct.trk || !ct.rpl)",
                  "ct_next(dnat);", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 10,
                  "ip && ct.new", "ct_commit_to_zone(dnat);", lflow_ref);

    /* We would lose the CT state especially the ct.new flag if we have
     * mixed SNAT and DNAT on single LR. In order to know if we actually
     * can commit into SNAT zone keep the flag in register. The SNAT flows
     * in the egress pipeline can then check the flag and commit
     * based on that. */
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POST_UNSNAT, 10,
                  "ip && ct.new", "flags.unsnat_new = 1; next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POST_UNSNAT, 10,
                  "ip && !ct.trk", "flags.unsnat_not_tracked = 1; next;",
                  lflow_ref);

    /* Note: We can use match on "!ct.rpl" as optimization here, even if the
     * previous state is from different zone. The packet that is already reply
     * should be reply in both zones. */
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 10,
                  "ip && (!ct.trk || !ct.rpl) && "
                  "flags.unsnat_not_tracked == 1", "ct_next(snat);",
                  lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 10,
                  "ip && flags.unsnat_new == 1", "next;", lflow_ref);

    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 10,
                  "ip && (!ct.trk || !ct.rpl) && flags.unsnat_new == 1",
                  "ct_commit_to_zone(snat);", lflow_ref);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 10,
                  "ip && ct.new",
                  "ct_commit_to_zone(snat);", lflow_ref);
}

static void
build_dgp_lrouter_commit_all(const struct ovn_datapath *od,
                             const struct ovn_port *l3dgw_port,
                             struct lflow_table *lflows,
                             const struct chassis_features *features,
                             struct ds *match, struct lflow_ref *lflow_ref)
{
    ovs_assert(!vector_is_empty(&od->l3dgw_ports));
    if (!(features->ct_commit_to_zone && features->ct_next_zone)) {
        return;
    }

    /* Note: We can use match on "!ct.rpl" as optimization here, even if the
     * previous state is from different zone. The packet that is already reply
     * should be reply in both zones. */
    ds_clear(match);
    ds_put_format(match, "ip && (!ct.trk || !ct.rpl) && "
                  "inport == %s && is_chassis_resident(%s)",
                  l3dgw_port->json_key, l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DEFRAG, 10, ds_cstr(match),
                  "ct_next(dnat);", lflow_ref);

    ds_clear(match);
    ds_put_format(match, "ip && ct.new && inport == %s && "
                 "is_chassis_resident(%s)", l3dgw_port->json_key,
                 l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 10, ds_cstr(match),
                  "ct_commit_to_zone(dnat);", lflow_ref);

    /* We would lose the CT state especially the ct.new flag if we have
     * mixed SNAT and DNAT on single LR. In order to know if we actually
     * can commit into SNAT zone keep the flag in register. The SNAT flows
     * in the egress pipeline can then check the flag and commit
     * based on that. */
    ds_clear(match);
    ds_put_format(match, "ip && ct.new && "
                  "inport == %s && is_chassis_resident(%s)",
                  l3dgw_port->json_key, l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POST_UNSNAT, 10, ds_cstr(match),
                  "flags.unsnat_new = 1; next;", lflow_ref);
    ds_clear(match);
    ds_put_format(match, "ip && !ct.trk && "
                  "inport == %s && is_chassis_resident(%s)",
                  l3dgw_port->json_key, l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_IN_POST_UNSNAT, 10, ds_cstr(match),
                  "flags.unsnat_not_tracked = 1; next;",
                  lflow_ref);

    /* Note: We can use match on "!ct.rpl" as optimization here, even if the
     * previous state is from different zone. The packet that is already reply
     * should be reply in both zones. */
    ds_clear(match);
    ds_put_format(match, "ip && (!ct.trk || !ct.rpl) && "
                  "flags.unsnat_not_tracked == 1 && outport == %s && "
                  "is_chassis_resident(%s)", l3dgw_port->json_key,
                  l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 10, ds_cstr(match),
                  "ct_next(snat);", lflow_ref);
    ds_clear(match);
    ds_put_format(match, "ip && flags.unsnat_new == 1 && outport == %s && "
                  "is_chassis_resident(%s)", l3dgw_port->json_key,
                  l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 10, ds_cstr(match),
                  "next;", lflow_ref);

    ds_clear(match);
    ds_put_format(match, "ip && (!ct.trk || !ct.rpl) && "
                  "flags.unsnat_new == 1 && outport == %s && "
                  "is_chassis_resident(%s)",
                  l3dgw_port->json_key, l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 10, ds_cstr(match),
                  "ct_commit_to_zone(snat);", lflow_ref);
    ds_clear(match);
    ds_put_format(match, "ip && ct.new && "
                  "outport == %s && is_chassis_resident(%s)",
                  l3dgw_port->json_key, l3dgw_port->cr_port->json_key);
    ovn_lflow_add(lflows, od, S_ROUTER_OUT_SNAT, 10, ds_cstr(match),
                  "ct_commit_to_zone(snat);", lflow_ref);
}

static void
build_lrouter_nat_defrag_and_lb(
    const struct lr_stateful_record *lr_stateful_rec,
    const struct ovn_datapath *od, struct lflow_table *lflows,
    const struct hmap *ls_ports,
    struct ds *match, struct ds *actions,
    const struct shash *meter_groups,
    const struct chassis_features *features,
    struct lflow_ref *lflow_ref)
{
    bool commit_all = smap_get_bool(&od->nbr->options, "ct-commit-all", false);
    /* Ingress DNAT (Priority 50/70).
     *
     * Allow traffic that is related to an existing conntrack entry.
     * At the same time apply NAT for this traffic.
     *
     * NOTE: This does not support related data sessions (eg,
     * a dynamically negotiated FTP data channel), but will allow
     * related traffic such as an ICMP Port Unreachable through
     * that's generated from a non-listening UDP port.  */
    if (lr_stateful_rec->has_lb_vip) {
        ds_clear(match);

        ds_put_cstr(match, "ct.rel && !ct.est && !ct.new && !ct.rpl");
        size_t match_len = match->length;

        ds_put_cstr(match, " && ct_mark.skip_snat == 1");
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 70, ds_cstr(match),
                      "flags.skip_snat_for_lb = 1; ct_commit_nat;",
                      lflow_ref);

        ds_truncate(match, match_len);
        ds_put_cstr(match, " && ct_mark.force_snat == 1");
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 70, ds_cstr(match),
                      "flags.force_snat_for_lb = 1; ct_commit_nat;",
                      lflow_ref);

        ds_truncate(match, match_len);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 50, ds_cstr(match),
                      "ct_commit_nat;", lflow_ref);

        /* Ingress DNAT (Priority 50/70).
         *
         * Pass the traffic that is already established to the next table with
         * proper flags set.
         */
        ds_clear(match);

        ds_put_cstr(match, "ct.est && !ct.rel && !ct.new && !ct.rpl && "
                           "ct_mark.natted");
        match_len = match->length;

        ds_put_cstr(match, " && ct_mark.skip_snat == 1");
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 70, ds_cstr(match),
                      "flags.skip_snat_for_lb = 1; next;",
                      lflow_ref);

        ds_truncate(match, match_len);
        ds_put_cstr(match, " && ct_mark.force_snat == 1");
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 70, ds_cstr(match),
                      "flags.force_snat_for_lb = 1; next;",
                      lflow_ref);

        ds_truncate(match, match_len);
        ovn_lflow_add(lflows, od, S_ROUTER_IN_DNAT, 50, ds_cstr(match),
                      "next;", lflow_ref);

        /* Add connection tracking field extraction flows for ct.new packets.
         */
        build_lrouter_in_ct_extract_flows(lflows, od, lflow_ref);
    }

    /* NAT rules are only valid on Gateway routers and routers with
     * l3dgw_ports (router has port(s) with gateway chassis
     * specified). */
    if (!od->is_gw_router && vector_is_empty(&od->l3dgw_ports)) {
        return;
    }

    struct sset nat_entries = SSET_INITIALIZER(&nat_entries);
    const struct lr_nat_record *lrnat_rec = lr_stateful_rec->lrnat_rec;
    ovs_assert(lrnat_rec);

    bool dnat_force_snat_ip =
        !lport_addresses_is_empty(&lrnat_rec->dnat_force_snat_addrs);
    bool lb_force_snat_ip =
        !lport_addresses_is_empty(&lrnat_rec->lb_force_snat_addrs);
    bool stateful = (lr_stateful_rec->has_lb_vip || dnat_force_snat_ip ||
                     lb_force_snat_ip || lrnat_rec->lb_force_snat_router_ip);
    for (size_t i = 0; i < lrnat_rec->n_nat_entries; i++) {
        struct ovn_nat *nat_entry = &lrnat_rec->nat_entries[i];
        const struct nbrec_nat *nat = nat_entry->nb;

        if (!nat_entry->is_valid) {
            continue;
        }

        bool stateless = lrouter_dnat_and_snat_is_stateless(nat_entry);
        bool is_v6 = nat_entry_is_v6(nat_entry);
        unsigned int cidr_bits = nat_entry->logical_ip_cidr_bits;

        stateful |= !stateless;

        /* S_ROUTER_IN_UNSNAT
         * Ingress UNSNAT table: It is for already established connections'
         * reverse traffic. i.e., SNAT has already been done in egress
         * pipeline and now the packet has entered the ingress pipeline as
         * part of a reply. We undo the SNAT here.
         *
         * Undoing SNAT has to happen before DNAT processing.  This is
         * because when the packet was DNATed in ingress pipeline, it did
         * not know about the possibility of eventual additional SNAT in
         * egress pipeline. */
        if (stateless) {
            build_lrouter_in_unsnat_stateless_flow(lflows, od, nat_entry,
                                                   match,
                                                   nat_entry->is_distributed,
                                                   is_v6,
                                                   nat_entry->l3dgw_port,
                                                   lflow_ref);
        } else if (lrouter_use_common_zone(od)) {
            build_lrouter_in_unsnat_in_czone_flow(lflows, od, nat_entry, match,
                                                  nat_entry->is_distributed,
                                                  is_v6, nat_entry->l3dgw_port,
                                                  lflow_ref);
        } else {
            build_lrouter_in_unsnat_flow(lflows, od, nat_entry, match,
                                         nat_entry->is_distributed,
                                         is_v6, nat_entry->l3dgw_port,
                                         lflow_ref);
        }
        /* S_ROUTER_IN_DNAT */
        build_lrouter_in_dnat_flow(lflows, od, lrnat_rec, nat_entry,
                                   meter_groups, match, actions,
                                   nat_entry->is_distributed,
                                   cidr_bits, is_v6, nat_entry->l3dgw_port,
                                   stateless, lflow_ref);

        /* ARP resolve for NAT IPs. */
        if (od->is_gw_router) {
            /* Add the NAT external_ip to the nat_entries for
             * gateway routers. This is required for adding load balancer
             * flows.*/
            sset_add(&nat_entries, nat->external_ip);
        } else {
            if (!sset_contains(&nat_entries, nat->external_ip)) {
                /* Drop packets coming in from external that still has
                 * destination IP equals to the NAT external IP, to avoid loop.
                 * The packets must have gone through DNAT/unSNAT stage but
                 * failed to convert the destination. */
                ds_clear(match);
                ds_put_format(
                    match, "inport == %s && outport == %s && ip%s.dst == %s",
                    nat_entry->l3dgw_port->json_key,
                    nat_entry->l3dgw_port->json_key,
                    is_v6 ? "6" : "4", nat->external_ip);
                ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 150,
                              ds_cstr(match), debug_drop_action(), lflow_ref,
                              WITH_HINT(&nat->header_));
                /* Now for packets coming from other (downlink) LRPs, allow ARP
                 * resolve for the NAT IP, so that such packets can be
                 * forwarded for E/W NAT. */
                ds_clear(match);
                ds_put_format(
                    match, "outport == %s && %s == %s",
                    nat_entry->l3dgw_port->json_key,
                    is_v6 ? REG_NEXT_HOP_IPV6 : REG_NEXT_HOP_IPV4,
                    nat->external_ip);
                ds_clear(actions);
                ds_put_format(
                    actions, "eth.dst = %s; next;",
                    nat_entry->is_distributed ? nat->external_mac :
                    nat_entry->l3dgw_port->lrp_networks.ea_s);
                ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 100,
                              ds_cstr(match), ds_cstr(actions), lflow_ref,
                              WITH_HINT(&nat->header_));
                if (od->redirect_bridged && nat_entry->is_distributed) {
                    ds_clear(match);
                    ds_put_format(
                            match,
                            "outport == %s && ip%s.src == %s "
                            "&& is_chassis_resident(\"%s\")",
                            vector_get(&od->l3dgw_ports, 0,
                                       const struct ovn_port *)->json_key,
                            is_v6 ? "6" : "4", nat->logical_ip,
                            nat->logical_port);
                    ds_clear(actions);
                    if (is_v6) {
                        ds_put_cstr(actions,
                            "get_nd(outport, " REG_NEXT_HOP_IPV6 "); next;");
                    } else {
                        ds_put_cstr(actions,
                            "get_arp(outport, " REG_NEXT_HOP_IPV4 "); next;");
                    }
                    ovn_lflow_add(lflows, od, S_ROUTER_IN_ARP_RESOLVE, 90,
                                  ds_cstr(match), ds_cstr(actions), lflow_ref,
                                  WITH_HINT(&nat->header_));
                }
                sset_add(&nat_entries, nat->external_ip);
            }
        }

        if (use_common_zone) {
            /* S_ROUTER_OUT_DNAT_LOCAL */
            build_lrouter_out_is_dnat_local(lflows, od, nat, match, actions,
                                            nat_entry->is_distributed,
                                            is_v6, nat_entry->l3dgw_port,
                                            lflow_ref);
        }

        /* S_ROUTER_OUT_UNDNAT */
        build_lrouter_out_undnat_flow(lflows, od, nat_entry, match, actions,
                                      nat_entry->is_distributed,
                                      nat_entry->mac, is_v6,
                                      nat_entry->l3dgw_port,
                                      stateless, lflow_ref);
        /* S_ROUTER_OUT_SNAT
         * Egress SNAT table: Packets enter the egress pipeline with
         * source ip address that needs to be SNATted to a external ip
         * address. */
        if (stateless) {
            build_lrouter_out_snat_stateless_flow(lflows, od, nat_entry, match,
                                                  actions,
                                                  nat_entry->is_distributed,
                                                  nat_entry->mac, cidr_bits,
                                                  is_v6, nat_entry->l3dgw_port,
                                                  lflow_ref);
        } else if (lrouter_use_common_zone(od)) {
            build_lrouter_out_snat_in_czone_flow(lflows, od, nat_entry, match,
                                                 actions,
                                                 nat_entry->is_distributed,
                                                 nat_entry->mac,
                                                 cidr_bits, is_v6,
                                                 nat_entry->l3dgw_port,
                                                 lflow_ref);
        } else {
            build_lrouter_out_snat_flow(lflows, od, nat_entry, match, actions,
                                        nat_entry->is_distributed,
                                        nat_entry->mac, cidr_bits, is_v6,
                                        nat_entry->l3dgw_port, lflow_ref,
                                        commit_all, features);
        }

        /* S_ROUTER_IN_ADMISSION - S_ROUTER_IN_IP_INPUT */
        build_lrouter_ingress_flow(lflows, od, nat_entry, match, actions,
                                   nat_entry->mac, nat_entry->is_distributed,
                                   is_v6, nat_entry->l3dgw_port,
                                   meter_groups, lflow_ref);

        /* Ingress Gateway Redirect Table: For NAT on a distributed
         * router, add flows that are specific to a NAT rule.  These
         * flows indicate the presence of an applicable NAT rule that
         * can be applied in a distributed manner.
         * In particulr REG_SRC_IPV4/REG_SRC_IPV6 and eth.src are set to
         * NAT external IP and NAT external mac so the ARP request
         * generated in the following stage is sent out with proper IP/MAC
         * src addresses.
         */
        if (nat_entry->is_distributed) {
            ds_clear(match);
            ds_clear(actions);
            ds_put_format(match,
                          "ip%s.src == %s && outport == %s",
                          is_v6 ? "6" : "4", nat->logical_ip,
                          nat_entry->l3dgw_port->json_key);
            /* Add a rule to drop traffic from a distributed NAT if
             * the virtual port has not claimed yet becaused otherwise
             * the traffic will be centralized misconfiguring the TOR switch.
             */
            struct ovn_port *op = ovn_port_find(ls_ports,
                                                nat->logical_port);
            if (op && op->nbsp && !strcmp(op->nbsp->type, "virtual")) {
                ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 80,
                              ds_cstr(match), debug_drop_action(), lflow_ref,
                              WITH_HINT(&nat->header_));
            }
            ds_put_format(match, " && is_chassis_resident(\"%s\")",
                          nat->logical_port);
            ds_put_format(actions, "eth.src = %s; %s = %s; next;",
                          nat->external_mac,
                          is_v6 ? REG_SRC_IPV6 : REG_SRC_IPV4,
                          nat->external_ip);
            ovn_lflow_add(lflows, od, S_ROUTER_IN_GW_REDIRECT, 100,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&nat->header_));
        }

        /* Egress Loopback table: For NAT on a distributed router.
         * If packets in the egress pipeline on the distributed
         * gateway port have ip.dst matching a NAT external IP, then
         * loop a clone of the packet back to the beginning of the
         * ingress pipeline with inport = outport. */
        if (!vector_is_empty(&od->l3dgw_ports)) {
            /* Distributed router. */
            ds_clear(match);
            ds_put_format(match, "ip%s.dst == %s && outport == %s",
                          is_v6 ? "6" : "4",
                          nat->external_ip,
                          nat_entry->l3dgw_port->json_key);
            if (!nat_entry->is_distributed) {
                ds_put_format(match, " && is_chassis_resident(%s)",
                              nat_entry->l3dgw_port->cr_port->json_key);
            } else {
                ds_put_format(match, " && is_chassis_resident(\"%s\")",
                              nat->logical_port);
            }

            ds_clear(actions);
            ds_put_format(actions,
                          "clone { ct_clear; "
                          "inport = outport; outport = \"\"; "
                          "eth.dst <-> eth.src; "
                          "flags = 0; flags.loopback = 1; ");
            if (use_common_zone) {
                ds_put_cstr(actions, "flags.use_snat_zone = "
                            REGBIT_DST_NAT_IP_LOCAL"; ");
            }
            for (int j = 0; j < MFF_N_LOG_REGS; j++) {
                ds_put_format(actions, "reg%d = 0; ", j);
            }
            ds_put_format(actions, REGBIT_EGRESS_LOOPBACK" = 1; "
                          "next(pipeline=ingress, table=%d); };",
                          ovn_stage_get_table(S_ROUTER_IN_ADMISSION));
            ovn_lflow_add(lflows, od, S_ROUTER_OUT_EGR_LOOP, 100,
                          ds_cstr(match), ds_cstr(actions), lflow_ref,
                          WITH_HINT(&nat->header_));
        }
    }

    /* If the router has load balancer or DNAT rules, re-circulate every packet
     * through the DNAT zone so that packets that need to be unDNATed in the
     * reverse direction get unDNATed.
     *
     * We also commit newly initiated connections in the reply direction to the
     * DNAT zone. This ensures that these flows are tracked. If the flow was
     * not committed, it would produce ongoing datapath flows with the ct.new
     * flag set. Some NICs are unable to offload these flows.
     */
    if (od->is_gw_router && (od->nbr->n_nat || lr_stateful_rec->has_lb_vip)) {
        /* Do not send ND or ICMP packets to connection tracking. */
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_UNDNAT, 100,
                      "nd || nd_rs || nd_ra", "next;",
                      lflow_ref);
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_UNDNAT, 50,
                      "ip", "flags.loopback = 1; ct_dnat;",
                      lflow_ref);
        if (!(commit_all && stateful)) {
            ovn_lflow_add(lflows, od, S_ROUTER_OUT_POST_UNDNAT, 50,
                          "ip && ct.new", "ct_commit { } ; next; ",
                          lflow_ref);
        }
    }

    if (commit_all && stateful) {
        if (od->is_gw_router) {
            build_gw_lrouter_commit_all(od, lflows, features, lflow_ref);
        }

        const struct ovn_port *dgp;
        VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
            build_dgp_lrouter_commit_all(od, dgp, lflows, features,
                                         match, lflow_ref);
        }
    }

    if (use_common_zone && od->nbr->n_nat) {
        ds_clear(match);
        ds_put_cstr(match, "ip && ct_mark.natted == 1");
        /* This flow is unique since it is in the egress pipeline but checks
         * the value of ct_label.natted, which would have been set in the
         * ingress pipeline. If a change is ever introduced that clears or
         * otherwise invalidates the ct_label between the ingress and egress
         * pipelines, then an alternative will need to be devised.
         */
        ds_clear(actions);
        ds_put_cstr(actions, REGBIT_DST_NAT_IP_LOCAL" = 1; next;");
        ovn_lflow_add(lflows, od, S_ROUTER_OUT_CHECK_DNAT_LOCAL, 50,
                      ds_cstr(match), ds_cstr(actions), lflow_ref,
                      WITH_HINT(&od->nbr->header_));

    }

    /* Consumers for the force SNAT flags produced by the lr_in_dnat and
     * lr_out_undnat flows above.
     */
    if (od->is_gw_router) {
        if (dnat_force_snat_ip) {
            if (lrnat_rec->dnat_force_snat_addrs.n_ipv4_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "4",
                    lrnat_rec->dnat_force_snat_addrs.ipv4_addrs[0].addr_s,
                    "dnat", NULL, lflow_ref);
            }
            if (lrnat_rec->dnat_force_snat_addrs.n_ipv6_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "6",
                    lrnat_rec->dnat_force_snat_addrs.ipv6_addrs[0].addr_s,
                    "dnat", NULL, lflow_ref);
            }
        }
        if (lb_force_snat_ip) {
            if (lrnat_rec->lb_force_snat_addrs.n_ipv4_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "4",
                    lrnat_rec->lb_force_snat_addrs.ipv4_addrs[0].addr_s, "lb",
                    NULL, lflow_ref);
            }
            if (lrnat_rec->lb_force_snat_addrs.n_ipv6_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "6",
                    lrnat_rec->lb_force_snat_addrs.ipv6_addrs[0].addr_s, "lb",
                    NULL, lflow_ref);
            }
        }
    } else if (lb_force_snat_ip) {
        struct ovn_port *dgp;
        VECTOR_FOR_EACH (&od->l3dgw_ports, dgp) {
            if (lrnat_rec->lb_force_snat_addrs.n_ipv4_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "4",
                    lrnat_rec->lb_force_snat_addrs.ipv4_addrs[0].addr_s, "lb",
                    dgp, lflow_ref);
            }
            if (lrnat_rec->lb_force_snat_addrs.n_ipv6_addrs) {
                build_lrouter_force_snat_flows(lflows, od, "6",
                    lrnat_rec->lb_force_snat_addrs.ipv6_addrs[0].addr_s, "lb",
                    dgp, lflow_ref);
            }
        }
    }

    sset_destroy(&nat_entries);
}

static void
build_lsp_lflows_for_lbnats(struct ovn_port *lsp,
                            const struct lr_stateful_record *lr_stateful_rec,
                            struct lflow_table *lflows,
                            struct ds *match,
                            struct ds *actions,
                            struct lflow_ref *lflow_ref)
{
    ovs_assert(lsp->nbsp);
    ovs_assert(lsp->peer);
    build_lswitch_rport_arp_req_flows_for_lbnats(
        lsp->peer, lr_stateful_rec, lsp->od, lsp,
        lflows, &lsp->nbsp->header_, lflow_ref);
    build_lswitch_ip_unicast_lookup_for_nats(lsp, lr_stateful_rec, lflows,
                                             match, actions, lflow_ref);
}

/* Logical router ingress table IP_ROUTING : IP Routing.
 *
 * Adds the LRP 'lrp's routable addresses (addresses which can be routed via
 * the LRP's datapath) as routable flows into the other router datapaths
 * which are connected to the LRP's peer's logical switch.
 *
 * i.e If logical switch sw0 is conencted to the routers R0, R1 and R2,
 * and if LRP of R0 has routable addresses (IP1 and IP2), then it adds
 * the routes to reach these IPs in the R1 and R2's datapaths.
 *
 * This function also adds the ARP resolve flows for these addresses
 * (IP1 and IP2) in the ARP_RESOLVE table of R1 and R2.
 * */
static void
build_routable_flows_for_router_port(
    struct ovn_port *lrp, const struct lr_stateful_record *lr_stateful_rec,
    const struct sset *bfd_ports,
    struct lflow_table *lflows,
    struct ds *match,
    struct ds *actions)
{
    ovs_assert(lrp->nbrp && uuid_equals(&lrp->od->nbr->header_.uuid,
                                        &lr_stateful_rec->nbr_uuid));

    struct ovn_port *lsp_peer = lrp->peer;
    if (!lsp_peer || !lsp_peer->nbsp) {
        return;
    }

    struct ovn_datapath *peer_ls = lsp_peer->od;
    ovs_assert(peer_ls->nbs);

    struct ovn_port_routable_addresses ra =
        get_op_routable_addresses(lrp, lr_stateful_rec);

    struct ovn_port *op;
    VECTOR_FOR_EACH (&peer_ls->router_ports, op) {
        struct ovn_port *router_port = op->peer;
        struct lport_addresses *lrpaddrs = &router_port->lrp_networks;
        char *router_port_lla_s = NULL;

        if (router_port == lrp) {
            continue;
        }

        bool is_ipv4_nexthop = true;
        if (!lrpaddrs->n_ipv4_addrs) {
            for (size_t v = 0; v < lrpaddrs->n_ipv6_addrs; v++) {
                struct ipv6_netaddr *addrs = &lrpaddrs->ipv6_addrs[v];
                if (in6_is_lla(&addrs->network)) {
                    router_port_lla_s = addrs->addr_s;
                    is_ipv4_nexthop = false;
                }
            }
            if (!router_port_lla_s) {
                continue;
            }
        }

        if (lrp->nbrp->ha_chassis_group ||
                lrp->nbrp->n_gateway_chassis || lrp->od->is_gw_router) {

            for (size_t j = 0; j < ra.n_addrs; j++) {
                struct lport_addresses *laddrs = &ra.laddrs[j];

                for (size_t k = 0; k < laddrs->n_ipv4_addrs; k++) {
                    add_route(lflows, router_port->od, router_port,
                              is_ipv4_nexthop
                              ? router_port->lrp_networks.ipv4_addrs[0].addr_s
                              : router_port_lla_s,
                              laddrs->ipv4_addrs[k].network_s,
                              laddrs->ipv4_addrs[k].plen, NULL, false, 0,
                              bfd_ports, &router_port->nbrp->header_,
                              false, ROUTE_SOURCE_CONNECTED,
                              lrp->stateful_lflow_ref,
                              true, is_ipv4_nexthop ? true : false, false);
                }
            }
        }

        bool dynamic_neigh_router =
            smap_get_bool(&router_port->od->nbr->options,
                          "dynamic_neigh_routers", false);

        if (!dynamic_neigh_router &&
            (router_port->od->is_gw_router || router_port->cr_port)) {

            for (size_t k = 0; k < ra.n_addrs; k++) {
                ds_clear(match);
                ds_put_format(match, "outport == %s && "
                              REG_NEXT_HOP_IPV4" == {",
                              router_port->json_key);
                bool first = true;
                for (size_t j = 0; j < ra.laddrs[k].n_ipv4_addrs; j++) {
                    if (!first) {
                        ds_put_cstr(match, ", ");
                    }
                    ds_put_cstr(match, ra.laddrs[k].ipv4_addrs[j].addr_s);
                    first = false;
                }
                ds_put_cstr(match, "}");

                ds_clear(actions);
                ds_put_format(actions, "eth.dst = %s; next;",
                              ra.laddrs[k].ea_s);
                ovn_lflow_add(lflows, router_port->od, S_ROUTER_IN_ARP_RESOLVE,
                              100, ds_cstr(match), ds_cstr(actions),
                              lrp->stateful_lflow_ref);
            }
        }
    }

    destroy_routable_addresses(&ra);
}

static void
build_lbnat_lflows_iterate_by_lsp(
    struct ovn_port *op, const struct lr_stateful_table *lr_stateful_table,
    struct ds *match, struct ds *actions, struct lflow_table *lflows)
{
    ovs_assert(op->nbsp);

    if (!lsp_is_router(op->nbsp) || !op->peer) {
        return;
    }

    const struct lr_stateful_record *lr_stateful_rec;
    lr_stateful_rec = lr_stateful_table_find_by_uuid(lr_stateful_table,
                                                     op->peer->od->key);
    ovs_assert(lr_stateful_rec);

    build_lsp_lflows_for_lbnats(op, lr_stateful_rec,
                                lflows,match, actions,
                                op->stateful_lflow_ref);
}

static void
build_lrp_lflows_for_lbnats(struct ovn_port *op,
                            const struct lr_stateful_record *lr_stateful_rec,
                            const struct shash *meter_groups,
                            struct ds *match, struct ds *actions,
                            struct lflow_table *lflows)
{
    ovs_assert(op->nbrp && uuid_equals(&op->od->nbr->header_.uuid,
                                       &lr_stateful_rec->nbr_uuid));

    /* Drop IP traffic destined to router owned IPs except if the IP is
     * also a SNAT IP. Those are dropped later, in stage
     * "lr_in_arp_resolve", if unSNAT was unsuccessful.
     *
     * If lrnat_rec->lb_force_snat_router_ip is true, it means the IP of the
     * router port is also SNAT IP.
     *
     * Priority 60.
     */
    if (!lr_stateful_rec->lrnat_rec->lb_force_snat_router_ip) {
        build_lrouter_drop_own_dest(op, lr_stateful_rec,
                                    S_ROUTER_IN_IP_INPUT, 60, false, lflows,
                                    op->stateful_lflow_ref);
    }

    /* Drop IP traffic destined to router owned IPs. Part of it is dropped
     * in stage "lr_in_ip_input" but traffic that could have been unSNATed
     * but didn't match any existing session might still end up here.
     *
     * Priority 2.
     */
    build_lrouter_drop_own_dest(op, lr_stateful_rec,
                                S_ROUTER_IN_ARP_RESOLVE, 2, true,
                                lflows, op->stateful_lflow_ref);

    build_lrouter_ipv4_ip_input_for_lbnats(op, lflows, lr_stateful_rec,
                                           match, meter_groups,
                                           op->stateful_lflow_ref);
    build_lrouter_force_snat_flows_op(op, lr_stateful_rec->lrnat_rec, lflows,
                                      match, actions, op->stateful_lflow_ref);
}

/* Builds the load balancer and NAT related flows for the router port 'op'.
 * It uses the op->stateful_lflow_ref for lflow referencing.
 */
static void
build_lbnat_lflows_iterate_by_lrp(
    struct ovn_port *op, const struct lr_stateful_table *lr_stateful_table,
    const struct shash *meter_groups, const struct sset *bfd_ports,
    struct ds *match, struct ds *actions, struct lflow_table *lflows)
{
    ovs_assert(op->nbrp);

    const struct lr_stateful_record *lr_stateful_rec;
    lr_stateful_rec = lr_stateful_table_find_by_uuid(lr_stateful_table,
                                                     op->od->key);
    ovs_assert(lr_stateful_rec);

    build_lrp_lflows_for_lbnats(op, lr_stateful_rec, meter_groups, match,
                                actions, lflows);

    build_routable_flows_for_router_port(op, lr_stateful_rec, bfd_ports,
                                         lflows, match, actions);
}

static void
build_lr_stateful_flows(const struct lr_stateful_record *lr_stateful_rec,
                        const struct ovn_datapaths *lr_datapaths,
                        struct lflow_table *lflows,
                        const struct hmap *ls_ports,
                        struct ds *match,
                        struct ds *actions,
                        const struct shash *meter_groups,
                        const struct chassis_features *features)
{
    const struct ovn_datapath *od =
        ovn_datapaths_find_by_index(lr_datapaths, lr_stateful_rec->lr_index);
    ovs_assert(od->nbr);
    ovs_assert(uuid_equals(&od->nbr->header_.uuid,
                           &lr_stateful_rec->nbr_uuid));
    build_lrouter_nat_defrag_and_lb(lr_stateful_rec, od, lflows, ls_ports,
                                    match, actions, meter_groups,
                                    features, lr_stateful_rec->lflow_ref);
    build_lr_gateway_redirect_flows_for_nats(od, lr_stateful_rec->lrnat_rec,
                                             lflows, match, actions,
                                             lr_stateful_rec->lflow_ref);
    build_lrouter_arp_nd_for_datapath(od, lr_stateful_rec->lrnat_rec,
                                      lflows, meter_groups,
                                      lr_stateful_rec->lflow_ref);
}

static void
build_ls_stateful_flows(const struct ls_stateful_record *ls_stateful_rec,
                        const struct ovn_datapath *od,
                        const struct ls_port_group_table *ls_pgs,
                        const struct shash *meter_groups,
                        const struct sampling_app_table *sampling_apps,
                        const struct chassis_features *features,
                        struct lflow_table *lflows,
                        const struct sbrec_acl_id_table *sbrec_acl_id_table)
{
    build_ls_stateful_rec_pre_acls(ls_stateful_rec, od, ls_pgs, lflows,
                                   ls_stateful_rec->lflow_ref);
    build_ls_stateful_rec_pre_lb(ls_stateful_rec, od, lflows,
                                 ls_stateful_rec->lflow_ref);
    build_acl_hints(ls_stateful_rec, od, lflows,
                    ls_stateful_rec->lflow_ref);
    build_acls(ls_stateful_rec, od, lflows, ls_pgs, meter_groups,
               sampling_apps, features, ls_stateful_rec->lflow_ref,
               sbrec_acl_id_table);

    /* Build CT extraction flows - only needed if this datapath has load
     * balancers. */
    if (ls_stateful_rec->has_lb_vip) {
        ovn_lflow_add(lflows, od, S_SWITCH_IN_CT_EXTRACT, 100,
                      "ct.new && ip && ip.is_frag",
                      REG_CT_PROTO " = ct_proto(); "
                      REG_CT_TP_DST " = ct_tp_dst(); next;",
                      ls_stateful_rec->lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_CT_EXTRACT, 100,
                      "ct.new && ip && tcp && !ip.is_frag",
                      REG_CT_PROTO " = ip.proto; "
                      REG_CT_TP_DST " = tcp.dst; next;",
                      ls_stateful_rec->lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_CT_EXTRACT, 100,
                      "ct.new && ip && udp && !ip.is_frag",
                      REG_CT_PROTO " = ip.proto; "
                      REG_CT_TP_DST " = udp.dst; next;",
                      ls_stateful_rec->lflow_ref);
        ovn_lflow_add(lflows, od, S_SWITCH_IN_CT_EXTRACT, 100,
                      "ct.new && ip && sctp && !ip.is_frag",
                      REG_CT_PROTO " = ip.proto; "
                      REG_CT_TP_DST " = sctp.dst; next;",
                      ls_stateful_rec->lflow_ref);
    }

    build_lb_hairpin(ls_stateful_rec, od, lflows, ls_stateful_rec->lflow_ref);
}

/* For packets received on tunnel and egressing towards a network-function port
 * commit the tunnel interface id in CT. This will be utilized when the packet
 * comes out of the other network-function interface of the service VM. The
 * packet then will be tunneled back to the source host. */
static void
build_lswitch_stateful_nf(struct ovn_port *op,
                          struct ds *actions, struct ds *match,
                          struct lflow_table *lflows,
                          struct lflow_ref *lflow_ref)
{
    ds_clear(actions);
    ds_clear(match);

    ds_put_cstr(actions,
                "ct_commit { "
                   "ct_mark.blocked = 0; "
                   "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                   "ct_label.acl_id = " REG_ACL_ID "; "
                   "ct_label.tun_if_id = " REG_TUN_OFPORT "; "
                "}; next;");
    ds_put_format(match, "outport == %s && " REGBIT_ACL_LABEL" == 0",
                  op->json_key);
    ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_STATEFUL, 120,
                  ds_cstr(match), ds_cstr(actions), lflow_ref);

    ds_clear(actions);
    ds_clear(match);
    ds_put_format(match, "outport == %s && " REGBIT_ACL_LABEL" == 1",
                  op->json_key);
    ds_put_cstr(actions,
                "ct_commit { "
                   "ct_mark.blocked = 0; "
                   "ct_mark.allow_established = " REGBIT_ACL_PERSIST_ID "; "
                   "ct_label.acl_id = " REG_ACL_ID "; "
                   "ct_mark.obs_stage = " REGBIT_ACL_OBS_STAGE "; "
                   "ct_mark.obs_collector_id = " REG_OBS_COLLECTOR_ID_EST "; "
                   "ct_label.obs_point_id = " REG_OBS_POINT_ID_EST "; "
                   "ct_label.tun_if_id = " REG_TUN_OFPORT "; "
                "}; next;");
    ovn_lflow_add(lflows, op->od, S_SWITCH_OUT_STATEFUL, 120,
                  ds_cstr(match), ds_cstr(actions), lflow_ref);
}

static bool
network_function_group_is_vtap_mode(
    const struct nbrec_network_function_group *nfg)
{
    const char *mode = nfg->mode ? nfg->mode : "inline";
    return !strcmp(mode, "vtap");
}

static const char*
network_function_group_get_fallback(
    const struct nbrec_network_function_group *nfg)
{
    /* For vtap mode, fallback is always defaulted to fail-open */
    if (network_function_group_is_vtap_mode(nfg)) {
        return "fail-open";
    }

    if (nfg->fallback) {
        return nfg->fallback;
    }
    return "fail-close";
}

static bool
network_function_group_is_fallback_fail_open(
    const struct nbrec_network_function_group *nfg)
{
    const char *fallback = network_function_group_get_fallback(nfg);
    return !strcmp(fallback, "fail-open");
}

static struct nbrec_network_function *
nf_get_active(const struct nbrec_network_function_group *nfg)
{
    return nfg->network_function_active;
}

static void
network_function_update_active(const struct nbrec_network_function_group *nfg,
                               struct hmap *local_svc_monitors_map,
                               struct hmap *ic_learned_svc_monitors_map,
                               const char *svc_monitor_ip_dst,
                               struct hmap *ls_ports)
{
    if (!nfg->n_network_function) {
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_ERR_RL(&rl, "NetworkFunction: No network_function found in "
                         "network_function_group %s", nfg->name);
        if (nfg->network_function_active) {
            nbrec_network_function_group_set_network_function_active(nfg,
                                                                     NULL);
        }
        return;
    }

    /* Array to store healthy network functions */
    struct nbrec_network_function **healthy_nfs =
        xmalloc(sizeof *healthy_nfs * nfg->n_network_function);
    struct nbrec_network_function *nf_active_prev = NULL;
    bool is_nfg_vtap = network_function_group_is_vtap_mode(nfg);

    if (nfg->network_function_active) {
        nf_active_prev = nfg->network_function_active;
    }

    size_t n_healthy = 0;
    /* Determine the set of healthy network functions */
    for (size_t i = 0; i < nfg->n_network_function; i++) {
        struct nbrec_network_function *nf = nfg->network_function[i];
        const char *ports[] = {nf->inport->name,
                               !is_nfg_vtap && nf->outport
                               ? nf->outport->name : NULL};
        size_t n_ports = is_nfg_vtap ? 1 : 2;

        if (is_nfg_vtap) {
            if (nf->outport) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_ERR_RL(&rl, "NetworkFunction: outport should not be set "
                            "for vtap mode, network_function:%s", nf->name);
                continue;
            }

            /* For vtap mode, consider network_function healthy based on
             * port binding status. */
            if (network_function_port_binding_state(
                    ports, n_ports, ls_ports, NULL) != NF_PORT_STATE_UP) {
                continue;
            }
        } else {
            /* For inline mode, inport and outport must be specified.
             * inport is mandatory in schema, check for outport. */
            if (nf->outport == NULL) {
                static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);
                VLOG_ERR_RL(&rl, "NetworkFunction: outport must be set "
                            "for inline mode, network_function:%s", nf->name);
                continue;
            }

            /* Always check port binding state first. */
            if (network_function_port_binding_state(
                    ports, n_ports, ls_ports, NULL) != NF_PORT_STATE_UP) {
                continue;
            }

            /* Consider network_function healthy based on port binding
             * status if health_check is not configured. */
            if (nf->health_check) {
                struct service_monitor_info *mon_info =
                    get_service_mon(local_svc_monitors_map,
                                    ic_learned_svc_monitors_map,
                                    svc_monitor_ip_dst,
                                    nf->outport->name, 0, "icmp");
                if (mon_info == NULL) {
                    static struct vlog_rate_limit rl =
                        VLOG_RATE_LIMIT_INIT(5, 1);
                    VLOG_ERR_RL(&rl, "NetworkFunction: Service_monitor is not "
                                "found for network_function:%s", nf->name);
                    continue;
                }

                if (!mon_info->sbrec_mon->status
                    || strcmp(mon_info->sbrec_mon->status, "online")) {
                    continue;
                }
            }
        }

        healthy_nfs[n_healthy++] = nf;
    }

    struct nbrec_network_function *nf_active = NULL;
    /* Select active network function based on health status */
    if (n_healthy > 0) {
        nf_active = healthy_nfs[0];
        /* Check if nf_active_prev is healthy, if so select it */
        if (nf_active_prev) {
            for (size_t i = 0; i < n_healthy; i++) {
                if (healthy_nfs[i] == nf_active_prev) {
                    nf_active = nf_active_prev;
                    break;
                }
            }
        }
    } else {
        /* No healthy NFs, clear nf_active to apply fallback */
        nf_active = NULL;
        static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
        VLOG_WARN_RL(&rl, "NetworkFunction: No healthy network_function "
                     "found in network_function_group %s, "
                     "fallback to %s", nfg->name,
                     network_function_group_get_fallback(nfg));
    }
    free(healthy_nfs);

    if (nf_active_prev != nf_active) {
        if (nf_active) {
            static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 1);
            VLOG_INFO_RL(&rl, "NetworkFunction: Update active network_function"
                         " %s in network_function_group %s",
                         nf_active->name, nfg->name);
        }
        nbrec_network_function_group_set_network_function_active(nfg,
                                                                 nf_active);
    }
}

static void build_network_function_active(
    const struct nbrec_network_function_group_table *nbrec_nfg_table,
    struct hmap *local_svc_monitors_map,
    struct hmap *ic_learned_svc_monitors_map,
    const char *svc_monitor_ip_dst,
    struct hmap *ls_ports)
{
    const struct nbrec_network_function_group *nbrec_nfg;
    NBREC_NETWORK_FUNCTION_GROUP_TABLE_FOR_EACH (nbrec_nfg,
                            nbrec_nfg_table) {
        network_function_update_active(nbrec_nfg, local_svc_monitors_map,
                                      ic_learned_svc_monitors_map,
                                      svc_monitor_ip_dst, ls_ports);
    }
}

static void
network_function_configure_fail_open_flows(struct lflow_table *lflows,
              const struct ovn_datapath *od, struct lflow_ref *lflow_ref,
              uint64_t nfg_id, bool ingress)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds action = DS_EMPTY_INITIALIZER;

    /* Pre NF Table (Priority 10):
     *
     * When no active network function exists in the network function group,
     * this flow resets the nf_enabled bit and clears the nf_group_id register
     * to allow packets to continue processing through the pipeline without
     * network function redirection (fail-open behavior).
     */
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                          REGBIT_NF_ORIG_DIR" == 1 && "
                          REG_NF_GROUP_ID" == %"PRIu8,
                  (uint8_t) nfg_id);
    ds_put_format(&action, REGBIT_NF_ENABLED" = 0; "
                           REG_NF_ID" = 0; next;");
    ovn_lflow_add(lflows, od, ingress ? S_SWITCH_IN_PRE_NF
                                      : S_SWITCH_OUT_PRE_NF,
                  10, ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_destroy(&action);
    ds_destroy(&match);
}

static void
consider_network_function_inline(struct lflow_table *lflows,
                                 const struct ovn_datapath *od,
                                 struct nbrec_network_function_group *nfg,
                                 bool ingress, struct lflow_ref *lflow_ref)
{
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds action = DS_EMPTY_INITIALIZER;
    static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);

    /* If NFG is in fail-open mode then, configure flows to with higher
     * priority than default drop rule to allow the traffic when there is no
     * active NF avaialble.
     */
    if (network_function_group_is_fallback_fail_open(nfg)) {
        network_function_configure_fail_open_flows(lflows, od, lflow_ref,
                                                   nfg->id, ingress);
    }

    /* Currently we support only one active port-pair in a group.
     * If there are multiple active pairs, take the first one.
     * Load balancing would be added in future. */
    struct nbrec_network_function *nf = nf_get_active(nfg);
    if (!nf) {
        VLOG_INFO_RL(&rl, "No active network function available, nfg:%s",
                     nfg->name);
        return;
    }

    if (nf->outport == NULL) {
        VLOG_ERR_RL(&rl, "No outport configured for inline mode "
                    "network function:%s", nf->name);
        return;
    }

    VLOG_DBG("network_function %s: inport %s outport %s",
              nf->name, nf->inport->name, nf->outport->name);

    /* If NF ports are present on this LS, use those; otherwise look for child
     * ports. */
    struct ovn_port *input_port =
        ovn_port_find_port_or_child(od, nf->inport->name);
    struct ovn_port *output_port =
        ovn_port_find_port_or_child(od, nf->outport->name);
    if (!input_port || !output_port) {
        VLOG_ERR_RL(&rl, "Ports not found for network_function %s", nf->name);
        return;
    }

    const struct ovn_stage *fwd_stage, *rev_stage;
    struct ovn_port *redirect_port = NULL;
    struct ovn_port *reverse_redirect_port = NULL;
    if (ingress) {
        fwd_stage = S_SWITCH_IN_NF;
        rev_stage = S_SWITCH_OUT_NF;
        redirect_port = input_port;
        reverse_redirect_port = output_port;
    } else {
        fwd_stage = S_SWITCH_OUT_NF;
        rev_stage = S_SWITCH_IN_NF;
        redirect_port = output_port;
        reverse_redirect_port = input_port;
    }

    /* Pre NF Table (Priority 99):
     *
     * Currently, this stage simply writes the active network function ID into
     * the nf_id register.
     *
     * In the future, this stage will be extended to support network function
     * load balancing.
     */
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                          REGBIT_NF_ORIG_DIR" == 1 && "
                          REG_NF_GROUP_ID " == %"PRIu8,
                  (uint8_t) nfg->id);
    ds_put_format(&action, REG_NF_ID" = %"PRIu8"; next;", (uint8_t) nf->id);
    ovn_lflow_add(lflows, od, ingress ? S_SWITCH_IN_PRE_NF
                                      : S_SWITCH_OUT_PRE_NF,
                  99, ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Add forward flows for redirection:
     * Flows to handle request packets for new or existing connections.
     * These flows learn the original inport before redirection.
     *
     * from-lport ACL in_nf priority 99:
     * in_acl_eval has already categorized it and populated nf_enabled,
     * direction and nfg_id registers. in_pre_nf sets the active network
     * function id in nf_id register. Here this rule learns original inport,
     * sets the outport to the NF port and does output action to skip the
     * rest of the ingress pipeline.
     *
     * to-lport ACL out_nf priority 99:
     * out_acl_eval, and out_pre_nf set the nf related registers. Then the
     * out_nf stage learns original inport, sets the outport to NF port and
     * submits the packet back to ingress pipeline l2_lkup table. The l2_lkup
     * would skip mac based lookup as the NF_EGRESS_LOOPBACK is set.
     */
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                          REGBIT_NF_ORIG_DIR" == 1 && "
                          REG_NF_ID " == %"PRIu8,
                  (uint8_t) nf->id);
    size_t fwd_match_len = match.length;

    /* IPv4 redirect flow: learn original inport before redirect. */
    ds_put_format(&match, " && ip4");
    ds_clear(&action);
    if (ingress) {
        ds_put_format(&action, "nf_learn_orig_inport(ipv6 = false); "
                               "outport = %s; output;",
                      redirect_port->json_key);
    } else {
        ds_put_format(&action, "nf_learn_orig_inport(ipv6 = false); "
                               "outport = %s; "
                               REGBIT_NF_EGRESS_LOOPBACK" = 1; "
                               "next(pipeline=ingress, table=%d);",
                      redirect_port->json_key,
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    }
    ovn_lflow_add(lflows, od, fwd_stage, 99, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);
    ds_truncate(&match, fwd_match_len);

    /* IPv6 redirect flow: learn original inport before redirect. */
    ds_put_format(&match, " && ip6");
    ds_clear(&action);
    if (ingress) {
        ds_put_format(&action, "nf_learn_orig_inport(ipv6 = true); "
                               "outport = %s; output;",
                      redirect_port->json_key);
    } else {
        ds_put_format(&action, "nf_learn_orig_inport(ipv6 = true); "
                               "outport = %s; "
                               REGBIT_NF_EGRESS_LOOPBACK" = 1; "
                               "next(pipeline=ingress, table=%d);",
                      redirect_port->json_key,
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    }
    ovn_lflow_add(lflows, od, fwd_stage, 99, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);

    ds_clear(&match);
    ds_clear(&action);

    /* Add reverse flows for redirection:
     * Flows to handle response packets for existing connections.
     *
     * from-lport ACL out_nf priority 99:
     * out_acl stage sets the nf_enabled register based on CT label.
     * Here this rule sets the outport to the NF port based on nfg_id fetched
     * from the CT label. Then it submits the packet back to ingress pipeline
     * l2_lkup table. The l2_lkup would skip mac lookup as the
     * NF_EGRESS_LOOPBACK is set.
     *
     * to-lport ACL in_nf priority 99:
     * in_acl stage sets the nf_enabled register based on CT label.
     * Here this rule sets the outport to the NF port based on nfg_id fetched
     * from the CT label. The output action sends the packet out.
     */
    if (ingress) {
        ds_put_format(&action, "outport = %s; "
                               REGBIT_NF_EGRESS_LOOPBACK" = 1; "
                               "next(pipeline=ingress, table=%d);",
                      reverse_redirect_port->json_key,
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    } else {
        ds_put_format(&action, "outport = %s; output;",
                      reverse_redirect_port->json_key);
    }
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                          REGBIT_NF_ORIG_DIR" == 0 && "
                          "ct_label.nf_id == %"PRIu8,
                 (uint8_t) nf->id);
    ovn_lflow_add(lflows, od, rev_stage, 99, ds_cstr(&match), ds_cstr(&action),
                  lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 100 flow in in_nf:
     * Allow packets to go through if coming from network-function port as
     * we don't want the packets to be redirected again based on from-lport
     * match.
     */
    ds_put_format(&match, "inport == %s", input_port->json_key);
    ds_put_format(&action, REG_TUN_OFPORT" = ct_label.tun_if_id; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);

    ds_put_format(&match, "inport == %s", output_port->json_key);
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 100 flow in out_nf:
     * Allow packets to go through if outport is network-function port as
     * we don't want the packets to be redirected again based on to-lport
     * match.
     */
    ds_put_format(&match, "outport == %s", input_port->json_key);
    ds_put_format(&action, "next;");
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);

    ds_put_format(&match, "outport == %s", output_port->json_key);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Post-NF Processing: Resumes pipeline after ls_out_nf to bypass
     * previously completed egress stages (e.g., conntrack). Uses priority
     * 115 in out_pre_acl to take precedence over priority-110 conntrack
     * skip flows, and calls nf_lookup_orig_inport() to identify loopback
     * packets returning on their original inport. */
    ds_put_format(&match, "inport == %s", input_port->json_key);
    ds_put_format(&action,
                  REGBIT_NF_LOOKUP_HIT " = nf_lookup_orig_inport(); "
                  "next(pipeline=egress, table=%d);",
                  ovn_stage_get_table(S_SWITCH_OUT_NF) + 1);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 115, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 2 in out_nf (output_port): post-NF packet re-entering the
     * egress pipeline; run the lookup here so ls_out_check_port_sec drops
     * a loopback copy. */
    ds_put_format(&match, "inport == %s", output_port->json_key);
    ds_put_format(&action,
                  REGBIT_NF_LOOKUP_HIT " = nf_lookup_orig_inport(); next;");
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 2, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 120 flows in out_stateful:
     * If packet was received on a tunnel interface and being forwarded to a
     * NF port, commit openflow tunnel interface id in ct_label.
     */
    build_lswitch_stateful_nf(output_port, &action, &match, lflows, lflow_ref);
    build_lswitch_stateful_nf(input_port, &action, &match, lflows, lflow_ref);

    ds_destroy(&match);
    ds_destroy(&action);
}

static void
consider_network_function_vtap(struct lflow_table *lflows,
                               const struct ovn_datapath *od,
                               struct nbrec_network_function_group *nfg,
                               bool ingress, struct lflow_ref *lflow_ref)
{
    struct nbrec_network_function *nf;
    struct ds match = DS_EMPTY_INITIALIZER;
    struct ds action = DS_EMPTY_INITIALIZER;
    const struct ovn_stage *fwd_stage, *rev_stage;
    struct ovn_port *input_port = NULL;
    static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(1, 1);

    if (nfg->fallback && !strcmp(nfg->fallback, "fail-close")) {
        VLOG_WARN_RL(&rl, "NF vtap mode: fallback is set to fail-close but "
                     "will be overridden to fail-open for nfg:%s", nfg->name);
    }

    /* Configure flows with higher priority than default drop rule to allow
     * the traffic when there is no active NF available.
     */
    network_function_configure_fail_open_flows(lflows, od, lflow_ref,
                                               nfg->id, ingress);
    /* Currently we support only one active port-pair in a group.
     * If there are multiple active pairs, take the first one.
     * Load balancing would be added in future. */
    nf = nf_get_active(nfg);
    if (nf == NULL) {
        VLOG_ERR_RL(&rl, "No active network function available, nfg:%s",
                    nfg->name);
        return;
    }

    if (nf->outport) {
        VLOG_ERR_RL(&rl, "Outport is not supported for vtap mode "
                    "network function:%s", nf->name);
        return;
    }

    VLOG_DBG("network_function %s: inport %s",
              nf->name, nf->inport->name);

    /* If NF ports are present on this LS, use those; otherwise look for child
     * ports. */
    input_port = ovn_port_find_port_or_child(od, nf->inport->name);
    if (input_port == NULL) {
        VLOG_ERR_RL(&rl, "Port not found for network_function %s", nf->name);
        return;
    }

    if (ingress) {
        fwd_stage = S_SWITCH_IN_NF;
        rev_stage = S_SWITCH_OUT_NF;
    } else {
        fwd_stage = S_SWITCH_OUT_NF;
        rev_stage = S_SWITCH_IN_NF;
    }

    /* Pre NF Table (Priority 99):
     *
     * Currently, this stage simply writes the active network function ID into
     * the nf_id register.
     *
     * In the future, this stage will be extended to support network function
     * load balancing.
     */
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                          REGBIT_NF_ORIG_DIR" == 1 && "
                          REG_NF_GROUP_ID " == %"PRIu8,
                  (uint8_t) nfg->id);
    ds_put_format(&action, REG_NF_ID" = %"PRIu8"; next;", (uint8_t) nf->id);
    ovn_lflow_add(lflows, od, ingress ? S_SWITCH_IN_PRE_NF
                                      : S_SWITCH_OUT_PRE_NF,
                  99, ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Add forward flows for mirroring:
     * Flows to handle request packets for new or existing connections.
     *
     * from-lport ACL in_network_function priority 99:
     * in_acl_eval has already categorized it and populated nf_enabled,
     * direction and nfg_id registers. in_pre_nf sets the active network
     * function id in nf_id register. Here this rule sets the outport to the
     * NF port for the mirrored packet and does output action to skip the rest
     * of the ingress pipeline. Original packet continues with ingress
     * pipeline.
     *
     * to-lport ACL out_network_function priority 99:
     * out_acl_eval, and out_pre_nf set the nf related registers. Then the
     * out_network_function stage sets the outport to NF port for the mirrored
     * packet and submits the packet back to ingress pipeline l2_lkup table.
     * The l2_lkup would skip mac based lookup as the
     * NETWORK_FUNCTION_EGRESS_LOOPBACK is set. Original packet continues with
     * the egress pipeline processing.
     */
    if (ingress) {
        ds_put_format(&action, "clone {outport = %s; output;}; next;",
                      input_port->json_key);
    } else {
        ds_put_format(&action, "clone {outport = %s; "
                      REGBIT_NF_EGRESS_LOOPBACK" = 1; "
                      "next(pipeline=ingress, table=%d);}; next;",
                      input_port->json_key,
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    }
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                  REGBIT_NF_ORIG_DIR" == 1 && "
                  REG_NF_ID " == %"PRIu8, (uint8_t) nf->id);
    ovn_lflow_add(lflows, od, fwd_stage, 99, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Add reverse flows for mirroring:
     * Flows to handle response packets for existing connections.
     *
     * from-lport ACL out_network_function priority 99:
     * out_acl stage sets the nf_enabled register based on CT label.
     * Here this rule sets the outport to the NF port for the mirrored packet
     * based on nf_id fetched from the CT label. Then it submits the packet
     * back to ingress pipeline l2_lkup table. The l2_lkup would skip mac
     * lookup as the NETWORK_FUNCTION_EGRESS_LOOPBACK is set. Original packet
     * continues with the egress pipeline.
     *
     * to-lport ACL in_network_function priority 99:
     * in_acl stage sets the nf_enabled register based on CT label.
     * Here this rule sets the outport to the NF port for the mirrored packet
     * based on nf_id fetched from the CT label and does output action to skip
     * the rest of the ingress pipeline. Original packet continues with the
     * ingress pipeline.
     */
    if (ingress) {
        ds_put_format(&action, "clone {outport = %s; "
                      REGBIT_NF_EGRESS_LOOPBACK" = 1; "
                      "next(pipeline=ingress, table=%d);}; next;",
                      input_port->json_key,
                      ovn_stage_get_table(S_SWITCH_IN_L2_LKUP));
    } else {
        ds_put_format(&action, "clone {outport = %s; output;}; next;",
                      input_port->json_key);
    }
    ds_put_format(&match, REGBIT_NF_ENABLED" == 1 && "
                 REGBIT_NF_ORIG_DIR" == 0 && "
                 "ct_label.nf_id == %"PRIu8, (uint8_t) nf->id);
    ovn_lflow_add(lflows, od, rev_stage, 99, ds_cstr(&match), ds_cstr(&action),
                  lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 100 flow in in_network_function:
     * Drop packets coming from network-function in vtap mode.
     */
    ds_put_format(&match, "inport == %s", input_port->json_key);
    ds_put_format(&action, "drop;");
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 100 flow in out_network_function:
     * Allow packets to go through if outport is network-function port as
     * we don't want the packets to be mirrored again based on to-lport
     * match.
     */
    ds_put_format(&match, "outport == %s", input_port->json_key);
    ds_put_format(&action, "next;");
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 100,
                  ds_cstr(&match), ds_cstr(&action), lflow_ref);
    ds_clear(&match);
    ds_clear(&action);

    /* Priority 110 flow in out_pre_acl:
     * Avoid ct for packets going to network-function port in vtap mode since
     * these packets get consumed at VNF.
     */
    ds_put_format(&match, "ip && outport == %s", input_port->json_key);
    ds_put_format(&action, "ct_clear; next;");
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_ACL, 110, ds_cstr(&match),
                  ds_cstr(&action), lflow_ref);

    ds_destroy(&match);
    ds_destroy(&action);
}

static void
consider_network_function(struct lflow_table *lflows,
                          const struct ovn_datapath *od,
                          struct nbrec_network_function_group *nfg,
                          bool ingress, struct lflow_ref *lflow_ref)
{
    if (network_function_group_is_vtap_mode(nfg)) {
        consider_network_function_vtap(lflows, od, nfg, ingress, lflow_ref);
    } else {
        consider_network_function_inline(lflows, od, nfg, ingress, lflow_ref);
    }
}

static void
build_network_function(const struct ovn_datapath *od,
                       struct lflow_table *lflows,
                       const struct ls_port_group_table *ls_pgs,
                       struct lflow_ref *lflow_ref)
{
    unsigned long *nfg_ingress_bitmap = bitmap_allocate(MAX_OVN_NF_GROUP_IDS);
    unsigned long *nfg_egress_bitmap = bitmap_allocate(MAX_OVN_NF_GROUP_IDS);
    bool has_inline_nfg = false;

    /* This flow matches packets injected from out_nf stage -
     * after it sets the outport - back to in_l2_lkup stage. This rule must be
     * higher priority than the flows that set outport based on destination mac
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_L2_LKUP, 100,
                  REGBIT_NF_EGRESS_LOOPBACK" == 1",
                  "output;", lflow_ref);

    /* Ingress and Egress PRE NF Table (Priority 0): Packets are forwarded to
     * next table by default. */
     ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_NF, 0, "1", "next;", lflow_ref);
     ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_NF, 0, "1", "next;",
                   lflow_ref);

    /* Ingress and Egress PRE NF Table (Priority 1): ACL stage determined these
     * packets should be redirected, but there is no active NF in NFG.
     * Reset the nf_id register to 0. This will drop the packet by the
     * default drop rule in the subsequent NF table if NF is in fail-close
     * mode. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_PRE_NF, 1,
                  REGBIT_NF_ENABLED" == 1 && " REGBIT_NF_ORIG_DIR" == 1",
                  REG_NF_ID" = 0; next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_PRE_NF, 1,
                  REGBIT_NF_ENABLED" == 1 && " REGBIT_NF_ORIG_DIR" == 1",
                  REG_NF_ID" = 0; next;", lflow_ref);

    /* Ingress and Egress NF Table (Priority 100): ACL stage determined these
     * packets should be redirected, but these are multicast/broadcast
     * packets which can cause L2 loop if redirected to NF. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 100,
                  REGBIT_NF_ENABLED" == 1 && eth.mcast",
                  "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 100,
                  REGBIT_NF_ENABLED" == 1 && eth.mcast",
                  "next;", lflow_ref);

    /* Ingress and Egress NF Table (Priority 0): Packets are forwarded to
     * next table by default. */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 0, "1", "next;", lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 0, "1", "next;", lflow_ref);

    /* Ingress and Egress NF Table (Priority 1): ACL stage determined these
     * packets should be redirected, but there are no NF ports found on this
     * LS. Drop such packets.
     */
    ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 1, REGBIT_NF_ENABLED" == 1",
                  debug_drop_action(), lflow_ref);
    ovn_lflow_add(lflows, od, S_SWITCH_OUT_NF, 1, REGBIT_NF_ENABLED" == 1",
                  debug_drop_action(), lflow_ref);

    /* Rules for each NF is configured once even if it is referred from
     * multiple ACLs. */

    /* Add NF flows for ACLs applied to LSs */
    for (size_t i = 0; i < od->nbs->n_acls; i++) {
        struct nbrec_acl *acl = od->nbs->acls[i];
        if (acl->network_function_group) {
            bool ingress = !strcmp(acl->direction, "from-lport")
                           ? true : false;
            unsigned long *nfg_bitmap = ingress ? nfg_ingress_bitmap
                                                : nfg_egress_bitmap;
            const struct nbrec_network_function_group *nfg =
                acl->network_function_group;
            if (bitmap_is_set(nfg_bitmap, nfg->id)) {
                /* Skip if same NF is used again. */
                continue;
            }
            nfg_bitmap = bitmap_set1(nfg_bitmap, nfg->id);
            if (!has_inline_nfg && !network_function_group_is_vtap_mode(nfg)) {
                has_inline_nfg = true;
            }
            consider_network_function(lflows, od, acl->network_function_group,
                                      ingress, lflow_ref);
        }
    }

    /* Add NF flows for ACLs applied to PGs */
    const struct ls_port_group *ls_pg =
        ls_port_group_table_find(ls_pgs, od->nbs);
    if (ls_pg) {
        const struct ls_port_group_record *ls_pg_rec;
        HMAP_FOR_EACH (ls_pg_rec, key_node, &ls_pg->nb_pgs) {
            for (size_t i = 0; i < ls_pg_rec->nb_pg->n_acls; i++) {
                struct nbrec_acl *acl = ls_pg_rec->nb_pg->acls[i];
                if (acl->network_function_group) {
                    bool ingress = !strcmp(acl->direction, "from-lport")
                                   ? true : false;
                    unsigned long *nfg_bitmap = ingress
                                                ? nfg_ingress_bitmap
                                                : nfg_egress_bitmap;
                    const struct nbrec_network_function_group *nfg =
                        acl->network_function_group;
                    if (bitmap_is_set(nfg_bitmap, nfg->id)) {
                        /* Skip if same NF is used again. */
                        continue;
                    }
                    nfg_bitmap = bitmap_set1(nfg_bitmap, nfg->id);

                    if (!has_inline_nfg &&
                            !network_function_group_is_vtap_mode(nfg)) {
                        has_inline_nfg = true;
                    }
                    consider_network_function(lflows, od,
                                              acl->network_function_group,
                                              ingress, lflow_ref);
                }
            }
        }
    }

    if (has_inline_nfg) {
        /* Drop the loopback copy flagged by nf_lookup_orig_inport(). */
        ovn_lflow_add(lflows, od, S_SWITCH_OUT_CHECK_PORT_SEC, 110,
                      REGBIT_NF_LOOKUP_HIT " == 1", debug_drop_action(),
                      lflow_ref);

        /* Overlay only: always learn the inport so a post-NF loopback copy
         * can be detected and dropped when redirection happens on a different
         * node than where the packet originally entered the LS. */
        if (!ls_has_localnet_port(od)) {
            ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 50,
                          "ip4 && " REGBIT_NF_ENABLED" == 0",
                          "nf_learn_orig_inport(ipv6 = false); next;",
                          lflow_ref);
            ovn_lflow_add(lflows, od, S_SWITCH_IN_NF, 50,
                          "ip6 && " REGBIT_NF_ENABLED" == 0",
                          "nf_learn_orig_inport(ipv6 = true); next;",
                          lflow_ref);
        }
    }

    bitmap_free(nfg_ingress_bitmap);
    bitmap_free(nfg_egress_bitmap);
}

struct lswitch_flow_build_info {
    const struct ovn_datapaths *ls_datapaths;
    const struct ovn_datapaths *lr_datapaths;
    const struct hmap *ls_ports;
    const struct hmap *lr_ports;
    const struct ls_port_group_table *ls_port_groups;
    const struct lr_stateful_table *lr_stateful_table;
    const struct ls_stateful_table *ls_stateful_table;
    struct lflow_table *lflows;
    const struct shash *meter_groups;
    const struct hmap *lb_dps_map;
    const struct hmap *local_svc_monitor_map;
    const struct hmap *ic_learned_svc_monitor_map;
    const struct sset *bfd_ports;
    const struct chassis_features *features;
    char *svc_check_match;
    struct ds match;
    struct ds actions;
    size_t thread_lflow_counter;
    const char *svc_monitor_mac;
    const struct sampling_app_table *sampling_apps;
    const struct group_ecmp_route_data *route_data;
    struct hmap *route_policies;
    struct simap *route_tables;
    const struct sbrec_acl_id_table *sbrec_acl_id_table;
};

/* Helper function to combine all lflow generation which is iterated by
 * logical switch datapath.
 *
 * When extending the function new "work data" must be added to the lsi
 * struct, not passed as an argument.
 */
static void
build_lswitch_and_lrouter_iterate_by_ls(struct ovn_datapath *od,
                                        struct lswitch_flow_build_info *lsi)
{
    ovs_assert(od->nbs);
    build_mirror_default_lflow(od, lsi->lflows);
    build_lswitch_lflows_pre_acl_and_acl(od, lsi->lflows,
                                         lsi->meter_groups, NULL);
    build_network_function(od, lsi->lflows, lsi->ls_port_groups, NULL);
    build_fwd_group_lflows(od, lsi->lflows, NULL);
    build_lswitch_lflows_admission_control(od, lsi->lflows, NULL);
    build_lswitch_learn_fdb_od(od, lsi->lflows, NULL);
    build_lswitch_arp_nd_evpn_responder(od, lsi->lflows, lsi->meter_groups,
                                        NULL);
    build_lswitch_arp_nd_responder_default(od, lsi->lflows, NULL);
    build_lswitch_dns_lookup_and_response(od, lsi->lflows, lsi->meter_groups,
                                          NULL);
    build_lswitch_dhcp_and_dns_defaults(od, lsi->lflows, NULL);
    build_lswitch_destination_lookup_bmcast(od, lsi->lflows, &lsi->actions,
                                            lsi->meter_groups, NULL);
    build_lswitch_output_port_sec_od(od, lsi->lflows, NULL);
    /* CT extraction flows are built with stateful flows, but default rule is
     * always needed */
    ovn_lflow_add(lsi->lflows, od, S_SWITCH_IN_CT_EXTRACT, 0, "1", "next;",
                  NULL);
    build_lswitch_lb_affinity_default_flows(od, lsi->lflows, NULL);
    if (od->has_evpn_vni) {
        build_lswitch_lflows_evpn_l2_unknown(od, lsi->lflows, NULL);
    } else {
        build_lswitch_lflows_l2_unknown(od, lsi->lflows, NULL);
    }
    build_mcast_flood_lswitch(od, lsi->lflows, &lsi->actions, NULL);
}

/* Helper function to combine all lflow generation which is iterated by
 * logical router datapath.
 */
static void
build_lswitch_and_lrouter_iterate_by_lr(struct ovn_datapath *od,
                                        struct lswitch_flow_build_info *lsi)
{
    ovs_assert(od->nbr);
    build_adm_ctrl_flows_for_lrouter(od, lsi->lflows, od->datapath_lflows);
    build_neigh_learning_flows_for_lrouter(od, lsi->lflows, &lsi->match,
                                           &lsi->actions,
                                           lsi->meter_groups,
                                           od->datapath_lflows);
    build_ND_RA_flows_for_lrouter(od, lsi->lflows, od->datapath_lflows);
    build_ip_routing_pre_flows_for_lrouter(od, lsi->lflows,
                                           od->datapath_lflows);
    build_route_flows_for_lrouter(od, lsi->lflows,
                                  lsi->route_data, lsi->route_tables,
                                  lsi->bfd_ports, lsi->lr_ports);
    build_mcast_lookup_flows_for_lrouter(od, lsi->lflows, &lsi->match,
                                         od->datapath_lflows);
    build_ingress_policy_flows_for_lrouter(od, lsi->lflows, lsi->lr_ports,
                                           lsi->route_policies,
                                           od->datapath_lflows);
    build_arp_resolve_flows_for_lrouter(od, lsi->lflows, od->datapath_lflows);
    build_check_pkt_len_flows_for_lrouter(od, lsi->lflows, lsi->lr_ports,
                                          &lsi->match, &lsi->actions,
                                          lsi->meter_groups,
                                          od->datapath_lflows,
                                          lsi->features);
    build_gateway_redirect_flows_for_lrouter(od, lsi->lflows, &lsi->match,
                                             &lsi->actions,
                                             od->datapath_lflows);
    build_arp_request_flows_for_lrouter(od, lsi->lflows, lsi->meter_groups,
                                        od->datapath_lflows);
    build_ecmp_stateful_egr_flows_for_lrouter(od, lsi->lflows,
                                              od->datapath_lflows);
    build_lrouter_network_id_flows(od, lsi->lflows, &lsi->match,
                                   &lsi->actions, od->datapath_lflows);
    build_misc_local_traffic_drop_flows_for_lrouter(od, lsi->lflows,
                                                    od->datapath_lflows);

    build_lr_nat_defrag_and_lb_default_flows(od, lsi->lflows,
                                             od->datapath_lflows);
    build_lrouter_lb_affinity_default_flows(od, lsi->lflows,
                                            od->datapath_lflows);

    /* Default drop rule in lr_out_delivery stage.  See
     * build_egress_delivery_flows_for_lrouter_port() which adds a rule
     * for each router port. */
    ovn_lflow_add_default_drop(lsi->lflows, od, S_ROUTER_OUT_DELIVERY,
                               od->datapath_lflows);
}

/* Helper function to combine all lflow generation which is iterated by logical
 * switch port.
 */
static void
build_lswitch_and_lrouter_iterate_by_lsp(struct ovn_port *op,
                                         const struct hmap *ls_ports,
                                         const struct hmap *lr_ports,
                                         const struct shash *meter_groups,
                                         struct ds *match,
                                         struct ds *actions,
                                         const char *svc_monitor_mac,
                                         struct lflow_table *lflows)
{
    ovs_assert(op->nbsp);

    if (is_mp_port(op)) {
        return;
    }
    /* Build Logical Switch Flows. */
    build_mirror_lflows(op, ls_ports, lflows);
    build_lswitch_port_sec_op(op, lflows, actions, match);
    build_lswitch_learn_fdb_op(op, lflows, actions, match);
    build_lswitch_from_localnet_op(op, lflows, match);
    build_lswitch_arp_nd_responder_known_ips(op, lflows, ls_ports,
                                             meter_groups, actions, match);
    build_lswitch_dhcp_options_and_response(op, lflows, meter_groups);
    build_lswitch_dns_lookup_skip_router_port(op, lflows, match);
    build_lswitch_external_port(op, lflows);
    build_lswitch_icmp_packet_toobig_admin_flows(op, lflows, match, actions);
    build_lswitch_ip_unicast_lookup(op, lflows, actions,
                                    match);
    build_lswitch_dhcp_relay_flows(op, ls_ports, lflows, match, actions);

    /* Build Logical Router Flows. */
    build_arp_resolve_flows_for_lsp(op, lflows, lr_ports, match, actions);
    build_arp_nd_lflow_for_lsp_svc_hc(op, svc_monitor_mac, lflows,
                                      match, actions);
}

/* Helper function to combine all lflow generation which is iterated by logical
 * router port. All the flows built in this function are Logical Router flows.
 */
static void
build_lswitch_and_lrouter_iterate_by_lrp(struct ovn_port *op,
                                         struct lswitch_flow_build_info *lsi)
{
    ovs_assert(op->nbrp);

    build_adm_ctrl_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                          &lsi->actions, op->lflow_ref);
    build_neigh_learning_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                                &lsi->actions, op->lflow_ref);
    build_ND_RA_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                       &lsi->actions, lsi->meter_groups,
                                       op->lflow_ref);
    build_arp_resolve_flows_for_lrp(op, lsi->lflows,
                                    &lsi->match, &lsi->actions, op->lflow_ref);
    build_egress_delivery_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                                 &lsi->actions,
                                                 op->lflow_ref);
    build_dhcpv6_reply_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                              op->lflow_ref);
    build_dhcp_relay_flows_for_lrouter_port(op, lsi->lflows, &lsi->match,
                                            &lsi->actions, op->lflow_ref,
                                            lsi->meter_groups);
    build_ipv6_input_flows_for_lrouter_port(op, lsi->lflows,
                                            &lsi->match, &lsi->actions,
                                            lsi->meter_groups,
                                            op->lflow_ref);
    build_lrouter_ipv4_ip_input(op, lsi->lflows, &lsi->match, &lsi->actions,
                                lsi->meter_groups, lsi->bfd_ports,
                                op->lflow_ref);
    build_lrouter_icmp_packet_toobig_admin_flows(op, lsi->lflows, &lsi->match,
                                                 &lsi->actions, op->lflow_ref);
    build_lrouter_routing_protocol_redirect(op, lsi->lflows, &lsi->match,
                                            &lsi->actions, op->lflow_ref,
                                            lsi->ls_ports, lsi->bfd_ports);
    build_ecmp_stateful_egr_flows_for_lrouter_port(op, lsi->lflows,
                                                   &lsi->match,
                                                   &lsi->actions,
                                                   op->lflow_ref);
}

static void *
build_lflows_thread(void *arg)
{
    struct worker_control *control = (struct worker_control *) arg;
    const struct lr_stateful_record *lr_stateful_rec;
    const struct ls_stateful_record *ls_stateful_rec;
    struct lswitch_flow_build_info *lsi;
    struct ovn_lb_datapaths *lb_dps;
    struct ovn_datapath *od;
    struct ovn_port *op;
    int bnum;

    /* Note:  lflow_ref is not thread safe.  Ensure that
     *    - op->lflow_ref
     *    - lb_dps->lflow_ref
     *    - lr_stateful_rec->lflow_ref
     *    - ls_stateful_rec->lflow_ref
     * are not accessed by multiple threads at the same time. */
    while (!stop_parallel_processing()) {
        wait_for_work(control);
        lsi = (struct lswitch_flow_build_info *) control->data;
        if (stop_parallel_processing()) {
            return NULL;
        }
        thread_lflow_counter = 0;
        if (lsi) {
            /* Iterate over bucket ThreadID, ThreadID+size, ... */
            for (bnum = control->id;
                    bnum <= lsi->ls_datapaths->datapaths.mask;
                    bnum += control->pool->size)
            {
                HMAP_FOR_EACH_IN_PARALLEL (od, key_node, bnum,
                                           &lsi->ls_datapaths->datapaths) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    build_lswitch_and_lrouter_iterate_by_ls(od, lsi);
                }
            }
            for (bnum = control->id;
                    bnum <= lsi->lr_datapaths->datapaths.mask;
                    bnum += control->pool->size)
            {
                HMAP_FOR_EACH_IN_PARALLEL (od, key_node, bnum,
                                           &lsi->lr_datapaths->datapaths) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    build_lswitch_and_lrouter_iterate_by_lr(od, lsi);
                }
            }
            for (bnum = control->id;
                    bnum <= lsi->ls_ports->mask;
                    bnum += control->pool->size)
            {
                HMAP_FOR_EACH_IN_PARALLEL (op, key_node, bnum,
                                           lsi->ls_ports) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    build_lswitch_and_lrouter_iterate_by_lsp(
                        op, lsi->ls_ports, lsi->lr_ports, lsi->meter_groups,
                        &lsi->match, &lsi->actions, lsi->svc_monitor_mac,
                        lsi->lflows);
                    build_lbnat_lflows_iterate_by_lsp(
                        op, lsi->lr_stateful_table, &lsi->match,
                        &lsi->actions, lsi->lflows);
                }
            }
            for (bnum = control->id;
                    bnum <= lsi->lr_ports->mask;
                    bnum += control->pool->size)
            {
                HMAP_FOR_EACH_IN_PARALLEL (op, key_node, bnum,
                                           lsi->lr_ports) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    build_lswitch_and_lrouter_iterate_by_lrp(op, lsi);
                    build_lbnat_lflows_iterate_by_lrp(
                        op, lsi->lr_stateful_table, lsi->meter_groups,
                        lsi->bfd_ports, &lsi->match, &lsi->actions,
                        lsi->lflows);
                }
            }
            for (bnum = control->id;
                    bnum <= lsi->lb_dps_map->mask;
                    bnum += control->pool->size)
            {
                HMAP_FOR_EACH_IN_PARALLEL (lb_dps, hmap_node, bnum,
                                           lsi->lb_dps_map) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    struct svc_monitors_map_data svc_mons_data;
                    svc_mons_data = svc_monitors_map_data_init(
                        lsi->local_svc_monitor_map,
                        lsi->ic_learned_svc_monitor_map,
                        NULL);
                    build_lswitch_arp_nd_local_svc_mon(lb_dps,
                                                       lsi->ls_ports,
                                                       lsi->svc_monitor_mac,
                                                       lsi->lflows,
                                                       &lsi->match,
                                                       &lsi->actions);
                    build_lrouter_defrag_flows_for_lb(lb_dps, lsi->lflows,
                                                      lsi->lr_datapaths,
                                                      &lsi->match);
                    build_lrouter_flows_for_lb(lb_dps, lsi->lflows,
                                               lsi->meter_groups,
                                               lsi->lr_datapaths,
                                               lsi->lr_stateful_table,
                                               lsi->ls_ports,
                                               &svc_mons_data,
                                               &lsi->match, &lsi->actions);
                    build_lswitch_flows_for_lb(lb_dps, lsi->lflows,
                                               lsi->meter_groups,
                                               lsi->ls_datapaths,
                                               &svc_mons_data,
                                               &lsi->match, &lsi->actions);
                }
            }
            for (bnum = control->id;
                    bnum <= lsi->lr_stateful_table->entries.mask;
                    bnum += control->pool->size)
            {
                LR_STATEFUL_TABLE_FOR_EACH_IN_P (lr_stateful_rec, bnum,
                                                 lsi->lr_stateful_table) {
                    if (stop_parallel_processing()) {
                        return NULL;
                    }
                    build_lr_stateful_flows(lr_stateful_rec, lsi->lr_datapaths,
                                            lsi->lflows, lsi->ls_ports,
                                            &lsi->match, &lsi->actions,
                                            lsi->meter_groups,
                                            lsi->features);
                }
            }

            for (bnum = control->id;
                    bnum <= lsi->ls_stateful_table->entries.mask;
                    bnum += control->pool->size)
            {
                LS_STATEFUL_TABLE_FOR_EACH_IN_P (ls_stateful_rec, bnum,
                                                 lsi->ls_stateful_table) {
                    od = ovn_datapaths_find_by_index(
                        lsi->ls_datapaths, ls_stateful_rec->ls_index);
                    /* Make sure that ls_stateful_rec and od belong to the
                     * same NB Logical switch. */
                    ovs_assert(uuid_equals(&ls_stateful_rec->nbs_uuid,
                                           &od->nbs->header_.uuid));
                    build_ls_stateful_flows(ls_stateful_rec, od,
                                            lsi->ls_port_groups,
                                            lsi->meter_groups,
                                            lsi->sampling_apps,
                                            lsi->features,
                                            lsi->lflows,
                                            lsi->sbrec_acl_id_table);
                }
            }
            lsi->thread_lflow_counter = thread_lflow_counter;
        }
        post_completed_work(control);
    }
    return NULL;
}

static struct worker_pool *build_lflows_pool = NULL;

static void
noop_callback(struct worker_pool *pool OVS_UNUSED,
              void *fin_result OVS_UNUSED,
              void *result_frags OVS_UNUSED,
              size_t index OVS_UNUSED)
{
    /* Do nothing */
}

/* Fixes the hmap size (hmap->n) after parallel building the lflow_table when
 * dp-groups is enabled, because in that case all threads are updating the
 * global lflow hmap. Although the lflow_hash_lock prevents currently inserting
 * to the same hash bucket, the hmap->n is updated currently by all threads and
 * may not be accurate at the end of each iteration. This function collects the
 * thread-local lflow counters maintained by each thread and update the hmap
 * size with the aggregated value. This function must be called immediately
 * after the worker threads complete the tasks in each iteration before any
 * future operations on the lflow map. */
static void
fix_flow_table_size(struct lflow_table *lflow_table,
                  struct lswitch_flow_build_info *lsiv,
                  size_t n_lsiv, size_t start)
{
    size_t total = start;
    for (size_t i = 0; i < n_lsiv; i++) {
        total += lsiv[i].thread_lflow_counter;
    }
    lflow_table_set_size(lflow_table, total);
}

static void
build_lswitch_and_lrouter_flows(
    const struct ovn_datapaths *ls_datapaths,
    const struct ovn_datapaths *lr_datapaths,
    const struct hmap *ls_ports,
    const struct hmap *lr_ports,
    const struct ls_port_group_table *ls_pgs,
    const struct lr_stateful_table *lr_stateful_table,
    const struct ls_stateful_table *ls_stateful_table,
    struct lflow_table *lflows,
    const struct shash *meter_groups,
    const struct hmap *lb_dps_map,
    const struct svc_monitors_map_data *svc_mons_data,
    const struct sset *bfd_ports,
    const struct chassis_features *features,
    const char *svc_monitor_mac,
    const struct sampling_app_table *sampling_apps,
    const struct group_ecmp_route_data *route_data,
    struct hmap *route_policies,
    struct simap *route_tables,
    const struct sbrec_acl_id_table *sbrec_acl_id_table)
{

    char *svc_check_match = xasprintf("eth.dst == %s", svc_monitor_mac);

    if (parallelization_state == STATE_USE_PARALLELIZATION) {
        struct lswitch_flow_build_info *lsiv;
        int index;

        lsiv = xcalloc(sizeof(*lsiv), build_lflows_pool->size);

        /* Set up "work chunks" for each thread to work on. */

        for (index = 0; index < build_lflows_pool->size; index++) {
            /* dp_groups are in use so we lock a shared lflows hash
             * on a per-bucket level.
             */
            lsiv[index].lflows = lflows;
            lsiv[index].ls_datapaths = ls_datapaths;
            lsiv[index].lr_datapaths = lr_datapaths;
            lsiv[index].ls_ports = ls_ports;
            lsiv[index].lr_ports = lr_ports;
            lsiv[index].ls_port_groups = ls_pgs;
            lsiv[index].lr_stateful_table = lr_stateful_table;
            lsiv[index].ls_stateful_table = ls_stateful_table;
            lsiv[index].meter_groups = meter_groups;
            lsiv[index].lb_dps_map = lb_dps_map;
            lsiv[index].local_svc_monitor_map =
                svc_mons_data->local_svc_monitors_map;
            lsiv[index].ic_learned_svc_monitor_map =
                svc_mons_data->ic_learned_svc_monitors_map;
            lsiv[index].bfd_ports = bfd_ports;
            lsiv[index].features = features;
            lsiv[index].svc_check_match = svc_check_match;
            lsiv[index].thread_lflow_counter = 0;
            lsiv[index].svc_monitor_mac = svc_monitor_mac;
            lsiv[index].sampling_apps = sampling_apps;
            lsiv[index].route_data = route_data;
            lsiv[index].route_tables = route_tables;
            lsiv[index].route_policies = route_policies;
            lsiv[index].sbrec_acl_id_table = sbrec_acl_id_table;
            ds_init(&lsiv[index].match);
            ds_init(&lsiv[index].actions);

            build_lflows_pool->controls[index].data = &lsiv[index];
        }

        /* Run thread pool. */
        size_t current_lflow_table_size = hmap_count(&lflows->entries);
        run_pool_callback(build_lflows_pool, NULL, NULL, noop_callback);
        fix_flow_table_size(lflows, lsiv, build_lflows_pool->size,
                            current_lflow_table_size);

        for (index = 0; index < build_lflows_pool->size; index++) {
            ds_destroy(&lsiv[index].match);
            ds_destroy(&lsiv[index].actions);
        }
        free(lsiv);
    } else {
        const struct lr_stateful_record *lr_stateful_rec;
        const struct ls_stateful_record *ls_stateful_rec;
        struct ovn_lb_datapaths *lb_dps;
        struct ovn_datapath *od;
        struct ovn_port *op;

        struct lswitch_flow_build_info lsi = {
            .ls_datapaths = ls_datapaths,
            .lr_datapaths = lr_datapaths,
            .ls_ports = ls_ports,
            .lr_ports = lr_ports,
            .ls_port_groups = ls_pgs,
            .lr_stateful_table = lr_stateful_table,
            .ls_stateful_table = ls_stateful_table,
            .lflows = lflows,
            .meter_groups = meter_groups,
            .lb_dps_map = lb_dps_map,
            .local_svc_monitor_map =
                svc_mons_data->local_svc_monitors_map,
            .ic_learned_svc_monitor_map =
                svc_mons_data->ic_learned_svc_monitors_map,
            .bfd_ports = bfd_ports,
            .features = features,
            .svc_check_match = svc_check_match,
            .svc_monitor_mac = svc_monitor_mac,
            .sampling_apps = sampling_apps,
            .route_data = route_data,
            .route_tables = route_tables,
            .route_policies = route_policies,
            .match = DS_EMPTY_INITIALIZER,
            .actions = DS_EMPTY_INITIALIZER,
            .sbrec_acl_id_table = sbrec_acl_id_table,
        };

        /* Combined build - all lflow generation from lswitch and lrouter
         * will move here and will be reogranized by iterator type.
         */
        stopwatch_start(LFLOWS_DATAPATHS_STOPWATCH_NAME, time_msec());
        HMAP_FOR_EACH (od, key_node, &ls_datapaths->datapaths) {
            build_lswitch_and_lrouter_iterate_by_ls(od, &lsi);
        }
        HMAP_FOR_EACH (od, key_node, &lr_datapaths->datapaths) {
            build_lswitch_and_lrouter_iterate_by_lr(od, &lsi);
        }
        stopwatch_stop(LFLOWS_DATAPATHS_STOPWATCH_NAME, time_msec());
        stopwatch_start(LFLOWS_PORTS_STOPWATCH_NAME, time_msec());
        HMAP_FOR_EACH (op, key_node, ls_ports) {
            build_lswitch_and_lrouter_iterate_by_lsp(op, lsi.ls_ports,
                                                     lsi.lr_ports,
                                                     lsi.meter_groups,
                                                     &lsi.match,
                                                     &lsi.actions,
                                                     lsi.svc_monitor_mac,
                                                     lsi.lflows);
            build_lbnat_lflows_iterate_by_lsp(op, lsi.lr_stateful_table,
                                              &lsi.match,
                                              &lsi.actions, lsi.lflows);
        }
        HMAP_FOR_EACH (op, key_node, lr_ports) {
            build_lswitch_and_lrouter_iterate_by_lrp(op, &lsi);
            build_lbnat_lflows_iterate_by_lrp(op, lsi.lr_stateful_table,
                                              lsi.meter_groups,
                                              lsi.bfd_ports,
                                              &lsi.match,
                                              &lsi.actions,
                                              lsi.lflows);
        }
        stopwatch_stop(LFLOWS_PORTS_STOPWATCH_NAME, time_msec());
        stopwatch_start(LFLOWS_LBS_STOPWATCH_NAME, time_msec());
        HMAP_FOR_EACH (lb_dps, hmap_node, lb_dps_map) {
            build_lswitch_arp_nd_local_svc_mon(lb_dps, lsi.ls_ports,
                                               lsi.svc_monitor_mac,
                                               lsi.lflows, &lsi.actions,
                                               &lsi.match);
            build_lrouter_defrag_flows_for_lb(lb_dps, lsi.lflows,
                                              lsi.lr_datapaths, &lsi.match);
            build_lrouter_flows_for_lb(lb_dps, lsi.lflows, lsi.meter_groups,
                                       lsi.lr_datapaths, lsi.lr_stateful_table,
                                       lsi.ls_ports, svc_mons_data,
                                       &lsi.match, &lsi.actions);
            build_lswitch_flows_for_lb(lb_dps, lsi.lflows, lsi.meter_groups,
                                       lsi.ls_datapaths,
                                       svc_mons_data,
                                       &lsi.match, &lsi.actions);
        }
        stopwatch_stop(LFLOWS_LBS_STOPWATCH_NAME, time_msec());
        stopwatch_start(LFLOWS_LR_STATEFUL_STOPWATCH_NAME, time_msec());
        LR_STATEFUL_TABLE_FOR_EACH (lr_stateful_rec, lr_stateful_table) {
            build_lr_stateful_flows(lr_stateful_rec, lsi.lr_datapaths,
                                    lsi.lflows, lsi.ls_ports,
                                    &lsi.match, &lsi.actions,
                                    lsi.meter_groups, lsi.features);
        }
        stopwatch_stop(LFLOWS_LR_STATEFUL_STOPWATCH_NAME, time_msec());
        stopwatch_start(LFLOWS_LS_STATEFUL_STOPWATCH_NAME, time_msec());
        LS_STATEFUL_TABLE_FOR_EACH (ls_stateful_rec, ls_stateful_table) {
            od = ovn_datapaths_find_by_index(lsi.ls_datapaths,
                                             ls_stateful_rec->ls_index);
            /* Make sure that ls_stateful_rec and od belong to the
             * same NB Logical switch. */
            ovs_assert(uuid_equals(&ls_stateful_rec->nbs_uuid,
                                   &od->nbs->header_.uuid));
            build_ls_stateful_flows(ls_stateful_rec, od, lsi.ls_port_groups,
                                    lsi.meter_groups,
                                    lsi.sampling_apps,
                                    lsi.features,
                                    lsi.lflows,
                                    lsi.sbrec_acl_id_table);
        }

        ds_destroy(&lsi.match);
        ds_destroy(&lsi.actions);
    }

    free(svc_check_match);
}

/* The IGMP flows have to be built in main thread because there is
 * single lflow_ref for all of them which isn't thread safe.
 * This shouldn't affect performance as there is a limited how many
 * IGMP groups can be created. */
void
build_igmp_lflows(struct hmap *igmp_groups, const struct hmap *ls_datapaths,
                  struct lflow_table *lflows, struct lflow_ref *lflow_ref)
{
    struct shash ls_stats = SHASH_INITIALIZER(&ls_stats);
    struct ds actions = DS_EMPTY_INITIALIZER;
    struct ds match = DS_EMPTY_INITIALIZER;

    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, ls_datapaths) {
        shash_add(&ls_stats, od->nbs->name,
                  xzalloc(sizeof(struct ovn_mcast_sw_stats)));
        build_mcast_flood_lswitch(od, lflows, &actions, lflow_ref);
    }

    stopwatch_start(LFLOWS_IGMP_STOPWATCH_NAME, time_msec());
    struct ovn_igmp_group *igmp_group;
    HMAP_FOR_EACH (igmp_group, hmap_node, igmp_groups) {
        if (igmp_group->datapath->nbs) {
            struct shash_node *node =
                shash_find(&ls_stats, igmp_group->datapath->nbs->name);
            build_lswitch_ip_mcast_igmp_mld(igmp_group, lflows, node->data,
                                            &actions, &match, lflow_ref);
        } else {
            build_lrouter_ip_mcast_igmp_mld(igmp_group, lflows, &actions,
                                            &match, lflow_ref);
        }
    }
    stopwatch_stop(LFLOWS_IGMP_STOPWATCH_NAME, time_msec());

    shash_destroy_free_data(&ls_stats);
    ds_destroy(&actions);
    ds_destroy(&match);
}

void run_update_worker_pool(int n_threads)
{
    /* If number of threads has been updated (or initially set),
     * update the worker pool. */
    if (update_worker_pool(n_threads, &build_lflows_pool,
                           build_lflows_thread) != POOL_UNCHANGED) {
        /* worker pool was updated */
        if (get_worker_pool_size() <= 1) {
            /* destroy potentially created lflow_hash_lock */
            lflow_hash_lock_destroy();
            parallelization_state = STATE_NULL;
        } else if (parallelization_state != STATE_USE_PARALLELIZATION) {
            lflow_hash_lock_init();
            parallelization_state = STATE_INIT_HASH_SIZES;
        }
    }
}

/* Updates the Logical_Flow and Multicast_Group tables in the OVN_SB database,
 * constructing their contents based on the OVN_NB database. */
void build_lflows(struct ovsdb_idl_txn *ovnsb_txn,
                  struct lflow_input *input_data,
                  struct lflow_table *lflows)
{
    struct svc_monitors_map_data svc_mons_data =
        svc_monitors_map_data_init(
            input_data->local_svc_monitors_map,
            input_data->ic_learned_svc_monitors_map,
            input_data->ic_learned_svc_monitors_lflow_ref);

    build_lswitch_and_lrouter_flows(input_data->ls_datapaths,
                                    input_data->lr_datapaths,
                                    input_data->ls_ports,
                                    input_data->lr_ports,
                                    input_data->ls_port_groups,
                                    input_data->lr_stateful_table,
                                    input_data->ls_stateful_table,
                                    lflows,
                                    input_data->meter_groups,
                                    input_data->lb_datapaths_map,
                                    &svc_mons_data,
                                    input_data->bfd_ports,
                                    input_data->features,
                                    input_data->svc_monitor_mac,
                                    input_data->sampling_apps,
                                    input_data->route_data,
                                    input_data->route_policies,
                                    input_data->route_tables,
                                    input_data->sbrec_acl_id_table);
    build_igmp_lflows(input_data->igmp_groups,
                      &input_data->ls_datapaths->datapaths,
                      lflows, input_data->igmp_lflow_ref);
    build_lswitch_arp_nd_ic_learned_svc_mon(
        &svc_mons_data,
        input_data->ls_ports,
        input_data->svc_monitor_mac,
        lflows);

    if (parallelization_state == STATE_INIT_HASH_SIZES) {
        parallelization_state = STATE_USE_PARALLELIZATION;
    }

    /* Parallel build may result in a suboptimal hash. Resize the
     * lflow map to a correct size before doing lookups */
    lflow_table_expand(lflows);

    stopwatch_start(LFLOWS_TO_SB_STOPWATCH_NAME, time_msec());
    lflow_table_sync_to_sb(lflows, ovnsb_txn, input_data->dps,
                           input_data->ovn_internal_version_changed,
                           input_data->sbrec_logical_flow_table,
                           input_data->sbrec_logical_dp_group_table);

    stopwatch_stop(LFLOWS_TO_SB_STOPWATCH_NAME, time_msec());
}

void
lflow_reset_northd_refs(struct lflow_input *lflow_input)
{
    const struct lr_stateful_record *lr_stateful_rec;
    struct ls_stateful_record *ls_stateful_rec;
    struct ovn_lb_datapaths *lb_dps;
    struct ovn_port *op;
    const struct ovn_datapath *od;

    LR_STATEFUL_TABLE_FOR_EACH (lr_stateful_rec,
                                lflow_input->lr_stateful_table) {
        lflow_ref_clear(lr_stateful_rec->lflow_ref);
    }

    LS_STATEFUL_TABLE_FOR_EACH (ls_stateful_rec,
                                lflow_input->ls_stateful_table) {
        lflow_ref_clear(ls_stateful_rec->lflow_ref);
    }

    HMAP_FOR_EACH (op, key_node, lflow_input->ls_ports) {
        lflow_ref_clear(op->lflow_ref);
        lflow_ref_clear(op->stateful_lflow_ref);
    }

    HMAP_FOR_EACH (op, key_node, lflow_input->lr_ports) {
        lflow_ref_clear(op->lflow_ref);
        lflow_ref_clear(op->stateful_lflow_ref);
    }

    HMAP_FOR_EACH (lb_dps, hmap_node, lflow_input->lb_datapaths_map) {
        lflow_ref_clear(lb_dps->lflow_ref);
    }

    HMAP_FOR_EACH (od, key_node, &lflow_input->lr_datapaths->datapaths) {
        lflow_ref_clear(od->datapath_lflows);
    }

    HMAP_FOR_EACH (od, key_node, &lflow_input->ls_datapaths->datapaths) {
        lflow_ref_clear(od->datapath_lflows);
    }

    struct group_ecmp_datapath *route_node;
    HMAP_FOR_EACH (route_node, hmap_node,
                   &lflow_input->route_data->datapaths) {
        lflow_ref_clear(route_node->lflow_ref);
    }
}

bool
lflow_handle_northd_lr_changes(struct ovsdb_idl_txn *ovnsb_txn,
                                struct tracked_dps *tracked_lrs,
                                struct lflow_input *lflow_input,
                                struct lflow_table *lflows)
{
    bool handled = true;
    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH (hmapx_node, &tracked_lrs->deleted) {
        struct ovn_datapath *od = hmapx_node->data;
        handled = lflow_ref_resync_flows(
            od->datapath_lflows, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            return handled;
        }
    }

    struct lswitch_flow_build_info lsi = {
        .lr_datapaths = lflow_input->lr_datapaths,
        .lr_stateful_table = lflow_input->lr_stateful_table,
        .lflows = lflows,
        .route_data = lflow_input->route_data,
        .route_tables = lflow_input->route_tables,
        .route_policies = lflow_input->route_policies,
        .match = DS_EMPTY_INITIALIZER,
        .actions = DS_EMPTY_INITIALIZER,
    };
    HMAPX_FOR_EACH (hmapx_node, &tracked_lrs->crupdated) {
        struct ovn_datapath *od = hmapx_node->data;

        lflow_ref_unlink_lflows(od->datapath_lflows, lflows);
        build_lswitch_and_lrouter_iterate_by_lr(od, &lsi);
    }

    /* We need to make sure that all datapath groups are allocated before
     * trying to sync logical flows. Otherwise, we would need to recompute
     * those datapath groups within those flows over and over again. */
    HMAPX_FOR_EACH (hmapx_node, &tracked_lrs->crupdated) {
        struct ovn_datapath *od = hmapx_node->data;

        handled = lflow_ref_sync_lflows(
            od->datapath_lflows, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            break;
        }
    }

    ds_destroy(&lsi.actions);
    ds_destroy(&lsi.match);
    return handled;
}

bool
lflow_handle_northd_port_changes(struct ovsdb_idl_txn *ovnsb_txn,
                                 struct tracked_ovn_ports *trk_lsps,
                                 struct lflow_input *lflow_input,
                                 struct lflow_table *lflows)
{
    struct hmapx_node *hmapx_node;
    struct ovn_port *op;

    HMAPX_FOR_EACH (hmapx_node, &trk_lsps->deleted) {
        op = hmapx_node->data;
        /* Make sure 'op' is an lsp and not lrp. */
        ovs_assert(op->nbsp);
        bool handled = lflow_ref_resync_flows(
            op->lflow_ref, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            return false;
        }
        /* No need to update SB multicast groups, thanks to weak
         * references. */
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_lsps->updated) {
        op = hmapx_node->data;
        /* Make sure 'op' is an lsp and not lrp. */
        ovs_assert(op->nbsp);
        /* Clear old lflows. */
        lflow_ref_unlink_lflows(op->lflow_ref, lflows);

        /* Generate new lflows. */
        struct ds match = DS_EMPTY_INITIALIZER;
        struct ds actions = DS_EMPTY_INITIALIZER;
        build_lswitch_and_lrouter_iterate_by_lsp(op, lflow_input->ls_ports,
                                                 lflow_input->lr_ports,
                                                 lflow_input->meter_groups,
                                                 &match, &actions,
                                                 lflow_input->svc_monitor_mac,
                                                 lflows);
        /* Sync the new flows to SB. */
        bool handled = lflow_ref_sync_lflows(
            op->lflow_ref, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (handled) {
            /* Now regenerate the stateful lflows for 'op' */
            /* Clear old lflows. */
            lflow_ref_unlink_lflows(op->stateful_lflow_ref, lflows);
            build_lbnat_lflows_iterate_by_lsp(op,
                                              lflow_input->lr_stateful_table,
                                              &match, &actions, lflows);
            handled = lflow_ref_sync_lflows(
                op->stateful_lflow_ref, lflows, ovnsb_txn,
                lflow_input->dps,
                lflow_input->ovn_internal_version_changed,
                lflow_input->sbrec_logical_flow_table,
                lflow_input->sbrec_logical_dp_group_table);
        }

        ds_destroy(&match);
        ds_destroy(&actions);

        if (!handled) {
            return false;
        }
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_lsps->created) {
        op = hmapx_node->data;
        /* Make sure 'op' is an lsp and not lrp. */
        ovs_assert(op->nbsp);

        struct ds match = DS_EMPTY_INITIALIZER;
        struct ds actions = DS_EMPTY_INITIALIZER;
        build_lswitch_and_lrouter_iterate_by_lsp(op, lflow_input->ls_ports,
                                                 lflow_input->lr_ports,
                                                 lflow_input->meter_groups,
                                                 &match, &actions,
                                                 lflow_input->svc_monitor_mac,
                                                 lflows);

        /* Sync the newly added flows to SB. */
        bool handled = lflow_ref_sync_lflows(
            op->lflow_ref, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (handled) {
            /* Now generate the stateful lflows for 'op' */
            build_lbnat_lflows_iterate_by_lsp(op,
                                              lflow_input->lr_stateful_table,
                                              &match, &actions, lflows);
            handled = lflow_ref_sync_lflows(
                op->stateful_lflow_ref, lflows, ovnsb_txn,
                lflow_input->dps,
                lflow_input->ovn_internal_version_changed,
                lflow_input->sbrec_logical_flow_table,
                lflow_input->sbrec_logical_dp_group_table);
        }

        ds_destroy(&match);
        ds_destroy(&actions);

        if (!handled) {
            return false;
        }
    }

    return true;
}

bool
lflow_handle_northd_lb_changes(struct ovsdb_idl_txn *ovnsb_txn,
                               struct tracked_lbs *trk_lbs,
                               struct lflow_input *lflow_input,
                               struct lflow_table *lflows)
{
    struct ovn_lb_datapaths *lb_dps;
    struct hmapx_node *hmapx_node;

    struct svc_monitors_map_data svc_mons_data =
        svc_monitors_map_data_init(lflow_input->local_svc_monitors_map,
                                   lflow_input->ic_learned_svc_monitors_map,
                                   NULL);

    HMAPX_FOR_EACH (hmapx_node, &trk_lbs->deleted) {
        lb_dps = hmapx_node->data;

        lflow_ref_resync_flows(
            lb_dps->lflow_ref, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_lbs->crupdated) {
        lb_dps = hmapx_node->data;

        /* unlink old lflows. */
        lflow_ref_unlink_lflows(lb_dps->lflow_ref, lflows);

        /* Generate new lflows. */
        struct ds match = DS_EMPTY_INITIALIZER;
        struct ds actions = DS_EMPTY_INITIALIZER;

        build_lswitch_arp_nd_local_svc_mon(lb_dps, lflow_input->ls_ports,
                                           lflow_input->svc_monitor_mac,
                                           lflows, &actions,
                                           &match);
        build_lrouter_defrag_flows_for_lb(lb_dps, lflows,
                                          lflow_input->lr_datapaths, &match);
        build_lrouter_flows_for_lb(lb_dps, lflows,
                                   lflow_input->meter_groups,
                                   lflow_input->lr_datapaths,
                                   lflow_input->lr_stateful_table,
                                   lflow_input->ls_ports,
                                   &svc_mons_data,
                                   &match, &actions);
        build_lswitch_flows_for_lb(lb_dps, lflows,
                                   lflow_input->meter_groups,
                                   lflow_input->ls_datapaths,
                                   &svc_mons_data,
                                   &match, &actions);

        ds_destroy(&match);
        ds_destroy(&actions);

        /* Sync the new flows to SB. */
        bool handled = lflow_ref_sync_lflows(
            lb_dps->lflow_ref, lflows, ovnsb_txn, lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            return false;
        }
    }

    return true;
}

bool
lflow_handle_lr_stateful_changes(struct ovsdb_idl_txn *ovnsb_txn,
                                struct lr_stateful_tracked_data *trk_data,
                                struct lflow_input *lflow_input,
                                struct lflow_table *lflows)
{
    struct lr_stateful_record *lr_stateful_rec;
    struct ds actions = DS_EMPTY_INITIALIZER;
    struct ds match = DS_EMPTY_INITIALIZER;
    struct hmapx_node *hmapx_node;
    bool handled = true;

    HMAPX_FOR_EACH (hmapx_node, &trk_data->deleted) {
        lr_stateful_rec = hmapx_node->data;

        if (!lflow_ref_resync_flows(
                lr_stateful_rec->lflow_ref, lflows, ovnsb_txn,
                lflow_input->dps,
                lflow_input->ovn_internal_version_changed,
                lflow_input->sbrec_logical_flow_table,
                lflow_input->sbrec_logical_dp_group_table)) {
            return false;
        }
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_data->crupdated) {
        lr_stateful_rec = hmapx_node->data;
        /* Unlink old lflows. */
        lflow_ref_unlink_lflows(lr_stateful_rec->lflow_ref, lflows);

        /* Generate new lflows. */
        build_lr_stateful_flows(lr_stateful_rec, lflow_input->lr_datapaths,
                                lflows, lflow_input->ls_ports,
                                &match, &actions,
                                lflow_input->meter_groups,
                                lflow_input->features);

        /* Sync the new flows to SB. */
        handled = lflow_ref_sync_lflows(
            lr_stateful_rec->lflow_ref, lflows, ovnsb_txn,
            lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            goto exit;
        }

        const struct ovn_datapath *od =
            ovn_datapaths_find_by_index(lflow_input->lr_datapaths,
                                        lr_stateful_rec->lr_index);
        struct ovn_port *op;
        HMAP_FOR_EACH (op, dp_node, &od->ports) {
            lflow_ref_unlink_lflows(op->stateful_lflow_ref, lflows);

            build_lbnat_lflows_iterate_by_lrp(op,
                                              lflow_input->lr_stateful_table,
                                              lflow_input->meter_groups,
                                              lflow_input->bfd_ports,
                                              &match, &actions,
                                              lflows);

            handled = lflow_ref_sync_lflows(
                op->stateful_lflow_ref, lflows, ovnsb_txn,
                lflow_input->dps,
                lflow_input->ovn_internal_version_changed,
                lflow_input->sbrec_logical_flow_table,
                lflow_input->sbrec_logical_dp_group_table);
            if (!handled) {
                goto exit;
            }

            if (op->peer && op->peer->nbsp) {
                lflow_ref_unlink_lflows(op->peer->stateful_lflow_ref, lflows);

                build_lbnat_lflows_iterate_by_lsp(
                    op->peer, lflow_input->lr_stateful_table, &match, &actions,
                    lflows);

                handled = lflow_ref_sync_lflows(
                    op->peer->stateful_lflow_ref, lflows, ovnsb_txn,
                    lflow_input->dps,
                    lflow_input->ovn_internal_version_changed,
                    lflow_input->sbrec_logical_flow_table,
                    lflow_input->sbrec_logical_dp_group_table);
                if (!handled) {
                    goto exit;
                }
            }
        }
    }

exit:
    ds_destroy(&match);
    ds_destroy(&actions);

    return handled;
}

bool
lflow_handle_ls_stateful_changes(struct ovsdb_idl_txn *ovnsb_txn,
                                struct ls_stateful_tracked_data *trk_data,
                                struct lflow_input *lflow_input,
                                struct lflow_table *lflows)
{
    struct hmapx_node *hmapx_node;

    HMAPX_FOR_EACH (hmapx_node, &trk_data->crupdated) {
        struct ls_stateful_record *ls_stateful_rec = hmapx_node->data;
        const struct ovn_datapath *od =
            ovn_datapaths_find_by_index(lflow_input->ls_datapaths,
                                        ls_stateful_rec->ls_index);
        ovs_assert(od->nbs && uuid_equals(&od->nbs->header_.uuid,
                                          &ls_stateful_rec->nbs_uuid));

        lflow_ref_unlink_lflows(ls_stateful_rec->lflow_ref, lflows);

        /* Generate new lflows. */
        build_ls_stateful_flows(ls_stateful_rec, od,
                                lflow_input->ls_port_groups,
                                lflow_input->meter_groups,
                                lflow_input->sampling_apps,
                                lflow_input->features,
                                lflows,
                                lflow_input->sbrec_acl_id_table);
        build_network_function(od, lflows,
                               lflow_input->ls_port_groups,
                               ls_stateful_rec->lflow_ref);
    }

    /* We need to make sure that all datapath groups are allocated before
     * trying to sync logical flows. Otherwise, we would need to recompute
     * those datapath groups within those flows over and over again. */
    HMAPX_FOR_EACH (hmapx_node, &trk_data->crupdated) {
        struct ls_stateful_record *ls_stateful_rec = hmapx_node->data;
        /* Sync the new flows to SB. */
        bool handled = lflow_ref_sync_lflows(
            ls_stateful_rec->lflow_ref, lflows, ovnsb_txn,
            lflow_input->dps,
            lflow_input->ovn_internal_version_changed,
            lflow_input->sbrec_logical_flow_table,
            lflow_input->sbrec_logical_dp_group_table);
        if (!handled) {
            return false;
        }
    }

    HMAPX_FOR_EACH (hmapx_node, &trk_data->deleted) {
        struct ls_stateful_record *ls_stateful_rec = hmapx_node->data;

        if (!lflow_ref_resync_flows(
                    ls_stateful_rec->lflow_ref, lflows, ovnsb_txn,
                    lflow_input->dps,
                    lflow_input->ovn_internal_version_changed,
                    lflow_input->sbrec_logical_flow_table,
                    lflow_input->sbrec_logical_dp_group_table)) {
            return false;
        }
    }

    return true;
}

static bool
mirror_needs_update(const struct nbrec_mirror *nb_mirror,
                    const struct sbrec_mirror *sb_mirror)
{

    if (nb_mirror->index != sb_mirror->index) {
        return true;
    } else if (strcmp(nb_mirror->sink, sb_mirror->sink)) {
        return true;
    } else if (strcmp(nb_mirror->type, sb_mirror->type)) {
        return true;
    } else if (strcmp(nb_mirror->filter, sb_mirror->filter)) {
        return true;
    }

    return false;
}

static void
sync_nb_and_sb_mirror(struct ovsdb_idl_txn *ovnsb_txn,
                      const char *mirror_name,
                      const struct nbrec_mirror *nb_mirror,
                      const struct sbrec_mirror_table *sbrec_mirror_table)
{
    const struct uuid *nb_uuid = &nb_mirror->header_.uuid;
    const struct sbrec_mirror *sb_mirror =
        sbrec_mirror_table_get_for_uuid(sbrec_mirror_table, nb_uuid);

    if (!sb_mirror) {
        sb_mirror = sbrec_mirror_insert_persist_uuid(ovnsb_txn, nb_uuid);
        sbrec_mirror_set_name(sb_mirror, mirror_name);
    }

    if (mirror_needs_update(nb_mirror, sb_mirror)) {
        sbrec_mirror_set_filter(sb_mirror, nb_mirror->filter);
        sbrec_mirror_set_index(sb_mirror, nb_mirror->index);
        sbrec_mirror_set_sink(sb_mirror, nb_mirror->sink);
        sbrec_mirror_set_type(sb_mirror, nb_mirror->type);
    }
}

static void
sync_mirrors(struct ovsdb_idl_txn *ovnsb_txn,
             const struct nbrec_mirror_table *nbrec_mirror_table,
             const struct sbrec_mirror_table *sbrec_mirror_table)
{
    const struct sbrec_mirror *sb_mirror;
    SBREC_MIRROR_TABLE_FOR_EACH_SAFE (sb_mirror, sbrec_mirror_table) {
        if (!nbrec_mirror_table_get_for_uuid(nbrec_mirror_table,
                                             &sb_mirror->header_.uuid)) {
            sbrec_mirror_delete(sb_mirror);
        }
    }

    const struct nbrec_mirror *nb_mirror;
    NBREC_MIRROR_TABLE_FOR_EACH (nb_mirror, nbrec_mirror_table) {
        sync_nb_and_sb_mirror(ovnsb_txn, nb_mirror->name,
                              nb_mirror, sbrec_mirror_table);
    }
}

/*
 * struct 'dns_info' is used to sync the DNS records between OVN Northbound db
 * and Southbound db.
 */
struct dns_info {
    struct hmap_node hmap_node;
    const struct nbrec_dns *nb_dns; /* DNS record in the Northbound db. */
    const struct sbrec_dns *sb_dns; /* DNS record in the Southbound db. */

    /* Datapaths to which the DNS entry is associated with it. */
    const struct sbrec_datapath_binding **sbs;
    size_t n_sbs;
};

static inline struct dns_info *
get_dns_info_from_hmap(struct hmap *dns_map, const struct uuid *uuid)
{
    struct dns_info *dns_info;
    size_t hash = uuid_hash(uuid);
    HMAP_FOR_EACH_WITH_HASH (dns_info, hmap_node, hash, dns_map) {
        if (uuid_equals(&dns_info->nb_dns->header_.uuid, uuid)) {
            return dns_info;
        }
    }

    return NULL;
}

static void
sync_dns_entries(struct ovsdb_idl_txn *ovnsb_txn,
                 const struct sbrec_dns_table *sbrec_dns_table,
                 struct hmap *ls_datapaths)
{
    struct hmap dns_map = HMAP_INITIALIZER(&dns_map);
    struct ovn_datapath *od;
    HMAP_FOR_EACH (od, key_node, ls_datapaths) {
        ovs_assert(od->nbs);
        if (!od->nbs->n_dns_records) {
            continue;
        }

        for (size_t i = 0; i < od->nbs->n_dns_records; i++) {
            struct dns_info *dns_info = get_dns_info_from_hmap(
                &dns_map, &od->nbs->dns_records[i]->header_.uuid);
            if (!dns_info) {
                size_t hash = uuid_hash(
                    &od->nbs->dns_records[i]->header_.uuid);
                dns_info = xzalloc(sizeof *dns_info);;
                dns_info->nb_dns = od->nbs->dns_records[i];
                hmap_insert(&dns_map, &dns_info->hmap_node, hash);
            }

            dns_info->n_sbs++;
            dns_info->sbs = xrealloc(dns_info->sbs,
                                     dns_info->n_sbs * sizeof *dns_info->sbs);
            dns_info->sbs[dns_info->n_sbs - 1] = od->sdp->sb_dp;
        }
    }

    const struct sbrec_dns *sbrec_dns;
    SBREC_DNS_TABLE_FOR_EACH_SAFE (sbrec_dns, sbrec_dns_table) {
        struct dns_info *dns_info =
            get_dns_info_from_hmap(&dns_map, &sbrec_dns->header_.uuid);
        if (dns_info) {
            dns_info->sb_dns = sbrec_dns;
        } else {
            sbrec_dns_delete(sbrec_dns);
        }
    }

    struct dns_info *dns_info;
    HMAP_FOR_EACH_POP (dns_info, hmap_node, &dns_map) {
        if (!dns_info->sb_dns) {
            dns_info->sb_dns = sbrec_dns_insert_persist_uuid(
                ovnsb_txn, &dns_info->nb_dns->header_.uuid);
        }

        /* Copy DNS options to SB*/
        struct smap options = SMAP_INITIALIZER(&options);
        if (!smap_is_empty(&dns_info->sb_dns->options)) {
            smap_clone(&options, &dns_info->sb_dns->options);
        }

        bool ovn_owned = smap_get_bool(&dns_info->nb_dns->options,
                                       "ovn-owned", false);
        smap_replace(&options, "ovn-owned",
                 ovn_owned? "true" : "false");
        sbrec_dns_set_options(dns_info->sb_dns, &options);
        smap_destroy(&options);

        /* Set the datapaths and records. If nothing has changed, then
         * this will be a no-op.
         */
        sbrec_dns_set_datapaths(
            dns_info->sb_dns,
            (struct sbrec_datapath_binding **)dns_info->sbs,
            dns_info->n_sbs);

        /* DNS lookups are case-insensitive. Convert records to lowercase so
         * we can do consistent lookups when DNS requests arrive
         */
        struct smap lower_records = SMAP_INITIALIZER(&lower_records);
        struct smap_node *node;
        SMAP_FOR_EACH (node, &dns_info->nb_dns->records) {
            smap_add_nocopy(&lower_records, xstrdup(node->key),
                            str_tolower(node->value));
        }

        sbrec_dns_set_records(dns_info->sb_dns, &lower_records);

        smap_destroy(&lower_records);
        free(dns_info->sbs);
        free(dns_info);
    }
    hmap_destroy(&dns_map);
}

static void
sync_template_vars(
    struct ovsdb_idl_txn *ovnsb_txn,
    const struct nbrec_chassis_template_var_table *nbrec_ch_template_var_table,
    const struct sbrec_chassis_template_var_table *sbrec_ch_template_var_table)
{
    const struct nbrec_chassis_template_var *nb_tv;
    const struct sbrec_chassis_template_var *sb_tv;

    SBREC_CHASSIS_TEMPLATE_VAR_TABLE_FOR_EACH_SAFE (
            sb_tv, sbrec_ch_template_var_table) {
        nb_tv = nbrec_chassis_template_var_table_get_for_uuid(
            nbrec_ch_template_var_table, &sb_tv->header_.uuid);
        if (!nb_tv) {
            sbrec_chassis_template_var_delete(sb_tv);
            continue;
        }

        if (strcmp(sb_tv->chassis, nb_tv->chassis)) {
            sbrec_chassis_template_var_set_chassis(sb_tv, nb_tv->chassis);
        }

        if (!smap_equal(&sb_tv->variables, &nb_tv->variables)) {
            sbrec_chassis_template_var_set_variables(sb_tv, &nb_tv->variables);
        }
    }

    NBREC_CHASSIS_TEMPLATE_VAR_TABLE_FOR_EACH (
            nb_tv, nbrec_ch_template_var_table) {
        const struct uuid *nb_uuid = &nb_tv->header_.uuid;
        sb_tv = sbrec_chassis_template_var_table_get_for_uuid(
            sbrec_ch_template_var_table, nb_uuid);
        if (sb_tv) {
            continue;
        }

        sb_tv = sbrec_chassis_template_var_insert_persist_uuid(ovnsb_txn,
                                                               nb_uuid);
        sbrec_chassis_template_var_set_chassis(sb_tv, nb_tv->chassis);
        sbrec_chassis_template_var_set_variables(sb_tv, &nb_tv->variables);
    }
}

static void
build_ip_mcast(struct ovsdb_idl_txn *ovnsb_txn,
               const struct sbrec_ip_multicast_table *sbrec_ip_multicast_table,
               struct ovsdb_idl_index *sbrec_ip_mcast_by_dp,
               struct hmap *ls_datapaths)
{
    struct ovn_datapath *od;

    HMAP_FOR_EACH (od, key_node, ls_datapaths) {
        ovs_assert(od->nbs);

        const struct sbrec_ip_multicast *ip_mcast =
            ip_mcast_lookup(sbrec_ip_mcast_by_dp, od->sdp->sb_dp);

        if (!ip_mcast) {
            ip_mcast = sbrec_ip_multicast_insert(ovnsb_txn);
        }
        store_mcast_info_for_switch_datapath(ip_mcast, od);
    }

    /* Delete southbound records without northbound matches. */
    const struct sbrec_ip_multicast *sb;

    SBREC_IP_MULTICAST_TABLE_FOR_EACH_SAFE (sb, sbrec_ip_multicast_table) {
        od = ovn_datapath_from_sbrec_(ls_datapaths, sb->datapath);
        if (!od || ovn_datapath_is_stale(od)) {
            sbrec_ip_multicast_delete(sb);
        }
    }
}

static void
build_static_mac_binding_table(
    struct ovsdb_idl_txn *ovnsb_txn,
    const struct nbrec_static_mac_binding_table *nbrec_static_mb_table,
    const struct sbrec_static_mac_binding_table *sbrec_static_mb_table,
    const struct hmap *lr_ports)
{
    struct hmapx stale = HMAPX_INITIALIZER(&stale);
    const struct sbrec_static_mac_binding *sb_smb;
    SBREC_STATIC_MAC_BINDING_TABLE_FOR_EACH (sb_smb, sbrec_static_mb_table) {
        hmapx_add(&stale, CONST_CAST(void *, sb_smb));
    }

    /* Create/Update SB Static_MAC_Binding entries with corresponding values
     * from NB Static_MAC_Binding entries. */
    const struct nbrec_static_mac_binding *nb_smb;
    NBREC_STATIC_MAC_BINDING_TABLE_FOR_EACH (nb_smb, nbrec_static_mb_table) {
        struct ovn_port *op = ovn_port_find(lr_ports, nb_smb->logical_port);
        if (op && op->nbrp) {
            struct ovn_datapath *od = op->od;
            if (od && od->sdp->sb_dp) {
                const struct uuid *nb_uuid = &nb_smb->header_.uuid;
                const struct sbrec_static_mac_binding *mb =
                    sbrec_static_mac_binding_table_get_for_uuid(
                        sbrec_static_mb_table, nb_uuid);
                if (!mb) {
                    /* Create new entry */
                    mb = sbrec_static_mac_binding_insert_persist_uuid(
                        ovnsb_txn, nb_uuid);
                    sbrec_static_mac_binding_set_logical_port(
                        mb, nb_smb->logical_port);
                    sbrec_static_mac_binding_set_ip(mb, nb_smb->ip);
                    sbrec_static_mac_binding_set_mac(mb, nb_smb->mac);
                    sbrec_static_mac_binding_set_override_dynamic_mac(mb,
                        nb_smb->override_dynamic_mac);
                    sbrec_static_mac_binding_set_datapath(mb, od->sdp->sb_dp);
                } else {
                    /* Update existing entry if there is a change*/
                    if (mb->datapath != od->sdp->sb_dp) {
                        sbrec_static_mac_binding_set_datapath(
                            mb, od->sdp->sb_dp);
                    }

                    if (strcmp(mb->mac, nb_smb->mac)) {
                        sbrec_static_mac_binding_set_mac(mb, nb_smb->mac);
                    }

                    if (strcmp(mb->logical_port, nb_smb->logical_port)) {
                        sbrec_static_mac_binding_set_logical_port(mb,
                            nb_smb->logical_port);
                    }

                    if (strcmp(mb->ip, nb_smb->ip)) {
                        sbrec_static_mac_binding_set_ip(mb, nb_smb->ip);
                    }

                    if (mb->override_dynamic_mac !=
                        nb_smb->override_dynamic_mac) {
                        sbrec_static_mac_binding_set_override_dynamic_mac(mb,
                            nb_smb->override_dynamic_mac);
                    }

                    hmapx_find_and_delete(&stale, mb);
                }
            }
        }
    }

    /* Cleanup SB Static_MAC_Binding entries which are no longer needed. */
    struct hmapx_node *node;
    HMAPX_FOR_EACH (node, &stale) {
        sbrec_static_mac_binding_delete(node->data);
    }
    hmapx_destroy(&stale);
}

static void
ovn_datapaths_init(struct ovn_datapaths *datapaths)
{
    hmap_init(&datapaths->datapaths);
}

static void
ovn_datapaths_destroy(struct ovn_datapaths *datapaths)
{
    struct ovn_datapath *dp;
    HMAP_FOR_EACH_POP (dp, key_node, &datapaths->datapaths) {
        ovn_datapath_destroy(dp);
    }
    hmap_destroy(&datapaths->datapaths);
    sparse_array_destroy(&datapaths->dps);
}

static void
destroy_datapaths_and_ports(struct ovn_datapaths *ls_datapaths,
                            struct ovn_datapaths *lr_datapaths,
                            struct hmap *ls_ports, struct hmap *lr_ports)
{
    struct ovn_datapath *router_dp;
    HMAP_FOR_EACH (router_dp, key_node, &lr_datapaths->datapaths) {
        if (router_dp->lr_group) {
            struct lrouter_group *lr_group = router_dp->lr_group;

            for (size_t i = 0; i < lr_group->n_router_dps; i++) {
                lr_group->router_dps[i]->lr_group = NULL;
            }

            free(lr_group->router_dps);
            sset_destroy(&lr_group->ha_chassis_groups);
            hmapx_destroy(&lr_group->tmp_ha_ref_chassis);
            free(lr_group);
        }
    }

    struct ovn_port *port;
    HMAP_FOR_EACH_SAFE (port, key_node, ls_ports) {
        ovn_port_destroy(ls_ports, port);
    }
    hmap_destroy(ls_ports);

    HMAP_FOR_EACH_SAFE (port, key_node, lr_ports) {
        ovn_port_destroy(lr_ports, port);
    }
    hmap_destroy(lr_ports);

    ovn_datapaths_destroy(ls_datapaths);
    ovn_datapaths_destroy(lr_datapaths);
}

void
northd_init(struct northd_data *data)
{
    ovn_datapaths_init(&data->ls_datapaths);
    ovn_datapaths_init(&data->lr_datapaths);
    hmap_init(&data->ls_ports);
    hmap_init(&data->lr_ports);
    hmap_init(&data->lb_datapaths_map);
    hmap_init(&data->lb_group_datapaths_map);
    sset_init(&data->svc_monitor_lsps);
    hmap_init(&data->local_svc_monitors_map);
    hmapx_init(&data->monitored_ports_map);
    init_northd_tracked_data(data);
}

void
route_policies_init(struct route_policies_data *data)
{
    hmap_init(&data->route_policies);
    hmap_init(&data->bfd_active_connections);
    simap_init(&data->chain_ids);
}

void
routes_init(struct routes_data *data)
{
    hmap_init(&data->parsed_routes);
    simap_init(&data->route_tables);
    hmap_init(&data->bfd_active_connections);
    hmapx_init(&data->trk_data.trk_deleted_parsed_route);
    hmapx_init(&data->trk_data.trk_crupdated_parsed_route);
    data->tracked = false;
}

void
bfd_init(struct bfd_data *data)
{
    hmap_init(&data->bfd_connections);
}

void
bfd_sync_init(struct bfd_sync_data *data)
{
    sset_init(&data->bfd_ports);
}

void
bfd_sync_swap(struct bfd_sync_data *data, struct sset *bfd_ports)
{
    sset_swap(&data->bfd_ports, bfd_ports);
}

void
bfd_sync_destroy(struct bfd_sync_data *data)
{
    sset_destroy(&data->bfd_ports);
}

void
ic_learned_svc_monitors_init(struct ic_learned_svc_monitors_data *data)
{
    hmap_init(&data->ic_learned_svc_monitors_map);
    data->lflow_ref = lflow_ref_create();
}

void
northd_destroy(struct northd_data *data)
{
    struct ovn_lb_datapaths *lb_dps;
    HMAP_FOR_EACH_POP (lb_dps, hmap_node, &data->lb_datapaths_map) {
        ovn_lb_datapaths_destroy(lb_dps);
    }
    hmap_destroy(&data->lb_datapaths_map);

    struct ovn_lb_group_datapaths *lb_group_dps;
    HMAP_FOR_EACH_POP (lb_group_dps, hmap_node,
                       &data->lb_group_datapaths_map) {
        ovn_lb_group_datapaths_destroy(lb_group_dps);
    }
    hmap_destroy(&data->lb_group_datapaths_map);

    struct service_monitor_info *mon_info;
    HMAP_FOR_EACH_POP (mon_info, hmap_node, &data->local_svc_monitors_map) {
        free(mon_info);
    }
    hmap_destroy(&data->local_svc_monitors_map);

    /* XXX Having to explicitly clean up macam here
     * is a bit strange. We don't explicitly initialize
     * macam in this module, but this is the logical place
     * to clean it up. Ideally, more IPAM logic can be factored
     * out of ovn-northd and this can be taken care of there
     * as well.
     */
    cleanup_macam();

    destroy_datapaths_and_ports(&data->ls_datapaths, &data->lr_datapaths,
                                &data->ls_ports, &data->lr_ports);

    sset_destroy(&data->svc_monitor_lsps);
    hmapx_destroy(&data->monitored_ports_map);
    destroy_northd_tracked_data(data);
}

static void
__bfd_destroy(struct hmap *bfd_connections)
{
    struct bfd_entry *bfd_e;

    HMAP_FOR_EACH_POP (bfd_e, hmap_node, bfd_connections) {
        bfd_erase_entry(bfd_e);
    }
    hmap_destroy(bfd_connections);
}

void
bfd_destroy(struct bfd_data *data)
{
    __bfd_destroy(&data->bfd_connections);
}

static void
__ic_learned_svcs_cleanup(struct hmap *ic_learned_svc_monitors_map)
{
    struct service_monitor_info *mon_info;
    HMAP_FOR_EACH_POP (mon_info, hmap_node, ic_learned_svc_monitors_map) {
        free(mon_info);
    }
    hmap_destroy(ic_learned_svc_monitors_map);
}

void
ic_learned_svc_monitors_cleanup(struct ic_learned_svc_monitors_data *data)
{
    __ic_learned_svcs_cleanup(&data->ic_learned_svc_monitors_map);
    lflow_ref_destroy(data->lflow_ref);
}

void
route_policies_destroy(struct route_policies_data *data)
{
    struct route_policy *rp;
    HMAP_FOR_EACH_POP (rp, key_node, &data->route_policies) {
        free(rp->valid_nexthops);
        free(rp);
    };
    hmap_destroy(&data->route_policies);
    __bfd_destroy(&data->bfd_active_connections);
    simap_destroy(&data->chain_ids);
}

void
routes_destroy(struct routes_data *data)
{
    struct parsed_route *r;
    HMAP_FOR_EACH_POP (r, key_node, &data->parsed_routes) {
        parsed_route_free(r);
    }
    hmap_destroy(&data->parsed_routes);

    simap_destroy(&data->route_tables);
    __bfd_destroy(&data->bfd_active_connections);
    hmapx_destroy(&data->trk_data.trk_crupdated_parsed_route);
    hmapx_destroy(&data->trk_data.trk_deleted_parsed_route);
}

void
routes_clear_tracked(struct routes_data *data)
{
    data->tracked = false;
    hmapx_clear(&data->trk_data.trk_crupdated_parsed_route);
    struct hmapx_node *hmapx_node;
    HMAPX_FOR_EACH_SAFE (hmapx_node,
                         &data->trk_data.trk_deleted_parsed_route) {
        parsed_route_free(hmapx_node->data);
        hmapx_delete(&data->trk_data.trk_deleted_parsed_route, hmapx_node);
    }
}

void
ovnnb_db_run(struct northd_input *input_data,
             struct northd_data *data,
             struct ovsdb_idl_txn *ovnsb_txn)
{
    stopwatch_start(BUILD_LFLOWS_CTX_STOPWATCH_NAME, time_msec());

    use_ct_inv_match = smap_get_bool(input_data->nb_options,
                                     "use_ct_inv_match", true);
    acl_ct_translation = smap_get_bool(input_data->nb_options,
                                       "acl_ct_translation", false);

    /* deprecated, use --event instead */
    controller_event_en = smap_get_bool(input_data->nb_options,
                                        "controller_event", false);
    check_lsp_is_up = !smap_get_bool(input_data->nb_options,
                                     "ignore_lsp_down", true);
    default_acl_drop = smap_get_bool(input_data->nb_options,
                                     "default_acl_drop", false);

    install_ls_lb_from_router = smap_get_bool(input_data->nb_options,
                                              "install_ls_lb_from_router",
                                              false);
    use_common_zone = smap_get_bool(input_data->nb_options, "use_common_zone",
                                    false);

    vxlan_mode = input_data->vxlan_mode;

    build_datapaths(input_data->synced_lses,
                    input_data->synced_lrs,
                    &data->ls_datapaths,
                    &data->lr_datapaths);
    build_lb_datapaths(input_data->lbs, input_data->lbgrps,
                       &data->ls_datapaths, &data->lr_datapaths,
                       &data->lb_datapaths_map, &data->lb_group_datapaths_map);
    build_ports(ovnsb_txn,
                input_data->sbrec_port_binding_table,
                input_data->sbrec_mirror_table,
                input_data->sbrec_mac_binding_table,
                input_data->sbrec_ha_chassis_group_table,
                input_data->sbrec_chassis_by_name,
                input_data->sbrec_chassis_by_hostname,
                input_data->sbrec_encap_by_ip,
                input_data->sbrec_ha_chassis_grp_by_name,
                &data->ls_datapaths.datapaths, &data->lr_datapaths.datapaths,
                &data->ls_ports, &data->lr_ports,
                &data->monitored_ports_map);
    build_lb_port_related_data(&data->lr_datapaths, &data->ls_datapaths,
                               &data->lb_datapaths_map,
                               &data->lb_group_datapaths_map);
    build_svc_monitors_data(ovnsb_txn,
        input_data->sbrec_service_monitor_by_learned_type,
        input_data->svc_global_addresses,
        &data->ls_ports, &data->lb_datapaths_map,
        input_data->nbrec_network_function_table,
        &data->svc_monitor_lsps, &data->local_svc_monitors_map,
        input_data->ic_learned_svc_monitors_map,
        &data->monitored_ports_map);
    build_lb_count_dps(&data->lb_datapaths_map);
    build_network_function_active(
        input_data->nbrec_network_function_group_table,
        &data->local_svc_monitors_map,
        input_data->ic_learned_svc_monitors_map,
        input_data->svc_global_addresses->ip_dst,
        &data->ls_ports);
    build_ipam(&data->ls_datapaths.datapaths);
    build_lrouter_groups(&data->lr_ports, &data->lr_datapaths);
    build_ip_mcast(ovnsb_txn, input_data->sbrec_ip_multicast_table,
                   input_data->sbrec_ip_mcast_by_dp,
                   &data->ls_datapaths.datapaths);
    build_static_mac_binding_table(ovnsb_txn,
        input_data->nbrec_static_mac_binding_table,
        input_data->sbrec_static_mac_binding_table,
        &data->lr_ports);
    stopwatch_stop(BUILD_LFLOWS_CTX_STOPWATCH_NAME, time_msec());
    stopwatch_start(CLEAR_LFLOWS_CTX_STOPWATCH_NAME, time_msec());

    sync_mirrors(ovnsb_txn, input_data->nbrec_mirror_table,
                 input_data->sbrec_mirror_table);
    sync_dns_entries(ovnsb_txn, input_data->sbrec_dns_table,
                     &data->ls_datapaths.datapaths);
    sync_template_vars(ovnsb_txn, input_data->nbrec_chassis_template_var_table,
                       input_data->sbrec_chassis_template_var_table);

    cleanup_stale_fdb_entries(input_data->sbrec_fdb_table,
                              &data->ls_datapaths.datapaths);
    stopwatch_stop(CLEAR_LFLOWS_CTX_STOPWATCH_NAME, time_msec());

}

/* Stores the set of chassis which references an ha_chassis_group.
 */
struct ha_ref_chassis_info {
    const struct sbrec_ha_chassis_group *ha_chassis_group;
    struct hmapx ref_chassis;
};

static void
add_to_ha_ref_chassis_info(struct ha_ref_chassis_info *ref_ch_info,
                           const struct hmapx *chassis)
{
    if (!hmapx_count(&ref_ch_info->ref_chassis)) {
        hmapx_destroy(&ref_ch_info->ref_chassis);
        hmapx_clone(&ref_ch_info->ref_chassis, chassis);
    } else {
        struct hmapx_node *node;

        HMAPX_FOR_EACH (node, chassis) {
            hmapx_add(&ref_ch_info->ref_chassis, node->data);
        }
    }
}

struct ha_chassis_group_node {
    struct hmap_node hmap_node;
    const struct sbrec_ha_chassis_group *ha_ch_grp;
};

static void
update_sb_ha_group_ref_chassis(
    const struct sbrec_ha_chassis_group_table *sb_ha_ch_grp_table,
    struct shash *ha_ref_chassis_map)
{
    struct hmap ha_ch_grps = HMAP_INITIALIZER(&ha_ch_grps);
    struct ha_chassis_group_node *ha_ch_grp_node;

    /* Initialize a set of all ha_chassis_groups in SB. */
    const struct sbrec_ha_chassis_group *ha_ch_grp;
    SBREC_HA_CHASSIS_GROUP_TABLE_FOR_EACH (ha_ch_grp, sb_ha_ch_grp_table) {
        ha_ch_grp_node = xzalloc(sizeof *ha_ch_grp_node);
        ha_ch_grp_node->ha_ch_grp = ha_ch_grp;
        hmap_insert(&ha_ch_grps, &ha_ch_grp_node->hmap_node,
                    uuid_hash(&ha_ch_grp->header_.uuid));
    }

    /* Update each group and remove it from the set. */
    struct shash_node *node;
    SHASH_FOR_EACH_SAFE (node, ha_ref_chassis_map) {
        struct ha_ref_chassis_info *ha_ref_info = node->data;
        size_t n = hmapx_count(&ha_ref_info->ref_chassis);
        struct sbrec_chassis **ref_chassis;
        struct hmapx_node *chassis_node;

        ref_chassis = xmalloc(n * sizeof *ref_chassis);

        n = 0;
        HMAPX_FOR_EACH (chassis_node, &ha_ref_info->ref_chassis) {
            ref_chassis[n++] = chassis_node->data;
        }

        sbrec_ha_chassis_group_set_ref_chassis(ha_ref_info->ha_chassis_group,
                                               ref_chassis, n);
        free(ref_chassis);

        /* Remove the updated group from the set. */
        HMAP_FOR_EACH_WITH_HASH (ha_ch_grp_node, hmap_node,
            uuid_hash(&ha_ref_info->ha_chassis_group->header_.uuid),
            &ha_ch_grps) {
            if (ha_ch_grp_node->ha_ch_grp == ha_ref_info->ha_chassis_group) {
                hmap_remove(&ha_ch_grps, &ha_ch_grp_node->hmap_node);
                free(ha_ch_grp_node);
                break;
            }
        }
        hmapx_destroy(&ha_ref_info->ref_chassis);
        free(ha_ref_info);
        shash_delete(ha_ref_chassis_map, node);
    }

    /* Now the rest of the groups don't have any ref-chassis, so clear the SB
     * field for those records. */
    HMAP_FOR_EACH_SAFE (ha_ch_grp_node, hmap_node, &ha_ch_grps) {
        sbrec_ha_chassis_group_set_ref_chassis(ha_ch_grp_node->ha_ch_grp,
                                               NULL, 0);
        hmap_remove(&ha_ch_grps, &ha_ch_grp_node->hmap_node);
        free(ha_ch_grp_node);
    }

    hmap_destroy(&ha_ch_grps);
}

/* This function and the next function build_ha_chassis_group_ref_chassis
 * build the reference chassis 'ref_chassis' for each HA chassis group.
 *
 * Suppose a distributed logical router port - lr0-public uses an HA chassis
 * group - hagrp1 and if hagrp1 has 3 ha chassis - gw1, gw2 and gw3.
 * Or
 * If the distributed logical router port - lr0-public has 3 gateway chassis -
 * gw1, gw2 and gw3.
 *
 * ovn-northd creates ha chassis group - hagrp1 in SB DB and adds gw1, gw2 and
 * gw3 to its ha_chassis list.
 *
 * If port binding 'sb' represents a logical switch port 'p1' and its logical
 * switch is connected to the logical router 'lr0' directly or indirectly (i.e
 * p1's logical switch is connected to a router 'lr1' and 'lr1' has a path to
 * lr0 via transit logical switches) and 'sb' is claimed by chassis - 'c1' then
 * this function adds c1 to the 'tmp_ha_ref_chassis' of lr_group, and later the
 * function build_ha_chassis_group_ref_chassis will add these chassis to the
 * list of the reference chassis - 'ref_chassis' of hagrp1.
 */
static void
collect_lr_groups_for_ha_chassis_groups(const struct sbrec_port_binding *sb,
                                        struct ovn_port *op,
                                        struct hmapx *lr_groups)
{
    struct lrouter_group *lr_group = NULL;
    struct ovn_port *rp;
    VECTOR_FOR_EACH (&op->od->router_ports, rp) {
        if (!rp->peer) {
            continue;
        }

        lr_group = rp->peer->od->lr_group;
        /* If a logical switch has multiple router ports, then
         * all the logical routers belong to the same logical
         * router group. */
        break;
    }

    if (!lr_group || sset_is_empty(&lr_group->ha_chassis_groups)) {
        return;
    }

    hmapx_add(lr_groups, lr_group);

    if (sb->chassis) {
        hmapx_add(&lr_group->tmp_ha_ref_chassis, sb->chassis);
    }

    for (size_t i = 0; i < sb->n_additional_chassis; i++) {
        hmapx_add(&lr_group->tmp_ha_ref_chassis, sb->additional_chassis[i]);
    }
}

static void
build_ha_chassis_group_ref_chassis(struct hmapx *lr_groups,
                                   struct shash *ha_ref_chassis_map)
{
    struct hmapx_node *node;

    HMAPX_FOR_EACH (node, lr_groups) {
        struct lrouter_group *lr_group = node->data;
        const char *ha_group_name;

        SSET_FOR_EACH (ha_group_name, &lr_group->ha_chassis_groups) {
            struct ha_ref_chassis_info *ref_ch_info =
                shash_find_data(ha_ref_chassis_map, ha_group_name);
            ovs_assert(ref_ch_info);

            add_to_ha_ref_chassis_info(ref_ch_info,
                                       &lr_group->tmp_ha_ref_chassis);
        }

        hmapx_destroy(&lr_group->tmp_ha_ref_chassis);
        hmapx_init(&lr_group->tmp_ha_ref_chassis);
    }
}

/* Set the "hosting-chassis" status in the NBDB logical_router_port
 * table indicating which chassis the distributed port is bond to. */
static void
handle_cr_port_binding_changes(const struct sbrec_port_binding *sb,
                               struct ovn_port *orp)
{
    ovs_assert(orp->primary_port);
    const struct nbrec_logical_router_port *nbrec_lrp
        = orp->primary_port->nbrp;

    if (sb->chassis) {
        nbrec_logical_router_port_update_status_setkey(nbrec_lrp,
                                                       "hosting-chassis",
                                                       sb->chassis->name);
    } else if (smap_get(&nbrec_lrp->status, "hosting-chassis")) {
        nbrec_logical_router_port_update_status_delkey(nbrec_lrp,
                                                       "hosting-chassis");
    }
}

/* Handle changes to the 'chassis' column of the 'Port_Binding' table.  When
 * this column is not empty, it means we need to set the corresponding logical
 * port as 'up' in the northbound DB. */
static void
handle_port_binding_changes(const struct sbrec_port_binding_table *sb_pb_table,
                const struct sbrec_ha_chassis_group_table *sb_ha_ch_grp_table,
                struct hmap *ls_ports,
                struct hmap *lr_ports,
                struct shash *ha_ref_chassis_map)
{
    struct hmapx lr_groups = HMAPX_INITIALIZER(&lr_groups);
    const struct sbrec_port_binding *sb;
    bool build_ha_chassis_ref = false;

    const struct sbrec_ha_chassis_group *ha_ch_grp;
    SBREC_HA_CHASSIS_GROUP_TABLE_FOR_EACH (ha_ch_grp, sb_ha_ch_grp_table) {
        if (ha_ch_grp->n_ha_chassis > 1) {
            struct ha_ref_chassis_info *ref_ch_info;

            ref_ch_info = xzalloc(sizeof *ref_ch_info);
            ref_ch_info->ha_chassis_group = ha_ch_grp;
            hmapx_init(&ref_ch_info->ref_chassis);
            build_ha_chassis_ref = true;
            shash_add(ha_ref_chassis_map, ha_ch_grp->name, ref_ch_info);
        }
    }

    SBREC_PORT_BINDING_TABLE_FOR_EACH (sb, sb_pb_table) {

        struct ovn_port *orp = ovn_port_find(lr_ports, sb->logical_port);

        if (orp && is_cr_port(orp)) {
            handle_cr_port_binding_changes(sb, orp);
            continue;
        }

        struct ovn_port *op = ovn_port_find(ls_ports, sb->logical_port);

        if (!op || !op->nbsp) {
            /* The logical port doesn't exist for this port binding.  This can
             * happen under normal circumstances when ovn-northd hasn't gotten
             * around to pruning the Port_Binding yet. */
            continue;
        }

        bool up = false;

        if (lsp_is_router(op->nbsp) || lsp_is_switch(op->nbsp)) {
            up = true;
        } else if (sb->chassis) {
            up = !smap_get_bool(&sb->chassis->other_config, "is-remote", false)
                 ? sb->n_up && sb->up[0]
                 : true;
        }

        if (!op->nbsp->up || *op->nbsp->up != up) {
            nbrec_logical_switch_port_set_up(op->nbsp, &up, 1);
        }

        /* ovn-controller will update 'Port_Binding.up' only if it was
         * explicitly set to 'false'.
         */
        if (!op->sb->n_up) {
            up = false;
            sbrec_port_binding_set_up(op->sb, &up, 1);
        }

        if (build_ha_chassis_ref
            && (sb->chassis || sb->n_additional_chassis)) {
            /* Check and collect the chassis which has claimed this 'sb'
             * in relation to LR groups. */
            collect_lr_groups_for_ha_chassis_groups(sb, op, &lr_groups);
        }
    }

    /* Update ha chassis group's ref_chassis if required. */
    build_ha_chassis_group_ref_chassis(&lr_groups, ha_ref_chassis_map);
    hmapx_destroy(&lr_groups);
}

static bool
svc_monitor_matches_health_check(const struct sbrec_service_monitor *sbrec_mon,
                                 const char *protocol,
                                 const char *src_ip,
                                 const char *target_ip,
                                 uint16_t destination_port)
{
    if (strcmp(sbrec_mon->protocol, protocol) != 0) {
        return false;
    }

    if (!strcmp(protocol, "tcp") || !strcmp(protocol, "udp")) {
        if (sbrec_mon->port != destination_port) {
            return false;
        }
    }

    if (strcmp(sbrec_mon->src_ip, src_ip)) {
        return false;
    }

    if (strcmp(sbrec_mon->ip, target_ip)) {
        return false;
    }

    return true;
}

static void
handle_service_monitor_changes(
    struct ovsdb_idl_index *sbrec_service_monitor_by_service_type,
    const struct hmap *ls_ports)
{
    const struct sbrec_service_monitor *sbrec_mon;
    struct sbrec_service_monitor *key =
        sbrec_service_monitor_index_init_row(
            sbrec_service_monitor_by_service_type);

    sbrec_service_monitor_set_type(key, "logical-switch-port");

    SBREC_SERVICE_MONITOR_FOR_EACH_EQUAL (sbrec_mon, key,
            sbrec_service_monitor_by_service_type) {

        struct ovn_port *op = ovn_port_find(ls_ports,
                                            sbrec_mon->logical_port);
        if (!op) {
            continue;
        }

        ovs_assert(op->nbsp && op->nbsp->n_health_checks);

        /* There shouldn't be many health checks on port,
         * liniar check shouldn't be heavy. */
        for (size_t i = 0; i < op->nbsp->n_health_checks; i++) {
            const struct nbrec_logical_switch_port_health_check *lsp_hc =
                op->nbsp->health_checks[i];

            if (!svc_monitor_matches_health_check(sbrec_mon,
                                                  lsp_hc->protocol,
                                                  lsp_hc->src_ip,
                                                  lsp_hc->address,
                                                  lsp_hc->port)) {
                continue;
            }

            const char *desired_status = sbrec_mon->status;
            if (desired_status) {
                if (!lsp_hc->status ||
                    strcmp(lsp_hc->status, desired_status)) {
                    nbrec_logical_switch_port_health_check_set_status(
                        lsp_hc, sbrec_mon->status);
                }
            }
        }
    }

    sbrec_service_monitor_index_destroy_row(key);
}

/* Handle a fairly small set of changes in the southbound database. */
void
ovnsb_db_run(struct ovsdb_idl_txn *ovnsb_txn,
             const struct sbrec_port_binding_table *sb_pb_table,
             const struct sbrec_ha_chassis_group_table *sb_ha_ch_grp_table,
             struct ovsdb_idl_index *sbrec_service_monitor_by_service_type,
             struct hmap *ls_ports,
             struct hmap *lr_ports)
{
    if (!ovsdb_idl_has_ever_connected(ovsdb_idl_txn_get_idl(ovnsb_txn))) {
        return;
    }

    struct shash ha_ref_chassis_map = SHASH_INITIALIZER(&ha_ref_chassis_map);
    handle_port_binding_changes(sb_pb_table, sb_ha_ch_grp_table,
                                ls_ports, lr_ports, &ha_ref_chassis_map);
    handle_service_monitor_changes(sbrec_service_monitor_by_service_type,
                                   ls_ports);
    update_sb_ha_group_ref_chassis(sb_ha_ch_grp_table, &ha_ref_chassis_map);

    shash_destroy(&ha_ref_chassis_map);

    ovn_update_ipv6_prefix(lr_ports);
}

const struct ovn_datapath *
northd_get_datapath_for_port(const struct hmap *ls_ports,
                             const char *port_name)
{
    const struct ovn_port *op = ovn_port_find(ls_ports, port_name);

    return op ? op->od : NULL;
}
