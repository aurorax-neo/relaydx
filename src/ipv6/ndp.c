/**
 * Copyright (C) 2012-2013 Steven Barth <steven@midlink.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/ethernet.h>
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <netpacket/packet.h>

#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <linux/filter.h>
#define RDX_LOG_SUBSYS RDX_SUBSYS_NDP6
#include "ra.h"
#include "ndp.h"

#ifndef IFA_F_MANAGETEMPADDR
#define IFA_F_MANAGETEMPADDR 0x100
#endif
#ifndef IFA_F_NOPREFIXROUTE
#define IFA_F_NOPREFIXROUTE 0x200
#endif
#ifndef FIB_RULE_INVERT
#define FIB_RULE_INVERT 0x00000002
#endif
#ifndef FIB_RULE_IIF_DETACHED
#define FIB_RULE_IIF_DETACHED 0x00000008
#endif
#ifndef FIB_RULE_OIF_DETACHED
#define FIB_RULE_OIF_DETACHED 0x00000010
#endif
#ifndef RT_TABLE_COMPAT
#define RT_TABLE_COMPAT 252
#endif
#ifndef FRA_IIFNAME
#define FRA_IIFNAME 3
#endif
#ifndef FRA_SUPPRESS_IFGROUP
#define FRA_SUPPRESS_IFGROUP 13
#endif
#ifndef FRA_SUPPRESS_PREFIXLEN
#define FRA_SUPPRESS_PREFIXLEN 14
#endif
#ifndef FRA_FWMASK
#define FRA_FWMASK 16
#endif
#ifndef FRA_OIFNAME
#define FRA_OIFNAME 17
#endif
#ifndef FRA_PAD
#define FRA_PAD 18
#endif
#ifndef FRA_PROTOCOL
#define FRA_PROTOCOL 21
#endif
#ifndef NLM_F_DUMP_INTR
#define NLM_F_DUMP_INTR 0x10
#endif
#ifndef RTA_EXPIRES
#define RTA_EXPIRES 23
#endif
/* IFA_PROTO / RTA_MARK / RTA_IP_PROTO are enum constants in Linux UAPI headers. */
#define RELAYDX_IFA_PROTO 11
#define RELAYDX_RTA_MARK 16
#define RELAYDX_RTA_IP_PROTO 27

/*
 * Downstream (-d) mirrored addresses carry IFA_F_NOPREFIXROUTE and IFA_PROTO
 * RTPROT_RELAYDX (169) so the kernel never auto-generates a metric 256 route
 * in RT_TABLE_MAIN and relaydx can distinguish addresses it created from
 * pre-existing administrator addresses across restarts and SIGKILL crashes.
 * On-link routes for SO_BINDTODEVICE NDP probes live in dedicated table 16900
 * (or 16901 for --ndp-external6 interfaces) behind marked per-downstream rules
 * ahead of main, stamped with RTPROT_RELAYDX (169) and monotonic RTA_EXPIRES
 * deadlines. When route learning is enabled, per-prefix upstream ingress rules
 * (`to <pfx>/<plen> iif <master> lookup main suppress_prefixlength <plen>` +
 * `to <pfx>/<plen> iif <master> lookup 16900`) preserve all more-specific
 * routes in RT_TABLE_MAIN (learned /128s, delegated IA_PD subnets, carved
 * local/unreachable subnets) while steering unlearned inbound hosts into
 * kernel NDP resolution on non-external -d interfaces.
 */
#define RTPROT_RELAYDX 169U
#define NDP_SLAVE_ROUTE_TABLE 16900U
#define NDP_SLAVE_EXT_ROUTE_TABLE 16901U
#define NDP_MASTER_RULE_PREF_BASE 32510U
#define NDP_SLAVE_RULE_PREF 32765U
#define NDP_SOCKET_MARK 0x524458U
#define NDP_SLAVE_PREFIX_METRIC 2048U
#define NDP_STALE_PROBE_INTERVAL 10
#define NDP_MAX_SLAVE_LL_IIDS 64U
#define NDP_SELF_HEAL_WINDOW_SEC 2
#define NDP_SELF_HEAL_MAX_BURST 3U
#define NDP_SELF_HEAL_BASE_BACKOFF_MS 2000
#define NDP_SELF_HEAL_MAX_BACKOFF_SHIFT 4U


static const struct relayd_config *config = NULL;

static void handle_solicit(void *addr, void *data, size_t len,
		struct relayd_interface *iface);
static void handle_rtnetlink(void *addr, void *data, size_t len,
		struct relayd_interface *iface);
static struct ndp_neighbor* find_neighbor(struct in6_addr *addr, bool strict);
static void free_neighbor(struct ndp_neighbor *neighbor);
static void modify_neighbor(struct in6_addr *addr, struct relayd_interface *iface,
		bool add);
static time_t ndp_monotonic_time(void);
static bool ndp_elapsed(time_t now, time_t since, time_t interval);
static bool iface_has_global6(struct relayd_interface *iface);
static ssize_t ping6(struct in6_addr *addr,
		const struct relayd_interface *iface);

static struct list_head neighbors = LIST_HEAD_INIT(neighbors);
static size_t neighbor_count = 0;
static uint32_t rtnl_seqid = 0;

static uint32_t next_rtnl_seq(void)
{
	if (++rtnl_seqid == 0)
		++rtnl_seqid;
	return rtnl_seqid;
}

struct mirrored_slave_addr {
	struct list_head head;
	int ifindex;
	struct in6_addr addr;
	uint8_t addr_prefixlen;
	uint8_t scope;
	uint32_t master_flags;
	struct in6_addr route_prefix;
	uint8_t route_prefixlen;
	struct timespec valid_until;
	struct timespec preferred_until;
	bool permanent;
	bool preferred_permanent;
	bool addr_installed;
	bool slave_dad_failed;
	bool stale;
};
struct foreign_slave_addr {
	struct list_head head;
	int ifindex;
	struct in6_addr addr;
};
struct master_prefix_rule {
	struct list_head head;
	struct in6_addr prefix;
	uint8_t prefixlen;
	char ifname[IFNAMSIZ];
	bool suppress_owned;
	bool lookup_owned;
	bool suppress_blocked;
	bool lookup_blocked;
	bool heal_pending;
	uint8_t heal_backoff_shift;
	uint16_t last_backoff_sec;
	time_t heal_window;
	time_t last_backoff_trip;
	uint8_t heal_count;
	struct uloop_timeout heal_timer;
};
struct slave_oif_rule {
	struct list_head head;
	int ifindex;
	uint32_t table;
	char ifname[IFNAMSIZ];
	bool installed;
	bool owned;
	uint8_t route_heal_backoff_shift;
	uint16_t route_last_backoff_sec;
	time_t route_heal_window;
	time_t route_last_backoff_trip;
	uint8_t route_heal_count;
	struct uloop_timeout route_heal_timer;
};
struct slave_ll_iid {
	struct list_head head;
	int ifindex;
	uint8_t iid[8];
	bool probed;
	time_t last_probe;
};
static struct list_head mirrored_addrs = LIST_HEAD_INIT(mirrored_addrs);
static struct list_head foreign_slave_addrs = LIST_HEAD_INIT(foreign_slave_addrs);
static struct list_head master_prefix_rules = LIST_HEAD_INIT(master_prefix_rules);
static struct list_head slave_oif_rules = LIST_HEAD_INIT(slave_oif_rules);
static struct list_head slave_ll_iids = LIST_HEAD_INIT(slave_ll_iids);
static size_t slave_ll_iid_count = 0;
static bool slave_rules_ready = false;
static bool master_rules_ready = false;
static bool ndp_init_complete = false;
static bool kernel_has_ifa_proto = false;
static int ping_socket = -1;
static int rtnl_cmd_socket = -1;

static const struct relayd_interface *find_configured_slave(int ifindex)
{
	if (!config || ifindex <= 0)
		return NULL;
	for (size_t i = 0; i < config->slavecount; ++i) {
		if (config->slaves[i].ifindex == ifindex)
			return &config->slaves[i];
	}
	return NULL;
}

static bool is_configured_slave_ifindex(int ifindex)
{
	return find_configured_slave(ifindex) != NULL;
}

static bool is_non_external_slave_ifindex(int ifindex)
{
	const struct relayd_interface *s = find_configured_slave(ifindex);

	return s && !s->external;
}

static uint32_t slave_route_table_for_ifindex(int ifindex)
{
	const struct relayd_interface *s = find_configured_slave(ifindex);

	return (s && s->external) ?
			NDP_SLAVE_EXT_ROUTE_TABLE : NDP_SLAVE_ROUTE_TABLE;
}

static bool is_foreign_slave_addr(int ifindex, const struct in6_addr *addr)
{
	struct foreign_slave_addr *entry;

	list_for_each_entry(entry, &foreign_slave_addrs, head) {
		if (entry->ifindex == ifindex &&
				IN6_ARE_ADDR_EQUAL(&entry->addr, addr))
			return true;
	}
	return false;
}

static void record_foreign_slave_addr(int ifindex, const struct in6_addr *addr,
		bool add)
{
	struct foreign_slave_addr *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, &foreign_slave_addrs, head) {
		if (entry->ifindex == ifindex &&
				IN6_ARE_ADDR_EQUAL(&entry->addr, addr)) {
			if (!add) {
				list_del(&entry->head);
				free(entry);
			}
			return;
		}
	}
	if (!add)
		return;
	entry = calloc(1, sizeof(*entry));
	if (!entry)
		return;
	entry->ifindex = ifindex;
	entry->addr = *addr;
	list_add_tail(&entry->head, &foreign_slave_addrs);
}

static void mask_ipv6_prefix(struct in6_addr *dst, const struct in6_addr *src,
		uint8_t prefixlen)
{
	unsigned int full_bytes = prefixlen / 8U;
	unsigned int rem_bits = prefixlen % 8U;

	memset(dst, 0, sizeof(*dst));
	if (full_bytes >= sizeof(dst->s6_addr)) {
		*dst = *src;
		return;
	}
	if (full_bytes > 0)
		memcpy(dst->s6_addr, src->s6_addr, full_bytes);
	if (rem_bits > 0) {
		uint8_t mask = (uint8_t)(0xffU << (8U - rem_bits));
		dst->s6_addr[full_bytes] = src->s6_addr[full_bytes] & mask;
	}
}

union nl_rule_buf {
	struct nlmsghdr nh;
	uint8_t raw[256];
};

static int rtnl_rule_talk_ack(int sock, union nl_rule_buf *u, size_t len);

static int send_mirrored_newaddr(int sock, int ifindex,
		const struct in6_addr *addr, uint8_t prefixlen, uint8_t scope,
		uint32_t master_flags, const struct ifa_cacheinfo *ci, bool replace)
{
	struct mirrored_newaddr_req {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
		struct rtattr rta_addr;
		struct in6_addr addr;
		struct rtattr rta_flags;
		uint32_t flags;
		struct rtattr rta_proto;
		uint8_t proto;
		uint8_t proto_pad[3];
		struct rtattr rta_ci;
		struct ifa_cacheinfo ci;
	} req = {
		.nh = {
			.nlmsg_type = RTM_NEWADDR,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE |
					(replace ? NLM_F_REPLACE : NLM_F_EXCL),
			.nlmsg_seq = next_rtnl_seq(),
		},
		.ifa = {
			.ifa_family = AF_INET6,
			.ifa_prefixlen = prefixlen,
			.ifa_scope = scope,
			.ifa_index = (unsigned int)ifindex,
		},
		.rta_addr = {
			.rta_len = sizeof(struct rtattr) + sizeof(struct in6_addr),
			.rta_type = IFA_ADDRESS,
		},
		.addr = *addr,
		.rta_flags = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint32_t),
			.rta_type = IFA_FLAGS,
		},
		/*
		 * Force IFA_F_NOPREFIXROUTE and strip IFA_F_MANAGETEMPADDR so the
		 * kernel neither generates a metric 256 prefix route nor spawns
		 * untracked temporary addresses on downstream interfaces. Preserve
		 * IFA_F_NODAD only when upstream explicitly set it so downstream DAD
		 * still detects pre-existing address conflicts on -d.
		 */
		.flags = IFA_F_NOPREFIXROUTE | (master_flags & IFA_F_NODAD),
		.rta_proto = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint8_t),
			.rta_type = RELAYDX_IFA_PROTO,
		},
		.proto = RTPROT_RELAYDX,
		.rta_ci = {
			.rta_len = sizeof(struct rtattr) + sizeof(struct ifa_cacheinfo),
			.rta_type = IFA_CACHEINFO,
		},
	};
	size_t req_len = ci ? sizeof(req) :
			offsetof(struct mirrored_newaddr_req, rta_ci);

	if (ifindex <= 0 || !addr)
		return -EINVAL;
	if (ci) {
		req.ci.ifa_prefered = ci->ifa_prefered;
		req.ci.ifa_valid = ci->ifa_valid;
	}
	req.nh.nlmsg_len = (uint32_t)req_len;
	if (rtnl_cmd_socket >= 0) {
		union nl_rule_buf u;

		req.nh.nlmsg_flags |= NLM_F_ACK;
		memset(&u, 0, sizeof(u));
		memcpy(u.raw, &req, req_len);
		return rtnl_rule_talk_ack(rtnl_cmd_socket, &u, req_len);
	}
	if (sock < 0)
		return -EBADF;
	return (send(sock, &req, req_len, MSG_DONTWAIT) == (ssize_t)req_len) ?
			0 : -errno;
}

static int send_mirrored_deladdr(int sock, int ifindex,
		const struct in6_addr *addr, uint8_t prefixlen)
{
	struct {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
		struct rtattr rta;
		struct in6_addr addr;
	} req = {
		.nh = {
			.nlmsg_len = sizeof(req),
			.nlmsg_type = RTM_DELADDR,
			.nlmsg_flags = NLM_F_REQUEST,
			.nlmsg_seq = next_rtnl_seq(),
		},
		.ifa = {
			.ifa_family = AF_INET6,
			.ifa_prefixlen = prefixlen,
			.ifa_index = (unsigned int)ifindex,
		},
		.rta = {
			.rta_len = sizeof(struct rtattr) + sizeof(struct in6_addr),
			.rta_type = IFA_ADDRESS,
		},
		.addr = *addr,
	};

	if (ifindex <= 0 || !addr)
		return -EINVAL;
	if (rtnl_cmd_socket >= 0) {
		union nl_rule_buf u;

		req.nh.nlmsg_flags |= NLM_F_ACK;
		memset(&u, 0, sizeof(u));
		memcpy(u.raw, &req, sizeof(req));
		return rtnl_rule_talk_ack(rtnl_cmd_socket, &u, sizeof(req));
	}
	if (sock < 0)
		return -EBADF;
	return (send(sock, &req, sizeof(req), MSG_DONTWAIT) == (ssize_t)sizeof(req)) ?
			0 : -errno;
}

static void append_rta(uint8_t *buf, size_t cap, size_t *len, uint16_t type,
		const void *data, size_t alen)
{
	size_t rta_len = RTA_LENGTH(alen);
	size_t aligned = RTA_ALIGN(rta_len);
	struct rtattr hdr = {
		.rta_len = (uint16_t)rta_len,
		.rta_type = type,
	};

	if (*len + aligned > cap)
		return;
	memcpy(buf + *len, &hdr, sizeof(hdr));
	memcpy(buf + *len + RTA_LENGTH(0), data, alen);
	*len += aligned;
}

static int rtnl_rule_talk_ack(int sock, union nl_rule_buf *u, size_t len)
{
	static uint8_t ack_buf[4096] __attribute__((aligned(NLMSG_ALIGNTO)));
	uint32_t seq;

	if (sock < 0)
		return -EBADF;
	seq = next_rtnl_seq();
	u->nh.nlmsg_seq = seq;
	u->nh.nlmsg_len = (uint32_t)len;
	for (;;) {
		ssize_t s = send(sock, u->raw, len, 0);
		if (s == (ssize_t)len)
			break;
		if (s < 0 && errno == EINTR)
			continue;
		return s < 0 ? -errno : -EIO;
	}
	for (;;) {
		ssize_t rlen = recv(sock, ack_buf, sizeof(ack_buf), 0);
		if (rlen < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (rlen == 0)
			return -EIO;

		size_t rem = (size_t)rlen;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)ack_buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_type == NLMSG_ERROR) {
				if (NLMSG_PAYLOAD(nh, 0) < sizeof(struct nlmsgerr))
					return -EPROTO;
				const struct nlmsgerr *err = NLMSG_DATA(nh);
				return err->error;
			}
		}
	}
}

static int send_slave_oif_rule(int cmd_sock, const char *ifname,
		uint32_t table, bool add)
{
	union nl_rule_buf u;
	struct fib_rule_hdr frh = {
		.family = AF_INET6,
		.table = (table < 256U) ? (uint8_t)table : RT_TABLE_UNSPEC,
		.action = FR_ACT_TO_TBL,
	};
	size_t len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(frh));
	uint32_t prio = NDP_SLAVE_RULE_PREF;
	uint32_t mark = NDP_SOCKET_MARK;
	uint8_t proto = RTPROT_RELAYDX;
	size_t slen;

	if (cmd_sock < 0 || !ifname || !ifname[0])
		return -EINVAL;
	slen = strnlen(ifname, IFNAMSIZ - 1) + 1;
	memset(&u, 0, sizeof(u));
	u.nh.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
	u.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
			(add ? (NLM_F_CREATE | NLM_F_EXCL) : 0);
	memcpy(u.raw + NLMSG_HDRLEN, &frh, sizeof(frh));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_PRIORITY, &prio, sizeof(prio));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_FWMARK, &mark, sizeof(mark));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_TABLE, &table, sizeof(table));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_PROTOCOL, &proto, sizeof(proto));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_OIFNAME, ifname, slen);
	return rtnl_rule_talk_ack(cmd_sock, &u, len);
}

static int send_master_single_prefix_rule_ex(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t prio,
		uint32_t table, int32_t suppress_plen, bool add, bool excl)
{
	union nl_rule_buf u;
	struct fib_rule_hdr frh = {
		.family = AF_INET6,
		.dst_len = prefixlen,
		.table = (table < 256U) ? (uint8_t)table : RT_TABLE_UNSPEC,
		.action = FR_ACT_TO_TBL,
	};
	size_t len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(frh));
	uint8_t proto = RTPROT_RELAYDX;
	size_t slen;

	if (cmd_sock < 0 || !ifname || !ifname[0] || !prefix ||
			prefixlen == 0 || prefixlen >= 128)
		return -EINVAL;
	slen = strnlen(ifname, IFNAMSIZ - 1) + 1;
	memset(&u, 0, sizeof(u));
	u.nh.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
	u.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
			(add ? (NLM_F_CREATE | (excl ? NLM_F_EXCL : 0)) : 0);
	memcpy(u.raw + NLMSG_HDRLEN, &frh, sizeof(frh));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_DST, prefix, sizeof(*prefix));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_PRIORITY, &prio, sizeof(prio));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_TABLE, &table, sizeof(table));
	if (suppress_plen >= 0)
		append_rta(u.raw, sizeof(u.raw), &len, FRA_SUPPRESS_PREFIXLEN,
				&suppress_plen, sizeof(suppress_plen));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_PROTOCOL, &proto, sizeof(proto));
	append_rta(u.raw, sizeof(u.raw), &len, FRA_IIFNAME, ifname, slen);
	return rtnl_rule_talk_ack(cmd_sock, &u, len);
}

static int send_master_single_prefix_rule(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t prio,
		uint32_t table, int32_t suppress_plen, bool add)
{
	return send_master_single_prefix_rule_ex(cmd_sock, ifname, prefix,
			prefixlen, prio, table, suppress_plen, add, add);
}

/*
 * Linux FIB rule matching is asymmetric between RTM_NEWRULE(NLM_F_EXCL) and
 * RTM_DELRULE:
 *   - rule_exists() (NLM_F_EXCL) checks exact equality on generic fib_rule
 *     selectors (such as fwmark, ip_proto, and oifname), while
 *     fib6_rule_compare() wildcards omitted frh->src_len == 0, frh->tos == 0,
 *     and FRA_FLOW.
 *   - rule_find() (RTM_DELRULE) wildcards every zero/omitted selector and
 *     deletes the first matching entry in ops->rules_list, while
 *     fib_nl_newrule() always appends new rules at the tail of their priority.
 *
 * Consequently:
 *   1. Before installing either an upstream rule pair or a downstream oif
 *      probe rule, inspect_fib_rule_slot() checks the bucket via RTM_GETRULE.
 *      If a narrower proto 169 rule already sits ahead of any unconditional
 *      `from all` rule (preceding_collisions > 0), ownership is refused
 *      (-EEXIST) rather than appending `from all` behind it (which could
 *      never be deleted without deleting and re-appending the pre-existing
 *      rule, altering the relative order of same-priority rules). For
 *      upstream pairs, a conflict only forbids deletion/reordering: if an
 *      exact unconditional lookup 16900 rule still exists (or its absence
 *      cannot be confirmed), the main-table suppress rule is still ensured
 *      and its self-created ownership (`suppress_owned`) is tracked
 *      separately from `lookup_owned` so it is cleaned up once both the
 *      prefix and any unconditional lookup 16900 rule are gone.
 *   2. Once relaydx installs `from all` at the head of its rule_find() bucket
 *      (preceding_collisions == 0), any coexisting rules added later at the
 *      same priority sit behind it: lifetime refreshes succeed with zero edits,
 *      and delete_clean_*() pops only position #0 with zero delete-and-replay
 *      of external rules.
 *   3. Teardown and rollback always withdraw lookup 16900 first and only
 *      remove a self-owned main-table suppress protection rule after
 *      lookup_rule_confirmed_absent succeeds (rc == 0 && exact_count == 0),
 *      failing closed on query errors.
 */
enum fib_rule_match {
	FIB_RULE_UNRELATED = 0,
	FIB_RULE_DEL_COLLISION,
	FIB_RULE_EXACT,
};

struct fib_rule_slot {
	size_t exact_count;
	size_t preceding_collisions;
};

struct master_rule_query {
	const char *ifname;
	const struct in6_addr *prefix;
	uint8_t prefixlen;
	uint32_t prio;
	uint32_t table;
	int32_t suppress_plen;
	bool allow_detached;
};

struct slave_rule_query {
	const char *ifname;
	uint32_t table;
	bool allow_detached;
};

typedef enum fib_rule_match (*fib_rule_classify_fn)(
		const struct nlmsghdr *nh, const void *ctx);

static enum fib_rule_match classify_dumped_master_rule(
		const struct nlmsghdr *nh, const void *ctx)
{
	const struct master_rule_query *q = ctx;
	uint32_t allowed_flags = q->allow_detached ? FIB_RULE_IIF_DETACHED : 0U;
	const struct fib_rule_hdr *frh;
	bool has_dst = false;
	bool has_iif = false;
	bool has_prio = false;
	bool has_proto = false;
	bool has_extra = false;
	struct in6_addr dst;
	char iif[IFNAMSIZ] = {0};
	uint32_t r_prio = 0;
	uint32_t r_table;
	int32_t r_suppress_plen = -1;
	int32_t r_suppress_ifgroup = -1;
	uint8_t r_proto = 0;
	ssize_t alen;

	if (!nh || nh->nlmsg_type != RTM_NEWRULE ||
			NLMSG_PAYLOAD(nh, 0) < sizeof(struct fib_rule_hdr))
		return FIB_RULE_UNRELATED;

	frh = NLMSG_DATA(nh);
	if (frh->family != AF_INET6)
		return FIB_RULE_UNRELATED;

	r_table = frh->table;
	alen = NLMSG_PAYLOAD(nh, sizeof(*frh));
	memset(&dst, 0, sizeof(dst));

	for (struct rtattr *rta =
			(struct rtattr *)(((uint8_t *)frh) + sizeof(*frh));
			RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
		switch (rta->rta_type) {
		case FRA_DST:
			if (RTA_PAYLOAD(rta) == sizeof(dst)) {
				memcpy(&dst, RTA_DATA(rta), sizeof(dst));
				has_dst = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_IIFNAME:
			if (RTA_PAYLOAD(rta) > 0 &&
					RTA_PAYLOAD(rta) <= sizeof(iif)) {
				size_t n = RTA_PAYLOAD(rta);
				if (n >= sizeof(iif))
					n = sizeof(iif) - 1;
				memcpy(iif, RTA_DATA(rta), n);
				iif[n] = '\0';
				has_iif = iif[0] != '\0';
			} else {
				has_extra = true;
			}
			break;
		case FRA_PRIORITY:
			if (RTA_PAYLOAD(rta) == sizeof(r_prio)) {
				memcpy(&r_prio, RTA_DATA(rta), sizeof(r_prio));
				has_prio = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_TABLE:
			if (RTA_PAYLOAD(rta) == sizeof(r_table))
				memcpy(&r_table, RTA_DATA(rta), sizeof(r_table));
			else
				has_extra = true;
			break;
		case FRA_SUPPRESS_PREFIXLEN:
			if (RTA_PAYLOAD(rta) == sizeof(r_suppress_plen))
				memcpy(&r_suppress_plen, RTA_DATA(rta),
						sizeof(r_suppress_plen));
			else
				has_extra = true;
			break;
		case FRA_SUPPRESS_IFGROUP:
			if (RTA_PAYLOAD(rta) == sizeof(r_suppress_ifgroup))
				memcpy(&r_suppress_ifgroup, RTA_DATA(rta),
						sizeof(r_suppress_ifgroup));
			else
				has_extra = true;
			break;
		case FRA_PROTOCOL:
			if (RTA_PAYLOAD(rta) == sizeof(r_proto)) {
				r_proto = *(const uint8_t *)RTA_DATA(rta);
				has_proto = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_PAD:
			break;
		default:
			has_extra = true;
			break;
		}
	}

	if ((has_prio ? r_prio : 0U) != q->prio ||
			r_table != q->table ||
			!has_proto || r_proto != RTPROT_RELAYDX ||
			frh->action != FR_ACT_TO_TBL ||
			frh->dst_len != q->prefixlen || !has_dst ||
			!IN6_ARE_ADDR_EQUAL(&dst, q->prefix) ||
			!has_iif || strcmp(iif, q->ifname) != 0)
		return FIB_RULE_UNRELATED;

	if (q->suppress_plen >= 0 && r_suppress_plen != q->suppress_plen)
		return FIB_RULE_UNRELATED;

	if (!has_extra &&
			frh->src_len == 0 &&
			frh->tos == 0 &&
			(frh->flags & ~allowed_flags) == 0 &&
			r_suppress_plen == q->suppress_plen &&
			r_suppress_ifgroup == -1)
		return FIB_RULE_EXACT;

	return FIB_RULE_DEL_COLLISION;
}

static enum fib_rule_match classify_dumped_slave_oif_rule(
		const struct nlmsghdr *nh, const void *ctx)
{
	const struct slave_rule_query *q = ctx;
	uint32_t allowed_flags = q->allow_detached ? FIB_RULE_OIF_DETACHED : 0U;
	const struct fib_rule_hdr *frh;
	bool has_oif = false;
	bool has_prio = false;
	bool has_mark = false;
	bool has_fwmask = false;
	bool has_proto = false;
	bool has_extra = false;
	char oif[IFNAMSIZ] = {0};
	uint32_t r_prio = 0;
	uint32_t r_table;
	uint32_t r_mark = 0;
	uint32_t r_fwmask = 0;
	int32_t r_suppress_plen = -1;
	int32_t r_suppress_ifgroup = -1;
	uint8_t r_proto = 0;
	ssize_t alen;

	if (!nh || nh->nlmsg_type != RTM_NEWRULE ||
			NLMSG_PAYLOAD(nh, 0) < sizeof(struct fib_rule_hdr))
		return FIB_RULE_UNRELATED;

	frh = NLMSG_DATA(nh);
	if (frh->family != AF_INET6)
		return FIB_RULE_UNRELATED;

	r_table = frh->table;
	alen = NLMSG_PAYLOAD(nh, sizeof(*frh));

	for (struct rtattr *rta =
			(struct rtattr *)(((uint8_t *)frh) + sizeof(*frh));
			RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
		switch (rta->rta_type) {
		case FRA_OIFNAME:
			if (RTA_PAYLOAD(rta) > 0 &&
					RTA_PAYLOAD(rta) <= sizeof(oif)) {
				size_t n = RTA_PAYLOAD(rta);
				if (n >= sizeof(oif))
					n = sizeof(oif) - 1;
				memcpy(oif, RTA_DATA(rta), n);
				oif[n] = '\0';
				has_oif = oif[0] != '\0';
			} else {
				has_extra = true;
			}
			break;
		case FRA_PRIORITY:
			if (RTA_PAYLOAD(rta) == sizeof(r_prio)) {
				memcpy(&r_prio, RTA_DATA(rta), sizeof(r_prio));
				has_prio = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_TABLE:
			if (RTA_PAYLOAD(rta) == sizeof(r_table))
				memcpy(&r_table, RTA_DATA(rta), sizeof(r_table));
			else
				has_extra = true;
			break;
		case FRA_FWMARK:
			if (RTA_PAYLOAD(rta) == sizeof(r_mark)) {
				memcpy(&r_mark, RTA_DATA(rta), sizeof(r_mark));
				has_mark = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_FWMASK:
			if (RTA_PAYLOAD(rta) == sizeof(r_fwmask)) {
				memcpy(&r_fwmask, RTA_DATA(rta), sizeof(r_fwmask));
				has_fwmask = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_SUPPRESS_PREFIXLEN:
			if (RTA_PAYLOAD(rta) == sizeof(r_suppress_plen))
				memcpy(&r_suppress_plen, RTA_DATA(rta),
						sizeof(r_suppress_plen));
			else
				has_extra = true;
			break;
		case FRA_SUPPRESS_IFGROUP:
			if (RTA_PAYLOAD(rta) == sizeof(r_suppress_ifgroup))
				memcpy(&r_suppress_ifgroup, RTA_DATA(rta),
						sizeof(r_suppress_ifgroup));
			else
				has_extra = true;
			break;
		case FRA_PROTOCOL:
			if (RTA_PAYLOAD(rta) == sizeof(r_proto)) {
				r_proto = *(const uint8_t *)RTA_DATA(rta);
				has_proto = true;
			} else {
				has_extra = true;
			}
			break;
		case FRA_PAD:
			break;
		default:
			has_extra = true;
			break;
		}
	}

	if ((has_prio ? r_prio : 0U) != NDP_SLAVE_RULE_PREF ||
			r_table != q->table ||
			!has_proto || r_proto != RTPROT_RELAYDX ||
			frh->action != FR_ACT_TO_TBL ||
			!has_mark || r_mark != NDP_SOCKET_MARK ||
			(has_fwmask && r_fwmask != 0xffffffffU) ||
			!has_oif || strcmp(oif, q->ifname) != 0)
		return FIB_RULE_UNRELATED;

	if (!has_extra &&
			frh->dst_len == 0 &&
			frh->src_len == 0 &&
			frh->tos == 0 &&
			(frh->flags & ~allowed_flags) == 0 &&
			r_suppress_plen == -1 &&
			r_suppress_ifgroup == -1)
		return FIB_RULE_EXACT;

	return FIB_RULE_DEL_COLLISION;
}

static int inspect_fib_rule_slot_once(int cmd_sock,
		fib_rule_classify_fn classify_fn, const void *ctx,
		struct fib_rule_slot *out)
{
	static uint8_t dump_buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	uint32_t seq;
	int dump_err = 0;
	bool interrupted = false;
	struct {
		struct nlmsghdr nh;
		struct fib_rule_hdr frh;
	} req;

	if (!out || !classify_fn)
		return -EINVAL;
	memset(out, 0, sizeof(*out));

	if (cmd_sock < 0)
		return -EINVAL;

	seq = next_rtnl_seq();
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = sizeof(req);
	req.nh.nlmsg_type = RTM_GETRULE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nh.nlmsg_seq = seq;
	req.frh.family = AF_INET6;

	for (;;) {
		ssize_t s = send(cmd_sock, &req, sizeof(req), 0);
		if (s == (ssize_t)sizeof(req))
			break;
		if (s < 0 && errno == EINTR)
			continue;
		return s < 0 ? -errno : -EIO;
	}

	for (;;) {
		ssize_t len = recv(cmd_sock, dump_buf, sizeof(dump_buf), 0);
		bool done = false;

		if (len < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (len == 0)
			return -EIO;

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)dump_buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			enum fib_rule_match match;

			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_flags & NLM_F_DUMP_INTR)
				interrupted = true;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				continue;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0 && dump_err == 0)
						dump_err = err->error;
				} else if (dump_err == 0) {
					dump_err = -EPROTO;
				}
				continue;
			}

			match = classify_fn(nh, ctx);
			if (match == FIB_RULE_EXACT)
				++out->exact_count;
			else if (match == FIB_RULE_DEL_COLLISION &&
					out->exact_count == 0)
				++out->preceding_collisions;
		}
		if (done)
			break;
	}

	if (dump_err == 0 && interrupted)
		return -EAGAIN;
	return dump_err;
}

/*
 * A rule dump flagged NLM_F_DUMP_INTR is an inconsistent snapshot (rules
 * changed mid-dump) and may omit entries such as an unconditional lookup
 * 16900 rule. Treat it as unknown: retry a few times, then report -EAGAIN so
 * callers fail closed (keep main-table protection, refuse ownership).
 */
static int inspect_fib_rule_slot(int cmd_sock,
		fib_rule_classify_fn classify_fn, const void *ctx,
		struct fib_rule_slot *out)
{
	int rc = -EAGAIN;

	for (int attempt = 0; attempt < 4 && rc == -EAGAIN; ++attempt)
		rc = inspect_fib_rule_slot_once(cmd_sock, classify_fn, ctx, out);
	return rc;
}

static int inspect_master_prefix_rule_slot(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t prio,
		uint32_t table, int32_t suppress_plen, bool allow_detached,
		struct fib_rule_slot *out)
{
	struct master_rule_query q = {
		.ifname = ifname,
		.prefix = prefix,
		.prefixlen = prefixlen,
		.prio = prio,
		.table = table,
		.suppress_plen = suppress_plen,
		.allow_detached = allow_detached,
	};

	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (cmd_sock < 0 || !ifname || !ifname[0] || !prefix ||
			prefixlen == 0 || prefixlen >= 128)
		return -EINVAL;
	return inspect_fib_rule_slot(cmd_sock, classify_dumped_master_rule, &q,
			out);
}

static int inspect_slave_oif_rule_slot(int cmd_sock, const char *ifname,
		uint32_t table, bool allow_detached, struct fib_rule_slot *out)
{
	struct slave_rule_query q = {
		.ifname = ifname,
		.table = table,
		.allow_detached = allow_detached,
	};

	if (!out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (cmd_sock < 0 || !ifname || !ifname[0])
		return -EINVAL;
	return inspect_fib_rule_slot(cmd_sock, classify_dumped_slave_oif_rule,
			&q, out);
}

static int delete_clean_slave_oif_rule_counted(int cmd_sock, const char *ifname,
		uint32_t table, size_t *deleted_out)
{
	if (cmd_sock < 0 || !ifname || !ifname[0])
		return -EINVAL;

	for (int pass = 0; pass < 16; ++pass) {
		struct fib_rule_slot slot;
		int rc = inspect_slave_oif_rule_slot(cmd_sock, ifname, table, true,
				&slot);

		if (rc < 0)
			return rc;
		if (slot.exact_count == 0)
			return 0;
		if (slot.preceding_collisions > 0)
			return -EBUSY;

		rc = send_slave_oif_rule(cmd_sock, ifname, table, false);
		if (rc == 0 && deleted_out)
			(*deleted_out)++;
		if (rc < 0 && rc != -ENOENT && rc != -ESRCH && rc != -ENODEV)
			return rc;
		if (slot.exact_count <= 1)
			return 0;
	}

	return -EBUSY;
}

static int delete_clean_slave_oif_rule(int cmd_sock, const char *ifname,
		uint32_t table)
{
	return delete_clean_slave_oif_rule_counted(cmd_sock, ifname, table, NULL);
}

static int install_slave_oif_rule(int cmd_sock, const char *ifname,
		uint32_t table, bool *owned)
{
	struct fib_rule_slot slot;
	int rc;

	if (!owned)
		return -EINVAL;
	rc = inspect_slave_oif_rule_slot(cmd_sock, ifname, table, false,
			&slot);
	if (rc < 0)
		return rc;
	if (slot.exact_count == 0)
		*owned = false;
	if (slot.preceding_collisions > 0)
		return -EEXIST;
	if (slot.exact_count == 0) {
		rc = send_slave_oif_rule(cmd_sock, ifname, table, true);
		if (rc == -EEXIST &&
				inspect_slave_oif_rule_slot(cmd_sock, ifname, table, false,
						&slot) == 0 &&
				slot.exact_count > 0 &&
				slot.preceding_collisions == 0)
			rc = 0;
		if (rc < 0)
			return rc;
	}
	*owned = true;
	return 0;
}

static int delete_clean_master_single_prefix_rule_counted(int cmd_sock,
		const char *ifname, const struct in6_addr *prefix, uint8_t prefixlen,
		uint32_t prio, uint32_t table, int32_t suppress_plen,
		size_t *deleted_out)
{
	if (cmd_sock < 0 || !ifname || !ifname[0] || !prefix ||
			prefixlen == 0 || prefixlen >= 128)
		return -EINVAL;

	for (int pass = 0; pass < 16; ++pass) {
		struct fib_rule_slot slot;
		int rc = inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
				prefixlen, prio, table, suppress_plen, true, &slot);

		if (rc < 0)
			return rc;
		if (slot.exact_count == 0)
			return 0;
		if (slot.preceding_collisions > 0)
			return -EBUSY;

		rc = send_master_single_prefix_rule(cmd_sock, ifname, prefix,
				prefixlen, prio, table, suppress_plen, false);
		if (rc == 0 && deleted_out)
			(*deleted_out)++;
		if (rc < 0 && rc != -ENOENT && rc != -ESRCH && rc != -ENODEV)
			return rc;
		if (slot.exact_count <= 1)
			return 0;
	}

	return -EBUSY;
}

static int delete_clean_master_single_prefix_rule(int cmd_sock,
		const char *ifname, const struct in6_addr *prefix, uint8_t prefixlen,
		uint32_t prio, uint32_t table, int32_t suppress_plen)
{
	return delete_clean_master_single_prefix_rule_counted(cmd_sock, ifname,
			prefix, prefixlen, prio, table, suppress_plen, NULL);
}

static bool lookup_rule_confirmed_absent(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t lookup_prio)
{
	struct fib_rule_slot l_slot;

	return inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
			prefixlen, lookup_prio, NDP_SLAVE_ROUTE_TABLE, -1, true,
			&l_slot) == 0 && l_slot.exact_count == 0;
}

/*
 * Make sure an exact unconditional `from all ... lookup main
 * suppress_prefixlength <plen>` rule exists at suppress_prio. Its position
 * relative to other same-priority rules is irrelevant for protection: every
 * rule at this priority only consults the main table. NLM_F_EXCL is not used
 * because a narrower same-priority rule (e.g. `from X/64`) makes the kernel's
 * rule_exists() report EEXIST although it only protects X/64.
 */
static int ensure_master_suppress_rule(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen,
		uint32_t suppress_prio, bool *created)
{
	struct fib_rule_slot s_slot;
	int rc;

	if (created)
		*created = false;
	rc = inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
			prefixlen, suppress_prio, RT_TABLE_MAIN, (int32_t)prefixlen,
			false, &s_slot);
	if (rc < 0)
		return rc;
	if (s_slot.exact_count > 0)
		return 0;
	rc = send_master_single_prefix_rule_ex(cmd_sock, ifname, prefix,
			prefixlen, suppress_prio, RT_TABLE_MAIN, (int32_t)prefixlen,
			true, false);
	if (rc == 0 && created)
		*created = true;
	if (rc == -EEXIST)
		rc = 0;
	return rc;
}

static int install_master_prefix_rules(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen,
		bool *suppress_owned, bool *lookup_owned,
		bool *suppress_blocked, bool *lookup_blocked)
{
	uint32_t suppress_prio = NDP_MASTER_RULE_PREF_BASE +
			(uint32_t)(127U - prefixlen) * 2U;
	uint32_t lookup_prio = suppress_prio + 1U;
	struct fib_rule_slot s_slot, l_slot;
	int rc1, rc2;

	if (!suppress_owned || !lookup_owned ||
			!suppress_blocked || !lookup_blocked)
		return -EINVAL;

	*suppress_blocked = false;
	*lookup_blocked = false;

	rc1 = inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
			prefixlen, suppress_prio, RT_TABLE_MAIN, (int32_t)prefixlen,
			false, &s_slot);
	if (rc1 < 0)
		return rc1;
	rc2 = inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
			prefixlen, lookup_prio, NDP_SLAVE_ROUTE_TABLE, -1, false,
			&l_slot);
	if (rc2 < 0)
		return rc2;

	if (s_slot.exact_count == 0)
		*suppress_owned = false;
	if (l_slot.exact_count == 0)
		*lookup_owned = false;

	if (s_slot.preceding_collisions > 0 ||
			l_slot.preceding_collisions > 0) {
		*suppress_blocked = (s_slot.preceding_collisions > 0);
		*lookup_blocked = (l_slot.preceding_collisions > 0);
		/*
		 * A preceding same-priority conflict only means relaydx cannot
		 * own (and later cleanly delete) the conflicted half. It says
		 * nothing about whether an unconditional lookup 16900 rule
		 * exists: one may sit behind the conflicting rule. Never let
		 * such a rule stand without main-table suppress protection, and
		 * record `suppress_owned` separately whenever relaydx creates
		 * that standalone protection rule.
		 */
		if (*lookup_owned && s_slot.preceding_collisions > 0 &&
				delete_clean_master_single_prefix_rule(cmd_sock, ifname,
						prefix, prefixlen, lookup_prio,
						NDP_SLAVE_ROUTE_TABLE, -1) == 0) {
			*lookup_owned = false;
		}
		if (!lookup_rule_confirmed_absent(cmd_sock, ifname, prefix,
				prefixlen, lookup_prio)) {
			bool created_suppress = false;

			rc1 = ensure_master_suppress_rule(cmd_sock, ifname, prefix,
					prefixlen, suppress_prio, &created_suppress);
			if (rc1 == 0 && created_suppress)
				*suppress_owned = true;
			if (rc1 < 0) {
				char pbuf[INET6_ADDRSTRLEN];

				inet_ntop(AF_INET6, prefix, pbuf, sizeof(pbuf));
				rdx_warn("Failed to protect main-table routes "
						"for %s/%u on %s: %s", pbuf, prefixlen, ifname,
						strerror(-rc1));
			}
		} else if (*suppress_owned && s_slot.preceding_collisions == 0 &&
				delete_clean_master_single_prefix_rule(cmd_sock, ifname,
						prefix, prefixlen, suppress_prio, RT_TABLE_MAIN,
						(int32_t)prefixlen) == 0) {
			*suppress_owned = false;
		}
		return -EEXIST;
	}

	if (s_slot.exact_count == 0) {
		rc1 = send_master_single_prefix_rule(cmd_sock, ifname, prefix,
				prefixlen, suppress_prio, RT_TABLE_MAIN,
				(int32_t)prefixlen, true);
		if (rc1 == 0) {
			*suppress_owned = true;
		} else if (rc1 == -EEXIST &&
				inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
						prefixlen, suppress_prio, RT_TABLE_MAIN,
						(int32_t)prefixlen, false, &s_slot) == 0 &&
				s_slot.exact_count > 0 &&
				s_slot.preceding_collisions == 0) {
			rc1 = 0;
		}
		if (rc1 < 0) {
			if (rc1 == -EEXIST)
				*suppress_blocked = true;
			if (*lookup_owned &&
					delete_clean_master_single_prefix_rule(cmd_sock, ifname,
							prefix, prefixlen, lookup_prio,
							NDP_SLAVE_ROUTE_TABLE, -1) == 0)
				*lookup_owned = false;
			return rc1;
		}
	}

	if (l_slot.exact_count == 0) {
		rc2 = send_master_single_prefix_rule(cmd_sock, ifname, prefix,
				prefixlen, lookup_prio, NDP_SLAVE_ROUTE_TABLE, -1, true);
		if (rc2 == 0) {
			*lookup_owned = true;
		} else if (rc2 == -EEXIST &&
				inspect_master_prefix_rule_slot(cmd_sock, ifname, prefix,
						prefixlen, lookup_prio, NDP_SLAVE_ROUTE_TABLE,
						-1, false, &l_slot) == 0 &&
				l_slot.exact_count > 0 &&
				l_slot.preceding_collisions == 0) {
			rc2 = 0;
			*lookup_owned = true;
		}
		if (rc2 < 0) {
			if (rc2 == -EEXIST)
				*lookup_blocked = true;
			*lookup_owned = false;
			if (*suppress_owned &&
					lookup_rule_confirmed_absent(cmd_sock, ifname, prefix,
							prefixlen, lookup_prio) &&
					delete_clean_master_single_prefix_rule(cmd_sock, ifname,
							prefix, prefixlen, suppress_prio, RT_TABLE_MAIN,
							(int32_t)prefixlen) == 0) {
				*suppress_owned = false;
			}
			return rc2;
		}
	} else {
		*lookup_owned = true;
	}
	return 0;
}

static int withdraw_master_prefix_rules(int cmd_sock, const char *ifname,
		const struct in6_addr *prefix, uint8_t prefixlen,
		bool *suppress_owned, bool *lookup_owned)
{
	uint32_t suppress_prio = NDP_MASTER_RULE_PREF_BASE +
			(uint32_t)(127U - prefixlen) * 2U;
	uint32_t lookup_prio = suppress_prio + 1U;
	int rc1 = 0, rc2 = 0;

	if (!suppress_owned || !lookup_owned)
		return -EINVAL;

	if (*lookup_owned) {
		rc2 = delete_clean_master_single_prefix_rule(cmd_sock, ifname,
				prefix, prefixlen, lookup_prio, NDP_SLAVE_ROUTE_TABLE, -1);
		if (rc2 == 0)
			*lookup_owned = false;
	}
	if (*suppress_owned) {
		if (rc2 == 0 && lookup_rule_confirmed_absent(cmd_sock, ifname,
				prefix, prefixlen, lookup_prio)) {
			rc1 = delete_clean_master_single_prefix_rule(cmd_sock, ifname,
					prefix, prefixlen, suppress_prio, RT_TABLE_MAIN,
					(int32_t)prefixlen);
			if (rc1 == 0)
				*suppress_owned = false;
		} else if (rc2 == 0) {
			rc2 = -EBUSY;
		}
	}
	return rc2 < 0 ? rc2 : rc1;
}

static int send_slave_prefix_route(int sock, int ifindex, uint32_t table,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t metric,
		uint32_t valid_lft, bool add)
{
	union nl_rule_buf u;
	struct rtmsg rtm = {
		.rtm_family = AF_INET6,
		.rtm_dst_len = prefixlen,
		.rtm_table = RT_TABLE_UNSPEC,
		.rtm_protocol = RTPROT_RELAYDX,
		.rtm_scope = add ? RT_SCOPE_LINK : RT_SCOPE_NOWHERE,
		.rtm_type = add ? RTN_UNICAST : 0,
	};
	size_t len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(rtm));
	uint32_t oif = (uint32_t)ifindex;
	uint32_t prio = metric ? metric : NDP_SLAVE_PREFIX_METRIC;

	if (ifindex <= 0 || !prefix || prefixlen == 0 || prefixlen > 128)
		return -EINVAL;

	memset(&u, 0, sizeof(u));
	u.nh.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
	u.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
			(add ? (NLM_F_CREATE | NLM_F_APPEND) : 0);
	memcpy(u.raw + NLMSG_HDRLEN, &rtm, sizeof(rtm));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_OIF, &oif, sizeof(oif));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_TABLE, &table, sizeof(table));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_PRIORITY, &prio, sizeof(prio));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_DST, prefix, sizeof(*prefix));
	if (add && valid_lft != 0xffffffffU) {
		uint32_t expires = valid_lft ? valid_lft : 1U;

		append_rta(u.raw, sizeof(u.raw), &len, RTA_EXPIRES, &expires,
				sizeof(expires));
	}

	if (rtnl_cmd_socket >= 0) {
		int rc = rtnl_rule_talk_ack(rtnl_cmd_socket, &u, len);

		if (add && rc == -EEXIST)
			return 0;
		return rc;
	}

	if (sock < 0)
		return -EBADF;
	u.nh.nlmsg_seq = next_rtnl_seq();
	u.nh.nlmsg_len = (uint32_t)len;
	return (send(sock, u.raw, len, MSG_DONTWAIT) == (ssize_t)len) ?
			0 : -errno;
}

static bool route_msg_has_onlink_oif(const struct rtmsg *rtm, ssize_t alen,
		int target_ifindex, uint32_t *table_out, struct in6_addr *dst_out,
		bool *has_dst_out)
{
	uint32_t table = rtm->rtm_table;
	uint32_t oif = 0;
	bool has_dst = false;
	bool has_gw = false;
	bool mp_match = false;

	if (dst_out)
		memset(dst_out, 0, sizeof(*dst_out));
	for (struct rtattr *rta =
			(struct rtattr *)(((const uint8_t *)rtm) + sizeof(*rtm));
			RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
		if (rta->rta_type == RTA_TABLE &&
				RTA_PAYLOAD(rta) >= sizeof(table)) {
			memcpy(&table, RTA_DATA(rta), sizeof(table));
		} else if (rta->rta_type == RTA_OIF &&
				RTA_PAYLOAD(rta) >= sizeof(oif)) {
			memcpy(&oif, RTA_DATA(rta), sizeof(oif));
		} else if (rta->rta_type == RTA_DST &&
				RTA_PAYLOAD(rta) >= sizeof(struct in6_addr)) {
			if (dst_out)
				memcpy(dst_out, RTA_DATA(rta), sizeof(*dst_out));
			has_dst = true;
		} else if (rta->rta_type == RTA_GATEWAY &&
				RTA_PAYLOAD(rta) >= sizeof(struct in6_addr)) {
			has_gw = true;
		} else if (rta->rta_type == RTA_MULTIPATH && target_ifindex > 0) {
			const struct rtnexthop *nhp = RTA_DATA(rta);
			int nhlen = (int)RTA_PAYLOAD(rta);

			while (nhlen >= (int)sizeof(*nhp) && RTNH_OK(nhp, nhlen)) {
				int step = (int)RTNH_ALIGN(nhp->rtnh_len);
				bool nh_gw = false;

				if (nhp->rtnh_len > RTNH_LENGTH(0)) {
					ssize_t slen = (ssize_t)nhp->rtnh_len -
							(ssize_t)RTNH_LENGTH(0);
					for (struct rtattr *sub = RTNH_DATA(nhp);
							slen > 0 && RTA_OK(sub, slen);
							sub = RTA_NEXT(sub, slen)) {
						if (sub->rta_type == RTA_GATEWAY)
							nh_gw = true;
					}
				}
				if (nhp->rtnh_ifindex == target_ifindex && !nh_gw)
					mp_match = true;
				if (step <= 0 || step > nhlen)
					break;
				nhlen -= step;
				nhp = RTNH_NEXT(nhp);
			}
		}
	}
	if (table_out)
		*table_out = table;
	if (has_dst_out)
		*has_dst_out = has_dst;
	return (target_ifindex > 0 &&
			((oif == (uint32_t)target_ifindex && !has_gw) || mp_match));
}

static int slave_prefix_route_installed_once(int cmd_sock, uint32_t table,
		int ifindex, const struct in6_addr *prefix, uint8_t route_plen)
{
	static uint8_t rdump_buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	uint32_t seq;
	int dump_err = 0;
	bool interrupted = false;
	bool found = false;
	struct {
		struct nlmsghdr nh;
		struct rtmsg rtm;
	} req;

	if (cmd_sock < 0 || ifindex <= 0 || !prefix ||
			route_plen == 0 || route_plen >= 128)
		return -EINVAL;

	seq = next_rtnl_seq();
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_len = sizeof(req);
	req.nh.nlmsg_type = RTM_GETROUTE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nh.nlmsg_seq = seq;
	req.rtm.rtm_family = AF_INET6;

	for (;;) {
		ssize_t s = send(cmd_sock, &req, sizeof(req), 0);
		if (s == (ssize_t)sizeof(req))
			break;
		if (s < 0 && errno == EINTR)
			continue;
		return s < 0 ? -errno : -EIO;
	}

	for (;;) {
		ssize_t len = recv(cmd_sock, rdump_buf, sizeof(rdump_buf), 0);
		bool done = false;

		if (len < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (len == 0)
			return -EIO;

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)rdump_buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_flags & NLM_F_DUMP_INTR)
				interrupted = true;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				continue;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0 && dump_err == 0)
						dump_err = err->error;
				} else if (dump_err == 0) {
					dump_err = -EPROTO;
				}
				continue;
			}
			if (found || nh->nlmsg_type != RTM_NEWROUTE ||
					NLMSG_PAYLOAD(nh, 0) < sizeof(struct rtmsg))
				continue;

			const struct rtmsg *rtm = NLMSG_DATA(nh);
			uint32_t r_table = 0;
			struct in6_addr dst, masked;
			bool has_dst = false;

			if (rtm->rtm_family != AF_INET6 ||
					rtm->rtm_type != RTN_UNICAST ||
					rtm->rtm_dst_len != route_plen)
				continue;
			if (!route_msg_has_onlink_oif(rtm, NLMSG_PAYLOAD(nh, sizeof(*rtm)),
					ifindex, &r_table, &dst, &has_dst))
				continue;
			if (r_table != table || !has_dst)
				continue;
			mask_ipv6_prefix(&masked, &dst, route_plen);
			if (IN6_ARE_ADDR_EQUAL(&masked, prefix))
				found = true;
		}
		if (done)
			break;
	}

	if (dump_err < 0)
		return dump_err;
	if (interrupted)
		return -EAGAIN;
	return found ? 1 : 0;
}

static int slave_prefix_route_installed(int cmd_sock, uint32_t table,
		int ifindex, const struct in6_addr *prefix, uint8_t route_plen)
{
	int rc = -EAGAIN;

	for (int attempt = 0; attempt < 4 && rc == -EAGAIN; ++attempt)
		rc = slave_prefix_route_installed_once(cmd_sock, table, ifindex,
				prefix, route_plen);
	return rc;
}

static bool slave_probe_resolves_onlink(int cmd_sock, int ifindex,
		const struct in6_addr *target)
{
	static uint8_t rbuf[4096] __attribute__((aligned(NLMSG_ALIGNTO)));
	union nl_rule_buf u;
	struct rtmsg rtm_req = {
		.rtm_family = AF_INET6,
		.rtm_dst_len = 128,
	};
	size_t len = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(rtm_req));
	uint32_t oif = (uint32_t)ifindex;
	uint32_t mark = NDP_SOCKET_MARK;
	uint8_t ip_proto = IPPROTO_ICMPV6;
	uint32_t seq;

	if (cmd_sock < 0 || ifindex <= 0 || !target)
		return false;

	seq = next_rtnl_seq();
	memset(&u, 0, sizeof(u));
	u.nh.nlmsg_type = RTM_GETROUTE;
	u.nh.nlmsg_flags = NLM_F_REQUEST;
	u.nh.nlmsg_seq = seq;
	memcpy(u.raw + NLMSG_HDRLEN, &rtm_req, sizeof(rtm_req));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_DST, target, sizeof(*target));
	append_rta(u.raw, sizeof(u.raw), &len, RTA_OIF, &oif, sizeof(oif));
	append_rta(u.raw, sizeof(u.raw), &len, RELAYDX_RTA_MARK, &mark,
			sizeof(mark));
	append_rta(u.raw, sizeof(u.raw), &len, RELAYDX_RTA_IP_PROTO, &ip_proto,
			sizeof(ip_proto));
	u.nh.nlmsg_len = (uint32_t)len;

	for (;;) {
		ssize_t s = send(cmd_sock, u.raw, len, 0);
		if (s == (ssize_t)len)
			break;
		if (s < 0 && errno == EINTR)
			continue;
		return false;
	}

	for (;;) {
		ssize_t rlen = recv(cmd_sock, rbuf, sizeof(rbuf), 0);
		if (rlen < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}
		if (rlen == 0)
			return false;

		size_t rem = (size_t)rlen;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)rbuf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_type == NLMSG_ERROR)
				return false;
			if (nh->nlmsg_type != RTM_NEWROUTE ||
					NLMSG_PAYLOAD(nh, 0) < sizeof(struct rtmsg))
				return false;

			const struct rtmsg *rtm = NLMSG_DATA(nh);
			if (rtm->rtm_family != AF_INET6 ||
					rtm->rtm_type != RTN_UNICAST)
				return false;
			return route_msg_has_onlink_oif(rtm,
					NLMSG_PAYLOAD(nh, sizeof(*rtm)), ifindex,
					NULL, NULL, NULL);
		}
	}
}

static bool is_mirrored_slave_addr(int ifindex, const struct in6_addr *addr)
{
	struct mirrored_slave_addr *entry;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->ifindex == ifindex && entry->addr_installed &&
				IN6_ARE_ADDR_EQUAL(&entry->addr, addr))
			return true;
	}
	return false;
}

static uint32_t remaining_valid_sec(const struct timespec *valid_until,
		const struct timespec *now)
{
	time_t sec = valid_until->tv_sec - now->tv_sec;
	long nsec = valid_until->tv_nsec - now->tv_nsec;

	if (nsec < 0) {
		--sec;
		nsec += 1000000000L;
	}
	if (sec < 0 || (sec == 0 && nsec <= 0))
		return 0;
	if (nsec > 0)
		++sec;
	if ((uint64_t)sec >= 0xffffffffULL)
		return 0xfffffffeU;
	return (uint32_t)sec;
}

static bool master_wants_prefix_rule(const struct in6_addr *prefix,
		uint8_t route_plen)
{
	struct mirrored_slave_addr *entry;
	struct timespec now;

	if (!master_rules_ready || rtnl_cmd_socket < 0 || !config ||
			!config->enable_route_learning || config->master.ifindex <= 0 ||
			!config->master.ifname[0] || !prefix ||
			route_plen == 0 || route_plen >= 128)
		return false;

	clock_gettime(CLOCK_MONOTONIC, &now);
	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->route_prefixlen != route_plen ||
				(entry->master_flags & IFA_F_DADFAILED) ||
				!is_non_external_slave_ifindex(entry->ifindex) ||
				!IN6_ARE_ADDR_EQUAL(&entry->route_prefix, prefix))
			continue;
		if (entry->permanent ||
				remaining_valid_sec(&entry->valid_until, &now) > 0)
			return true;
	}
	return false;
}

static void master_prefix_rule_heal_cb(struct uloop_timeout *t);

static void free_master_prefix_rule(struct master_prefix_rule *mr)
{
	if (!mr)
		return;
	uloop_timeout_cancel(&mr->heal_timer);
	mr->heal_pending = false;
	list_del(&mr->head);
	free(mr);
}

static void schedule_master_prefix_rule_heal(struct master_prefix_rule *mr)
{
	time_t now_sec;
	time_t calm_reset_sec;
	int delay_ms;

	if (!mr)
		return;
	now_sec = ndp_monotonic_time();
	calm_reset_sec = (time_t)mr->last_backoff_sec +
			NDP_SELF_HEAL_WINDOW_SEC * 2;
	if (mr->last_backoff_trip == 0 ||
			ndp_elapsed(now_sec, mr->last_backoff_trip, calm_reset_sec))
		mr->heal_backoff_shift = 0;

	delay_ms = NDP_SELF_HEAL_BASE_BACKOFF_MS << mr->heal_backoff_shift;
	mr->last_backoff_sec = (uint16_t)(delay_ms / 1000);
	if (mr->heal_backoff_shift < NDP_SELF_HEAL_MAX_BACKOFF_SHIFT)
		++mr->heal_backoff_shift;
	mr->last_backoff_trip = now_sec;
	mr->heal_pending = true;
	mr->heal_timer.cb = master_prefix_rule_heal_cb;
	uloop_timeout_set(&mr->heal_timer, delay_ms);
}

static void enforce_master_prefix_suppress_postcheck(const char *mname,
		const struct in6_addr *pfx, uint8_t route_plen)
{
	uint32_t suppress_prio = NDP_MASTER_RULE_PREF_BASE +
			(uint32_t)(127U - route_plen) * 2U;
	uint32_t lookup_prio = suppress_prio + 1U;
	struct master_prefix_rule *mr = NULL, *iter;
	struct fib_rule_slot s_slot;
	int rc;

	/*
	 * Fail-safe post-check: if main-table suppress protection still could not
	 * be restored, withdraw our own lookup 16900 rule so more-specific
	 * RT_TABLE_MAIN routes are never bypassed.
	 */
	rc = inspect_master_prefix_rule_slot(rtnl_cmd_socket, mname, pfx,
			route_plen, suppress_prio, RT_TABLE_MAIN, (int32_t)route_plen,
			false, &s_slot);
	if (rc < 0 || s_slot.exact_count == 0) {
		list_for_each_entry(iter, &master_prefix_rules, head) {
			if (iter->prefixlen == route_plen &&
					IN6_ARE_ADDR_EQUAL(&iter->prefix, pfx)) {
				mr = iter;
				break;
			}
		}
		if (mr) {
			if (rc == 0 && s_slot.preceding_collisions > 0)
				mr->suppress_blocked = true;
			if (mr->lookup_owned &&
					delete_clean_master_single_prefix_rule(rtnl_cmd_socket,
							mname, pfx, route_plen, lookup_prio,
							NDP_SLAVE_ROUTE_TABLE, -1) == 0) {
				mr->lookup_owned = false;
			}
			if (rc < 0 && !mr->heal_pending &&
					master_wants_prefix_rule(pfx, route_plen))
				schedule_master_prefix_rule_heal(mr);
			if (!mr->suppress_owned && !mr->lookup_owned &&
					!mr->heal_pending && !mr->suppress_blocked &&
					!mr->lookup_blocked)
				free_master_prefix_rule(mr);
		}
	}
}

static void refresh_master_prefix_rule(const struct in6_addr *prefix,
		uint8_t route_plen)
{
	struct master_prefix_rule *mr = NULL, *iter;
	bool want_rule;

	if (route_plen == 0 || route_plen >= 128)
		return;

	list_for_each_entry(iter, &master_prefix_rules, head) {
		if (iter->prefixlen == route_plen &&
				IN6_ARE_ADDR_EQUAL(&iter->prefix, prefix)) {
			mr = iter;
			break;
		}
	}

	want_rule = master_wants_prefix_rule(prefix, route_plen);

	if (want_rule) {
		char mname[IFNAMSIZ] = {0};
		size_t mlen = strnlen(config->master.ifname, IFNAMSIZ - 1);
		bool s_owned = mr ? mr->suppress_owned : false;
		bool l_owned = mr ? mr->lookup_owned : false;
		bool s_blocked = false;
		bool l_blocked = false;
		int rc;

		if (mr && mr->heal_pending)
			return;

		memcpy(mname, config->master.ifname, mlen);
		rc = install_master_prefix_rules(rtnl_cmd_socket, mname, prefix,
				route_plen, &s_owned, &l_owned, &s_blocked, &l_blocked);
		if (s_owned || l_owned || s_blocked || l_blocked || rc < 0) {
			if (!mr) {
				mr = calloc(1, sizeof(*mr));
				if (!mr) {
					withdraw_master_prefix_rules(rtnl_cmd_socket, mname,
							prefix, route_plen, &s_owned, &l_owned);
					return;
				}
				mr->prefix = *prefix;
				mr->prefixlen = route_plen;
				memcpy(mr->ifname, mname, mlen);
				list_add_tail(&mr->head, &master_prefix_rules);
			}
			mr->suppress_owned = s_owned;
			mr->lookup_owned = l_owned;
			mr->suppress_blocked = s_blocked;
			mr->lookup_blocked = l_blocked;
			if (rc < 0 && rc != -EEXIST)
				schedule_master_prefix_rule_heal(mr);
		} else if (mr && !mr->heal_pending) {
			free_master_prefix_rule(mr);
		}
		if (rc < 0) {
			rdx_warn_rl("ndp-master-rule",
					"Failed to install upstream IPv6 NDP FIB rule pair on %s: %s",
					mname, strerror(-rc));
		}
	} else if (mr) {
		uloop_timeout_cancel(&mr->heal_timer);
		mr->heal_pending = false;
		mr->suppress_blocked = false;
		mr->lookup_blocked = false;
		mr->heal_backoff_shift = 0;
		mr->last_backoff_sec = 0;
		mr->last_backoff_trip = 0;
		withdraw_master_prefix_rules(rtnl_cmd_socket, mr->ifname, &mr->prefix,
				mr->prefixlen, &mr->suppress_owned, &mr->lookup_owned);
		if (!mr->suppress_owned && !mr->lookup_owned)
			free_master_prefix_rule(mr);
	}
}

static void master_prefix_rule_heal_cb(struct uloop_timeout *t)
{
	struct master_prefix_rule *mr =
			container_of(t, struct master_prefix_rule, heal_timer);
	struct in6_addr pfx = mr->prefix;
	uint8_t route_plen = mr->prefixlen;
	char mname[IFNAMSIZ] = {0};
	size_t mlen;

	mr->heal_pending = false;
	if (!master_rules_ready || rtnl_cmd_socket < 0 || !config ||
			!config->enable_route_learning || config->master.ifindex <= 0 ||
			!config->master.ifname[0]) {
		free_master_prefix_rule(mr);
		return;
	}

	mr->heal_window = ndp_monotonic_time();
	mr->heal_count = 0;

	mlen = strnlen(config->master.ifname, IFNAMSIZ - 1);
	memcpy(mname, config->master.ifname, mlen);

	refresh_master_prefix_rule(&pfx, route_plen);
	if (master_wants_prefix_rule(&pfx, route_plen))
		enforce_master_prefix_suppress_postcheck(mname, &pfx, route_plen);
}

static bool master_prefix_rule_allow_heal(struct master_prefix_rule *mr)
{
	time_t now_sec;

	if (!mr)
		return true;
	now_sec = ndp_monotonic_time();
	if (!ndp_elapsed(now_sec, mr->heal_window, NDP_SELF_HEAL_WINDOW_SEC)) {
		if (mr->heal_count >= NDP_SELF_HEAL_MAX_BURST)
			return false;
		++mr->heal_count;
	} else {
		mr->heal_window = now_sec;
		mr->heal_count = 1;
	}
	return true;
}

static void heal_master_prefix_on_rule_del(const struct in6_addr *raw_dst,
		uint8_t route_plen, uint32_t deleted_prio)
{
	struct master_prefix_rule *mr = NULL, *iter;
	struct fib_rule_slot s_slot;
	struct in6_addr pfx;
	uint32_t suppress_prio;
	uint32_t lookup_prio;
	char mname[IFNAMSIZ] = {0};
	size_t mlen;
	bool want_rule;
	int rc;

	if (!master_rules_ready || rtnl_cmd_socket < 0 || !config ||
			!config->enable_route_learning || config->master.ifindex <= 0 ||
			!config->master.ifname[0] || !raw_dst ||
			route_plen == 0 || route_plen >= 128)
		return;

	suppress_prio = NDP_MASTER_RULE_PREF_BASE +
			(uint32_t)(127U - route_plen) * 2U;
	lookup_prio = suppress_prio + 1U;
	if (deleted_prio != suppress_prio && deleted_prio != lookup_prio)
		return;

	mask_ipv6_prefix(&pfx, raw_dst, route_plen);
	list_for_each_entry(iter, &master_prefix_rules, head) {
		if (iter->prefixlen == route_plen &&
				IN6_ARE_ADDR_EQUAL(&iter->prefix, &pfx)) {
			mr = iter;
			break;
		}
	}
	want_rule = master_wants_prefix_rule(&pfx, route_plen);
	if (!mr && !want_rule)
		return;

	mlen = strnlen(config->master.ifname, IFNAMSIZ - 1);
	memcpy(mname, config->master.ifname, mlen);

	if (mr && mr->heal_pending) {
		if (!want_rule) {
			refresh_master_prefix_rule(&pfx, route_plen);
			return;
		}
		if (deleted_prio == lookup_prio) {
			struct fib_rule_slot l_slot;

			if (mr->lookup_owned &&
					inspect_master_prefix_rule_slot(rtnl_cmd_socket, mname,
							&pfx, route_plen, lookup_prio,
							NDP_SLAVE_ROUTE_TABLE, -1, false, &l_slot) == 0 &&
					l_slot.exact_count == 0)
				mr->lookup_owned = false;
			return;
		}
		if (mr->suppress_owned &&
				inspect_master_prefix_rule_slot(rtnl_cmd_socket, mname, &pfx,
						route_plen, suppress_prio, RT_TABLE_MAIN,
						(int32_t)route_plen, false, &s_slot) == 0 &&
				s_slot.exact_count == 0)
			mr->suppress_owned = false;
		if (mr->lookup_owned &&
				delete_clean_master_single_prefix_rule(rtnl_cmd_socket, mname,
						&pfx, route_plen, lookup_prio,
						NDP_SLAVE_ROUTE_TABLE, -1) == 0)
			mr->lookup_owned = false;
		return;
	}

	if (deleted_prio == lookup_prio) {
		struct fib_rule_slot l_slot;

		if (!mr)
			return;
		if (!want_rule) {
			refresh_master_prefix_rule(&pfx, route_plen);
			return;
		}
		/*
		 * Distinguish external deletion from relaydx's own active rollback:
		 * every active rollback clears `mr->lookup_owned` (and leaves
		 * `mr->lookup_blocked` false when withdrawing 32637 due to a 32636
		 * conflict) synchronously before the resulting RTM_DELRULE is
		 * drained. When `mr->lookup_blocked` is true, an external conflict at
		 * lookup_prio was blocking installation and a rule at lookup_prio was
		 * just removed, so re-evaluate and complete installation if clear.
		 */
		if (!mr->lookup_owned) {
			if (!mr->lookup_blocked)
				return;
			refresh_master_prefix_rule(&pfx, route_plen);
			enforce_master_prefix_suppress_postcheck(mname, &pfx, route_plen);
			return;
		}

		rc = inspect_master_prefix_rule_slot(rtnl_cmd_socket, mname, &pfx,
				route_plen, lookup_prio, NDP_SLAVE_ROUTE_TABLE, -1, false,
				&l_slot);
		if (rc == 0 && l_slot.exact_count > 0 &&
				l_slot.preceding_collisions == 0)
			return;
		if (rc == 0 && l_slot.exact_count == 0)
			mr->lookup_owned = false;

		if (!master_prefix_rule_allow_heal(mr)) {
			withdraw_master_prefix_rules(rtnl_cmd_socket, mname, &pfx,
					route_plen, &mr->suppress_owned, &mr->lookup_owned);
			schedule_master_prefix_rule_heal(mr);
			rdx_warn_rl("ndp-master-rule-loop",
					"Repeated deletion of IPv6 NDP ingress rule on %s; "
					"pausing self-healing before backoff retry",
					mname);
			return;
		}
	} else {
		bool had_owned = mr && (mr->suppress_owned || mr->lookup_owned);

		rc = inspect_master_prefix_rule_slot(rtnl_cmd_socket, mname, &pfx,
				route_plen, suppress_prio, RT_TABLE_MAIN, (int32_t)route_plen,
				false, &s_slot);
		if (rc == 0 && s_slot.exact_count > 0) {
			if (want_rule && mr && mr->suppress_blocked &&
					s_slot.preceding_collisions == 0) {
				refresh_master_prefix_rule(&pfx, route_plen);
				enforce_master_prefix_suppress_postcheck(mname, &pfx,
						route_plen);
			}
			return;
		}
		if (rc == 0 && s_slot.exact_count == 0 && mr)
			mr->suppress_owned = false;

		if (want_rule && mr && !had_owned && mr->suppress_blocked) {
			refresh_master_prefix_rule(&pfx, route_plen);
			enforce_master_prefix_suppress_postcheck(mname, &pfx, route_plen);
			return;
		}

		if ((!mr || !mr->lookup_owned || !want_rule) &&
				lookup_rule_confirmed_absent(rtnl_cmd_socket, mname, &pfx,
						route_plen, lookup_prio)) {
			if (mr) {
				mr->lookup_owned = false;
				if (!mr->suppress_owned && !mr->heal_pending &&
						(!want_rule ||
						 (!mr->suppress_blocked && !mr->lookup_blocked)))
					free_master_prefix_rule(mr);
			}
			return;
		}

		if (!want_rule) {
			if (mr)
				refresh_master_prefix_rule(&pfx, route_plen);
			return;
		}

		if (!master_prefix_rule_allow_heal(mr)) {
			if (mr) {
				if (mr->lookup_owned &&
						delete_clean_master_single_prefix_rule(rtnl_cmd_socket,
								mname, &pfx, route_plen, lookup_prio,
								NDP_SLAVE_ROUTE_TABLE, -1) == 0)
					mr->lookup_owned = false;
				schedule_master_prefix_rule_heal(mr);
			}
			rdx_warn_rl("ndp-master-rule-loop",
					"Repeated deletion of IPv6 main-table protection rule "
					"on %s; withdrew NDP ingress rule and scheduled backoff retry",
					mname);
			return;
		}
	}

	refresh_master_prefix_rule(&pfx, route_plen);
	enforce_master_prefix_suppress_postcheck(mname, &pfx, route_plen);
}

static void sync_all_master_prefix_rules(void)
{
	struct mirrored_slave_addr *entry;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->route_prefixlen == 0 ||
				entry->route_prefixlen >= 128)
			continue;
		refresh_master_prefix_rule(&entry->route_prefix,
				entry->route_prefixlen);
	}
}

static void probe_pending_slave_ll_iids_for_ifindex(int ifindex);
static void probe_all_slave_ll_iids(void);

static struct slave_oif_rule *find_slave_oif_rule(int ifindex)
{
	struct slave_oif_rule *sr;

	if (ifindex <= 0)
		return NULL;
	list_for_each_entry(sr, &slave_oif_rules, head) {
		if (sr->ifindex == ifindex)
			return sr;
	}
	return NULL;
}

static void invalidate_all_slave_oif_rules(void)
{
	struct slave_oif_rule *sr;

	list_for_each_entry(sr, &slave_oif_rules, head)
		sr->installed = false;
}

static bool sync_slave_oif_rule(struct slave_oif_rule *sr, bool kick_ll_probes)
{
	bool was_installed;
	int rc;

	if (!sr || rtnl_cmd_socket < 0)
		return false;
	was_installed = sr->installed;
	rc = install_slave_oif_rule(rtnl_cmd_socket, sr->ifname, sr->table,
			&sr->owned);
	sr->installed = (rc == 0);
	if (rc < 0) {
		rdx_warn_rl("ndp-slave-rule",
				"Failed to install downstream IPv6 NDP FIB rule on %s: %s",
				sr->ifname, strerror(-rc));
		return false;
	}
	if (kick_ll_probes && !was_installed && ndp_init_complete)
		probe_pending_slave_ll_iids_for_ifindex(sr->ifindex);
	return true;
}

static void refresh_slave_oif_rule(int ifindex)
{
	struct slave_oif_rule *sr;

	if (!slave_rules_ready || rtnl_cmd_socket < 0)
		return;
	sr = find_slave_oif_rule(ifindex);
	if (sr)
		sync_slave_oif_rule(sr, true);
}

static void sync_pending_slave_oif_rules(void)
{
	struct slave_oif_rule *sr;

	if (!slave_rules_ready || rtnl_cmd_socket < 0)
		return;
	list_for_each_entry(sr, &slave_oif_rules, head) {
		if (!sr->installed)
			sync_slave_oif_rule(sr, false);
	}
}

static bool ensure_slave_oif_rule_ready(int ifindex, bool *was_installed_out,
		bool kick_ll_probes)
{
	struct slave_oif_rule *sr;

	if (was_installed_out)
		*was_installed_out = false;
	if (!slave_rules_ready || rtnl_cmd_socket < 0)
		return false;
	sr = find_slave_oif_rule(ifindex);
	if (!sr)
		return false;
	if (was_installed_out)
		*was_installed_out = sr->installed;
	if (!sr->installed)
		return sync_slave_oif_rule(sr, kick_ll_probes);
	return true;
}

static bool ensure_slave_oif_rule_before_probe(int ifindex,
		bool *was_installed_out)
{
	return ensure_slave_oif_rule_ready(ifindex, was_installed_out, true);
}

static void handle_fib_rule_notify(const struct nlmsghdr *nh)
{
	const struct fib_rule_hdr *frh;
	struct slave_oif_rule *sr = NULL, *iter;
	struct in6_addr dst = IN6ADDR_ANY_INIT;
	bool has_dst = false;
	bool has_iif = false;
	bool has_oif = false;
	bool has_prio = false;
	char iif[IFNAMSIZ] = {0};
	char oif[IFNAMSIZ] = {0};
	uint32_t r_prio = 0;
	uint32_t prio;
	ssize_t alen;

	if (!config || !config->enable_ndp_relay || !nh ||
			nh->nlmsg_type != RTM_DELRULE ||
			NLMSG_PAYLOAD(nh, 0) < sizeof(*frh))
		return;

	frh = NLMSG_DATA(nh);
	if (frh->family != AF_INET6)
		return;

	alen = NLMSG_PAYLOAD(nh, sizeof(*frh));
	for (struct rtattr *rta =
			(struct rtattr *)(((uint8_t *)frh) + sizeof(*frh));
			RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
		if (rta->rta_type == FRA_DST &&
				RTA_PAYLOAD(rta) == sizeof(dst)) {
			memcpy(&dst, RTA_DATA(rta), sizeof(dst));
			has_dst = true;
		} else if (rta->rta_type == FRA_IIFNAME) {
			if (RTA_PAYLOAD(rta) > 0 && RTA_PAYLOAD(rta) <= sizeof(iif)) {
				size_t n = RTA_PAYLOAD(rta);
				if (n >= sizeof(iif))
					n = sizeof(iif) - 1;
				memcpy(iif, RTA_DATA(rta), n);
				iif[n] = '\0';
				has_iif = iif[0] != '\0';
			}
		} else if (rta->rta_type == FRA_OIFNAME) {
			if (RTA_PAYLOAD(rta) > 0 && RTA_PAYLOAD(rta) <= sizeof(oif)) {
				size_t n = RTA_PAYLOAD(rta);
				if (n >= sizeof(oif))
					n = sizeof(oif) - 1;
				memcpy(oif, RTA_DATA(rta), n);
				oif[n] = '\0';
				has_oif = oif[0] != '\0';
			}
		} else if (rta->rta_type == FRA_PRIORITY &&
				RTA_PAYLOAD(rta) == sizeof(r_prio)) {
			memcpy(&r_prio, RTA_DATA(rta), sizeof(r_prio));
			has_prio = true;
		}
	}

	prio = has_prio ? r_prio : 0U;
	if (has_iif && has_dst &&
			frh->dst_len > 0 && frh->dst_len < 128 &&
			config->master.ifname[0] &&
			strcmp(iif, config->master.ifname) == 0) {
		uint32_t suppress_prio = NDP_MASTER_RULE_PREF_BASE +
				(uint32_t)(127U - frh->dst_len) * 2U;
		uint32_t lookup_prio = suppress_prio + 1U;

		if (prio == suppress_prio || prio == lookup_prio) {
			heal_master_prefix_on_rule_del(&dst, frh->dst_len, prio);
			if (!has_oif)
				return;
		}
	}

	if (prio > NDP_SLAVE_RULE_PREF)
		return;

	if (has_oif) {
		list_for_each_entry(iter, &slave_oif_rules, head) {
			if (strcmp(iter->ifname, oif) == 0) {
				sr = iter;
				break;
			}
		}
		if (!sr)
			return;
	}

	if (prio < NDP_SLAVE_RULE_PREF || !has_oif) {
		if (ndp_init_complete && slave_rules_ready) {
			if (sr)
				probe_pending_slave_ll_iids_for_ifindex(sr->ifindex);
			else
				probe_all_slave_ll_iids();
		}
		return;
	}

	if (sr->installed) {
		sr->installed = false;
		if (ndp_init_complete && slave_rules_ready)
			probe_pending_slave_ll_iids_for_ifindex(sr->ifindex);
	} else if (slave_rules_ready) {
		sync_slave_oif_rule(sr, true);
	}
}

static bool heal_slave_oif_rule_after_unreach(int ifindex)
{
	struct fib_rule_slot slot;
	struct slave_oif_rule *sr;

	if (!slave_rules_ready || rtnl_cmd_socket < 0)
		return false;
	sr = find_slave_oif_rule(ifindex);
	if (!sr)
		return false;
	if (inspect_slave_oif_rule_slot(rtnl_cmd_socket, sr->ifname, sr->table,
			false, &slot) == 0 &&
			slot.exact_count > 0 &&
			slot.preceding_collisions == 0)
		return false;
	sr->installed = false;
	return sync_slave_oif_rule(sr, false);
}

static bool compute_slave_prefix_route_lifetime(int ifindex,
		const struct in6_addr *prefix, uint8_t route_plen,
		uint32_t *valid_lft_out)
{
	struct mirrored_slave_addr *entry;
	struct timespec now;
	uint32_t max_valid = 0;
	bool has_permanent = false;
	bool any = false;

	if (valid_lft_out)
		*valid_lft_out = 0;
	if (ifindex <= 0 || !prefix || route_plen == 0 || route_plen >= 128)
		return false;

	clock_gettime(CLOCK_MONOTONIC, &now);
	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->ifindex != ifindex ||
				entry->route_prefixlen != route_plen ||
				(entry->master_flags & IFA_F_DADFAILED) ||
				!IN6_ARE_ADDR_EQUAL(&entry->route_prefix, prefix))
			continue;
		if (entry->permanent) {
			has_permanent = true;
			any = true;
		} else {
			uint32_t rem = remaining_valid_sec(&entry->valid_until, &now);
			if (rem > 0) {
				any = true;
				if (rem > max_valid)
					max_valid = rem;
			}
		}
	}
	if (any && valid_lft_out)
		*valid_lft_out = has_permanent ? 0xffffffffU : max_valid;
	return any;
}

static bool restore_missing_slave_prefix_route(int ifindex,
		const struct in6_addr *prefix, uint8_t route_plen, bool from_notify);

static void slave_route_heal_cb(struct uloop_timeout *t)
{
	struct slave_oif_rule *sr =
			container_of(t, struct slave_oif_rule, route_heal_timer);
	struct mirrored_slave_addr *entry;

	if (!slave_rules_ready || rtnl_cmd_socket < 0 || !config ||
			!config->enable_ndp_relay)
		return;

	sr->route_heal_window = ndp_monotonic_time();
	sr->route_heal_count = 0;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->ifindex != sr->ifindex ||
				entry->route_prefixlen == 0 ||
				entry->route_prefixlen >= 128)
			continue;
		restore_missing_slave_prefix_route(sr->ifindex,
				&entry->route_prefix, entry->route_prefixlen, true);
	}
}

static void schedule_slave_route_heal(struct slave_oif_rule *sr)
{
	time_t now_sec;
	time_t calm_reset_sec;
	int delay_ms;

	if (!sr || sr->route_heal_timer.pending)
		return;
	now_sec = ndp_monotonic_time();
	calm_reset_sec = (time_t)sr->route_last_backoff_sec +
			NDP_SELF_HEAL_WINDOW_SEC * 2;
	if (sr->route_last_backoff_trip == 0 ||
			ndp_elapsed(now_sec, sr->route_last_backoff_trip, calm_reset_sec))
		sr->route_heal_backoff_shift = 0;

	delay_ms = NDP_SELF_HEAL_BASE_BACKOFF_MS << sr->route_heal_backoff_shift;
	sr->route_last_backoff_sec = (uint16_t)(delay_ms / 1000);
	if (sr->route_heal_backoff_shift < NDP_SELF_HEAL_MAX_BACKOFF_SHIFT)
		++sr->route_heal_backoff_shift;
	sr->route_last_backoff_trip = now_sec;
	sr->route_heal_timer.cb = slave_route_heal_cb;
	uloop_timeout_set(&sr->route_heal_timer, delay_ms);
}

static bool restore_missing_slave_prefix_route(int ifindex,
		const struct in6_addr *prefix, uint8_t route_plen, bool from_notify)
{
	struct slave_oif_rule *sr;
	uint32_t valid_lft = 0;
	uint32_t table;
	int present;
	int rc;

	if (!slave_rules_ready || rtnl_cmd_socket < 0 || !config ||
			!config->enable_ndp_relay ||
			!is_configured_slave_ifindex(ifindex))
		return false;
	if (!compute_slave_prefix_route_lifetime(ifindex, prefix, route_plen,
			&valid_lft))
		return false;

	table = slave_route_table_for_ifindex(ifindex);
	present = slave_prefix_route_installed(rtnl_cmd_socket, table, ifindex,
			prefix, route_plen);
	if (present > 0)
		return true;
	if (present < 0)
		return false;

	sr = find_slave_oif_rule(ifindex);
	if (from_notify && sr) {
		time_t now_sec = ndp_monotonic_time();

		if (sr->route_heal_timer.pending)
			return false;
		if (!ndp_elapsed(now_sec, sr->route_heal_window,
				NDP_SELF_HEAL_WINDOW_SEC)) {
			if (sr->route_heal_count >= NDP_SELF_HEAL_MAX_BURST) {
				schedule_slave_route_heal(sr);
				rdx_warn_rl("ndp-slave-route-loop",
						"Repeated deletion of IPv6 NDP probe route on %s; "
						"pausing restoration before backoff retry",
						sr->ifname);
				return false;
			}
			++sr->route_heal_count;
		} else {
			sr->route_heal_window = now_sec;
			sr->route_heal_count = 1;
		}
	}

	rc = send_slave_prefix_route(-1, ifindex, table, prefix,
			route_plen, NDP_SLAVE_PREFIX_METRIC, valid_lft, true);
	if (rc < 0)
		return false;
	if (sr && !sr->installed)
		sync_slave_oif_rule(sr, false);
	if (from_notify && ndp_init_complete && route_plen == 64)
		probe_pending_slave_ll_iids_for_ifindex(ifindex);
	return true;
}

static void sync_all_slave_prefix_routes(void)
{
	struct mirrored_slave_addr *entry;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->route_prefixlen == 0 ||
				entry->route_prefixlen >= 128)
			continue;
		restore_missing_slave_prefix_route(entry->ifindex,
				&entry->route_prefix, entry->route_prefixlen, true);
	}
}

static bool restore_slave_routes_covering_target(int ifindex,
		const struct in6_addr *target)
{
	struct mirrored_slave_addr *entry;
	bool healed = false;

	if (!target || ifindex <= 0)
		return false;
	list_for_each_entry(entry, &mirrored_addrs, head) {
		struct in6_addr masked;

		if (entry->stale || entry->ifindex != ifindex ||
				entry->route_prefixlen == 0 ||
				entry->route_prefixlen >= 128 ||
				(entry->master_flags & IFA_F_DADFAILED))
			continue;
		mask_ipv6_prefix(&masked, target, entry->route_prefixlen);
		if (!IN6_ARE_ADDR_EQUAL(&masked, &entry->route_prefix))
			continue;
		if (restore_missing_slave_prefix_route(ifindex,
				&entry->route_prefix, entry->route_prefixlen, false))
			healed = true;
	}
	return healed;
}

static bool ensure_slave_probe_route_ready(int ifindex,
		const struct in6_addr *target, bool *was_installed_out)
{
	bool healed_rule;
	bool healed_route;

	if (!ensure_slave_oif_rule_before_probe(ifindex, was_installed_out))
		return false;
	if (slave_probe_resolves_onlink(rtnl_cmd_socket, ifindex, target))
		return true;

	healed_rule = heal_slave_oif_rule_after_unreach(ifindex);
	healed_route = restore_slave_routes_covering_target(ifindex, target);
	if ((healed_rule || healed_route) &&
			slave_probe_resolves_onlink(rtnl_cmd_socket, ifindex, target))
		return true;
	return false;
}

static void handle_route_notify(const struct nlmsghdr *nh)
{
	const struct rtmsg *rtm;
	struct in6_addr dst = IN6ADDR_ANY_INIT;
	struct in6_addr pfx;
	uint32_t table;
	uint32_t oif = 0;
	bool has_dst = false;
	ssize_t alen;

	if (!config || !config->enable_ndp_relay || !slave_rules_ready ||
			rtnl_cmd_socket < 0 || !nh || nh->nlmsg_type != RTM_DELROUTE ||
			NLMSG_PAYLOAD(nh, 0) < sizeof(*rtm))
		return;

	rtm = NLMSG_DATA(nh);
	if (rtm->rtm_family != AF_INET6)
		return;

	table = rtm->rtm_table;
	alen = NLMSG_PAYLOAD(nh, sizeof(*rtm));
	bool has_gw = false;
	for (struct rtattr *rta =
			(struct rtattr *)(((const uint8_t *)rtm) + sizeof(*rtm));
			RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
		if (rta->rta_type == RTA_TABLE &&
				RTA_PAYLOAD(rta) >= sizeof(table)) {
			memcpy(&table, RTA_DATA(rta), sizeof(table));
		} else if (rta->rta_type == RTA_OIF &&
				RTA_PAYLOAD(rta) >= sizeof(oif)) {
			memcpy(&oif, RTA_DATA(rta), sizeof(oif));
		} else if (rta->rta_type == RTA_DST &&
				RTA_PAYLOAD(rta) >= sizeof(dst)) {
			memcpy(&dst, RTA_DATA(rta), sizeof(dst));
			has_dst = true;
		} else if (rta->rta_type == RTA_GATEWAY ||
				rta->rta_type == RTA_MULTIPATH) {
			has_gw = true;
		}
	}

	if (table != NDP_SLAVE_ROUTE_TABLE &&
			table != NDP_SLAVE_EXT_ROUTE_TABLE) {
		if (has_gw && ndp_init_complete)
			probe_all_slave_ll_iids();
		return;
	}
	if (!has_dst || rtm->rtm_dst_len == 0 || rtm->rtm_dst_len >= 128)
		return;

	mask_ipv6_prefix(&pfx, &dst, rtm->rtm_dst_len);
	if (oif > 0) {
		if (is_configured_slave_ifindex((int)oif) &&
				slave_route_table_for_ifindex((int)oif) == table)
			restore_missing_slave_prefix_route((int)oif, &pfx,
					rtm->rtm_dst_len, true);
		return;
	}

	for (size_t i = 0; i < config->slavecount; ++i) {
		int sifindex = config->slaves[i].ifindex;

		if (slave_route_table_for_ifindex(sifindex) == table)
			restore_missing_slave_prefix_route(sifindex, &pfx,
					rtm->rtm_dst_len, true);
	}
}

static bool slave_has_any_mirrored_route(int ifindex)
{
	struct mirrored_slave_addr *entry;
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->ifindex != ifindex ||
				entry->route_prefixlen == 0 ||
				entry->route_prefixlen >= 128 ||
				(entry->master_flags & IFA_F_DADFAILED))
			continue;
		if (entry->permanent ||
				remaining_valid_sec(&entry->valid_until, &now) > 0)
			return true;
	}
	return false;
}

static void refresh_slave_prefix_route(int sock, int ifindex,
		const struct in6_addr *prefix, uint8_t route_plen)
{
	uint32_t valid_lft = 0;
	bool any;
	uint32_t table;

	if (route_plen == 0 || route_plen >= 128)
		return;
	any = compute_slave_prefix_route_lifetime(ifindex, prefix, route_plen,
			&valid_lft);
	table = slave_route_table_for_ifindex(ifindex);

	send_slave_prefix_route(sock, ifindex, table, prefix, route_plen,
			NDP_SLAVE_PREFIX_METRIC, 0, false);
	if (any)
		send_slave_prefix_route(sock, ifindex, table, prefix, route_plen,
				NDP_SLAVE_PREFIX_METRIC, valid_lft, true);
	if (any || slave_has_any_mirrored_route(ifindex))
		refresh_slave_oif_rule(ifindex);
	refresh_master_prefix_rule(prefix, route_plen);
}

static bool extract_valid_ll_iid(const struct in6_addr *addr, uint8_t iid[8])
{
	static const uint8_t fe80_prefix[8] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0};
	static const uint8_t zero_iid[8] = {0};

	if (!addr || memcmp(addr->s6_addr, fe80_prefix, sizeof(fe80_prefix)) != 0)
		return false;
	if (memcmp(addr->s6_addr + 8, zero_iid, sizeof(zero_iid)) == 0)
		return false;
	memcpy(iid, addr->s6_addr + 8, 8);
	return true;
}

static bool is_known_local_or_slave_gua(const struct in6_addr *addr)
{
	struct mirrored_slave_addr *m;
	struct foreign_slave_addr *f;

	list_for_each_entry(m, &mirrored_addrs, head) {
		if (!m->stale && IN6_ARE_ADDR_EQUAL(&m->addr, addr))
			return true;
	}
	list_for_each_entry(f, &foreign_slave_addrs, head) {
		if (IN6_ARE_ADDR_EQUAL(&f->addr, addr))
			return true;
	}
	return false;
}

static bool slave_has_active_prefix64(int ifindex,
		const struct in6_addr *prefix64)
{
	struct mirrored_slave_addr *m;

	list_for_each_entry(m, &mirrored_addrs, head) {
		if (m->stale || m->ifindex != ifindex || m->route_prefixlen != 64 ||
				(m->master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)))
			continue;
		if (IN6_ARE_ADDR_EQUAL(&m->route_prefix, prefix64))
			return true;
	}
	return false;
}

static bool probe_synthesized_candidate(struct relayd_interface *siface,
		const struct in6_addr *prefix64, const uint8_t iid[8])
{
	struct relayd_interface *master;
	struct in6_addr candidate;

	if (!config || !siface || siface->external || ping_socket < 0)
		return true;
	master = (struct relayd_interface *)&config->master;
	if (!iface_has_global6(siface) && !iface_has_global6(master))
		return false;

	memcpy(candidate.s6_addr, prefix64->s6_addr, 8);
	memcpy(candidate.s6_addr + 8, iid, 8);
	if (is_known_local_or_slave_gua(&candidate) ||
			find_neighbor(&candidate, false))
		return true;
	if (ping6(&candidate, siface) < 0 && errno == EAGAIN)
		return false;
	return true;
}

static bool probe_slave_iid_on_prefixes(struct relayd_interface *siface,
		const uint8_t iid[8])
{
	struct mirrored_slave_addr *m, *earlier;
	bool all_ok = true;

	if (!siface || siface->external)
		return true;
	list_for_each_entry(m, &mirrored_addrs, head) {
		bool seen = false;

		if (m->stale || m->ifindex != siface->ifindex ||
				m->route_prefixlen != 64 ||
				(m->master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)))
			continue;
		list_for_each_entry(earlier, &mirrored_addrs, head) {
			if (earlier == m)
				break;
			if (!earlier->stale && earlier->ifindex == siface->ifindex &&
					earlier->route_prefixlen == 64 &&
					!(earlier->master_flags &
							(IFA_F_DADFAILED | IFA_F_TENTATIVE)) &&
					IN6_ARE_ADDR_EQUAL(&earlier->route_prefix,
							&m->route_prefix)) {
				seen = true;
				break;
			}
		}
		if (!seen &&
				!probe_synthesized_candidate(siface, &m->route_prefix, iid))
			all_ok = false;
	}
	return all_ok;
}

static bool slave_has_any_active_prefix64(int ifindex)
{
	struct mirrored_slave_addr *m;

	list_for_each_entry(m, &mirrored_addrs, head) {
		if (m->stale || m->ifindex != ifindex || m->route_prefixlen != 64 ||
				(m->master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)))
			continue;
		return true;
	}
	return false;
}

static void probe_slave_prefix64_ll_iids(int ifindex,
		const struct in6_addr *prefix64)
{
	struct relayd_interface *siface;
	struct slave_ll_iid *item;
	time_t now;

	if (!is_non_external_slave_ifindex(ifindex))
		return;
	siface = relayd_get_interface_by_index(ifindex);
	if (!siface || siface->external)
		return;
	if (slave_rules_ready &&
			!ensure_slave_oif_rule_ready(ifindex, NULL, false)) {
		list_for_each_entry(item, &slave_ll_iids, head) {
			if (item->ifindex == ifindex)
				item->probed = false;
		}
		return;
	}
	now = ndp_monotonic_time();
	list_for_each_entry(item, &slave_ll_iids, head) {
		bool had_pending;

		if (item->ifindex != ifindex)
			continue;
		had_pending = !item->probed;
		item->probed = true;
		item->last_probe = now;
		if (had_pending ? !probe_slave_iid_on_prefixes(siface, item->iid) :
				!probe_synthesized_candidate(siface, prefix64, item->iid))
			item->probed = false;
	}
}

static void probe_pending_slave_ll_iids_for_ifindex(int ifindex)
{
	struct relayd_interface *siface;
	struct slave_ll_iid *item;
	bool has_pending = false;
	time_t now;

	if (!is_non_external_slave_ifindex(ifindex) ||
			!slave_has_any_active_prefix64(ifindex))
		return;
	list_for_each_entry(item, &slave_ll_iids, head) {
		if (item->ifindex == ifindex && !item->probed) {
			has_pending = true;
			break;
		}
	}
	if (!has_pending)
		return;
	siface = relayd_get_interface_by_index(ifindex);
	if (!siface || siface->external)
		return;
	if (slave_rules_ready &&
			!ensure_slave_oif_rule_ready(ifindex, NULL, false))
		return;
	now = ndp_monotonic_time();
	list_for_each_entry(item, &slave_ll_iids, head) {
		if (item->ifindex != ifindex || item->probed)
			continue;
		item->probed = true;
		item->last_probe = now;
		if (!probe_slave_iid_on_prefixes(siface, item->iid))
			item->probed = false;
	}
}

static void probe_all_slave_ll_iids(void)
{
	if (!config)
		return;
	for (size_t i = 0; i < config->slavecount; ++i) {
		if (!config->slaves[i].external)
			probe_pending_slave_ll_iids_for_ifindex(
					config->slaves[i].ifindex);
	}
}

static void update_slave_ll_iid(struct relayd_interface *siface,
		const struct in6_addr *ll_addr, bool active)
{
	struct slave_ll_iid *item = NULL, *iter;
	uint8_t iid[8];
	time_t now;
	bool should_probe = false;

	if (!siface || siface->external || !extract_valid_ll_iid(ll_addr, iid))
		return;

	list_for_each_entry(iter, &slave_ll_iids, head) {
		if (iter->ifindex == siface->ifindex &&
				memcmp(iter->iid, iid, sizeof(iid)) == 0) {
			item = iter;
			break;
		}
	}

	if (!active) {
		if (item) {
			list_del(&item->head);
			free(item);
			--slave_ll_iid_count;
		}
		return;
	}

	now = ndp_monotonic_time();
	if (!item) {
		if (slave_ll_iid_count >= NDP_MAX_SLAVE_LL_IIDS &&
				!list_empty(&slave_ll_iids)) {
			struct slave_ll_iid *oldest = list_first_entry(&slave_ll_iids,
					struct slave_ll_iid, head);
			list_del(&oldest->head);
			free(oldest);
			--slave_ll_iid_count;
		}
		item = calloc(1, sizeof(*item));
		if (!item)
			return;
		item->ifindex = siface->ifindex;
		memcpy(item->iid, iid, sizeof(iid));
		list_add_tail(&item->head, &slave_ll_iids);
		++slave_ll_iid_count;
		should_probe = ndp_init_complete;
	} else if (ndp_init_complete && (!item->probed ||
			ndp_elapsed(now, item->last_probe, NDP_STALE_PROBE_INTERVAL))) {
		should_probe = true;
	}

	if (should_probe) {
		item->probed = false;
		if (slave_rules_ready &&
				!ensure_slave_oif_rule_before_probe(siface->ifindex, NULL))
			return;
		if (!item->probed) {
			item->probed = true;
			item->last_probe = now;
			if (!probe_slave_iid_on_prefixes(siface, item->iid))
				item->probed = false;
		}
	}
}

static void sync_mirrored_slave_addr(int sock, int ifindex,
		const struct in6_addr *own_addr, uint8_t addr_plen,
		const struct in6_addr *raw_prefix_src, uint8_t route_plen,
		uint8_t scope, uint32_t master_flags, const struct ifa_cacheinfo *ci,
		bool add)
{
	struct mirrored_slave_addr *entry = NULL, *iter;
	struct relayd_interface *siface = relayd_get_interface_by_index(ifindex);
	struct in6_addr route_pfx = IN6ADDR_ANY_INIT;
	bool has_route = (route_plen > 0 && route_plen < 128 &&
			raw_prefix_src != NULL);
	bool dad_failed = (master_flags & IFA_F_DADFAILED) != 0;
	bool addr_ready = !(master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE));
	bool prefix64_was_active;

	if (has_route)
		mask_ipv6_prefix(&route_pfx, raw_prefix_src, route_plen);
	else
		route_plen = 0;
	prefix64_was_active = (route_plen == 64) &&
			slave_has_active_prefix64(ifindex, &route_pfx);

	list_for_each_entry(iter, &mirrored_addrs, head) {
		if (iter->ifindex == ifindex &&
				IN6_ARE_ADDR_EQUAL(&iter->addr, own_addr)) {
			entry = iter;
			break;
		}
	}

	if (!add || dad_failed) {
		if (entry) {
			bool was_installed = entry->addr_installed;
			uint8_t installed_plen = entry->addr_prefixlen;
			struct in6_addr old_pfx = entry->route_prefix;
			uint8_t old_rplen = entry->route_prefixlen;

			list_del(&entry->head);
			free(entry);
			if (was_installed) {
				int drc = send_mirrored_deladdr(sock, ifindex, own_addr,
						installed_plen);
				if (siface)
					siface->global6_cached = false;
				if (drc == 0 &&
						rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_INFO)) {
					char abuf[INET6_ADDRSTRLEN];
					if (inet_ntop(AF_INET6, own_addr, abuf, sizeof(abuf)))
						rdx_info("Removed mirrored address %s/%u from %s",
								abuf, (unsigned int)installed_plen,
								siface ? siface->ifname : "?");
				}
			}
			if (old_rplen > 0)
				refresh_slave_prefix_route(sock, ifindex, &old_pfx, old_rplen);
		}
		return;
	}

	if (!entry) {
		entry = calloc(1, sizeof(*entry));
		if (!entry)
			return;
		entry->ifindex = ifindex;
		entry->addr = *own_addr;
		entry->addr_prefixlen = addr_plen;
		list_add_tail(&entry->head, &mirrored_addrs);
	} else if (entry->route_prefixlen > 0 &&
			(entry->route_prefixlen != route_plen ||
			!IN6_ARE_ADDR_EQUAL(&entry->route_prefix, &route_pfx))) {
		struct in6_addr old_pfx = entry->route_prefix;
		uint8_t old_rplen = entry->route_prefixlen;

		entry->route_prefixlen = 0;
		entry->stale = false;
		refresh_slave_prefix_route(sock, ifindex, &old_pfx, old_rplen);
	}

	entry->stale = false;
	entry->scope = scope;
	entry->master_flags = master_flags;
	entry->route_prefix = route_pfx;
	entry->route_prefixlen = route_plen;
	if (!ci || (ci->ifa_valid == 0xffffffffU &&
			ci->ifa_prefered == 0xffffffffU)) {
		entry->permanent = true;
		entry->preferred_permanent = true;
	} else {
		struct timespec now;

		clock_gettime(CLOCK_MONOTONIC, &now);
		if (ci->ifa_valid == 0xffffffffU) {
			entry->permanent = true;
		} else {
			entry->permanent = false;
			entry->valid_until.tv_sec = now.tv_sec + (time_t)ci->ifa_valid;
			entry->valid_until.tv_nsec = now.tv_nsec;
		}
		if (ci->ifa_prefered == 0xffffffffU) {
			entry->preferred_permanent = true;
		} else {
			entry->preferred_permanent = false;
			entry->preferred_until.tv_sec =
					now.tv_sec + (time_t)ci->ifa_prefered;
			entry->preferred_until.tv_nsec = now.tv_nsec;
		}
	}

	if (!is_foreign_slave_addr(ifindex, own_addr)) {
		if (addr_ready) {
			bool newly_installed;
			int mrc;

			if (entry->addr_installed && entry->addr_prefixlen != addr_plen) {
				send_mirrored_deladdr(sock, ifindex, own_addr,
						entry->addr_prefixlen);
				entry->addr_installed = false;
			}
			newly_installed = !entry->addr_installed;
			if (newly_installed)
				entry->slave_dad_failed = false;
			mrc = send_mirrored_newaddr(sock, ifindex, own_addr, addr_plen,
					scope, master_flags, ci, entry->addr_installed);
			entry->addr_prefixlen = addr_plen;
			if (mrc == 0) {
				entry->addr_installed = true;
				if (siface)
					siface->global6_cached = false;
				if (newly_installed &&
						rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_INFO)) {
					char abuf[INET6_ADDRSTRLEN];
					if (inet_ntop(AF_INET6, own_addr, abuf, sizeof(abuf)))
						rdx_info("Mirrored %s/%u onto %s",
								abuf, (unsigned int)addr_plen,
								siface ? siface->ifname : "?");
				}
			} else {
				if (newly_installed || mrc == -EACCES || mrc == -ENODEV)
					entry->addr_installed = false;
				if (mrc != -EEXIST &&
						rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_WARN)) {
					char abuf[INET6_ADDRSTRLEN];
					if (inet_ntop(AF_INET6, own_addr, abuf, sizeof(abuf)))
						rdx_warn_rl("ndp-mirror-addr",
								"Failed to mirror %s/%u onto %s: %s",
								abuf, (unsigned int)addr_plen,
								siface ? siface->ifname : "?",
								strerror(-mrc));
				}
			}
		} else if (!entry->addr_installed) {
			entry->addr_prefixlen = addr_plen;
		}
	} else if (!entry->addr_installed) {
		entry->addr_prefixlen = addr_plen;
	}
	if (route_plen > 0)
		refresh_slave_prefix_route(sock, ifindex, &route_pfx, route_plen);
	if (ndp_init_complete && route_plen == 64 && addr_ready &&
			!prefix64_was_active)
		probe_slave_prefix64_ll_iids(ifindex, &route_pfx);
}

static void relinquish_mirrored_slave_addr(int ifindex,
		const struct in6_addr *own_addr)
{
	struct mirrored_slave_addr *entry;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->ifindex == ifindex &&
				IN6_ARE_ADDR_EQUAL(&entry->addr, own_addr)) {
			entry->addr_installed = false;
			break;
		}
	}
}

static void mark_slave_addr_dad_failed(int ifindex,
		const struct in6_addr *own_addr)
{
	struct mirrored_slave_addr *entry;

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->ifindex == ifindex &&
				IN6_ARE_ADDR_EQUAL(&entry->addr, own_addr)) {
			entry->slave_dad_failed = true;
			break;
		}
	}
}

static bool restore_mirrored_slave_addr(int sock, int ifindex,
		const struct in6_addr *own_addr)
{
	struct relayd_interface *siface;
	struct mirrored_slave_addr *entry;
	struct ifa_cacheinfo ci_buf;
	const struct ifa_cacheinfo *ci_ptr = NULL;

	if (is_foreign_slave_addr(ifindex, own_addr))
		return false;

	siface = relayd_get_interface_by_index(ifindex);
	if (!siface)
		return false;
	if (ping_socket >= 0) {
		struct ifreq ifr = {0};

		memcpy(ifr.ifr_name, siface->ifname, sizeof(ifr.ifr_name) - 1);
		if (ioctl(ping_socket, SIOCGIFFLAGS, &ifr) < 0 ||
				!(ifr.ifr_flags & IFF_UP))
			return false;
	}

	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->ifindex != ifindex ||
				!IN6_ARE_ADDR_EQUAL(&entry->addr, own_addr))
			continue;
		if (entry->addr_installed || entry->slave_dad_failed)
			return false;
		if (entry->master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE))
			return false;

		if (!entry->permanent || !entry->preferred_permanent) {
			struct timespec now;
			uint32_t rem_valid = 0xffffffffU;
			uint32_t rem_pref = 0xffffffffU;

			clock_gettime(CLOCK_MONOTONIC, &now);
			if (!entry->permanent) {
				rem_valid = remaining_valid_sec(&entry->valid_until, &now);
				if (rem_valid == 0)
					return false;
			}
			if (!entry->preferred_permanent) {
				rem_pref = remaining_valid_sec(&entry->preferred_until, &now);
				if (rem_pref > rem_valid)
					rem_pref = rem_valid;
			}
			memset(&ci_buf, 0, sizeof(ci_buf));
			ci_buf.ifa_valid = rem_valid;
			ci_buf.ifa_prefered = rem_pref;
			ci_ptr = &ci_buf;
		}

		int mrc = send_mirrored_newaddr(sock, ifindex, &entry->addr,
				entry->addr_prefixlen, entry->scope, entry->master_flags,
				ci_ptr, false);
		if (mrc < 0) {
			if (mrc != -EEXIST &&
					rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_WARN)) {
				char abuf[INET6_ADDRSTRLEN];
				if (inet_ntop(AF_INET6, &entry->addr, abuf, sizeof(abuf)))
					rdx_warn_rl("ndp-mirror-addr",
							"Failed to restore mirrored address %s/%u on %s: %s",
							abuf, (unsigned int)entry->addr_prefixlen,
							siface->ifname, strerror(-mrc));
			}
			return false;
		}
		entry->addr_installed = true;
		siface->global6_cached = false;
		if (rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_INFO)) {
			char abuf[INET6_ADDRSTRLEN];
			if (inet_ntop(AF_INET6, &entry->addr, abuf, sizeof(abuf)))
				rdx_info("Restored mirrored address %s/%u on %s",
						abuf, (unsigned int)entry->addr_prefixlen,
						siface->ifname);
		}
		if (entry->route_prefixlen > 0)
			refresh_slave_prefix_route(sock, ifindex, &entry->route_prefix,
					entry->route_prefixlen);
		return true;
	}
	return false;
}

static void rtnl_drain_pending(void);

static void handle_rtnl_event(_unused struct relayd_event *event)
{
	rtnl_drain_pending();
}

static struct relayd_event ndp_event_solicit = {
	.socket = -1,
	.handle_dgram = handle_solicit,
};
static struct relayd_event rtnl_event = {
	.socket = -1,
	.handle_event = handle_rtnl_event,
};


// Filter ICMPv6 messages of type neighbor soliciation
static struct sock_filter bpf[] = {
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, offsetof(struct ip6_hdr, ip6_nxt)),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_ICMPV6, 0, 3),
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, sizeof(struct ip6_hdr) +
			offsetof(struct icmp6_hdr, icmp6_type)),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ND_NEIGHBOR_SOLICIT, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};
static const struct sock_fprog bpf_prog = {sizeof(bpf) / sizeof(*bpf), bpf};

/*
 * Linux rtnetlink rejects a second NLM_F_DUMP on the same socket with -EBUSY
 * while an earlier dump still has nlk->cb_running set (before NLMSG_DONE is
 * generated by recv). Drain each initial dump synchronously to NLMSG_DONE so
 * initial IPv6 addresses and pre-existing kernel neighbors are imported in
 * deterministic order before uloop starts.
 */
static int rtnl_sync_dump(uint16_t nlmsg_type, const char *what)
{
	static uint8_t buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	uint32_t seq = next_rtnl_seq();
	struct {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
	} addr_req = {
		.nh = {
			.nlmsg_len = sizeof(addr_req),
			.nlmsg_type = RTM_GETADDR,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			.nlmsg_seq = seq,
		},
		.ifa = {.ifa_family = AF_INET6},
	};
	struct {
		struct nlmsghdr nh;
		struct ndmsg ndm;
	} neigh_req = {
		.nh = {
			.nlmsg_len = sizeof(neigh_req),
			.nlmsg_type = RTM_GETNEIGH,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			.nlmsg_seq = seq,
		},
		.ndm = {.ndm_family = AF_INET6},
	};
	const void *req = (nlmsg_type == RTM_GETADDR) ?
			(const void *)&addr_req : (const void *)&neigh_req;
	size_t req_len = (nlmsg_type == RTM_GETADDR) ?
			sizeof(addr_req) : sizeof(neigh_req);

	if (send(rtnl_event.socket, req, req_len, 0) != (ssize_t)req_len) {
		rdx_err("Failed to request initial IPv6 %s dump: %s",
				what, strerror(errno));
		return -1;
	}

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), 0);
		bool done = false;
		int status = 0;

		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			rdx_err("Failed to read initial IPv6 %s dump: %s",
					what, strerror(errno));
			return -1;
		}

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
			} else if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0) {
						rdx_err("Initial IPv6 %s dump failed: %s",
								what, strerror(-err->error));
						status = -1;
					}
				} else {
					status = -1;
				}
			}
		}

		handle_rtnetlink(NULL, buf, (size_t)len, NULL);
		if (done)
			return status;
	}
}

static void rtnl_drain_pending(void)
{
	static uint8_t buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	bool had_enobufs = false;

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), MSG_DONTWAIT);
		if (len < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ENOBUFS) {
				had_enobufs = true;
				continue;
			}
			break;
		}
		if (len == 0)
			break;
		handle_rtnetlink(NULL, buf, (size_t)len, NULL);
	}

	if (had_enobufs && config && config->enable_ndp_relay) {
		invalidate_all_slave_oif_rules();
		if (master_rules_ready)
			sync_all_master_prefix_rules();
		if (slave_rules_ready)
			sync_all_slave_prefix_routes();
	}
}

static size_t reconciled_stale_rules;
static size_t reconciled_stale_routes;
static size_t reconciled_stale_addrs;

/*
 * Reconcile leftover state on configured downstream (-d) interfaces before
 * importing current upstream addresses:
 *   1. purge_stale_slave_routes() removes any table 16900 RTPROT_RELAYDX (169)
 *      prefix routes left behind by an earlier SIGKILLed relaydx instance while
 *      leaving foreign routes untouched;
 *   2. pre_scan_slave_addrs() classifies existing downstream addresses via
 *      IFA_PROTO: foreign/admin addresses (proto != 169) are recorded so
 *      relaydx never overwrites or deletes them, while leftover proto 169
 *      addresses are marked stale and swept by sweep_stale_mirrored_addrs()
 *      unless the current upstream interface still holds them.
 */
static int purge_stale_ndp_rules(void)
{
	struct stale_ndp_rule {
		struct list_head head;
		bool is_master_rule;
		uint8_t frh_dst_len;
		uint8_t frh_table;
		uint8_t frh_action;
		uint32_t frh_flags;
		bool has_dst;
		bool has_prio;
		bool has_table;
		bool has_mark;
		bool has_fwmask;
		uint32_t fwmask;
		bool has_suppress_plen;
		bool has_iif;
		bool has_oif;
		bool has_extra;
		struct in6_addr dst;
		uint32_t prio;
		uint32_t table;
		uint32_t mark;
		uint32_t suppress_plen;
		int32_t suppress_ifgroup;
		char iif[IFNAMSIZ];
		char oif[IFNAMSIZ];
	};
	static uint8_t buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct list_head stale_rules = LIST_HEAD_INIT(stale_rules);
	struct stale_ndp_rule *sr, *tmp;
	uint32_t seq;
	int cmd_sock = relayd_open_rtnl_socket();
	int status = 0;
	int attempt = 0;
	bool interrupted;
	struct {
		struct nlmsghdr nh;
		struct fib_rule_hdr frh;
	} req = {
		.nh = {
			.nlmsg_len = sizeof(req),
			.nlmsg_type = RTM_GETRULE,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
		},
		.frh = {.family = AF_INET6},
	};

	if (cmd_sock < 0)
		return -1;

retry_dump:
	seq = next_rtnl_seq();
	req.nh.nlmsg_seq = seq;
	interrupted = false;
	if (send(cmd_sock, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
		rdx_err("Failed to request IPv6 FIB rule reconciliation dump: %s",
				strerror(errno));
		close(cmd_sock);
		return -1;
	}

	for (;;) {
		ssize_t len = recv(cmd_sock, buf, sizeof(buf), 0);
		bool done = false;

		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			rdx_err("Failed to read IPv6 FIB rule reconciliation dump: %s",
					strerror(errno));
			status = -1;
			break;
		}

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_flags & NLM_F_DUMP_INTR)
				interrupted = true;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				continue;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0) {
						rdx_err("IPv6 FIB rule reconciliation dump failed: %s",
								strerror(-err->error));
						status = -1;
					}
				} else {
					status = -1;
				}
				continue;
			}
			if (nh->nlmsg_type != RTM_NEWRULE ||
					NLMSG_PAYLOAD(nh, 0) < sizeof(struct fib_rule_hdr))
				continue;

			const struct fib_rule_hdr *frh = NLMSG_DATA(nh);
			if (frh->family != AF_INET6 || frh->src_len != 0 || frh->tos != 0 ||
					frh->action != FR_ACT_TO_TBL ||
					(frh->flags & FIB_RULE_INVERT))
				continue;

			uint8_t proto = 0;
			struct stale_ndp_rule parsed;
			ssize_t alen = NLMSG_PAYLOAD(nh, sizeof(*frh));

			memset(&parsed, 0, sizeof(parsed));
			parsed.frh_dst_len = frh->dst_len;
			parsed.frh_table = frh->table;
			parsed.frh_action = frh->action;
			parsed.frh_flags = frh->flags;
			parsed.suppress_ifgroup = -1;

			for (struct rtattr *rta =
					(struct rtattr *)(((uint8_t *)frh) + sizeof(*frh));
					RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
				if (rta->rta_type == FRA_PROTOCOL &&
						RTA_PAYLOAD(rta) == sizeof(proto)) {
					proto = *(const uint8_t *)RTA_DATA(rta);
				} else if (rta->rta_type == FRA_DST &&
						RTA_PAYLOAD(rta) == sizeof(parsed.dst)) {
					memcpy(&parsed.dst, RTA_DATA(rta), sizeof(parsed.dst));
					parsed.has_dst = true;
				} else if (rta->rta_type == FRA_PRIORITY &&
						RTA_PAYLOAD(rta) == sizeof(parsed.prio)) {
					memcpy(&parsed.prio, RTA_DATA(rta), sizeof(parsed.prio));
					parsed.has_prio = true;
				} else if (rta->rta_type == FRA_TABLE &&
						RTA_PAYLOAD(rta) == sizeof(parsed.table)) {
					memcpy(&parsed.table, RTA_DATA(rta), sizeof(parsed.table));
					parsed.has_table = true;
				} else if (rta->rta_type == FRA_FWMARK &&
						RTA_PAYLOAD(rta) == sizeof(parsed.mark)) {
					memcpy(&parsed.mark, RTA_DATA(rta), sizeof(parsed.mark));
					parsed.has_mark = true;
				} else if (rta->rta_type == FRA_FWMASK &&
						RTA_PAYLOAD(rta) == sizeof(uint32_t)) {
					memcpy(&parsed.fwmask, RTA_DATA(rta),
							sizeof(parsed.fwmask));
					parsed.has_fwmask = true;
				} else if (rta->rta_type == FRA_SUPPRESS_PREFIXLEN &&
						RTA_PAYLOAD(rta) == sizeof(parsed.suppress_plen)) {
					memcpy(&parsed.suppress_plen, RTA_DATA(rta),
							sizeof(parsed.suppress_plen));
					parsed.has_suppress_plen = true;
				} else if (rta->rta_type == FRA_SUPPRESS_IFGROUP &&
						RTA_PAYLOAD(rta) == sizeof(parsed.suppress_ifgroup)) {
					memcpy(&parsed.suppress_ifgroup, RTA_DATA(rta),
							sizeof(parsed.suppress_ifgroup));
				} else if (rta->rta_type == FRA_IIFNAME &&
						RTA_PAYLOAD(rta) > 0 &&
						RTA_PAYLOAD(rta) <= sizeof(parsed.iif)) {
					size_t n = RTA_PAYLOAD(rta);
					if (n >= sizeof(parsed.iif))
						n = sizeof(parsed.iif) - 1;
					memcpy(parsed.iif, RTA_DATA(rta), n);
					parsed.iif[n] = '\0';
					parsed.has_iif = parsed.iif[0] != '\0';
				} else if (rta->rta_type == FRA_OIFNAME &&
						RTA_PAYLOAD(rta) > 0 &&
						RTA_PAYLOAD(rta) <= sizeof(parsed.oif)) {
					size_t n = RTA_PAYLOAD(rta);
					if (n >= sizeof(parsed.oif))
						n = sizeof(parsed.oif) - 1;
					memcpy(parsed.oif, RTA_DATA(rta), n);
					parsed.oif[n] = '\0';
					parsed.has_oif = parsed.oif[0] != '\0';
				} else if (rta->rta_type != FRA_PAD) {
					parsed.has_extra = true;
				}
			}

			if (proto != RTPROT_RELAYDX || parsed.has_extra ||
					parsed.suppress_ifgroup != -1)
				continue;

			/*
			 * Ownership is decided by the exact signature relaydx itself
			 * generates (table, priority derived from the prefix length,
			 * suppress_prefixlength, selectors); proto 169 alone is not
			 * enough to touch a rule.
			 */
			uint32_t r_table = parsed.has_table ? parsed.table :
					parsed.frh_table;
			uint32_t r_prio = parsed.has_prio ? parsed.prio : 0U;
			int32_t r_splen = parsed.has_suppress_plen ?
					(int32_t)parsed.suppress_plen : -1;
			uint32_t exp_suppress_prio = NDP_MASTER_RULE_PREF_BASE +
					(uint32_t)(127U - (parsed.frh_dst_len < 128 ?
					parsed.frh_dst_len : 127U)) * 2U;

			bool is_master = !parsed.has_mark && !parsed.has_fwmask &&
					!parsed.has_oif && parsed.has_iif && parsed.has_dst &&
					parsed.frh_dst_len > 0 && parsed.frh_dst_len < 128 &&
					(parsed.frh_flags & ~FIB_RULE_IIF_DETACHED) == 0 &&
					((r_table == RT_TABLE_MAIN &&
					  r_splen == (int32_t)parsed.frh_dst_len &&
					  r_prio == exp_suppress_prio) ||
					 (r_table == NDP_SLAVE_ROUTE_TABLE && r_splen == -1 &&
					  r_prio == exp_suppress_prio + 1U));
			bool is_slave = parsed.has_mark &&
					parsed.mark == NDP_SOCKET_MARK &&
					(!parsed.has_fwmask || parsed.fwmask == 0xffffffffU) &&
					parsed.has_oif &&
					!parsed.has_iif && !parsed.has_dst &&
					parsed.frh_dst_len == 0 &&
					r_prio == NDP_SLAVE_RULE_PREF && r_splen == -1 &&
					(r_table == NDP_SLAVE_ROUTE_TABLE ||
					 r_table == NDP_SLAVE_EXT_ROUTE_TABLE) &&
					(parsed.frh_flags & ~FIB_RULE_OIF_DETACHED) == 0;

			if (!is_master && !is_slave)
				continue;

			parsed.is_master_rule = is_master;
			sr = calloc(1, sizeof(*sr));
			if (!sr)
				continue;
			*sr = parsed;
			list_add_tail(&sr->head, &stale_rules);
		}
		if (done)
			break;
	}

	if (status == 0 && interrupted) {
		list_for_each_entry_safe(sr, tmp, &stale_rules, head) {
			list_del(&sr->head);
			free(sr);
		}
		if (++attempt < 4)
			goto retry_dump;
		rdx_warn("IPv6 FIB rule reconciliation dump kept being "
				"interrupted; leaving stale rules untouched");
		status = -1;
	}

	/*
	 * Pass 1: withdraw stale non-main master lookup rules (table 16900) BEFORE
	 * removing any main-table suppress rules so lookup 16900 never stands naked.
	 */
	if (status == 0) {
		list_for_each_entry(sr, &stale_rules, head) {
			uint32_t r_table = sr->has_table ? sr->table : sr->frh_table;
			int32_t s_plen = sr->has_suppress_plen ?
					(int32_t)sr->suppress_plen : -1;

			if (!sr->is_master_rule || r_table == RT_TABLE_MAIN)
				continue;
			delete_clean_master_single_prefix_rule_counted(cmd_sock, sr->iif,
					&sr->dst, sr->frh_dst_len,
					sr->has_prio ? sr->prio : 0U, r_table, s_plen,
					&reconciled_stale_rules);
		}
	}

	list_for_each_entry_safe(sr, tmp, &stale_rules, head) {
		if (status == 0) {
			uint32_t r_table = sr->has_table ? sr->table : sr->frh_table;

			if (sr->is_master_rule) {
				if (r_table == RT_TABLE_MAIN) {
					uint32_t s_prio = sr->has_prio ? sr->prio : 0U;
					int32_t s_plen = sr->has_suppress_plen ?
							(int32_t)sr->suppress_plen : -1;

					if (lookup_rule_confirmed_absent(cmd_sock, sr->iif,
							&sr->dst, sr->frh_dst_len, s_prio + 1U)) {
						delete_clean_master_single_prefix_rule_counted(cmd_sock,
								sr->iif, &sr->dst, sr->frh_dst_len, s_prio,
								r_table, s_plen, &reconciled_stale_rules);
					}
				}
			} else {
				delete_clean_slave_oif_rule_counted(cmd_sock, sr->oif, r_table,
						&reconciled_stale_rules);
			}
		}
		list_del(&sr->head);
		free(sr);
	}
	close(cmd_sock);
	return status;
}

static int purge_stale_slave_routes(void)
{
	struct stale_slave_route {
		struct list_head head;
		int ifindex;
		uint32_t table;
		struct in6_addr dst;
		uint8_t dst_len;
		uint32_t prio;
	};
	static uint8_t buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	struct list_head stale_routes = LIST_HEAD_INIT(stale_routes);
	struct stale_slave_route *sr, *tmp;
	uint32_t seq = next_rtnl_seq();
	int status = 0;
	struct {
		struct nlmsghdr nh;
		struct rtmsg rtm;
	} req = {
		.nh = {
			.nlmsg_len = sizeof(req),
			.nlmsg_type = RTM_GETROUTE,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			.nlmsg_seq = seq,
		},
		.rtm = {.rtm_family = AF_INET6},
	};

	if (send(rtnl_event.socket, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
		rdx_err("Failed to request IPv6 route reconciliation dump: %s",
				strerror(errno));
		return -1;
	}

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), 0);
		bool done = false;

		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			rdx_err("Failed to read IPv6 route reconciliation dump: %s",
					strerror(errno));
			status = -1;
			break;
		}

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				continue;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0) {
						rdx_err("IPv6 route reconciliation dump failed: %s",
								strerror(-err->error));
						status = -1;
					}
				} else {
					status = -1;
				}
				continue;
			}
			if (nh->nlmsg_type != RTM_NEWROUTE ||
					NLMSG_PAYLOAD(nh, 0) < sizeof(struct rtmsg))
				continue;

			const struct rtmsg *rtm = NLMSG_DATA(nh);
			if (rtm->rtm_family != AF_INET6 ||
					rtm->rtm_protocol != RTPROT_RELAYDX ||
					rtm->rtm_src_len != 0 ||
					rtm->rtm_type != RTN_UNICAST ||
					(rtm->rtm_flags & RTM_F_CLONED) ||
					rtm->rtm_dst_len == 0 || rtm->rtm_dst_len > 128)
				continue;

			uint32_t table = rtm->rtm_table;
			uint32_t oif = 0;
			uint32_t prio = 0;
			struct in6_addr dst = IN6ADDR_ANY_INIT;
			bool has_dst = false;
			bool has_gw = false;
			ssize_t alen = NLMSG_PAYLOAD(nh, sizeof(*rtm));

			for (struct rtattr *rta =
					(struct rtattr *)(((uint8_t *)rtm) + sizeof(*rtm));
					RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
				if (rta->rta_type == RTA_TABLE &&
						RTA_PAYLOAD(rta) >= sizeof(table))
					memcpy(&table, RTA_DATA(rta), sizeof(table));
				else if (rta->rta_type == RTA_OIF &&
						RTA_PAYLOAD(rta) >= sizeof(oif))
					memcpy(&oif, RTA_DATA(rta), sizeof(oif));
				else if (rta->rta_type == RTA_PRIORITY &&
						RTA_PAYLOAD(rta) >= sizeof(prio))
					memcpy(&prio, RTA_DATA(rta), sizeof(prio));
				else if (rta->rta_type == RTA_DST &&
						RTA_PAYLOAD(rta) >= sizeof(dst)) {
					memcpy(&dst, RTA_DATA(rta), sizeof(dst));
					has_dst = true;
				} else if (rta->rta_type == RTA_GATEWAY &&
						RTA_PAYLOAD(rta) >= sizeof(struct in6_addr)) {
					has_gw = true;
				}
			}

			bool stale_probe_route = (table == NDP_SLAVE_ROUTE_TABLE ||
					table == NDP_SLAVE_EXT_ROUTE_TABLE) &&
					rtm->rtm_dst_len < 128;
			bool stale_host_route = (table == RT_TABLE_MAIN &&
					rtm->rtm_dst_len == 128 && !has_gw);

			if ((stale_probe_route || stale_host_route) && has_dst && oif > 0) {
				bool dup = false;

				list_for_each_entry(tmp, &stale_routes, head) {
					if (tmp->ifindex == (int)oif && tmp->table == table &&
							tmp->dst_len == rtm->rtm_dst_len &&
							tmp->prio == prio &&
							IN6_ARE_ADDR_EQUAL(&tmp->dst, &dst)) {
						dup = true;
						break;
					}
				}
				if (!dup) {
					sr = calloc(1, sizeof(*sr));
					if (!sr)
						continue;
					sr->ifindex = (int)oif;
					sr->table = table;
					sr->dst = dst;
					sr->dst_len = rtm->rtm_dst_len;
					sr->prio = prio;
					list_add_tail(&sr->head, &stale_routes);
				}
			}
		}
		if (done)
			break;
	}

	list_for_each_entry_safe(sr, tmp, &stale_routes, head) {
		if (status == 0) {
			if (send_slave_prefix_route(rtnl_event.socket, sr->ifindex,
					sr->table, &sr->dst, sr->dst_len, sr->prio, 0,
					false) == 0)
				reconciled_stale_routes++;
		}
		list_del(&sr->head);
		free(sr);
	}
	return status;
}

static int pre_scan_slave_addrs(void)
{
	static uint8_t buf[32768] __attribute__((aligned(NLMSG_ALIGNTO)));
	uint32_t seq = next_rtnl_seq();
	struct {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
	} req = {
		.nh = {
			.nlmsg_len = sizeof(req),
			.nlmsg_type = RTM_GETADDR,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			.nlmsg_seq = seq,
		},
		.ifa = {.ifa_family = AF_INET6},
	};

	if (send(rtnl_event.socket, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
		rdx_err("Failed to request downstream IPv6 address scan: %s",
				strerror(errno));
		return -1;
	}

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), 0);
		bool done = false;
		int status = 0;

		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			rdx_err("Failed to read downstream IPv6 address scan: %s",
					strerror(errno));
			return -1;
		}

		size_t rem = (size_t)len;
		for (struct nlmsghdr *nh = (struct nlmsghdr *)buf;
				NLMSG_OK(nh, rem); nh = NLMSG_NEXT(nh, rem)) {
			if (nh->nlmsg_seq != seq)
				continue;
			if (nh->nlmsg_type == NLMSG_DONE) {
				done = true;
				continue;
			}
			if (nh->nlmsg_type == NLMSG_ERROR) {
				done = true;
				if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
					const struct nlmsgerr *err = NLMSG_DATA(nh);
					if (err->error < 0) {
						rdx_err("Downstream IPv6 address scan failed: %s",
								strerror(-err->error));
						status = -1;
					}
				} else {
					status = -1;
				}
				continue;
			}
			if (nh->nlmsg_type != RTM_NEWADDR ||
					NLMSG_PAYLOAD(nh, 0) < sizeof(struct ifaddrmsg))
				continue;

			const struct ifaddrmsg *ifa = NLMSG_DATA(nh);
			if (ifa->ifa_family != AF_INET6)
				continue;

			const struct in6_addr *addr = NULL;
			const struct in6_addr *local_addr = NULL;
			uint8_t addr_proto = 0;
			ssize_t alen = NLMSG_PAYLOAD(nh, sizeof(*ifa));

			for (struct rtattr *rta =
					(struct rtattr *)(((uint8_t *)ifa) + sizeof(*ifa));
					RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
				if (rta->rta_type == IFA_ADDRESS &&
						RTA_PAYLOAD(rta) >= sizeof(*addr))
					addr = RTA_DATA(rta);
				else if (rta->rta_type == IFA_LOCAL &&
						RTA_PAYLOAD(rta) >= sizeof(*local_addr))
					local_addr = RTA_DATA(rta);
				else if (rta->rta_type == RELAYDX_IFA_PROTO &&
						RTA_PAYLOAD(rta) >= sizeof(addr_proto)) {
					addr_proto = *(const uint8_t *)RTA_DATA(rta);
					kernel_has_ifa_proto = true;
				}
			}

			bool is_cfg_slave = is_configured_slave_ifindex((int)ifa->ifa_index);

			if (!is_cfg_slave && addr_proto != RTPROT_RELAYDX)
				continue;

			const struct in6_addr *own_addr = local_addr ? local_addr : addr;
			if (!own_addr || IN6_IS_ADDR_LINKLOCAL(own_addr) ||
					IN6_IS_ADDR_MULTICAST(own_addr))
				continue;

			if (addr_proto == RTPROT_RELAYDX) {
				bool has_peer = local_addr && addr &&
						!IN6_ARE_ADDR_EQUAL(local_addr, addr);
				uint8_t plen = has_peer ? 128 : ifa->ifa_prefixlen;
				struct mirrored_slave_addr *entry = NULL, *iter;

				/*
				 * If a leftover proto 169 mirrored address sits on an interface
				 * that is no longer a configured -d (including the current -u
				 * when upstream and downstream were swapped after SIGKILL),
				 * delete it immediately before RTM_GETADDR imports upstream
				 * addresses.
				 */
				if (!is_cfg_slave) {
					struct relayd_interface *oiface =
							relayd_get_interface_by_index((int)ifa->ifa_index);

					if (send_mirrored_deladdr(rtnl_event.socket,
							(int)ifa->ifa_index, own_addr, plen) == 0)
						reconciled_stale_addrs++;
					if (oiface)
						oiface->global6_cached = false;
					continue;
				}

				list_for_each_entry(iter, &mirrored_addrs, head) {
					if (iter->ifindex == (int)ifa->ifa_index &&
							IN6_ARE_ADDR_EQUAL(&iter->addr, own_addr)) {
						entry = iter;
						break;
					}
				}
				if (!entry) {
					entry = calloc(1, sizeof(*entry));
					if (!entry)
						continue;
					entry->ifindex = (int)ifa->ifa_index;
					entry->addr = *own_addr;
					list_add_tail(&entry->head, &mirrored_addrs);
				}
				entry->addr_prefixlen = plen;
				entry->addr_installed = true;
				entry->stale = true;
			} else {
				record_foreign_slave_addr((int)ifa->ifa_index, own_addr, true);
			}
		}
		if (done)
			return status;
	}
}

static void sweep_stale_mirrored_addrs(void)
{
	struct mirrored_slave_addr *entry, *tmp;

	list_for_each_entry_safe(entry, tmp, &mirrored_addrs, head) {
		if (!entry->stale)
			continue;
		if (entry->addr_installed) {
			if (send_mirrored_deladdr(rtnl_event.socket, entry->ifindex,
					&entry->addr, entry->addr_prefixlen) == 0)
				reconciled_stale_addrs++;
		}
		list_del(&entry->head);
		free(entry);
	}
	if (reconciled_stale_rules || reconciled_stale_routes ||
			reconciled_stale_addrs) {
		rdx_info("Reconciled stale IPv6 NDP state (%zu FIB rules, %zu routes, "
				"%zu mirrored addresses)",
				reconciled_stale_rules, reconciled_stale_routes,
				reconciled_stale_addrs);
		reconciled_stale_rules = 0;
		reconciled_stale_routes = 0;
		reconciled_stale_addrs = 0;
	}
}


static int purge_all_stale_ndp_state(void)
{
	struct foreign_slave_addr *f, *ftmp;
	int temp_cmd_sock = -1;
	int status = 0;

	if (rtnl_cmd_socket < 0) {
		temp_cmd_sock = relayd_open_rtnl_socket();
		if (temp_cmd_sock >= 0)
			rtnl_cmd_socket = temp_cmd_sock;
	}
	if (purge_stale_ndp_rules() < 0 ||
			purge_stale_slave_routes() < 0 ||
			pre_scan_slave_addrs() < 0)
		status = -1;
	sweep_stale_mirrored_addrs();
	if (temp_cmd_sock >= 0) {
		close(temp_cmd_sock);
		rtnl_cmd_socket = -1;
	}
	list_for_each_entry_safe(f, ftmp, &foreign_slave_addrs, head) {
		list_del(&f->head);
		free(f);
	}
	return status;
}

void relayd_cleanup_stale_ndp_state(const struct relayd_config *relayd_config)
{
	int saved_sock = rtnl_event.socket;
	const struct relayd_config *saved_cfg = config;
	int sock = relayd_open_rtnl_socket();

	if (sock < 0)
		return;
	config = relayd_config;
	rtnl_event.socket = sock;
	purge_all_stale_ndp_state();
	close(sock);
	rtnl_event.socket = saved_sock;
	config = saved_cfg;
}


// Initialize NDP-proxy
int init_ndp_proxy(const struct relayd_config *relayd_config)
{
	config = relayd_config;
	if (config->slavecount < 1) {
		relayd_cleanup_stale_ndp_state(relayd_config);
		config = NULL;
		return 0;
	}

	// Setup netlink socket
	if ((rtnl_event.socket = relayd_open_rtnl_socket()) < 0) {
		config = NULL;
		return -1;
	}

	// Receive netlink neighbor and ip-address events
	uint32_t group = RTNLGRP_IPV6_IFADDR;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));
	group = RTNLGRP_IPV6_ROUTE;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));

	// Test if disabled: reconcile any leftover proto 169 rules, routes, and
	// mirrored addresses from an earlier SIGKILLed NDP-enabled run first
	if (!config->enable_ndp_relay) {
		if (purge_all_stale_ndp_state() < 0 ||
				rtnl_sync_dump(RTM_GETADDR, "address") < 0)
			goto error;
		rtnl_drain_pending();
		if (relayd_register_event(&rtnl_event) < 0)
			goto error;
		return 0;
	}

	for (size_t i = 0; i < config->static_ndp_len; ++i) {
		struct ndp_neighbor *n = calloc(1, sizeof(*n));
		if (!n)
			goto error;
		n->static_entry = true;
		n->timeout = 0;

		char ipbuf[INET6_ADDRSTRLEN];
		char iface[16];
		unsigned int prefix;

		if (sscanf(config->static_ndp[i], "%45[^/]/%u:%15s", ipbuf, &prefix, iface) < 3
				|| prefix > 128 || inet_pton(AF_INET6, ipbuf, &n->addr) != 1 ||
				!(n->iface = relayd_get_interface_by_name(iface))) {
			rdx_err("Invalid static NDP-prefix %s", config->static_ndp[i]);
			free(n);
			goto error;
		}
		n->len = (uint8_t)prefix;

		list_add(&n->head, &neighbors);
		++neighbor_count;
	}

	// Create socket for intercepting NDP
	int sock = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
			htons(ETH_P_ALL)); // ETH_P_ALL for ingress + egress
	if (sock < 0) {
		rdx_err("Unable to open packet socket: %s", strerror(errno));
		goto error;
	}

	if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER,
			&bpf_prog, sizeof(bpf_prog))) {
		rdx_err("Failed to set BPF: %s", strerror(errno));
		close(sock);
		goto error;
	}


	struct packet_mreq mreq = {config->master.ifindex,
			PACKET_MR_ALLMULTI, ETH_ALEN, {0}};
	setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
			&mreq, sizeof(mreq));

	for (size_t i = 0; i < config->slavecount; ++i) {
		mreq.mr_ifindex = config->slaves[i].ifindex;
		setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
				&mreq, sizeof(mreq));
	}

	ndp_event_solicit.socket = sock;
	if (relayd_register_event(&ndp_event_solicit) < 0)
		goto error;

	// Open ICMPv6 socket
	ping_socket = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
	if (ping_socket < 0) {
		rdx_err("Unable to open ICMPv6 socket: %s", strerror(errno));
		goto error;
	}

	uint32_t mark = NDP_SOCKET_MARK;
	if (setsockopt(ping_socket, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) {
		rdx_err("Unable to mark NDP socket: %s", strerror(errno));
		goto error;
	}

	int val = 2;
	setsockopt(ping_socket, IPPROTO_RAW, IPV6_CHECKSUM, &val, sizeof(val));

	// This is required by RFC 4861
	val = 255;
	setsockopt(ping_socket, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
			&val, sizeof(val));
	setsockopt(ping_socket, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
			&val, sizeof(val));

	// Filter all packages, we only want to send
	struct icmp6_filter filt;
	ICMP6_FILTER_SETBLOCKALL(&filt);
	setsockopt(ping_socket, IPPROTO_ICMPV6, ICMP6_FILTER,
			&filt, sizeof(filt));


	// Netlink socket, continued...
	group = RTNLGRP_NEIGH;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));

	if ((rtnl_cmd_socket = relayd_open_rtnl_socket()) < 0) {
		rdx_err("Unable to open NDP command netlink socket: %s",
				strerror(errno));
		goto error;
	}

	// Reconcile leftover FIB rules, downstream routes/addresses, and synthesize
	// initial address and neighbor events sequentially
	if (purge_stale_ndp_rules() < 0 ||
			purge_stale_slave_routes() < 0)
		goto error;

	group = RTNLGRP_IPV6_RULE;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));

	for (size_t i = 0; i < config->slavecount; ++i) {
		const char *sname = config->slaves[i].ifname;
		uint32_t stable = config->slaves[i].external ?
				NDP_SLAVE_EXT_ROUTE_TABLE : NDP_SLAVE_ROUTE_TABLE;
		struct slave_oif_rule *sr = calloc(1, sizeof(*sr));

		if (!sr)
			goto error;
		sr->ifindex = config->slaves[i].ifindex;
		sr->table = stable;
		memcpy(sr->ifname, sname, strnlen(sname, IFNAMSIZ - 1));
		list_add_tail(&sr->head, &slave_oif_rules);
		sync_slave_oif_rule(sr, false);
	}

	if (pre_scan_slave_addrs() < 0 ||
			rtnl_sync_dump(RTM_GETADDR, "address") < 0)
		goto error;
	sweep_stale_mirrored_addrs();
	if (rtnl_sync_dump(RTM_GETNEIGH, "neighbor") < 0)
		goto error;

	slave_rules_ready = true;
	sync_pending_slave_oif_rules();
	master_rules_ready = true;
	sync_all_master_prefix_rules();

	rtnl_drain_pending();
	ndp_init_complete = true;
	probe_all_slave_ll_iids();
	if (relayd_register_event(&rtnl_event) < 0)
		goto error;

	return 0;

error:
	deinit_ndp_proxy();
	return -1;
}


// Deinitialize NDP proxy
void deinit_ndp_proxy(void)
{
	ndp_init_complete = false;
	slave_rules_ready = false;
	master_rules_ready = false;
	reconciled_stale_rules = 0;
	reconciled_stale_routes = 0;
	reconciled_stale_addrs = 0;
	while (!list_empty(&master_prefix_rules)) {
		struct master_prefix_rule *mr = list_first_entry(&master_prefix_rules,
				struct master_prefix_rule, head);

		withdraw_master_prefix_rules(rtnl_cmd_socket, mr->ifname, &mr->prefix,
				mr->prefixlen, &mr->suppress_owned, &mr->lookup_owned);
		free_master_prefix_rule(mr);
	}
	while (!list_empty(&neighbors)) {
		struct ndp_neighbor *neighbor = list_first_entry(&neighbors,
				struct ndp_neighbor, head);
		free_neighbor(neighbor);
	}
	while (!list_empty(&mirrored_addrs)) {
		struct mirrored_slave_addr *entry = list_first_entry(&mirrored_addrs,
				struct mirrored_slave_addr, head);
		int ifindex = entry->ifindex;
		struct in6_addr addr = entry->addr;
		uint8_t addr_plen = entry->addr_prefixlen;

		sync_mirrored_slave_addr(rtnl_event.socket, ifindex, &addr, addr_plen,
				NULL, 0, RT_SCOPE_UNIVERSE, 0, NULL, false);
	}
	while (!list_empty(&foreign_slave_addrs)) {
		struct foreign_slave_addr *f = list_first_entry(&foreign_slave_addrs,
				struct foreign_slave_addr, head);
		list_del(&f->head);
		free(f);
	}
	while (!list_empty(&slave_ll_iids)) {
		struct slave_ll_iid *item = list_first_entry(&slave_ll_iids,
				struct slave_ll_iid, head);
		list_del(&item->head);
		free(item);
	}
	slave_ll_iid_count = 0;
	while (!list_empty(&slave_oif_rules)) {
		struct slave_oif_rule *sr = list_first_entry(&slave_oif_rules,
				struct slave_oif_rule, head);

		uloop_timeout_cancel(&sr->route_heal_timer);
		if (sr->owned)
			delete_clean_slave_oif_rule(rtnl_cmd_socket, sr->ifname,
					sr->table);
		list_del(&sr->head);
		free(sr);
	}
	if (ping_socket >= 0) {
		close(ping_socket);
		ping_socket = -1;
	}
	if (rtnl_cmd_socket >= 0) {
		close(rtnl_cmd_socket);
		rtnl_cmd_socket = -1;
	}
	if (ndp_event_solicit.socket >= 0)
		relayd_unregister_event(&ndp_event_solicit);
	if (rtnl_event.socket >= 0)
		relayd_unregister_event(&rtnl_event);
	config = NULL;
}


static time_t ndp_monotonic_time(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

static bool ndp_elapsed(time_t now, time_t since, time_t interval)
{
	return now < since || (now - since) >= interval;
}

/*
 * Echo probes need a global source address on the egress interface, otherwise
 * the kernel fails them with ENETUNREACH. The answer is cached per interface
 * and invalidated by address events in handle_rtnetlink().
 */
static bool iface_has_global6(struct relayd_interface *iface)
{
	if (iface->ifindex <= 0)
		return false;
	if (!iface->global6_cached) {
		struct relayd_ipaddr probe_ip;

		iface->has_global6 = relayd_get_interface_addresses(iface->ifindex,
				&probe_ip, 1) >= 1;
		iface->global6_cached = true;
	}
	return iface->has_global6;
}

// Send an ICMP-ECHO. This is less for actually pinging but for the
// neighbor cache to be kept up-to-date.
static ssize_t ping6(struct in6_addr *addr,
		const struct relayd_interface *iface)
{
	struct sockaddr_in6 dest = {AF_INET6, 0, 0, *addr, 0};
	struct icmp6_hdr echo = {.icmp6_type = ICMP6_ECHO_REQUEST};
	struct iovec iov = {&echo, sizeof(echo)};
	bool check_slave_rule = slave_rules_ready && config && iface &&
			iface != &config->master;
	bool was_installed = false;
	ssize_t sent;

	if (check_slave_rule &&
			!ensure_slave_probe_route_ready(iface->ifindex, addr,
					&was_installed)) {
		errno = EAGAIN;
		return -1;
	}

	// Linux seems to not honor IPV6_PKTINFO on raw-sockets, so work around
	setsockopt(ping_socket, SOL_SOCKET, SO_BINDTODEVICE,
			iface->ifname, strlen(iface->ifname) + 1);
	sent = relayd_forward_packet(ping_socket, &dest, &iov, 1, iface);
	if (sent < 0 && check_slave_rule && was_installed &&
			(errno == ENETUNREACH || errno == EHOSTUNREACH) &&
			(heal_slave_oif_rule_after_unreach(iface->ifindex) ||
			 restore_slave_routes_covering_target(iface->ifindex, addr)) &&
			slave_probe_resolves_onlink(rtnl_cmd_socket, iface->ifindex, addr))
		sent = relayd_forward_packet(ping_socket, &dest, &iov, 1, iface);
	return sent;
}


// Handle solicitations
static void handle_solicit(void *addr, void *data, size_t len,
		struct relayd_interface *iface)
{
	struct ip6_hdr *ip6;
	struct nd_neighbor_solicit *req;
	struct sockaddr_ll *ll = addr;
	bool ns_is_dad;

	if (!iface || len < sizeof(*ip6) + sizeof(*req))
		return;
	ip6 = data;
	req = (struct nd_neighbor_solicit *)&ip6[1];
	if ((ip6->ip6_vfc & 0xf0) != 0x60 || ip6->ip6_hlim != 255 ||
			req->nd_ns_hdr.icmp6_code != 0)
		return;
	ns_is_dad = IN6_IS_ADDR_UNSPECIFIED(&ip6->ip6_src);

	// Don't forward any non-DAD solicitation for external ifaces
	// TODO: check if we should even forward DADs for them
	if (iface->external && !ns_is_dad)
		return;

	if (IN6_IS_ADDR_UNSPECIFIED(&req->nd_ns_target) ||
			IN6_IS_ADDR_LINKLOCAL(&req->nd_ns_target) ||
			IN6_IS_ADDR_LOOPBACK(&req->nd_ns_target) ||
			IN6_IS_ADDR_MULTICAST(&req->nd_ns_target))
		return; // Invalid target

	char ipbuf[INET6_ADDRSTRLEN] = "";
	if (rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_TRACE)) {
		inet_ntop(AF_INET6, &req->nd_ns_target, ipbuf, sizeof(ipbuf));
		rdx_trace("Got a NS for %s", ipbuf);
	}

	uint8_t mac[6];
	relayd_get_interface_mac(iface->ifname, mac);
	if (!memcmp(ll->sll_addr, mac, sizeof(mac)) &&
			ll->sll_pkttype != PACKET_OUTGOING)
		return; // Looped back

	/*
	 * Outgoing DAD probes (ip6_src == ::) are link-scoped kernel checks for
	 * the local interface itself (mirrored downstream addresses run their own
	 * DAD on -d); do not self-answer or turn them into ping6 echo probes.
	 */
	if (ns_is_dad && ll->sll_pkttype == PACKET_OUTGOING)
		return;

	/*
	 * Drain any pending RTNL address/neighbor events from the same epoll tick
	 * so new upstream SLAAC prefixes are already in table 16900 before probing.
	 */
	rtnl_drain_pending();

	time_t now = ndp_monotonic_time();

	struct ndp_neighbor *n = find_neighbor(&req->nd_ns_target, false);
	if (n && (n->iface || !ndp_elapsed(now, n->timeout, 5))) {
		if (ll->sll_pkttype == PACKET_OUTGOING)
			return;
		if (rdx_log_enabled(RDX_SUBSYS_NDP6, RDX_LOG_TRACE)) {
			if (!ipbuf[0])
				inet_ntop(AF_INET6, &req->nd_ns_target, ipbuf, sizeof(ipbuf));
			rdx_trace("%s is on %s", ipbuf,
					(n->iface) ? n->iface->ifname : "<pending>");
		}
		if (!n->iface || n->iface == iface)
			return;

		// Found on other interface, answer with advertisement
		struct {
			struct nd_neighbor_advert body;
			struct nd_opt_hdr opt_ll_hdr;
			uint8_t mac[6];
		} advert = {
			.body = {
				.nd_na_hdr = {ND_NEIGHBOR_ADVERT,
					0, 0, {{0}}},
				.nd_na_target = req->nd_ns_target,
			},
			.opt_ll_hdr = {ND_OPT_TARGET_LINKADDR, 1},
		};

		memcpy(advert.mac, mac, sizeof(advert.mac));
		advert.body.nd_na_flags_reserved = ND_NA_FLAG_ROUTER |
				ND_NA_FLAG_SOLICITED;

		struct sockaddr_in6 dest = {AF_INET6, 0, 0, ALL_IPV6_NODES, 0};
		if (!ns_is_dad) // If not DAD, then unicast to source
			dest.sin6_addr = ip6->ip6_src;

		// Linux seems to not honor IPV6_PKTINFO on raw-sockets, so work around
		setsockopt(ping_socket, SOL_SOCKET, SO_BINDTODEVICE,
					iface->ifname, strlen(iface->ifname) + 1);
		struct iovec iov = {&advert, sizeof(advert)};
		relayd_forward_packet(ping_socket, &dest, &iov, 1, iface);
	} else {
		// Send echo to all other interfaces to see where target is on
		// This will trigger neighbor discovery which is what we want.
		// We will observe the neighbor cache to see results.

		size_t sent = 0;
		bool from_local_slave_ns = (!ns_is_dad &&
				ll->sll_pkttype == PACKET_OUTGOING &&
				iface != &config->master);
		/* config is const here, but master lives in the mutable global config */
		struct relayd_interface *master =
				(struct relayd_interface *)&config->master;
		if (!from_local_slave_ns && iface != master &&
				iface_has_global6(master) &&
				ping6(&req->nd_ns_target, master) > 0)
			++sent;

		for (size_t i = 0; i < config->slavecount; ++i) {
			if ((!ns_is_dad || config->slaves[i].external == false)
					&& (!from_local_slave_ns ||
							config->slaves[i].external == false)
					&& iface != &config->slaves[i]
					&& (iface_has_global6(&config->slaves[i]) ||
							iface_has_global6(master))
					&& ping6(&req->nd_ns_target, &config->slaves[i]) > 0)
				++sent;
		}

		if (sent > 0) // Sent a ping, add pending neighbor entry
			modify_neighbor(&req->nd_ns_target, NULL, true);
	}
}


void relayd_setup_route(const struct in6_addr *addr, int prefixlen,
		const struct relayd_interface *iface, const struct in6_addr *gw, bool add)
{
	struct req {
		struct nlmsghdr nh;
		struct rtmsg rtm;
		struct rtattr rta_dst;
		struct in6_addr dst_addr;
		struct rtattr rta_oif;
		uint32_t ifindex;
		struct rtattr rta_table;
		uint32_t table;
		struct rtattr rta_gw;
		struct in6_addr gw;
	} req = {
		{sizeof(req), 0, NLM_F_REQUEST | NLM_F_ACK, next_rtnl_seq(), 0},
		{AF_INET6, prefixlen, 0, 0, 0, 0, 0, 0, 0},
		{sizeof(struct rtattr) + sizeof(struct in6_addr), RTA_DST},
		*addr,
		{sizeof(struct rtattr) + sizeof(uint32_t), RTA_OIF},
		iface->ifindex,
		{sizeof(struct rtattr) + sizeof(uint32_t), RTA_TABLE},
		RT_TABLE_MAIN,
		{sizeof(struct rtattr) + sizeof(struct in6_addr), RTA_GATEWAY},
		IN6ADDR_ANY_INIT,
	};

	if (gw)
		req.gw = *gw;

	req.rtm.rtm_protocol = (gw) ? RTPROT_BOOT : RTPROT_RELAYDX;
	if (add) {
		req.nh.nlmsg_type = RTM_NEWROUTE;
		req.nh.nlmsg_flags |= gw ? (NLM_F_CREATE | NLM_F_REPLACE) : NLM_F_CREATE;
		req.rtm.rtm_scope = (gw) ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK;
		req.rtm.rtm_type = RTN_UNICAST;
	} else {
		req.nh.nlmsg_type = RTM_DELROUTE;
		req.rtm.rtm_scope = RT_SCOPE_NOWHERE;
	}

	size_t reqlen = (gw) ? sizeof(req) : offsetof(struct req, rta_gw);
	req.nh.nlmsg_len = reqlen;
	send(rtnl_event.socket, &req, reqlen, MSG_DONTWAIT);
}

// Use rtnetlink to modify kernel routes
static void setup_route(struct in6_addr *addr, struct relayd_interface *iface,
		bool add)
{
	enum rdx_log_level lvl = iface ? RDX_LOG_DEBUG : RDX_LOG_TRACE;

	if (rdx_log_enabled(RDX_SUBSYS_NDP6, lvl)) {
		char namebuf[INET6_ADDRSTRLEN];

		inet_ntop(AF_INET6, addr, namebuf, sizeof(namebuf));
		rdx_log_emit(RDX_SUBSYS_NDP6, lvl, "%s about %s on %s",
				(add) ? "Learned" : "Forgot", namebuf,
				(iface) ? iface->ifname : "<pending>");
	}

	if (!iface || !config->enable_route_learning)
		return;

	relayd_setup_route(addr, 128, iface, NULL, add);
}

static void free_neighbor(struct ndp_neighbor *n)
{
	if (!n->static_entry)
		setup_route(&n->addr, n->iface, false);
	list_del(&n->head);
	free(n);
	--neighbor_count;
}


static bool match_neighbor(struct ndp_neighbor *n, struct in6_addr *addr)
{
	if (n->len == 0)
		return true;
	if (n->len <= 32)
		return ntohl(n->addr.s6_addr32[0]) >> (32 - n->len) ==
				ntohl(addr->s6_addr32[0]) >> (32 - n->len);

	if (n->addr.s6_addr32[0] != addr->s6_addr32[0])
		return false;

	if (n->len <= 64)
		return ntohl(n->addr.s6_addr32[1]) >> (64 - n->len) ==
				ntohl(addr->s6_addr32[1]) >> (64 - n->len);

	if (n->addr.s6_addr32[1] != addr->s6_addr32[1])
		return false;

	if (n->len <= 96)
		return ntohl(n->addr.s6_addr32[2]) >> (96 - n->len) ==
				ntohl(addr->s6_addr32[2]) >> (96 - n->len);

	if (n->addr.s6_addr32[2] != addr->s6_addr32[2])
		return false;

	return ntohl(n->addr.s6_addr32[3]) >> (128 - n->len) ==
			ntohl(addr->s6_addr32[3]) >> (128 - n->len);
}


static struct ndp_neighbor* find_neighbor(struct in6_addr *addr, bool strict)
{
	time_t now = ndp_monotonic_time();
	struct ndp_neighbor *n, *e;
	list_for_each_entry_safe(n, e, &neighbors, head) {
		if ((!strict && match_neighbor(n, addr)) ||
				(n->len == 128 && IN6_ARE_ADDR_EQUAL(&n->addr, addr)))
			return n;

		if (!n->iface && ndp_elapsed(now, n->timeout, 5))
			free_neighbor(n);
	}
	return NULL;
}


// Modified our own neighbor-entries
static void modify_neighbor(struct in6_addr *addr,
		struct relayd_interface *iface, bool add)
{
	if (!addr || (void*)addr == (void*)iface)
		return;

	struct ndp_neighbor *n = find_neighbor(addr, true);
	if (!add) { // Delete action
		if (n && !n->static_entry && n->iface && n->iface == iface)
			free_neighbor(n);
	} else if (!n) { // No entry yet, add one if possible
		if (neighbor_count >= NDP_MAX_NEIGHBORS ||
				!(n = calloc(1, sizeof(*n))))
			return;

		n->len = 128;
		n->addr = *addr;
		n->iface = iface;
		if (!n->iface)
			n->timeout = ndp_monotonic_time();
		list_add(&n->head, &neighbors);
		++neighbor_count;
		setup_route(addr, n->iface, add);
	} else if (n->iface == iface) {
		if (!n->iface)
			n->timeout = ndp_monotonic_time();
	} else if (iface && (!n->iface ||
			(!iface->external && n->iface->external))) {
		setup_route(addr, n->iface, false);
		n->iface = iface;
		setup_route(addr, n->iface, add);
	}
	// TODO: In case a host switches interfaces we might want
	// to set its old neighbor entry to NUD_STALE and ping it
	// on the old interface to confirm if the MACs match.
}


// Handler for neighbor cache entries from the kernel. This is our source
// to learn and unlearn hosts on interfaces.
static void handle_rtnetlink(_unused void *addr, void *data, size_t len,
		_unused struct relayd_interface *iface)
{
	for (struct nlmsghdr *nh = data; NLMSG_OK(nh, len);
			nh = NLMSG_NEXT(nh, len)) {
		if (nh->nlmsg_type == NLMSG_ERROR) {
			if (NLMSG_PAYLOAD(nh, 0) >= sizeof(struct nlmsgerr)) {
				const struct nlmsgerr *err = NLMSG_DATA(nh);
				int code = -err->error;
				if (code > 0 && code != ESRCH && code != ENOENT &&
						code != ENODEV && code != EEXIST &&
						code != EADDRNOTAVAIL) {
					rdx_warn_rl("ndp-netlink",
							"IPv6 NDP netlink operation failed: %s",
							strerror(code));
				}
			}
			continue;
		}

		if (nh->nlmsg_type == RTM_DELRULE) {
			handle_fib_rule_notify(nh);
			continue;
		}

		struct rtmsg *rtm = NLMSG_DATA(nh);
		if (config->enable_router_discovery_server &&
				(nh->nlmsg_type == RTM_NEWROUTE ||
				nh->nlmsg_type == RTM_DELROUTE) &&
				NLMSG_PAYLOAD(nh, 0) >= sizeof(*rtm) &&
				rtm->rtm_dst_len == 0)
			raise(SIGUSR1); // Inform about a change in default route
		if (nh->nlmsg_type == RTM_DELROUTE) {
			handle_route_notify(nh);
			continue;
		}

		struct ndmsg *ndm = NLMSG_DATA(nh);
		struct ifaddrmsg *ifa = NLMSG_DATA(nh);
		if (nh->nlmsg_type != RTM_NEWNEIGH
				&& nh->nlmsg_type != RTM_DELNEIGH
				&& nh->nlmsg_type != RTM_NEWADDR
				&& nh->nlmsg_type != RTM_DELADDR)
			continue; // Unrelated message type
		bool is_addr = (nh->nlmsg_type == RTM_NEWADDR
				|| nh->nlmsg_type == RTM_DELADDR);

		// Family and ifindex are on the same offset for NEIGH and ADDR
		if (NLMSG_PAYLOAD(nh, 0) < sizeof(*ndm)
				|| ndm->ndm_family != AF_INET6)
			continue; //

		// Lookup interface
		struct relayd_interface *iface;
		if (!(iface = relayd_get_interface_by_index(ndm->ndm_ifindex)))
			continue;
		if (is_addr)
			iface->global6_cached = false;

		// Data to retrieve
		size_t rta_offset = (is_addr) ? sizeof(*ifa) : sizeof(*ndm);
		uint16_t atype = (is_addr) ? IFA_ADDRESS : NDA_DST;
		ssize_t alen = NLMSG_PAYLOAD(nh, rta_offset);
		struct in6_addr *addr = NULL;
		struct in6_addr *local_addr = NULL;
		uint32_t addr_flags = is_addr ? ifa->ifa_flags : 0;
		uint8_t addr_proto = 0;
		const struct ifa_cacheinfo *cacheinfo = NULL;

		for (struct rtattr *rta = (void*)(((uint8_t*)ndm) + rta_offset);
				RTA_OK(rta, alen); rta = RTA_NEXT(rta, alen)) {
			if (rta->rta_type == atype &&
					RTA_PAYLOAD(rta) >= sizeof(*addr))
				addr = RTA_DATA(rta);
			else if (is_addr && rta->rta_type == IFA_LOCAL &&
					RTA_PAYLOAD(rta) >= sizeof(*local_addr))
				local_addr = RTA_DATA(rta);
			else if (is_addr && rta->rta_type == IFA_FLAGS &&
					RTA_PAYLOAD(rta) >= sizeof(addr_flags))
				memcpy(&addr_flags, RTA_DATA(rta), sizeof(addr_flags));
			else if (is_addr && rta->rta_type == RELAYDX_IFA_PROTO &&
					RTA_PAYLOAD(rta) >= sizeof(addr_proto)) {
				addr_proto = *(const uint8_t *)RTA_DATA(rta);
				kernel_has_ifa_proto = true;
			}
			else if (is_addr && rta->rta_type == IFA_CACHEINFO &&
					RTA_PAYLOAD(rta) >= sizeof(*cacheinfo))
				cacheinfo = RTA_DATA(rta);
		}

		struct in6_addr *own_addr = (is_addr && local_addr) ? local_addr : addr;

		if (config->enable_ndp_relay && !is_addr && own_addr &&
				IN6_IS_ADDR_LINKLOCAL(own_addr) &&
				iface != &config->master && !iface->external) {
			bool ll_active = (nh->nlmsg_type == RTM_NEWNEIGH &&
					(ndm->ndm_state & (NUD_REACHABLE | NUD_STALE |
					NUD_DELAY | NUD_PROBE | NUD_PERMANENT)));
			bool ll_gone = (nh->nlmsg_type == RTM_DELNEIGH ||
					(nh->nlmsg_type == RTM_NEWNEIGH &&
					(ndm->ndm_state & NUD_FAILED)));

			if (ll_active)
				update_slave_ll_iid(iface, own_addr, true);
			else if (ll_gone)
				update_slave_ll_iid(iface, own_addr, false);
			continue;
		}

		// Address not specified or unrelated
		if (!own_addr || IN6_IS_ADDR_LINKLOCAL(own_addr) ||
				IN6_IS_ADDR_MULTICAST(own_addr))
			continue;
		if (is_addr && iface == &config->master &&
				addr_proto == RTPROT_RELAYDX)
			continue;

		bool has_peer = is_addr && local_addr && addr &&
				!IN6_ARE_ADDR_EQUAL(local_addr, addr);
		uint8_t mirror_plen = is_addr ?
				(has_peer ? 128 : ifa->ifa_prefixlen) : 128;
		bool self_mirrored = config->enable_ndp_relay && is_addr &&
				iface != &config->master &&
				(kernel_has_ifa_proto ? (addr_proto == RTPROT_RELAYDX) :
				is_mirrored_slave_addr(iface->ifindex, own_addr));

		if (config->enable_ndp_relay && is_addr &&
				iface != &config->master && !self_mirrored) {
			bool foreign_add = (nh->nlmsg_type == RTM_NEWADDR);

			record_foreign_slave_addr(iface->ifindex, own_addr, foreign_add);
			if (foreign_add)
				relinquish_mirrored_slave_addr(iface->ifindex, own_addr);
		}

		if (self_mirrored && nh->nlmsg_type == RTM_NEWADDR &&
				(addr_flags & IFA_F_DADFAILED)) {
			char dupbuf[INET6_ADDRSTRLEN];

			mark_slave_addr_dad_failed(iface->ifindex, own_addr);
			inet_ntop(AF_INET6, own_addr, dupbuf, sizeof(dupbuf));
			rdx_warn("Duplicate IPv6 address %s detected on downstream %s",
					dupbuf, iface->ifname);
		}

		// Check for states
		bool add;
		if (is_addr)
			add = (nh->nlmsg_type == RTM_NEWADDR &&
					!(addr_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)));
		else
			add = (nh->nlmsg_type == RTM_NEWNEIGH && (ndm->ndm_state &
				(NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE
						| NUD_PERMANENT | NUD_NOARP)));

		if (config->enable_ndp_relay && !self_mirrored)
			modify_neighbor(own_addr, iface, add);

		if (self_mirrored && add && !iface->external && ndp_init_complete) {
			struct mirrored_slave_addr *entry;

			list_for_each_entry(entry, &mirrored_addrs, head) {
				if (!entry->stale && entry->ifindex == iface->ifindex &&
						entry->route_prefixlen == 64 &&
						IN6_ARE_ADDR_EQUAL(&entry->addr, own_addr)) {
					probe_slave_prefix64_ll_iids(iface->ifindex,
							&entry->route_prefix);
					break;
				}
			}
		}

		if (config->enable_ndp_relay && is_addr &&
				iface != &config->master &&
				nh->nlmsg_type == RTM_DELADDR) {
			if (self_mirrored)
				relinquish_mirrored_slave_addr(iface->ifindex, own_addr);
			if (restore_mirrored_slave_addr(rtnl_event.socket,
					iface->ifindex, own_addr) && !self_mirrored) {
				modify_neighbor(own_addr,
						(struct relayd_interface *)&config->master, true);
			}
		}

		if (is_addr && config->enable_router_discovery_server)
			raise(SIGUSR1); // Inform about a change in addresses

		if (is_addr && config->enable_dhcpv6_server)
			iface->pd_reconf = true;

		if (config->enable_ndp_relay && is_addr && iface == &config->master) {
			const struct in6_addr *route_src = (addr &&
					!IN6_IS_ADDR_LINKLOCAL(addr) &&
					!IN6_IS_ADDR_MULTICAST(addr)) ? addr : NULL;

			for (size_t i = 0; i < config->slavecount; ++i) {
				sync_mirrored_slave_addr(rtnl_event.socket,
						config->slaves[i].ifindex, own_addr, mirror_plen,
						route_src, ifa->ifa_prefixlen, ifa->ifa_scope,
						addr_flags, cacheinfo,
						nh->nlmsg_type == RTM_NEWADDR);
			}
		}

		/*
		 * Keep active downstream neighbor entries alive via throttled probes so
		 * idle downstream routers/hosts do not have their learned /128 routes
		 * silently garbage-collected while offline hosts advance to NUD_FAILED.
		 */
		if (config->enable_ndp_relay && !is_addr && add &&
				iface != &config->master && !iface->external &&
				(ndm->ndm_state & NUD_STALE)) {
			struct relayd_interface *master =
					(struct relayd_interface *)&config->master;

			if (iface_has_global6(iface) || iface_has_global6(master)) {
				struct ndp_neighbor *n = find_neighbor(own_addr, true);
				time_t now = ndp_monotonic_time();

				if (n && !n->static_entry && n->iface == iface &&
						(!n->probed || ndp_elapsed(now, n->last_probe,
								NDP_STALE_PROBE_INTERVAL))) {
					if (ping6(own_addr, iface) >= 0) {
						n->probed = true;
						n->last_probe = now;
					}
				}
			}
		}
	}
}
