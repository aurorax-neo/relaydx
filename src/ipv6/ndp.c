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
#include "ra.h"
#include "ndp.h"

#ifndef IFA_F_MANAGETEMPADDR
#define IFA_F_MANAGETEMPADDR 0x100
#endif
#ifndef IFA_F_NOPREFIXROUTE
#define IFA_F_NOPREFIXROUTE 0x200
#endif
#ifndef FRA_OIFNAME
#define FRA_OIFNAME 17
#endif
#ifndef FRA_PROTOCOL
#define FRA_PROTOCOL 21
#endif
#ifndef RTA_EXPIRES
#define RTA_EXPIRES 23
#endif
/* IFA_PROTO is an enum constant (not a macro) in Linux 5.18+ <linux/if_addr.h>. */
#define RELAYDX_IFA_PROTO 11

/*
 * Downstream (-d) mirrored addresses carry IFA_F_NOPREFIXROUTE and IFA_PROTO
 * RTPROT_RELAYDX (169) so the kernel never auto-generates a metric 256 route
 * in RT_TABLE_MAIN and relaydx can distinguish addresses it created from
 * pre-existing administrator addresses across restarts and SIGKILL crashes.
 * On-link routes for SO_BINDTODEVICE NDP probes live in dedicated table 16900
 * behind marked per-downstream rules ahead of main, stamped with
 * RTPROT_RELAYDX (169) and monotonic RTA_EXPIRES deadlines.
 */
#define RTPROT_RELAYDX 169U
#define NDP_SLAVE_ROUTE_TABLE 16900U
#define NDP_SLAVE_RULE_PREF 32765U
#define NDP_SOCKET_MARK 0x524458U
#define NDP_SLAVE_PREFIX_METRIC 2048U


static const struct relayd_config *config = NULL;

static void handle_solicit(void *addr, void *data, size_t len,
		struct relayd_interface *iface);
static void handle_rtnetlink(void *addr, void *data, size_t len,
		struct relayd_interface *iface);
static struct ndp_neighbor* find_neighbor(struct in6_addr *addr, bool strict);
static void free_neighbor(struct ndp_neighbor *neighbor);
static void modify_neighbor(struct in6_addr *addr, struct relayd_interface *iface,
		bool add);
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
static struct list_head mirrored_addrs = LIST_HEAD_INIT(mirrored_addrs);
static struct list_head foreign_slave_addrs = LIST_HEAD_INIT(foreign_slave_addrs);
static bool slave_policy_installed = false;
static bool kernel_has_ifa_proto = false;
static int ping_socket = -1;

static bool is_configured_slave_ifindex(int ifindex)
{
	if (!config || ifindex <= 0)
		return false;
	for (size_t i = 0; i < config->slavecount; ++i) {
		if (config->slaves[i].ifindex == ifindex)
			return true;
	}
	return false;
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

static void send_mirrored_newaddr(int sock, int ifindex,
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

	if (ci) {
		req.ci.ifa_prefered = ci->ifa_prefered;
		req.ci.ifa_valid = ci->ifa_valid;
	}
	req.nh.nlmsg_len = (uint32_t)req_len;
	if (sock >= 0 && ifindex > 0)
		send(sock, &req, req_len, MSG_DONTWAIT);
}

static void send_mirrored_deladdr(int sock, int ifindex,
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

	if (sock >= 0 && ifindex > 0)
		send(sock, &req, sizeof(req), MSG_DONTWAIT);
}

static void send_slave_oif_rule(int sock, const char *ifname, bool add)
{
	struct slave_rule_req {
		struct nlmsghdr nh;
		struct fib_rule_hdr frh;
		struct rtattr rta_prio;
		uint32_t prio;
		struct rtattr rta_mark;
		uint32_t mark;
		struct rtattr rta_table;
		uint32_t table;
		struct rtattr rta_proto;
		uint8_t proto;
		uint8_t proto_pad[3];
		struct rtattr rta_oif;
		char oif[IFNAMSIZ];
	} req;
	size_t slen;
	size_t req_len;

	if (sock < 0 || !ifname || !ifname[0])
		return;
	slen = strnlen(ifname, IFNAMSIZ - 1) + 1;
	memset(&req, 0, sizeof(req));
	req.nh.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
	req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
			(add ? (NLM_F_CREATE | NLM_F_EXCL) : 0);
	req.nh.nlmsg_seq = next_rtnl_seq();
	req.frh.family = AF_INET6;
	req.frh.action = FR_ACT_TO_TBL;
	req.rta_prio.rta_len = sizeof(struct rtattr) + sizeof(uint32_t);
	req.rta_prio.rta_type = FRA_PRIORITY;
	req.prio = NDP_SLAVE_RULE_PREF;
	req.rta_mark.rta_len = sizeof(struct rtattr) + sizeof(uint32_t);
	req.rta_mark.rta_type = FRA_FWMARK;
	req.mark = NDP_SOCKET_MARK;
	req.rta_table.rta_len = sizeof(struct rtattr) + sizeof(uint32_t);
	req.rta_table.rta_type = FRA_TABLE;
	req.table = NDP_SLAVE_ROUTE_TABLE;
	req.rta_proto.rta_len = sizeof(struct rtattr) + sizeof(uint8_t);
	req.rta_proto.rta_type = FRA_PROTOCOL;
	req.proto = RTPROT_RELAYDX;
	req.rta_oif.rta_len = (uint16_t)(sizeof(struct rtattr) + slen);
	req.rta_oif.rta_type = FRA_OIFNAME;
	memcpy(req.oif, ifname, slen - 1);
	req_len = NLMSG_ALIGN(offsetof(struct slave_rule_req, oif) + slen);
	req.nh.nlmsg_len = (uint32_t)req_len;
	send(sock, &req, req_len, MSG_DONTWAIT);
}

static void send_slave_prefix_route(int sock, int ifindex,
		const struct in6_addr *prefix, uint8_t prefixlen, uint32_t metric,
		uint32_t valid_lft, bool add)
{
	struct slave_route_req {
		struct nlmsghdr nh;
		struct rtmsg rtm;
		struct rtattr rta_oif;
		uint32_t ifindex;
		struct rtattr rta_table;
		uint32_t table;
		struct rtattr rta_prio;
		uint32_t prio;
		struct rtattr rta_dst;
		struct in6_addr dst;
		struct rtattr rta_expires;
		uint32_t expires;
	} req = {
		.nh = {
			.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK |
					(add ? (NLM_F_CREATE | NLM_F_APPEND) : 0),
			.nlmsg_seq = next_rtnl_seq(),
		},
		.rtm = {
			.rtm_family = AF_INET6,
			.rtm_dst_len = prefixlen,
			.rtm_table = RT_TABLE_UNSPEC,
			.rtm_protocol = RTPROT_RELAYDX,
			.rtm_scope = add ? RT_SCOPE_LINK : RT_SCOPE_NOWHERE,
			.rtm_type = add ? RTN_UNICAST : 0,
		},
		.rta_oif = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint32_t),
			.rta_type = RTA_OIF,
		},
		.ifindex = (uint32_t)ifindex,
		.rta_table = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint32_t),
			.rta_type = RTA_TABLE,
		},
		.table = NDP_SLAVE_ROUTE_TABLE,
		.rta_prio = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint32_t),
			.rta_type = RTA_PRIORITY,
		},
		.prio = metric ? metric : NDP_SLAVE_PREFIX_METRIC,
		.rta_dst = {
			.rta_len = sizeof(struct rtattr) + sizeof(struct in6_addr),
			.rta_type = RTA_DST,
		},
		.dst = *prefix,
		.rta_expires = {
			.rta_len = sizeof(struct rtattr) + sizeof(uint32_t),
			.rta_type = RTA_EXPIRES,
		},
	};
	bool has_expires = add && valid_lft != 0xffffffffU;
	size_t req_len = has_expires ? sizeof(req) :
			offsetof(struct slave_route_req, rta_expires);

	if (has_expires)
		req.expires = valid_lft ? valid_lft : 1U;
	req.nh.nlmsg_len = (uint32_t)req_len;
	if (sock >= 0 && ifindex > 0 && prefixlen > 0)
		send(sock, &req, req_len, MSG_DONTWAIT);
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

static void refresh_slave_prefix_route(int sock, int ifindex,
		const struct in6_addr *prefix, uint8_t route_plen)
{
	struct mirrored_slave_addr *entry;
	struct timespec now;
	uint32_t max_valid = 0;
	bool has_permanent = false;
	bool any = false;

	if (route_plen == 0 || route_plen >= 128)
		return;
	clock_gettime(CLOCK_MONOTONIC, &now);
	list_for_each_entry(entry, &mirrored_addrs, head) {
		if (entry->stale || entry->ifindex != ifindex ||
				entry->route_prefixlen != route_plen ||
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

	send_slave_prefix_route(sock, ifindex, prefix, route_plen,
			NDP_SLAVE_PREFIX_METRIC, 0, false);
	if (any)
		send_slave_prefix_route(sock, ifindex, prefix, route_plen,
				NDP_SLAVE_PREFIX_METRIC,
				has_permanent ? 0xffffffffU : max_valid, true);
}

static void sync_mirrored_slave_addr(int sock, int ifindex,
		const struct in6_addr *own_addr, uint8_t addr_plen,
		const struct in6_addr *raw_prefix_src, uint8_t route_plen,
		uint8_t scope, uint32_t master_flags, const struct ifa_cacheinfo *ci,
		bool add)
{
	struct mirrored_slave_addr *entry = NULL, *iter;
	struct in6_addr route_pfx = IN6ADDR_ANY_INIT;
	bool has_route = (route_plen > 0 && route_plen < 128 &&
			raw_prefix_src != NULL);
	bool dad_failed = (master_flags & IFA_F_DADFAILED) != 0;
	bool addr_ready = !(master_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE));

	if (has_route)
		mask_ipv6_prefix(&route_pfx, raw_prefix_src, route_plen);
	else
		route_plen = 0;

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
			if (was_installed)
				send_mirrored_deladdr(sock, ifindex, own_addr, installed_plen);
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
			if (entry->addr_installed && entry->addr_prefixlen != addr_plen) {
				send_mirrored_deladdr(sock, ifindex, own_addr,
						entry->addr_prefixlen);
				entry->addr_installed = false;
			}
			if (!entry->addr_installed)
				entry->slave_dad_failed = false;
			send_mirrored_newaddr(sock, ifindex, own_addr, addr_plen, scope,
					master_flags, ci, entry->addr_installed);
			entry->addr_prefixlen = addr_plen;
			entry->addr_installed = true;
		} else if (!entry->addr_installed) {
			entry->addr_prefixlen = addr_plen;
		}
	} else if (!entry->addr_installed) {
		entry->addr_prefixlen = addr_plen;
	}
	if (route_plen > 0)
		refresh_slave_prefix_route(sock, ifindex, &route_pfx, route_plen);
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

		send_mirrored_newaddr(sock, ifindex, &entry->addr,
				entry->addr_prefixlen, entry->scope, entry->master_flags,
				ci_ptr, false);
		entry->addr_installed = true;
		siface->global6_cached = false;
		if (entry->route_prefixlen > 0)
			refresh_slave_prefix_route(sock, ifindex, &entry->route_prefix,
					entry->route_prefixlen);
		return true;
	}
	return false;
}

static struct relayd_event ndp_event_solicit = {
	.socket = -1,
	.handle_dgram = handle_solicit,
};
static struct relayd_event rtnl_event = {
	.socket = -1,
	.handle_dgram = handle_rtnetlink,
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
	static uint8_t buf[32768];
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
		syslog(LOG_ERR, "Failed to request initial IPv6 %s dump: %s",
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
			syslog(LOG_ERR, "Failed to read initial IPv6 %s dump: %s",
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
						syslog(LOG_ERR, "Initial IPv6 %s dump failed: %s",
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
	static uint8_t buf[32768];

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), MSG_DONTWAIT);
		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			break;
		}
		if (len == 0)
			break;
		handle_rtnetlink(NULL, buf, (size_t)len, NULL);
	}
}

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
static int purge_stale_slave_routes(void)
{
	struct stale_slave_route {
		struct list_head head;
		int ifindex;
		struct in6_addr dst;
		uint8_t dst_len;
		uint32_t prio;
	};
	static uint8_t buf[32768];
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
		syslog(LOG_ERR, "Failed to request IPv6 route reconciliation dump: %s",
				strerror(errno));
		return -1;
	}

	for (;;) {
		ssize_t len = recv(rtnl_event.socket, buf, sizeof(buf), 0);
		bool done = false;

		if (len < 0) {
			if (errno == EINTR || errno == ENOBUFS)
				continue;
			syslog(LOG_ERR, "Failed to read IPv6 route reconciliation dump: %s",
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
						syslog(LOG_ERR,
								"IPv6 route reconciliation dump failed: %s",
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
					rtm->rtm_dst_len == 0 || rtm->rtm_dst_len >= 128)
				continue;

			uint32_t table = rtm->rtm_table;
			uint32_t oif = 0;
			uint32_t prio = 0;
			struct in6_addr dst = IN6ADDR_ANY_INIT;
			bool has_dst = false;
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
				}
			}

			if (table != NDP_SLAVE_ROUTE_TABLE || !has_dst ||
					!is_configured_slave_ifindex((int)oif))
				continue;

			sr = calloc(1, sizeof(*sr));
			if (!sr)
				continue;
			sr->ifindex = (int)oif;
			sr->dst = dst;
			sr->dst_len = rtm->rtm_dst_len;
			sr->prio = prio;
			list_add_tail(&sr->head, &stale_routes);
		}
		if (done)
			break;
	}

	list_for_each_entry_safe(sr, tmp, &stale_routes, head) {
		if (status == 0)
			send_slave_prefix_route(rtnl_event.socket, sr->ifindex, &sr->dst,
					sr->dst_len, sr->prio, 0, false);
		list_del(&sr->head);
		free(sr);
	}
	return status;
}

static int pre_scan_slave_addrs(void)
{
	static uint8_t buf[32768];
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
		syslog(LOG_ERR, "Failed to request downstream IPv6 address scan: %s",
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
			syslog(LOG_ERR, "Failed to read downstream IPv6 address scan: %s",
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
						syslog(LOG_ERR,
								"Downstream IPv6 address scan failed: %s",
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

			if (!is_configured_slave_ifindex((int)ifa->ifa_index))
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
		if (entry->addr_installed)
			send_mirrored_deladdr(rtnl_event.socket, entry->ifindex,
					&entry->addr, entry->addr_prefixlen);
		list_del(&entry->head);
		free(entry);
	}
}


// Initialize NDP-proxy
int init_ndp_proxy(const struct relayd_config *relayd_config)
{
	config = relayd_config;
	if (config->slavecount < 1)
		return 0;

	// Setup netlink socket
	if ((rtnl_event.socket = relayd_open_rtnl_socket()) < 0)
		return -1;

	// Receive netlink neighbor and ip-address events
	uint32_t group = RTNLGRP_IPV6_IFADDR;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));
	group = RTNLGRP_IPV6_ROUTE;
	setsockopt(rtnl_event.socket, SOL_NETLINK,
			NETLINK_ADD_MEMBERSHIP, &group, sizeof(group));

	// Test if disabled
	if (!config->enable_ndp_relay || config->slavecount < 1) {
		if (rtnl_sync_dump(RTM_GETADDR, "address") < 0)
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
			syslog(LOG_ERR, "Invalid static NDP-prefix %s", config->static_ndp[i]);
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
		syslog(LOG_ERR, "Unable to open packet socket: %s",
				strerror(errno));
		goto error;
	}

	if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_FILTER,
			&bpf_prog, sizeof(bpf_prog))) {
		syslog(LOG_ERR, "Failed to set BPF: %s", strerror(errno));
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
		syslog(LOG_ERR, "Unable to open ICMPv6 socket: %s", strerror(errno));
		goto error;
	}

	uint32_t mark = NDP_SOCKET_MARK;
	if (setsockopt(ping_socket, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0) {
		syslog(LOG_ERR, "Unable to mark NDP socket: %s", strerror(errno));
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

	slave_policy_installed = true;
	for (size_t i = 0; i < config->slavecount; ++i)
		send_slave_oif_rule(rtnl_event.socket, config->slaves[i].ifname, true);

	// Reconcile leftover downstream state and synthesize initial address and
	// neighbor events sequentially
	if (purge_stale_slave_routes() < 0 ||
			pre_scan_slave_addrs() < 0 ||
			rtnl_sync_dump(RTM_GETADDR, "address") < 0)
		goto error;
	sweep_stale_mirrored_addrs();
	if (rtnl_sync_dump(RTM_GETNEIGH, "neighbor") < 0)
		goto error;

	rtnl_drain_pending();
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
	if (config && slave_policy_installed) {
		for (size_t i = 0; i < config->slavecount; ++i)
			send_slave_oif_rule(rtnl_event.socket, config->slaves[i].ifname,
					false);
		slave_policy_installed = false;
	}
	if (ping_socket >= 0) {
		close(ping_socket);
		ping_socket = -1;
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

	// Linux seems to not honor IPV6_PKTINFO on raw-sockets, so work around
	setsockopt(ping_socket, SOL_SOCKET, SO_BINDTODEVICE,
			iface->ifname, strlen(iface->ifname) + 1);
	return relayd_forward_packet(ping_socket, &dest, &iov, 1, iface);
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

	char ipbuf[INET6_ADDRSTRLEN];
	inet_ntop(AF_INET6, &req->nd_ns_target, ipbuf, sizeof(ipbuf));
	syslog(LOG_NOTICE, "Got a NS for %s", ipbuf);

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
	if (n && (n->iface || labs(n->timeout - now) < 5)) {
		syslog(LOG_NOTICE, "%s is on %s", ipbuf,
				(n->iface) ? n->iface->ifname : "<pending>");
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

		ssize_t sent = 0;
		/* config is const here, but master lives in the mutable global config */
		struct relayd_interface *master =
				(struct relayd_interface *)&config->master;
		if (iface != master && iface_has_global6(master))
			sent += ping6(&req->nd_ns_target, master);

		for (size_t i = 0; i < config->slavecount; ++i) {
			if ((!ns_is_dad || config->slaves[i].external == false)
					&& iface != &config->slaves[i]
					&& iface_has_global6(&config->slaves[i]))
				sent += ping6(&req->nd_ns_target,
						&config->slaves[i]);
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

	if (add) {
		req.nh.nlmsg_type = RTM_NEWROUTE;
		req.nh.nlmsg_flags |= (NLM_F_CREATE | NLM_F_REPLACE);
		req.rtm.rtm_protocol = RTPROT_BOOT;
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
	char namebuf[INET6_ADDRSTRLEN];
	inet_ntop(AF_INET6, addr, namebuf, sizeof(namebuf));
	syslog(LOG_NOTICE, "%s about %s on %s", (add) ? "Learned" : "Forgot",
			namebuf, (iface) ? iface->ifname : "<pending>");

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

		if (!n->iface && labs(n->timeout - now) >= 5)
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
		if (n && !n->static_entry && (!n->iface || n->iface == iface))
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
					relaydx_log_ratelimited(LOG_WARNING, "ndp-netlink",
							"IPv6 NDP netlink operation failed: %s",
							strerror(code));
				}
			}
			continue;
		}

		struct rtmsg *rtm = NLMSG_DATA(nh);
		if (config->enable_router_discovery_server &&
				(nh->nlmsg_type == RTM_NEWROUTE ||
				nh->nlmsg_type == RTM_DELROUTE) &&
				NLMSG_PAYLOAD(nh, 0) >= sizeof(*rtm) &&
				rtm->rtm_dst_len == 0)
			raise(SIGUSR1); // Inform about a change in default route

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

		// Address not specified or unrelated
		if (!own_addr || IN6_IS_ADDR_LINKLOCAL(own_addr) ||
				IN6_IS_ADDR_MULTICAST(own_addr))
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
			syslog(LOG_WARNING,
					"Duplicate IPv6 address %s detected on downstream %s",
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

		/* TODO: See if this is required for optimal operation
		// Keep neighbor entries alive so we don't loose routes
		if (add && (ndm->ndm_state & NUD_STALE))
			ping6(addr, iface);
		*/
	}
}
