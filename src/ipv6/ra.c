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

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdbool.h>
#include <sys/timerfd.h>
#include <net/route.h>

#define RDX_LOG_SUBSYS RDX_SUBSYS_RA6
#include "ra.h"
#include "relaydx.h"


static void forward_router_solicitation(const struct relayd_interface *iface);
static void forward_router_advertisement(uint8_t *data, size_t len,
		const struct in6_addr *router);
static int open_icmpv6_socket(struct icmp6_filter *filt,
		struct ipv6_mreq *slave_mreq);

static void handle_icmpv6(void *addr, void *data, size_t len,
		struct relayd_interface *iface);
static void send_router_advert(struct relayd_event *event);
static void sigusr1_refresh(int signal);
static void bind_icmp6_socket(const struct relayd_interface *iface);

static struct relayd_event router_discovery_event = {
	.socket = -1,
	.handle_dgram = handle_icmpv6,
};

static FILE *fp_route = NULL;
static const struct relayd_config *config = NULL;
static bool in_shutdown = false;

#define RELAYD_MAX_CACHED_RA_ITEMS 32
#define RELAYD_MAX_SEEN_ROUTERS 8
#define RELAYD_DEPRECATION_CHUNK 12
#define RELAYD_STALE_RA_CHECK_MS 8000

enum {
	RA_ITEM_PIO = 1,
	RA_ITEM_RIO,
	RA_ITEM_RDNSS,
};

/*
 * One relayed RA item (prefix, route or DNS server), keyed by the upstream
 * router that advertised it so that one router can never deprecate what
 * another router on the same upstream link announces.
 */
struct cached_ra_item {
	struct in6_addr router;
	struct in6_addr addr;
	uint8_t kind;
	uint8_t prefix_len;
	uint8_t flags;
};

struct ra_rio_opt {
	uint8_t type;
	uint8_t len;
	uint8_t prefix_len;
	uint8_t flags;
	uint32_t lifetime;
	struct in6_addr prefix;
} __packed;

struct ra_rdnss_hdr {
	uint8_t type;
	uint8_t len;
	uint16_t reserved;
	uint32_t lifetime;
} __packed;

/*
 * Persisted across soft runtime reloads (hotspot / carrier transitions) so
 * vanished upstream prefixes, RIO routes and RDNSS servers can be actively
 * deprecated on downstream interfaces.
 */
static struct cached_ra_item ra_cache[RELAYD_MAX_CACHED_RA_ITEMS];
static size_t ra_cache_count;
static bool ra_cache_full_logged;
static bool ra_link_reset;
static struct in6_addr ra_seen_routers[RELAYD_MAX_SEEN_ROUTERS];
static size_t ra_seen_count;
static uint16_t ra_last_router_lifetime_be;
static uint8_t ra_last_flags;
static struct uloop_timeout stale_ra_timer;

static void stale_ra_timer_cb(struct uloop_timeout *timeout);

void reset_router_discovery_relay_cache(void)
{
	uloop_timeout_cancel(&stale_ra_timer);
	ra_cache_count = 0;
	ra_cache_full_logged = false;
	ra_link_reset = false;
	ra_seen_count = 0;
}

void router_discovery_relay_note_link_reset(void)
{
	if (ra_cache_count > 0)
		ra_link_reset = true;
}

int init_router_discovery_relay(const struct relayd_config *relayd_config)
{
	config = relayd_config;
	in_shutdown = false;
	if (config->slavecount < 1 || (!config->enable_router_discovery_relay &&
			!config->enable_router_discovery_server))
		return 0;

	// Filter ICMPv6 package types
	struct icmp6_filter filt;
	ICMP6_FILTER_SETBLOCKALL(&filt);
	ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filt);
	ICMP6_FILTER_SETPASS(ND_ROUTER_SOLICIT, &filt);

	// Open ICMPv6 socket
	struct ipv6_mreq slaves = {ALL_IPV6_ROUTERS, config->master.ifindex};
	router_discovery_event.socket = open_icmpv6_socket(&filt, &slaves);

	if (router_discovery_event.socket < 0) {
		rdx_err("Failed to open RAW-socket: %s", strerror(errno));
		return -1;
	}

	if (!(fp_route = fopen("/proc/net/ipv6_route", "r"))) {
		rdx_err("Failed to open routing table: %s", strerror(errno));
		close(router_discovery_event.socket);
		router_discovery_event.socket = -1;
		return -1;
	}

	if (config->enable_router_discovery_server) {
		for (size_t i = 0; i < config->slavecount; ++i) {
			struct relayd_interface *iface = &config->slaves[i];
			iface->timer_rs.socket = timerfd_create(CLOCK_MONOTONIC,
					TFD_CLOEXEC | TFD_NONBLOCK);
			iface->timer_rs.handle_event = send_router_advert;

			if (iface->timer_rs.socket < 0) {
				rdx_err("Failed to create timer: %s", strerror(errno));
				goto error;
			}

			if (relayd_register_event(&iface->timer_rs) < 0)
				goto error;
			send_router_advert(&iface->timer_rs);
		}

		// Disable looping for RA-events
		int zero = 0;
		setsockopt(router_discovery_event.socket, IPPROTO_IPV6,
				IPV6_MULTICAST_LOOP, &zero, sizeof(zero));

		// Get informed when addresses change
		struct sigaction sa = {.sa_handler = sigusr1_refresh};
		sigaction(SIGUSR1, &sa, NULL);
	} else if (config->enable_router_discovery_relay) {
		struct ipv6_mreq an = {ALL_IPV6_NODES, config->master.ifindex};
		setsockopt(router_discovery_event.socket, IPPROTO_IPV6,
				IPV6_ADD_MEMBERSHIP, &an, sizeof(an));
	}

	ra_seen_count = 0;
	ra_last_router_lifetime_be = 0;
	ra_last_flags = 0;
	if (config->send_router_solicitation)
		forward_router_solicitation(&config->master);

	if (!config->enable_router_discovery_server &&
			config->enable_router_discovery_relay && ra_cache_count > 0) {
		stale_ra_timer.cb = stale_ra_timer_cb;
		uloop_timeout_set(&stale_ra_timer, RELAYD_STALE_RA_CHECK_MS);
	}

	if (config->slavecount > 0 && (config->enable_router_discovery_relay ||
			config->enable_router_discovery_server)) {
		if (relayd_register_event(&router_discovery_event) < 0)
			goto error;
	} else {
		close(router_discovery_event.socket);
		router_discovery_event.socket = -1;
	}

	return 0;

error:
	deinit_router_discovery_relay();
	return -1;
}


void deinit_router_discovery_relay(void)
{
	uloop_timeout_cancel(&stale_ra_timer);
	if (!config)
		return;

	if (config->enable_router_discovery_server && fp_route) {
		in_shutdown = true;
		for (size_t i = 0; i < config->slavecount; ++i) {
			if (config->slaves[i].timer_rs.socket >= 0)
				send_router_advert(&config->slaves[i].timer_rs);
		}
	}
	for (size_t i = 0; i < config->slavecount; ++i) {
		if (config->slaves[i].timer_rs.socket >= 0)
			relayd_unregister_event(&config->slaves[i].timer_rs);
	}
	if (router_discovery_event.socket >= 0)
		relayd_unregister_event(&router_discovery_event);
	if (fp_route) {
		fclose(fp_route);
		fp_route = NULL;
	}
	signal(SIGUSR1, SIG_IGN);
	config = NULL;
}


// Signal handler to resend all RDs
static void sigusr1_refresh(_unused int signal)
{
	struct itimerspec its = {{0, 0}, {1, 0}};

	if (!config)
		return;
	for (size_t i = 0; i < config->slavecount; ++i) {
		if (config->slaves[i].timer_rs.socket >= 0)
			timerfd_settime(config->slaves[i].timer_rs.socket,
					0, &its, NULL);
	}
}


// Create an ICMPv6 socket and setup basic attributes
static int open_icmpv6_socket(struct icmp6_filter *filt,
		struct ipv6_mreq *slave_mreq)
{
	int sock = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
	if (sock < 0)
		return -1;

	// Let the kernel compute our checksums
	int val = 2;
	setsockopt(sock, IPPROTO_RAW, IPV6_CHECKSUM, &val, sizeof(val));

	// This is required by RFC 4861
	val = 255;
	setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &val, sizeof(val));
	setsockopt(sock, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &val, sizeof(val));

	// We need to know the source interface
	val = 1;
	setsockopt(sock, IPPROTO_IPV6, IPV6_RECVPKTINFO, &val, sizeof(val));

	val = 0;
	setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &val, sizeof(val));

	// Filter ICMPv6 package types
	setsockopt(sock, IPPROTO_ICMPV6, ICMP6_FILTER, filt, sizeof(*filt));

	// Configure multicast addresses
	for (size_t i = 0; i < config->slavecount; ++i) {
		slave_mreq->ipv6mr_interface = config->slaves[i].ifindex;
		setsockopt(sock, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP,
				slave_mreq, sizeof(*slave_mreq));
	}

	return sock;
}


static void bind_icmp6_socket(const struct relayd_interface *iface)
{
	if (iface->ifindex > 0)
		setsockopt(router_discovery_event.socket, SOL_SOCKET,
				SO_BINDTODEVICE, iface->ifname, strlen(iface->ifname) + 1);
}

static void unbind_icmp6_socket(void)
{
	char empty = '\0';
	setsockopt(router_discovery_event.socket, SOL_SOCKET,
			SO_BINDTODEVICE, &empty, sizeof(empty));
}


// Event handler for incoming ICMPv6 packets
static void handle_icmpv6(void *addr, void *data, size_t len,
		struct relayd_interface *iface)
{
	const struct sockaddr_in6 *from = addr;
	struct icmp6_hdr *hdr;

	if (!iface || !from || len < sizeof(*hdr))
		return;
	hdr = data;
	if (hdr->icmp6_type == ND_ROUTER_ADVERT &&
			len < sizeof(struct nd_router_advert))
		return;
	if (config->enable_router_discovery_server) { // Server mode
		if (hdr->icmp6_type == ND_ROUTER_SOLICIT &&
				iface != &config->master)
			send_router_advert(&iface->timer_rs);
	} else { // Relay mode
		if (hdr->icmp6_type == ND_ROUTER_ADVERT
				&& iface == &config->master)
			forward_router_advertisement(data, len, &from->sin6_addr);
		else if (hdr->icmp6_type == ND_ROUTER_SOLICIT
				&& iface != &config->master)
			forward_router_solicitation(&config->master);
	}
}


static bool match_route(const struct relayd_ipaddr *n, const struct in6_addr *addr)
{
	if (n->prefix <= 32)
		return ntohl(n->addr.s6_addr32[0]) >> (32 - n->prefix) ==
				ntohl(addr->s6_addr32[0]) >> (32 - n->prefix);

	if (n->addr.s6_addr32[0] != addr->s6_addr32[0])
		return false;

	return ntohl(n->addr.s6_addr32[1]) >> (64 - n->prefix) ==
			ntohl(addr->s6_addr32[1]) >> (64 - n->prefix);
}


// Detect whether a default route exists, also find the source prefixes
static bool parse_routes(struct relayd_ipaddr *n, ssize_t len)
{
	rewind(fp_route);

	char line[512], ifname[16];
	bool found_default = false;
	struct relayd_ipaddr p = {IN6ADDR_ANY_INIT, 0, 0, 0};
	while (fgets(line, sizeof(line), fp_route)) {
		uint32_t rflags;
		if (sscanf(line, "00000000000000000000000000000000 00 "
				"%*s %*s %*s %*s %*s %*s %*s %15s", ifname) &&
				strcmp(ifname, "lo")) {
			found_default = true;
		} else if (sscanf(line, "%8" SCNx32 "%8" SCNx32 "%*8" SCNx32 "%*8" SCNx32 " %hhx %*s "
				"%*s 00000000000000000000000000000000 %*s %*s %*s %" SCNx32 " lo",
				&p.addr.s6_addr32[0], &p.addr.s6_addr32[1], &p.prefix, &rflags) &&
				p.prefix > 0 && (rflags & RTF_NONEXTHOP) && (rflags & RTF_REJECT)) {
			// Find source prefixes by scanning through unreachable-routes
			p.addr.s6_addr32[0] = htonl(p.addr.s6_addr32[0]);
			p.addr.s6_addr32[1] = htonl(p.addr.s6_addr32[1]);

			for (ssize_t i = 0; i < len; ++i) {
				if (n[i].prefix <= 64 && n[i].prefix >= p.prefix &&
						match_route(&p, &n[i].addr)) {
					n[i].prefix = p.prefix;
					break;
				}
			}

		}
	}

	return found_default;
}


// Router Advert server mode
static void send_router_advert(struct relayd_event *event)
{
	uint64_t overrun;
	if (read(event->socket, &overrun, sizeof(overrun))) {
		// Make the compiler happy
	}

	struct relayd_interface *iface =
			container_of(event, struct relayd_interface, timer_rs);

	int mtu = relayd_get_interface_mtu(iface->ifname);
	if (mtu < 0)
		mtu = 1500;

	struct {
		struct nd_router_advert h;
		struct icmpv6_opt lladdr;
		struct nd_opt_mtu mtu;
		struct nd_opt_prefix_info prefix[RELAYD_MAX_PREFIXES];
	} adv = {
		.h = {{.icmp6_type = ND_ROUTER_ADVERT, .icmp6_code = 0}, 0, 0},
		.lladdr = {ND_OPT_SOURCE_LINKADDR, 1, {0}},
		.mtu = {ND_OPT_MTU, 1, 0, htonl(mtu)},
	};

	if (config->enable_dhcpv6_server) // Announce stateless DHCP
	  adv.h.nd_ra_flags_reserved = ND_RA_FLAG_OTHER;

	if (config->ra_managed_mode >= RELAYD_MANAGED_MFLAG)
		adv.h.nd_ra_flags_reserved |= ND_RA_FLAG_MANAGED;

	if (config->ra_preference < 0)
		adv.h.nd_ra_flags_reserved |= ND_RA_PREF_LOW;
	else if (config->ra_preference > 0)
		adv.h.nd_ra_flags_reserved |= ND_RA_PREF_HIGH;
	relayd_get_interface_mac(iface->ifname, adv.lladdr.data);

	// If not currently shutting down
	struct relayd_ipaddr addrs[RELAYD_MAX_PREFIXES];
	ssize_t ipcnt = 0;

	if (!in_shutdown) {
		ipcnt = relayd_get_interface_addresses(iface->ifindex,
				addrs, ARRAY_SIZE(addrs));

		if (parse_routes(addrs, ipcnt)) // Have default route
			adv.h.nd_ra_router_lifetime =
					htons(3 * MaxRtrAdvInterval);
	}


	// Construct Prefix Information options
	bool have_public = false;
	size_t cnt = 0;

	const struct in6_addr *pref_addr = NULL;
	uint32_t pref_time = 0;

	for (ssize_t i = 0; i < ipcnt; ++i) {
		struct relayd_ipaddr *addr = &addrs[i];
		if (addr->prefix > 64)
			continue; // Address not suitable

		if (addr->preferred > MaxPreferredTime)
			addr->preferred = MaxPreferredTime;

		if (addr->valid > MaxValidTime)
			addr->valid = MaxValidTime;

		struct nd_opt_prefix_info *p = NULL;
		for (size_t i = 0; i < cnt; ++i) {
			if (!memcmp(&adv.prefix[i].nd_opt_pi_prefix,
					&addr->addr, 8))
				p = &adv.prefix[i];
		}

		if (!p) {
			if (cnt >= ARRAY_SIZE(adv.prefix))
				break;

			p = &adv.prefix[cnt++];
		}

		if ((addr->addr.s6_addr[0] & 0xfe) != 0xfc && addr->preferred > 0)
			have_public = true;

		memcpy(&p->nd_opt_pi_prefix, &addr->addr, 8);
		p->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
		p->nd_opt_pi_len = 4;
		p->nd_opt_pi_prefix_len = 64;
		p->nd_opt_pi_flags_reserved = 0;
		if (!config->ra_not_onlink)
			p->nd_opt_pi_flags_reserved |= ND_OPT_PI_FLAG_ONLINK;
		if (config->ra_managed_mode < RELAYD_MANAGED_NO_AFLAG)
			p->nd_opt_pi_flags_reserved |= ND_OPT_PI_FLAG_AUTO;
		p->nd_opt_pi_valid_time = htonl(addr->valid);
		p->nd_opt_pi_preferred_time = htonl(addr->preferred);

		if (addr->preferred > pref_time) {
			pref_time = addr->preferred;
			pref_addr = &addr->addr;
		}
	}

	if (!have_public && !config->always_announce_default_router && adv.h.nd_ra_router_lifetime) {
		rdx_warn("A default route is present but there is no public prefix "
				"on %s thus we don't announce a default route!", iface->ifname);
		adv.h.nd_ra_router_lifetime = 0;
	}

	if (have_public && config->deprecate_ula_if_public_avail)
		for (size_t i = 0; i < cnt; ++i)
			if ((adv.prefix[i].nd_opt_pi_prefix.s6_addr[0] & 0xfe) == 0xfc)
				adv.prefix[i].nd_opt_pi_preferred_time = 0;

	struct {
		uint8_t type;
		uint8_t len;
		uint8_t pad;
		uint8_t pad2;
		uint32_t lifetime;
		struct in6_addr addr;
	} dns = {ND_OPT_RECURSIVE_DNS, 3, 0, 0,
			htonl(pref_time), IN6ADDR_ANY_INIT};
	size_t dnslen = 0;

	if (config->always_rewrite_dns && !IN6_IS_ADDR_UNSPECIFIED(&config->dnsaddr))
		pref_addr = &config->dnsaddr;

	if (pref_addr) {
		dns.addr = *pref_addr;
		dnslen = sizeof(dns);
	}


	struct {
		uint8_t type;
		uint8_t len;
		uint8_t pad;
		uint8_t pad2;
		uint32_t lifetime;
		uint8_t name[256];
	} domain = {ND_OPT_DNS_SEARCH, 3, 0, 0,
			htonl(3 * MaxRtrAdvInterval), {0}};
	size_t domain_len = 0;

	ssize_t encoded_length = relayd_dns_encode_search(domain.name,
			sizeof(domain.name));
	if (encoded_length > 0) {
		domain_len = ((size_t)encoded_length + 7) & ~(size_t)7;
		domain_len += 8;
		domain.len = (uint8_t)(domain_len / 8);
	}

	size_t routes_cnt = 0;
	struct {
		uint8_t type;
		uint8_t len;
		uint8_t prefix;
		uint8_t flags;
		uint32_t lifetime;
		uint32_t addr[2];
	} routes[RELAYD_MAX_PREFIXES];

	for (ssize_t i = 0; i < ipcnt; ++i) {
		struct relayd_ipaddr *addr = &addrs[i];
		if (addr->prefix > 64 || addr->prefix == 0) {
			continue; // Address not suitable
		} else if (addr->prefix > 32) {
			addr->addr.s6_addr32[1] &= htonl(~((1U << (64 - addr->prefix)) - 1));
		} else if (addr->prefix <= 32) {
			addr->addr.s6_addr32[0] &= htonl(~((1U << (32 - addr->prefix)) - 1));
			addr->addr.s6_addr32[1] = 0;
		}

		routes[routes_cnt].type = ND_OPT_ROUTE_INFO;
		routes[routes_cnt].len = sizeof(*routes) / 8;
		routes[routes_cnt].prefix = addr->prefix;
		routes[routes_cnt].flags = 0;
		if (config->ra_preference < 0)
			routes[routes_cnt].flags |= ND_RA_PREF_LOW;
		else if (config->ra_preference > 0)
			routes[routes_cnt].flags |= ND_RA_PREF_HIGH;
		routes[routes_cnt].lifetime = htonl(addr->valid);
		routes[routes_cnt].addr[0] = addr->addr.s6_addr32[0];
		routes[routes_cnt].addr[1] = addr->addr.s6_addr32[1];

		++routes_cnt;
	}


	struct iovec iov[] = {{&adv, (uint8_t*)&adv.prefix[cnt] - (uint8_t*)&adv},
			{&routes, routes_cnt * sizeof(*routes)},
			{&dns, dnslen}, {&domain, domain_len}};
	struct sockaddr_in6 all_nodes = {AF_INET6, 0, 0, ALL_IPV6_NODES, 0};
	bind_icmp6_socket(iface);
	relayd_forward_packet(router_discovery_event.socket,
			&all_nodes, iov, 4, iface);
	unbind_icmp6_socket();

	// Rearm timer
	struct itimerspec val = {{0, 0}, {0, 0}};
	uint32_t delay;

	relayd_urandom(&delay, sizeof(delay));
	val.it_value.tv_sec = delay % (MaxRtrAdvInterval - MinRtrAdvInterval) +
			MinRtrAdvInterval;
	timerfd_settime(event->socket, 0, &val, NULL);
}


// Forward router solicitation
static void forward_router_solicitation(const struct relayd_interface *iface)
{
	struct icmp6_hdr rs = {ND_ROUTER_SOLICIT, 0, 0, {{0}}};
	struct iovec iov = {&rs, sizeof(rs)};
	struct sockaddr_in6 all_routers =
		{AF_INET6, 0, 0, ALL_IPV6_ROUTERS, iface->ifindex};

	rdx_debug("Sending RS to %s", iface->ifname);
	bind_icmp6_socket(iface);
	relayd_forward_packet(router_discovery_event.socket,
			&all_routers, &iov, 1, iface);
	unbind_icmp6_socket();
}


static void ipv6_apply_prefix_mask(struct in6_addr *addr, uint8_t prefix_len)
{
	uint8_t full_bytes;
	uint8_t rem_bits;

	if (prefix_len >= 128)
		return;
	full_bytes = prefix_len / 8;
	rem_bits = prefix_len % 8;
	if (rem_bits > 0) {
		addr->s6_addr[full_bytes] &= (uint8_t)(0xffU << (8 - rem_bits));
		full_bytes++;
	}
	if (full_bytes < 16)
		memset(&addr->s6_addr[full_bytes], 0, 16 - full_bytes);
}

static bool ipv6_prefix_matches(const struct in6_addr *masked_prefix,
		uint8_t prefix_len, const struct in6_addr *cand)
{
	struct in6_addr tmp = *cand;

	ipv6_apply_prefix_mask(&tmp, prefix_len);
	return IN6_ARE_ADDR_EQUAL(masked_prefix, &tmp);
}

static bool ipv6_is_relayed_prefix_candidate(const struct in6_addr *addr,
		uint8_t prefix_len)
{
	return prefix_len > 0 && prefix_len <= 128 &&
			!IN6_IS_ADDR_UNSPECIFIED(addr) &&
			!IN6_IS_ADDR_LOOPBACK(addr) &&
			!IN6_IS_ADDR_LINKLOCAL(addr) &&
			!IN6_IS_ADDR_MULTICAST(addr);
}

static bool ra_item_same(const struct cached_ra_item *a,
		const struct cached_ra_item *b)
{
	return a->kind == b->kind && a->prefix_len == b->prefix_len &&
			IN6_ARE_ADDR_EQUAL(&a->addr, &b->addr);
}

static bool ra_item_list_contains(const struct cached_ra_item *list,
		size_t count, const struct cached_ra_item *key)
{
	for (size_t i = 0; i < count; ++i) {
		if (ra_item_same(&list[i], key))
			return true;
	}
	return false;
}

static void ra_item_list_add(struct cached_ra_item *list, size_t *count,
		size_t max_count, const struct cached_ra_item *item)
{
	for (size_t i = 0; i < *count; ++i) {
		if (ra_item_same(&list[i], item)) {
			list[i].flags = item->flags;
			return;
		}
	}
	if (*count < max_count)
		list[(*count)++] = *item;
}

static void ra_cache_remove_at(size_t index)
{
	ra_cache[index] = ra_cache[--ra_cache_count];
}

static void ra_cache_insert(const struct cached_ra_item *item)
{
	for (size_t i = 0; i < ra_cache_count; ++i) {
		if (ra_item_same(&ra_cache[i], item) &&
				IN6_ARE_ADDR_EQUAL(&ra_cache[i].router, &item->router)) {
			ra_cache[i].flags = item->flags;
			return;
		}
	}
	if (ra_cache_count >= ARRAY_SIZE(ra_cache)) {
		if (!ra_cache_full_logged) {
			rdx_warn("RA relay cache full (%zu entries); further "
					"upstream prefixes will not be tracked for deprecation",
					ARRAY_SIZE(ra_cache));
			ra_cache_full_logged = true;
		}
		return;
	}
	ra_cache[ra_cache_count++] = *item;
}

static bool ra_router_seen(const struct in6_addr *router)
{
	for (size_t i = 0; i < ra_seen_count; ++i) {
		if (IN6_ARE_ADDR_EQUAL(&ra_seen_routers[i], router))
			return true;
	}
	return false;
}

static void ra_mark_router_seen(const struct in6_addr *router)
{
	if (!ra_router_seen(router) && ra_seen_count < ARRAY_SIZE(ra_seen_routers))
		ra_seen_routers[ra_seen_count++] = *router;
}

static ssize_t get_master_addrs(struct relayd_ipaddr *addrs, size_t max_count)
{
	ssize_t cnt = 0;

	if (config && config->master.ifindex > 0) {
		cnt = relayd_get_interface_addresses(config->master.ifindex,
				addrs, max_count);
		if (cnt < 0)
			cnt = 0;
	}
	return cnt;
}

static bool master_has_preferred_prefix(const struct relayd_ipaddr *addrs,
		ssize_t addr_cnt, const struct in6_addr *prefix, uint8_t prefix_len)
{
	for (ssize_t i = 0; i < addr_cnt; ++i) {
		if (addrs[i].preferred > 0 &&
				ipv6_prefix_matches(prefix, prefix_len, &addrs[i].addr))
			return true;
	}
	return false;
}

static bool master_has_any_preferred(const struct relayd_ipaddr *addrs,
		ssize_t addr_cnt)
{
	for (ssize_t i = 0; i < addr_cnt; ++i) {
		if (addrs[i].preferred > 0)
			return true;
	}
	return false;
}

static void send_deprecation_chunk(uint8_t base_flags,
		uint16_t router_lifetime_be, const struct cached_ra_item *items,
		size_t count)
{
	struct {
		struct nd_router_advert h;
		struct icmpv6_opt lladdr;
	} __packed head = {
		.h = {{.icmp6_type = ND_ROUTER_ADVERT, .icmp6_code = 0}, 0, 0},
		.lladdr = {ND_OPT_SOURCE_LINKADDR, 1, {0}},
	};
	struct nd_opt_prefix_info pios[RELAYD_DEPRECATION_CHUNK];
	struct ra_rio_opt rios[RELAYD_DEPRECATION_CHUNK];
	struct {
		struct ra_rdnss_hdr hdr;
		struct in6_addr addrs[RELAYD_DEPRECATION_CHUNK];
	} __packed rdnss;
	size_t pio_cnt = 0, rio_cnt = 0, rdnss_cnt = 0;
	struct sockaddr_in6 all_nodes = {AF_INET6, 0, 0, ALL_IPV6_NODES, 0};

	memset(pios, 0, sizeof(pios));
	memset(rios, 0, sizeof(rios));
	memset(&rdnss, 0, sizeof(rdnss));

	for (size_t i = 0; i < count; ++i) {
		const struct cached_ra_item *it = &items[i];
		char buf[INET6_ADDRSTRLEN];

		if (!inet_ntop(AF_INET6, &it->addr, buf, sizeof(buf)))
			buf[0] = '\0';

		if (it->kind == RA_ITEM_PIO) {
			struct nd_opt_prefix_info *p = &pios[pio_cnt++];

			p->nd_opt_pi_type = ND_OPT_PREFIX_INFORMATION;
			p->nd_opt_pi_len = 4;
			p->nd_opt_pi_prefix_len = it->prefix_len;
			p->nd_opt_pi_flags_reserved = it->flags;
			p->nd_opt_pi_valid_time = 0;
			p->nd_opt_pi_preferred_time = 0;
			p->nd_opt_pi_prefix = it->addr;
			rdx_info("Deprecating stale IPv6 prefix %s/%u downstream",
					buf, it->prefix_len);
		} else if (it->kind == RA_ITEM_RIO) {
			struct ra_rio_opt *r = &rios[rio_cnt++];

			r->type = ND_OPT_ROUTE_INFO;
			r->len = 3;
			r->prefix_len = it->prefix_len;
			r->flags = it->flags;
			r->lifetime = 0;
			r->prefix = it->addr;
			rdx_info("Deprecating stale IPv6 route %s/%u downstream",
					buf, it->prefix_len);
		} else if (it->kind == RA_ITEM_RDNSS) {
			rdnss.addrs[rdnss_cnt++] = it->addr;
			rdx_info("Deprecating stale IPv6 DNS server %s downstream",
					buf);
		}
	}

	size_t rdnss_len = 0;
	if (rdnss_cnt > 0) {
		rdnss.hdr.type = ND_OPT_RECURSIVE_DNS;
		rdnss.hdr.len = (uint8_t)(1 + 2 * rdnss_cnt);
		rdnss.hdr.lifetime = 0;
		rdnss_len = sizeof(rdnss.hdr) + rdnss_cnt * sizeof(struct in6_addr);
	}

	head.h.nd_ra_flags_reserved = base_flags | ND_RA_FLAG_PROXY;
	if (config->enable_dhcpv6_server)
		head.h.nd_ra_flags_reserved |= ND_RA_FLAG_OTHER;
	head.h.nd_ra_router_lifetime = router_lifetime_be;

	struct iovec iov[4] = {
		{&head, sizeof(head)},
		{pios, pio_cnt * sizeof(pios[0])},
		{rios, rio_cnt * sizeof(rios[0])},
		{&rdnss, rdnss_len},
	};

	for (size_t i = 0; i < config->slavecount; ++i) {
		memcpy(head.lladdr.data, config->slaves[i].mac, ETH_ALEN);
		bind_icmp6_socket(&config->slaves[i]);
		relayd_forward_packet(router_discovery_event.socket,
				&all_nodes, iov, 4, &config->slaves[i]);
		unbind_icmp6_socket();
	}
}

static void send_deprecation_ra(uint8_t base_flags, uint16_t router_lifetime_be,
		const struct cached_ra_item *items, size_t count)
{
	if (!config || router_discovery_event.socket < 0)
		return;
	for (size_t off = 0; off < count; off += RELAYD_DEPRECATION_CHUNK) {
		size_t n = count - off;

		if (n > RELAYD_DEPRECATION_CHUNK)
			n = RELAYD_DEPRECATION_CHUNK;
		send_deprecation_chunk(base_flags, router_lifetime_be, &items[off], n);
	}
}

/*
 * Runs once per runtime start (RELAYD_STALE_RA_CHECK_MS after the initial RS).
 * Items advertised by routers that have spoken since this start are owned by
 * forward_router_advertisement(); everything else is checked here:
 *  - after an interface link reset (hotspot switch), anything not
 *    re-advertised is stale even if the kernel kept the old SLAAC address;
 *  - otherwise only items the upstream no longer backs are deprecated.
 */
static void stale_ra_timer_cb(_unused struct uloop_timeout *timeout)
{
	struct relayd_ipaddr master_addrs[RELAYD_MAX_CACHED_RA_ITEMS];
	struct cached_ra_item dep[RELAYD_MAX_CACHED_RA_ITEMS];
	size_t dep_cnt = 0;
	bool link_reset = ra_link_reset;
	bool master_preferred;
	ssize_t master_cnt;
	uint16_t lifetime_be;
	uint8_t flags = 0;

	ra_link_reset = false;
	if (!config || config->enable_router_discovery_server ||
			!config->enable_router_discovery_relay)
		return;

	master_cnt = get_master_addrs(master_addrs, ARRAY_SIZE(master_addrs));
	master_preferred = master_has_any_preferred(master_addrs, master_cnt);

	for (size_t i = 0; i < ra_cache_count;) {
		const struct cached_ra_item *it = &ra_cache[i];
		bool stale;

		if (ra_router_seen(&it->router)) {
			++i;
			continue;
		}
		if (link_reset)
			stale = true;
		else if (it->kind == RA_ITEM_PIO)
			stale = !master_has_preferred_prefix(master_addrs, master_cnt,
					&it->addr, it->prefix_len);
		else
			stale = !master_preferred;

		if (!stale) {
			++i;
			continue;
		}
		if (dep_cnt < ARRAY_SIZE(dep))
			dep[dep_cnt++] = *it;
		ra_cache_remove_at(i);
	}
	if (dep_cnt == 0)
		return;

	if (ra_seen_count > 0) {
		lifetime_be = ra_last_router_lifetime_be;
		flags = ra_last_flags;
	} else if (link_reset) {
		lifetime_be = 0;
	} else {
		lifetime_be = (master_preferred && fp_route &&
				parse_routes(master_addrs, master_cnt)) ?
				htons(MaxRtrAdvInterval) : 0;
	}
	send_deprecation_ra(flags, lifetime_be, dep, dep_cnt);
}


static void forward_router_advertisement(uint8_t *data, size_t len,
		const struct in6_addr *router)
{
	struct nd_router_advert *adv = (struct nd_router_advert *)data;
	uint8_t *end = data + len;
	uint8_t *mac_ptr = NULL;
	bool has_rdnss = false;
	bool track_rdnss = !config->always_rewrite_dns;
	struct cached_ra_item cur_active[RELAYD_MAX_CACHED_RA_ITEMS];
	struct cached_ra_item cur_zero[RELAYD_MAX_CACHED_RA_ITEMS];
	struct cached_ra_item dep[RELAYD_MAX_CACHED_RA_ITEMS];
	size_t active_cnt = 0, zero_cnt = 0, dep_cnt = 0;

	struct icmpv6_opt *opt;
	icmpv6_for_each_option(opt, &adv[1], end) {
		if (opt->type == ND_OPT_SOURCE_LINKADDR && opt->len == 1) {
			mac_ptr = opt->data;
		} else if (opt->type == ND_OPT_PREFIX_INFORMATION && opt->len == 4) {
			const struct nd_opt_prefix_info *pi =
					(const struct nd_opt_prefix_info *)opt;
			struct cached_ra_item item = {
				.router = *router,
				.addr = pi->nd_opt_pi_prefix,
				.kind = RA_ITEM_PIO,
				.prefix_len = pi->nd_opt_pi_prefix_len,
				.flags = pi->nd_opt_pi_flags_reserved &
						(ND_OPT_PI_FLAG_ONLINK | ND_OPT_PI_FLAG_AUTO),
			};

			if (!ipv6_is_relayed_prefix_candidate(&item.addr, item.prefix_len))
				continue;
			ipv6_apply_prefix_mask(&item.addr, item.prefix_len);
			if (pi->nd_opt_pi_preferred_time != 0 &&
					pi->nd_opt_pi_valid_time != 0)
				ra_item_list_add(cur_active, &active_cnt,
						ARRAY_SIZE(cur_active), &item);
			else
				ra_item_list_add(cur_zero, &zero_cnt,
						ARRAY_SIZE(cur_zero), &item);
		} else if (opt->type == ND_OPT_ROUTE_INFO &&
				opt->len >= 1 && opt->len <= 3) {
			struct cached_ra_item item = {
				.router = *router,
				.kind = RA_ITEM_RIO,
				.prefix_len = opt->data[0],
				.flags = opt->data[1],
			};
			uint32_t lft_be;
			size_t pbytes = (size_t)(opt->len - 1) * 8;

			memcpy(&lft_be, &opt->data[2], sizeof(lft_be));
			if (pbytes > 0)
				memcpy(&item.addr, &opt->data[6], pbytes);
			if (!ipv6_is_relayed_prefix_candidate(&item.addr, item.prefix_len))
				continue;
			ipv6_apply_prefix_mask(&item.addr, item.prefix_len);
			if (lft_be != 0)
				ra_item_list_add(cur_active, &active_cnt,
						ARRAY_SIZE(cur_active), &item);
			else
				ra_item_list_add(cur_zero, &zero_cnt,
						ARRAY_SIZE(cur_zero), &item);
		} else if (opt->type == ND_OPT_RECURSIVE_DNS && opt->len >= 3 &&
				((opt->len - 1) % 2) == 0) {
			uint32_t lft_be;
			size_t count = (size_t)(opt->len - 1) / 2;
			const uint8_t *addrs = &opt->data[6];

			has_rdnss = true;
			if (!track_rdnss)
				continue;
			memcpy(&lft_be, &opt->data[2], sizeof(lft_be));
			for (size_t j = 0; j < count; ++j) {
				struct cached_ra_item item = {
					.router = *router,
					.kind = RA_ITEM_RDNSS,
					.prefix_len = 128,
				};

				memcpy(&item.addr, addrs + j * 16, sizeof(item.addr));
				if (!ipv6_is_relayed_prefix_candidate(&item.addr, 128))
					continue;
				if (lft_be != 0)
					ra_item_list_add(cur_active, &active_cnt,
							ARRAY_SIZE(cur_active), &item);
				else
					ra_item_list_add(cur_zero, &zero_cnt,
							ARRAY_SIZE(cur_zero), &item);
			}
		}
	}

	if (rdx_log_enabled(RDX_SUBSYS_RA6, RDX_LOG_TRACE)) {
		char rbuf[INET6_ADDRSTRLEN] = "?";
		if (router)
			inet_ntop(AF_INET6, router, rbuf, sizeof(rbuf));
		rdx_trace("Got a RA from %s on %s", rbuf, config->master.ifname);
	}

	if (config->enable_dhcpv6_server) // Announce stateless DHCP
		adv->nd_ra_flags_reserved |= ND_RA_FLAG_OTHER;

	// Indicate a proxy, however we don't follow the rest of RFC 4389 yet
	adv->nd_ra_flags_reserved |= ND_RA_FLAG_PROXY;

	// Forward advertisement to all slave interfaces
	struct sockaddr_in6 all_nodes = {AF_INET6, 0, 0, ALL_IPV6_NODES, 0};
	struct iovec iov = {data, len};
	for (size_t i = 0; i < config->slavecount; ++i) {
		// Fixup source hardware address option
		if (mac_ptr)
			memcpy(mac_ptr, config->slaves[i].mac, 6);

		// Rewrite all RDNSS options if requested and a local DNS address exists
		if (config->always_rewrite_dns && has_rdnss) {
			struct in6_addr rewrite;

			if (relayd_get_interface_dns_address(config, &config->slaves[i],
					&rewrite) == 0) {
				icmpv6_for_each_option(opt, &adv[1], end) {
					if (opt->type == ND_OPT_RECURSIVE_DNS && opt->len >= 3 &&
							((opt->len - 1) % 2) == 0) {
						size_t count = (size_t)(opt->len - 1) / 2;
						uint8_t *addrs = &opt->data[6];
						for (size_t j = 0; j < count; ++j)
							memcpy(addrs + j * 16, &rewrite, sizeof(rewrite));
					}
				}
			}
		}

		bind_icmp6_socket(&config->slaves[i]);
		relayd_forward_packet(router_discovery_event.socket,
				&all_nodes, &iov, 1, &config->slaves[i]);
		unbind_icmp6_socket();
	}

	ra_mark_router_seen(router);
	ra_last_router_lifetime_be = adv->nd_ra_router_lifetime;
	ra_last_flags = adv->nd_ra_flags_reserved &
			(ND_RA_FLAG_MANAGED | ND_RA_FLAG_OTHER |
			 ND_RA_PREF_HIGH | ND_RA_PREF_LOW);

	/*
	 * Deprecate items this same router advertised before but no longer
	 * does. Prefixes still backed by a preferred address on the upstream
	 * interface are kept, since routers may split PIOs across several RAs.
	 * Items announced by other routers on the upstream link are untouched.
	 */
	struct relayd_ipaddr master_addrs[RELAYD_MAX_CACHED_RA_ITEMS];
	ssize_t master_cnt = -1;

	for (size_t i = 0; i < ra_cache_count;) {
		const struct cached_ra_item *it = &ra_cache[i];

		if (!IN6_ARE_ADDR_EQUAL(&it->router, router) ||
				ra_item_list_contains(cur_active, active_cnt, it)) {
			++i;
			continue;
		}
		if (ra_item_list_contains(cur_zero, zero_cnt, it)) {
			ra_cache_remove_at(i);
			continue;
		}
		if (it->kind == RA_ITEM_PIO) {
			if (master_cnt < 0)
				master_cnt = get_master_addrs(master_addrs,
						ARRAY_SIZE(master_addrs));
			if (master_has_preferred_prefix(master_addrs, master_cnt,
					&it->addr, it->prefix_len)) {
				++i;
				continue;
			}
		}
		if (dep_cnt < ARRAY_SIZE(dep))
			dep[dep_cnt++] = *it;
		ra_cache_remove_at(i);
	}
	for (size_t i = 0; i < active_cnt; ++i)
		ra_cache_insert(&cur_active[i]);

	if (dep_cnt > 0)
		send_deprecation_ra(ra_last_flags, adv->nd_ra_router_lifetime,
				dep, dep_cnt);
}
