/*
 *   Copyright (C) 2010 Felix Fietkau <nbd@openwrt.org>
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License v2 as published by
 *   the Free Software Foundation.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307, USA.
 *
 */
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <signal.h>
#include <string.h>

#include <linux/filter.h>

#define RDX_LOG_SUBSYS RDX_SUBSYS_ARP4
#include "relaydx.h"

#ifndef SKF_AD_OFF
#define SKF_AD_OFF (-0x1000)
#endif
#ifndef SKF_AD_PKTTYPE
#define SKF_AD_PKTTYPE 4
#endif

static struct sock_filter bcast_bpf[] = {
	/* Drop frames transmitted by this host/relay (PACKET_OUTGOING). */
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 3, 0),
	/* Accept only L2 broadcast/multicast frames (dest MAC LSB == 1). */
	BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 0),
	BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x01, 0, 1),
	BPF_STMT(BPF_RET | BPF_K, 0xffffffff),
	BPF_STMT(BPF_RET | BPF_K, 0),
};
static const struct sock_fprog bcast_bpf_prog = {
	ARRAY_SIZE(bcast_bpf),
	bcast_bpf,
};

static bool ipv4_is_valid_host(const uint8_t ip[4])
{
	return ip[0] != 0 && ip[0] != 127 && ip[0] < 224;
}

static bool mac_is_valid_unicast(const uint8_t mac[ETH_ALEN])
{
	return (mac[0] & 0x01) == 0 &&
			memcmp(mac, "\x00\x00\x00\x00\x00\x00", ETH_ALEN) != 0;
}

#define RELAYD_DHCP_CLIENT_CACHE 16
#define RELAYD_UPSTREAM_ARP_CACHE 16

struct upstream_arp_requester {
	int ifindex;
	uint8_t ipaddr[4];
	uint8_t lladdr[ETH_ALEN];
};

static LIST_HEAD(pending_routes);
static size_t pending_route_count;

static int host_timeout;
static int host_ping_tries;
static int inet_sock;
static int forward_bcast;
static int forward_dhcp;
static int parse_dhcp;
static int upstream_ifindex;
static bool arp_subnet4_enabled;
static bool arp_subnet4_from_kernel;
static struct relayd_ipv4_subnet arp_subnets[RELAYD_MAX_IPV4_SUBNETS];
static size_t arp_subnet_count;
static bool dhcp_learned_subnet_valid;
static struct relayd_ipv4_subnet dhcp_learned_subnet;
static bool dhcp_learned_client_ip_valid;
static uint8_t dhcp_learned_client_ip[4];
static bool dhcp_learned_router_valid;
static uint8_t dhcp_learned_router[4];
static uint8_t downstream_dhcp_macs[RELAYD_DHCP_CLIENT_CACHE][ETH_ALEN];
static size_t downstream_dhcp_mac_count;
static size_t downstream_dhcp_mac_next;
static struct upstream_arp_requester upstream_requesters[RELAYD_UPSTREAM_ARP_CACHE];
static size_t upstream_requester_count;
static size_t upstream_requester_next;

bool relayd_has_upstream_interface(void)
{
	return upstream_ifindex > 0;
}

bool relayd_is_upstream_interface(const struct relayd_interface *rif)
{
	return rif && upstream_ifindex > 0 && rif->ifindex == upstream_ifindex;
}

void relayd_ipv4_reset_dhcp_subnet(void)
{
	dhcp_learned_subnet_valid = false;
	memset(&dhcp_learned_subnet, 0, sizeof(dhcp_learned_subnet));
	dhcp_learned_client_ip_valid = false;
	memset(dhcp_learned_client_ip, 0, sizeof(dhcp_learned_client_ip));
	dhcp_learned_router_valid = false;
	memset(dhcp_learned_router, 0, sizeof(dhcp_learned_router));
	upstream_requester_count = 0;
	upstream_requester_next = 0;
}

void relayd_ipv4_clear_dhcp_clients(void)
{
	downstream_dhcp_mac_count = 0;
	downstream_dhcp_mac_next = 0;
}

void relayd_note_dhcp_router(struct relayd_interface *rif,
		const uint8_t router[4])
{
	if (!relayd_is_upstream_interface(rif) || !router ||
			!ipv4_is_valid_host(router))
		return;
	memcpy(dhcp_learned_router, router, 4);
	dhcp_learned_router_valid = true;
}

static void note_upstream_arp_requester(struct relayd_interface *rif,
		const uint8_t ipaddr[4], const uint8_t lladdr[ETH_ALEN])
{
	struct upstream_arp_requester *entry;

	if (!rif || !ipv4_is_valid_host(ipaddr) ||
			!mac_is_valid_unicast(lladdr) ||
			!relayd_ipv4_in_arp_subnet(ipaddr))
		return;

	for (size_t i = 0; i < upstream_requester_count; ++i) {
		if (!memcmp(upstream_requesters[i].ipaddr, ipaddr, 4)) {
			upstream_requesters[i].ifindex = rif->ifindex;
			memcpy(upstream_requesters[i].lladdr, lladdr, ETH_ALEN);
			return;
		}
	}

	entry = &upstream_requesters[upstream_requester_next];
	entry->ifindex = rif->ifindex;
	memcpy(entry->ipaddr, ipaddr, 4);
	memcpy(entry->lladdr, lladdr, ETH_ALEN);
	upstream_requester_next =
			(upstream_requester_next + 1) % RELAYD_UPSTREAM_ARP_CACHE;
	if (upstream_requester_count < RELAYD_UPSTREAM_ARP_CACHE)
		upstream_requester_count++;
}

void relayd_note_downstream_dhcp_client(const uint8_t mac[ETH_ALEN])
{
	if (!mac || !mac_is_valid_unicast(mac))
		return;
	for (size_t i = 0; i < downstream_dhcp_mac_count; ++i) {
		if (!memcmp(downstream_dhcp_macs[i], mac, ETH_ALEN))
			return;
	}
	memcpy(downstream_dhcp_macs[downstream_dhcp_mac_next], mac, ETH_ALEN);
	downstream_dhcp_mac_next =
			(downstream_dhcp_mac_next + 1) % RELAYD_DHCP_CLIENT_CACHE;
	if (downstream_dhcp_mac_count < RELAYD_DHCP_CLIENT_CACHE)
		downstream_dhcp_mac_count++;
}

bool relayd_is_downstream_dhcp_client(const uint8_t mac[ETH_ALEN])
{
	struct relayd_interface *rif;

	if (!mac || !mac_is_valid_unicast(mac))
		return false;
	for (size_t i = 0; i < downstream_dhcp_mac_count; ++i) {
		if (!memcmp(downstream_dhcp_macs[i], mac, ETH_ALEN))
			return true;
	}
	list_for_each_entry(rif, &interfaces, list) {
		struct relayd_host *host;

		if (relayd_is_upstream_interface(rif))
			continue;
		if (!memcmp(rif->sll.sll_addr, mac, ETH_ALEN))
			return true;
		list_for_each_entry(host, &rif->hosts, list) {
			if (!memcmp(host->lladdr, mac, ETH_ALEN))
				return true;
		}
	}
	return false;
}

bool relayd_ipv4_in_arp_subnet(const uint8_t ip[4])
{
	uint32_t ip_be, addr;

	if (!arp_subnet4_enabled)
		return true;
	if (arp_subnet_count == 0)
		return false;

	memcpy(&ip_be, ip, 4);
	addr = ntohl(ip_be);
	for (size_t i = 0; i < arp_subnet_count; ++i) {
		const struct relayd_ipv4_subnet *s = &arp_subnets[i];

		if ((addr & s->mask) != s->net)
			continue;
		if (s->prefixlen > 0 && s->prefixlen <= 30) {
			uint32_t host_part = addr & ~s->mask;
			if (host_part == 0 || host_part == ~s->mask)
				continue;
		}
		return true;
	}
	return false;
}

uint8_t local_addr[4];
int local_route_table;

struct relayd_pending_route {
	struct relayd_route rt;
	struct uloop_timeout timeout;
	uint8_t gateway[4];
	int only_ifindex;
};

static struct relayd_host *find_host_by_ipaddr(struct relayd_interface *rif, const uint8_t *ipaddr)
{
	struct relayd_host *host;

	if (!rif) {
		list_for_each_entry(rif, &interfaces, list) {
			host = find_host_by_ipaddr(rif, ipaddr);
			if (!host)
				continue;

			return host;
		}
		return NULL;
	}

	list_for_each_entry(host, &rif->hosts, list) {
		if (memcmp(ipaddr, host->ipaddr, sizeof(host->ipaddr)) != 0)
			continue;

		return host;
	}
	return NULL;
}

static void add_arp(struct relayd_host *host)
{
	struct sockaddr_in *sin;
	struct arpreq arp = {0};

	snprintf(arp.arp_dev, sizeof(arp.arp_dev), "%s", host->rif->ifname);
	arp.arp_flags = ATF_COM;

	arp.arp_ha.sa_family = ARPHRD_ETHER;
	memcpy(arp.arp_ha.sa_data, host->lladdr, ETH_ALEN);

	sin = (struct sockaddr_in *) &arp.arp_pa;
	sin->sin_family = AF_INET;
	memcpy(&sin->sin_addr, host->ipaddr, sizeof(host->ipaddr));

	ioctl(inet_sock, SIOCSARP, &arp);
}

static void timeout_host_route(struct uloop_timeout *timeout)
{
	struct relayd_pending_route *rt;

	rt = container_of(timeout, struct relayd_pending_route, timeout);
	list_del(&rt->rt.list);
	pending_route_count--;
	free(rt);
}

void relayd_add_host_route(struct relayd_host *host, const uint8_t *dest, uint8_t mask)
{
	struct relayd_route *rt;

	list_for_each_entry(rt, &host->routes, list) {
		if (!memcmp(rt->dest, dest, sizeof(rt->dest)) && rt->mask == mask)
			return;
	}

	rt = calloc(1, sizeof(*rt));
	if (!rt)
		return;

	list_add(&rt->list, &host->routes);
	memcpy(rt->dest, dest, sizeof(rt->dest));
	rt->mask = mask;
	relayd_add_route(host, rt);
}

static void del_host(struct relayd_host *host)
{
	struct relayd_route *route, *tmp;

	rdx_debug("%s: deleting host "IP_FMT" ("MAC_FMT")", host->rif->ifname,
		IP_BUF(host->ipaddr), MAC_BUF(host->lladdr));

	list_for_each_entry_safe(route, tmp, &host->routes, list) {
		relayd_del_route(host, route);
		list_del(&route->list);
		free(route);
	}
	if (host->rif->managed)
		relayd_del_route(host, NULL);
	uloop_timeout_cancel(&host->timeout);
	list_del(&host->list);
	host->rif->host_count--;
	free(host);
}

static void fill_arp_packet(struct arp_packet *pkt, struct relayd_interface *rif,
                             const uint8_t spa[4], const uint8_t tpa[4])
{
	memset(pkt, 0, sizeof(*pkt));

	pkt->eth.ether_type = htons(ETHERTYPE_ARP);
	memcpy(pkt->eth.ether_shost, rif->sll.sll_addr, ETH_ALEN);

	memcpy(pkt->arp.arp_sha, rif->sll.sll_addr, ETH_ALEN);
	memcpy(pkt->arp.arp_spa, spa, 4);
	memcpy(pkt->arp.arp_tpa, tpa, 4);

	pkt->arp.arp_hrd = htons(ARPHRD_ETHER);
	pkt->arp.arp_pro = htons(ETH_P_IP);
	pkt->arp.arp_hln = ETH_ALEN;
	pkt->arp.arp_pln = 4;
}

static void select_arp_probe_spa(struct relayd_interface *rif,
		uint8_t out_spa[4])
{
	struct relayd_interface *other;

	memset(out_spa, 0, 4);
	if (relayd_is_upstream_interface(rif)) {
		/*
		 * Prefer a learned downstream host IP on the upstream (-u) interface so
		 * addressless single-IP Wi-Fi setups (and dual-IP setups) never emit
		 * bogus 1.1.1.1 or alternate a second sender IP during gateway probes.
		 */
		list_for_each_entry(other, &interfaces, list) {
			struct relayd_host *host;

			if (other == rif)
				continue;
			list_for_each_entry(host, &other->hosts, list) {
				if (ipv4_is_valid_host(host->ipaddr) &&
						relayd_ipv4_in_arp_subnet(host->ipaddr)) {
					memcpy(out_spa, host->ipaddr, 4);
					return;
				}
			}
		}
		if (ipv4_is_valid_host(rif->src_ip) &&
				relayd_ipv4_in_arp_subnet(rif->src_ip)) {
			memcpy(out_spa, rif->src_ip, 4);
			return;
		}
		if (dhcp_learned_client_ip_valid &&
				ipv4_is_valid_host(dhcp_learned_client_ip) &&
				relayd_ipv4_in_arp_subnet(dhcp_learned_client_ip))
			memcpy(out_spa, dhcp_learned_client_ip, 4);
		return;
	}

	if (ipv4_is_valid_host(rif->src_ip) &&
			relayd_ipv4_in_arp_subnet(rif->src_ip)) {
		memcpy(out_spa, rif->src_ip, 4);
		return;
	}
	if (local_route_table && ipv4_is_valid_host(local_addr)) {
		memcpy(out_spa, local_addr, 4);
		return;
	}
	list_for_each_entry(other, &interfaces, list) {
		struct relayd_host *host;

		if (other == rif)
			continue;
		list_for_each_entry(host, &other->hosts, list) {
			if (!list_empty(&host->routes) &&
					ipv4_is_valid_host(host->ipaddr) &&
					relayd_ipv4_in_arp_subnet(host->ipaddr)) {
				memcpy(out_spa, host->ipaddr, 4);
				return;
			}
		}
	}
}

static void send_arp_request_to(struct relayd_interface *rif,
		const uint8_t *ipaddr, const uint8_t *dhost)
{
	struct arp_packet pkt;
	uint8_t spa[4];
	bool unicast = dhost && mac_is_valid_unicast(dhost);

	select_arp_probe_spa(rif, spa);
	fill_arp_packet(&pkt, rif, spa, ipaddr);

	pkt.arp.arp_op = htons(ARPOP_REQUEST);
	memset(pkt.arp.arp_tha, 0, ETH_ALEN);
	if (unicast)
		memcpy(pkt.eth.ether_dhost, dhost, ETH_ALEN);
	else
		memset(pkt.eth.ether_dhost, 0xff, ETH_ALEN);

	rdx_trace("%s: sending %s ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
		rif->ifname, unicast ? "unicast" : "broadcast",
		IP_BUF(pkt.arp.arp_tpa),
		IP_BUF(pkt.arp.arp_spa), MAC_BUF(pkt.eth.ether_shost));

	sendto(rif->fd.fd, &pkt, sizeof(pkt), 0,
		(struct sockaddr *) &rif->sll, sizeof(rif->sll));
}

static void send_arp_request(struct relayd_interface *rif, const uint8_t *ipaddr)
{
	send_arp_request_to(rif, ipaddr, NULL);
}

bool relayd_has_pending_route_gateway(const uint8_t gateway[4])
{
	struct relayd_pending_route *rt;

	if (!gateway)
		return false;
	list_for_each_entry(rt, &pending_routes, rt.list) {
		if (!memcmp(rt->gateway, gateway, 4))
			return true;
	}
	return false;
}

void relayd_learn_arp_subnet_from_dhcp(struct relayd_interface *rif,
		const uint8_t yiaddr[4], const uint8_t netmask[4])
{
	uint32_t yi_be, mask_be, addr, mask, inv, net;
	uint8_t plen = 32;
	uint8_t net_bytes[4];
	struct relayd_interface *it;

	if (relayd_is_upstream_interface(rif) && yiaddr &&
			ipv4_is_valid_host(yiaddr)) {
		memcpy(dhcp_learned_client_ip, yiaddr, 4);
		dhcp_learned_client_ip_valid = true;
	}

	if (!arp_subnet4_enabled || arp_subnet4_from_kernel ||
			!relayd_is_upstream_interface(rif) ||
			!yiaddr || !netmask || !ipv4_is_valid_host(yiaddr))
		return;

	memcpy(&yi_be, yiaddr, 4);
	memcpy(&mask_be, netmask, 4);
	addr = ntohl(yi_be);
	mask = ntohl(mask_be);
	if (mask == 0)
		return;
	inv = ~mask;
	if ((inv & (inv + 1U)) != 0)
		return;
	for (uint32_t tmp = inv; tmp != 0; tmp >>= 1)
		plen--;
	if (plen < 8)
		return;

	net = addr & mask;
	if (arp_subnet_count == 1 &&
			arp_subnets[0].net == net &&
			arp_subnets[0].mask == mask &&
			arp_subnets[0].prefixlen == plen)
		return;

	arp_subnets[0].net = net;
	arp_subnets[0].mask = mask;
	arp_subnets[0].prefixlen = plen;
	arp_subnet_count = 1;
	dhcp_learned_subnet = arp_subnets[0];
	dhcp_learned_subnet_valid = true;

	yi_be = htonl(net);
	memcpy(net_bytes, &yi_be, 4);
	rdx_info("arp-subnet4 (%s): learned active subnet "IP_FMT"/%u from DHCPv4",
			rif->ifname, IP_BUF(net_bytes), (unsigned int)plen);

	if (dhcp_learned_router_valid &&
			!relayd_ipv4_in_arp_subnet(dhcp_learned_router)) {
		dhcp_learned_router_valid = false;
		memset(dhcp_learned_router, 0, sizeof(dhcp_learned_router));
	}

	list_for_each_entry(it, &interfaces, list) {
		struct relayd_host *host, *tmp;

		list_for_each_entry_safe(host, tmp, &it->hosts, list) {
			if (!relayd_ipv4_in_arp_subnet(host->ipaddr))
				del_host(host);
		}
	}
}

void relayd_add_pending_route_on(struct relayd_interface *only_rif,
		const uint8_t *gateway, const uint8_t *dest, uint8_t mask, int timeout)
{
	struct relayd_pending_route *rt;
	struct relayd_interface *rif;
	struct relayd_host *host;
	int only_ifindex = (only_rif && only_rif->ifindex > 0) ?
			only_rif->ifindex : 0;

	host = find_host_by_ipaddr(only_rif, gateway);
	if (host) {
		relayd_add_host_route(host, dest, mask);
		return;
	}

	list_for_each_entry(rt, &pending_routes, rt.list) {
		if (rt->rt.mask == mask && !memcmp(rt->gateway, gateway, 4) &&
				!memcmp(rt->rt.dest, dest, 4))
			return;
	}
	if (pending_route_count >= RELAYD_MAX_PENDING_ROUTES)
		return;

	rt = calloc(1, sizeof(*rt));
	if (!rt)
		return;

	memcpy(rt->gateway, gateway, sizeof(rt->gateway));
	memcpy(rt->rt.dest, dest, sizeof(rt->rt.dest));
	rt->rt.mask = mask;
	rt->only_ifindex = only_ifindex;
	list_add(&rt->rt.list, &pending_routes);
	pending_route_count++;
	if (timeout <= 0)
		return;

	rt->timeout.cb = timeout_host_route;
	uloop_timeout_set(&rt->timeout, timeout);
	if (!relayd_ipv4_in_arp_subnet(gateway))
		return;
	list_for_each_entry(rif, &interfaces, list) {
		if (only_ifindex > 0 && rif->ifindex != only_ifindex)
			continue;
		send_arp_request(rif, gateway);
	}
}

void relayd_add_pending_route(const uint8_t *gateway, const uint8_t *dest, uint8_t mask, int timeout)
{
	relayd_add_pending_route_on(NULL, gateway, dest, mask, timeout);
}

static void send_arp_reply(struct relayd_interface *rif, const uint8_t spa[4],
                           const uint8_t tha[ETH_ALEN], const uint8_t tpa[4])
{
	struct arp_packet pkt;

	fill_arp_packet(&pkt, rif, spa, tpa);

	if (tha) {
		pkt.arp.arp_op = htons(ARPOP_REPLY);
		memcpy(pkt.eth.ether_dhost, tha, ETH_ALEN);
		memcpy(pkt.arp.arp_tha, tha, ETH_ALEN);

		rdx_trace("%s: sending ARP reply to "IP_FMT", "IP_FMT" is at ("MAC_FMT")",
			rif->ifname, IP_BUF(pkt.arp.arp_tpa),
			IP_BUF(pkt.arp.arp_spa), MAC_BUF(pkt.eth.ether_shost));
	} else {
		pkt.arp.arp_op = htons(ARPOP_REQUEST);
		memset(pkt.eth.ether_dhost, 0xff, ETH_ALEN);
		memset(pkt.arp.arp_tha, 0xff, ETH_ALEN);

		rdx_trace("%s: sending gratuitous ARP: "IP_FMT" is at ("MAC_FMT")",
			rif->ifname, IP_BUF(pkt.arp.arp_tpa),
			MAC_BUF(pkt.eth.ether_shost));
	}

	sendto(rif->fd.fd, &pkt, sizeof(pkt), 0,
		(struct sockaddr *) &rif->sll, sizeof(rif->sll));

	if (tha)
		return;

	/*
	 * Gratuitous ARP comes in two flavours, request and reply.
	 * Some operating systems only accept request, some only reply.
	 * Let's just send both...
	 */
	pkt.arp.arp_op = htons(ARPOP_REPLY);

	sendto(rif->fd.fd, &pkt, sizeof(pkt), 0,
		(struct sockaddr *) &rif->sll, sizeof(rif->sll));

}

static void host_entry_timeout(struct uloop_timeout *timeout)
{
	struct relayd_host *host = container_of(timeout, struct relayd_host, timeout);
	bool should_probe = host->rif->managed &&
			(!relayd_is_upstream_interface(host->rif) ||
			 !list_empty(&host->routes));

	/*
	 * Probe only on host->rif (never spraying broadcast ARPs across other
	 * interfaces). Non-gateway peers on the upstream (-u) interface expire
	 * quietly without polling the shared WAN/Wi-Fi network. Use L2 unicast
	 * probes to the known MAC first (matching Linux NUD_PROBE) before falling
	 * back to L2 broadcast.
	 */
	if (should_probe && host->cleanup_pending < host_ping_tries) {
		int unicast_tries = (host_ping_tries > 1) ? (host_ping_tries / 2) : 0;
		const uint8_t *dhost = (host->cleanup_pending < unicast_tries) ?
				host->lladdr : NULL;

		send_arp_request_to(host->rif, host->ipaddr, dhost);
		host->cleanup_pending++;
		uloop_timeout_set(&host->timeout, 1000);
		return;
	}
	del_host(host);
}

static struct relayd_host *add_host(struct relayd_interface *rif, const uint8_t *lladdr, const uint8_t *ipaddr)
{
	struct relayd_host *host;
	struct relayd_pending_route *route, *rtmp;

	if (rif->host_count >= RELAYD_MAX_IPV4_HOSTS)
		return NULL;

	rdx_debug("%s: adding host "IP_FMT" ("MAC_FMT")", rif->ifname,
			IP_BUF(ipaddr), MAC_BUF(lladdr));

	host = calloc(1, sizeof(*host));
	if (!host)
		return NULL;
	INIT_LIST_HEAD(&host->routes);
	host->rif = rif;
	memcpy(host->ipaddr, ipaddr, sizeof(host->ipaddr));
	memcpy(host->lladdr, lladdr, sizeof(host->lladdr));
	list_add(&host->list, &rif->hosts);
	rif->host_count++;
	host->timeout.cb = host_entry_timeout;
	uloop_timeout_set(&host->timeout, host_timeout * 1000);

	add_arp(host);
	if (rif->managed)
		relayd_add_route(host, NULL);

	list_for_each_entry_safe(route, rtmp, &pending_routes, rt.list) {
		if (memcmp(route->gateway, ipaddr, 4) != 0)
			continue;
		if (route->only_ifindex > 0 && route->only_ifindex != rif->ifindex)
			continue;

		relayd_add_host_route(host, route->rt.dest, route->rt.mask);
		if (!route->timeout.pending)
			continue;

		uloop_timeout_cancel(&route->timeout);
		list_del(&route->rt.list);
		pending_route_count--;
		free(route);
	}

	return host;
}

struct relayd_host *relayd_refresh_host(struct relayd_interface *rif, const uint8_t *lladdr, const uint8_t *ipaddr)
{
	struct relayd_host *host;

	if (!ipv4_is_valid_host(ipaddr) || !mac_is_valid_unicast(lladdr) ||
			!relayd_ipv4_in_arp_subnet(ipaddr))
		return NULL;

	host = find_host_by_ipaddr(rif, ipaddr);
	if (!host) {
		host = find_host_by_ipaddr(NULL, ipaddr);

		/*
		 * When we suddenly see the host appearing on a different interface,
		 * reduce the timeout to make the old entry expire faster, in case the
		 * host has moved.
		 * If the old entry is behind a managed interface, it will be pinged
		 * before we expire it.
		 */
		if (host && !host->cleanup_pending) {
			uloop_timeout_set(&host->timeout, 1);
			return NULL;
		}

		host = add_host(rif, lladdr, ipaddr);
	} else {
		if (memcmp(host->lladdr, lladdr, ETH_ALEN) != 0) {
			memcpy(host->lladdr, lladdr, ETH_ALEN);
			add_arp(host);
		}
		host->cleanup_pending = 0;
		uloop_timeout_set(&host->timeout, host_timeout * 1000);
	}

	return host;
}

static struct relayd_host *promote_upstream_arp_requester(const uint8_t ipaddr[4])
{
	if (!ipaddr)
		return NULL;
	for (size_t i = 0; i < upstream_requester_count; ++i) {
		struct relayd_interface *up_rif;

		if (memcmp(upstream_requesters[i].ipaddr, ipaddr, 4) != 0)
			continue;
		list_for_each_entry(up_rif, &interfaces, list) {
			if (up_rif->ifindex == upstream_requesters[i].ifindex &&
					relayd_is_upstream_interface(up_rif)) {
				return relayd_refresh_host(up_rif,
						upstream_requesters[i].lladdr,
						upstream_requesters[i].ipaddr);
			}
		}
	}
	return NULL;
}

static void relay_arp_request(struct relayd_interface *from_rif,
		struct arp_packet *pkt, struct relayd_interface *only_to_rif)
{
	struct relayd_interface *rif;
	struct arp_packet reqpkt;
	bool incoming_unicast = (pkt->eth.ether_dhost[0] & 0x01) == 0;

	memcpy(&reqpkt, pkt, sizeof(reqpkt));
	list_for_each_entry(rif, &interfaces, list) {
		struct relayd_host *target;
		const uint8_t *dhost = NULL;

		if (rif == from_rif)
			continue;
		if (only_to_rif && rif != only_to_rif)
			continue;

		target = find_host_by_ipaddr(rif, pkt->arp.arp_tpa);
		if (incoming_unicast && target && !target->cleanup_pending &&
				mac_is_valid_unicast(target->lladdr))
			dhost = target->lladdr;

		memcpy(reqpkt.eth.ether_shost, rif->sll.sll_addr, ETH_ALEN);
		if (dhost)
			memcpy(reqpkt.eth.ether_dhost, dhost, ETH_ALEN);
		else
			memset(reqpkt.eth.ether_dhost, 0xff, ETH_ALEN);
		memcpy(reqpkt.arp.arp_sha, rif->sll.sll_addr, ETH_ALEN);
		memset(reqpkt.arp.arp_tha, 0, ETH_ALEN);

		rdx_trace("%s: relaying %s ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
			rif->ifname, dhost ? "unicast" : "broadcast",
			IP_BUF(reqpkt.arp.arp_tpa),
			IP_BUF(reqpkt.arp.arp_spa), MAC_BUF(reqpkt.eth.ether_shost));

		sendto(rif->fd.fd, &reqpkt, sizeof(reqpkt), 0,
			(struct sockaddr *) &rif->sll, sizeof(rif->sll));
	}
}

static void recv_arp_request(struct relayd_interface *rif, struct arp_packet *pkt)
{
	struct relayd_host *host;
	struct relayd_host *tpa_host;
	bool from_upstream = relayd_is_upstream_interface(rif);
	bool spa_valid = ipv4_is_valid_host(pkt->arp.arp_spa);

	rdx_trace("%s: ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
		rif->ifname,
		IP_BUF(pkt->arp.arp_tpa),
		IP_BUF(pkt->arp.arp_spa),
		MAC_BUF(pkt->eth.ether_shost));

	if (!memcmp(pkt->eth.ether_shost, rif->sll.sll_addr, ETH_ALEN) ||
			!memcmp(pkt->arp.arp_sha, rif->sll.sll_addr, ETH_ALEN) ||
			!ipv4_is_valid_host(pkt->arp.arp_tpa))
		return;

	if (ipv4_is_valid_host(rif->src_ip) &&
			!memcmp(pkt->arp.arp_tpa, rif->src_ip, sizeof(rif->src_ip)))
		return;

	if (local_route_table &&
			!memcmp(pkt->arp.arp_tpa, local_addr, sizeof(local_addr))) {
		if (spa_valid) {
			relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);
			send_arp_reply(rif, local_addr, pkt->arp.arp_sha, pkt->arp.arp_spa);
		} else if (!memcmp(pkt->arp.arp_spa, "\x00\x00\x00\x00", 4)) {
			send_arp_reply(rif, local_addr, NULL, local_addr);
		}
		return;
	}

	tpa_host = find_host_by_ipaddr(NULL, pkt->arp.arp_tpa);

	if (from_upstream) {
		bool tpa_is_downstream = tpa_host && tpa_host->rif != rif;

		if (spa_valid) {
			host = find_host_by_ipaddr(NULL, pkt->arp.arp_spa);
			if (tpa_is_downstream ||
					(host && host->rif != rif) ||
					(host && host->rif == rif && !list_empty(&host->routes)) ||
					relayd_has_pending_route_gateway(pkt->arp.arp_spa)) {
				relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);
			} else if (!tpa_host &&
					memcmp(pkt->arp.arp_spa, pkt->arp.arp_tpa, 4) != 0) {
				note_upstream_arp_requester(rif,
						pkt->arp.arp_spa, pkt->arp.arp_sha);
			}
		}

		if (tpa_host && tpa_host->rif == rif)
			return;
		if (spa_valid && !memcmp(pkt->arp.arp_spa, pkt->arp.arp_tpa, 4) &&
				!tpa_is_downstream)
			return;
	} else if (spa_valid) {
		relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);
	}

	if (!spa_valid ||
			!relayd_ipv4_in_arp_subnet(pkt->arp.arp_spa) ||
			!relayd_ipv4_in_arp_subnet(pkt->arp.arp_tpa))
		return;

	if (tpa_host && tpa_host->cleanup_pending)
		return;

	relay_arp_request(rif, pkt,
			(tpa_host && tpa_host->rif != rif) ? tpa_host->rif : NULL);
}

static void recv_arp_reply(struct relayd_interface *rif, struct arp_packet *pkt)
{
	struct relayd_host *tpa_host;
	bool from_upstream = relayd_is_upstream_interface(rif);

	rdx_trace("%s: received ARP reply for "IP_FMT" from "MAC_FMT", deliver to "IP_FMT,
		rif->ifname,
		IP_BUF(pkt->arp.arp_spa),
		MAC_BUF(pkt->eth.ether_shost),
		IP_BUF(pkt->arp.arp_tpa));

	if (!memcmp(pkt->eth.ether_shost, rif->sll.sll_addr, ETH_ALEN) ||
			!memcmp(pkt->arp.arp_sha, rif->sll.sll_addr, ETH_ALEN))
		return;

	tpa_host = find_host_by_ipaddr(NULL, pkt->arp.arp_tpa);

	if (!from_upstream) {
		relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);
		if (!tpa_host)
			tpa_host = promote_upstream_arp_requester(pkt->arp.arp_tpa);
	} else {
		struct relayd_host *spa_host =
				find_host_by_ipaddr(NULL, pkt->arp.arp_spa);
		bool for_downstream = (tpa_host && tpa_host->rif != rif) ||
				(local_route_table &&
				 !memcmp(pkt->arp.arp_tpa, local_addr, sizeof(local_addr)));

		if (for_downstream || spa_host ||
				relayd_has_pending_route_gateway(pkt->arp.arp_spa)) {
			relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);
		}
	}

	if (!ipv4_is_valid_host(pkt->arp.arp_spa) ||
			!ipv4_is_valid_host(pkt->arp.arp_tpa) ||
			!relayd_ipv4_in_arp_subnet(pkt->arp.arp_spa) ||
			!relayd_ipv4_in_arp_subnet(pkt->arp.arp_tpa))
		return;

	if (!tpa_host || tpa_host->rif == rif)
		return;

	send_arp_reply(tpa_host->rif, pkt->arp.arp_spa,
			tpa_host->lladdr, tpa_host->ipaddr);
}

static void recv_packet(struct uloop_fd *fd, unsigned int events)
{
	struct relayd_interface *rif = container_of(fd, struct relayd_interface, fd);

	(void)events;
	struct arp_packet *pkt;
	static char pktbuf[4096];
	int pktlen;

	do {
		struct sockaddr_ll sll;
		socklen_t sll_len = sizeof(sll);

		if (rif->fd.error)
			uloop_end();

		pktlen = recvfrom(rif->fd.fd, pktbuf, sizeof(pktbuf), 0,
				(struct sockaddr *)&sll, &sll_len);
		if (pktlen < 0) {
			if (errno == EINTR)
				continue;

			break;
		}

		if (!pktlen)
			break;

		if (sll.sll_pkttype == PACKET_OUTGOING ||
				pktlen < (int)sizeof(*pkt))
			continue;
		pkt = (void *)pktbuf;
		if (pkt->eth.ether_type != htons(ETHERTYPE_ARP) ||
				pkt->arp.arp_hln != ETH_ALEN || pkt->arp.arp_pln != 4)
			continue;
		if (pkt->arp.arp_op == htons(ARPOP_REPLY))
			recv_arp_reply(rif, pkt);
		else if (pkt->arp.arp_op == htons(ARPOP_REQUEST))
			recv_arp_request(rif, pkt);
		else
			rdx_trace("%s: received unknown ARP operation 0x%04x",
					rif->ifname, ntohs(pkt->arp.arp_op));

	} while (1);
}

void relayd_forward_bcast_packet_filtered(struct relayd_interface *from_rif,
		void *packet, int len, bool to_upstream_only)
{
	struct relayd_interface *rif;
	struct ether_header *eth = packet;

	list_for_each_entry(rif, &interfaces, list) {
		if (rif == from_rif || rif->bcast_fd.fd < 0)
			continue;
		if (to_upstream_only && !relayd_is_upstream_interface(rif))
			continue;

		rdx_trace("%s: forwarding broadcast packet to %s", from_rif->ifname, rif->ifname);
		memcpy(eth->ether_shost, rif->sll.sll_addr, ETH_ALEN);
		send(rif->bcast_fd.fd, packet, len, 0);
	}
}

void relayd_forward_bcast_packet(struct relayd_interface *from_rif, void *packet, int len)
{
	relayd_forward_bcast_packet_filtered(from_rif, packet, len, false);
}

static void recv_bcast_packet(struct uloop_fd *fd, unsigned int events)
{
	struct relayd_interface *rif = container_of(fd, struct relayd_interface, bcast_fd);

	(void)events;
	static char pktbuf[4096];
	int pktlen;

	do {
		struct sockaddr_ll sll;
		socklen_t sll_len = sizeof(sll);
		struct ether_header *eth;

		if (rif->bcast_fd.error)
			uloop_end();

		pktlen = recvfrom(rif->bcast_fd.fd, pktbuf, sizeof(pktbuf), 0,
				(struct sockaddr *)&sll, &sll_len);
		if (pktlen < 0) {
			if (errno == EINTR)
				continue;

			break;
		}

		if (!pktlen)
			break;

		if (!forward_bcast && !forward_dhcp)
			continue;

		if (sll.sll_pkttype == PACKET_OUTGOING ||
				pktlen < (int)sizeof(*eth))
			continue;

		eth = (struct ether_header *)pktbuf;
		if (!memcmp(eth->ether_shost, rif->sll.sll_addr, ETH_ALEN))
			continue;

		if (relayd_handle_dhcp_packet(rif, pktbuf, pktlen, forward_dhcp, parse_dhcp))
			continue;

		if (forward_bcast && sll.sll_pkttype == PACKET_BROADCAST &&
				!memcmp(eth->ether_dhost, "\xff\xff\xff\xff\xff\xff", ETH_ALEN)) {
			if (arp_subnet4_enabled &&
					eth->ether_type == htons(ETHERTYPE_IP) &&
					pktlen >= (int)(sizeof(*eth) + sizeof(struct iphdr))) {
				const struct iphdr *iph = (const struct iphdr *)(eth + 1);
				const uint8_t *saddr = (const uint8_t *)&iph->saddr;

				if (!relayd_ipv4_in_arp_subnet(saddr))
					continue;
			}
			relayd_fixup_bcast_udp_checksum(pktbuf, pktlen);
			relayd_forward_bcast_packet(rif, pktbuf, pktlen);
		}
	} while (1);
}


static int init_interface(struct relayd_interface *rif)
{
	struct sockaddr_ll *sll = &rif->sll;
	struct sockaddr_in *sin;
	struct ifreq ifr;
	int fd = rif->fd.fd;
#ifdef PACKET_RECV_TYPE
	unsigned int pkt_type;
#endif

	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ARP));
	if (fd < 0)
		return -1;

	rif->fd.fd = fd;

	memset(&ifr, 0, sizeof(ifr));
	strcpy(ifr.ifr_name, rif->ifname);

	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		rdx_err("%s: ioctl(SIOCGIFHWADDR) failed: %s",
				rif->ifname, strerror(errno));
		return -1;
	}

	memcpy(sll->sll_addr, ifr.ifr_hwaddr.sa_data, ETH_ALEN);
	sll->sll_family = AF_PACKET;
	sll->sll_protocol = htons(ETH_P_ARP);
	sll->sll_pkttype = PACKET_BROADCAST;
	sll->sll_hatype = ARPHRD_ETHER;
	sll->sll_halen = ETH_ALEN;

	if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) {
		rdx_err("%s: ioctl(SIOCGIFINDEX) failed: %s",
				rif->ifname, strerror(errno));
		return -1;
	}

	sll->sll_ifindex = ifr.ifr_ifindex;

	if (ioctl(fd, SIOCGIFADDR, &ifr) < 0) {
		memset(rif->src_ip, 0, sizeof(rif->src_ip));
	} else {
		sin = (struct sockaddr_in *) &ifr.ifr_addr;
		memcpy(rif->src_ip, &sin->sin_addr.s_addr, sizeof(rif->src_ip));
	}

	if (bind(fd, (struct sockaddr *)sll, sizeof(struct sockaddr_ll)) < 0) {
		rdx_err("%s: bind(ETH_P_ARP) failed: %s",
				rif->ifname, strerror(errno));
		return -1;
	}

	rif->fd.cb = recv_packet;
	if (uloop_fd_add(&rif->fd, ULOOP_READ | ULOOP_EDGE_TRIGGER) < 0)
		return -1;

	relayd_add_interface_routes(rif);
	rif->ipv4_routes_added = true;
	if (!forward_bcast && !forward_dhcp)
		return 0;

	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_IP));
	if (fd < 0)
		return -1;

	rif->bcast_fd.fd = fd;
	rif->bcast_fd.cb = recv_bcast_packet;

	memcpy(&rif->bcast_sll, &rif->sll, sizeof(rif->bcast_sll));
	sll = &rif->bcast_sll;
	sll->sll_protocol = htons(ETH_P_IP);

	setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &bcast_bpf_prog,
			sizeof(bcast_bpf_prog));
#ifdef PACKET_RECV_TYPE
	pkt_type = (1 << PACKET_BROADCAST) | (1 << PACKET_MULTICAST);
	setsockopt(fd, SOL_PACKET, PACKET_RECV_TYPE, &pkt_type, sizeof(pkt_type));
#endif
	if (bind(fd, (struct sockaddr *)sll, sizeof(struct sockaddr_ll)) < 0) {
		rdx_err("%s: bind(ETH_P_IP) failed: %s",
				rif->ifname, strerror(errno));
		return -1;
	}

	if (uloop_fd_add(&rif->bcast_fd,
			ULOOP_READ | ULOOP_EDGE_TRIGGER) < 0)
		return -1;
	return 0;
}

static void ping_static_routes(void)
{
	struct relayd_pending_route *rt;
	struct relayd_interface *rif;

	list_for_each_entry(rt, &pending_routes, rt.list) {
		if (rt->timeout.pending || !relayd_ipv4_in_arp_subnet(rt->gateway))
			continue;
		list_for_each_entry(rif, &interfaces, list) {
			if (rt->only_ifindex > 0 && rif->ifindex != rt->only_ifindex)
				continue;
			send_arp_request(rif, rt->gateway);
		}
	}
}

static int init_interfaces(void)
{
	struct relayd_interface *rif;
	int ret;

	list_for_each_entry(rif, &interfaces, list) {
		ret = init_interface(rif);
		if (ret < 0)
			return ret;
	}

	return 0;
}

static void cleanup_hosts(void)
{
	struct relayd_interface *rif;
	struct relayd_host *host, *tmp;

	list_for_each_entry(rif, &interfaces, list) {
		list_for_each_entry_safe(host, tmp, &rif->hosts, list) {
			del_host(host);
		}
	}
}

static void cleanup_pending_routes(void)
{
	struct relayd_pending_route *route;
	struct relayd_pending_route *next;

	list_for_each_entry_safe(route, next, &pending_routes, rt.list) {
		uloop_timeout_cancel(&route->timeout);
		list_del(&route->rt.list);
		free(route);
	}
	pending_route_count = 0;
}

static void close_ipv4_interfaces(void)
{
	struct relayd_interface *rif;

	list_for_each_entry(rif, &interfaces, list) {
		if (rif->ipv4_routes_added) {
			relayd_del_interface_routes(rif);
			rif->ipv4_routes_added = false;
		}
		if (rif->bcast_fd.registered)
			uloop_fd_delete(&rif->bcast_fd);
		if (rif->bcast_fd.fd >= 0) {
			close(rif->bcast_fd.fd);
			rif->bcast_fd.fd = -1;
		}
		if (rif->fd.registered)
			uloop_fd_delete(&rif->fd);
		if (rif->fd.fd >= 0) {
			close(rif->fd.fd);
			rif->fd.fd = -1;
		}
	}
}

int relayd_ipv4_init(const struct relayd_config *relayd_config)
{
	host_timeout = relayd_config->host_timeout4;
	host_ping_tries = relayd_config->host_ping_tries4;
	forward_bcast = relayd_config->forward_bcast4;
	forward_dhcp = relayd_config->forward_dhcp4;
	parse_dhcp = relayd_config->parse_dhcp4;
	route_table = relayd_config->route_table4;
	local_route_table = 0;
	memset(local_addr, 0, sizeof(local_addr));
	if (relayd_config->local_addr4_valid) {
		memcpy(local_addr, relayd_config->local_addr4, sizeof(local_addr));
		local_route_table = route_table++;
	}
	upstream_ifindex = (relayd_config->master.ifindex > 0) ?
			relayd_config->master.ifindex : 0;
	arp_subnet4_enabled = relayd_config->arp_subnet4_ifname[0] != '\0';
	arp_subnet4_from_kernel = false;
	arp_subnet_count = 0;
	if (arp_subnet4_enabled) {
		struct relayd_interface *ref =
				relayd_get_interface_by_name(relayd_config->arp_subnet4_ifname);
		if (ref && ref->ifindex > 0) {
			ssize_t cnt = relayd_get_ipv4_subnets(ref->ifindex, arp_subnets,
					ARRAY_SIZE(arp_subnets));
			if (cnt > 0) {
				arp_subnet_count = (size_t)cnt;
				arp_subnet4_from_kernel = true;
				dhcp_learned_subnet_valid = false;
			}
		}
		if (arp_subnet_count == 0 && dhcp_learned_subnet_valid) {
			arp_subnets[0] = dhcp_learned_subnet;
			arp_subnet_count = 1;
		}
		rdx_info("arp-subnet4 (%s): %zu active IPv4 subnet(s)%s",
				relayd_config->arp_subnet4_ifname, arp_subnet_count,
				arp_subnet_count == 0 ? " (awaiting upstream DHCPv4)" : "");
	}

	if (dhcp_learned_client_ip_valid &&
			!relayd_ipv4_in_arp_subnet(dhcp_learned_client_ip)) {
		dhcp_learned_client_ip_valid = false;
		memset(dhcp_learned_client_ip, 0, sizeof(dhcp_learned_client_ip));
	}
	if (dhcp_learned_router_valid &&
			!relayd_ipv4_in_arp_subnet(dhcp_learned_router)) {
		dhcp_learned_router_valid = false;
		memset(dhcp_learned_router, 0, sizeof(dhcp_learned_router));
	}

	inet_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (inet_sock < 0) {
		rdx_err("socket(AF_INET) failed: %s", strerror(errno));
		return -1;
	}
	if (relayd_rtnl_init() < 0)
		goto error;
	if (init_interfaces() < 0)
		goto error_interfaces;
	if (parse_dhcp && dhcp_learned_router_valid && upstream_ifindex > 0) {
		struct relayd_interface *up_rif =
				relayd_get_interface_by_index(upstream_ifindex);

		if (up_rif) {
			relayd_add_pending_route_on(up_rif, dhcp_learned_router,
					(const uint8_t *)"\0\0\0\0", 0, 10000);
		}
	}
	ping_static_routes();
	return 0;

error_interfaces:
	close_ipv4_interfaces();
	relayd_rtnl_done();
error:
	cleanup_pending_routes();
	close(inet_sock);
	inet_sock = -1;
	return -1;
}

void relayd_ipv4_done(void)
{
	cleanup_hosts();
	cleanup_pending_routes();
	close_ipv4_interfaces();
	relayd_rtnl_done();
	if (inet_sock >= 0) {
		close(inet_sock);
		inet_sock = -1;
	}
	upstream_ifindex = 0;
	arp_subnet4_enabled = false;
	arp_subnet4_from_kernel = false;
	arp_subnet_count = 0;
	upstream_requester_count = 0;
	upstream_requester_next = 0;
}
