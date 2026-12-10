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

static LIST_HEAD(pending_routes);
static size_t pending_route_count;

static int host_timeout;
static int host_ping_tries;
static int inet_sock;
static int forward_bcast;
static int forward_dhcp;
static int parse_dhcp;
static bool arp_subnet4_enabled;
static struct relayd_ipv4_subnet arp_subnets[RELAYD_MAX_IPV4_SUBNETS];
static size_t arp_subnet_count;

static bool ipv4_in_arp_subnet(const uint8_t ip[4])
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

static void send_arp_request(struct relayd_interface *rif, const uint8_t *ipaddr)
{
	struct arp_packet pkt;

	fill_arp_packet(&pkt, rif, rif->src_ip, ipaddr);

	pkt.arp.arp_op = htons(ARPOP_REQUEST);
	memcpy(pkt.arp.arp_spa, rif->src_ip, sizeof(pkt.arp.arp_spa));
	memset(pkt.arp.arp_tha, 0, ETH_ALEN);
	memset(pkt.eth.ether_dhost, 0xff, ETH_ALEN);

	rdx_trace("%s: sending ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
		rif->ifname, IP_BUF(pkt.arp.arp_tpa),
		IP_BUF(pkt.arp.arp_spa), MAC_BUF(pkt.eth.ether_shost));

	sendto(rif->fd.fd, &pkt, sizeof(pkt), 0,
		(struct sockaddr *) &rif->sll, sizeof(rif->sll));
}

void relayd_add_pending_route(const uint8_t *gateway, const uint8_t *dest, uint8_t mask, int timeout)
{
	struct relayd_pending_route *rt;
	struct relayd_interface *rif;
	struct relayd_host *host;

	host = find_host_by_ipaddr(NULL, gateway);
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
	list_add(&rt->rt.list, &pending_routes);
	pending_route_count++;
	if (timeout <= 0)
		return;

	rt->timeout.cb = timeout_host_route;
	uloop_timeout_set(&rt->timeout, timeout);
	list_for_each_entry(rif, &interfaces, list) {
		send_arp_request(rif, gateway);
	}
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
	struct relayd_interface *rif;

	/*
	 * When a host is behind a managed interface, we must not expire its host
	 * entry prematurely, as this will cause routes to the node to expire,
	 * leading to loss of connectivity from the other side.
	 * When the timeout is reached, try pinging the host a few times before
	 * giving up on it.
	 */
	if (host->rif->managed && host->cleanup_pending < host_ping_tries) {
		list_for_each_entry(rif, &interfaces, list) {
			send_arp_request(rif, host->ipaddr);
		}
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

static void send_gratuitous_arp(struct relayd_interface *rif, const uint8_t *spa)
{
	struct relayd_interface *to_rif;

	list_for_each_entry(to_rif, &interfaces, list) {
		if (rif == to_rif)
			continue;

		send_arp_reply(to_rif, spa, NULL, spa);
	}
}


struct relayd_host *relayd_refresh_host(struct relayd_interface *rif, const uint8_t *lladdr, const uint8_t *ipaddr)
{
	struct relayd_host *host;

	if (!ipv4_is_valid_host(ipaddr) || !mac_is_valid_unicast(lladdr) ||
			!ipv4_in_arp_subnet(ipaddr))
		return NULL;

	host = find_host_by_ipaddr(rif, ipaddr);
	if (!host) {
		host = find_host_by_ipaddr(NULL, ipaddr);

		/* 
		 * When we suddenly see the host appearing on a different interface,
		 * reduce the timeout to make the old entry expire faster, in case the
		 * host has moved.
		 * If the old entry is behind a managed interface, it will be pinged
		 * before we expire it
		 */
		if (host && !host->cleanup_pending) {
			uloop_timeout_set(&host->timeout, 1);
			return NULL;
		}

		host = add_host(rif, lladdr, ipaddr);
	} else {
		host->cleanup_pending = false;
		uloop_timeout_set(&host->timeout, host_timeout * 1000);
		send_gratuitous_arp(rif, ipaddr);
	}

	return host;
}

static void relay_arp_request(struct relayd_interface *from_rif, struct arp_packet *pkt)
{
	struct relayd_interface *rif;
	struct arp_packet reqpkt;

	memcpy(&reqpkt, pkt, sizeof(reqpkt));
	list_for_each_entry(rif, &interfaces, list) {
		if (rif == from_rif)
			continue;

		memcpy(reqpkt.eth.ether_shost, rif->sll.sll_addr, ETH_ALEN);
		memset(reqpkt.eth.ether_dhost, 0xff, ETH_ALEN);
		memcpy(reqpkt.arp.arp_sha, rif->sll.sll_addr, ETH_ALEN);
		memset(reqpkt.arp.arp_tha, 0, ETH_ALEN);

		rdx_trace("%s: relaying ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
			rif->ifname, IP_BUF(reqpkt.arp.arp_tpa),
			IP_BUF(reqpkt.arp.arp_spa), MAC_BUF(reqpkt.eth.ether_shost));

		sendto(rif->fd.fd, &reqpkt, sizeof(reqpkt), 0,
			(struct sockaddr *) &rif->sll, sizeof(rif->sll));
	}
}

static void recv_arp_request(struct relayd_interface *rif, struct arp_packet *pkt)
{
	struct relayd_host *host;

	rdx_trace("%s: ARP who-has "IP_FMT", tell "IP_FMT" ("MAC_FMT")",
		rif->ifname,
		IP_BUF(pkt->arp.arp_tpa),
		IP_BUF(pkt->arp.arp_spa),
		MAC_BUF(pkt->eth.ether_shost));

	if (!memcmp(pkt->eth.ether_shost, rif->sll.sll_addr, ETH_ALEN) ||
			!ipv4_is_valid_host(pkt->arp.arp_tpa))
		return;

	if (ipv4_is_valid_host(pkt->arp.arp_spa)) {
		host = find_host_by_ipaddr(NULL, pkt->arp.arp_spa);
		if (!host || host->rif != rif)
			relayd_refresh_host(rif, pkt->eth.ether_shost, pkt->arp.arp_spa);
	}

	if (local_route_table && !memcmp(pkt->arp.arp_tpa, local_addr, sizeof(local_addr))) {
		if (ipv4_is_valid_host(pkt->arp.arp_spa))
			send_arp_reply(rif, local_addr, pkt->arp.arp_sha, pkt->arp.arp_spa);
		else if (!memcmp(pkt->arp.arp_spa, "\x00\x00\x00\x00", 4))
			send_arp_reply(rif, local_addr, NULL, local_addr);
		return;
	}

	if (!ipv4_is_valid_host(pkt->arp.arp_spa) ||
			!ipv4_in_arp_subnet(pkt->arp.arp_spa) ||
			!ipv4_in_arp_subnet(pkt->arp.arp_tpa))
		return;

	host = find_host_by_ipaddr(NULL, pkt->arp.arp_tpa);

	/*
	 * If a host is being pinged because of a timeout, do not use the cached
	 * entry here. That way we can avoid giving out stale data in case the node
	 * has moved. We shouldn't relay requests here either, as we might miss our
	 * chance to create a host route.
	 */
	if (host && host->cleanup_pending)
		return;

	relay_arp_request(rif, pkt);
}

static void recv_arp_reply(struct relayd_interface *rif, struct arp_packet *pkt)
{
	struct relayd_host *host;

	rdx_trace("%s: received ARP reply for "IP_FMT" from "MAC_FMT", deliver to "IP_FMT,
		rif->ifname,
		IP_BUF(pkt->arp.arp_spa),
		MAC_BUF(pkt->eth.ether_shost),
		IP_BUF(pkt->arp.arp_tpa));

	if (!memcmp(pkt->eth.ether_shost, rif->sll.sll_addr, ETH_ALEN))
		return;

	if (memcmp(pkt->arp.arp_sha, rif->sll.sll_addr, ETH_ALEN) != 0)
		relayd_refresh_host(rif, pkt->arp.arp_sha, pkt->arp.arp_spa);

	if (!ipv4_is_valid_host(pkt->arp.arp_spa) ||
			!ipv4_is_valid_host(pkt->arp.arp_tpa) ||
			!ipv4_in_arp_subnet(pkt->arp.arp_spa) ||
			!ipv4_in_arp_subnet(pkt->arp.arp_tpa))
		return;

	host = find_host_by_ipaddr(NULL, pkt->arp.arp_tpa);
	if (!host)
		return;

	if (host->rif == rif)
		return;

	send_arp_reply(host->rif, pkt->arp.arp_spa, host->lladdr, host->ipaddr);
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

void relayd_forward_bcast_packet(struct relayd_interface *from_rif, void *packet, int len)
{
	struct relayd_interface *rif;
	struct ether_header *eth = packet;

	list_for_each_entry(rif, &interfaces, list) {
		if (rif == from_rif || rif->bcast_fd.fd < 0)
			continue;

		rdx_trace("%s: forwarding broadcast packet to %s", from_rif->ifname, rif->ifname);
		memcpy(eth->ether_shost, rif->sll.sll_addr, ETH_ALEN);
		send(rif->bcast_fd.fd, packet, len, 0);
	}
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
		memcpy(rif->src_ip, DUMMY_IP, sizeof(rif->src_ip));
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

	list_for_each_entry(rt, &pending_routes, rt.list)
		list_for_each_entry(rif, &interfaces, list)
			send_arp_request(rif, rt->gateway);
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
	arp_subnet4_enabled = relayd_config->arp_subnet4_ifname[0] != '\0';
	arp_subnet_count = 0;
	if (arp_subnet4_enabled) {
		struct relayd_interface *ref =
				relayd_get_interface_by_name(relayd_config->arp_subnet4_ifname);
		if (ref && ref->ifindex > 0) {
			ssize_t cnt = relayd_get_ipv4_subnets(ref->ifindex, arp_subnets,
					ARRAY_SIZE(arp_subnets));
			if (cnt > 0)
				arp_subnet_count = (size_t)cnt;
		}
		rdx_info("arp-subnet4 (%s): %zu active IPv4 subnet(s)",
				relayd_config->arp_subnet4_ifname, arp_subnet_count);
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
	arp_subnet4_enabled = false;
	arp_subnet_count = 0;
}
