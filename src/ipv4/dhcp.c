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
 */

#include <sys/socket.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>

#define RDX_LOG_SUBSYS RDX_SUBSYS_DHCP4
#include "relaydx.h"

struct ip_packet {
	struct ether_header eth;
	struct iphdr iph;
} __packed;


enum {
	DHCP_OPTION_SUBNET_MASK = 0x01,
	DHCP_OPTION_ROUTER = 0x03,
	DHCP_OPTION_MSG_TYPE = 0x35,
	DHCP_OPTION_ROUTES = 0x79,
	DHCP_OPTION_END	= 0xff,
};

enum {
	DHCP_MSG_NAK = 6,
};

struct dhcp_option {
	uint8_t code;
	uint8_t len;
	uint8_t data[];
};

struct dhcp_header {
	uint8_t op, htype, hlen, hops;
	uint32_t xit;
	uint16_t secs, flags;
	struct in_addr ciaddr, yiaddr, siaddr, giaddr;
	unsigned char chaddr[16];
	unsigned char sname[64];
	unsigned char file[128];
	uint32_t cookie;
	uint8_t option_data[];
} __packed;

static uint16_t
chksum(uint16_t sum, const uint8_t *data, uint16_t len)
{
	const uint8_t *last;
	uint16_t t;

	last = data + len - 1;

	while(data < last) {
		t = (data[0] << 8) + data[1];
		sum += t;
		if(sum < t)
			sum++;
		data += 2;
	}

	if(data == last) {
		t = (data[0] << 8) + 0;
		sum += t;
		if(sum < t)
			sum++;
	}

	return sum;
}

static void
update_udp_checksum(const uint8_t *saddr_daddr, struct udphdr *udp, int udplen)
{
	uint16_t sum;

	udp->check = 0;
	sum = (uint16_t)udplen + IPPROTO_UDP;
	sum = chksum(sum, saddr_daddr, 8);
	sum = chksum(sum, (const uint8_t *)udp, (uint16_t)udplen);
	sum = ~sum;
	if (sum == 0)
		sum = 0xffff;

	udp->check = htons(sum);
}

void
relayd_fixup_bcast_udp_checksum(void *data, int len)
{
	struct ip_packet *pkt = data;
	struct udphdr *udp;
	const uint8_t *addrs;
	int ip_header_len;
	int tot_len;
	int udplen;

	if (len < (int)(sizeof(pkt->eth) + sizeof(pkt->iph)))
		return;
	if (pkt->eth.ether_type != htons(ETH_P_IP) ||
			pkt->iph.version != 4 || pkt->iph.ihl < 5 ||
			pkt->iph.protocol != IPPROTO_UDP)
		return;
	if (ntohs(pkt->iph.frag_off) & (IP_MF | IP_OFFMASK))
		return;

	ip_header_len = pkt->iph.ihl << 2;
	tot_len = ntohs(pkt->iph.tot_len);
	if (tot_len < ip_header_len ||
			(int)sizeof(pkt->eth) + tot_len > len)
		return;

	udp = (struct udphdr *)((uint8_t *)&pkt->iph + ip_header_len);
	if ((uint8_t *)(udp + 1) > (uint8_t *)data + len)
		return;

	udplen = ntohs(udp->len);
	if (udplen < (int)sizeof(*udp) || ip_header_len + udplen > tot_len ||
			udp->check == 0)
		return;

	addrs = (const uint8_t *)data + sizeof(pkt->eth) +
			offsetof(struct iphdr, saddr);
	update_udp_checksum(addrs, udp, udplen);
}

static void
parse_dhcp_options(struct relayd_interface *rif, struct relayd_host *host,
		struct dhcp_header *dhcp, int len)
{
	uint8_t *cursor = dhcp->option_data;
	uint8_t *end = (uint8_t *)dhcp + len;
	static const uint8_t dest[4] = {0, 0, 0, 0};
	struct relayd_interface *only_rif =
			relayd_is_upstream_interface(rif) ? rif : NULL;

	while (cursor < end) {
		uint8_t code = *cursor++;
		uint8_t option_len;
		uint8_t *option_data;

		if (code == 0)
			continue;
		if (code == DHCP_OPTION_END)
			break;
		if (cursor >= end)
			break;
		option_len = *cursor++;
		if ((size_t)(end - cursor) < option_len)
			break;
		option_data = cursor;
		cursor += option_len;

		switch (code) {
		case DHCP_OPTION_ROUTER:
			rdx_debug("Found DHCPv4 router option (len=%u)",
					option_len);
			if (option_len < 4 || option_data[0] == 0 ||
					option_data[0] == 127 || option_data[0] >= 224)
				break;
			relayd_note_dhcp_router(rif, option_data);
			if (host && !memcmp(option_data, host->ipaddr, 4))
				relayd_add_host_route(host, dest, 0);
			else
				relayd_add_pending_route_on(only_rif, option_data, dest, 0, 10000);
			break;
		case DHCP_OPTION_ROUTES:
			rdx_debug("Found DHCPv4 static routes option (len=%u)",
					option_len);
			break;
		default:
			rdx_trace("Skipping unknown DHCPv4 option 0x%02x", code);
			break;
		}
	}
}

static void
inspect_dhcp_reply_subnet(struct relayd_interface *rif,
		struct dhcp_header *dhcp, int len)
{
	uint8_t *cursor = dhcp->option_data;
	uint8_t *end = (uint8_t *)dhcp + len;
	const uint8_t *subnet_mask = NULL;
	uint8_t msg_type = 0;

	if (dhcp->yiaddr.s_addr == 0)
		return;

	while (cursor < end) {
		uint8_t code = *cursor++;
		uint8_t option_len;
		uint8_t *option_data;

		if (code == 0)
			continue;
		if (code == DHCP_OPTION_END)
			break;
		if (cursor >= end)
			break;
		option_len = *cursor++;
		if ((size_t)(end - cursor) < option_len)
			break;
		option_data = cursor;
		cursor += option_len;

		if (code == DHCP_OPTION_SUBNET_MASK && option_len >= 4)
			subnet_mask = option_data;
		else if (code == DHCP_OPTION_MSG_TYPE && option_len >= 1)
			msg_type = option_data[0];
	}

	if (msg_type != DHCP_MSG_NAK && subnet_mask) {
		relayd_learn_arp_subnet_from_dhcp(rif,
				(const uint8_t *)&dhcp->yiaddr.s_addr, subnet_mask);
	}
}

bool relayd_handle_dhcp_packet(struct relayd_interface *rif, void *data, int len, bool forward, bool parse)
{
	struct ip_packet *pkt = data;
	struct udphdr *udp;
	struct dhcp_header *dhcp;
	struct relayd_host *host;
	bool has_upstream;
	bool from_upstream;
	int udplen;
	int ip_header_len;
	int frame_payload_len;

	if (len < (int)(sizeof(pkt->eth) + sizeof(pkt->iph)))
		return false;
	if (pkt->eth.ether_type != htons(ETH_P_IP))
		return false;

	if (pkt->iph.version != 4 || pkt->iph.ihl < 5)
		return false;

	if (ntohs(pkt->iph.frag_off) & (IP_MF | IP_OFFMASK))
		return false;

	ip_header_len = pkt->iph.ihl << 2;
	frame_payload_len = len - (int)sizeof(pkt->eth);
	if (ip_header_len > frame_payload_len ||
			ntohs(pkt->iph.tot_len) < ip_header_len)
		return false;

	if (pkt->iph.protocol != IPPROTO_UDP)
		return false;

	udp = (void *) ((char *) &pkt->iph + (pkt->iph.ihl << 2));
	dhcp = (void *) (udp + 1);

	if ((uint8_t *)udp  + sizeof(*udp)  > (uint8_t *)data + len ||
	    (uint8_t *)dhcp + sizeof(*dhcp) > (uint8_t *)data + len)
		return false;

	udplen = ntohs(udp->len);
	if (udplen < (int)(sizeof(*udp) + sizeof(*dhcp)) ||
			udplen > len - ((char *)udp - (char *)data) ||
			ip_header_len + udplen > ntohs(pkt->iph.tot_len))
		return false;

	if (udp->dest != htons(67) && udp->source != htons(67))
		return false;

	if ((dhcp->op != 1 && dhcp->op != 2) ||
			dhcp->cookie != htonl(0x63825363))
		return false;

	if (!forward)
		return true;

	has_upstream = relayd_has_upstream_interface();
	from_upstream = relayd_is_upstream_interface(rif);

	if (has_upstream) {
		if (dhcp->op == 1) {
			/* Never relay upstream WAN/Wi-Fi clients' DHCP requests downstream. */
			if (from_upstream)
				return true;
			if (dhcp->hlen == ETH_ALEN)
				relayd_note_downstream_dhcp_client(dhcp->chaddr);
			relayd_note_downstream_dhcp_client(pkt->eth.ether_shost);
		} else {
			/*
			 * Never leak a rogue downstream DHCP server onto the upstream WAN,
			 * and ignore broadcast DHCP replies on shared Wi-Fi addressed to
			 * unrelated third-party wireless clients.
			 */
			if (!from_upstream)
				return true;
			if (dhcp->hlen == ETH_ALEN &&
					!relayd_is_downstream_dhcp_client(dhcp->chaddr))
				return true;
		}
	}

	if (dhcp->op == 2) {
		int dhcp_len = udplen - (int)sizeof(struct udphdr);

		if (from_upstream)
			inspect_dhcp_reply_subnet(rif, dhcp, dhcp_len);
		host = relayd_refresh_host(rif, pkt->eth.ether_shost,
				(const uint8_t *)&pkt->iph.saddr);
		if (parse)
			parse_dhcp_options(rif, host, dhcp, dhcp_len);
	}

	rdx_trace("%s: handling DHCPv4 %s", rif->ifname,
			(dhcp->op == 1 ? "request" : "response"));

	dhcp->flags |= htons(DHCP_FLAG_BROADCAST);

	update_udp_checksum((const uint8_t *)data + sizeof(pkt->eth) +
			offsetof(struct iphdr, saddr), udp, udplen);

	relayd_forward_bcast_packet_filtered(rif, data, len,
			has_upstream && dhcp->op == 1);

	return true;
}


