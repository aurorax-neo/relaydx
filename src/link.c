/*
 * Interface readiness and rtnetlink monitoring for relaydx.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <net/if.h>
#include <sys/ioctl.h>

#include <linux/if_link.h>

#define RDX_LOG_SUBSYS RDX_SUBSYS_LINK
#include "relaydx.h"

#define MAX_TRACKED_MASTER_V6 32
#define RELAYDX_IFA_PROTO 11
#define RTPROT_RELAYDX 169U

struct tracked_v6_addr {
	uint32_t ifindex;
	uint8_t prefixlen;
	struct in6_addr addr;
};

struct addr_fingerprint {
	bool valid;
	size_t count;
	uint64_t xor_hash;
	uint64_t sum_hash;
	struct tracked_v6_addr master_v6[MAX_TRACKED_MASTER_V6];
	size_t master_v6_count;
};

static struct uloop_fd watch_fd = {.fd = -1};
static int status_socket = -1;
static int query_socket = -1;
static uint32_t query_seq;
static const char *const *watched_names;
static size_t watched_count;
static const struct relayd_config *watch_config;
static const char *watch_master_name;
static relayd_link_event_cb event_callback;
static void *event_context;
static struct addr_fingerprint baseline_fp;
static bool master_v6_cap_logged;

static bool config_ipv6_enabled(const struct relayd_config *cfg)
{
	return cfg && (cfg->enable_router_discovery_relay ||
			cfg->enable_dhcpv6_relay || cfg->enable_ndp_relay);
}

static bool config_ipv6_relay(const struct relayd_config *cfg)
{
	if (!cfg)
		return false;
	return cfg->enable_ndp_relay ||
			(cfg->enable_router_discovery_relay &&
			 !cfg->enable_router_discovery_server) ||
			(cfg->enable_dhcpv6_relay &&
			 !cfg->enable_dhcpv6_server);
}

static bool interface_needs_ipv6_linklocal(const struct relayd_config *cfg,
		const char *master_ifname, const char *ifname)
{
	if (!cfg || !ifname || !strcmp(ifname, "."))
		return false;
	if (master_ifname && !strcmp(ifname, master_ifname))
		return config_ipv6_relay(cfg);
	return config_ipv6_enabled(cfg);
}

static bool interface_tracks_ipv6_global(const struct relayd_config *cfg,
		const char *master_ifname, const char *ifname)
{
	if (!cfg || !ifname || !strcmp(ifname, "."))
		return false;
	if (master_ifname && !strcmp(ifname, master_ifname))
		return config_ipv6_relay(cfg);
	/*
	 * When NDP relay is enabled, ndp.c mirrors master's global/ULA addresses
	 * onto slave interfaces via RTM_NEWADDR. Exclude slave globals in that mode
	 * so self-mirrored addresses never trigger a runtime reload loop.
	 */
	return config_ipv6_enabled(cfg) && !cfg->enable_ndp_relay;
}

static bool interface_is_watched(int ifindex, const char *ifname)
{
	if (ifindex > 0 && relayd_get_interface_by_index(ifindex))
		return true;
	for (size_t i = 0; i < watched_count; ++i) {
		if (!strcmp(watched_names[i], "."))
			continue;
		if (ifname && !strcmp(watched_names[i], ifname))
			return true;
		if (ifindex > 0 &&
				if_nametoindex(watched_names[i]) == (unsigned int)ifindex)
			return true;
	}
	return false;
}

static const char *watched_name_by_index(unsigned int ifindex)
{
	struct relayd_interface *rif;

	if (ifindex == 0)
		return NULL;
	rif = relayd_get_interface_by_index((int)ifindex);
	if (rif && strcmp(rif->ifname, ".") != 0)
		return rif->ifname;

	for (size_t i = 0; i < watched_count; ++i) {
		if (!strcmp(watched_names[i], "."))
			continue;
		if (if_nametoindex(watched_names[i]) == ifindex)
			return watched_names[i];
	}
	return NULL;
}

static uint64_t hash_addr_entry(uint32_t ifindex, uint8_t family,
		uint8_t prefixlen, uint8_t flags, const void *addr, size_t addr_len)
{
	uint64_t h = 14695981039346656037ULL;
	const uint8_t *bytes = addr;
	uint8_t meta[7];

	memcpy(meta, &ifindex, 4);
	meta[4] = family;
	meta[5] = prefixlen;
	meta[6] = flags;

	for (size_t i = 0; i < sizeof(meta); ++i) {
		h ^= meta[i];
		h *= 1099511628211ULL;
	}
	for (size_t i = 0; i < addr_len; ++i) {
		h ^= bytes[i];
		h *= 1099511628211ULL;
	}
	/* SplitMix64 finalizer for order-independent set mixing */
	h ^= h >> 30;
	h *= 0xbf58476d1ce4e5b9ULL;
	h ^= h >> 27;
	h *= 0x94d049bb133111ebULL;
	h ^= h >> 31;
	return h;
}

static bool compute_addr_fingerprint(struct addr_fingerprint *out)
{
	struct {
		struct nlmsghdr nh;
		struct ifaddrmsg ifa;
	} req = {
		.nh = {
			.nlmsg_len = sizeof(req),
			.nlmsg_type = RTM_GETADDR,
			.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP,
			.nlmsg_seq = ++query_seq,
		},
		.ifa = {.ifa_family = AF_UNSPEC},
	};
	uint8_t buf[8192];

	memset(out, 0, sizeof(*out));
	if (query_socket < 0 ||
			send(query_socket, &req, sizeof(req), 0) != (ssize_t)sizeof(req))
		return false;

	for (;;) {
		ssize_t len = recv(query_socket, buf, sizeof(buf), 0);
		struct nlmsghdr *nh;

		if (len < 0) {
			if (errno == EINTR)
				continue;
			return false;
		}

		for (nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, len);
				nh = NLMSG_NEXT(nh, len)) {
			struct ifaddrmsg *ifa;
			struct rtattr *rta;
			const char *ifname;
			uint64_t entry_hash = 0;
			bool include = false;
			int alen;

			if (nh->nlmsg_seq != req.nh.nlmsg_seq)
				continue;
			if (nh->nlmsg_type == NLMSG_DONE) {
				out->valid = true;
				return true;
			}
			if (nh->nlmsg_type == NLMSG_ERROR)
				return false;
			if (nh->nlmsg_type != RTM_NEWADDR)
				continue;

			ifa = NLMSG_DATA(nh);
			if (NLMSG_PAYLOAD(nh, 0) < sizeof(*ifa))
				continue;
			ifname = watched_name_by_index(ifa->ifa_index);
			if (!ifname)
				continue;

			alen = IFA_PAYLOAD(nh);
			if (ifa->ifa_family == AF_INET) {
				const uint8_t *local_ip = NULL;
				const uint8_t *addr_ip = NULL;
				const uint8_t *chosen;

				if (!watch_config || !watch_config->enable_ipv4)
					continue;
				for (rta = IFA_RTA(ifa); RTA_OK(rta, alen);
						rta = RTA_NEXT(rta, alen)) {
					if (rta->rta_type == IFA_LOCAL && RTA_PAYLOAD(rta) >= 4)
						local_ip = RTA_DATA(rta);
					else if (rta->rta_type == IFA_ADDRESS &&
							RTA_PAYLOAD(rta) >= 4)
						addr_ip = RTA_DATA(rta);
				}
				chosen = local_ip ? local_ip : addr_ip;
				if (chosen) {
					entry_hash = hash_addr_entry(ifa->ifa_index, AF_INET,
							ifa->ifa_prefixlen, 0, chosen, 4);
					include = true;
				}
			} else if (ifa->ifa_family == AF_INET6) {
				const struct in6_addr *addr6 = NULL;
				const struct in6_addr *local6 = NULL;
				uint8_t addr_proto = 0;

				if (!config_ipv6_enabled(watch_config) ||
						(ifa->ifa_flags & (IFA_F_DADFAILED | IFA_F_TENTATIVE)))
					continue;
				for (rta = IFA_RTA(ifa); RTA_OK(rta, alen);
						rta = RTA_NEXT(rta, alen)) {
					if (rta->rta_type == IFA_ADDRESS &&
							RTA_PAYLOAD(rta) >= sizeof(*addr6))
						addr6 = RTA_DATA(rta);
					else if (rta->rta_type == IFA_LOCAL &&
							RTA_PAYLOAD(rta) >= sizeof(*local6))
						local6 = RTA_DATA(rta);
					else if (rta->rta_type == RELAYDX_IFA_PROTO &&
							RTA_PAYLOAD(rta) >= sizeof(addr_proto))
						addr_proto = *(const uint8_t *)RTA_DATA(rta);
				}
				if (local6)
					addr6 = local6;
				if (!addr6 || addr_proto == RTPROT_RELAYDX)
					continue;
				if (IN6_IS_ADDR_LINKLOCAL(addr6)) {
					if (interface_needs_ipv6_linklocal(watch_config,
							watch_master_name, ifname)) {
						entry_hash = hash_addr_entry(ifa->ifa_index, AF_INET6,
								ifa->ifa_prefixlen, 0, addr6, sizeof(*addr6));
						include = true;
					}
				} else if (ifa->ifa_scope == RT_SCOPE_UNIVERSE &&
						!IN6_IS_ADDR_LOOPBACK(addr6) &&
						!IN6_IS_ADDR_MULTICAST(addr6)) {
					if (watch_master_name && !strcmp(ifname, watch_master_name) &&
							config_ipv6_relay(watch_config)) {
						/*
						 * Privacy (temporary) addresses rotate and deprecate on
						 * their own schedule; ndp.c mirrors them live, so they
						 * must not force a full runtime reload.
						 */
						if (ifa->ifa_flags & (IFA_F_DEPRECATED | IFA_F_TEMPORARY))
							continue;
						if (out->master_v6_count < MAX_TRACKED_MASTER_V6) {
							struct tracked_v6_addr *slot =
									&out->master_v6[out->master_v6_count++];
							slot->ifindex = ifa->ifa_index;
							slot->prefixlen = ifa->ifa_prefixlen;
							slot->addr = *addr6;
						} else if (!master_v6_cap_logged) {
							rdx_warn("Upstream has more than %d global "
									"IPv6 addresses; extra addresses are not "
									"tracked for reload", MAX_TRACKED_MASTER_V6);
							master_v6_cap_logged = true;
						}
					} else if (interface_tracks_ipv6_global(watch_config,
							watch_master_name, ifname)) {
						uint8_t dep = (ifa->ifa_flags & IFA_F_DEPRECATED) ? 1 : 0;
						entry_hash = hash_addr_entry(ifa->ifa_index, AF_INET6,
								ifa->ifa_prefixlen, dep, addr6, sizeof(*addr6));
						include = true;
					}
				}
			}

			if (include) {
				out->count++;
				out->xor_hash ^= entry_hash;
				out->sum_hash += entry_hash;
			}
		}
	}
}

static const char *link_message_name(struct nlmsghdr *header,
		struct ifinfomsg *info)
{
	int length = IFLA_PAYLOAD(header);
	struct rtattr *attribute;

	for (attribute = IFLA_RTA(info); RTA_OK(attribute, length);
			attribute = RTA_NEXT(attribute, length)) {
		if (attribute->rta_type == IFLA_IFNAME && RTA_PAYLOAD(attribute) > 0)
			return RTA_DATA(attribute);
	}
	return NULL;
}

static void handle_link_messages(struct uloop_fd *fd, unsigned int events)
{
	uint8_t buffer[8192];
	bool saw_addr_event = false;
	bool overflowed = false;

	(void)events;
	for (;;) {
		ssize_t length = recv(fd->fd, buffer, sizeof(buffer), MSG_DONTWAIT);
		struct nlmsghdr *header;

		if (length < 0) {
			if (errno == EINTR)
				continue;
			if (errno == ENOBUFS) {
				/* Kernel dropped events: keep draining, then resync. */
				overflowed = true;
				continue;
			}
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				rdx_err("Interface monitor receive failed: %s",
						strerror(errno));
			break;
		}
		if (length == 0)
			break;

		for (header = (struct nlmsghdr *)buffer; NLMSG_OK(header, length);
				header = NLMSG_NEXT(header, length)) {
			if (header->nlmsg_type == RTM_NEWLINK ||
					header->nlmsg_type == RTM_DELLINK) {
				struct ifinfomsg *info = NLMSG_DATA(header);
				const char *name;
				bool available;

				if (NLMSG_PAYLOAD(header, 0) < sizeof(*info))
					continue;
				name = link_message_name(header, info);
				if (!interface_is_watched(info->ifi_index, name))
					continue;
				available = header->nlmsg_type == RTM_NEWLINK &&
						(info->ifi_flags & IFF_UP) &&
						(info->ifi_flags & IFF_RUNNING);
				if (event_callback)
					event_callback(available, false, event_context);
			} else if (header->nlmsg_type == RTM_NEWADDR ||
					header->nlmsg_type == RTM_DELADDR) {
				struct ifaddrmsg *info = NLMSG_DATA(header);

				if (NLMSG_PAYLOAD(header, 0) < sizeof(*info) ||
						(info->ifa_family != AF_INET &&
						 info->ifa_family != AF_INET6) ||
						!interface_is_watched(info->ifa_index, NULL))
					continue;
				saw_addr_event = true;
			}
		}
	}

	if (overflowed) {
		rdx_warn("Interface monitor overflowed; resynchronizing");
		if (event_callback)
			event_callback(false, true, event_context);
		return;
	}
	if (saw_addr_event && event_callback)
		event_callback(true, true, event_context);
}

int relayd_link_watch_init(const char *const *ifnames, size_t count,
		const struct relayd_config *config, const char *master_ifname,
		relayd_link_event_cb callback, void *context)
{
	struct sockaddr_nl address = {
		.nl_family = AF_NETLINK,
		.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR,
	};

	watched_names = ifnames;
	watched_count = count;
	watch_config = config;
	watch_master_name = master_ifname;
	event_callback = callback;
	event_context = context;
	memset(&baseline_fp, 0, sizeof(baseline_fp));

	status_socket = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (status_socket < 0)
		goto error;
	query_socket = relayd_open_rtnl_socket();
	if (query_socket < 0)
		goto error;
	watch_fd.fd = socket(AF_NETLINK,
			SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
	if (watch_fd.fd < 0)
		goto error;
	if (bind(watch_fd.fd, (struct sockaddr *)&address, sizeof(address)) < 0)
		goto error;

	watch_fd.cb = handle_link_messages;
	if (uloop_fd_add(&watch_fd, ULOOP_READ | ULOOP_EDGE_TRIGGER) < 0)
		goto error;
	return 0;

error:
	relayd_link_watch_done();
	return -1;
}

void relayd_link_watch_done(void)
{
	if (watch_fd.registered)
		uloop_fd_delete(&watch_fd);
	if (watch_fd.fd >= 0) {
		close(watch_fd.fd);
		watch_fd.fd = -1;
	}
	if (query_socket >= 0) {
		close(query_socket);
		query_socket = -1;
	}
	if (status_socket >= 0) {
		close(status_socket);
		status_socket = -1;
	}
	watched_names = NULL;
	watched_count = 0;
	watch_config = NULL;
	watch_master_name = NULL;
	event_callback = NULL;
	event_context = NULL;
	memset(&baseline_fp, 0, sizeof(baseline_fp));
}

void relayd_link_watch_sync(void)
{
	compute_addr_fingerprint(&baseline_fp);
}

static bool master_v6_contains(const struct addr_fingerprint *fp,
		const struct tracked_v6_addr *needle)
{
	for (size_t i = 0; i < fp->master_v6_count; ++i) {
		const struct tracked_v6_addr *cand = &fp->master_v6[i];
		if (cand->ifindex == needle->ifindex &&
				cand->prefixlen == needle->prefixlen &&
				IN6_ARE_ADDR_EQUAL(&cand->addr, &needle->addr))
			return true;
	}
	return false;
}

bool relayd_link_watch_addr_changed(void)
{
	struct addr_fingerprint current;

	if (!baseline_fp.valid || !compute_addr_fingerprint(&current))
		return true;
	if (current.count != baseline_fp.count ||
			current.xor_hash != baseline_fp.xor_hash ||
			current.sum_hash != baseline_fp.sum_hash) {
		rdx_debug("Effective address fingerprint changed (%zu -> %zu); "
				"scheduling reload", baseline_fp.count, current.count);
		return true;
	}

	/*
	 * Reload if any previously active global/ULA IPv6 address on master
	 * disappeared or became deprecated. Pure additions of a newly acquired
	 * SLAAC/DHCPv6 address on master are mirrored live by ndp.c and absorbed
	 * into baseline_fp without tearing down active sessions.
	 */
	for (size_t i = 0; i < baseline_fp.master_v6_count; ++i) {
		if (!master_v6_contains(&current, &baseline_fp.master_v6[i])) {
			rdx_debug("Tracked upstream IPv6 address removed or deprecated; "
					"scheduling reload");
			return true;
		}
	}
	if (current.master_v6_count > baseline_fp.master_v6_count) {
		memcpy(baseline_fp.master_v6, current.master_v6,
				sizeof(baseline_fp.master_v6));
		baseline_fp.master_v6_count = current.master_v6_count;
	}
	return false;
}

bool relayd_interfaces_ready(const char *const *ifnames, size_t count,
		const struct relayd_config *config, const char *master_ifname,
		char *unavailable, size_t unavailable_size)
{
	int probe_sock = status_socket;
	bool close_probe = false;

	if (probe_sock < 0) {
		probe_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (probe_sock < 0)
			return false;
		close_probe = true;
	}

	for (size_t i = 0; i < count; ++i) {
		struct ifreq request = {0};
		bool ready;

		if (!strcmp(ifnames[i], "."))
			continue;
		strncpy(request.ifr_name, ifnames[i], sizeof(request.ifr_name) - 1);
		ready = ioctl(probe_sock, SIOCGIFFLAGS, &request) == 0 &&
				(request.ifr_flags & IFF_UP) &&
				(request.ifr_flags & IFF_RUNNING);
		if (!ready) {
			if (unavailable && unavailable_size > 0)
				snprintf(unavailable, unavailable_size, "%s", ifnames[i]);
			if (close_probe)
				close(probe_sock);
			return false;
		}

		if (interface_needs_ipv6_linklocal(config, master_ifname,
				ifnames[i])) {
			struct ifreq idx_req = {0};

			strncpy(idx_req.ifr_name, ifnames[i],
					sizeof(idx_req.ifr_name) - 1);
			if (ioctl(probe_sock, SIOCGIFINDEX, &idx_req) < 0 ||
					idx_req.ifr_ifindex <= 0 ||
					relayd_get_interface_linklocal(idx_req.ifr_ifindex,
							NULL) < 0) {
				if (unavailable && unavailable_size > 0)
					snprintf(unavailable, unavailable_size,
							"%s (IPv6 link-local DAD)", ifnames[i]);
				if (close_probe)
					close(probe_sock);
				return false;
			}
		}
	}
	if (unavailable && unavailable_size > 0)
		unavailable[0] = '\0';
	if (close_probe)
		close(probe_sock);
	return true;
}
