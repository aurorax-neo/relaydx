/*
 * relaydx unified command-line entry point.
 */
#include <errno.h>
#include <ctype.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define RDX_LOG_SUBSYS RDX_SUBSYS_CORE
#include "relaydx.h"

struct relayd_config relaydx_config;

struct interface_spec {
	char *name;
	bool managed;
	bool external;
};

struct string_list {
	char **items;
	size_t count;
};

enum {
	OPT_SERVER6 = 1000,
	OPT_DHCP4,
	OPT_BCAST4,
	OPT_ARP_SUBNET4,
	OPT_ARP_TIMEOUT4,
	OPT_ARP_TRIES4,
	OPT_GATEWAY4,
	OPT_ROUTE4,
	OPT_LOCAL4,
	OPT_TABLE4,
	OPT_NO_DHCP4_ROUTER,
	OPT_NO_HOST_ROUTE4,
	OPT_RA6,
	OPT_DHCP6,
	OPT_NDP6,
	OPT_DNS6,
	OPT_RA_MODE6,
	OPT_RA_PREF6,
	OPT_RA_OFFLINK6,
	OPT_RA_ULA_DEFAULT6,
	OPT_RA_DEPRECATE_ULA6,
	OPT_LEASE_FILE6,
	OPT_LEASE_HOOK6,
	OPT_STATIC_LEASE6,
	OPT_NDP_PREFIX6,
	OPT_NDP_EXTERNAL6,
	OPT_NO_NDP_ROUTE6,
	OPT_LOG_LEVEL,
	OPT_DAEMON,
	OPT_NO_WATCH,
	OPT_NO_SYSCTL,
};

#define RELOAD_DEBOUNCE_MS 400
#define RELOAD_MAX_DEBOUNCE_MS 1500

static char *upstream_name;
static bool upstream_managed = true;
static struct interface_spec *downstreams;
static size_t downstream_count;
static char *lease_file6_storage;
static char *lease_hook6_storage;
static volatile sig_atomic_t terminate_requested;
static bool runtime_active;
static bool runtime_ipv4_started;
static bool runtime_ipv6_attempted;
static bool reload_requested;
static struct uloop_timeout retry_timer;
static struct uloop_timeout reload_debounce_timer;
static uint64_t reload_debounce_origin_ms;
static struct uloop_timeout watchdog_timer;
static unsigned int watchdog_interval_ms;

static const struct option long_options[] = {
	{"ipv4", no_argument, NULL, '4'},
	{"ipv6", no_argument, NULL, '6'},
	{"server6", no_argument, NULL, OPT_SERVER6},
	{"upstream", required_argument, NULL, 'u'},
	{"downstream", required_argument, NULL, 'd'},
	{"dhcp4", no_argument, NULL, OPT_DHCP4},
	{"bcast4", no_argument, NULL, OPT_BCAST4},
	{"arp-subnet4", no_argument, NULL, OPT_ARP_SUBNET4},
	{"arp-timeout4", required_argument, NULL, OPT_ARP_TIMEOUT4},
	{"arp-tries4", required_argument, NULL, OPT_ARP_TRIES4},
	{"gateway4", required_argument, NULL, OPT_GATEWAY4},
	{"route4", required_argument, NULL, OPT_ROUTE4},
	{"local4", required_argument, NULL, OPT_LOCAL4},
	{"table4", required_argument, NULL, OPT_TABLE4},
	{"no-dhcp4-router", no_argument, NULL, OPT_NO_DHCP4_ROUTER},
	{"no-host-route4", required_argument, NULL, OPT_NO_HOST_ROUTE4},
	{"ra6", required_argument, NULL, OPT_RA6},
	{"dhcp6", required_argument, NULL, OPT_DHCP6},
	{"ndp6", required_argument, NULL, OPT_NDP6},
	{"dns6", required_argument, NULL, OPT_DNS6},
	{"ra-mode6", required_argument, NULL, OPT_RA_MODE6},
	{"ra-pref6", required_argument, NULL, OPT_RA_PREF6},
	{"ra-offlink6", no_argument, NULL, OPT_RA_OFFLINK6},
	{"ra-ula-default6", no_argument, NULL, OPT_RA_ULA_DEFAULT6},
	{"ra-deprecate-ula6", no_argument, NULL, OPT_RA_DEPRECATE_ULA6},
	{"lease-file6", required_argument, NULL, OPT_LEASE_FILE6},
	{"lease-hook6", required_argument, NULL, OPT_LEASE_HOOK6},
	{"static-lease6", required_argument, NULL, OPT_STATIC_LEASE6},
	{"ndp-prefix6", required_argument, NULL, OPT_NDP_PREFIX6},
	{"ndp-external6", required_argument, NULL, OPT_NDP_EXTERNAL6},
	{"no-ndp-route6", no_argument, NULL, OPT_NO_NDP_ROUTE6},
	{"verbose", no_argument, NULL, 'v'},
	{"log-level", required_argument, NULL, OPT_LOG_LEVEL},
	{"daemon", no_argument, NULL, OPT_DAEMON},
	{"pidfile", required_argument, NULL, 'p'},
	{"no-watch", no_argument, NULL, OPT_NO_WATCH},
	{"no-sysctl", no_argument, NULL, OPT_NO_SYSCTL},
	{"help", no_argument, NULL, 'h'},
	{NULL, 0, NULL, 0},
};

static int usage(const char *name, int status)
{
	FILE *out = status ? stderr : stdout;

	fprintf(out,
		"Usage: %s [options] [-u IFACE] -d IFACE [-d IFACE ...]\n\n"
		"Modes & topology:\n"
		"  -4, --ipv4                   Enable IPv4 relay (ARP + host routes)\n"
		"  -6, --ipv6                   Enable IPv6 relay (RA + DHCPv6 + NDP)\n"
		"      --server6                Enable IPv6 server (RA + DHCPv6 on -d)\n"
		"  -u, --upstream IFACE         Upstream (WAN / Wi-Fi) interface\n"
		"  -d, --downstream IFACE       Downstream (LAN / VM) interface (repeatable)\n\n"
		"IPv4 options:\n"
		"      --dhcp4                  Relay DHCPv4 packets\n"
		"      --bcast4                 Relay IPv4 broadcast packets\n"
		"      --arp-subnet4            Restrict IPv4 ARP to -u active subnet\n"
		"      --arp-timeout4 SEC       ARP host expiry timeout (default: 30)\n"
		"      --arp-tries4 COUNT       ARP probes before expiry (default: 5)\n"
		"      --gateway4 IP            Static IPv4 default gateway\n"
		"      --route4 GW:NET/LEN      Static IPv4 subnet route\n"
		"      --local4 IP              Dedicated source IP for local host access\n"
		"      --table4 NUM             First policy routing table (default: 16800)\n"
		"      --no-dhcp4-router        Ignore DHCPv4 router option (Option 3)\n"
		"      --no-host-route4 IFACE   Disable IPv4 host routes on IFACE\n\n"
		"IPv6 core options:\n"
		"      --ra6 relay|server|off   Router Advertisement mode\n"
		"      --dhcp6 relay|server|off DHCPv6 mode\n"
		"      --ndp6 relay|off         NDP proxy mode\n"
		"      --dns6 ADDR|local        Rewrite announced IPv6 DNS servers\n\n"
		"IPv6 RA server options:\n"
		"      --ra-mode6 slaac|both|dhcp\n"
		"                               RA address configuration flags (default: slaac)\n"
		"      --ra-pref6 low|medium|high\n"
		"                               RA router preference (default: medium)\n"
		"      --ra-offlink6            Clear RA prefix on-link (L) flag\n"
		"      --ra-ula-default6        Announce default route even with ULA only\n"
		"      --ra-deprecate-ula6      Deprecate ULA prefixes when GUA exists\n\n"
		"IPv6 DHCPv6 & NDP options:\n"
		"      --lease-file6 FILE       DHCPv6 server lease state file\n"
		"      --lease-hook6 PATH       Executable invoked on DHCPv6 lease updates\n"
		"      --static-lease6 DUID:HEX Static DHCPv6 IA_NA host suffix\n"
		"      --ndp-prefix6 PFX/LEN:IF Static NDP prefix-to-interface binding\n"
		"      --ndp-external6 IFACE    Answer DAD only (no host NDP proxy) on -d IFACE\n"
		"      --no-ndp-route6          Disable learning local /128 routes from NDP\n\n"
		"Process options:\n"
		"  -v, --verbose                Increase logging verbosity (-v debug, -vv trace)\n"
		"      --log-level SPEC         Log level (error|warn|info|debug|trace[,SUBSYS=LEVEL...])\n"
		"      --daemon                 Run in the background\n"
		"  -p, --pidfile FILE           PID file for --daemon (default: /var/run/relaydx.pid)\n"
		"      --no-watch               Exit instead of waiting/reloading on link changes\n"
		"      --no-sysctl              Do not modify /proc/sys/net forwarding sysctls\n"
		"  -h, --help                   Show this help\n",
		name);
	return status;
}

static bool valid_ifname(const char *name)
{
	return name && name[0] && strcmp(name, ".") != 0 &&
			name[0] != '~' && strlen(name) < IFNAMSIZ;
}

/*
 * Options removed in the 0.2 CLI redesign. Recognising them gives upgraded
 * installs a precise message instead of a bare usage dump (and keeps systemd
 * restart loops readable in the journal).
 */
static const struct {
	const char *name;
	const char *replacement;
} legacy_options[] = {
	{"-M", "-u IFACE"},
	{"--master6", "-u IFACE"},
	{"-i", "-u IFACE / -d IFACE (add --no-host-route4 IFACE for unmanaged hosts)"},
	{"--interface", "-u IFACE / -d IFACE (add --no-host-route4 IFACE for unmanaged hosts)"},
	{"-I", "-u IFACE / -d IFACE"},
	{"--managed-interface", "-u IFACE / -d IFACE"},
	{"--broadcast4", "--bcast4"},
	{"--no-dhcp4-parse", "--no-dhcp4-router"},
	{"--timeout4", "--arp-timeout4 SEC"},
	{"--rewrite-dns6", "--dns6 local|ADDR"},
	{"--always-default6", "--ra-ula-default6"},
	{"--deprecate-ula6", "--ra-deprecate-ula6"},
	{"--ra-managed6", "--ra-mode6 slaac|both|dhcp"},
	{"--ra-not-onlink6", "--ra-offlink6"},
	{"--ra-preference6", "--ra-pref6 low|medium|high"},
	{"--state6", "--lease-file6 FILE [--lease-hook6 PATH]"},
	{"--lease6", "--static-lease6 DUID:HEX"},
	{"--static-ndp6", "--ndp-prefix6 PREFIX/LEN:IFACE"},
	{"--learn-routes6", "nothing (route learning is on with NDP relay; --no-ndp-route6 disables it)"},
	{"--rs6", "nothing (the initial RS is automatic with --ra6 relay)"},
	{"--no-interface-watch", "--no-watch"},
	{"--no-forwarding-setup", "--no-sysctl"},
};

static bool report_legacy_options(int argc, char **argv)
{
	for (int i = 1; i < argc; ++i) {
		const char *arg = argv[i];

		if (!strcmp(arg, "--"))
			break;
		if (arg[0] != '-')
			continue;
		if (!strcmp(arg, "--ndp6") &&
				(i + 1 >= argc || argv[i + 1][0] == '-')) {
			fprintf(stderr, "relaydx: '--ndp6' now takes a mode; use "
					"'--ndp6 relay' (see \"Migrating from 0.1.x\" in README.md)\n");
			return true;
		}
		for (size_t j = 0; j < ARRAY_SIZE(legacy_options); ++j) {
			const char *name = legacy_options[j].name;
			size_t len = strlen(name);
			bool match;

			if (name[1] != '-')	/* short option: -M, -Mwan0 */
				match = arg[1] == name[1];
			else
				match = !strncmp(arg, name, len) &&
						(arg[len] == '\0' || arg[len] == '=');
			if (match && arg[1] != '-' && name[1] == '-')
				match = false;
			if (!match)
				continue;
			fprintf(stderr, "relaydx: option '%s' was removed; use %s "
					"(see \"Migrating from 0.1.x\" in README.md)\n",
					name, legacy_options[j].replacement);
			return true;
		}
	}
	return false;
}

static bool valid_static_lease6(const char *spec)
{
	const char *colon = strchr(spec, ':');
	size_t duidlen = colon ? (size_t)(colon - spec) : 0;
	size_t hexlen;

	if (!duidlen || duidlen % 2 || duidlen > 260)
		return false;
	for (size_t i = 0; i < duidlen; ++i) {
		if (!isxdigit((unsigned char)spec[i]))
			return false;
	}
	hexlen = strlen(colon + 1);
	if (hexlen == 0 || hexlen > 8)
		return false;
	for (size_t i = 0; i < hexlen; ++i) {
		if (!isxdigit((unsigned char)colon[1 + i]))
			return false;
	}
	return true;
}

static bool parse_ndp_prefix6(const char *spec, char *ifname, size_t ifname_size)
{
	char ipbuf[INET6_ADDRSTRLEN];
	char iface[IFNAMSIZ];
	struct in6_addr addr;
	unsigned int prefix;
	char extra;

	if (sscanf(spec, "%45[^/]/%u:%15[^:]%c", ipbuf, &prefix, iface,
			&extra) != 3 || prefix > 128 ||
			inet_pton(AF_INET6, ipbuf, &addr) != 1 || !valid_ifname(iface))
		return false;
	snprintf(ifname, ifname_size, "%s", iface);
	return true;
}

static int append_string(struct string_list *list, const char *value)
{
	char **items = realloc(list->items, sizeof(*items) * (list->count + 1));

	if (!items)
		return -1;
	list->items = items;
	list->items[list->count++] = strdup(value);
	return list->items[list->count - 1] ? 0 : -1;
}

static void free_string_list(struct string_list *list)
{
	for (size_t i = 0; i < list->count; ++i)
		free(list->items[i]);
	free(list->items);
	list->items = NULL;
	list->count = 0;
}

static int append_config_string(char ***items, size_t *count, const char *value)
{
	char **new_items = realloc(*items, sizeof(**items) * (*count + 1));

	if (!new_items)
		return -1;
	*items = new_items;
	(*items)[*count] = strdup(value);
	if (!(*items)[*count])
		return -1;
	(*count)++;
	return 0;
}

static int add_downstream_spec(const char *name)
{
	struct interface_spec *new_specs;

	if (!valid_ifname(name))
		return -1;
	for (size_t i = 0; i < downstream_count; ++i) {
		if (!strcmp(downstreams[i].name, name))
			return 0;
	}

	new_specs = realloc(downstreams,
			sizeof(*downstreams) * (downstream_count + 1));
	if (!new_specs)
		return -1;
	downstreams = new_specs;
	downstreams[downstream_count].name = strdup(name);
	if (!downstreams[downstream_count].name)
		return -1;
	downstreams[downstream_count].managed = true;
	downstreams[downstream_count].external = false;
	downstream_count++;
	return 0;
}

static void enable_ipv6_relay(void)
{
	relaydx_config.enable_router_discovery_relay = true;
	relaydx_config.enable_router_discovery_server = false;
	relaydx_config.enable_dhcpv6_relay = true;
	relaydx_config.enable_dhcpv6_server = false;
	relaydx_config.enable_ndp_relay = true;
}

static void enable_ipv6_server(void)
{
	relaydx_config.enable_router_discovery_relay = true;
	relaydx_config.enable_router_discovery_server = true;
	relaydx_config.enable_dhcpv6_relay = true;
	relaydx_config.enable_dhcpv6_server = true;
	relaydx_config.enable_ndp_relay = false;
}

static int set_mode(bool *enabled, bool *server, const char *mode)
{
	if (!strcmp(mode, "relay")) {
		*enabled = true;
		*server = false;
	} else if (!strcmp(mode, "server")) {
		*enabled = true;
		*server = true;
	} else if (!strcmp(mode, "off")) {
		*enabled = false;
		*server = false;
	} else {
		return -1;
	}
	return 0;
}

static void stop_signal_cb(struct uloop_signal *sig)
{
	terminate_requested = 1;
	rdx_info("Stopping relaydx (signal %d)", sig->signo);
	uloop_end();
}

static void reload_signal_cb(_unused struct uloop_signal *sig)
{
	reload_requested = true;
	rdx_info("SIGHUP received; reloading relay runtime");
	uloop_end();
}

static struct uloop_signal sig_term = {.signo = SIGTERM, .cb = stop_signal_cb};
static struct uloop_signal sig_int = {.signo = SIGINT, .cb = stop_signal_cb};
static struct uloop_signal sig_hup = {.signo = SIGHUP, .cb = reload_signal_cb};

static void watchdog_handler(struct uloop_timeout *timeout)
{
	(void)timeout;
	relaydx_notify("WATCHDOG=1");
	uloop_timeout_set(&watchdog_timer, (int)watchdog_interval_ms);
}

static void setup_watchdog(void)
{
	const char *usec = getenv("WATCHDOG_USEC");
	char *end;
	unsigned long long interval;

	if (!usec || !usec[0])
		return;
	interval = strtoull(usec, &end, 10);
	if (*end || interval < 200000 || interval > UINT_MAX * 1000ULL)
		return;
	watchdog_interval_ms = (unsigned int)(interval / 2000);
	if (!watchdog_interval_ms)
		return;
	watchdog_timer.cb = watchdog_handler;
	uloop_timeout_set(&watchdog_timer, (int)watchdog_interval_ms);
}

static uint64_t monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void retry_handler(_unused struct uloop_timeout *timeout)
{
	uloop_end();
}

static void reload_debounce_handler(_unused struct uloop_timeout *timeout)
{
	reload_debounce_origin_ms = 0;
	if (!runtime_active || !relayd_link_watch_addr_changed())
		return;
	rdx_info("Reloading relay runtime after address change");
	reload_requested = true;
	uloop_end();
}

static void link_event_handler(bool available, bool address_change,
		_unused void *context)
{
	/*
	 * available=false: a watched link went down (or, with address_change
	 * set, the monitor lost events and needs a full resync).
	 */
	if (!available) {
		relayd_ipv4_reset_dhcp_subnet();
		if (!address_change)
			router_discovery_relay_note_link_reset();
	}
	if (!runtime_active) {
		reload_requested = true;
		uloop_end();
		return;
	}
	if (!available) {
		if (!address_change)
			rdx_info("Watched interface link down; resetting relay runtime");
		uloop_timeout_cancel(&reload_debounce_timer);
		reload_debounce_origin_ms = 0;
		reload_requested = true;
		uloop_end();
		return;
	}
	if (address_change) {
		uint64_t now;
		int delay_ms = RELOAD_DEBOUNCE_MS;

		if (!relayd_link_watch_addr_changed()) {
			uloop_timeout_cancel(&reload_debounce_timer);
			reload_debounce_origin_ms = 0;
			return;
		}
		now = monotonic_ms();
		if (!reload_debounce_origin_ms)
			reload_debounce_origin_ms = now;
		else if (now >= reload_debounce_origin_ms + RELOAD_MAX_DEBOUNCE_MS)
			delay_ms = 1;
		else if (now + (uint64_t)delay_ms >
				reload_debounce_origin_ms + RELOAD_MAX_DEBOUNCE_MS)
			delay_ms = (int)(reload_debounce_origin_ms +
					RELOAD_MAX_DEBOUNCE_MS - now);

		reload_debounce_timer.cb = reload_debounce_handler;
		uloop_timeout_set(&reload_debounce_timer, delay_ms);
	}
}

static int parse_int_option(const char *value, int minimum, int maximum,
		int *result)
{
	char *end;
	long parsed;

	errno = 0;
	parsed = strtol(value, &end, 10);
	if (errno || !value[0] || *end || parsed < minimum || parsed > maximum)
		return -1;
	*result = (int)parsed;
	return 0;
}

static int decode_route4(const char *value, struct in_addr *gateway,
		struct in_addr *destination, uint8_t *prefix)
{
	char *copy = strdup(value);
	char *colon;
	char *slash;
	char *end;
	long mask;
	int result = -1;

	if (!copy)
		return -1;
	colon = strchr(copy, ':');
	if (!colon)
		goto out;
	*colon++ = '\0';
	slash = strchr(colon, '/');
	if (!slash)
		goto out;
	*slash++ = '\0';
	mask = strtol(slash, &end, 10);
	if (*end || mask < 0 || mask > 32 ||
			inet_aton(copy, gateway) == 0 ||
			inet_aton(colon, destination) == 0)
		goto out;
	*prefix = (uint8_t)mask;
	result = 0;

out:
	free(copy);
	return result;
}

static int parse_route4(const char *value)
{
	struct in_addr gateway;
	struct in_addr destination;
	uint8_t prefix;

	if (decode_route4(value, &gateway, &destination, &prefix) < 0)
		return -1;
	relayd_add_pending_route((uint8_t *)&gateway.s_addr,
			(uint8_t *)&destination.s_addr, prefix, 0);
	return 0;
}

static int prepare_interfaces(void)
{
	relaydx_config.slavecount = downstream_count;
	relaydx_config.slaves = calloc(downstream_count,
			sizeof(*relaydx_config.slaves));
	if (downstream_count && !relaydx_config.slaves)
		return -1;

	if (upstream_name) {
		if (relayd_open_interface(&relaydx_config.master, upstream_name,
				upstream_managed, false) < 0)
			return -1;
	} else if (relayd_open_interface(&relaydx_config.master, ".",
			false, false) < 0) {
		return -1;
	}

	for (size_t i = 0; i < downstream_count; ++i) {
		if (relayd_open_interface(&relaydx_config.slaves[i],
				downstreams[i].name, downstreams[i].managed,
				downstreams[i].external) < 0)
			return -1;
	}
	return 0;
}

static void cleanup_interfaces(void)
{
	for (size_t i = 0; i < relaydx_config.slavecount; i++)
		relayd_close_interface(&relaydx_config.slaves[i]);
	relayd_close_interface(&relaydx_config.master);
	free(relaydx_config.slaves);
	relaydx_config.slaves = NULL;
	relaydx_config.slavecount = 0;
}

static int write_sysctl_value(const char *path, char desired)
{
	char value = desired;
	char current = '\0';
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t written;

	if (fd >= 0) {
		ssize_t length = read(fd, &current, 1);
		close(fd);
		if (length == 1 && current == desired)
			return 0;
	}

	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	written = write(fd, &value, sizeof(value));
	close(fd);
	if (written == (ssize_t)sizeof(value))
		return 0;
	if (written >= 0)
		errno = EIO;
	return -1;
}

static int enable_kernel_forwarding(char *failed_path, size_t failed_size)
{
	bool ipv6_enabled = relaydx_config.enable_router_discovery_relay ||
			relaydx_config.enable_dhcpv6_relay || relaydx_config.enable_ndp_relay;
	bool ipv6_relay = relaydx_config.enable_ndp_relay ||
			(relaydx_config.enable_router_discovery_relay &&
			 !relaydx_config.enable_router_discovery_server) ||
			(relaydx_config.enable_dhcpv6_relay &&
			 !relaydx_config.enable_dhcpv6_server);
	const char *ipv4_path = "/proc/sys/net/ipv4/ip_forward";
	const char *ipv6_path = "/proc/sys/net/ipv6/conf/all/forwarding";

	if (failed_path && failed_size > 0)
		failed_path[0] = '\0';

	if (relaydx_config.enable_ipv4 && write_sysctl_value(ipv4_path, '1') < 0) {
		if (failed_path && failed_size > 0)
			snprintf(failed_path, failed_size, "%s", ipv4_path);
		return -1;
	}
	if (!ipv6_enabled)
		return 0;

	if (ipv6_relay && relaydx_config.master.ifindex > 0) {
		char path[128];

		snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/accept_ra",
				relaydx_config.master.ifname);
		if (write_sysctl_value(path, '2') < 0) {
			if (failed_path && failed_size > 0)
				snprintf(failed_path, failed_size, "%s", path);
			return -1;
		}
	}
	if (write_sysctl_value(ipv6_path, '1') < 0) {
		if (failed_path && failed_size > 0)
			snprintf(failed_path, failed_size, "%s", ipv6_path);
		return -1;
	}
	return 0;
}

static void stop_relay_runtime(void)
{
	uloop_timeout_cancel(&reload_debounce_timer);
	reload_debounce_origin_ms = 0;
	runtime_active = false;
	if (runtime_ipv6_attempted) {
		deinit_dhcpv6_relay();
		deinit_router_discovery_relay();
		deinit_ndp_proxy();
		runtime_ipv6_attempted = false;
	}
	if (runtime_ipv4_started) {
		relayd_ipv4_done();
		runtime_ipv4_started = false;
	}
	cleanup_interfaces();
	rdx_log_flush_ratelimited();
}

static int start_relay_runtime(const struct string_list *gateways,
		const struct string_list *routes, bool setup_forwarding,
		size_t total_ifaces)
{
	char failed_sysctl[128] = "";

	relayd_link_watch_sync();
	if (prepare_interfaces() < 0)
		return -1;
	if (setup_forwarding &&
			enable_kernel_forwarding(failed_sysctl, sizeof(failed_sysctl)) < 0) {
		rdx_err("Unable to configure kernel IP forwarding (%s): %s "
				"(configure sysctls on the host and pass --no-sysctl "
				"if /proc/sys is read-only)",
				failed_sysctl[0] ? failed_sysctl : "/proc/sys/net",
				strerror(errno));
		goto error;
	}

	for (size_t i = 0; i < gateways->count; ++i) {
		struct in_addr gateway;

		if (!inet_aton(gateways->items[i], &gateway))
			goto error;
		relayd_add_pending_route((uint8_t *)&gateway.s_addr,
				(const uint8_t *)"\0\0\0\0", 0, 0);
	}
	for (size_t i = 0; i < routes->count; ++i) {
		if (parse_route4(routes->items[i]) < 0)
			goto error;
	}

	if (relaydx_config.enable_ipv4) {
		if (relayd_ipv4_init(&relaydx_config) < 0)
			goto error;
		runtime_ipv4_started = true;
	}
	if (relaydx_config.enable_router_discovery_relay ||
			relaydx_config.enable_dhcpv6_relay ||
			relaydx_config.enable_ndp_relay) {
		runtime_ipv6_attempted = true;
		if (relaydx_config.slavecount < 1) {
			rdx_err("IPv6 requires at least one downstream interface");
			goto error;
		}
		if (relaydx_config.enable_ndp_relay &&
				relaydx_config.master.ifindex == 0) {
			rdx_err("NDP relay requires an upstream interface");
			goto error;
		}
		if (init_router_discovery_relay(&relaydx_config) ||
				init_dhcpv6_relay(&relaydx_config) ||
				init_ndp_proxy(&relaydx_config))
			goto error;
	} else {
		relayd_cleanup_stale_ndp_state(&relaydx_config);
	}

	runtime_active = true;
	relaydx_notify("READY=1");
	rdx_info("Relay active on %zu interfaces", total_ifaces);
	return 0;

error:
	stop_relay_runtime();
	return -1;
}

static void wait_for_interface_event(void)
{
	retry_timer.cb = retry_handler;
	uloop_timeout_set(&retry_timer, 1000);
	uloop_run();
	uloop_timeout_cancel(&retry_timer);
}

int main(int argc, char **argv)
{
	const char *pidfile = "/var/run/relaydx.pid";
	struct string_list gateways = {0};
	struct string_list routes = {0};
	struct string_list no_host_route4 = {0};
	struct string_list ndp_external6 = {0};
	const char **watched_names = NULL;
	const char *effective_master = ".";
	size_t total_ifaces = 0;
	bool arp_subnet4_requested = false;
	bool no_ndp_route6 = false;
	const char *ipv4_tuning_opt = NULL;
	const char *ra_server_opt = NULL;
	const char *dhcp6_server_opt = NULL;
	bool dns6_requested = false;
	bool ra_deprecate_ula6 = false;
	bool no_dhcp4_router = false;
	bool ipv6_enabled = false;
	bool ipv6_relay = false;
	bool daemonize = false;
	bool daemon_started = false;
	bool uloop_started = false;
	bool link_watch_started = false;
	bool watch_interfaces = true;
	bool setup_forwarding = true;
	int status = 1;
	int option;

	rdx_log_reset_config();
	memset(&relaydx_config, 0, sizeof(relaydx_config));
	relaydx_config.parse_dhcp4 = true;
	relaydx_config.host_timeout4 = 30;
	relaydx_config.host_ping_tries4 = 5;
	relaydx_config.route_table4 = 16800;

	if (report_legacy_options(argc, argv))
		goto out;

	while ((option = getopt_long(argc, argv, "46u:d:vp:h", long_options,
			NULL)) != -1) {
		switch (option) {
		case '4': relaydx_config.enable_ipv4 = true; break;
		case '6': enable_ipv6_relay(); break;
		case OPT_SERVER6: enable_ipv6_server(); break;
		case 'u':
			if (!valid_ifname(optarg))
				goto invalid;
			if (upstream_name && strcmp(upstream_name, optarg)) {
				fprintf(stderr, "relaydx: only one -u/--upstream interface "
						"is supported ('%s' and '%s' given)\n",
						upstream_name, optarg);
				goto out;
			}
			free(upstream_name);
			upstream_name = strdup(optarg);
			if (!upstream_name)
				goto out;
			break;
		case 'd':
			if (add_downstream_spec(optarg) < 0)
				goto invalid;
			break;
		case OPT_DHCP4:
			relaydx_config.enable_ipv4 = true;
			relaydx_config.forward_dhcp4 = true;
			break;
		case OPT_BCAST4:
			relaydx_config.enable_ipv4 = true;
			relaydx_config.forward_bcast4 = true;
			break;
		case OPT_ARP_SUBNET4:
			relaydx_config.enable_ipv4 = true;
			arp_subnet4_requested = true;
			break;
		case OPT_ARP_TIMEOUT4:
			ipv4_tuning_opt = "--arp-timeout4";
			if (parse_int_option(optarg, 1, INT_MAX,
					&relaydx_config.host_timeout4) < 0)
				goto invalid;
			break;
		case OPT_ARP_TRIES4:
			ipv4_tuning_opt = "--arp-tries4";
			if (parse_int_option(optarg, 1, INT_MAX,
					&relaydx_config.host_ping_tries4) < 0)
				goto invalid;
			break;
		case OPT_GATEWAY4:
			relaydx_config.enable_ipv4 = true;
			if (append_string(&gateways, optarg) < 0)
				goto out;
			break;
		case OPT_ROUTE4:
			relaydx_config.enable_ipv4 = true;
			if (append_string(&routes, optarg) < 0)
				goto out;
			break;
		case OPT_LOCAL4: {
			struct in_addr addr;
			if (!inet_aton(optarg, &addr))
				goto invalid;
			memcpy(relaydx_config.local_addr4, &addr.s_addr, 4);
			relaydx_config.local_addr4_valid = true;
			relaydx_config.enable_ipv4 = true;
			break;
		}
		case OPT_TABLE4:
			ipv4_tuning_opt = "--table4";
			if (parse_int_option(optarg, 1, INT_MAX,
					&relaydx_config.route_table4) < 0)
				goto invalid;
			break;
		case OPT_NO_DHCP4_ROUTER:
			no_dhcp4_router = true;
			relaydx_config.parse_dhcp4 = false;
			break;
		case OPT_NO_HOST_ROUTE4:
			ipv4_tuning_opt = "--no-host-route4";
			if (!valid_ifname(optarg))
				goto invalid;
			if (append_string(&no_host_route4, optarg) < 0)
				goto out;
			break;
		case OPT_RA6:
			if (set_mode(&relaydx_config.enable_router_discovery_relay,
					&relaydx_config.enable_router_discovery_server, optarg) < 0)
				goto invalid;
			break;
		case OPT_DHCP6:
			if (set_mode(&relaydx_config.enable_dhcpv6_relay,
					&relaydx_config.enable_dhcpv6_server, optarg) < 0)
				goto invalid;
			break;
		case OPT_NDP6:
			if (!strcmp(optarg, "relay"))
				relaydx_config.enable_ndp_relay = true;
			else if (!strcmp(optarg, "off"))
				relaydx_config.enable_ndp_relay = false;
			else
				goto invalid;
			break;
		case OPT_DNS6:
			dns6_requested = true;
			relaydx_config.always_rewrite_dns = true;
			if (!strcmp(optarg, "local")) {
				memset(&relaydx_config.dnsaddr, 0,
						sizeof(relaydx_config.dnsaddr));
			} else if (inet_pton(AF_INET6, optarg,
					&relaydx_config.dnsaddr) != 1 ||
					IN6_IS_ADDR_UNSPECIFIED(&relaydx_config.dnsaddr)) {
				goto invalid;
			}
			break;
		case OPT_RA_MODE6:
			ra_server_opt = "--ra-mode6";
			if (!strcmp(optarg, "slaac"))
				relaydx_config.ra_managed_mode = 0;
			else if (!strcmp(optarg, "both"))
				relaydx_config.ra_managed_mode = 1;
			else if (!strcmp(optarg, "dhcp"))
				relaydx_config.ra_managed_mode = 2;
			else
				goto invalid;
			break;
		case OPT_RA_PREF6:
			ra_server_opt = "--ra-pref6";
			if (!strcmp(optarg, "low"))
				relaydx_config.ra_preference = -1;
			else if (!strcmp(optarg, "medium"))
				relaydx_config.ra_preference = 0;
			else if (!strcmp(optarg, "high"))
				relaydx_config.ra_preference = 1;
			else
				goto invalid;
			break;
		case OPT_RA_OFFLINK6:
			ra_server_opt = "--ra-offlink6";
			relaydx_config.ra_not_onlink = true;
			break;
		case OPT_RA_ULA_DEFAULT6:
			ra_server_opt = "--ra-ula-default6";
			relaydx_config.always_announce_default_router = true;
			break;
		case OPT_RA_DEPRECATE_ULA6:
			ra_deprecate_ula6 = true;
			relaydx_config.deprecate_ula_if_public_avail = true;
			break;
		case OPT_LEASE_FILE6:
			dhcp6_server_opt = "--lease-file6";
			if (!optarg[0])
				goto invalid;
			free(lease_file6_storage);
			lease_file6_storage = strdup(optarg);
			if (!lease_file6_storage)
				goto out;
			relaydx_config.dhcpv6_statefile = lease_file6_storage;
			break;
		case OPT_LEASE_HOOK6:
			dhcp6_server_opt = "--lease-hook6";
			if (!optarg[0] || optarg[0] != '/')
				goto invalid;
			free(lease_hook6_storage);
			lease_hook6_storage = strdup(optarg);
			if (!lease_hook6_storage)
				goto out;
			relaydx_config.dhcpv6_cb = lease_hook6_storage;
			break;
		case OPT_STATIC_LEASE6:
			dhcp6_server_opt = "--static-lease6";
			if (!valid_static_lease6(optarg)) {
				fprintf(stderr, "relaydx: invalid --static-lease6 '%s' "
						"(expected DUID:HEX, e.g. 000100012b3c4d5e001122334455:00000001)\n",
						optarg);
				goto out;
			}
			if (append_config_string(&relaydx_config.dhcpv6_lease,
					&relaydx_config.dhcpv6_lease_len, optarg) < 0)
				goto out;
			break;
		case OPT_NDP_PREFIX6: {
			char ifname[IFNAMSIZ];

			if (!parse_ndp_prefix6(optarg, ifname, sizeof(ifname))) {
				fprintf(stderr, "relaydx: invalid --ndp-prefix6 '%s' "
						"(expected PREFIX/LEN:IFACE, e.g. 2001:db8:1::/64:lan0)\n",
						optarg);
				goto out;
			}
			relaydx_config.enable_ndp_relay = true;
			if (append_config_string(&relaydx_config.static_ndp,
					&relaydx_config.static_ndp_len, optarg) < 0)
				goto out;
			break;
		}
		case OPT_NDP_EXTERNAL6:
			if (!valid_ifname(optarg))
				goto invalid;
			if (append_string(&ndp_external6, optarg) < 0)
				goto out;
			break;
		case OPT_NO_NDP_ROUTE6:
			no_ndp_route6 = true;
			break;
		case 'v':
			rdx_log_bump_verbosity();
			break;
		case OPT_LOG_LEVEL: {
			char errbuf[256];

			if (rdx_log_apply_spec(optarg, errbuf, sizeof(errbuf)) < 0) {
				fprintf(stderr, "relaydx: %s\n", errbuf);
				goto out;
			}
			break;
		}
		case OPT_DAEMON: daemonize = true; break;
		case 'p': pidfile = optarg; break;
		case OPT_NO_WATCH: watch_interfaces = false; break;
		case OPT_NO_SYSCTL: setup_forwarding = false; break;
		case 'h': status = usage(argv[0], 0); goto out;
		default: goto invalid;
		}
	}

	relaydx_config.send_router_solicitation =
			relaydx_config.enable_router_discovery_relay &&
			!relaydx_config.enable_router_discovery_server;
	relaydx_config.enable_route_learning =
			relaydx_config.enable_ndp_relay && !no_ndp_route6;

	ipv6_enabled = relaydx_config.enable_router_discovery_relay ||
			relaydx_config.enable_dhcpv6_relay ||
			relaydx_config.enable_ndp_relay;
	ipv6_relay = relaydx_config.enable_ndp_relay ||
			(relaydx_config.enable_router_discovery_relay &&
			 !relaydx_config.enable_router_discovery_server) ||
			(relaydx_config.enable_dhcpv6_relay &&
			 !relaydx_config.enable_dhcpv6_server);

	if (optind != argc || (!relaydx_config.enable_ipv4 && !ipv6_enabled) ||
			relaydx_config.host_timeout4 <= 0 ||
			relaydx_config.host_ping_tries4 <= 0 ||
			relaydx_config.route_table4 <= 0)
		goto invalid;

	if (upstream_name) {
		for (size_t i = 0; i < downstream_count; ++i) {
			if (!strcmp(upstream_name, downstreams[i].name)) {
				fprintf(stderr,
						"relaydx: interface '%s' cannot be both upstream and downstream\n",
						upstream_name);
				goto out;
			}
		}
		effective_master = upstream_name;
	}

	total_ifaces = (upstream_name ? 1 : 0) + downstream_count;
	if (total_ifaces == 0)
		goto invalid;
	if (relaydx_config.route_table4 > INT_MAX - (int)total_ifaces - 1)
		goto invalid;

	if (relaydx_config.enable_ipv4 && total_ifaces < 2) {
		fprintf(stderr,
				"relaydx: IPv4 relay needs at least two interfaces "
				"(e.g. -u WAN -d LAN)\n");
		goto out;
	}
	if (ipv6_enabled && downstream_count < 1) {
		fprintf(stderr,
				"relaydx: IPv6 requires at least one -d/--downstream interface\n");
		goto out;
	}
	if (ipv6_relay && !upstream_name) {
		fprintf(stderr,
				"relaydx: IPv6 relay/NDP requires -u/--upstream interface\n");
		goto out;
	}
	if (arp_subnet4_requested) {
		if (!upstream_name) {
			fprintf(stderr,
					"relaydx: --arp-subnet4 requires -u/--upstream interface\n");
			goto out;
		}
		if (!watch_interfaces) {
			fprintf(stderr,
					"relaydx: --arp-subnet4 cannot be combined with --no-watch "
					"(the subnet is refreshed on address changes)\n");
			goto out;
		}
		snprintf(relaydx_config.arp_subnet4_ifname,
				sizeof(relaydx_config.arp_subnet4_ifname), "%s", upstream_name);
	}

	/*
	 * Reject options whose feature ends up disabled (presets apply in
	 * command-line order, so e.g. "--ndp-prefix6 ... --server6" would
	 * otherwise drop the static entry silently).
	 */
	if (ipv4_tuning_opt && !relaydx_config.enable_ipv4) {
		fprintf(stderr, "relaydx: %s requires IPv4 (-4)\n", ipv4_tuning_opt);
		goto out;
	}
	if (no_dhcp4_router && !relaydx_config.forward_dhcp4) {
		fprintf(stderr, "relaydx: --no-dhcp4-router requires --dhcp4\n");
		goto out;
	}
	if (dns6_requested && !relaydx_config.enable_router_discovery_relay &&
			!relaydx_config.enable_dhcpv6_relay) {
		fprintf(stderr, "relaydx: --dns6 requires RA or DHCPv6 (-6 or --server6)\n");
		goto out;
	}
	if (ra_server_opt && !relaydx_config.enable_router_discovery_server) {
		fprintf(stderr, "relaydx: %s requires RA server mode "
				"(--server6 or --ra6 server)\n", ra_server_opt);
		goto out;
	}
	if (ra_deprecate_ula6 && !relaydx_config.enable_router_discovery_server &&
			!relaydx_config.enable_dhcpv6_server) {
		fprintf(stderr, "relaydx: --ra-deprecate-ula6 requires RA or DHCPv6 "
				"server mode (--server6)\n");
		goto out;
	}
	if (dhcp6_server_opt && !relaydx_config.enable_dhcpv6_server) {
		fprintf(stderr, "relaydx: %s requires DHCPv6 server mode "
				"(--server6 or --dhcp6 server)\n", dhcp6_server_opt);
		goto out;
	}
	if (!relaydx_config.enable_ndp_relay &&
			(relaydx_config.static_ndp_len || ndp_external6.count ||
			 no_ndp_route6)) {
		fprintf(stderr, "relaydx: %s requires NDP relay (-6 or --ndp6 relay)\n",
				relaydx_config.static_ndp_len ? "--ndp-prefix6" :
				ndp_external6.count ? "--ndp-external6" : "--no-ndp-route6");
		goto out;
	}
	for (size_t i = 0; i < relaydx_config.static_ndp_len; ++i) {
		char ifname[IFNAMSIZ];
		bool matched = false;

		parse_ndp_prefix6(relaydx_config.static_ndp[i], ifname, sizeof(ifname));
		if (upstream_name && !strcmp(upstream_name, ifname))
			matched = true;
		for (size_t j = 0; j < downstream_count && !matched; ++j)
			matched = !strcmp(downstreams[j].name, ifname);
		if (!matched) {
			fprintf(stderr, "relaydx: --ndp-prefix6 interface '%s' is not "
					"a configured interface\n", ifname);
			goto out;
		}
	}

	for (size_t i = 0; i < no_host_route4.count; ++i) {
		const char *ifname = no_host_route4.items[i];
		bool matched = false;

		if (upstream_name && !strcmp(upstream_name, ifname)) {
			upstream_managed = false;
			matched = true;
		}
		for (size_t j = 0; j < downstream_count; ++j) {
			if (!strcmp(downstreams[j].name, ifname)) {
				downstreams[j].managed = false;
				matched = true;
			}
		}
		if (!matched) {
			fprintf(stderr,
					"relaydx: --no-host-route4 interface '%s' is not a configured interface\n",
					ifname);
			goto out;
		}
	}

	for (size_t i = 0; i < ndp_external6.count; ++i) {
		const char *ifname = ndp_external6.items[i];
		bool matched = false;

		for (size_t j = 0; j < downstream_count; ++j) {
			if (!strcmp(downstreams[j].name, ifname)) {
				downstreams[j].external = true;
				matched = true;
			}
		}
		if (!matched) {
			fprintf(stderr,
					"relaydx: --ndp-external6 interface '%s' must be a -d/--downstream interface\n",
					ifname);
			goto out;
		}
	}

	for (size_t i = 0; i < gateways.count; ++i) {
		struct in_addr gateway;
		if (!inet_aton(gateways.items[i], &gateway))
			goto invalid;
	}
	for (size_t i = 0; i < routes.count; ++i) {
		struct in_addr gateway;
		struct in_addr destination;
		uint8_t prefix;
		if (decode_route4(routes.items[i], &gateway, &destination,
				&prefix) < 0)
			goto invalid;
	}

	watched_names = calloc(total_ifaces, sizeof(*watched_names));
	if (!watched_names)
		goto out;
	{
		size_t idx = 0;
		if (upstream_name)
			watched_names[idx++] = upstream_name;
		for (size_t i = 0; i < downstream_count; ++i)
			watched_names[idx++] = downstreams[i].name;
	}

	if (getuid() != 0) {
		fprintf(stderr, "relaydx: must be run as root\n");
		status = 2;
		goto out;
	}

	rdx_log_init();

	if (uloop_init() < 0) {
		rdx_err("uloop initialization failed: %s", strerror(errno));
		status = 2;
		goto runtime_out;
	}
	uloop_started = true;
	rdx_log_enable_timers(true);
	setup_watchdog();
	if (relayd_core_init() < 0) {
		rdx_err("Core initialization failed: %s", strerror(errno));
		status = 2;
		goto runtime_out;
	}
	if (watch_interfaces) {
		if (relayd_link_watch_init(watched_names, total_ifaces,
				&relaydx_config, effective_master,
				link_event_handler, NULL) < 0) {
			rdx_err("Unable to initialize interface monitor: %s",
					strerror(errno));
			status = 2;
			goto runtime_out;
		}
		link_watch_started = true;
	}

	if (daemonize) {
		FILE *pid;
		if (daemon(0, 0) < 0) {
			rdx_err("Failed to daemonize: %s", strerror(errno));
			status = 2;
			goto runtime_out;
		}
		rdx_log_enter_daemon();
		daemon_started = true;
		pid = fopen(pidfile, "w");
		if (pid) {
			fprintf(pid, "%ld\n", (long)getpid());
			fclose(pid);
		}
	}

	uloop_signal_add(&sig_term);
	uloop_signal_add(&sig_int);
	uloop_signal_add(&sig_hup);

	{
		char unavailable[64] = "";
		char reported_unavailable[64] = "";
		uint64_t waiting_since_ms = 0;
		bool dad_hint_logged = false;

		while (!terminate_requested) {
			if (watch_interfaces && !relayd_interfaces_ready(watched_names,
					total_ifaces, &relaydx_config, effective_master,
					unavailable, sizeof(unavailable))) {
				if (strcmp(unavailable, reported_unavailable)) {
					rdx_log_at(RDX_SUBSYS_LINK, RDX_LOG_WARN,
							"Waiting for interface %s", unavailable);
					snprintf(reported_unavailable,
							sizeof(reported_unavailable), "%s", unavailable);
					waiting_since_ms = monotonic_ms();
				}
				if (!dad_hint_logged && strstr(unavailable, "link-local") &&
						monotonic_ms() - waiting_since_ms > 30000) {
					rdx_log_at(RDX_SUBSYS_LINK, RDX_LOG_WARN,
							"Still no usable IPv6 link-local address "
							"after 30 s on %s: check net.ipv6.conf.<iface>."
							"disable_ipv6 / addr_gen_mode, or a duplicate MAC "
							"address (DAD failure)", unavailable);
					dad_hint_logged = true;
				}
				reload_requested = false;
				wait_for_interface_event();
				continue;
			}
			dad_hint_logged = false;

			if (reported_unavailable[0]) {
				rdx_log_at(RDX_SUBSYS_LINK, RDX_LOG_INFO,
						"All relay interfaces are available");
				reported_unavailable[0] = '\0';
			}
			if (start_relay_runtime(&gateways, &routes,
					setup_forwarding, total_ifaces) < 0) {
				stop_relay_runtime();
				if (watch_interfaces && !relayd_interfaces_ready(watched_names,
						total_ifaces, &relaydx_config, effective_master,
						unavailable, sizeof(unavailable)))
					continue;
				status = 4;
				goto runtime_out;
			}

			reload_requested = false;
			uloop_run();
			stop_relay_runtime();
			if (terminate_requested)
				break;
			if (!watch_interfaces) {
				status = 1;
				goto runtime_out;
			}
			if (!reload_requested) {
				rdx_warn("Relay loop stopped; retrying interfaces");
				wait_for_interface_event();
			}
		}
	}
	status = 0;
	goto runtime_out;

invalid:
	status = usage(argv[0], 1);
	goto out;

runtime_out:
	stop_relay_runtime();
	relayd_ipv4_reset_dhcp_subnet();
	relayd_ipv4_clear_dhcp_clients();
	reset_router_discovery_relay_cache();
	if (link_watch_started)
		relayd_link_watch_done();
	relayd_core_done();
	if (uloop_started) {
		rdx_log_enable_timers(false);
		uloop_signal_delete(&sig_hup);
		uloop_signal_delete(&sig_int);
		uloop_signal_delete(&sig_term);
		uloop_timeout_cancel(&watchdog_timer);
		uloop_done();
	}
	while (waitpid(-1, NULL, WNOHANG) > 0)
		;
	if (daemon_started)
		unlink(pidfile);
	rdx_log_close();
out:
	free(watched_names);
	for (size_t i = 0; i < downstream_count; ++i)
		free(downstreams[i].name);
	free(downstreams);
	free(upstream_name);
	free_string_list(&gateways);
	free_string_list(&routes);
	free_string_list(&no_host_route4);
	free_string_list(&ndp_external6);
	for (size_t i = 0; i < relaydx_config.dhcpv6_lease_len; i++)
		free(relaydx_config.dhcpv6_lease[i]);
	free(relaydx_config.dhcpv6_lease);
	for (size_t i = 0; i < relaydx_config.static_ndp_len; i++)
		free(relaydx_config.static_ndp[i]);
	free(relaydx_config.static_ndp);
	free(lease_file6_storage);
	free(lease_hook6_storage);
	return status;
}
