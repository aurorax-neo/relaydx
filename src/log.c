/*
 * relaydx unified subsystem-aware logging & rate limiting.
 */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "libubox/uloop.h"
#include "log.h"

#ifndef _PATH_LOG
#define _PATH_LOG "/dev/log"
#endif

#define RDX_RL_SLOTS 32
#define RDX_RL_WINDOW_MS 5000ULL
#define RDX_DROP_RETRY_INIT_MS 1000ULL
#define RDX_DROP_RETRY_MAX_MS  30000ULL

uint8_t rdx_log_thresholds[RDX_SUBSYS_COUNT] = {
	RDX_LOG_INFO, RDX_LOG_INFO, RDX_LOG_INFO,
	RDX_LOG_INFO, RDX_LOG_INFO, RDX_LOG_INFO,
	RDX_LOG_INFO, RDX_LOG_INFO, RDX_LOG_INFO,
};

static enum rdx_log_level base_level = RDX_LOG_INFO;
static bool subsys_overridden[RDX_SUBSYS_COUNT];
static enum rdx_log_sink active_sink = RDX_SINK_STDERR;
static int stderr_nb_fd = -1;
static int syslog_fd = -1;
static bool syslog_is_stream;
static bool stderr_is_socket;
static bool stderr_is_fifo;
static bool stderr_is_chr;
static bool stderr_chr_nonblock;
static bool stderr_partial_line;
static uint64_t dropped_logs;
static bool dropped_has_error;
static uint64_t drop_retry_due_ms;
static uint64_t drop_retry_delay_ms;
static bool uloop_timer_ready;
static uint64_t rl_timer_due_ms;
static struct uloop_timeout rl_flush_timer;

struct rdx_rl_slot {
	bool used;
	bool has_emitted;
	enum rdx_log_subsys subsys;
	enum rdx_log_level level;
	char key[40];
	uint64_t last_ms;
	unsigned int suppressed;
};

static struct rdx_rl_slot rl_slots[RDX_RL_SLOTS];

static const char *const subsys_names[RDX_SUBSYS_COUNT] = {
	[RDX_SUBSYS_CORE]   = "core",
	[RDX_SUBSYS_LINK]   = "link",
	[RDX_SUBSYS_ARP4]   = "arp4",
	[RDX_SUBSYS_DHCP4]  = "dhcp4",
	[RDX_SUBSYS_ROUTE4] = "route4",
	[RDX_SUBSYS_RA6]    = "ra6",
	[RDX_SUBSYS_DHCP6]  = "dhcp6",
	[RDX_SUBSYS_IA6]    = "ia6",
	[RDX_SUBSYS_NDP6]   = "ndp6",
};

static const char *const level_tags[] = {
	[RDX_LOG_ERROR] = "ERROR",
	[RDX_LOG_WARN]  = "WARN",
	[RDX_LOG_INFO]  = "INFO",
	[RDX_LOG_DEBUG] = "DEBUG",
	[RDX_LOG_TRACE] = "TRACE",
};

static const int level_syslog_prio[] = {
	[RDX_LOG_ERROR] = LOG_ERR,
	[RDX_LOG_WARN]  = LOG_WARNING,
	[RDX_LOG_INFO]  = LOG_INFO,
	[RDX_LOG_DEBUG] = LOG_DEBUG,
	[RDX_LOG_TRACE] = LOG_DEBUG,
};

static void sync_thresholds(void)
{
	for (size_t i = 0; i < RDX_SUBSYS_COUNT; ++i) {
		if (!subsys_overridden[i])
			rdx_log_thresholds[i] = (uint8_t)base_level;
	}
}

void rdx_log_reset_config(void)
{
	if (uloop_timer_ready && rl_flush_timer.pending)
		uloop_timeout_cancel(&rl_flush_timer);
	rl_timer_due_ms = 0;
	base_level = RDX_LOG_INFO;
	stderr_partial_line = false;
	dropped_logs = 0;
	dropped_has_error = false;
	drop_retry_due_ms = 0;
	drop_retry_delay_ms = 0;
	memset(subsys_overridden, 0, sizeof(subsys_overridden));
	memset(rl_slots, 0, sizeof(rl_slots));
	sync_thresholds();
}

void rdx_log_bump_verbosity(void)
{
	base_level = (base_level < RDX_LOG_DEBUG) ? RDX_LOG_DEBUG : RDX_LOG_TRACE;
	sync_thresholds();
}

static int parse_level_name(const char *str, size_t len,
		enum rdx_log_level *out)
{
	if (len == 5 && !strncmp(str, "error", 5)) {
		*out = RDX_LOG_ERROR;
		return 0;
	}
	if ((len == 4 && !strncmp(str, "warn", 4)) ||
			(len == 7 && !strncmp(str, "warning", 7))) {
		*out = RDX_LOG_WARN;
		return 0;
	}
	if (len == 4 && !strncmp(str, "info", 4)) {
		*out = RDX_LOG_INFO;
		return 0;
	}
	if (len == 5 && !strncmp(str, "debug", 5)) {
		*out = RDX_LOG_DEBUG;
		return 0;
	}
	if (len == 5 && !strncmp(str, "trace", 5)) {
		*out = RDX_LOG_TRACE;
		return 0;
	}
	return -1;
}

static void set_subsys_override(enum rdx_log_subsys subsys,
		enum rdx_log_level level)
{
	subsys_overridden[subsys] = true;
	rdx_log_thresholds[subsys] = (uint8_t)level;
}

static int apply_target_override(const char *target, size_t tlen,
		enum rdx_log_level level)
{
	if (tlen == 3 && !strncmp(target, "all", 3)) {
		base_level = level;
		memset(subsys_overridden, 0, sizeof(subsys_overridden));
		sync_thresholds();
		return 0;
	}
	if (tlen == 4 && !strncmp(target, "ipv4", 4)) {
		set_subsys_override(RDX_SUBSYS_ARP4, level);
		set_subsys_override(RDX_SUBSYS_DHCP4, level);
		set_subsys_override(RDX_SUBSYS_ROUTE4, level);
		return 0;
	}
	if (tlen == 4 && !strncmp(target, "ipv6", 4)) {
		set_subsys_override(RDX_SUBSYS_RA6, level);
		set_subsys_override(RDX_SUBSYS_DHCP6, level);
		set_subsys_override(RDX_SUBSYS_IA6, level);
		set_subsys_override(RDX_SUBSYS_NDP6, level);
		return 0;
	}
	for (size_t i = 0; i < RDX_SUBSYS_COUNT; ++i) {
		if (strlen(subsys_names[i]) == tlen &&
				!strncmp(target, subsys_names[i], tlen)) {
			set_subsys_override((enum rdx_log_subsys)i, level);
			return 0;
		}
	}
	return -1;
}

int rdx_log_apply_spec(const char *spec, char *errbuf, size_t errbuf_size)
{
	const char *p = spec;

	if (!spec || !spec[0]) {
		snprintf(errbuf, errbuf_size,
				"invalid --log-level '' (expected LEVEL or SUBSYS=LEVEL)");
		return -1;
	}

	while (*p) {
		const char *comma = strchr(p, ',');
		size_t tok_len = comma ? (size_t)(comma - p) : strlen(p);
		const char *eq;
		enum rdx_log_level lvl;

		if (tok_len == 0) {
			snprintf(errbuf, errbuf_size,
					"invalid --log-level '%s' (empty comma-separated item)",
					spec);
			return -1;
		}

		eq = memchr(p, '=', tok_len);
		if (!eq) {
			if (parse_level_name(p, tok_len, &lvl) < 0) {
				snprintf(errbuf, errbuf_size,
						"invalid --log-level '%.*s' (valid levels: "
						"error|warn|info|debug|trace)",
						(int)tok_len, p);
				return -1;
			}
			base_level = lvl;
			memset(subsys_overridden, 0, sizeof(subsys_overridden));
			sync_thresholds();
		} else {
			size_t target_len = (size_t)(eq - p);
			const char *val = eq + 1;
			size_t val_len = tok_len - target_len - 1;

			if (target_len == 0 || val_len == 0 ||
					memchr(val, '=', val_len) != NULL) {
				snprintf(errbuf, errbuf_size,
						"invalid --log-level '%.*s' (expected SUBSYS=LEVEL)",
						(int)tok_len, p);
				return -1;
			}
			if (parse_level_name(val, val_len, &lvl) < 0) {
				snprintf(errbuf, errbuf_size,
						"invalid --log-level level '%.*s' (valid levels: "
						"error|warn|info|debug|trace)",
						(int)val_len, val);
				return -1;
			}
			if (apply_target_override(p, target_len, lvl) < 0) {
				snprintf(errbuf, errbuf_size,
						"invalid --log-level subsystem '%.*s' (valid: "
						"core|link|arp4|dhcp4|route4|ra6|dhcp6|ia6|ndp6|"
						"ipv4|ipv6|all)",
						(int)target_len, p);
				return -1;
			}
		}

		if (!comma)
			break;
		p = comma + 1;
		if (*p == '\0') {
			snprintf(errbuf, errbuf_size,
					"invalid --log-level '%s' (trailing comma)", spec);
			return -1;
		}
	}
	return 0;
}

static bool detect_journal_stderr(void)
{
	const char *env = getenv("JOURNAL_STREAM");
	struct stat st;
	char *end = NULL;
	unsigned long long dev_val;
	unsigned long long ino_val;

	if (!env || !isdigit((unsigned char)env[0]))
		return false;
	errno = 0;
	dev_val = strtoull(env, &end, 10);
	if (errno != 0 || !end || *end != ':' ||
			!isdigit((unsigned char)end[1]))
		return false;
	errno = 0;
	ino_val = strtoull(end + 1, &end, 10);
	if (errno != 0 || !end || *end != '\0')
		return false;
	if (fstat(STDERR_FILENO, &st) < 0)
		return false;
	return (unsigned long long)st.st_dev == dev_val &&
			(unsigned long long)st.st_ino == ino_val;
}

static void close_stderr_nb_fd(void)
{
	if (stderr_nb_fd >= 0) {
		close(stderr_nb_fd);
		stderr_nb_fd = -1;
	}
}

static void close_syslog_fd(void)
{
	if (syslog_fd >= 0) {
		close(syslog_fd);
		syslog_fd = -1;
	}
	syslog_is_stream = false;
}

void rdx_log_init(void)
{
	int saved_errno = errno;
	struct stat st;

	signal(SIGPIPE, SIG_IGN);
	tzset();
	close_stderr_nb_fd();
	stderr_is_socket = false;
	stderr_is_fifo = false;
	stderr_is_chr = false;
	stderr_chr_nonblock = false;
	stderr_partial_line = false;
	if (fstat(STDERR_FILENO, &st) == 0) {
		stderr_is_socket = S_ISSOCK(st.st_mode);
		stderr_is_fifo = S_ISFIFO(st.st_mode);
		stderr_is_chr = S_ISCHR(st.st_mode);
		if (stderr_is_chr) {
			int fl = fcntl(STDERR_FILENO, F_GETFL);

			stderr_chr_nonblock = (fl >= 0 && (fl & O_NONBLOCK) != 0);
		}
		if (stderr_is_chr || stderr_is_fifo) {
			/*
			 * Open an independent kernel file description (`struct file`) via
			 * /proc/self/fd/2 with O_NONBLOCK | O_NOCTTY so writes to a flow-
			 * controlled TTY/PTY (Ctrl-S / XOFF, stalled SSH/serial console) or
			 * a full pipe immediately return EAGAIN instead of stalling the
			 * single-threaded forwarding loop, while leaving STDERR_FILENO's
			 * shared file description blocking for the parent shell/session.
			 */
			struct stat nb_st;
			int fd = open("/proc/self/fd/2",
					O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);

			if (fd < 0 && stderr_is_chr) {
				char tty_path[64];

				if (ttyname_r(STDERR_FILENO, tty_path, sizeof(tty_path)) == 0)
					fd = open(tty_path,
							O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
			}
			if (fd >= 0) {
				if (fstat(fd, &nb_st) == 0 &&
						nb_st.st_dev == st.st_dev &&
						nb_st.st_ino == st.st_ino)
					stderr_nb_fd = fd;
				else
					close(fd);
			}
		}
	}
	active_sink = detect_journal_stderr() ?
			RDX_SINK_JOURNAL : RDX_SINK_STDERR;
	errno = saved_errno;
}

static uint64_t rdx_monotonic_ms(void);
static void schedule_rl_flush_timer(uint64_t now_ms);
static bool flush_dropped_log_summary(void);

static bool has_pending_sink_recovery(void)
{
	return dropped_logs > 0 ||
			(active_sink != RDX_SINK_SYSLOG && stderr_partial_line);
}

void rdx_log_enable_timers(bool enabled)
{
	int saved_errno = errno;

	if (!enabled) {
		if (uloop_timer_ready && rl_flush_timer.pending)
			uloop_timeout_cancel(&rl_flush_timer);
		rl_timer_due_ms = 0;
		uloop_timer_ready = false;
		rdx_log_flush_ratelimited();
	} else {
		uloop_timer_ready = true;
		if (has_pending_sink_recovery())
			schedule_rl_flush_timer(rdx_monotonic_ms());
	}
	errno = saved_errno;
}

void rdx_log_enter_daemon(void)
{
	int saved_errno = errno;

	/* Release any open handle to the pre-daemon controlling TTY/pipe. */
	close_stderr_nb_fd();
	stderr_partial_line = false;
	if (syslog_fd < 0) {
		syslog_is_stream = false;
		syslog_fd = socket(AF_UNIX,
				SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	}
	active_sink = RDX_SINK_SYSLOG;
	errno = saved_errno;
}

void rdx_log_close(void)
{
	int saved_errno = errno;

	/*
	 * uloop_done() restores SIGPIPE to SIG_DFL; keep SIGPIPE ignored so a
	 * final flush to a closed stderr pipe cannot terminate with status 141.
	 */
	signal(SIGPIPE, SIG_IGN);
	if (uloop_timer_ready && rl_flush_timer.pending)
		uloop_timeout_cancel(&rl_flush_timer);
	rl_timer_due_ms = 0;
	uloop_timer_ready = false;
	rdx_log_flush_ratelimited();
	(void)flush_dropped_log_summary();
	close_stderr_nb_fd();
	close_syslog_fd();
	stderr_partial_line = false;
	dropped_logs = 0;
	dropped_has_error = false;
	drop_retry_due_ms = 0;
	drop_retry_delay_ms = 0;
	errno = saved_errno;
}

enum rdx_log_sink rdx_log_active_sink(void)
{
	return active_sink;
}

static void record_dropped_log(enum rdx_log_level level)
{
	if (dropped_logs < UINT64_MAX)
		dropped_logs++;
	if (level == RDX_LOG_ERROR)
		dropped_has_error = true;
	if (drop_retry_due_ms == 0) {
		uint64_t now_ms = rdx_monotonic_ms();

		drop_retry_delay_ms = RDX_DROP_RETRY_INIT_MS;
		drop_retry_due_ms = now_ms + drop_retry_delay_ms;
		schedule_rl_flush_timer(now_ms);
	}
}

static bool write_stderr_raw(const char *buf, size_t len)
{
	size_t off = 0;

	if (len == 0)
		return true;

	if (stderr_is_socket) {
		while (off < len) {
			ssize_t n = send(STDERR_FILENO, buf + off, len - off,
					MSG_DONTWAIT | MSG_NOSIGNAL);

			if (n < 0) {
				if (errno == EINTR)
					continue;
				if (errno == ENOTSOCK && off == 0) {
					stderr_is_socket = false;
					break;
				}
				goto out;
			}
			if (n == 0)
				goto out;
			off += (size_t)n;
		}
		if (off >= len)
			goto out;
	}

	if (stderr_nb_fd >= 0) {
		while (off < len) {
			ssize_t n = write(stderr_nb_fd, buf + off, len - off);

			if (n < 0) {
				if (errno == EINTR)
					continue;
				goto out;
			}
			if (n == 0)
				goto out;
			off += (size_t)n;
		}
		goto out;
	}

	if (stderr_is_chr && !stderr_chr_nonblock) {
		/*
		 * Without /proc or a reopenable ttyname path, a blocking character
		 * device fd cannot safely write multi-byte lines even when POLLOUT
		 * is set (fewer than len bytes may fit in the TTY write buffer);
		 * drop immediately rather than risking a stall in packet forwarding.
		 */
		goto out;
	}

	while (off < len) {
		if (stderr_is_fifo) {
			/*
			 * Fallback when /proc is unmounted: POLLOUT on a pipe guarantees
			 * at least PIPE_BUF (>= 4096 >= len) bytes of atomic write space
			 * without mutating O_NONBLOCK on STDERR_FILENO.
			 */
			struct pollfd pfd = {
				.fd = STDERR_FILENO,
				.events = POLLOUT,
				.revents = 0,
			};
			int prc;

			do {
				prc = poll(&pfd, 1, 0);
			} while (prc < 0 && errno == EINTR);
			if (prc <= 0 || !(pfd.revents & POLLOUT))
				goto out;
		}

		{
			ssize_t n = write(STDERR_FILENO, buf + off, len - off);

			if (n < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			if (n == 0)
				break;
			off += (size_t)n;
		}
	}

out:
	if (off > 0)
		stderr_partial_line = (buf[off - 1] != '\n');
	return off == len;
}

static bool write_syslog_nonblock(int prio, const char *ltag,
		const char *stag, const char *msg)
{
	static const char *const syslog_months[12] = {
		"Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
	};
	struct timespec ts = {0, 0};
	struct tm tm_buf;
	const char *mon = "Jan";
	int mday = 1, hour = 0, min = 0, sec = 0;
	int full_prio = LOG_DAEMON | prio;
	struct sockaddr_un sun;
	socklen_t sun_len;
	char pkt[1024];
	size_t pkt_len;
	int n;

	if (clock_gettime(CLOCK_REALTIME, &ts) == 0 &&
			localtime_r(&ts.tv_sec, &tm_buf)) {
		if (tm_buf.tm_mon >= 0 && tm_buf.tm_mon < 12)
			mon = syslog_months[tm_buf.tm_mon];
		mday = tm_buf.tm_mday;
		hour = tm_buf.tm_hour;
		min = tm_buf.tm_min;
		sec = tm_buf.tm_sec;
	}

	n = snprintf(pkt, sizeof(pkt) - 1,
			"<%d>%s %2d %02d:%02d:%02d relaydx[%d]: [%s][%s] %s",
			full_prio, mon, mday, hour, min, sec,
			(int)getpid(), ltag, stag, msg);
	if (n <= 0)
		return false;
	pkt_len = ((size_t)n < sizeof(pkt) - 1) ? (size_t)n : (sizeof(pkt) - 2);
	pkt[pkt_len] = '\0';

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", _PATH_LOG);
	sun_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
			strlen(sun.sun_path) + 1);

	for (int attempt = 0; attempt < 2; ++attempt) {
		if (!syslog_is_stream) {
			if (syslog_fd < 0) {
				syslog_fd = socket(AF_UNIX,
						SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
				if (syslog_fd < 0)
					return false;
			}
			for (;;) {
				ssize_t s = sendto(syslog_fd, pkt, pkt_len,
						MSG_DONTWAIT | MSG_NOSIGNAL,
						(const struct sockaddr *)&sun, sun_len);

				if (s == (ssize_t)pkt_len)
					return true;
				if (s >= 0)
					return false;
				if (errno == EINTR)
					continue;
				if (errno == EPROTOTYPE) {
					close(syslog_fd);
					syslog_fd = -1;
					syslog_is_stream = true;
					break;
				}
				return false;
			}
			continue;
		}

		for (int s_try = 0; s_try < 2; ++s_try) {
			bool fresh_conn = false;

			if (syslog_fd < 0) {
				syslog_fd = socket(AF_UNIX,
						SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
				if (syslog_fd < 0)
					return false;
				if (connect(syslog_fd, (const struct sockaddr *)&sun,
						sun_len) < 0) {
					int cerr = errno;

					close(syslog_fd);
					syslog_fd = -1;
					if (cerr == EPROTOTYPE) {
						syslog_is_stream = false;
						break;
					}
					return false;
				}
				fresh_conn = true;
			}

			for (;;) {
				ssize_t s = send(syslog_fd, pkt, pkt_len + 1,
						MSG_DONTWAIT | MSG_NOSIGNAL);

				if (s == (ssize_t)(pkt_len + 1))
					return true;
				if (s < 0 && errno == EINTR)
					continue;
				{
					int serr = (s < 0) ? errno : EAGAIN;

					close(syslog_fd);
					syslog_fd = -1;
					if (!fresh_conn &&
							(serr == EPIPE || serr == ECONNRESET))
						break;
					return false;
				}
			}
		}
	}

	return false;
}

static size_t format_stderr_line(char *line, size_t cap, int prio,
		const char *ltag, const char *stag, const char *msg)
{
	int n;

	if (cap < 2)
		return 0;
	if (active_sink == RDX_SINK_JOURNAL) {
		n = snprintf(line, cap, "<%d>[%s][%s] %s\n",
				prio, ltag, stag, msg);
	} else {
		struct timespec ts = {0, 0};
		struct tm tm_buf;
		char tsbuf[32] = "1970-01-01 00:00:00";
		unsigned int msec = 0;

		if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
			msec = (unsigned int)((ts.tv_nsec / 1000000L) % 1000L);
			if (localtime_r(&ts.tv_sec, &tm_buf))
				strftime(tsbuf, sizeof(tsbuf), "%Y-%m-%d %H:%M:%S", &tm_buf);
		}
		n = snprintf(line, cap, "%s.%03u [%s][%s] %s\n",
				tsbuf, msec, ltag, stag, msg);
	}
	if (n <= 0)
		return 0;
	{
		size_t out_len = ((size_t)n < cap) ? (size_t)n : (cap - 1);
		line[out_len - 1] = '\n';
		return out_len;
	}
}

static bool flush_dropped_log_summary(void)
{
	enum rdx_log_level sum_lvl;
	char notice_msg[128];

	if (active_sink != RDX_SINK_SYSLOG && stderr_partial_line) {
		if (!write_stderr_raw("\n", 1))
			return false;
	}
	if (dropped_logs == 0) {
		drop_retry_due_ms = 0;
		drop_retry_delay_ms = 0;
		if (uloop_timer_ready && rl_flush_timer.pending)
			schedule_rl_flush_timer(rdx_monotonic_ms());
		return true;
	}

	sum_lvl = dropped_has_error ? RDX_LOG_ERROR : RDX_LOG_WARN;
	snprintf(notice_msg, sizeof(notice_msg),
			"Dropped %llu log message(s) (output sink busy or unavailable)",
			(unsigned long long)dropped_logs);

	if (active_sink == RDX_SINK_SYSLOG) {
		if (!write_syslog_nonblock(level_syslog_prio[sum_lvl],
				level_tags[sum_lvl], subsys_names[RDX_SUBSYS_CORE],
				notice_msg))
			return false;
	} else {
		char notice_line[256];
		size_t nlen = format_stderr_line(notice_line, sizeof(notice_line),
				level_syslog_prio[sum_lvl], level_tags[sum_lvl],
				subsys_names[RDX_SUBSYS_CORE], notice_msg);

		if (nlen > 0 && !write_stderr_raw(notice_line, nlen))
			return false;
	}

	dropped_logs = 0;
	dropped_has_error = false;
	drop_retry_due_ms = 0;
	drop_retry_delay_ms = 0;
	if (uloop_timer_ready && rl_flush_timer.pending)
		schedule_rl_flush_timer(rdx_monotonic_ms());
	return true;
}

static void rdx_log_vemit(enum rdx_log_subsys subsys,
		enum rdx_log_level level, const char *fmt, va_list ap)
		__attribute__((format(printf, 3, 0)));

static void rdx_log_vemit(enum rdx_log_subsys subsys,
		enum rdx_log_level level, const char *fmt, va_list ap)
{
	int saved_errno;
	char msg[896];
	char line[1024];
	int mlen;
	size_t msg_len;
	const char *ltag;
	const char *stag;
	int prio;

	if ((unsigned int)subsys >= RDX_SUBSYS_COUNT ||
			(unsigned int)level > RDX_LOG_TRACE ||
			!rdx_log_enabled(subsys, level))
		return;

	saved_errno = errno;
	mlen = vsnprintf(msg, sizeof(msg), fmt, ap);
	if (mlen < 0) {
		errno = saved_errno;
		return;
	}
	if ((size_t)mlen >= sizeof(msg)) {
		msg_len = sizeof(msg) - 1;
		if (msg_len >= 3) {
			msg[msg_len - 3] = '.';
			msg[msg_len - 2] = '.';
			msg[msg_len - 1] = '.';
		}
		msg[msg_len] = '\0';
	} else {
		msg_len = (size_t)mlen;
	}
	while (msg_len > 0 &&
			(msg[msg_len - 1] == '\n' || msg[msg_len - 1] == '\r'))
		msg[--msg_len] = '\0';

	ltag = level_tags[level];
	stag = subsys_names[subsys];
	prio = level_syslog_prio[level];

	if (!flush_dropped_log_summary()) {
		record_dropped_log(level);
		errno = saved_errno;
		return;
	}

	if (active_sink == RDX_SINK_SYSLOG) {
		if (!write_syslog_nonblock(prio, ltag, stag, msg))
			record_dropped_log(level);
	} else {
		size_t out_len = format_stderr_line(line, sizeof(line),
				prio, ltag, stag, msg);

		if (out_len > 0 && !write_stderr_raw(line, out_len))
			record_dropped_log(level);
	}

	errno = saved_errno;
}

void rdx_log_emit(enum rdx_log_subsys subsys, enum rdx_log_level level,
		const char *fmt, ...)
{
	va_list ap;

	if (!rdx_log_enabled(subsys, level))
		return;
	va_start(ap, fmt);
	rdx_log_vemit(subsys, level, fmt, ap);
	va_end(ap);
}

static uint64_t rdx_monotonic_ms(void)
{
	struct timespec ts = {0, 0};

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void rl_flush_timer_cb(struct uloop_timeout *t);

static void schedule_rl_flush_timer(uint64_t now_ms)
{
	uint64_t min_due = UINT64_MAX;
	uint64_t delta;
	int delay_ms;

	if (!uloop_timer_ready)
		return;
	if (has_pending_sink_recovery()) {
		if (drop_retry_due_ms == 0) {
			drop_retry_delay_ms = RDX_DROP_RETRY_INIT_MS;
			drop_retry_due_ms = now_ms + drop_retry_delay_ms;
		}
		if (drop_retry_due_ms < min_due)
			min_due = drop_retry_due_ms;
	}
	for (size_t i = 0; i < RDX_RL_SLOTS; ++i) {
		uint64_t due;

		if (!rl_slots[i].used || rl_slots[i].suppressed == 0)
			continue;
		due = rl_slots[i].has_emitted ?
				(rl_slots[i].last_ms + RDX_RL_WINDOW_MS) : now_ms;
		if (due < min_due)
			min_due = due;
	}
	if (min_due == UINT64_MAX) {
		if (rl_flush_timer.pending)
			uloop_timeout_cancel(&rl_flush_timer);
		rl_timer_due_ms = 0;
		return;
	}
	if (rl_flush_timer.pending && rl_timer_due_ms != 0 &&
			rl_timer_due_ms <= min_due + 10ULL)
		return;

	delta = (min_due > now_ms) ? (min_due - now_ms + 5ULL) : 5ULL;
	delay_ms = (delta > (uint64_t)INT_MAX) ? INT_MAX : (int)delta;
	rl_flush_timer.cb = rl_flush_timer_cb;
	if (uloop_timeout_set(&rl_flush_timer, delay_ms) == 0)
		rl_timer_due_ms = now_ms + (uint64_t)delay_ms;
}

static void rl_flush_timer_cb(struct uloop_timeout *t)
{
	int saved_errno = errno;
	uint64_t now_ms = rdx_monotonic_ms();

	(void)t;
	rl_timer_due_ms = 0;
	if (has_pending_sink_recovery() &&
			(drop_retry_due_ms == 0 || now_ms >= drop_retry_due_ms)) {
		if (!flush_dropped_log_summary()) {
			if (drop_retry_delay_ms < RDX_DROP_RETRY_INIT_MS)
				drop_retry_delay_ms = RDX_DROP_RETRY_INIT_MS;
			else if (drop_retry_delay_ms < RDX_DROP_RETRY_MAX_MS) {
				drop_retry_delay_ms *= 2ULL;
				if (drop_retry_delay_ms > RDX_DROP_RETRY_MAX_MS)
					drop_retry_delay_ms = RDX_DROP_RETRY_MAX_MS;
			}
			drop_retry_due_ms = now_ms + drop_retry_delay_ms;
		}
	}
	for (size_t i = 0; i < RDX_RL_SLOTS; ++i) {
		if (!rl_slots[i].used || rl_slots[i].suppressed == 0)
			continue;
		if (!rl_slots[i].has_emitted || now_ms < rl_slots[i].last_ms ||
				(now_ms - rl_slots[i].last_ms) >= RDX_RL_WINDOW_MS) {
			unsigned int cnt = rl_slots[i].suppressed;
			rl_slots[i].suppressed = 0;
			rdx_log_emit(rl_slots[i].subsys, rl_slots[i].level,
					"%s: suppressed %u repeated messages",
					rl_slots[i].key, cnt);
		}
	}
	schedule_rl_flush_timer(now_ms);
	errno = saved_errno;
}

void rdx_log_flush_ratelimited(void)
{
	int saved_errno = errno;

	if (uloop_timer_ready && rl_flush_timer.pending)
		uloop_timeout_cancel(&rl_flush_timer);
	rl_timer_due_ms = 0;

	for (size_t i = 0; i < RDX_RL_SLOTS; ++i) {
		if (rl_slots[i].used && rl_slots[i].suppressed > 0) {
			unsigned int cnt = rl_slots[i].suppressed;
			rl_slots[i].suppressed = 0;
			rdx_log_emit(rl_slots[i].subsys, rl_slots[i].level,
					"%s: suppressed %u repeated messages",
					rl_slots[i].key, cnt);
		}
	}
	(void)flush_dropped_log_summary();
	if (uloop_timer_ready)
		schedule_rl_flush_timer(rdx_monotonic_ms());
	errno = saved_errno;
}

void rdx_log_ratelimited(enum rdx_log_subsys subsys, enum rdx_log_level level,
		const char *key, const char *fmt, ...)
{
	int saved_errno;
	uint64_t now_ms;
	const char *safe_key = (key && key[0]) ? key : "rate-limit";
	struct rdx_rl_slot *slot = NULL;
	size_t victim = 0;
	va_list ap;

	if ((unsigned int)subsys >= RDX_SUBSYS_COUNT ||
			!rdx_log_enabled(subsys, level))
		return;

	saved_errno = errno;
	now_ms = rdx_monotonic_ms();

	for (size_t i = 0; i < RDX_RL_SLOTS; ++i) {
		if (rl_slots[i].used && rl_slots[i].subsys == subsys &&
				!strncmp(rl_slots[i].key, safe_key,
						sizeof(rl_slots[i].key) - 1)) {
			slot = &rl_slots[i];
			break;
		}
	}

	if (!slot) {
		for (size_t i = 0; i < RDX_RL_SLOTS; ++i) {
			if (!rl_slots[i].used) {
				slot = &rl_slots[i];
				break;
			}
			if (rl_slots[i].last_ms < rl_slots[victim].last_ms)
				victim = i;
		}
		if (!slot) {
			slot = &rl_slots[victim];
			if (slot->suppressed > 0) {
				unsigned int cnt = slot->suppressed;
				slot->suppressed = 0;
				rdx_log_emit(slot->subsys, slot->level,
						"%s: suppressed %u repeated messages",
						slot->key, cnt);
			}
		}
		memset(slot, 0, sizeof(*slot));
		slot->used = true;
		slot->subsys = subsys;
		slot->level = level;
		snprintf(slot->key, sizeof(slot->key), "%s", safe_key);
	} else if (level < slot->level) {
		slot->level = level;
	}

	if (slot->has_emitted && now_ms >= slot->last_ms &&
			(now_ms - slot->last_ms) < RDX_RL_WINDOW_MS) {
		if (slot->suppressed < UINT_MAX)
			slot->suppressed++;
		schedule_rl_flush_timer(now_ms);
		errno = saved_errno;
		return;
	}

	if (slot->suppressed > 0) {
		unsigned int cnt = slot->suppressed;
		slot->suppressed = 0;
		rdx_log_emit(subsys, slot->level,
				"%s: suppressed %u repeated messages", slot->key, cnt);
		schedule_rl_flush_timer(now_ms);
	}

	slot->has_emitted = true;
	slot->level = level;
	slot->last_ms = now_ms;
	errno = saved_errno;
	va_start(ap, fmt);
	rdx_log_vemit(subsys, level, fmt, ap);
	va_end(ap);
	errno = saved_errno;
}
