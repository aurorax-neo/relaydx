/*
 * relaydx unified subsystem-aware logging & rate limiting.
 */
#ifndef RELAYDX_LOG_H
#define RELAYDX_LOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum rdx_log_level {
	RDX_LOG_ERROR = 0,
	RDX_LOG_WARN  = 1,
	RDX_LOG_INFO  = 2,
	RDX_LOG_DEBUG = 3,
	RDX_LOG_TRACE = 4,
};

enum rdx_log_subsys {
	RDX_SUBSYS_CORE = 0,
	RDX_SUBSYS_LINK,
	RDX_SUBSYS_ARP4,
	RDX_SUBSYS_DHCP4,
	RDX_SUBSYS_ROUTE4,
	RDX_SUBSYS_RA6,
	RDX_SUBSYS_DHCP6,
	RDX_SUBSYS_IA6,
	RDX_SUBSYS_NDP6,
	RDX_SUBSYS_COUNT
};

enum rdx_log_sink {
	RDX_SINK_STDERR = 0,
	RDX_SINK_JOURNAL,
	RDX_SINK_SYSLOG,
};

extern uint8_t rdx_log_thresholds[RDX_SUBSYS_COUNT];

void rdx_log_reset_config(void);
void rdx_log_bump_verbosity(void);
int rdx_log_apply_spec(const char *spec, char *errbuf, size_t errbuf_size);
void rdx_log_init(void);
void rdx_log_enable_timers(bool enabled);
void rdx_log_enter_daemon(void);
void rdx_log_flush_ratelimited(void);
void rdx_log_close(void);
enum rdx_log_sink rdx_log_active_sink(void);

static inline bool rdx_log_enabled(enum rdx_log_subsys subsys,
		enum rdx_log_level level)
{
	return (unsigned int)subsys < RDX_SUBSYS_COUNT &&
			(unsigned int)level <= rdx_log_thresholds[subsys];
}

void rdx_log_emit(enum rdx_log_subsys subsys, enum rdx_log_level level,
		const char *fmt, ...) __attribute__((format(printf, 3, 4)));

void rdx_log_ratelimited(enum rdx_log_subsys subsys, enum rdx_log_level level,
		const char *key, const char *fmt, ...)
		__attribute__((format(printf, 4, 5)));

#define rdx_log_at(subsys, level, ...) \
	do { \
		if (rdx_log_enabled((subsys), (level))) \
			rdx_log_emit((subsys), (level), __VA_ARGS__); \
	} while (0)

#ifdef RDX_LOG_SUBSYS
#define rdx_err(...)          rdx_log_at(RDX_LOG_SUBSYS, RDX_LOG_ERROR, __VA_ARGS__)
#define rdx_warn(...)         rdx_log_at(RDX_LOG_SUBSYS, RDX_LOG_WARN,  __VA_ARGS__)
#define rdx_info(...)         rdx_log_at(RDX_LOG_SUBSYS, RDX_LOG_INFO,  __VA_ARGS__)
#define rdx_debug(...)        rdx_log_at(RDX_LOG_SUBSYS, RDX_LOG_DEBUG, __VA_ARGS__)
#define rdx_trace(...)        rdx_log_at(RDX_LOG_SUBSYS, RDX_LOG_TRACE, __VA_ARGS__)
#define rdx_warn_rl(key, ...) \
	rdx_log_ratelimited(RDX_LOG_SUBSYS, RDX_LOG_WARN, (key), __VA_ARGS__)
#define rdx_err_rl(key, ...) \
	rdx_log_ratelimited(RDX_LOG_SUBSYS, RDX_LOG_ERROR, (key), __VA_ARGS__)
#endif

#endif
