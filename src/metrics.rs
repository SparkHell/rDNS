use hickory_proto::op::ResponseCode;
use std::{
    fmt::Write as _,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

static GLOBAL_METRICS: LazyLock<DnsMetrics> = LazyLock::new(DnsMetrics::default);

/// Lock-free, low-cardinality hot-path counters rendered on Prometheus scrapes.
#[derive(Default)]
pub struct DnsMetrics {
    proto_udp: AtomicU64,
    proto_tcp: AtomicU64,
    proto_doh: AtomicU64,
    proto_doh3: AtomicU64,
    proto_dot: AtomicU64,
    proto_doq: AtomicU64,
    proto_lookup: AtomicU64,
    proto_other: AtomicU64,

    outcome_resolved: AtomicU64,
    outcome_local: AtomicU64,
    outcome_blocked: AtomicU64,
    outcome_rate_limited: AtomicU64,
    outcome_refused: AtomicU64,
    outcome_forwarded: AtomicU64,
    outcome_timeout: AtomicU64,
    outcome_error: AtomicU64,

    rcode_noerror: AtomicU64,
    rcode_nxdomain: AtomicU64,
    rcode_servfail: AtomicU64,
    rcode_refused: AtomicU64,
    rcode_other: AtomicU64,
}

impl DnsMetrics {
    pub fn global() -> &'static Self {
        &GLOBAL_METRICS
    }

    #[inline]
    pub fn record(&self, protocol: &str, outcome: &str, rcode: ResponseCode) {
        let proto = match protocol {
            "udp" => &self.proto_udp,
            "tcp" => &self.proto_tcp,
            "doh" => &self.proto_doh,
            "doh3" => &self.proto_doh3,
            "dot" => &self.proto_dot,
            "doq" => &self.proto_doq,
            "lookup" | "portal_lookup" => &self.proto_lookup,
            _ => &self.proto_other,
        };
        proto.fetch_add(1, Ordering::Relaxed);

        let out = match outcome {
            "local" | "personal_local" => &self.outcome_local,
            "blocked" => &self.outcome_blocked,
            "rate_limited" => &self.outcome_rate_limited,
            "refused" | "client_whitelist" | "client_blacklist" | "region_allow"
            | "region_block" | "region_unknown" => &self.outcome_refused,
            "forwarded" => &self.outcome_forwarded,
            "timeout" => &self.outcome_timeout,
            "error" | "dnssec_failed" => &self.outcome_error,
            _ => &self.outcome_resolved,
        };
        out.fetch_add(1, Ordering::Relaxed);

        let code = match rcode {
            ResponseCode::NoError => &self.rcode_noerror,
            ResponseCode::NXDomain => &self.rcode_nxdomain,
            ResponseCode::ServFail => &self.rcode_servfail,
            ResponseCode::Refused => &self.rcode_refused,
            _ => &self.rcode_other,
        };
        code.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self, out: &mut String, rate_allowed: u64, rate_rejected: u64) {
        let _ = writeln!(
            out,
            "# HELP rdns_queries_by_protocol_total In-process DNS queries counted by transport protocol."
        );
        let _ = writeln!(out, "# TYPE rdns_queries_by_protocol_total counter");
        for (label, counter) in [
            ("udp", &self.proto_udp),
            ("tcp", &self.proto_tcp),
            ("doh", &self.proto_doh),
            ("doh3", &self.proto_doh3),
            ("dot", &self.proto_dot),
            ("doq", &self.proto_doq),
            ("lookup", &self.proto_lookup),
            ("other", &self.proto_other),
        ] {
            let _ = writeln!(
                out,
                "rdns_queries_by_protocol_total{{protocol=\"{label}\"}} {}",
                counter.load(Ordering::Relaxed)
            );
        }

        let _ = writeln!(
            out,
            "# HELP rdns_queries_by_outcome_total In-process DNS queries counted by handling outcome."
        );
        let _ = writeln!(out, "# TYPE rdns_queries_by_outcome_total counter");
        for (label, counter) in [
            ("resolved", &self.outcome_resolved),
            ("local", &self.outcome_local),
            ("blocked", &self.outcome_blocked),
            ("rate_limited", &self.outcome_rate_limited),
            ("refused", &self.outcome_refused),
            ("forwarded", &self.outcome_forwarded),
            ("timeout", &self.outcome_timeout),
            ("error", &self.outcome_error),
        ] {
            let _ = writeln!(
                out,
                "rdns_queries_by_outcome_total{{outcome=\"{label}\"}} {}",
                counter.load(Ordering::Relaxed)
            );
        }

        let _ = writeln!(
            out,
            "# HELP rdns_queries_by_rcode_total In-process DNS responses counted by response code."
        );
        let _ = writeln!(out, "# TYPE rdns_queries_by_rcode_total counter");
        for (label, counter) in [
            ("NOERROR", &self.rcode_noerror),
            ("NXDOMAIN", &self.rcode_nxdomain),
            ("SERVFAIL", &self.rcode_servfail),
            ("REFUSED", &self.rcode_refused),
            ("OTHER", &self.rcode_other),
        ] {
            let _ = writeln!(
                out,
                "rdns_queries_by_rcode_total{{rcode=\"{label}\"}} {}",
                counter.load(Ordering::Relaxed)
            );
        }

        let _ = writeln!(
            out,
            "# HELP rdns_rate_limit_allowed_total Requests permitted by the client rate limiter."
        );
        let _ = writeln!(
            out,
            "# TYPE rdns_rate_limit_allowed_total counter\nrdns_rate_limit_allowed_total {rate_allowed}"
        );
        let _ = writeln!(
            out,
            "# HELP rdns_rate_limit_rejected_total Requests rejected by the client rate limiter."
        );
        let _ = writeln!(
            out,
            "# TYPE rdns_rate_limit_rejected_total counter\nrdns_rate_limit_rejected_total {rate_rejected}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_atomic_counters_in_prometheus_format() {
        let m = DnsMetrics::default();
        m.record("udp", "local", ResponseCode::NoError);
        m.record("doh", "blocked", ResponseCode::NXDomain);
        m.record("doq", "rate_limited", ResponseCode::Refused);
        let mut out = String::new();
        m.render_prometheus(&mut out, 10, 2);
        assert!(out.contains("rdns_queries_by_protocol_total{protocol=\"udp\"} 1"));
        assert!(out.contains("rdns_queries_by_protocol_total{protocol=\"doh\"} 1"));
        assert!(out.contains("rdns_queries_by_outcome_total{outcome=\"rate_limited\"} 1"));
        assert!(out.contains("rdns_queries_by_rcode_total{rcode=\"NXDOMAIN\"} 1"));
        assert!(out.contains("rdns_rate_limit_rejected_total 2"));
    }
}
