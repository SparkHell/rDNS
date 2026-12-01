#![allow(dead_code)]

#[path = "../src/buffer_pool.rs"]
mod buffer_pool;
#[path = "../src/domain_trie.rs"]
mod domain_trie;
#[path = "../src/metrics.rs"]
mod metrics;
#[path = "../src/rate_limit.rs"]
mod rate_limit;

use buffer_pool::WireBufferPool;
use domain_trie::DomainTrie;
use hickory_proto::op::ResponseCode;
use metrics::DnsMetrics;
use rate_limit::{RateLimitSettings, RateLimiter};
use std::{
    collections::HashSet,
    hint::black_box,
    net::IpAddr,
    time::Instant,
};

fn run_bench(name: &str, iterations: u64, mut f: impl FnMut(u64)) {
    // Warmup
    for i in 0..iterations.min(2_000) {
        f(i);
    }
    let started = Instant::now();
    for i in 0..iterations {
        f(i);
    }
    let elapsed = started.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
    let ops_per_sec = iterations as f64 / elapsed.as_secs_f64();
    println!(
        "{name:<42} {iterations:>10} iters | {ns_per_op:>8.1} ns/op | {ops_per_sec:>11.0} ops/s"
    );
}

fn matches_hashset(set: &HashSet<String>, domain: &str) -> bool {
    let mut remaining = domain;
    loop {
        if set.contains(remaining) {
            return true;
        }
        let Some((_, suffix)) = remaining.split_once('.') else {
            return false;
        };
        remaining = suffix;
    }
}

fn main() {
    println!("rDns hot-path micro-benchmarks");
    println!("{}", "-".repeat(86));

    // 1. DomainTrie vs HashSet on 20,000 rules
    let mut trie = DomainTrie::default();
    let mut set = HashSet::with_capacity(20_000);
    for i in 0..20_000u32 {
        let d = format!("ads-{i}.tracker-{}.example.com", i % 256);
        trie.insert(&d);
        set.insert(d);
    }
    let hit_domains = [
        "pixel.ads-42.tracker-42.example.com",
        "cdn.sub.ads-19999.tracker-31.example.com",
        "a.b.c.ads-1234.tracker-210.example.com",
    ];
    let miss_domains = [
        "www.cloudflare.com",
        "api.github.com",
        "deep.nested.unlisted.example.org",
    ];

    run_bench("domain_trie/suffix_hit (20k rules)", 500_000, |i| {
        let d = hit_domains[(i as usize) % hit_domains.len()];
        black_box(trie.matches_suffix(black_box(d)));
    });
    run_bench("hashset/suffix_hit (20k rules)", 500_000, |i| {
        let d = hit_domains[(i as usize) % hit_domains.len()];
        black_box(matches_hashset(&set, black_box(d)));
    });
    run_bench("domain_trie/suffix_miss (20k rules)", 500_000, |i| {
        let d = miss_domains[(i as usize) % miss_domains.len()];
        black_box(trie.matches_suffix(black_box(d)));
    });
    run_bench("hashset/suffix_miss (20k rules)", 500_000, |i| {
        let d = miss_domains[(i as usize) % miss_domains.len()];
        black_box(matches_hashset(&set, black_box(d)));
    });

    // 2. WireBufferPool acquire/release vs fresh Vec allocation
    let pool = WireBufferPool::new_default();
    let sample = [0xabu8; 512];
    run_bench("wire_buffer_pool/acquire_write_drop", 500_000, |_| {
        let mut buf = pool.acquire();
        buf.extend_from_slice(black_box(&sample));
        black_box(buf.len());
    });
    run_bench("vec_alloc/to_vec_512b", 500_000, |_| {
        let buf = black_box(&sample).to_vec();
        black_box(buf);
    });

    // 3. Token-bucket rate limiter hot path
    let limiter = RateLimiter::new(&RateLimitSettings {
        enabled: true,
        qps: 100_000,
        burst: 100_000,
        mask4: 32,
        mask6: 48,
    });
    let ips: Vec<IpAddr> = (0..64)
        .map(|i| format!("198.51.100.{i}").parse().unwrap())
        .collect();
    run_bench("rate_limiter/allow_64_clients", 200_000, |i| {
        let ip = ips[(i as usize) % ips.len()];
        black_box(limiter.allow(black_box(ip), None));
    });

    // 4. Atomic metrics counter hot path
    let m = DnsMetrics::default();
    run_bench("metrics/atomic_record", 1_000_000, |_| {
        m.record(
            black_box("udp"),
            black_box("resolved"),
            black_box(ResponseCode::NoError),
        );
    });
}
