use anyhow::{Result, ensure};
use moka::sync::Cache;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSettings {
    pub enabled: bool,
    pub qps: u32,
    pub burst: u32,
    pub mask4: u8,
    pub mask6: u8,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            qps: 50,
            burst: 100,
            mask4: 32,
            mask6: 48,
        }
    }
}

impl RateLimitSettings {
    pub fn validate(&self) -> Result<()> {
        ensure!((1..=100_000).contains(&self.qps), "限流 QPS 须为 1..100000");
        ensure!(
            (1..=100_000).contains(&self.burst),
            "限流突发容量须为 1..100000"
        );
        ensure!(
            (1..=32).contains(&self.mask4),
            "IPv4 限流前缀长度须为 1..32"
        );
        ensure!(
            (1..=128).contains(&self.mask6),
            "IPv6 限流前缀长度须为 1..128"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum RateKey {
    User(i64),
    Client(IpAddr),
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    enabled: bool,
    qps: f64,
    burst: f64,
    mask4: u8,
    mask6: u8,
    buckets: Cache<RateKey, Arc<Mutex<Bucket>>>,
    allowed_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl RateLimiter {
    pub fn new(settings: &RateLimitSettings) -> Self {
        Self {
            enabled: settings.enabled,
            qps: f64::from(settings.qps.max(1)),
            burst: f64::from(settings.burst.max(1)),
            mask4: settings.mask4.clamp(1, 32),
            mask6: settings.mask6.clamp(1, 128),
            buckets: Cache::builder()
                .max_capacity(65_536)
                .time_to_idle(Duration::from_secs(300))
                .build(),
            allowed_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    pub fn allow(&self, ip: IpAddr, user_id: Option<i64>) -> bool {
        self.allow_at(ip, user_id, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, user_id: Option<i64>, now: Instant) -> bool {
        if !self.enabled {
            return true;
        }
        let key = match user_id {
            Some(id) => RateKey::User(id),
            None => RateKey::Client(mask_ip(ip, self.mask4, self.mask6)),
        };
        let bucket = self.buckets.get_with(key, || {
            Arc::new(Mutex::new(Bucket {
                tokens: self.burst,
                last: now,
            }))
        });
        let mut guard = bucket.lock().expect("rate limit bucket lock");
        let elapsed = now.saturating_duration_since(guard.last).as_secs_f64();
        if elapsed > 0.0 {
            guard.tokens = (guard.tokens + elapsed * self.qps).min(self.burst);
            guard.last = now;
        }
        if guard.tokens >= 1.0 {
            guard.tokens -= 1.0;
            self.allowed_total.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.rejected_total.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.allowed_total.load(Ordering::Relaxed),
            self.rejected_total.load(Ordering::Relaxed),
        )
    }
}

pub fn mask_ip(ip: IpAddr, mask4: u8, mask6: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if mask4 >= 32 {
                u32::MAX
            } else {
                !0u32 << (32 - mask4)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mask_ip(IpAddr::V4(mapped), mask4, mask6);
            }
            let bits = u128::from(v6);
            let mask = if mask6 >= 128 {
                u128::MAX
            } else {
                !0u128 << (128 - mask6)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_enforces_burst_refill_and_prefix_aggregation() {
        let settings = RateLimitSettings {
            enabled: true,
            qps: 10,
            burst: 3,
            mask4: 24,
            mask6: 48,
        };
        let limiter = RateLimiter::new(&settings);
        let t0 = Instant::now();
        let ip1: IpAddr = "198.51.100.10".parse().unwrap();
        let ip2: IpAddr = "198.51.100.200".parse().unwrap();
        let other: IpAddr = "203.0.113.5".parse().unwrap();

        assert!(limiter.allow_at(ip1, None, t0));
        assert!(limiter.allow_at(ip2, None, t0));
        assert!(limiter.allow_at(ip1, None, t0));
        // Same /24 bucket is now exhausted.
        assert!(!limiter.allow_at(ip2, None, t0));
        // Different /24 still has full tokens.
        assert!(limiter.allow_at(other, None, t0));
        // After 100ms at 10 qps, 1 token refills.
        assert!(limiter.allow_at(ip1, None, t0 + Duration::from_millis(100)));
        assert!(!limiter.allow_at(ip1, None, t0 + Duration::from_millis(100)));

        // Personal DoH user has independent bucket keyed by user_id.
        assert!(limiter.allow_at(ip2, Some(42), t0));
        let (allowed, rejected) = limiter.stats();
        assert_eq!(allowed, 6);
        assert_eq!(rejected, 2);
    }
}
