use crate::{cache::PersistentCache, config::Config};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream::BoxStream};
use hickory_proto::op::{DnsRequest, DnsResponse, Message, MessageType, ResponseCode};
use hickory_resolver::net::{
    DnsError, NetError, dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider, xfer::DnsHandle,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DohServer {
    pub url: String,
    pub bootstrap_ips: Vec<IpAddr>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResponseSelection {
    /// First valid DNS response wins immediately.
    Fastest,
    /// Positive answers win immediately; negative answers wait up to 100ms for a positive answer.
    #[default]
    Balanced,
    /// Positive answers win immediately; negative answers wait for all concurrent attempts.
    PreferPositive,
    /// Positive answers win immediately; negative answers require two confirmations.
    Consensus,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct GroupSettings {
    pub name: String,
    pub servers: Vec<DohServer>,
    pub use_proxy: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    pub timeout_ms: u64,
    pub concurrent: bool,
    pub selection: ResponseSelection,
}
impl Default for GroupSettings {
    fn default() -> Self {
        Self {
            name: "default".into(),
            servers: vec![],
            use_proxy: false,
            proxy: String::new(),
            timeout_ms: 3000,
            concurrent: false,
            selection: ResponseSelection::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolveMode {
    #[default]
    Recursive,
    Doh,
    Parallel,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecursionCompatibility {
    #[default]
    Relaxed,
    Strict,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ResolutionSettings {
    pub mode: ResolveMode,
    pub group: String,
    pub priority_ms: u64,
    pub timeout_ms: u64,
    pub validate_dnssec: bool,
    pub recursion_compatibility: RecursionCompatibility,
}
impl Default for ResolutionSettings {
    fn default() -> Self {
        Self {
            mode: ResolveMode::Recursive,
            group: "default".into(),
            priority_ms: 300,
            timeout_ms: 15000,
            validate_dnssec: true,
            recursion_compatibility: RecursionCompatibility::Relaxed,
        }
    }
}

pub fn validate_https(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("invalid HTTPS URL")?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "HTTPS URL required; credentials and fragments are not allowed"
    );
    Ok(url)
}

pub fn validate_upstream_url(value: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(value).context("invalid upstream URL")?;
    ensure!(
        matches!(url.scheme(), "https" | "tls" | "quic")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "upstream URL must use https://, tls://, or quic:// without credentials or fragments"
    );
    Ok(url)
}

pub fn http_client(config: &Config, proxy: &str) -> Result<reqwest::ClientBuilder> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5));
    if !proxy.is_empty() {
        let url = reqwest::Url::parse(proxy).context("invalid proxy URL")?;
        ensure!(
            ["http", "https", "socks5", "socks5h"].contains(&url.scheme())
                && url.host_str().is_some(),
            "proxy must use http, https, socks5 or socks5h"
        );
        // Proxy-side name resolution prevents the system resolver from handling DoH hostnames.
        let proxy = if url.scheme() == "socks5" {
            proxy.replacen("socks5://", "socks5h://", 1)
        } else {
            proxy.to_owned()
        };
        builder =
            builder.proxy(reqwest::Proxy::all(&proxy).context("invalid proxy configuration")?);
    }
    if let Some(path) = &config.subscription_ca {
        builder =
            builder.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(path)?)?);
    }
    Ok(builder)
}

pub async fn download(config: &Config, url: &str, proxy: &str, limit: usize) -> Result<Vec<u8>> {
    download_with_timeout(config, url, proxy, limit, Duration::from_secs(60)).await
}

pub async fn download_with_timeout(
    config: &Config,
    url: &str,
    proxy: &str,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    validate_https(url)?;
    type ClientKey = (Option<std::path::PathBuf>, String, u64);
    static CLIENTS: std::sync::OnceLock<moka::sync::Cache<ClientKey, reqwest::Client>> =
        std::sync::OnceLock::new();
    let clients = CLIENTS.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(32)
            .time_to_live(Duration::from_secs(600))
            .build()
    });
    let key = (
        config.subscription_ca.clone(),
        proxy.to_owned(),
        timeout.as_secs(),
    );
    let client = match clients.get(&key) {
        Some(client) => client,
        None => {
            let built = http_client(config, proxy)?
                .read_timeout(Duration::from_secs(60))
                .timeout(timeout)
                .build()?;
            clients.insert(key, built.clone());
            built
        }
    };
    let response = client
        .get(url)
        .send()
        .await
        .context("source download failed")?
        .error_for_status()
        .context("source returned an HTTP error")?;
    bounded_body(response, limit).await
}

pub(crate) async fn bounded_body(response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "response exceeds size limit"
    );
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            body.len() + chunk.len() <= limit,
            "response exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

enum EndpointTransport {
    Doh(reqwest::Client),
    Dot {
        host: String,
        port: u16,
        bootstrap: Vec<IpAddr>,
        tls: Arc<rustls::ClientConfig>,
    },
    Doq {
        host: String,
        port: u16,
        bootstrap: Vec<IpAddr>,
        quic: quinn::ClientConfig,
    },
}

struct Endpoint {
    url: String,
    transport: EndpointTransport,
    requests: AtomicU64,
    failures: AtomicU64,
    cooldown_until: AtomicU64,
}

pub struct DohGroup {
    pub name: String,
    endpoints: Vec<Arc<Endpoint>>,
    next: AtomicU64,
    cache_namespace: String,
    cache: Arc<PersistentCache>,
    timeout: Duration,
    concurrent: bool,
    selection: ResponseSelection,
}

impl DohGroup {
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
    pub fn build(
        config: &Config,
        settings: &GroupSettings,
        cache: Arc<PersistentCache>,
    ) -> Result<Arc<Self>> {
        ensure!(
            !settings.name.trim().is_empty() && settings.name.len() <= 80,
            "upstream group needs a name"
        );
        ensure!(
            !settings.servers.is_empty() && settings.servers.len() <= 16,
            "provide 1..16 DoH servers per group"
        );
        ensure!(
            (100..=30000).contains(&settings.timeout_ms),
            "DoH timeout must be 100..30000 ms"
        );
        let mut endpoints = Vec::new();
        for server in &settings.servers {
            let url = validate_upstream_url(&server.url)?;
            ensure!(server.bootstrap_ips.len() <= 16, "too many bootstrap IPs");
            let host = url.host_str().unwrap().to_owned();
            let transport = match url.scheme() {
                "https" => {
                    let mut builder = http_client(config, &settings.proxy)?
                        .timeout(Duration::from_millis(settings.timeout_ms))
                        .pool_idle_timeout(Duration::from_secs(90));
                    if !server.bootstrap_ips.is_empty() {
                        let port = url.port_or_known_default().unwrap_or(443);
                        let addresses: Vec<_> = server
                            .bootstrap_ips
                            .iter()
                            .map(|ip| SocketAddr::new(*ip, port))
                            .collect();
                        builder = builder.resolve_to_addrs(&host, &addresses);
                    }
                    EndpointTransport::Doh(builder.build()?)
                }
                "tls" => {
                    ensure!(
                        settings.proxy.is_empty(),
                        "tls:// upstream does not support HTTP/SOCKS proxy"
                    );
                    let port = url.port().unwrap_or(853);
                    let tls = build_tls_client_config(config, &[b"dot"])?;
                    EndpointTransport::Dot {
                        host,
                        port,
                        bootstrap: server.bootstrap_ips.clone(),
                        tls: Arc::new(tls),
                    }
                }
                "quic" => {
                    ensure!(
                        settings.proxy.is_empty(),
                        "quic:// upstream does not support HTTP/SOCKS proxy"
                    );
                    let port = url.port().unwrap_or(853);
                    let tls = build_tls_client_config(config, &[b"doq"])?;
                    let quic = quinn::ClientConfig::new(Arc::new(
                        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
                    ));
                    EndpointTransport::Doq {
                        host,
                        port,
                        bootstrap: server.bootstrap_ips.clone(),
                        quic,
                    }
                }
                _ => unreachable!(),
            };
            endpoints.push(Arc::new(Endpoint {
                url: server.url.clone(),
                transport,
                requests: AtomicU64::new(0),
                failures: AtomicU64::new(0),
                cooldown_until: AtomicU64::new(0),
            }));
        }
        let cache_namespace = hex::encode(Sha256::digest(serde_json::to_vec(settings)?));
        Ok(Arc::new(Self {
            name: settings.name.clone(),
            endpoints,
            next: AtomicU64::new(0),
            cache_namespace,
            cache,
            timeout: Duration::from_millis(settings.timeout_ms),
            concurrent: settings.concurrent,
            selection: settings.selection,
        }))
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "concurrent": self.concurrent,
            "selection": self.selection,
            "servers": self.endpoints.iter().map(|e| serde_json::json!({
                "url": e.url,
                "requests": e.requests.load(Ordering::Relaxed),
                "failures": e.failures.load(Ordering::Relaxed),
                "cooldown_until": e.cooldown_until.load(Ordering::Relaxed)
            })).collect::<Vec<_>>()
        })
    }

    async fn exchange(&self, request: DnsRequest) -> Result<DnsResponse> {
        let mut message = (*request).clone();
        message.metadata.recursion_desired = true;
        message.metadata.authentic_data = false;
        let question = message.queries.clone();
        let op_code = message.metadata.op_code;
        let id = message.metadata.id;
        message.metadata.id = 0;
        let wire = message.to_vec()?;
        let key = format!(
            "doh:{}:{}",
            self.cache_namespace,
            hex::encode(Sha256::digest(&wire))
        );
        let bypass = crate::cache::bypass_cache(&message);
        if !bypass && let Some(answer) = self.cache.get(&key, id).await {
            return Ok(answer);
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) as usize % self.endpoints.len();
        let now = chrono::Utc::now().timestamp() as u64;
        let mut candidates: Vec<Arc<Endpoint>> = (0..self.endpoints.len())
            .map(|i| self.endpoints[(start + i) % self.endpoints.len()].clone())
            .collect();
        candidates.sort_by_key(|e| e.cooldown_until.load(Ordering::Relaxed) > now);

        if self.concurrent && candidates.len() > 1 {
            let active: Vec<Arc<Endpoint>> = candidates
                .iter()
                .filter(|e| e.cooldown_until.load(Ordering::Relaxed) <= now)
                .cloned()
                .collect();
            let chosen = if active.is_empty() {
                candidates
            } else {
                active
            };
            let mut tasks = tokio::task::JoinSet::new();
            for endpoint in chosen {
                let wire = wire.clone();
                let question = question.clone();
                let timeout = self.timeout;
                tasks.spawn(async move {
                    endpoint.requests.fetch_add(1, Ordering::Relaxed);
                    match tokio::time::timeout(
                        timeout,
                        query_endpoint(&endpoint, wire, &question, op_code, id),
                    )
                    .await
                    {
                        Ok(Ok(answer)) => {
                            endpoint.cooldown_until.store(0, Ordering::Relaxed);
                            Ok(answer)
                        }
                        Ok(Err(err)) => {
                            endpoint.failures.fetch_add(1, Ordering::Relaxed);
                            endpoint.cooldown_until.store(now + 30, Ordering::Relaxed);
                            Err(err)
                        }
                        Err(_) => {
                            endpoint.failures.fetch_add(1, Ordering::Relaxed);
                            endpoint.cooldown_until.store(now + 30, Ordering::Relaxed);
                            anyhow::bail!("DoH endpoint timed out")
                        }
                    }
                });
            }
            if let Some(answer) = select_concurrent_response(tasks, self.selection).await {
                if !bypass {
                    self.cache.insert(&key, &answer).await;
                }
                return Ok(answer);
            }
            anyhow::bail!("all DoH servers in group '{}' failed", self.name)
        }

        let attempt_timeout =
            (self.timeout / candidates.len() as u32).max(Duration::from_millis(25));
        for endpoint in candidates {
            endpoint.requests.fetch_add(1, Ordering::Relaxed);
            let attempt = query_endpoint(&endpoint, wire.clone(), &question, op_code, id);
            if let Ok(Ok(answer)) = tokio::time::timeout(attempt_timeout, attempt).await {
                endpoint.cooldown_until.store(0, Ordering::Relaxed);
                if !bypass {
                    self.cache.insert(&key, &answer).await;
                }
                return Ok(answer);
            }
            endpoint.failures.fetch_add(1, Ordering::Relaxed);
            endpoint.cooldown_until.store(now + 30, Ordering::Relaxed);
        }
        anyhow::bail!("all DoH servers in group '{}' failed", self.name)
    }

    pub async fn resolve(self: &Arc<Self>, request: Message, validate: bool) -> Result<Message> {
        tokio::time::timeout(self.timeout, self.resolve_inner(request, validate))
            .await
            .context("DoH group query timed out")?
    }

    async fn resolve_inner(self: &Arc<Self>, request: Message, validate: bool) -> Result<Message> {
        let handle = DohHandle(self.clone());
        let request = DnsRequest::new(request, Default::default());
        let answer = if validate {
            match DnssecDnsHandle::new(handle)
                .send(request)
                .next()
                .await
                .context("no validating DoH response")?
            {
                Ok(answer) => answer,
                Err(NetError::Dns(DnsError::Nsec {
                    response, proof, ..
                })) if proof.is_secure() || proof.is_insecure() => {
                    let mut message = response.into_message();
                    message.metadata.authentic_data = proof.is_secure();
                    return Ok(message);
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            handle
                .send(request)
                .next()
                .await
                .context("no DoH response")??
        };
        Ok(answer.into_message())
    }
}

#[derive(Clone)]
struct DohHandle(Arc<DohGroup>);
impl DnsHandle for DohHandle {
    type Response = BoxStream<'static, Result<DnsResponse, NetError>>;
    type Runtime = TokioRuntimeProvider;
    fn send(&self, request: DnsRequest) -> Self::Response {
        let group = self.0.clone();
        futures::stream::once(async move {
            group
                .exchange(request)
                .await
                .map_err(|e| NetError::from(e.to_string()))
        })
        .boxed()
    }
}

fn build_tls_client_config(config: &Config, alpn: &[&[u8]]) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if let Some(path) = &config.subscription_ca {
        let bytes = std::fs::read(path)?;
        for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(bytes)) {
            roots.add(cert?)?;
        }
    }
    let mut tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = alpn.iter().map(|v| v.to_vec()).collect();
    Ok(tls)
}

async fn resolve_target_addr(host: &str, port: u16, bootstrap: &[IpAddr]) -> Result<SocketAddr> {
    if let Some(ip) = bootstrap.first() {
        return Ok(SocketAddr::new(*ip, port));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await?
        .next()
        .context("upstream hostname resolved to no addresses")
}

async fn query_endpoint(
    endpoint: &Endpoint,
    wire: Vec<u8>,
    question: &[hickory_proto::op::Query],
    op_code: hickory_proto::op::OpCode,
    id: u16,
) -> Result<DnsResponse> {
    let (bytes, age) = match &endpoint.transport {
        EndpointTransport::Doh(client) => {
            let response = client
                .post(&endpoint.url)
                .header("Content-Type", "application/dns-message")
                .header("Accept", "application/dns-message")
                .body(wire)
                .send()
                .await?
                .error_for_status()?;
            ensure!(
                response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(
                        |v| v.split(';').next().unwrap_or("").trim() == "application/dns-message"
                    ),
                "upstream did not return a DNS message"
            );
            let age = response
                .headers()
                .get("age")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            (bounded_body(response, 65535).await?, age)
        }
        EndpointTransport::Dot {
            host,
            port,
            bootstrap,
            tls,
        } => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let addr = resolve_target_addr(host, *port, bootstrap).await?;
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| anyhow::anyhow!("invalid DoT server name"))?;
            let connector = tokio_rustls::TlsConnector::from(tls.clone());
            let mut stream = connector.connect(server_name, tcp).await?;
            ensure!(wire.len() <= u16::MAX as usize, "DNS query too large");
            stream.write_u16(wire.len() as u16).await?;
            stream.write_all(&wire).await?;
            stream.flush().await?;
            let len = stream.read_u16().await? as usize;
            ensure!(len > 0 && len <= 65535, "invalid DoT response length");
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            (buf, 0)
        }
        EndpointTransport::Doq {
            host,
            port,
            bootstrap,
            quic,
        } => {
            use tokio::io::AsyncWriteExt;
            let addr = resolve_target_addr(host, *port, bootstrap).await?;
            let bind = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let mut client = quinn::Endpoint::client(bind.parse()?)?;
            client.set_default_client_config(quic.clone());
            let conn = client.connect(addr, host)?.await?;
            let (mut send, mut recv) = conn.open_bi().await?;
            ensure!(wire.len() <= u16::MAX as usize, "DNS query too large");
            send.write_u16(wire.len() as u16).await?;
            send.write_all(&wire).await?;
            send.finish()?;
            let frame = recv.read_to_end(65537).await?;
            conn.close(0u32.into(), b"done");
            ensure!(
                frame.len() > 2
                    && u16::from_be_bytes([frame[0], frame[1]]) as usize == frame.len() - 2,
                "invalid DoQ response frame"
            );
            (frame[2..].to_vec(), 0)
        }
    };

    let mut answer = Message::from_vec(&bytes)?;
    for record in answer
        .answers
        .iter_mut()
        .chain(answer.authorities.iter_mut())
        .chain(answer.additionals.iter_mut())
    {
        record.ttl = record.ttl.saturating_sub(age);
    }
    ensure!(
        answer.metadata.message_type == MessageType::Response
            && answer.metadata.op_code == op_code
            && answer.metadata.id == 0
            && answer.queries == question
            && !answer.metadata.truncation,
        "upstream DNS response mismatch"
    );
    ensure!(
        matches!(
            answer.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        ),
        "upstream DNS error"
    );
    answer.metadata.id = id;
    answer.metadata.authentic_data = false;
    Ok(DnsResponse::from_message(answer)?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseClass {
    Positive,
    NxDomain,
    NoData,
}

fn classify_response(response: &DnsResponse) -> ResponseClass {
    if response.response_code == ResponseCode::NoError && !response.answers.is_empty() {
        ResponseClass::Positive
    } else if response.response_code == ResponseCode::NXDomain {
        ResponseClass::NxDomain
    } else {
        ResponseClass::NoData
    }
}

const BALANCED_NEGATIVE_GRACE: Duration = Duration::from_millis(100);
const CONSENSUS_NEGATIVE_VOTES: usize = 2;

async fn select_concurrent_response(
    mut tasks: tokio::task::JoinSet<Result<DnsResponse>>,
    mode: ResponseSelection,
) -> Option<DnsResponse> {
    let mut best_negative: Option<DnsResponse> = None;
    let mut nxdomain_votes = 0usize;
    let mut nodata_votes = 0usize;
    let mut grace_deadline: Option<tokio::time::Instant> = None;

    loop {
        let next_result = if let Some(deadline) = grace_deadline {
            match tokio::time::timeout_at(deadline, tasks.join_next()).await {
                Ok(item) => item,
                Err(_) => return best_negative,
            }
        } else {
            tasks.join_next().await
        };

        let Some(joined) = next_result else {
            return best_negative;
        };
        let Ok(Ok(response)) = joined else {
            continue;
        };
        let class = classify_response(&response);
        if mode == ResponseSelection::Fastest || class == ResponseClass::Positive {
            return Some(response);
        }
        match class {
            ResponseClass::NxDomain => nxdomain_votes += 1,
            ResponseClass::NoData => nodata_votes += 1,
            ResponseClass::Positive => unreachable!(),
        }
        best_negative = Some(response);
        match mode {
            ResponseSelection::Balanced => {
                if grace_deadline.is_none() {
                    grace_deadline = Some(tokio::time::Instant::now() + BALANCED_NEGATIVE_GRACE);
                }
            }
            ResponseSelection::Consensus => {
                if nxdomain_votes >= CONSENSUS_NEGATIVE_VOTES
                    || nodata_votes >= CONSENSUS_NEGATIVE_VOTES
                {
                    return best_negative;
                }
            }
            ResponseSelection::PreferPositive | ResponseSelection::Fastest => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Name, RData, Record, rdata::A};
    use std::net::Ipv4Addr;

    fn sample_response(rcode: ResponseCode, with_answer: bool) -> DnsResponse {
        let mut msg = Message::response(1, hickory_proto::op::OpCode::Query);
        msg.metadata.response_code = rcode;
        if with_answer {
            msg.add_answer(Record::from_rdata(
                Name::from_ascii("example.com.").unwrap(),
                60,
                RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
            ));
        }
        DnsResponse::from_message(msg).unwrap()
    }

    #[tokio::test]
    async fn balanced_waits_for_positive_over_fast_negative() {
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok(sample_response(ResponseCode::NXDomain, false))
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(25)).await;
            Ok(sample_response(ResponseCode::NoError, true))
        });
        let selected = select_concurrent_response(set, ResponseSelection::Balanced)
            .await
            .expect("response");
        assert_eq!(selected.response_code, ResponseCode::NoError);
        assert_eq!(selected.answers.len(), 1);
    }

    #[tokio::test]
    async fn fastest_takes_first_negative_immediately() {
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok(sample_response(ResponseCode::NXDomain, false))
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(sample_response(ResponseCode::NoError, true))
        });
        let selected = select_concurrent_response(set, ResponseSelection::Fastest)
            .await
            .expect("response");
        assert_eq!(selected.response_code, ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn consensus_returns_early_on_two_negative_votes() {
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok(sample_response(ResponseCode::NXDomain, false))
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(sample_response(ResponseCode::NXDomain, false))
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(sample_response(ResponseCode::NoError, true))
        });
        let started = tokio::time::Instant::now();
        let selected = select_concurrent_response(set, ResponseSelection::Consensus)
            .await
            .expect("response");
        assert_eq!(selected.response_code, ResponseCode::NXDomain);
        assert!(started.elapsed() < Duration::from_millis(120));
    }

    #[test]
    fn validates_doh_dot_and_doq_upstream_urls() {
        assert!(validate_upstream_url("https://1.1.1.1/dns-query").is_ok());
        assert!(validate_upstream_url("tls://dns.quad9.net:853").is_ok());
        assert!(validate_upstream_url("quic://dns.adguard-dns.com:853").is_ok());
        assert!(validate_upstream_url("http://1.1.1.1/dns-query").is_err());
        assert!(validate_upstream_url("tls://user:pass@dns.quad9.net:853").is_err());
    }

    #[tokio::test]
    async fn prefer_positive_waits_for_slow_positive() {
        let mut set = tokio::task::JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Ok(sample_response(ResponseCode::NXDomain, false))
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(130)).await;
            Ok(sample_response(ResponseCode::NoError, true))
        });
        let selected = select_concurrent_response(set, ResponseSelection::PreferPositive)
            .await
            .expect("response");
        assert_eq!(selected.response_code, ResponseCode::NoError);
        assert_eq!(selected.answers.len(), 1);
    }
}
