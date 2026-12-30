//! Closed-loop UDP measurements. Run `cargo bench --locked --bench server_udp`.
//! Set `RADIUS_BENCH_SECONDS` for a timed run across cache expirations.
//! `RADIUS_BENCH_SQLITE=true` enables cached SQL admission and a write per handler.
//! Both the driver and server contribute to CPU time and process RSS.

#![allow(
    missing_docs,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use radius_tokio::server::{
    CacheConfig, CachedStore, Client, ClientStore, Handler, HandlerResult, IpCidr, Request, Server,
    StaticClients,
};
use radius_tokio::{authenticator, message_authenticator, Code};
use rusqlite::{params, Connection, OptionalExtension};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio::time::timeout;

const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(100);
const SECRET: &[u8] = b"benchmark-shared-secret";

fn setting<Value: FromStr>(key: &str, default: Value) -> Value {
    std::env::var(format!("RADIUS_BENCH_{key}")).map_or(default, |value| {
        value
            .parse()
            .unwrap_or_else(|_| panic!("invalid RADIUS_BENCH_{key}"))
    })
}

/// Trivial handler: always reply Access-Accept with no extra
/// attributes. Establishes the absolute lower bound on consumer
/// cost.
struct NoopHandler;

impl Handler for NoopHandler {
    fn handle(
        &self,
        request: Request<'_>,
    ) -> impl std::future::Future<Output = HandlerResult> + Send {
        std::future::ready(HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT)))
    }
}

fn source_ip(index: usize) -> Ipv4Addr {
    if cfg!(target_os = "linux") {
        Ipv4Addr::new(127, 0, 0, (index % 254 + 1) as u8)
    } else {
        Ipv4Addr::LOCALHOST
    }
}

#[derive(Clone)]
struct Database {
    connection: Arc<Mutex<Connection>>,
    lookups: Arc<AtomicU64>,
    delay: Duration,
}

impl Database {
    fn new(clients: usize, delay: Duration) -> Self {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute("CREATE TABLE nas(ip TEXT PRIMARY KEY, secret BLOB NOT NULL, accepted INTEGER DEFAULT 0)", []).unwrap();
        for index in 0..clients.min(254) {
            connection
                .execute(
                    "INSERT OR IGNORE INTO nas(ip, secret) VALUES (?1, ?2)",
                    params![source_ip(index).to_string(), SECRET],
                )
                .unwrap();
        }
        Self {
            connection: Arc::new(Mutex::new(connection)),
            lookups: Arc::default(),
            delay,
        }
    }

    async fn query<Output: Send + 'static>(
        &self,
        operation: impl FnOnce(&Connection) -> rusqlite::Result<Output> + Send + 'static,
    ) -> Output {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let connection = Arc::clone(&self.connection).lock_owned().await;
        tokio::task::spawn_blocking(move || operation(&connection))
            .await
            .unwrap()
            .unwrap()
    }
}

impl ClientStore for Database {
    async fn lookup_udp(&self, src: SocketAddr) -> Option<Arc<Client>> {
        let ip = src.ip().to_string();
        let secret = self
            .query(move |db| {
                db.prepare_cached("SELECT secret FROM nas WHERE ip = ?1")?
                    .query_row([ip], |row| row.get::<_, Vec<u8>>(0))
                    .optional()
            })
            .await;
        self.lookups.fetch_add(1, Ordering::Relaxed);
        secret.map(|value| Arc::new(Client::new(value.as_slice())))
    }
}

impl Handler for Database {
    async fn handle(&self, request: Request<'_>) -> HandlerResult {
        let ip = request.src().ip().to_string();
        let changed = self
            .query(move |db| {
                db.prepare_cached("UPDATE nas SET accepted = accepted + 1 WHERE ip = ?1")?
                    .execute([ip])
            })
            .await;
        assert_eq!(changed, 1);
        HandlerResult::Reply(request.reply(Code::ACCESS_ACCEPT))
    }
}

fn request_template() -> Vec<u8> {
    fn tlv(typ: u8, val: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + val.len());
        v.push(typ);
        v.push(u8::try_from(val.len() + 2).unwrap());
        v.extend_from_slice(val);
        v
    }

    let mut attrs = Vec::new();
    attrs.extend(tlv(1, b"alice@example.com"));
    attrs.extend(tlv(4, &[10, 0, 0, 5]));
    attrs.extend(tlv(5, &0u32.to_be_bytes()));

    let total = 20 + attrs.len() + 2 + message_authenticator::VALUE_LEN;
    let mut pkt = Vec::with_capacity(total);
    pkt.push(Code::ACCESS_REQUEST.0);
    pkt.push(0);
    pkt.extend_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    pkt.extend_from_slice(&[0; 16]);
    pkt.extend_from_slice(&attrs);
    pkt.push(message_authenticator::TYPE);
    pkt.push(message_authenticator::TLV_LEN);
    pkt.extend_from_slice(&[0u8; message_authenticator::VALUE_LEN]);
    pkt
}

struct Results {
    completed: u64,
    retries: u64,
    timeouts: u64,
    latency: Vec<u64>,
}

impl Results {
    fn new() -> Self {
        Self {
            completed: 0,
            retries: 0,
            timeouts: 0,
            latency: vec![0; 11_001],
        }
    }

    fn record(&mut self, elapsed: Duration) {
        let micros = elapsed.as_nanos().div_ceil(1_000);
        let bucket = if micros <= 10_000 {
            micros
        } else {
            10_000 + (micros - 10_000).div_ceil(1_000)
        };
        self.latency[bucket.min(11_000) as usize] += 1;
        self.completed += 1;
    }

    fn merge(&mut self, other: Self) {
        self.completed += other.completed;
        self.retries += other.retries;
        self.timeouts += other.timeouts;
        for (total, count) in self.latency.iter_mut().zip(other.latency) {
            *total += count;
        }
    }

    fn quantile(&self, per_mille: u64) -> Duration {
        let mut target = (self.completed * per_mille).div_ceil(1_000);
        let index = self
            .latency
            .iter()
            .position(|count| {
                target = target.saturating_sub(*count);
                target == 0
            })
            .unwrap() as u64;
        Duration::from_micros(index.min(10_000) + index.saturating_sub(10_000) * 1_000)
    }
}

async fn drive(nas: UdpSocket, index: u64, limit: usize, deadline: Instant) -> Results {
    let mut stats = Results::new();
    let mut reply = vec![0; 4096];
    let mut packet = request_template();
    let mut auth = [0; 16];
    auth[..8].copy_from_slice(&index.to_be_bytes());
    let offset = packet.len() - message_authenticator::VALUE_LEN;
    'requests: for sequence in 0..limit {
        if Instant::now() >= deadline {
            break;
        }
        auth[8..].copy_from_slice(&(sequence as u64).to_be_bytes());
        packet[1] = sequence as u8;
        packet[4..20].copy_from_slice(&auth);
        packet[offset..].fill(0);
        let tag = message_authenticator::compute(&packet, &auth, SECRET);
        packet[offset..].copy_from_slice(&tag);
        let start = Instant::now();
        for attempt in 0..=1 {
            stats.retries += attempt;
            let exchange = async {
                nas.send(&packet).await.unwrap();
                loop {
                    let length = nas.recv(&mut reply).await.unwrap();
                    let elapsed = start.elapsed();
                    if length >= 20
                        && reply[0] == Code::ACCESS_ACCEPT.0
                        && reply[1] == packet[1]
                        && authenticator::verify_response(&reply[..length], &auth, SECRET)
                    {
                        return elapsed;
                    }
                }
            };
            if let Ok(elapsed) = timeout(ATTEMPT_TIMEOUT, exchange).await {
                stats.record(elapsed);
                continue 'requests;
            }
        }
        stats.timeouts += 1;
    }
    stats
}

fn memory(label: &str) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status
            .lines()
            .filter(|line| line.starts_with("VmRSS:") || line.starts_with("VmHWM:"))
        {
            println!("  {label} {line}");
        }
    }
}

async fn phase(addr: SocketAddr, name: &str, clients: usize, limit: usize, window: Duration) {
    let mut sockets = Vec::with_capacity(clients);
    for index in 0..clients {
        let nas = UdpSocket::bind((source_ip(index), 0)).await.unwrap();
        nas.connect(addr).await.unwrap();
        sockets.push(nas);
    }
    let mut tasks = JoinSet::new();
    let mut stats = Results::new();
    let start = Instant::now();
    for (index, nas) in sockets.into_iter().enumerate() {
        let key = (limit as u64).rotate_left(32) ^ index as u64;
        tasks.spawn(drive(nas, key, limit, start + window));
    }
    while let Some(result) = tasks.join_next().await {
        stats.merge(result.unwrap());
    }
    let elapsed = start.elapsed().as_secs_f64();
    let completed = stats.completed;
    println!("{name}: clients={clients} elapsed={elapsed:.3}s completed={completed} retries={} timeouts={} goodput={:.0}/s",
        stats.retries, stats.timeouts, completed as f64 / elapsed);
    if completed > 0 {
        println!(
            "  RTT p50={:?} p99={:?} p99.9={:?}",
            stats.quantile(500),
            stats.quantile(990),
            stats.quantile(999)
        );
    }
    memory(name);
}

async fn measure(store: impl ClientStore, handler: impl Handler, clients: usize, window: Duration) {
    let ttl = Duration::from_millis(setting("TTL_MS", 30_000));
    let bytes = setting("CACHE_BYTES", 64 * 1024 * 1024);
    let lookups = setting("LOOKUPS", 32);
    let handlers = setting("IN_FLIGHT", 1024);
    println!("TTL={ttl:?} cache_bytes={bytes} pending_lookups={lookups} admitted={handlers}");
    let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let bind_addr = probe.local_addr().unwrap();
    drop(probe);

    let server = Server::builder()
        .clients(store)
        .handler(handler)
        .listen_udp(bind_addr)
        .dedup_cache_bytes(bytes)
        .dedup_ttl(ttl)
        .max_pending_udp_lookups(lookups)
        .max_in_flight_udp(handlers)
        .build()
        .expect("server builds");
    let shutdown = server.shutdown_handle();
    let task = tokio::spawn(server.run());
    tokio::time::sleep(Duration::from_millis(50)).await;
    memory("start");
    if window.is_zero() {
        let cutoff = Duration::from_secs(15);
        phase(bind_addr, "warmup", 1, 256, cutoff).await;
        phase(bind_addr, "sequential", 1, 10_000, cutoff).await;
        phase(bind_addr, "concurrent", clients, 5_000, cutoff).await;
    } else {
        phase(bind_addr, "timed", clients, usize::MAX, window).await;
    }
    shutdown.shutdown();
    task.await.unwrap().unwrap();
}

fn main() {
    let worker_threads = setting(
        "WORKERS",
        std::thread::available_parallelism().map_or(2, |count| count.get().min(4)),
    );
    println!(
        "server_udp: {}/{} workers={worker_threads}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let clients = setting("CLIENTS", 16usize);
        assert!(clients > 0);
        let sqlite = setting("SQLITE", false);
        let window = Duration::from_secs(setting("SECONDS", if sqlite { 5 } else { 0 }));
        if sqlite {
            let delay = Duration::from_millis(setting("DB_MS", 2));
            let positive_ttl = Duration::from_millis(setting("CLIENT_TTL_MS", 250));
            println!(
                "SQLite: one connection, simulated_delay={delay:?} client_ttl={positive_ttl:?}"
            );
            let database = Database::new(clients, delay);
            let store = CachedStore::new(
                database.clone(),
                CacheConfig {
                    positive_ttl,
                    ..CacheConfig::default()
                },
            );
            measure(store, database.clone(), clients, window).await;
            let writes: i64 = database
                .connection
                .lock()
                .await
                .query_row("SELECT SUM(accepted) FROM nas", [], |row| row.get(0))
                .unwrap();
            println!(
                "  SQL lookups={} handler_updates={writes}",
                database.lookups.load(Ordering::Relaxed)
            );
        } else {
            let store = StaticClients::builder()
                .add(
                    IpCidr::new(Ipv4Addr::LOCALHOST.into(), 8).unwrap(),
                    Arc::new(Client::new(SECRET)),
                )
                .build();
            measure(store, NoopHandler, clients, window).await;
        }
    });
}
