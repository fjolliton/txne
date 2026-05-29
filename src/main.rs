use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{Arc, RwLock},
    thread,
};

use axum::{extract::State, routing::get, Router};
use clap::Parser;
use pcap::{Active, Capture, Linktype};

#[derive(Clone, Copy, Debug)]
struct Subnet {
    addr: u32,
    mask: u32,
}

impl Subnet {
    fn contains(&self, ip: u32) -> bool {
        ip & self.mask == self.addr
    }
}

impl FromStr for Subnet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (addr_str, size_str) = s.split_once('/').unwrap_or((s, "32"));
        let addr: Ipv4Addr = addr_str
            .parse()
            .map_err(|e| format!("invalid IPv4 address {addr_str:?}: {e}"))?;
        let size: u8 = size_str
            .parse()
            .map_err(|e| format!("invalid prefix length {size_str:?}: {e}"))?;
        if size > 32 {
            return Err(format!("prefix length {size} > 32"));
        }
        let mask = if size == 32 { !0 } else { !(!0u32 >> size) };
        let addr = u32::from_be_bytes(addr.octets()) & mask;
        Ok(Subnet { addr, mask })
    }
}

/// Prometheus node exporter with per IP traffic statistics
#[derive(Parser, Debug)]
struct Args {
    /// Interface to listen
    #[arg(short, long)]
    interface: String,

    /// Exporter listen address (use "0.0.0.0" or "::" to bind on
    /// every interfaces, but this is not recommended)
    #[arg(short, long)]
    bind: String,

    /// Exporter port
    #[arg(short, long)]
    port: u16,

    /// Subnet(s) to consider as local
    #[arg(short, long, required = true, value_delimiter = ',')]
    subnets: Vec<Subnet>,

    /// Subnet(s) to ignore
    #[arg(short, long, value_delimiter = ',')]
    exclude: Vec<Subnet>,

    /// Maximum number of IP to track
    #[arg(short, long, default_value_t = 1024)]
    max: usize,
}

const ETHER_IPV4: u16 = 0x0800;

#[derive(Clone, Copy)]
enum Protocol {
    Icmp,
    Tcp,
    Udp,
    Other,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Protocol::Icmp => write!(f, "icmp"),
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Udp => write!(f, "udp"),
            Protocol::Other => write!(f, "other"),
        }
    }
}

#[derive(Clone, Copy)]
enum Direction {
    Inbound,
    Outbound,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Direction::Inbound => write!(f, "inbound"),
            Direction::Outbound => write!(f, "outbound"),
        }
    }
}

#[derive(Clone, Copy)]
enum ValueType {
    Packets,
    Bytes,
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ValueType::Packets => write!(f, "packets"),
            ValueType::Bytes => write!(f, "bytes"),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct BaseCounters {
    pkts: u64,
    bytes: u64,
}

#[derive(Debug, Clone, Default)]
struct DirectionCounters {
    inbound: BaseCounters,
    outbound: BaseCounters,
}

#[derive(Debug, Clone, Default)]
struct ProtocolCounters {
    icmp: DirectionCounters,
    tcp: DirectionCounters,
    udp: DirectionCounters,
    other: DirectionCounters,
}

type Stats = HashMap<Option<u32>, ProtocolCounters>;

#[derive(Clone)]
struct ServerState {
    stats: Arc<RwLock<Stats>>,
}

fn run(
    mut cap: Capture<Active>,
    is_local: impl Fn(u32) -> bool,
    is_excluded: Option<impl Fn(u32) -> bool>,
    max_tracking: usize,
    out_stats: Arc<RwLock<Stats>>,
) {
    let mut stats = Stats::default();
    let mut last_sync = std::time::Instant::now();

    loop {
        if last_sync.elapsed() >= std::time::Duration::from_secs(1) {
            *out_stats.write().unwrap() = stats.clone();
            last_sync = std::time::Instant::now();
        }

        match cap.next_packet() {
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => {
                eprintln!("pcap error: {e}");
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(pkt) => {
                if pkt.header.caplen >= 14 + 20 {
                    let data = pkt.data;
                    let eth_proto = u16::from_be_bytes(data[12..14].try_into().unwrap());
                    if eth_proto == ETHER_IPV4 {
                        let ip = &data[14..];
                        let ip_proto = ip[9];
                        let ip_source = u32::from_be_bytes(ip[12..16].try_into().unwrap());
                        let ip_dest = u32::from_be_bytes(ip[16..20].try_into().unwrap());
                        if let Some(is_excluded) = &is_excluded {
                            if is_excluded(ip_source) || is_excluded(ip_dest) {
                                continue;
                            }
                        }
                        let from_local = is_local(ip_source);
                        let to_local = is_local(ip_dest);
                        if from_local != to_local {
                            let ip_entry = if from_local { ip_source } else { ip_dest };
                            let ip_entry = if !stats.contains_key(&Some(ip_entry))
                                && stats.len() >= max_tracking
                            {
                                None
                            } else {
                                Some(ip_entry)
                            };
                            let entry = stats.entry(ip_entry).or_default();
                            let item = match ip_proto {
                                1 => &mut entry.icmp,
                                6 => &mut entry.tcp,
                                17 => &mut entry.udp,
                                _ => &mut entry.other,
                            };
                            let item = if from_local {
                                &mut item.outbound
                            } else {
                                &mut item.inbound
                            };
                            item.pkts += 1;
                            item.bytes += pkt.header.len as u64;
                        }
                    }
                }
            }
        }
    }
}

async fn metrics(State(state): State<ServerState>) -> String {
    let mut result = String::new();

    let stats = state.stats.read().unwrap().clone();

    let mut ips = stats.keys().collect::<Vec<_>>();
    ips.sort();

    let add_desc = |result: &mut String, direction: Direction, value_type: ValueType| {
        let dir_name = match direction {
            Direction::Inbound => "entering",
            Direction::Outbound => "leaving",
        };
        let type_name = match value_type {
            ValueType::Packets => "Packets",
            ValueType::Bytes => "Bytes",
        };
        let series_name = format!("txne_{direction}_{value_type}_total");
        result.push_str(&format!(
            "# HELP {series_name} {type_name} {dir_name} the network\n",
        ));
        result.push_str(&format!("# TYPE {series_name} counter\n",));
    };

    let add_metric = |result: &mut String,
                      stats: &Stats,
                      direction: Direction,
                      value_type: ValueType,
                      ip: Option<u32>,
                      protocol: Protocol| {
        let proto_counters = stats.get(&ip).unwrap();
        let dir_counters = match protocol {
            Protocol::Icmp  => &proto_counters.icmp,
            Protocol::Tcp   => &proto_counters.tcp,
            Protocol::Udp   => &proto_counters.udp,
            Protocol::Other => &proto_counters.other,
        };
        let base = match direction {
            Direction::Inbound  => &dir_counters.inbound,
            Direction::Outbound => &dir_counters.outbound,
        };
        let counter = match value_type {
            ValueType::Packets => base.pkts,
            ValueType::Bytes   => base.bytes,
        };
        let field = match direction {
            Direction::Inbound => "ip_dest",
            Direction::Outbound => "ip_source",
        };
        let ip = ip.map(|ip| Ipv4Addr::from(ip).to_string());
        let ip = ip.as_deref().unwrap_or("other");
        let series_name = format!("txne_{direction}_{value_type}_total");
        result.push_str(&format!(
            "{series_name}{{ip_version=\"4\",{field}=\"{ip}\",protocol=\"{protocol}\"}} {counter}\n",
        ));
    };

    for direction in [Direction::Inbound, Direction::Outbound] {
        for value_type in [ValueType::Packets, ValueType::Bytes] {
            add_desc(&mut result, direction, value_type);

            for ip in ips.iter() {
                for protocol in [
                    Protocol::Icmp,
                    Protocol::Tcp,
                    Protocol::Udp,
                    Protocol::Other,
                ] {
                    add_metric(&mut result, &stats, direction, value_type, **ip, protocol);
                }
            }
            result.push('\n');
        }
    }
    result
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let subnets = args.subnets;
    let is_local = move |ip: u32| subnets.iter().any(|s| s.contains(ip));

    let is_excluded = if args.exclude.is_empty() {
        None
    } else {
        let excluded_subnets = args.exclude;
        Some(move |ip: u32| excluded_subnets.iter().any(|s| s.contains(ip)))
    };

    let device = pcap::Device::list()
        .expect("device lookup failed")
        .into_iter()
        .find(|dev| dev.name == args.interface)
        .expect("device not found");
    println!("Using device {}", device.name);

    let cap = pcap::Capture::from_device(device)
        .unwrap()
        .immediate_mode(true)
        .snaplen(64)
        .timeout(1000)
        .open()
        .unwrap();

    let link = cap.get_datalink();
    if link != Linktype::ETHERNET {
        eprintln!(
            "Interface not supported. {:?} is not an Ethernet interface.",
            args.interface
        );
        std::process::exit(1);
    }

    let stats = Arc::new(RwLock::new(Stats::default()));
    let state = ServerState {
        stats: stats.clone(),
    };

    let thread_stats = stats.clone();
    thread::spawn(move || {
        run(cap, is_local, is_excluded, args.max, thread_stats);
    });

    let app = Router::new()
        .route("/metrics", get(metrics))
        .with_state(state);

    let bind_ip: IpAddr = args.bind.parse().unwrap();

    let listener = tokio::net::TcpListener::bind(SocketAddr::new(bind_ip, args.port))
        .await
        .unwrap();
    axum::serve(listener, app).await.unwrap();
}
