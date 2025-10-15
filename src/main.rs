use anyhow::{Context, Result};
use aya::{
    include_bytes_aligned,
    maps::HashMap,
    programs::KProbe,
    Ebpf,
};
use aya_log::EbpfLogger;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{server::conn::http1, service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use log::{info, warn};
use prometheus::{Encoder, GaugeVec, Opts, Registry, TextEncoder};
use std::collections::HashMap as StdHashMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::time;

#[repr(C)]
#[derive(Copy, Clone)]
struct TrafficStats {
    tx_bytes: u64,
    rx_bytes: u64,
}

unsafe impl aya::Pod for TrafficStats {}

struct ProcessInfo {
    name: String,
    cmdline: String,
}

struct TrafficData {
    tx_bytes: u64,
    rx_bytes: u64,
    tx_rate: f64,
    rx_rate: f64,
    process_info: ProcessInfo,
}

type SharedMetrics = Arc<Mutex<StdHashMap<u32, TrafficData>>>;

fn get_process_info(pid: u32) -> ProcessInfo {
    let name = fs::read_to_string(format!("/proc/{}/comm", pid))
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string();

    let cmdline = fs::read_to_string(format!("/proc/{}/cmdline", pid))
        .unwrap_or_else(|_| String::new())
        .replace('\0', " ")
        .trim()
        .chars()
        .take(100)
        .collect();

    ProcessInfo { name, cmdline }
}

async fn metrics_handler(
    _req: Request<hyper::body::Incoming>,
    metrics: SharedMetrics,
) -> Result<Response<Full<Bytes>>> {
    let registry = Registry::new();

    let tx_rate = GaugeVec::new(
        Opts::new(
            "process_network_transmit_bytes_per_sec",
            "Network transmit rate in bytes per second",
        ),
        &["pid", "process", "cmdline"],
    )
    .unwrap();

    let rx_rate = GaugeVec::new(
        Opts::new(
            "process_network_receive_bytes_per_sec",
            "Network receive rate in bytes per second",
        ),
        &["pid", "process", "cmdline"],
    )
    .unwrap();

    let tx_total = GaugeVec::new(
        Opts::new(
            "process_network_transmit_bytes_total",
            "Total bytes transmitted by process",
        ),
        &["pid", "process", "cmdline"],
    )
    .unwrap();

    let rx_total = GaugeVec::new(
        Opts::new(
            "process_network_receive_bytes_total",
            "Total bytes received by process",
        ),
        &["pid", "process", "cmdline"],
    )
    .unwrap();

    registry.register(Box::new(tx_rate.clone())).unwrap();
    registry.register(Box::new(rx_rate.clone())).unwrap();
    registry.register(Box::new(tx_total.clone())).unwrap();
    registry.register(Box::new(rx_total.clone())).unwrap();

    let data = metrics.lock().unwrap();
    for (pid, traffic) in data.iter() {
        let pid_str = pid.to_string();
        let labels = &[
            pid_str.as_str(),
            &traffic.process_info.name,
            &traffic.process_info.cmdline,
        ];

        tx_rate.with_label_values(labels).set(traffic.tx_rate);
        rx_rate.with_label_values(labels).set(traffic.rx_rate);
        tx_total.with_label_values(labels).set(traffic.tx_bytes as f64);
        rx_total.with_label_values(labels).set(traffic.rx_bytes as f64);
    }

    let mut buffer = Vec::new();
    let encoder = TextEncoder::new();
    let metric_families = registry.gather();
    encoder.encode(&metric_families, &mut buffer).unwrap();

    Ok(Response::builder()
        .header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        .body(Full::new(Bytes::from(buffer)))
        .unwrap())
}

async fn collect_metrics(ebpf: Arc<Mutex<Ebpf>>, shared_metrics: SharedMetrics) {
    let mut prev_stats: StdHashMap<u32, TrafficStats> = StdHashMap::new();
    let mut prev_time = SystemTime::now();

    loop {
        time::sleep(Duration::from_secs(5)).await;

        let current_time = SystemTime::now();
        let time_delta = current_time
            .duration_since(prev_time)
            .unwrap_or(Duration::from_secs(5))
            .as_secs_f64();

        let mut bpf = ebpf.lock().unwrap();
        let traffic_map: HashMap<_, u32, TrafficStats> =
            HashMap::try_from(bpf.map_mut("TRAFFIC_MAP").unwrap()).unwrap();

        let mut current_stats: StdHashMap<u32, TrafficStats> = StdHashMap::new();
        let mut new_metrics: StdHashMap<u32, TrafficData> = StdHashMap::new();

        for item in traffic_map.iter() {
            if let Ok((pid, stats)) = item {
                current_stats.insert(pid, stats);

                // Calculate rates
                let (tx_rate, rx_rate) = if let Some(prev) = prev_stats.get(&pid) {
                    let tx_diff = stats.tx_bytes.saturating_sub(prev.tx_bytes);
                    let rx_diff = stats.rx_bytes.saturating_sub(prev.rx_bytes);

                    (tx_diff as f64 / time_delta, rx_diff as f64 / time_delta)
                } else {
                    (0.0, 0.0)
                };

                // Only track processes with recent activity
                if tx_rate > 0.0 || rx_rate > 0.0 {
                    let process_info = get_process_info(pid);

                    new_metrics.insert(
                        pid,
                        TrafficData {
                            tx_bytes: stats.tx_bytes,
                            rx_bytes: stats.rx_bytes,
                            tx_rate,
                            rx_rate,
                            process_info,
                        },
                    );
                }
            }
        }

        // Update shared metrics
        {
            let mut metrics = shared_metrics.lock().unwrap();
            *metrics = new_metrics;
        }

        prev_stats = current_stats;
        prev_time = current_time;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    // Bump the memlock rlimit
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        warn!("Failed to increase rlimit");
    }

    // Load eBPF program
    let mut ebpf = Ebpf::load(include_bytes_aligned!(
        "../target/bpfel-unknown-none/release/libebpf_bandwidth_exporter_ebpf.so"
    ))
    .context("Failed to load eBPF program")?;

    if let Err(e) = EbpfLogger::init(&mut ebpf) {
        warn!("Failed to initialize eBPF logger: {}", e);
    }

    // Attach kprobes
    let program: &mut KProbe = ebpf.program_mut("tcp_sendmsg").unwrap().try_into()?;
    program.load()?;
    program.attach("tcp_sendmsg", 0)?;

    let program: &mut KProbe = ebpf.program_mut("tcp_cleanup_rbuf").unwrap().try_into()?;
    program.load()?;
    program.attach("tcp_cleanup_rbuf", 0)?;

    let program: &mut KProbe = ebpf.program_mut("udp_sendmsg").unwrap().try_into()?;
    program.load()?;
    program.attach("udp_sendmsg", 0)?;

    let program: &mut KProbe = ebpf.program_mut("udp_recvmsg").unwrap().try_into()?;
    program.load()?;
    program.attach("udp_recvmsg", 0)?;

    info!("eBPF programs attached successfully");

    let shared_metrics: SharedMetrics = Arc::new(Mutex::new(StdHashMap::new()));
    let ebpf = Arc::new(Mutex::new(ebpf));

    // Start metrics collection task
    let metrics_clone = shared_metrics.clone();
    let ebpf_clone = ebpf.clone();
    tokio::spawn(async move {
        collect_metrics(ebpf_clone, metrics_clone).await;
    });

    // Start HTTP server for Prometheus metrics
    let addr: SocketAddr = "0.0.0.0:9102".parse()?;
    let listener = TcpListener::bind(addr).await?;

    info!("Prometheus exporter listening on http://{}", addr);
    info!("Metrics available at http://{}/metrics", addr);

    loop {
        let (stream, _) = listener.accept().await?;
        let io = TokioIo::new(stream);
        let metrics = shared_metrics.clone();

        tokio::task::spawn(async move {
            if let Err(err) = http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req| {
                        let metrics = metrics.clone();
                        async move { metrics_handler(req, metrics).await }
                    }),
                )
                .await
            {
                eprintln!("Error serving connection: {:?}", err);
            }
        });
    }
}
