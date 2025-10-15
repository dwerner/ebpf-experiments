# eBPF Bandwidth Exporter

A high-performance network bandwidth monitoring tool that uses eBPF to track per-process network usage and exports metrics in Prometheus format.

## Features

- **Per-process network monitoring**: Track TCP/UDP traffic for every process
- **eBPF-based**: Efficient kernel-level monitoring with minimal overhead
- **Prometheus metrics**: Export metrics for easy integration with Grafana
- **Real-time statistics**: Updates every 5 seconds
- **Thread-level granularity**: See bandwidth usage per thread

## Metrics Exported

- `process_network_receive_bytes_per_sec` - Network receive rate in bytes per second
- `process_network_transmit_bytes_per_sec` - Network transmit rate in bytes per second
- `process_network_receive_bytes_total` - Total bytes received by process
- `process_network_transmit_bytes_total` - Total bytes transmitted by process

Each metric includes labels:
- `pid` - Process/thread ID
- `process` - Process name
- `cmdline` - Command line (truncated to 100 chars)

## Requirements

- Linux kernel with eBPF support
- Rust nightly toolchain (managed via rust-toolchain.toml)
- bpf-linker
- Root privileges (for loading eBPF programs)

## Installation

```bash
# Install bpf-linker if not already installed
cargo install bpf-linker

# Build and install
./install.sh
```

This will:
1. Build the eBPF kernel program
2. Build the userspace Rust program
3. Install and start the systemd service

## Usage

The exporter runs as a systemd service and exposes metrics on port 9102:

```bash
# Check status
sudo systemctl status ebpf-bandwidth-exporter

# View logs
sudo journalctl -u ebpf-bandwidth-exporter -f

# Access metrics
curl http://localhost:9102/metrics
```

## Prometheus Configuration

Add to your `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'ebpf-bandwidth'
    static_configs:
      - targets: ['localhost:9102']
    scrape_interval: 15s
```

## Grafana Queries

Aggregate threads by process:

```promql
# Top 10 processes by download bandwidth
topk(10, sum by (process, cmdline) (process_network_receive_bytes_per_sec))

# Total bandwidth per process
sum by (process) (
  process_network_receive_bytes_per_sec +
  process_network_transmit_bytes_per_sec
)
```

## Architecture

- **eBPF kernel program** (`ebpf-bandwidth-exporter-ebpf/`): Hooks into kernel functions to track network I/O
  - `tcp_sendmsg` / `tcp_cleanup_rbuf` - TCP traffic
  - `udp_sendmsg` / `udp_recvmsg` - UDP traffic

- **Userspace program** (`src/main.rs`): Reads eBPF maps and exposes Prometheus metrics
  - Collects metrics every 5 seconds
  - Calculates rates based on byte deltas
  - HTTP server on port 9102

## Development

```bash
# Rebuild eBPF program only
./build-ebpf.sh

# Rebuild everything
cargo build --release

# Reload service after changes
./install-service.sh
```

## License

MIT
