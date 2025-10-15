#!/bin/bash
set -e

echo "Building eBPF program..."

cd ebpf-bandwidth-exporter-ebpf

cargo build --release --target=bpfel-unknown-none -Z build-std=core

cd ..

echo "eBPF program built successfully"
echo "Binary location: target/bpfel-unknown-none/release/libebpf_bandwidth_exporter_ebpf.so"
