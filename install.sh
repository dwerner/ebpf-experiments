#!/bin/bash
# Install script for eBPF Bandwidth Exporter

set -e

echo "Building eBPF Bandwidth Exporter..."

# Build eBPF program
./build-ebpf.sh

# Build userspace program
cargo build --release

echo ""
echo "Build complete. Now installing service..."
echo ""

# Install the service
./install-service.sh
