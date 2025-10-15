#!/bin/bash
# Install and reload eBPF Bandwidth Exporter service

set -e

echo "Installing eBPF Bandwidth Exporter service..."

# Copy service file to systemd
sudo cp ebpf-bandwidth-exporter.service /etc/systemd/system/

# Reload systemd
sudo systemctl daemon-reload

# Enable and restart the service
sudo systemctl enable ebpf-bandwidth-exporter
sudo systemctl restart ebpf-bandwidth-exporter

echo ""
echo "eBPF Bandwidth Exporter service installed and restarted."
echo ""
echo "Metrics available at http://localhost:9102/metrics"
echo "To check status, run: sudo systemctl status ebpf-bandwidth-exporter"
echo "To view logs, run: sudo journalctl -u ebpf-bandwidth-exporter -f"
