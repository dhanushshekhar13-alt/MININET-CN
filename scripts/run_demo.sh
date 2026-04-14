#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "Start the controller in another terminal with:"
echo "  cd ${ROOT_DIR}"
echo "  source .venv/bin/activate"
echo "  osken-manager sdn_mininet/controller.py"
echo
echo "Launching Mininet topology..."
cd "${ROOT_DIR}"
sudo python3 sdn_mininet/topology.py
