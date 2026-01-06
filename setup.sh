#!/bin/bash
# Network Audit Tools - Setup Script
# Creates virtual environment and installs dependencies

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "==================================="
echo "  Network Audit Tools Setup"
echo "==================================="

# Check for python3
if ! command -v python3 &> /dev/null; then
    echo "Error: python3 not found. Please install Python 3.8+"
    exit 1
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo "[*] Found Python $PYTHON_VERSION"

# Create virtual environment if it doesn't exist
if [ ! -d "venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv venv
else
    echo "[*] Virtual environment already exists"
fi

# Activate virtual environment
echo "[*] Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
echo "[*] Upgrading pip..."
pip install --upgrade pip -q

# Install dependencies
echo "[*] Installing dependencies..."
pip install -r requirements.txt -q

echo ""
echo "==================================="
echo "  Setup Complete!"
echo "==================================="
echo ""
echo "To activate the environment:"
echo "  source venv/bin/activate"
echo ""
echo "To scan your network:"
echo "  python3 recon_advanced_v2.py --banner"
echo ""
echo "To run credential audit:"
echo "  python3 credential_audit.py -i output/scan_*.json"
echo ""
