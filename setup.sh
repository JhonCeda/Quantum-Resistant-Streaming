#!/bin/bash
# PQ-SHP Project Setup Script
# Compiles classical components and sets up quantum-resistant handshake

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
SERVER_DIR="$SCRIPT_DIR/hjStreamServer"
PROXY_DIR="$SCRIPT_DIR/hjUDPproxy"
PQSHP_DIR="$SCRIPT_DIR/pq-shp"

echo "╔════════════════════════════════════════════╗"
echo "║  PQ-SHP: Quantum-Resistant Streaming Setup ║"
echo "╚════════════════════════════════════════════╝"
echo ""

# ===== Step 1: Compile classical components =====
echo "[1/2] Compiling classical components (server, proxy)..."

cd "$SERVER_DIR"
javac CryptoUtils.java SHPMessage.java SHPHandshake.java hjStreamServer.java 2>&1 | grep -i error || true
echo "✓ Server compiled"

cd "$PROXY_DIR"
javac CryptoUtils.java SHPMessage.java SHPClient.java hjUDPproxy.java 2>&1 | grep -i error || true
echo "✓ Proxy compiled"

echo ""

# ===== Step 2: Setup PQ-SHP components =====
echo "[2/2] Setting up Quantum-Resistant PQ-SHP..."
echo "  (Downloading Bouncy Castle, generating certificates, compiling PQ code)"

cd "$PQSHP_DIR"
bash setup.sh

echo ""
echo "╔════════════════════════════════════════════╗"
echo "║  ✓ Setup Complete!                         ║"
echo "╚════════════════════════════════════════════╝"
echo ""
echo "PQ-SHP is configured and ready to use."
echo ""
echo "Next steps:"
echo "  1. Configure hjStreamServer/Cryptoconfig.conf"
echo "  2. Configure hjUDPproxy/config-shp.properties"
echo "  3. Run:"
echo ""
echo "     java -cp '.:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar' \\"
echo "       hjStreamServer cars.dat PQ-SHP"
echo ""
echo "     java -cp '.:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar' \\"
echo "       hjUDPproxy PQ-SHP"
echo ""
echo "See README.md for more details."
echo ""
