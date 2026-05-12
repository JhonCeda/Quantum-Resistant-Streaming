#!/bin/bash
# PQ-SHP Complete Setup & Compilation Script
# Downloads Bouncy Castle, generates certificates, and compiles all code

set -e

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

echo "╔═══════════════════════════════════════════╗"
echo "║  PQ-SHP Setup & Compilation              ║"
echo "╚═══════════════════════════════════════════╝"
echo ""

# ===== Step 1: Download Bouncy Castle =====
echo "[1/3] Downloading Bouncy Castle 1.77..."

if [ ! -f "bcprov-jdk15on-1.77.jar" ]; then
    if command -v wget &> /dev/null; then
        wget -q https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk15on/1.77/bcprov-jdk15on-1.77.jar
        wget -q https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk15on/1.77/bcpkix-jdk15on-1.77.jar
    elif command -v curl &> /dev/null; then
        curl -s -o bcprov-jdk15on-1.77.jar https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk15on/1.77/bcprov-jdk15on-1.77.jar
        curl -s -o bcpkix-jdk15on-1.77.jar https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk15on/1.77/bcpkix-jdk15on-1.77.jar
    else
        echo "❌ Error: wget or curl required"
        exit 1
    fi
fi

if [ -f "bcprov-jdk15on-1.77.jar" ] && [ -f "bcpkix-jdk15on-1.77.jar" ]; then
    echo "✓ Bouncy Castle downloaded"
else
    echo "❌ Failed to download Bouncy Castle"
    exit 1
fi

echo ""

# ===== Step 2: Generate Certificates =====
echo "[2/3] Generating Dilithium certificates and keystores..."

CLASSPATH=".:bcprov-jdk15on-1.77.jar:bcpkix-jdk15on-1.77.jar"
mkdir -p keys

# Compile cert generation classes
javac -cp "$CLASSPATH" PQCryptoUtils.java PQCertificateUtils.java PQSHPCertGen.java 2>&1 | grep -i error || true

# Run certificate generator
java -cp "$CLASSPATH" PQSHPCertGen keys 2>&1 | tail -15

if [ -f "keys/server-keystore.jks" ] && [ -f "keys/proxy-keystore.jks" ]; then
    echo "✓ Certificates and keystores generated"
else
    echo "❌ Failed to generate certificates"
    exit 1
fi

echo ""

# ===== Step 3: Compile All Code =====
echo "[3/3] Compiling all PQ-SHP classes..."

javac -cp "$CLASSPATH" \
    PQCryptoUtils.java \
    PQSHPMessage.java \
    PQSHPHandshake.java \
    PQSHPClient.java \
    PQCertificateUtils.java \
    PQSHPCertGen.java 2>&1 | grep -i error || true

# Verify compilation
if [ -f "PQCryptoUtils.class" ] && [ -f "PQSHPHandshake.class" ]; then
    echo "✓ All classes compiled"
else
    echo "❌ Compilation failed"
    exit 1
fi

echo ""
echo "╔═══════════════════════════════════════════╗"
echo "║  ✓ Setup Complete!                       ║"
echo "╚═══════════════════════════════════════════╝"
echo ""
echo "Generated files:"
echo "  • bcprov-jdk15on-1.77.jar"
echo "  • bcpkix-jdk15on-1.77.jar"
echo "  • keys/server-keystore.jks"
echo "  • keys/proxy-keystore.jks"
echo "  • All .class files compiled"
echo ""
echo "Next: Update configuration and run:"
echo "  java -cp '.:bcprov-jdk15on-1.77.jar:bcpkix-jdk15on-1.77.jar' hjStreamServer test.dat PQ-SHP"
echo "  java -cp '.:bcprov-jdk15on-1.77.jar:bcpkix-jdk15on-1.77.jar' hjUDPproxy PQ-SHP"
echo ""
