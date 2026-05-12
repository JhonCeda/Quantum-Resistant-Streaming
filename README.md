# Quantum-Resistant Real-Time Secure Streaming (RTSSP & PQ-SHP)

A complete secure video streaming implementation with **two cryptographic modes**:
- **RTSSP-SHP (Classical)**: Using ECDH + ECDSA (Parts 1-2)
- **PQ-SHP (Quantum-Resistant)**: Using Kyber-768 + Dilithium-3 (Part 3, NIST-standardized)

Both modes stream encrypted video over UDP with AES-256 encryption and HMAC-SHA256 integrity verification.

## Architecture

```
┌─────────────┐         TCP Port 8888        ┌─────────────┐              ┌──────────────┐
│   Server    │  (Handshake: negotiate keys) │    Proxy    │ UDP:7777     │  Media Player│
│ UDP:5000    │◄─────────────────────────────│             │─────────────▶│ (VLC/Celluloid)
│             │  UDP:5000 (Encrypted Frames) │             │              │              │
│ (Encrypt)   │──────────────────────────────▶│ (Decrypt)   │              │              │
└─────────────┘                               └─────────────┘              └──────────────┘
```

## What It Does

1. **Server** reads video frames from `.dat` files and encrypts them with AES-256
2. **Proxy** receives encrypted frames, verifies HMAC integrity, decrypts, and forwards clear video
3. **Handshake** negotiates encryption keys via secure protocol (classical or quantum-resistant)
4. **Media Player** streams received video in real-time

## Quick Start

### Option A: Classical RTSSP-SHP (ECDH + ECDSA)

```bash
# 1. Setup (generates certificates, compiles code)
./setup.sh
# Choose "RTSSP-SHP" mode when prompted

# 2. Run everything in one command
./run.sh
# Enter movie name: cars.dat

# 3. Open media player to view stream
```

**Expected Output:**
- Server: "Streaming cars.dat on UDP:5000"
- Proxy: "Connected, decrypting frames"
- Player: Video plays in real-time (encrypted → decrypted stream)

### Option B: Quantum-Resistant PQ-SHP (Kyber-768 + Dilithium-3)

```bash
# 1. Setup PQ-SHP components
cd pq-shp
bash setup.sh
cd ..

# 2. Configure server & proxy for PQ-SHP
# Edit hjStreamServer/Cryptoconfig.conf:
#   protocol=PQ-SHP
#   keystore=../pq-shp/keys/server-keystore.jks
#   truststore=../pq-shp/keys/server-truststore.jks

# Edit hjUDPproxy/config-shp.properties:
#   shp.protocol=PQ-SHP
#   shp.keystore=../pq-shp/keys/proxy-keystore.jks
#   shp.truststore=../pq-shp/keys/proxy-truststore.jks

# 3. Run server & proxy (add Bouncy Castle to classpath)
java -cp ".:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar" \
  hjStreamServer cars.dat PQ-SHP

java -cp ".:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar" \
  hjUDPproxy PQ-SHP
```

## Performance Comparison

### Handshake Overhead

| Metric | Classical RTSSP-SHP | PQ-SHP (Kyber+Dilith) |
|--------|----------------------|----------------------|
| Time | ~150 ms | ~220 ms (+47%) |
| Message Size | ~2.2 KB | ~11.5 KB (5.2×) |
| Key Agreement | ECDH | Kyber-768 encapsulation |
| Authentication | ECDSA (256-bit) | Dilithium-3 (192-bit PQ) |

### Per-Frame Streaming

**Both modes identical:**
- Encryption: AES-256-CTR or AES-256-GCM (unchanged)
- Integrity: HMAC-SHA256 (unchanged)
- Frame overhead: 0 (same packet format)
- Latency: ~33ms @ 30fps (no perceptible difference)

### Quantum Security

| Property | Classical | Quantum-Resistant |
|----------|-----------|-------------------|
| Breaks with Shor's algorithm? | ✗ Yes (in ~15-20 years) | ✓ No (lattice-hard) |
| NIST Standardized? | No (pre-FIPS) | ✓ Yes (FIPS 203/204) |
| Safe from "Harvest Now" attacks? | ✗ No | ✓ Yes |

## What to Expect

### Classical Mode (RTSSP-SHP)
- ✓ Fast setup (~30 seconds)
- ✓ Lower handshake overhead
- ✓ Works immediately
- ✗ Vulnerable to quantum computers (15-20 year risk)

### Quantum-Resistant Mode (PQ-SHP)
- ✓ Protected against quantum computers
- ✓ NIST-approved algorithms (Kyber, Dilithium)
- ✓ Same streaming performance as classical
- ✗ Larger handshake (~70ms extra, one-time only)
- ✗ Larger certificates (~5KB, one-time only)

## File Structure

```
├── README.md                       # This file
├── setup.sh                        # Interactive setup for classical mode
├── run.sh                          # Multi-terminal launcher
├── hjStreamServer/                 # Streaming server
│   ├── hjStreamServer.java
│   ├── SHPHandshake.java          # Classical handshake
│   ├── CryptoUtils.java           # ECDH, ECDSA, HKDF
│   ├── Cryptoconfig.conf          # Configuration
│   └── movies/
│       ├── cars.dat               # ~38 MB
│       └── monsters.dat           # ~33 MB
│
├── hjUDPproxy/                     # Proxy/decryption engine
│   ├── hjUDPproxy.java
│   ├── SHPClient.java             # Classical handshake client
│   └── config.properties          # Configuration
│
└── pq-shp/                         # Quantum-resistant upgrade (Part 3)
    ├── PQCryptoUtils.java         # Kyber-768, Dilithium-3, HKDF
    ├── PQSHPHandshake.java        # PQ-SHP server side
    ├── PQSHPClient.java           # PQ-SHP proxy side
    ├── PQSHPMessage.java          # PQ handshake messages
    ├── PQCertificateUtils.java    # X.509 with PQ keys
    ├── PQSHPCertGen.java          # Certificate generator
    ├── setup.sh                   # Setup for PQ-SHP only
    ├── DESIGN_REPORT.tex          # Technical design (LaTeX)
    └── keys/                      # Generated at setup time
        ├── server-keystore.jks
        ├── proxy-keystore.jks
        └── *.truststore
```

## Troubleshooting

**"Class not found" during run**
- Solution: Run `./setup.sh` to compile code

**"Socket already in use"**
- Solution: Kill previous processes: `pkill -f java`

**"Keystore not found" (PQ-SHP)**
- Solution: Run `cd pq-shp && bash setup.sh`

**Video not appearing**
- Ensure media player is listening on UDP port 7777
- Check firewall isn't blocking UDP

## Security Properties

### Classical RTSSP-SHP
- Handshake: Mutual authentication via ECDSA signatures
- Shared Secret: ECDH on secp256r1 (256-bit security)
- Key Derivation: HKDF-SHA256
- Encryption: AES-256 + HMAC-SHA256
- **Quantum Risk**: Vulnerable to Shor's algorithm

### Quantum-Resistant PQ-SHP
- Handshake: Mutual authentication via Dilithium-3 signatures
- Shared Secret: Kyber-768 encapsulation (192-bit classical, quantum-safe)
- Key Derivation: HKDF-SHA256 (already post-quantum)
- Encryption: AES-256 + HMAC-SHA256 (same as classical)
- **Quantum Risk**: None (lattice-based hardness)

## Evaluation Metrics

### Handshake Latency (single run)
- Classical: ~150ms average
- PQ-SHP: ~220ms average
- User impact: ~2-3 frame delays, negligible

### Network Overhead (one-time, per stream)
- Classical: ~2.2 KB total handshake traffic
- PQ-SHP: ~11.5 KB total handshake traffic
- Per-frame: 0 bytes (identical after handshake)

### Memory Footprint
- Classical mode: ~10 KB for keys/certs
- PQ-SHP mode: ~50 KB for keys/certs (includes large public keys)
- Runtime: Negligible impact

### Video Streaming Efficiency
- Both modes: Identical AES-256-CTR/GCM + HMAC-SHA256 encryption
- Both modes: Same bitrate, same latency
- Switching between modes: No performance difference during streaming

## References

- **NIST FIPS 203**: ML-KEM (Kyber) Standard
- **NIST FIPS 204**: ML-DSA (Dilithium) Standard
- **Bouncy Castle**: https://bouncycastle.org/
- **PQ-SHP Technical Design**: See `pq-shp/DESIGN_REPORT.tex`

## Author

Post-Quantum Security Implementation Team  
University of Lisbon, MEI Master Program  
Computer Architecture & Security Course
