# PQ-SHP: Quantum-Resistant Secure Video Streaming

A complete secure video streaming implementation using **post-quantum cryptography**:
- **Kyber-768** (ML-KEM, NIST FIPS 203): Key encapsulation
- **Dilithium-3** (ML-DSA, NIST FIPS 204): Digital signatures
- **AES-256 + HMAC-SHA256**: Video encryption and integrity

Resistant to quantum computers. Streams encrypted video over UDP.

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

```bash
# 1. Setup (downloads Bouncy Castle, generates certificates, compiles)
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

# 3. Run server & proxy (Bouncy Castle PQ provider in classpath)
java -cp ".:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar" \
  hjStreamServer cars.dat PQ-SHP

java -cp ".:pq-shp/bcprov-jdk15on-1.77.jar:pq-shp/bcpkix-jdk15on-1.77.jar" \
  hjUDPproxy PQ-SHP

# 4. Open media player
vlc 'udp://@:7777'  # or celluloid or mpv
```

**Expected Output:**
- Server: "Streaming cars.dat on UDP:5000"
- Proxy: "Connected, decrypting frames with Kyber+Dilithium keys"
- Player: Video plays in real-time (encrypted → decrypted stream)

## Performance & Security

### Handshake (One-Time, Per Stream)

- **Time**: ~220ms (2-3 frame delays @ 30fps, negligible)
- **Traffic**: ~11.5 KB (one-time only)
- **Key Agreement**: Kyber-768 CCA2-secure encapsulation
- **Authentication**: Dilithium-3 digital signatures (both directions)

### Per-Frame Streaming

- **Encryption**: AES-256-CTR or AES-256-GCM (same as classical)
- **Integrity**: HMAC-SHA256 (same as classical)
- **Overhead**: 0 bytes per frame
- **Latency**: Identical to classical implementation

### Quantum Security ✓

| Property | Status |
|----------|--------|
| Shor's algorithm threat? | **No** (lattice-hard) |
| NIST standardized? | **Yes** (FIPS 203/204) |
| "Harvest now, decrypt later" safe? | **Yes** |
| Classical security level? | 192-bit |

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

## Security Architecture

**Handshake** (TCP port 8888, three messages):
1. **CLIENT_HELLO**: Proxy sends Kyber public key + Dilithium signature
2. **SERVER_HELLO**: Server responds with Kyber-encapsulated shared secret + Dilithium signature
3. **CLIENT_CONFIRM**: Proxy confirms with nonce echo + Dilithium signature

**Key Derivation**:
- Kyber decapsulation: Proxy recovers 32-byte shared secret
- HKDF-SHA256: Expands to 64 bytes (32 for AES key, 32 for HMAC key)
- Both sides independently derive identical keys

**Encryption** (UDP port 5000):
- AES-256-CTR/GCM mode for video frames
- Unique IV per frame (prevents GCM reuse attacks)
- HMAC-SHA256 for integrity verification

**Mutual Authentication**:
- Both server and proxy use Dilithium signatures
- X.509 certificates embedded with PQ public keys
- Self-signed, stored in JKS keystores

## Evaluation Metrics

**Handshake Latency** (one-time, per stream):
- Average: ~220ms
- Impact: ~2-3 video frames @ 30fps = negligible user-visible delay

**Network Overhead** (one-time handshake):
- Total: ~11.5 KB (CLIENT_HELLO + SERVER_HELLO + CLIENT_CONFIRM)
- Per-frame: 0 bytes (identical packet format after handshake)

**Memory Footprint**:
- Runtime key material: ~50 KB (includes Kyber/Dilithium public keys)
- Keystore files: ~8-10 KB per (server + proxy)
- Impact: Negligible on modern systems

**Video Streaming Efficiency**:
- Encryption: AES-256-CTR/GCM (no difference from classical)
- Bitrate: Unchanged
- Frame latency: Unchanged
- CPU usage: Slightly higher during handshake only

## References

- **NIST FIPS 203**: ML-KEM (Kyber) Standard
- **NIST FIPS 204**: ML-DSA (Dilithium) Standard
- **Bouncy Castle**: https://bouncycastle.org/
- **PQ-SHP Technical Design**: See `pq-shp/DESIGN_REPORT.tex`

## Author

Post-Quantum Security Implementation Team  
University of Lisbon, MEI Master Program  
Computer Architecture & Security Course
