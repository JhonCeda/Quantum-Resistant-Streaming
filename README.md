# PQ-SHP: Quantum-Resistant Secure Video Streaming

This project extends the RTSSP/SHP video streaming system with a post-quantum
handshake prototype.

It uses:

- **ML-KEM / Kyber-768** for post-quantum key establishment
- **ML-DSA / Dilithium-3** for post-quantum authentication
- **AES + HMAC-SHA256** for encrypted video streaming after the handshake

Bouncy Castle is used as the Java PQC provider for the CRYSTALS/NIST algorithms.

## Architecture

```text
Server                         Proxy                         Media Player
  |                              |                                |
  |==== TCP 8888 PQ-SHP ========>|                                |
  |  ML-KEM + ML-DSA handshake   |                                |
  |                              |                                |
  |---- UDP 5000 encrypted ----->|---- UDP 7777 clear video ----->|
```

## Quick Start

From the repository root:

```bash
./setup.sh
./run.sh
```

`setup.sh` cleans old class files, asks for protocol/cipher choices, generates
post-quantum certificates and keystores, and compiles the server, proxy, and
PQ-SHP code.

`run.sh` launches the server, proxy, and media player flow. Available movies are
read from:

```text
hjStreamServer/movies/
```

Currently available:

- `cars.dat`
- `monsters.dat`

## Expected Behavior

During startup, the server and proxy should complete a PQ-SHP handshake:

```text
CLIENT_HELLO
SERVER_HELLO
CLIENT_CONFIRM
```

Both sides should print matching derived AES and HMAC keys. After that:

- the server sends encrypted UDP frames to port `5000`;
- the proxy verifies/decrypts the frames;
- the proxy forwards clear video frames to port `7777`;
- the media player receives the stream.

## Main Files

```text
setup.sh                         One-step setup and compilation
run.sh                           Launcher for server/proxy/player
DESIGN_REPORT.tex                Short OA2 design report

hjStreamServer/                  Video streaming server
hjUDPproxy/                      Proxy, decryption, forwarding

pq-shp/PQCryptoUtils.java        ML-KEM, ML-DSA, HKDF helpers
pq-shp/PQSHPMessage.java         PQ-SHP message formats
pq-shp/PQSHPHandshake.java       Server-side PQ-SHP handshake
pq-shp/PQSHPClient.java          Proxy-side PQ-SHP handshake
pq-shp/PQCertificateUtils.java   PQ certificate/keystore support
pq-shp/PQSHPCertGen.java         Certificate generator
```

## Notes

The implemented prototype replaces both classical key establishment and
classical authentication:

- ECDH is replaced by ML-KEM / Kyber.
- Classical signatures are replaced by ML-DSA / Dilithium.

An alternative design, keeping ECDH and replacing only signatures with
Dilithium, was considered but not selected because ECDH remains vulnerable to
future quantum computers.

## Troubleshooting

If compilation or classes fail:

```bash
./setup.sh
```

If a port is already in use:

```bash
pkill -f java
```

If video does not appear, check that the proxy prints forwarding dots and that
the media player is listening on UDP port `7777`.
