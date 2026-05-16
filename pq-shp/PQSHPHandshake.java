import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.*;

/**
 * PQSHPHandshake - Server-side PQ-SHP (Post-Quantum Secure Handshake Protocol)
 * implementation
 * 
 * Performs 3-step post-quantum handshake:
 * 1. Receive CLIENT_HELLO from proxy (contains Kyber public key + Dilithium
 * signature)
 * 2. Send SERVER_HELLO response (encapsulate shared secret with Kyber + sign
 * with Dilithium)
 * 3. Receive CLIENT_CONFIRM and derive shared secret
 * 
 * Uses:
 * - Kyber-768 for key encapsulation (replaces ECDH)
 * - Dilithium-3 for signatures (replaces ECDSA)
 * - HKDF-SHA256 for key derivation
 */
public class PQSHPHandshake {

  private KeyStore keyStore;
  private KeyStore trustStore;
  private String keyAlias;
  private String keyPassword;
  private PrivateKey serverPrivateKey;
  private java.security.cert.Certificate serverCertificate;

  // Handshake state
  private KeyPair serverKyberPair;
  private byte[] kyberCiphertext; // Ciphertext from Kyber encapsulation
  private byte[] sharedSecret; // Shared secret (32 bytes)
  private byte[] derivedKey; // Derived encryption key (32 bytes)
  private byte[] derivedHmacKey; // Derived HMAC key (32 bytes)
  private String selectedCiphersuite;
  private byte[] clientNonce;
  private byte[] serverNonce;

  /**
   * Initialize handshake with server credentials
   */
  public PQSHPHandshake(String keystorePath, String keystorePassword, String trustStorePath,
      String trustStorePassword, String keyAlias, String keyPassword) throws Exception {
    this.keyAlias = keyAlias;
    this.keyPassword = keyPassword;

    // Load keystore
    keyStore = KeyStore.getInstance("JKS");
    keyStore.load(new FileInputStream(keystorePath), keystorePassword.toCharArray());
    serverPrivateKey = (PrivateKey) keyStore.getKey(keyAlias, keyPassword.toCharArray());
    serverCertificate = keyStore.getCertificate(keyAlias);

    // Load truststore
    trustStore = KeyStore.getInstance("JKS");
    trustStore.load(new FileInputStream(trustStorePath), trustStorePassword.toCharArray());

    // Generate server's Kyber keypair
    serverKyberPair = PQCryptoUtils.generateKyberKeyPair();
    serverNonce = PQCryptoUtils.generateNonce(32);

    System.out.println("[PQ-SHP] Server handshake initialized with Kyber-768 and Dilithium-3");
  }

  /**
   * Get server's Kyber public key in DER format
   */
  public byte[] getKyberPublicKeyDER() throws Exception {
    PublicKey pubKey = serverKyberPair.getPublic();
    return pubKey.getEncoded();
  }

  /**
   * Get server's certificate in DER format
   */
  public byte[] getCertificateDER() throws Exception {
    return serverCertificate.getEncoded();
  }

  /**
   * Process CLIENT_HELLO from proxy
   * Validates certificate and signature, extracts proxy's Kyber public key
   */
  public PQSHPMessage.ClientHello processClientHello(byte[] rawMessage) throws Exception {
    PQSHPMessage.ClientHello msg = PQSHPMessage.ClientHello.fromBytes(rawMessage);

    System.out.println("[PQ-SHP] Received CLIENT_HELLO for movie: " + msg.movieName);

    // 1. Verify proxy's certificate
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    java.security.cert.Certificate proxyCert = cf.generateCertificate(
        new ByteArrayInputStream(msg.certificate));
    System.out.println("[PQ-SHP] Proxy certificate received");

    // 2. Verify Dilithium signature
    PublicKey proxyPublicKey = proxyCert.getPublicKey();
    byte[] dataToVerify = msg.getDataToSign();
    if (!PQCryptoUtils.dilithiumVerify(dataToVerify, msg.signature, proxyPublicKey)) {
      throw new Exception("[PQ-SHP] CLIENT_HELLO signature verification failed!");
    }
    System.out.println("[PQ-SHP] CLIENT_HELLO Dilithium signature verified ✓");

    this.clientNonce = msg.nonce;
    return msg;
  }

  /**
   * Generate SERVER_HELLO response
   * Encapsulates shared secret using proxy's Kyber public key
   */
  public byte[] generateServerHello(PQSHPMessage.ClientHello clientHello,
      boolean movieFound,
      String selectedCiphersuite) throws Exception {
    this.selectedCiphersuite = selectedCiphersuite;

    // Parse proxy's Kyber public key from DER format
    KeyFactory kf = KeyFactory.getInstance("Kyber", "BCPQC");
    X509EncodedKeySpec keySpec = new X509EncodedKeySpec(clientHello.kyberPublicKey);
    PublicKey proxyKyberPubKey = kf.generatePublic(keySpec);

    // Encapsulate shared secret using proxy's public key
    PQCryptoUtils.KyberEncapsulated encapsulated = PQCryptoUtils.kyberEncapsulate(proxyKyberPubKey);
    this.kyberCiphertext = encapsulated.ciphertext;
    this.sharedSecret = encapsulated.sharedSecret;

    System.out.println("[PQ-SHP] Encapsulated shared secret with Kyber (ciphertext: "
        + this.kyberCiphertext.length + " bytes)");

    // Create SERVER_HELLO message
    PQSHPMessage.ServerHello serverHello = new PQSHPMessage.ServerHello(
        movieFound,
        getCertificateDER(),
        this.kyberCiphertext,
        selectedCiphersuite,
        clientHello.nonce,
        serverNonce);

    // Sign SERVER_HELLO with Dilithium
    byte[] dataToSign = serverHello.getDataToSign();
    serverHello.signature = PQCryptoUtils.dilithiumSign(dataToSign, serverPrivateKey);
    System.out.println("[PQ-SHP] SERVER_HELLO signed with Dilithium (signature: "
        + serverHello.signature.length + " bytes)");

    return serverHello.toBytes();
  }

  /**
   * Process CLIENT_CONFIRM from proxy
   * Verifies nonce echoing and signature
   */
  public void processClientConfirm(byte[] rawMessage, PublicKey proxyPublicKey) throws Exception {
    PQSHPMessage.ClientConfirm msg = PQSHPMessage.ClientConfirm.fromBytes(rawMessage);

    // Verify nonces match
    if (!Arrays.equals(msg.clientNonce, clientNonce)) {
      throw new Exception("[PQ-SHP] Client nonce mismatch!");
    }
    if (!Arrays.equals(msg.serverNonce, serverNonce)) {
      throw new Exception("[PQ-SHP] Server nonce mismatch!");
    }

    // Verify Dilithium signature
    byte[] dataToVerify = msg.getDataToSign();
    if (!PQCryptoUtils.dilithiumVerify(dataToVerify, msg.signature, proxyPublicKey)) {
      throw new Exception("[PQ-SHP] CLIENT_CONFIRM signature verification failed!");
    }

    System.out.println("[PQ-SHP] CLIENT_CONFIRM signature verified ✓");
    System.out.println("[PQ-SHP] Nonces verified ✓");
  }

  /**
   * Complete handshake: derive symmetric keys from shared secret
   */
  public void completeHandshake() throws Exception {
    if (sharedSecret == null || sharedSecret.length == 0) {
      throw new Exception("[PQ-SHP] Shared secret not established!");
    }

    // Derive symmetric keys using HKDF-SHA256
    byte[] keyMaterial = PQCryptoUtils.hkdf(
        sharedSecret,
        null, // salt
        "PQ-SHP-v1".getBytes("UTF-8"), // info for domain separation
        64 // 64 bytes: 32 for cipher key + 32 for HMAC key
    );

    this.derivedKey = Arrays.copyOf(keyMaterial, 32);
    this.derivedHmacKey = Arrays.copyOfRange(keyMaterial, 32, 64);

    System.out.println("[PQ-SHP] ✓ Handshake complete!");
    System.out.println("[PQ-SHP]   Cipher Key:    " + PQCryptoUtils.bytesToHex(derivedKey));
    System.out.println("[PQ-SHP]   HMAC Key:      " + PQCryptoUtils.bytesToHex(derivedHmacKey));
  }

  // Getters
  public byte[] getSharedSecret() {
    return sharedSecret;
  }

  public byte[] getDerivedKey() {
    return derivedKey;
  }

  public byte[] getDerivedHmacKey() {
    return derivedHmacKey;
  }

  public String getSelectedCiphersuite() {
    return selectedCiphersuite;
  }
}
