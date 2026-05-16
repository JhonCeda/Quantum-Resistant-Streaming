import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.Arrays;
import java.util.Properties;

/**
 * PQSHPClient - Proxy-side PQ-SHP (Post-Quantum Secure Handshake Protocol)
 * client
 * 
 * Initiates post-quantum handshake with server to negotiate encryption keys
 * 
 * Flow:
 * 1. Generate Kyber keypair and send CLIENT_HELLO with Kyber public key
 * 2. Receive SERVER_HELLO with Kyber-encapsulated shared secret
 * 3. Decapsulate shared secret using own Kyber private key
 * 4. Send CLIENT_CONFIRM to complete handshake
 * 5. Both sides derive symmetric keys from shared secret
 */
public class PQSHPClient {

  private KeyStore keyStore;
  private KeyStore trustStore;
  private String keyAlias;
  private String keyPassword;
  private PrivateKey proxyPrivateKey;
  private java.security.cert.Certificate proxyCertificate;

  // Handshake state
  private KeyPair proxyKyberPair;
  private byte[] sharedSecret;
  private byte[] derivedKey;
  private byte[] derivedHmacKey;
  private String selectedCiphersuite;
  private byte[] clientNonce;
  private byte[] serverNonce;

  /**
   * Initialize client with proxy credentials
   */
  public PQSHPClient(String keystorePath, String keystorePassword, String trustStorePath,
      String trustStorePassword, String keyAlias, String keyPassword) throws Exception {
    this.keyAlias = keyAlias;
    this.keyPassword = keyPassword;

    // Load keystore
    keyStore = KeyStore.getInstance("JKS");
    keyStore.load(new FileInputStream(keystorePath), keystorePassword.toCharArray());
    proxyPrivateKey = (PrivateKey) keyStore.getKey(keyAlias, keyPassword.toCharArray());
    proxyCertificate = keyStore.getCertificate(keyAlias);

    // Load truststore
    trustStore = KeyStore.getInstance("JKS");
    trustStore.load(new FileInputStream(trustStorePath), trustStorePassword.toCharArray());

    // Generate proxy's Kyber keypair
    proxyKyberPair = PQCryptoUtils.generateKyberKeyPair();
    clientNonce = PQCryptoUtils.generateNonce(32);

    System.out.println("[PQ-SHP-Client] Proxy handshake initialized with Kyber-768 and Dilithium-3");
  }

  /**
   * Get proxy's Kyber public key in DER format
   */
  public byte[] getKyberPublicKeyDER() throws Exception {
    PublicKey pubKey = proxyKyberPair.getPublic();
    return pubKey.getEncoded();
  }

  /**
   * Get proxy's certificate in DER format
   */
  public byte[] getCertificateDER() throws Exception {
    return proxyCertificate.getEncoded();
  }

  /**
   * Initiate handshake: send CLIENT_HELLO
   */
  public void performHandshake(String serverHost, int serverPort, String movieName, String[] ciphersuites)
      throws Exception {
    System.out.println("[PQ-SHP-Client] Connecting to server at " + serverHost + ":" + serverPort);

    Socket socket = new Socket(serverHost, serverPort);
    InputStream in = socket.getInputStream();
    OutputStream out = socket.getOutputStream();
    DataInputStream din = new DataInputStream(in);
    DataOutputStream dout = new DataOutputStream(out);

    try {
      // Step 1: Send CLIENT_HELLO
      PQSHPMessage.ClientHello clientHello = new PQSHPMessage.ClientHello(
          movieName, getCertificateDER(), getKyberPublicKeyDER(), ciphersuites, clientNonce);

      // Sign CLIENT_HELLO with Dilithium
      byte[] dataToSign = clientHello.getDataToSign();
      clientHello.signature = PQCryptoUtils.dilithiumSign(dataToSign, proxyPrivateKey);

      byte[] clientHelloBytes = clientHello.toBytes();
      dout.writeInt(clientHelloBytes.length);
      dout.write(clientHelloBytes);
      dout.flush();
      System.out.println("[PQ-SHP-Client] CLIENT_HELLO sent ✓");
      System.out.println("[PQ-SHP-Client]   Kyber Public Key: " + clientHello.kyberPublicKey.length + " bytes");
      System.out.println("[PQ-SHP-Client]   Dilithium Signature: " + clientHello.signature.length + " bytes");

      // Step 2: Receive SERVER_HELLO
      int serverHelloLength = din.readInt();
      byte[] serverHelloData = new byte[serverHelloLength];
      din.readFully(serverHelloData);
      PQSHPMessage.ServerHello serverHello = PQSHPMessage.ServerHello.fromBytes(serverHelloData);

      System.out.println("[PQ-SHP-Client] SERVER_HELLO received ✓");
      System.out.println("[PQ-SHP-Client]   Movie Found: " + serverHello.movieFound);
      System.out.println("[PQ-SHP-Client]   Kyber Ciphertext: " + serverHello.kyberCiphertext.length + " bytes");
      System.out.println("[PQ-SHP-Client]   Selected Cipher: " + serverHello.selectedCiphersuite);
      System.out.println("[PQ-SHP-Client]   Dilithium Signature: " + serverHello.signature.length + " bytes");

      if (!serverHello.movieFound) {
        throw new Exception("[PQ-SHP-Client] Movie not found on server!");
      }

      // Verify server's certificate
      CertificateFactory cf = CertificateFactory.getInstance("X.509");
      java.security.cert.Certificate serverCert = cf.generateCertificate(
          new ByteArrayInputStream(serverHello.certificate));
      System.out.println("[PQ-SHP-Client] Server certificate received");

      // Verify server's Dilithium signature
      PublicKey serverPublicKey = serverCert.getPublicKey();
      byte[] serverDataToVerify = serverHello.getDataToSign();
      if (!PQCryptoUtils.dilithiumVerify(serverDataToVerify, serverHello.signature, serverPublicKey)) {
        throw new Exception("[PQ-SHP-Client] SERVER_HELLO signature verification failed!");
      }
      System.out.println("[PQ-SHP-Client] SERVER_HELLO Dilithium signature verified ✓");

      // Verify nonce echo
      if (!Arrays.equals(serverHello.clientNonce, clientNonce)) {
        throw new Exception("[PQ-SHP-Client] Client nonce mismatch in SERVER_HELLO!");
      }
      System.out.println("[PQ-SHP-Client] Client nonce verified ✓");

      serverNonce = serverHello.serverNonce;
      this.selectedCiphersuite = serverHello.selectedCiphersuite;

      // Step 3: Decapsulate shared secret using Kyber
      System.out.println("[PQ-SHP-Client] Decapsulating Kyber ciphertext...");
      this.sharedSecret = PQCryptoUtils.kyberDecapsulate(
          serverHello.kyberCiphertext,
          proxyKyberPair.getPrivate());
      System.out.println("[PQ-SHP-Client] Shared secret recovered (32 bytes) ✓");

      // Derive symmetric keys
      byte[] keyMaterial = PQCryptoUtils.hkdf(
          this.sharedSecret,
          null, // salt
          "PQ-SHP-v1".getBytes("UTF-8"), // info for domain separation
          64 // 64 bytes: 32 for cipher key + 32 for HMAC key
      );

      this.derivedKey = Arrays.copyOf(keyMaterial, 32);
      this.derivedHmacKey = Arrays.copyOfRange(keyMaterial, 32, 64);

      System.out.println("[PQ-SHP-Client] Keys derived with HKDF-SHA256");
      System.out.println("[PQ-SHP-Client]   Cipher Key: " + PQCryptoUtils.bytesToHex(derivedKey));
      System.out.println("[PQ-SHP-Client]   HMAC Key:   " + PQCryptoUtils.bytesToHex(derivedHmacKey));

      // Step 4: Send CLIENT_CONFIRM
      PQSHPMessage.ClientConfirm clientConfirm = new PQSHPMessage.ClientConfirm(
          clientNonce, serverNonce);

      byte[] confirmDataToSign = clientConfirm.getDataToSign();
      clientConfirm.signature = PQCryptoUtils.dilithiumSign(confirmDataToSign, proxyPrivateKey);

      byte[] clientConfirmBytes = clientConfirm.toBytes();
      dout.writeInt(clientConfirmBytes.length);
      dout.write(clientConfirmBytes);
      dout.flush();
      System.out.println("[PQ-SHP-Client] CLIENT_CONFIRM sent ✓");
      System.out.println("[PQ-SHP-Client] ✓ Handshake complete!");

    } finally {
      socket.close();
    }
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
