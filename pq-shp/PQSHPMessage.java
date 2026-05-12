import java.io.*;
import java.nio.ByteBuffer;

/**
 * PQSHPMessage - Handshake message classes for PQ-SHP protocol
 * 
 * Similar to SHPMessage but uses Kyber (KEM) for key exchange
 * and Dilithium for signatures (instead of ECDH and ECDSA)
 */
public class PQSHPMessage {

  public static final byte CLIENT_HELLO = 0x20;
  public static final byte SERVER_HELLO = 0x21;
  public static final byte CLIENT_CONFIRM = 0x22;

  /**
   * Serialize a byte length-prefixed field
   */
  private static void writeByteArray(ByteBuffer bb, byte[] data) {
    bb.putInt(data.length);
    bb.put(data);
  }

  /**
   * Deserialize a byte length-prefixed field
   */
  private static byte[] readByteArray(ByteBuffer bb) throws Exception {
    if (bb.remaining() < 4) {
      throw new Exception("Not enough data to read array length");
    }
    int len = bb.getInt();
    if (bb.remaining() < len) {
      throw new Exception("Not enough data to read array: expected " + len + " bytes, got " + bb.remaining());
    }
    byte[] data = new byte[len];
    bb.get(data);
    return data;
  }

  /**
   * CLIENT HELLO message - sent by Proxy to Server
   * 
   * Proxy generates Kyber keypair, sends public key to server
   * Server will use public key to encapsulate shared secret
   */
  public static class ClientHello {
    public String movieName;
    public byte[] certificate; // DER-encoded X509 certificate with Dilithium key
    public byte[] kyberPublicKey; // DER-encoded Kyber-768 public key (encapsulation key)
    public String[] ciphersuites; // e.g., ["AES/CTR/NoPadding", "AES/GCM/NoPadding"]
    public byte[] nonce; // Random 32 bytes
    public byte[] signature; // Dilithium signature

    public ClientHello() {
    }

    public ClientHello(String movieName, byte[] cert, byte[] kyberPubKey, String[] ciphers, byte[] nonce) {
      this.movieName = movieName;
      this.certificate = cert;
      this.kyberPublicKey = kyberPubKey;
      this.ciphersuites = ciphers;
      this.nonce = nonce;
    }

    /**
     * Get data to be signed (before adding signature)
     */
    public byte[] getDataToSign() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(8192);
      bb.putInt(movieName.length());
      bb.put(movieName.getBytes("UTF-8"));
      writeByteArray(bb, certificate);
      writeByteArray(bb, kyberPublicKey);
      bb.putInt(ciphersuites.length);
      for (String cs : ciphersuites) {
        byte[] csBytes = cs.getBytes("UTF-8");
        bb.putInt(csBytes.length);
        bb.put(csBytes);
      }
      writeByteArray(bb, nonce);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Serialize CLIENT_HELLO to bytes
     */
    public byte[] toBytes() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(16384);
      bb.put(CLIENT_HELLO);
      bb.putInt(movieName.length());
      bb.put(movieName.getBytes("UTF-8"));
      writeByteArray(bb, certificate);
      writeByteArray(bb, kyberPublicKey);
      bb.putInt(ciphersuites.length);
      for (String cs : ciphersuites) {
        byte[] csBytes = cs.getBytes("UTF-8");
        bb.putInt(csBytes.length);
        bb.put(csBytes);
      }
      writeByteArray(bb, nonce);
      writeByteArray(bb, signature);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Deserialize CLIENT_HELLO from bytes
     */
    public static ClientHello fromBytes(byte[] data) throws Exception {
      ByteBuffer bb = ByteBuffer.wrap(data);
      if (bb.get() != CLIENT_HELLO) {
        throw new Exception("Invalid message type for CLIENT_HELLO");
      }

      ClientHello msg = new ClientHello();
      if (bb.remaining() < 4) {
        throw new Exception("Not enough data for movie length");
      }
      int movieLen = bb.getInt();
      if (bb.remaining() < movieLen) {
        throw new Exception("Not enough data for movie name");
      }
      byte[] movieBytes = new byte[movieLen];
      bb.get(movieBytes);
      msg.movieName = new String(movieBytes, "UTF-8");

      msg.certificate = readByteArray(bb);
      msg.kyberPublicKey = readByteArray(bb);

      int csLen = bb.getInt();
      msg.ciphersuites = new String[csLen];
      for (int i = 0; i < csLen; i++) {
        int csStrLen = bb.getInt();
        byte[] csBytes = new byte[csStrLen];
        bb.get(csBytes);
        msg.ciphersuites[i] = new String(csBytes, "UTF-8");
      }

      msg.nonce = readByteArray(bb);
      msg.signature = readByteArray(bb);

      return msg;
    }
  }

  /**
   * SERVER HELLO message - sent by Server in response to CLIENT_HELLO
   * 
   * Server uses proxy's Kyber public key to encapsulate a shared secret
   * Sends back the encapsulated ciphertext
   */
  public static class ServerHello {
    public boolean movieFound;
    public byte[] certificate; // DER-encoded X509 certificate with Dilithium key
    public byte[] kyberCiphertext; // Encapsulated shared secret from Kyber (1088 bytes)
    public String selectedCiphersuite;
    public byte[] clientNonce; // Echo back client's nonce
    public byte[] serverNonce; // Server's own nonce (32 bytes)
    public byte[] signature; // Dilithium signature

    public ServerHello() {
    }

    public ServerHello(boolean found, byte[] cert, byte[] kyberCiphertext, String cipher,
        byte[] cNonce, byte[] sNonce) {
      this.movieFound = found;
      this.certificate = cert;
      this.kyberCiphertext = kyberCiphertext;
      this.selectedCiphersuite = cipher;
      this.clientNonce = cNonce;
      this.serverNonce = sNonce;
    }

    /**
     * Get data to be signed
     */
    public byte[] getDataToSign() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(8192);
      bb.put(movieFound ? (byte) 1 : (byte) 0);
      writeByteArray(bb, certificate);
      writeByteArray(bb, kyberCiphertext);
      byte[] csBytes = selectedCiphersuite.getBytes("UTF-8");
      bb.putInt(csBytes.length);
      bb.put(csBytes);
      writeByteArray(bb, clientNonce);
      writeByteArray(bb, serverNonce);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Serialize SERVER_HELLO to bytes
     */
    public byte[] toBytes() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(16384);
      bb.put(SERVER_HELLO);
      bb.put(movieFound ? (byte) 1 : (byte) 0);
      writeByteArray(bb, certificate);
      writeByteArray(bb, kyberCiphertext);
      byte[] csBytes = selectedCiphersuite.getBytes("UTF-8");
      bb.putInt(csBytes.length);
      bb.put(csBytes);
      writeByteArray(bb, clientNonce);
      writeByteArray(bb, serverNonce);
      writeByteArray(bb, signature);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Deserialize SERVER_HELLO from bytes
     */
    public static ServerHello fromBytes(byte[] data) throws Exception {
      ByteBuffer bb = ByteBuffer.wrap(data);
      if (bb.get() != SERVER_HELLO) {
        throw new Exception("Invalid message type for SERVER_HELLO");
      }

      ServerHello msg = new ServerHello();
      msg.movieFound = (bb.get() == 1);
      msg.certificate = readByteArray(bb);
      msg.kyberCiphertext = readByteArray(bb);

      int csLen = bb.getInt();
      byte[] csBytes = new byte[csLen];
      bb.get(csBytes);
      msg.selectedCiphersuite = new String(csBytes, "UTF-8");

      msg.clientNonce = readByteArray(bb);
      msg.serverNonce = readByteArray(bb);
      msg.signature = readByteArray(bb);

      return msg;
    }
  }

  /**
   * CLIENT CONFIRM message - sent by Proxy to Server
   * 
   * Confirms receipt and readiness to start streaming
   * Both sides now have the same shared secret from Kyber
   * encapsulation/decapsulation
   */
  public static class ClientConfirm {
    public byte[] clientNonce; // Echo back client's nonce
    public byte[] serverNonce; // Echo back server's nonce
    public byte[] signature; // Dilithium signature

    public ClientConfirm() {
    }

    public ClientConfirm(byte[] cNonce, byte[] sNonce) {
      this.clientNonce = cNonce;
      this.serverNonce = sNonce;
    }

    /**
     * Get data to be signed
     */
    public byte[] getDataToSign() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(1024);
      writeByteArray(bb, clientNonce);
      writeByteArray(bb, serverNonce);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Serialize CLIENT_CONFIRM to bytes
     */
    public byte[] toBytes() throws Exception {
      ByteBuffer bb = ByteBuffer.allocate(8192);
      bb.put(CLIENT_CONFIRM);
      writeByteArray(bb, clientNonce);
      writeByteArray(bb, serverNonce);
      writeByteArray(bb, signature);
      bb.flip();
      byte[] result = new byte[bb.remaining()];
      bb.get(result);
      return result;
    }

    /**
     * Deserialize CLIENT_CONFIRM from bytes
     */
    public static ClientConfirm fromBytes(byte[] data) throws Exception {
      ByteBuffer bb = ByteBuffer.wrap(data);
      if (bb.get() != CLIENT_CONFIRM) {
        throw new Exception("Invalid message type for CLIENT_CONFIRM");
      }

      ClientConfirm msg = new ClientConfirm();
      msg.clientNonce = readByteArray(bb);
      msg.serverNonce = readByteArray(bb);
      msg.signature = readByteArray(bb);

      return msg;
    }
  }
}
