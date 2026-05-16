import java.security.*;
import java.security.spec.*;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec;
import org.bouncycastle.pqc.jcajce.spec.DilithiumParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * PQCryptoUtils - Post-Quantum Cryptographic utilities for PQ-SHP
 * 
 * Uses Kyber for key encapsulation (replacing ECDH)
 * Uses Dilithium for digital signatures (replacing ECDSA)
 * 
 * Algorithms:
 * - Kyber-768 (KEM): 2688-bit security, ~1184 byte public key
 * - Dilithium-3 (Signature): 192-bit security, ~2420 byte signature
 */
public class PQCryptoUtils {

  static {
    // Register Bouncy Castle providers (both regular and PQ)
    Security.addProvider(new BouncyCastleProvider());
    Security.addProvider(new BouncyCastlePQCProvider());
  }

  /**
   * Generate Kyber-768 keypair for key encapsulation
   * This replaces ECDH in the original SHP
   */
  public static KeyPair generateKyberKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("Kyber");
    kpg.initialize(KyberParameterSpec.kyber768);
    return kpg.generateKeyPair();
  }

  /**
   * Encapsulate a shared secret using Kyber public key
   * The proxy calls this to generate a shared secret and ciphertext
   * 
   * @param publicKey Kyber public key
   * @return encapsulated secret {ciphertext (1088 bytes) + shared secret (32
   *         bytes)}
   */
  public static KyberEncapsulated kyberEncapsulate(PublicKey publicKey) throws Exception {
    KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
    keyGenerator.init(256);
    SecretKey sharedSecretKey = keyGenerator.generateKey();

    Cipher cipher = Cipher.getInstance("Kyber", "BCPQC");
    cipher.init(Cipher.WRAP_MODE, publicKey);
    byte[] ciphertext = cipher.wrap(sharedSecretKey);
    byte[] sharedSecret = sharedSecretKey.getEncoded();

    return new KyberEncapsulated(ciphertext, sharedSecret);
  }

  /**
   * Decapsulate to recover shared secret using Kyber private key
   * The server calls this with the received ciphertext
   * 
   * @param ciphertext Encapsulated ciphertext from client
   * @param privateKey Kyber private key
   * @return Shared secret (32 bytes)
   */
  public static byte[] kyberDecapsulate(byte[] ciphertext, PrivateKey privateKey) throws Exception {
    Cipher cipher = Cipher.getInstance("Kyber", "BCPQC");
    cipher.init(Cipher.UNWRAP_MODE, privateKey);
    SecretKey sharedSecretKey = (SecretKey) cipher.unwrap(ciphertext, "AES", Cipher.SECRET_KEY);
    return sharedSecretKey.getEncoded();
  }

  /**
   * Generate Dilithium-3 keypair for digital signatures
   * This replaces ECDSA in the original SHP
   */
  public static KeyPair generateDilithiumKeyPair() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("Dilithium");
    kpg.initialize(DilithiumParameterSpec.dilithium3);
    return kpg.generateKeyPair();
  }

  /**
   * Sign data with Dilithium private key
   * 
   * @param data       Data to sign
   * @param privateKey Dilithium private key
   * @return Dilithium signature (typically ~2420 bytes for Dilithium-3)
   */
  public static byte[] dilithiumSign(byte[] data, PrivateKey privateKey) throws Exception {
    Signature sig = Signature.getInstance("Dilithium", "BCPQC");
    sig.initSign(normalizeDilithiumPrivateKey(privateKey));
    sig.update(data);
    return sig.sign();
  }

  /**
   * Verify Dilithium signature
   * 
   * @param data      Original data
   * @param signature Dilithium signature
   * @param publicKey Dilithium public key
   * @return true if signature is valid
   */
  public static boolean dilithiumVerify(byte[] data, byte[] signature, PublicKey publicKey) throws Exception {
    Signature sig = Signature.getInstance("Dilithium", "BCPQC");
    sig.initVerify(normalizeDilithiumPublicKey(publicKey));
    sig.update(data);
    return sig.verify(signature);
  }

  /**
   * Rebuild a Dilithium private key through BCPQC.
   * JKS may return a generic PKCS8Key wrapper, which BCPQC signatures cannot use
   * directly even though the encoded key is valid.
   */
  public static PrivateKey normalizeDilithiumPrivateKey(PrivateKey privateKey) throws Exception {
    if (privateKey == null) {
      throw new InvalidKeyException("Dilithium private key is missing");
    }
    KeyFactory keyFactory = KeyFactory.getInstance("Dilithium", "BCPQC");
    return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKey.getEncoded()));
  }

  /**
   * Rebuild a Dilithium public key through BCPQC for the same reason as private
   * keys: certificates can expose provider-neutral wrappers.
   */
  public static PublicKey normalizeDilithiumPublicKey(PublicKey publicKey) throws Exception {
    if (publicKey == null) {
      throw new InvalidKeyException("Dilithium public key is missing");
    }
    KeyFactory keyFactory = KeyFactory.getInstance("Dilithium", "BCPQC");
    return keyFactory.generatePublic(new X509EncodedKeySpec(publicKey.getEncoded()));
  }

  /**
   * HKDF-SHA256: Key Derivation Function (same as in original SHP)
   * Derives symmetric key from shared secret
   * 
   * @param sharedSecret The Kyber shared secret
   * @param salt         Optional salt (can be all zeros)
   * @param info         Optional info string for domain separation
   * @param keyLen       Desired key length in bytes
   * @return Derived key material
   */
  public static byte[] hkdf(byte[] sharedSecret, byte[] salt, byte[] info, int keyLen) throws Exception {
    if (salt == null || salt.length == 0) {
      salt = new byte[32]; // All zeros
    }

    // HKDF-Extract
    Mac hmac = Mac.getInstance("HmacSHA256");
    hmac.init(new SecretKeySpec(salt, 0, salt.length, "HmacSHA256"));
    byte[] prk = hmac.doFinal(sharedSecret);

    // HKDF-Expand
    byte[] result = new byte[keyLen];
    byte[] t = new byte[0];
    byte[] ti;
    int iterations = (int) Math.ceil((double) keyLen / 32);

    hmac.reset();
    hmac.init(new SecretKeySpec(prk, 0, prk.length, "HmacSHA256"));

    for (int i = 1; i <= iterations; i++) {
      hmac.update(t);
      if (info != null) {
        hmac.update(info);
      }
      hmac.update((byte) i);
      ti = hmac.doFinal();

      int length = Math.min(ti.length, keyLen - (i - 1) * 32);
      System.arraycopy(ti, 0, result, (i - 1) * 32, length);

      t = ti;
      hmac.reset();
      hmac.init(new SecretKeySpec(prk, 0, prk.length, "HmacSHA256"));
    }

    return result;
  }

  /**
   * Generate random nonce
   */
  public static byte[] generateNonce(int sizeBytes) {
    SecureRandom random = new SecureRandom();
    byte[] nonce = new byte[sizeBytes];
    random.nextBytes(nonce);
    return nonce;
  }

  /**
   * Convert bytes to hex string (for debugging)
   */
  public static String bytesToHex(byte[] bytes) {
    StringBuilder sb = new StringBuilder();
    for (byte b : bytes) {
      sb.append(String.format("%02x", b));
    }
    return sb.toString();
  }

  /**
   * Convert hex string to bytes
   */
  public static byte[] hexToBytes(String hex) {
    int len = hex.length();
    byte[] data = new byte[len / 2];
    for (int i = 0; i < len; i += 2) {
      data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
          + Character.digit(hex.charAt(i + 1), 16));
    }
    return data;
  }

  /**
   * Container class for Kyber encapsulation result
   */
  public static class KyberEncapsulated {
    public byte[] ciphertext; // Encrypted shared secret (1088 bytes for Kyber-768)
    public byte[] sharedSecret; // Decrypted shared secret (32 bytes)

    public KyberEncapsulated(byte[] ciphertext, byte[] sharedSecret) {
      this.ciphertext = ciphertext;
      this.sharedSecret = sharedSecret;
    }
  }
}
