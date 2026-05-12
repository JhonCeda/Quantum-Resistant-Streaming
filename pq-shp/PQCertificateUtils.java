import java.io.*;
import java.math.BigInteger;
import java.security.*;
import java.security.cert.*;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;

/**
 * PQCertificateUtils - Utilities for generating X.509 certificates with
 * embedded PQ keys
 * 
 * Creates self-signed certificates containing Dilithium-3 public keys
 * Compatible with JKS keystore format
 */
public class PQCertificateUtils {

  static {
    Security.addProvider(new BouncyCastlePQCProvider());
    Security.addProvider(new BouncyCastleProvider());
  }

  /**
   * Generate a self-signed X.509 certificate with Dilithium public key
   * 
   * @param keyPair      Dilithium keypair
   * @param subject      DN subject (e.g., "CN=Server, O=RTSSP, C=PT")
   * @param validityDays Certificate validity in days
   * @return X.509 certificate
   */
  public static X509Certificate generateDilithiumCertificate(
      KeyPair keyPair,
      String subject,
      int validityDays) throws Exception {

    // Certificate details
    X500Name issuer = new X500Name(subject);
    X500Name holder = new X500Name(subject);

    BigInteger serialNumber = BigInteger.valueOf(System.currentTimeMillis());
    Date notBefore = new Date();
    Date notAfter = new Date(notBefore.getTime() + (long) validityDays * 24 * 60 * 60 * 1000);

    // Build certificate
    JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
        issuer,
        serialNumber,
        notBefore,
        notAfter,
        holder,
        keyPair.getPublic());

    // Add extensions
    builder.addExtension(
        Extension.basicConstraints,
        true,
        new BasicConstraints(false) // Not a CA
    );

    // Sign with Dilithium
    ContentSigner signer = new JcaContentSignerBuilder("Dilithium")
        .setProvider("BC")
        .build(keyPair.getPrivate());

    // Generate certificate
    return new JcaX509CertificateConverter()
        .setProvider("BC")
        .getCertificate(builder.build(signer));
  }

  /**
   * Save keypair to JKS keystore
   * 
   * @param keyPair          The keypair to store
   * @param certificate      The certificate to store with the key
   * @param keystorePath     Path to JKS keystore
   * @param keystorePassword Keystore password
   * @param alias            Alias for the key entry
   * @param keyPassword      Password for the key entry
   */
  public static void saveToKeystore(
      KeyPair keyPair,
      X509Certificate certificate,
      String keystorePath,
      String keystorePassword,
      String alias,
      String keyPassword) throws Exception {

    KeyStore ks = KeyStore.getInstance("JKS");

    // Create new keystore if it doesn't exist
    if (new File(keystorePath).exists()) {
      ks.load(new FileInputStream(keystorePath), keystorePassword.toCharArray());
    } else {
      ks.load(null, null);
    }

    // Add key and certificate
    ks.setKeyEntry(
        alias,
        keyPair.getPrivate(),
        keyPassword.toCharArray(),
        new java.security.cert.Certificate[] { certificate });

    // Save keystore
    ks.store(new FileOutputStream(keystorePath), keystorePassword.toCharArray());
  }

  /**
   * Save certificate to truststore
   * 
   * @param certificate        The certificate to store
   * @param truststorePath     Path to JKS truststore
   * @param truststorePassword Truststore password
   * @param alias              Alias for the certificate
   */
  public static void saveToTruststore(
      X509Certificate certificate,
      String truststorePath,
      String truststorePassword,
      String alias) throws Exception {

    KeyStore ks = KeyStore.getInstance("JKS");

    // Create new truststore if it doesn't exist
    if (new File(truststorePath).exists()) {
      ks.load(new FileInputStream(truststorePath), truststorePassword.toCharArray());
    } else {
      ks.load(null, null);
    }

    // Add certificate (no private key)
    ks.setCertificateEntry(alias, certificate);

    // Save truststore
    ks.store(new FileOutputStream(truststorePath), truststorePassword.toCharArray());
  }

  /**
   * Print certificate information
   */
  public static void printCertificateInfo(X509Certificate cert) throws Exception {
    System.out.println("Certificate Information:");
    System.out.println("  Subject: " + cert.getSubjectDN());
    System.out.println("  Issuer: " + cert.getIssuerDN());
    System.out.println("  Serial: " + cert.getSerialNumber());
    System.out.println("  Valid From: " + cert.getNotBefore());
    System.out.println("  Valid To: " + cert.getNotAfter());
    System.out.println("  Public Key Algorithm: " + cert.getPublicKey().getAlgorithm());
    System.out.println("  Public Key Size: " + cert.getPublicKey().getEncoded().length + " bytes (DER)");
  }
}
