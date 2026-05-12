import java.io.File;
import java.security.*;
import java.security.cert.X509Certificate;

/**
 * PQSHPCertGen - Generate PQ-SHP certificates and keystores
 * 
 * Creates:
 * 1. Server keypair and self-signed certificate
 * 2. Proxy keypair and self-signed certificate
 * 3. Keystores for each with private keys
 * 4. Truststores with each other's certificates
 */
public class PQSHPCertGen {

  public static void main(String[] args) throws Exception {
    if (args.length < 1) {
      System.err.println("Usage: java PQSHPCertGen <keystore_dir>");
      System.exit(1);
    }

    String keyDir = args[0];
    File keyDirFile = new File(keyDir);
    keyDirFile.mkdirs();

    System.out.println("[PQ-SHP CertGen] Generating Dilithium-3 keypairs...");

    // Generate server keypair
    System.out.println("  Generating server Dilithium-3 keypair...");
    KeyPair serverKeyPair = PQCryptoUtils.generateDilithiumKeyPair();
    System.out.println("    ✓ Server private key: " + serverKeyPair.getPrivate().getAlgorithm());
    System.out.println("    ✓ Server public key: " + serverKeyPair.getPublic().getAlgorithm() +
        " (" + serverKeyPair.getPublic().getEncoded().length + " bytes)");

    // Generate proxy keypair
    System.out.println("  Generating proxy Dilithium-3 keypair...");
    KeyPair proxyKeyPair = PQCryptoUtils.generateDilithiumKeyPair();
    System.out.println("    ✓ Proxy private key: " + proxyKeyPair.getPrivate().getAlgorithm());
    System.out.println("    ✓ Proxy public key: " + proxyKeyPair.getPublic().getAlgorithm() +
        " (" + proxyKeyPair.getPublic().getEncoded().length + " bytes)");

    System.out.println("");
    System.out.println("[PQ-SHP CertGen] Generating X.509 certificates...");

    // Generate server certificate
    System.out.println("  Generating server certificate...");
    X509Certificate serverCert = PQCertificateUtils.generateDilithiumCertificate(
        serverKeyPair,
        "CN=PQ-SHP-Server, O=RTSSP, C=PT",
        365 // valid for 365 days
    );
    System.out.println("    ✓ Server certificate generated (Serial: " + serverCert.getSerialNumber() + ")");
    System.out.println("    ✓ Valid from " + serverCert.getNotBefore() + " to " + serverCert.getNotAfter());

    // Generate proxy certificate
    System.out.println("  Generating proxy certificate...");
    X509Certificate proxyCert = PQCertificateUtils.generateDilithiumCertificate(
        proxyKeyPair,
        "CN=PQ-SHP-Proxy, O=RTSSP, C=PT",
        365 // valid for 365 days
    );
    System.out.println("    ✓ Proxy certificate generated (Serial: " + proxyCert.getSerialNumber() + ")");
    System.out.println("    ✓ Valid from " + proxyCert.getNotBefore() + " to " + proxyCert.getNotAfter());

    System.out.println("");
    System.out.println("[PQ-SHP CertGen] Creating keystores...");

    // Create server keystore
    String serverKeyPath = keyDir + "/server-keystore.jks";
    System.out.println("  Creating server keystore: " + serverKeyPath);
    PQCertificateUtils.saveToKeystore(
        serverKeyPair,
        serverCert,
        serverKeyPath,
        "serverpass",
        "pq-shp-server",
        "serverkey");
    System.out.println("    ✓ Server keystore created");

    // Create proxy keystore
    String proxyKeyPath = keyDir + "/proxy-keystore.jks";
    System.out.println("  Creating proxy keystore: " + proxyKeyPath);
    PQCertificateUtils.saveToKeystore(
        proxyKeyPair,
        proxyCert,
        proxyKeyPath,
        "proxypass",
        "pq-shp-proxy",
        "proxykey");
    System.out.println("    ✓ Proxy keystore created");

    System.out.println("");
    System.out.println("[PQ-SHP CertGen] Creating truststores...");

    // Create server truststore (contains proxy's certificate)
    String serverTrustPath = keyDir + "/server-truststore.jks";
    System.out.println("  Creating server truststore: " + serverTrustPath);
    PQCertificateUtils.saveToTruststore(
        proxyCert,
        serverTrustPath,
        "serverpass",
        "pq-shp-proxy");
    System.out.println("    ✓ Server truststore created (contains proxy's certificate)");

    // Create proxy truststore (contains server's certificate)
    String proxyTrustPath = keyDir + "/proxy-truststore.jks";
    System.out.println("  Creating proxy truststore: " + proxyTrustPath);
    PQCertificateUtils.saveToTruststore(
        serverCert,
        proxyTrustPath,
        "proxypass",
        "pq-shp-server");
    System.out.println("    ✓ Proxy truststore created (contains server's certificate)");

    System.out.println("");
    System.out.println("============================================");
    System.out.println("✓ PQ-SHP Certificate Generation Complete!");
    System.out.println("============================================");
    System.out.println("");
    System.out.println("Keystore Configuration:");
    System.out.println("  Server:");
    System.out.println("    Keystore: " + serverKeyPath);
    System.out.println("    Password: serverpass");
    System.out.println("    Alias: pq-shp-server");
    System.out.println("    Key Password: serverkey");
    System.out.println("");
    System.out.println("  Proxy:");
    System.out.println("    Keystore: " + proxyKeyPath);
    System.out.println("    Password: proxypass");
    System.out.println("    Alias: pq-shp-proxy");
    System.out.println("    Key Password: proxykey");
    System.out.println("");
  }
}
