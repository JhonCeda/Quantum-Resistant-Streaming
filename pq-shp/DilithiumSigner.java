import java.io.OutputStream;
import java.security.PrivateKey;
import java.security.Signature;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.RuntimeOperatorException;
import java.io.ByteArrayOutputStream;

/**
 * Simple ContentSigner implementation for Dilithium signatures
 * Avoids the DefaultSignatureAlgorithmIdentifierFinder class loading issue
 */
public class DilithiumSigner implements ContentSigner {
  private final Signature sig;
  private final ByteArrayOutputStream stream = new ByteArrayOutputStream();
  private final AlgorithmIdentifier algorithmIdentifier;

  // OID for Dilithium3 (placeholder - BC defines this internally)
  private static final ASN1ObjectIdentifier DILITHIUM3_OID = new ASN1ObjectIdentifier("1.3.6.1.4.1.2312.18.8.2"); // Generic
                                                                                                                  // PQ
                                                                                                                  // OID

  public DilithiumSigner(PrivateKey privateKey) throws Exception {
    this.sig = Signature.getInstance("Dilithium");
    this.sig.initSign(privateKey);
    this.algorithmIdentifier = new AlgorithmIdentifier(DILITHIUM3_OID, DERNull.INSTANCE);
  }

  @Override
  public AlgorithmIdentifier getAlgorithmIdentifier() {
    return algorithmIdentifier;
  }

  @Override
  public OutputStream getOutputStream() {
    return stream;
  }

  @Override
  public byte[] getSignature() {
    try {
      byte[] data = stream.toByteArray();
      sig.update(data);
      return sig.sign();
    } catch (Exception e) {
      throw new RuntimeOperatorException("Failed to generate signature", e);
    }
  }
}
