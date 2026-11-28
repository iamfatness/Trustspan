import java.security.cert.X509Certificate;
import org.bouncycastle.operator.ContentSigner;

/** Supplies a certificate and signs the DER bytes selected by the CMS encoder. */
interface PaymentSigner {
    X509Certificate certificate();
    ContentSigner contentSigner() throws Exception;
}
