import { X509Certificate } from 'node:crypto';
import { getCACertificates } from 'node:tls';

const rsaKeyTypes = new Set(['rsa', 'rsa-pss']);
let defaultAnchors;

function fingerprints(pemCertificates) {
  return new Set(pemCertificates.map(pem => new X509Certificate(pem).fingerprint256));
}

export function authenticationAnchors(ca) {
  if (!ca) return defaultAnchors ??= fingerprints(getCACertificates('default'));
  const certificates = ca.toString('utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  return fingerprints(certificates);
}

export function serverAuthentication(peer, anchors) {
  const chain = [];
  const seen = new Set();
  let child;
  let complete = false;
  try {
    for (let item = peer; item?.raw; item = item.issuerCertificate) {
      const cert = new X509Certificate(item.raw);
      const { fingerprint256, publicKey } = cert;
      if (seen.has(fingerprint256) || (child && (!child.checkIssued(cert) || !child.verify(publicKey)))) break;
      if (!publicKey.asymmetricKeyType) break;
      // A directly pinned self-signed leaf may have only digitalSignature key usage.
      const selfIssued = child ? cert.checkIssued(cert) : cert.issuer === cert.subject;
      const anchor = anchors.has(fingerprint256) && selfIssued && cert.verify(publicKey);
      seen.add(fingerprint256);
      chain.push({
        role: child ? anchor ? 'anchor' : 'issuer' : 'leaf',
        sha256: fingerprint256,
        keyType: publicKey.asymmetricKeyType,
        rsaBits: rsaKeyTypes.has(publicKey.asymmetricKeyType) ? publicKey.asymmetricKeyDetails?.modulusLength ?? null : null,
        signatureOid: cert.signatureAlgorithmOid ?? null,
        expiresAt: cert.validToDate.toISOString(),
      });
      if (anchor) {
        complete = true;
        break;
      }
      child = cert;
    }
  } catch (error) {
    // Unsupported certificate algorithms can leave the path partially observable.
    if (!error.code?.startsWith('ERR_CRYPTO_') && !error.code?.startsWith('ERR_OSSL_')) throw error;
  }
  const rsaObserved = chain.some(certificate => rsaKeyTypes.has(certificate.keyType));
  return { status: rsaObserved ? 'rsa-observed' : complete ? 'no-rsa-observed' : 'unknown', complete, chain };
}
