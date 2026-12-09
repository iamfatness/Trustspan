const fixtureReviewer = '5c28c83fd78e961293964959fd4fb608933f7bc980a55bdb06854a4fa176037f';
const fixtureSource = '24172e11ae3bbccc0f4d225ea8cc4bcefae01e84';
const kind = 'trust-pilot-review-receipt';
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function decodeBase64(text) {
  return Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), character => character.charCodeAt(0));
}

// Match the coordinator's canonical JSON digest for values from the fixture file.
function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

async function sha256(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

export async function verifyPartnerFixture({ bundle, verification, receipt, reviewerPublicKey, review }) {
  const pem = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=]+)\r?\n-----END PUBLIC KEY-----\r?\n?$/.exec(reviewerPublicKey);
  if (!pem) throw new Error('Invalid fixture public key');
  const spki = decodeBase64(pem[1]);
  const header = JSON.parse(decoder.decode(decodeBase64(receipt.protected)));
  if (header.alg !== 'EdDSA' || header.typ !== 'trustspan-' + kind + '+jws' ||
      header.kid !== fixtureReviewer || await sha256(spki) !== fixtureReviewer) {
    throw new Error('Untrusted fixture reviewer');
  }
  const key = await crypto.subtle.importKey('spki', spki, 'Ed25519', false, ['verify']);
  const signedInput = encoder.encode(receipt.protected + '.' + receipt.payload);
  if (!await crypto.subtle.verify('Ed25519', key, decodeBase64(receipt.signature), signedInput)) {
    throw new Error('Invalid fixture review signature');
  }
  const payload = JSON.parse(decoder.decode(decodeBase64(receipt.payload)));
  const [bundleSha256, verificationSha256, reviewSha256] = await Promise.all(
    [bundle, verification, review].map(value => sha256(encoder.encode(canonical(value)))),
  );
  if (payload.kind !== kind || payload.schemaVersion !== 1 || !payload.requirements.requireNoticeSequence ||
      !payload.requirements.requireDiscoveryCheckpoints || !payload.requirements.requireReviewedPaths ||
      payload.requirements.sourceCommit !== fixtureSource || review.coordinatorBuild?.sourceRevision !== fixtureSource ||
      !review.completeBundleVerified || review.routingPreflight?.status !== 'matched' ||
      review.routingPreflight.checks?.map(check => check.status === 'matched' && check.role).join(',') !== 'primary,backup,handoff' ||
      payload.evidenceClass !== 'fixture' || review.evidenceClass !== 'fixture' || review.workflow !== 'partner-orders' ||
      payload.bundleSha256 !== bundleSha256 || payload.verificationSha256 !== verificationSha256 || payload.reviewSha256 !== reviewSha256) {
    throw new Error('Fixture files differ from the signed review');
  }
  return review;
}
