# node-pki-signer

Fast, in-process X.509 signing for [PKIaaS.io](https://pkiaas.io) and the [IoT HSM](https://github.com/lspiehler/iot-hsm) agent.

It signs certificates with software keys, PKCS#11 tokens (YubiKey, SoftHSM) and Google Cloud KMS, including post-quantum keys (ML-DSA, SLH-DSA). Anything it can't do natively falls back to OpenSSL, so new algorithms work as soon as OpenSSL supports them.

Status: early development (0.x): the API may still change. PKIaaS.io runs it in shadow mode (ADR 0004) before it signs there.

## Usage

`createSigner` is a drop-in for node-openssl-cert2's `x509.CASignCSR`: same parameters, same callback. It signs natively when the CA's signature algorithm is on the allowlist for a backend that can reach the key (`src/allowlist.ts`, ADR 0003) and hands the whole request to node-openssl-cert2 otherwise:

| Key | Backends, preferred first | Allowlisted |
|---|---|---|
| `key` (PEM) | node:crypto, then `openssl dgst` | every CA key type and hash |
| `pkcs11: { uri, pin, modulePath }` | pkcs11js, then `openssl dgst` with pkcs11-provider | RSA and ECDSA |
| `kms: { keyVersion }` | the Google Cloud KMS API | RSA with SHA-256 (tested against a real KMS key) |

Non-software signatures are verified against the CA certificate before the certificate is returned. pkcs11js and @google-cloud/kms are optional peer dependencies, loaded only when needed: install them beside this package to sign with PKCS#11 tokens (`npm install pkcs11js`) or Google Cloud KMS (`npm install @google-cloud/kms`). Without them, those keys go to OpenSSL.

```js
const { createSigner } = require('node-pki-signer');

const signer = createSigner({
  // optional: the openssl binary for the fallback
  binpath: '/usr/bin/openssl',
  // optional: algorithms that always go to OpenSSL, or true for all of them
  forceOpenSSL: ['ML-DSA-65'],
  // optional: the backends that may sign natively; all by default
  backends: ['software', 'openssl', 'pkcs11', 'openssl-pkcs11', 'kms'],
  // every fallback with its reason; a console.warn by default
  onFallback: (fallback) => log.logEvent(`${fallback.operation} fell back to OpenSSL: ${fallback.reason}`),
});

signer.x509.CASignCSR({ csr, options, ca, key, password }, (err, crt) => {
  // crt.data is the certificate; crt.signedBy is 'native' or 'openssl'
});
// or: const { data, serial, signedBy } = await signer.caSignCSR({ csr, options, ca, key, password });
```

What falls back:

- **Not supported natively** (`UnsupportedError`): hashes and key types outside the allowlist, libkmsp11 keys without `kms.keyVersion`, a missing pkcs11js or @google-cloud/kms, a CA certificate the library can't re-encode exactly, and values its ASN.1 libraries can't encode (see `docs/upstream-issues.md`, dates before 1950, lone surrogates, and a `pathlen` that isn't a safe integer).
- **Forced** by `forceOpenSSL`.
- **Unexpected errors** in the native path, so a bug there doesn't stop issuance.

A refusal of the request itself (`SignerError`: wrong passphrase or PIN, a token or KMS key that isn't the CA's, a CSR whose signature doesn't verify, a subject OpenSSL would refuse) doesn't fall back, because OpenSSL refuses it too. Fallback reasons never contain keys, passphrases, PINs or CSRs. Requests that fall back get node-openssl-cert2's old subject and date behaviour (ADR 0002), and, with node-openssl-cert2 0.7.42 or older, a non-critical subjectAltName on an empty subject (see Empty subjects).

### Permanent identifier SANs

`extensions.SANs.permanentIdentifier: ['<value>', …]` adds each value as an RFC 4043 permanent identifier: an otherName `1.3.6.1.5.5.7.8.3` whose value is `SEQUENCE { identifierValue UTF8String }` with the assigner left out (device enrollment uses the device's serial number). Values are trimmed and encoded as UTF-8 once, as node-openssl-cert2 writes them (since 0.7.41), unlike `msUPN` otherNames, which keep OpenSSL's re-encoding. An empty value is refused. Like every SAN type, they come in the order of the `SANs` keys (since 0.4.3).

### Empty subjects

With an empty subject (`subject` null, false, `[]` or `{}`, values that are all empty, or no `subject` option and a CSR without one), the subjectAltName extension is marked critical, as RFC 5280 4.2.1.6 requires (since 0.5.1). Certificates with a subject keep it non-critical. This is an intended difference from node-openssl-cert2 0.7.42 and older, which issue it non-critical (and refuse `subject: {}`); it lasts until the pinned node-openssl-cert2 has the same fix (0.7.43). Until then, shadow mode reports these certificates as `differ` in `extension 2.5.29.17`, and a request that falls back to OpenSSL gets a non-critical subjectAltName (ADR 0004).

### Final certificates for CT precertificates

`signFinalCertificate` builds the final certificate for a precertificate the CA signed. It takes the precertificate, the CT logs' SCT list and the CA's key, and returns the precertificate's TBS with the poison extension replaced by the SCT list, every other byte copied, signed again (ADR 0006). The serial and dates stay the precertificate's, so the embedded SCTs verify.

```js
const { createSigner } = require('node-pki-signer');
const signer = createSigner({ onFallback });

const { data, serial, backend } = await signer.signFinalCertificate({
  precertificate, // PEM, with the critical poison extension
  sctList, // the extension value: the DER OCTET STRING around the TLS-encoded SCT list
  ca, // the CA certificate, PEM
  key, password, // or pkcs11, or kms, as for caSignCSR
});
```

To sign it some other way, pass `signer: { backend, sign(tbs, { name, hash }) }` instead of the key: it returns the signature value over the TBS (`hash` is undefined for ML-DSA and SLH-DSA). pkiaas does this with native signing off, through node-openssl-cert2's `x509.signTBS`, since this library never writes a key to a file (ADR 0006 amendment). The signature is still checked against the CA's key before it is used, the allowlist, `backends` and `forceOpenSSL` don't apply to it, and any failure of the signer is a `SignerError` at step `sign with <backend>`.

It refuses (`SignerError`, `err.step` names the step) a precertificate the CA's key didn't sign or that isn't DER, a missing or non-critical poison, an SCT list already present, and an SCT list that isn't a DER OCTET STRING around a non-empty TLS list. It has no OpenSSL fallback: `forceOpenSSL` sends the signature to the `openssl` backends, and an algorithm no allowed backend signs (RSA-PSS, Ed25519, ML-DSA on PKCS#11) is an `UnsupportedError`.

### Checking a CSR before it is signed

`verifyCSR(pem)` checks a CSR's self-signature the way signing does, so a caller can refuse a bad request before it reaches signing (for example when it is submitted). It accepts any CSR `version` (ADR 0005), unlike `openssl req -verify` in OpenSSL 3.4 and later, and otherwise refuses what `-verify` refuses, including a signature BIT STRING with unused bits (since 0.3.10).

```js
const { verifyCSR, UnsupportedError } = require('node-pki-signer');

try {
  await verifyCSR(csr);
  // the signature verifies with the CSR's key
} catch (err) {
  if (err instanceof UnsupportedError) {
    // a key or signature algorithm it can't check (e.g. RSA-PSS): ask OpenSSL
  } else {
    // SignerError: err.step is 'parse CSR' (not a request) or 'verify CSR signature' (doesn't verify)
  }
}
```

`csrPublicKeyInfo(pem)` checks the self-signature the same way and returns the CSR's SubjectPublicKeyInfo as DER bytes (a `Uint8Array`), exactly as the request holds them, for a caller that compares the requester's key with another, such as an attested key (since 0.4.3). It rejects as `verifyCSR` does, and with a `SignerError` at step `read CSR public key` when the key's bytes aren't the DER the signature was checked with (a BER length, unused bits, extra fields), since those bytes could stand for another key.

### Parsing certificates and CSRs

`parseCertificate(pem)` and `parseCSR(pem)` return what node-openssl-cert2's `x509.parse` and `csr.parse` return in `data` (0.7.41: `extensions`, `subject`, `subjectList`, `attributes`, `unrecognized`), without an `openssl` process (since 0.5.0, ADR 0007). They are synchronous. Extensions node-openssl-cert2 doesn't return come back in `unrecognized.extensions` as `{oid, critical, der}`, the value's DER in hex. `parseCSR` doesn't check the CSR's signature; `verifyCSR` does.

```js
const { parseCSR, SignerError } = require('node-pki-signer');

try {
  const { extensions, subject, attributes, unrecognized } = parseCSR(csr);
} catch (err) {
  // SignerError: err.step is 'parse CSR' ('parse certificate' for parseCertificate): no PEM of that kind, or DER
  // that can't be read
}
```
