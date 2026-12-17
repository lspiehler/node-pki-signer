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

- **Not supported natively** (`UnsupportedError`): hashes and key types outside the allowlist, libkmsp11 keys without `kms.keyVersion`, a missing pkcs11js or @google-cloud/kms, a CA certificate the library can't re-encode exactly, a CSR subject issued without a `subject` option that holds a value sent as a SEQUENCE, or with `preserveDN` isn't DER (since 0.5.4), and values its ASN.1 libraries can't encode (see `docs/upstream-issues.md`, dates before 1950, lone surrogates, and a `pathlen` that isn't a safe integer).
- **Forced** by `forceOpenSSL`.
- **Unexpected errors** in the native path, so a bug there doesn't stop issuance.

A refusal of the request itself (`SignerError`: wrong passphrase or PIN, a token or KMS key that isn't the CA's, a CSR whose signature doesn't verify, a subject OpenSSL would refuse, `customOIDs` and dates node-openssl-cert2 0.7.45 refuses, since 0.5.3) doesn't fall back, because OpenSSL refuses it too. Fallback reasons never contain keys, passphrases, PINs or CSRs. Requests that fall back get node-openssl-cert2's old subject and date behaviour (ADR 0002).

### Permanent identifier SANs

`extensions.SANs.permanentIdentifier: ['<value>', …]` adds each value as an RFC 4043 permanent identifier: an otherName `1.3.6.1.5.5.7.8.3` whose value is `SEQUENCE { identifierValue UTF8String }` with the assigner left out (device enrollment uses the device's serial number). Values are trimmed and encoded as UTF-8 once, as node-openssl-cert2 writes them (since 0.7.41), unlike `msUPN` otherNames, which keep OpenSSL's re-encoding. An empty value is refused. Like every SAN type, they come in the order of the `SANs` keys (since 0.4.3).

### Certificate policies

`extensions.policies: [{policyIdentifier, CPS, userNotice}, …]` adds one PolicyInformation per entry with a `policyIdentifier`, as node-openssl-cert2 writes them. `CPS` is a URL or a list of URLs. `userNotice` is a list of `{explicitText, organization, noticeNumbers}` (RFC 5280 4.2.1.4), signed natively since 0.5.6:

- **Order:** each policy's CPS qualifiers come first, then its user notices in the order given, whatever the key order.
- **Empty values:** an empty or missing `explicitText`, `organization` or `noticeNumbers` is left out. A notice with none of them is an empty UserNotice.
- **organization:** an IA5String of the whole text.
- **explicitText:** a VisibleString, unless the text before the first colon is `UTF8` or `UTF8String`, which makes it a UTF8String. That prefix is cut off, and so are `VISIBLE` and `VISIBLESTRING` (still a VisibleString). Any other text before a colon is kept, and so is a prefix in other letter case (e.g. `utf8:`).
- **Bytes and length:** values are copied byte for byte, as OpenSSL 3.5 copies them, so non-ASCII text without a `UTF8:` prefix is UTF-8 bytes in a VisibleString. RFC 5280's limit of 200 characters isn't checked (OpenSSL doesn't check it either); callers should prefix and limit text themselves.
- **noticeNumbers:** an organization without `noticeNumbers` is issued with an empty list of numbers, as OpenSSL does.

```js
options.extensions = {
  policies: [{ policyIdentifier: '2.23.140.1.2.1', CPS: ['https://example.com/cps'],
    userNotice: [{ explicitText: 'UTF8:Relying party terms apply', organization: 'Example Org', noticeNumbers: [1] }] }],
};
```

Refused (`SignerError`, step `build extensions`):
- an empty `noticeNumbers` list (OpenSSL refuses it)
- `noticeNumbers` that is set but isn't a list, and a `null` or `undefined` notice (node-openssl-cert2's config writer fails on them, also on a policy left out for having no identifier)

Left to OpenSSL (`UnsupportedError`):
- `noticeNumbers` without an organization: OpenSSL 3.5 then issues an invalid organization encoding instead of refusing it.
- `BMP:` and `BMPSTRING:` text: OpenSSL copies UTF-8 bytes into a BMPString.
- numbers that aren't safe integers: OpenSSL signs some, such as `'0x10'` or `2 ** 53`, and refuses others, such as `1.5` or `1e21`.
- a lone surrogate after a `UTF8:` prefix. Elsewhere it is issued as U+FFFD, as node-openssl-cert2 writes it.
- values that aren't strings, and notices or a `userNotice` of another shape.

### Empty subjects

With an empty subject (`subject` null, false, `[]` or `{}`, values that are all empty, or no `subject` option and a CSR without a subject or whose subject has only attributes outside the signing policy, without `preserveDN`), the subjectAltName extension is marked critical, as RFC 5280 4.2.1.6 requires (since 0.5.1). Certificates with a subject keep it non-critical. node-openssl-cert2 does the same since 0.7.43, so requests that fall back get the same flag. Shadow mode still reports `differ` in `extension 2.5.29.17` for certificates issued by node-openssl-cert2 0.7.42 or older, and for templates with nested subject arrays, whose subject only the native signer issues in full (ADR 0002, ADR 0004).

`extensions.SANs.critical` sets the flag yourself, as `keyUsage`'s `critical` does: `true` makes the subjectAltName critical and `false` non-critical, whatever the subject (since 0.5.2, as node-openssl-cert2 0.7.44). Left out, the flag is automatic as above. **`false` with an empty subject breaks RFC 5280 4.2.1.6**, which requires the subjectAltName to be critical then; it is allowed so a caller can issue such a certificate on purpose. `critical` is a setting, not a name type: SANs with only `critical` and no names add no subjectAltName, as empty SANs don't. A value that isn't `true` or `false` (e.g. `'true'`, `1`, `null`) is refused (`SignerError`, step `build extensions`). node-openssl-cert2 takes the same option since 0.7.44 (this release pins 0.7.46), so requests that fall back get the same flag.

```js
options.extensions = { SANs: { critical: true, DNS: ['example.com'] } };
```

Known gap: `parseCertificate` and `parseCSR`, like node-openssl-cert2's `x509.parse` and `csr.parse`, don't return the flag. `extensions.SANs` is a map of name types (`DNS`, `IP`, …) with no place for properties of the extension itself, so parsed SANs never carry `critical`. A renewal that copies parsed SANs into new options therefore gets the automatic flag: an empty subject stays critical, but an explicit `critical: true` on a subject with a value, or `critical: false` on an empty subject, isn't carried over; set it again in the new options. This is a known limitation of the parse data structures, to revisit if the libraries' structures are ever redesigned to mirror the ASN.1 (extensions as `{critical, value}`, SANs as typed GeneralNames).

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

`csrPublicKeyInfo(pem)` checks the self-signature the same way and returns the CSR's SubjectPublicKeyInfo as DER bytes (a `Uint8Array`), for a caller that compares the requester's key with another, such as an attested key (since 0.4.3). Since 0.5.4 these are the bytes of the key as OpenSSL encodes it, as a certificate signed from the CSR carries it, not the bytes the request sent: a request sent as BER, or an RSA key whose parameters aren't NULL, gives the same DER as `openssl req -pubkey` (before, such key info was refused or returned as sent). It rejects as `verifyCSR` does; unused bits in the key's BIT STRING are cleared, as OpenSSL clears them, so such a key no longer matches the signature.

### Parsing certificates and CSRs

`parseCertificate(pem)` and `parseCSR(pem)` return what node-openssl-cert2's `x509.parse` and `csr.parse` return in `data` (0.7.41: `extensions`, `subject`, `subjectList`, `attributes`, `unrecognized`), without an `openssl` process (since 0.5.0, ADR 0007). They are synchronous. Extensions node-openssl-cert2 doesn't return come back in `unrecognized.extensions` as `{oid, critical, der}`, the value's DER in hex. Parsed SANs don't carry the subjectAltName's critical flag (see below). `parseCSR` doesn't check the CSR's signature; `verifyCSR` does. Since 0.5.4 every function here reads its input as OpenSSL 3.5 does: the PEM as `openssl req` (CSRs) and `openssl x509` (certificates) read it from standard input, and BER (indefinite and long lengths, strings sent in pieces) where OpenSSL's decoder takes it. What OpenSSL refuses is refused; ADR 0007 lists the few known differences (an encrypted certificate block, a Microsoft key blob header, input over the DER reader's limits, DER that isn't ASCII).

```js
const { parseCSR, SignerError } = require('node-pki-signer');

try {
  const { extensions, subject, attributes, unrecognized } = parseCSR(csr);
} catch (err) {
  // SignerError: err.step is 'parse CSR' ('parse certificate' for parseCertificate): no PEM of that kind, or DER
  // that can't be read
}
```
