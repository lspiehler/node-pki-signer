// Signs a CSR natively: the same certificate `openssl ca` issues through node-openssl-cert2's
// x509.CASignCSR (ADR 0001), apart from the intended differences in ADR 0002.
import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import {
  AuthorityKeyIdentifier,
  Certificate,
  Extension,
  Extensions,
  KeyIdentifier,
  SubjectKeyIdentifier,
  TBSCertificate,
  Validity,
  Version,
  id_ce_authorityKeyIdentifier,
  id_ce_subjectKeyIdentifier,
} from '@peculiar/asn1-x509';
import * as asn1js from 'asn1js';
import { X509Certificate, createHash, createPublicKey, randomBytes, verify, type KeyObject } from 'node:crypto';
import { promisify } from 'node:util';
import { algorithmIdentifier, verifyHash } from './algorithms.ts';
import { SignerError, UnsupportedError } from './errors.ts';
import { readChildren, readTlv } from './der.ts';
import { buildExtensions } from './extensions.ts';
import { selectKey, type KeySettings } from './keys.ts';
import type { SignParams, SignResult } from './options.ts';
import type { SigningKey } from './signing-key.ts';
import { buildSubject, orderSubject } from './subject.ts';

const verifyAsync = promisify(verify);

const day = 24 * 60 * 60 * 1000;

export function pemToDER(pem: string, label: string, step: string): Uint8Array {
  const match = new RegExp(`-----BEGIN ${label}-----([^-]+)-----END ${label}-----`).exec(pem);
  if (!match?.[1]) throw new SignerError(step, `no ${label} PEM`);
  return new Uint8Array(Buffer.from(match[1], 'base64'));
}

export function derToPEM(der: ArrayBuffer | Uint8Array, label: string): string {
  const lines =
    Buffer.from(asBytes(der))
      .toString('base64')
      .match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

const asBytes = (a: ArrayBuffer | Uint8Array) => (a instanceof Uint8Array ? a : new Uint8Array(a));
export const equal = (a: ArrayBuffer | Uint8Array, b: ArrayBuffer | Uint8Array) =>
  Buffer.from(asBytes(a)).equals(asBytes(b));

// the signature BIT STRING's unused-bits count, which @peculiar's BitString drops; OpenSSL's verify refuses anything
// but 0 ("invalid bit string bits left")
function signatureBitsLeft(der: Uint8Array): number | undefined {
  const parsed = asn1js.fromBER(der);
  const signature = parsed.result instanceof asn1js.Sequence ? parsed.result.valueBlock.value[2] : undefined;
  return signature instanceof asn1js.BitString ? signature.valueBlock.unusedBits : undefined;
}

async function parseCSR(pem: string) {
  let csr: CertificationRequest;
  let der: Uint8Array;
  try {
    der = pemToDER(pem, '(?:NEW )?CERTIFICATE REQUEST', 'parse CSR');
    csr = AsnConvert.parse(der, CertificationRequest);
  } catch (err) {
    if (err instanceof SignerError) throw err;
    throw new SignerError('parse CSR', 'not a certificate request');
  }
  const info = csr.certificationRequestInfo;
  const raw = csr.certificationRequestInfoRaw;
  if (!raw) throw new SignerError('parse CSR', 'no certification request info');
  if (signatureBitsLeft(der) !== 0) throw new SignerError('verify CSR signature', 'the signature has unused bits');
  // `openssl ca` refuses a request whose self-signature doesn't verify
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({
      key: Buffer.from(AsnConvert.serialize(info.subjectPKInfo)),
      format: 'der',
      type: 'spki',
    });
  } catch (err) {
    throw new UnsupportedError('verify CSR signature', err instanceof Error ? err.message : String(err));
  }
  const hash = verifyHash(csr.signatureAlgorithm.algorithm, publicKey);
  let verified: boolean;
  try {
    verified = await verifyAsync(hash, new Uint8Array(raw), publicKey, new Uint8Array(csr.signature));
  } catch (err) {
    throw new UnsupportedError('verify CSR signature', err instanceof Error ? err.message : String(err));
  }
  if (!verified) throw new SignerError('verify CSR signature', 'the signature does not match the request');
  return info;
}

/**
 * Checks a CSR's self-signature as signing does, whatever its version (ADR 0005), so a caller can check a request
 * before it is signed. Resolves when the signature verifies with the CSR's key. Rejects with a SignerError at
 * 'parse CSR' (not a certificate request) or 'verify CSR signature' (the signature doesn't verify), or with an
 * UnsupportedError at 'verify CSR signature' for a key or signature algorithm it can't check (e.g. RSA-PSS), which
 * OpenSSL may. Errors never quote the CSR.
 */
export async function verifyCSR(pem: string): Promise<void> {
  await parseCSR(pem);
}

/**
 * The CSR's SubjectPublicKeyInfo, as DER bytes exactly as the request holds them, after its self-signature is checked
 * as verifyCSR checks it, so the key is one the requester holds (e.g. to compare with an attested key). Rejects as
 * verifyCSR does, or with a SignerError at 'read CSR public key'. Errors never quote the CSR.
 */
export async function csrPublicKeyInfo(pem: string): Promise<Uint8Array> {
  const info = await parseCSR(pem);
  const step = 'read CSR public key';
  const der = pemToDER(pem, '(?:NEW )?CERTIFICATE REQUEST', step);
  // CertificationRequest { certificationRequestInfo { version, subject, subjectPKInfo, attributes }, ... }
  const [request] = readChildren(der, readTlv(der, 0, der.length, step), step);
  const spki = request ? readChildren(der, request, step)[2] : undefined;
  if (!spki) throw new SignerError(step, 'no subject public key info');
  const bytes = der.slice(spki.start, spki.end);
  // the signature was checked with the key as @peculiar re-encodes it; bytes that differ from that (BER lengths,
  // unused bits, trailing fields) could be another key, so only the verified encoding is returned
  if (!equal(bytes, AsnConvert.serialize(info.subjectPKInfo))) {
    throw new SignerError(step, 'the subject public key info is not DER');
  }
  return bytes;
}

// the issuer's subject, which must re-encode to its exact bytes, and its key identifier
function parseIssuer(pem: string) {
  let x509: X509Certificate;
  let certificate: Certificate;
  try {
    x509 = new X509Certificate(pem);
    certificate = AsnConvert.parse(x509.raw, Certificate);
  } catch {
    throw new SignerError('parse CA certificate', 'not a certificate');
  }
  const tbs = certificate.tbsCertificate;
  const children = (block: asn1js.AsnType | undefined) => (block?.valueBlock as { value?: asn1js.AsnType[] }).value;
  const tbsFields = children(children(asn1js.fromBER(new Uint8Array(x509.raw)).result)?.[0]);
  // version [0], serialNumber, signature, issuer, validity, subject
  const subjectRaw = tbsFields?.[tbsFields[0]?.idBlock.tagClass === 3 ? 5 : 4]?.valueBeforeDecodeView;
  if (!subjectRaw || !equal(AsnConvert.serialize(tbs.subject), subjectRaw)) {
    throw new UnsupportedError('parse CA certificate', "the CA's subject doesn't re-encode exactly");
  }
  const ski = tbs.extensions?.find((e) => e.extnID === id_ce_subjectKeyIdentifier);
  // `authorityKeyIdentifier = keyid:always` needs the CA's own key identifier
  if (!ski) throw new UnsupportedError('parse CA certificate', 'the CA has no subject key identifier');
  const keyIdentifier = AsnConvert.parse(ski.extnValue, SubjectKeyIdentifier);
  return { subject: tbs.subject, keyIdentifier, publicKey: x509.publicKey };
}

function date(value: unknown, name: string): Date {
  const parsed = value === undefined ? new Date() : new Date(value as string);
  // GeneralizedTime has four-digit years, and `openssl ca` refuses dates it can't write
  const year = parsed.getUTCFullYear();
  if (Number.isNaN(year) || year < 0 || year > 9999) throw new SignerError('build TBS', `invalid ${name}`);
  // RFC 5280 writes years before 1950 as GeneralizedTime, which @peculiar/asn1-x509 only does from 2050
  if (year < 1950) throw new UnsupportedError('build TBS', `${name} before 1950`);
  // OpenSSL takes whole seconds, always as UTC (ADR 0002)
  return new Date(Math.floor(parsed.getTime() / 1000) * 1000);
}

/** A random positive serial of up to 159 bits, as `openssl ca -create_serial` draws it: DER content and hex. */
function randomSerial(): { content: ArrayBuffer; hex: string } {
  for (;;) {
    const bytes = randomBytes(20);
    bytes[0] = (bytes[0] ?? 0) & 0x7f;
    const start = bytes.findIndex((b) => b !== 0);
    if (start < 0) continue;
    const magnitude = bytes.subarray(start);
    const content = (magnitude[0] ?? 0) & 0x80 ? Buffer.concat([Buffer.from([0]), magnitude]) : magnitude;
    return { content: new Uint8Array(content).buffer, hex: magnitude.toString('hex').toUpperCase() };
  }
}

/**
 * Signs to-be-signed bytes with `key` for the signature algorithm `oid`. A token, KMS or openssl signs with a key we
 * never see, so the signature is checked against the CA's public key (ADR 0003).
 */
export async function signChecked(
  tbsDER: Uint8Array,
  oid: string,
  key: SigningKey,
  issuerKey: KeyObject,
): Promise<Uint8Array> {
  const signature = await key.sign(tbsDER);
  if (key.backend !== 'software') {
    let verified: boolean;
    try {
      verified = await verifyAsync(verifyHash(oid), tbsDER, issuerKey, signature);
    } catch (err) {
      throw new SignerError('verify signature', err instanceof Error ? err.message : String(err));
    }
    if (!verified) {
      throw new SignerError('verify signature', `the ${key.backend} key doesn't match the CA certificate`);
    }
  }
  return signature;
}

/** Signs a TBS certificate with `key` and returns the certificate DER. */
async function signTBS(tbs: TBSCertificate, key: SigningKey, issuerKey: KeyObject): Promise<ArrayBuffer> {
  const tbsDER = AsnConvert.serialize(tbs);
  const signature = await signChecked(new Uint8Array(tbsDER), tbs.signature.algorithm, key, issuerKey);
  return AsnConvert.serialize(
    new Certificate({
      tbsCertificate: tbs,
      signatureAlgorithm: tbs.signature,
      signatureValue: new Uint8Array(signature).buffer,
    }),
  );
}

export type NativeSettings = KeySettings;

type CSRInfo = Awaited<ReturnType<typeof parseCSR>>;
type Issuer = ReturnType<typeof parseIssuer>;

/** Parses and checks the CSR and the CA certificate. */
export async function parseRequest(params: SignParams): Promise<{ info: CSRInfo; issuer: Issuer }> {
  return { info: await parseCSR(params.csr), issuer: parseIssuer(params.ca) };
}

/** The validity from the options: startdate to enddate, or `days` from now without a startdate. */
export function validity(options: SignParams['options']): Validity {
  // `openssl ca` refuses -days 0 or less
  if (!options.startdate && options.days !== undefined && !(options.days > 0)) {
    throw new SignerError('build TBS', 'days must be more than 0');
  }
  // node-openssl-cert2 (0.7.45) refuses a startdate without an enddate, which would end the certificate as it starts
  if (options.startdate && !options.enddate) throw new SignerError('build TBS', 'startdate needs an enddate');
  const startdate = options.startdate ? date(options.startdate, 'startdate') : date(undefined, 'startdate');
  const enddate = options.startdate
    ? date(options.enddate, 'enddate')
    : date(startdate.getTime() + (options.days ?? 365) * day, 'enddate');
  // and an enddate that isn't after the startdate, in whole seconds, as the certificate gets them
  if (options.startdate && enddate.getTime() <= startdate.getTime())
    throw new SignerError('build TBS', 'enddate must be after startdate');
  return new Validity({ notBefore: startdate, notAfter: enddate });
}

// node-openssl-cert2 refuses a control character anywhere in the subject or extensions (a line break would
// start a new openssl.cnf line); returns the path of the first string that has one, like its message
function findControlCharacter(value: unknown, path: string): string | undefined {
  // eslint-disable-next-line no-control-regex
  if (typeof value === 'string') return /[\x00-\x1f\x7f]/.test(value) ? path : undefined;
  if (value && typeof value === 'object' && !(value instanceof Date)) {
    for (const [key, item] of Object.entries(value)) {
      const found = findControlCharacter(key, path) ?? findControlCharacter(item, `${path}.${key}`);
      if (found) return found;
    }
  }
  return undefined;
}

/** The TBS certificate `openssl ca` would build for this request, with the given serial and validity. */
export function buildTBS(
  params: SignParams,
  { info, issuer }: { info: CSRInfo; issuer: Issuer },
  algorithm: string,
  serial: ArrayBuffer,
  dates: Validity,
): TBSCertificate {
  const options = params.options;
  const invalid = findControlCharacter({ subject: options.subject, extensions: options.extensions }, 'options');
  if (invalid) throw new SignerError('build TBS', `control character in ${invalid}`);
  // the subject is forced from the options when they have one (`-subj`); the CSR's extensions are never copied
  const subject = Object.hasOwn(options, 'subject')
    ? buildSubject(options.subject, options.preserveDN === true)
    : orderSubject(info.subject, options.preserveDN === true);
  const spki = info.subjectPKInfo;
  const subjectKeyIdentifier = createHash('sha1').update(new Uint8Array(spki.subjectPublicKey)).digest();
  const extensions = [
    new Extension({
      extnID: id_ce_subjectKeyIdentifier,
      critical: false,
      extnValue: new OctetString(AsnConvert.serialize(new SubjectKeyIdentifier(subjectKeyIdentifier))),
    }),
    new Extension({
      extnID: id_ce_authorityKeyIdentifier,
      critical: false,
      extnValue: new OctetString(
        AsnConvert.serialize(new AuthorityKeyIdentifier({ keyIdentifier: new KeyIdentifier(issuer.keyIdentifier) })),
      ),
    }),
    ...buildExtensions(options.extensions, subject.length === 0),
  ].reduce<Extension[]>(
    // `openssl ca` adds extensions with X509V3_CTX_REPLACE: a later one with the same OID removes the earlier one
    (kept, ext) => [...kept.filter((earlier) => earlier.extnID !== ext.extnID), ext],
    [],
  );

  try {
    return new TBSCertificate({
      version: Version.v3,
      serialNumber: serial,
      signature: algorithmIdentifier(algorithm),
      issuer: issuer.subject,
      validity: dates,
      subject,
      subjectPublicKeyInfo: spki,
      extensions: new Extensions(extensions),
    });
  } catch (err) {
    if (err instanceof SignerError) throw err;
    throw new SignerError('build TBS', err instanceof Error ? err.message : String(err));
  }
}

/**
 * Signs a CSR with a CA, taking the same parameters as node-openssl-cert2's x509.CASignCSR and
 * returning its `data` and `serial`. Throws UnsupportedError for what must go to OpenSSL instead.
 */
export async function caSignCSR(params: SignParams, settings: NativeSettings = {}): Promise<SignResult> {
  const request = await parseRequest(params);
  const { issuer } = request;
  const key = await selectKey(params, issuer.publicKey, settings);
  const caPublicKey = issuer.publicKey.export({ type: 'spki', format: 'der' });
  if (!equal(await key.publicKey(), caPublicKey)) {
    throw new SignerError('load CA key', "the CA certificate and private key don't match");
  }
  const dates = validity(params.options);
  const serial = randomSerial();
  const tbs = buildTBS(params, request, key.algorithm, serial.content, dates);
  return { data: derToPEM(await signTBS(tbs, key, issuer.publicKey), 'CERTIFICATE'), serial: serial.hex };
}
