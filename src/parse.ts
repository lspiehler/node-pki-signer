// Native certificate and CSR parsing (ADR 0007): the same result as node-openssl-cert2 0.7.41's x509.parse and
// csr.parse, without an openssl process. node-openssl-cert2 reads OpenSSL's -text output, so where that reading has
// quirks (a value cut at ':', a short serial read from the next line), this builds the same text and reads it the
// same way. Extensions are in parse-extensions.ts.
import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate, Extensions, type AlgorithmIdentifier, type SubjectPublicKeyInfo } from '@peculiar/asn1-x509';
import { createHash, createPublicKey } from 'node:crypto';
import { encodeTlv, integerValue, isMinimalInteger, readChildren, readOid, readTlv, tlvBytes } from './der.ts';
import { SignerError } from './errors.ts';
import { OPENSSL_CURVE_BITS } from './openssl-objects.ts';
import { objectName, printName, readName, shortName, type NameEntry } from './openssl-text.ts';
import { readExtensions, type ParsedExtensions, type RawExtension, type Unrecognized } from './parse-extensions.ts';
import { subjectAttributeName } from './subject.ts';

export type { ParsedExtensions, Unrecognized, UnrecognizedExtension, UnrecognizedSAN } from './parse-extensions.ts';

/** One subject attribute, in the order it is encoded. */
export interface ParsedName {
  type: string;
  value: string;
}

/** What node-openssl-cert2 read from OpenSSL's text, under the labels it printed. */
export interface ParsedAttributes {
  'Serial Number'?: string;
  'Signature Algorithm'?: string;
  Issuer?: string;
  'Not Before'?: Date;
  'Not After'?: Date;
  'Subject String'?: string;
  'Public Key Algorithm'?: string;
  'Public-Key'?: string;
  challengePassword?: string;
  Thumbprint?: string;
}

/** The `data` of node-openssl-cert2's x509.parse and csr.parse. */
export interface ParseResult {
  extensions: ParsedExtensions | null;
  subject: Record<string, string | string[]> | null;
  subjectList: ParsedName[] | null;
  attributes: ParsedAttributes;
  /** names and extensions that can't be returned in `extensions`, with their DER; absent when there are none */
  unrecognized?: Unrecognized;
}

// the step named in errors from reading the DER, which parsePEM puts in its message
const READ_STEP = 'read DER';
const EXTENSION_REQUEST_OIDS = ['1.2.840.113549.1.9.14', '1.3.6.1.4.1.311.2.1.14'];
const CHALLENGE_PASSWORD_OID = '1.2.840.113549.1.9.7';

/** What is parsed: its step name in errors, the PEM labels OpenSSL reads it from, and what fixes an unreadable one. */
interface Kind {
  step: string;
  name: string;
  labels: RegExp;
  pemLabel: string;
  fix: string;
}

const CERTIFICATE: Kind = {
  step: 'parse certificate',
  name: 'certificate',
  labels: /^(X509 |TRUSTED )?CERTIFICATE$/,
  pemLabel: 'CERTIFICATE',
  fix: 'it is damaged or not a certificate; get a fresh copy from its issuer',
};

const CSR: Kind = {
  step: 'parse CSR',
  name: 'CSR',
  labels: /^(NEW )?CERTIFICATE REQUEST$/,
  pemLabel: 'CERTIFICATE REQUEST',
  fix: 'it is damaged or not a CSR; create a new one',
};

/** The DER of the first PEM block OpenSSL reads, which skips blocks with other labels. */
function pemBlock(pem: string, kind: Kind): Uint8Array {
  const blocks = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  for (let match = blocks.exec(pem); match; match = blocks.exec(pem)) {
    if (kind.labels.test(match[1] ?? '')) return new Uint8Array(Buffer.from(match[2] ?? '', 'base64'));
  }
  throw new SignerError(
    kind.step,
    `no ${kind.name} found: pass the ${kind.name} in PEM form (-----BEGIN ${kind.pemLabel}-----)`,
  );
}

/** Reads the first PEM block of `kind` in `pem`; any failure is one SignerError that says why and what to do. */
function parsePEM(pem: string, kind: Kind, read: (der: Uint8Array) => ParseResult): ParseResult {
  const der = pemBlock(pem, kind);
  try {
    // up to the end of the outer SEQUENCE: a trusted certificate's trust settings follow it
    return read(der.subarray(0, readTlv(der, 0, der.length, READ_STEP).end));
  } catch (err) {
    throw new SignerError(kind.step, `the ${kind.name} can't be read (${(err as Error).message}): ${kind.fix}`, {
      cause: err,
    });
  }
}

// node-openssl-cert2's getAttributes: the text after `<label>:` up to the next ':', trimmed, escapes removed
function attributeText(printed: string): string {
  const text = printed.split(':')[0]?.trim() ?? '';
  return text.replace(/\\([0-9A-Fa-f]{2}|[\s\S])/g, (_, escaped: string) =>
    escaped.length === 2 ? String.fromCharCode(parseInt(escaped, 16)) : escaped,
  );
}

function subjectOf(entries: NameEntry[]): Pick<ParseResult, 'subject' | 'subjectList'> {
  if (!entries.length) return { subject: null, subjectList: null };
  const subjectList = entries.map(({ oid, value }) => ({ type: subjectAttributeName(oid) ?? shortName(oid), value }));
  const grouped = new Map<string, string[]>();
  for (const { type, value } of subjectList) grouped.set(type, [...(grouped.get(type) ?? []), value]);
  const subject = Object.fromEntries(
    [...grouped].map(([type, values]) => [type, values.length === 1 ? values[0] : values]),
  );
  return { subject: subject as Record<string, string | string[]>, subjectList };
}

// --- public key, serial, time ---

const EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const DH_PUBLIC_KEYS = new Set(['1.2.840.113549.1.3.1', '1.2.840.10046.2.1']);

/** The bits in the INTEGER at `index` of an algorithm's parameters (a SEQUENCE), or '' if there is none. */
function parameterBits(parameters: ArrayBuffer | null | undefined, index: number): string {
  if (!parameters) return '';
  const der = new Uint8Array(parameters);
  const tlv = readTlv(der, 0, der.length, READ_STEP);
  const field = tlv.tag === 0x30 ? readChildren(der, tlv, READ_STEP)[index] : undefined;
  if (field?.tag !== 0x02) return '';
  return String(integerValue(der.subarray(field.contentStart, field.end)).toString(2).length);
}

/** An EC key's size as OpenSSL prints it, the bits in its curve's order: from the named curve, else from explicit
 * parameters (ECParameters' fifth field). */
function curveBits(parameters: ArrayBuffer | null | undefined): string {
  if (!parameters) return '';
  const der = new Uint8Array(parameters);
  const tlv = readTlv(der, 0, der.length, READ_STEP);
  if (tlv.tag === 0x06) return String(OPENSSL_CURVE_BITS[shortName(readOid(der, tlv, READ_STEP))] ?? '');
  return parameterBits(parameters, 4);
}

/**
 * The key size OpenSSL prints: for RSA and DSA keys the modulus, for EC keys the curve's order, for DH keys the prime;
 * for the rest the line is `<type> Public-Key:`, with no size. Undefined when OpenSSL can't load the key, so prints no
 * such line.
 */
function publicKeyBits(spki: SubjectPublicKeyInfo): string | undefined {
  let key;
  try {
    key = createPublicKey({ key: Buffer.from(AsnConvert.serialize(spki)), format: 'der', type: 'spki' });
  } catch {
    return undefined;
  }
  const { algorithm, parameters } = spki.algorithm;
  if (algorithm === EC_PUBLIC_KEY) return curveBits(parameters);
  if (DH_PUBLIC_KEYS.has(algorithm)) return parameterBits(parameters, 0);
  const bits = key.asymmetricKeyDetails?.modulusLength;
  return bits === undefined ? '' : String(bits);
}

/** The text after "Serial Number:" as node-openssl-cert2 read it: the next line, which for serials OpenSSL prints on
 * the same line (those that fit in a signed 64-bit number) is the signature algorithm's. */
function serialText(serial: Uint8Array, signatureAlgorithm: string): string {
  // OpenSSL refuses a certificate whose serial isn't DER
  if (!isMinimalInteger(serial)) throw new SignerError(READ_STEP, 'the serial number is not a DER INTEGER');
  const value = integerValue(serial);
  const negative = value < 0n;
  const magnitude = negative ? -value : value;
  if (magnitude <= (negative ? 1n << 63n : (1n << 63n) - 1n)) return `Signature Algorithm: ${signatureAlgorithm}`;
  const hex = magnitude.toString(16);
  const bytes = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  return `${negative ? '(Negative)' : ''}${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(':')}`;
}

const algorithmText = (algorithm: AlgorithmIdentifier) => objectName(algorithm.algorithm);

// SHA-1 over the certificate as OpenSSL re-encodes it: the to-be-signed part as received, the lengths of the
// certificate, its signature algorithm and its signature in their shortest form
function thumbprint(der: Uint8Array): string {
  const outer = readTlv(der, 0, der.length, READ_STEP);
  const parts = readChildren(der, outer, READ_STEP).map((part, i) =>
    i === 0 ? tlvBytes(der, part) : encodeTlv(part.tag, der.subarray(part.contentStart, part.end)),
  );
  return (
    createHash('sha1')
      .update(encodeTlv(0x30, ...parts))
      .digest('hex')
      .toUpperCase()
      .match(/../g)
      ?.join(':') ?? ''
  );
}

const rawExtensions = (extensions: Extensions | undefined): RawExtension[] =>
  (extensions ?? []).map((extension) => ({
    oid: extension.extnID,
    critical: extension.critical,
    value: new Uint8Array(extension.extnValue.buffer),
  }));

const withUnrecognized = (result: ParseResult, unrecognized: Unrecognized | undefined): ParseResult =>
  unrecognized ? { ...result, unrecognized } : result;

function readCertificate(der: Uint8Array): ParseResult {
  const certificate = AsnConvert.parse(der, Certificate);
  const tbs = certificate.tbsCertificate;
  const [tbsTlv] = readChildren(der, readTlv(der, 0, der.length, READ_STEP), READ_STEP);
  const fields = tbsTlv ? readChildren(der, tbsTlv, READ_STEP) : [];
  // [0] version is optional; then serial, signature, issuer, validity, subject
  const offset = fields[0]?.tag === 0xa0 ? 1 : 0;
  const issuerTlv = fields[offset + 2];
  const subjectTlv = fields[offset + 4];
  if (!issuerTlv || !subjectTlv) throw new Error('no issuer or subject');
  const subject = readName(der, subjectTlv, READ_STEP);
  const { extensions, unrecognized } = readExtensions(rawExtensions(tbs.extensions), false);
  const bits = publicKeyBits(tbs.subjectPublicKeyInfo);
  const attributes: ParsedAttributes = {
    'Serial Number': serialText(new Uint8Array(tbs.serialNumber), algorithmText(tbs.signature)),
    'Signature Algorithm': algorithmText(certificate.signatureAlgorithm),
    Issuer: attributeText(printName(readName(der, issuerTlv, READ_STEP))),
    'Not Before': tbs.validity.notBefore.getTime(),
    'Not After': tbs.validity.notAfter.getTime(),
    'Subject String': attributeText(printName(subject)),
    'Public Key Algorithm': algorithmText(tbs.subjectPublicKeyInfo.algorithm),
    ...(bits !== undefined && { 'Public-Key': bits }),
    Thumbprint: thumbprint(der),
  };
  return withUnrecognized({ extensions, ...subjectOf(subject), attributes }, unrecognized);
}

/**
 * A certificate (PEM) parsed as node-openssl-cert2 0.7.41's x509.parse returns it in `data`, plus the extensions it
 * doesn't return, under `unrecognized.extensions`. Throws a SignerError (step "parse certificate") when there is no
 * certificate or it can't be read.
 */
export const parseCertificate = (pem: string): ParseResult => parsePEM(pem, CERTIFICATE, readCertificate);

// the attribute value types X509_REQ_print_ex prints; others print as "unable to print attribute"
const PRINTED_ATTRIBUTE_TYPES = new Set([0x13, 0x14, 0x12, 0x0c, 0x16]);

/** A challenge password as node-openssl-cert2 read it: the first value's text up to the end of its line or a ':'. */
function challengePasswordText(value: ArrayBuffer | undefined): string {
  if (!value) return '';
  const bytes = new Uint8Array(value);
  const tlv = readTlv(bytes, 0, bytes.length, READ_STEP);
  const text = PRINTED_ATTRIBUTE_TYPES.has(tlv.tag)
    ? Buffer.from(bytes.subarray(tlv.contentStart, tlv.end)).toString('utf8')
    : 'unable to print attribute';
  return (text.split('\n')[0] ?? '').split(':')[0]?.replace('\r', '') ?? '';
}

// OpenSSL reads no extensions from an extension request it can't decode, and prints the CSR without them
function requestedExtensions(value: ArrayBuffer): RawExtension[] {
  try {
    return rawExtensions(AsnConvert.parse(value, Extensions));
  } catch {
    return [];
  }
}

function readCSR(der: Uint8Array): ParseResult {
  const csr = AsnConvert.parse(der, CertificationRequest);
  const info = csr.certificationRequestInfo;
  const [infoTlv] = readChildren(der, readTlv(der, 0, der.length, READ_STEP), READ_STEP);
  const subjectTlv = infoTlv ? readChildren(der, infoTlv, READ_STEP)[1] : undefined;
  if (!subjectTlv) throw new Error('no subject');
  const subject = readName(der, subjectTlv, READ_STEP);

  // OpenSSL takes the first attribute of the first extension request type present, and its first value
  const attributes = info.attributes;
  const request = EXTENSION_REQUEST_OIDS.map((oid) => attributes.find((attribute) => attribute.type === oid)).find(
    (attribute) => attribute !== undefined,
  );
  const raw = request?.values[0] ? requestedExtensions(request.values[0]) : [];
  const { extensions, unrecognized } = readExtensions(raw, true);

  // X509_REQ_print_ex can't print an attribute without a value and stops: node-openssl-cert2 refuses such a CSR
  const empty = attributes.find(
    (attribute) => !EXTENSION_REQUEST_OIDS.includes(attribute.type) && !attribute.values.length,
  );
  if (empty) throw new SignerError(READ_STEP, `attribute ${empty.type} has no value`);

  const bits = publicKeyBits(info.subjectPKInfo);
  const password = attributes.filter((attribute) => attribute.type === CHALLENGE_PASSWORD_OID).at(-1);
  const parsed: ParsedAttributes = {
    'Subject String': attributeText(printName(subject)),
    'Public Key Algorithm': algorithmText(info.subjectPKInfo.algorithm),
    ...(bits !== undefined && { 'Public-Key': bits }),
    ...(password && { challengePassword: challengePasswordText(password.values[0]) }),
    'Signature Algorithm': algorithmText(csr.signatureAlgorithm),
  };
  return withUnrecognized({ extensions, ...subjectOf(subject), attributes: parsed }, unrecognized);
}

/**
 * A CSR (PEM) parsed as node-openssl-cert2 0.7.41's csr.parse returns it in `data`, plus the extensions it doesn't
 * return, under `unrecognized.extensions`. Extensions are read from PKCS #9's extension request, else Microsoft's, as
 * OpenSSL reads them. The signature is not checked (see verifyCSR). Throws a SignerError (step "parse CSR") when there
 * is no CSR or it can't be read.
 */
export const parseCSR = (pem: string): ParseResult => parsePEM(pem, CSR, readCSR);
