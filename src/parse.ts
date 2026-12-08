// Native certificate and CSR parsing (ADR 0007): the same result as node-openssl-cert2 0.7.41's x509.parse and
// csr.parse, without an openssl process. node-openssl-cert2 reads OpenSSL's -text output, so where that reading has
// quirks (a value cut at ':', a short serial read from the next line), this builds the same text and reads it the
// same way. Extensions are in parse-extensions.ts.
import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnConvert } from '@peculiar/asn1-schema';
import { Certificate, Extensions, type AlgorithmIdentifier, type SubjectPublicKeyInfo } from '@peculiar/asn1-x509';
import { createHash, createPublicKey } from 'node:crypto';
import {
  ANY,
  anyOf,
  berChildren,
  berToDER,
  keptAsSent,
  sequence,
  sequenceOf,
  setOf,
  type Shape,
  value,
  writtenAtAny,
} from './ber.ts';
import {
  encodeTlv,
  integerValue,
  isMinimalInteger,
  readChildren,
  readOid,
  readTlv,
  tlvBytes,
  type Tlv,
} from './der.ts';
import { SignerError } from './errors.ts';
import { OPENSSL_CURVE_BITS } from './openssl-objects.ts';
import { nameValue, objectName, printName, readName, shortName, type NameEntry } from './openssl-text.ts';
import { PemError, readCertificate as readCertificateObject, readRequest as readRequestObject } from './pem.ts';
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

// the step named in errors from reading the DER, which readPEM puts in its message
const READ_STEP = 'read DER';
const EXTENSION_REQUEST_OIDS = ['1.2.840.113549.1.9.14', '1.3.6.1.4.1.311.2.1.14'];
const CHALLENGE_PASSWORD_OID = '1.2.840.113549.1.9.7';
const X509_NAME_MAX = 1024 * 1024;

// certificates and CSRs as OpenSSL's templates read them (crypto/x509/x_x509.c, x_req.c, x_name.c, x_pubkey.c,
// x_exten.c, x_attrib.c, crypto/asn1/x_algor.c, a_time.c), for ber.ts
const BOOLEAN = value(1);
const INTEGER = value(2);
const BIT_STRING = value(3);
const OCTET_STRING = value(4);
const OID = value(6);
// ASN1_TIME and ASN1_PRINTABLE (a name's values) are multi-strings: a value of one of these universal types; a
// SEQUENCE in a name is kept as sent
const TIME = value(23, 24);
const PRINTABLE = anyOf([3, 7, 8, 9, 11, 12, 13, 14, 15, 16, 18, 19, 20, 22, 28, 29, 30]);
const ALGORITHM = sequence(OID, { shape: ANY, optional: true });
const NAME = sequenceOf(setOf(sequence(OID, PRINTABLE)));
const PUBLIC_KEY_INFO = sequence(ALGORITHM, BIT_STRING);
const EXTENSION = sequence(OID, { shape: BOOLEAN, optional: true }, OCTET_STRING);
const EXTENSIONS = sequenceOf(EXTENSION);
const TBS_CERTIFICATE = sequence(
  { shape: INTEGER, tag: { number: 0, explicit: true }, optional: true },
  INTEGER,
  ALGORITHM,
  NAME,
  sequence(TIME, TIME),
  NAME,
  PUBLIC_KEY_INFO,
  { shape: BIT_STRING, tag: { number: 1, explicit: false }, optional: true },
  { shape: BIT_STRING, tag: { number: 2, explicit: false }, optional: true },
  { shape: EXTENSIONS, tag: { number: 3, explicit: true }, optional: true },
);
const REQUEST_INFO = sequence(INTEGER, NAME, PUBLIC_KEY_INFO, {
  shape: setOf(sequence(OID, setOf(ANY))),
  tag: { number: 0, explicit: false },
  optional: true,
});
const signed = (body: Shape): Shape => sequence(body, ALGORITHM, BIT_STRING);

const CERTIFICATE_SHAPE = signed(TBS_CERTIFICATE);
const CSR_SHAPE = signed(REQUEST_INFO);

/** A certificate or CSR as OpenSSL's decoder reads it: its DER, its bytes as sent, and what was decoded. */
interface Decoded<P> {
  der: Uint8Array;
  sent: Uint8Array;
  parts: P;
}

/**
 * What is read: its step name in errors, how OpenSSL finds it in its input, its shape, what fixes an unreadable one,
 * and its decoding, which refuses what OpenSSL's decoder refuses (so OpenSSL goes on to the next object, where it
 * does).
 */
interface Kind<P> {
  step: string;
  name: string;
  pemLabel: string;
  find: <T>(input: Uint8Array, decode: (der: Uint8Array) => T) => T;
  shape: Shape;
  fix: string;
  decode: (der: Uint8Array, sent: Uint8Array) => P;
}

/**
 * The object of `kind` OpenSSL reads from `pem` (pem.ts), as `read` returns it from what was decoded, its DER and its
 * bytes as sent, which differ when it was sent as BER. Any failure is one SignerError that says why and what to do.
 */
function readPEM<P, T>(pem: string, kind: Kind<P>, read: (decoded: Decoded<P>) => T): T {
  const decode = (bytes: Uint8Array): Decoded<P> => {
    let value;
    try {
      // up to the end of the first value: a trusted certificate's trust settings follow it
      value = berToDER(bytes, 0, bytes.length, kind.shape);
    } catch (err) {
      throw new SignerError(READ_STEP, (err as Error).message, { cause: err });
    }
    const sent = bytes.subarray(0, value.end);
    return { der: value.der, sent, parts: kind.decode(value.der, sent) };
  };
  try {
    return read(kind.find(new Uint8Array(Buffer.from(pem, 'utf8')), decode));
  } catch (err) {
    const cause = err as Error;
    if (cause instanceof PemError && cause.noObject) {
      throw new SignerError(
        kind.step,
        `no ${kind.name} found: pass the ${kind.name} in PEM form (-----BEGIN ${kind.pemLabel}-----)`,
      );
    }
    // the object may be fine: what else the input holds is what can't be read
    const fix =
      cause instanceof PemError && cause.otherContent ? `send the ${kind.name} on its own, in PEM form` : kind.fix;
    throw new SignerError(kind.step, `the ${kind.name} can't be read (${cause.message}): ${fix}`, { cause });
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
  const value = integerValue(serial);
  const negative = value < 0n;
  const magnitude = negative ? -value : value;
  if (magnitude <= (negative ? 1n << 63n : (1n << 63n) - 1n)) return `Signature Algorithm: ${signatureAlgorithm}`;
  const hex = magnitude.toString(16);
  const bytes = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  return `${negative ? '(Negative)' : ''}${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join(':')}`;
}

const algorithmText = (algorithm: AlgorithmIdentifier) => objectName(algorithm.algorithm);

/** An AlgorithmIdentifier as OpenSSL writes it back: the OID as DER, then the parameters (an ANY). */
function algorithmEncoding(der: Uint8Array, tlv: Tlv, sent: Uint8Array, start: number): Uint8Array {
  // only the OID: der.ts reads no high tag numbers, which the parameters may have
  const oid = readTlv(der, tlv.contentStart, tlv.end, READ_STEP);
  const parameters = berChildren(sent, start)[1];
  return encodeTlv(
    0x30,
    tlvBytes(der, oid),
    ...(parameters ? [writtenAtAny(sent, parameters.start, parameters.end)] : []),
  );
}

/**
 * The DER OpenSSL writes for a certificate or CSR it read (i2d): the signed part as it was sent, which OpenSSL keeps
 * for the signature, then the signature algorithm and signature, re-encoded as OpenSSL decoded them, in a SEQUENCE
 * with a DER length. The same bytes as sent for one that was DER.
 */
function openSSLEncoding(der: Uint8Array, sent: Uint8Array): Uint8Array {
  const [signedPart, algorithm] = berChildren(sent, 0);
  const [, derAlgorithm, signature] = readChildren(der, readTlv(der, 0, der.length, READ_STEP), READ_STEP);
  if (!signedPart || !algorithm || !derAlgorithm || !signature) {
    throw new SignerError(READ_STEP, 'not a signed object');
  }
  return encodeTlv(
    0x30,
    sent.subarray(signedPart.start, signedPart.end),
    algorithmEncoding(der, derAlgorithm, sent, algorithm.start),
    tlvBytes(der, signature),
  );
}

// SHA-1 over the certificate as OpenSSL encodes it
const thumbprint = (der: Uint8Array, sent: Uint8Array): string =>
  createHash('sha1').update(openSSLEncoding(der, sent)).digest('hex').toUpperCase().match(/../g)?.join(':') ?? '';

const rawExtensions = (extensions: Extensions | undefined): RawExtension[] =>
  (extensions ?? []).map((extension) => ({
    oid: extension.extnID,
    critical: extension.critical,
    value: new Uint8Array(extension.extnValue.buffer),
  }));

const withUnrecognized = (result: ParseResult, unrecognized: Unrecognized | undefined): ParseResult =>
  unrecognized ? { ...result, unrecognized } : result;

interface CertificateParts {
  certificate: Certificate;
  issuer: NameEntry[];
  subject: NameEntry[];
}

/** The fields of a certificate's or CSR's signed part: as DER, and where each is in the bytes as sent. */
function signedFields(der: Uint8Array, sent: Uint8Array): { der: Tlv[]; sent: { start: number; end: number }[] } {
  const [signedTlv] = readChildren(der, readTlv(der, 0, der.length, READ_STEP), READ_STEP);
  const [signedPart] = berChildren(sent, 0);
  if (!signedTlv || !signedPart) throw new Error('no signed part');
  return { der: readChildren(der, signedTlv, READ_STEP), sent: berChildren(sent, signedPart.start) };
}

/**
 * A name's entries, each value as OpenSSL holds it: from the bytes as sent (a SEQUENCE value is kept byte for byte),
 * not from the DER, where ber.ts may have put a stand-in for the DER readers.
 */
function readNameAsSent(
  der: Uint8Array,
  name: Tlv,
  sent: Uint8Array,
  sentName: { start: number; end: number },
): NameEntry[] {
  // x509_name_ex_d2i decodes a name from at most X509_NAME_MAX bytes
  if (sentName.end - sentName.start > X509_NAME_MAX) {
    throw new SignerError(READ_STEP, 'a name is longer than OpenSSL reads (1 MiB)');
  }
  const values = berChildren(sent, sentName.start).flatMap((rdn) =>
    berChildren(sent, rdn.start).map((attribute) => berChildren(sent, attribute.start)[1]),
  );
  return readName(der, name, READ_STEP, (_, index) => {
    const sentValue = values[index];
    if (!sentValue) throw new Error('name entries differ');
    const value = writtenAtAny(sent, sentValue.start, sentValue.end);
    // nameValue prints a SEQUENCE's bytes, which readTlv can't read when they are BER or have a high tag number
    if (keptAsSent(sent, sentValue.start)) return Buffer.from(value).toString('latin1');
    return nameValue(value, readTlv(value, 0, value.length, READ_STEP), READ_STEP);
  });
}

/** d2i_X509: the certificate, and its names, which OpenSSL refuses to decode when it can't load a value. */
function decodeCertificate(der: Uint8Array, sent: Uint8Array): CertificateParts {
  const certificate = AsnConvert.parse(der, Certificate);
  const fields = signedFields(der, sent);
  // [0] version is optional; then serial, signature, issuer, validity, subject
  const offset = fields.der[0]?.tag === 0xa0 ? 1 : 0;
  const name = (index: number) => {
    const tlv = fields.der[offset + index];
    const sentName = fields.sent[offset + index];
    if (!tlv || !sentName) throw new Error('no issuer or subject');
    return readNameAsSent(der, tlv, sent, sentName);
  };
  // OpenSSL refuses a certificate whose serial isn't DER
  if (!isMinimalInteger(new Uint8Array(certificate.tbsCertificate.serialNumber))) {
    throw new SignerError(READ_STEP, 'the serial number is not a DER INTEGER');
  }
  return { certificate, issuer: name(2), subject: name(4) };
}

function readCertificate({ der, sent, parts }: Decoded<CertificateParts>): ParseResult {
  const { certificate, issuer, subject } = parts;
  const tbs = certificate.tbsCertificate;
  const { extensions, unrecognized } = readExtensions(rawExtensions(tbs.extensions));
  const bits = publicKeyBits(tbs.subjectPublicKeyInfo);
  const attributes: ParsedAttributes = {
    'Serial Number': serialText(new Uint8Array(tbs.serialNumber), algorithmText(tbs.signature)),
    'Signature Algorithm': algorithmText(certificate.signatureAlgorithm),
    Issuer: attributeText(printName(issuer)),
    'Not Before': tbs.validity.notBefore.getTime(),
    'Not After': tbs.validity.notAfter.getTime(),
    'Subject String': attributeText(printName(subject)),
    'Public Key Algorithm': algorithmText(tbs.subjectPublicKeyInfo.algorithm),
    ...(bits !== undefined && { 'Public-Key': bits }),
    Thumbprint: thumbprint(der, sent),
  };
  return withUnrecognized({ extensions, ...subjectOf(subject), attributes }, unrecognized);
}

const CERTIFICATE: Kind<CertificateParts> = {
  step: 'parse certificate',
  name: 'certificate',
  pemLabel: 'CERTIFICATE',
  find: readCertificateObject,
  shape: CERTIFICATE_SHAPE,
  fix: 'it is damaged or not a certificate; get a fresh copy from its issuer',
  decode: decodeCertificate,
};

/**
 * A certificate (PEM) parsed as node-openssl-cert2 0.7.41's x509.parse returns it in `data`, plus the extensions it
 * doesn't return, under `unrecognized.extensions`. Throws a SignerError (step "parse certificate") when there is no
 * certificate or it can't be read.
 */
export const parseCertificate = (pem: string): ParseResult => readPEM(pem, CERTIFICATE, readCertificate);

// the attribute value types X509_REQ_print_ex prints; others print as "unable to print attribute"
const PRINTED_ATTRIBUTE_TYPES = new Set([0x13, 0x14, 0x12, 0x0c, 0x16]);

/** A challenge password as node-openssl-cert2 read it: the first value's text up to the end of its line or a ':'. */
function challengePasswordText(value: ArrayBuffer | undefined): string {
  if (!value) return '';
  const bytes = new Uint8Array(value);
  // the identifier first: der.ts reads no high tag numbers, which a value it doesn't print may have
  const printed = PRINTED_ATTRIBUTE_TYPES.has(bytes[0] ?? 0) ? readTlv(bytes, 0, bytes.length, READ_STEP) : undefined;
  const text = printed
    ? Buffer.from(bytes.subarray(printed.contentStart, printed.end)).toString('utf8')
    : 'unable to print attribute';
  return (text.split('\n')[0] ?? '').split(':')[0]?.replace('\r', '') ?? '';
}

// OpenSSL reads no extensions from an extension request it can't decode (X509_REQ_get_extensions), and prints the CSR
// without them
function requestedExtensions(value: ArrayBuffer): RawExtension[] {
  try {
    const bytes = new Uint8Array(value);
    return rawExtensions(AsnConvert.parse(berToDER(bytes, 0, bytes.length, EXTENSIONS).der, Extensions));
  } catch {
    return [];
  }
}

interface CSRParts {
  csr: CertificationRequest;
  subject: NameEntry[];
}

/** d2i_X509_REQ: the CSR, and its subject, which OpenSSL refuses to decode when it can't load a value. */
function decodeCSR(der: Uint8Array, sent: Uint8Array): CSRParts {
  const csr = AsnConvert.parse(der, CertificationRequest);
  // version, subject, ...
  const fields = signedFields(der, sent);
  const [subjectTlv, sentSubject] = [fields.der[1], fields.sent[1]];
  if (!subjectTlv || !sentSubject) throw new Error('no subject');
  return { csr, subject: readNameAsSent(der, subjectTlv, sent, sentSubject) };
}

function readCSR({ parts }: Decoded<CSRParts>): ParseResult {
  const { csr, subject } = parts;
  const info = csr.certificationRequestInfo;

  // OpenSSL takes the first attribute of the first extension request type present, and its first value
  const attributes = info.attributes;
  const request = EXTENSION_REQUEST_OIDS.map((oid) => attributes.find((attribute) => attribute.type === oid)).find(
    (attribute) => attribute !== undefined,
  );
  const raw = request?.values[0] ? requestedExtensions(request.values[0]) : [];
  const { extensions, unrecognized } = readExtensions(raw);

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

const CSR: Kind<CSRParts> = {
  step: 'parse CSR',
  name: 'CSR',
  pemLabel: 'CERTIFICATE REQUEST',
  find: readRequestObject,
  shape: CSR_SHAPE,
  fix: 'it is damaged or not a CSR; create a new one',
  decode: decodeCSR,
};

/** A CSR as `openssl req` reads it. */
export interface RequestRead {
  csr: CertificationRequest;
  /** the CSR as DER */
  der: Uint8Array;
  /** the certification request info as sent, which the signature is over (BER when it was sent as BER) */
  info: Uint8Array;
}

/**
 * The CSR in `pem` as `openssl req` reads it (pem.ts, ber.ts). Throws a SignerError (step "parse CSR") when there is
 * no CSR or it can't be read.
 */
export const readCSRPEM = (pem: string): RequestRead =>
  readPEM(pem, CSR, ({ der, sent, parts }) => {
    const [info] = berChildren(sent, 0);
    if (!info) throw new SignerError(READ_STEP, 'no certification request info');
    return { csr: parts.csr, der, info: sent.subarray(info.start, info.end) };
  });

/** The DER `openssl x509 -outform DER` writes for the certificate in `pem`, for the differential tests. */
export const certificateOpenSSLEncoding = (pem: string): Uint8Array =>
  readPEM(pem, CERTIFICATE, ({ der, sent }) => openSSLEncoding(der, sent));

/** The DER `openssl req -outform DER` writes for the CSR in `pem`, for the differential tests. */
export const csrOpenSSLEncoding = (pem: string): Uint8Array =>
  readPEM(pem, CSR, ({ der, sent }) => openSSLEncoding(der, sent));

/**
 * A CSR (PEM) parsed as node-openssl-cert2 0.7.41's csr.parse returns it in `data`, plus the extensions it doesn't
 * return, under `unrecognized.extensions`. Extensions are read from PKCS #9's extension request, else Microsoft's, as
 * OpenSSL reads them. The signature is not checked (see verifyCSR). Throws a SignerError (step "parse CSR") when there
 * is no CSR or it can't be read.
 */
export const parseCSR = (pem: string): ParseResult => readPEM(pem, CSR, readCSR);
