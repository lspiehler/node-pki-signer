// Certificates and CSRs built byte by byte, for the parser's tests: encodings the openssl command line can't make
// (string types, odd serials, empty or repeated extensions, Microsoft's extension request). Signed with a P-256 key;
// a CSR may carry another public key, since the parser doesn't check its signature.
import * as asn1js from 'asn1js';
import { generateKeyPairSync, sign } from 'node:crypto';
import { derToPEM } from '../../src/ca-sign-csr.ts';
import { encodeTlv, readChildren, readTlv, tlvBytes } from '../../src/der.ts';

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ownKey = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));

export const seq = (...items: Uint8Array[]) => encodeTlv(0x30, ...items);
export const set = (...items: Uint8Array[]) => encodeTlv(0x31, ...items);
export const tagged = (tag: number, ...items: Uint8Array[]) => encodeTlv(tag, ...items);
export const oid = (dotted: string) => new Uint8Array(new asn1js.ObjectIdentifier({ value: dotted }).toBER());
export const text = (tag: number, value: string | Uint8Array, encoding: BufferEncoding = 'utf8') =>
  encodeTlv(tag, typeof value === 'string' ? Buffer.from(value, encoding) : value);
export const integer = (hex: string) => encodeTlv(0x02, Buffer.from(hex, 'hex'));
export const octets = (...content: Uint8Array[]) => encodeTlv(0x04, ...content);
export const bool = (value: boolean) => encodeTlv(0x01, Buffer.from([value ? 0xff : 0]));

export const UTF8 = 0x0c;
export const PRINTABLE = 0x13;
export const T61 = 0x14;
export const IA5 = 0x16;
export const UNIVERSAL = 0x1c;
export const BMP = 0x1e;

/** One name attribute: OID, string tag and value. */
export type Attribute = [string, number, string | Uint8Array, BufferEncoding?];

/** A name from relative names, each a list of attributes (more than one: multi-valued). */
export const name = (...rdns: Attribute[][]) =>
  seq(
    ...rdns.map((rdn) => set(...rdn.map(([type, tag, value, encoding]) => seq(oid(type), text(tag, value, encoding))))),
  );

export const cn = (value: string) => name([['2.5.4.3', UTF8, value]]);

/** An extension; `value` is the DER inside its OCTET STRING. */
export const extension = (type: string, value: Uint8Array, critical = false) =>
  seq(oid(type), ...(critical ? [bool(true)] : []), octets(value));

const ecdsaSHA256 = seq(oid('1.2.840.10045.4.3.2'));

// signed with ECDSA; `algorithm` only names another one, for tests of how it is shown
function signed(tbs: Uint8Array, algorithm = ecdsaSHA256): Uint8Array {
  const signature = sign('sha256', tbs, privateKey);
  return seq(tbs, algorithm, encodeTlv(0x03, Buffer.from([0]), signature));
}

const utcTime = (value: string) => text(0x17, value, 'latin1');

export interface CertificateSpec {
  /** the serial's content octets in hex */
  serial?: string;
  issuer?: Uint8Array;
  subject?: Uint8Array;
  extensions?: Uint8Array[];
  spki?: Uint8Array;
  /** an AlgorithmIdentifier to name as the signature algorithm */
  signatureAlgorithm?: Uint8Array;
}

export function certificate(spec: CertificateSpec = {}): string {
  const tbs = seq(
    tagged(0xa0, integer('02')),
    integer(spec.serial ?? '4b1d3c5e6f708192a3b4c5d6e7f80911'),
    spec.signatureAlgorithm ?? ecdsaSHA256,
    spec.issuer ?? cn('Builder CA'),
    seq(utcTime('260101000000Z'), utcTime('270101000000Z')),
    spec.subject ?? cn('builder.example'),
    spec.spki ?? ownKey,
    ...(spec.extensions ? [tagged(0xa3, seq(...spec.extensions))] : []),
  );
  return derToPEM(signed(tbs, spec.signatureAlgorithm), 'CERTIFICATE');
}

export interface CSRSpec {
  subject?: Uint8Array;
  /** CSR attributes, each `seq(oid, set(values))` */
  attributes?: Uint8Array[];
  spki?: Uint8Array;
}

/** A CSR attribute with its values. */
export const attribute = (type: string, ...values: Uint8Array[]) => seq(oid(type), set(...values));

/** PKCS #9's extension request (or another OID's) holding these extensions. */
export const extensionRequest = (extensions: Uint8Array[], type = '1.2.840.113549.1.9.14') =>
  attribute(type, seq(...extensions));

export function csr(spec: CSRSpec = {}): string {
  const info = seq(
    integer('00'),
    spec.subject ?? cn('builder.example'),
    spec.spki ?? ownKey,
    tagged(0xa0, ...(spec.attributes ?? [])),
  );
  return derToPEM(signed(info), 'CERTIFICATE REQUEST');
}

/**
 * A CSR for an RSA key whose AlgorithmIdentifier has `parameters` (the TLV, or none for null), signed with the key so
 * the signature verifies: OpenSSL loads such a key and re-encodes it with NULL parameters.
 */
export function rsaKeyCSR(parameters: Uint8Array | null, subject = cn('rsa.example')): string {
  const spki = new Uint8Array(rsaKey.publicKey.export({ type: 'spki', format: 'der' }));
  // SEQUENCE { SEQUENCE { rsaEncryption, NULL }, BIT STRING }
  const [algorithm, key] = readChildren(spki, readTlv(spki, 0, spki.length, 'test'), 'test');
  if (!algorithm || !key) throw new Error('no RSA key');
  const [rsaEncryption] = readChildren(spki, algorithm, 'test');
  if (!rsaEncryption) throw new Error('no RSA key');
  const info = seq(
    integer('00'),
    subject,
    seq(seq(tlvBytes(spki, rsaEncryption), ...(parameters ? [parameters] : [])), tlvBytes(spki, key)),
    tagged(0xa0),
  );
  const signature = sign('sha256', info, rsaKey.privateKey);
  const sha256WithRSA = seq(oid('1.2.840.113549.1.1.11'), encodeTlv(0x05));
  return derToPEM(seq(info, sha256WithRSA, encodeTlv(0x03, Buffer.from([0]), signature)), 'CERTIFICATE REQUEST');
}
