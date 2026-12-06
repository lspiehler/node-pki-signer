// The extensions of a parsed certificate or CSR (parse.ts), in node-openssl-cert2's shape: a registry maps each OID
// to its key in `extensions` and a decoder that returns what node-openssl-cert2 (0.7.41) read from OpenSSL's -text
// output, quirks included. An extension without an entry, or one whose value can't be read, goes to
// `unrecognized.extensions` as {oid, critical, der}: shown and compared, never signed (both signers refuse keys they
// don't know). Supporting a new extension is a registry entry plus, to sign it, a signing option.
import { AsnConvert } from '@peculiar/asn1-schema';
import { ExtendedKeyUsage, KeyUsage } from '@peculiar/asn1-x509';
import nameMappings from 'node-openssl-cert2/lib/x509/nameMappings.js';
import { integerValue, isMinimalInteger, readChildren, readOid, readTlv, tlvBytes, type Tlv } from './der.ts';
import { SignerError } from './errors.ts';
import { asn1StringPrint, directoryName, ipAddress, objectText, onelineName, readName } from './openssl-text.ts';

export interface ParsedExtensions {
  /** `critical: true` (the first key) when a certificate's subjectAltName is critical; never for a CSR */
  SANs?: { critical?: true } & Record<string, string[]>;
  keyUsage?: { critical?: true; usages: (string | undefined)[] };
  extendedKeyUsage?: { critical?: true; usages: string[] };
  basicConstraints?: { critical?: true } & Record<string, boolean | number | string | undefined>;
  tlsfeature?: (string | undefined)[];
  authorityInfoAccess?: { OCSP?: string[]; caIssuers?: string[] } | false;
  crlDistributionPoints?: string[] | false;
}

/** A subject alternative name that can't be returned as text, with its DER in hex. */
export interface UnrecognizedSAN {
  type: string;
  typeId?: string;
  der: string;
}

/** An extension the parser has no decoder for, or couldn't read: its value's DER in hex. */
export interface UnrecognizedExtension {
  oid: string;
  critical: boolean;
  der: string;
}

export interface Unrecognized {
  SANs?: UnrecognizedSAN[];
  extensions?: UnrecognizedExtension[];
}

/** One extension as the certificate or CSR carries it. */
export interface RawExtension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

interface SANs {
  names: Record<string, string[]>;
  unrecognized: UnrecognizedSAN[];
}

type Decoded = ParsedExtensions[keyof ParsedExtensions] | SANs;

interface Entry {
  key: keyof ParsedExtensions;
  /** The value under `key`; throws when the extension can't be read. */
  decode(value: Uint8Array, critical: boolean): Decoded;
}

const STEP = 'read extension';
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const content = (der: Uint8Array, tlv: Tlv) => der.subarray(tlv.contentStart, tlv.end);
const utf8 = (bytes: Uint8Array) => Buffer.from(bytes).toString('utf8');

/** The one SEQUENCE an extension's value holds. */
function sequence(value: Uint8Array, step: string): Tlv {
  const outer = readTlv(value, 0, value.length, step);
  if (outer.tag !== 0x30 || outer.end !== value.length) throw new SignerError(step, 'expected one SEQUENCE');
  return outer;
}

// --- subject alternative names (node-openssl-cert2 lib/x509/readSANs.js, from the DER) ---

const SAN_STEP = 'read subject alternative names';
const UPN_OID = '1.3.6.1.4.1.311.20.2.3';
const PERMANENT_IDENTIFIER_OID = '1.3.6.1.5.5.7.8.3';

// otherName values returned as text, by tag: the type name in `<OID>;<type>:<value>` and how the bytes are read
const OTHER_NAME_STRINGS: Record<number, { name: string; encoding: 'utf8' | 'latin1' }> = {
  0x17: { name: 'UTCTIME', encoding: 'latin1' },
  0x18: { name: 'GENERALIZEDTIME', encoding: 'latin1' },
  0x0c: { name: 'UTF8', encoding: 'utf8' },
  0x16: { name: 'IA5STRING', encoding: 'latin1' },
  0x13: { name: 'PRINTABLESTRING', encoding: 'latin1' },
  0x1a: { name: 'VISIBLESTRING', encoding: 'latin1' },
  0x12: { name: 'NUMERICSTRING', encoding: 'latin1' },
};

const OTHER_GENERAL_NAMES: Record<number, string> = { 0xa3: 'x400Address', 0xa5: 'ediPartyName' };

// the identifierValue of a permanent identifier that has nothing else (no assigner), or undefined
function permanentIdentifier(der: Uint8Array, value: Tlv): string | undefined {
  if (value.tag !== 0x30) return undefined;
  const parts = readChildren(der, value, SAN_STEP);
  return parts.length === 1 && parts[0]?.tag === 0x0c ? utf8(content(der, parts[0])) : undefined;
}

/**
 * The names as text by type (DNS, email, URI, IP, RID, DirName, otherName as `msUPN;UTF8:…` or `<OID>;<type>:…`,
 * permanentIdentifier), and the names that can't be text (structured otherNames, x400Address, ediPartyName, an IP
 * address of the wrong length) with their DER.
 */
function decodeSANs(value: Uint8Array): SANs {
  const generalNames = sequence(value, SAN_STEP);
  const names: Record<string, string[]> = {};
  const otherNames: string[] = [];
  const permanentIdentifiers: string[] = [];
  const unrecognized: UnrecognizedSAN[] = [];
  const add = (type: string, text: string) => (names[type] ??= []).push(text);
  for (const name of readChildren(value, generalNames, SAN_STEP)) {
    const bytes = content(value, name);
    switch (name.tag) {
      // IA5String bytes read as UTF-8, as node-openssl-cert2 read OpenSSL's output
      case 0x81:
        add('email', utf8(bytes));
        break;
      case 0x82:
        add('DNS', utf8(bytes));
        break;
      case 0x86:
        add('URI', utf8(bytes));
        break;
      case 0x87: {
        const ip = ipAddress(bytes);
        if (ip) add('IP', ip);
        else unrecognized.push({ type: 'iPAddress', der: hex(tlvBytes(value, name)) });
        break;
      }
      case 0x88:
        add('RID', readOid(value, name, SAN_STEP));
        break;
      case 0xa4: {
        const [directory] = readChildren(value, name, SAN_STEP);
        if (!directory) throw new SignerError(SAN_STEP, 'invalid directory name');
        add('DirName', directoryName(value, directory, SAN_STEP));
        break;
      }
      case 0xa0: {
        const parts = readChildren(value, name, SAN_STEP);
        const [type, explicit] = parts;
        const wrapped = parts.length === 2 && explicit?.tag === 0xa0 ? readChildren(value, explicit, SAN_STEP) : [];
        const inner = wrapped[0];
        if (type?.tag !== 0x06 || wrapped.length !== 1 || !inner) {
          throw new SignerError(SAN_STEP, 'invalid otherName');
        }
        const typeId = readOid(value, type, SAN_STEP);
        const string = OTHER_NAME_STRINGS[inner.tag];
        const identifier = typeId === PERMANENT_IDENTIFIER_OID ? permanentIdentifier(value, inner) : undefined;
        if (identifier !== undefined) {
          permanentIdentifiers.push(identifier);
        } else if (string && typeId !== PERMANENT_IDENTIFIER_OID) {
          const text = Buffer.from(content(value, inner)).toString(string.encoding);
          otherNames.push(`${typeId === UPN_OID ? 'msUPN' : typeId};${string.name}:${text}`);
        } else {
          unrecognized.push({ type: 'otherName', typeId, der: hex(tlvBytes(value, inner)) });
        }
        break;
      }
      default:
        unrecognized.push({
          type: OTHER_GENERAL_NAMES[name.tag] ?? `tag ${name.tag}`,
          der: hex(tlvBytes(value, name)),
        });
    }
  }
  // after the other types, where the -text parse put them
  if (otherNames.length > 0) names.otherName = otherNames;
  if (permanentIdentifiers.length > 0) names.permanentIdentifier = permanentIdentifiers;
  return { names, unrecognized };
}

// --- the extensions node-openssl-cert2 read from OpenSSL's text (lib/x509/parseExtensions.js) ---

const KEY_USAGES = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
];

// where OpenSSL prints nothing it can name (no bits it knows, an empty list), it prints the value's bytes instead,
// which node-openssl-cert2 reads as one unknown name
const UNNAMED = [undefined];

function decodeKeyUsage(value: Uint8Array, critical: boolean): ParsedExtensions['keyUsage'] {
  const bits = AsnConvert.parse(value, KeyUsage);
  const bytes = new Uint8Array(bits.value);
  // OpenSSL clears the unused bits of the last byte
  const last = bytes.length - 1;
  if (last >= 0) bytes[last] = (bytes[last] ?? 0) & (0xff << bits.unusedBits);
  const usages = KEY_USAGES.filter((_, bit) => ((bytes[bit >> 3] ?? 0) & (0x80 >> (bit & 7))) !== 0);
  return { ...(critical && { critical: true as const }), usages: usages.length ? usages : UNNAMED };
}

// node-openssl-cert2 maps OpenSSL's long names to short names with its own table (OpenSSL 3.3's objects.txt) and
// signs Microsoft Server Gated Crypto by OID (msSGC isn't accepted)
const EKU_NAMES: Readonly<Record<string, string>> = {
  ...nameMappings,
  'Microsoft Server Gated Crypto': '1.3.6.1.4.1.311.10.3.3',
};

function decodeExtendedKeyUsage(value: Uint8Array, critical: boolean): ParsedExtensions['extendedKeyUsage'] {
  const oids = AsnConvert.parse(value, ExtendedKeyUsage);
  // OpenSSL joins the names with ', ', which node-openssl-cert2 splits; an empty list prints as its bytes
  const text = oids.length ? oids.map(objectText).join(', ') : asn1StringPrint(value).split('\n')[0];
  const usages = (text ?? '').split(', ').map((name) => (Object.hasOwn(EKU_NAMES, name) ? EKU_NAMES[name] : name));
  return { ...(critical && { critical: true as const }), usages: usages as string[] };
}

// read from the DER, as OpenSSL reads it: [BOOLEAN] [INTEGER], minimally encoded; a path length past 2^53 rounds as
// node-openssl-cert2's parseInt of OpenSSL's decimal does
function decodeBasicConstraints(value: Uint8Array, critical: boolean): ParsedExtensions['basicConstraints'] {
  const fields = readChildren(value, sequence(value, STEP), STEP);
  const ca = fields[0]?.tag === 0x01 ? fields[0] : undefined;
  const pathlen = fields[ca ? 1 : 0];
  const pathlenBytes = pathlen && content(value, pathlen);
  if (
    fields.length > (ca ? 1 : 0) + (pathlen ? 1 : 0) ||
    (ca && ca.end - ca.contentStart !== 1) ||
    (pathlen && (pathlen.tag !== 0x02 || !pathlenBytes || !isMinimalInteger(pathlenBytes)))
  ) {
    throw new SignerError(STEP, 'invalid basic constraints');
  }
  return {
    ...(critical && { critical: true as const }),
    CA: ca !== undefined && value[ca.contentStart] !== 0,
    ...(pathlenBytes && { pathlen: parseInt(integerValue(pathlenBytes).toString()) }),
  };
}

const TLS_FEATURES: Record<string, string> = { '05': 'status_request' };

function decodeTLSFeature(value: Uint8Array): ParsedExtensions['tlsfeature'] {
  const features = readChildren(value, sequence(value, STEP), STEP).map((feature) => {
    if (feature.tag !== 0x02) throw new SignerError(STEP, 'expected an INTEGER');
    return TLS_FEATURES[hex(content(value, feature))];
  });
  return features.length ? features : UNNAMED;
}

/**
 * A general name as OpenSSL prints it: `print` for GENERAL_NAME_print (CRL distribution points), which shows a
 * string's bytes outside printable ASCII as '.'; else as i2v_GENERAL_NAME (authority information access), raw.
 */
function generalNameText(der: Uint8Array, name: Tlv, print: boolean): string {
  const bytes = content(der, name);
  const string = () => (print ? asn1StringPrint(bytes) : utf8(bytes));
  switch (name.tag) {
    case 0x81:
      return `email:${string()}`;
    case 0x82:
      return `DNS:${string()}`;
    case 0x86:
      return `URI:${string()}`;
    case 0x87:
      return `IP Address:${ipAddress(bytes) ?? '<invalid>'}`;
    case 0x88:
      return `Registered ID:${objectText(readOid(der, name, STEP))}`;
    case 0xa4: {
      const [directory] = readChildren(der, name, STEP);
      if (!directory) throw new SignerError(STEP, 'invalid directory name');
      return `DirName:${print ? onelineName(readName(der, directory, STEP)) : directoryName(der, directory, STEP)}`;
    }
    case 0xa0:
      return 'othername:<unsupported>';
    case 0xa3:
      return 'X400Name:<unsupported>';
    default:
      return 'EdiPartyName:<unsupported>';
  }
}

// node-openssl-cert2 read the extension's lines one by one, trimmed
const lines = (text: string) => text.split('\n').map((line) => line.trim());

function decodeAuthorityInfoAccess(value: Uint8Array): ParsedExtensions['authorityInfoAccess'] {
  const ocsp: string[] = [];
  const caIssuers: string[] = [];
  for (const description of readChildren(value, sequence(value, STEP), STEP)) {
    const [method, location] = readChildren(value, description, STEP);
    if (method?.tag !== 0x06 || !location) throw new SignerError(STEP, 'invalid access description');
    const text = `${objectText(readOid(value, method, STEP))} - ${generalNameText(value, location, false)}`;
    for (const line of lines(text)) {
      const [accessMethod, accessLocation = ''] = line.split(' - ');
      const uri = accessLocation.trim().replace('URI:', '');
      if (accessMethod?.trim() === 'OCSP') ocsp.push(uri);
      else if (accessMethod?.trim() === 'CA Issuers') caIssuers.push(uri);
    }
  }
  if (!ocsp.length && !caIssuers.length) return false;
  return { ...(ocsp.length && { OCSP: ocsp }), ...(caIssuers.length && { caIssuers }) };
}

function decodeCRLDistributionPoints(value: Uint8Array): ParsedExtensions['crlDistributionPoints'] {
  const texts: string[] = [];
  const names = (generalNames: Tlv) => {
    for (const name of readChildren(value, generalNames, STEP)) texts.push(generalNameText(value, name, true));
  };
  for (const point of readChildren(value, sequence(value, STEP), STEP)) {
    for (const field of readChildren(value, point, STEP)) {
      // [0] distributionPoint: its [0] fullName (a relative name, [1], never holds a URI); [2] cRLIssuer
      if (field.tag === 0xa0) {
        const [fullName] = readChildren(value, field, STEP);
        if (fullName?.tag === 0xa0) names(fullName);
      } else if (field.tag === 0xa2) {
        names(field);
      }
    }
  }
  const uris = texts
    .flatMap(lines)
    .filter((line) => line.includes('URI:'))
    .map((line) => line.replace('URI:', ''));
  return uris.length ? uris : false;
}

/** OID -> key in `extensions` and decoder. */
const REGISTRY: Readonly<Record<string, Entry>> = {
  '2.5.29.17': { key: 'SANs', decode: decodeSANs },
  '2.5.29.15': { key: 'keyUsage', decode: decodeKeyUsage },
  '2.5.29.37': { key: 'extendedKeyUsage', decode: decodeExtendedKeyUsage },
  '2.5.29.19': { key: 'basicConstraints', decode: decodeBasicConstraints },
  '1.3.6.1.5.5.7.1.24': { key: 'tlsfeature', decode: decodeTLSFeature },
  '1.3.6.1.5.5.7.1.1': { key: 'authorityInfoAccess', decode: decodeAuthorityInfoAccess },
  '2.5.29.31': { key: 'crlDistributionPoints', decode: decodeCRLDistributionPoints },
};

/**
 * The extensions in node-openssl-cert2's shape (null when none has an entry) and those set aside. A repeated
 * extension keeps its first place and its last value, as node-openssl-cert2 read the text. Throws when the subject
 * alternative names can't be read, as node-openssl-cert2 does. A certificate's critical subjectAltName comes back as
 * `SANs.critical` (since node-openssl-cert2 0.7.44), so the parsed SANs sign the same flag again; a CSR's doesn't
 * (`request`), because callers pass a CSR's SANs on to signing and its flag shouldn't decide the certificate's.
 */
export function readExtensions(
  raw: RawExtension[],
  request: boolean,
): {
  extensions: ParsedExtensions | null;
  unrecognized: Unrecognized | undefined;
} {
  const decoded = new Map<keyof ParsedExtensions, Decoded>();
  const extensions: UnrecognizedExtension[] = [];
  let sanCritical = false;
  for (const { oid, critical, value } of raw) {
    const entry = REGISTRY[oid];
    if (entry?.key === 'SANs') {
      decoded.set(entry.key, entry.decode(value, critical));
      sanCritical = critical;
      continue;
    }
    try {
      if (entry) {
        decoded.set(entry.key, entry.decode(value, critical));
        continue;
      }
    } catch {
      // an extension whose value can't be read is shown like an unknown one
    }
    extensions.push({ oid, critical, der: hex(value) });
  }
  const sans = decoded.get('SANs') as SANs | undefined;
  if (sans) decoded.set('SANs', !request && sanCritical ? { critical: true, ...sans.names } : sans.names);
  const unrecognized: Unrecognized = {
    ...(sans?.unrecognized.length && { SANs: sans.unrecognized }),
    ...(extensions.length && { extensions }),
  };
  return {
    extensions: decoded.size ? Object.fromEntries(decoded) : null,
    unrecognized: Object.keys(unrecognized).length ? unrecognized : undefined,
  };
}
