// How OpenSSL's -text output shows OIDs, strings, IP addresses and directory names. The parser (parse.ts) returns what
// node-openssl-cert2 read from that output, so it builds the same text.
import { readChildren, readOid, tlvBytes, type Tlv } from './der.ts';
import { SignerError } from './errors.ts';
import { OPENSSL_OBJECTS } from './openssl-objects.ts';

// i2t_ASN1_OBJECT (extension values) writes into an 80-byte buffer
const OBJ_TEXT_LENGTH = 79;

/** An OID as i2a_ASN1_OBJECT prints it (algorithms): its long name, else its short name, else dotted. */
export function objectName(oid: string): string {
  const names = OPENSSL_OBJECTS[oid];
  return names ? names[1] || names[0] : oid;
}

/** An OID as i2t_ASN1_OBJECT prints it in an extension's value: objectName cut to OpenSSL's buffer. */
export const objectText = (oid: string): string => objectName(oid).slice(0, OBJ_TEXT_LENGTH);

/** An OID as a name attribute's type, as `-nameopt` prints it by default: its short name, else dotted. */
export function shortName(oid: string): string {
  return OPENSSL_OBJECTS[oid]?.[0] ?? oid.slice(0, OBJ_TEXT_LENGTH);
}

// the types OpenSSL shows one byte per character: NumericString, PrintableString, TeletexString, IA5String, and the
// universal tags it has no type for (7-9, 11, 13-15, 29); it refuses the rest outside nameValue's cases
const BYTE_STRINGS = new Set([0x12, 0x13, 0x14, 0x16, 0x07, 0x08, 0x09, 0x0b, 0x0d, 0x0e, 0x0f, 0x1d]);
const isSurrogate = (code: number) => code >= 0xd800 && code <= 0xdfff;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

// a BMPString or UniversalString, refused where OpenSSL can't convert it to UTF-8 (a surrogate, even of a pair, or a
// code point past U+10FFFF)
function wideString(bytes: Uint8Array, width: 2 | 4, step: string): string {
  if (bytes.length % width) throw new SignerError(step, 'a name value is cut short');
  const view = Buffer.from(bytes);
  let text = '';
  for (let i = 0; i < view.length; i += width) {
    const code = width === 2 ? view.readUInt16BE(i) : view.readUInt32BE(i);
    if (code > 0x10ffff || isSurrogate(code)) throw new SignerError(step, 'a name value has an invalid character');
    text += String.fromCodePoint(code);
  }
  return text;
}

/**
 * A name attribute's value as OpenSSL shows it with `-nameopt utf8`: UTF8String, BMPString and UniversalString as
 * their characters, BYTE_STRINGS one character per byte, a BIT STRING's bytes after its unused-bits count,
 * a SEQUENCE's whole encoding. OpenSSL refuses to load a certificate or CSR with any other type, or with a string it
 * can't convert, and so does this.
 */
export function nameValue(der: Uint8Array, value: Tlv, step: string): string {
  const bytes = der.subarray(value.contentStart, value.end);
  if (BYTE_STRINGS.has(value.tag)) return Buffer.from(bytes).toString('latin1');
  switch (value.tag) {
    case 0x0c:
      try {
        return utf8Decoder.decode(bytes);
      } catch {
        throw new SignerError(step, 'a name value is not valid UTF-8');
      }
    case 0x1e:
      return wideString(bytes, 2, step);
    case 0x1c:
      return wideString(bytes, 4, step);
    case 0x03:
      if (!bytes.length) throw new SignerError(step, 'a name value is an empty BIT STRING');
      return Buffer.from(bytes.subarray(1)).toString('latin1');
    case 0x30:
      return Buffer.from(tlvBytes(der, value)).toString('latin1');
    default:
      throw new SignerError(step, `a name value has ASN.1 tag ${value.tag}, which OpenSSL doesn't read`);
  }
}

/** ASN1_STRING_print: bytes as characters, '.' for anything but printable ASCII, \n and \r. */
export function asn1StringPrint(bytes: Uint8Array): string {
  let text = '';
  for (const byte of bytes) {
    text += byte > 0x7e || (byte < 0x20 && byte !== 0x0a && byte !== 0x0d) ? '.' : String.fromCharCode(byte);
  }
  return text;
}

/** An IP address as OpenSSL prints it: IPv6 as eight upper-case groups without leading zeros or ::; else undefined. */
export function ipAddress(bytes: Uint8Array): string | undefined {
  if (bytes.length === 4) return Array.from(bytes).join('.');
  if (bytes.length !== 16) return undefined;
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(Buffer.from(bytes).readUInt16BE(i).toString(16).toUpperCase());
  return groups.join(':');
}

// the attribute types node-openssl-cert2 shows by OpenSSL's short name in a directory name SAN, plus two OpenSSL has
// no name for; it shows others dotted
const DIRECTORY_NAME_SHORT_NAMES = new Set(
  [
    ...['3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '15', '17', '42', '43', '44', '46', '65', '97'],
    ...['13', '14', '16', '18', '19', '20', '21', '23', '24', '25', '26', '27', '28', '29', '31', '32', '33', '34'],
    ...['41', '45', '49', '50', '51', '54', '72'],
  ]
    .map((arc) => `2.5.4.${arc}`)
    .concat(['1.2.840.113549.1.9.1', '1.2.840.113549.1.9.2', '1.2.840.113549.1.9.8'])
    .concat(['0.9.2342.19200300.100.1.1', '0.9.2342.19200300.100.1.25'])
    .concat(['1.3.6.1.4.1.311.60.2.1.1', '1.3.6.1.4.1.311.60.2.1.2', '1.3.6.1.4.1.311.60.2.1.3']),
);
const DIRECTORY_NAME_EXTRA_NAMES: Record<string, string> = {
  '2.5.4.1': 'aliasedEntryName',
  '2.5.4.2': 'knowledgeInformation',
};

const directoryNameType = (oid: string) =>
  DIRECTORY_NAME_EXTRA_NAMES[oid] ?? (DIRECTORY_NAME_SHORT_NAMES.has(oid) ? shortName(oid) : oid);

/**
 * A directory name as X509_NAME_oneline shows it: /type=value for each relative name, the attributes of a
 * multi-valued one joined by +; / and + in a value escaped with \, bytes outside printable ASCII as \xHH.
 */
export function directoryName(der: Uint8Array, name: Tlv, step: string): string {
  let text = '';
  for (const rdn of readChildren(der, name, step)) {
    const attributes = readChildren(der, rdn, step).map((attribute) => {
      const [type, value] = readChildren(der, attribute, step);
      if (!type || !value || type.tag !== 0x06) throw new SignerError(step, 'invalid directory name');
      const oid = readOid(der, type, step);
      let shown = '';
      for (const byte of der.subarray(value.contentStart, value.end)) {
        const character = String.fromCharCode(byte);
        if (byte < 0x20 || byte > 0x7e) shown += `\\x${byte.toString(16).toUpperCase().padStart(2, '0')}`;
        else shown += character === '/' || character === '+' ? `\\${character}` : character;
      }
      return `${directoryNameType(oid)}=${shown}`;
    });
    text += `/${attributes.join('+')}`;
  }
  return text;
}

/** One attribute of a name, its value as text, and which relative name it belongs to. */
export interface NameEntry {
  oid: string;
  value: string;
  rdn: number;
}

/** A name's attributes in the order they are encoded; `text` reads the value of the attribute at `index`. */
export function readName(
  der: Uint8Array,
  name: Tlv,
  step: string,
  text: (value: Tlv, index: number) => string = (value) => nameValue(der, value, step),
): NameEntry[] {
  let index = 0;
  return readChildren(der, name, step).flatMap((rdn, rdnIndex) =>
    readChildren(der, rdn, step).map((attribute) => {
      const [type, value] = readChildren(der, attribute, step);
      if (!type || !value || type.tag !== 0x06) throw new SignerError(step, 'invalid name attribute');
      return { oid: readOid(der, type, step), value: text(value, index++), rdn: rdnIndex };
    }),
  );
}

const RFC2253_SPECIALS = new Set(['"', '+', ',', ';', '<', '>', '\\']);

const isControl = (code: number) => code < 0x20 || code === 0x7f;
const hexEscape = (byte: number) => `\\${byte.toString(16).toUpperCase().padStart(2, '0')}`;

// what RFC 2253 escapes: specials, a leading # or space, a trailing space
const isRFC2253Special = (character: string, i: number, count: number) =>
  RFC2253_SPECIALS.has(character) ||
  (i === 0 && (character === '#' || character === ' ')) ||
  (i === count - 1 && character === ' ');

// esc_2253 and esc_ctrl: those with a backslash, control characters as \XX; characters past ASCII as they are
function escapeValue(value: string): string {
  const characters = Array.from(value);
  return characters
    .map((character, i) => {
      const code = character.codePointAt(0) ?? 0;
      if (isControl(code)) return hexEscape(code);
      return isRFC2253Special(character, i, characters.length) ? `\\${character}` : character;
    })
    .join('');
}

/** A name as `-nameopt utf8,esc_2253,esc_ctrl` prints it: `CN=a + O=b, OU=c`. */
export function printName(entries: NameEntry[]): string {
  return entries
    .map((entry, i) => {
      const separator = i === 0 ? '' : entries[i - 1]?.rdn === entry.rdn ? ' + ' : ', ';
      return `${separator}${shortName(entry.oid)}=${escapeValue(entry.value)}`;
    })
    .join('');
}

// XN_FLAG_ONELINE (GENERAL_NAME_print): a value that needs RFC 2253 escapes is put in quotes instead; control
// characters and every byte of a character past ASCII as \XX
function quoteValue(value: string): string {
  const characters = Array.from(value);
  const text = characters
    .map((character) => {
      const code = character.codePointAt(0) ?? 0;
      if (code > 0x7f) return Array.from(Buffer.from(character, 'utf8'), hexEscape).join('');
      return isControl(code) ? hexEscape(code) : character;
    })
    .join('');
  const quote = characters.some((character, i) => isRFC2253Special(character, i, characters.length));
  return quote ? `"${text}"` : text;
}

/** A name as X509_NAME_print_ex with XN_FLAG_ONELINE prints it: `CN = a + O = b, OU = c`. */
export function onelineName(entries: NameEntry[]): string {
  return entries
    .map((entry, i) => {
      const separator = i === 0 ? '' : entries[i - 1]?.rdn === entry.rdn ? ' + ' : ', ';
      return `${separator}${shortName(entry.oid)} = ${quoteValue(entry.value)}`;
    })
    .join('');
}
