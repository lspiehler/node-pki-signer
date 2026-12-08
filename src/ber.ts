// BER as OpenSSL 3.5 reads it (crypto/asn1/asn1_lib.c ASN1_get_object, tasn_dec.c, a_d2i_fp.c asn1_d2i_read_bio).
// OpenSSL decodes certificates and CSRs from BER, not only DER: indefinite lengths, lengths longer than they need to
// be and strings sent in pieces (constructed) are read. berToDER turns what OpenSSL reads into DER, so the DER readers
// (der.ts, @peculiar) see the same values; the bytes as sent are still what a signature or fingerprint is over.
import * as asn1js from 'asn1js';

/** An identifier and length, as ASN1_get_object reads them. */
interface Header {
  tagClass: number;
  constructed: boolean;
  number: number;
  contentStart: number;
  /** undefined for an indefinite length */
  length: number | undefined;
}

// OpenSSL refuses strings nested deeper than this inside a constructed string, and structures nested deeper than this
const MAX_STRING_NEST = 5;
const MAX_CONSTRUCTED_NEST = 30;
const UNIVERSAL = 0x00;
const SEQUENCE = 16;
const SET = 17;
// types OpenSSL refuses in constructed form (TYPE_NOT_PRIMITIVE)
const PRIMITIVE_ONLY = new Set([1, 2, 5, 6, 10]);

/** Why OpenSSL can't read the BER. */
export class BerError extends Error {
  override name = 'BerError';
}

/**
 * The identifier and length at `offset`, of a value that must end by `limit`; undefined where ASN1_get_object
 * refuses it ("header too long"). `tooLong` is set, not refused, when the length runs past `limit`.
 */
function readHeader(bytes: Uint8Array, offset: number, limit: number): (Header & { tooLong: boolean }) | undefined {
  let max = limit - offset;
  if (max <= 0) return undefined;
  const first = bytes[offset] ?? 0;
  let p = offset + 1;
  let number = first & 0x1f;
  if (number === 0x1f) {
    if (--max === 0) return undefined;
    number = 0;
    while ((bytes[p] ?? 0) & 0x80) {
      number = number * 128 + ((bytes[p++] ?? 0) & 0x7f);
      if (--max === 0 || number > 0x7fffffff >> 7) return undefined;
    }
    number = number * 128 + ((bytes[p++] ?? 0) & 0x7f);
  }
  if (--max === 0) return undefined;
  // asn1_get_length
  if (max-- < 1) return undefined;
  const lengthByte = bytes[p++] ?? 0;
  let length: number | undefined;
  if (lengthByte === 0x80) {
    length = undefined;
  } else if (lengthByte & 0x80) {
    let count = lengthByte & 0x7f;
    // OpenSSL wants a byte after the length octets
    if (max < count + 1) return undefined;
    while (count > 0 && bytes[p] === 0) {
      p++;
      count--;
    }
    if (count > 8) return undefined;
    let value = 0n;
    for (; count > 0; count--) value = (value << 8n) | BigInt(bytes[p++] ?? 0);
    if (value > 0x7fffffffffffffffn) return undefined;
    length = value > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(value);
  } else {
    length = lengthByte;
  }
  const constructed = (first & 0x20) !== 0;
  if (length === undefined && !constructed) return undefined;
  return {
    tagClass: first & 0xc0,
    constructed,
    number,
    contentStart: p,
    length,
    tooLong: length !== undefined && length > limit - p,
  };
}

const isEndOfContents = (bytes: Uint8Array, offset: number, limit: number) =>
  limit - offset >= 2 && bytes[offset] === 0 && bytes[offset + 1] === 0;

function identifier(tagClass: number, constructed: boolean, number: number): number[] {
  const first = tagClass | (constructed ? 0x20 : 0);
  if (number < 0x1f) return [first | number];
  const groups = [number & 0x7f];
  for (let rest = Math.floor(number / 128); rest > 0; rest = Math.floor(rest / 128))
    groups.unshift((rest & 0x7f) | 0x80);
  return [first | 0x1f, ...groups];
}

function lengthOctets(length: number): number[] {
  if (length < 0x80) return [length];
  const octets: number[] = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 0x100)) octets.unshift(rest % 0x100);
  return [0x80 | octets.length, ...octets];
}

const encode = (tagClass: number, constructed: boolean, number: number, content: Uint8Array): Uint8Array =>
  new Uint8Array(
    Buffer.concat([
      Buffer.from([...identifier(tagClass, constructed, number), ...lengthOctets(content.length)]),
      content,
    ]),
  );

/** Reads the values inside a constructed value: up to `end`, or for an indefinite length to its end-of-contents. */
function readContent(
  bytes: Uint8Array,
  header: Header,
  limit: number,
  each: (offset: number, limit: number) => number,
): number {
  if (header.length !== undefined) {
    const end = header.contentStart + header.length;
    let offset = header.contentStart;
    while (offset < end) {
      if (isEndOfContents(bytes, offset, end)) throw new BerError('end-of-contents outside an indefinite length');
      offset = each(offset, end);
    }
    return end;
  }
  let offset = header.contentStart;
  for (;;) {
    if (offset >= limit) throw new BerError('missing end-of-contents');
    if (isEndOfContents(bytes, offset, limit)) return offset + 2;
    offset = each(offset, limit);
  }
}

function checkedHeader(bytes: Uint8Array, offset: number, limit: number): Header {
  const header = readHeader(bytes, offset, limit);
  if (!header) throw new BerError('invalid identifier or length');
  if (header.tooLong) throw new BerError('truncated DER');
  return header;
}

// asn1_collect: the content of every primitive value inside a constructed string, whatever their tags
function collect(bytes: Uint8Array, header: Header, limit: number, depth: number, parts: Uint8Array[]): number {
  return readContent(bytes, header, limit, (offset, end) => {
    const inner = checkedHeader(bytes, offset, end);
    if (!inner.constructed) {
      const innerEnd = inner.contentStart + (inner.length ?? 0);
      parts.push(bytes.subarray(inner.contentStart, innerEnd));
      return innerEnd;
    }
    if (depth >= MAX_STRING_NEST) throw new BerError('string nested too deep');
    return collect(bytes, inner, end, depth + 1, parts);
  });
}

// asn1_ex_c2i: the content checks OpenSSL makes when it decodes a primitive value of a universal type
function checkPrimitive(number: number, content: Uint8Array): Uint8Array {
  const fail = (why: string) => new BerError(why);
  switch (number) {
    case 1:
      if (content.length !== 1) throw fail('BOOLEAN is wrong length');
      return content;
    case 2:
    case 10:
      if (!isLegalInteger(content)) throw fail('INTEGER is not DER');
      return content;
    case 3: {
      // the unused bits are cleared, as OpenSSL keeps them
      const unused = content[0];
      if (unused === undefined || unused > 7) throw fail('invalid BIT STRING');
      if (content.length === 1) return new Uint8Array([0]);
      const copy = new Uint8Array(content);
      copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) & ((0xff << unused) & 0xff);
      return copy;
    }
    case 5:
      if (content.length !== 0) throw fail('NULL is wrong length');
      return content;
    case 6:
      if (!content.length || (content.at(-1) ?? 0) & 0x80) throw fail('invalid OBJECT IDENTIFIER');
      if (content.some((byte, i) => byte === 0x80 && (i === 0 || !((content[i - 1] ?? 0) & 0x80)))) {
        throw fail('invalid OBJECT IDENTIFIER');
      }
      return content;
    case 23:
      if (content.length < 13) throw fail('UTCTime is too short');
      return content;
    case 24:
      if (content.length < 15) throw fail('GeneralizedTime is too short');
      return content;
    case 28:
      if (content.length & 3) throw fail('UniversalString is wrong length');
      return content;
    case 30:
      if (content.length & 1) throw fail('BMPString is wrong length');
      return content;
    default:
      return content;
  }
}

/** c2i_ibuf: an INTEGER's content is refused when empty or padded with a byte that only repeats the sign. */
function isLegalInteger(p: Uint8Array): boolean {
  const [first, second] = p;
  if (first === undefined) return false;
  if (second === undefined) return true;
  const neg = first & 0x80;
  const pad = first === 0 || (first === 0xff && p.subarray(1).some((byte) => byte !== 0));
  return !(pad && neg === (second & 0x80));
}

// asn1_find_end: an indefinite length value's end, found by its end-of-contents, without decoding what is inside
function findEnd(bytes: Uint8Array, header: Header, limit: number): number {
  let expected = 1;
  let p = header.contentStart;
  while (p < limit) {
    if (isEndOfContents(bytes, p, limit)) {
      p += 2;
      if (--expected === 0) return p;
      continue;
    }
    const inner = readHeader(bytes, p, limit);
    if (!inner || inner.tooLong) throw new BerError('invalid identifier or length');
    if (inner.length === undefined) {
      expected++;
      p = inner.contentStart;
    } else {
      p = inner.contentStart + inner.length;
    }
  }
  throw new BerError('missing end-of-contents');
}

/**
 * What OpenSSL's ASN.1 template wants at a position (crypto/asn1/tasn_dec.c), for berToDER to read it as OpenSSL does:
 * - `any`: ASN1_ANY, any value; with `tags`, a multi-string (MSTRING) of one of those universal types. A SEQUENCE, a
 *   SET or a non-universal value there is kept as sent, without OpenSSL looking inside.
 * - `value`: a value of one of these universal types (a string may be sent in pieces), such as ASN1_TIME.
 * - `sequence`: a SEQUENCE of these fields, which must be constructed.
 * - `list`: a SEQUENCE OF or SET OF, which OpenSSL reads in either form, primitive or constructed.
 */
export type Shape =
  | { kind: 'any'; tags?: ReadonlySet<number> }
  | { kind: 'value'; types: readonly number[] }
  | { kind: 'sequence'; fields: readonly Field[] }
  | { kind: 'list'; set: boolean; item: Shape };

/** A field of a SEQUENCE: its shape, a context-specific tag (EXPLICIT wraps the value, IMPLICIT replaces its
 * identifier), and whether it may be left out. */
export interface Field {
  shape: Shape;
  tag?: { number: number; explicit: boolean };
  optional?: boolean;
}

export const ANY: Shape = { kind: 'any' };
export const anyOf = (tags: readonly number[]): Shape => ({ kind: 'any', tags: new Set(tags) });
export const value = (...types: number[]): Shape => ({ kind: 'value', types });
export const sequence = (...fields: (Field | Shape)[]): Shape => ({
  kind: 'sequence',
  fields: fields.map((field) => ('kind' in field ? { shape: field } : field)),
});
export const sequenceOf = (item: Shape): Shape => ({ kind: 'list', set: false, item });
export const setOf = (item: Shape): Shape => ({ kind: 'list', set: true, item });

const CONTEXT = 0x80;

// asn1js's resource limits are no reason for a stand-in: a value over them goes to the DER readers, which refuse the
// whole object (ADR 0007), so no result ever leaves out what OpenSSL reads. The nesting this checks is bounded by
// MAX_CONSTRUCTED_NEST.
const NO_LIMITS = {
  maxNodes: Number.MAX_SAFE_INTEGER,
  maxDepth: Number.MAX_SAFE_INTEGER,
  maxContentLength: Number.MAX_SAFE_INTEGER,
};

function readableByAsn1js(der: Uint8Array): boolean {
  try {
    const { offset, result } = asn1js.fromBER(der, NO_LIMITS);
    return offset === der.length && !result.error;
  } catch {
    return false;
  }
}

/*
 * What stands for a value at an ANY that OpenSSL reads but the DER readers (asn1js under @peculiar) can't: for a
 * SEQUENCE, SET or non-universal value OpenSSL keeps as sent without looking inside, the same identifier with a NULL
 * inside; for a primitive value (a universal type 0, which asn1js reads as end-of-contents), a NULL. OpenSSL goes on
 * reading, and only what decodes the value later (an extension request, a public key) finds nothing in it; the same
 * happens here.
 */
const NULL_VALUE = new Uint8Array([0x05, 0x00]);

interface Read {
  der: Uint8Array;
  end: number;
}

/**
 * The value at `offset` as DER, as OpenSSL decodes it, and where it ends in `bytes`. Throws a BerError where OpenSSL
 * refuses the BER. `shape` is what OpenSSL's template wants there; without one, the value is read as BER only, as
 * inside a value OpenSSL keeps as sent.
 */
export function berToDER(bytes: Uint8Array, offset = 0, limit = bytes.length, shape?: Shape, depth = 0): Read {
  const header = checkedHeader(bytes, offset, limit);
  if (shape && !matches(shape, header)) throw new BerError('wrong tag');
  return decode(bytes, header, limit, shape, depth, header);
}

/** Whether the identifier in `header` is one `shape` takes (asn1_check_tlen, and the MSTRING tag checks). */
function matches(shape: Shape, header: Header): boolean {
  const universal = header.tagClass === UNIVERSAL;
  switch (shape.kind) {
    case 'any':
      return !shape.tags || (universal && shape.tags.has(header.number));
    case 'value':
      return universal && shape.types.includes(header.number);
    case 'sequence':
      return universal && header.number === SEQUENCE;
    case 'list':
      return universal && header.number === (shape.set ? SET : SEQUENCE);
  }
}

const fieldMatches = (field: Field, header: Header) =>
  field.tag ? header.tagClass === CONTEXT && header.number === field.tag.number : matches(field.shape, header);

/** Where each value inside a constructed value (or a list sent in primitive form) starts, and where it ends. */
function split(bytes: Uint8Array, header: Header, limit: number): { start: number; end: number; header: Header }[] {
  const children: { start: number; end: number; header: Header }[] = [];
  readContent(bytes, header, limit, (start, childLimit) => {
    const child = checkedHeader(bytes, start, childLimit);
    const end = child.length === undefined ? findEnd(bytes, child, childLimit) : child.contentStart + child.length;
    children.push({ start, end, header: child });
    return end;
  });
  return children;
}

/** Reads the value in `header` as `shape`, and writes it as DER with the identifier `as` (an IMPLICIT tag's). */
function decode(
  bytes: Uint8Array,
  header: Header,
  limit: number,
  shape: Shape | undefined,
  depth: number,
  as: { tagClass: number; number: number },
): Read {
  if (depth >= MAX_CONSTRUCTED_NEST) throw new BerError('nested too deep');
  switch (shape?.kind) {
    case undefined:
      return readAny(bytes, header, limit, depth, false);
    case 'any':
      return readAny(bytes, header, limit, depth, true);
    case 'value':
      // an IMPLICIT tag hides the type: the template's
      return readValue(bytes, header, limit, header.tagClass === UNIVERSAL ? header.number : (shape.types[0] ?? 0), as);
    case 'sequence': {
      if (!header.constructed) throw new BerError('SEQUENCE not constructed');
      const children = split(bytes, header, limit);
      const out: Uint8Array[] = [];
      let next = 0;
      for (const field of shape.fields) {
        const child = children[next];
        if (!child || !fieldMatches(field, child.header)) {
          if (field.optional) continue;
          throw new BerError(child ? 'wrong tag' : 'field missing');
        }
        out.push(readField(bytes, child, field, depth));
        next++;
      }
      if (next < children.length) throw new BerError('SEQUENCE length mismatch');
      return { der: encode(as.tagClass, true, as.number, Buffer.concat(out)), end: endOf(bytes, header, limit) };
    }
    case 'list': {
      const children = split(bytes, header, limit);
      const out = children.map(({ start, end }) => berToDER(bytes, start, end, shape.item, depth + 1).der);
      return { der: encode(as.tagClass, true, as.number, Buffer.concat(out)), end: endOf(bytes, header, limit) };
    }
  }
}

function readField(
  bytes: Uint8Array,
  child: { start: number; end: number; header: Header },
  field: Field,
  depth: number,
) {
  const { header, end } = child;
  if (!field.tag) return decode(bytes, header, end, field.shape, depth + 1, header).der;
  if (!field.tag.explicit) {
    return decode(bytes, header, end, field.shape, depth + 1, { tagClass: CONTEXT, number: field.tag.number }).der;
  }
  if (!header.constructed) throw new BerError('EXPLICIT tag not constructed');
  const inner = split(bytes, header, end);
  const [only] = inner;
  if (!only || inner.length > 1) throw new BerError('EXPLICIT length mismatch');
  const value = berToDER(bytes, only.start, only.end, field.shape, depth + 1);
  return encode(CONTEXT, true, field.tag.number, value.der);
}

const endOf = (bytes: Uint8Array, header: Header, limit: number) =>
  header.length === undefined ? findEnd(bytes, header, limit) : header.contentStart + header.length;

/** A primitive value of universal type `type` (a string sent in pieces is joined), with the identifier `as`. */
function readValue(
  bytes: Uint8Array,
  header: Header,
  limit: number,
  type: number,
  as: { tagClass: number; number: number },
): Read {
  if (!header.constructed) {
    const end = header.contentStart + (header.length ?? 0);
    return {
      der: encode(as.tagClass, false, as.number, checkPrimitive(type, bytes.subarray(header.contentStart, end))),
      end,
    };
  }
  if (PRIMITIVE_ONLY.has(type)) throw new BerError(`universal type ${type} in constructed form`);
  const parts: Uint8Array[] = [];
  const end = collect(bytes, header, limit, 0, parts);
  return { der: encode(as.tagClass, false, as.number, checkPrimitive(type, Buffer.concat(parts))), end };
}

/**
 * A value read as ANY (asn1_d2i_ex_primitive): a universal value as its type; a SEQUENCE, a SET or a non-universal
 * value read as BER. At the ANY itself (`atAny`), such a value is one OpenSSL keeps as sent, and one whose inside the
 * DER readers can't read stands in as NULL_VALUE describes.
 */
function readAny(bytes: Uint8Array, header: Header, limit: number, depth: number, atAny: boolean): Read {
  const { tagClass, constructed, number } = header;
  const universal = tagClass === UNIVERSAL;
  const container = !universal || number === SEQUENCE || number === SET;
  let read: Read;
  if (!container || !constructed) {
    if (universal && (number === SEQUENCE || number === SET)) throw new BerError('SEQUENCE or SET not constructed');
    const end = endOf(bytes, header, limit);
    read = universal
      ? readValue(bytes, header, limit, number, header)
      : { der: encode(tagClass, false, number, bytes.subarray(header.contentStart, end)), end };
    if (atAny && !readableByAsn1js(read.der)) return { der: NULL_VALUE, end: read.end };
    return read;
  }
  const readInside = (): Read => {
    const out = split(bytes, header, limit).map(
      ({ start, end }) => berToDER(bytes, start, end, undefined, depth + 1).der,
    );
    return { der: encode(tagClass, true, number, Buffer.concat(out)), end: endOf(bytes, header, limit) };
  };
  if (!atAny) return readInside();
  try {
    read = readInside();
    if (readableByAsn1js(read.der)) return read;
  } catch (err) {
    if (!(err instanceof BerError)) throw err;
  }
  return { der: encode(tagClass, true, number, NULL_VALUE), end: endOf(bytes, header, limit) };
}

/** The values inside the constructed value (or list sent in primitive form) at `offset`, as sent: where each starts
 * and ends. */
export function berChildren(bytes: Uint8Array, offset: number): { start: number; end: number }[] {
  return split(bytes, checkedHeader(bytes, offset, bytes.length), bytes.length).map(({ start, end }) => ({
    start,
    end,
  }));
}

/** Whether OpenSSL keeps the value at `offset`, read at an ANY, as it was sent: a SEQUENCE, a SET or a non-universal
 * value (asn1_d2i_ex_primitive). */
export function keptAsSent(bytes: Uint8Array, offset: number): boolean {
  const { tagClass, number } = checkedHeader(bytes, offset, bytes.length);
  return tagClass !== UNIVERSAL || number === SEQUENCE || number === SET;
}

/**
 * The value from `start` to `end`, read at an ANY, as OpenSSL writes it back (i2d): as it was sent if OpenSSL kept it
 * so, else as DER. Never a stand-in: those are only for the DER readers.
 */
export function writtenAtAny(bytes: Uint8Array, start: number, end: number): Uint8Array {
  return keptAsSent(bytes, start) ? bytes.subarray(start, end) : berToDER(bytes, start, end).der;
}

// asn1_d2i_read_bio reads this much for an identifier and length
const HEADER_SIZE = 8;

/**
 * How asn1_d2i_read_bio reads one value from a stream at `offset`: where the value ends, or undefined if it can't
 * read one, and how far it read either way. It reads headers 8 bytes at a time and skips over content without
 * looking inside, so it reads further than the value when the value is shorter than a header.
 */
export function readStreamValue(bytes: Uint8Array, offset: number): { end: number | undefined; reach: number } {
  let loaded = offset;
  let at = offset;
  let open = 0;
  const load = (want: number) => {
    loaded = Math.min(bytes.length, Math.max(loaded, at + want));
  };
  for (;;) {
    load(HEADER_SIZE);
    if (loaded === at) return { end: undefined, reach: loaded };
    const header = readHeader(bytes, at, loaded);
    if (!header) return { end: undefined, reach: loaded };
    at = header.contentStart;
    if (header.length === undefined) {
      open++;
      continue;
    }
    if (open && header.length === 0 && header.number === 0) {
      if (--open === 0) return { end: at, reach: loaded };
      continue;
    }
    if (header.length > bytes.length - at) return { end: undefined, reach: bytes.length };
    load(header.length);
    at += header.length;
    if (open === 0) return { end: at, reach: loaded };
  }
}
