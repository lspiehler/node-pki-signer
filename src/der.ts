// Raw DER reading and writing for operations that must copy a structure byte for byte (the final certificate from
// a CT precertificate): ASN.1 libraries re-encode what they parse, which could change an odd but valid encoding.
import { SignerError } from './errors.ts';

/** One DER TLV inside a buffer: its tag byte and where its header, content and end are. */
export interface Tlv {
  tag: number;
  start: number;
  contentStart: number;
  end: number;
}

/** The TLV at `offset`, which must end by `limit`. Definite lengths only, as DER requires. */
export function readTlv(der: Uint8Array, offset: number, limit: number, step: string): Tlv {
  const tag = der[offset];
  const first = der[offset + 1];
  if (tag === undefined || first === undefined || offset + 2 > limit) throw new SignerError(step, 'truncated DER');
  // high tag numbers never occur in the structures this reads
  if ((tag & 0x1f) === 0x1f) throw new SignerError(step, 'unexpected DER tag');
  let length = first;
  let contentStart = offset + 2;
  if (first & 0x80) {
    const count = first & 0x7f;
    // 0x80 is BER's indefinite length; four length bytes are more than any certificate needs
    if (count === 0 || count > 4 || contentStart + count > limit) throw new SignerError(step, 'invalid DER length');
    length = 0;
    for (let i = 0; i < count; i++) length = length * 0x100 + (der[contentStart + i] ?? 0);
    contentStart += count;
  }
  const end = contentStart + length;
  if (end > limit) throw new SignerError(step, 'truncated DER');
  return { tag, start: offset, contentStart, end };
}

/** The TLVs that make up a constructed TLV's content, which must fill it exactly. */
export function readChildren(der: Uint8Array, parent: Tlv, step: string): Tlv[] {
  const children: Tlv[] = [];
  for (let offset = parent.contentStart; offset < parent.end;) {
    const child = readTlv(der, offset, parent.end, step);
    children.push(child);
    offset = child.end;
  }
  return children;
}

/** The bytes of a TLV, header included. */
export const tlvBytes = (der: Uint8Array, tlv: Tlv): Uint8Array => der.subarray(tlv.start, tlv.end);

/** A TLV with the shortest length encoding (X.690 section 10.1). */
export function encodeTlv(tag: number, ...content: Uint8Array[]): Uint8Array {
  const body = Buffer.concat(content);
  const length: number[] = [];
  if (body.length < 0x80) {
    length.push(body.length);
  } else {
    for (let rest = body.length; rest > 0; rest = Math.floor(rest / 0x100)) length.unshift(rest % 0x100);
    length.unshift(0x80 | length.length);
  }
  return new Uint8Array(Buffer.concat([Buffer.from([tag, ...length]), body]));
}

/**
 * An OBJECT IDENTIFIER's content as dotted text, whatever the TLV's tag (a registeredID is [8] IMPLICIT). Refused
 * unless minimally encoded and complete, as OpenSSL refuses it. Linear in the length: each arc's 7-bit groups become
 * one number at its end, since growing a BigInt byte by byte is quadratic in a long arc.
 */
export function readOid(der: Uint8Array, tlv: Tlv, step: string): string {
  const content = der.subarray(tlv.contentStart, tlv.end);
  const last = content.at(-1);
  if (last === undefined || last & 0x80) throw new SignerError(step, 'invalid OBJECT IDENTIFIER');
  const arcs: bigint[] = [];
  let groups: string[] = [];
  content.forEach((byte, i) => {
    // a leading 0x80 would pad a subidentifier, which DER forbids
    if (byte === 0x80 && (i === 0 || !((content[i - 1] ?? 0) & 0x80))) {
      throw new SignerError(step, 'invalid OBJECT IDENTIFIER');
    }
    groups.push((byte & 0x7f).toString(2).padStart(7, '0'));
    if (byte & 0x80) return;
    const value = BigInt(`0b${groups.join('')}`);
    groups = [];
    if (arcs.length === 0) {
      const first = value < 40n ? 0n : value < 80n ? 1n : 2n;
      arcs.push(first, value - first * 40n);
    } else {
      arcs.push(value);
    }
  });
  return arcs.join('.');
}

/** A two's complement INTEGER's value from its content octets. */
export function integerValue(content: Uint8Array): bigint {
  const unsigned = BigInt(`0x${Buffer.from(content).toString('hex') || '0'}`);
  return (content[0] ?? 0) & 0x80 ? unsigned - (1n << BigInt(content.length * 8)) : unsigned;
}

/** Whether an INTEGER's content is DER: not empty, and no leading byte that only repeats the sign. */
export function isMinimalInteger(content: Uint8Array): boolean {
  const [first, second] = content;
  if (first === undefined) return false;
  if (second === undefined) return true;
  return (first !== 0x00 && first !== 0xff) || ((first ^ second) & 0x80) !== 0;
}
