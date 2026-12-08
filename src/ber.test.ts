import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ANY, BerError, berToDER, readStreamValue, setOf, writtenAtAny, type Shape } from './ber.ts';

const hex = (value: string) => new Uint8Array(Buffer.from(value.replace(/ /g, ''), 'hex'));
const toDER = (value: string, shape?: Shape) => {
  const bytes = hex(value);
  const { der, end } = berToDER(bytes, 0, bytes.length, shape);
  return { der: Buffer.from(der).toString('hex'), end };
};
const refused = (value: string, shape?: Shape) => {
  assert.throws(() => toDER(value, shape), BerError);
};

describe('berToDER', () => {
  test('DER stays as it is', () => {
    assert.deepEqual(toDER('3006 0201 01 0101 ff'), { der: '30060201010101ff', end: 8 });
  });

  test('indefinite lengths become definite', () => {
    assert.equal(toDER('3080 3080 0201 01 0000 0000').der, '30053003020101');
  });

  test('lengths longer than needed become the shortest', () => {
    assert.equal(toDER('3084 00000003 020101').der, '3003020101');
    assert.equal(toDER('0481 01 aa').der, '0401aa');
  });

  test('a long-form length needs a byte after it, as ASN1_get_object reads it', () => {
    refused('0481 00');
    assert.equal(toDER('0481 00 ff').end, 3);
  });

  test('a string sent in pieces is joined, whatever the tags of the pieces', () => {
    assert.equal(toDER('2c08 0c02 6869 0402 2121').der, '0c0468692121');
    assert.equal(toDER('2480 0401 aa 0000').der, '0401aa');
  });

  test('a string in more than six constructed layers is refused (OpenSSL reads six)', () => {
    const nest = (inner: string, depth: number): string =>
      depth === 0 ? inner : nest(`24${(inner.length / 2).toString(16).padStart(2, '0')}${inner}`, depth - 1);
    assert.equal(toDER(nest('0401aa', 6)).der, '0401aa');
    refused(nest('0401aa', 7));
  });

  test('types that are only primitive are refused in constructed form', () => {
    for (const tag of ['21', '22', '25', '26', '2a']) refused(`${tag}03 0401 00`);
  });

  test('a SEQUENCE or SET in primitive form is refused', () => {
    refused('1000');
    refused('1100');
  });

  test('end-of-contents outside an indefinite length, or missing, is refused', () => {
    refused('3004 0000 0500');
    refused('3080 0500');
  });

  test("OpenSSL's content checks (asn1_ex_c2i)", () => {
    refused('0102 0000');
    refused('0501 00');
    refused('0202 007f');
    refused('0202 ff80');
    assert.equal(toDER('0202 ff00').der, '0202ff00');
    assert.equal(toDER('0202 0080').der, '02020080');
    refused('0200');
    refused('0602 2a81');
    refused('0602 802a');
    refused('0301 08');
    refused('1e03 006100');
    refused('1c02 0000');
    refused('170c 3236313230383030303030');
    refused('180e 3230323631323038303030305a');
  });

  test('a BIT STRING has its unused bits cleared, as OpenSSL keeps it', () => {
    assert.equal(toDER('0302 03ff').der, '030203f8');
    assert.equal(toDER('0301 05').der, '030100');
  });

  test('a SEQUENCE OpenSSL reads as ANY is opaque when its inside is not BER OpenSSL decodes', () => {
    const attributeValue = setOf(ANY);
    // a SET holding a SEQUENCE whose BOOLEAN has the wrong length
    assert.equal(toDER('3105 3003 010200', attributeValue).der, '310430020500');
    refused('3105 3003 010200');
    // a primitive value at an ANY is still decoded, and refused
    refused('3103 010200', attributeValue);
    // the ANY's own length must still fit
    refused('3105 3009 010200', attributeValue);
  });
});

describe('readStreamValue', () => {
  test('one value, and how far a stream read went', () => {
    assert.deepEqual(readStreamValue(hex('3003 020101 ffff'), 0), { end: 5, reach: 7 });
    assert.deepEqual(readStreamValue(hex('3080 0500 0000 ff'), 0), { end: 6, reach: 7 });
  });

  test('a value longer than the input', () => {
    assert.deepEqual(readStreamValue(hex('3010 0201'), 0), { end: undefined, reach: 4 });
  });

  // asn1_d2i_read_bio (a_d2i_fp.c) takes any header with tag number 0 and length 0 for an end-of-contents, of any
  // class, primitive or constructed
  test('an end-of-contents is any tag number 0 with length 0, as asn1_d2i_read_bio reads it', () => {
    for (const eoc of ['0000', '8000', 'a000', '2000']) {
      assert.deepEqual(readStreamValue(hex(`3080 ${eoc} 020101 0000`), 0), { end: 4, reach: 9 }, eoc);
    }
  });

  test('text read as BER: "--" is a 45-byte value', () => {
    const text = new Uint8Array(Buffer.from(`-----BEGIN CERTIFICATE-----\n${'A'.repeat(64)}\n`));
    assert.deepEqual(readStreamValue(text, 0), { end: 47, reach: 47 });
  });
});

describe('writtenAtAny', () => {
  const written = (value: string) => {
    const bytes = hex(value);
    return Buffer.from(writtenAtAny(bytes, 0, bytes.length)).toString('hex');
  };

  test('a SEQUENCE, a SET or a non-universal value as it was sent', () => {
    for (const value of ['3080020101 0000', '3003010200', '3f10020500', '3103020101', '80810100', '9f80050141']) {
      assert.equal(written(value), value.replace(/ /g, ''), value);
    }
  });

  test('a universal value of another type as DER, never a stand-in', () => {
    assert.equal(written('2c80 0c0141 0c0142 0000'), '0c024142');
    assert.equal(written('000141'), '000141');
    assert.equal(written('1f28820001 41'), '1f280141');
  });
});
