// Certificate extensions from options.extensions, as node-openssl-cert2 writes them into the
// [req_ext] section for `openssl ca`: in the key order of options.extensions, with the subject
// alternative name last. Each key is checked the way that config generator checks it.
import { AsnConvert, OctetString } from '@peculiar/asn1-schema';
import {
  AccessDescription,
  AuthorityInfoAccessSyntax,
  BasicConstraints,
  CertificatePolicies,
  CRLDistributionPoints,
  DistributionPoint,
  DistributionPointName,
  ExtendedKeyUsage,
  Extension,
  GeneralName,
  KeyUsage,
  KeyUsageFlags,
  OtherName,
  PolicyInformation,
  PolicyQualifierInfo,
  SubjectAlternativeName,
  id_ad_caIssuers,
  id_ad_ocsp,
  id_ce_basicConstraints,
  id_ce_certificatePolicies,
  id_ce_cRLDistributionPoints,
  id_ce_extKeyUsage,
  id_ce_keyUsage,
  id_ce_subjectAltName,
  id_pe_authorityInfoAccess,
  id_qt_csp,
  id_qt_unotice,
} from '@peculiar/asn1-x509';
import * as asn1js from 'asn1js';
import { isIP } from 'node:net';
import { SignerError, UnsupportedError } from './errors.ts';

const step = 'build extensions';

// X.660: under 0 and 1 the second number is below 40
const oidPattern = /^([01]\.([0-9]|[1-3][0-9])|2\.(0|[1-9][0-9]*))(\.(0|[1-9][0-9]*))*$/;

// asn1js encodes an OID that breaks X.660 as an empty OID without throwing (docs/upstream-issues.md)
const isOID = (value: string): boolean => oidPattern.test(value);

const printable = /^[A-Za-z0-9 '()+,\-./:=?]*$/;

// OpenSSL copies a config value's bytes into an IA5String as they are, so non-ASCII text comes out as
// its UTF-8 bytes; asn1js writes one byte per character, so pass the bytes as a binary string
const ia5 = (text: string): string => Buffer.from(text, 'utf8').toString('latin1');

const keyUsages: Record<string, KeyUsageFlags> = {
  digitalSignature: KeyUsageFlags.digitalSignature,
  nonRepudiation: KeyUsageFlags.nonRepudiation,
  keyEncipherment: KeyUsageFlags.keyEncipherment,
  dataEncipherment: KeyUsageFlags.dataEncipherment,
  keyAgreement: KeyUsageFlags.keyAgreement,
  keyCertSign: KeyUsageFlags.keyCertSign,
  cRLSign: KeyUsageFlags.cRLSign,
  encipherOnly: KeyUsageFlags.encipherOnly,
  decipherOnly: KeyUsageFlags.decipherOnly,
};

const extendedKeyUsages: Record<string, string> = {
  serverAuth: '1.3.6.1.5.5.7.3.1',
  clientAuth: '1.3.6.1.5.5.7.3.2',
  codeSigning: '1.3.6.1.5.5.7.3.3',
  emailProtection: '1.3.6.1.5.5.7.3.4',
  timeStamping: '1.3.6.1.5.5.7.3.8',
  OCSPSigning: '1.3.6.1.5.5.7.3.9',
  msCodeInd: '1.3.6.1.4.1.311.2.1.21',
  msCodeCom: '1.3.6.1.4.1.311.2.1.22',
  msCTLSign: '1.3.6.1.4.1.311.10.3.1',
  msEFS: '1.3.6.1.4.1.311.10.3.4',
  ipsecIKE: '1.3.6.1.5.5.7.3.17',
  ipsecEndSystem: '1.3.6.1.5.5.7.3.5',
  ipsecTunnel: '1.3.6.1.5.5.7.3.6',
  ipsecUser: '1.3.6.1.5.5.7.3.7',
};

// TLS feature extension (RFC 7633) and its one feature node-openssl-cert2 allows
const id_pe_tlsfeature = '1.3.6.1.5.5.7.1.24';
const tlsFeatures: Record<string, number> = { status_request: 5 };

// otherName types by OpenSSL short name
const otherNameTypes: Record<string, string> = { msUPN: '1.3.6.1.4.1.311.20.2.3' };

// RFC 4043 permanent identifier, as node-openssl-cert2 writes SANs.permanentIdentifier: SEQUENCE { identifierValue
// UTF8String } with the assigner left out, the value trimmed and encoded as UTF-8 once (unlike msUPN's)
const id_on_permanentIdentifier = '1.3.6.1.5.5.7.8.3';

function permanentIdentifier(text: string): GeneralName {
  if (text === '') throw new SignerError(step, 'SANs permanentIdentifier values must not be empty');
  // asn1js can't encode a lone surrogate; OpenSSL writes U+FFFD
  if (!text.isWellFormed()) throw new UnsupportedError(step, 'SANs permanentIdentifier with a lone surrogate');
  const value = new asn1js.Sequence({ value: [new asn1js.Utf8String({ value: text })] }).toBER();
  return new GeneralName({ otherName: new OtherName({ typeId: id_on_permanentIdentifier, value }) });
}

const der = (value: object) => AsnConvert.serialize(value);

function extension(extnID: string, critical: unknown, value: ArrayBuffer): Extension {
  return new Extension({ extnID, critical: Boolean(critical), extnValue: new OctetString(value) });
}

interface Usages {
  critical?: unknown;
  usages: unknown[];
}

function usages(name: string, value: unknown): Usages | undefined {
  if (!value || Object.keys(value).length === 0) return undefined;
  const { critical, usages } = value as Partial<Usages>;
  if (!Array.isArray(usages)) throw new SignerError(step, `${name} has no usages`);
  return usages.length > 0 ? { critical, usages } : undefined;
}

function keyUsage(value: unknown): Extension | undefined {
  const ku = usages('keyUsage', value);
  if (!ku) return undefined;
  let flags = 0;
  for (const usage of ku.usages) {
    const flag = typeof usage === 'string' && Object.hasOwn(keyUsages, usage) ? keyUsages[usage] : undefined;
    if (flag === undefined) throw new SignerError(step, `invalid keyUsage ${String(usage)}`);
    flags |= flag;
  }
  return extension(id_ce_keyUsage, ku.critical, der(new KeyUsage(flags)));
}

function extendedKeyUsage(value: unknown): Extension | undefined {
  const eku = usages('extendedKeyUsage', value);
  if (!eku) return undefined;
  const oids = eku.usages.map((usage) => {
    if (typeof usage === 'string' && Object.hasOwn(extendedKeyUsages, usage)) return extendedKeyUsages[usage] ?? '';
    if (typeof usage === 'string' && isOID(usage)) return usage;
    throw new SignerError(step, `invalid extendedKeyUsage ${String(usage)}`);
  });
  return extension(id_ce_extKeyUsage, eku.critical, der(new ExtendedKeyUsage(oids)));
}

function basicConstraints(value: unknown): Extension | undefined {
  if (!value || Object.keys(value).length === 0) return undefined;
  let critical = false;
  let cA = false;
  let pathLenConstraint: number | undefined;
  for (const [key, setting] of Object.entries(value)) {
    const expected = key === 'pathlen' ? 'number' : 'boolean';
    if (key !== 'critical' && key !== 'CA' && key !== 'pathlen') {
      throw new SignerError(step, `invalid basicConstraints ${key}`);
    }
    if (typeof setting !== expected) throw new SignerError(step, `basicConstraints ${key} must be a ${expected}`);
    if (key === 'critical') critical = setting as boolean;
    if (key === 'CA') cA = setting as boolean;
    if (key === 'pathlen' && (setting as number) >= 0) {
      // OpenSSL refuses some (1e21 is written as 1e+21) and asn1js others (1.5); leave them to OpenSSL
      if (!Number.isSafeInteger(setting))
        throw new UnsupportedError(step, `basicConstraints pathlen ${String(setting)}`);
      pathLenConstraint = setting as number;
    }
  }
  if (Object.keys(value).length === 1 && critical) {
    throw new SignerError(step, "basicConstraints can't contain only critical");
  }
  return extension(id_ce_basicConstraints, critical, der(new BasicConstraints({ cA, pathLenConstraint })));
}

// node-openssl-cert2 writes each value as a config line, and OpenSSL trims config values
function uri(value: unknown, name: string): GeneralName {
  if (typeof value !== 'string') throw new SignerError(step, `${name} must be strings`);
  return new GeneralName({ uniformResourceIdentifier: ia5(value.trim()) });
}

const list = (value: unknown, name: string): unknown[] => {
  if (!Array.isArray(value)) throw new SignerError(step, `${name} must be a list`);
  return value;
};

function authorityInfoAccess(value: unknown): Extension | undefined {
  if (!value || typeof value !== 'object') throw new SignerError(step, 'authorityInfoAccess must be an object');
  const { OCSP, caIssuers } = value as { OCSP?: unknown; caIssuers?: unknown };
  const descriptions = [
    ...(OCSP ? list(OCSP, 'OCSP') : []).map(
      (url) => new AccessDescription({ accessMethod: id_ad_ocsp, accessLocation: uri(url, 'OCSP') }),
    ),
    ...(caIssuers ? list(caIssuers, 'caIssuers') : []).map(
      (url) => new AccessDescription({ accessMethod: id_ad_caIssuers, accessLocation: uri(url, 'caIssuers') }),
    ),
  ];
  if (descriptions.length === 0) return undefined;
  return extension(id_pe_authorityInfoAccess, false, der(new AuthorityInfoAccessSyntax(descriptions)));
}

function crlDistributionPoints(value: unknown): Extension | undefined {
  const urls = list(value, 'crlDistributionPoints');
  if (urls.length === 0) return undefined;
  // one distribution point whose full name lists every URL
  const point = new DistributionPoint({
    distributionPoint: new DistributionPointName({ fullName: urls.map((url) => uri(url, 'crlDistributionPoints')) }),
  });
  return extension(id_ce_cRLDistributionPoints, false, der(new CRLDistributionPoints([point])));
}

// explicitText as OpenSSL 3.5 reads it (v3_cpols.c displaytext_str2tag): a VisibleString unless the text before the
// first colon names another type, which is then cut off; the bytes are copied as they are, with no length limit
function explicitText(text: string): asn1js.BaseBlock {
  const colon = text.indexOf(':');
  const prefix = colon < 0 ? '' : text.slice(0, colon);
  const rest = text.slice(colon + 1);
  if (prefix === 'UTF8' || prefix === 'UTF8String') {
    // asn1js can't encode a lone surrogate; node-openssl-cert2 writes U+FFFD into the config
    if (!rest.isWellFormed()) throw new UnsupportedError(step, 'policy userNotice explicitText with a lone surrogate');
    return new asn1js.Utf8String({ value: rest });
  }
  // OpenSSL copies the UTF-8 bytes into a BMPString, which then isn't UCS-2
  if (prefix === 'BMP' || prefix === 'BMPSTRING')
    throw new UnsupportedError(step, 'policy userNotice BMP explicitText');
  return new asn1js.VisibleString({ value: ia5(prefix === 'VISIBLE' || prefix === 'VISIBLESTRING' ? rest : text) });
}

// One userNotice qualifier (RFC 5280 4.2.1.4), as node-openssl-cert2 writes {explicitText, organization, noticeNumbers}
// into a notice section for OpenSSL: empty values are left out, and the organization is an IA5String (ia5org). OpenSSL
// refuses an empty list of numbers, but takes an organization without numbers and issues an empty list.
function userNoticeDER(notice: unknown): ArrayBuffer {
  if (!notice || typeof notice !== 'object') {
    throw new UnsupportedError(step, 'policy userNotice that is not an object');
  }
  const { explicitText: text, organization, noticeNumbers } = notice as Record<string, unknown>;
  const numbers = noticeNumbers ? list(noticeNumbers, 'policy userNotice noticeNumbers') : [];
  if (noticeNumbers && numbers.length === 0) {
    throw new SignerError(step, 'policy userNotice noticeNumbers must not be empty');
  }
  const fields: asn1js.BaseBlock[] = [];
  if (organization) {
    // node-openssl-cert2 writes any value as text
    if (typeof organization !== 'string') throw new UnsupportedError(step, 'policy userNotice organization');
    // Array.from, not map: a hole in the list is a value to check, not one to skip
    const integers = Array.from(numbers, (n) => {
      // OpenSSL reads strings such as 0x10 as numbers, and JavaScript writes 1e21 as 1e+21
      if (!Number.isSafeInteger(n)) throw new UnsupportedError(step, `policy userNotice noticeNumbers ${String(n)}`);
      return asn1js.Integer.fromBigInt(BigInt(n as number));
    });
    fields.push(
      new asn1js.Sequence({
        value: [new asn1js.IA5String({ value: ia5(organization) }), new asn1js.Sequence({ value: integers })],
      }),
    );
  } else if (noticeNumbers) {
    // OpenSSL 3.5 encodes the missing organization as an invalid tag instead of refusing it
    throw new UnsupportedError(step, 'policy userNotice noticeNumbers without an organization');
  }
  if (text) {
    if (typeof text !== 'string') throw new UnsupportedError(step, 'policy userNotice explicitText');
    fields.push(explicitText(text));
  }
  return new asn1js.Sequence({ value: fields }).toBER();
}

// node-openssl-cert2 writes the notice sections of every policy, also of one it leaves out for having no identifier,
// and refuses the request where writing them throws: a missing notice, or noticeNumbers it can't join
function refuseUnwritableNotices(userNotice: unknown): void {
  if (!Array.isArray(userNotice)) return;
  for (const notice of userNotice) {
    if (notice === null || notice === undefined) {
      throw new SignerError(step, 'policy userNotice entries must be objects');
    }
    const { noticeNumbers } = notice as Record<string, unknown>;
    if (noticeNumbers && !Array.isArray(noticeNumbers)) {
      throw new SignerError(step, 'policy userNotice noticeNumbers must be a list');
    }
  }
}

function policies(value: unknown): Extension | undefined {
  const information: PolicyInformation[] = [];
  for (const policy of list(value, 'policies')) {
    const { policyIdentifier, CPS, userNotice } = (policy ?? {}) as Record<string, unknown>;
    refuseUnwritableNotices(userNotice);
    if (!policyIdentifier) continue;
    if (typeof policyIdentifier !== 'string' || !isOID(policyIdentifier)) {
      throw new UnsupportedError(step, `policy identifier ${JSON.stringify(policyIdentifier)}`);
    }
    const cps = CPS ? (typeof CPS === 'string' ? [CPS] : list(CPS, 'CPS')) : [];
    // node-openssl-cert2 writes the CPS lines before the userNotice lines, and OpenSSL keeps the config's order
    const qualifiers = cps.map((url) => {
      const text = uri(url, 'CPS').uniformResourceIdentifier ?? '';
      return new PolicyQualifierInfo({
        policyQualifierId: id_qt_csp,
        qualifier: new asn1js.IA5String({ value: text }).toBER(),
      });
    });
    if (userNotice) {
      // node-openssl-cert2 loops over anything with a length; only a list is the documented shape
      if (!Array.isArray(userNotice)) throw new UnsupportedError(step, 'policy userNotice that is not a list');
      for (const notice of userNotice) {
        qualifiers.push(
          new PolicyQualifierInfo({ policyQualifierId: id_qt_unotice, qualifier: userNoticeDER(notice) }),
        );
      }
    }
    information.push(
      new PolicyInformation({ policyIdentifier, ...(qualifiers.length > 0 ? { policyQualifiers: qualifiers } : {}) }),
    );
  }
  if (information.length === 0) return undefined;
  return extension(id_ce_certificatePolicies, false, der(new CertificatePolicies(information)));
}

function tlsfeature(value: unknown): Extension | undefined {
  const features = list(value, 'tlsfeature').map((feature) => {
    const id = typeof feature === 'string' && Object.hasOwn(tlsFeatures, feature) ? tlsFeatures[feature] : undefined;
    if (id === undefined) throw new SignerError(step, `invalid tlsfeature ${String(feature)}`);
    return new asn1js.Integer({ value: id });
  });
  if (features.length === 0) return undefined;
  return extension(id_pe_tlsfeature, false, new asn1js.Sequence({ value: features }).toBER());
}

function hexBytes(hex: string): ArrayBuffer {
  const digits = hex.replace(/:/g, '');
  if (!/^([0-9a-fA-F]{2})+$/.test(digits)) throw new SignerError(step, 'customOIDs DER value is not hex');
  return new Uint8Array(Buffer.from(digits, 'hex')).buffer;
}

// node-openssl-cert2 (0.7.45) writes a customOIDs OID as an openssl.cnf key, as it is given, so it takes only a dotted
// OID: a name or anything else could set another extension or expand $ENV::NAME
const dottedOID = /^[0-2](\.(0|[1-9][0-9]*))+$/;

// the extensions written from options of their own: a customOIDs entry would add a second copy, or replace the one the
// options describe
const OWN_OPTION_OIDS: Record<string, string> = {
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName (SANs)',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.31': 'crlDistributionPoints',
  '2.5.29.32': 'certificatePolicies (policies)',
  '2.5.29.37': 'extendedKeyUsage',
  '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess',
  [id_pe_tlsfeature]: 'tlsfeature',
};

// the key identifiers every certificate gets
const KEY_IDENTIFIER_OIDS: Record<string, string> = {
  '2.5.29.14': 'subjectKeyIdentifier',
  '2.5.29.35': 'authorityKeyIdentifier',
};

// the `OID=value` lines of customOIDs: [critical,]DER:<hex> or [critical,]ASN1:<type>[:<text>]
function customOID(value: unknown): Extension {
  const { OID: oid, value: setting } = (value ?? {}) as { OID?: unknown; value?: unknown };
  if (typeof oid !== 'string' || !dottedOID.test(oid)) {
    throw new SignerError(
      step,
      `customOIDs OID ${JSON.stringify(oid)} is not a dotted OID such as 1.3.6.1.4.1.311.20.2`,
    );
  }
  if (Object.hasOwn(OWN_OPTION_OIDS, oid)) {
    throw new SignerError(
      step,
      `customOIDs OID ${oid} is the ${OWN_OPTION_OIDS[oid] ?? ''} extension, which is set with its own option`,
    );
  }
  if (Object.hasOwn(KEY_IDENTIFIER_OIDS, oid)) {
    throw new SignerError(
      step,
      `customOIDs OID ${oid} is the ${KEY_IDENTIFIER_OIDS[oid] ?? ''} extension, which every certificate gets from its key`,
    );
  }
  if (typeof setting !== 'string') throw new SignerError(step, 'customOIDs need an OID and a value');
  if (!isOID(oid)) throw new UnsupportedError(step, `customOIDs OID ${oid}`);
  const match = /^(critical\s*,\s*)?(DER|ASN1):(.*)$/s.exec(setting.trim());
  if (!match) throw new UnsupportedError(step, `customOIDs value for ${oid}`);
  const [, critical, form, rest = ''] = match;
  if (form === 'DER') return extension(oid, critical, hexBytes(rest));
  const [type, ...text] = rest.split(':');
  const content = text.join(':');
  if (type === 'NULL' && text.length === 0) return extension(oid, critical, new asn1js.Null().toBER());
  if ((type === 'PRINTABLESTRING' || type === 'PRINTABLE') && printable.test(content)) {
    return extension(oid, critical, new asn1js.PrintableString({ value: content }).toBER());
  }
  throw new UnsupportedError(step, `customOIDs ASN1 value for ${oid}`);
}

function generalName(type: string, value: unknown): GeneralName {
  if (typeof value !== 'string') throw new SignerError(step, `SANs ${type} must be strings`);
  const trimmed = value.trim();
  switch (type) {
    case 'DNS':
    case 'email':
      return new GeneralName(type === 'DNS' ? { dNSName: ia5(trimmed) } : { rfc822Name: ia5(trimmed) });
    case 'URI':
      return uri(trimmed, 'SANs URI');
    case 'IP':
      // isIP takes an IPv6 zone (fe80::1%eth0), which OpenSSL refuses and the encoding would drop
      if (!isIP(trimmed) || trimmed.includes('%')) throw new SignerError(step, `invalid SANs IP ${trimmed}`);
      if (trimmed.includes('.') && trimmed.includes(':')) throw new UnsupportedError(step, 'IPv4-mapped IPv6 SANs');
      return new GeneralName({ iPAddress: trimmed });
    case 'RID':
      if (!isOID(trimmed)) throw new UnsupportedError(step, `SANs RID ${trimmed}`);
      return new GeneralName({ registeredID: trimmed });
    case 'otherName': {
      // <OID or short name>;UTF8:<text>
      const match = /^([^;]+);(UTF8|UTF8String):(.*)$/s.exec(trimmed);
      const name = match?.[1]?.trim() ?? '';
      const typeId = Object.hasOwn(otherNameTypes, name) ? otherNameTypes[name] : isOID(name) ? name : undefined;
      const text = match?.[3] ?? '';
      if (!typeId) throw new UnsupportedError(step, 'this SANs otherName form');
      // OpenSSL reads the text's UTF-8 bytes as Latin-1 and encodes those characters as UTF-8 again
      return new GeneralName({
        otherName: new OtherName({ typeId, value: new asn1js.Utf8String({ value: ia5(text) }).toBER() }),
      });
    }
    case 'permanentIdentifier':
      return permanentIdentifier(trimmed);
    case 'dirName':
      throw new UnsupportedError(step, 'SANs dirName');
    default:
      throw new SignerError(step, `invalid SANs type ${type}`);
  }
}

// SANs.critical (a setting, not a name type) sets the flag; left out, it is automatic: RFC 5280 4.2.1.6 says that
// with an empty subject the subjectAltName extension MUST be critical. SANs with only `critical` add no extension.
function subjectAltName(value: unknown, emptySubject: boolean): Extension | undefined {
  if (!value || Object.keys(value).length === 0) return undefined;
  const { critical, ...types } = value as Record<string, unknown>;
  if (critical !== undefined && typeof critical !== 'boolean') {
    throw new SignerError(step, 'SANs critical must be a boolean');
  }
  if (Object.keys(types).length === 0) return undefined;
  const names = Object.entries(types).flatMap(([type, values]) =>
    list(values, `SANs ${type}`).map((v) => generalName(type, v)),
  );
  if (names.length === 0) throw new SignerError(step, 'SANs has no names');
  return extension(id_ce_subjectAltName, critical ?? emptySubject, der(new SubjectAlternativeName(names)));
}

const builders: Record<string, (value: unknown) => Extension | undefined> = {
  keyUsage: (v) => (v ? keyUsage(v) : undefined),
  extendedKeyUsage: (v) => (v ? extendedKeyUsage(v) : undefined),
  basicConstraints,
  authorityInfoAccess,
  crlDistributionPoints,
  policies,
  tlsfeature,
};

/**
 * The extensions after SKI and AKI, in the order `openssl ca` adds them. `emptySubject` says the certificate's
 * subject has no RDNs, which makes subjectAltName critical (RFC 5280 4.2.1.6) unless `SANs.critical` says otherwise.
 */
export function buildExtensions(
  extensions: Record<string, unknown> | null | undefined,
  emptySubject: boolean,
): Extension[] {
  const built: Extension[] = [];
  let san: Extension | undefined;
  for (const [key, value] of Object.entries(extensions ?? {})) {
    if (key === 'SANs') {
      san = subjectAltName(value, emptySubject);
    } else if (key === 'customOIDs') {
      if (value) built.push(...list(value, 'customOIDs').map(customOID));
    } else {
      const build = Object.hasOwn(builders, key) ? builders[key] : undefined;
      // node-openssl-cert2 refuses it today; a newer one may know it, so leave it to OpenSSL
      if (!build) throw new UnsupportedError(step, `extension ${key}`);
      const ext = build(value);
      if (ext) built.push(ext);
    }
  }
  if (san) built.push(san);
  return built;
}
