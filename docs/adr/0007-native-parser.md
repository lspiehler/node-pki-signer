# 0007. Native certificate and CSR parser

Date: 2026-12-04. Status: accepted.

## Context
pkiaas and the IoT HSM agent read certificates and CSRs with node-openssl-cert2's `x509.parse` and `csr.parse`: one `openssl` process each, reading OpenSSL's `-text` output line by line. That reading drops names and extensions it has no code for, and the result's `extensions` object is fed back into signing as options, so whatever the parse returns gets signed. node-openssl-cert2 0.7.41 reads subject alternative names from the DER instead, but every other field still comes from the text.

The parser design (pkiaas, decided by the owner on 2026-12-03) adds a parser here, beside node-openssl-cert2's, which pkiaas switches to after a week of running both in production and logging every difference.

## Decision
`parseCertificate(pem)` and `parseCSR(pem)` read the DER with `@peculiar/asn1-*` and this library's DER reader, without a process, and return what node-openssl-cert2 0.7.41's `x509.parse` and `csr.parse` return in `data`, quirks included (decided by the owner, 2026-12-04):

- **Same shape and values.** Where node-openssl-cert2's reading of the text has quirks, the parser builds the same text and reads it the same way: `Issuer`, `Subject String` and `challengePassword` end at the first `:`, a serial OpenSSL prints on one line comes back as the next line (`Signature Algorithm: …`), key usage and TLS feature names it doesn't know come back as `undefined`, an authority information access entry is cut at ` - `.
- **OpenSSL's names.** OIDs are shown by OpenSSL 3.5's names, from `src/openssl-objects.ts`, which `npm run openssl-objects` generates from `openssl list -objects` and `openssl ecparam` (1,325 OIDs, 82 curves). EKU names go through node-openssl-cert2's own `nameMappings`, as its parse does.
- **A registry of extensions.** Each extension node-openssl-cert2 returns (subject alternative names, key usage, extended key usage, basic constraints, TLS feature, authority information access, CRL distribution points) has an entry: its key in `extensions` and a decoder. Every other extension, and one whose value can't be read, comes back in `unrecognized.extensions` as `{oid, critical, der}` (the value's DER in hex), beside `extensions`, never inside it: both signers refuse extension keys they don't know. Supporting a new extension is a registry entry, and signing it a signing option.
- **Deliberate differences** from node-openssl-cert2 (decided by the owner, 2026-12-04), where the native result is what the DER says:
  - names in Microsoft's extension request (1.3.6.1.4.1.311.2.1.14) are read, as OpenSSL reads them, where node-openssl-cert2 returns `SANs: {}`;
  - an extension OpenSSL prints after the CRL distribution points or the authority information access without an `X509v3` header line (subject information access, Microsoft's) no longer adds its lines to theirs;
  - text node-openssl-cert2 reads from what OpenSSL prints raw is not reproduced: a CSR attribute or an unknown extension whose value holds a line break and text such as `X509v3 …`, `challengePassword …` or `OCSP` (from 0.7.42 node-openssl-cert2 refuses most of these), a CRL distribution point's relative name or an otherName such as a UPN whose text holds `URI:`, and a NUL in an authority information access URI (OpenSSL then prints none of them). All take a request made for it; none of them is signed from a CSR.
- **What OpenSSL refuses is refused.** A name value OpenSSL can't load (a type it doesn't take, an empty BIT STRING, invalid UTF-8, a surrogate or a code point past U+10FFFF), a serial number that isn't DER and a CSR attribute with no value make the parse fail, as node-openssl-cert2's does (an attribute with no value from 0.7.42).

## Consequences
- **Proof:** the differential tests (`test/differential/parse.test.ts`) parse every CSR, CA and issued certificate of the signing corpus and certificates and CSRs built byte by byte, with both parsers, and require the same result. pkiaas's production corpus (16,206 CSRs and certificates) parsed identically on 2026-12-04.
- **The CSR's signature isn't checked**, as `csr.parse` doesn't check it without `verify`; `verifyCSR` checks it.
- **OpenSSL upgrades:** when the OpenSSL node-openssl-cert2 runs gets new object names, rerun `npm run openssl-objects`.
- **No subjectAltName critical flag (known gap, decided by the owner, 2026-12-06).** Signing takes `SANs.critical` (since 0.5.2, node-openssl-cert2 0.7.44), but neither parser returns it: `extensions.SANs` is a map of name types with no place for properties of the extension itself, and parsed SANs are fed back into signing (pkiaas renewals) and into name filters that refuse an unknown key (pkiaas, old IoT HSM agents). A renewal that copies parsed SANs gets the automatic flag: an empty subject stays critical, while an explicit `true` on a subject with a value, or `false` on an empty one, isn't carried. This is a known limitation of the parse data structures, to revisit if the libraries' structures are ever redesigned to mirror the ASN.1 (extensions as `{critical, value}`, SANs as typed GeneralNames).
- **Malformed DER** OpenSSL tolerates or refuses in ways not listed here may still come out differently; the tests cover what callers send and the cases review found, and pkiaas's shadow week shows the rest.
