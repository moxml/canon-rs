# COSE vector provenance (moxml/canon#525)

Vectors retrieved 2027-01-01 from the COSE Working Group Examples
repository, `https://github.com/cose-wg/Examples` (branch `master`,
dedicated to the public domain under the Unlicense):

| Local file | Source path | Source URL |
| --- | --- | --- |
| `eddsa-sig-01.json` | `eddsa-examples/eddsa-sig-01.json` | https://raw.githubusercontent.com/cose-wg/Examples/master/eddsa-examples/eddsa-sig-01.json |
| `ecdsa-sig-01.json` | `ecdsa-examples/ecdsa-sig-01.json` | https://raw.githubusercontent.com/cose-wg/Examples/master/ecdsa-examples/ecdsa-sig-01.json |
| `rfc8152-appendix-c-2-1.json` | `RFC8152/Appendix_C_2_1.json` | https://raw.githubusercontent.com/cose-wg/Examples/master/RFC8152/Appendix_C_2_1.json |

The files are copied verbatim. They exercise RFC 9052 §4.4
`Sig_structure` construction, EdDSA (Ed25519) and ES256 (P-256)
`COSE_Sign1_Tagged` encoding, and signature verification.

`scitt-c2pa-vectors.json` was generated on 2027-01-01 with a standalone
Python deterministic-CBOR encoder and the OpenSSL 4.1 CLI Ed25519
signer (RFC 8032 test-vector seed) to independently derive SCITT
Signed Statement, RFC 9162 inclusion receipt, and C2PA 2.2 claim
signature vectors for this repository's tests. It contains no
third-party data.
