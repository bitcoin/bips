# Auxiliary files for the anti-exfil signing BIP

- `bip-anti-exfil.json`: test vectors for both schemes. The field layout is described in the
  [vector README](https://github.com/AvilaLabs/anti-exfil/blob/e0ec097dab99122dce123434ada0d7b9a977b7b2/vectors/bip-anti-exfil.README.md).
- `bip-anti-exfil-ecdsa-rfc6979.json`: ECDSA vectors under the alternative derivation.
- More boundary cases, including keys a device must refuse, are in the repository's
  [boundary file](https://github.com/AvilaLabs/anti-exfil/blob/e0ec097dab99122dce123434ada0d7b9a977b7b2/vectors/bip-anti-exfil-boundary.json).
- `anti_exfil.py`: the reference arithmetic. It uses variable-time arithmetic and must not be used with real funds.
- `check_bip_vectors.py`: an independent recomputation of both vector files, written from the BIP text with its own
  curve arithmetic. Run `python3 check_bip_vectors.py`.

The test vectors are available under CC0-1.0 or MIT, at your option. The code is under the MIT license.
Generators, the C module, the Jade patch series and the rest of the evidence are in the
[anti-exfil repository](https://github.com/AvilaLabs/anti-exfil/tree/e0ec097dab99122dce123434ada0d7b9a977b7b2).
