# Auxiliary files for the anti-exfil PSBT fields BIP

- `bip-anti-exfil-psbt.json`: test vectors for every spend form and PSBT version, with host and signer refusals.
  The field layout is described in the [vector README](https://github.com/AvilaLabs/anti-exfil/blob/31d3711a40067d6d8d2d6129fa54dda36bce93a1/vectors/bip-anti-exfil-psbt.README.md).
- `bip-anti-exfil-psbt-seed.json`: the seed file the exchanges are built from.
- `host.py`, `signer.py`, `spend.py`, `psbt_codec.py`, `transport.py`: the reference host and signer, with
  `anti_exfil.py`, the protocol arithmetic they import. They use variable-time arithmetic and must not be used with real keys.

The test vectors are available under CC0-1.0 or MIT, at your option. The code is under the MIT license.
The generator that replays every vector through this code, the test suites and a regtest run are in the
[anti-exfil repository](https://github.com/AvilaLabs/anti-exfil/tree/31d3711a40067d6d8d2d6129fa54dda36bce93a1).
