# BIP 77 post-quantum test vectors

`bip77-pq-vectors.json` holds test vectors for the [post-quantum
encryption](../../bip-0077.md#post-quantum-encryption) layer of BIP 77. This
file describes its fields. With the BIP, it is meant to be enough to write an
independent verifier.

## Conventions

- Byte strings are lowercase hex. Integers are JSON numbers. `||` is concatenation, `u16be` 2-byte big-endian.
- Every random input is listed. Nothing in an output depends on randomness that is not in the file.
- secp256k1 private keys are 32-byte scalars, public keys 33-byte compressed unless noted.
- HPKE suites: classic = DHKEM(secp256k1, HKDF-SHA256) 0x0016, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003 (RFC
  9180 with the secp256k1 DHKEM BIP 77 uses). PQ = ML-KEM-768 0x0041 (draft-ietf-hpke-pq-05), 0x0001, 0x0003.
- `ikm_e` fields are the encapsulation randomness an HPKE sender draws:
  - for DHKEM(secp256k1) it is the 32-byte input to `DeriveKeyPair` that produces the ephemeral key (RFC 9180
    §4.1 `Encap` with `GenerateKeyPair` = `DeriveKeyPair(random(Nsk))`);
  - for ML-KEM-768 it is FIPS 203's 32-byte message `m` in `ML-KEM.Encaps_internal(ek, m)`.
- ElligatorSwift: a BIP 77 message contains the HPKE `enc` (an uncompressed secp256k1 point) as its 64-byte
  ElligatorSwift encoding, computed by libsecp256k1's `secp256k1_ellswift_encode` with 32 **zero** bytes of
  auxiliary randomness (rust-secp256k1 `ElligatorSwift::from_pubkey`). Decoding is unique; encoding is not, so a
  verifier that encodes differently must compare decoded points, not bytes, for `message_a` / `message_b`.
- HKDF is HKDF-SHA256 (RFC 5869). An empty salt equals 32 zero bytes.

## Top level

| key | content |
|---|---|
| `version` | `1` |
| `inputs` | every secret and parameter the rest is derived from |
| `keys` | public keys derived from `inputs` |
| `tweak` | the receiver key tweak, the tweaked receiver key and the URI |
| `key_message` | the key mailbox and the key message |
| `message_a`, `message_b` | one post-quantum Message A and the post-quantum Message B replying to it |
| `negative` | inputs an implementation must reject, and the few it must accept or treat as classic |

## `inputs`

| key | meaning |
|---|---|
| `receiver_internal_sk` | the receiver's internal key `p`, before the tweak |
| `reply_secp256k1_sk` | sender's reply key |
| `receiver_mlkem_seed` | 64-byte ML-KEM-768 seed `d \|\| z` (FIPS 203 `ML-KEM.KeyGen_internal(d, z)`) |
| `directory_classic_ikm` | IKM of the directory's secp256k1 OHTTP key: `(sk, pk) = DeriveKeyPair(ikm)` for DHKEM(secp256k1) |
| `directory_classic_config` | RFC 9458 §3.1 config: `0x01 \|\| 0x0016 \|\| pk(65, uncompressed) \|\| 0x0004 \|\| 0x0001 \|\| 0x0003` |
| `directory_url` | `https://payjo.in/` |
| `expiration_unix` | the `EX` value |

## `keys`

`receiver_internal_pk` (`P`), `reply_secp256k1_pk` (compressed); `receiver_mlkem_ek` (1184).

## `tweak`

```
preimage              = receiver_internal_pk(33) || u16be(0x0041) || u16be(1184) || receiver_mlkem_ek  # 1221
t                     = SHA256(SHA256("PjV2PqTweak") || SHA256("PjV2PqTweak") || preimage)   # BIP 340 tagged hash
receiver_secp256k1_sk = receiver_internal_sk + t mod n
receiver_secp256k1_pk = receiver_internal_pk + t·G                                                  # RK
pq_param              = "PQ1"
```

`t` is read as a 256-bit big-endian integer and must be below the curve order. Bytes 33 and 34 of the preimage are
the KEM ID of the receiver's key. `RK` commits to it, so a later suite is a new KEM ID under the same `PQ` flag.

`pj_endpoint` is the receiver's `pj` endpoint: `directory_url` + the receiver's short ID (SHA256 of `RK`, first 8
bytes) + `#` + `EX1…-OH1…-PQ1-RK1…`. `EX` is the 4-byte little-endian (Bitcoin consensus) encoding of
`expiration_unix`; `OH` is `key_id || compressed pk` of the classic config; `RK` the compressed tweaked receiver
key; all bech32 no-checksum uppercase. `PQ1` has an empty value, as a receiver writes it.

## `key_message`

```
prk                  = HKDF-Extract(salt = "", IKM = receiver_secp256k1_pk)      # the 33-byte compressed RK
key_mailbox_id       = HKDF-Expand(prk, "PjV2PqKeyMailbox", 8)
key_mailbox_short_id = uppercase bech32 characters of key_mailbox_id: 8->5 bit conversion, not hashed again
key_message_key      = HKDF-Expand(prk, "PjV2PqKeyMessage", 32)
key_message          = ChaCha20Poly1305(key_message_key, nonce = 12 zero bytes, aad = "",
                         tweak.preimage || zero padding to 7664)  -> ciphertext(7664) || tag(16)
```

## `message_a`

```
(mlkem_ciphertext, ctx) = SetupBaseS(receiver_mlkem_ek, info = "PjV2PqInnerA")   # PQ suite, m = inner_ikm_e
inner_layer   = mlkem_ciphertext(1088)
                || ctx.Seal(aad = "", pt = reply_secp256k1_pk(33) || body || zeros to 6463)          # 7600
reply_secret  = ctx.Export("PjV2PqInnerB", 32)
outer         = SetupBaseS(tweak.receiver_secp256k1_pk, info = "PjV2PqMsgA")   # classic suite, ikmE = outer_ikm_e
message_a     = ellswift(enc)(64) || Seal(aad = "", pt = inner_layer)                              # 7680
```
`body` is `u16be(len(psbt)) || psbt || query`: the Original PSBT in binary (BIP 174) and the UTF-8 query string. The
reply key is inside the inner layer, so `inner_layer` is the whole outer plaintext.

## `message_b`

```
outer      = SetupAuthPSKS(pkR = reply_secp256k1_pk, info = "PjV2PqMsgB", psk = message_a.reply_secret,
                           psk_id = "PjV2PqInnerB", skS = tweak.receiver_secp256k1_sk)   # classic suite, ikmE = ikm_e
message_b  = ellswift(enc)(64) || Seal(aad = "", pt = body || zeros to 7600)                       # 7680
```
`body` is the binary Payjoin proposal PSBT.

## `negative`

Each entry has `name`, `kind`, `expected` and the fields its kind needs. Keys not listed come from `inputs`.

| kind | fields | `expected` |
|---|---|---|
| `pq_param` | `pj_endpoint` | `accept`: the URI parses and offers the post-quantum layer. `pq_param_with_data` and `pq_param_with_long_data` give `PQ1` a value, which a sender ignores: it proceeds with the layer exactly as for `PQ1`, the same key mailbox, key message and Message A. `unknown_fragment_parameter` adds a parameter the sender does not know, which it ignores. |
| `key_message` | `receiver_secp256k1_pk`, `key_message` | the outcome of the first check that decides, in this order: `length` (not 7680); `decryption` (AEAD under the key from `receiver_secp256k1_pk` fails); `field_length` (parsing `P(33) \|\| kem_id(2) \|\| u16be(ek_len) \|\| ek` overruns the 7664-byte plaintext; `ek_len_max` has `37 + ek_len = 7664` exactly, so it passes this check and fails the next); `tweak_mismatch` (`P` is not a valid compressed point, the tagged hash of exactly the parsed preimage bytes is not below the curve order, or `P + t·G` is not `receiver_secp256k1_pk`); then, once the tweak matches: `padding` if any byte after the parsed preimage is not zero; `classic` if the KEM ID is not 0x0041, whatever the length of `ek`; `invalid_encapsulation_key` if `ek_len` ≠ 1184 or the FIPS 203 §7.2 modulus check fails. `classic` means the receiver chose a suite this sender doesn't implement: the sender continues without the post-quantum layer (a `PjV2MsgA` message) instead of aborting. |
| `message_a` | `message_a`, `inner_layer`, `outer_ikm_e` | `reject`: the PQ outer layer opens with the receiver key, the inner does not; the receiver must not retry the bytes as classic. |
| `message_b` | `message_b`, `ikm_e`, `body`, and for `message_b_wrong_psk` `reply_secret` | `reject`. `classic_message_b_after_pq_a`: a classic `PjV2MsgB` (secp256k1 HPKE Auth, info `PjV2MsgB`, `body` zero-padded to 7600) in a session whose Message A was post-quantum. `message_b_wrong_psk`: a `PjV2PqMsgB` built as in `message_b` but with `reply_secret` as the PSK instead of `message_a.reply_secret`. |
