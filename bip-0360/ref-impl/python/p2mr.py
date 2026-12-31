"""
Simple example of construction for Pay-to-Merkle-Root (P2MR) outputs and control blocks,
with a check of the spend-path test vectors.

Usage: python -m p2mr
"""

from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

import binascii
import contextlib
import copy
import hashlib
import io
import json


class Encoding(Enum):
    """enum type to list supported encodings"""

    BECH32 = 1
    BECH32M = 2


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
MAX_COMPACT_SIZE = 2**64 - 1

# BIP 360, Script Validation: a control block "must have length 1 + 32 * m, for a
# value of m that is an integer between 0 and 128, inclusive" -- so no script leaf
# may sit deeper than 128 branches, or its control block is consensus-invalid.
CONTROL_MAX_NODE_COUNT = 128

# Sentinel distinguishing an omitted expected key from an explicit JSON null.
_MISSING = object()

# A script tree node is either a leaf (dict) or a branch (list of nodes)
ScriptTree = Union[Dict[str, Any], List["ScriptTree"]]


#
# Utility Functions
#
def sha256(b: bytes) -> bytes:
    """sha256 hash function"""
    return hashlib.sha256(b).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    """Compute tagged hash of data as per BIP-340"""
    tag_hash = sha256(tag.encode())
    return sha256(tag_hash + tag_hash + data)


def h2b(h: str) -> bytes:
    """hex-to-byte converter"""
    return binascii.unhexlify(h)


def s2w(script: str) -> List[int]:
    """Convert a script/witprog hex string to a List[int] of its bytes"""
    return list(h2b(script))


def get_compact_size(n: int) -> bytes:
    """Get the compact size byte for given script"""
    if not isinstance(n, int) or not (0 <= n <= MAX_COMPACT_SIZE):
        raise ValueError(
            "get_compact_size: out of bounds! must be 0 <= n <= 0xffffffffffffffff"
        )
    if n < 0xFD:  # single-byte case when size < 0xfd
        return bytes([n])
    elif n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    elif n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    else:  # n > 0xffffffff
        return b"\xff" + n.to_bytes(8, "little")


def serialize_varbytes(b: bytes) -> bytes:
    """Serialize variably-sized data as: compact-size byte || data bytes."""
    return get_compact_size(len(b)) + b


#
# P2MR-specific Functions
#
def tapleaf_hash(script: bytes, tapleaf_ver: int = 0xc0) -> bytes:
    """Hash function for tree leaves. An empty script is a valid leaf (BIP 341)."""
    leaf = bytes([tapleaf_ver & 0xfe]) + serialize_varbytes(script)
    return tagged_hash("TapLeaf", leaf)


def tapbranch_hash(left: bytes, right: bytes) -> bytes:
    """Hash function for tree branches"""
    return tagged_hash("TapBranch", b"".join(sorted((left, right))))


def _validate_depth(fn_name: str, depth: int) -> None:
    """Reject a depth that is not a non-negative int within the consensus limit."""
    if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
        raise ValueError(
            f"{fn_name}: depth must be a non-negative integer, got {depth!r}"
        )
    if depth > CONTROL_MAX_NODE_COUNT:
        raise ValueError(
            f"{fn_name}: leaf deeper than {CONTROL_MAX_NODE_COUNT}; "
            "its control block would exceed the consensus length limit"
        )


def compute_merkle_root(tree: ScriptTree, depth: int = 0) -> bytes:
    """Recursively compute script tree merkle root"""
    _validate_depth("compute_merkle_root", depth)
    if isinstance(tree, dict):  # Leaf
        version = tree["leafVersion"]
        script = h2b(tree["script"])
        return tapleaf_hash(script=script, tapleaf_ver=version)

    elif isinstance(tree, list):  # Branch
        # Script trees are treated strictly as binary trees; each branch node should have
        # exactly 2 children. This isn't a general n-ary fold, and combining
        # more than 2 children sequentially would not produce a valid P2MR merkle root.
        if len(tree) != 2:
            raise ValueError(f"expected binary branch, got {len(tree)} children")
        left = compute_merkle_root(tree[0], depth + 1)
        right = compute_merkle_root(tree[1], depth + 1)
        return tapbranch_hash(left, right)

    else:  # badbadnotgood
        raise ValueError("Invalid tree node")


def compute_control_block(path: int, tree: ScriptTree) -> bytes:
    """
    Compute the control block for a script leaf at a given position in the script tree.
    The `path` argument encodes the position as follows.

    Starting at depth zero, follow the branches of the script tree until reaching a leaf.
    When we encounter a branch at any depth `d` (steps from the root), we look at the bit
    `(path >> d) & 1` to decide whether to take the left or right branch.
    """
    if isinstance(tree, dict):
        return bytes([tree["leafVersion"] | 1])
    if not (isinstance(tree, list) and len(tree) == 2):
        raise ValueError("compute_control_block: invalid tree node")

    control_block = b""
    depth = 0

    while isinstance(tree, list):
        if len(tree) != 2:
            raise ValueError(f"expected binary branch, got {len(tree)} children")
        depth += 1
        sibling = tree[(path & 1) ^ 1]
        tree = tree[(path & 1)]
        # Hash the sibling at its real depth, so that the same depth limit applies
        # as in compute_merkle_root(tree) for the whole tree.
        control_block = compute_merkle_root(sibling, depth) + control_block
        path >>= 1

    if not isinstance(tree, dict):
        raise ValueError("compute_control_block: path does not terminate at a leaf")
    if len(control_block) > 32 * CONTROL_MAX_NODE_COUNT:
        raise ValueError(
            f"compute_control_block: {1 + len(control_block)} bytes exceeds the "
            f"consensus limit of 1 + 32 * {CONTROL_MAX_NODE_COUNT}"
        )
    return bytes([tree["leafVersion"] | 1]) + control_block


#
# Bech32/Bech32m Encoding
#
# Bech32 encoding code is taken from sipa (BIP-0350), and has been tested against the test vectors therein:
# https://github.com/sipa/bech32/blob/master/ref/python/tests.py
#
def bech32_polymod(values):
    """Internal function that computes the Bech32 checksum."""
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= generator[i] if ((top >> i) & 1) else 0
    return chk


def bech32_hrp_expand(hrp):
    """Expand the HRP into values for checksum computation."""
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def bech32_verify_checksum(hrp, data):
    """Verify a checksum given HRP and converted data chars."""
    if not data:
        raise ValueError("bech32 data portion must be provided")
    const = bech32_polymod(bech32_hrp_expand(hrp) + data)
    if const == 1:
        return Encoding.BECH32
    if const == BECH32M_CONST:
        return Encoding.BECH32M
    return None


def bech32_create_checksum(hrp, data, spec):
    """Compute the checksum values given HRP and data."""
    if not data:
        raise ValueError("bech32 data portion must be provided")
    values = bech32_hrp_expand(hrp) + data
    const = BECH32M_CONST if spec == Encoding.BECH32M else 1
    polymod = bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ const
    return [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]


def bech32_encode(hrp, data, spec):
    """Compute a Bech32 string given HRP and data."""
    combined = data + bech32_create_checksum(hrp, data, spec)
    return hrp + "1" + "".join([BECH32_CHARSET[c] for c in combined])


def bech32_decode(bech):
    """Validate a Bech32/Bech32m string, and determine HRP and data."""
    if (any(ord(x) < 33 or ord(x) > 126 for x in bech)) or (
        bech.lower() != bech and bech.upper() != bech
    ):
        return (None, None, None)
    bech = bech.lower()
    pos = bech.rfind("1")
    if pos < 1 or pos + 7 > len(bech) or len(bech) > 90:
        return (None, None, None)
    if not all(c in BECH32_CHARSET for c in bech[pos + 1 :]):
        return (None, None, None)
    hrp = bech[:pos]
    data = [BECH32_CHARSET.find(c) for c in bech[pos + 1 :]]
    spec = bech32_verify_checksum(hrp, data)
    if not spec:
        return (None, None, None)
    return (hrp, data[:-6], spec)


def convertbits(data, frombits, tobits, pad=True):
    """General power-of-2 base conversion"""
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def decode(hrp, addr):
    """Decode a SegWit address."""
    hrpgot, data, spec = bech32_decode(addr)
    if hrpgot != hrp:
        return (None, None)
    decoded = convertbits(data[1:], 5, 8, False)
    if decoded is None or len(decoded) < 2 or len(decoded) > 40:
        return (None, None)
    if data[0] > 16:
        return (None, None)
    if data[0] == 0 and len(decoded) != 20 and len(decoded) != 32:
        return (None, None)
    if (
        data[0] == 0
        and spec != Encoding.BECH32
        or data[0] != 0
        and spec != Encoding.BECH32M
    ):
        return (None, None)
    return (data[0], decoded)


def encode(hrp, witver, witprog):
    """Encode a SegWit address."""
    spec = Encoding.BECH32 if witver == 0 else Encoding.BECH32M
    ret = bech32_encode(hrp, [witver] + convertbits(witprog, 8, 5), spec)
    if decode(hrp, ret) == (None, None):
        return None
    return ret


#
# Spend Validation
#
# Enough of the BIP 360 Script Validation rules, the BIP 341 signature message
# and BIP 340 verification to check p2mr_spending.json. Tapscript execution
# only covers "<32-byte key> OP_CHECKSIG", the one kind of leaf the vectors
# execute.
#

# BIP 340 verification, from the BIP 340 reference code (bip-0340/reference.py)
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Optional[Tuple[int, int]]


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and p1[1] != p2[1]:
        return None
    if p1 == p2:
        lam = (
            3 * p1[0] * p1[0] * pow(2 * p1[1], SECP256K1_P - 2, SECP256K1_P)
        ) % SECP256K1_P
    else:
        lam = (
            (p2[1] - p1[1]) * pow(p2[0] - p1[0], SECP256K1_P - 2, SECP256K1_P)
        ) % SECP256K1_P
    x3 = (lam * lam - p1[0] - p2[0]) % SECP256K1_P
    return (x3, (lam * (p1[0] - x3) - p1[1]) % SECP256K1_P)


def point_mul(p: Point, n: int) -> Point:
    r = None
    for i in range(256):
        if (n >> i) & 1:
            r = point_add(r, p)
        p = point_add(p, p)
    return r


def lift_x(x: int) -> Point:
    if x >= SECP256K1_P:
        return None
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if pow(y, 2, SECP256K1_P) != y_sq:
        return None
    return (x, y if y & 1 == 0 else SECP256K1_P - y)


def schnorr_verify(msg: bytes, pubkey: bytes, sig: bytes) -> bool:
    """BIP 340 Verify(pk, m, sig)"""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    P = lift_x(int.from_bytes(pubkey, "big"))
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    if P is None or r >= SECP256K1_P or s >= SECP256K1_N:
        return False
    e = (
        int.from_bytes(
            tagged_hash("BIP0340/challenge", sig[0:32] + pubkey + msg), "big"
        )
        % SECP256K1_N
    )
    R = point_add(point_mul(SECP256K1_G, s), point_mul(P, SECP256K1_N - e))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def schnorr_sign(msg: bytes, seckey: bytes, aux_rand: bytes) -> bytes:
    """BIP 340 Sign(sk, m, a)"""
    d0 = int.from_bytes(seckey, "big")
    P = point_mul(SECP256K1_G, d0) if 0 < d0 < SECP256K1_N else None
    if P is None:
        raise ValueError("the secret key must be an integer in the range 1..n-1")
    d = d0 if P[1] % 2 == 0 else SECP256K1_N - d0
    aux = tagged_hash("BIP0340/aux", aux_rand)
    t = bytes(x ^ y for x, y in zip(d.to_bytes(32, "big"), aux))
    px = P[0].to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % SECP256K1_N
    R = point_mul(SECP256K1_G, k0) if k0 else None
    if R is None:
        raise ValueError("the nonce is zero")
    k = k0 if R[1] % 2 == 0 else SECP256K1_N - k0
    rx = R[0].to_bytes(32, "big")
    e = (
        int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big")
        % SECP256K1_N
    )
    return rx + ((k + e * d) % SECP256K1_N).to_bytes(32, "big")


def parse_tx(raw: bytes) -> Dict[str, Any]:
    """Parse a serialized transaction, with or without witness data"""
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        out = raw[pos : pos + n]
        if len(out) != n:
            raise ValueError("parse_tx: truncated transaction")
        pos += n
        return out

    def take_compact_size() -> int:
        first = take(1)[0]
        if first < 0xFD:
            return first
        return int.from_bytes(take({0xFD: 2, 0xFE: 4, 0xFF: 8}[first]), "little")

    tx: Dict[str, Any] = {"version": take(4)}
    has_witness = raw[pos : pos + 2] == b"\x00\x01"
    if has_witness:
        take(2)
    tx["inputs"] = []
    for _ in range(take_compact_size()):
        outpoint = take(36)
        script_sig = take(take_compact_size())
        tx["inputs"].append(
            {"outpoint": outpoint, "script_sig": script_sig, "sequence": take(4)}
        )
    tx["outputs"] = []
    for _ in range(take_compact_size()):
        amount = take(8)
        tx["outputs"].append(amount + serialize_varbytes(take(take_compact_size())))
    tx["witnesses"] = []
    for _ in tx["inputs"]:
        count = take_compact_size() if has_witness else 0
        tx["witnesses"].append([take(take_compact_size()) for _ in range(count)])
    tx["locktime"] = take(4)
    if pos != len(raw):
        raise ValueError("parse_tx: trailing bytes")
    return tx


def serialize_tx_without_witness(tx: Dict[str, Any]) -> bytes:
    out: bytes = tx["version"] + get_compact_size(len(tx["inputs"]))
    for txin in tx["inputs"]:
        out += (
            txin["outpoint"] + serialize_varbytes(txin["script_sig"]) + txin["sequence"]
        )
    out += get_compact_size(len(tx["outputs"])) + b"".join(tx["outputs"])
    out += tx["locktime"]
    return out


# (amount in satoshis, scriptPubKey) of each output a transaction spends
SpentOutputs = List[Tuple[int, bytes]]

SIGHASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def signature_message(
    tx: Dict[str, Any],
    spent: SpentOutputs,
    in_pos: int,
    hash_type: int,
    leaf_hash: bytes,
    annex: Optional[bytes],
) -> bytes:
    """The BIP 341 signature message of a script path spend, with the leading
    epoch byte and the BIP 342 extension, as hashed with TapSighash"""
    if hash_type not in SIGHASH_TYPES:
        raise ValueError(f"undefined hash type {hash_type:#04x}")
    output_type = 0x01 if hash_type == 0x00 else hash_type & 3
    anyone_can_pay = hash_type & 0x80
    msg: bytes = b"\x00" + bytes([hash_type]) + tx["version"] + tx["locktime"]
    if not anyone_can_pay:
        msg += sha256(b"".join(txin["outpoint"] for txin in tx["inputs"]))
        msg += sha256(b"".join(amount.to_bytes(8, "little") for amount, _ in spent))
        msg += sha256(b"".join(serialize_varbytes(spk) for _, spk in spent))
        msg += sha256(b"".join(txin["sequence"] for txin in tx["inputs"]))
    if output_type == 0x01:
        msg += sha256(b"".join(tx["outputs"]))
    msg += bytes([2 + (annex is not None)])  # spend_type, ext_flag 1
    if anyone_can_pay:
        txin = tx["inputs"][in_pos]
        amount, spk = spent[in_pos]
        msg += txin["outpoint"] + amount.to_bytes(8, "little")
        msg += serialize_varbytes(spk) + txin["sequence"]
    else:
        msg += in_pos.to_bytes(4, "little")
    if annex is not None:
        msg += sha256(serialize_varbytes(annex))
    if output_type == 0x03:
        if in_pos >= len(tx["outputs"]):
            raise ValueError("SIGHASH_SINGLE without a matching output")
        msg += sha256(tx["outputs"][in_pos])
    return msg + leaf_hash + b"\x00" + b"\xff\xff\xff\xff"


def verify_p2mr_spend(
    tx: Dict[str, Any], spent: SpentOutputs, in_pos: int
) -> Optional[str]:
    """Check input in_pos against the P2MR output it spends, following BIP 360
    Script Validation. Returns None if the spend is valid, else the reason in
    the words of the invalidSpending errors."""
    stack = list(tx["witnesses"][in_pos])
    program = spent[in_pos][1][2:]
    if not stack:
        return "empty witness"
    if len(stack) < 2:
        return "fewer than two witness elements"
    if len(stack) == 2 and stack[-1][:1] == b"\x50":
        return "annex with fewer than two remaining witness elements"
    annex = None
    if len(stack) >= 3 and stack[-1][:1] == b"\x50":
        annex = stack.pop()
    control = stack.pop()
    script = stack.pop()
    depth, remainder = divmod(len(control) - 1, 32)
    if len(control) < 1 or remainder or depth > CONTROL_MAX_NODE_COUNT:
        return "invalid control block size"
    if control[0] & 1 == 0:
        return "invalid control byte"
    leaf_version = control[0] & 0xFE
    leaf_hash = tagged_hash(
        "TapLeaf", bytes([leaf_version]) + serialize_varbytes(script)
    )
    node = leaf_hash
    for j in range(depth):
        node = tapbranch_hash(node, control[1 + 32 * j : 33 + 32 * j])
    if node != program:
        return "witness program mismatch"
    if leaf_version != 0xC0:
        return None  # unknown leaf version: unencumbered
    return run_checksig_leaf(tx, spent, in_pos, script, stack, leaf_hash, annex)


def run_checksig_leaf(
    tx: Dict[str, Any],
    spent: SpentOutputs,
    in_pos: int,
    script: bytes,
    stack: List[bytes],
    leaf_hash: bytes,
    annex: Optional[bytes],
) -> Optional[str]:
    """Execute a "<32-byte key> OP_CHECKSIG" tapscript leaf (BIP 342)"""
    if len(script) != 34 or script[0] != 0x20 or script[33] != 0xAC:
        raise NotImplementedError(f"tapscript leaf {script.hex()} is not supported")
    if not stack:
        return "missing signature"
    if len(stack) != 1 or not stack[0]:
        return "script failed"
    sig = stack[0]
    hash_type = 0x00
    if len(sig) == 65:
        hash_type = sig[64]
        if hash_type == 0x00 or hash_type not in SIGHASH_TYPES:
            return "invalid hash type"
        sig = sig[:64]
    if len(sig) != 64:
        return "invalid signature"
    try:
        msg = signature_message(tx, spent, in_pos, hash_type, leaf_hash, annex)
    except ValueError:
        return "invalid hash type"
    if not schnorr_verify(tagged_hash("TapSighash", msg), script[1:33], sig):
        return "invalid signature"
    return None


#
# BIP-360 Test Code
#
def collect_leaf_hashes(tree: ScriptTree, depth: int = 0) -> List[bytes]:
    """Recursively collect leaf hashes in order (for verification).
    Applies the same binary-branch and depth checks as compute_merkle_root."""
    _validate_depth("collect_leaf_hashes", depth)
    if isinstance(tree, dict):  # Leaf
        version = tree["leafVersion"]
        script = h2b(tree["script"])
        return [tapleaf_hash(script=script, tapleaf_ver=version)]

    elif isinstance(tree, list):  # Branch: recurse on children
        if len(tree) != 2:
            raise ValueError(f"expected binary branch, got {len(tree)} children")
        hashes: List[bytes] = []
        for sub in tree:
            hashes.extend(collect_leaf_hashes(sub, depth + 1))
        return hashes

    else:
        raise ValueError("Invalid tree node")


def walk_script_tree_paths(
    script_tree: ScriptTree, path: int = 0, depth: int = 0
) -> List[int]:
    """Walk through a script tree and produce a list of the bit-encoded traversal paths for each leaf.
    Used for testing compute_control_block."""
    _validate_depth("walk_script_tree_paths", depth)
    if isinstance(script_tree, dict):
        return [path]
    # Explicit check rather than assert, which python -O removes.
    if not (isinstance(script_tree, list) and len(script_tree) == 2):
        raise ValueError("walk_script_tree_paths: invalid tree node")
    lchild_paths = walk_script_tree_paths(script_tree[0], path, depth + 1)
    rchild_paths = walk_script_tree_paths(
        script_tree[1], path | (1 << depth), depth + 1
    )
    return lchild_paths + rchild_paths


def collect_control_blocks(script_tree: ScriptTree) -> List[bytes]:
    """Return control blocks for all leaves in tree declaration order.
    Note: This ordering is for testing purposes. In practice, you would
    compute the control block for a specific leaf at spend-time using
    `compute_control_block(path, tree)`."""
    leaf_node_paths: List[int] = walk_script_tree_paths(script_tree)
    return [compute_control_block(path, script_tree) for path in leaf_node_paths]


def extract_test_data(v: Dict[str, Any]) -> Dict[str, Any]:
    """Extract test data from a test vector; omitted optional expected keys become _MISSING."""
    given = v.get("given", {})
    intermediary = v.get("intermediary", {})
    expected = v.get("expected", {})

    return {
        "id": v["id"],
        "objective": v["objective"],
        "script_tree": given.get("scriptTree"),
        "leaf_hashes": intermediary.get("leafHashes"),
        "merkle_root": intermediary.get("merkleRoot"),
        "script_pubkey": expected.get("scriptPubKey"),
        "bip350_address": expected.get("bip350Address", _MISSING),
        "script_path_control_blocks": expected.get("scriptPathControlBlocks", _MISSING),
        "error": expected.get("error"),
        "has_internal_pubkey": "internalPubkey" in given,
    }


def run_single_test(v: Dict[str, Any], test_num: int) -> bool:
    """Run a single test vector. Returns True if passed."""
    print(f"\nBIP-360 Test Vector {test_num}\n{'-' * 25}")

    v = extract_test_data(v)

    try:
        # Error Case: P2MR misuse / presence of internal pubkey
        if v["has_internal_pubkey"]:
            if not v["error"]:
                raise AssertionError("expected an error message")
            print(f"Error: {v['error']}")

        # Error Case: Null/missing tree
        elif v["script_tree"] is None:
            if v["merkle_root"] is not None:
                raise AssertionError(f"expected merkle_root None for null tree, got {v['merkle_root']}")
            if v["leaf_hashes"] is not None:
                raise AssertionError(f"expected leaf_hashes None for null tree, got {v['leaf_hashes']}")
            if v["script_pubkey"] is not None:
                raise AssertionError(f"expected script_pubkey None for null tree, got {v['script_pubkey']}")
            if not v["error"]:
                raise AssertionError("expected an error message")
            print(f"Error: {v['error']}")

        # General Case: Single- and Multi-Leaf script trees
        else:
            # test script leaf hashing
            derived_leaf_hashes = [
                h.hex() for h in collect_leaf_hashes(v["script_tree"])
            ]
            if derived_leaf_hashes != v["leaf_hashes"]:
                raise AssertionError(
                    f"leaf hash mismatch:\n"
                    f"  derived: {derived_leaf_hashes}\n"
                    f"  expected: {v['leaf_hashes']}"
                )
            print("Leaf Hashes: [\n" + ",\n".join(derived_leaf_hashes) + "\n]")

            # test merkle root computation
            derived_merkle_root = compute_merkle_root(v["script_tree"]).hex()
            if derived_merkle_root != v["merkle_root"]:
                raise AssertionError(
                    f"merkle root mismatch: "
                    f"derived={derived_merkle_root}, expected={v['merkle_root']}"
                )
            print(f"Merkle Root: {derived_merkle_root}")

            # test scriptPubkey formation
            derived_scriptPubkey = f"5220{derived_merkle_root}"
            if derived_scriptPubkey != v["script_pubkey"]:
                raise AssertionError(
                    f"scriptPubKey mismatch: "
                    f"derived={derived_scriptPubkey}, expected={v['script_pubkey']}"
                )
            print(f"ScriptPubkey: {derived_scriptPubkey}")

            # test address encoding
            if v["bip350_address"] is not _MISSING:
                derived_bip350_address = encode(
                    hrp="bc", witver=2, witprog=s2w(derived_merkle_root)
                )
                if derived_bip350_address != v["bip350_address"]:
                    raise AssertionError(
                        f"bip350 address mismatch: "
                        f"derived={derived_bip350_address}, expected={v['bip350_address']}"
                    )
                print(f"BIP350 Address: {derived_bip350_address}")

            # test control block derivation
            if v["script_path_control_blocks"] is not _MISSING:
                derived_control_blocks = [
                    cb.hex() for cb in collect_control_blocks(v["script_tree"])
                ]
                if derived_control_blocks != v["script_path_control_blocks"]:
                    raise AssertionError(
                        f"control blocks mismatch:\n"
                        f"  derived: {derived_control_blocks}\n"
                        f"  expected: {v['script_path_control_blocks']}"
                    )
                print(
                    "ScriptPathControlBlocks: [\n"
                    + ",\n".join(derived_control_blocks)
                    + "\n]"
                )

        print(f"\nPASSED '{v['id']}' with objective '{v['objective']}'")
        return True

    except AssertionError as e:
        print(f"FAILED '{v['id']}': {e}")
        return False


def check(condition: Any, message: str) -> None:
    """Raise AssertionError unless condition holds. Unlike assert, this still
    runs under python -O."""
    if not condition:
        raise AssertionError(message)


def collect_leaves(tree: ScriptTree) -> List[Dict[str, Any]]:
    """Leaves in tree declaration order, the order of collect_leaf_hashes and
    collect_control_blocks"""
    if isinstance(tree, dict):
        return [tree]
    return [leaf for sub in tree for leaf in collect_leaves(sub)]


def check_valid_spend(group: Dict[str, Any], inp: Dict[str, Any]) -> None:
    """Rederive one scriptPathSpending input and check that it validates"""
    tx = parse_tx(h2b(group["auxiliary"]["fullySignedTx"]))
    spent = [
        (u["amountSats"], h2b(u["scriptPubKey"])) for u in group["given"]["utxosSpent"]
    ]
    check(
        serialize_tx_without_witness(tx).hex() == group["given"]["rawUnsignedTx"],
        "rawUnsignedTx is not fullySignedTx without its witnesses",
    )
    group_hashes = {
        "hashPrevouts": b"".join(txin["outpoint"] for txin in tx["inputs"]),
        "hashAmounts": b"".join(amount.to_bytes(8, "little") for amount, _ in spent),
        "hashScriptPubkeys": b"".join(serialize_varbytes(spk) for _, spk in spent),
        "hashSequences": b"".join(txin["sequence"] for txin in tx["inputs"]),
        "hashOutputs": b"".join(tx["outputs"]),
    }
    for key, data in group_hashes.items():
        check(sha256(data).hex() == group["intermediary"][key], f"{key} mismatch")

    given, inter = inp["given"], inp["intermediary"]
    in_pos = given["txinIndex"]
    tree = given["scriptTree"]
    k = [leaf["id"] for leaf in collect_leaves(tree)].index(given["leafId"])
    leaf_hash = collect_leaf_hashes(tree)[k]
    merkle_root = compute_merkle_root(tree, 0)
    control_block = collect_control_blocks(tree)[k]
    check(leaf_hash.hex() == inter["leafHash"], f"leafHash mismatch: {leaf_hash.hex()}")
    check(
        merkle_root.hex() == inter["merkleRoot"],
        f"merkleRoot mismatch: {merkle_root.hex()}",
    )
    check(
        control_block.hex() == inter["controlBlock"],
        f"controlBlock mismatch: {control_block.hex()}",
    )
    check(
        spent[in_pos][1] == b"\x52\x20" + merkle_root,
        "scriptPubKey is not OP_2 <merkle root>",
    )
    check(
        [w.hex() for w in tx["witnesses"][in_pos]] == inp["expected"]["witness"],
        "witness differs from the one in fullySignedTx",
    )
    witness = tx["witnesses"][in_pos]
    annex = witness[-1] if len(witness) >= 3 and witness[-1][:1] == b"\x50" else None
    stack = witness[:-1] if annex is not None else witness
    check(
        stack[-2:] == [h2b(collect_leaves(tree)[k]["script"]), control_block],
        "witness script and control block are not those of leafId",
    )
    check(
        (annex.hex() if annex else None) == given["annex"],
        "annex differs from the one in the witness",
    )
    if given["privkey"] is not None:
        msg = signature_message(tx, spent, in_pos, given["hashType"], leaf_hash, annex)
        check(msg.hex() == inter["sigMsg"], f"sigMsg mismatch: {msg.hex()}")
        sighash = tagged_hash("TapSighash", msg)
        check(sighash.hex() == inter["sigHash"], "sigHash mismatch")
        sig = schnorr_sign(sighash, h2b(given["privkey"]), bytes(32))
        if given["hashType"] != 0:
            sig += bytes([given["hashType"]])
        check(witness[0] == sig, "witness signature is not privkey's with all-zero aux")
    error = verify_p2mr_spend(tx, spent, in_pos)
    check(error is None, f"valid spend rejected: {error}")


def check_invalid_spend(v: Dict[str, Any]) -> None:
    """Check that one invalidSpending case fails for the reason it gives"""
    given = v["given"]
    tx = parse_tx(h2b(given["rawTx"]))
    # A case with more than one input names it with txinIndex and gives
    # utxosSpent, as the valid groups do. The others spend input 0.
    utxos = given["utxosSpent"] if "utxosSpent" in given else [given["utxoSpent"]]
    in_pos = given.get("txinIndex", 0)
    spent = [(u["amountSats"], h2b(u["scriptPubKey"])) for u in utxos]
    check(len(spent) == len(tx["inputs"]), "one spent output per input")
    spk = spent[in_pos][1]
    check(
        len(spk) == 34 and spk[:2] == b"\x52\x20",
        "scriptPubKey is not OP_2 <32 bytes>",
    )
    error = verify_p2mr_spend(tx, spent, in_pos)
    check(
        error == v["expected"]["error"],
        f"expected {v['expected']['error']!r}, got {error!r}",
    )


def run_spend_case(name: str, case: Callable[..., None], *args: Any) -> bool:
    """Run one spend-path case. Returns True if passed."""
    try:
        case(*args)
        print(f"PASSED '{name}'")
        return True
    except (AssertionError, ValueError, NotImplementedError) as e:
        print(f"FAILED '{name}': {e}")
        return False


def run_spending_tests(path: str) -> int:
    """Run the spend-path test vectors. Returns the number of failed cases."""
    with open(path, "r") as f:
        data = json.load(f)

    results = []
    for gi, group in enumerate(data["scriptPathSpending"]):
        for inp in group["inputSpending"]:
            name = f"group {gi} input {inp['given']['txinIndex']}"
            results.append(run_spend_case(name, check_valid_spend, group, inp))
    for v in data["invalidSpending"]:
        results.append(run_spend_case(v["id"], check_invalid_spend, v))

    print(f"\n{sum(results)}/{len(results)} spend-path tests passed successfully.")
    return len(results) - sum(results)


# Fixed counts, so a dropped case fails instead of printing a smaller total.
NEGATIVE_STRUCTURE_TEST_COUNT = 36
EMPTY_EXPECTATION_TEST_COUNT = 7


def negative_structure_tests() -> None:
    """Malformed trees must raise -- never silently return a wrong root -- including under python -O."""
    print("\nRunning negative structure tests...")
    passed = 0
    leaf_a = {"leafVersion": 0xC0, "script": "51"}
    leaf_b = {"leafVersion": 0xC0, "script": "52"}
    leaf_c = {"leafVersion": 0xC0, "script": "53"}

    # A ternary branch must be refused, never reduced to its first two children.
    ternary: ScriptTree = [leaf_a, leaf_b, leaf_c]
    try:
        compute_merkle_root(ternary)
        raise SystemExit("FAILED: ternary branch accepted")
    except ValueError:
        passed += 1

    # A leaf may sit at depth 128 (m = 128) but never deeper.
    tree: ScriptTree = leaf_a
    for _ in range(CONTROL_MAX_NODE_COUNT):
        tree = [tree, leaf_b]
    cb = compute_control_block(0, tree)  # depth 128: still valid
    if len(cb) != 1 + 32 * CONTROL_MAX_NODE_COUNT:
        raise SystemExit("FAILED: wrong control block length at maximum depth")
    passed += 1
    deepest = tree

    tree = [tree, leaf_b]  # depth 129: consensus-invalid
    for attempt in (lambda: compute_merkle_root(tree), lambda: compute_control_block(0, tree)):
        try:
            attempt()
            raise SystemExit("FAILED: >128-deep tree accepted")
        except ValueError:
            passed += 1

    # The same limit applies when the leaf being spent is shallow but its sibling
    # subtree reaches depth 129: compute_merkle_root refuses this tree, so
    # compute_control_block must refuse it too.
    shallow: ScriptTree = [leaf_c, deepest]  # leaf_c at depth 1, leaf_a at depth 129
    for attempt in (lambda: compute_merkle_root(shallow), lambda: compute_control_block(0, shallow)):
        try:
            attempt()
            raise SystemExit("FAILED: tree with a >128-deep sibling subtree accepted")
        except ValueError:
            passed += 1

    # collect_leaf_hashes applies the same structure checks as compute_merkle_root.
    for bad_tree in (ternary, tree, shallow):
        try:
            collect_leaf_hashes(bad_tree)
            raise SystemExit("FAILED: collect_leaf_hashes accepted a malformed tree")
        except ValueError:
            passed += 1
    if len(collect_leaf_hashes(deepest)) != CONTROL_MAX_NODE_COUNT + 1:
        raise SystemExit("FAILED: collect_leaf_hashes rejected a depth-128 tree")
    passed += 1

    # walk_script_tree_paths applies the same structure and depth checks, including under python -O.
    for bad_tree in (ternary, tree, shallow):
        try:
            walk_script_tree_paths(bad_tree)
            raise SystemExit("FAILED: walk_script_tree_paths accepted a malformed tree")
        except ValueError:
            passed += 1
    if len(walk_script_tree_paths(deepest)) != CONTROL_MAX_NODE_COUNT + 1:
        raise SystemExit("FAILED: walk_script_tree_paths rejected a depth-128 tree")
    passed += 1

    # Invalid depths must be rejected on valid trees and must not bypass the depth limit.
    for target, bad_depth in (
        (tree, -5),
        (leaf_a, -5),
        (leaf_a, True),
        (leaf_a, False),
        (leaf_a, 0.5),
        (leaf_a, CONTROL_MAX_NODE_COUNT + 1),
    ):
        for check in (
            lambda t=target, d=bad_depth: compute_merkle_root(t, d),
            lambda t=target, d=bad_depth: collect_leaf_hashes(t, d),
            lambda t=target, d=bad_depth: walk_script_tree_paths(t, depth=d),
        ):
            try:
                check()
                raise SystemExit(f"FAILED: invalid depth {bad_depth!r} accepted")
            except ValueError:
                passed += 1

    # A leaf at depth 128 is still valid when passed directly.
    compute_merkle_root(leaf_a, CONTROL_MAX_NODE_COUNT)
    passed += 1
    if len(collect_leaf_hashes(leaf_a, CONTROL_MAX_NODE_COUNT)) != 1:
        raise SystemExit("FAILED: collect_leaf_hashes rejected a leaf at depth 128")
    passed += 1
    if walk_script_tree_paths(leaf_a, depth=CONTROL_MAX_NODE_COUNT) != [0]:
        raise SystemExit("FAILED: walk_script_tree_paths rejected a leaf at depth 128")
    passed += 1

    # collect_control_blocks is the path run_single_test uses for the
    # construction vectors, so it must respect the same depth limit.
    cbs = collect_control_blocks(deepest)
    if len(cbs) != CONTROL_MAX_NODE_COUNT + 1 or max(len(cb) for cb in cbs) != 1 + 32 * CONTROL_MAX_NODE_COUNT:
        raise SystemExit("FAILED: collect_control_blocks mishandled a depth-128 tree")
    passed += 1

    if passed != NEGATIVE_STRUCTURE_TEST_COUNT:
        raise SystemExit(
            f"FAILED: {passed} negative structure tests ran, expected {NEGATIVE_STRUCTURE_TEST_COUNT}"
        )
    print(f"{passed}/{NEGATIVE_STRUCTURE_TEST_COUNT} negative structure tests passed.")


def empty_expectation_tests(base: Dict[str, Any]) -> None:
    """An empty or null expected address or control block list must be compared,
    not skipped, while an omitted key is still skipped."""
    print("\nRunning empty and null expectation tests...")
    passed = 0
    with contextlib.redirect_stdout(io.StringIO()):
        if not run_single_test(copy.deepcopy(base), 0):
            raise SystemExit("FAILED: unmodified vector rejected")
    passed += 1
    for key, empty in (("bip350Address", ""), ("scriptPathControlBlocks", [])):
        for label, value in (("empty", empty), ("null", None)):
            bad = copy.deepcopy(base)
            bad["expected"][key] = value
            with contextlib.redirect_stdout(io.StringIO()):
                if run_single_test(bad, 0):
                    raise SystemExit(f"FAILED: {label} expected {key} was not compared")
            passed += 1
        missing = copy.deepcopy(base)
        del missing["expected"][key]
        with contextlib.redirect_stdout(io.StringIO()):
            if not run_single_test(missing, 0):
                raise SystemExit(f"FAILED: missing expected {key} was not skipped")
        passed += 1
    if passed != EMPTY_EXPECTATION_TEST_COUNT:
        raise SystemExit(
            f"FAILED: {passed} empty and null expectation tests ran, expected {EMPTY_EXPECTATION_TEST_COUNT}"
        )
    print(f"{passed}/{EMPTY_EXPECTATION_TEST_COUNT} empty and null expectation tests passed.")


def BIP360_tests() -> None:
    """Run all BIP-360 Test Vectors."""
    print("\nRunning BIP-0360 Pay-to-Merkle-Root (P2MR) Tests...")

    failed = 0
    sample_vector = None
    for name in ("p2mr_construction.json", "p2mr_pqc_construction.json"):
        with open(f"../common/tests/data/{name}", "r") as f:
            test_vectors = json.load(f)["test_vectors"]
        if sample_vector is None:
            sample_vector = next(
                (v for v in test_vectors if v["id"] == "p2mr_two_leaf_same_version"),
                None,
            )

        print(f"\n{name}")
        passed = sum(run_single_test(v, i + 1) for i, v in enumerate(test_vectors))
        failed += len(test_vectors) - passed
        print(f"\n{passed}/{len(test_vectors)} BIP-360 tests passed successfully.")

    print("\np2mr_spending.json")
    failed += run_spending_tests("../common/tests/data/p2mr_spending.json")
    negative_structure_tests()
    if sample_vector is None:
        raise SystemExit("FAILED: sample vector 'p2mr_two_leaf_same_version' not found")
    empty_expectation_tests(sample_vector)
    if failed:
        raise SystemExit(f"BIP-360 test vectors failed: {failed}")


if __name__ == "__main__":
    BIP360_tests()
