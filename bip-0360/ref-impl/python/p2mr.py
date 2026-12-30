"""
Simple example of construction for Pay-to-Merkle-Root (P2MR) outputs and control blocks.

Usage: python -m p2mr
"""

from enum import Enum
from typing import Any, Dict, List, Union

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

# Tapleaf hash of the empty script under leaf version 0xC0. A leaf with this hash
# can be spent by anyone who knows its Merkle path (see Security in the BIP).
EMPTY_LEAF_HASH = bytes.fromhex("83d956a5b36109f8f667aa9b366e8479942e32396455b5f43b6df917768e4d45")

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


def has_empty_leaf_script(tree: ScriptTree) -> bool:
    """True if the tree contains an empty tapscript (0xC0) leaf, which anyone can spend."""
    return EMPTY_LEAF_HASH in collect_leaf_hashes(tree)


# Fixed counts, so a dropped case fails instead of printing a smaller total.
NEGATIVE_STRUCTURE_TEST_COUNT = 36
EMPTY_EXPECTATION_TEST_COUNT = 7
EMPTY_LEAF_TEST_COUNT = 7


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


def empty_leaf_tests() -> None:
    """A tree that contains an empty leaf script is valid and must be constructible,
    and must be detectable so that callers can refuse or warn."""
    print("\nRunning empty leaf script tests...")
    passed = 0
    leaf_a = {"leafVersion": 0xC0, "script": "51"}
    leaf_b = {"leafVersion": 0xC0, "script": "52"}
    empty = {"leafVersion": 0xC0, "script": ""}

    # Its tapleaf hash is a fixed value, and both control blocks of a two-leaf
    # tree commit to the Merkle root.
    if tapleaf_hash(b"", 0xC0) != EMPTY_LEAF_HASH:
        raise SystemExit("FAILED: wrong tapleaf hash for the empty script")
    passed += 1
    tree: ScriptTree = [leaf_a, empty]
    root = compute_merkle_root(tree)
    cb = compute_control_block(0, tree)  # spends leaf_a: its sibling is the empty leaf
    if len(cb) != 33 or cb[0] != 0xC1 or cb[1:33] != EMPTY_LEAF_HASH:
        raise SystemExit("FAILED: wrong control block next to an empty leaf script")
    passed += 1
    if tapbranch_hash(tapleaf_hash(bytes.fromhex("51"), 0xC0), cb[1:33]) != root:
        raise SystemExit("FAILED: sibling of an empty leaf script not constructible")
    passed += 1
    cb = compute_control_block(1, tree)  # spends the empty leaf
    if len(cb) != 33 or cb[0] != 0xC1:
        raise SystemExit("FAILED: wrong control block for an empty leaf script")
    passed += 1
    if tapbranch_hash(EMPTY_LEAF_HASH, cb[1:33]) != root:
        raise SystemExit("FAILED: empty leaf script not constructible")
    passed += 1

    # Such a tree must be detectable. The same script under another leaf version
    # is a different leaf and is not flagged.
    if not has_empty_leaf_script(tree) or not has_empty_leaf_script(empty):
        raise SystemExit("FAILED: empty leaf script not detected")
    passed += 1
    if has_empty_leaf_script([leaf_a, leaf_b]) or has_empty_leaf_script({"leafVersion": 0xFA, "script": ""}):
        raise SystemExit("FAILED: empty leaf script detected where there is none")
    passed += 1

    if passed != EMPTY_LEAF_TEST_COUNT:
        raise SystemExit(
            f"FAILED: {passed} empty leaf script tests ran, expected {EMPTY_LEAF_TEST_COUNT}"
        )
    print(f"{passed}/{EMPTY_LEAF_TEST_COUNT} empty leaf script tests passed.")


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
    negative_structure_tests()
    if sample_vector is None:
        raise SystemExit("FAILED: sample vector 'p2mr_two_leaf_same_version' not found")
    empty_expectation_tests(sample_vector)
    empty_leaf_tests()
    if failed:
        raise SystemExit(f"BIP-360 test vectors failed: {failed}")


if __name__ == "__main__":
    BIP360_tests()
