# SPDX-License-Identifier: BSD-3-Clause
"""Replay the delegation BIP's signed transaction and scope cases."""

from hashlib import sha256
from pathlib import Path
import re
import sys
import unittest

from delegation import ValidationError, check_delegations, compact_size, tagged_hash

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bip-0340"))
import reference as bip340


VERSION = 0xea  # Used only in the delegation draft's test vectors.
P2MR = b"\x52\x20"


def leaf(version, script):
    return tagged_hash(b"TapLeaf", bytes([version]) + compact_size(len(script)) + script)


def branch(left, right):
    return tagged_hash(b"TapBranch", b"".join(sorted((left, right))))


def selected(version, script, *siblings):
    root = leaf(version, script)
    for sibling in siblings:
        root = branch(root, sibling)
    return P2MR + root, [script, bytes([version | 1]) + b"".join(siblings)]


def digest(data):
    return sha256(data).digest()


def published_vector():
    draft = (Path(__file__).resolve().parents[1] / "bip-scoped-authorization-delegation.md").read_text()
    section = draft.split("## Test Vectors\n", 1)[1]
    raw = bytes.fromhex(section.split("```text\n", 1)[1].split("```", 1)[0])
    spent = [bytes.fromhex(item) for item in re.findall(r"\| Spent output .*? \| `([0-9a-f]+)` \|", section)]
    expected = bytes.fromhex(re.search(r"Source TapSighash digest \| `([0-9a-f]+)`", section).group(1))
    return raw, spent, expected


def parse_fixture(raw):
    """Decode the two native inputs, one output and witness vectors in the example."""
    pos = 0

    def take(size):
        nonlocal pos
        value = raw[pos:pos + size]
        if len(value) != size:
            raise ValueError("truncated transaction fixture")
        pos += size
        return value

    def size():
        # All counts and lengths in this fixture fit in one byte.
        n = take(1)[0]
        if n >= 253:
            raise ValueError("expected single-byte CompactSize")
        return n

    version = int.from_bytes(take(4), "little")
    if take(2) != b"\x00\x01" or size() != 2:
        raise ValueError("expected two witness inputs")
    prevouts, sequences = [], []
    for _ in range(2):
        prevouts.append(take(36))
        if size() != 0:
            raise ValueError("native P2MR requires an empty scriptSig")
        sequences.append(take(4))
    if size() != 1:
        raise ValueError("expected one output")
    output_start = pos
    take(8)
    take(size())
    output = raw[output_start:pos]
    witnesses = [[take(size()) for _ in range(size())] for _ in range(2)]
    lock_time = int.from_bytes(take(4), "little")
    if pos != len(raw):
        raise ValueError("trailing transaction data")
    return version, lock_time, prevouts, sequences, output, witnesses


class DelegationTest(unittest.TestCase):
    def test_signed_transaction_from_draft(self):
        raw, spent, expected = published_vector()
        version, lock_time, prevouts, sequences, output, witnesses = parse_fixture(raw)
        self.assertEqual([out[8:11] for out in spent], [b"\x22" + P2MR] * 2)
        self.assertEqual([len(out) for out in spent], [43, 43])
        # BIP 341 epoch 0, SIGHASH_DEFAULT, input 0, script path without annex.
        header = b"\x00\x00" + version.to_bytes(4, "little") + lock_time.to_bytes(4, "little")
        hashes = (digest(b"".join(prevouts)) + digest(b"".join(out[:8] for out in spent))
                  + digest(b"".join(out[8:] for out in spent)) + digest(b"".join(sequences))
                  + digest(output))
        sigmsg = header + hashes + bytes([2]) + bytes(4)

        def verify(witnesses):
            inputs = [(out[9:], w) for out, w in zip(spent, witnesses, strict=True)]
            check_delegations(inputs, VERSION)
            # The host validates this vector's exact source tapscript (PUSH32 x; CHECKSIG).
            signature, script, control = witnesses[0]
            self.assertEqual((len(script), script[:1], script[-1:], control), (34, b"\x20", b"\xac", b"\xc1"))
            extension = leaf(0xc0, script) + b"\x00" + b"\xff" * 4
            message = tagged_hash(b"TapSighash", sigmsg + extension)
            self.assertEqual(message, expected)
            if not bip340.schnorr_verify(message, script[1:-1], signature):
                raise ValidationError("invalid source signature")

        verify(witnesses)
        source, delegate = witnesses
        changed_signature = bytes([source[0][0] ^ 1]) + source[0][1:]
        with self.assertRaisesRegex(ValidationError, "source signature"):
            verify([[changed_signature, *source[1:]], delegate])
        changed_control = delegate[-1][:-1] + bytes([delegate[-1][-1] ^ 1])
        for mutation, reason in (([b"", *delegate], "only"), ([*delegate, b"\x50"], "only"),
                                 ([delegate[0], changed_control], "root mismatch")):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValidationError, reason):
                verify([source, mutation])

    def test_program_dispatch(self):
        # The model receives the program bytes committed to by TapLeaf.
        source = selected(0xc0, b"\x51")
        sibling = leaf(0xc0, b"\x51")
        check_delegations([source, selected(VERSION, b"\x00", sibling)], VERSION)
        # A raw 04 is an ancestor selector, even if an encoding uses that prefix.
        with self.assertRaisesRegex(ValidationError, "depth"):
            check_delegations([source, selected(VERSION, b"\x04", sibling)], VERSION)

    def test_provisional_removal_requires_matching_root(self):
        # The source clears the pending leaf before its root is known.
        _, witness = selected(0xc0, b"\x51", bytes(32))
        delegate = selected(VERSION, b"\x00", leaf(0xc0, b"\x51"))
        with self.assertRaisesRegex(ValidationError, "root mismatch"):
            check_delegations([(P2MR + bytes(32), witness), delegate], VERSION)

    def test_empty_program_requests_sibling(self):
        _, _, _, _, _, witnesses = parse_fixture(published_vector()[0])
        script = witnesses[0][1]
        b, t = leaf(0xc0, script), leaf(0xc0, b"\x51")
        signer = selected(0xc0, script)
        beside_b = selected(0xc0, b"\x51", b)
        empty = selected(VERSION, b"", b, t)
        explicit = selected(VERSION, b"\x00", b, t)
        self.assertNotEqual(empty[0], explicit[0])
        for delegate in (empty, explicit):
            check_delegations([signer, delegate], VERSION)
            with self.assertRaisesRegex(ValidationError, "earlier source"):
                check_delegations([beside_b, delegate], VERSION)
        e = leaf(VERSION, b"")
        check_delegations([selected(0xc0, script, e), empty], VERSION)
        check_delegations([signer, empty, selected(VERSION, b"\x00", branch(e, b))], VERSION)
        with self.assertRaisesRegex(ValidationError, "earlier source"):
            check_delegations([signer, empty, selected(VERSION, b"\x00", e)], VERSION)
        with self.assertRaisesRegex(ValidationError, "root mismatch"):
            check_delegations([signer, (explicit[0], empty[1])], VERSION)
        with self.assertRaisesRegex(ValidationError, "depth"):
            check_delegations([selected(VERSION, b"")], VERSION)

    def test_root_selector_follows_outer_root(self):
        _, _, _, _, _, witnesses = parse_fixture(published_vector()[0])
        script = witnesses[0][1]
        b, t = leaf(0xc0, script), leaf(0xc0, b"\x51")
        roots = set()
        for program in (b"\xff", b"\xff\x42", b"\xff\x43"):
            with self.subTest(program=program):
                f = leaf(VERSION, program)
                inner = selected(0xc0, script, f)
                outer = selected(0xc0, script, f, t)
                delegate = selected(VERSION, program, b, t)
                roots.add(delegate[0])
                check_delegations([outer, delegate], VERSION)
                with self.assertRaisesRegex(ValidationError, "earlier source"):
                    check_delegations([inner, delegate], VERSION)
                with self.assertRaisesRegex(ValidationError, "earlier source"):
                    check_delegations([selected(VERSION, program)], VERSION)
                with self.assertRaisesRegex(ValidationError, "only"):
                    check_delegations([outer, (delegate[0], [*delegate[1], b"\x50"])], VERSION)
        self.assertEqual(len(roots), 3)
        check_delegations([selected(VERSION, b"\xfe")], VERSION)

    def test_repeated_requests_for_first_export(self):
        script = b"\x51"
        for program in (b"\xff", b"\xff\x42", b"\x01"):
            with self.subTest(program=program):
                source = selected(0xc0, script, leaf(VERSION, program))
                delegate = selected(VERSION, program, leaf(0xc0, script))
                check_delegations([source, delegate, delegate], VERSION)
                with self.assertRaisesRegex(ValidationError, "earlier source"):
                    check_delegations([delegate, delegate], VERSION)

    def test_ancestor_below_distinct_roots(self):
        # The paths share path[127] but diverge at the final branch.
        script, selector = b"\x51", b"\x7f"
        common = [bytes([i]) * 32 for i in range(126)]
        source = selected(0xc0, script, leaf(VERSION, selector), *common, b"S" * 32)
        delegate = selected(VERSION, selector, leaf(0xc0, script), *common, b"D" * 32)
        check_delegations([source, delegate], VERSION)
        with self.assertRaisesRegex(ValidationError, "earlier source"):
            check_delegations([delegate], VERSION)

    def test_nested_sibling_delegation(self):
        t = leaf(0xc0, b"\x51")
        d = leaf(VERSION, b"\x00")
        r1 = branch(d, t)
        source = selected(0xc0, b"\x51")
        inner = selected(VERSION, b"\x00", t, d)
        outer = selected(VERSION, b"\x00", r1)
        self.assertEqual(inner[0], outer[0])
        check_delegations([source, inner, outer], VERSION)

        for inputs in ([inner, outer], [source, outer, inner],
                       [source, inner, outer, selected(VERSION, b"\x00", d)]):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ValidationError, "earlier source"):
                check_delegations(inputs, VERSION)

    def test_export_scope_and_order(self):
        _, _, _, _, _, witnesses = parse_fixture(published_vector()[0])
        source_script = witnesses[0][1]
        b = leaf(0xc0, source_script)
        d, a = leaf(VERSION, b"\x00"), leaf(VERSION, b"\x01")
        t = leaf(0xc0, b"\x51")
        r = branch(d, b)

        # Reverse-scan diagram. As in the other scope cases, assume the
        # host has checked both signing scripts in their input contexts.
        x, y, z, h = (leaf(0xc0, bytes([opcode])) for opcode in range(0x52, 0x56))
        g_script = b"\x61" + source_script  # OP_NOP before CHECKSIG script
        g = leaf(0xc0, g_script)
        c = branch(g, a)
        j = branch(leaf(VERSION, b"\xff"), h)
        inputs = [
            selected(0xc0, source_script, x, y),
            selected(0xc0, g_script, a, y),
            selected(VERSION, b"\x00", b, z),
            selected(VERSION, b"\x01", g, j),
            selected(VERSION, b"", r, t),
            selected(VERSION, b"\xff", h, c),
        ]
        check_delegations(inputs, VERSION)
        for missing in (0, 1):
            with self.subTest(missing=missing), self.assertRaisesRegex(ValidationError, "earlier source"):
                check_delegations(inputs[:missing] + inputs[missing + 1:], VERSION)

        signer = selected(0xc0, source_script)
        deleg = selected(VERSION, b"\x00", b)
        check_delegations([signer, deleg, selected(VERSION, b"\x00", r)], VERSION)
        check_delegations([signer, deleg, deleg], VERSION)
        check_delegations([selected(0xc0, source_script, a), selected(VERSION, b"\x01", b, t)], VERSION)
        for inputs in ([signer, selected(VERSION, b"\x00", r)],
                       [deleg, signer], [selected(0xc0, b"\x51", b), deleg],
                       [signer, deleg, selected(VERSION, b"\x00", d)]):
            with self.subTest(inputs=inputs), self.assertRaisesRegex(ValidationError, "earlier source"):
                check_delegations(inputs, VERSION)
        for selector in (0, 1, 128):
            with self.subTest(selector=selector), self.assertRaisesRegex(ValidationError, "depth"):
                check_delegations([selected(VERSION, bytes([selector]))], VERSION)

        # A suffix changes the commitment and leaves the first byte's rule intact.
        with_suffix = selected(VERSION, b"\x00additional", b)
        check_delegations([signer, with_suffix], VERSION)
        with self.assertRaisesRegex(ValidationError, "earlier source"):
            check_delegations([signer, with_suffix, selected(VERSION, b"\x00", r)], VERSION)
        reserved = b"\x81reserved"
        rh = leaf(VERSION, reserved)
        reserved_source = P2MR + rh, [b"argument", reserved, b"\xeb", b"\x50"]
        check_delegations([reserved_source, selected(VERSION, b"\x00", rh)], VERSION)
        with self.assertRaisesRegex(ValidationError, "root mismatch"):
            check_delegations([(P2MR + b, [reserved, b"\xeb"])], VERSION)
