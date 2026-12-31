# SPDX-License-Identifier: BSD-3-Clause
"""P2MR path authentication and transaction-local delegation in one pass."""

from collections.abc import Sequence
from hashlib import sha256


class ValidationError(ValueError):
    """The transaction fails a validation rule."""


def tagged_hash(tag: bytes, *parts: bytes) -> bytes:
    prefix = sha256(tag).digest()
    h = sha256(prefix + prefix)
    for part in parts:
        h.update(part)
    return h.digest()


def compact_size(value: int) -> bytes:
    if not isinstance(value, int) or not 0 <= value <= 0xffffffffffffffff:
        raise ValueError("CompactSize value out of range")
    if value < 253:
        return bytes([value])
    if value <= 0xFFFF:
        return b"\xfd" + value.to_bytes(2, "little")
    if value <= 0xFFFFFFFF:
        return b"\xfe" + value.to_bytes(4, "little")
    return b"\xff" + value.to_bytes(8, "little")


def tapbranch(left: bytes, right: bytes) -> bytes:
    return tagged_hash(b"TapBranch", *sorted((left, right)))


def check_delegations(inputs: Sequence[tuple[bytes, Sequence[bytes]]],
                      delegation_version: int) -> None:
    """Check raw BIP 360 proofs and delegation in one reverse scan.

    Each input pairs its spent scriptPubKey with its witness, in transaction
    order. The caller checks ordinary spending conditions separately.
    """
    unsatisfied_targets = set()
    export = unsatisfied_targets.discard
    request = unsatisfied_targets.add

    for spent_script_pubkey, witness in reversed(inputs):
        if len(spent_script_pubkey) != 34 or spent_script_pubkey[:2] != b"\x52\x20":
            continue
        if len(witness) < 2:
            raise ValidationError("missing P2MR witness")
        has_annex = witness[-1].startswith(b"\x50")
        if has_annex and len(witness) < 3:
            raise ValidationError("P2MR annex without a control block")
        witness_end = len(witness) - int(has_annex)
        leaf_program, control_block = witness[witness_end - 2], witness[witness_end - 1]
        if (not 1 <= len(control_block) <= 4097
                or len(control_block) % 32 != 1
                or not control_block[0] & 1):
            raise ValidationError("invalid P2MR control block")

        leaf_version = control_block[0] & 0xfe
        depth = (len(control_block) - 1) // 32

        remaining_siblings = (
            control_block[offset:offset + 32]
            for offset in range(1, len(control_block), 32)
        )
        path_hash = tagged_hash(
            b"TapLeaf", bytes([leaf_version]), compact_size(len(leaf_program)), leaf_program
        )
        selector = leaf_program[0] if leaf_program else 0x00

        if leaf_version != delegation_version or 0x81 <= selector <= 0xfe:
            target_hash = None
            if unsatisfied_targets:
                export(path_hash)
        elif has_annex or len(witness) != 2:
            raise ValidationError("active delegation requires only the leaf and control block")
        elif selector == 0x00:
            if depth == 0:
                raise ValidationError("sibling request requires positive depth")
            target_hash = control_block[1:33]
        else:
            levels_to_target = depth if selector == 0xff else selector
            if levels_to_target > depth:
                raise ValidationError("delegation selector exceeds path depth")
            for _ in range(levels_to_target):
                path_hash = tapbranch(path_hash, next(remaining_siblings))
            target_hash = path_hash

        for sibling_hash in remaining_siblings:
            path_hash = tapbranch(path_hash, sibling_hash)
            if unsatisfied_targets:
                export(path_hash)

        # A mismatch invalidates the whole scan, including provisional removals.
        if path_hash != spent_script_pubkey[2:]:
            raise ValidationError("P2MR root mismatch")
        # Only an earlier input may discharge this request.
        if target_hash is not None:
            request(target_hash)

    if unsatisfied_targets:
        raise ValidationError("delegation has no earlier source")
