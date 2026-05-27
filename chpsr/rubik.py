"""Deterministic Rubik-inspired byte permutation model.

A 16 x 16 matrix is used because it can represent every byte value
exactly once. Singmaster-like commands mutate rows, columns and 4 x 4 quadrant
blocks while preserving the permutation invariant.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from typing import Iterable, Literal

MoveName = Literal["R", "L", "U", "D", "F", "B"]


SIZE = 16
ALPHABET_SIZE = SIZE * SIZE


@dataclass(frozen=True)
class RubikMove:
    """One deterministic matrix mutation command."""

    name: MoveName
    layer: int
    amount: int = 1
    inverse: bool = False


class RubikMatrix:
    """Mutable 16 x 16 substitution state."""

    def __init__(self, seed: bytes) -> None:
        self.seed = bytes(seed)
        self.matrix = self._initial_matrix(self.seed)
        self.positions = self._index_positions()

    @property
    def initial_state_sha256(self) -> str:
        return self.fingerprint()

    @staticmethod
    def _initial_matrix(seed: bytes) -> list[list[int]]:
        values = list(range(ALPHABET_SIZE))
        seed_int = int.from_bytes(hashlib.sha256(seed + b":initial-state").digest(), "big")
        rng = random.Random(seed_int)
        rng.shuffle(values)
        return [values[i : i + SIZE] for i in range(0, ALPHABET_SIZE, SIZE)]

    def _index_positions(self) -> dict[int, tuple[int, int]]:
        return {
            value: (row_index, col_index)
            for row_index, row in enumerate(self.matrix)
            for col_index, value in enumerate(row)
        }

    def fingerprint(self) -> str:
        flattened = bytes(value for row in self.matrix for value in row)
        return hashlib.sha256(flattened).hexdigest()

    def value_at(self, row: int, col: int) -> int:
        return self.matrix[row % SIZE][col % SIZE]

    def position_of(self, value: int) -> tuple[int, int]:
        return self.positions[value]

    def apply(self, move: RubikMove) -> None:
        amount = move.amount % SIZE
        if move.inverse:
            amount = (-amount) % SIZE

        if move.name == "R":
            self._rotate_column(move.layer, amount)
        elif move.name == "L":
            self._rotate_column(SIZE - 1 - move.layer, -amount)
        elif move.name == "U":
            self._rotate_row(move.layer, -amount)
        elif move.name == "D":
            self._rotate_row(SIZE - 1 - move.layer, amount)
        elif move.name == "F":
            self._rotate_block(move.layer % 4, amount)
        elif move.name == "B":
            self._rotate_block(3 - (move.layer % 4), -amount)
        else:  # pragma: no cover - guarded by Literal type.
            raise ValueError(f"Unsupported move: {move.name}")

        self.positions = self._index_positions()

    def apply_many(self, moves: Iterable[RubikMove]) -> None:
        for move in moves:
            self.apply(move)

    def _rotate_row(self, row_index: int, amount: int) -> None:
        row = self.matrix[row_index % SIZE]
        shift = amount % SIZE
        self.matrix[row_index % SIZE] = row[-shift:] + row[:-shift] if shift else row

    def _rotate_column(self, col_index: int, amount: int) -> None:
        col_index %= SIZE
        shift = amount % SIZE
        column = [self.matrix[row][col_index] for row in range(SIZE)]
        rotated = column[-shift:] + column[:-shift] if shift else column
        for row, value in enumerate(rotated):
            self.matrix[row][col_index] = value

    def _rotate_block(self, block_index: int, amount: int) -> None:
        """Rotate a 4 x 4 quadrant to emulate a face turn."""

        block_index %= 4
        top = 0 if block_index < 2 else 8
        left = 0 if block_index % 2 == 0 else 8
        for _ in range(amount % 4):
            block = [row[left : left + 8] for row in self.matrix[top : top + 8]]
            rotated = [list(row) for row in zip(*block[::-1])]
            for row_offset in range(8):
                self.matrix[top + row_offset][left : left + 8] = rotated[row_offset]


class MoveStream:
    """Seeded stream of movement and substitution parameters."""

    _MOVES: tuple[MoveName, ...] = ("R", "L", "U", "D", "F", "B")

    def __init__(self, seed: bytes) -> None:
        self.seed = bytes(seed)

    def frame(self, index: int) -> tuple[RubikMove, int, int]:
        digest = hashlib.shake_256(
            self.seed + b":chpsr-frame:" + index.to_bytes(8, "big")
        ).digest(8)
        move_name = self._MOVES[digest[0] % len(self._MOVES)]
        layer = digest[1] % SIZE
        amount = 1 + (digest[2] % 3) if move_name in ("F", "B") else 1 + (digest[2] % (SIZE - 1))
        row_offset = digest[3] % SIZE
        col_offset = digest[4] % SIZE
        return RubikMove(move_name, layer, amount), row_offset, col_offset


def audit_seed_cycles(seed: bytes, steps: int = 96, minimum_cycle: int = 24) -> None:
    """Reject seeds that produce short repeated Rubik states.

    This is a bounded practical audit. It guards against obviously
    weak early cycles in the deterministic movement stream without trying to
    solve the full permutation order, which is much larger.
    """

    if steps <= minimum_cycle:
        raise ValueError("Cycle audit steps must be greater than minimum_cycle.")

    matrix = RubikMatrix(seed)
    stream = MoveStream(seed)
    initial = matrix.fingerprint()
    for index in range(steps):
        move, _, _ = stream.frame(index)
        matrix.apply(move)
        fingerprint = matrix.fingerprint()
        step = index + 1
        if fingerprint == initial and step < minimum_cycle:
            raise ValueError("Rubik movement stream returns to the initial state too early.")
