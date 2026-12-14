"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    # TODO 1: Slide the crib over the ciphertext. Discard every offset
    # with any plaintext/ciphertext letter collision (Enigma never
    # enciphers a letter to itself). Return sorted zero-based offsets.
    c_text = normalize(ciphertext)
    w_crib = normalize(crib)
    if not w_crib or len(w_crib) > len(c_text):
        return []

    valid_offsets = []
    for start in range(len(c_text) - len(w_crib) + 1):
        has_collision = False
        for j, p_char in enumerate(w_crib):
            if c_text[start + j] == p_char:
                has_collision = True
                break
        if not has_collision:
            valid_offsets.append(start)
    return valid_offsets


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        # TODO 2: Return the incident edge count for each letter.
        counts: dict[str, int] = {}
        for _, p, c in self._edges:
            counts[p] = counts.get(p, 0) + 1
            counts[c] = counts.get(c, 0) + 1
        return counts
    
    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        # TODO 2: Prefer the highest-degree letter; alphabetically on ties.
        deg_map = self.degrees()
        if not deg_map:
            return self._crib[0]
        best_letter, _ = min(deg_map.items(), key=lambda item: (-item[1], item[0]))
        return best_letter

def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    # TODO 4: Construct three Phase 1 Rotor objects and a Reflector.
    # For i in range(last_index + 1):
    #   * check notch states BEFORE movement
    #   * advance the necessary rotors
    #   * for every contact x=0..25, calculate rotor-only transformation
    #     R_i(x) using forward rotor trip, reflector, backward rotor trip
    # Return a list of length last_index+1, each a tuple of 26 indices.
    if last_index < 0:
        return []

    w0, n0 = ROTOR_SPECS[order[0]]
    w1, n1 = ROTOR_SPECS[order[1]]
    w2, n2 = ROTOR_SPECS[order[2]]

    left = Rotor(order[0], w0, n0, positions[0])
    mid = Rotor(order[1], w1, n1, positions[1])
    right = Rotor(order[2], w2, n2, positions[2])
    refl = Reflector(REFLECTOR_B)

    tables = []
    for _ in range(last_index + 1):
        mid_notch = mid.at_notch
        right_notch = right.at_notch

        if mid_notch:
            left.advance()
            mid.advance()
        elif right_notch:
            mid.advance()
        right.advance()

        row = []
        for x in range(26):
            y = right.forward(x)
            y = mid.forward(y)
            y = left.forward(y)
            y = refl.reflect(y)
            y = left.backward(y)
            y = mid.backward(y)
            y = right.backward(y)
            row.append(y)
        tables.append(tuple(row))

    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        # TODO 3: Exhaustively try each allowed rotor order, three-letter
        # starting windows, and valid crib offset using make_machine(...).
        # Decrypt from index 0, since stepping before the crib still matters.
        # Return ALL matches as (order_tuple, windows, offset), in exploration
        # order, not just the first match.

        order_list = list(permutations(["I", "II", "III"])) if orders is None else [tuple(o) for o in orders]
        offset_list = self.alignments() if offsets is None else list(offsets)
        pos_list = ["".join(p) for p in product(ALPHABET, repeat=3)] if positions is None else list(positions)

        hits = []
        for order in order_list:
            for pos in pos_list:
                for off in offset_list:
                    if off < 0 or off + len(self.crib) > len(self.ciphertext):
                        continue
                    m = make_machine(order=order, positions=pos)
                    out = m.process_text(self.ciphertext[:off + len(self.crib)])
                    if out[off:off + len(self.crib)] == self.crib:
                        hits.append((order, pos, off))
        return hits

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        # TODO 5: Build rotor-only permutation tables with _core_tables.
        # Let S be the unknown reciprocal plugboard, R_i the rotor+reflector
        # core at absolute index i: S(C_i) = R_i(S(P_i)).
        # Begin with S(test_letter)=guessed_partner and its reciprocal.
        # Propagate until nothing new is learned. Contradictions must raise
        # ValueError. Reject > max_pairs nontrivial swaps.
        # Return partial mapping, pair list, fixed letters, and counts of
        # checked / unresolved menu edges (see instructor specification).
        t_let = normalize(test_letter)
        g_let = normalize(guessed_partner)
        if len(t_let) != 1 or len(g_let) != 1:
            raise ValueError('Test letter and guessed partner must be single letters')

        max_idx = max((idx for idx, _, _ in menu.edges), default=-1)
        tables = _core_tables(order, positions, max_idx)

        mapping: dict[str, str] = {}
        _assign(mapping, t_let, g_let)
        if _pair_count(mapping) > max_pairs:
            raise ValueError('Too many plugboard pairs')

        checked = set()
        changed = True
        while changed:
            changed = False
            for edge in menu.edges:
                idx, p_char, c_char = edge
                r_table = tables[idx]

                if p_char in mapping:
                    sp_idx = ALPHABET.index(mapping[p_char])
                    sc_char = ALPHABET[r_table[sp_idx]]
                    if _assign(mapping, c_char, sc_char):
                        changed = True
                    checked.add(edge)
                    if _pair_count(mapping) > max_pairs:
                        raise ValueError('Too many plugboard pairs')

                if c_char in mapping:
                    sc_idx = ALPHABET.index(mapping[c_char])
                    sp_idx = r_table.index(sc_idx)
                    sp_char = ALPHABET[sp_idx]
                    if _assign(mapping, p_char, sp_char):
                        changed = True
                    checked.add(edge)
                    if _pair_count(mapping) > max_pairs:
                        raise ValueError('Too many plugboard pairs')

        pairs = sorted((a, b) for a, b in mapping.items() if a < b)
        fixed = sorted(ch for ch, target in mapping.items() if ch == target)

        return {
            'mapping': mapping,
            'pairs': pairs,
            'fixed': fixed,
            'checked_edges': len(checked),
            'unresolved_edges': len(menu.edges) - len(checked),
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        # TODO 6: For each candidate starting window and each hypothesized
        # partner, call propagate(). Discard contradictions and report all
        # surviving partial hypotheses. Never claim they are complete keys.

        chosen = menu.suggested_test_letter() if test_letter is None else normalize(test_letter)
        stops = []

        for pos in positions_to_try:
            for partner in normalize(partners):
                try:
                    res = self.propagate(menu, order, pos, chosen, partner, max_pairs)
                    res['positions'] = pos
                    res['test_letter'] = chosen
                    res['partner'] = partner
                    stops.append(res)
                except ValueError:
                    pass

        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        # TODO 7: Build a fresh completed Phase 1 machine with ALL proposed
        # plugboard pairs, decrypt the ciphertext, and check its crib slice.
        # Return a dict matching the documented instructor interface.
        
        pair_list = list(pairs)
        machine = make_machine(order=order, positions=positions)
        plaintext = machine.process_text(self._ciphertext)
        start = self.menu.offset
        end = start + len(self.menu.crib)

        return {
            'matches_crib': plaintext[start:end] == self.menu.crib,
            'plaintext': plaintext,
            'order': tuple(order),
            'positions': positions,
            'pairs': pair_list,
            }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()
