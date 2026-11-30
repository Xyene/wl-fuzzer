"""Generic ddmin (delta-debugging minimization).

`ddmin(items, predicate)` returns a minimal sublist of `items` that still
satisfies `predicate` (predicate(sublist) -> bool).  Results are cached by
the frozenset of chosen indices so a slow predicate (a cold compositor boot) is
never run twice on the same subset.
"""
from __future__ import annotations


def ddmin(items, predicate, cache=None):
    if cache is None:
        cache = {}
    items = list(items)

    def test(subset_idx):
        key = tuple(subset_idx)
        if key in cache:
            return cache[key]
        r = predicate([items[i] for i in subset_idx])
        cache[key] = r
        return r

    idx = list(range(len(items)))
    # sanity: full set must satisfy
    if not idx or not test(tuple(idx)):
        return items

    # If the predicate raises (e.g. a time budget), stop and return the best
    # reduction found so far rather than discarding all progress.
    try:
        n = 2
        while len(idx) >= 2:
            chunk = max(1, len(idx) // n)
            subsets = [idx[i:i + chunk] for i in range(0, len(idx), chunk)]
            reduced = False
            # try removing each complement (keep everything but one chunk)
            for s in subsets:
                comp = [i for i in idx if i not in set(s)]
                if comp and test(tuple(comp)):
                    idx = comp
                    n = max(n - 1, 2)
                    reduced = True
                    break
            if reduced:
                continue
            # try each chunk alone
            for s in subsets:
                if len(s) < len(idx) and test(tuple(s)):
                    idx = s
                    n = 2
                    reduced = True
                    break
            if reduced:
                continue
            if n >= len(idx):
                break
            n = min(len(idx), n * 2)
    except Exception:
        pass   # budget exhausted or predicate failure: keep best-so-far

    return [items[i] for i in idx]
