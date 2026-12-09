"""Double-spend success models used in E3 and V5.

Kept separate from analysis.py so they can be unit-tested without running the full analysis.
"""
import math


def nakamoto_p(q, z):
    """Nakamoto (2008) Sec. 11: probability an attacker with share q ever catches up from z blocks behind."""
    p = 1.0 - q
    if q >= p:
        return 1.0
    lam, s = z * (q / p), 1.0
    for k in range(z + 1):
        pois = math.exp(-lam + (k * math.log(lam) if lam > 0 else 0.0) - math.lgamma(k + 1)) if (lam > 0 or k == 0) else 0.0
        s -= pois * (1 - (q / p) ** (z - k))
    return min(1.0, max(0.0, s))  # clamp floating-point round-off


def z_for(q, target=0.001):
    """Smallest number of confirmations z for which nakamoto_p(q, z) < target."""
    return next(z for z in range(100000) if nakamoto_p(q, z) < target)


def rosenfeld_p(q, n):
    """Rosenfeld (2014) exact model: attacker with share q succeeds after the merchant waits n confirmations."""
    p = 1.0 - q
    if q >= p:
        return 1.0
    if n == 0:
        return 1.0
    lp, lq, tot = math.log(p), math.log(q), 0.0
    for m in range(n + 1):
        lc = math.lgamma(m + n) - math.lgamma(m + 1) - math.lgamma(n)
        tot += math.exp(lc + n * lp + m * lq) - math.exp(lc + m * lp + n * lq)
    return min(1.0, max(0.0, 1.0 - tot))  # clamp floating-point round-off
