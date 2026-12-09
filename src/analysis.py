"""Replication code for
"Decentralized Ledgers, Centralized Losses: Where Blockchain Security Fails in Practice" (A. Bhuiyan).

E1  Where are losses realized?  All 1,395 incidents in the DefiLlama hacks database (mirror of
    api.llama.fi/hacks generated 2026-12-07), classified mechanically from DefiLlama's own
    `classification` field, split by system type (custodial exchange vs. on-chain protocol), by year,
    with technique-level and outlier sensitivity analyses and a base rate for consensus (51%) attacks.
E2  How concentrated is consensus?  Bitcoin mining-pool shares from the mempool.space API (1w, 1m,
    3m, 1y windows + ten weekly dashboard snapshots); Ethereum staking-entity shares from two dated
    sources.
E3  What does concentration imply?  Attacker success probability from Nakamoto (2008, Sec. 11) for
    coalitions of the largest pools; the implementation is checked against Nakamoto's own tables.

Run: python3 src/analysis.py   -> results/*.csv, results/summary.txt, figures/*.pdf|png
"""
import csv
import re
import json
import math
import os
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA, RES, FIG = (os.path.join(HERE, d) for d in ("data", "results", "figures"))
os.makedirs(RES, exist_ok=True)
os.makedirs(FIG, exist_ok=True)

# validated categorical slots (dataviz reference palette, light mode)
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
INK, INK2, GRID = "#1a1a1a", "#5c5c5c", "#dddddd"
plt.rcParams.update({
    "font.family": "serif", "font.serif": ["STIXGeneral", "Times New Roman", "DejaVu Serif"], "mathtext.fontset": "stix",
    "font.size": 8, "axes.edgecolor": INK2, "axes.labelcolor": INK, "xtick.color": INK2,
    "ytick.color": INK2, "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42,
})

out = []
def note(s=""):
    print(s)
    out.append(s)

def pct(a, b):
    return 100.0 * a / b if b else float("nan")


# =============================================================== E1: incident population
raw = json.load(open(os.path.join(DATA, "defillama_hacks_2026-12-07.json")))
inc = raw["data"]
assert len(inc) == raw["count"] == 1395

consensus_keys = {(r["date"], r["name"]) for r in csv.DictReader(open(os.path.join(DATA, "consensus_attacks.csv")))}

# Failure layer, mechanically from DefiLlama's own `classification` field.
OFFCHAIN = {"Key Compromise", "Frontend & Infrastructure", "Social Engineering"}
ONCHAIN = {"Access Control", "Bridge & Cross-Chain", "Token & Share Accounting", "Oracle Manipulation",
           "Input Validation", "Reentrancy", "Protocol Logic", "Governance", "Market Manipulation"}
FRAUD = {"Rugpull"}
def layer(r):
    if (r["date"], r["name"]) in consensus_keys:
        return "Consensus (51%)"          # the only override of DefiLlama's labels (see data/consensus_attacks.csv)
    c = r["classification"]
    if c in OFFCHAIN: return "Off-chain operations"
    if c in ONCHAIN:  return "On-chain code"
    if c in FRAUD:    return "Insider fraud"
    return "Unclassified"

# Sensitivity: technique-level rule (moves key/signer/infrastructure techniques filed under code classes).
OFF_TECH = ("key", "phish", "signer", "malware", "dns", "frontend", "supply chain", "insider", "admin drain",
            "social", "impersonat", "api ", "database", "credential", "proxy upgrade hijack", "cloud")
def layer_tech(r):
    base = layer(r)
    if base in ("Consensus (51%)", "Insider fraud", "Unclassified"):
        return base
    t = (r["technique"] or "").lower() + " "
    return "Off-chain operations" if any(k in t for k in OFF_TECH) else "On-chain code"

CUSTODIAL = {"CEX"}
ONCHAIN_SYS = {"DeFi Protocol", "Chain", "Layer 1", "Token", "NFTfi", "Liquidity Pool", "DAO",
               "Prediction Market", "RWA", "NFT Marketplace"}
def system(r):
    t = r["target_type"]
    if t in CUSTODIAL:   return "Custodial exchanges"
    if t in ONCHAIN_SYS: return "On-chain protocols"
    return "Other"

for r in inc:
    r["usd"] = float(r["amount_usd"] or 0.0)
    r["layer"], r["layer_t"], r["system"], r["year"] = layer(r), layer_tech(r), system(r), int(r["date"][:4])

TOT, N = sum(r["usd"] for r in inc), len(inc)
note("E1  DefiLlama hacks (mirror generated %s)" % raw["generated_at"])
note(f"incidents={N}, with amount={sum(1 for r in inc if r['amount_usd'])}, total=${TOT/1e9:.2f}B, "
     f"span {min(r['date'] for r in inc)}..{max(r['date'] for r in inc)}")

LAYERS = ["Off-chain operations", "On-chain code", "Consensus (51%)", "Insider fraud", "Unclassified"]
def by(rows, key):
    d = defaultdict(lambda: [0, 0.0])
    for r in rows:
        d[r[key]][0] += 1
        d[r[key]][1] += r["usd"]
    return d

rows_out = []
def report(label, rows, key="layer"):
    t, n = sum(r["usd"] for r in rows), len(rows)
    d = by(rows, key)
    note(f"\n[{label}] n={n}, ${t/1e9:.2f}B  by {key}")
    for g in LAYERS:
        if g in d:
            k, v = d[g]
            note(f"  {g:22s} n={k:4d} ({pct(k, n):5.1f}% of incidents)  ${v/1e9:6.2f}B ({pct(v, t):5.1f}% of value)")
            rows_out.append([label, key, g, k, round(pct(k, n), 1), round(v / 1e6, 1), round(pct(v, t), 1)])
    return d

report("All incidents", inc)
report("All incidents, technique-level rule", inc, "layer_t")
report("Excluding Binance 2026 and LuBian 2020", [r for r in inc if (r["name"], r["date"]) not in (("Binance CEX", "2026-10-29"), ("LuBian", "2020-12-28"))])
for s in ["Custodial exchanges", "On-chain protocols", "Other"]:
    sub = [r for r in inc if r["system"] == s]
    report(s, sub)
    report(s + ", technique-level rule", sub, "layer_t")
report("Bridge incidents", [r for r in inc if r["bridge_hack"]])
report("On-chain protocols, excluding bridges", [r for r in inc if r["system"] == "On-chain protocols" and not r["bridge_hack"]])

note("\nSystem shares of total value:")
for s in ["Custodial exchanges", "On-chain protocols", "Other"]:
    sub = [r for r in inc if r["system"] == s]
    note(f"  {s:20s} n={len(sub):4d} ({pct(len(sub), N):4.1f}%)  ${sum(r['usd'] for r in sub)/1e9:5.2f}B ({pct(sum(r['usd'] for r in sub), TOT):4.1f}%)")

# heavy tail
srt = sorted((r["usd"] for r in inc), reverse=True)
top1 = math.ceil(0.01 * N)
note(f"\nHeavy tail: top {top1} incidents (1%) = {pct(sum(srt[:top1]), TOT):.1f}% of value; "
     f"top 25 = {pct(sum(srt[:25]), TOT):.1f}%; median loss among incidents with amount = "
     f"${sorted(r['usd'] for r in inc if r['amount_usd'])[len([1 for r in inc if r['amount_usd']])//2]/1e6:.2f}M")

# composition of the tail: are the largest incidents disproportionately off-chain?
ranked = sorted(inc, key=lambda r: -r["usd"])
for k in (14, 25, 100):
    top = ranked[:k]
    note(f"Top {k} incidents: {sum(r['layer']=='Off-chain operations' for r in top)} off-chain "
         f"({pct(sum(r['layer']=='Off-chain operations' for r in top), k):.0f}%), vs {pct(sum(r['layer']=='Off-chain operations' for r in inc), N):.1f}% of all incidents")
def fisher_greater(a, b, c, d):
    """One-sided Fisher exact test: P(X >= a) for table [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    def lp(x):
        return (math.lgamma(n1 + 1) - math.lgamma(x + 1) - math.lgamma(n1 - x + 1)
                + math.lgamma(n2 + 1) - math.lgamma(k - x + 1) - math.lgamma(n2 - k + x + 1)
                - (math.lgamma(n1 + n2 + 1) - math.lgamma(k + 1) - math.lgamma(n1 + n2 - k + 1)))
    return sum(math.exp(lp(x)) for x in range(a, min(n1, k) + 1))
a = sum(r["layer"] == "Off-chain operations" for r in ranked[:100]); b = 100 - a
c = sum(r["layer"] == "Off-chain operations" for r in ranked[100:]); d = len(ranked) - 100 - c
note(f"Fisher exact (one-sided), off-chain over-represented in top 100: {a}/100 vs {c}/{c+d}, p = {fisher_greater(a, b, c, d):.2e}")
rest = ranked[100:]
note(f"Outside the top 100 incidents (n={len(rest)}): off-chain share of value {pct(sum(r['usd'] for r in rest if r['layer']=='Off-chain operations'), sum(r['usd'] for r in rest)):.1f}%")

# consensus base rate
cons = [r for r in inc if r["layer"] == "Consensus (51%)"]
assert len(cons) == len(consensus_keys), "every listed consensus attack must match a DefiLlama record"
note(f"\nConsensus (51%) attacks: n={len(cons)}, ${sum(r['usd'] for r in cons)/1e6:.1f}M "
     f"({pct(sum(r['usd'] for r in cons), TOT):.2f}% of value), years {min(r['year'] for r in cons)}-{max(r['year'] for r in cons)}, "
     f"largest ${max(r['usd'] for r in cons)/1e6:.1f}M; chains: {sorted(set(r['name'] for r in cons))}")

with open(os.path.join(RES, "e1_loss_by_layer.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["subset", "rule", "layer", "incidents", "incident_share_pct", "loss_usd_m", "value_share_pct"])
    w.writerows(rows_out)

# by-year trend (value and count shares of off-chain operations)
years = list(range(2018, 2027))
trend = []
for y in years:
    sub = [r for r in inc if r["year"] == y]
    t = sum(r["usd"] for r in sub)
    off = [r for r in sub if r["layer"] == "Off-chain operations"]
    trend.append((y, len(sub), t, pct(sum(r["usd"] for r in off), t), pct(len(off), len(sub))))
note("\nBy year: incidents, value, off-chain share of value, off-chain share of incidents")
with open(os.path.join(RES, "e1_trend_by_year.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["year", "incidents", "loss_usd_m", "offchain_value_share_pct", "offchain_incident_share_pct"])
    for y, n, t, v, c in trend:
        note(f"  {y}: n={n:3d}  ${t/1e9:5.2f}B  value {v:5.1f}%  incidents {c:5.1f}%")
        w.writerow([y, n, round(t / 1e6, 1), round(v, 1), round(c, 1)])

# Figure 2: value by system type, split by failure layer
systems = ["Custodial exchanges", "On-chain protocols", "Other"]
colors = {"Off-chain operations": BLUE, "On-chain code": ORANGE, "Consensus (51%)": INK2, "Insider fraud": YELLOW}
hatch = {"Off-chain operations": "", "On-chain code": "////", "Consensus (51%)": "", "Insider fraud": "...."}
fig, ax = plt.subplots(figsize=(3.45, 2.1))
y = [2, 1, 0]
left = [0.0, 0.0, 0.0]
for g in ["Off-chain operations", "On-chain code", "Insider fraud"]:
    vals = [sum(r["usd"] for r in inc if r["system"] == s and r["layer"] == g) / 1e9 for s in systems]
    ax.barh(y, vals, left=left, color=colors[g], hatch=hatch[g], edgecolor="white", linewidth=0.6, height=0.6, label=g)
    left = [a + b for a, b in zip(left, vals)]
for yi, s, l in zip(y, systems, left):
    sub = [r for r in inc if r["system"] == s]
    off = pct(sum(r["usd"] for r in sub if r["layer"] == "Off-chain operations"), sum(r["usd"] for r in sub))
    ax.text(l + 0.25, yi, f"${l:.1f}B\n{off:.0f}% off-chain", va="center", fontsize=6.5, color=INK, linespacing=1.1)
ax.set_yticks(y)
ax.set_yticklabels(["Custodial\nexchanges", "On-chain\nprotocols", "Other"])
ax.set_xlim(0, 15)
ax.set_xticks([0, 5, 10, 15])
ax.set_xlabel("Value stolen, 2011-2026 (USD billions)")
ax.xaxis.grid(True, color=GRID, linewidth=0.5)
ax.set_axisbelow(True)
ax.spines["left"].set_visible(False)
ax.tick_params(axis="y", length=0)
ax.legend(loc="lower center", bbox_to_anchor=(0.45, 1.0), fontsize=6, frameon=False, ncol=3, handlelength=1.6, columnspacing=1.0)
fig.subplots_adjust(left=0.19, right=0.84, bottom=0.2, top=0.82)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(FIG, f"fig2_value_by_system.{ext}"), dpi=220)
plt.close(fig)

# Figure 3: off-chain share by year, value vs incidents
fig, ax = plt.subplots(figsize=(3.45, 1.85))
ax.plot(years, [t[3] for t in trend], color=BLUE, linewidth=2, marker="o", markersize=3)
loo_vals = []
for y in years:
    sub = sorted([r for r in inc if r["year"] == y], key=lambda r: -r["usd"])[1:]
    loo_vals.append(pct(sum(r["usd"] for r in sub if r["layer"] == "Off-chain operations"), sum(r["usd"] for r in sub)))
ax.plot(years, loo_vals, color=AQUA, linewidth=1.6, marker="^", markersize=3, linestyle=(0, (1, 1)))
ax.text(2026.2, loo_vals[-1] + 4, "value, without\nyear's largest", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.plot(years, [t[4] for t in trend], color=ORANGE, linewidth=2, marker="s", markersize=3, linestyle=(0, (4, 1.5)))
ax.text(2026.2, trend[-1][3], "share of\nvalue", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.text(2026.2, trend[-1][4] - 6, "share of\nincidents", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.set_xlim(2018, 2026)
ax.set_ylim(0, 100)
ax.set_xticks(years)
ax.set_xticklabels([f"'{str(y)[2:]}" for y in years])
ax.set_ylabel("Off-chain operational\nfailures (%)")
ax.yaxis.grid(True, color=GRID, linewidth=0.5)
ax.set_axisbelow(True)
fig.subplots_adjust(left=0.19, right=0.74, bottom=0.14, top=0.96)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(FIG, f"fig3_offchain_trend.{ext}"), dpi=220)
plt.close(fig)


# =============================================================== E2: consensus concentration
note("\nE2  Bitcoin mining concentration (mempool.space API)")
pools = defaultdict(list)
for r in csv.DictReader(open(os.path.join(DATA, "btc_pools_api.csv"))):
    pools[r["window"]].append((r["pool"], int(r["blocks"])))
EXPECTED = {"1y": 52315, "3m": 13218, "1m": 4222}
conc = {}
with open(os.path.join(RES, "e2_bitcoin_concentration.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["window", "blocks", "top1_pct", "top2_pct", "top3_pct", "nakamoto_coefficient", "hhi"])
    for win in ("1m", "3m", "1y"):
        lst = sorted(pools[win], key=lambda x: -x[1])
        tot = sum(b for _, b in lst)
        assert tot == EXPECTED[win], (win, tot)
        sh = [100 * b / tot for _, b in lst if _ != "Unknown"] if False else [100 * b / tot for _, b in lst]
        cum, nc = 0, None
        for k, s in enumerate(sh, 1):
            cum += s
            if cum > 50 and nc is None:
                nc = k
        hhi = sum((s) ** 2 for s in sh)
        conc[win] = (sh[0], sh[0] + sh[1], sum(sh[:3]), nc, hhi, tot, [p for p, _ in lst[:3]])
        w.writerow([win, tot, f"{sh[0]:.2f}", f"{sh[0]+sh[1]:.2f}", f"{sum(sh[:3]):.2f}", nc, f"{hhi:.0f}"])
        note(f"  {win}: blocks={tot}  top1={sh[0]:.2f}%  top2={sh[0]+sh[1]:.2f}%  top3={sum(sh[:3]):.2f}%  NC={nc}  HHI={hhi:.0f}  top3={conc[win][6]}")
snaps = list(csv.DictReader(open(os.path.join(DATA, "btc_pool_snapshots.csv"))))
wk = [(float(s["share_1"]), float(s["share_1"]) + float(s["share_2"]),
       float(s["share_1"]) + float(s["share_2"]) + float(s["share_3"])) for s in snaps]
assert all(t3 > 50 and t2 < 50 for _, t2, t3 in wk)
note(f"  ten weekly snapshots: NC=3 in all; top1 {min(a for a,_,_ in wk):.2f}-{max(a for a,_,_ in wk):.2f}%, "
     f"top2 {min(b for _,b,_ in wk):.2f}-{max(b for _,b,_ in wk):.2f}%, top3 {min(c for _,_,c in wk):.2f}-{max(c for _,_,c in wk):.2f}%")

note("\nE2b Ethereum staking concentration (entities needed to exceed 1/3 and 1/2 of stake)")
eth = defaultdict(list)
for r in csv.DictReader(open(os.path.join(DATA, "eth_staking.csv"))):
    eth[(r["source"], r["as_of"])].append((r["entity"], float(r["share_pct"])))
with open(os.path.join(RES, "e2_ethereum_staking.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["source", "as_of", "entities_listed", "top_listed_sum_pct", "entities_to_exceed_one_third", "entities_to_exceed_half"])
    for (src, d), lst in eth.items():
        lst.sort(key=lambda x: -x[1])
        cum, k3, k2 = 0, None, None
        for k, (_, s) in enumerate(lst, 1):
            cum += s
            if cum > 100 / 3 and k3 is None: k3 = k
            if cum > 50 and k2 is None: k2 = k
        note(f"  {src} ({d}): {', '.join(f'{e} {s}%' for e, s in lst)} -> >1/3 with {k3}, >1/2 with {k2 or 'more than ' + str(len(lst))}")
        w.writerow([src, d, len(lst), f"{cum:.2f}", k3, k2 or f">{len(lst)}"])


# =============================================================== E3: double-spend model
def nakamoto_p(q, z):
    """Nakamoto (2008) Sec. 11: probability an attacker with share q ever catches up from z blocks behind."""
    p = 1.0 - q
    if q >= p:
        return 1.0
    lam, s = z * (q / p), 1.0
    for k in range(z + 1):
        pois = math.exp(-lam + (k * math.log(lam) if lam > 0 else 0.0) - math.lgamma(k + 1)) if (lam > 0 or k == 0) else 0.0
        s -= pois * (1 - (q / p) ** (z - k))
    return s

def z_for(q, target=0.001):
    return next(z for z in range(100000) if nakamoto_p(q, z) < target)

# self-checks against Nakamoto (2008): table values and the "P < 0.1%" table
assert abs(nakamoto_p(0.1, 5) - 0.0009137) < 1e-6 and abs(nakamoto_p(0.3, 5) - 0.1773523) < 1e-6
assert [z_for(q) for q in (0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45)] == [5, 8, 11, 15, 24, 41, 89, 340]

q1, q2, q3 = (conc["1y"][0] / 100, conc["1y"][1] / 100, conc["1y"][2] / 100)
note(f"\nE3  Double-spend success (1-year shares): largest q={q1:.4f}, top-2 q={q2:.4f}, top-3 q={q3:.4f}")
zs = list(range(0, 13))
with open(os.path.join(RES, "e3_double_spend.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["confirmations", "largest_pool", "top2_coalition", "top3_coalition"])
    for z in zs:
        w.writerow([z, f"{nakamoto_p(q1, z):.6f}", f"{nakamoto_p(q2, z):.6f}", f"{nakamoto_p(q3, z):.6f}"])
for z in (1, 6):
    note(f"  z={z}: largest {nakamoto_p(q1, z):.4f} | top-2 {nakamoto_p(q2, z):.4f} | top-3 {nakamoto_p(q3, z):.4f}")
note(f"  confirmations to push P below 0.1%: largest pool z={z_for(q1)} (~{z_for(q1)*10/60:.1f} h); "
     f"top-2 coalition z={z_for(q2)} (~{z_for(q2)*10/60/24:.1f} days)")

fig4_pending = True


# =============================================================== V: validation and statistics
import random

# V1 mirror fidelity: CoinPaprika read DefiLlama independently on 24 Nov 2026
cp = list(csv.DictReader(open(os.path.join(DATA, "coinpaprika_top25.csv"))))
byname = {(r["name"], r["date"]): r for r in inc}
checked, exact = 0, 0
for c in cp:
    r = byname[(c["defillama_name"], c["date"])]
    if c["cp_amount_derived"] == "no":
        checked += 1
        exact += abs(r["usd"] / 1e6 - float(c["cp_loss_usd_m"])) <= 0.5 + 0.005 * float(c["cp_loss_usd_m"])
note(f"\nV1  Mirror fidelity: {exact}/{checked} CoinPaprika top-25 amounts match the mirror (within rounding); "
     f"all 25 matched on name and date")

# V2 inter-source agreement on failure layer (DefiLlama labels vs CoinPaprika's independent categories)
CP_LAYER = {"Signing pipeline": "Off-chain operations", "Stolen keys": "Off-chain operations",
            "Exchange failure": "Off-chain operations", "Contract code": "On-chain code", "Bridge checks": "On-chain code"}
pairs = [(byname[(c["defillama_name"], c["date"])]["layer"], CP_LAYER[c["cp_category"]]) for c in cp]
agree = sum(a == b for a, b in pairs)
cats = sorted({x for pr in pairs for x in pr})
po = agree / len(pairs)
pe = sum((sum(a == k for a, _ in pairs) / len(pairs)) * (sum(b == k for _, b in pairs) / len(pairs)) for k in cats)
kappa = (po - pe) / (1 - pe)
dis = [(c["cp_name"], a, b) for c, (a, b) in zip(cp, pairs) if a != b]
note(f"V2  Layer agreement, DefiLlama vs CoinPaprika (n={len(pairs)}): {agree}/{len(pairs)} = {100*po:.0f}%, Cohen's kappa = {kappa:.2f}")
for d in dis:
    note(f"    disagreement: {d[0]}: DefiLlama={d[1]}, CoinPaprika={d[2]}")
agree_val = sum(byname[(c["defillama_name"], c["date"])]["usd"] for c, (a, b) in zip(cp, pairs) if a == b)
note(f"    agreement by value: {pct(agree_val, sum(byname[(c['defillama_name'], c['date'])]['usd'] for c in cp)):.1f}%")

# V3 bootstrap confidence intervals (resampling incidents; heavy tails make this essential)
rng = random.Random(20261207)
B = 5000
def share(rows, layer_name):
    t = sum(r["usd"] for r in rows)
    return pct(sum(r["usd"] for r in rows if r["layer"] == layer_name), t)
def boot(rows, fn):
    n = len(rows)
    vals = sorted(fn([rows[rng.randrange(n)] for _ in range(n)]) for _ in range(B))
    return vals[int(0.025 * B)], vals[int(0.975 * B) - 1]
cex = [r for r in inc if r["system"] == "Custodial exchanges"]
onc = [r for r in inc if r["system"] == "On-chain protocols"]
ci = {}
ci["all_off"] = boot(inc, lambda x: share(x, "Off-chain operations"))
ci["cex_off"] = boot(cex, lambda x: share(x, "Off-chain operations"))
ci["onc_code"] = boot(onc, lambda x: share(x, "On-chain code"))
note(f"\nV3  Bootstrap 95% CIs (B={B}, incidents resampled):")
note(f"    off-chain share of all value      {share(inc,'Off-chain operations'):.1f}% [{ci['all_off'][0]:.1f}, {ci['all_off'][1]:.1f}]")
note(f"    off-chain share, exchanges        {share(cex,'Off-chain operations'):.1f}% [{ci['cex_off'][0]:.1f}, {ci['cex_off'][1]:.1f}]")
note(f"    code share, on-chain protocols    {share(onc,'On-chain code'):.1f}% [{ci['onc_code'][0]:.1f}, {ci['onc_code'][1]:.1f}]")
def boot_diff():
    vals = []
    for _ in range(B):
        a = [cex[rng.randrange(len(cex))] for _ in range(len(cex))]
        b = [onc[rng.randrange(len(onc))] for _ in range(len(onc))]
        vals.append(share(a, "Off-chain operations") - share(b, "Off-chain operations"))
    vals.sort()
    return vals[int(0.025 * B)], vals[int(0.975 * B) - 1]
d_lo, d_hi = boot_diff()
note(f"    exchanges minus on-chain, off-chain share: {share(cex,'Off-chain operations')-share(onc,'Off-chain operations'):.1f} pp [{d_lo:.1f}, {d_hi:.1f}]")
for y in (2021, 2026):
    sub = [r for r in inc if r["year"] == y]
    lo, hi = boot(sub, lambda x: share(x, "Off-chain operations"))
    note(f"    off-chain value share {y}: {share(sub,'Off-chain operations'):.1f}% [{lo:.1f}, {hi:.1f}]")

# V4 trend robustness: drop each year's single largest incident
note("\nV4  Off-chain value share by year, excluding each year's largest incident:")
loo = []
for y in years:
    sub = sorted([r for r in inc if r["year"] == y], key=lambda r: -r["usd"])
    big = sub[0]
    rest = sub[1:]
    loo.append((y, big["name"], share(rest, "Off-chain operations")))
    note(f"    {y}: without {big['name']} (${big['usd']/1e6:.0f}M) -> {share(rest,'Off-chain operations'):.1f}%")
with open(os.path.join(RES, "v_trend_without_largest.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["year", "largest_incident", "offchain_value_share_without_it_pct"])
    for y, nm, v in loo:
        w.writerow([y, nm, round(v, 1)])
early = [v for y, _, v in loo if 2021 <= y <= 2022]
late = [v for y, _, v in loo if 2024 <= y <= 2026]
note(f"    mean 2021-22 = {sum(early)/len(early):.1f}%, mean 2024-26 = {sum(late)/len(late):.1f}%")

# V5 Rosenfeld (2014) exact negative-binomial model alongside Nakamoto
def rosenfeld_p(q, n):
    p = 1.0 - q
    if q >= p:
        return 1.0
    if n == 0:
        return 1.0
    lp, lq, tot = math.log(p), math.log(q), 0.0
    for m in range(n + 1):
        lc = math.lgamma(m + n) - math.lgamma(m + 1) - math.lgamma(n)
        tot += math.exp(lc + n * lp + m * lq) - math.exp(lc + m * lp + n * lq)
    return 1.0 - tot
# self-check against Rosenfeld's Table 1 (q = 10%: n=1..6)
for n, v in zip(range(1, 7), [0.20, 0.056, 0.01712, 0.00546, 0.00178, 0.00059]):
    assert abs(rosenfeld_p(0.1, n) - v) / v < 0.02, (n, rosenfeld_p(0.1, n), v)
note(f"\nV5  Rosenfeld exact model (validated vs his Table 1): z=6 largest pool {rosenfeld_p(q1,6):.4f} "
     f"(Nakamoto {nakamoto_p(q1,6):.4f}); top-2 {rosenfeld_p(q2,6):.4f} (Nakamoto {nakamoto_p(q2,6):.4f})")
zr1 = next(n for n in range(1, 100000) if rosenfeld_p(q1, n) < 0.001)
zr2 = next(n for n in range(1, 100000) if rosenfeld_p(q2, n) < 0.001)
note(f"    confirmations for P<0.1% under Rosenfeld: largest pool {zr1} (~{zr1*10/60:.1f} h), top-2 {zr2} (~{zr2*10/60/24:.1f} days)")
with open(os.path.join(RES, "v5_rosenfeld.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["confirmations", "largest_pool_rosenfeld", "top2_rosenfeld", "largest_pool_nakamoto", "top2_nakamoto"])
    for z in range(1, 13):
        w.writerow([z, f"{rosenfeld_p(q1, z):.6f}", f"{rosenfeld_p(q2, z):.6f}", f"{nakamoto_p(q1, z):.6f}", f"{nakamoto_p(q2, z):.6f}"])


# V6 coverage checks
crystal = list(csv.DictReader(open(os.path.join(DATA, "crystal_top10_cex.csv"))))
found = sum((c["defillama_name"], c["defillama_date"]) in byname and byname[(c["defillama_name"], c["defillama_date"])]["system"] == "Custodial exchanges" for c in crystal)
note(f"\nV6  Exchange coverage: {found}/{len(crystal)} of Crystal Intelligence's ten largest CEX hacks are in DefiLlama as CEX incidents")
KNOWN_51 = 31   # Baruwa et al. (arXiv:2310.14307) list of 51% attack events
largest_cons = max(r["usd"] for r in cons)
missing = KNOWN_51 - len(cons)
ub = sum(r["usd"] for r in cons) + missing * largest_cons
note(f"    Consensus coverage: DefiLlama holds {len(cons)} of {KNOWN_51} known 51% attack events. Upper bound if each of the "
     f"{missing} missing events equalled the largest recorded (${largest_cons/1e6:.1f}M): ${ub/1e6:.0f}M = {pct(ub, TOT + missing*largest_cons):.2f}% of value")

# V7 exact (Clopper-Pearson) intervals for incident-count shares, which are unaffected by heavy-tailed values
from scipy.stats import binomtest
def cp_ci(k, n):
    ci_ = binomtest(k, n).proportion_ci(confidence_level=0.95, method="exact")
    return 100 * ci_.low, 100 * ci_.high
note("\nV7  Exact 95% CIs for incident-count shares:")
for label, k, n in [("off-chain share of all incidents", sum(r["layer"] == "Off-chain operations" for r in inc), N),
                    ("off-chain share of exchange incidents", sum(r["layer"] == "Off-chain operations" for r in cex), len(cex)),
                    ("code share of on-chain protocol incidents", sum(r["layer"] == "On-chain code" for r in onc), len(onc)),
                    ("off-chain share of top-100 incidents", sum(r["layer"] == "Off-chain operations" for r in ranked[:100]), 100)]:
    lo_, hi_ = cp_ci(k, n)
    note(f"    {label}: {k}/{n} = {100*k/n:.1f}% [{lo_:.1f}, {hi_:.1f}]")

# V8 Ethereum robustness: drop Bitmine (a treasury company running its own staking operation)
lido = dict((e, s_) for e, s_ in eth[("Lido H1 2026 report", "2026-06-30")])
no_bm = sorted((s_ for e, s_ in lido.items() if e != "Bitmine"), reverse=True)
note(f"\nV8  Ethereum without Bitmine (Lido report): top-3 = {sum(no_bm[:3]):.2f}% (> 1/3 with 3 entities: {sum(no_bm[:3]) > 100/3})")


# V9 audit of smaller incidents against an independent source (DeFiHackLabs root-cause labels)
import datetime as _dt
dhl = list(csv.DictReader(open(os.path.join(DATA, "defihacklabs_incidents.csv"))))
OFF_KW = ("private key", "key compromis", "compromised key", "key leak", "leaked key", "phish", "social engineer",
          "signer", "malware", "frontend", "front-end", "dns", "insider", "credential", "deployer key", "admin key",
          "compromised", "stolen key", "key was")
def dhl_layer(cause):
    c = cause.lower()
    return "Off-chain operations" if any(k in c for k in OFF_KW) else "On-chain code"
def norm(x):
    return re.sub(r"[^a-z0-9]", "", x.lower())
def tok(x):
    t = re.findall(r"[a-z0-9]+", x.lower())
    return t[0] if t else ""
top25 = {(r["name"], r["date"]) for r in ranked[:25]}
pool = [r for r in inc if (r["name"], r["date"]) not in top25 and r["layer"] in ("Off-chain operations", "On-chain code")]
matches = []
for r in pool:
    d0 = _dt.date.fromisoformat(r["date"])
    for h in dhl:
        if abs((_dt.date.fromisoformat(h["date"]) - d0).days) > 3:
            continue
        a, b = norm(r["name"]), norm(h["name"])
        if a and b and (a in b or b in a or (len(tok(r["name"])) >= 3 and tok(r["name"]) == tok(h["name"]))):
            matches.append((r, h))
            break
def agreement(pairs):
    lab = [(r["layer"], dhl_layer(h["root_cause"])) for r, h in pairs]
    n = len(lab); ag = sum(a == b for a, b in lab)
    cats_ = ("Off-chain operations", "On-chain code")
    pe_ = sum((sum(a == k for a, _ in lab) / n) * (sum(b == k for _, b in lab) / n) for k in cats_)
    k_ = (ag / n - pe_) / (1 - pe_) if pe_ < 1 else float("nan")
    return n, ag, k_, lab
srng = random.Random(42)
sample = srng.sample(matches, min(50, len(matches)))
n_, ag_, k_, lab_ = agreement(sample)
nA, agA, kA, labA = agreement(matches)
lo9, hi9 = cp_ci(ag_, n_)
note(f"\nV9  Audit of smaller incidents (outside the top 25) against DeFiHackLabs root causes:")
note(f"    matched incidents: {len(matches)}; random sample of {n_} (seed 42): agreement {ag_}/{n_} = {100*ag_/n_:.0f}% "
     f"[{lo9:.0f}, {hi9:.0f}], kappa = {k_:.2f}")
note(f"    all {nA} matched: agreement {100*agA/nA:.1f}%, kappa = {kA:.2f}; "
     f"DefiLlama off-chain in matched set: {sum(a=='Off-chain operations' for a,_ in labA)}; "
     f"DeFiHackLabs off-chain: {sum(b=='Off-chain operations' for _,b in labA)}")
with open(os.path.join(RES, "v9_audit_sample.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["defillama_date", "defillama_name", "defillama_classification", "defillama_layer",
                "defihacklabs_date", "defihacklabs_name", "defihacklabs_root_cause", "defihacklabs_layer", "agree"])
    for (r, h), (a, b) in zip(sample, lab_):
        w.writerow([r["date"], r["name"], r["classification"], a, h["date"], h["name"], h["root_cause"], b, a == b])

# V10 off-chain labels on smaller incidents: random sample (seed 7) of 12 checked against public reports
aud = list(csv.DictReader(open(os.path.join(DATA, "offchain_audit.csv"))))
conf = sum(a["result"] == "confirmed" for a in aud)
unres = sum(a["result"] == "unresolved" for a in aud)
note(f"V10 Off-chain label audit (smaller incidents, n={len(aud)}): {conf} confirmed, {unres} unresolved, "
     f"{len(aud)-conf-unres} contradicted")

# Figure 4 (drawn after the Rosenfeld model is defined): exact model solid, Nakamoto's approximation dotted
zs4 = list(range(0, 13))
fig, ax = plt.subplots(figsize=(3.45, 2.0))
ax.plot(zs4, [1.0] * len(zs4), color=INK2, linewidth=1.2, linestyle=(0, (3, 2)))
ax.plot(zs4, [rosenfeld_p(q2, z) for z in zs4], color=ORANGE, linewidth=2, marker="o", markersize=3)
ax.plot(zs4, [nakamoto_p(q2, z) for z in zs4], color=ORANGE, linewidth=0.9, linestyle=(0, (1, 1.2)))
ax.plot(zs4, [rosenfeld_p(q1, z) for z in zs4], color=BLUE, linewidth=2, marker="s", markersize=3)
ax.plot(zs4, [nakamoto_p(q1, z) for z in zs4], color=BLUE, linewidth=0.9, linestyle=(0, (1, 1.2)))
ax.axvline(6, color=GRID, linewidth=0.8)
ax.text(6.15, 0.9, "6 confirmations", fontsize=6.5, color=INK2)
ax.text(12.3, 1.0, f"Top 3 pools\n({100*q3:.1f}%)", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.text(12.3, rosenfeld_p(q2, 12), f"Top 2 pools\n({100*q2:.1f}%)", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.text(12.3, rosenfeld_p(q1, 12) + 0.06, f"Largest pool\n({100*q1:.1f}%)", fontsize=6.5, color=INK, va="center", linespacing=1.0)
ax.text(4.2, 0.5, "solid: exact model (Rosenfeld)\ndotted: Nakamoto approximation", fontsize=6, color=INK2, linespacing=1.0)
ax.set_xlim(0, 12)
ax.set_ylim(0, 1.05)
ax.set_xlabel("Confirmations the recipient waits (z)")
ax.set_ylabel("Attacker success probability")
ax.yaxis.grid(True, color=GRID, linewidth=0.5)
ax.set_axisbelow(True)
fig.subplots_adjust(left=0.15, right=0.77, bottom=0.19, top=0.96)
for ext in ("pdf", "png"):
    fig.savefig(os.path.join(FIG, f"fig4_double_spend.{ext}"), dpi=220)
plt.close(fig)

open(os.path.join(RES, "summary.txt"), "w").write("\n".join(out) + "\n")
