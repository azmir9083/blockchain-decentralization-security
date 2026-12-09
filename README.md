# Blockchain and Cybersecurity: Does Decentralization Improve Security?

[![tests](https://github.com/azmir9083/blockchain-decentralization-security/actions/workflows/tests.yml/badge.svg)](https://github.com/azmir9083/blockchain-decentralization-security/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Incidents](https://img.shields.io/badge/Incidents%20analyzed-1%2C395-orange)](data/defillama_hacks_2026-12-07.json)
[![Stolen value](https://img.shields.io/badge/Stolen%20value-%2427.68B-red)](results/summary.txt)
[![Paper](https://img.shields.io/badge/Paper-IEEE%20format%20(PDF)-00629B)](paper/Bhuiyan_Blockchain_Decentralization_Security.pdf)

Code, data and paper for a measurement study of **where blockchain security actually fails**: at the decentralized consensus layer, in on-chain code, or in the centralized operations built on top.

**Paper:** [`paper/Bhuiyan_Blockchain_Decentralization_Security.pdf`](paper/Bhuiyan_Blockchain_Decentralization_Security.pdf) (6 pages, IEEE conference format)

## Author

- **Md Azmir Bhuiyan**, School of Engineering, San Francisco Bay University, Fremont, CA

## What the paper asks

Blockchains are often called secure *because* they are decentralized. Is that true in practice?

The study measures every incident in the DefiLlama hacks database (**1,395 incidents, $27.68 billion, 2011–2026**) and asks three questions:

1. **Where are losses realized:** in consensus, in on-chain code, or in off-chain operations (keys, signing systems, staff)?
2. **How decentralized is consensus** on Bitcoin and Ethereum, measured directly?
3. **What does that concentration mean** for the payments users rely on?

## Key findings

| Failure layer | Share of incidents | Share of stolen value |
|---|---:|---:|
| Off-chain operations (keys, signing, staff) | 24.5% | **70.9%** |
| On-chain code (contracts, bridges, oracles) | 71.5% | 28.0% |
| Consensus (51% attacks) | 0.9% | **0.1%** |
| Insider fraud | 3.0% | 1.0% |

- **Consensus almost never fails.** Only 12 majority-hash attacks appear, all on small proof-of-work coins between 2018 and 2020, totaling 0.1% of stolen value. None involve Bitcoin or Ethereum.
- **There are two different failure patterns.** Centralized exchanges lose **96.6%** of their stolen value through off-chain failures (95% CI 87.1–99.3%). On-chain protocols lose **71.8%** through code bugs (95% CI 58.0–83.1%).
- **Catastrophic losses are off-chain.** Off-chain failures are 24.5% of all incidents but **56 of the 100 largest** (Fisher exact test, p ≈ 2×10⁻¹²). The popular "attackers moved from code to keys" story holds for the biggest hacks, not for the typical one.
- **Consensus is concentrated.** Three mining pools mined a majority of Bitcoin blocks in every window from one week to one year, and 3–4 entities hold more than one third of Ethereum stake.
- **What that means:** under Rosenfeld's exact double-spend model, a hypothetical coalition of the two largest Bitcoin pools would reverse a six-confirmation payment with probability **0.79**.

![Stolen value by system type and failure layer](figures/fig2_value_by_system.png)

## Results

### Where the money was lost, by system type

| System | Stolen value (incidents) | Off-chain operations | On-chain code |
|---|---:|---:|---:|
| Centralized exchanges | $13.04B (121) | **96.6%** | 3.2% |
| On-chain protocols | $10.02B (1,198) | 25.4% | **71.8%** |
| of which bridges | $3.72B (109) | 27.6% | 72.4% |
| Other | $4.62B (76) | 97.1% | 2.9% |

### The trend is driven by a few mega-hacks

The off-chain share of value rose from 35.2% (2021) to 82.2% (2026). Remove each year's single largest incident and the rise is modest (38.0% in 2021–22 vs. 48.9% in 2024–26), while the share of *incidents* stays between 19% and 27%.

![Off-chain share by year](figures/fig3_offchain_trend.png)

### Bitcoin mining concentration (mempool.space)

| Window | Largest pool | Top 2 | Top 3 | Nakamoto coefficient |
|---|---:|---:|---:|---:|
| 1 month (4,222 blocks) | 24.2% | 45.5% | 62.3% | 3 |
| 3 months (13,218 blocks) | 25.1% | 45.8% | 62.1% | 3 |
| 1 year (52,315 blocks) | 27.7% | 46.1% | 59.5% | 3 |

### What concentration means for a payment

| Coalition (1-year share) | Success at 6 confirmations | Confirmations for < 0.1% risk |
|---|---:|---:|
| Largest pool (27.7%) | 0.11 | 25 (~4.2 hours) |
| Top 2 pools (46.1%) | 0.79 | 907 (~6.3 days) |
| Top 3 pools (59.5%) | 1.00 | never |

![Double-spend success probability](figures/fig4_double_spend.png)

## Validation

The analysis does not depend on hand-picked cases or on trusting one source.

- **Data fidelity:** all 25 of CoinPaprika's largest incidents match this copy of DefiLlama; all 21 individually reported amounts agree.
- **Labels, largest incidents:** 88% agreement with CoinPaprika's independent categories (Cohen's κ = 0.75).
- **Labels, smaller incidents:** 50 of 50 agree with DeFiHackLabs root causes in a random sample (98.8% across 405 matches); 11 of 12 sampled off-chain incidents confirmed by public post-mortems, none contradicted.
- **Coverage:** all 10 of the largest exchange hacks (Crystal Intelligence) are present. DefiLlama holds 12 of 31 known 51% attacks, and even in the worst case the missing ones would keep consensus losses at or below 1.32% of value.
- **Statistics:** bootstrap and exact Clopper–Pearson 95% intervals, tail-excluded trends, and two alternative classification rules.
- **Models checked against the originals:** the code reproduces Nakamoto's (2008) and Rosenfeld's (2014) published tables on every run.

## Data

| File | Content |
|---|---|
| `data/defillama_hacks_2026-12-07.json` | All 1,395 DefiLlama incidents (archived copy, 7 Dec 2026) |
| `data/btc_pools_api.csv` | Blocks per Bitcoin mining pool over 1 month, 3 months and 1 year (mempool.space API) |
| `data/btc_pool_snapshots.csv` | Top-3 pool shares in ten weekly windows |
| `data/eth_staking.csv` | Largest Ethereum staking entities (Lido H1 2026 report, Dune snapshot) |
| `data/consensus_attacks.csv` | The 12 DefiLlama records that are 51% attacks |
| `data/coinpaprika_top25.csv`, `data/crystal_top10_cex.csv` | Independent lists used for validation and coverage |
| `data/defihacklabs_incidents.csv`, `data/offchain_audit.csv` | Root-cause labels and post-mortem sources for the label audits |

## Methods

- **Mechanical classification:** each incident's failure layer comes from DefiLlama's own `classification` field, with one documented override (12 misfiled 51% attacks).
- **System type** from `target_type`: centralized exchanges vs. on-chain protocols (DeFi, chains, tokens, bridges) vs. other.
- **Uncertainty:** 5,000-resample bootstrap for value shares, exact binomial intervals for count shares, a one-sided Fisher exact test for the tail.
- **Robustness:** a technique-level reclassification rule, and results without the two largest records (Binance 2026, LuBian 2020).
- **Concentration:** Nakamoto coefficient, Herfindahl–Hirschman index, and entities needed to exceed 1/3 and 1/2 of stake.
- **Double-spend:** Rosenfeld's exact negative-binomial model, with Nakamoto's approximation for comparison.

## Repository structure

```
blockchain-decentralization-security/
├── src/
│   ├── analysis.py        # every experiment, validation check, table and figure
│   └── models.py          # Nakamoto (2008) and Rosenfeld (2014) double-spend models
├── tests/                 # unit tests for the models + checks of the paper's headline numbers
├── data/                  # archived inputs (JSON / CSV)
├── results/               # computed tables (.csv) and summary.txt with every number in the paper
├── figures/               # Figs. 2–4 (.png / .pdf)
├── paper/                 # the paper (PDF)
├── .github/workflows/     # CI: runs the tests on every push and pull request
├── CITATION.cff
├── LICENSE
├── requirements.txt
└── README.md
```

## How to run

Requires Python 3.10+.

```bash
git clone https://github.com/azmir9083/blockchain-decentralization-security.git
cd blockchain-decentralization-security
pip install -r requirements.txt

python src/analysis.py
```

The script runs in under a minute on a laptop, checks the double-spend models against the published tables, and writes every table to `results/` and every figure to `figures/`. All numbers in the paper are in `results/summary.txt`.

### Tests

```bash
python -m unittest discover -s tests -v
```

The tests check both double-spend models against the authors' published tables. They then run the full analysis and confirm the paper's headline numbers: 1,395 incidents and $27.68B; 70.9% of value lost off-chain; 96.6% of exchange losses off-chain; a Nakamoto coefficient of 3; and 0.79 for a top-2 coalition at six confirmations. GitHub Actions runs them on every push and pull request. It also fails if a fresh run changes any committed file in `results/`.

## Citation

If you use this work, please cite:

```bibtex
@misc{bhuiyan2026decentralization,
  title  = {Blockchain and Cybersecurity: Does Decentralization Improve Security?},
  author = {Bhuiyan, Md Azmir},
  year   = {2026},
  note   = {Manuscript, San Francisco Bay University},
  url    = {https://github.com/azmir9083/blockchain-decentralization-security}
}
```
