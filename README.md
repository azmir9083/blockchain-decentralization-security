# Replication package
**"Blockchain and Cybersecurity: Does Decentralization Improve Security? Evidence from 1,395 Security Incidents and Measured Consensus Concentration"** by Azmir Bhuiyan, San Francisco Bay University.

```
python3 analysis.py      # Python 3.10+, matplotlib, scipy. Regenerates every number, table and figure.
```
Outputs: `results/summary.txt` (every number quoted in the paper), `results/e1_*.csv`, `results/e2_*.csv`, `results/e3_*.csv`, `figures/fig2-4.(pdf|png)`. The paper is in `paper/`.

## Data (all public; retrieved 7 Dec 2026 unless stated)
| File | Content | Source |
|---|---|---|
| `data/defillama_hacks_2026-12-07.json` | All 1,395 incidents in the DefiLlama hacks database ($27.68B): date, name, amount, classification, technique, target type, bridge flag | Nightly mirror of `https://api.llama.fi/hacks` by Blockchain Lab (`github.com/Blockchains/blockchainlab-api`, file `v1/security-incidents.json`, generated 2026-12-07T13:33Z). Schema: `data/security-incidents.schema.json` |
| `data/consensus_attacks.csv` | 12 DefiLlama records that are majority-hash (51%) or reorg attacks on proof-of-work chains | Author's identification; see "Override" below |
| `data/btc_pools_api.csv` | Blocks mined per Bitcoin pool over 1 month, 3 months and 1 year | `https://mempool.space/api/v1/mining/pools/{1m,3m,1y}` |
| `data/btc_pool_snapshots.csv` | Top-3 pool shares in ten 1-week dashboard windows, by chain-tip height 967,083 to 976,320 | mempool.space mining dashboard (one direct capture at block 976,243; others are cached copies from mempool.space mirrors) |
| `data/coinpaprika_top25.csv` | CoinPaprika's independent read of DefiLlama's 25 largest incidents (24 Nov 2026), with amounts and its own failure categories; used to validate the mirror and the classification | coinpaprika.com/education/biggest-crypto-hacks/ |
| `data/crystal_top10_cex.csv` | Crystal Intelligence's ten largest centralized-exchange hacks, matched to DefiLlama records (coverage check) | crystalintelligence.com (updated 2 Nov 2026) |
| `data/defihacklabs_incidents.csv` | 917 incidents with independent root-cause labels, from DeFiHackLabs (commit def3b01, 7 Dec 2026); used to audit smaller incidents | github.com/SunWeb3Sec/DeFiHackLabs |
| `data/offchain_audit.csv` | Random sample (seed 7) of 12 smaller off-chain incidents checked against public post-incident reports | sources listed per row |
| `data/eth_staking.csv` | Largest Ethereum staking entities' shares on two dates | Lido H1 2026 report as reported by CryptoSlate (30 Jun 2026); Dune snapshot as reported by Panaprium (15 Oct 2026) |

## Classification (mechanical)
- **Failure layer** comes from DefiLlama's own `classification` field:
  - *Off-chain operations* = Key Compromise, Frontend & Infrastructure, Social Engineering
  - *On-chain code* = Access Control, Bridge & Cross-Chain, Token & Share Accounting, Oracle Manipulation, Input Validation, Reentrancy, Protocol Logic, Governance, Market Manipulation
  - *Insider fraud* = Rugpull
- **Override (the only author judgment):** DefiLlama files 12 proof-of-work 51%/reorg attacks under labels such as "Forged Proof" or "Validator Key Compromised". They are listed in `consensus_attacks.csv` and coded as *Consensus (51%)*. Two are documented by MIT DCI (Vertcoin Dec 2019, Bitcoin Gold Jan 2020) and one by Bitquery (Ethereum Classic Aug 2020); the rest are widely reported 51% incidents of 2018–2020.
- **Sensitivity rule:** a technique-level rule moves any incident whose `technique` names keys, phishing, signers, malware, DNS, front ends, supply chain, insiders, admin drains, impersonation, API keys, databases, credentials, proxy-upgrade hijacks or cloud into *Off-chain operations*.
- **System type** comes from `target_type`: *Custodial exchanges* = CEX. *On-chain protocols* = DeFi Protocol, Chain, Layer 1, Token, NFTfi, Liquidity Pool, DAO, Prediction Market, RWA, NFT Marketplace. *Other* = everything else (custodial wallets, gaming, payments, and so on).

## Validation and statistics
- Smaller-incident audit: 405 incidents outside the top 25 matched to DeFiHackLabs; random 50 agree 50/50 (exact 95% CI 93-100%); all 405 agree 98.8%. Off-chain labels: 11 of 12 sampled confirmed, 1 unresolved, 0 contradicted (`results/v9_audit_sample.csv`).
- Coverage: 10/10 of the largest exchange hacks are present; 12 of 31 known 51% attacks (Baruwa et al., arXiv:2310.14307) are present, and an upper bound shows consensus losses stay at or below 1.32% of value.
- Exact Clopper-Pearson intervals for incident-count shares (scipy).
- Mirror fidelity: all 25 CoinPaprika incidents match on name and date, and all 21 individually reported amounts agree.
- Classification agreement with CoinPaprika: 22/25 (88%), Cohen's kappa = 0.75.
- 95% percentile-bootstrap CIs (5,000 resamples, seed 20261207); annual shares are also recomputed without each year's largest incident; a one-sided Fisher exact test checks whether off-chain failures are over-represented among the largest incidents.

## Model checks
`nakamoto_p` reproduces Nakamoto (2008) Sec. 11, including the full "P < 0.1%" table (q = 0.10 … 0.45 → z = 5, 8, 11, 15, 24, 41, 89, 340). `rosenfeld_p` reproduces Rosenfeld (2014) Table 1 (q = 0.1, n = 1 … 6). The script asserts both on every run.

## Known limitations
DefiLlama values are gross USD at time of theft, before recoveries; 75 records have no amount. Pool shares measure pools, not individual miners. Ethereum entity labels differ between data providers, so both sources are reported.
