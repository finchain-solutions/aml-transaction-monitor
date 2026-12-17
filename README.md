# AML Transaction Monitor

[![tests](https://github.com/finchain-solutions/aml-transaction-monitor/actions/workflows/tests.yml/badge.svg)](https://github.com/finchain-solutions/aml-transaction-monitor/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Real-time transaction screening, case management and an AI investigator that advises while people decide.**
For fintechs, payment companies and crypto platforms. The core is Python standard library only.

```bash
python -m amlmon demo
```

The demo runs six fictitious customers: structuring, a money mule, a sanctioned counterparty, a sanctioned
wallet, and two honest ones. All four planted patterns are caught. One honest customer is held for missing Travel
Rule data, and the demo reports it as a false positive instead of hiding it.

## How it works

```
 transaction ──► screen()  sanctions + wallets + behaviour rules ──► allow | hold | block
                    │
                    ▼
                  case (one open case per customer)
                    │
                    ├─► investigate()   Claude or a rules template writes a report
                    │        └─► validate_report()  deterministic checks on that report
                    ▼
        analyst: close (release) · reject · propose SAR ──► a second analyst approves
```

## Detection

| Rule | What it finds | Effect |
|---|---|---|
| `sanctions_name` | fuzzy, order-independent name match, Latin and Cyrillic, aliases | strong: **block**; possible: **hold** |
| `sanctions_wallet` / `wallet_exposure` | listed wallet, or one that dealt with a listed wallet | **block** / **hold** |
| `travel_rule` | crypto transfer above the threshold without beneficiary data | **hold** |
| `structuring` | repeated payments just under the reporting threshold | alert |
| `pass_through` | money in and out again within hours (mule accounts) | alert |
| `profile_volume` | inflow far above what the customer profile expects | alert |
| `velocity`, `high_risk_country`, `new_counterparty`, `dormant_reactivation` | supporting signals | alert |

Alert scores combine (noisy-OR); a combined score at or above `hold_score` holds the payment. Thresholds, FX
rates and country lists are configuration (`examples/rules.example.json`). Unknown keys are an error, so a typo
cannot silently disable a rule.

## The AI investigator, and its limits

`ClaudeInvestigator` gives Claude a **case dossier** (profile, alerts, transactions, earlier outcomes) and gets
back a structured report: summary, typology, recommendation, findings that cite transaction ids, mitigating
factors, questions for the customer and, where justified, a draft SAR narrative.

The model cannot close a case, release a payment or file anything. Its report is checked by code:

- cited transactions must exist in the case;
- amounts in the text must appear in the dossier;
- **questions to the customer may not tip them off** (words such as *suspicious*, *laundering*, *investigation*
  are removed and reported);
- a case with a sanctions hit cannot be recommended for closure;
- a SAR recommendation needs a narrative;
- text in payment references that tries to instruct the reviewer is flagged, whether or not the model noticed.

If Claude refuses, fails or returns something unusable, the case simply stays with the analyst.

Claude integration: official Anthropic SDK, model `claude-opus-5-5`, structured outputs (JSON schema),
`effort: "high"`, server-side refusal fallbacks.

```bash
pip install ".[ai]"
ant auth login                       # or: export ANTHROPIC_API_KEY=...
python -m amlmon demo --claude
```

## Controls an auditor asks about

- **Four-eyes:** the analyst who proposes a SAR cannot approve it. In the API each analyst has a personal key.
- **Reasons:** closing or rejecting a case requires a written note.
- **Tamper evidence:** every screening, investigation and decision is in a hash-chained log
  (`amlmon audit-verify`).
- **Idempotency:** the same transaction id returns the same decision; different content is rejected.
- **Blocked money is not history:** blocked and rejected payments do not feed behaviour rules.

## Run the API

```bash
eval "$(python -m amlmon keygen | sed 's/^/export /')"
python -m amlmon serve --sanctions examples/sanctions.sample.csv --wallets examples/wallets.sample.csv \
                       --rules examples/rules.example.json
```

| Key | Endpoints |
|---|---|
| screening | `POST /v1/customers` · `POST /v1/screen` |
| analyst | `GET /v1/cases` · `GET /v1/cases/{id}` · `POST /v1/cases/{id}/investigate` · `/decide` · `/propose-sar` · `/approve-sar` · `GET /v1/audit/verify` |

```json
POST /v1/screen
{"id": "T1", "customer_id": "C1", "direction": "out", "amount": "2500.00", "currency": "USDC",
 "channel": "crypto", "counterparty_name": "Exchange", "counterparty_wallet": "0x...",
 "counterparty_vasp": "Some VASP"}
```

## Before production

- **The sample lists are fictitious.** Load the official lists you are bound by (OFAC, UK OFSI, EU, UN) and keep
  them updated; consider a commercial screening provider for PEP and adverse media.
- Name matching needs tuning on your own customer base. Measure both misses and false positives.
- FX rates in the config are static examples; connect a rate source.
- Rules and thresholds must follow your risk assessment and be approved by your MLRO.
- Sending customer data to an AI provider needs a data-protection assessment and a suitable agreement.
- SAR filing with your financial intelligence unit is deliberately not automated.
- SQLite suits a single server; move `store.py` to Postgres for scale.

## Tests

```bash
python -m unittest discover -s tests -v
```

17 tests cover screening, every control above, the rules, the Claude request shape with a fake client, the report
guardrails and the HTTP API. CI runs them on Python 3.10–3.13.

## Related

[payout-ledger](https://github.com/finchain-solutions/payout-ledger) · double-entry ledger and payout engine for
marketplaces and PayFacs.

## Built by FinChain Solutions

Payments, fintech, blockchain and compliance engineering: [finchain-solutions.com](https://finchain-solutions.com)

MIT licensed.
