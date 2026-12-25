"""The monitor: screen transactions in real time, collect alerts into cases, keep humans in charge.

    screen(transaction) -> allow | hold | block
    investigate(case)   -> AI or template report (advice only)
    decide(case, ...)   -> an analyst closes or escalates, and releases or rejects held payments
    propose_sar / approve_sar -> two different people (four-eyes)
"""
import datetime as dt
import hashlib
import json
import secrets
import time
from decimal import Decimal

from . import rules
from .investigator import InvestigatorUnavailable, RulesInvestigator, validate_report
from .money import exponent, plain, to_minor
from .screening import Screener

OPEN_CASE = ("open", "sar_proposed")


class MonitorError(Exception):
    status = 400


class NotFound(MonitorError):
    status = 404


class Conflict(MonitorError):
    status = 409


def build_config(overrides: dict | None = None) -> dict:
    """Merge overrides into the defaults. Unknown keys are errors, so a typo cannot disable a rule."""
    cfg = json.loads(json.dumps(rules.DEFAULTS))
    for key, value in (overrides or {}).items():
        if key not in cfg:
            raise MonitorError(f"Unknown config key: {key}")
        if isinstance(cfg[key], dict) and key != "fx":
            unknown = set(value) - set(cfg[key])
            if unknown:
                raise MonitorError(f"Unknown config keys in {key}: {', '.join(sorted(unknown))}")
            cfg[key].update(value)
        elif key == "fx":
            cfg[key].update(value)
        else:
            cfg[key] = value
    base = cfg["base_currency"]
    if exponent(base) != 2:  # amounts are compared in hundredths; JPY or USDC would shift every threshold
        raise MonitorError("base_currency must have two decimals")
    cfg["reporting_threshold"] = to_minor(cfg["reporting_threshold"], base)
    for section in ("pass_through", "new_counterparty", "dormant"):
        cfg[section]["minimum"] = to_minor(cfg[section]["minimum"], base)
    cfg["travel_rule"]["threshold"] = to_minor(cfg["travel_rule"]["threshold"], base)
    return cfg


class Monitor:
    def __init__(self, store, screener: Screener | None = None, config: dict | None = None, investigator=None,
                 clock=time.time):
        self.store = store
        self.screener = screener or Screener()
        self.cfg = build_config(config)
        self.investigator = investigator or RulesInvestigator()
        self.clock = clock

    # ------------------------------------------------------------ input
    def add_customer(self, customer_id: str, name: str, country: str, expected_monthly: str = "0",
                     kind: str = "individual", risk: str = "standard") -> None:
        if not customer_id or not name:
            raise MonitorError("Customer id and name are required")
        data = {"id": customer_id, "name": name, "country": country.upper(), "kind": kind, "risk": risk,
                "expected_monthly": to_minor(expected_monthly, self.cfg["base_currency"])}
        with self.store.transaction():
            self.store.run("INSERT INTO customers (id, data) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET data=excluded.data",
                           (customer_id, json.dumps(data, ensure_ascii=False)))
            self.store.audit("customer.saved", "system", {"id": customer_id}, self.clock(), customer_id)

    def customer(self, customer_id: str) -> dict:
        row = self.store.one("SELECT data FROM customers WHERE id=?", (customer_id,))
        if not row:
            raise NotFound(f"Unknown customer {customer_id}")
        return json.loads(row["data"])

    def _normalise(self, raw: dict) -> dict:
        for key in ("id", "customer_id", "direction", "amount", "currency", "channel"):
            if not raw.get(key):
                raise MonitorError(f"Transaction needs {key}")
        if raw["direction"] not in ("in", "out"):
            raise MonitorError("direction is in or out")
        if raw["channel"] not in ("bank", "card", "cash", "crypto"):
            raise MonitorError("channel is bank, card, cash or crypto")
        currency = str(raw["currency"]).upper()
        if currency not in self.cfg["fx"]:
            raise MonitorError(f"No FX rate for {currency}")
        minor = to_minor(raw["amount"], currency)
        if minor <= 0:
            raise MonitorError("amount must be positive")
        value = Decimal(str(raw["amount"])) * Decimal(self.cfg["fx"][currency])
        ts = raw.get("timestamp")
        if ts:
            moment = dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise MonitorError("timestamp needs a time zone")
            ts = moment.timestamp()
        else:
            ts = self.clock()
        text = lambda k: str(raw.get(k) or "")[:200]
        return {"id": str(raw["id"]), "customer_id": str(raw["customer_id"]), "direction": raw["direction"],
                "amount": plain(minor, currency), "currency": currency,
                "base_amount": int((value * 100).to_integral_value()), "channel": raw["channel"], "ts": ts,
                "counterparty_name": text("counterparty_name"), "counterparty_country": text("counterparty_country").upper(),
                "counterparty_wallet": text("counterparty_wallet"), "counterparty_vasp": text("counterparty_vasp"),
                "reference": text("reference")}

    # ------------------------------------------------------------ real-time screening
    def screen(self, raw: dict) -> dict:
        """Decide one transaction. The same id with the same content returns the same answer."""
        content = hashlib.sha256(json.dumps(raw, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
        with self.store.transaction():
            seen = self.store.one("SELECT request_hash, decision, score, status FROM transactions WHERE id=?",
                                  (str(raw.get("id")),))
            if seen:
                if seen["request_hash"] != content:
                    raise Conflict("Transaction id was already used with different content")
                return {"transaction_id": raw["id"], "decision": seen["decision"], "score": seen["score"],
                        "status": seen["status"], "replayed": True}
            txn = self._normalise(raw)
            customer = self.customer(txn["customer_id"])
            history = self.history(txn["customer_id"], until=txn["ts"])
            hits = rules.evaluate(txn, history, customer, self.cfg, self.screener)
            score, decision = rules.combined_score(hits), rules.decide(hits, self.cfg)
            status = {"allow": "completed", "hold": "held", "block": "blocked"}[decision]
            self.store.run("INSERT INTO transactions VALUES (?,?,?,?,?,?,?,?)",
                           (txn["id"], txn["customer_id"], txn["ts"], content, json.dumps(txn, ensure_ascii=False),
                            decision, score, status))
            self.store.audit("transaction.screened", "system",
                             {"decision": decision, "score": score, "rules": [h.rule for h in hits]},
                             self.clock(), txn["id"])
            case_id = None
            if hits and (decision != "allow" or score >= self.cfg["alert_score"]):
                case_id = self._attach(txn, hits)
        return {"transaction_id": txn["id"], "decision": decision, "score": score, "status": status,
                "case_id": case_id, "alerts": [{"rule": h.rule, "explanation": h.explanation} for h in hits]}

    def history(self, customer_id: str, until: float) -> list:
        """Earlier transactions that actually happened or may still happen (blocked ones moved no money)."""
        found = self.store.rows("SELECT data FROM transactions WHERE customer_id=? AND ts<=? AND ts>=? "
                                "AND status NOT IN ('blocked','rejected') ORDER BY ts",
                                (customer_id, until, until - 400 * rules.DAY))
        return [json.loads(r["data"]) for r in found]

    def _attach(self, txn: dict, hits) -> str:
        """One open case per customer: analysts review behaviour, not single alerts."""
        row = self.store.one("SELECT id, data, status FROM cases WHERE customer_id=? AND status IN ('open','sar_proposed')",
                             (txn["customer_id"],))
        new = [{"rule": h.rule, "score": h.score, "explanation": h.explanation,
                "transaction_ids": list(h.transaction_ids)} for h in hits]
        if row:
            data = json.loads(row["data"])
            # A growing pattern (a fourth structured deposit) updates its alert instead of duplicating it.
            for alert in new:
                data["alerts"] = [a for a in data["alerts"]
                                  if not (a["rule"] == alert["rule"]
                                          and set(a["transaction_ids"]) <= set(alert["transaction_ids"]))]
                data["alerts"].append(alert)
            data["report"] = None  # the earlier report no longer describes the case
            case_id = row["id"]
        else:
            data, case_id = {"alerts": new, "report": None}, f"case_{secrets.token_hex(6)}"
        score = rules.combined_score([rules.Hit(a["rule"], a["score"], "", ()) for a in data["alerts"]])
        if row:
            self.store.run("UPDATE cases SET data=?, score=?, status='open' WHERE id=?",
                           (json.dumps(data, ensure_ascii=False), score, case_id))
        else:
            self.store.run("INSERT INTO cases VALUES (?,?,?,?,?,?)", (case_id, txn["customer_id"], "open", score,
                                                                     self.clock(), json.dumps(data, ensure_ascii=False)))
        self.store.audit("case.updated", "system", {"transaction": txn["id"], "rules": [h.rule for h in hits]},
                         self.clock(), case_id)
        return case_id

    # ------------------------------------------------------------ cases
    def case(self, case_id: str) -> dict:
        row = self.store.one("SELECT * FROM cases WHERE id=?", (case_id,))
        if not row:
            raise NotFound("Unknown case")
        return {**{k: row[k] for k in ("id", "customer_id", "status", "score", "created_at")}, **json.loads(row["data"])}

    def cases(self, status: str = "open") -> list:
        return [self.case(r["id"]) for r in
                self.store.rows("SELECT id FROM cases WHERE status=? ORDER BY score DESC, created_at", (status,))]

    def dossier(self, case_id: str) -> dict:
        """Everything the investigator may see, and nothing else."""
        case = self.case(case_id)
        customer = self.customer(case["customer_id"])
        base = self.cfg["base_currency"]
        wanted = {i for a in case["alerts"] for i in a["transaction_ids"]}
        rows = self.store.rows("SELECT data, status FROM transactions WHERE customer_id=? ORDER BY ts",
                               (case["customer_id"],))
        items = []
        for r in rows[-200:]:
            t = json.loads(r["data"])
            item = {k: t[k] for k in ("id", "direction", "amount", "currency", "channel", "counterparty_name",
                                      "counterparty_country", "reference") if t[k]}
            item.update(date=dt.datetime.fromtimestamp(t["ts"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                        status=r["status"], in_alert=t["id"] in wanted)
            items.append(item)
        previous = [{"status": r["status"], "note": json.loads(r["data"]).get("decision_note")} for r in self.store.rows(
            "SELECT status, data FROM cases WHERE customer_id=? AND id<>? ORDER BY created_at", (case["customer_id"], case_id))]
        profile = dict(customer, expected_monthly=f"{plain(customer['expected_monthly'], base)} {base}")
        return {"case_id": case_id, "score": case["score"], "base_currency": base, "customer": profile,
                "alerts": case["alerts"], "transactions": items, "previous_cases": previous}

    def investigate(self, case_id: str) -> dict:
        dossier = self.dossier(case_id)
        try:
            report, problems = validate_report(self.investigator.investigate(dossier), dossier)
            result = {"engine": self.investigator.name, "report": report, "problems": problems}
        except InvestigatorUnavailable as exc:
            result = {"engine": self.investigator.name, "report": None, "problems": [str(exc)]}
        self._update(case_id, report=result)
        self.store.audit("case.investigated", f"ai:{self.investigator.name}",
                         {"recommendation": (result["report"] or {}).get("recommendation"),
                          "problems": len(result["problems"])}, self.clock(), case_id)
        return result

    def _update(self, case_id: str, status: str | None = None, **fields) -> None:
        with self.store.transaction():
            row = self.store.one("SELECT data, status FROM cases WHERE id=?", (case_id,))
            data = {**json.loads(row["data"]), **fields}
            self.store.run("UPDATE cases SET data=?, status=? WHERE id=?",
                           (json.dumps(data, ensure_ascii=False), status or row["status"], case_id))

    # ------------------------------------------------------------ human decisions
    def _open_case(self, case_id: str, user: str) -> dict:
        if not user:
            raise MonitorError("A named analyst is required")
        case = self.case(case_id)
        if case["status"] not in OPEN_CASE:
            raise Conflict(f"Case is already {case['status']}")
        return case

    def _settle_held(self, case: dict, status: str) -> list:
        ids = {i for a in case["alerts"] for i in a["transaction_ids"]}
        changed = []
        for tid in sorted(ids):
            if self.store.run("UPDATE transactions SET status=? WHERE id=? AND status='held'", (status, tid)).rowcount:
                changed.append(tid)
        return changed

    def decide(self, case_id: str, user: str, decision: str, note: str) -> dict:
        """close (false positive: release held payments) or reject (refuse held payments and close)."""
        if decision not in ("close", "reject"):
            raise MonitorError("decision is close or reject")
        if len((note or "").strip()) < 10:
            raise MonitorError("Write down why (at least 10 characters): the regulator will ask")
        with self.store.transaction():
            case = self._open_case(case_id, user)
            changed = self._settle_held(case, "completed" if decision == "close" else "rejected")
            status = "closed" if decision == "close" else "rejected"
            self._update(case_id, status=status, decision_note=note, decided_by=user)
            self.store.audit(f"case.{status}", f"user:{user}", {"note": note, "transactions": changed},
                             self.clock(), case_id)
        return {"case_id": case_id, "status": status, "transactions": changed}

    def propose_sar(self, case_id: str, user: str, narrative: str) -> dict:
        if len((narrative or "").strip()) < 50:
            raise MonitorError("The narrative is too short")
        with self.store.transaction():
            self._open_case(case_id, user)
            self._update(case_id, status="sar_proposed", sar={"narrative": narrative, "proposed_by": user})
            self.store.audit("sar.proposed", f"user:{user}", {"length": len(narrative)}, self.clock(), case_id)
        return {"case_id": case_id, "status": "sar_proposed"}

    def approve_sar(self, case_id: str, user: str) -> dict:
        """A second person approves. Filing with the financial intelligence unit stays a manual step."""
        with self.store.transaction():
            case = self._open_case(case_id, user)
            if case["status"] != "sar_proposed":
                raise Conflict("No SAR has been proposed for this case")
            if case["sar"]["proposed_by"] == user:
                raise Conflict("Four-eyes rule: the person who proposed the SAR cannot approve it")
            changed = self._settle_held(case, "rejected")
            self._update(case_id, status="sar_approved", sar={**case["sar"], "approved_by": user},
                         decision_note="SAR approved")
            self.store.audit("sar.approved", f"user:{user}", {"transactions": changed}, self.clock(), case_id)
        return {"case_id": case_id, "status": "sar_approved", "sar": self.case(case_id)["sar"]}
