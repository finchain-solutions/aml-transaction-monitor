"""Monitoring rules. Pure functions of one transaction, the customer's history and the configuration.

All amounts are minor units of the base currency. Each hit says why it fired and which transactions it is
about, so an investigator (human or AI) can check it.
"""
from dataclasses import dataclass

DAY = 86400

DEFAULTS = {
    "base_currency": "USD",
    "fx": {"USD": "1", "EUR": "1.08", "GBP": "1.27", "UAH": "0.024", "USDC": "1", "USDT": "1"},
    "reporting_threshold": "10000",
    "structuring": {"band_pct": 80, "count": 3, "window_days": 7, "score": 65},
    "pass_through": {"minimum": "5000", "out_pct": 80, "window_hours": 48, "score": 55},
    "velocity": {"count": 10, "window_minutes": 60, "score": 30},
    "profile_volume": {"multiple": 3, "window_days": 30, "score": 45},
    "high_risk_countries": ["IR", "KP", "MM"],
    "high_risk_score": 45,
    "new_counterparty": {"minimum": "20000", "score": 30},
    "dormant": {"days": 90, "minimum": "5000", "score": 35},
    "travel_rule": {"threshold": "1000", "score": 40},
    "hold_score": 70,
    "alert_score": 30,
}


@dataclass(frozen=True)
class Hit:
    rule: str
    score: int
    explanation: str
    transaction_ids: tuple
    action: str = "alert"  # "alert", "hold" or "block"


def money(minor: int) -> str:
    return f"{minor / 100:,.2f}"


def structuring(txn, history, customer, cfg):
    c, limit = cfg["structuring"], cfg["reporting_threshold"]
    floor = limit * c["band_pct"] // 100
    def near(t):
        return t["direction"] == txn["direction"] and floor <= t["base_amount"] < limit
    if not near(txn):
        return []
    group = [t for t in history if near(t) and txn["ts"] - t["ts"] <= c["window_days"] * DAY] + [txn]
    if len(group) < c["count"]:
        return []
    return [Hit("structuring", c["score"],
                f"{len(group)} {txn['direction']}bound payments just under {money(limit)} within {c['window_days']} days, "
                f"{money(sum(t['base_amount'] for t in group))} in total", tuple(t["id"] for t in group))]


def pass_through(txn, history, customer, cfg):
    c = cfg["pass_through"]
    if txn["direction"] != "out":
        return []
    recent = [t for t in history if txn["ts"] - t["ts"] <= c["window_hours"] * 3600]
    incoming = [t for t in recent if t["direction"] == "in"]
    received = sum(t["base_amount"] for t in incoming)
    sent = sum(t["base_amount"] for t in recent if t["direction"] == "out") + txn["base_amount"]
    if received < c["minimum"] or sent * 100 < received * c["out_pct"] or sent > received * 2:
        return []
    ids = tuple(t["id"] for t in incoming) + (txn["id"],)
    return [Hit("pass_through", c["score"],
                f"{money(received)} came in and {money(sent)} left within {c['window_hours']} hours", ids)]


def velocity(txn, history, customer, cfg):
    c = cfg["velocity"]
    group = [t for t in history if txn["ts"] - t["ts"] <= c["window_minutes"] * 60] + [txn]
    if len(group) <= c["count"]:
        return []
    return [Hit("velocity", c["score"], f"{len(group)} transactions within {c['window_minutes']} minutes",
                tuple(t["id"] for t in group))]


def profile_volume(txn, history, customer, cfg):
    c, expected = cfg["profile_volume"], customer["expected_monthly"]
    if txn["direction"] != "in" or not expected:
        return []
    group = [t for t in history if t["direction"] == "in" and txn["ts"] - t["ts"] <= c["window_days"] * DAY] + [txn]
    total = sum(t["base_amount"] for t in group)
    if total <= expected * c["multiple"]:
        return []
    return [Hit("profile_volume", c["score"],
                f"{money(total)} received in {c['window_days']} days; the profile expects about {money(expected)}",
                tuple(t["id"] for t in group))]


def high_risk_country(txn, history, customer, cfg):
    if txn["counterparty_country"] not in cfg["high_risk_countries"]:
        return []
    return [Hit("high_risk_country", cfg["high_risk_score"],
                f"Counterparty is in {txn['counterparty_country']}", (txn["id"],))]


def new_counterparty(txn, history, customer, cfg):
    c = cfg["new_counterparty"]
    if txn["direction"] != "out" or txn["base_amount"] < c["minimum"]:
        return []
    if any(t["counterparty_name"].lower() == txn["counterparty_name"].lower() for t in history):
        return []
    return [Hit("new_counterparty", c["score"],
                f"First payment to {txn['counterparty_name']} is {money(txn['base_amount'])}", (txn["id"],))]


def dormant_reactivation(txn, history, customer, cfg):
    c = cfg["dormant"]
    if not history or txn["base_amount"] < c["minimum"]:
        return []
    last = max(t["ts"] for t in history)
    if txn["ts"] - last < c["days"] * DAY:
        return []
    return [Hit("dormant_reactivation", c["score"],
                f"{money(txn['base_amount'])} after {int((txn['ts'] - last) // DAY)} days without activity", (txn["id"],))]


def travel_rule(txn, history, customer, cfg):
    """FATF Recommendation 16: originator and beneficiary details must travel with the transfer."""
    c = cfg["travel_rule"]
    if txn["channel"] != "crypto" or txn["base_amount"] < c["threshold"]:
        return []
    missing = [k for k in ("counterparty_name", "counterparty_wallet", "counterparty_vasp") if not txn.get(k)]
    if not missing:
        return []
    return [Hit("travel_rule", c["score"], f"Missing Travel Rule data: {', '.join(missing)}", (txn["id"],), "hold")]


def sanctions(txn, history, customer, cfg, screener):
    hits = []
    for who, name, country in (("Counterparty", txn["counterparty_name"], txn["counterparty_country"]),
                               ("Customer", customer["name"], customer["country"])):
        match = screener.screen_name(name, country) if name else None
        if match:
            strong = match.strength == "strong"
            hits.append(Hit("sanctions_name", 100 if strong else 70,
                            f"{who} '{name}' matches '{match.listed_name}' ({match.list_id}, {match.program}) "
                            f"with score {match.score}", (txn["id"],), "block" if strong else "hold"))
    wallet = screener.wallet(txn.get("counterparty_wallet"))
    if wallet:
        direct = wallet["risk"] == "sanctioned"
        hits.append(Hit("sanctions_wallet" if direct else "wallet_exposure", 100 if direct else 70,
                        f"Wallet is {wallet['risk']} ({wallet.get('source', '')})", (txn["id"],),
                        "block" if direct else "hold"))
    return hits


BEHAVIOUR_RULES = (structuring, pass_through, velocity, profile_volume, high_risk_country, new_counterparty,
                   dormant_reactivation, travel_rule)


def evaluate(txn, history, customer, cfg, screener) -> list:
    hits = sanctions(txn, history, customer, cfg, screener)
    for rule in BEHAVIOUR_RULES:
        hits += rule(txn, history, customer, cfg)
    return hits


def combined_score(hits) -> int:
    """Noisy-OR: independent signals add up without ever exceeding 100."""
    remaining = 1.0
    for hit in hits:
        remaining *= 1 - min(hit.score, 100) / 100
    return round(100 * (1 - remaining))


def decide(hits, cfg) -> str:
    if any(h.action == "block" for h in hits):
        return "block"
    if any(h.action == "hold" for h in hits) or combined_score(hits) >= cfg["hold_score"]:
        return "hold"
    return "allow"
