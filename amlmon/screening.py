"""Sanctions and watch-list screening: fuzzy name matching and wallet exposure.

Lists are plain CSV files that you keep up to date from the official sources you are
bound by (OFAC, UK OFSI, EU, UN and so on). The sample files are fictitious.
"""
import csv
import re
import unicodedata
from dataclasses import dataclass

# Cyrillic to Latin (Ukrainian and Russian letters), so a name matches across alphabets.
_CYRILLIC = str.maketrans({
    "а": "a", "б": "b", "в": "v", "г": "h", "ґ": "g", "д": "d", "е": "e", "є": "ie", "ж": "zh", "з": "z",
    "и": "y", "і": "i", "ї": "i", "й": "i", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p",
    "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh",
    "щ": "shch", "ь": "", "ю": "iu", "я": "ia", "ы": "y", "э": "e", "ё": "e", "ъ": "",
})
_LEGAL = {"ltd", "limited", "llc", "inc", "plc", "gmbh", "ag", "sa", "co", "company", "corp", "tov", "ooo", "fze", "the"}


def normalize(name: str) -> list[str]:
    """'ООО «Волна Трейд»' and 'Volna Treid Ltd' become comparable token lists."""
    text = str(name or "").lower().translate(_CYRILLIC)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(c for c in text if not unicodedata.combining(c))
    tokens = [t for t in re.split(r"[^a-z0-9]+", text) if t and t not in _LEGAL]
    return sorted(tokens)


def jaro_winkler(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    window = max(max(len(a), len(b)) // 2 - 1, 0)
    a_hit, b_hit = [False] * len(a), [False] * len(b)
    matches = 0
    for i, char in enumerate(a):
        for j in range(max(0, i - window), min(len(b), i + window + 1)):
            if not b_hit[j] and b[j] == char:
                a_hit[i] = b_hit[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    a_chars = [c for c, hit in zip(a, a_hit) if hit]
    b_chars = [c for c, hit in zip(b, b_hit) if hit]
    transpositions = sum(x != y for x, y in zip(a_chars, b_chars)) / 2
    jaro = (matches / len(a) + matches / len(b) + (matches - transpositions) / matches) / 3
    prefix = 0
    for x, y in zip(a[:4], b[:4]):
        if x != y:
            break
        prefix += 1
    return jaro + prefix * 0.1 * (1 - jaro)


def name_score(query: str, listed: str) -> float:
    """Order-independent similarity in [0, 1]. Every token of the shorter name must find a partner."""
    a, b = normalize(query), normalize(listed)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    short, long = sorted((a, b), key=len)
    if len(short) == 1 and len(long) > 1:
        return 0.0  # a single common word ("trading", "ivan") is not a match
    remaining, total = list(long), 0.0
    for token in short:
        best = max(remaining, key=lambda other: jaro_winkler(token, other))
        score = jaro_winkler(token, best)
        if score < 0.8:
            return 0.0
        total += score
        remaining.remove(best)
    return total / len(short) * (1 - 0.04 * (len(long) - len(short)))


@dataclass(frozen=True)
class Match:
    list_id: str
    listed_name: str
    score: float
    program: str
    strength: str  # "strong" blocks the payment, "possible" goes to a person


class Screener:
    def __init__(self, entries=(), wallets=(), strong: float = 0.95, possible: float = 0.86):
        self.entries = list(entries)
        self.wallets = {w["address"].lower(): w for w in wallets}
        self.strong = strong
        self.possible = possible

    @classmethod
    def from_csv(cls, names_path: str | None = None, wallets_path: str | None = None, **kw) -> "Screener":
        def read(path):
            if not path:
                return []
            with open(path, newline="", encoding="utf-8-sig") as fh:
                return list(csv.DictReader(fh))
        return cls(read(names_path), read(wallets_path), **kw)

    def screen_name(self, name: str, country: str | None = None) -> Match | None:
        best = None
        for entry in self.entries:
            aliases = [entry["name"], *filter(None, (entry.get("aliases") or "").split(";"))]
            score = max(name_score(name, alias) for alias in aliases)
            if score < self.possible or (best and score <= best.score):
                continue
            strength = "strong" if score >= self.strong else "possible"
            # A different country does not clear a name, but it is not enough to block automatically.
            if strength == "strong" and country and entry.get("country") and country != entry["country"]:
                strength = "possible"
            best = Match(entry["id"], entry["name"], round(score, 3), entry.get("program", ""), strength)
        return best

    def wallet(self, address: str | None) -> dict | None:
        """{'address', 'risk': 'sanctioned' | 'exposed', 'source'} for a listed wallet."""
        return self.wallets.get((address or "").lower())
