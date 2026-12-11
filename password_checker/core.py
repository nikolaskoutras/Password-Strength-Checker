"""Πυρήνας αξιολόγησης κωδικών: μήκος, ποικιλία χαρακτήρων, εντροπία, λίστα κοινών κωδικών."""

from __future__ import annotations

import math
import string
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

WEAK = "weak"
MEDIUM = "medium"
STRONG = "strong"

MIN_LENGTH = 8           # κάτω από αυτό: πάντα weak
STRONG_MIN_LENGTH = 12   # ελάχιστο μήκος για strong
MEDIUM_MIN_BITS = 40     # ελάχιστη εντροπία για medium
STRONG_MIN_BITS = 60     # ελάχιστη εντροπία για strong
STRONG_MIN_CLASSES = 3   # ελάχιστες κατηγορίες χαρακτήρων για strong

# Μέγεθος "αλφαβήτου" για κάθε κατηγορία, για τον υπολογισμό εντροπίας.
POOL_SIZES = {
    "lower": 26,
    "upper": 26,
    "digits": 10,
    "symbols": 33,  # string.punctuation (32) + κενό
}

CLASS_LABELS = {
    "lower": "πεζά",
    "upper": "κεφαλαία",
    "digits": "ψηφία",
    "symbols": "σύμβολα",
}

# Συνηθισμένες αντικαταστάσεις "leetspeak" (P@ssw0rd -> password).
_LEET_TABLE = str.maketrans({
    "@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o",
    "$": "s", "5": "s", "7": "t", "+": "t",
})


@dataclass
class Result:
    password_length: int
    classes: dict[str, bool]
    entropy_bits: float
    is_common: bool
    verdict: str
    reasons: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)

    @property
    def class_count(self) -> int:
        return sum(self.classes.values())


@lru_cache(maxsize=1)
def load_common_passwords() -> frozenset[str]:
    """Φορτώνει την ενσωματωμένη λίστα top-10.000 (πεζά), μία φορά."""
    text = (resources.files("password_checker") / "data" / "common_passwords.txt").read_text(
        encoding="utf-8", errors="replace"
    )
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def char_classes(password: str) -> dict[str, bool]:
    return {
        "lower": any(c.islower() for c in password),
        "upper": any(c.isupper() for c in password),
        "digits": any(c.isdigit() for c in password),
        "symbols": any(not c.isalnum() for c in password),
    }


def entropy_bits(password: str) -> float:
    """Εκτίμηση εντροπίας brute-force: μήκος × log2(μέγεθος αλφαβήτου).

    Είναι άνω όριο: δεν "βλέπει" λέξεις ή μοτίβα, γι' αυτό συνδυάζεται
    με τον έλεγχο κοινών κωδικών και τους κανόνες για επαναλήψεις.
    """
    if not password:
        return 0.0
    classes = char_classes(password)
    pool = sum(POOL_SIZES[k] for k, present in classes.items() if present)
    # Χαρακτήρες εκτός ASCII (π.χ. ελληνικά) μεγαλώνουν το αλφάβητο.
    if any(ord(c) > 127 for c in password):
        pool += 48
    return len(password) * math.log2(pool)


def _normalize(password: str) -> str:
    return password.lower().translate(_LEET_TABLE)


def is_common_password(password: str) -> bool:
    """Ταιριάζει στη λίστα κοινών κωδικών (χωρίς διάκριση πεζών/κεφαλαίων,
    και μετά από αναίρεση leetspeak, ώστε το 'P@ssw0rd' να πιάνεται)."""
    common = load_common_passwords()
    lowered = password.lower()
    if lowered in common or _normalize(password) in common:
        return True
    # Κοινός κωδικός με "ουρά" από ψηφία/σύμβολα: password123!, Qwerty2024
    stripped = lowered.rstrip(string.digits + string.punctuation)
    return len(stripped) >= 4 and stripped != lowered and (
        stripped in common or stripped.translate(_LEET_TABLE) in common
    )


def _is_low_variety(password: str) -> bool:
    """Πολύ λίγοι διαφορετικοί χαρακτήρες (π.χ. 'aaaaaaaaaaaa', 'abababab')."""
    return len(set(password)) <= max(2, len(password) // 4)


def check_password(password: str) -> Result:
    length = len(password)
    classes = char_classes(password)
    bits = entropy_bits(password)
    common = is_common_password(password) if password else False
    n_classes = sum(classes.values())
    reasons: list[str] = []
    suggestions: list[str] = []

    present = [CLASS_LABELS[k] for k, v in classes.items() if v]
    missing = [CLASS_LABELS[k] for k, v in classes.items() if not v]

    reasons.append(f"Μήκος: {length} χαρακτήρες.")
    reasons.append(
        f"Κατηγορίες χαρακτήρων: {n_classes}/4"
        + (f" ({', '.join(present)})." if present else ".")
    )
    reasons.append(f"Εκτιμώμενη εντροπία: {bits:.1f} bits.")

    if not password:
        reasons.append("Δεν δόθηκε κωδικός.")
        return Result(0, classes, 0.0, False, WEAK, reasons, ["Γράψε έναν κωδικό."])

    if common:
        verdict = WEAK
        reasons.append(
            "Ο κωδικός (ή μια παραλλαγή του) είναι στη λίστα με τους 10.000 πιο "
            "συνηθισμένους κωδικούς. Οι επιτιθέμενοι δοκιμάζουν αυτές τις λίστες "
            "πρώτα, οπότε η πολυπλοκότητα δεν βοηθά."
        )
        suggestions.append("Διάλεξε κάτι εντελώς διαφορετικό, όχι παραλλαγή γνωστού κωδικού.")
    elif length < MIN_LENGTH:
        verdict = WEAK
        reasons.append(f"Είναι πολύ σύντομος (κάτω από {MIN_LENGTH} χαρακτήρες).")
    elif _is_low_variety(password):
        verdict = WEAK
        reasons.append("Έχει πολύ λίγους διαφορετικούς χαρακτήρες (επαναλήψεις).")
    elif bits < MEDIUM_MIN_BITS:
        verdict = WEAK
        reasons.append(f"Η εντροπία είναι κάτω από {MEDIUM_MIN_BITS} bits.")
    elif n_classes == 1:
        verdict = MEDIUM
        reasons.append("Χρησιμοποιεί μόνο μία κατηγορία χαρακτήρων, άρα το πολύ medium.")
    elif length >= STRONG_MIN_LENGTH and bits >= STRONG_MIN_BITS and n_classes >= STRONG_MIN_CLASSES:
        verdict = STRONG
        reasons.append(
            f"Είναι αρκετά μακρύς, με {n_classes} κατηγορίες χαρακτήρων και "
            f"{bits:.0f} bits εντροπίας, και δεν είναι στη λίστα κοινών κωδικών."
        )
    else:
        verdict = MEDIUM
        reasons.append(
            f"Είναι αποδεκτός, αλλά για strong θέλει τουλάχιστον {STRONG_MIN_LENGTH} "
            f"χαρακτήρες, {STRONG_MIN_CLASSES} κατηγορίες και {STRONG_MIN_BITS} bits."
        )

    if verdict != STRONG:
        if length < STRONG_MIN_LENGTH:
            suggestions.append(f"Κάν' τον μεγαλύτερο (τουλάχιστον {STRONG_MIN_LENGTH} χαρακτήρες).")
        if missing:
            suggestions.append(f"Πρόσθεσε {', '.join(missing)}.")
        suggestions.append("Μια φράση από 4+ τυχαίες λέξεις είναι μακριά και εύκολη στη μνήμη.")

    return Result(length, classes, bits, common, verdict, reasons, suggestions)
