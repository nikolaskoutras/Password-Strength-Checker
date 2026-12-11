"""Terminal: ο χρήστης πληκτρολογεί κωδικό (κρυφά, με getpass) και βλέπει το αποτέλεσμα."""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .core import MEDIUM, STRONG, WEAK, Result, check_password

_COLORS = {WEAK: "\033[91m", MEDIUM: "\033[93m", STRONG: "\033[92m"}
_RESET = "\033[0m"
_LABELS = {WEAK: "WEAK (αδύναμος)", MEDIUM: "MEDIUM (μέτριος)", STRONG: "STRONG (ισχυρός)"}


def _use_color(stream) -> bool:
    return stream.isatty() and os.environ.get("NO_COLOR") is None


def format_result(result: Result, color: bool = False) -> str:
    label = _LABELS[result.verdict]
    if color:
        label = f"{_COLORS[result.verdict]}{label}{_RESET}"
    lines = [f"Αποτέλεσμα: {label}", ""]
    lines += [f"  • {r}" for r in result.reasons]
    if result.suggestions:
        lines += ["", "Προτάσεις:"]
        lines += [f"  - {s}" for s in result.suggestions]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="password-checker",
        description="Ελέγχει την ισχύ ενός κωδικού τοπικά, χωρίς δίκτυο.",
    )
    parser.add_argument(
        "--stdin", action="store_true",
        help="διάβασε τον κωδικό από το stdin (για scripts) αντί για κρυφή εισαγωγή",
    )
    parser.add_argument("--once", action="store_true", help="έλεγξε έναν κωδικό και τερμάτισε")
    args = parser.parse_args(argv)

    color = _use_color(sys.stdout)

    if args.stdin:
        password = sys.stdin.readline().rstrip("\r\n")
        result = check_password(password)
        print(format_result(result, color))
        return 0 if result.verdict != WEAK else 1

    print("Έλεγχος ισχύος κωδικού (τίποτα δεν αποθηκεύεται ή στέλνεται).")
    print("Ο κωδικός δεν εμφανίζεται όσο πληκτρολογείς. Κενό Enter ή Ctrl+C για έξοδο.\n")
    while True:
        try:
            password = getpass.getpass("Κωδικός: ")
        except (KeyboardInterrupt, EOFError):
            print()
            return 0
        if not password:
            return 0
        print(format_result(check_password(password), color))
        print()
        if args.once:
            return 0


if __name__ == "__main__":
    sys.exit(main())
