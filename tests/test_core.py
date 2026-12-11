import math
import secrets
import string

import pytest

from password_checker import MEDIUM, STRONG, WEAK, check_password, entropy_bits, is_common_password
from password_checker.cli import main as cli_main
from password_checker.core import load_common_passwords


# --- Τα 4 σενάρια της προδιαγραφής ---

@pytest.mark.parametrize("pw", ["", "a", "Ab1!", "Xy7#k9", "Q2$w8Lm"])
def test_very_short_is_weak(pw):
    assert check_password(pw).verdict == WEAK


@pytest.mark.parametrize("pw", ["password", "123456", "qwerty", "iloveyou", "dragon"])
def test_common_password_is_weak(pw):
    result = check_password(pw)
    assert result.is_common
    assert result.verdict == WEAK


@pytest.mark.parametrize("pw", ["P@ssw0rd", "PASSWORD", "Password123!", "Qwerty2024#", "Dr@g0n!!"])
def test_common_password_is_weak_regardless_of_complexity(pw):
    result = check_password(pw)
    assert result.is_common, pw
    assert result.verdict == WEAK


def test_long_random_is_strong():
    alphabet = string.ascii_letters + string.digits + string.punctuation
    for _ in range(50):
        pw = "".join(secrets.choice(alphabet) for _ in range(20))
        # Εξασφαλίζουμε όλες τις κατηγορίες για ντετερμινιστικό αποτέλεσμα.
        pw += "aZ9!"
        assert check_password(pw).verdict == STRONG, pw


@pytest.mark.parametrize("pw", ["Xk9#mQ2$vL7pR4!t", "correct-Horse-battery-staple-42"])
def test_known_strong_examples(pw):
    assert check_password(pw).verdict == STRONG


@pytest.mark.parametrize(
    "pw",
    ["zqxjvkwpmrtb", "zqxjvkwpmrtbnhyg", "ZQXJVKWPMRTBNHYG", "8302749165273946", "#$%^&*()_+{}|:<>?", "aaaaaaaaaaaaaaaa"],
)
def test_single_class_is_medium_or_weak(pw):
    result = check_password(pw)
    assert result.class_count == 1
    assert result.verdict in (MEDIUM, WEAK)


# --- Λεπτομέρειες ---

def test_entropy_formula():
    assert entropy_bits("") == 0
    assert entropy_bits("abcd") == pytest.approx(4 * math.log2(26))
    assert entropy_bits("aB1!") == pytest.approx(4 * math.log2(26 + 26 + 10 + 33))


def test_list_is_bundled_and_has_10k():
    common = load_common_passwords()
    assert len(common) >= 9_900
    assert "password" in common


def test_random_is_not_common():
    assert not is_common_password("Xk9#mQ2$vL7pR4!t")


def test_repetitive_is_weak():
    assert check_password("abababababab").verdict == WEAK


def test_two_classes_long_is_medium():
    assert check_password("zqxjvkwpmrtb4829").verdict == MEDIUM


def test_result_has_explanation():
    result = check_password("password")
    assert result.reasons and result.suggestions
    assert any("10.000" in r for r in result.reasons)


def test_cli_stdin(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("Xk9#mQ2$vL7pR4!t\n"))
    assert cli_main(["--stdin"]) == 0
    assert "STRONG" in capsys.readouterr().out

    monkeypatch.setattr("sys.stdin", io.StringIO("password\n"))
    assert cli_main(["--stdin"]) == 1
    assert "WEAK" in capsys.readouterr().out


def test_cli_interactive_uses_getpass(monkeypatch, capsys):
    answers = iter(["qwerty", ""])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert cli_main([]) == 0
    out = capsys.readouterr().out
    assert "WEAK" in out
    assert "qwerty" not in out  # ο κωδικός δεν τυπώνεται ποτέ
