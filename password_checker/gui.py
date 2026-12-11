"""Απλή εφαρμογή Tkinter: ζωντανή αξιολόγηση καθώς πληκτρολογείς. Χωρίς δίκτυο."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from .core import MEDIUM, STRONG, WEAK, check_password

_STYLE = {
    WEAK: ("WEAK (αδύναμος)", "#c62828", 33),
    MEDIUM: ("MEDIUM (μέτριος)", "#ef6c00", 66),
    STRONG: ("STRONG (ισχυρός)", "#2e7d32", 100),
}


class CheckerApp(ttk.Frame):
    def __init__(self, master: tk.Tk) -> None:
        super().__init__(master, padding=16)
        master.title("Password Strength Checker")
        master.minsize(460, 380)
        self.grid(sticky="nsew")
        master.columnconfigure(0, weight=1)
        master.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

        ttk.Label(self, text="Γράψε έναν κωδικό:").grid(row=0, column=0, sticky="w")

        self.password = tk.StringVar()
        self.entry = ttk.Entry(self, textvariable=self.password, show="•", width=40)
        self.entry.grid(row=1, column=0, sticky="ew", pady=(4, 4))
        self.entry.focus_set()

        self.show = tk.BooleanVar(value=False)
        ttk.Checkbutton(self, text="Εμφάνιση κωδικού", variable=self.show,
                        command=self._toggle_show).grid(row=2, column=0, sticky="w")

        style = ttk.Style(master)
        for verdict, (_, color, _) in _STYLE.items():
            style.configure(f"{verdict}.Horizontal.TProgressbar", background=color)
        self.meter = ttk.Progressbar(self, maximum=100)
        self.meter.grid(row=3, column=0, sticky="ew", pady=(12, 4))

        self.verdict = tk.Label(self, text="", font=("TkDefaultFont", 14, "bold"))
        self.verdict.grid(row=4, column=0, sticky="w")

        self.details = tk.Text(self, height=12, wrap="word", relief="flat", font="TkDefaultFont",
                               background=master.cget("background"), borderwidth=0)
        self.details.grid(row=5, column=0, sticky="nsew", pady=(8, 0))
        self.rowconfigure(5, weight=1)
        self.details.configure(state="disabled")

        ttk.Label(self, text="Όλα γίνονται τοπικά. Τίποτα δεν αποθηκεύεται ή στέλνεται.",
                  foreground="#666").grid(row=6, column=0, sticky="w", pady=(8, 0))

        self.password.trace_add("write", lambda *_: self._update())
        self._update()

    def _toggle_show(self) -> None:
        self.entry.configure(show="" if self.show.get() else "•")

    def _set_details(self, text: str) -> None:
        self.details.configure(state="normal")
        self.details.delete("1.0", "end")
        self.details.insert("1.0", text)
        self.details.configure(state="disabled")

    def _update(self) -> None:
        pw = self.password.get()
        if not pw:
            self.meter["value"] = 0
            self.verdict.configure(text="")
            self._set_details("")
            return
        result = check_password(pw)
        label, color, value = _STYLE[result.verdict]
        self.meter.configure(value=value, style=f"{result.verdict}.Horizontal.TProgressbar")
        self.verdict.configure(text=label, fg=color)
        text = "\n".join(f"• {r}" for r in result.reasons)
        if result.suggestions:
            text += "\n\nΠροτάσεις:\n" + "\n".join(f"- {s}" for s in result.suggestions)
        self._set_details(text)


def main() -> None:
    root = tk.Tk()
    CheckerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
