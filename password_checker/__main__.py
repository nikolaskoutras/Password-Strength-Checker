"""python -m password_checker          -> terminal
python -m password_checker --gui    -> παράθυρο (Tkinter)"""

import sys


def run() -> int:
    if "--gui" in sys.argv[1:]:
        from .gui import main as gui_main
        gui_main()
        return 0
    from .cli import main as cli_main
    return cli_main()


if __name__ == "__main__":
    sys.exit(run())
