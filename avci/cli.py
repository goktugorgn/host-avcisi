"""Interactive command entry point."""
import argparse
from pathlib import Path
import sys

from . import __version__
from .model import clean


def main():
    parser = argparse.ArgumentParser(prog="hostavcisi", description="Host Avcısı · Ağ taraması ve raporlar")
    parser.add_argument("rapor", type=Path, nargs="?", help="Açılacak CSV veya JSON dosyası")
    parser.add_argument("-V", "--version", action="version", version="%(prog)s " + __version__)
    args = parser.parse_args()
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        parser.error("Etkileşimli bir terminal gerekli.")
    try:
        import curses
        from .tui import App
        from .preferences import settings_path
    except ImportError as exc:
        parser.error(f"Python curses desteğini kontrol edin. {exc}")
    try:
        app = App(args.rapor.expanduser().absolute() if args.rapor else None,
                  settings_path=settings_path())
        curses.wrapper(app.run)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError, curses.error) as exc:
        parser.error(clean(exc))
    return 0
