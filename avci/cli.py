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
    parser.add_argument("--upgrade", action="store_true", help="GitHub main dalından güncelle")
    args = parser.parse_args()
    if args.upgrade:
        if args.rapor:
            parser.error("--upgrade ile rapor yolu birlikte kullanılamaz.")
        from . import upgrade
        from .preferences import settings_path
        try:
            if input("GitHub’da commit ve sürüm kontrol edilsin mi? [e/H] ").strip().lower() not in ("e", "evet"):
                return 0
            update = upgrade.check(settings_path=settings_path())
            if not update:
                print("Host Avcısı güncel.")
            elif input(f"{update.summary} yüklensin mi? [e/H] ").strip().lower() in ("e", "evet"):
                print(update.apply())
        except (KeyboardInterrupt, EOFError):
            print("Güncelleme iptal edildi.")
            return 1
        except (OSError, ValueError) as exc:
            parser.exit(1, clean(exc) + "\n")
        return 0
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
