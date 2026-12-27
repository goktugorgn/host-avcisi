"""Modal terminal dialogs for local files, address selection and record details."""
import curses
from pathlib import Path
import textwrap

from .model import clean
from .widgets import ACCENT, DIM, ENTER, ERROR, PANEL, SELECT, Canvas, Editor

MIN_W, MIN_H = 64, 21


def frame(screen, title, hint):
    canvas = Canvas(screen)
    while canvas.w < MIN_W or canvas.height < MIN_H:
        canvas.put(0, 0, "Terminali en az 68 × 21 boyutuna getirin.", ERROR)
        canvas.show()
        if screen.get_wch() in ("\x1b", "q"):
            return None
        canvas = Canvas(screen)
    canvas.box(0, 0, canvas.w, canvas.height - 1, title, PANEL)
    canvas.put(canvas.height - 2, 2, hint, DIM, canvas.w - 4)
    return canvas


def move(key, index, count, page):
    if not count:
        return 0
    delta = {curses.KEY_UP: -1, curses.KEY_DOWN: 1, curses.KEY_NPAGE: page,
             curses.KEY_PPAGE: -page, curses.KEY_HOME: -count, curses.KEY_END: count}
    return min(count - 1, max(0, index + delta.get(key, 0)))


def choose(screen, title, labels):
    index = 0
    while True:
        c = frame(screen, title, "↑↓ Seç     Enter Onayla     Esc Geri")
        if not c:
            return None
        page = c.height - 7
        start = (index // page) * page
        for i in range(start, min(len(labels), start + page)):
            c.put(3 + i - start, 0, "  " + labels[i], SELECT if index == i else DIM, c.w)
        c.show()
        key = screen.get_wch()
        if key in ENTER:
            return index
        if key in ("\x1b", "q"):
            return None
        index = move(key, index, len(labels), page)


def details(screen, title, lines):
    offset = 0
    while True:
        c = frame(screen, title, "↑↓ Kaydır     Enter / Esc Geri")
        if not c:
            return
        display = []
        for label, value in lines:
            for i, part in enumerate(textwrap.wrap(str(value or "—"), c.w - 18) or [""]):
                display.append((label if i == 0 else "", part))
        page = c.height - 7
        offset = min(offset, max(0, len(display) - page))
        for i, (label, value) in enumerate(display[offset:offset + page]):
            c.put(3 + i, 0, label, ACCENT)
            c.put(3 + i, 17, value)
        c.show()
        key = screen.get_wch()
        if key in ENTER + ("q", "\x1b"):
            return
        offset = move(key, offset, max(1, len(display) - page + 1), page)


def browse(screen, start, title, folders=False):
    directory = Path(start).expanduser().absolute()
    editor = Editor()
    index, message = 0, ""
    refresh = True
    while True:
        if refresh:
            try:
                children = [(p, p.is_dir()) for p in directory.iterdir()
                            if not p.name.startswith(".") and
                            (p.is_dir() or (not folders and p.suffix.lower() in (".csv", ".json")))]
                children.sort(key=lambda pair: (not pair[1], pair[0].name.casefold()))
            except OSError as exc:
                children, message = [], clean(exc)
            entries = ([(directory, "Bu klasörü seç")] if folders else [])
            entries += [(directory.parent, "↑  Üst klasör")]
            entries += [(p, ("▸  " if is_dir else "   ") + clean(p.name)) for p, is_dir in children]
            index = 0 if folders else next((i for i, (p, d) in enumerate(children, 1) if not d), 0)
            refresh = False
        c = frame(screen, title, "↑↓ Seç    Enter Aç    Yol da yazabilirsiniz    Ctrl+U Sil    Esc Geri")
        if not c:
            return None
        c.put(3, 0, clean(directory), ACCENT)
        c.edit(5, 0, c.w, editor, True)
        page = c.height - 12
        start_index = (index // page) * page
        for i in range(start_index, min(len(entries), start_index + page)):
            c.put(7 + i - start_index, 0, " " + entries[i][1], SELECT if i == index else DIM, c.w)
        c.put(c.height - 4, 0, message or f"{index+1} / {len(entries)}", ERROR if message else DIM)
        c.show()
        key = screen.get_wch()
        if key == "\x1b":
            return None
        if key in ENTER:
            if editor.value:
                path = directory / Path(editor.value).expanduser()
            else:
                path = entries[index][0]
            if path.is_dir():
                if folders and (editor.value or index == 0):
                    return path
                directory, editor, refresh, message = path.resolve(), Editor(), True, ""
            elif not folders and path.is_file():
                return path
            else:
                message = "Yol bulunamadı."
        elif key in (curses.KEY_UP, curses.KEY_DOWN, curses.KEY_NPAGE, curses.KEY_PPAGE):
            index = move(key, index, len(entries), page)
            editor, message = Editor(), ""
        elif editor.key(key):
            message = ""



def mac_lookup(screen, initial, lookup):
    editor = Editor(initial, 24)
    message, color = "", DIM
    while True:
        c = frame(screen, "Betik   /   MAC üreticisi", "Enter Sorgula    Ctrl+U Sil    Esc Geri")
        if not c:
            return
        c.put(4, 0, "MAC adresi veya üretici öneki (OUI)", ACCENT)
        c.edit(6, 0, 32, editor, True)
        c.put(8, 0, "Örnek  28:6F:B9    ·    Yerel mac-vendor.txt", DIM)
        for i, line in enumerate(textwrap.wrap(message, c.w)[:c.height-14]):
            c.put(10+i, 0, line, color)
        c.show()
        key = screen.get_wch()
        if key in ("\x1b", "q"):
            return
        if key in ENTER:
            try:
                message, color = lookup(editor.value.strip()), ACCENT
                if message == "Randomized MAC":
                    message = "Yerel yönetimli adres (LAA) · üretici doğrulanamadı."
                elif message.startswith("("):
                    message = "Üretici bulunamadı · " + message
            except (ValueError, OSError) as exc:
                message, color = clean(exc), ERROR
        elif editor.key(key):
            message = ""
