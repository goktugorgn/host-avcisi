"""Modal terminal dialogs for local files, address selection and record details."""
import curses
from pathlib import Path
import textwrap

from .model import clean
from .options import (DEEP_ONLY_FIELDS, FIELD_SPECS, NMAP_FIELDS, SHARED_FIELDS, ScanOptions, choice_label,
                      sections_for, validate_options)
from .widgets import (ACCENT, DIM, ENTER, ERROR, FIELD, NORMAL, PANEL, PORT, SELECT,
                      Canvas, Editor)

MIN_W, MIN_H = 64, 21

ENGINE_HELP = {
    "auto": (
        "Kurulu ilk motoru seçer  ·  Naabu → RustScan → Nmap",
        "Aynı öncelik geçerli. Servisler için Nmap gerekir.",
    ),
    "naabu": (
        "Çok cihazlı ağlarda tarama hızını ayarlayabilirsiniz.",
        "Naabu portları bulur, Nmap servisleri inceler.",
    ),
    "rustscan": (
        "Aynı anda kaç portun deneneceğini seçebilirsiniz.",
        "RustScan portları bulur, Nmap servisleri inceler.",
    ),
    "nmap": (
        "Cihaz ve TCP portu keşfini tek araçla yapar.",
        "Seçili portlarda doğrudan servis ve sürüm arar.",
    ),
}

NSE_HINTS = {
    "standard": "X · Mevcut 6 web/TLS/banner/SSH betiği.",
    "discovery": "X · Standart + discovery kategorisi.",
    "vuln": "X · Standart + vuln (zafiyet) kategorisi.",
    "auth": "X · Standart + auth (kimlik doğrulama) kategorisi.",
    "full": "X · Standart + discovery + vuln + auth.",
}

SPEED_HINTS = {
    "balanced": "X · Dengeli: Nmap hız ayarlarınızı kullanır.",
    "aggressive": "X · Agresif: T4, 3000 pk/sn, 1 retry.",
    "low_trace": "X · Düşük iz: T2, az servis probe'u, 1 retry.",
}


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


def choose(screen, title, labels, *, notes=()):
    index = 0
    while True:
        c = frame(screen, title, "↑↓ Seç     Enter Onayla     Esc Geri")
        if not c:
            return None
        for row, note in enumerate(notes, 2):
            c.put(row, 2, note, ERROR if row == 2 else DIM, c.w - 4)
        page = c.height - 7 - len(notes)
        start = (index // page) * page
        for i in range(start, min(len(labels), start + page)):
            c.put(3 + len(notes) + i - start, 0, "  " + labels[i], SELECT if index == i else DIM, c.w)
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


def sections(screen, title, groups):
    """Scrollable, sectioned view for device facts and service details."""
    offset = 0
    while True:
        c = frame(screen, title, "↑↓ Kaydır     Enter / Esc Geri")
        if not c:
            return
        display = []
        for heading, rows in groups:
            display.append(("heading", heading, ""))
            for label, value in rows:
                if label:
                    kind = "port" if label.endswith("/tcp") else "row"
                    parts = textwrap.wrap(str(value or "—"), max(8, c.w - 22)) or [""]
                    for i, part in enumerate(parts):
                        display.append((kind, label if i == 0 else "", part))
                else:
                    parts = textwrap.wrap(str(value or "—"), max(8, c.w - 6)) or [""]
                    for part in parts:
                        display.append(("note", "", part))
        page = max(1, c.height - 7)
        offset = min(offset, max(0, len(display) - page))
        for i, (kind, label, value) in enumerate(display[offset:offset + page]):
            y = 3 + i
            if kind == "blank":
                continue
            if kind == "heading":
                c.put(y, 0, "▌ " + label, ACCENT, c.w, True)
            elif kind == "note":
                c.put(y, 3, value, DIM, c.w - 3)
            elif kind == "port":
                c.put(y, 2, label, DIM, 18)
                c.put(y, 20, value, PORT, c.w - 20)
            else:
                c.put(y, 2, label, DIM, 18)
                c.put(y, 20, value, NORMAL, c.w - 20)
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



def password(screen, title, prompt):
    """Ask for a sudo password without echoing or storing it."""
    editor = Editor(limit=256)
    while True:
        c = frame(screen, title, "Enter Onayla    Ctrl+U Sil    Esc Geri")
        if not c:
            return None
        c.put(4, 0, prompt, ACCENT, c.w)
        c.put(6, 0, "sudo parolası", DIM)
        c.edit(7, 0, min(c.w - 4, 60), editor, True, "parola", mask=True)
        c.put(9, 0, "Parola yalnızca sudo'ya standart girdiden iletilir.", DIM, c.w)
        c.show()
        key = screen.get_wch()
        if key == "\x1b":
            return None
        if key in ENTER:
            return editor.value
        editor.key(key)


def scan_settings(screen, options):
    """Edit engine and tuning fields; Esc validates, saves and closes."""
    defaults = ScanOptions()
    values = {key: getattr(options, key) for key in FIELD_SPECS}
    editors = {key: Editor(str(values[key]), limit=128)
               for key, spec in FIELD_SPECS.items() if spec[1] == "text"}
    focus, offset, message = "engine", 0, ""

    def reset():
        for key, spec in FIELD_SPECS.items():
            values[key] = getattr(defaults, key)
            if spec[1] == "text":
                editors[key].value = str(values[key])
                editors[key].pos = len(editors[key].value)

    while True:
        c = frame(screen, f"Tarama ayarları   /   Motor: {values['engine']}",
                  "↑↓ Alan   ←→/Enter Değiştir   ^R Sıfırla   Esc Kaydet")
        if not c:
            return None
        c.put(1, 2, "T Ağ   X Derin   T+X  Her ikisi   PTX Ping dahil", DIM, c.w - 4)
        rows = []
        for heading, keys in sections_for(values["engine"], values["port_mode"], bool(values["intel"])):
            rows.append(("heading", heading))
            for key in keys:
                rows.append(("field", key))
                if key == "engine":
                    normal, deep = ENGINE_HELP[values[key]]
                    rows.extend((("help", f"T    {normal}"), ("help", f"X    {deep}")))
        field_keys = [key for kind, key in rows if kind == "field"]
        if focus not in field_keys:
            focus = field_keys[0]
        focus_row = next(i for i, (kind, key) in enumerate(rows)
                         if kind == "field" and key == focus)
        page = max(1, c.height - 7)
        if focus_row < offset:
            offset = focus_row
        elif focus_row >= offset + page:
            offset = focus_row - page + 1
        offset = max(0, min(offset, max(0, len(rows) - page)))
        value_x = 33
        value_width = c.w - value_x - 2
        for i, (kind, key) in enumerate(rows[offset:offset + page]):
            y = 3 + i
            if kind == "heading":
                c.put(y, 2, "▌ " + key, ACCENT, c.w - 4, True)
                continue
            if kind == "help":
                c.put(y, 2, key, DIM, c.w - 4)
                continue
            label, field_kind, choices, hint = FIELD_SPECS[key]
            focused = key == focus
            applies = ("PTX" if key == "route_mode" else
                       "X" if key in DEEP_ONLY_FIELDS else
                       "T" if key in NMAP_FIELDS and values["speed_profile"] != "balanced" else
                       "T+X" if key in SHARED_FIELDS else "T")
            c.put(y, 2, applies, ACCENT if applies != "T" else DIM, 3, focused)
            c.put(y, 7, label, ACCENT if focused else DIM, value_x - 8)
            if field_kind == "text":
                editor = editors[key]
                if focused:
                    c.edit(y, value_x, value_width, editor, True, hint)
                else:
                    shown = editor.value or hint
                    c.put(y, value_x, " " + shown, PANEL if editor.value else DIM, value_width)
            elif field_kind == "choice":
                text = f"◀ {choice_label(key, values[key])} ▶"
                c.put(y, value_x, " " + text, FIELD if focused else PANEL, value_width)
            else:
                text = "◉ Açık" if values[key] else "○ Kapalı"
                c.put(y, value_x, " " + text, FIELD if focused else PANEL, value_width)
        if message:
            c.put(c.height - 4, 2, message, ERROR, c.w - 4)
        elif focus == "workspace":
            c.put(c.height - 4, 2, "Her kurum veya VPN için farklı bir ad girin.", ACCENT, c.w - 4)
        elif focus in ("approval_days", "permanent_approvals"):
            c.put(c.height - 4, 2, "Yeni ve yenilenen onaylar · 1–3650 gün veya süresiz", ACCENT, c.w - 4)
        elif focus in ("save_approvals", "recall_approvals"):
            c.put(c.height - 4, 2, "Çelişki varsa otomatik birleştirme durur. C · Yönet", ACCENT, c.w - 4)
        elif focus == "identity_suggestions":
            c.put(c.height - 4, 2, "MAC eksikse yerel raporlardan aday önerir.", ACCENT, c.w - 4)
        elif focus == "show_suggestions":
            c.put(c.height - 4, 2, "Fark ekranında öneri ve gerekçeleri gösterir.", ACCENT, c.w - 4)
        elif focus == "report_suggestions":
            c.put(c.height - 4, 2, "Aday IP ve gerekçeleri CSV, JSON ve HTML’e ekler.", ACCENT, c.w - 4)
        elif focus == "track_history":
            c.put(c.height - 4, 2, "T+X · Aynı kapsamlı otomatik raporları karşılaştırır.", ACCENT, c.w - 4)
        elif focus == "history_misses":
            c.put(c.height - 4, 2, "1–1000 tarama · Kısmi sonuçlar kayıp sayılmaz.", ACCENT, c.w - 4)
        elif focus == "history_hours":
            c.put(c.height - 4, 2, "Son görülmeden itibaren 0–87600 saat · 0 yalnız sayı", ACCENT, c.w - 4)
        elif focus == "route_mode":
            hint = {"off": "P/T/X · Rota sorgusu ve ağ sağlığı kontrolü kapalı.",
                    "screen": "P/T/X · Ağ sağlığı kontrol edilir. Rota kaydedilmez.",
                    "report": "P/T/X · Ağ sağlığı kontrolü + IP ve arayüz kaydı."}
            c.put(c.height - 4, 2, hint[values[focus]], ACCENT, c.w - 4)
        elif focus == "speed_profile":
            c.put(c.height - 4, 2, SPEED_HINTS[values["speed_profile"]], ACCENT, c.w - 4)
        elif focus == "timeout_limits":
            c.put(c.height - 4, 2, "X · Açıkken profil, betik ve cihaz sürelerini sınırlar.",
                  ACCENT, c.w - 4)
        elif focus in NMAP_FIELDS and values["speed_profile"] != "balanced":
            c.put(c.height - 4, 2, "Yalnız T · X için seçilen hız profili geçerli.", ACCENT, c.w - 4)
        elif focus == "nse_profile":
            c.put(c.height - 4, 2, NSE_HINTS[values["nse_profile"]], ACCENT, c.w - 4)
        elif values["port_mode"] == "well_known":
            c.put(c.height - 4, 2, "1–1023 + 66 yüksek port  ·  Toplam 1.089 TCP portu", ACCENT, c.w - 4)
        c.show()
        key = screen.get_wch()
        if key == "\x1b":
            draft = {name: (editors[name].value if FIELD_SPECS[name][1] == "text"
                            else values[name]) for name in FIELD_SPECS}
            try:
                return validate_options(ScanOptions(**draft))
            except ValueError as exc:
                message = clean(exc)
                continue
        if key == "\x03":
            return None
        if key == "\x12":
            reset()
            focus, offset, message = "engine", 0, "Varsayılan ayarlar yüklendi."
            continue
        if key in ("\t", curses.KEY_DOWN, curses.KEY_BTAB, curses.KEY_UP):
            step = -1 if key in (curses.KEY_UP, curses.KEY_BTAB) else 1
            focus = field_keys[(field_keys.index(focus) + step) % len(field_keys)]
            message = ""
            continue
        kind = FIELD_SPECS[focus][1]
        if key in ENTER or key == " ":
            if kind == "choice":
                choices = FIELD_SPECS[focus][2]
                values[focus] = choices[(choices.index(str(values[focus])) + 1) % len(choices)]
                if focus == "port_mode" and values[focus] != "custom":
                    editors["ports"].value = ""
                    editors["ports"].pos = 0
            elif kind == "toggle":
                values[focus] = not bool(values[focus])
            else:
                editors[focus].key(key)
            message = ""
        elif kind == "text":
            if editors[focus].key(key):
                message = ""
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT):
            if kind == "choice":
                choices = FIELD_SPECS[focus][2]
                index = choices.index(str(values[focus]))
                values[focus] = choices[(index + (-1 if key == curses.KEY_LEFT else 1)) % len(choices)]
                if focus == "port_mode" and values[focus] != "custom":
                    editors["ports"].value = ""
                    editors["ports"].pos = 0
            else:
                values[focus] = not bool(values[focus])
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


def identities(screen, workspace, labels):
    index = 0
    while True:
        c = frame(screen, "Cihaz kimlikleri · " + workspace,
                  "↑↓ Seç  Enter Detay  Y Yenile  D Sil  Esc Geri")
        if not c:
            return None
        page = max(1, c.height - 7)
        start = index // page * page
        c.put(1, 2, f"{len(labels)} kayıt · Ad / Son IP / Durum", DIM, c.w - 4)
        for i in range(start, min(start + page, len(labels))):
            c.put(3 + i - start, 1, labels[i], SELECT if i == index else DIM, c.w - 2)
        if not labels:
            c.put(3, 2, "Bu ortamda onaylanmış kimlik yok.", DIM, c.w - 4)
        c.show()
        key = screen.get_wch()
        if key in ("\x1b", "q"):
            return None
        if labels and (key in ENTER or key in ("d", "D", "y", "Y")):
            return index, "detail" if key in ENTER else key.lower()
        index = move(key, index, max(1, len(labels)), page)
