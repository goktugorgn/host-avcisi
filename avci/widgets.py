"""Small curses primitives. All dimensions are in terminal cells."""
import curses
import unicodedata

(NORMAL, ACCENT, DIM, ACTIVE, PANEL, FIELD, ERROR, HEAD, SELECT,
 GOOD, WARN, LABEL, PORT) = range(1, 14)
ENTER = ("\r", "\n", curses.KEY_ENTER)
BACK = ("\x7f", "\b", curses.KEY_BACKSPACE)


def palette():
    if not curses.has_colors():
        return
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = 0
    # 8/16 colour fallback: cyan, red, green and yellow only. No blue/magenta.
    colors = [(7, bg), (6, bg), (7, bg), (0, 6), (7, bg), (0, 7), (1, bg),
              (6, bg), (0, 6), (2, bg), (3, bg), (1, bg), (2, bg)]
    if curses.COLORS >= 256:
        # Fixed xterm-256 colours. Deliberately avoid blue and magenta so no
        # terminal/OMZ theme can turn the logo, tabs or labels purple.
        colors = [(250, bg), (80, bg), (245, bg), (233, 80), (250, 236),
                  (0, 80), (203, bg), (45, bg), (233, 80), (114, bg), (221, bg),
                  (203, bg), (114, bg)]
    elif curses.COLORS >= 16:
        colors = [(7, bg), (6, bg), (8, bg), (0, 6), (7, bg), (0, 7), (1, bg),
                  (6, bg), (0, 6), (2, bg), (3, bg), (1, bg), (2, bg)]
    for i, (fg, background) in enumerate(colors, 1):
        curses.init_pair(i, fg, background)


def style(color, bold=False):
    if curses.has_colors():
        attr = curses.color_pair(color)
    else:
        attr = curses.A_REVERSE if color in (ACTIVE, SELECT, FIELD) else 0
    return attr | (curses.A_BOLD if bold else 0)


def width(text):
    total = 0
    for c in text:
        if (unicodedata.combining(c) or c == "\u200d"
                or "\ufe00" <= c <= "\ufe0f"):
            continue
        total += 2 if unicodedata.east_asian_width(c) in "WF" else 1
    return total


def fit(text, size):
    text = str(text)
    if size <= 0:
        return ""
    if width(text) <= size:
        return text
    result, used = [], 0
    for c in text:
        used += width(c)
        if used >= size:
            break
        result.append(c)
    return "".join(result) + "…"


class Canvas:
    def __init__(self, screen):
        self.screen = screen
        self.height, cols = screen.getmaxyx()
        # Use the actual terminal width. The previous 110-column cap centered
        # the dashboard and left a large unused area on wide terminals.
        self.w = max(1, cols - 4)
        self.left = 2
        self.cursor = None
        screen.bkgd(" ", style(NORMAL))
        screen.erase()

    def put(self, y, x, text, color=NORMAL, size=None, bold=False):
        if not 0 <= y < self.height or not 0 <= x < self.w:
            return
        limit = self.w - x
        if size is not None:
            limit = min(limit, size)
        value = fit(text, limit)
        if size is not None:
            value += " " * max(0, limit - width(value))
        try:
            self.screen.addstr(y, x + self.left, value, style(color, bold))
        except curses.error:
            pass  # terminal resized between measuring and painting

    def rule(self, y):
        self.put(y, 0, "─" * self.w, DIM)

    def box(self, y, x, box_w, box_h, title="", color=PANEL):
        """Paint a compact dashboard card inside the terminal canvas."""
        if box_w < 4 or box_h < 3 or y < 0 or x < 0:
            return
        box_w = min(box_w, self.w - x)
        box_h = min(box_h, self.height - y)
        self.put(y, x, "┌" + "─" * (box_w - 2) + "┐", color)
        for line in range(y + 1, y + box_h - 1):
            self.put(line, x, "│", color)
            self.put(line, x + 1, " " * (box_w - 2), color, box_w - 2)
            self.put(line, x + box_w - 1, "│", color)
        self.put(y + box_h - 1, x, "└" + "─" * (box_w - 2) + "┘", color)
        if title:
            label = f" {title} "
            self.put(y, x + 2, label, ACCENT, min(width(label), box_w - 4), True)

    def button(self, y, x, label, selected):
        self.put(y, x, f" {label} ", ACTIVE if selected else PANEL, bold=selected)

    def edit(self, y, x, size, editor, selected, hint="", mask=False):
        value = "•" * len(editor.value) if mask else editor.value
        tail = value if selected else value or hint
        if selected:
            start = editor.pos
            while start and width(value[start-1:editor.pos]) <= size - 3:
                start -= 1
            tail = value[start:]
            self.cursor = (y, self.left + x + 1 + width(value[start:editor.pos]))
        self.put(y, x, " " + tail, FIELD if selected else PANEL, size)

    def show(self):
        try:
            curses.curs_set(int(bool(self.cursor)))
            if self.cursor:
                self.screen.move(*self.cursor)
        except curses.error:
            pass
        self.screen.refresh()


class Editor:
    def __init__(self, text="", limit=1024):
        self.value, self.pos, self.limit = text, len(text), limit

    def key(self, key):
        if key in BACK:
            if self.pos:
                self.value = self.value[:self.pos-1] + self.value[self.pos:]
                self.pos -= 1
        elif key == curses.KEY_DC:
            self.value = self.value[:self.pos] + self.value[self.pos+1:]
        elif key in (curses.KEY_HOME, "\x01"):
            self.pos = 0
        elif key in (curses.KEY_END, "\x05"):
            self.pos = len(self.value)
        elif key == curses.KEY_LEFT:
            self.pos = max(0, self.pos - 1)
        elif key == curses.KEY_RIGHT:
            self.pos = min(len(self.value), self.pos + 1)
        elif key == "\x15":
            self.value, self.pos = "", 0
        elif isinstance(key, str) and key.isprintable() and len(self.value) < self.limit:
            self.value = self.value[:self.pos] + key + self.value[self.pos:]
            self.pos += len(key)
        else:
            return False
        return True
