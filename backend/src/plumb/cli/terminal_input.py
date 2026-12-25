"""Keep terminal replies away from task shortcuts, clear VDISCARD for Ctrl-O, and negotiate keyboard/mouse protocols."""

from contextlib import contextmanager
import os
import re

try:
    import termios
except ImportError:  # pragma: no cover - non-POSIX fallback
    termios = None

try:
    from prompt_toolkit.input.base import Input as _BaseInput
    from prompt_toolkit.keys import Keys as _Keys
except ImportError:  # pragma: no cover - minimal test environment without [cli] extra
    _BaseInput = object
    _Keys = None


# prompt_toolkit already recognizes keys, paste and standard CPR. Its unsupported
# terminal reports arrive as Escape plus text and must not invoke shortcuts.
_REPLY = re.compile(r'\x1b\[(?:[IO]|\?[\d;]+[Ruc])\Z')
_CSI_U = re.compile(r'\x1b\[(?P<code>\d+)(?:;(?P<mod>\d+))?u\Z')
_MODIFY_OTHER = re.compile(r'\x1b\[27;(?P<mod>\d+);(?P<code>\d+)~\Z')
_EXT_PREFIX = re.compile(r'\x1b(?:\[(?:[\d;?]*))?\Z')

# Protocol escape sequences for modern keyboard & modal SGR 1006 mouse control.
# NOTE: Only xterm modifyOtherKeys mode 1 is negotiated proactively because it leaves standard
# Esc, Enter, Tab, and Ctrl+letter bytes untouched while encoding Shift+Enter cleanly. Both
# modifyOtherKeys and Kitty CSI u sequences are decoded safely if emitted by the terminal.
ENABLE_KITTY_KEYBOARD = '\x1b[>1u'
DISABLE_KITTY_KEYBOARD = '\x1b[<u'
ENABLE_MODIFY_OTHER_KEYS = '\x1b[>4;1m'
DISABLE_MODIFY_OTHER_KEYS = '\x1b[>4;0m'
ENABLE_SGR_MOUSE = '\x1b[?1000h\x1b[?1006h'
DISABLE_SGR_MOUSE = '\x1b[?1006l\x1b[?1000l'
ENTER_ALT_SCREEN = '\x1b[?1049h'
LEAVE_ALT_SCREEN = '\x1b[?1049l'


def _make_keypress(key_name, data: str):
    if _Keys is not None:
        from prompt_toolkit.key_binding.key_processor import KeyPress

        return KeyPress(key_name, data)
    from types import SimpleNamespace

    return SimpleNamespace(key=key_name, data=data)


def decode_extended_key(seq: str):
    """Decode xterm modifyOtherKeys or Kitty CSI u escape sequences into KeyPress objects.

    Returns:
      - KeyPress object when mapped to a known key
      - False when the sequence is a valid extended sequence that should be silently consumed
      - None when ``seq`` is not an extended key sequence
    """
    m = _MODIFY_OTHER.fullmatch(seq) or _CSI_U.fullmatch(seq)
    if m is None:
        return None
    code = int(m.group('code'))
    mod = int(m.group('mod') or 1)
    bits = max(0, mod - 1)
    shift = bool(bits & 1)
    alt = bool(bits & 2)
    ctrl = bool(bits & 4)

    def _k(attr: str, fallback: str):
        return getattr(_Keys, attr, fallback) if _Keys is not None else fallback

    # Shift+Enter or Alt+Enter -> newline (ControlJ)
    if code == 13 and (shift or alt) and not ctrl:
        return _make_keypress(_k('ControlJ', 'c-j'), '\n')
    if code == 13 and not ctrl:
        return _make_keypress(_k('ControlM', 'enter'), '\r')
    if code == 27 and bits == 0:
        return _make_keypress(_k('Escape', 'escape'), '\x1b')
    if code == 9 and shift and not ctrl and not alt:
        return _make_keypress(_k('BackTab', 's-tab'), '\x1b[Z')
    if code == 9 and bits == 0:
        return _make_keypress(_k('ControlI', 'tab'), '\t')
    if code in (8, 127) and bits == 0:
        return _make_keypress(_k('ControlH', 'c-h'), '\x7f')
    # Ctrl+a..z (ASCII 97..122 or 65..90)
    if ctrl and not alt:
        lower = code + 32 if 65 <= code <= 90 else code
        if 97 <= lower <= 122:
            letter = chr(lower).upper()
            return _make_keypress(_k(f'Control{letter}', f'c-{chr(lower)}'), chr(lower - 96))
    # Consume unknown/modifier-only CSI u codes cleanly instead of leaking '[57441u' into composer
    return False


def detect_csi_u_capable(env=None) -> bool:
    source = os.environ if env is None else env
    term = (source.get('TERM') or '').lower()
    prog = (source.get('TERM_PROGRAM') or '').lower()
    if any(tok in term for tok in ('kitty', 'ghostty', 'wezterm', 'foot')):
        return True
    if any(tok in prog for tok in ('iterm', 'wezterm', 'ghostty', 'vscode', 'warp')):
        return True
    return False


@contextmanager
def disable_vdiscard(fd: int):
    """Explicitly zero termios VDISCARD on macOS/BSD so Ctrl+O (\x0f) is never swallowed."""
    if termios is None or not hasattr(termios, 'VDISCARD'):
        yield
        return
    try:
        saved = termios.tcgetattr(fd)
    except (OSError, termios.error):
        yield
        return
    modified = list(saved)
    cc = list(modified[6])
    cc[termios.VDISCARD] = 0
    modified[6] = cc
    try:
        termios.tcsetattr(fd, termios.TCSANOW, modified)
        yield
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSANOW, saved)
        except (OSError, termios.error):
            pass


def negotiate_keyboard_protocols(output) -> bool:
    """Enable xterm modifyOtherKeys mode 1 (backward-compatible Shift+Enter without breaking Ctrl/Esc)."""
    capable = detect_csi_u_capable()
    try:
        output.write_raw(ENABLE_MODIFY_OTHER_KEYS)
        output.flush()
    except Exception:
        return False
    return capable


def restore_keyboard_protocols(output, *, csi_u: bool = False) -> None:
    _ = csi_u
    for seq in (DISABLE_MODIFY_OTHER_KEYS, DISABLE_SGR_MOUSE):
        try:
            output.write_raw(seq)
        except Exception:
            pass
    try:
        output.flush()
    except Exception:
        pass


class _TerminalReplies:
    def __init__(self):
        self.pending = []

    def read(self, keys, *, flush=False):
        escape_key = _Keys.Escape if _Keys is not None else 'escape'
        result = []
        for key in keys:
            if self.pending and not (len(key.data) == 1 and key.key == key.data):
                result.extend(self.pending)
                self.pending.clear()
            if not self.pending and isinstance(getattr(key, 'data', None), str) and len(key.data) > 1:
                if _REPLY.fullmatch(key.data):
                    continue
                decoded = decode_extended_key(key.data)
                if decoded is not None:
                    if decoded is not False:
                        result.append(decoded)
                    continue
            if not self.pending and not (key.key == escape_key and key.data == '\x1b'):
                result.append(key)
                continue
            self.pending.append(key)
            text = ''.join(item.data for item in self.pending)
            if _REPLY.fullmatch(text):
                self.pending.clear()
                continue
            decoded = decode_extended_key(text)
            if decoded is not None:
                if decoded is not False:
                    result.append(decoded)
                self.pending.clear()
            elif not _EXT_PREFIX.fullmatch(text):
                result.extend(self.pending)
                self.pending.clear()
        if flush and self.pending and not ''.join(key.data for key in self.pending).startswith('\x1b[?'):
            result.extend(self.pending)
            self.pending.clear()
        return result


class TerminalInput(_BaseInput):
    def __init__(self, source, *, shared=None):
        self.source = source
        self.shared = shared or self
        if shared is None:
            self.owner = None
            self.replies = _TerminalReplies()

    def reader(self):
        return TerminalInput(self.source, shared=self.shared)

    def fileno(self):
        return self.source.fileno()

    def typeahead_hash(self):
        return f'{self.source.typeahead_hash()}:{id(self)}'

    @property
    def closed(self):
        return self.source.closed

    @contextmanager
    def raw_mode(self):
        with self.source.raw_mode():
            try:
                fd = self.source.fileno()
            except Exception:
                yield
                return
            with disable_vdiscard(fd):
                yield

    def cooked_mode(self):
        return self.source.cooked_mode()

    def read_keys(self):
        if self.shared.owner is not self:
            return []
        return self.shared.replies.read(self.source.read_keys())

    def flush_keys(self):
        if self.shared.owner is not self:
            return []
        return self.shared.replies.read(self.source.flush_keys(), flush=True)

    @contextmanager
    def attach(self, callback):
        previous, self.shared.owner = self.shared.owner, self
        try:
            with self.source.attach(callback):
                yield
        finally:
            self.shared.owner = previous

    @contextmanager
    def detach(self):
        previous, self.shared.owner = self.shared.owner, None
        try:
            with self.source.detach():
                yield
        finally:
            self.shared.owner = previous

