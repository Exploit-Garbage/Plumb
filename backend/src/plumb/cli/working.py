"""Pure projections for run-state indication; rendering never changes task verdicts."""

from plumb.cli.i18n import is_en, tr
from plumb.cli.markdown_ft import cell_width
from plumb.cli.terminal_render import status_label

FRAMES = ('⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏')
ACTIVE_STATES = ('running', 'pausing', 'cancelling')
SETTLED_MARKS = {'completed': '✓ 已完成', 'failed': '✗ 执行失败', 'cancelled': '■ 已停止'}
SETTLED_MARKS_EN = {'completed': '✓ Completed', 'failed': '✗ Failed', 'cancelled': '■ Stopped'}
PAUSED_MARK = '⏸ 已暂停'
_MINUTE, _HOUR = 60, 3600


def frame_at(now):
    return FRAMES[round(now * len(FRAMES)) % len(FRAMES)]


def elapsed_text(started, now):
    seconds = max(0, int(now - started))
    if seconds < _MINUTE:
        return f'{seconds}s'
    if seconds < _HOUR:
        return f'{seconds // _MINUTE}m{seconds % _MINUTE:02d}s'
    return f'{seconds // _HOUR}h{seconds % _HOUR // _MINUTE:02d}m'


def activity_prefix(status, now, changed_at=None, *, active=True):
    """Map one task status to one indicator prefix.

    Active states roll a spinner frame with the elapsed time; settled states
    hold a still mark so a stopped task can never look alive.
    """
    if status in ACTIVE_STATES:
        if not active:
            return status_label(status)
        elapsed = f' · {elapsed_text(changed_at, now)}' if changed_at is not None else ''
        return f'{frame_at(now)} {status_label(status)}{elapsed}'
    if status == 'paused':
        return tr(PAUSED_MARK, '⏸ Paused')
    marks = SETTLED_MARKS_EN if is_en() else SETTLED_MARKS
    return marks.get(status, status_label(status))


def row_width(text):
    """Unified terminal column width using wcwidth / Unicode combining-aware engine."""
    return cell_width(text)


class ActivityLine:
    """One overwritten TTY row: clear before sister prints, redraw on each tick."""

    def __init__(self, out):
        self.out, self.row_width = out, 0

    def redraw(self, text):
        width = row_width(text)
        pad = max(0, self.row_width - width)
        try:
            self.out.write(f'\r{text}{" " * pad}')
            self.out.flush()
        except (OSError, ValueError, UnicodeError):
            return
        self.row_width = width

    def clear(self):
        if not self.row_width:
            return
        try:
            self.out.write(f'\r{" " * self.row_width}\r')
            self.out.flush()
        except (OSError, ValueError, UnicodeError):
            pass
        self.row_width = 0

    @staticmethod
    def for_output(out):
        return ActivityLine(out) if getattr(out, 'isatty', lambda: False)() else None
