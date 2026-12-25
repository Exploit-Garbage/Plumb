"""Non-blocking external $VISUAL / $EDITOR launcher for the Single-Loop TUI."""

import asyncio
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

from plumb.cli.i18n import tr
from plumb.cli.terminal_input import negotiate_keyboard_protocols, restore_keyboard_protocols


def _normalize_editor_draft(edited: str, *, initial_text: str = '') -> str:
    """Normalize CRLF and strip ONLY the single trailing EOF newline appended by $EDITOR."""
    norm = (edited or '').replace('\r\n', '\n').replace('\r', '\n')
    if not initial_text.endswith('\n') and norm.endswith('\n'):
        return norm[:-1]
    return norm


def _resolve_editor_argv() -> list[str]:
    editor_raw = (os.environ.get('VISUAL') or os.environ.get('EDITOR') or '').strip()
    if editor_raw:
        return shlex.split(editor_raw)
    fallback = shutil.which('vi') or shutil.which('nano')
    return [fallback] if fallback else []


def _create_temp_draft(initial_text: str) -> Path:
    fd, raw_tmp = tempfile.mkstemp(prefix='plumb-draft-', suffix='.md')
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            os.chmod(raw_tmp, 0o600)
            fh.write(initial_text)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return tmp_path


def _read_temp_draft(path: Path) -> str | None:
    if not path.is_file():
        return None
    return path.read_text(encoding='utf-8')


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _run_editor_process(editor_argv: list[str], tmp_path: Path) -> int:
    proc = subprocess.run([*editor_argv, str(tmp_path)], check=False)
    return int(proc.returncode)


class ExternalEditorLauncher:
    """Suspends raw TUI cleanly via in_terminal() while keeping the asyncio event loop 100% unblocked."""

    def __init__(self, ui):
        self.ui = ui

    async def launch(self) -> None:
        ui = self.ui
        if ui._editor_active:
            return
        ui._editor_active = True
        tmp_path: Path | None = None
        try:
            editor_argv = await asyncio.to_thread(_resolve_editor_argv)
            if not editor_argv or not editor_argv[0]:
                ui.controller.notice(tr(
                    '未找到外部编辑器；请设置 $VISUAL 或 $EDITOR 环境变量。',
                    'No external editor found; set $VISUAL or $EDITOR.',
                ))
                return

            initial_conv = getattr(ui.controller, 'conversation', None)
            initial_conv_id = initial_conv.get('conversation_id') if isinstance(initial_conv, dict) else None
            initial_text = ui.input.text
            tmp_path = await asyncio.to_thread(_create_temp_draft, initial_text)

            exit_rc = 0
            async with ui.terminal_lock:
                exit_rc = await self._suspend_and_run_editor(editor_argv, tmp_path)

            if exit_rc == 0:
                edited_raw = await asyncio.to_thread(_read_temp_draft, tmp_path)
                if edited_raw is not None:
                    edited = _normalize_editor_draft(edited_raw, initial_text=initial_text)
                    cur_conv = getattr(ui.controller, 'conversation', None)
                    cur_conv_id = cur_conv.get('conversation_id') if isinstance(cur_conv, dict) else None
                    if cur_conv_id == initial_conv_id or (initial_conv_id is None and ui.input.text == initial_text):
                        ui.input.text = edited
                        ui.input.buffer.cursor_position = len(edited)
                    elif hasattr(ui, 'composer') and hasattr(ui.composer, 'drafts'):
                        ui.composer.drafts[initial_conv_id] = edited
            else:
                ui.controller.notice(tr(
                    f'外部编辑器以退出码 {exit_rc} 结束，原草稿未修改。',
                    f'External editor exited with code {exit_rc}; draft kept unchanged.',
                ))
        except Exception as exc:
            ui.controller.notice(tr(f'无法启动外部编辑器：{exc}', f'Failed to launch external editor: {exc}'))
        finally:
            ui._editor_active = False
            if tmp_path is not None:
                await asyncio.to_thread(_unlink_quietly, tmp_path)
            ui._render_dirty.set()
            ui.app.invalidate()

    async def _suspend_and_run_editor(self, editor_argv: list[str], tmp_path: Path) -> int:
        import importlib

        ptk_app = importlib.import_module('prompt_toolkit.application')

        ui = self.ui
        in_term = getattr(ptk_app, 'in_terminal', None)
        if in_term is None:
            try:
                rt_mod = importlib.import_module('prompt_toolkit.application.run_in_terminal')
                in_term = getattr(rt_mod, 'in_terminal', None)
            except ImportError:
                in_term = None

        if callable(in_term):
            async with in_term():
                restore_keyboard_protocols(ui.app.output, csi_u=ui._csi_u)
                try:
                    return await asyncio.to_thread(_run_editor_process, editor_argv, tmp_path)
                finally:
                    ui._csi_u = negotiate_keyboard_protocols(ui.app.output)
                    ui.composer.csi_u_enabled = ui._csi_u

        run_in_terminal = getattr(ptk_app, 'run_in_terminal')
        exit_rc = 0

        def _invoke_editor():
            nonlocal exit_rc
            restore_keyboard_protocols(ui.app.output, csi_u=ui._csi_u)
            try:
                exit_rc = _run_editor_process(editor_argv, tmp_path)
            finally:
                ui._csi_u = negotiate_keyboard_protocols(ui.app.output)
                ui.composer.csi_u_enabled = ui._csi_u

        from plumb.contracts.callable_compat import supports_kwarg

        if supports_kwarg(run_in_terminal, 'in_executor'):
            await run_in_terminal(_invoke_editor, in_executor=True)
        else:
            await run_in_terminal(_invoke_editor)
        return exit_rc
