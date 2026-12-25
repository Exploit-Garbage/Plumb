"""DEC Mode 2026 synchronized output, Alt-Screen teardown, and crash-safe app exit coordinator."""

from contextlib import contextmanager, suppress

from plumb.cli.sync_renderer import BEGIN_SYNC, END_SYNC
from plumb.cli.terminal_input import ENTER_ALT_SCREEN, LEAVE_ALT_SCREEN


class ExitLifecycleCoordinator:
    """Guarantees paired END_SYNC, LEAVE_ALT_SCREEN, and app.exit() even under terminal OSError."""

    def __init__(self, ui):
        self.ui = ui

    @contextmanager
    def sync_output(self):
        """Strict DEC Mode 2026 guard for retryable scrollback chunks; closes END_SYNC iff opened."""
        sync_opened = False
        try:
            self.ui.app.output.write_raw(BEGIN_SYNC)
            sync_opened = True
            yield
        finally:
            if sync_opened:
                try:
                    self.ui.app.output.write_raw(END_SYNC)
                    self.ui.app.output.flush()
                except OSError:
                    pass

    @contextmanager
    def best_effort_sync_output(self):
        """Sync markers are optional. The caller must know whether the buffer was flushed."""
        sync_opened = False
        with suppress(OSError):
            self.ui.app.output.write_raw(BEGIN_SYNC)
            sync_opened = True
        try:
            yield
        finally:
            if sync_opened:
                with suppress(OSError):
                    self.ui.app.output.write_raw(END_SYNC)
            self.ui.app.output.flush()

    def _switch_screen(self, *, active: bool) -> bool:
        app = self.ui.app
        try:
            with self.best_effort_sync_output():
                # Renderer cleanup is optional. Always attempt the terminal command.
                with suppress(Exception):
                    app.renderer.erase(leave_alternate_screen=False)
                app.output.write_raw(ENTER_ALT_SCREEN if active else LEAVE_ALT_SCREEN)
        except OSError:
            return False
        self.ui._alt_screen_active = active
        with suppress(Exception):
            app.renderer.full_screen = active
            app.renderer.reset()
        return True

    def open_alt_screen(self, *, section: str = 'experts') -> None:
        ui = self.ui
        if (
            ui._editor_active
            or ui.terminal_lock.locked()
            or ui.core.deck.cleanup_gate_active
            or ui.controller.exiting
        ):
            return
        ui.core.inspector.open_drawer(section=section)
        if not ui._alt_screen_active:
            size = ui.app.output.get_size()
            ui._stable_term_size = (size.columns, size.rows)
            if not self._switch_screen(active=True):
                ui.core.inspector.close_drawer()
                return
        ui._focus_drawer_pane()
        ui.app.invalidate()

    def close_alt_screen(self, *, force: bool = False) -> None:
        ui = self.ui
        if not force and (ui._editor_active or ui.terminal_lock.locked()):
            return
        if ui._resize_debounce_handle is not None:
            try:
                ui._resize_debounce_handle.cancel()
            except Exception:
                pass
            ui._resize_debounce_handle = None
        ui.core.inspector.close_drawer()
        if ui._alt_screen_active:
            self._switch_screen(active=False)
        ui._render_dirty.set()
        if not force:
            try:
                ui.app.layout.focus(ui.input)
                ui.app.invalidate()
            except Exception:
                pass

    def trigger_app_exit(self) -> None:
        """Guarantee app.exit(result=...) executes even when renderer.erase or output flush raises OSError."""
        ui = self.ui
        ui._stop_event.set()
        if ui._sub_stop is not None:
            ui._sub_stop.set()
        cancel_probe = getattr(ui, 'cancel_onboard_probe', None)
        if callable(cancel_probe):
            try:
                cancel_probe()
            except Exception:
                pass
        try:
            exit_result = ui.controller.exit_code
        except Exception:
            exit_result = 1
        try:
            if ui._alt_screen_active:
                self.close_alt_screen(force=True)
        except Exception:
            pass
        finally:
            if not getattr(ui.app, 'is_done', False):
                exit_fn = getattr(ui.app, 'exit', None)
                if callable(exit_fn):
                    exit_fn(result=exit_result)
