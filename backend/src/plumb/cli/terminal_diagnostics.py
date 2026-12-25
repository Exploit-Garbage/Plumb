"""Keep Paramiko's transport-thread diagnostics outside the owned terminal renderer."""

import logging
import os
from pathlib import Path
import sys
import tempfile


class TerminalDiagnostics:
    def __init__(self, workspace):
        self.directory = Path(workspace) / 'diagnostics'
        self.handler = None
        self.loggers = []

    def __enter__(self):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        descriptor, name = tempfile.mkstemp(prefix='ssh-', suffix='.log', dir=self.directory)
        try:
            stream = os.fdopen(descriptor, 'a', encoding='utf-8')
        except BaseException:
            os.close(descriptor)
            raise
        self.handler = _DiagnosticHandler(Path(name), stream)
        self._install()
        return self

    def _install(self):
        parent = logging.getLogger('paramiko')
        descendants = [logger for name, logger in logging.Logger.manager.loggerDict.copy().items()
                       if name.startswith('paramiko.') and isinstance(logger, logging.Logger)]
        for logger in [parent, *descendants]:
            self.loggers.append((logger, logger.handlers, logger.level, logger.propagate, logger.disabled))
            logger.handlers = [self.handler] if logger is parent else []
            logger.setLevel(logging.WARNING if logger is parent else logging.NOTSET)
            logger.propagate = logger is not parent
            logger.disabled = False

    def __exit__(self, *_error):
        try:
            self.handler.close()
        finally:
            for logger, handlers, level, propagate, disabled in reversed(self.loggers):
                logger.handlers = handlers
                logger.setLevel(level)
                logger.propagate, logger.disabled = propagate, disabled

    def take_notices(self):
        return self.handler.take_notices() if self.handler else ()


class _DiagnosticHandler(logging.Handler):
    def __init__(self, path, stream):
        super().__init__(logging.WARNING)
        self.path, self.stream = path, stream
        self.captured, self.announced = False, False
        self.failure, self.failure_announced = None, False
        self.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s %(name)s [%(threadName)s] %(message)s'))

    def emit(self, record):
        if self.failure or self.stream is None:
            return
        try:
            self.stream.write(self.format(record) + '\n')
            self.stream.flush()
            self.captured = True
        except Exception:
            self.handleError(record)

    def handleError(self, record):
        # logging's default handler writes another traceback to stderr on file failure.
        self._failed(sys.exception())

    def _failed(self, error):
        if self.failure is None:
            self.failure = f'{type(error).__name__}: {error}'[:500]

    def flush(self):
        self.acquire()
        try:
            if self.stream is not None:
                self.stream.flush()
        except Exception as error:
            self._failed(error)
        finally:
            self.release()

    def close(self):
        self.acquire()
        try:
            if self.stream is not None:
                self.flush()
                try:
                    self.stream.close()
                except Exception as error:
                    self._failed(error)
                self.stream = None
        finally:
            self.release()
            super().close()

    def take_notices(self):
        from plumb.cli.i18n import tr

        self.acquire()
        try:
            if self.failure and not self.failure_announced:
                self.failure_announced = self.announced = True
                return (tr(
                    f'SSH 诊断日志未完整保存：{self.path}（{self.failure}）。'
                    '操作结果和清理状态仍以任务记录为准。',
                    f'SSH diagnostics log incomplete: {self.path} ({self.failure}). '
                    'Operation outcomes and cleanup state remain authoritative in task records.',
                ),)
            if self.captured and not self.announced:
                self.announced = True
                return (tr(
                    f'SSH 诊断已写入：{self.path}。操作结果仍见任务记录。',
                    f'SSH diagnostics written to: {self.path}. Operation outcomes remain in task records.',
                ),)
            return ()
        finally:
            self.release()
