"""Host-classified laboratory execution effects.

This is deliberately not a general shell-safety analyzer.  A command is treated
as read-only only when its complete token form matches one of the very small,
fixed grammars below.  Everything else keeps the conservative exclusive/mutating
behavior.
"""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
import shlex

from plumb.contracts.lab_effects import (
    EFFECT_VERSION,
    PARALLEL_READ_SIDE_CLASSIFICATIONS,
    PRIVATE_PROCESSING,
    RUNTIME_OBSERVATION,
    SHARED_OR_UNKNOWN,
    SOURCE_READ,
)
from plumb.contracts.prerequisite import (
    COLLECTION as PREREQUISITE_COLLECTION,
    DIAGNOSTICS as PREREQUISITE_DIAGNOSTICS,
    TRANSFORMS as PREREQUISITE_TRANSFORMS,
)
MAX_COMMAND_TOKENS = 129
MAX_SCRIPT_BYTES = 65536
MAX_SCRIPT_LINES = 64
MAX_SCRIPT_LINE_BYTES = 16384
MAX_SCRIPT_TOKENS = 129
MAX_SCRIPT_STAGES = 16
MAX_WORD_BYTES = 8192

FIXED_READ_TOOLS = frozenset({
    'plumb_lab_observe',
    'plumb_lab_inspect', 'plumb_lab_read', 'plumb_lab_material', 'plumb_observations',
    'plumb_session_read', 'plumb_docs_read', 'plumb_exposure_count', 'plumb_captcha_create',
    'plumb_captcha_result',
})

SCRIPT_READ_PROGRAMS = frozenset({'tar', 'grep', 'sort', 'printf'})
_SCRIPT_FLAGS = frozenset({'-i', '-n', '-E', '-v', '-Ei', '-iE'})
_ASSIGNMENT = re.compile(r'^([A-Z][A-Z0-9_]{0,63})=(/[^$^`]+)$')
_VARIABLE_REFERENCE = re.compile(r'^\$([A-Z][A-Z0-9_]{0,63})$')

_DOCKER_READ_SUBCOMMANDS = frozenset({'ps', 'inspect', 'logs', 'images', 'port', 'top'})
_DOCKER_REQUIRE_TARGET_SUBCOMMANDS = frozenset({'inspect', 'logs', 'port', 'top'})
_FIND_FORBIDDEN_PREFIXES = ('-exec', '-ok', '-delete', '-fprint', '-fls')
_FIND_FORBIDDEN_EXACT = frozenset({
    '-exec', '-execdir', '-ok', '-okdir', '-delete',
    '-fprint', '-fprint0', '-fprintf', '-fls',
})
_RUNTIME_OBSERVATION_PROGRAMS = frozenset({
    'docker', 'ss', 'ps', 'which', 'command', 'uname', 'id', 'pwd', 'df', 'free', 'uptime', 'curl',
})
_PIPE_FILTER_PROGRAMS = frozenset({
    'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr',
    'grep', 'egrep', 'fgrep', 'rg', 'nl', 'cat', 'strings',
})
_SOURCE_READ_ONLY_FIRST_PROGRAMS = frozenset({
    'find', 'ls', 'stat', 'file', 'sha256sum', 'md5sum',
    'javap', 'jar', 'unzip', 'tar', 'readelf', 'objdump', 'nm',
})
_ALL_READONLY_FIRST_PROGRAMS = (
    _RUNTIME_OBSERVATION_PROGRAMS | _PIPE_FILTER_PROGRAMS | _SOURCE_READ_ONLY_FIRST_PROGRAMS
)

_WC_SHORT_CHARS = frozenset('lwcmL')
_WC_LONG_FLAGS = frozenset({'--lines', '--words', '--bytes', '--chars', '--max-line-length'})
_CAT_SHORT_CHARS = frozenset('nbAETsvet')
_CAT_LONG_FLAGS = frozenset({
    '--number', '--number-nonblank', '--show-all', '--squeeze-blank',
    '--show-ends', '--show-tabs', '--show-nonprinting',
})
_SORT_SAFE_SHORT_CHARS = frozenset('unrfbdghiMVszcC')
_SORT_VALUE_SHORT_FLAGS = frozenset({'-k', '-t'})
_SORT_SAFE_LONG_FLAGS = frozenset({
    '--unique', '--numeric-sort', '--reverse', '--ignore-case', '--human-numeric-sort',
    '--version-sort', '--stable', '--general-numeric-sort', '--dictionary-order',
    '--ignore-leading-blanks', '--ignore-nonprinting', '--month-sort', '--zero-terminated',
    '--check', '--check=diagnose-first', '--check=quiet', '--check=silent',
})
_SORT_VALUE_LONG_FLAGS = frozenset({'--key', '--field-separator'})
_UNIQ_SAFE_SHORT_CHARS = frozenset('cdDiuz')
_UNIQ_VALUE_SHORT_FLAGS = frozenset({'-f', '-s', '-w'})
_UNIQ_SAFE_LONG_FLAGS = frozenset({
    '--count', '--repeated', '--all-repeated', '--ignore-case', '--unique', '--zero-terminated',
})
_UNIQ_VALUE_LONG_FLAGS = frozenset({'--skip-fields', '--skip-chars', '--check-chars'})
_GREP_SHORT_CHARS = frozenset('EFGPivwxcLlHhnRoqsraIbuZz')
_GREP_VALUE_SHORT_FLAGS = frozenset({'-e', '-m', '-A', '-B', '-C'})
_GREP_SAFE_LONG_FLAGS = frozenset({
    '--extended-regexp', '--fixed-strings', '--basic-regexp', '--perl-regexp',
    '--ignore-case', '--invert-match', '--word-regexp', '--line-regexp',
    '--count', '--files-with-matches', '--files-without-match', '--line-number',
    '--with-filename', '--no-filename', '--only-matching', '--quiet', '--silent',
    '--no-messages', '--recursive', '--dereference-recursive', '--text',
    '--null', '--null-data', '--byte-offset', '--color', '--colour',
})
_GREP_VALUE_LONG_FLAGS = frozenset({
    '--regexp', '--max-count', '--after-context', '--before-context', '--context',
    '--include', '--exclude', '--exclude-dir', '--color', '--colour', '--binary-files',
    '--directories', '--devices',
})
_RG_FORBIDDEN_LONG_PREFIXES = ('--pre', '--hostname-bin', '--generate')
_RG_VALUE_FLAGS = frozenset({
    '-e', '--regexp', '-g', '--glob', '--iglob', '-t', '--type', '-T', '--type-not',
    '-m', '--max-count', '-A', '--after-context', '-B', '--before-context', '-C', '--context',
    '--max-depth', '--max-filesize', '--max-columns', '--color', '--sort', '--sortr',
    '--encoding', '--engine',
})
_TAR_LIST_SHORT_CHARS = frozenset('tvzjJf')
_TAR_STDOUT_SHORT_CHARS = frozenset('xOvzjJf')
_UNZIP_LIST_FLAGS = frozenset({
    '-l', '-Z', '-Z1', '-Zl', '-Zt', '-Zs', '-Zm', '-Zv', '-q', '-qq', '-v',
    '-1', '-2', '-s', '-m', '-h', '-t', '-T',
})
_JAR_LIST_MODES = frozenset({'tf', 'tvf', '-tf', '-tvf'})
_NUMERIC_FLAG = re.compile(r'^-\d+$')


@dataclass(frozen=True)
class LabEffect:
    version: int
    classification: str
    tokens: tuple[str, ...] = ()

    @property
    def source_read(self):
        return self.classification == SOURCE_READ

    @property
    def private_processing(self):
        return self.classification == PRIVATE_PROCESSING

    @property
    def runtime_observation(self):
        return self.classification == RUNTIME_OBSERVATION

    @property
    def parallel_read_side(self):
        return self.classification in PARALLEL_READ_SIDE_CLASSIFICATIONS

    @property
    def requires_exclusive_node(self):
        # Only an unclassified/shared mutation currently requires the exclusive node lock.
        # Keep this as an explicit semantic hook; a future ``shared_mutation`` class must be
        # added here and cannot accidentally inherit an obsolete ``shared_or_unknown`` check.
        return self.shared_or_unknown

    @property
    def shared_or_unknown(self):
        return self.classification == SHARED_OR_UNKNOWN

    def as_dict(self):
        return {'version': self.version, 'classification': self.classification, 'tokens': list(self.tokens)}


@dataclass(frozen=True)
class _Word:
    value: str
    style: str


def _prerequisite_effect(action_kind):
    if action_kind in PREREQUISITE_DIAGNOSTICS:
        return LabEffect(EFFECT_VERSION, RUNTIME_OBSERVATION, ('prerequisite', action_kind))
    if action_kind in PREREQUISITE_TRANSFORMS:
        return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING, ('prerequisite', action_kind))
    return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)


def _has_cleanup_paths(arguments) -> bool:
    if not isinstance(arguments, dict):
        return False
    cleanup_paths = arguments.get('cleanup_paths')
    if cleanup_paths is None:
        return False
    if isinstance(cleanup_paths, (list, tuple)):
        return len(cleanup_paths) > 0
    return bool(cleanup_paths)


def operation_effect(name, arguments, context=None, *, store=None):
    if name == 'plumb_lab_process':
        # LabService enforces a fixed action schema, derives the output path from this
        # session, and refuses source paths outside declared direct material roots.
        return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING)
    if name == 'plumb_lab_verify':
        # The fixed readiness adapter observes existing service/process/socket state. It does
        # not mutate product material and must not invalidate point-in-time diagnostics.
        return LabEffect(EFFECT_VERSION, RUNTIME_OBSERVATION)
    if name in ('plumb_lab_upload', 'plumb_lab_stage_capability') and _session_private(context):
        # Both tools are host-bound: LabService derives the destination under the current
        # expert Session's workspace. Without a Session they remain conservative mutations.
        return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING)
    if name == 'plumb_prerequisite_request':
        if not isinstance(arguments, dict):
            return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
        spec = arguments.get('spec')
        action_kind = (spec.get('action_kind') if isinstance(spec, dict)
                       else arguments.get('action_kind'))
        return _prerequisite_effect(action_kind)
    if name == 'plumb_prerequisite_execute':
        if not isinstance(arguments, dict):
            return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
        action_kind = arguments.get('action_kind')
        if action_kind is None and store is not None and isinstance(arguments.get('request_id'), str):
            loaded = store._repo.load(PREREQUISITE_COLLECTION, arguments['request_id'])
            if loaded is not None:
                action_kind = loaded[0].get('action_kind')
        return _prerequisite_effect(action_kind)
    if name in FIXED_READ_TOOLS:
        return LabEffect(EFFECT_VERSION, SOURCE_READ)
    if name != 'plumb_lab_run' or not isinstance(arguments, dict):
        return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
    if _has_cleanup_paths(arguments):
        return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
    return run_effect(arguments.get('command'))


def run_effect(command):
    simple = _simple_source_read_effect(command)
    if simple is not None:
        return simple
    plan = fixed_read_script(command)
    if plan is not None:
        programs = tuple(argv[0] if argv else '' for pipeline in plan['commands'] for argv in pipeline)
        return LabEffect(EFFECT_VERSION, SOURCE_READ, programs)
    readonly = _readonly_command_effect(command)
    if readonly is not None:
        return readonly
    return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)


def _simple_source_read_effect(command):
    tokens = _tokens(command) if isinstance(command, str) else ()
    if tokens and _fixed_read_command(tokens):
        return LabEffect(EFFECT_VERSION, SOURCE_READ, tokens)
    return None


def _session_private(context):
    return getattr(context, 'session_id', None) is not None


def _tokens(command):
    if not isinstance(command, str) or not command or '\x00' in command or '\n' in command or '\r' in command:
        return ()
    if any(character in command for character in ';|&<>()${}`\\'):
        return ()
    try:
        tokens = tuple(shlex.split(command, comments=False, posix=True))
    except (ValueError, UnicodeError):
        return ()
    if len(tokens) > MAX_COMMAND_TOKENS:
        return ()
    return tokens


def _fixed_read_command(tokens):
    program = tokens[0]
    position = 1
    saw_separator = False
    if program in ('sha256sum', 'wc'):
        if program == 'wc':
            if len(tokens) <= position or tokens[position] != '-c':
                return False
            position += 1
    elif program == 'stat':
        if len(tokens) <= position + 1 or tokens[position:position + 2] != ('-c', '%s'):
            return False
        position += 2
    elif program == 'grep':
        flags = []
        while position < len(tokens) and tokens[position].startswith('-') and tokens[position] != '-':
            if tokens[position] in _SCRIPT_FLAGS:
                flags.append(tokens[position])
                position += 1
            else:
                return False
        if len(tokens) <= position or len(flags) > 2:
            return False
        pattern = tokens[position]
        position += 1
    else:
        return False
    paths = []
    while position < len(tokens):
        token = tokens[position]
        if token == '--':
            if saw_separator:
                return False
            saw_separator = True
        elif token.startswith('-'):
            return False
        elif _literal_path(token):
            paths.append(token)
        else:
            return False
        position += 1
    if program == 'grep' and len(paths) != 1:
        return False
    if not paths:
        return False
    return True


def fixed_read_plan(command):
    script = fixed_read_script(command)
    if script is not None:
        return script
    simple = _simple_source_read_effect(command)
    if simple is None:
        return None
    tokens = simple.tokens
    program, position = tokens[0], 1
    flags, paths, pattern = [], [], None
    if program == 'wc':
        position += 1
    elif program == 'stat':
        position += 2
    elif program == 'grep':
        while tokens[position].startswith('-') and tokens[position] != '-':
            flags.append(tokens[position])
            position += 1
        pattern = tokens[position]
        position += 1
    while position < len(tokens):
        token = tokens[position]
        if token != '--':
            paths.append(token)
        position += 1
    if program == 'grep':
        return {'program': program, 'pattern': pattern, 'path': paths[0], 'flags': flags}
    return {'program': program, 'paths': paths}


def fixed_read_script(command):
    """Accept fixed argv pipelines; variables refer only to previously assigned paths."""
    lines = _script_lines(command)
    if lines is None:
        return None
    variables = {}
    commands = []
    saw_pipefail = False
    token_count = 0
    for line in lines:
        if len(line.encode('utf-8')) > MAX_SCRIPT_LINE_BYTES:
            return None
        if not line.strip():
            continue
        words = _scan_line(line)
        if words is None:
            return None
        token_count += len(words)
        if token_count > MAX_SCRIPT_TOKENS:
            return None
        if len(words) == 1 and words[0].style in ('plain',):
            assignment = _ASSIGNMENT.fullmatch(words[0].value)
            if assignment:
                name, value = assignment.group(1), assignment.group(2)
                if name in variables or not _literal_path(value):
                    return None
                variables[name] = value
                continue
        if words and words[0].style == 'plain' and words[0].value == 'set':
            if [word.value for word in words] != ['set', '-o', 'pipefail']:
                return None
            saw_pipefail = True
            continue
        pipeline = _split_pipeline(words)
        if not pipeline:
            return None
        stage_argv = []
        for stage in pipeline:
            argv = _read_script_argv(stage, variables)
            if argv is None:
                return None
            stage_argv.append(argv)
        commands.append(stage_argv)
    if not commands:
        return None
    return {'version': 1, 'program': 'fixed_script', 'pipefail': saw_pipefail,
            'commands': commands}


def _script_lines(command):
    if not isinstance(command, str) or not command:
        return None
    if len(command.encode('utf-8')) > MAX_SCRIPT_BYTES or '\x00' in command or '\r' in command:
        return None
    lines = command.split('\n')
    return lines if len(lines) <= MAX_SCRIPT_LINES else None


def _scan_line(line):
    words = []
    position = 0
    while position < len(line):
        while position < len(line) and line[position].isspace():
            position += 1
        if position == len(line):
            break
        first = line[position]
        if first in '<>;&()#`\\':
            return None
        if first == '|':
            words.append(_Word('|', 'operator'))
            position += 1
            continue
        parsed = _scan_word(line, position)
        if parsed is None:
            return None
        word, position = parsed
        words.append(word)
        if position < len(line):
            separator = line[position]
            if separator == '|':
                words.append(_Word('|', 'operator'))
                position += 1
            elif not separator.isspace():
                return None
    return words if words else None


def _scan_word(line, position):
    first = line[position]
    style, quote, value = 'plain', None, []
    if first in ('"', "'"):
        quote = first
        style = 'double' if first == '"' else 'single'
        position += 1
    while position < len(line):
        character = line[position]
        if quote is None:
            if character.isspace() or character == '|':
                break
            if character in ('"', "'") or character in '<>;&()#`\\$':
                return None
            value.append(character)
            position += 1
            continue
        if character == quote:
            quote = None
            position += 1
            continue
        value.append(character)
        position += 1
    word = ''.join(value)
    if quote is not None or not word or len(word.encode('utf-8')) > MAX_WORD_BYTES:
        return None
    return _Word(word, style), position


def _split_pipeline(words):
    pipeline = [[]]
    for word in words:
        if word.style == 'operator' and word.value == '|':
            if not pipeline[-1]:
                return None
            pipeline.append([])
            continue
        if word.style == 'operator':
            return None
        pipeline[-1].append(word)
    return pipeline if pipeline[-1] else None


def _read_script_argv(words, variables):
    if not words or words[0].style != 'plain':
        return None
    argv = [words[0].value]
    for word in words[1:]:
        if word.style == 'plain':
            if '$' in word.value:
                return None
            argv.append(word.value)
        elif word.style == 'single':
            argv.append(word.value)
        elif word.style == 'double':
            reference = _VARIABLE_REFERENCE.fullmatch(word.value)
            if reference:
                if reference.group(1) not in variables:
                    return None
                argv.append(variables[reference.group(1)])
            else:
                if '$' in word.value or '`' in word.value or '\\' in word.value:
                    return None
                argv.append(word.value)
        else:
            return None
    program = argv[0]
    if program not in SCRIPT_READ_PROGRAMS:
        return None
    if program == 'tar':
        if len(argv) != 3 or argv[1] != '-tzf' or not _literal_path(argv[2]):
            return None
    elif program == 'grep':
        position = 1
        flags = []
        while position < len(argv) and argv[position] in _SCRIPT_FLAGS:
            flags.append(argv[position])
            position += 1
        if position != len(argv) - 1 or len(argv[position:]) != 1:
            return None
    elif program == 'sort':
        if argv != ['sort']:
            return None
    elif program == 'printf':
        if len(argv) < 2 or len(argv) > 4:
            return None
    return argv


def _literal_path(value):
    path = PurePosixPath(value)
    return (path.is_absolute() and len(value) < 4096
            and not value.endswith('/') and '..' not in path.parts
            and not any(character in value for character in '*?[]'))


def _readonly_command_effect(command):
    """Classify bounded read-only commands and ``|`` pipelines without shell side effects.

    Strictly forbids redirections (``>``/``>>``/``<``), command chaining (``;``/``&``/``||``),
    command substitution (``$()``/backticks), variable expansion, and destructive or
    file-writing flags. Note that ``fixed_read_plan`` intentionally remains limited to the
    exact subset executable by ``lab_runner.source_read_process``.
    """
    lines = _script_lines(command)
    if lines is None:
        return None
    programs = []
    saw_runtime = False
    token_count = 0
    for line in lines:
        if len(line.encode('utf-8')) > MAX_SCRIPT_LINE_BYTES:
            return None
        if not line.strip():
            continue
        words = _scan_readonly_line(line)
        if words is None:
            return None
        token_count += len(words)
        if token_count > MAX_SCRIPT_TOKENS:
            return None
        if words == [_Word('set', 'plain'), _Word('-o', 'plain'), _Word('pipefail', 'plain')]:
            continue
        pipeline = _split_pipeline(words)
        if not pipeline or len(pipeline) > MAX_SCRIPT_STAGES:
            return None
        for position, stage in enumerate(pipeline):
            if not stage or stage[0].style != 'plain':
                return None
            argv = [word.value for word in stage]
            classification = _validate_readonly_stage(argv, position=position)
            if classification is None:
                return None
            if classification == RUNTIME_OBSERVATION:
                saw_runtime = True
            programs.append(argv[0])
    if not programs:
        return None
    return LabEffect(
        EFFECT_VERSION,
        RUNTIME_OBSERVATION if saw_runtime else SOURCE_READ,
        tuple(programs),
    )


def _scan_readonly_line(line):
    words = []
    position = 0
    while position < len(line):
        while position < len(line) and line[position].isspace():
            position += 1
        if position == len(line):
            break
        first = line[position]
        if first in '<>;&()#`\\$':
            return None
        if first == '|':
            words.append(_Word('|', 'operator'))
            position += 1
            continue
        parsed = _scan_readonly_word(line, position)
        if parsed is None:
            return None
        word, position = parsed
        words.append(word)
        if position < len(line):
            separator = line[position]
            if separator == '|':
                words.append(_Word('|', 'operator'))
                position += 1
            elif not separator.isspace():
                return None
    return words if words else None


def _scan_readonly_word(line, position):
    value = []
    saw_quote = False
    while position < len(line):
        character = line[position]
        if character.isspace() or character == '|':
            break
        if character in '<>;&()#`\\$':
            return None
        if character == "'":
            saw_quote = True
            position += 1
            start = position
            while position < len(line) and line[position] != "'":
                position += 1
            if position >= len(line):
                return None
            value.append(line[start:position])
            position += 1
            continue
        if character == '"':
            saw_quote = True
            position += 1
            while position < len(line) and line[position] != '"':
                inner = line[position]
                if inner in '$`\\':
                    return None
                value.append(inner)
                position += 1
            if position >= len(line):
                return None
            position += 1
            continue
        value.append(character)
        position += 1
    word = ''.join(value)
    if not word or len(word.encode('utf-8')) > MAX_WORD_BYTES:
        return None
    return _Word(word, 'quoted' if saw_quote else 'plain'), position


def _validate_readonly_stage(argv, *, position):
    program = argv[0]
    if position == 0:
        if program not in _ALL_READONLY_FIRST_PROGRAMS:
            return None
    elif program not in _PIPE_FILTER_PROGRAMS:
        return None

    if program == 'docker':
        return RUNTIME_OBSERVATION if _valid_docker_argv(argv) else None
    if program == 'ss':
        return RUNTIME_OBSERVATION if _valid_ss_argv(argv) else None
    if program == 'ps':
        return RUNTIME_OBSERVATION
    if program == 'which':
        return RUNTIME_OBSERVATION if _valid_which_argv(argv) else None
    if program == 'command':
        return RUNTIME_OBSERVATION if _valid_command_argv(argv) else None
    if program in ('uname', 'id', 'pwd', 'df', 'free', 'uptime'):
        return RUNTIME_OBSERVATION if _valid_simple_info_argv(argv) else None
    if program == 'curl':
        return RUNTIME_OBSERVATION if _valid_curl_argv(argv) else None

    if program == 'find':
        return SOURCE_READ if _valid_find_argv(argv) else None
    if program == 'ls':
        return SOURCE_READ
    if program == 'stat':
        return SOURCE_READ if _valid_stat_argv(argv) else None
    if program == 'file':
        return SOURCE_READ if _valid_file_argv(argv) else None
    if program == 'wc':
        return SOURCE_READ if _valid_wc_argv(argv) else None
    if program == 'head':
        return SOURCE_READ if _valid_head_tail_argv(argv, allow_follow=False) else None
    if program == 'tail':
        return SOURCE_READ if _valid_head_tail_argv(argv, allow_follow=False, is_tail=True) else None
    if program == 'cat':
        return SOURCE_READ if _valid_cat_argv(argv, position=position) else None
    if program == 'nl':
        return SOURCE_READ
    if program in ('sha256sum', 'md5sum'):
        return SOURCE_READ if _valid_checksum_argv(argv) else None
    if program in ('grep', 'egrep', 'fgrep'):
        return SOURCE_READ if _valid_grep_argv(argv) else None
    if program == 'rg':
        return SOURCE_READ if _valid_rg_argv(argv) else None
    if program == 'javap':
        return SOURCE_READ if _valid_javap_argv(argv) else None
    if program == 'jar':
        return SOURCE_READ if _valid_jar_argv(argv) else None
    if program == 'unzip':
        return SOURCE_READ if _valid_unzip_argv(argv) else None
    if program == 'tar':
        return SOURCE_READ if _valid_tar_argv(argv) else None
    if program == 'strings':
        return SOURCE_READ if _valid_strings_argv(argv, position=position) else None
    if program in ('readelf', 'objdump', 'nm'):
        return SOURCE_READ if _valid_binutils_argv(argv) else None
    if program == 'sort':
        return SOURCE_READ if _valid_sort_argv(argv) else None
    if program == 'uniq':
        return SOURCE_READ if _valid_uniq_argv(argv, position=position) else None
    if program == 'cut':
        return SOURCE_READ if _valid_cut_argv(argv) else None
    if program == 'tr':
        return SOURCE_READ if _valid_tr_argv(argv) else None
    return None


def _valid_docker_argv(argv):
    if len(argv) < 2 or argv[1] not in _DOCKER_READ_SUBCOMMANDS:
        return False
    sub = argv[1]
    if sub in _DOCKER_REQUIRE_TARGET_SUBCOMMANDS and len(argv) < 3:
        return False
    if sub == 'logs':
        for tok in argv[2:]:
            if tok in ('-f', '--follow') or tok.startswith('--follow='):
                return False
            if tok.startswith('-') and not tok.startswith('--') and 'f' in tok[1:]:
                return False
    return True


def _valid_ss_argv(argv):
    for tok in argv[1:]:
        if tok in ('-K', '--kill', '-D', '--diag', '-F', '--filter'):
            return False
        if tok.startswith(('--kill=', '--diag=', '--filter=')):
            return False
        if tok.startswith('-') and not tok.startswith('--'):
            if any(ch in tok[1:] for ch in ('K', 'D', 'F')):
                return False
    return True


def _valid_which_argv(argv):
    operands = []
    for tok in argv[1:]:
        if tok == '-a':
            continue
        if tok.startswith('-'):
            return False
        operands.append(tok)
    return bool(operands)


def _valid_command_argv(argv):
    return (len(argv) >= 3 and argv[1] in ('-v', '-V')
            and all(not tok.startswith('-') for tok in argv[2:]))


def _valid_simple_info_argv(argv):
    return all(not tok.startswith('@') for tok in argv[1:])


_CURL_SAFE_SHORT_BOOLS = frozenset('sSiILkfvg046')
_CURL_SAFE_LONG_BOOLS = frozenset({
    '--silent', '--show-error', '--head', '--include', '--location',
    '--insecure', '--fail', '--verbose', '--http1.1', '--http2',
    '--ipv4', '--ipv6', '--compressed', '--globoff', '--no-buffer',
})
_CURL_SAFE_VALUE_FLAGS = frozenset({
    '-m', '--max-time', '--connect-timeout', '--retry', '--retry-delay',
    '--max-redirs', '-w', '--write-out', '-H', '--header', '-A', '--user-agent',
    '-b', '--cookie', '-u', '--user', '--noproxy', '--resolve', '-e', '--referer',
})


_CURL_WRITE_OUT_SAFE_VARS = frozenset({
    'http_code', 'response_code', 'url_effective', 'redirect_url', 'time_total',
    'time_connect', 'time_starttransfer', 'size_download', 'size_header',
    'content_type', 'num_redirects', 'remote_ip', 'remote_port',
    'local_ip', 'local_port', 'scheme', 'http_version', 'exitcode', 'errormsg',
})
_CURL_WRITE_OUT_TOKEN_RE = re.compile(r'%([a-zA-Z0-9_]+)?\{([^}]*)\}')


def _valid_curl_write_out(val: str) -> bool:
    """Allow only scalar metadata variables in curl -w/--write-out; forbid %output{file}/%header/@file."""
    if not val or val.startswith('@'):
        return False
    lowered = val.lower()
    if '%output' in lowered or '%header' in lowered:
        return False
    for match in _CURL_WRITE_OUT_TOKEN_RE.finditer(val):
        prefix, inner = match.group(1), match.group(2)
        if prefix:
            return False
        if inner not in _CURL_WRITE_OUT_SAFE_VARS:
            return False
    return True


def _valid_curl_value(flag: str, val: str) -> bool:
    if val.startswith('@'):
        return False
    if flag in ('-w', '--write-out'):
        return _valid_curl_write_out(val)
    if flag in ('-b', '--cookie'):
        # curl -b reads a local file whenever '=' is absent; allow inline NAME=VALUE cookies only.
        return '=' in val
    return True


def _valid_curl_argv(argv):
    """Fail-closed allowlist for strictly read-only HTTP(S) GET/HEAD readiness probes."""
    urls = 0
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            if not (tok.startswith('http://') or tok.startswith('https://')):
                return False
            urls += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in ('-X', '--request'):
            if idx + 1 >= len(argv) or argv[idx + 1].upper() not in ('GET', 'HEAD'):
                return False
            idx += 2
            continue
        if tok.startswith('--request='):
            if tok.split('=', 1)[1].upper() not in ('GET', 'HEAD'):
                return False
            idx += 1
            continue
        if tok in ('-o', '--output'):
            if idx + 1 >= len(argv) or argv[idx + 1] != '/dev/null':
                return False
            idx += 2
            continue
        if tok.startswith('--output='):
            if tok.split('=', 1)[1] != '/dev/null':
                return False
            idx += 1
            continue
        if tok in _CURL_SAFE_VALUE_FLAGS:
            if idx + 1 >= len(argv):
                return False
            if not _valid_curl_value(tok, argv[idx + 1]):
                return False
            idx += 2
            continue
        if tok.startswith('--') and '=' in tok:
            flag, val = tok.split('=', 1)
            if flag not in _CURL_SAFE_VALUE_FLAGS or not _valid_curl_value(flag, val):
                return False
            idx += 1
            continue
        if tok in _CURL_SAFE_LONG_BOOLS:
            idx += 1
            continue
        if tok.startswith('-') and not tok.startswith('--') and len(tok) > 1:
            if all(ch in _CURL_SAFE_SHORT_BOOLS for ch in tok[1:]):
                idx += 1
                continue
            return False
        if tok.startswith('-'):
            return False
        if not (tok.startswith('http://') or tok.startswith('https://')):
            return False
        urls += 1
        idx += 1
    return urls >= 1


def _valid_find_argv(argv):
    for tok in argv[1:]:
        if tok in _FIND_FORBIDDEN_EXACT or tok.startswith(_FIND_FORBIDDEN_PREFIXES):
            return False
    return True


def _valid_stat_argv(argv):
    operands = 0
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in ('-c', '--format', '--printf'):
            idx += 2
            continue
        if tok.startswith('-'):
            idx += 1
            continue
        operands += 1
        idx += 1
    return operands >= 1


def _valid_file_argv(argv):
    operands = 0
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in ('-C', '--compile', '-f', '--files-from') or tok.startswith(('--compile=', '--files-from=')):
            return False
        if tok.startswith('-') and not tok.startswith('--'):
            if 'C' in tok[1:] or 'f' in tok[1:]:
                return False
            if tok in ('-m', '-e', '-F', '-P'):
                idx += 2
                continue
            idx += 1
            continue
        if tok.startswith('--'):
            if tok in ('--magic-file', '--exclude', '--exclude-quiet', '--separator', '--parameter'):
                idx += 2
                continue
            idx += 1
            continue
        operands += 1
        idx += 1
    return operands >= 1


def _valid_wc_argv(argv):
    saw_sep = False
    for tok in argv[1:]:
        if saw_sep:
            continue
        if tok == '--':
            saw_sep = True
            continue
        if tok.startswith('--'):
            if tok not in _WC_LONG_FLAGS:
                return False
        elif tok.startswith('-') and tok != '-':
            if not set(tok[1:]) <= _WC_SHORT_CHARS:
                return False
    return True


def _valid_head_tail_argv(argv, *, allow_follow=False, is_tail=False):
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if is_tail and not allow_follow:
            if tok in ('-f', '-F', '--follow', '--retry') or tok.startswith('--follow='):
                return False
            if tok.startswith('-') and not tok.startswith('--') and not _NUMERIC_FLAG.fullmatch(tok):
                if 'f' in tok[1:] or 'F' in tok[1:]:
                    return False
        if tok in ('-n', '-c', '--lines', '--bytes'):
            if idx + 1 >= len(argv):
                return False
            idx += 2
            continue
        if tok.startswith(('-n', '-c')) and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith(('--lines=', '--bytes=')):
            idx += 1
            continue
        if tok in ('-q', '-v', '--quiet', '--silent', '--verbose', '-z', '--zero-terminated'):
            idx += 1
            continue
        if _NUMERIC_FLAG.fullmatch(tok):
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            return False
        idx += 1
    return True


def _valid_cat_argv(argv, *, position):
    operands = 0
    saw_sep = False
    for tok in argv[1:]:
        if saw_sep:
            operands += 1
            continue
        if tok == '--':
            saw_sep = True
            continue
        if tok.startswith('--'):
            if tok not in _CAT_LONG_FLAGS:
                return False
        elif tok.startswith('-') and tok != '-':
            if not set(tok[1:]) <= _CAT_SHORT_CHARS:
                return False
        else:
            operands += 1
    return operands >= 1 or position > 0


def _valid_checksum_argv(argv):
    paths = []
    saw_sep = False
    for tok in argv[1:]:
        if tok == '--':
            if saw_sep:
                return False
            saw_sep = True
            continue
        if tok.startswith('-'):
            return False
        if not _literal_path(tok):
            return False
        paths.append(tok)
    return bool(paths)


def _valid_grep_argv(argv):
    idx = 1
    saw_sep = False
    saw_pattern = False
    operands = 0
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in _GREP_VALUE_SHORT_FLAGS:
            if idx + 1 >= len(argv):
                return False
            if tok == '-e':
                saw_pattern = True
            idx += 2
            continue
        if tok.startswith('--'):
            if '=' in tok:
                key = tok.split('=', 1)[0]
                if key not in _GREP_VALUE_LONG_FLAGS:
                    return False
                if key == '--regexp':
                    saw_pattern = True
                idx += 1
                continue
            if tok in _GREP_VALUE_LONG_FLAGS:
                if idx + 1 >= len(argv):
                    return False
                if tok == '--regexp':
                    saw_pattern = True
                idx += 2
                continue
            if tok not in _GREP_SAFE_LONG_FLAGS:
                return False
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            if len(tok) > 2 and tok[:2] in ('-A', '-B', '-C', '-m') and tok[2:].isdigit():
                idx += 1
                continue
            if len(tok) > 2 and tok[:2] == '-e':
                saw_pattern = True
                idx += 1
                continue
            if not set(tok[1:]) <= _GREP_SHORT_CHARS:
                return False
            idx += 1
            continue
        operands += 1
        idx += 1
    return saw_pattern or operands >= 1


def _valid_rg_argv(argv):
    idx = 1
    saw_sep = False
    saw_pattern = False
    operands = 0
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok.startswith(_RG_FORBIDDEN_LONG_PREFIXES):
            return False
        if tok in ('--files', '--type-list'):
            saw_pattern = True
            idx += 1
            continue
        if tok in _RG_VALUE_FLAGS:
            if idx + 1 >= len(argv):
                return False
            if tok in ('-e', '--regexp'):
                saw_pattern = True
            idx += 2
            continue
        if tok.startswith('--') and '=' in tok:
            key = tok.split('=', 1)[0]
            if key.startswith(_RG_FORBIDDEN_LONG_PREFIXES):
                return False
            if key == '--regexp':
                saw_pattern = True
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            idx += 1
            continue
        operands += 1
        idx += 1
    return saw_pattern or operands >= 1


def _valid_javap_argv(argv):
    idx = 1
    operands = 0
    while idx < len(argv):
        tok = argv[idx]
        if tok.startswith('-J') or tok.startswith('@'):
            return False
        if tok in ('-cp', '-classpath', '--class-path', '-bootclasspath', '--module-path', '-p-module'):
            if idx + 1 >= len(argv):
                return False
            idx += 2
            continue
        if tok.startswith('-'):
            idx += 1
            continue
        operands += 1
        idx += 1
    return operands >= 1


def _valid_jar_argv(argv):
    if len(argv) < 3 or argv[1] not in _JAR_LIST_MODES:
        return False
    return all(not tok.startswith('-J') and not tok.startswith('@') for tok in argv[2:])


def _valid_unzip_argv(argv):
    saw_list = False
    saw_sep = False
    operands = 0
    for tok in argv[1:]:
        if saw_sep:
            operands += 1
            continue
        if tok == '--':
            saw_sep = True
            continue
        if tok.startswith('-'):
            if tok not in _UNZIP_LIST_FLAGS:
                return False
            if tok == '-l' or tok.startswith('-Z'):
                saw_list = True
            continue
        operands += 1
    return saw_list and operands >= 1


def _valid_tar_argv(argv):
    saw_list = False
    saw_extract = False
    saw_stdout = False
    saw_file = False
    operands = 0
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok == '--':
            operands += max(0, len(argv) - (idx + 1))
            break
        if tok == '--list':
            saw_list = True
            idx += 1
            continue
        if tok in ('--extract', '--get'):
            saw_extract = True
            idx += 1
            continue
        if tok == '--to-stdout':
            saw_stdout = True
            idx += 1
            continue
        if tok == '--file':
            if idx + 1 >= len(argv):
                return False
            saw_file = True
            idx += 2
            continue
        if tok.startswith('--file='):
            if len(tok) <= len('--file='):
                return False
            saw_file = True
            idx += 1
            continue
        if tok.startswith('--'):
            return False
        if tok.startswith('-') and tok != '-':
            chars = tok[1:]
            allowed = _TAR_LIST_SHORT_CHARS | _TAR_STDOUT_SHORT_CHARS
            if not chars or not set(chars) <= allowed:
                return False
            if 't' in chars:
                saw_list = True
            if 'x' in chars:
                saw_extract = True
            if 'O' in chars:
                saw_stdout = True
            if 'f' in chars:
                if not chars.endswith('f') or idx + 1 >= len(argv):
                    return False
                saw_file = True
                idx += 2
                continue
            idx += 1
            continue
        operands += 1
        idx += 1
    if not saw_file:
        return False
    if saw_list and not saw_extract and not saw_stdout:
        return True
    # Strict stdout-only extraction (`tar -xOf <archive> <member...>`) writes zero disk files.
    return saw_extract and saw_stdout and not saw_list and operands >= 1


def _valid_strings_argv(argv, *, position):
    operands = 0
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in ('-n', '-t', '-e', '-T', '-s', '--bytes', '--radix', '--encoding', '--target',
                   '--output-separator'):
            if idx + 1 >= len(argv):
                return False
            idx += 2
            continue
        if tok.startswith('-'):
            if tok.startswith('@'):
                return False
            idx += 1
            continue
        operands += 1
        idx += 1
    return operands >= 1 or position > 0


def _valid_binutils_argv(argv):
    operands = 0
    idx = 1
    saw_sep = False
    value_flags = frozenset({
        '-x', '-p', '-R', '-j', '-M', '-t', '-f', '--hex-dump', '--string-dump',
        '--section', '--disassembler-options', '--start-address', '--stop-address',
        '--radix', '--format',
    })
    while idx < len(argv):
        tok = argv[idx]
        if tok.startswith('@'):
            return False
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in value_flags:
            if idx + 1 >= len(argv):
                return False
            idx += 2
            continue
        if tok.startswith('-'):
            idx += 1
            continue
        operands += 1
        idx += 1
    return operands >= 1


def _valid_sort_argv(argv):
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok.startswith('--'):
            if '=' in tok:
                key = tok.split('=', 1)[0]
                if key not in _SORT_VALUE_LONG_FLAGS:
                    return False
                idx += 1
                continue
            if tok in _SORT_VALUE_LONG_FLAGS:
                if idx + 1 >= len(argv):
                    return False
                idx += 2
                continue
            if tok not in _SORT_SAFE_LONG_FLAGS:
                return False
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            if tok in _SORT_VALUE_SHORT_FLAGS:
                if idx + 1 >= len(argv):
                    return False
                idx += 2
                continue
            if len(tok) > 2 and tok[:2] in _SORT_VALUE_SHORT_FLAGS:
                idx += 1
                continue
            if not set(tok[1:]) <= _SORT_SAFE_SHORT_CHARS:
                return False
            idx += 1
            continue
        idx += 1
    return True


def _valid_uniq_argv(argv, *, position):
    idx = 1
    saw_sep = False
    operands = 0
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            operands += 1
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok.startswith('--'):
            if '=' in tok:
                key = tok.split('=', 1)[0]
                if key not in _UNIQ_VALUE_LONG_FLAGS:
                    return False
                idx += 1
                continue
            if tok in _UNIQ_VALUE_LONG_FLAGS:
                if idx + 1 >= len(argv):
                    return False
                idx += 2
                continue
            if tok not in _UNIQ_SAFE_LONG_FLAGS:
                return False
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            if tok in _UNIQ_VALUE_SHORT_FLAGS:
                if idx + 1 >= len(argv):
                    return False
                idx += 2
                continue
            if len(tok) > 2 and tok[:2] in _UNIQ_VALUE_SHORT_FLAGS and tok[2:].isdigit():
                idx += 1
                continue
            if not set(tok[1:]) <= _UNIQ_SAFE_SHORT_CHARS:
                return False
            idx += 1
            continue
        operands += 1
        idx += 1
    # ``uniq INPUT OUTPUT`` writes to OUTPUT; permit at most 1 operand standalone, 0 in a pipe.
    return operands == 0 if position > 0 else operands <= 1


def _valid_cut_argv(argv):
    idx = 1
    saw_sep = False
    while idx < len(argv):
        tok = argv[idx]
        if saw_sep:
            idx += 1
            continue
        if tok == '--':
            saw_sep = True
            idx += 1
            continue
        if tok in ('-b', '-c', '-f', '-d', '--bytes', '--characters', '--fields',
                   '--delimiter', '--output-delimiter'):
            if idx + 1 >= len(argv):
                return False
            idx += 2
            continue
        if tok.startswith(('-b', '-c', '-f', '-d')) and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith(('--bytes=', '--characters=', '--fields=', '--delimiter=', '--output-delimiter=')):
            idx += 1
            continue
        if tok in ('-s', '-n', '-z', '--only-delimited', '--complement', '--zero-terminated'):
            idx += 1
            continue
        if tok.startswith('-') and tok != '-':
            return False
        idx += 1
    return True


def _valid_tr_argv(argv):
    operands = 0
    saw_sep = False
    for tok in argv[1:]:
        if saw_sep:
            operands += 1
            continue
        if tok == '--':
            saw_sep = True
            continue
        if tok.startswith('--'):
            if tok not in ('--complement', '--delete', '--squeeze-repeats', '--truncate-set1'):
                return False
            continue
        if tok.startswith('-') and tok != '-':
            if not set(tok[1:]) <= frozenset('cCdst'):
                return False
            continue
        operands += 1
    return 1 <= operands <= 2


def effect_for_operation(operation, request, context=None):
    """Classify the fixed LabService operation before a node lock is selected."""
    if operation in ('read', 'material', 'material_index', 'artifact_receive',
                     'artifact_receive_plan', 'artifact_receive_batch'):
        return LabEffect(EFFECT_VERSION, SOURCE_READ)
    if operation in ('inspect', 'observe'):
        return LabEffect(EFFECT_VERSION, SOURCE_READ)
    if operation == 'process':
        return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING)
    if operation == 'prerequisite':
        action_kind = request.get('action_kind') if isinstance(request, dict) else None
        return _prerequisite_effect(action_kind)
    if operation in ('upload', 'capability_stage') and _session_private(context):
        return LabEffect(EFFECT_VERSION, PRIVATE_PROCESSING)
    if operation == 'run':
        if not isinstance(request, dict) or _has_cleanup_paths(request):
            return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
        return run_effect(request.get('command'))
    return LabEffect(EFFECT_VERSION, SHARED_OR_UNKNOWN)
