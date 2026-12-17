"""The consumed app-server fields, without replacing their original wire evidence."""

from plumb.executor.app_server_protocol_fields import FIELD_PATHS, ITEM_COLLECTIONS, TOKEN_FIELDS


_MISSING = object()


def _value(params, alias, default=None):
    for path in FIELD_PATHS[alias]:
        value = params
        for field in path:
            value = value.get(field, _MISSING) if isinstance(value, dict) else _MISSING
            if value is _MISSING:
                break
        if value is not _MISSING:
            return value
    return default


class Notification:
    def __init__(self, message):
        self.raw = message
        self.method = message.get('method', '')
        self.params = message.get('params', {})

    @property
    def thread_id(self):
        return _value(self.params, 'thread_id')

    @property
    def turn_id(self):
        # Presence wins over a nested identity, including an explicit null value.
        return _value(self.params, 'turn_id')

    @property
    def usage_turn_id(self):
        value = _value(self.params, 'usage_turn_id', _MISSING)
        if value is not _MISSING:
            return value
        return _value(self.params, 'turn_id')

    @property
    def item_id(self):
        return _value(self.params, 'item_id')

    @property
    def turn(self):
        return _value(self.params, 'turn', {})

    @property
    def items(self):
        source = ITEM_COLLECTIONS.get(self.method)
        if source == 'items':
            return _value(self.params, 'items', [])
        item = _value(self.params, 'item', _MISSING)
        if source == 'item' and item is _MISSING:
            raise ValueError('Codex app-server item notification has no item')
        if item is not _MISSING:
            if not isinstance(item, dict):
                if source == 'item':
                    raise ValueError('Codex app-server item is not an object')
                return []  # An unknown notification can use this name for opaque metadata.
            return [item]
        return _value(self.params, 'items', [])


def token_counts(value):
    """Keep the observed object; absent or non-integer counters are not zero usage."""
    if not isinstance(value, dict) or not all(type(value.get(key)) is int for key in TOKEN_FIELDS):
        return None
    return value
