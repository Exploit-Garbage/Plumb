"""One observed conversation history for the native terminal."""

from plumb.cli.conversation_streaming import temporary_entry


class ConversationProjection:
    def __init__(self):
        self.order: dict[str, int] = {}
        self.sequence = 0
        self._cache_key = None
        self._cached_entries = []

    def update(self, controller):
        transcript = controller.transcript
        leaders = tuple(sorted(
            agent['agent_id'] for agent in (controller.agents or ())
            if agent.get('role') == 'lead' and agent.get('agent_id')
        ))
        cache_key = (id(transcript), transcript.revision, len(transcript.entries), leaders)
        if cache_key == self._cache_key:
            return self._cached_entries
        entries = _main_entries(controller, set(leaders))
        settled, temporary = [], []
        for entry in entries:
            if temporary_entry(entry):
                temporary.append(entry)
                continue
            if entry.key not in self.order:
                self.order[entry.key] = self.sequence
                self.sequence += 1
            settled.append(entry)
        result = sorted(settled, key=lambda entry: self.order[entry.key]) + temporary
        self._cache_key = cache_key
        self._cached_entries = result
        return result


def _main_entries(controller, leader_ids: set[str]):
    return [
        entry for entry in controller.transcript.visible()
        if entry.role in ('user', 'system')
        or entry.kind == 'leader_input'
        or entry.actor_role == 'lead'
        or entry.agent_id in leader_ids
        or entry.label in ('', 'conductor', 'Plumb')
    ]
