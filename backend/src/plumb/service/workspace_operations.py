"""Operator entry points for source permits and workspace maintenance."""


class WorkspaceOperations:
    def source_catalog(self):
        return self._sources.list()

    def authorize_source(self, spec, *, authorize_source=False):
        return self._sources.authorize(spec, authorize_source=authorize_source)

    def revoke_source(self, permit_id):
        return self._sources.revoke(permit_id)

    def download_source(self, permit_id, request_id):
        return self._sources.download(permit_id, request_id)

    def recover_source(self, request_id):
        return self._sources.recover(request_id)

    def doctor(self):
        from plumb.service.operations import doctor

        return doctor(self)

    def backup(self):
        from plumb.service.operations import backup

        return backup(self)

    def restore(self, backup_id, destination):
        from plumb.service.operations import restore

        return restore(self, backup_id, destination)

    def prune_runtime(self, *, apply=False, state_only=False, include_blocked=False,
                      include_session_scratch=False):
        from plumb.service.operations import prune_runtime

        return prune_runtime(
            self,
            apply=apply,
            state_only=state_only,
            include_blocked=include_blocked,
            include_session_scratch=include_session_scratch,
        )
