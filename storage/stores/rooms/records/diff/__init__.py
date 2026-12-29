"""Room member record field-diff merge logic."""


_MERGE_ALWAYS_FIELDS = (
    "members",
    "member_avatars",
    "member_count",
)


_MERGE_IF_NOT_NONE_FIELDS = (
    "is_direct",
    "room_name",
    "topic",
    "avatar_url",
    "join_rules",
    "power_levels",
    "history_visibility",
    "guest_access",
    "canonical_alias",
    "room_aliases",
    "encryption",
    "create",
    "tombstone",
    "pinned_events",
    "space_children",
    "space_parents",
    "third_party_invites",
    "state_events",
)


def _merge_required_fields(existing: dict, kwargs: dict) -> bool:
    """Merge always-present fields; return True when any changed."""
    updated = False
    for field in _MERGE_ALWAYS_FIELDS:
        value = kwargs.get(field)
        if value != existing.get(field):
            existing[field] = value
            updated = True
    return updated


def _merge_optional_fields(existing: dict, kwargs: dict) -> bool:
    """Merge explicitly provided optional fields; return True when any changed."""
    updated = False
    for field in _MERGE_IF_NOT_NONE_FIELDS:
        value = kwargs.get(field)
        if value is not None and value != existing.get(field):
            existing[field] = value
            updated = True
    return updated


class MatrixRoomMemberRecordsDiffCoreMixin:
    """Compare incoming member fields against an existing record."""

    def _merge_room_record_diff(self, existing: dict, **kwargs) -> bool:
        """Apply any changed fields to ``existing``.

        Returns True when at least one field changed.
        """
        updated = False

        if _merge_required_fields(existing, kwargs):
            updated = True

        if _merge_optional_fields(existing, kwargs):
            updated = True

        return updated


class MatrixRoomMemberRecordsDiffMixin(MatrixRoomMemberRecordsDiffCoreMixin):
    """Compare incoming member fields against an existing record."""


for _mixin in (MatrixRoomMemberRecordsDiffCoreMixin,):
    for _name, _member in _mixin.__dict__.items():
        if isinstance(_member, (staticmethod, classmethod)) or callable(_member):
            setattr(MatrixRoomMemberRecordsDiffMixin, _name, _member)


__all__ = ["MatrixRoomMemberRecordsDiffMixin"]
