"""Room-section dispatch for sync responses."""


import asyncio

from ......utils.utils.helpers import copy_mixin_methods


class MatrixSyncManagerEventRoutingRoomsOrchestratorMixin:
    """Dispatch per-room sync response fields to callbacks."""

    def _dispatch_room_fields(self, sync_response: dict, tasks: list) -> None:
        rooms = sync_response.get("rooms", {})
        room_tasks = []

        join_rooms = rooms.get("join", {})
        self._dispatch_join_room_fields(join_rooms, room_tasks)

        invite_rooms = rooms.get("invite", {})
        self._dispatch_invite_room_fields(invite_rooms, room_tasks)

        leave_rooms = rooms.get("leave", {})
        self._dispatch_leave_room_fields(leave_rooms, room_tasks)

        knocked_rooms = rooms.get("knocked", {})
        self._dispatch_knock_room_fields(knocked_rooms, room_tasks)

        tasks.extend(room_tasks)


class MatrixSyncManagerEventRoutingRoomsInviteMixin:
    """Dispatch invite-section room fields to callbacks."""

    def _dispatch_invite_room_fields(
        self, invite_rooms: dict, room_tasks: list
    ) -> None:
        """Queue invite callbacks for each invited room."""
        # Invite events
        for room_id, invite_data in invite_rooms.items():
            if self.on_invite:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_invite:{room_id}",
                            self.on_invite,
                            room_id,
                            invite_data,
                        )
                    )
                )


class MatrixSyncManagerEventRoutingRoomsJoinMixin:
    """Dispatch join-section room fields to callbacks."""

    def _dispatch_join_room_fields(self, join_rooms: dict, room_tasks: list) -> None:
        """Queue join, ephemeral, and room account data callbacks."""
        # Join events
        for room_id, room_data in join_rooms.items():
            if self.on_room_event:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_room_event:{room_id}",
                            self.on_room_event,
                            room_id,
                            room_data,
                        )
                    )
                )
            # Ephemeral events per room
            ephemeral = room_data.get("ephemeral", {})
            ephemeral_events = ephemeral.get("events", [])
            if ephemeral_events and self.on_ephemeral_event:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_ephemeral_event:{room_id}",
                            self.on_ephemeral_event,
                            room_id,
                            ephemeral_events,
                        )
                    )
                )
            # Room account data
            room_account_data = room_data.get("account_data", {})
            room_account_data_events = room_account_data.get("events", [])
            if room_account_data_events and self.on_room_account_data:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_room_account_data:{room_id}",
                            self.on_room_account_data,
                            room_id,
                            room_account_data_events,
                        )
                    )
                )


class MatrixSyncManagerEventRoutingRoomsKnockMixin:
    """Dispatch knock-section room fields to callbacks."""

    def _dispatch_knock_room_fields(
        self, knocked_rooms: dict, room_tasks: list
    ) -> None:
        """Queue knock callbacks for each pending-knock room."""
        # Knock events (MSC2403) — rooms the user has knocked on
        # where membership is still pending.
        for room_id, knock_data in knocked_rooms.items():
            if self.on_knock:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_knock:{room_id}",
                            self.on_knock,
                            room_id,
                            knock_data,
                        )
                    )
                )


class MatrixSyncManagerEventRoutingRoomsLeaveMixin:
    """Dispatch leave-section room fields to callbacks."""

    def _dispatch_leave_room_fields(self, leave_rooms: dict, room_tasks: list) -> None:
        """Queue leave callbacks for each left room."""
        # Leave events
        for room_id, leave_data in leave_rooms.items():
            if self.on_leave:
                room_tasks.append(
                    asyncio.create_task(
                        self._run_callback_with_guard(
                            f"on_leave:{room_id}",
                            self.on_leave,
                            room_id,
                            leave_data,
                        )
                    )
                )


class MatrixSyncManagerEventRoutingRoomsMixin(
    MatrixSyncManagerEventRoutingRoomsOrchestratorMixin,
    MatrixSyncManagerEventRoutingRoomsJoinMixin,
    MatrixSyncManagerEventRoutingRoomsInviteMixin,
    MatrixSyncManagerEventRoutingRoomsLeaveMixin,
    MatrixSyncManagerEventRoutingRoomsKnockMixin,
):
    """Dispatch per-room sync response fields to callbacks."""


copy_mixin_methods(MatrixSyncManagerEventRoutingRoomsMixin, MatrixSyncManagerEventRoutingRoomsOrchestratorMixin, MatrixSyncManagerEventRoutingRoomsJoinMixin, MatrixSyncManagerEventRoutingRoomsInviteMixin, MatrixSyncManagerEventRoutingRoomsLeaveMixin, MatrixSyncManagerEventRoutingRoomsKnockMixin)


__all__ = [
    "MatrixSyncManagerEventRoutingRoomsMixin",
    "MatrixSyncManagerEventRoutingRoomsOrchestratorMixin",
    "MatrixSyncManagerEventRoutingRoomsJoinMixin",
    "MatrixSyncManagerEventRoutingRoomsInviteMixin",
    "MatrixSyncManagerEventRoutingRoomsLeaveMixin",
    "MatrixSyncManagerEventRoutingRoomsKnockMixin",
]
