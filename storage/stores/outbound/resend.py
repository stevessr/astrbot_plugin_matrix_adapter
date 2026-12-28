"""Retry operations for pending outbound events."""

import copy
from typing import Any

from astrbot.api import logger

from ....constants import M_ROOM_ENCRYPTED
from ....sender.events.common import (
    SendBlockedError,
    _is_reaction,
    describe_error,
    encrypt_content,
    require_room_encryption_state,
    validate_megolm_envelope,
)


class MatrixOutboundResendMixin:
    """Resend pending and failed outbound events through a client."""

    async def resend_pending(
        self,
        client,
        *,
        limit: int = 20,
        e2ee_manager=None,
    ) -> list[dict[str, Any]]:
        retried: list[dict[str, Any]] = []
        for record in self.list_records(states={"pending", "failed"}, limit=limit):
            txn_id = str(record.get("txn_id") or "").strip()
            action = str(record.get("action") or "send_message")
            room_id = str(record.get("room_id") or "")
            event_type = str(record.get("event_type") or "")
            content = (
                record.get("content") if isinstance(record.get("content"), dict) else {}
            )
            if not txn_id or not room_id or not event_type:
                continue
            try:
                outbound_type = event_type
                outbound_content = copy.deepcopy(content)
                if action != "redact_event":
                    is_encrypted = await require_room_encryption_state(client, room_id)
                    if is_encrypted:
                        if event_type == M_ROOM_ENCRYPTED:
                            # Preserve cleartext relations while validating ciphertext.
                            relates_to = outbound_content.get("m.relates_to")
                            outbound_content = validate_megolm_envelope(
                                outbound_content
                            )
                            if isinstance(relates_to, dict):
                                outbound_content["m.relates_to"] = relates_to
                        elif not _is_reaction(event_type, outbound_content):
                            if e2ee_manager is None:
                                raise SendBlockedError(
                                    "Matrix encryption manager unavailable"
                                )
                            outbound_content = await encrypt_content(
                                e2ee_manager,
                                room_id,
                                event_type,
                                outbound_content,
                            )
                            outbound_type = M_ROOM_ENCRYPTED
                if action == "send_room_event":
                    response = await client.send_room_event(
                        room_id=room_id,
                        event_type=outbound_type,
                        content=outbound_content,
                        txn_id=txn_id,
                    )
                elif action == "redact_event":
                    target_event_id = str(
                        (record.get("metadata") or {}).get("event_id") or ""
                    )
                    if not target_event_id:
                        raise ValueError("missing redaction target event_id")
                    response = await client.redact_event(
                        room_id=room_id,
                        event_id=target_event_id,
                        reason=(record.get("metadata") or {}).get("reason"),
                        txn_id=txn_id,
                    )
                else:
                    response = await client.send_message(
                        room_id=room_id,
                        msg_type=outbound_type,
                        content=outbound_content,
                        txn_id=txn_id,
                    )
                retried.append(
                    {
                        "txn_id": txn_id,
                        "ok": True,
                        "event_id": (response or {}).get("event_id"),
                    }
                )
            except Exception as e:
                detail = describe_error(e)
                logger.warning(f"重试待发送 Matrix 事件失败 {txn_id}: {detail}")
                retried.append({"txn_id": txn_id, "ok": False, "error": detail})
        return retried
