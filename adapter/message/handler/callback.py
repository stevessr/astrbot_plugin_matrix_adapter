"""Inbound message callback operations."""


import contextlib
import time
from typing import Any

from astrbot.api import logger

from ....constants import M_REACTION, MSGTYPE_NOTICE, REL_TYPE_REPLACE
from ..archive import _append_stalk_archive, _is_live_message_draft
from .common import _get_plugin_config


async def _convert_event(adapter, room, event):
    if getattr(event, "msgtype", None):
        abm = await adapter.receiver.convert_message(room, event)
    else:
        abm = await adapter.receiver.convert_system_event(room, event)
    if abm is None:
        logger.warning(f"转换消息失败：{event}")
    return abm


async def _resolve_server_msc4357_advertisement(adapter) -> bool | None:
    """Probe and cache an optional homeserver MSC4357 /versions hint."""

    client = getattr(adapter, "client", None)
    if client is None:
        return None

    if getattr(client, "_msc4357_server_probe_done", False):
        return getattr(client, "_msc4357_server_advertisement", None)

    probe = getattr(client, "get_msc4357_server_advertisement", None)
    if not callable(probe):
        client._msc4357_server_probe_done = True
        client._msc4357_server_advertisement = None
        return None

    try:
        advertised = await probe()
    except Exception as exc:
        # MSC4357 has no normative /versions flag. A discovery failure must not
        # disable a feature which otherwise works through ordinary m.replace.
        logger.debug(f"MSC4357 服务器能力提示探测失败，按未知处理: {exc}")
        advertised = None

    if advertised not in (True, False):
        advertised = None
    client._msc4357_server_probe_done = True
    client._msc4357_server_advertisement = advertised
    return advertised


async def _resolve_room_live_messaging_allowed(adapter, room) -> bool:
    """Resolve MSC4357 room policy, actively probing the homeserver if needed."""

    cached = getattr(room, "live_messaging_enabled", None)
    if isinstance(cached, bool):
        return cached

    # ``None`` has two meanings: "not queried yet" and "state absent/invalid".
    # Track the latter explicitly so an optional absent state event does not
    # trigger a network request for every message in the same room.
    if getattr(room, "live_messaging_policy_probed", False):
        return True

    room_id = getattr(room, "room_id", None)
    client = getattr(adapter, "client", None)
    probe = getattr(client, "get_room_live_messaging_allowed", None)
    if not room_id or not callable(probe):
        # Do not optimistically start a live stream when room policy probing
        # cannot be performed. Normal aggregated streaming still works.
        return False

    try:
        allowed = bool(await probe(room_id))
    except Exception as exc:
        # A transient probe failure should affect only this response. Do not
        # cache it: the next inbound message gets another chance to probe.
        logger.debug(
            f"MSC4357 房间策略探测失败，当前回复回退为普通流式聚合: "
            f"room={room_id}, error={exc}"
        )
        return False

    room.live_messaging_enabled = allowed
    room.live_messaging_policy_probed = True
    logger.debug(
        f"MSC4357 房间策略探测完成: room={room_id}, enabled={allowed}"
    )
    return allowed


async def _dispatch_message(adapter, abm, event, room, force_message_type: str):
    if getattr(event, "msgtype", None) == MSGTYPE_NOTICE:
        logger.debug(
            f"忽略 m.notice 自动分发，避免 bot notice 触发回复：event_id={getattr(event, 'event_id', '')}"
        )
        return

    if force_message_type != "stalk":
        room_allowed = await _resolve_room_live_messaging_allowed(adapter, room)
        if room_allowed:
            server_advertisement = await _resolve_server_msc4357_advertisement(
                adapter
            )
            # Only an explicit negative advertisement disables Live Messages.
            # Absence/unknown is allowed because MSC4357 requires no new
            # homeserver endpoint and deliberately has no normative flag.
            live_messaging_allowed = server_advertisement is not False
        else:
            live_messaging_allowed = False

        await adapter.handle_msg(
            abm,
            event_id=getattr(event, "event_id", None),
            room_live_messaging_enabled=live_messaging_allowed,
        )


async def _handle_reaction_event(
    adapter, room, event, sender_id: str, sender_name: str
):
    """Format a reaction into a debug line; reactions never enter the pipeline."""
    # Reactions should not enter the normal pipeline to avoid LLM replies.
    try:
        relates_to = event.content.get("m.relates_to", {})
        emoji = relates_to.get("key") or event.body or ""
        target = relates_to.get("event_id", "")
        target_summary = ""
        if target:
            target_summary = await adapter._resolve_reaction_target_summary(
                room, target
            )
        if emoji and target:
            text = f"[reaction] {emoji} -> {target}"
        elif emoji:
            text = f"[reaction] {emoji}"
        elif target:
            text = f"[reaction] -> {target}"
        else:
            text = "[reaction]"
        if target_summary:
            text = f"{text} ({target_summary})"
        # Reaction 日志改为 debug，以减少高频 info 输出
        logger.debug(f"[matrix(matrix)] {sender_name}/{sender_id}: {text}")
    except Exception:
        pass


def _extract_content_text(content: Any) -> str:
    """Extract the short text representation used for an edit quote."""
    if not isinstance(content, dict):
        return ""

    new_content = content.get("m.new_content")
    if isinstance(new_content, dict):
        body = new_content.get("body")
        if body is not None and str(body).strip():
            return str(body).strip()

    body = content.get("body")
    if body is not None and str(body).strip():
        return str(body).strip()

    for key in ("filename", "name", "title"):
        value = content.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return ""


def _extract_event_text(event: Any) -> str:
    """Extract text from either a parsed event or a raw Matrix event."""
    if isinstance(event, dict):
        content = event.get("content")
        text = _extract_content_text(content)
        if text:
            return text
        return str(event.get("body") or "").strip()

    text = str(getattr(event, "body", "") or "").strip()
    if text:
        return text
    return _extract_content_text(getattr(event, "content", {}))


def _strip_edit_fallback(text: str) -> str:
    """Remove the legacy ``* `` prefix from an edit fallback body."""
    text = str(text or "").strip()
    if text.startswith("* "):
        return text[2:].lstrip()
    return text


async def _fetch_replace_target(adapter, room, event_id: str, event=None):
    """Fetch the event targeted by an ``m.replace`` relation if possible."""
    validated = getattr(event, "_validated_replace_target", None) if event else None
    if isinstance(validated, dict):
        return validated

    client = getattr(adapter, "client", None)
    get_event = getattr(client, "get_event", None)
    if not event_id or not callable(get_event):
        return None
    try:
        return await get_event(room.room_id, event_id)
    except Exception as exc:
        logger.debug(f"获取 m.replace 原始消息失败：{exc}")
        return None


def _extract_previous_content_text(event) -> str:
    """Use ``unsigned.prev_content`` as a local fallback for the quote."""
    unsigned = getattr(event, "unsigned", None)
    if not isinstance(unsigned, dict):
        return ""
    return _extract_content_text(unsigned.get("prev_content"))


def _replace_event_text(event, text: str) -> None:
    """Replace the event payload with the text sent to AstrBot."""
    content = getattr(event, "content", {})
    normalized_content = dict(content) if isinstance(content, dict) else {}
    normalized_content["body"] = text
    # The formatted body describes only the new text.  Keeping it would make
    # the receiver parse that body and discard the ``[quote] ->`` context.
    normalized_content.pop("format", None)
    normalized_content.pop("formatted_body", None)
    event.content = normalized_content
    event.body = text


async def _normalize_replace_event(adapter, room, event) -> bool:
    """Convert a validated edit into ``[quote] -> [new_text]``."""
    content = getattr(event, "content", {})
    if not isinstance(content, dict):
        return False

    relates_to = content.get("m.relates_to")
    if not (
        isinstance(relates_to, dict)
        and relates_to.get("rel_type") == REL_TYPE_REPLACE
    ):
        return False

    original_event_id = relates_to.get("event_id")
    original_event = await _fetch_replace_target(
        adapter,
        room,
        str(original_event_id or ""),
        event=event,
    )
    quote = _extract_event_text(original_event)
    if not quote:
        quote = _extract_previous_content_text(event)

    new_text = _strip_edit_fallback(_extract_event_text(event))
    _replace_event_text(event, f"[{quote}] -> [{new_text}]")
    logger.debug(
        f"m.replace 消息已转换为 quote 输入："
        f"{original_event_id or '<unknown>'} -> {getattr(event, 'event_id', '')}"
    )
    return True


def _record_stalk_archive(abm, event, sender_id: str, sender_name: str):
    record = {
        "ts": int(time.time() * 1000),
        "room_id": abm.session_id,
        "event_id": getattr(event, "event_id", ""),
        "sender_id": sender_id,
        "sender_name": sender_name,
        "message_str": abm.message_str,
        "message": abm.message,
        "raw_message": abm.raw_message,
    }
    _append_stalk_archive(abm.session_id, record)


async def message_callback(self, room, event):
    """
    Process a message event (called by event processor after filtering)

    Args:
        room: Room object
        event: Parsed event object
    """
    try:
        runtime_state = getattr(self, "runtime_state", None)
        sender_id = getattr(event, "sender", "") or ""
        sender_name = room.members.get(sender_id, sender_id) if sender_id else ""

        if getattr(event, "msgtype", None) == M_REACTION:
            await _handle_reaction_event(self, room, event, sender_id, sender_name)
            return  # Reactions 已处理，不再进入后续消息/系统事件转换流程

        event_content = getattr(event, "content", {}) or {}
        relates_to = event_content.get("m.relates_to", {})
        if _is_live_message_draft(event):
            if runtime_state:
                with contextlib.suppress(Exception):
                    runtime_state.mark_live_message_inbound(
                        is_edit=bool(
                            isinstance(relates_to, dict)
                            and relates_to.get("rel_type") == REL_TYPE_REPLACE
                        )
                    )
            logger.debug(
                f"忽略 Matrix live message 草稿/增量：event_id={getattr(event, 'event_id', '')}"
            )
            return

        if (
            isinstance(relates_to, dict)
            and relates_to.get("rel_type") == REL_TYPE_REPLACE
        ):
            if runtime_state:
                with contextlib.suppress(Exception):
                    runtime_state.mark_live_message_inbound(is_edit=True)
            await _normalize_replace_event(self, room, event)

        # Convert the Matrix event into an AstrBot message.
        abm = await _convert_event(self, room, event)
        if abm is None:
            return

        force_message_type = _get_plugin_config().force_message_type

        if abm and force_message_type == "stalk":
            _record_stalk_archive(abm, event, sender_id, sender_name)

        await _dispatch_message(self, abm, event, room, force_message_type)
    except Exception as e:
        logger.error(f"消息回调时出错：{e}")


class MatrixAdapterMessageCallbackMixin:
    """Process converted inbound Matrix messages."""

    message_callback = message_callback


__all__ = [
    "_convert_event",
    "_dispatch_message",
    "_handle_reaction_event",
    "_record_stalk_archive",
    "message_callback",
]
