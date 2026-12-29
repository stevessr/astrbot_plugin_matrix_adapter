"""In-room SAS accept negotiation and commitment construction."""


import base64
import hashlib

from astrbot.api import logger

from ......constants import (
    KEY_AGREEMENT_PROTOCOLS,
    M_KEY_VERIFICATION_ACCEPT,
)
from ....constants import (
    HASHES,
    MESSAGE_AUTHENTICATION_CODES,
    SHORT_AUTHENTICATION_STRING,
    Sas,
)
from ....crypto_utils import _canonical_json
from ..compat import _vodozemac_sas_available


class SASVerificationSendRoomAcceptCoreMixin:
    """协商房间内 SAS 算法并构造 accept 消息。"""

    async def _send_in_room_accept(
        self, room_id: str, transaction_id: str, start_content: dict
    ):
        """发送房间内 accept"""
        their_key_agreement = self._normalize_algorithm_values(
            start_content.get("key_agreement_protocols", [])
        )
        their_hashes = self._normalize_algorithm_values(start_content.get("hashes", []))
        their_macs = self._normalize_algorithm_values(
            start_content.get("message_authentication_codes", [])
        )
        their_sas = self._normalize_algorithm_values(
            start_content.get("short_authentication_string", [])
        )

        key_agreement = self._pick_algorithm(KEY_AGREEMENT_PROTOCOLS, their_key_agreement)
        hash_algo = self._pick_algorithm(HASHES, their_hashes)
        mac = self._pick_algorithm(MESSAGE_AUTHENTICATION_CODES, their_macs)
        sas_methods = [s for s in SHORT_AUTHENTICATION_STRING if s in their_sas]

        session = self._sessions.get(transaction_id, {})
        if not key_agreement or not hash_algo or not mac or not sas_methods:
            logger.warning(
                "[E2EE-Verify] 房间内 SAS 协商失败：没有完整的共同算法集合"
            )
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unknown_method",
                "No common SAS verification algorithms",
            )
            return

        our_public_key = await self._resolve_room_accept_public_key(session)
        if not our_public_key:
            logger.warning("[E2EE-Verify] 无法初始化真实房间内 SAS 公钥，取消验证")
            await self._cancel_bound_verification_session(
                session,
                transaction_id,
                "m.unknown_method",
                "Unable to initialize SAS verification",
            )
            return

        session["our_public_key"] = our_public_key
        session["key_agreement"] = key_agreement
        session["hash"] = hash_algo
        session["mac"] = mac
        session["sas_methods"] = sas_methods

        commitment = self._compute_room_accept_commitment(our_public_key, start_content)

        content = {
            "method": "m.sas.v1",
            "key_agreement_protocol": key_agreement,
            "hash": hash_algo,
            "message_authentication_code": mac,
            "short_authentication_string": sas_methods,
            "commitment": commitment,
        }

        await self._send_in_room_event(
            room_id, M_KEY_VERIFICATION_ACCEPT, content, transaction_id
        )
        session["accept_sent"] = True
        session["state"] = "accept_sent"
        logger.info(
            f"[E2EE-Verify] 已发送房间内 accept (commitment: {(commitment or '')[:16]}...)"
        )


class SASVerificationSendRoomAcceptKeyMixin:
    """解析房间内 accept 公钥并计算 commitment。"""

    async def _resolve_room_accept_public_key(self, session: dict) -> str | None:
        """生成或复用真实 SAS 公钥；后端不可用时返回 None。"""
        if not _vodozemac_sas_available() or Sas is None:
            logger.warning("[E2EE-Verify] vodozemac unavailable for in-room SAS accept")
            return None

        sas = session.get("sas")
        if sas:
            try:
                return sas.public_key.to_base64()
            except Exception as exc:
                logger.error(f"[E2EE-Verify] Existing SAS object is unusable: {exc}")
                return None

        logger.debug("[E2EE-Verify] Creating SAS object for in-room accept")
        try:
            sas = Sas()
            our_public_key = sas.public_key.to_base64()
            session["sas"] = sas
            return our_public_key
        except Exception as e:
            logger.error(f"[E2EE-Verify] Failed to create SAS: {e}")
            return None

    @staticmethod
    def _compute_room_accept_commitment(
        our_public_key: str, start_content: dict
    ) -> str:
        """计算 commitment = UnpaddedBase64(SHA256(public_key || canonical_json(start_content)))"""
        # 根据 Matrix 规范和 matrix-rust-sdk 实现，m.relates_to 应该包含在 canonical JSON 中
        canonical_start = _canonical_json(start_content)
        commitment_data = our_public_key + canonical_start
        commitment = (
            base64.b64encode(hashlib.sha256(commitment_data.encode("utf-8")).digest())
            .decode()
            .rstrip("=")
        )

        logger.debug(
            f"[E2EE-Verify] Commitment: public_key={(our_public_key or '')[:16]}..., "
            f"has_m.relates_to={'m.relates_to' in start_content}"
        )
        return commitment


class SASVerificationSendRoomAcceptMixin(
    SASVerificationSendRoomAcceptCoreMixin,
    SASVerificationSendRoomAcceptKeyMixin,
):
    """协商房间内 SAS 算法并构造 accept 消息。"""

    pass


for _mixin in (
    SASVerificationSendRoomAcceptCoreMixin,
    SASVerificationSendRoomAcceptKeyMixin,
):
    for _name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(SASVerificationSendRoomAcceptMixin, _name, _method)


__all__ = ["SASVerificationSendRoomAcceptMixin"]
