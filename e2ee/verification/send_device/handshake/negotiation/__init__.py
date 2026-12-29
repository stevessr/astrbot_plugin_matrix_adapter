"""SAS accept negotiation and commitment construction."""


import base64
import hashlib

from astrbot.api import logger

from ......constants import (
    KEY_AGREEMENT_PROTOCOLS,
    M_KEY_VERIFICATION_ACCEPT,
    M_SAS_V1_METHOD,
)
from ....constants import (
    HASHES,
    MESSAGE_AUTHENTICATION_CODES,
    SHORT_AUTHENTICATION_STRING,
    Sas,
)
from ....crypto_utils import _canonical_json
from ..compat import _vodozemac_sas_available


class SASVerificationHandshakeNegotiationCoreMixin:
    """协商 SAS 算法并构造 accept 消息。"""

    async def _send_accept(
        self, to_user: str, to_device: str, transaction_id: str, start_content: dict
    ):
        """发送 accept - 使用真正的共同算法集合。"""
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

        key_agreement = self._pick_algorithm(
            KEY_AGREEMENT_PROTOCOLS,
            their_key_agreement,
        )
        hash_algo = self._pick_algorithm(HASHES, their_hashes)
        mac = self._pick_algorithm(MESSAGE_AUTHENTICATION_CODES, their_macs)
        sas_methods = [s for s in SHORT_AUTHENTICATION_STRING if s in their_sas]

        session = self._sessions.get(transaction_id, {})
        if not key_agreement or not hash_algo or not mac or not sas_methods:
            logger.warning(
                "[E2EE-Verify] SAS 协商失败：对端与本端没有完整的共同算法集合"
            )
            cancel_bound = getattr(self, "_cancel_bound_verification_session", None)
            if callable(cancel_bound) and isinstance(session, dict) and session:
                await cancel_bound(
                    session,
                    transaction_id,
                    "m.unknown_method",
                    "No common SAS verification algorithms",
                    sender=to_user,
                    from_device=to_device,
                )
            else:
                if isinstance(session, dict):
                    session["state"] = "cancelled"
                    session["cancel_code"] = "m.unknown_method"
                await self._send_cancel(
                    to_user,
                    to_device,
                    transaction_id,
                    "m.unknown_method",
                    "No common SAS verification algorithms",
                )
            return

        our_public_key = await self._resolve_our_public_key(session)
        if not our_public_key:
            logger.warning("[E2EE-Verify] 无法初始化真实 SAS 公钥，取消验证")
            cancel_bound = getattr(self, "_cancel_bound_verification_session", None)
            if callable(cancel_bound) and isinstance(session, dict) and session:
                await cancel_bound(
                    session,
                    transaction_id,
                    "m.unknown_method",
                    "Unable to initialize SAS verification",
                    sender=to_user,
                    from_device=to_device,
                )
            else:
                if isinstance(session, dict):
                    session["state"] = "cancelled"
                    session["cancel_code"] = "m.unknown_method"
                await self._send_cancel(
                    to_user,
                    to_device,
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

        commitment = self._compute_accept_commitment(our_public_key, start_content)

        content = {
            "transaction_id": transaction_id,
            "method": M_SAS_V1_METHOD,
            "key_agreement_protocol": key_agreement,
            "hash": hash_algo,
            "message_authentication_code": mac,
            "short_authentication_string": sas_methods,
            "commitment": commitment,
        }

        await self._send_to_device(
            M_KEY_VERIFICATION_ACCEPT, to_user, to_device, content
        )
        session["accept_sent"] = True
        session["state"] = "accept_sent"
        logger.info(
            f"[E2EE-Verify] 已发送 accept (commitment: {(commitment or '')[:16]}...)"
        )


class SASVerificationHandshakeNegotiationKeyMixin:
    """协商 SAS 算法并构造 accept 消息。"""

    async def _resolve_our_public_key(self, session: dict) -> str | None:
        """生成或复用 accept 用的真实 SAS 公钥；不可用时返回 None。"""
        if not _vodozemac_sas_available() or Sas is None:
            logger.warning("[E2EE-Verify] vodozemac unavailable for SAS accept")
            return None

        sas = session.get("sas")
        if sas:
            try:
                our_public_key = sas.public_key.to_base64()
                logger.info(
                    f"[E2EE-Verify] Using existing SAS object, public_key: {our_public_key}"
                )
                return our_public_key
            except Exception as exc:
                logger.error(f"[E2EE-Verify] Existing SAS object is unusable: {exc}")
                return None

        logger.debug("[E2EE-Verify] SAS object not in session, creating one for accept")
        try:
            sas = Sas()
            our_public_key = sas.public_key.to_base64()
            session["sas"] = sas
            return our_public_key
        except Exception as e:
            logger.error(f"[E2EE-Verify] Failed to create SAS: {e}")
            return None

    @staticmethod
    def _compute_accept_commitment(our_public_key: str, start_content: dict) -> str:
        """计算 commitment = UnpaddedBase64(SHA256(public_key || canonical_json(start_content)))"""
        commitment_data = our_public_key + _canonical_json(start_content)
        return (
            base64.b64encode(hashlib.sha256(commitment_data.encode()).digest())
            .decode()
            .rstrip("=")
        )


class SASVerificationHandshakeNegotiationMixin(
    SASVerificationHandshakeNegotiationCoreMixin,
    SASVerificationHandshakeNegotiationKeyMixin,
):
    """协商 SAS 算法并构造 accept 消息。"""

    pass


for _mixin in (
    SASVerificationHandshakeNegotiationCoreMixin,
    SASVerificationHandshakeNegotiationKeyMixin,
):
    for _name, _method in _mixin.__dict__.items():
        if isinstance(_method, (staticmethod, classmethod)) or callable(_method):
            setattr(SASVerificationHandshakeNegotiationMixin, _name, _method)


__all__ = ["SASVerificationHandshakeNegotiationMixin"]
