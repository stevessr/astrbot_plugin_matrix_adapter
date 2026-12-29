"""Layered Matrix protocol and plugin constants."""


DEFAULT_CONFIG = {
    # 核心配置
    "id": "default",
    "type": "matrix",
    "enable": False,
    "hint": "Matrix 协议适配器，支持端到端加密、OAuth2 认证、消息线程等功能。",
    # 认证配置
    "matrix_homeserver": "https://matrix.org",
    "matrix_user_id": "",
    "matrix_password": "",
    "matrix_access_token": "",
    "matrix_auth_method": "password",
    "matrix_device_name": "AstrBot",
    "webhook_uuid": "",
    # 功能配置
    "matrix_auto_join_rooms": True,
    "matrix_sync_timeout": 30000,
    "matrix_enable_threading": False,
    "matrix_live_message_update_interval_ms": 2000,
    "matrix_use_notice": False,
    # Live 通话事件配置
    "matrix_enable_call_events": False,
    "matrix_call_include_1to1": True,
    "matrix_call_include_group": True,
    "matrix_call_include_ringing": True,
    "matrix_call_suppress_signalling": True,
    # E2EE 配置
    "matrix_enable_e2ee": False,
    "matrix_e2ee_auto_verify": "auto_accept",
    "matrix_e2ee_trust_on_first_use": False,
    "matrix_e2ee_key_backup": False,
    "matrix_e2ee_recovery_key": "",
    # 密钥交换积极性配置
    "matrix_e2ee_proactive_key_exchange": False,
    "matrix_e2ee_key_maintenance_interval": 60,
    "matrix_e2ee_otk_threshold_ratio": 33,
    "matrix_e2ee_key_share_check_interval": 0,
}


LOGO_PATH = "matrix.svg"


PREFIX_ED25519 = "ed25519:"


PREFIX_CURVE25519 = "curve25519:"


SIGNED_CURVE25519 = "signed_curve25519"


SSSS_DEFAULT_KEY = "m.secret_storage.default_key"


SSSS_KEY_PREFIX = "m.secret_storage.key."


SSSS_BACKUP_SECRET = "m.megolm_backup.v1"


DEHYDRATED_DEVICE_EVENT = "m.dehydrated_device"


MSC2697_DEHYDRATED_DEVICE_EVENT = "org.matrix.msc2697.dehydrated_device"


M_SECRET_REQUEST = "m.secret.request"


M_SECRET_SEND = "m.secret.send"


SECRET_MEGOLM_BACKUP_V1 = "m.megolm_backup.v1"


SECRET_CROSS_SIGNING_MASTER = "m.cross_signing.master"


SECRET_CROSS_SIGNING_SELF_SIGNING = "m.cross_signing.self_signing"


SECRET_CROSS_SIGNING_USER_SIGNING = "m.cross_signing.user_signing"


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


RECOVERY_KEY_HDR_BYTE1 = 0x8B


RECOVERY_KEY_HDR_BYTE2 = 0x01


RECOVERY_KEY_TOTAL_LEN = 35  # 2B 头 + 32B 私钥 + 1B XOR 校验


RECOVERY_KEY_PRIV_LEN = 32


RECOVERY_KEY_MAC_TRUNCATED_LEN = 8


HKDF_MEGOLM_BACKUP_INFO = b"m.megolm_backup.v1"


HKDF_KEY_MATERIAL_LEN = 80  # 32 (AES) + 32 (MAC) + 16 (IV)


AES_GCM_NONCE_LEN = 12


AES_CBC_IV_LEN = 16


KEY_AGREEMENT_PROTOCOLS = ["curve25519-hkdf-sha256"]


M_KEY_VERIFICATION_REQUEST = "m.key.verification.request"


M_KEY_VERIFICATION_READY = "m.key.verification.ready"


M_KEY_VERIFICATION_START = "m.key.verification.start"


M_KEY_VERIFICATION_ACCEPT = "m.key.verification.accept"


M_KEY_VERIFICATION_KEY = "m.key.verification.key"


M_KEY_VERIFICATION_MAC = "m.key.verification.mac"


M_KEY_VERIFICATION_DONE = "m.key.verification.done"


M_KEY_VERIFICATION_CANCEL = "m.key.verification.cancel"


M_SAS_V1_METHOD = "m.sas.v1"


M_QR_CODE_SHOW_V1_METHOD = "m.qr_code.show.v1"


M_QR_CODE_SCAN_V1_METHOD = "m.qr_code.scan.v1"


M_RECIPROCATE_V1_METHOD = "m.reciprocate.v1"


QR_CODE_HEADER = b"MATRIX"


QR_CODE_VERSION = 0x02


QR_CODE_MODE_VERIFY_OTHER_USER = 0x00


QR_CODE_MODE_SELF_VERIFICATION_TRUSTED_MASTER = 0x01


QR_CODE_MODE_SELF_VERIFICATION_UNTRUSTED_MASTER = 0x02


INFO_PREFIX_SAS = "MATRIX_KEY_VERIFICATION_SAS|"


INFO_PREFIX_MAC = "MATRIX_KEY_VERIFICATION_MAC"


M_ROOM_MESSAGE = "m.room.message"


M_ROOM_REDACTION = "m.room.redaction"


M_STICKER = "m.sticker"


M_REACTION = "m.reaction"


M_LOCATION = "m.location"


M_ROOM_ENCRYPTED = "m.room.encrypted"


M_ROOM_KEY = "m.room_key"


M_ROOM_KEY_REQUEST = "m.room_key_request"


M_ROOM_KEY_WITHHELD = "m.room_key.withheld"


M_ROOM_KEY_BUNDLE = "m.room_key_bundle"


M_FORWARDED_ROOM_KEY = "m.forwarded_room_key"


M_ROOM_MEMBER = "m.room.member"


MEMBERSHIP_JOIN = "join"


MEMBERSHIP_INVITE = "invite"


MEMBERSHIP_LEAVE = "leave"


MEMBERSHIP_BAN = "ban"


MEMBERSHIP_KNOCK = "knock"


CONTENT_KEY_RELATES_TO = "m.relates_to"


CONTENT_KEY_NEW_CONTENT = "m.new_content"


CONTENT_KEY_IN_REPLY_TO = "m.in_reply_to"


CONTENT_KEY_FULLY_READ = "m.fully_read"


CONTENT_KEY_READ_RECEIPT = "m.read"


M_ROOM_NAME = "m.room.name"


M_ROOM_TOPIC = "m.room.topic"


M_ROOM_AVATAR = "m.room.avatar"


M_ROOM_CREATE = "m.room.create"


M_ROOM_ENCRYPTION = "m.room.encryption"


M_ROOM_SERVER_ACL = "m.room.server_acl"


M_ROOM_TOMBSTONE = "m.room.tombstone"


M_ROOM_POWER_LEVELS = "m.room.power_levels"


M_ROOM_JOIN_RULES = "m.room.join_rules"


M_ROOM_HISTORY_VISIBILITY = "m.room.history_visibility"


M_ROOM_GUEST_ACCESS = "m.room.guest_access"


M_ROOM_CANONICAL_ALIAS = "m.room.canonical_alias"


M_ROOM_ALIASES = "m.room.aliases"


M_ROOM_PINNED_EVENTS = "m.room.pinned_events"


M_ROOM_THIRD_PARTY_INVITE = "m.room.third_party_invite"


M_SPACE_CHILD = "m.space.child"


M_SPACE_PARENT = "m.space.parent"


MSGTYPE_TEXT = "m.text"


MSGTYPE_NOTICE = "m.notice"


MSGTYPE_EMOTE = "m.emote"


MSGTYPE_IMAGE = "m.image"


MSGTYPE_FILE = "m.file"


MSGTYPE_VIDEO = "m.video"


MSGTYPE_AUDIO = "m.audio"


MSGTYPE_STICKER = "m.sticker"


MSGTYPE_LOCATION = "m.location"


MSGTYPE_REDACTION = "m.redaction"


MSGTYPE_REACTION = "m.reaction"


LOGIN_TYPE_PASSWORD = "m.login.password"


LOGIN_TYPE_TOKEN = "m.login.token"


LOGIN_TYPE_SSO = "m.login.sso"


LOGIN_TYPE_DUMMY = "m.login.dummy"


LOGIN_TYPE_OAUTH = "m.oauth"


MSC4140_DELAY_KEY = "org.matrix.msc4140.delay"


MSC4140_PARENT_DELAY_ID_KEY = "org.matrix.msc4140.parent_delay_id"


ID_TYPE_USER = "m.id.user"


OLM_ALGO = "m.olm.v1.curve25519-aes-sha2"


MEGOLM_ALGO = "m.megolm.v1.aes-sha2"


MEGOLM_BACKUP_ALGO = "m.megolm_backup.v1.curve25519-aes-sha2"


MEGOLM_BACKUP_INFO = "m.megolm_backup.v1"


MATRIX_HTML_FORMAT = "org.matrix.custom.html"


REL_TYPE_THREAD = "m.thread"


REL_TYPE_REPLACE = "m.replace"


REL_TYPE_REFERENCE = "m.reference"


REL_TYPE_ANNOTATION = "m.annotation"


MSC4357_LIVE_MESSAGE_MARKER = "org.matrix.msc4357.live"


M_ROOM_LIVE_MESSAGING = "m.room.live_messaging"


MSC4357_LIVE_MESSAGING_STATE = "org.matrix.msc4357.live_messaging"


M_KEY_BACKUP = "m.key_backup"


M_ROOM_IMAGE_PACK = "m.room.image_pack"


M_IMAGE_PACK_ROOMS = "m.image_pack.rooms"


MSC1767_TEXT_KEY = "org.matrix.msc1767.text"


MSC1767_HTML_KEY = "org.matrix.msc1767.html"


MSC1767_FILE_KEY = "org.matrix.msc1767.file"


MSC1767_IMAGE_KEY = "org.matrix.msc1767.image"


MSC1767_VIDEO_KEY = "org.matrix.msc1767.video"


MSC1767_AUDIO_KEY = "org.matrix.msc1767.audio"


MSC1767_CAPTION_KEY = "org.matrix.msc1767.caption"


M_MEDIA_KEY = "m.media"


MSC3245_VOICE_KEY = "org.matrix.msc3245.voice"


MSC3245_VOICE_V2_KEY = "org.matrix.msc3245.voice.v2"


MSC3488_LOCATION_KEY = "org.matrix.msc3488.location"


MSC3488_ASSET_KEY = "org.matrix.msc3488.asset"


MSC3488_TS_KEY = "org.matrix.msc3488.ts"


MSC3489_BEACON_INFO_PREFIX = "org.matrix.msc3672.beacon_info"


MSC3489_BEACON_KEY = "org.matrix.msc3672.beacon"


M_BEACON_INFO = "m.beacon_info"


M_BEACON = "m.beacon"


MSC2867_MARKED_UNREAD = "com.famedly.marked_unread"


M_MARKED_UNREAD = "m.marked_unread"


MSC4140_DELAY_QUERY = "org.matrix.msc4140.delay"


MSC4140_PARENT_DELAY_ID = "org.matrix.msc4140.parent_delay_id"


MSC4140_DELAYED_EVENTS_PATH = (
    "/_matrix/client/unstable/org.matrix.msc4140/delayed_events"
)


MSC4144_PROFILE_KEY = "com.beeper.per_message_profile"


M_PROFILE_KEY = "m.per_message_profile"


M_MENTIONS_KEY = "m.mentions"


MSC4133_PROFILE_PATH = "/_matrix/client/unstable/uk.tcpip.msc4133/profile"


M_PROFILE_FIELDS_CAPABILITY = "m.profile_fields"


M_PROFILE_TIME_ZONE = "m.tz"


MSC4175_TIME_ZONE = "us.cloke.msc4175.tz"


MSC4446_ALLOW_BACKWARD = "com.beeper.allow_backward"


MSC4446_CAPABILITY = "com.beeper.msc4446"


M_RTC_DECLINE = "m.rtc.decline"


MSC4310_RTC_DECLINE = "org.matrix.msc4310.rtc.decline"


MSC4319_STATE_KEY = "org.matrix.msc4319.state"


M_POLL_START = "m.poll.start"


M_POLL_RESPONSE = "m.poll.response"


M_POLL_END = "m.poll.end"


MSC3381_POLL_START = "org.matrix.msc3381.poll.start"


MSC3381_POLL_RESPONSE = "org.matrix.msc3381.poll.response"


MSC3381_POLL_END = "org.matrix.msc3381.poll.end"


M_POLL_KIND_DISCLOSED = "m.disclosed"


M_POLL_KIND_UNDISCLOSED = "m.undisclosed"


M_POLL = "m.poll"


M_PRESENCE_SHARING = "m.presence.sharing"


MSC4495_PRESENCE_SHARING = "org.continuwuity.presence_v2.msc4495.presence.sharing"


M_PRESENCE_PROMPTED = "m.presence.prompted"


MSC4495_PRESENCE_PROMPTED = "org.continuwuity.presence_v2.msc4495.presence.prompted"


M_ROOM_PRESENCE_SHARING = "m.room.presence_sharing"


MSC4495_ROOM_PRESENCE_SHARING = (
    "org.continuwuity.presence_v2.msc4495.room.presence_sharing"
)


M_SELECTIVE_PRESENCE_CAP = "m.selective_presence"


MSC4495_SELECTIVE_PRESENCE_CAP = (
    "org.continuwuity.presence_v2.msc4495.selective_presence"
)


MSC4495_CAPABILITY = "org.continuwuity.presence_v2.msc4495"


PRESENCE_SHARING_ALLOW = "allow"


PRESENCE_SHARING_DENY = "deny"


PRESENCE_HINT_SUGGEST = "suggest"


PRESENCE_HINT_FORBID = "forbid"


DEFAULT_ONE_TIME_KEYS_COUNT = 50


DEFAULT_TYPING_TIMEOUT_MS = 5000


STREAMING_TYPING_TIMEOUT_MS = 15000


STREAMING_TYPING_REFRESH_SECONDS = 10.0


PRESENCE_ONLINE = "online"


PRESENCE_OFFLINE = "offline"


PRESENCE_BUSY = "busy"


CRYPTO_KEY_SIZE_32 = 32


AES_BLOCK_SIZE_16 = 16


MAC_TRUNCATED_BYTES_8 = 8


SAS_BYTES_LENGTH_6 = 6


SAS_EMOJI_COUNT_7 = 7


TEXT_TRUNCATE_LENGTH_50 = 50


ERROR_TRUNCATE_LENGTH_200 = 200


HTTP_ERROR_STATUS_400 = 400


RESPONSE_TRUNCATE_LENGTH_400 = 400


DEFAULT_TIMEOUT_MS_30000 = 30000


KEY_QUERY_TIMEOUT_MS_10000 = 10000


DEFAULT_OAUTH2_CALLBACK_PORT = 8765


DISPLAY_TRUNCATE_LENGTH_4 = 4


TXN_DISPLAY_LENGTH_8 = 8


DISPLAY_TRUNCATE_LENGTH_20 = 20


MAX_PROCESSED_MESSAGES_1000 = 1000


TIMESTAMP_BUFFER_MS_1000 = 1000


GROUP_CHAT_MIN_MEMBERS_2 = 2


DEFAULT_MAX_UPLOAD_SIZE_BYTES = 10 * 1024 * 1024


IMAGE_MIN_QUALITY = 30


IMAGE_QUALITY_STEP = 10


IMAGE_MAX_DIMENSION = 2048


IMAGE_RESIZE_SCALE_FACTOR = 0.7


IMAGE_MIN_WIDTH = 100


__all__ = [
    name
    for name in globals()
    if not name.startswith("_")
    and name not in {"config", "crypto", "events", "protocol", "runtime"}
]
