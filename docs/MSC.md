# Matrix Stable Client-Server 覆盖审计

> Stable 基线：**Matrix Client-Server v1.19（2026-07-08）**。截至 2026-09-02，官方 latest stable 仍为 v1.19。现代版本化 changelog 从 **v1.1** 开始，因此本文件按 **v1.1 → v1.19** 逐版对账。
>
> 只把普通 AstrBot Client Adapter 真正承担且代码已覆盖的能力记为 ✅；Application Service / Federation / homeserver-only 项标 N/A；安全敏感但没有完整 trust workflow 的能力明确标记为部分支持或未实现，避免为了“全绿”伪造协议支持。

## Stable MSC 总表

| MSC | 能力 | 状态 |
|---|---|---|
| MSC1219 | Key Backup | ✅ `/room_keys/*` + startup/restore |
| MSC1544 | QR Verification | ✅ 同账号 self-verification (`0x01/0x02`) 与跨用户 (`0x00`) show/scan/reciprocate/done（含房间内传输与 `user_signing_key` 发布） |
| MSC1756 | Cross-signing | ✅ device-signing/signatures + UIA integration |
| MSC1767 | Extensible Events | ✅ |
| MSC1929 | Server Support Discovery | ✅ `get_server_support()` |
| MSC1946 / MSC2472 | Secure Secret Storage / Sharing | ✅ adapter E2EE scope |
| MSC2010 / MSC2557 | Spoilers | ✅ sanitized `data-mx-spoiler` HTML |
| MSC2191 | Mathematical Messages | ✅ E2EE-aware `send_math_message()` |
| MSC2241 | In-room Verification | ✅ request/event dispatch |
| MSC2246 | Asynchronous Media Uploads | ✅ upload ID/status polling |
| MSC2285 | Private receipts / optional fully-read | ✅ `m.read.private`, optional `m.fully_read`, receipt helper |
| MSC2366 | Verification ready/done | ✅ |
| MSC2367 | Membership reasons | ✅ membership endpoints/event rendering |
| MSC2399 | Withheld Keys | ✅ |
| MSC2403 | Knock Rooms | ✅ |
| MSC2530 | Media Captions | ✅ |
| MSC2545 | Image Packs | ✅ |
| MSC2666 | Mutual Rooms | ✅ |
| MSC2674 / MSC2675 | Event relations / aggregation | ✅ generic relations + bundled relations |
| MSC2676 | Event Edits (`m.replace`) | ✅ strict replacement handling |
| MSC2677 | Reactions | ✅ `m.annotation` |
| MSC2697 | Dehydrated Devices | ✅ |
| MSC2732 | Fallback Keys | ✅ upload/use tracking |
| MSC2746 | VoIP / MatrixRTC | ✅ adapter-relevant receive state |
| MSC2781 | Remove Reply Fallbacks | ✅ |
| MSC2858 | Multiple SSO Providers | ✅ stable `/login/sso/redirect/{idpId}` + advertised-provider validation |
| MSC2867 | Marking Rooms Unread | ✅ |
| MSC2918 | Refresh Tokens | ✅ login request + persistence + `/refresh` |
| MSC2946 | Space Hierarchy | ✅ |
| MSC2965 / MSC4143 | OAuth/Auth metadata | ✅ |
| MSC2967 | OAuth scopes | ✅ |
| MSC3026 | Busy Presence | ✅ |
| MSC3030 | Timestamp to Event | ✅ client + sender helper |
| MSC3083 / MSC3289 / MSC3375 | Restricted rooms | ✅ open join-rule handling |
| MSC3231 | Registration Tokens | ✅ stable token-validity endpoint |
| MSC3245 | Voice Messages | ✅ |
| MSC3266 | Room Summary | ✅ |
| MSC3267 | Reference Relations (`m.reference`) | ✅ |
| MSC3381 | Polls | ✅ |
| MSC3440 / MSC3816 / MSC3856 / MSC3715 | Threads | ✅ send/receive/relation behavior |
| MSC3442 | `prev_content` in `unsigned` | ✅ `MatrixEvent.prev_content` only trusts `unsigned.prev_content` |
| MSC3488 / MSC3489 / MSC3672 | Location / Live Location | ✅ |
| MSC3567 | Optional `/messages from` | ✅ |
| MSC3700 | Deprecated Megolm sender metadata | ✅ omitted by default (opt-in compat flag); never trusted for source auth |
| MSC3765 | Rich Room Topics | ✅ |
| MSC3771 / MSC3773 | Thread receipts / notifications | ✅ adapter-relevant receipt handling |
| MSC3783 | SAS MAC `hkdf-hmac-sha256.v2` | ✅ hardened negotiated MAC |
| MSC3787 | `knock_restricted` | ✅ open join-rule state path |
| MSC3824 | OAuth-aware clients | ✅ adapter-relevant portion |
| MSC3827 | Public room type filtering | ✅ `room_types` + correct POST wire |
| MSC3939 | Account Locking | ✅ preserve session/E2EE |
| MSC3952 | Intentional Mentions | ✅ |
| MSC3958 | Suppress Edit Notifications | ✅ push-rule helper |
| MSC3967 | Cross-signing first upload | ✅ no proactive UIA |
| MSC3981 | Recursive Relations | ✅ |
| MSC4025 | Local Erasure | ✅ |
| MSC4041 | Retry-After | ✅ body + HTTP header |
| MSC4075 | Ringing Notifications | ✅ |
| MSC4115 | `unsigned.membership` | ✅ |
| MSC4126 | Header Authentication | ✅ Bearer header |
| MSC4133 | Extended Profile Fields | ✅ stable-first |
| MSC4140 | Delayed Events | ✅ |
| MSC4142 | Reply Mention Semantics | ✅ |
| MSC4144 | Per-Message Profiles | ✅ |
| MSC4145 | Simple Verified Accounts | N/A（旧表误标为 Edits in Threads；线程内编辑由 MSC2676 `m.replace` 指向原事件并继承原线程关系） |
| MSC4147 | Device Keys in Olm Payload | ✅ signed sender device keys |
| MSC4153 | Exclude non-cross-signed devices | ✅ `master_key -> self_signing_key -> device_key` Ed25519 链校验、TOFU master-key pin 与 `exclude_insecure_devices` 下发 `m.unverified` withheld |
| MSC4156 / MSC4213 | Remote `via` / remove `server_name` | ✅ stable wire only |
| MSC4169 | Redactions via `/send` | ✅ |
| MSC4175 | User Time Zone | ✅ `m.tz` |
| MSC4191 | OAuth Account Management | ✅ |
| MSC4210 | Remove Legacy Mentions | ✅ |
| MSC4222 | `/sync state_after` | ✅ authoritative state handling |
| MSC4230 | Animated Images | ✅ |
| MSC4260 | User Reporting | ✅ |
| MSC4267 | Forced Forget | ✅ |
| MSC4268 | Encrypted History Sharing | ✅ `m.room_key_bundle`（仅导出 `shared_history=true` 会话、AES-256-CTR 加密上传、乱序 `pending_key_bundles` 持久化与进房导入） |
| MSC4277 | Reporting Improvements | ✅ |
| MSC4287 | Key Backup Account Data | ✅ |
| MSC4289 | Room v12 Creators | ✅ |
| MSC4311 | Invite/Knock stripped create | ✅ |
| MSC4312 | OAuth UIA | ✅ |
| MSC4313 | Ordered List Start | ✅ |
| MSC4323 | Account Lock/Suspend admin API | ✅ |
| MSC4335 | User Limit Error | ✅ |
| MSC4341 | OAuth Device Authorization | ✅ |
| MSC4356 | Recent Emoji | ✅ |
| MSC4380 | Invite Blocking | ✅ |
| MSC4423 | Room Directory Ordering | ✅ |

> **更正：MSC3267 是 Reference Relations (`m.reference`)**。旧文档曾误写为 Extensible Media。
>
> MSC4357 Live Messages 仍是 unstable/proposal，不计入 stable coverage。

## v1.1

| 变更 | 状态 | 当前实现 |
|---|---|---|
| MSC2630 `curve25519-hkdf-sha256` SAS | ✅ | 只 advertise 现代 key-agreement method，不再 advertise deprecated method |
| MSC2366 `m.key.verification.ready/done` | ✅ | event constants 与 verification flow 均存在 |
| MSC3122 verification 应从 request 开始 | ✅ | 正常 verification flow 以 request/ready/start 顺序工作 |
| MSC1219 Key Backup | ✅ | room-key backup API 与 E2EE restore/startup |
| MSC1756 cross-signing endpoints | ✅ | device signing / signatures / UIA |
| MSC2399 withheld keys | ✅ | `m.room_key.withheld` |
| MSC1946 / MSC2472 SSSS | ✅ | secret storage / sharing |
| MSC2241 in-room verification | ✅ | `m.room.message` verification request + room verification events |
| MSC2858 multiple SSO providers | ✅ fixed | `idp_id` 使用 stable `/login/sso/redirect/{idpId}`，若 server advertise providers 则未知 ID 本地拒绝 |
| MSC1544 QR verification | ✅ | 同账号 `0x01/0x02` 与跨用户 `0x00`：show/scan/`m.reciprocate.v1`、QR payload binding、done、in-room QR 与 `user_signing_key` 发布已实现 |
| MSC2403 knock | ✅ | stable knock endpoint/sync |
| MSC2844 v3 endpoints | ✅ | 常规 Client-Server endpoint 已使用 stable v3/v1 路径 |

### v1.1 QR Verification 安全边界

QR verification 已覆盖同账号 `0x01/0x02` 与跨用户 `0x00` 的 `m.qr_code.show.v1` / `m.qr_code.scan.v1` / `m.reciprocate.v1`、UTF-8 request ID 二进制 payload binding、扫码 key 校验、shared-secret 校验、key mismatch cancel、done gating、in-room QR 传输、TOFU master-key 钉扎更新与 `user_signing_key` 跨用户签名发布；同时 PR #18 状态机加固已绑定 session 身份、强制步骤前置顺序、失败即中止（fail-closed）并刷新/清理超时任务。

## v1.2

| 变更 | 状态 | 当前实现 |
|---|---|---|
| MSC3442 `prev_content` 移入 `unsigned` | ✅ fixed | `MatrixEvent.prev_content` 只读取 `unsigned.prev_content`；不会 fallback 到废弃顶层字段 |
| MSC2946 Space Hierarchy | ✅ | stable `/v1/rooms/{roomId}/hierarchy` |
| MSC3231 registration-token validity | ✅ fixed | `check_registration_token()` → unauthenticated `GET /v1/register/m.login.registration_token/validity?token=...` |
| MSC3083/3289/3375 restricted rooms | ✅ | join-rule content 不做过时封闭 enum |
| MSC3069 `whoami.is_guest` | ✅ pass-through | `whoami()` 返回 server payload，不裁字段 |
| MSC1772 Spaces / room types | ✅ | Space state/hierarchy + room type pass-through |
| MSC3283 profile capabilities | ✅ legacy-compatible | `m.set_displayname` / `m.set_avatar_url` 后续 v1.16 已 deprecated；现代实现以 MSC4133 `m.profile_fields` 为主，不重新强化旧 capability |
| MSC2732 fallback keys | ✅ | fallback-key lifecycle 已实现 |
| OTK missing-count clarification | ✅ | 后续 v1.17 omission semantics 一并覆盖 |
| AS login / guest server policy | ➖ N/A / server-enforced | 不属于普通 AstrBot Client Adapter 的本地授权逻辑 |

## v1.3

| 变更 | 状态 | 当前实现 |
|---|---|---|
| MSC3567 `/messages` 的 `from` 可省略 | ✅ | `room_messages(from_token=None)` 不发送 `from` |
| MSC2918 refresh tokens | ✅ fixed | password/token login 默认发送 `refresh_token: true`；可关闭；返回 token 持久化并可调用 `/refresh` |
| MSC2674 structured relations | ✅ | `m.relates_to` 原样支持 |
| MSC2675/MSC3666 relation aggregation | ✅ | parser 保留/应用 bundled relation data |
| MSC3787 `knock_restricted` | ✅ | receiver/sender 接受新 join rule |
| MSC3700 Megolm `sender_key/device_id` deprecation | ✅ | 出站默认省略已弃用 `sender_key`/`device_id`（保留 `include_deprecated_metadata=True` 兼容选项）；入站来源绑定使用 session provenance + validated device keys |
| UIA `type` may be omitted | ✅ | OAuth UIA completion 支持 session-only payload |

此前普通 password/token login 虽能保存 refresh token、也实现 `/refresh`，但没有请求 refresh token。现在登录 payload 默认包含 `{"refresh_token": true}`，标准 Matrix refresh 链路真正闭环。

## v1.4

| 变更 | 状态 | 当前实现 |
|---|---|---|
| MSC3786 `.m.rule.room.server_acl` push rule | ✅ API-compatible | push-rule payload 为开放结构 |
| MSC3818 copy room `type` on upgrade | ➖ homeserver behavior | `/upgrade` 不重复模拟 server copy |
| MSC3827 `/publicRooms` room types | ✅ fixed | `room_types: list[str|None]` 一等参数；`None` 包含无 room type 房间 |
| filtered remote `/publicRooms` wire | ✅ fixed | POST 时 `server` 放 query；`filter/limit/since` 放 JSON body |
| MSC2676 `m.replace` edits | ✅ | send/receive/latest replacement validation |
| MSC2285 `m.read.private` / optional fully-read | ✅ | private/thread receipts + optional marker |
| MSC3440 etc. threads | ✅ | `m.thread` send/receive/edit behavior |

过滤远程目录现在使用：

```text
POST /_matrix/client/v3/publicRooms?server=remote.example
```

而不是把 `server` 错误塞进 JSON body。

## v1.5

- ✅ MSC3267 `m.reference` relation。
- ✅ in-room `m.key.verification.request` msgtype 进入 E2EE verification dispatcher。
- ✅ `/refresh` 本地要求非空 `refresh_token`，并发送 required field。
- ✅ stable `device_one_time_keys_count`；后续 omission rule 也已覆盖。

## v1.6

- ✅ MSC3030 `timestamp_to_event()` + `MatrixSender.get_event_at_timestamp()`，校验非负毫秒与 `b/f`。
- ✅ MSC3743 `M_UNRECOGNIZED` / `is_endpoint_unsupported`，不把 `M_NOT_FOUND` 误判 feature absence。
- ✅ MSC3783 SAS MAC v2：HKDF(full Matrix MAC info) → HMAC-SHA256(message) → unpadded Base64。
- ✅ deprecated legacy MAC 只在 backend 提供 `calculate_mac_invalid_base64()` 时兼容，否则 fail closed。

## v1.7

- ✅ bundled `m.replace` aggregation、reactions、async media、intentional mentions、VoIP signaling、media redirect、stable login-token endpoint。
- ➖ Appservice ping N/A。

## v1.8

- ✅ event report endpoint；joined authorization 交给 homeserver 权威判断。
- ✅ reaction/public-room/SAS clarifications 兼容。

## v1.9

- ✅ `m.rule.suppress_edits` helper。
- ✅ Space parent/child `via` 保留并展示。

## v1.10

- ✅ server support discovery、local erasure、recursive relations、`Retry-After`、media captions。

## v1.11

- ✅ Bearer auth、authenticated media、maths、first cross-signing upload no-UIA、`unsigned.membership`。

## v1.12

- ✅ stable `via`、account locking semantics、login-token capability/UIA helper。

## v1.13

- ✅ no outbound reply fallback、`M_USER_SUSPENDED`、room report。

## v1.14

- ✅ user report、remove `server_name` wire、redaction semantics。

## v1.15

- ✅ Room Summary、Rich Room Topics、signed `sender_device_keys` validation、OAuth adapter scope。

## v1.16

- ✅ Extended Profiles/`m.profile_fields`/`m.tz`、state-event metadata、authoritative `state_after`、room-v12 creators、reply/edit semantics。

## v1.17

- ✅ remove legacy mentions、`m.oauth` UIA、resource-limit helper、OTK omission semantics。
- ➖ AS device/user management N/A。

## v1.18

- ✅ OAuth account management/device grant、account moderation、recent emoji、forced forget、`/send` redactions、reporting improvements、animated images。
- ✅ MSC4153 `master_key -> self_signing_key -> device_key` 信任链校验、TOFU master-key 钉扎与 `exclude_insecure_devices`（默认关闭以保持兼容）。

## v1.19

- ✅ Mutual Rooms、`unsigned.replaces_state`、`m.key_backup`、Image Packs、directory order。
- ✅ strict MXC grammar、EncryptedFile validation、`/context` token mapping、SAS commitment clarification。
- ✅ MSC4268 `m.room_key_bundle`（仅导出 `shared_history=true` 会话、AES-256-CTR 加密上传、乱序 `pending_key_bundles` 持久化与进房导入）。

## E2EE 安全边界

- MSC1544：同账号（`0x01/0x02`）与跨用户（`0x00`）QR 验证、in-room 传输与跨用户签名发布已实现；未完成实机 Element 端到端互操作验收。
- MSC4153：`master_key -> self_signing_key -> device_key` 链校验与 TOFU 钉扎已实现；`exclude_insecure_devices` 默认 `False` 兼容旧环境，但已钉扎 `master_key` 发生意外变更时始终阻断并下发 `m.unverified`。
- MSC4268：`m.room_key_bundle` 导出/加密上传/乱序缓存/进房导入已实现，仅包含 `shared_history=true` 会话；未完成实机 Element 端到端互操作验收。
- SAS legacy MAC：没有 libolm-compatible backend 时不生成伪兼容结果，fail closed。
- SAS 验证后端：无可用 DH/SAS backend 时拒绝发起/接受验证（fail closed），不生成伪造公钥或推导密钥。
- 加密附件接收：`image`/`video`/`file`/`audio`/`sticker` 在存在 `file`（或 `thumbnail_file`）时禁止回退下载明文 `url`，解密/下载失败显式提示 `[加密<类型>下载或解密失败：<filename>]`。

## Regression 测试索引

- `tests/unit/test_matrix_v101_stable.py`
- `tests/unit/test_matrix_v101_verification_state_machine.py`
- `tests/unit/test_matrix_v102_stable.py`
- `tests/unit/test_matrix_v103_stable.py`
- `tests/unit/test_matrix_v104_stable.py`
- `tests/unit/test_matrix_v105_stable.py`
- `tests/unit/test_matrix_v106_stable.py`
- `tests/unit/test_matrix_v109_stable.py`
- `tests/unit/test_matrix_v110_stable.py`
- `tests/unit/test_matrix_v111_stable.py`
- `tests/unit/test_matrix_v112_stable.py`
- `tests/unit/test_matrix_v113_stable.py`
- `tests/unit/test_matrix_v114_stable.py`
- `tests/unit/test_matrix_v115_stable.py`
- `tests/unit/test_matrix_v116_stable.py`
- `tests/unit/test_matrix_v116_followup.py`
- `tests/unit/test_matrix_v117_stable.py`
- `tests/unit/test_matrix_v119_stable.py`
- v1.7/v1.8 等行为还由通用 reaction/media/report/edit/E2EE suites 固定。

测试文件存在只表示 protocol semantics 已写成 regression；是否通过完整 suite/CI 以实际运行结果为准，不把“已写测试”表述成“CI 已通过”。