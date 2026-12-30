# Changelog

## Unreleased

- **全面迁移到新版 AstrBot API**：移除旧版兼容回退，改用 `StatefulPlatform.persist_state`、`WebhookConfig`、新版 `log_webhook_info`、`_record_streaming_send`、`Platform.create_event` 与 `astrbot.api.platform` 公开导入；插件配置 Schema 迁移为 `config.schema.json`，同步更新测试桩与回归测试。

## 0.5.5 - 2026-12-30

- **适配新版 AstrBot 插件/平台 API**：新版本插件平台状态持久化改用 `StatefulPlatform.persist_state`（旧版回退 `astrbot_config`）；统一 Webhook 回调地址改用平台 `webhook_config` / `WebhookConfig` 快照（旧版回退私有 helper）；实现 `Platform.create_event` 以支持 `StarTools.create_event` 等注入消息路径返回 `MatrixPlatformEvent`；流式发送改用新版 `_record_streaming_send()` 统计并遵循原生流式语义；迁移到 `astrbot.api.platform`、`filter.PermissionType` 等公开导入。
- **回归测试**：补充新版 `WebhookConfig` 快照与流式发送统计路径测试，全量单元测试 `576 passed (skipped=1)` 通过。

## 0.5.4 - 2026-12-30

- **修复已安装插件列表重复条目（issue #25）**：将 `MatrixPlugin` 及带装饰器的方法移回根 `main.py`，使类与 handler 的 `__module__` 与 AstrBot 加载路径一致；移除旧的 `@register` 与硬编码版本 `0.3.1`，统一由 `metadata.yaml` 提供元数据，修复与 `metadata.yaml` 0.5.3 条目无法合并的问题。
- **提取公共注册流程**：新增 `adapter/registration.py`，集中提供插件配置初始化、字段元数据、i18n 资源加载与平台适配器加载；插件入口与 `MatrixPlatformAdapter` 注册共用同一套流程，并移除 `initialize_plugin` 中重复的字段元数据读取。
- **AstrBot 版本要求**：AstrBot v3.5.20 起插件注册改为 `Star` 子类自动发现（`__init_subclass__`），v3.5.21 修复注册表处理；插件元数据现使用 v4.30.0 支持的 `category`/`links` 等字段，`astrbot_version` 更新为 `>=4.30.0`。
- **回归测试**：新增 `tests/unit/test_plugin_entrypoint.py`，模拟 AstrBot 注册流程，验证仅登记一条 Star 记录、入口与 handler 模块路径一致、注册版本与 `metadata.yaml` 一致。

## 0.5.3 - 2026-12-29

- **跨用户设备验证对齐与静态安全清理**：跨用户验证支持通告 QR 方式与 `ready_for_qr_scan`，跨用户 SAS MAC 纳入 `master_key` 并在验证 `their_mac` 后再执行 TOFU 钉扎与 `verify_user`；`_handle_start` 增加前置状态守卫并避免覆盖 `their_commitment`；`_device_trusts_master_key` 改为真实 Ed25519 签名校验；移除 `__import__("time")` 与未使用的 `M_KEY_VERIFICATION_CANCEL`（全仓静态核查通过）。
- **代码去重与大规模目录精简**：拆分 `e2ee/verification/utils/session.py` 与 `test_compat_threads.py`；提取公共辅助 `handle_media_event`、`resolve_vodozemac_sas_available`、`_build_sas_mac_content`、HKDF 回退、`_extract_text_repr` 与 `copy_mixin_methods`（消除 128 处 `setattr` 重复循环）；删除废弃 `astrbot_path` 重导出；合并微文件子包并将 178 个单文件包目录拍平为同级 `.py`（跟踪文件 `1,421` → `678`，`.py` `1,333` → `655`，生产代码 `67,529` → `63,190` 行，单文件均低于 `1,000` 行，最大生产文件 `670L`、最大测试文件 `964L`）。
- **代码质量与验证**：清理 `ruff` `PIE790`/`UP041`/`UP017`/`B010`/`B904`/`B905` 与安全 `SIM` 提示；`compileall` 与单元测试 `573 passed (skipped=1)` 通过。

## 0.5.2 - 2026-12-29

- **数据与临时目录规范化**：持久化存储与媒体缓存异常回退统一收口到 `StarTools.get_data_dir("astrbot_plugin_matrix_adapter")`（统一回退 `./data/plugin_data/astrbot_plugin_matrix_adapter`），移除旧路径 `matrix_sticker` 与残留的 `get_astrbot_data_path()` 调用；贴纸 Base64 解码与音乐下载临时缓存切换到 AstrBot 官方 `get_astrbot_temp_path()`（`sender/events/music` 新增 `get_temp_path_fn` 避免重复拼接 `temp/temp`，保留旧 `get_data_path_fn` 兼容参数）。

## 0.5.1 - 2026-12-29

- **插件市场规范化（2026-11-25 规范）**：`metadata.yaml` 修正必填字段名 `description` → `desc`、为 `version` 加引号，并补齐 `short_desc`、`category: platform_adapter`、`tags`、`support_platforms: [matrix]`、`social_link` 与 `links`（`homepage` / `issues` / `documentation`）。
- **Logo 格式修正**：将原本为 AVIF 格式重命名的 `logo.png` 转换为标准 256×256 RGBA PNG。

## 0.5.0 - 2026-12-29

- **Olm 重启恢复与设备隔离（issue #10 / PR #22）**：启动后按需从存储加载 Olm 会话；`device_id` 变更不再删除旧数据而是按设备隔离目录/数据表；OTK / fallback key 先同步落盘再上传并复用未确认批次；修复 Token / OAuth2 刷新、`device_id` 同步与 `soft_logout` 语义；校验 MXID 与 PostgreSQL schema 长度，并按 `(user_id, device_id)` 隔离同步游标。
- **Olm 消息摘要有界化、独立表与硬注销秘密归档**：JSON 后端 `olm_message_hashes` 改为有界单记录（上限 `4096`，FIFO 淘汰，启动严格校验）；SQLite 与 PostgreSQL 新增独立 `olm_message_hashes` 表及 `created_at` 索引，支持 O(1) 查插与过期清理；硬注销换设备时归档并清空用户级 `cross_signing`、`trusted_devices` 与 `extracted_backup_key.bin`。
- **验证状态机加固（PR #18）**：绑定验证事务会话身份、强制前置步骤顺序、拒绝并行/重复事务；无可用 DH/SAS 后端时 fail-closed（移除伪造公钥/推导回退）；收发有效事件刷新超时并在取消时停止超时；对端 MAC 校验前不发送 `done`；改用稳定取消码 `m.invalid_message`。
- **Element E2EE 协议对齐（MSC3700 / MSC4153 / MSC4268 / MSC1544）**：Megolm 出站会话改为同步落盘并默认省略已弃用 `sender_key`/`device_id`（保留 `include_deprecated_metadata=True` 选项）；实现 MSC4153 `master_key -> self_signing_key -> device_key` 信任链校验、TOFU `master_key` 钉扎及 `exclude_insecure_devices`（默认 `False`，已钉扎变更始终阻断并下发 `m.unverified`）；实现 MSC4268 `m.room_key_bundle` 历史密钥包（仅导出 `shared_history=true` 会话、AES-256-CTR 加密上传、乱序 `pending_key_bundles` 持久化与进房导入）；实现 MSC1544 跨用户 QR（mode `0x00`）、房间内 QR 传输与 `user_signing_key` 发布；同步更新 `docs/MSC.md`。
- **优雅停机（PR #23）**：`stop_and_wait()` 改用 `asyncio.wait()` 避免预期 `/sync` 取消跳过资源释放；离线 `presence` 上报增加 1 秒超时。
- **禁止加密房明文回退与附件加密加固（PR #24 及后续对齐）**：移除加密失败/状态不明时的明文回退，房间加密状态改为单事件查询、不可逆缓存并跨重启持久化；`/sync` 健康时流式编辑与普通消息发送跳过重复 REST GET 并在 `timeline.limited` 时失效缓存；加密房间媒体附件改为 AES-256-CTR + SHA-256 密文上传（`file` 对象）；入站 `image`/`video`/`file`/`audio`/`sticker` 在含 `file`（或 `thumbnail_file`）时禁止回退下载明文 `url`，解密/下载失败显式提示；`resend_pending` 增加加密检查与错误脱敏。
- **语音体验与占位符识别加固（issue #19 / issue #20 / PR #21）**：出站语音按 MSC3246 计算 `waveform` 并按 MSC3245 仅对语音消息打 `org.matrix.msc3245.voice`（移除 `msc3245.voice.v2`）；共享多语言语音占位标签与字幕判定策略，隔离引用消息中的语音，保留模糊字幕与下载失败提示。
- **代码与测试重构**：拆分 `e2ee/sessions/key_bundle.py`、`sender/events/common.py` 为模块化包；拆分 `test_matrix_new_spec_compat.py` 及 9 个超 1,000 行测试模块，补充 `test_element_alignment.py` 与 `test_element_alignment_batch2_3.py`；全量 CI 依赖单元测试 `572 passed (skipped=1)`。

## 0.4.1 - 2026-11-12

- **修复出站语音上传崩溃（issue #19）**：`MediaUploadBytesResultMixin` 与 `MediaUploadTransferResultMixin` 的同名 `_consume_upload_result` 因 MRO 遮蔽导致 file 上传路径（语音/文件/视频等所有 `upload_file_path` 调用）按错误签名调用 bytes 版而抛 `TypeError: takes 1 positional argument but 5 were given`；现分别重命名为 `_consume_bytes_upload_result` / `_consume_file_upload_result` 并同步调用点。
- **上传端点符合规范（issue #19）**：首选端点改为规范定义的 `POST /_matrix/media/v3/upload`（Matrix spec content repository 仅定义该上传路由；`/_matrix/client/v1/media/*` 只有 MSC3916 读端点），不合规的 `/_matrix/client/v1/media/upload` 降为 404 兜底，避免每次上传先白传一遍完整 body。
- **修正 404 回退日志**：原日志把「刚失败的端点」写成 `trying fallback endpoint: X`，现改为 `not supported (404): <failed>, falling back to <next>`，避免排查误导。
- **修复入站语音 STT 拼接文件名（issue #20）**：`m.audio` 事件的 `body` 是客户端生成的文件名（如 Element 的 `voice-message-<ts>.ogg`），AstrBot 核心 STT 将转录追加（`+=`）到 `message_str`，导致模型收到 `voice-message-1.ogg你好` 这样的粘连文本。现在当音频成功渲染为 `Record` 且 `body` 非真字幕时，转换阶段将 `message_str` 置空，STT 转录成为唯一正文；下载失败或存在真字幕时保留原值。
- **回归测试**：新增 `tests/unit/test_media_voice_regressions.py`（12 个用例），覆盖上传结果消费的 file/bytes 签名隔离、规范上传端点优先与 404 回退日志、以及 `m.audio` 的 `message_str` 真值表（文件名占位 / 旧式占位 / 真字幕 / 下载失败 / 文本对照）。

## 0.4.0 - 2026-08-28

- **Matrix Client-Server stable v1.1 → v1.19 全链审计**：逐版核对普通 Client Adapter 职责，修正 stable wire、错误码、relations、profile、sync、OAuth/UIA 与 E2EE 语义；server/federation/Application Service-only 项明确标记边界，MSC1544 QR verification、MSC4153、MSC4268 等未完整能力不虚报全支持。
- **Stable protocol CI**：新增 `.github/workflows/stable-protocol-tests.yml`，在 Python 3.11 / 3.12 上执行 protocol-facing `compileall`、全部 `test_matrix_v*.py`（含 follow-up）与共享 `test_matrix_stable_*.py`；当前 PR 最新 workflow 两个 Python job 均通过。
- **MSC2403 敲门房间处理**：`MatrixSyncManager` 新增 `knocked` 房间同步（`/sync` 的 `rooms.knocked`），新增 `on_knock` 回调和 `set_knock_callback` 接口；`MatrixEventProcessorMembers` 新增 `MEMBERSHIP_KNOCK` 分支处理敲门成员事件；`MatrixEventHandler` 新增 `knock_callback` 用于记录待审批敲门。
- **E2EE 关闭竞态修复（H3）**：`decrypt_event` / `encrypt_message` / `respond_to_key_request` 等入口统一增加 `_closing` 守卫，避免关停后访问 `None` 的 `_olm`/`_store` 崩溃。
- **E2EE 设备身份优先（M6）**：`handle_secret_request` 现在优先使用 to-device 元数据中的 `sender_device`（已认证）而非事件内容里的 `requesting_device_id`（未认证），符合纵深防御。
- **E2EE 私有属性访问（L8）**：新增 `CryptoStore.get_megolm_inbound_ids()` 公开访问器，`upload_room_keys` 不再直接读取私有 `_megolm_inbound`。
- **MSC2246 异步媒体上传**：`upload_file` / `upload_file_path` 兼容服务器返回 `upload_id` 的异步上传，自动轮询 `/_matrix/client/v1/media/upload/{uploadId}` 直至 `status == "done"` 并返回 `content_uri`；仍兼容同步返回 `content_uri` 的服务器。
- **Extensible Events 媒体兼容（`m.media`，非 MSC3267）**：发送图片/视频/音频/文件时携带 `m.media` 块（mxc/mimetype/size/width/height/duration），接收时优先使用 legacy `url`/`info`、回退解析 `m.media` 块。MSC3267 的正式含义是 Reference Relations（`m.reference`），相关文档已纠正。
- **MSC3245 Voice Messages v2**：发送音频时同时附加 `org.matrix.msc3245.voice.v2` 标记（与 v1 并存）。
- **远程房间加入 stable `via`（MSC4156 / MSC4213）**：`join_room` / `knock_room` 网络请求使用 repeated `via` query；旧 `server_name` 仅保留为 Python source-compatible deprecated alias，不再出现在 stable wire。
- **MSC4145 消息列内编辑**：编辑消息列内消息时，编辑事件自动携带 `m.thread` 关系（`edit_message` / `edit_message_encrypted` / `edit_message_plain` 新增 `thread_root` 参数），流式编辑也同步传递线程上下文，确保编辑聚合在消息列内而非落到房间时间线。
- **MSC3026 忙绿状态**：新增 `PRESENCE_BUSY` 常量，`set_presence("busy")` 可设置忙绿状态。
- **MSC3874 —— 同步过滤器链路**：`MatrixSyncManager` 构造时可选传入 `filter_id`，传递至 `client.sync(filter_id=...)` 以过滤 `/sync` 返回的 room/event 类型。
- **修复 `m.replace` 编辑事件处理**：编辑事件现在会获取被替换消息，并以 `[quote] -> [new_text]` 的形式送入 AstrBot；同时保留 `m.new_content` 规范化和 `* ` 前缀清理。
- 修复了开启会话隔离下的发送

## 0.3.9 - 2026-07-29

- 修复 `matrix_send_typing` 布尔状态覆盖 AstrBot 4.26+ 同名 `send_typing()` 生命周期方法、导致 LLM 请求前报 `TypeError: 'bool' object is not callable` 的问题；现在同时正确实现请求前开启和请求后清除 typing 的平台钩子。
- 修复开启流式回复时不发送「正在输入」状态的问题：`send_streaming()` 现在在消费生成器期间声明 typing，并因 Matrix typing 约 5 秒过期而按固定间隔续期，生成结束或抛异常时都会显式清除。
- 新增插件级开关 `matrix_send_typing`（默认关闭）与 `matrix_send_read_receipt`（默认开启）。注意 `matrix_send_typing` 默认关闭后，原先无条件发送 typing 的主动发送路径（`send_by_session`）也会一并停止发送，需要时请显式开启。
- 改造 LLM 工具 `matrix_react_to_event`：入参改为 `message_content` + `reaction` + 可选 `time`（Unix 秒/毫秒或 ISO-8601）。按锚点时间查找最近消息，优先全文匹配，再回落到包含匹配；`time` 省略时默认使用工具触发时间/入站消息时间。
- Reaction key 支持短码解析：可自动把 emoji 短码转成 Unicode，并暴露 `MatrixUtils.register_reaction_key_resolver()` / `resolve_reaction_key()` 供 `astrbot_plugin_matrix_sticker` 注入 shortcode→`mxc://` 解析。
- 新增 `MessageOverrideMixin`：`MatrixHTTPClient` 现在在 `send_message` / `get_event` / `room_messages` 前后提供统一钩子，支持改写 content、短路命中缓存与旁路埋点；可运行时 `register_message_hook()` 注册，也可子类覆写。钩子异常会被吞掉并告警，不影响消息收发。
- 移除接收消息时把 `!` 前缀自动改写为 `/` 的行为；`!` 开头的文本现在原样传给上层。
- 新增插件级开关 `matrix_adaptive_thread_reply`（回复自适应，默认开启）：唤醒机器人的消息位于消息列（Thread）内时，普通回复与流式回复都会留在同一消息列，而不是回落到房间时间线。该开关只跟随已有消息列，不会新建消息列（新建仍由 `matrix_enable_threading` 控制）。
- 补齐 Matrix Client-Server v1.19 所需能力：新增 stable `GET /_matrix/client/v1/mutual_rooms`、`m.key_backup` 账户偏好、`unsigned.replaces_state` 访问和 stable `m.room.image_pack` / `m.image_pack.rooms` 同步。
- E2EE 现在按房间历史可见性在 `m.room_key` 与 Key Backup 中保留 `shared_history`；共享类别变化、新成员遇到不可共享会话或成员离开时会安全轮换 Megolm，避免泄露旧密钥或后续消息。
- E2EE 补齐 Matrix v1.19 与最新 unstable 澄清要求：严格验证 Olm 明文和 `sender_device_keys`、设备/一次性密钥签名、fallback key 使用状态、Megolm 低索引替换与重放检测，并按时间、消息数、成员和设备变化轮换出站会话。
- 房间密钥与秘密共享现在只接受已验证的同账号设备，正确维护 `m.forwarded_room_key` 转发链和 `withheld`，拒绝未加密 room key，支持同批请求取消、`m.no_olm` 去重及一小时 Olm 恢复限流。
- OAuth2 发现显式跟随 `/.well-known/matrix/client` 的 30x 跳转；Matrix API 访问令牌继续只通过 `Authorization: Bearer` 头发送，不依赖已移除的查询参数方式。
- 修正 SAS `m.key.verification.accept` commitment 校验：由 start 发送方校验响应方公钥，使用完整 start content 的 canonical JSON 和无填充 Base64。
- 移除 `matrix_enable_live_messages` 总开关；流式输出由独立的 `send_streaming()` 接口自动使用 MSC4357，普通 `send()` 不受影响，仅在房间状态明确设置 `enabled: false` 时退化。
- MSC4357 Live Messages 现在遵循 `org.matrix.msc4357.live_messaging` 房间状态的显式禁用值，默认按提案建议每 2 秒合并更新（可配置），流式 Markdown 会同步更新 HTML fallback，并在开启消息串时保留初始 `m.thread` 关系。
- 开启 `matrix_use_notice` 时，`MatrixSender` 默认发送、At/联系人/分享/音乐等文本 fallback 现在都会继承适配器配置；Live Messages 的未加密 `m.replace` 编辑也会在外层与 `m.new_content` 中继续使用 `m.notice`，不再回落为 `m.text`。
- 关闭 AstrBot「回复时引用发送人消息」但开启 Matrix 消息串时，线程关系现在使用 `is_falling_back: true`，不再渲染成显式引用或额外 @ 原发送人。
- 接收普通 Markdown/HTML 引用块时不再当作 Matrix reply fallback 删除；只有声明了 `m.in_reply_to` 或线程关系的事件才会剥离引用 fallback。
- 提取硬编码字符串为常量：成员关系值（`MEMBERSHIP_LEAVE`/`BAN`/`KNOCK`）、关系类型（`REL_TYPE_REFERENCE`/`ANNOTATION`）、内容键名（`CONTENT_KEY_RELATES_TO`/`NEW_CONTENT`/`IN_REPLY_TO`/`FULLY_READ`/`READ_RECEIPT`）统一归入 `constants.py`。
- 替换 10 个源文件中的硬编码协议字符串为常量引用。
- 消除 `_extract_text_repr` 在 3 个文件中的重复定义，提取到 `utils/utils.py`。

## 0.3.8 - 2026-07-19

- 修复同账号其他设备请求房间密钥时，因双方尚无 Olm 会话而不回复的问题；现在会按需声明一次性密钥、建立 Olm 会话并加密发送 `m.forwarded_room_key`，拒绝或缺少密钥时返回 `m.room_key.withheld`。
- 缺失房间密钥的请求现在会复用 request ID、5 秒节流重试，并在成功导入密钥后发送取消请求；主动交换开启且间隔为 `0` 时采用 30 秒周期，关闭且间隔为 `0` 时保持 lazyload 模式，在加密发送或发现用户新设备时按需交换。

## 0.3.7 - 2026-07-19
- 撤回事件不再把目标 event ID 暴露在 `[消息已撤回：...]` 文本中，现在会转换为 AstrBot `Reply` 引用组件指向被撤回的消息。
- 新增 LLM 工具 `matrix_react_to_event` 与公共接口 `MatrixUtils.send_reaction()`，支持 LLM 或其他插件主动为当前/指定 Matrix 事件发送 Reaction。
- 将按规则自动 React 的预回应逻辑拆分到独立插件 `astrbot_plugin_matrix_rule_react`，Matrix 适配器不再承载该配置和触发逻辑。
- 修复 AstrBot 开启回复分段时，首段之后的消息逃逸出 Matrix 消息串的问题；同时在关闭全局引用、开启 `matrix_enable_threading` 时，使用入站事件作为线程回复目标。
- 新增 Live 通话事件适配：VoIP（1 对 1）和 MatrixRTC（群组 Live）通话事件现在可以通过配置呈现为系统提示消息。
  - 新增配置项：`matrix_enable_call_events`（总开关）、`matrix_call_include_1to1`（1 对 1 通话）、`matrix_call_include_group`（群组通话）、`matrix_call_include_ringing`（来电响铃）、`matrix_call_suppress_signalling`（抑制底层信令）。
  - 支持 VoIP 生命周期事件（m.call.invite/answer/hangup/reject/transfer 等）渲染为可读文本。
  - 支持 MatrixRTC 群组通话状态（m.call.member）渲染，包括成员加入/离开通话。
  - 支持来电响铃通知（MSC4075 m.call.notify）。
  - 底层信令事件（candidates/negotiate/select_answer/sdp_stream_metadata_changed 等）默认抑制，可通过配置启用。
  - 通话事件不会触发 LLM 回复，仅作为状态可视化提示。
- 现在在脱 html 包装会尝试合并连续的 plain 了
- 现在可以设置 React，但是似乎并没有什么用处？
- 添加了未并入主线的 MSC4357
- 修复 `m.room.redaction` 同步事件被跳过的问题，撤回事件现在会按 `[消息已撤回...]` 文本进入接收链路。
- 房间头像、权限、加入规则和历史可见性状态变更现在也会进入系统消息链路，不再只持久化状态。
- 房间 guest_access / canonical_alias / pinned_events 状态变更现在也会进入系统消息链路并渲染为可读文本。
- `m.room.aliases` 与 `m.space.child` / `m.space.parent` 状态变更现在也会渲染为系统消息；Space 子/父房间状态收到空 content 时会同步从本地缓存移除。
- `m.room.create` / `m.room.server_acl` / `m.room.third_party_invite` 状态变更现在会进入系统消息链路；第三方邀请状态收到空 content 时会从本地缓存移除。
- Matrix client 新增 `get_room_pinned_events()` / `set_room_pinned_events()` / `pin_room_event()` / `unpin_room_event()`，`MatrixSender` 同步提供 `get_pinned_messages()` / `pin_message()` / `unpin_message()` 等入口，补齐房间置顶事件的读写与增删辅助能力。
- `MatrixSender` 新增 `report_message()` / `get_message_context()` / `get_message_relations()` / `set_read_markers()`，补齐举报、上下文、关系和 read marker 管理入口。
- `MatrixSender` 新增 create room/DM、join/leave/forget、历史分页、房间状态读写、事件搜索、knock/upgrade/hierarchy 等房间生命周期与查询入口，插件侧不再需要绕到裸 client。
- `MatrixSender` 新增邀请、踢出、封禁/解封、power level 调整和管理员/版主查询入口，复用底层 Matrix client 的房间成员管理能力。
- `MatrixSender` 新增房间名称、主题、头像、加入规则、历史可见性、访客访问、canonical alias、目录可见性、publicRooms 与 alias 创建/解析/删除/查询入口。
- 修复 `org.matrix.msc4357.live_messaging` unstable 房间状态被前置过滤挡掉的问题，初始状态与时间线状态都会更新房间 live-message 能力。
- 修复 `send_live_location_beacon_info()` 发送端：`m.beacon_info` 现在按 Matrix 要求写入以 bot MXID 为 `state_key` 的房间状态事件，而不是普通 timeline 事件。
- 修复多个 Client-Server API endpoint 的路径段编码：room alias、event id、state_key、txn_id、device_id、tag、profile/user id 等包含 `#`、`/`、`:` 时不再破坏请求路径。
- Key Backup、Push Rules、Filter、Third-party、Media 下载/缩略图等 endpoint 也统一补齐路径段编码；Key Backup 的 `version` 改走 query params。
- E2EE Key Backup 上传/恢复流程改为复用 Matrix client 的 room key backup API，避免绕过统一路径编码和 query 参数处理。
- E2EE 设备签名状态查询和 Key Backup 版本创建/读取继续收敛到 Matrix client mixin 方法，减少散落的裸 endpoint 调用。
- `m.room.member` 状态事件现在保留 `state_key` 并渲染加入、离开、邀请、封禁、敲门和资料变化，不再产生空的系统消息。
- 发送 At / Contact / Share 的 HTML fallback 时会转义 display/title/content/url，并对 matrix.to MXID path 做编码，避免特殊字符破坏 formatted_body。
- 回复 fallback 的 matrix.to 链接现在会对 room/event/sender 做路径编码并转义展示文本；接收端也能解析 percent-encoded matrix.to 提及与回复事件 ID。
- 接收端解析 matrix.to 回复/提及时会忽略 `?via=` 等查询参数，避免污染事件 ID 或 MXID。
- 接收端解析 HTML `formatted_body` 时支持单引号属性里的 matrix.to / data-mxid 链接，避免合法 HTML 提及或回复 fallback 被漏识别。
- 加密消息解密后会重新走事件解析，修复 E2EE 房间中编辑/线程/live-message 最终更新没有套用 `m.new_content` 和 cleartext `m.relates_to` 的问题。
- 加密回复/线程/流式编辑发送时会把 `m.relates_to` 同步保留在 `m.room.encrypted` 外层，便于 Matrix 客户端与服务端聚合回复、线程和编辑关系。
- `send_to_device()` 现在复用统一 `_request()` 发送，保留 payload 归一化与诊断日志，同时继承统一鉴权、重试和 Matrix 错误处理。
- OAuth2 / SSO 统一 Webhook 回调现在支持 `query_params`、`rel_url.query` 和多值参数，并且会先校验 state 再处理 error/code/token，降低错误回调串扰风险。
- 媒体配置读取现在复用统一 `_request()`；MXC 下载/缩略图解析会剥离 query/fragment 后再编码 server/media path，兼容带本地提示参数的 `mxc://` 引用。
- 缩略图下载现在和普通媒体下载一样支持 429/5xx/network retry，并复用内存上限读取逻辑，避免大缩略图响应直接无界读入内存。
- 接收 `m.notice` 时保留原文本但禁用 `!` 到 `/` 的命令改写，并且转换/归档后不进入 `handle_msg` 自动分发，降低 bot notice 被误触发为回复或命令的风险。
- 接收 `m.emote` 动作消息时会渲染为 `* sender action`，并禁用 `!` 到 `/` 的命令改写，避免动作消息被误当作命令。
- 补全 MSC 支持：
  - **MSC2867 标记房间未读**：`MatrixSender.mark_room_unread(room_id, unread)`，同时写入稳定 `m.marked_unread` 与旧版 `com.famedly.marked_unread`
  - **MSC4140 可取消的延迟事件**：新增 `DelayedEventsMixin`，提供 `send_delayed_message` / `cancel_delayed_message` / `fire_delayed_message` / `restart_delayed_message` / `list_delayed_messages`
  - **MSC4144 Per-Message Profiles**：`MatrixSender.send_with_per_message_profile()`，单条消息携带 displayname/avatar_url（同时附带稳定 `m.per_message_profile` 与 unstable `com.beeper.per_message_profile`）
  - **MSC3489 Live Location 实时位置**：`MatrixSender.send_live_location_beacon_info()` / `send_live_location_beacon()` 发送 beacon_info/beacon；receiver 识别 `m.beacon` / `m.beacon_info` / `org.matrix.msc3672.*` 并渲染为文本
  - **MSC4133 扩展用户档案字段**：`get_extended_profile` / `set_extended_profile_field` / `delete_extended_profile_field`，无支持时自动回退至 stable `/profile`

## 0.3.6
- 现在重新登陆会更换设备 ID 了，这可能会减少很多问题
- 迁移到统一 webhook 作为登录回调
- 现在看起来同账号的其他设备可以信任自己了
- 现在同账户的其他登录设备可以正确获取 bot 的密钥了
- 为脱水密钥恢复添加了解密
- 参照上游移除了旧的类型
- 向上游反馈了 patch (请升级到新版以完成主动回复与会话隔离功能的修复)

## 0.3.5

- compat: OAuth2 discovery 现在优先使用 `/_matrix/client/v1/auth_metadata`，默认请求 stable Matrix API / device scopes。
- compat: 对话投票默认切换到稳定版 `m.poll.start` / `m.poll`，同时保留 MSC3381 兼容参数。
- compat: E2EE 密钥恢复补强 `m.dehydrated_device` / `org.matrix.msc2697.dehydrated_device` 双栈 fallback。
- refactor: centralize device ID masking, optimize message handler lookup, and extract room state persistence logic.
- 现在提供 SSO 二维码生成支持
- 补全俄语翻译

## 0.3.4
- 修复之前重构破坏的 E2EE 内部属性
- 修改手动批准 accept device 工作方式，先接受握手再控制是否接受 SAS 验证码 (但是似乎密钥交换依旧懒惰)

## 0.3.3

- 修复 _HashingFileReader 与 IOBase 的兼容性
- 修复嗅探 AVIF

## 0.3.2

- 优化多媒体接收缓存：下载任务按 `mxc://` 并发去重，避免同一资源重复下载。
- 优化多媒体缓存命中：缓存路径优先复用已存在文件，减少重复落盘与重复文件。
- 优化多媒体 I/O：媒体读写改为异步线程执行，降低大文件对事件循环的阻塞。
- 优化多媒体上传：短时间内相同媒体内容复用上传结果，减少重复上传。
- 新增媒体自动下载大小上限配置 `matrix_media_auto_download_max_bytes`，超限时跳过自动下载并尽量回退到 URL。
- 增强媒体上传/下载稳健性：增加 429/5xx 与网络错误重试退避；缩略图回退仅在图片下载时启用。
- 新增按媒体类型自动下载开关（image/video/audio/file/sticker）。
- 优化媒体传输内存占用：音频/视频/文件/音乐/贴纸优先使用路径流式上传，图片在未触发压缩时走流式上传。
- 增加运行期定时媒体缓存 GC（启动后每 6 小时检查一次）。
- 扩展引用消息媒体处理：支持图片/视频/音频/文件引用的下载与回退展示。
- 统一 `matrix_media_cache_gc_days` 默认值为 `30`（配置 schema 与运行时一致）。
- 新增媒体下载治理配置：`matrix_media_download_concurrency` 与 `matrix_media_download_min_interval_ms`，支持按媒体源并发控制与请求节流。
- 新增媒体缓存索引持久化：`matrix_media_cache_index_persist`，使用 SQLite 保存缓存索引，重启后可快速命中。
- 新增媒体上传安全校验：扩展名黑名单与 MIME 规则白名单，上传前校验声明 MIME / 扩展名 / 文件签名一致性。
- `matrix_media_upload_blocked_extensions` 与 `matrix_media_upload_allowed_mime_rules` 改为 `list` 配置类型（兼容旧字符串格式）。
- 启动时增加媒体缓存索引自愈：自动回填缺失索引并移除失效索引项。
- 优化路径上传 I/O：去除上传前整文件预哈希，改为上传流中实时哈希，减少双重读盘。
- 下调媒体下载相关重试/回退日志级别，降低高频场景日志噪音。
- 新增媒体下载熔断与分级退避：按媒体源统计连续失败，触发冷却窗口并指数退避，降低异常期间请求风暴。
- 移除了内置表情短码转换功能
- 移除了内置 sticker 同步功能

## 0.3.1

- 总之修了 i18n
- 添加了示例视频
- 提供了更多种的存储后端格式，pgsql 未测试
- 添加了内置表情短码转换功能

## 0.3.0

- 使用中发现提供模拟流式的方法有很大问题，故移除
- Astrbot 主程序似乎移除了 i18n 的 fallback，导致渲染时直接渲染为主键 (未硬编码进入 dashboard/src/i18n/locales/**/features/config-metadata.json)
- 优化了密钥恢复流程
- metadata 现在注入 CONFIG_METADATA_3，但是 i18n 好像没有做动态方案的说

## 0.2.9

- 对话投票将优先使用 msc3381

## 0.2.8 及之前
- Added `matrix_force_message_type=stalk` to archive incoming messages to per-room JSONL files under `store_path/stalk_archive/`.
- In `stalk` mode, messages are recorded but not dispatched to AstrBot handlers.
- Extended message type forcing to support `stalk` alongside `auto`/`private`/`group`.
- Added Matrix poll sending via `MatrixSender.send_poll` and `Poll` message component.
- Switched media config/download/thumbnail/preview to authenticated media endpoints (`/_matrix/client/v1/media/*`) per the latest spec, removing deprecated `/_matrix/media/*` fallbacks.
- Replaced room `initial_sync` with `/sync` + room filter to match the latest spec.
- Added automatic SSO fallback when OAuth2 auto-discovery is unavailable but `m.login.sso` is supported.
- Sticker index/cache are global; per-account availability stored separately. Sticker cache is now organized by room/pack name.
- Sticker list/search now auto-filters to the account's available sticker IDs.
- Added v1.17-compliant media message handling: encrypted file decryption for media/stickers, media captions parsing, and filename fields for image/audio/video sends.
- Added full room state handling for m.room.* state events (name/topic/avatar/join_rules/power_levels/history_visibility and more), persisted per-room.
- Added support for redaction events and room state storage for third-party invites and space parent/child events.
- Explicitly skip m.call.* VoIP events (unsupported by AstrBot framework).
