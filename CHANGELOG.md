# 变更日志（Changelog）

本文件格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- 总览新增风险治理工作台。资产详情支持人工绑定与撤销、跨来源快照对比、引用证据复查和安排后续复查。写入沿用角色、强认证与审计。
- 可选 `general.profile = "lite"` 和 `GET /api/capabilities`，默认 full。参阅[升级与回滚](docs/governance.md)。
- Web 控制台访问审计与最小多用户模型：`console_access` 审计覆盖每次已鉴权请求（action/LOA/decision/session），
  `auth_user.role` 引入 viewer/operator/admin 三角色（`role_allows` 白名单与 LOA 是 AND 关系），
  `/api/auth/users|sessions|audit|policy` 管理接口按 admin 门禁；会话绑定 User-Agent、
  IP 漂移触发风险重算与 step-up；新增 `hornworkctl auth user set-role`；
  Q1–Q5 决议与工程规格见 `docs/console-audit-multiusr-{plan,spec}.md`；
  - 升级迁移：`auth.schema_version` 升到 2，`auth_user` 增 `role` 列；升级时提升 id 最小账号
    为引导 admin，新装时空库首个账号自动成为 admin；
  - `/api/export`、`/api/report` 收紧为 `sensitive`（需 LOA3）；静态 Bearer token 仍为
    非用户运维通道，不受角色门禁限制。

### Fixed

- 修复 `FlowTable` 在容量满时因非重入锁导致的确定性死锁（改用 `RLock`）；
- 修复 `verify_chain(limit)` 截取末段后仍从创世块校验、必然误报断链的问题；
- 修复响应审计链"读链头→写库"两步无锁导致的并发断链竞态（Store 层原子追加）；
- 修复认证审计链 `auth_audit` 同款并发断链竞态：`console_access` 走 `BEGIN IMMEDIATE`
  原子追加，读链头→算哈希→落库→推进链头在同一 SQLite 写事务内完成（线程 + 跨进程回归覆盖）；
- 修复静态扫描中单引擎返回脏数据导致整次扫描中断的问题（归一化纳入隔离块）；
- 修复 PyYAML 六十进制端口反推颠倒、`tls_ports()` 处理字符串 `facts_json` 崩溃、
  降级 flow 对 ARP 空 IP 的元组比较类型错误；
- 修复控制面无界请求缓冲、并发统计丢计数、导出路径越界、守护进程控制面启动失败即崩溃；
- 修复无免密 sudo 环境下 `core.sh()` 静默失败（只读命令降级为普通用户执行）；
- 修复 `test_session_step_up_and_action_guard` 在 UTC 02:00–06:00 运行时因
  `unusual_time` 风险加分而误要求人脸的时段敏感问题（测试改用安全时钟并统一 `now`）。

### Changed

- Web 控制台服务重构：`hornwork/web/server.py` 由 1522 行降至 530 行，业务 handler
  按域拆到 `hornwork/web/api/` 的 14 个 mixin；抽出 `errors.py`（C7/软错误/认证状态机
  三态）、`context.py`（WebContext/TTL 缓存/认证引擎双检锁）、`routing.py`（静态路由表）、
  `common.py`（公共工具）。对外接口与路由行为不变，设计说明见 `docs/web-server-refactor.md`；
- Web 控制台启用 HTTP/1.1 keep-alive 并对连接设置 `TCP_NODELAY`，`/healthz` 吞吐实测
  由约 671 req/s 提升到约 1844 req/s（约 2.7 倍）；空闲连接 30 s 自动回收；
- 抽取登录公共口令认证段 `_authenticate_password`，统一两条登录路径的安全逻辑与 rehash 审计；
- 规则目录解析统一到 `engines/_rule_dir.py`，auditd/authlog 的 tail 跟随统一到 `collectors/_tail.py`；
- playbook `rollback` 由未接线的声明改为按条件自动执行（`undo_of` 引用步骤凭据，
  兼容旧式 `action`）；加固 run 状态细化为 `not_executed` / `partially_completed`
  / `partially_failed`，"高危项全部跳过"不再报 `succeeded`；
- 三套 CVSS 分值分档统一到 `cvss.severity`（容错版 `severity_safe` 保留空串兜底语义）；
- CLI 按子命令拆分为 `hornwork/commands/` 与 `hornwork/cli_common/` 模块。

### Planned

- 补充跨发行版的安装与回滚演练脚本；
- 扩展检测规则覆盖率与误报基线；
- 完善 Web 控制台的访问审计与多用户权限模型。

## [0.1.0] - 2026-11-03

首个开源版本。Hornwork 是一个单进程的轻量主机/网络纵深防御平台：
采集 → 归一 → 检测 → 告警 → 工单与响应 → 审计链 → 验证与指标，
全部基于 Python 标准库 + libyara + 外部独立进程（ClamAV / nmap / Lynis 等）。

### Added

- **检测流水线**：异步事件总线（背压、丢弃计数、死信队列）、CanonicalEvent /
  DetectionAlert 规范化模型、SQLite(WAL) 存储层与统一规则加载。
- **静态扫描级联**：自研签名库（哈希 / hex / 正则 / 熵 / 结构）+ YARA 引擎 +
  ClamAV 客户端级联，哈希缓存命中短路，单引擎异常隔离并计入统计。
- **主机检测**：auditd 事件解析与拼装、`/proc` 进程差分、inotify 文件完整性监控、
  认证日志暴力破解跟踪、持久化项检查（隐藏进程 / 无文件 / LD_PRELOAD / 内核模块 /
  cron / systemd / 账号 / SUID）、主机行为规则 JSON DSL、Sigma 子集匹配器。
- **网络检测**：AF_PACKET 抓包 → 协议解码 → 流表与行为跟踪 → 网络规则 DSL
  （SYN 扫描、XMAS/FIN 扫描、ICMP 扫段、SMB 横移、C2 心跳、畸形包、大流量外发、
  IOC 外联）。
- **内存检测**：在线 `maps`/`mem` 扫描与注入判定，离线 AVML → Volatility 3
  互证流程（`malfind`/`pslist` 解析、CSV 互证与降级说明）。
- **情报能力**：IOC 生命周期管理、JSONL / abuse.ch 风格 CSV 导入、去重与保留地址
  过滤、`intel2rule` 自动生成检测规则、STIX 2.1 子集导出/导入。
- **响应与审计链**：工单、playbook 编排（`PB-001`）、动作执行器（隔离文件 /
  取证采集 / 开单 / 恢复 / 结束进程 / 封禁 IP / 隔离主机 / 禁用账号）、
  审批与 `observe`/`dry-run`/`enforce` 三模式、sha256 哈希链审计与校验命令。
- **定期漏洞扫描**：资产台账与计划槽位、时间窗/白名单/并发/磁盘闸门、nmap 端口与
  服务识别、包清单与 CPE/版本归一、NVD/OVAL 离线导入、Debian 与 semver 版本区间
  匹配（CPE + 发行版修正 + 置信度）、快照四态 diff、加权覆盖率、自包含 HTML 报告、
  扫描窗口自扰治理。
- **靶场编排与漏洞档案**：Vulhub 索引与本地/SSH 双后端、compose 补丁与端口规划、
  目录守卫与白名单、TTL 回收与清理、漏洞档案 YAML 模型、CVSS 3.1 计算器、
  档案同步与匹配、复现与证据包采集（`lab_repro`）。
- **认证子系统**：Argon2id（pepper 预变换）口令、自研 RFC 4226/6238 TOTP、
  会话令牌与 step-up、人脸模板可撤销正交变换 + AES-256-GCM 保护、风险评估与
  限流锁定、审计哈希链、`logon`/`logon_fail` 事件接入。
- **加固编排**：`items.yaml` 基线（六类 24 项，唯一事实来源）、资产画像与计划
  （批次/排除理由/sha256/Ed25519 签名）、三段式幂等执行（check → 备份 → apply →
  verify，失败隔离、高危项 systemd-run 定时回滚保险）、回滚、前后客观测量与
  Markdown/JSON 报告；密码学落地：TLS 1.2/1.3 仅 AEAD、自建 CA（ECDSA P-256）、
  Ed25519 签名验签、LUKS2（Argon2id KDF + 双密钥槽）。
- **验证框架**：10 条 ATT&CK 攻击模拟 + 1 条阴性用例、判定器（TP/TN/FP/FN /
  TPR/FPR/MTTD / 覆盖率）、取证文本解析与降级路径、eBPF 缺失时的安全回退。
- **Web 控制台**：标准库 HTTP 单页控制台（默认仅回环 + token 鉴权），提供事件、
  告警、工单、审计链、规则、扫描、靶场、漏洞档案、认证等只读/受控 API。
- **CLI**：`hornworkctl` 覆盖状态、事件、告警、扫描、情报、响应、审计、
  漏洞扫描、靶场、认证等子命令；加固子系统提供独立入口 `hardenctl`。
- **交付工件**：systemd 单元 / timer、auditd 规则、clamd 配置片段、logrotate、
  systemd 模板服务、部署版本锁、安装与自检脚本。
- **测试**：515 个单元测试（unittest），覆盖上述全部子系统；root/auditd/clamd/
  yara 等环境相关用例按条件跳过，跨平台用例在本地开发环境同样可跑。

### Security

- 响应动作默认 `observe`，`enforce` 需显式审批并全程写入审计哈希链；
- Web 控制台默认绑定 `127.0.0.1` 并要求 token，未授权请求返回 401；
- 口令存储使用 Argon2id + pepper，TOTP 明文不落库；
- 外部命令调用使用参数数组，避免 shell 拼接注入；
- 扫描/靶场默认限制在自有资产与回环端口，越界目标在闸门层拒绝。

### Known Limitations

- 部分验证与取证用例需要 root 手工执行，daemon 不主动提权；
- 未安装的第三方引擎（如 testssl.sh / nuclei / lynis）按 `available()=False`
  降级，任务标记 `partial` 并计入未覆盖，不伪造覆盖；
- CVE 数据为离线快照，匹配结果提供置信度而非最终结论；
- 安全漏洞与行为准则举报通过 GitHub Security Advisories 的私密入口提交。
