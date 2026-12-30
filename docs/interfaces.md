# Hornwork 接口与数据模型（interfaces）

> 对应 `docs/CONTRACT.md` 的可读版说明。**契约文件是唯一接口依据**；本文档用于说明当前
> 实现（`hornwork/` 包、`config.toml`、CLI、控制面 socket、Web API）的字段与方法。
> 时间统一 UTC ISO8601（毫秒 + `Z`）；中文注释/文档字符串，代码标识符英文。

## 0. 总体架构与数据流

```text
采集层 collectors/ ──emit_event──▶ Bus("events.<layer>") ──▶ 主机检测 hostrules / sigma
        │                                                     │
        └─emit_alert─▶ Bus("alerts.raw") ──▶ daemon 落库/去重/工单联动
静态扫描 engines/ (sigdb→yara→clamav 级联) ──scan_result──▶ store
网络层 netcap → netdecode → FlowTable/Tracker → NetRuleSet ──hit──▶ alert
控制面 ctl.sock (JSON-RPC) ◀── hornworkctl CLI ──▶ daemon
Web 控制台 ──进程内 store──▶ SQLite
```

- 事件总线 topic：`events.<source_layer>`，`source_layer ∈ {host, net, memory, static, scan}`；
- 告警总线 topic：`alerts.raw`；
- 落库：`event` 表 + `alert` 表 + `scan_result` / `case_` / `action_audit` 等；
- Web 与 daemon 同进程，直接持有 `Store`（不经过控制面 socket）。

## 1. CanonicalEvent（schema v1.0）

必填：`schema_version / event_id / ts / source_layer / source_product / event_type / host.host_id`。

| 字段 | 类型 | 说明 |
|---|---|---|
| `event_id` | string(UUIDv4) | 事件唯一 ID，消费方按此幂等 |
| `ts` | string | UTC ISO8601，如 `2026-10-26T12:00:00.123Z` |
| `source_layer` | enum | `host / net / memory / static / scan` |
| `source_product` | string | 采集器名，如 `hornwork-auditd`、`hornwork-fim` |
| `event_type` | enum | 见下表 |
| `host` | object | `host_id / hostname / os` |
| `process` | object | `pid / ppid / image / cmdline / sha256 / uid / parent_image` |
| `file` | object | `path / sha256 / size / action / mode_exec` |
| `network` | object | `src_ip / src_port / dst_ip / dst_port / proto / domain / direction` |
| `user` | object | `name / uid / gid / src_ip / action` |
| `rule` | object | `id / name / engine / version / level / mitre[]` |
| `raw` | object | 采集器私有字段（`collector / audit_id / snapshot_seq` 等） |

`event_type` 取值（`hornwork.schema.EVENT_TYPES`）：

```text
process_create  process_exit  file_create  file_modify  file_delete
net_connect     dns_query     logon        logon_fail   account_create
persist_item    memory_scan   scan_result  alert        net_flow
lab_action      vuln_finding
scan_task       scan_finding  scan_window
```

> 子系统的扩展事件（`lab_action` / `vuln_finding` / `scan_task` / `scan_finding` /
> `scan_window`）复用同一事件模型与同一条总线，不另建消息通道。

## 2. DetectionAlert（schema v1.0）

在事件基础上扩展：`alert_id / rule{id,name,engine,version,level} / confidence /
mitre{tactics,techniques} / entity{host_id,src_ip,dst_ip,...} / dedup_key /
evidence[] / intel{} / contrib{first_hit,also,cost_ms} / status`。

- `level`：1–15，`schema.severity_label()` 映射为 `critical/high/medium/low/info`；
- `dedup_key = sha256(rule_id|host_id|src_ip|dst_ip|dst_port|scheme|pid|extra)[:32]`；
- `status`：`open / ack / closed`（告警侧）；工单状态机见 §8；
- 告警由 `schema.new_alert(rule, event=..., evidence=...)` 构造，规则来源可以是
  `netrules / hostrules / sigma / sigdb / yara / clamav / intel / memscan / authlog`。

示例：

```json
{
  "alert_id": "8c1e...",
  "ts": "2026-10-26T10:00:05.120Z",
  "rule": {"id": "H-0001", "name": "临时目录出现可执行文件落地", "engine": "hostrules",
           "version": "1.0", "level": 9, "mitre": ["T1105"]},
  "level": 9,
  "technique": "T1105",
  "entity": {"host_id": "lab-host", "src_ip": null, "dst_ip": null},
  "dedup_key": "…",
  "evidence": [{"file.path": "/tmp/hornwork-demo-eicar.com"}],
  "status": "open"
}
```

## 3. 规则命中 Hit

引擎统一返回 `list[dict]`，由 `hornwork.engines.base.make_hit()` 构造：

```python
make_hit(engine, rule_id, name, score, meta=None, evidence=None) -> dict
```

| 字段 | 说明 |
|---|---|
| `engine` | `sigdb / yara / clamav / hostrules / sigma / netrules / intel / memscan` |
| `rule_id` | 规则 ID（YARA 规则名、N-xxxx、H-xxxx、Sigma uuid、哈希名…） |
| `name` | 人类可读规则名 |
| `score` | 0–100，`cascade` 用其判定 verdict（≥80 malicious，≥50 suspicious） |
| `meta` | 规则元数据（`attack/severity/msg/evidence` 等） |
| `evidence` | 命中证据（offset、路径、`matched`、窗口计数等） |

分值约定（文档 §4.1.2）：hash 100 / hex 80 / 结构 70 / regex 60 / 熵 40；
YARA 取 `meta.severity`（整数）；网络规则 `severity*10`；主机规则 `min(level*10,100)`。

## 4. 存储层 `hornwork.store.Store`

SQLite WAL，单写多读。主要方法（完整见 `docs/CONTRACT.md` §1）：

| 分组 | 方法 |
|---|---|
| 事件 | `insert_event` / `query_events` / `count_events` |
| 告警 | `insert_alert` / `query_alerts` / `alerts_in_window` / `count_alerts` / `set_alert_status` |
| 扫描 | `insert_scan_result` / `scan_by_sha` / `recent_scans` / `get_hash_cache` / `set_hash_cache` |
| 引擎 | `engine_contribution` / `engine_stat_add` / `engine_stats` |
| Sigma | `sigma_stat_inc` / `sigma_stat_hit` / `sigma_stats` |
| 情报 | `ioc_upsert` / `ioc_list` / `ioc_values` / `ioc_set_status` / `ioc_aging` |
| 基线 | `baseline_upsert` / `baseline_get` / `baseline_all` |
| 工单 | `insert_case` / `update_case` / `get_case` / `list_cases` |
| 审计链 | `audit_append` / `audit_last` / `audit_rows` |
| 验证 | `insert_validation` / `validation_rows` / `latest_run_id` |
| 内存 | `insert_mem_hits` / `query_mem_hits` / `insert_mem_scan` |
| 运维 | `counts` / `prune` / `db_size_bytes` / `dlq_add` / `dlq_count` / `set_meta` / `get_meta` |

常用表：`event / alert / scan_result / hash_cache / engine_stat / ioc / baseline /
case_ / action_audit / validation / mem_hits / mem_scan / meta / dlq / sigma_stat`。

> 同一数据库还承载扫描子系统（`asset / scan_plan / scan_task / scan_finding` 等，见
> `hornwork/scan/store.py`）与认证子系统（`auth_user / auth_credential / auth_session /
> bio_template / auth_audit / auth_policy / trusted_device`，见 `hornwork/auth/db.py`）的表。

## 5. 控制面（Unix socket JSON-RPC）

- 路径：`/run/hornwork/ctl.sock`（0660 hornwork:adm），一行 JSON 请求、一行 JSON 响应；
- 客户端：`hornwork.client.CtlClient`；daemon 持有的常驻能力（查询/扫描/内存/规则/情报/
  工单/响应/验证/取证/运维）经此调用，daemon 未运行时只读命令回退直读 SQLite；
- `scan`（定期漏洞扫描）、`asset`、`lab`、`vuln`、`auth` 等子系统的命令**不经过控制面**，
  在 CLI 进程内直接读写同一个 `hornwork.db`。

| method | 参数 | 返回 |
|---|---|---|
| `status` | — | 版本/pid/主机/事件告警计数/采集器状态/总线/Web/Sigma |
| `events.query` | `{type,since,limit,layer}` | `{events:[...]}` |
| `alerts.query` | `{level,technique,since,limit}` | `{alerts:[...]}` |
| `scan.file` | `{path,deep}` | 级联扫描结果 |
| `mem.scan` | `{pid,snapshot}` | 内存扫描结果 |
| `mem.verify` | `{snapshot}` | 快照复核结果 |
| `rules.reload` | — | 各引擎/规则源重载结果 |
| `intel.import` | `{path}` | 导入条数统计 |
| `intel.build` | `{bundle}` | 生成规则包路径与统计 |
| `intel.list` | `{type,limit}` | IOC 列表 |
| `case.create` | `{alert_id}` | 新工单 |
| `case.list` | `{status,limit}` | 工单列表 |
| `case.update` | `{case_id,status,verdict}` | 工单更新结果 |
| `respond.run` | `{case_id,playbook,mode}` | playbook 执行结果 |
| `verify.run` | `{suite,execute}` | 验证报告 dict（含 metrics） |
| `audit.verify` | — | `{ok,rows,broken_seq}` |
| `forensics.collect/analyze/compare` | `{...}` | 路线 B 结果 |
| `export` | `{format,out,limit}` | 导出文件路径 |
| `prune` | `{days}` | 清理行数 |
| `engine.stats` | `{days}` | 引擎贡献统计 |
| `sigma.stats` | — | Sigma 加载/支持/命中统计 |
| `scan.window_refresh` | — | 立即刷新扫描窗口缓存（扫描器发 `scan_window` 事件后调用） |

错误体（文档 C7）：`{"code","message","retryable","detail"}`。

## 6. CLI `hornworkctl`

安装：`scripts/setup.sh` 生成 `/usr/local/bin/hornworkctl`（venv 启动器，无需 pip install -e）。

| 命令 | 说明 |
|---|---|
| `hornworkctl status` | 运行状态（daemon 未运行则打印 DB 只读统计） |
| `hornworkctl events [--type T] [--layer L] [--since 10m] [--limit 20]` | 事件查询 |
| `hornworkctl alerts [--level N] [--technique T] [--since 24h] [--limit 20]` | 告警查询 |
| `hornworkctl scan file <path> [--deep]` | 文件级联扫描（daemon 不在线时离线扫描；旧写法 `scan <path>` 自动补 `file`） |
| `hornworkctl mem scan --pid N [--snapshot]` | 在线内存扫描 |
| `hornworkctl mem verify --snapshot DIR` | 快照复核 |
| `hornworkctl rules reload` / `rules list` | 热加载 / 展示规则数量 |
| `hornworkctl intel import <path>` / `intel build --bundle ID` / `intel list` | 情报导入/生成规则包/列表 |
| `hornworkctl case list [--status S]` / `case show ID` / `case create --alert ID` | 工单 |
| `hornworkctl respond --case ID [--playbook PB-001] [--mode observe\|dry-run\|enforce]` | 响应编排 |
| `hornworkctl verify run [--suite baseline] [--no-execute]` | 验证套件 |
| `hornworkctl audit verify` | 审计链完整性 |
| `hornworkctl forensics collect\|analyze\|compare` | 整机内存取证（路线 B） |
| `hornworkctl export [--format md\|jsonl] [--out DIR] [--limit N]` | 导出报告 |
| `hornworkctl prune [--days 30]` | 数据清理 |
| `hornworkctl scan plan\|run\|status\|findings\|finding set\|diff\|coverage\|report\|snapshot\|cve\|retry\|cancel` | 定期漏洞扫描子系统 |
| `hornworkctl asset add\|list\|show\|enable\|disable` | 资产台账 |
| `hornworkctl lab index\|list\|up\|down\|status\|logs\|isolate` | 靶场编排 |
| `hornworkctl vuln record add\|sync`、`vuln list\|show\|match\|report` | 漏洞档案库 |
| `hornworkctl auth …` | 认证子系统（依赖安装后可用；子命令见 `hornwork/auth/cli.py`） |

全局参数：`-c/--config`、`--socket`、`--json`、`--timeout`、`--version`。

## 7. Web API（127.0.0.1:8787，Bearer token）

- 鉴权：`Authorization: Bearer <token>`；token 取 `config.toml [web].token` 或环境变量
  `HORNWORK_TOKEN`（`/etc/hornwork/env`，由 setup.sh 生成）；
- `/healthz` 与静态页面不需要 token；`/api/*`、`/metrics` 需要（token 为空时只允许本机）。

| 路由 | 方法 | 用途 |
|---|---|---|
| `/healthz` | GET | 健康检查（版本/uptime/采集器/鉴权开关） |
| `/metrics` | GET | Prometheus 文本指标 |
| `/api/overview` | GET | 概览计数 |
| `/api/events` | GET | `type/since/limit` 过滤 |
| `/api/alerts` | GET | `level/technique/since/limit` 过滤 |
| `/api/rules` | GET/POST | 规则列表 / 记录热加载请求（实际重载用 `hornworkctl rules reload`） |
| `/api/intel` | GET/POST | IOC 列表 / 导入 |
| `/api/cases` | GET/POST | 工单列表 / 创建 |
| `/api/incidents` | GET | 按 `status/severity/q/since/until/pending` 查工单及证据概况 |
| `/api/incidents/detail` | GET | `case_id` 必填，返回工单、候选关联、时间线和不确定性 |
| `/api/incidents/links` | POST | 人工确认一条候选告警 |
| `/api/incidents/links/reject` | POST | 拒绝该候选，保留决定和理由 |
| `/api/incidents/links/revoke` | POST | 撤销一条确认或拒绝决定 |
| `/api/incidents/notes` | POST | 追加备注或决策 |
| `/api/incidents/status` | POST | 按原状态机明确变更工单状态和结论 |
| `/api/incidents/reviews` | POST | 追加人工复查，保持工单状态与结论 |
| `/api/posture` | GET | 按台账资产查风险、覆盖、待办、最近变化与来源状态 |
| `/api/posture/detail` | GET | 按 `asset_id` 查当前维度与分页待办 |
| `/api/posture/history` | GET | 按 `asset_id` 查各次快照的历史覆盖与变化 |
| `/api/validate` | GET | 最近验证报告 |
| `/api/engine-stats` | GET | 引擎贡献统计 |
| `/api/export` | GET | 导出 JSONL/Markdown |

> 路由全集见 `hornwork/web/routing.py`（静态路由表），还包括 `/api/lab/envs`、`/api/vuln/records`、
> `/api/harden/status`、`/api/scan/{overview,plans,tasks,findings,snapshots,diff,coverage,cve,reports}`、
> `/api/auth/{users,sessions,audit,policy}` 以及 POST `/api/auth/login|step-up|logout`；
> 静态页为 `GET /` 与 `GET /platform`（`web/static/platform.html`）、`GET /index.html`
> （`web/static/index.html`）。

### 7.1 安全事件记录

列表与详情使用 `read`，沿用当前会话及访问审计。分页 `limit=20`（1–200）、
`offset=0`。列表的 `count` 为本页数量，`total` 为过滤后总数。按标题或工单号做
字面子串查询，`since/until` 为包含两端的创建时间（ISO 8601），`pending=yes|no`
只指当前找到的候选。详情用 `offset` 翻候选，用 `timeline_offset` 翻时间线，
`order=asc|desc` 控制时间线顺序，未知时间排末尾。时间排序、最大时间（含
`latest_activity`）与 `since/until` 均按实际 UTC 时间值比较，兼容省略小数、多位
小数与带时区偏移的时间串，不按字典序推断先后。无效请求返回 C7 400。

同一非空去重键或旧自动标题中方括号内的完整规则名（也接受标题恰为规则名）
只产生待确认项。后者限定在工单创建前后 5 分钟的最近 200 条告警内，
`legacy_window_limited=1` 表示可能遗漏，不能据此断言没有其他告警。
只通过告警的 `event_id` 读取对应原始事件的时间、类型、主机和层。
`evidence_state` 为 `available/missing/no_event_id/invalid_payload`，
候选的主机、发生时间均不计入工单摘要。未保留的状态历史不会倒推生成。

单工单详情另支持 `evidence_offset/rejected_offset/review_offset`，返回
`evidence/rejected/reviews`。对应总数为 `incident.alert_count/rejected_total/review_total`。
已确认的告警和可核实的事件进入时间线，重复事件按 ID 去重。清理后仅保留关联时
的最小摘要，`event_count` 仅统计当前仍可核实的精确引用。

人工维护使用 `write`。viewer 不可提交，operator 和 admin 需 LOA3，
静态和回环通道仍遵守原授权策略。操作者取自授权结果，拒绝客户端覆盖。
可附 `request_id`（1–128 个字符），同一操作者在相同操作中原样重试不重复追加。
冲突返回 409，参数错误 400，目标缺失 404，存储不可用 503。成功返回
`ok/changed/ts` 及相应记录 ID。带 `request_id` 但本次无需变化的成功写入同样在
事务内保存回执；之后即使关联或状态已改变，原样重试仍返回当时的 `changed=false`
与原始 `ts/记录 ID`，不会重新生效；同一 `request_id` 用于不同内容返回 409。

| 请求后缀 | 内容 |
|---|---|
| `links`、`links/reject` | `case_id, ref_id, reason`。只接受当前候选，`ref_type=alert`，`role=supporting_alert` 或 `trigger_alert`。每单最多一个主告警 |
| `links/revoke` | `link_id, reason`，可传 `case_id` 交叉校验。撤销后仍符合条件的项退回候选 |
| `notes` | `case_id, summary`，可选 `kind=note\|decision` 和 `refs` |
| `status` | `case_id, reason` 及 `status/verdict` 至少一个。可附 `expected_status/expected_verdict` 防止覆盖他人的更新 |
| `reviews` | `case_id, outcome, summary`，可选 `next_due` 和 `evidence_refs` |

`reason` 上限 1000 字符，`summary` 上限 2000 字符。引用是最多 20 个
`{ref_type,ref_id}` 对象，只接受该工单已确认的告警和可核实的精确事件。
复查结论为 `confirmed/false_positive/benign/resolved/needs_action/inconclusive`。
下次复查使用 ISO 8601 时间或日期，无时区时按 UTC 解释。请勿填写凭据、原始日志或个人信息。

### 7.2 资产态势记录

读接口使用与安全事件相同的授权和分页。列表按 `asset_id` 升序。
`q` 查资产号、主机名、IP 或角色。可组合 `enabled=0|1`、`criticality=1…5`、
`pending=yes|no`、总体状态 `status`、已知最高级别 `severity` 和扫描状态 `coverage`。
级别为 `critical/high/medium/low/unknown`，扫描状态为
`covered/partial/failed/stale/unknown/disabled/not_covered/source_error`。

当前 `coverage` 是可信证据覆盖率，`task_completion_rate` 是任务声明完成率，两者
分开返回且列表的 `sources.scan.task_completion_rate` 同步给出。任务声明完成率按
台账角色适用域的既有权重计算，`done` 计 1、`partial` 计 0.5（无效任务或失败任务为 0）。
只有任务正常完成且各适用域、引擎结果与冻结项证据完整可核实时，才把声明的完成权重
计入 `coverage`；引擎或任务部分失败、存在无法解释的冻结项或缺少冻结项表时，
`state` 为 `partial`、`coverage` 为 0，任务完成率仍单独保留。最近一次快照超过
`fresh_days`（暂定 30 天）、资产停用、身份冲突或结果不可核实，当前覆盖不沿用历史值。
身份按 `host_id/hostname/ip` 三个命名空间匹配；同一规范化标识或跨命名空间别名命中
多个资产时，所有相关资产都标记 `identity_unresolved`，`resolve` 与台账使用同一规则。
无开放问题时也不推断安全。详情的 `todos` 先按级别列出开放问题，再列本机已有的
文件偏差。档案只补充建议，不增加问题数。

历史按单资产快照时间倒序，`delta` 对比相邻冻结项。首次为 `baseline`，
覆盖、任务或范围不完整时当次 `state=partial`、`coverage=0`，`task_completion_rate`
保留声明完成率，`delta` 为 `partial`，消失项计入 `unverified`。
当前页另校验问题生命周期。未解析身份、未绑定的加固记录、缺失或无法读取的来源
分别见 `sources` 和 `uncertainty`。GET 不启动任务或补建数据。

### 7.3 风险治理与能力

| 路径 | 方法 | 用途 |
| --- | --- | --- |
| `/api/capabilities` | GET | 启动配置、模块装配策略、历史读取能力 |
| `/api/governance` | GET | `kind=overdue/scheduled/cases/assets` 任选一个，默认 overdue。返回 counts、items、total 和来源状态 |
| `/api/posture/records` | GET | 传 asset_id，返回有效标识、人工绑定、态势快照与复查。limit 共用，offset 和 review_offset 独立 |
| `/api/posture/aliases` | POST | asset_id、namespace、alias 和 reason 创建绑定。撤销用 asset_id、alias_id 和 reason |
| `/api/posture/refresh` | POST | 只传 asset_id，返回 snapshot_id 和 changed。相邻输入相同复用快照 |
| `/api/posture/reviews` | POST | asset_id、summary、outcome，可选 next_due、evidence_refs、request_id |

写权限同 7.1。复查引用形如 `[{"ref_type":"posture_snapshot","ref_id":"…"}]`，
支持同一资产的 posture_snapshot 与 scan_finding，最多 20 条。界面可选择当前页快照。
冲突、跨资产引用返回 409，格式错误 400，资产不存在 404，记录结构不兼容 503。
[操作步骤和模式边界](governance.md)。

## 8. 情报/响应/验证层接口

```python
# hornwork/intel/iocstore.py
IocStore(store, cfg).import_records(records) -> {"imported","skipped","total"}
IocStore.values(kind) -> set[str]          # kind: ip/domain/hash/url
IocStore.provider(kind) -> callable        # 传给 NetRuleSet(ioc_provider=...)

# hornwork/intel/intel2rule.py
build(store, cfg, bundle_id="bundle-1") -> dict   # 产物写 rules/yara|net|intel
validate_files(paths) -> dict                     # YARA 试编译 + NetRuleSet 试解析

# hornwork/respond/case.py
CaseManager(store, cfg).create_from_alert(alert, title=None) -> dict
CaseManager.update(case_id, status=None, verdict=None) -> bool
# 状态机：open → investigating → contained → closed；verdict ∈ tp/fp/benign/unknown

# hornwork/respond/actions.py
ActionExecutor(store, cfg).execute(action, params, mode="observe") -> dict
verify_chain(rows) -> (ok, broken_seq)
# 动作：quarantine_file / kill_process / block_ip / isolate_host /
#       disable_account / collect_forensics / restore_file
# mode：observe（只记录）/ dry-run（打印命令）/ enforce（真执行，仅 Linux）

# hornwork/respond/playbook.py
load_playbook(path) -> dict；validate_playbook(pb) -> list[str]
PlaybookRunner(store, actions).run(case_id, playbook, mode="observe") -> dict

# hornwork/verify/runner.py
VerifyRunner(store, cfg, ctl_call=None).run(suite="baseline", window_sec=None, execute=True) -> dict
# 报告含 cases[]（TP/TN/FP/FN/inconclusive、mttd_sec）+ metrics + report_path
```

## 9. 配置项要点（`config.toml`）

| 段 | 关键键 | 说明 |
|---|---|---|
| `[general]` | `host_id/hostname/os/timezone/data_dir/raw_dir/rule_dir` | 路径与主机标识 |
| `[collect.auditd]` | `log_path/keys/assemble_window_ms` | audit.log 跟随与拼装窗口 |
| `[collect.fim]` | `dirs/debounce_ms/baseline` | inotify 监控目录 |
| `[engines]` | `*_rule_dir` / `max_size_mb` | 规则目录与大小阈值 |
| `[engines.sigdb]` | `hash_file/hex_file/regex_file` | 自研签名文件 |
| `[net]` | `home_net/ioc_domain_set/ioc_ip_set/dedup_sec` | 网络规则与 IOC 集合名 |
| `[host]` | `persist_paths/baseline_path` | 后门检查范围 |
| `[intel]` | `feed_dir/bundle_dir/min_confidence_*` | 情报目录与阈值 |
| `[respond]` | `default_mode/quarantine_dir/playbook_dir` | 响应模式与 playbook 目录 |
| `[verify]` | `suite/window_sec/report_dir` | 验证套件与报告目录 |
| `[web]` | `bind/port/token_env` | 仅回环 + Bearer token |
| `[ctl]` | `socket/mode/group` | 控制面 socket 权限 |

## 10. 认证子系统接口（IF-25～IF-28）

| ID | 提供方 → 消费方 | 机制 | 载荷 | 失败处理 |
|---|---|---|---|---|
| IF-25 | `hornwork.auth` → `store` | 进程内 SQLite（同库 WAL） | `auth_user` / `auth_credential` / `auth_session` / `bio_template` / `auth_audit` / `auth_policy` / `trusted_device` | 事务回滚；锁等待由 Store `busy_timeout=15 s` 兜底 |
| IF-26 | `auth.biometric` → 人脸嵌入 | 可插拔：JSON 向量 / 轻量图像描述子 /（预留）`127.0.0.1:8930` HTTP | 512 维 float32 | 可选因子失败 → 降级 LOA2 + `degraded`；LOA3 强制路径下模板全部无法解密 → 拒绝并回 `template_undecryptable`（不伪装成相似度不足） |
| IF-27 | `auth.audit` → `event` | 进程内 `store.insert_event` | `CanonicalEvent{logon\|logon_fail, source_layer=host, source_product=hornwork-auth, user{name,id,action}, raw.auth{loa,factors,risk,degraded,latency_ms}}` | 写库/序列化失败 → `dlq` 兜底 |
| IF-28 | `web`/CLI → `auth` | 进程内 `AuthEngine.require_action(token, action)` / `authorize(token, action, ua, request_ip)` | `allow` / `stepup_required` / `deny` + LOA + reason | 令牌无效/过期/UA 不符 → deny；LOA 不足 → stepup_required；角色不足 → deny(role_denied) |
| IF-29 | `web` → `auth.audit` | 进程内 `audit.append(event="console_access")` + `Store.auth_audit_append_atomic` | 每次已鉴权请求一行：action/loa/decision/session/path | 审计写失败 → HTTP 500 + DLQ（不留无审计访问）；链头在同一 SQLite 写事务内推进，参见 BUG-03 同类保护 |

认证子系统新增配置段：

| 段 | 关键键 | 说明 |
|---|---|---|
| `[auth]` | `key_path/pepper_path/key_id/db_path/challenge_ttl_sec/strong_auth_window_sec` | 密钥与 pepper 分离存储（0600，属主 hornwork）；`db_path` 空 = 共用 `data_dir/hornwork.db` |

`AuthEngine` 主要方法（中间件/PAM 复用入口）：

```python
engine.login(username, password, ip, device_token, totp_code, embedding) -> dict
engine.start_login(...) / engine.advance(challenge_id, totp_code, embedding)
engine.step_up(token, totp_code, embedding)
engine.require_action(token, action)  # allow | stepup_required | deny（CLI/测试口径）
engine.authorize(token, action, ua=..., request_ip=...)  # Web 中间件口径，含 UA/IP 绑定
engine.session_info(token) / engine.logout(token)
```

角色模型（最小可用）：`auth_user.role` 取 `viewer` / `operator` / `admin`；`policy.role_allows(role, action)` 是纯白名单判定，与 LOA 是 AND 关系。`viewer` 只读、`operator` 可写、`admin` 额外可访问 `/api/auth/users|sessions|audit|policy`。角色用 `hornworkctl auth user set-role` 维护；提升为 operator/admin 前必须已注册 TOTP + 人脸，否则写操作会永久卡在 step-up。首个账号自动成为 admin。

## 11. 约定与限制

- 单文件/单事件/单规则失败必须 `try/except` 隔离并 `log.warn`，不得中断采集循环；
- 所有 Linux 专属调用（`os.fork`、`AF_PACKET`、`ctypes` inotify、`/proc`）只在函数体内执行，
  保证 Windows 开发机 `import` 不报错；
- `raw/` 0700、DB 0600；敏感内容只存哈希与路径；
- Web 只绑定 `127.0.0.1`，非回环绑定必须有 token（实现会拒绝无 token 的非回环配置）；
- 认证子系统密钥/pepper 只放 `/var/lib/hornwork/auth/`（0700，属主 hornwork），
  TOTP 密钥与人脸模板只以 AEAD 密文入 `auth_credential` / `bio_template`。
