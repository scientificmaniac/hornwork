# Hornwork 业务架构审视：Incident 与 Posture 增量设计

> 本文保留设计时的基线与候选方案。已交付范围、实现差异及验收结果见[阶段记录](incident-posture-implementation.md)和[治理运维说明](governance.md)。
>
> 状态：调研与设计方案（2026-12-29）。**本轮只做调研与设计，不修改业务代码、不发布、不触发扫描或处置。**
> 适用基线：`main` 分支当前工作区（含未提交的前端样式/布局改动与 `hornwork/web/routing.py` 小改动）。

## 0. 结论先行

1. **Incident 不另建体系。** 现有 `case_` 工单已经是「有人处理、有状态、有结论」的治理对象，应把它演进为 Incident 的持久化载体；新增的是**关联关系、状态/人工记录时间线、复查记录**，不是第二套工单系统。
2. **Posture 不是新扫描器，而是资产维度的只读读模型。** 以 `asset` 台账为锚点，聚合 `scan_finding` / `scan_snapshot` / `scan_diff_stat`、FIM `baseline`、加固文件状态、`vuln_record` 知识库、关联 Incident 与复查记录；**不新增主动扫描、自动加固或自动处置**。
3. **当前最关键的断点不是功能少，而是关联键缺失：**
   - `alert` 的 payload 里有 `event_id`，但 `alert` 表没有该列/索引，告警与原始事件的关联只能从 JSON 里取；
   - `case_` 没有 `alert_id` / `event_id` 关联列，自动建单靠 `dedup_key` 和「同规则名 5 分钟内」标题匹配；
   - 事件/告警用 `host_id`，扫描/态势用 `asset_id`，两者没有映射表；
   - 加固结果落在 JSON 文件，`plan.asset_id` 实际是 A/B/C 场景标识，不能当作台账资产 ID；
   - FIM `baseline` 是文件完整性基线，不是配置基线；
   - 事件保留 30 天而工单长期存在，历史事件可能已被 `prune`。
4. **最小实现路径：** 先做两个**零表变更的只读读模型**（阶段 1、2），确认业务方向后，再引入 5 张增量表（阶段 3、4），最后做 Lite 与 Web 主入口（阶段 5）。所有阶段均可单独交付、单独回滚。
5. **Lite 当前没有实现。** 设计为 `[general].profile = "full" | "lite"`，核心检测/事件/告警/工单/认证/审计/存储始终可用；重型引擎、网络采集、扫描器、加固执行、取证、靶场在 Lite 下不加载，API 与页面必须明确返回「未加载 / 未覆盖 / 不可用」，不能用空数据伪装成安全。
6. **Web 以「安全事件」和「资产安全状态」为主入口；** 原有检测、扫描、加固、漏洞、认证页面保留为数据源与运维下钻，不删除旧路由与旧 API。

---

## 1. 调研范围与基线

### 1.1 已核对的文档

已阅读并对照：`README.md`、`README.en.md`、`docs/architecture.md`、`docs/interfaces.md`、`docs/CONTRACT.md`、`docs/scanning.md`、`docs/hardening.md`、`docs/authentication.md`、`docs/console-audit-multiusr-spec.md`、`docs/frontend-vue-architecture.md`、`CHANGELOG.md`。

### 1.2 已核对的代码

重点核对：`hornwork/store.py`、`hornwork/schema.py`、`hornwork/daemon.py`、`hornwork/config.py`、`hornwork/respond/case.py`、`hornwork/respond/actions.py`、`hornwork/respond/playbook.py`、`hornwork/verify/runner.py`、`hornwork/scan/{store,api,assets,normalize,diff,coverage,runner,task}.py`、`hornwork/harden/{core,plan,executor,items,verify}.py`、`hornwork/vuln/store.py`、`hornwork/web/{server,routing}.py`、`hornwork/web/api/{authorize,overview,events,cases,harden,scan}.py`、`hornwork/auth/policy.py`、`frontend/src/router/{nav,index}.ts`、`frontend/src/views/OverviewView.vue`。

### 1.3 工作区状态（只读检查）

`git status --short` 显示 13 个已修改文件、1 个未跟踪目录：

- 前端：`StatCard.vue`、`ToneBadge.vue`、`EChart.vue`、`AppHeader.vue`、`AppLayout.vue`、`AppSidebar.vue`、`styles/index.css`、`styles/tokens.css`、`utils/charts.ts`、`views/LoginView.vue`、`frontend/tests/charts.spec.ts`；
- 后端：`hornwork/web/routing.py`（`lookup()` 补全 POST 与 405 分支）、`tests/test_web_layout.py`；
- 未跟踪：`.acl-recovery/`。

这些改动属于当前进行中的工作。**本方案不修改、不覆盖它们**；后续阶段若修改 `routing.py`、`server.py`、`nav.ts`、`OverviewView.vue`，必须先与这些改动协调并重新核对 diff。

### 1.4 不可突破的约束

- 保留 Python 标准库 + 单进程 + asyncio/线程模型；不引入新消息中间件、不拆服务；
- 保留现有事件总线 `events.<layer>` / `alerts.raw`、SQLite WAL 单库、`ctl.sock` 控制面；
- 认证、审计、存储仍是共用基础设施：权限继续走 `authorize` / `policy` / `auth_audit`，处置动作审计仍走 `action_audit` 哈希链；
- 不增加自动攻击、主动扫描、自动处置；新增 API 只读聚合或人工业务写入（确认关联、备注、复查），不触发扫描/加固/响应；
- 不破坏旧 API、旧路由、旧 CLI、旧数据；不做全量改写或破坏性 DDL。

---

## 2. 现状：模块与数据流

### 2.1 运行与存储基线

- 单进程 `HornworkDaemon` 在 `hornwork/daemon.py:91-160` 装配：检测引擎、采集器、持久化检查、内存扫描、可选的 `ScanWindowGate` 与 `NetPipeline`、`CaseManager`、`ActionExecutor`、`PlaybookRunner`、`VerifyRunner`、`Forensics`、`WebServer`、`CtlServer`。
- `Store`（`hornwork/store.py:201-227`）是单连接 + `RLock`；核心表 15 张、扫描 11 张、认证 7 张共用 `hornwork.db`（认证 `auth.db_path` 为空时共库）。
- 扫描子系统使用独立 DDL（`hornwork/scan/store.py:31-203`），通过 `init_schema(store)` 幂等建表，不新建数据库；扫描 runner 可离线运行，不强依赖 daemon。
- 加固子系统不建 DB 表，状态在 `data_dir/harden/{plans,runs,backups,snapshots,assets,luks,demo}` 的 JSON 文件中（`hornwork/harden/core.py:3-5,101-127`）。
- `prune` 只删除 `event`（默认 30 天）与 `scan_result`（默认 7 天），不删除告警、工单、审计链（`hornwork/store.py:850-866`）。

### 2.2 Incident 相关数据流（现状）

```text
采集器/检测器
  -> schema.normalize_event()
  -> Bus: events.<source_layer>
  -> daemon.on_event()
       -> store.insert_event()(event 表，按 event_id 幂等)
       -> HostRuleEngine / SigmaMatcher.on_event()
            -> hit -> daemon.alert_from_hit()
                 -> schema.new_alert()(写入 alert.event_id、rule、evidence、entity、dedup_key)
                 -> Bus: alerts.raw
  -> daemon.on_alert()
       -> store.insert_alert()(alert 表；唯一索引 dedup_key + 分钟)
       -> level >= 9 时 auto_case(alert)
            -> 先按 dedup_key 查任意 case_(含 closed)
            -> 再查近 5 分钟标题含同 rule_name 的 case_
            -> 否则 CaseManager.create_from_alert()
                 -> 按 dedup_key 查未关闭工单复用，或新建
```

关键事实：

- `Event` 是原始事实，`event_id` 是主键；`Alert` 是检测判定，`alert_id` 是主键。`schema.new_alert()`（`hornwork/schema.py:245-326`）会把触发事件的时间、host、process、file、network、user、raw 继承到告警，并回填 `event_id`；但网络规则/情报命中可能没有 `event_id`。
- `alert` 表（`hornwork/store.py:35-50`）不存 `event_id` 列，它只存在于 `alert.payload` JSON 中；读取告警时 `query_alerts()` 会反序列化 payload。
- `case_` 表（`hornwork/store.py:88-96`）只有 `case_id/title/severity/status/dedup_key/created_at/closed_at/verdict`，没有关联告警、事件、资产、处置或复查的列。
- `CaseManager`（`hornwork/respond/case.py`）状态机为 `open → investigating → contained → closed`，允许人工重开；`verdict ∈ {tp, fp, benign, unknown}`；`create_from_alert()` 通过 `alert.dedup_key` 查找未关闭工单复用（`case.py:81-109`）。
- `daemon.auto_case()`（`hornwork/daemon.py:274-301`）额外做两件事：按 `dedup_key` 查**任意状态**工单（包括已关闭），以及按同规则名 5 分钟内标题匹配复用。这两条都是弱关联：前者把复发事件并入已关闭事件，后者可能把同规则名但不同主机/不同时间的告警错误合并。
- 告警落库后不会回写 `case_id`；告警与工单的唯一联系是 `case_.dedup_key`（或标题文本），无法从告警侧可靠反查工单，也无法表达「一个事件对应多条告警/多条告警属于同一事件」。
- 人工处置记录在 `action_audit`（`case_id` 可空），字段包含 `actor/action/target/mode/result`，并有哈希链；`Playbook` 的 `update_case/close_case` 也会更新工单，但工单状态变化本身没有独立历史表。
- `validation` 表的 `case_id` 是**验证用例编号**（如 `TC-01`），不是工单 `case_id`（`hornwork/verify/runner.py` 的用例定义）。两者同名不同义，不能直接 join。
- `schema.alert_to_event()`（`hornwork/schema.py:367`）定义了把告警折叠为 `event_type='alert'` 事件的工具，但全仓仅此一处定义、未被调用；当前没有「告警进入事件流」的双写。

**结论：** 现有数据足够支撑「工单 + 告警」的弱关联时间线，但不足支撑可追溯的 Incident；缺少的是**显式关联、状态/人工记录、复查、证据保留与不确定性表达**，不是新的告警/工单引擎。

### 2.3 Posture 相关数据流（现状）

```text
资产台账 asset（scan/store.py:33-49，由 scan/asset CLI 维护）
  -> scan_plan / scan_task（按资产创建任务，可离线 runner）
  -> scan engines（nmap / dpkg / lynis / testssl / nuclei / matcher）
  -> normalize.build_findings()（scan/normalize.py:98-182）
       -> scan_finding（每 asset_id + finding_key 一行，当前状态）
       -> scan_snapshot / scan_snapshot_item（每次快照的冻结项）
       -> scan_diff_stat（new / fixed / persisting / regressed）
  -> scan/api.py 只读查询（overview/findings/snapshots/diff/coverage/cve）

FIM 采集器 -> baseline 表（path, sha256, mode, uid, size, mtime）+ file_* 事件
加固 CLI -> data_dir/harden 的 plan/run/result JSON + emit_event(harden_* 写入 event 表)
漏洞档案 -> vuln_record（YAML 同步的知识库，不是某台资产的实例）

Web 现状：/api/scan/* 8 条只读路由；加固只读 /api/harden/status；无 /api/posture
```

关键事实：

- `asset` 是扫描的唯一目标来源，字段有 `asset_id/ip/hostname/os_family/os_version/role/criticality/group_name/tags/cred_ref/is_self/enabled/first_seen/last_seen/facts_json`（`scan/store.py:33-49`）。同一 IP 允许通过显式 `asset_id` 注册双角色（`scan/assets.py:139-186`），因此 IP/主机名并不天然唯一。
- `scan_finding` 是「当前状态」，生命周期由 `scan/normalize.py` 计算：`new/observed/confirmed/false_positive/fixed/reopened`；事实类 `port/component` 固定 `observed`（除非人工 `false_positive`）；问题类首次按置信度进入 `new/observed/confirmed`，复现时 `fixed → reopened`；连续 2 次未复现且引擎未失败才 `fixed`（`normalize.py:61-84,227-267`）。`miss_count` 是该判定的依据。
- `scan_snapshot` / `scan_snapshot_item` 是历史冻结项，`scan_diff_stat` 是四态差异；这是 Posture「相比上次变化」的现成基础，不能只读 `scan_finding` 当前表。
- 加固的 `plan.asset_id` 在 `harden/plan.py:62-128` 中默认是 `"A"`，同时 plan 还有 `role`（A/B/C 场景）；run 从 plan 继承 `asset_id`。它是**场景/主机角色标识**，不是 `asset.asset_id`。当前无法把一条加固 run 安全地绑定到某个台账资产；把 A 当资产 ID 会导致错误归属。
- 加固 run 的 `results` 包含每项的 `status`（`already_ok/verified/verify_failed/skipped_unconfirmed/failed/manual/would_apply` 等）、`before_state/after_state`、备份记录；`emit_event()` 仅写 `harden_plan/harden_apply/harden_verify/harden_rollback` 这类旁路事件，不写结构化结果表。
- FIM 的 `baseline` 表是**文件完整性基线**（路径、哈希、权限、属主、大小、mtime），不是 SSH/防火墙/内核参数等「配置基线」。配置类检查目前分散在加固 `items.yaml` / `verify` 快照与扫描 `kind=config` 中，不能把 `baseline` 表统称为配置基线。
- `vuln_record` 是漏洞知识库（CVE/组件/CWE/CVSS/受影响版本/修复建议），不是资产的漏洞实例；实例在 `scan_finding`，通过 `vuln_ref` 或 `check_id` 弱关联。
- 扫描资产 API `scan.api.list_assets()` 已实现，但 `hornwork/web/routing.py` 未注册 `/api/scan/assets`；资产台账目前主要经 CLI `asset` 命令维护，Web 无资产页。
- 本轮在 `hornwork/daemon.py` 未发现 `ScanScheduler`/`run_due`/`next_run` 调用；扫描 runner 是可离线的 CLI/定时链路。**Posture 不能假设 daemon 内一定有周期性扫描**，必须显示「上次成功扫描时间 / 覆盖度 / 是否从未扫描」，并允许在部署层由 timer 触发（阶段 2 适配时再确认具体部署入口）。
- 加固、靶场、扫描引擎在 `daemon._build_components()` 中并非全部启动：扫描 runner 不在 daemon 装配内，加固只由 CLI/Web 文件读取触发，`lab` 也不在 daemon 核心装配内。这为 Lite 提供了天然的边界。

### 2.4 模块与两个业务对象的关系矩阵

| 模块 | 现有职责/入口 | 与 Incident 的关系 | 与 Posture 的关系 | 设计处理 | Lite 建议 |
|---|---|---|---|---|---|
| `schema` / `store` / `bus` | 事件归一、SQLite WAL、事件总线 | 提供 Event/Alert、工单与审计原始数据 | 提供所有数据表访问 | **不改变**；新增表由新模块幂等创建 | 核心保留 |
| `collectors/*`（auditd/proc/fim/auth/netcap） | 产生原始事件，部分采集器直接产生告警 | 原始事件是 Incident 时间线第一手证据 | FIM 提供本机文件基线/偏差；网络采集不是资产态势必需 | 不改变采集逻辑；只读消费事件/基线 | 轻量采集可选；`netcap` 默认不加载 |
| `engines/*`、`rules/*`、`intel/*` | 文件/主机/网络检测、IOC | 产生 Alert 与证据；不负责调查 | 不作为资产状态计算引擎 | 不改变 | YARA/ClamAV/网络引擎默认不加载；基础规则可选 |
| `daemon` | 装配、消费总线、自动建单、周期任务 | 自动建单入口需演进为显式关联；不能靠标题匹配 | 可提供计算触发钩子，但不是必需 | 仅增量改造自动建单与能力装配 | 条件装配 |
| `respond/case` | 工单状态机与创建 | **Incident 的持久化载体**；复用 `case_` 和状态机 | 通过工单/关联事件反映资产相关活跃事件（只读） | 增量写 `case_link/case_timeline`；保留旧 API/状态 | 核心保留 |
| `respond/actions` / `playbook` | 6 类处置动作、哈希链审计、编排 | 提供人工处置记录与回滚证据；仍只在 `case_id` 下 | 不自动生成整改动作 | **不改变**；只读引用 `action_audit` | 可按配置关闭执行器（保留记录查询） |
| `verify` | 检测能力验证（用例 TC-xx、mttd） | 不应当作 Incident 的人工复查；可在证据中引用一次验证运行 | 不作为单资产安全状态输入 | **保持独立**，避免 `case_id` 语义混用 | 保留只读/可按需 |
| `scan` | 资产台账、扫描任务、finding、快照、diff、覆盖率、报告 | 扫描产生的告警可作为事件证据（经告警链），但扫描 finding 不是 Incident 默认成员 | **核心数据源**：风险、配置、TLS/Web 问题、修复建议、变化 | 不改变扫描引擎；新增只读适配器 | 扫描器/引擎默认不加载；已有数据只读展示 |
| `harden` | 基线项、计划、执行、验证、回滚、加固前后快照 | 加固执行可作为处置/证据（经 `harden_*` 事件或显式引用） | 提供配置检查/整改建议/验证记录；当前未绑定资产 | 不改变文件状态与执行器；`asset_alias` 手工绑定后才计入；未绑定明确显示 | 执行器/检查默认不加载；文件状态可只读 |
| `vuln` | 漏洞档案知识库 | 可作为 Incident 漏洞依据（通过 scan finding/`vuln_ref`） | 为注意力提供修复建议与漏洞详情 | 不改变 | 只读保留 |
| `lab` | 靶场环境与动作记录 | 只用合成/已授权环境验证，不进入生产 Incident | 不进入单资产态势 | 不改变 | **默认不加载** |
| `auth` / `audit` | 登录、LOA、角色、会话、认证审计链 | 所有 Incident 查询/写入的权限边界；访问审计 | 所有 Posture 查询/写入的权限边界 | 不改变；新路由复用 `Route.action` 与 `_authorize` | 核心保留 |
| `web` | 静态路由、HTTP API、前端托管 | 新增 Incident 聚合 API/页面 | 新增 Posture 聚合 API/页面 | 增量路由与 mixin；不改传输层模型 | 核心保留；能力声明 |
| `frontend` | Vue 3 控制台、导航与页面 | 以事件时间线为主入口 | 以资产安全状态为主入口 | 新增页面/路由，旧页面保留 | 展示未覆盖能力 |

### 2.5 明确不需要改变的模块

- **采集器与检测引擎**：`collectors/*`、`engines/*`、`rules/*`、`intel/*` 的输入输出协议不变。Incident 只消费既有 `event`/`alert`，不要求它们理解 Incident。
- **响应动作与 playbook**：`respond/actions.py`、`respond/playbook.py` 的 6 类动作、模式封顶、回滚与 `action_audit` 哈希链保持不变；不新增自动响应。
- **验证模块**：`verify/*` 的检测验证语义与 `validation` 表保持不变；不要为了「复查」改名或复用 `validation.case_id`。
- **扫描子系统**：`scan/runner.py`、`scan/engines/*`、`scan/snapshot`、`scan/diff` 的计算语义保持不变；Posture 只读这些结果，不替代扫描器。
- **加固子系统**：`harden/plan.py`、`executor.py`、`verify.py`、`items.yaml`、文件目录布局保持不变；Posture 只读，不把加固结果强行迁进数据库。
- **漏洞档案**：`vuln_record` 仍是知识库，不把档案复制成资产实例。
- **认证/审计/存储**：`auth/*`、`Store` 连接模型、`action_audit` 链、`auth_audit` 链、`ctl.sock` 控制面保持不变。
- **旧 Web API/CLI**：`/api/cases`、`/api/events`、`/api/alerts`、`/api/scan/*`、`/api/harden/status`、`hornworkctl case` 等继续可用。

---

## 3. 问题与缺口清单

### 3.1 关键缺口

| 编号 | 缺口 | 代码证据/现状 | 业务影响 | 处理阶段 |
|---|---|---|---|---|
| G1 | 工单没有到告警/事件的显式关联 | `case_` 无关联列；`CaseManager.create_from_alert()` 只返回工单 | 无法回答「依据是什么」；一个工单只能看到标题 | 阶段 3（阶段 1 先只读推导） |
| G2 | 自动建单依赖弱关联 | `daemon.auto_case()` 按 `dedup_key` 查含已关闭工单，且按 5 分钟同规则名标题匹配 | 可能合并不同事件、漏掉复发事件；历史标题匹配不可靠 | 阶段 3，受开关保护 |
| G3 | 告警表不含 `event_id` 列 | `schema.new_alert()` 写入 payload；`alert` 表 DDL 无该列 | 事件关联要解析 JSON；无法用简单索引反查；历史告警可能为 `null` | 阶段 1 解析；阶段 3 可选表达式索引 |
| G4 | 工单没有状态/人工记录历史 | `CaseManager.update()` 只写 `case_` 当前状态与日志 | 无法还原「何时由谁改为什么」；只能看到一个当前值 | 阶段 3 新增 `case_timeline` |
| G5 | 原始事件会被 prune | `Store.prune()` 默认删 30 天前 `event`，`case_` 长期保留 | 老事件时间线出现空洞，不能假装证据完整 | 阶段 1 显示缺失；阶段 3 保存最小证据快照 |
| G6 | 资产身份不统一 | 事件用 `host_id`，扫描/态势用 `asset_id`；`asset` 同 IP 可多 `asset_id` | 告警无法稳定归到资产，Posture 可能漏算或错算 | 阶段 2 只读解析；阶段 4 `asset_alias` |
| G7 | 加固结果没有资产绑定 | run/plan 是 JSON 文件；`plan.asset_id` 默认 `A`，是场景角色 | 不能把加固失败/通过算到某台资产；强行归入会产生假安全 | 阶段 2 显示「未绑定」；阶段 4 手工别名 |
| G8 | `baseline` 名称混淆 | `baseline` 是 FIM 文件哈希基线；配置基线在 `harden/items`、`verify`、扫描 `kind=config` | 资产页可能错误宣称「配置基线已覆盖」 | 阶段 2 分开列维度与覆盖度 |
| G9 | `validation` 的 `case_id` 语义冲突 | 验证用例编号 `TC-01` 与工单 `CASE-...` 不同 | 直接 join 会得到错误复查记录 | 设计明确隔离；不建错误关联 |
| G10 | 扫描资产 API 未挂载 | `scan.api.list_assets()` 存在，`routing.py` 无 `/api/scan/assets` | Web 无法看台账；Posture 无资产入口 | 阶段 2 新增 Posture API（不依赖该旧路由） |
| G11 | 定时扫描不在 daemon 装配内 | `daemon.py` 未发现 scheduler/run_due 引用；runner 可离线运行 | Posture 可能把「从未扫描/扫描失败」误显示为正常 | 阶段 2 显示 last_success/coverage/unknown |
| G12 | 没有 Posture 聚合层 | 无 `posture` 表/服务/API/页面 | 资产状态分散在 scan/findings/diff/harden/FIM/incident | 阶段 2 只读；阶段 4 快照 |
| G13 | 没有 Incident 聚合层 | 无 `incident` 服务/API/页面；`alert_to_event()` 未被使用 | 事件流/告警/工单/处置各自为政 | 阶段 1 只读；阶段 3 持久化 |
| G14 | 无 Lite 模式 | 全仓 `lite` 无命中；`daemon._build_components()` 无条件构建重型组件 | 资源受限环境无法安全降级；UI 无法表达未覆盖能力 | 阶段 5 |
| G15 | 没有主入口信息架构 | 导航只有 `/overview` + 检测/扫描/加固/漏洞/认证等域；无事件/资产态势入口 | 用户需要自己拼接多页面 | 阶段 1/2 页面骨架；阶段 5 整合导航 |
| G16 | 工单状态变更 Web 入口缺失 | Web `/api/cases` 只有 GET/POST 新建；更新走 `ctl` 的 `case.update` | 新事件页要更新状态/结论需要新 API | 阶段 3 `POST /api/incidents/status`（内部复用 CaseManager） |

### 3.2 重复职责与禁止重复

| 容易重复的职责 | 现有承载 | 设计边界 |
|---|---|---|
| Incident 与工单 | `case_` + `CaseManager` | 不建 `incident` 主表；`case_id` 即 Incident 标识，UI 文案可称「安全事件」，持久层保持工单 |
| Incident 复查与检测验证 | `validation` / `verify.run` | 复查写 `review_record`（subject=incident）并展示；`validation` 仍只表示检测能力用例，不混用 |
| 资产漏洞实例与漏洞知识 | `scan_finding` / `vuln_record` | Posture 只把 `scan_finding` 当实例；`vuln_record` 只作为详情/修复建议来源，不重复计数 |
| 配置基线与文件基线 | `harden/items` + `verify` + `scan kind=config` / FIM `baseline` | 资产页分「配置检查」「文件完整性偏差」「基线」三行展示，不混为一个分数 |
| 加固结果与事件审计 | `harden` JSON + `event(harden_*)` / `action_audit` | 保持原有两份数据；Posture 只读 run 文件；Incident 只引用明确的事件或人工关联，不凭 `harden_*` 事件猜资产 |
| 事件与告警 | `event` / `alert` | 不把每条告警复制成 `event_type=alert` 的重复事件；不调用未使用的 `alert_to_event()` 做双写 |
| 人工备注与访问审计 | `case_timeline` / `auth_audit(console_access)` | 访问审计继续由 `_authorize` 写 `console_access`；业务记录写 `case_timeline`；不混入 `action_audit` 哈希链 |
| Posture 快照与扫描快照 | `scan_snapshot` / `posture_snapshot` | `scan_snapshot` 继续保存扫描冻结项；`posture_snapshot` 只保存跨源摘要/输入哈希/差异，不复制全部 finding |

### 3.3 必须显式展示不确定性的场景

- 告警没有 `event_id`（网络规则、情报命中、历史导入）；
- 告警的 `event_id` 指向的事件已被 `prune` 或不存在；
- 工单只靠旧 `dedup_key` 或 5 分钟标题匹配建立联系；
- 同一 IP/主机名对应多个 `asset_id`（双角色、历史台账冲突）；
- `host_id` 无法映射到台账资产；
- 加固 run 的 `asset_id` 是 `A/B/C` 场景标识或无法确认；
- 扫描引擎失败/超时、从未扫描、快照不足两次；
- 没有 FIM 基线的非本机资产、没有配置检查的资产。

以上场景在 API 中返回 `confidence/coverage/unknown` 字段，在 UI 中单独展示「未确认」「未覆盖」「证据缺失」，**不得显示为已确认的绿色正常**。

---

## 4. 目标领域模型

### 4.1 四层对象

| 对象 | 定义 | 主键/载体 | 生命周期 | 归属 |
|---|---|---|---|---|
| Event（原始事件） | 采集器产生的不可变事实 | `event.event_id` | 写入即事实；默认按保留策略清理 | 检测/采集模块所有 |
| Alert（检测告警） | 检测规则对事件/流量的判定，带规则、级别、置信度、证据 | `alert.alert_id` | 可被去重/关闭；payload 长期保留 | 检测模块所有 |
| Incident（安全事件） | 需要调查与治理的调查对象；关联事件、告警、证据、人工处置、复查 | `case_.case_id`（复用） | 沿用工单状态机；新增时间线与复查 | 治理层所有；`case_` 仍是唯一主记录 |
| Posture（资产安全状态） | 单台资产的时点安全状态快照与变化 | `asset.asset_id` + 可选 `posture_snapshot` | 可重算、可对比；不是新资产主数据 | 治理层只读聚合 |

**基数与归属不变量：**

- 一个 Alert 可以关联一个或多个 Event（通常一个触发事件；网络规则可没有 event）；Event 可以成为多个 Incident 的证据；
- 一个 Incident 有且只有一个主告警（`is_primary` 最多一条，可由应用层校验）；同一 Alert 作为 `trigger_alert` 只属于一个主 Incident，但可被其他 Incident 作为参考证据引用（需 `role` 区分）；
- Incident 不复制原始事件/告警正文；关联表只存引用、置信度、依据和可选的最小证据快照；
- 一个资产可关联多个 Incident；Posture 只统计/展示，不把 Incident 合并进 `scan_finding`。

### 4.2 Incident 状态机（复用 `case_`）

沿用 `CaseManager` 的 `STATES` 与 `TRANSITIONS`（`hornwork/respond/case.py:21-29`）：

```text
open ──> investigating ──> contained ──> closed
  │             │               │            │
  └─────────────┴───────────────┴────────────┘（允许人工重开，closed -> open）
```

- 严重级继续 P1/P2/P3；`verdict` 继续 `tp/fp/benign/unknown`；
- 状态更新必须同时：更新 `case_` 当前状态（原有行为）+ 追加 `case_timeline(kind='status_change')`；
- 关闭写 `closed_at`；重开清空 `closed_at`（沿用原逻辑）；
- 不新增 `owner` / `updated_at` 列到 `case_`；负责人如后续需要，作为 `case_timeline` 的 payload 或单独阶段评估，避免本轮破坏旧表。

### 4.3 关联模型与置信度

每条 `case_link` 表示「某个外部事实/对象与某个 Incident 的关系」，必须携带 `role/confidence/basis/status/reason`。

**角色（role）：**

- `primary_event` / `supporting_event`：原始事件；
- `trigger_alert` / `supporting_alert`：告警；
- `finding`：扫描发现（仅在需要把资产风险纳入 Incident 时手工确认）；
- `response`：`action_audit.action_id`（人工处置动作）；
- `harden_run`：加固运行（需明确资产绑定后才允许作为资产证据，Incident 可引用为处置/验证证据）；
- `artifact`：取证/导出/快照等产物引用（只存路径/ID/哈希，不存大文件）；
- `review`：`review_record.review_id`；
- `host` / `asset`：受影响主体。

**置信度：** `high / medium / low / unknown`。**状态：** `candidate / tentative / confirmed / rejected / revoked`。

| 场景 | 关联依据（basis） | 默认状态 | 是否自动进入已确认时间线 | 说明 |
|---|---|---|---|---|
| A. 告警 `event_id` 精确命中 `event.event_id` | `alert_event_id` | `confirmed` | 是 | 高置信；若事件已不存在，标 `evidence_state=missing`，仍保留关联但显示缺失 |
| B. 由某条告警直接创建工单（同一次调用） | `create_from_alert` | `confirmed` | 是 | 关联 `trigger_alert` + 该告警的 `event_id` |
| C. 既有工单按 `dedup_key` 命中且工单未关闭 | `dedup_key` | `tentative`（可配置自动确认） | 否，默认待确认 | 不把「同 dedup_key」自动当成同一事件；人工确认后可确认 |
| D. 旧 `auto_case` 的同规则名 5 分钟标题匹配 | `legacy_rule_title_window` | `tentative` | 否 | 仅历史迁移/兼容期保留，标记低/中置信；不可当事实 |
| E. 同 host + 时间窗但不同规则/无 `event_id` | `host_time_window` | `candidate` | 否 | 只在「待确认关联」面板出现；禁止自动并入 |
| F. 资产身份冲突或无法映射 | `identity_unresolved` | 不创建链接，返回 `unresolved` | 否 | 例如同一 IP 多个 asset_id；显示原因而非猜测 |
| G. 事件已 prune/告警无 event_id | `evidence_missing` | 保留已有链接或 candidate | 否（无新确认） | 时间线显示「原始事件不可用」 |
| H. 人工确认 | `manual` | `confirmed` | 是 | 必须填 `reason`；写入 `case_timeline(kind='link_change')`；记录 actor |

**关联判定顺序：** 先查 A（精确 event_id），再查 B（创建来源），再查 C/D（dedup/历史），最后才生成 E（候选）。候选不写入 `confirmed` 时间线；Posture 也不把 candidate 计入已确认风险。

**证据不足时的 API 表达：**

```json
{
  "uncertainty": {
    "level": "partial",
    "reasons": ["raw_event_pruned", "alert_event_id_missing"],
    "confirmed_links": 2,
    "tentative_links": 1,
    "candidate_links": 3
  }
}
```

`uncertainty.level`：`strong`（有关键告警 + 可用原始事件 + 高置信关联）、`partial`（有告警但事件缺失/关联仅为 tentative）、`insufficient`（只有候选或没有关联）。

### 4.4 Incident 时间线

时间线不是新事实源，而是对以下记录的**按时间归并视图**：

1. 已确认关联的原始事件（`event`）；
2. 已确认关联的告警（`alert`）；
3. 人工处置动作（`action_audit`，按 `case_id`）；
4. Incident 状态变化、人工备注、关联确认/撤销（`case_timeline`）；
5. 复查记录（`review_record`，subject=incident）；
6. 显式引用的扫描 finding、加固 run、产物等（`case_link`，按 `role` 过滤）。

**排序与缺失：** 统一用 UTC ISO 时间字符串（`schema.utc_now()` 格式）；同时间按来源优先级与 `id/seq` 稳定排序；缺失 `ts` 的记录不伪造时间，放在「时间未知」区并显示来源。

**「发生了什么 / 依据是什么 / 目前处理到哪里」：**

- 头部摘要（确定性模板，不依赖外部模型）：主机/资产 + 时间范围 + 主规则/主告警 + 事件数/告警数 + 当前状态/结论 + 证据完整度；
- 「依据」区：每条证据显示来源类型、ID、规则/版本、置信度、关联依据、原始证据是否可用；
- 「处理」区：处置动作、人工备注、复查结论、当前待确认项；
- 所有缺失均显示原因，不用空列表表示「没有证据」。

### 4.5 复查模型

- **Incident 复查**：对事件结论/状态的人工复核；写 `review_record(subject_type='incident', subject_id=case_id)`，并可同时触发工单状态/结论更新（由用户显式执行）。
- **Posture 复查**：对某资产某时点状态的复核；写 `review_record(subject_type='asset', subject_id=asset_id)`，`evidence_refs` 可引用 `posture_snapshot`、`scan_finding`、`scan_snapshot`、`harden_run`、incident；不自动执行扫描或加固。
- `review_record.outcome` 建议枚举：`confirmed / false_positive / benign / resolved / needs_action / inconclusive`；`inconclusive` 必须允许，对应证据不足。
- **不复用 `validation` 表**：`validation.case_id` 是测试用例，不是工单；将两者混用会污染检测验证指标。

### 4.6 Posture 领域模型

**资产身份（`asset_alias`）：**

- 自动别名（只从可靠来源生成）：`asset.ip`、`asset.hostname`（非空）；本机 `is_self=1` 时可用配置的 `general.host_id` / `general.hostname`；
- 事件/告警侧：只用 `host.host_id` / `alert.entity.host_id` 去匹配别名；**默认不拿告警的 `entity.src_ip`/`dst_ip` 当资产身份**（可能是远程攻击者或外部目标）；
- 冲突处理：同一 namespace+alias 指向多个 `asset_id` 时不写 active 别名，返回 `identity_unresolved`；
- 加固绑定：仅允许人工建立 namespace=`harden_asset` 的别名，且必须显式指定资产；`A/B/C` 绝不自动匹配；
- 没有匹配的资产：显示为「未入台账」，不创建虚拟资产。

**状态维度（可解释、可追溯）：**

| 维度 | 来源 | 当前状态回答 | 变化回答 | 未覆盖/未知条件 |
|---|---|---|---|---|
| 资产事实 | `asset` 台账 | IP/主机名/角色/关键性/启用状态 | 台账字段变化（有快照时） | 资产未入台账/停用 |
| 已知风险 | `scan_finding`（kind=cve/config/tls/web） | 开放问题数、最高严重级、CVSS、置信度 | 对比上次快照的 new/fixed/persisting/regressed；当前状态是否 reopened | 从未扫描、最近扫描失败、D3 无 CVE 数据时为 partial |
| 配置检查 | `harden/items` + 对应 run（仅已绑定资产）；扫描 `kind=config` | 通过的检查项、待确认/失败/手动项 | 上次 run 与本次 run 的 `already_ok/verified/verify_failed/skipped_unconfirmed/manual` 变化 | 加固未加载/未绑定/未运行 → `not_covered` 或 `unbound` |
| 文件完整性偏差 | FIM `baseline` + `file_*` 事件 | 本机文件与基线的偏差项 | 与上一时点偏差对比 | 非本机资产无 per-asset FIM 基线 → `not_covered` |
| 整改建议 | `scan_finding.evidence_json`（fix/fixed/advice）、`vuln_record` 档案、加固项标题/风险 | 每项可执行的修复/升级/配置建议 | 已修复/仍存在 | 无建议时显示「待补充」，不编造 |
| 复查记录 | `review_record`（asset）+ 关联快照/run | 最近复查结论、复查人/时间 | 复查结论变化 | 无复查 → `not_covered` |
| 关联事件 | `case_link` + `asset_alias` 命中的 Incident | 关联的开放事件数（只读引用） | 新事件/事件关闭 | 身份未解析 → `identity_unresolved` |
| 覆盖度/置信度 | `scan_snapshot.stats_json`、`scan/coverage`、`engine_status`、run 状态、数据新旧 | 哪些域已覆盖、哪些是 partial/unknown | 与上次覆盖度对比，单独标注 | 覆盖不足时总体状态不得是「安全」 |

**总体状态（不使用单一黑盒分数）：**

- `overall ∈ {critical, high, medium, low, unknown}`：由开放问题最高严重级、已绑定配置检查/加固失败、FIM 偏差等确定性规则得出；
- `coverage ∈ [0,1]` 与 `confidence ∈ {high, medium, low}` 单独输出；
- 若关键维度 `not_covered` / 扫描失败 / 从未扫描，`overall` 为 `unknown` 或降级并显著标注；绝不显示为「安全/正常」；
- 若未来要展示分数，需版本化公式并保留分项，但**本轮不建议引入单一分数**，避免掩盖覆盖缺口。

**变化（相比上次）：**

- 首选 `posture_snapshot` 与 `prev_snapshot_id` 的 `summary_json/delta_json` 对比；
- 阶段 2 无快照表时，回退到 `scan_snapshot` / `scan_diff_stat`：取该资产最近两次快照的四态差异；
- 若上次/本次覆盖度不同、引擎失败或快照不完整，变化标记 `partial`，不能把「未扫到」当成「已修复」；
- 只有一次快照：显示「首次可对比基线（暂无变化）」；零次：`unknown`；
- 变化项至少包含：新增/已修复/仍存在/回归问题数、最高严重级变化、覆盖度变化、复查结论变化（如有）。

**待处理：**

- 开放 `scan_finding`：`status ∈ {new, observed, confirmed, reopened}`（复用 `v_scan_finding_open` 语义；事实类 `port/component` 标注为事实，不算独立风险）；
- 已绑定加固 run 中的 `skipped_unconfirmed/verify_failed/failed/manual`；
- 本机 FIM 偏差（如有）；
- 待确认的 Incident 关联候选（若与资产关联）；
- 每条同时给出「依据/建议/下一步」，但不触发执行。

---

## 5. 数据模型与增量迁移

### 5.1 设计原则

1. **不改旧表结构、不删旧列、不重写旧表**；只新增 5 张辅助表。
2. 新表由新模块按需 `CREATE TABLE IF NOT EXISTS` 懒创建，不塞进 `Store.DDL` 主清单；旧数据库即使不执行迁移脚本也能启动（阶段 1/2 甚至不建表）。
3. 新表不设指向旧表的外键（软引用 + 应用层校验），避免历史数据/删除顺序造成迁移阻塞；`case_id`、`ref_id` 建索引。
4. 所有新增写入幂等；失败不影响原检测/工单主流程（旁路失败记录日志，不阻断原链路）。
5. 不新增 `schema_version` 的破坏性升级；如未来需要，单独在 `meta` 记录 `incident.schema_version` / `posture.schema_version`，不修改旧表。

### 5.2 新增表草案

#### `case_link`（Incident 关联关系）

```sql
CREATE TABLE IF NOT EXISTS case_link (
  link_id        TEXT PRIMARY KEY,
  case_id        TEXT NOT NULL,
  ref_type       TEXT NOT NULL,      -- event | alert | scan_finding | action | harden_run | artifact | review | host | asset
  ref_id         TEXT NOT NULL,
  role           TEXT NOT NULL,      -- primary_event | supporting_event | trigger_alert | supporting_alert | finding | response | harden_run | artifact | review | host | asset
  confidence     TEXT NOT NULL DEFAULT 'medium', -- high | medium | low | unknown
  basis          TEXT NOT NULL,      -- alert_event_id | create_from_alert | dedup_key | legacy_rule_title_window | host_time_window | manual | identity_unresolved
  status         TEXT NOT NULL DEFAULT 'tentative', -- candidate | tentative | confirmed | rejected | revoked
  reason         TEXT,
  is_primary     INTEGER NOT NULL DEFAULT 0,
  evidence_snapshot JSON,            -- 可选最小快照：仅摘要/哈希/关键字段，有大小上限
  created_at     TEXT NOT NULL,
  created_by     TEXT,
  confirmed_at   TEXT,
  confirmed_by   TEXT,
  revoked_at     TEXT,
  revoked_by     TEXT
);
CREATE INDEX IF NOT EXISTS idx_case_link_case ON case_link(case_id, status);
CREATE INDEX IF NOT EXISTS idx_case_link_ref ON case_link(ref_type, ref_id);
CREATE UNIQUE INDEX IF NOT EXISTS uq_case_link_active
  ON case_link(case_id, ref_type, ref_id, role)
  WHERE revoked_at IS NULL AND status != 'rejected';
```

- `status` 枚举在应用层校验；`candidate/tentative` 不进入已确认时间线；`rejected/revoked` 保留审计痕迹；
- `evidence_snapshot` 只保存最小证据（如 `event_id, ts, event_type, rule_id, host_id, sha256` 及短摘要），**不保存恶意样本、完整原始 payload 或大对象**；上限建议 16 KB/条，写入失败可降级为空并记录；
- 唯一索引防止同一 Incidents 重复确认同一引用；`is_primary` 的唯一性由 `IncidentService` 事务校验（同一 `case_id` 最多一个主告警/主事件）。

#### `case_timeline`（Incident 状态/人工记录）

```sql
CREATE TABLE IF NOT EXISTS case_timeline (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id     TEXT NOT NULL,
  ts          TEXT NOT NULL,
  kind        TEXT NOT NULL,         -- status_change | note | link_change | decision | system
  actor       TEXT,
  summary     TEXT NOT NULL,
  payload     JSON,
  ref_type    TEXT,
  ref_id      TEXT,
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_case_timeline_case_ts ON case_timeline(case_id, ts, id);
```

- 只追加，不更新/不删除；
- `status_change` 由 `CaseManager.update` 在同一逻辑操作中写入（失败降级：原工单更新仍成功，记录日志；后续可补偿，但不能反向阻塞业务）；
- `actor` 来自 `_authorize` 的上下文（用户名；静态 token / loopback 记 `__token__` / `__loopback__`）；
- 不把 `action_audit` 的行复制到本表；查询时按 `case_id` 只读合并。

#### `review_record`（Incident / 资产复查）

```sql
CREATE TABLE IF NOT EXISTS review_record (
  review_id      TEXT PRIMARY KEY,
  subject_type   TEXT NOT NULL,      -- incident | asset
  subject_id     TEXT NOT NULL,
  ts             TEXT NOT NULL,
  actor          TEXT,
  outcome        TEXT NOT NULL,      -- confirmed | false_positive | benign | resolved | needs_action | inconclusive
  summary        TEXT,
  evidence_refs  JSON,
  next_due       TEXT,
  created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_review_subject ON review_record(subject_type, subject_id, ts);
```

- 复查不是动作执行；不写 `action_audit`；不自动改变 `case_` 状态，除非调用方显式调用状态更新；
- `evidence_refs` 只用引用（snapshot_id/finding_id/run_id/alert_id/event_id），不复制正文。

#### `asset_alias`（资产身份/来源绑定）

```sql
CREATE TABLE IF NOT EXISTS asset_alias (
  alias_id     TEXT PRIMARY KEY,
  asset_id     TEXT NOT NULL,
  namespace    TEXT NOT NULL,        -- host_id | ip | hostname | harden_asset
  alias        TEXT NOT NULL,
  confidence   TEXT NOT NULL DEFAULT 'exact', -- exact | medium | manual
  source       TEXT,
  status       TEXT NOT NULL DEFAULT 'active', -- active | conflict | retired
  note         TEXT,
  created_at   TEXT NOT NULL,
  created_by   TEXT,
  confirmed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_asset_alias_asset ON asset_alias(asset_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_alias_active
  ON asset_alias(namespace, alias)
  WHERE status = 'active';
```

- 自动别名只在阶段 4 从 `asset` 的真实字段生成（ip/hostname），不根据告警方向 IP 生成；
- `namespace='harden_asset'` 只允许人工显式绑定；未绑定时 Posture 返回 `unbound`，不创建别名；
- `status='conflict'` 记录冲突以便诊断，但唯一索引只约束 active，冲突不参与解析。

#### `posture_snapshot`（资产安全状态时点摘要）

```sql
CREATE TABLE IF NOT EXISTS posture_snapshot (
  snapshot_id        TEXT PRIMARY KEY,
  asset_id           TEXT NOT NULL,
  ts                 TEXT NOT NULL,
  prev_snapshot_id   TEXT,
  algorithm_version  TEXT NOT NULL,
  inputs_hash        TEXT NOT NULL,
  overall            TEXT NOT NULL,  -- critical | high | medium | low | unknown
  coverage           REAL,
  confidence         TEXT,
  summary_json       JSON,
  delta_json         JSON,
  sources_json       JSON,           -- 数据源版本/时间/覆盖状态，不含大正文
  created_at         TEXT NOT NULL,
  UNIQUE(asset_id, inputs_hash, algorithm_version)
);
CREATE INDEX IF NOT EXISTS idx_posture_snapshot_asset_ts ON posture_snapshot(asset_id, ts);
```

- `inputs_hash` 覆盖计算所依赖的输入版本/时间（最近扫描快照、finding 更新时间、FIM 版本、加固 run 文件哈希、复查时间等）；相同输入重复刷新返回已有快照，不重复写入；
- `summary_json` 保存计数/最高严重级/待办摘要；`delta_json` 保存与 `prev_snapshot_id` 的差异；`sources_json` 保存每源可用性与覆盖状态；不复制 finding 正文；
- 快照不是事实源，可删除后从源数据重算；删除不影响任何扫描/工单/加固数据。

### 5.3 历史数据回填策略（阶段 3 执行）

1. **先备份**：`sqlite3 hornwork.db ".backup ..."`，确认 `PRAGMA integrity_check`；备份文件不提交仓库。
2. 运行 `ensure_incident_schema(store)`：只建 5 张表与索引（幂等）；不修改旧表。
3. 为既有 `case_` 追加 `case_timeline(kind='system')` 的「历史工单导入，原始流转不可恢复」提示（可选，默认只读时按需显示，避免大量写入）；若执行回填，必须记录 `meta` 中的 `incident.backfill_version`，保证只做一次。
4. 对既有告警/工单的关联：
   - 有 `case_.dedup_key` 且能找到同 `dedup_key` 的历史告警：生成 `case_link(status='tentative', basis='dedup_key')`，注明「历史推断，待确认」；
   - 只能按标题 + 5 分钟窗口匹配的：生成 `status='tentative', basis='legacy_rule_title_window'`，不当作确认；若标题/规则名匹配到多条，全部候选而非任选一条；
   - 无法匹配的：不建链接，只在详情显示 `legacy_unlinked`；
   - **不把历史工单的标题匹配升级为 confirmed**，避免把旧的弱关联固化成事实。
5. 已 prune 的事件：链接可保留（若告警存在），但 `evidence_state='missing'`；不尝试从备份回填生产库。
6. 回填失败可整体回滚：删除新增表或保留空表停用代码；旧表未被修改，数据不受影响。

### 5.4 证据保留与隐私

- 默认不改变 `Store.prune()` 的 30 天/7 天策略；不因为 Incident 关联而无限保留原始事件；
- 在创建关联时把**最小摘要**写入 `case_link.evidence_snapshot`（上限 16 KB），并记录原事件是否仍可用；
- 告警 payload 本身仍由旧策略长期保留（`prune` 不删 alert），可作为告警级证据；
- UI 明确显示「原始事件已按保留策略清理，仅保留关联时摘要」；
- 不把恶意文件内容、完整进程内存、凭据、个人数据复制进 `evidence_snapshot`；只存路径/hash/ID/摘要；
- 如业务要求更长保留，后续通过 `[incident].preserve_linked_event_days` 之类的独立配置评估，不默认改变全局 prune。

---

## 6. 服务与 API 设计

### 6.1 服务边界

建议新增（均为进程内调用现有 `Store`，不新增数据库连接）：

- `hornwork/incident/`：
  - `store.py`：`case_link`、`case_timeline`、`review_record` 的幂等 DDL 与 DAO；
  - `resolver.py`：从 `alert` payload/`event`/`case_` 推导候选与精确关联；`link_evidence`；
  - `service.py`：`IncidentService`（列表、详情、确认/拒绝/撤销关联、备注、状态更新、复查）；
  - `__init__.py`。
- `hornwork/posture/`：
  - `store.py`：`asset_alias`、`posture_snapshot` 的幂等 DDL 与 DAO；
  - `identity.py`：资产别名解析与冲突诊断；
  - `adapters.py`：只读适配 `asset`、`scan_finding`、`scan_snapshot`、`scan_diff_stat`、`scan/coverage`、FIM `baseline`/`file_*`、加固 run 文件、`vuln_record`、`case_link`/`review_record`；
  - `service.py`：`PostureService`（列表、详情、历史、重算快照、复查、绑定别名）；
  - `__init__.py`。
- `hornwork/web/api/incidents.py`、`hornwork/web/api/posture.py`：只做参数校验、权限上下文、调用服务、响应封装；不写 SQL。
- `hornwork/web/api/capabilities.py`（或并入现有集成状态接口）：返回 Lite 能力声明，供前端显示未覆盖模块。

**依赖方向：** `posture -> incident`（引用 Incident 关联与共享复查表）可以接受；`incident` 不依赖 `posture` 的聚合逻辑，只依赖 `Store` 与自身 resolver，避免循环。若需要显示资产名，由 Web 层或 `asset_alias` 辅助查询，不把 Posture 计算放进 Incident。

### 6.2 API 约定（适配现有静态路由）

`hornwork/web/routing.py` 当前是**精确路径字典**，不支持 `/:id` 动态段。为最小改动，本轮设计使用**查询参数/请求体传 ID**，不引入动态路由框架：

| 方法 | 路径 | 权限 action | 说明 |
|---|---|---|---|
| GET | `/api/incidents?status=&severity=&q=&limit=` | `read` | Incident 列表（复用 `case_`，附证据数/不确定性/最近活动） |
| GET | `/api/incidents/detail?case_id=CASE-...` | `read` | 详情：摘要、时间线、证据、候选、复查、可执行动作 |
| POST | `/api/incidents/links` | `write` | 人工确认/创建关联；body 含 `case_id, ref_type, ref_id, role, reason` |
| POST | `/api/incidents/links/revoke` | `write` | 撤销关联；body 含 `link_id, reason` |
| POST | `/api/incidents/links/reject` | `write` | 拒绝候选关联（保留审计痕迹） |
| POST | `/api/incidents/notes` | `write` | 追加人工备注/决策；body 含 `case_id, kind, summary, refs` |
| POST | `/api/incidents/status` | `write` | 状态/结论更新；内部复用 `CaseManager.update`，并写时间线 |
| POST | `/api/incidents/reviews` | `write` | 新增 Incident 复查 |
| GET | `/api/posture?limit=&severity=&status=` | `read` | 资产态势列表（每资产当前摘要/变化/待办数） |
| GET | `/api/posture/detail?asset_id=...` | `read` | 资产安全状态详情（维度/待办/变化/未覆盖） |
| GET | `/api/posture/history?asset_id=...&limit=` | `read` | 资产态势快照历史与差异 |
| POST | `/api/posture/refresh` | `write` | 仅从现有数据重算快照；**不发起扫描/网络/加固** |
| POST | `/api/posture/reviews` | `write` | 新增资产复查 |
| POST | `/api/posture/aliases` | `write` | 人工资产绑定（含 `harden_asset`）；阶段 4 |
| GET | `/api/capabilities` | `read` | 返回 profile、各模块 `available/read_only/not_loaded/not_covered` |

**路由注册注意：**

- GET 路由按现有 `add(path, GET_HEAD, handler, action="read")` 加入；
- POST-only 路由按当前工作区 `lookup()` 的 POST 主表分支注册（`add(path, POST, handler, kind="post", action="write")`）即可；**该分支依赖当前未提交的 `routing.py` 改动**；若该改动未合入，需按现有 `POST\x00<path>` 复合键注册，不能假设 `lookup()` 已支持；
- 与 GET 共用路径的 POST 仍沿用现有复合键方式；
- 不改变 `/api/cases` 的既有语义；新事件页走 `/api/incidents/*`，旧页面仍可走 `/api/cases`；
- 响应沿用 `{ts, items, count}` 风格；错误沿用 `_HttpError` 的 `{code,message,retryable,detail}`；
- 详情响应附带 `capabilities`（本模块是否可用）与 `uncertainty`；无数据不等于 500，Lite 未加载模块返回 200 + `not_loaded` 能力声明或 409/422 的明确业务错误，由各接口约定统一。

### 6.3 权限矩阵

沿用 `hornwork/auth/policy.py:19-44`：`read` 最低 LOA2；`write/admin/sensitive/ssh/sudo` 最低 LOA3；角色白名单与 LOA 是 AND。

| 动作/接口 | viewer | operator | admin | 说明 |
|---|---|---|---|---|
| GET `/api/incidents*`、`/api/posture*`、`/api/capabilities` | 允许（LOA2） | 允许（LOA2） | 允许（LOA2） | 只读；仍走 `_authorize` 与 LOA 检查 |
| POST links/notes/status/reviews、posture refresh/aliases | 拒绝（403） | 允许（需 LOA3） | 允许（需 LOA3） | `Route.action='write'`；不新增角色 |
| 导出/报告 `/api/export`、`/api/report` | 拒绝 | 允许（需 LOA3） | 允许（需 LOA3） | 现有 `sensitive` 不变 |
| 认证管理 `/api/auth/*` | 拒绝 | 拒绝 | 允许（需 LOA3） | 现有 `admin` 不变 |

- 静态 Bearer token 与 loopback 开发通道保持现有 `ops`/非用户通道语义（`authorize.py:45-74`）；业务写入仍记录 `actor` 为对应系统身份；
- 所有新路由默认 `audit=True`，真实用户请求自动写 `console_access`（`auth_audit`）；
- 业务记录写入 `case_timeline`/`review_record`，不往 `action_audit` 追加非处置动作；`action_audit` 哈希链验证（`audit_verify`）不受影响；
- 前端 `requiresAdmin` 只做 UX 隐藏，真正边界仍是后端 403；
- 不在前端信任 `capabilities` 做授权；Lite 能力只影响展示和调用可用性，不替代权限。

### 6.4 性能与降级

- 列表分页（`limit` 上限建议 200），详情按需加载；时间线按 `(case_id, ts, id)` 索引；不一次性 `json.loads` 全表；
- 关联解析优先按主键取 `event`/`alert`，避免全表 JSON 扫描；候选生成限制时间窗和主键集合；
- Posture 列表优先读最新 `posture_snapshot` 摘要（阶段 4）；无快照时才按需计算（阶段 2）；避免列表页对每个资产重跑 coverage/diff 大查询；
- 加固文件读取加缓存（按文件 mtime/size），列表只读最近 N 个 run，避免大目录全量解析；
- 旁路失败降级：`case_timeline` 写入失败不影响 `case_` 状态更新（记录日志/计数器）；Posture 单个数据源失败显示 `source_error` 而不是整个接口 500；
- 所有查询只读参数化 SQL，继续使用 `Store` 的 `execute/query/query_one`；不新增自建连接。

---

## 7. Web 信息架构

### 7.1 目标导航

一级入口改为两个业务对象，其余能力降为「数据源/运维」：

```text
安全事件（/incidents）           ← 主入口：事件列表、时间线、证据、处置、复查
资产态势（/posture）             ← 主入口：资产状态列表、详情、变化、待办
数据源（可折叠）
  ├─ 检测：原始事件流 /detection/events、告警 /detection/alerts、规则、情报、验证、引擎贡献
  ├─ 扫描：总览、问题清单、快照对比、覆盖率、CVE 库、报告（/scan/*）
  ├─ 加固：/harden
  ├─ 漏洞档案：/vuln
  └─ 工单（兼容旧入口）：/detection/cases
平台
  ├─ 身份认证 /auth
  └─ 平台安全 /security
```

**兼容原则：** 旧路径不删除，旧页面不立即下线；`/detection/cases` 保留；「工单」与「安全事件」是同一 `case_` 的不同入口，不产生第二份数据。导航措辞在方向确认后再定（见第 12 节）。

### 7.2 事件列表页（`/incidents`）

- 顶部：待处理数 / 调查中 / 已遏制 / 待确认关联 / 证据不足数；
- 列表列：事件（case_id + 标题）、严重级、状态、结论、受影响主机/资产、告警/事件计数、证据完整度、最近活动时间；
- 过滤：状态、严重级、时间范围、是否含未确认候选；
- 行点击进入详情；不把旧工单列表和事件列表做成两套数据；
- 空态说明「尚未有事件」与「本环境未启用检测/未覆盖」的区别。

### 7.3 事件详情页（`/incidents/detail?case_id=`）

建议页面自上而下：

1. **头部**：标题、case_id、严重级、状态、结论、关联主机/资产、时间范围、证据完整度徽标；操作按钮（更新状态/结论、添加备注、复查）；
2. **发生了什么**：确定性摘要（主告警/规则/引擎/级别、事件与告警数量、当前处理阶段）；
3. **notifications/不确定性横幅**：证据缺失、仅 tentative/candidate、身份未解析、原始事件已清理；
4. **时间线**：按时间升序/降序切换；每条有来源类型、时间、摘要、可展开证据；未知时间单独区；
5. **依据**：已确认证据列表（事件/告警/扫描 finding/加固 run/产物），带 `confidence/basis/原始可用性`；
6. **待确认关联**：候选与 tentative 列表，展示「为什么认为是相关」与「证据不足原因」；人工确认/拒绝；
7. **处理记录**：处置动作（来自 `action_audit`，只读，含模式/结果/回滚信息）、人工备注、状态变化；无处置时明确显示「尚未执行处置」；
8. **复查**：复查历史与新增复查（不触发扫描/响应）；
9. **来源下钻**：跳转原始事件流、告警、工单旧页、扫描 finding/加固运行详情（只读）。

### 7.4 资产态势列表页（`/posture`）

- 顶部：资产数、有开放风险数、未知/未覆盖数、最近成功扫描/重算时间；
- 列表列：资产（IP/主机名/角色/关键性）、总体状态、开放风险数（按严重级）、覆盖度/置信度、相比上次变化、待处理数、最近复查；
- 明确区分「低风险」与「未知/未覆盖」；后者不能显示为绿色；
- 过滤：状态、覆盖状态、是否启用、关键性、有无待处理；
- 点击进入资产详情。

### 7.5 资产详情页（`/posture/detail?asset_id=`）

1. **当前状态卡**：总体状态（critical/high/medium/low/unknown）、覆盖度、置信度、最近计算时间、上次成功扫描时间；
2. **相比上次**：新增/已修复/仍存在/回归、最高严重级变化、覆盖度变化、复查结论变化；不足两次快照时显示「首次基线」或「暂无历史」；
3. **待处理**：按严重级排序的开放 finding / 加固待确认/失败项 / FIM 偏差 / 未确认 Incident 候选；每条含修复建议与来源；
4. **分维度**：已知风险、配置检查、基线偏差、文件完整性、整改建议、复查、关联事件；
5. **未覆盖能力**：来自 `/api/capabilities`，如「Lite：未加载扫描/加固执行/取证/靶场」「非本机资产无 FIM 基线」「无 CVE 数据，D3 仅 partial」；
6. **证据与历史**：快照历史、diff 明细、扫描报告/覆盖率下钻；不复制原始扫描大表。

### 7.6 总览页与旧页面的关系

- 当前 `OverviewView.vue` 的五大域卡片（检测/漏洞/扫描/认证/加固）保留为「数据源摘要」，但新增顶部「事件态势」「资产态势」两个主卡；
- 旧页面的详细数据仍作为下钻；不删除 `EventsView`、`AlertsView`、`CasesView`、`FindingsView`、`DiffView`、`HardenView` 等；
- 现有未提交的前端样式/布局改动不在本方案覆盖范围；后续实现新页面时复用现有 `StatCard/ToneBadge/EChart` 等组件，不重建设计系统。

---

## 8. Lite 模式

### 8.1 配置与默认

新增可选配置（不改现有键的语义）：

```toml
[general]
profile = "full"   # full（默认）| lite
```

- 默认 `full`，现有部署行为不变；
- `lite` 只影响**启动装配与能力声明**，不改变数据库 schema、不删除全量数据；
- 配置读取仍走 `config.py` 的 `DEFAULTS`/`deep_merge`/`cfg_get`；不新增第三方库。

### 8.2 模块加载建议

| 能力 | full | lite | Lite 下页面/API 表达 |
|---|---|---|---|
| 配置/schema/store/bus/ctl/web | 加载 | 加载 | 正常 |
| 认证/授权/auth_audit/action_audit | 加载 | 加载 | 正常；权限不降级 |
| 事件入库、告警、工单/Incident、Posture 聚合 | 加载 | 加载 | 正常（Posture 仅聚合已有数据） |
| 基础主机规则/Sigma 匹配（轻量） | 加载 | 可选（建议加载） | 若跳过，显示检测能力未覆盖 |
| Hash/SigDB 文件扫描 | 加载 | 可选（建议加载） | 显示是否启用 |
| YARA / ClamAV | 加载 | **默认不加载** | `not_loaded`，不返回空「无命中」 |
| NetPipeline/网络规则 | 加载 | **默认不加载** | 网络检测未覆盖 |
| ScanWindowGate / 扫描任务执行 | 可选/由 CLI 驱动 | **不加载**，不执行 nmap/nuclei/lynis/testssl | 已有 scan 数据只读展示；新扫描标 `not_covered` |
| 加固检查/执行/回滚 | CLI/文件状态 | **不加载执行器**；文件状态可只读展示 | 配置检查/整改执行未覆盖；已绑定历史 run 可只读 |
| 取证/内存扫描/持久化检查 | 按配置 | **默认不加载** | 未覆盖；仅展示历史记录（如有） |
| Lab/靶场 | 独立 | **不加载** | 未覆盖 |
| Forensics/VerifyRunner | 按需 | **不加载执行** | 检测验证未覆盖；不把空结果当通过 |

- Lite 启动时不得实例化/启动重型引擎与子进程（YARA/ClamAV/网络采集/扫描进程/加固 shell）；
- 不对扫描/加固目录做写操作；`scan.store.init_schema` 只在有只读需求时惰性建表（或已存在则读取），不主动创建扫描任务；
- 如读取全量数据库中的历史扫描/加固数据，必须标注「历史数据只读展示，Lite 未执行检查」；不得把历史数据当成当前覆盖；
- 切回 `full` 无需迁移；新表/旧表均兼容。

### 8.3 能力声明

`GET /api/capabilities` 返回示例：

```json
{
  "profile": "lite",
  "modules": {
    "detection": {"state": "available"},
    "incident": {"state": "available"},
    "posture": {"state": "available", "limitations": ["scan_engines_not_loaded", "harden_not_loaded"]},
    "scan": {"state": "read_only", "reason": "scan_engines_not_loaded"},
    "harden": {"state": "not_covered", "reason": "harden_executor_not_loaded"},
    "forensics": {"state": "not_covered", "reason": "forensics_not_loaded"},
    "lab": {"state": "not_covered", "reason": "lab_not_loaded"}
  }
}
```

- 状态枚举：`available`（已加载可读写）、`read_only`（只读已有数据）、`not_loaded`（模块未加载）、`not_covered`（能力未覆盖/无数据）、`degraded`（部分覆盖）；
- 前端在所有主页面展示「未覆盖能力」条，不只看设置页；
- 能力声明是展示与降级依据，不是授权依据；所有写接口仍由 `_authorize` 判定；Lite 下 `POST /api/posture/refresh` 可以只读重算，不触发扫描；
- 未加载模块的 API 不得返回误导性的 200 空列表；应返回能力对象/明确错误码，并由前端显示原因。

---

## 9. 实施阶段与最小可交付单元

> 说明：以下为拟实施计划，**本轮不执行**。每个阶段都可单独评审、单独发布、单独回滚；阶段 1/2 不做 schema 变更，风险最低。

### 阶段 0：调研与设计确认（本轮）

- **目标**：完成现状审视、领域模型、迁移与阶段设计；
- **涉及文件**：仅新增本设计文档；不修改代码；
- **数据迁移**：无；
- **兼容风险**：无（只读检查工作区）；
- **回滚**：删除本设计文档即可；
- **验收**：用户确认业务方向、Incident/工单关系、Posture 范围与 Lite 默认值。

### 阶段 1（M1）：Incident 只读聚合（零表变更）

**最小交付**：在不改数据库的前提下，提供 `/api/incidents`、`/api/incidents/detail` 只读接口和事件列表/详情页面骨架；展示工单 + 由现有 payload 推导的关联，明确标注不确定性。

- **涉及文件（拟新增/修改）**：
  - 新增 `hornwork/incident/__init__.py`、`resolver.py`、`service.py`（只读路径；本阶段不写新表）；
  - 新增 `hornwork/web/api/incidents.py`；修改 `hornwork/web/routing.py`（注册 GET 路由）、`hornwork/web/server.py`（引入 mixin）；
  - 修改 `frontend/src/router/nav.ts`、`frontend/src/router/index.ts`（新增 `/incidents`、`/incidents/detail` 但先允许隐藏/灰度）；新增 `frontend/src/views/incidents/IncidentListView.vue`、`IncidentDetailView.vue`（或等价命名）；
  - 新增 `tests/test_incident_read.py`、`tests/test_incident_api_permissions.py`（或合并）。
- **数据迁移**：无；不创建新表；不修改 `case_`/`alert`/`event`。
- **兼容性风险**：
  - 旧告警 payload 可能无 `event_id`、旧 case 只靠 dedup/title；必须按「不确定」展示，不能据此自动确认；
  - `routing.py`/`nav.ts`/`server.py` 与当前未提交改动有文件重叠，实施前需 rebase/协调；
  - 详情页不能泄露 `action_audit` 中与当前用户无关的敏感详情；只读展示按现有 `read` 权限；
  - 大告警 payload 反序列化性能；分页与按需加载。
- **回滚**：移除新路由注册与前端入口（或关闭实验开关），删除新增文件；不触数据库，无需数据回滚；旧页面/API 不变。
- **验收标准**：
  1. 合成 1 条 event + 1 条带 `event_id` 的 alert + 1 个 case：详情能显示「事件→告警→工单」时间线，摘要/依据/状态完整；
  2. 无 `event_id` 的告警只出现在「待确认/证据不足」，不进入已确认时间线；没有自动关联；
  3. 已 prune 的 event 显示「原始事件不可用」，不伪造成有证据；
  4. viewer（LOA2）GET 200、POST 不存在/403；operator/admin 按现有权限；未认证 401；
  5. 旧 `/api/cases`、`/api/events`、`/api/alerts` 响应不变；`PRAGMA table_list` 新旧一致；
  6. 测试断言无 Scan/Action/Harden 执行调用（mock/未导入）。

### 阶段 2（M2）：Posture 只读聚合（零表变更）

**最小交付**：提供 `/api/posture`、`/api/posture/detail`、`/api/posture/history` 只读接口和资产态势列表/详情页面骨架；按资产聚合现有来源，显示覆盖度与未覆盖能力；不运行扫描/加固。

- **涉及文件（拟新增/修改）**：
  - 新增 `hornwork/posture/__init__.py`、`identity.py`（只读身份解析，先用内存/现表，不建 alias 表）、`adapters.py`、`service.py`；
  - 新增 `hornwork/web/api/posture.py`；修改 `routing.py`/`server.py`；
  - 修改 `nav.ts`/`router/index.ts`；新增 `frontend/src/views/posture/PostureListView.vue`、`PostureDetailView.vue`；
  - 新增 `tests/test_posture_read.py`。
- **数据迁移**：无；不建 `asset_alias`/`posture_snapshot`；不写 hardening/scan。
- **兼容性风险**：
  - `host_id` 与 `asset_id` 无映射；必须显式显示「未入台账/身份未解析」，不能按 IP 强行关联；
  - `asset_id` 可能为空/历史资产停用；台账变化要处理；
  - 加固文件可能不存在、损坏、版本旧；按源降级为 `unbound`/`source_error`；
  - 扫描从未运行、快照不足、引擎失败；必须返回 `unknown/partial`；
  - `scan.api.list_assets()` 未注册路由不影响本阶段（新 Posture 直接读表），但不要在阶段 2 顺带改扫描路由表；
  - 读取加固/扫描文件或表不得触发 `init_schema` 写入之外的操作；不要调用 `runner`/`executor`。
- **回滚**：移除新接口/页面入口与文件；不触数据库；旧扫描/加固/漏洞页面不受影响。
- **验收标准**：
  1. 合成 1 台 self 资产 + 1 台 server 资产：资产详情显示开放 finding、严重级、修复建议、覆盖度；
  2. 无扫描数据：`overall=unknown` / `coverage` 明确；不显示「安全」；
  3. 两次扫描快照（含 new/fixed/persisting/regressed）：变化区正确；引擎失败/partial 不误报已修复；
  4. 非本机资产 FIM 基线显示 `not_covered`；加固 run 未绑定时显示 `unbound` 而不是归到 A 资产；
  5. 同 IP 两个 asset 时身份解析显示冲突，不自动选择；
  6. viewer/operator/admin 只读权限符合矩阵；无任何扫描/加固/网络调用。

### 阶段 3（M3）：关联与时间线持久化（新增 3 张表）

**最小交付**：`case_link`、`case_timeline`、`review_record` 落地；人工确认/拒绝/撤销关联、备注、状态变化、复查有持久记录；自动建单改为显式关联；历史工单可选回填。

- **涉及文件（拟新增/修改）**：
  - 新增 `hornwork/incident/store.py`（3 表 DDL/DAO）；修改 `hornwork/incident/resolver.py`、`service.py`（写路径）；
  - 修改 `hornwork/respond/case.py`（`CaseManager.update` 追加 timeline；`create_from_alert` 可返回/写入显式 link，保持返回类型兼容）；修改 `hornwork/daemon.py`（`auto_case` 改为显式关联，弱关联降级；保留旧行为开关）；
  - 新增 `/api/incidents/links`、`/links/revoke`、`/links/reject`、`/notes`、`/status`、`/reviews` 写接口（`hornwork/web/api/incidents.py` + routing/server）；
  - 新增迁移/回填脚本 `hornwork/incident/migrate.py`（可被 CLI/运维显式调用，或首次 `ensure_schema`）；新增 `tests/test_incident_links.py`、`tests/test_incident_migration.py`；
  - 前端事件详情增加确认/拒绝/备注/状态/复查操作与权限隐藏（阶段 2 页面演进）。
- **数据迁移**：新增 3 表及索引；不修改旧表；历史回填按 5.3 为 tentative/legacy，不将弱关联升级为 confirmed；迁移前备份；幂等版本记录。
- **兼容性风险**：
  - `auto_case` 改变可能影响现有「同 dedup/5 分钟同规则名复用」行为；用 feature flag（如 `[incident].explicit_link=true`）默认关闭/灰度开启，旧行为保留；
  - 现有工单状态更新路径（ctl/Web/playbook）可能不经过新 timeline；需统一在 `CaseManager` 内写，确保所有入口覆盖；
  - 并发：`case_timeline` 写入与工单更新需尽量原子/幂等；按现有 `Store` RLock 与 SQLite 事务处理；
  - 回填错误关联风险：只生成 tentative，不自动确认；
  - 新增 POST-only 路由依赖当前工作区 `lookup()` 的 POST 主表分支；未合入时使用复合键；
  - 写操作权限/审计：所有写接口 `action=write`；不要因新增接口绕过 `_authorize`；
  - 不把业务记录写入 `action_audit`，避免污染处置哈希链语义。
- **回滚**：关闭 `explicit_link` 开关恢复旧 auto_case；移除写接口/入口；新表保留（不删数据）；如必须清空，先备份再删除 3 张新表；旧表/旧数据未修改。
- **验收标准**：
  1. 新建/迁移后 schema 幂等：连续执行两次无错误、无重复索引；`PRAGMA integrity_check` 通过；
  2. 同一告警精确 `event_id` 关联为 confirmed；dedup/title 旧匹配为 tentative，需人工确认；
  3. 人工确认/拒绝/撤销写 `case_link` + `case_timeline`（actor/时间/reason），重复确认幂等；
  4. 工单状态变更（Web/ctl/playbook 路径）均产生 `case_timeline` 状态记录；
  5. `action_audit` 哈希链 `audit_verify` 仍通过；业务写不追加到该链；
  6. 历史工单在无新表数据时仍可读；回填不产生 confirmed 的弱关联；
  7. viewer 写接口 403、operator LOA3 允许，未认证 401；
  8. 迁移前备份、失败恢复流程演练通过。

### 阶段 4（M4）：Posture 快照、变化与复查（新增 2 张表）

**最小交付**：`asset_alias`、`posture_snapshot` 落地；资产态势可重算、可对比上次、可查历史；支持人工资产绑定（尤其加固 run），支持资产复查；仍不执行扫描/加固。

- **涉及文件（拟新增/修改）**：
  - 新增 `hornwork/posture/store.py`（2 表 DDL/DAO）；扩展 `identity.py`（alias 解析/冲突）、`adapters.py`、`service.py`（refresh/diff/review/alias）；
  - 新增 `POST /api/posture/refresh`、`/api/posture/reviews`、`/api/posture/aliases`；修改 `routing.py`/`server.py`；
  - 修改 `frontend/src/views/posture/PostureListView.vue`、`PostureDetailView.vue` 增加变化/历史/复查/绑定；
  - 新增 `tests/test_posture_snapshot.py`、`tests/test_asset_alias.py`；
  - 可选（非必需）：scan runner 完成后调用 posture 重算的钩子——建议先通过显式 refresh/API，避免在阶段 4 改扫描链路。
- **数据迁移**：新增 2 表及索引；从 `asset` 生成自动别名（ip/hostname；冲突不写 active）；不修改旧表；首次 refresh 生成快照；无历史快照时显示「首次基线」。
- **兼容性风险**：
  - `asset_alias` 冲突/双角色：`UNIQUE(namespace, alias) WHERE status='active'` 阻止歧义；不要为了让列表好看而自动挑一个资产；
  - 加固 run 的 `A/B/C` 误绑定：只有人工 `namespace='harden_asset'` 别名才计入；自动流程绝不绑定；
  - `inputs_hash` 必须覆盖所有影响结果的源版本（扫描快照、finding 更新时间、FIM、run 文件哈希、复查、算法版本）；否则会返回陈旧快照；
  - 快照刷新幂等并发：两个请求同时生成需唯一约束/事务处理，冲突返回已有快照；
  - 删除/重建快照可接受（非事实源），但不要影响 `scan_snapshot`/`scan_diff_stat`；
  - `POST /api/posture/refresh` 是写动作且需 LOA3，但要明确“只重算，不扫描”。
- **回滚**：停用 refresh/alias/review 写入口；新表保留或备份后删除；Posture 回到阶段 2 的即时只读计算；扫描/加固数据无影响。
- **验收标准**：
  1. 同一资产连续两次 refresh：`inputs_hash` 相同则返回同一快照，不重复插入；输入变化则生成新快照并链接 `prev_snapshot_id`；
  2. 详情显示与上次的 new/fixed/persisting/regressed、覆盖度变化；不足两次快照显示首次基线/无历史；
  3. 引擎失败/partial 时变化标 `partial`，不把未扫到当已修复；
  4. 自动别名正确解析本机/已登记主机；冲突资产返回 `identity_unresolved`；
  5. 加固 run 未绑定显示 `unbound`；人工绑定后再刷新才计入，撤销别名后不再计入；
  6. 复查写入 `review_record`，不改变工单状态除非显式调用；不触发扫描/加固；
  7. 删除 `posture_snapshot` 行后可重新计算恢复，源数据不变；
  8. 权限/审计回归通过。

### 阶段 5（M5）：Lite profile 与 Web 主入口整合

**最小交付**：`profile=lite` 可启动、不加载重型模块、能力声明可见；导航以事件/资产态势为主入口，旧页面保留；完整版回归。

- **涉及文件（拟新增/修改）**：
  - 修改 `hornwork/config.py`（DEFAULTS 增加 `general.profile`，不改变现有键）；修改 `hornwork/daemon.py`（`_build_components` 按 profile 条件装配重型组件；不实例化 YARA/ClamAV/NetPipeline/ScanWindowGate/Forensics 等）；
  - 新增能力声明服务/handler（如 `hornwork/web/api/capabilities.py`，注册 `/api/capabilities`）；修改 `routing.py`/`server.py`；
  - 修改 `frontend/src/router/nav.ts`、`router/index.ts`（主导航新增事件/态势，旧入口下沉；`/overview` 增加两个主卡）；新增/调整视图（事件/态势入口）；修改 `OverviewView.vue`（保留现有未提交改动）；
  - 新增 `tests/test_lite_profile.py`、`tests/test_routes_compat.py`、`frontend/tests/nav.spec.ts`（如项目前端测试惯例允许）。
- **数据迁移**：无 schema 变更；`profile` 仅启动装配开关；全量/精简可随时切换；不删任何旧数据。
- **兼容性风险**：
  - Lite 下旧 API（如 `/api/scan/*`、`/api/harden/status`）可能仍存在但依赖未加载模块；需返回能力声明/空结构并明确原因，不能 500；
  - 旧页面仍可访问，但 Lite 中展示「未覆盖」；不要隐藏所有旧页面导致用户无法下钻；
  - `OverviewView.vue`、`nav.ts`、`routing.py` 与未提交改动重叠，需先协调；
  - 基线测试（515 用例）与 Web 布局测试必须回归；Lite 的条件装配不能影响 full；
  - 禁止在 Lite 中调用 `runner`/`executor`/`sh`；需用测试 mock 断言。
- **回滚**：`profile` 设回 `full` 重启；或回滚代码版本；无数据迁移可回滚；旧导航/页面重新启用；新表/快照不影响启动。
- **验收标准**：
  1. Lite 启动时 mock 断言不构造 YARA/ClamAV/NetPipeline/ScanWindowGate/Forensics，未启动扫描/加固/取证子进程；
  2. `/api/capabilities` 准确返回各模块状态；页面显著显示「未覆盖能力」；
  3. Lite 下事件/工单/Incident 读写、Posture 只读聚合仍可用；不触发主动扫描/加固/处置；
  4. full 模式原有功能与测试通过；旧路由 `/detection/*`、`/scan/*`、`/harden`、`/vuln`、`/auth`、`/security` 仍可访问；
  5. 导航以「安全事件」「资产态势」为主，其他入口可下钻；
  6. 权限矩阵与审计回归通过；未认证/越权不因 Lite 放宽。

### 阶段 6（M6）：验收、文档与发布准备（非本轮）

- **目标**：完整回归、合成数据演练、性能/迁移/回滚演练；补充运维文档与发布说明；不新增业务能力；
- **涉及文件**：测试、`docs/` 运维/迁移说明、`CHANGELOG.md`（在用户批准实施后）；
- **数据迁移**：仅演练备份/恢复，不新建 schema；
- **兼容风险**：低；
- **回滚**：版本回退 + `profile=full`；
- **验收**：阶段 1-5 全部验收项 + 515（或当时基线）测试 + 性能基线 + 数据完整性检查通过。

### 9.1 阶段依赖与最小可交付顺序

```text
阶段 0（评审）
   ├─> M1 事件只读 ──> M3 关联/时间线持久化 ──> M4 快照/复查
   └─> M2 资产只读 ──────────────────────────────┘
                                                      └─> M5 Lite + 主入口 ──> M6 发布准备
```

- M1、M2 可以并行开发，但都必须**零表变更**先验证业务方向；
- M3 依赖 M1 的 resolver/页面骨架；M4 依赖 M2 的适配器；
- M5 可在 M3/M4 稳定后收口，也可以在 M1/M2 之后先做导航灰度（但 Lite 能力声明需覆盖全部模块，建议放在最后）。

---

## 10. 验证方案（合成/已授权无害数据）

### 10.1 测试数据原则

- 全部使用临时 SQLite（`HORNWORK_DATA_DIR` 指向临时目录或 `Store(tmp_path)`），不连接生产库；
- 合成事件/告警/资产/扫描结果（JSON 字符串），不运行真实 nmap/lynis/nuclei/testssl/加固 shell；
- 不包含恶意样本、真实凭据或外网地址；不访问网络；
- 执行类模块用桩（mock/fake）断言未被调用；
- 使用现有 `tests/` 风格（unittest/pytest 以仓库为准）；每个阶段新增独立测试文件。

### 10.2 核心数据集

**数据集 I（Incident）：**

| 用例 | 合成数据 | 期望 |
|---|---|---|
| I-1 精确关联 | `event E1`；`alert A1`（payload.event_id=E1，dedup_key=d1）；`case C1`（dedup_key=d1） | A1→E1、A1→C1 为 confirmed；时间线顺序正确 |
| I-2 无 event_id | `alert A2`（payload 无 event_id，dedup_key=d2） | alert 可显示；E 关联为「缺失」；不自动确认任何 event |
| I-3 同 dedup 不同时间 | `case C3` 已关闭（dedup_key=d3）；新 `alert A3`（d3，level 12） | 不应静默并入旧事件；默认出现 tentative/candidate，并提示「已关闭工单复发」；不建重复工单或按配置新建 |
| I-4 同规则名不同主机 | `alert A4`/`A5` 同 rule_name、不同 host、间隔 <5 分钟 | 不应靠标题自动合并为同一 Incident；最多候选 |
| I-5 事件已 prune | `alert A6`（event_id=E6），E6 不在 event 表 | 显示「原始事件不可用」；不崩溃；不伪造证据 |
| I-6 历史弱关联 | 旧 `case C7` 只有 title 匹配，无 dedup | 回填为 tentative/legacy；人工确认后才 confirmed |
| I-7 手动确认/撤销 | 对候选 C8 调用 links → revoke | 状态/时间线/actor/reason 正确；revoke 后不再计入确认时间线；旧工单不变 |
| I-8 状态流转 | open→investigating→contained→closed→open | 每步 `case_` 状态正确；`case_timeline` 有记录；非法迁移返回 False 且不写时间线 |
| I-9 权限 | viewer/operator/admin × GET/POST | 按 6.3 矩阵；未认证 401；业务写记 actor |
| I-10 审计链 | 执行一次 action/playbook | `action_audit` 链仍可验证；新增事件/工单操作不追加到该链 |

**数据集 P（Posture）：**

| 用例 | 合成数据 | 期望 |
|---|---|---|
| P-1 基础态势 | asset self（ip 127.0.0.1, hostname host-a）；2 个 open finding（高/中） | 状态 high/medium（按规则）、待处理 2 条、修复建议来自 evidence/vuln |
| P-2 变化 | 两次 scan_snapshot + scan_diff_stat：new=1/fixed=1/regressed=1 | 变化区正确；修复项不在待处理；回归项高亮 |
| P-3 扫描缺失 | 无 scan_snapshot/finding | overall=unknown；不显示安全；coverage 低 |
| P-4 引擎失败 | snapshot partial/engine error | 不把未复现当 fixed；变化标 partial/unknown |
| P-5 FIM | self 资产 baseline + file_modify 事件；非本机资产 | self 显示偏差；非本机 `not_covered` |
| P-6 加固未绑定 | run 文件 asset_id=A、role=A | 显示 unbound；不归入任何 asset；不出现绿色通过 |
| P-7 加固人工绑定 | 人工 alias harden_asset:A → asset X，refresh | X 出现对应 run 的检查结果；撤销绑定后消失 |
| P-8 身份冲突 | 两个 asset 同 hostname/ip | `identity_unresolved`；不自动选择；不并入任何一个 |
| P-9 快照幂等 | 连续 refresh 相同输入；再改一条 finding | 第一次返回同快照；修改后新快照，prev 正确 |
| P-10 复查 | 写入 asset review，改 outcome | 历史/详情显示；不改变 scan_finding/工单；不触发执行 |
| P-11 权限 | viewer/operator/admin × refresh/alias/review | 按 6.3；viewer 写 403；静态 token/loopback 行为不变 |

**数据集 L（Lite）：**

- 以 `profile=lite` 启动，mock 重型组件构造器，断言未调用；
- `/api/capabilities` 覆盖扫描/加固/取证/靶场/网络检测/引擎；
- 在 Lite 下访问旧扫描/加固 API：返回明确能力状态，不 500，不执行；
- 切回 `profile=full` 后原有测试通过。

### 10.3 历史兼容性检查

- 迁移前/后 `.tables` 对比：仅新增 5 张表，无旧表列变化；
- 旧 case 列表/详情/状态更新仍工作；无新表时启动成功（阶段 1/2）；
- 空库启动：新表不阻塞、不依赖旧数据；
- 旧版 `case_.dedup_key` 为空/标题含中文/已关闭重开等边界可读；
- 重复执行 `ensure_schema` 和回填脚本幂等；
- 备份恢复演练：`.backup` 副本可独立打开，integrity_check 通过。

---

## 11. 风险与回滚总表

| 风险 | 影响 | 缓解 | 回滚 |
|---|---|---|---|
| 关联错误（弱关联当事实） | 事件时间线误导、责任误判 | 分级置信度；只有精确 event_id/人工确认进 confirmed；旧匹配降级 tentative；显示不确定性 | 关闭新关联开关；停用写接口；历史回填可回退到空表 |
| 原始事件已 prune | 证据链断裂 | 关联时最小摘要；明确提示；不伪造；告警 payload 作为告警级证据 | 不影响旧数据；无需回滚 |
| 告警 payload 解析成本/大对象 | 页面慢/内存 | 分页/按需解析；只取必要字段；不整表 join payload | 回归旧页面；新接口可禁用 |
| 身份误匹配（IP/双角色） | 资产风险错算 | 显式 alias + 冲突不自动解析；不拿告警方向 IP 当资产 | 停用 alias 解析，回阶段 2 显示未解析 |
| 加固 A/B/C 误绑定 | 把加固结果算给错误资产 | 只允许人工绑定；自动流程绝不绑定；显示 unbound | 撤销别名；停用适配器 |
| 扫描缺失/失败被当安全 | 虚假安全感 | unknown/partial 状态；变化 coverage 标注；不得绿色正常 | 回退到阶段 2 只读展示 |
| 新表迁移/回填污染 | 旧库数据损坏 | 先备份；只新增表；幂等；不修改旧表；回填只 tentative | 删除新表/停用代码；旧表未动 |
| 路由/前端改动冲突 | 覆盖工作区未提交工作 | 实施前核对 diff；小步修改；不改未提交文件范围外内容 | 回滚对应阶段提交；保留当前工作区改动 |
| 权限绕过/审计缺失 | 越权写/不可追溯 | 复用 `_authorize` 与 `Route.action`；所有写走 write；console_access 自动；业务 timeline 记录 actor | 回滚路由；权限逻辑未改 |
| 审计链语义污染 | `audit_verify` 失败/误解 | 不向 `action_audit` 追加非处置动作；业务表独立；回归验证链 | 移除相关写入；旧链未被修改 |
| Lite 未覆盖被隐藏 | 用户误以为能力已运行 | capabilities 状态 + 页面显著提示；API 明确错误；不返回空列表冒充 | `profile=full`；回退版本 |
| 性能退化 | 列表/详情变慢 | 索引/分页/缓存；快照摘要；避免 N+1 与全量文件扫描 | 停用阶段接口/回退 |

---

## 12. 需要用户确认的业务方向

以下问题不阻塞本轮调研，但会影响后续实施优先级：

1. **Incident 的 UI 命名**：是否将旧「工单」在主导航中称为「安全事件」，同时保留 `/detection/cases` 作为兼容入口？底层仍复用 `case_`。
2. **历史关联回填的激进程度**：默认是否只生成 tentative 候选（推荐，避免误关联），还是允许按 `dedup_key` 自动确认部分历史工单？
3. **`auto_case` 的旧行为**：对已关闭工单的同 dedup_key 告警，是新建 Incident 并关联为「复发」，还是继续复用旧工单？推荐默认新建/人工确认。
4. **证据保留**：是否接受「原始事件仍按 30 天清理，关联时保存最小摘要」；还是需要更长的事件保留（会增加库体积）？
5. **Posture 的覆盖判定**：是否接受「没有扫描/加固覆盖时显示 unknown/未覆盖，不显示分数」；是否需要对外展示总体状态等级（critical/high/medium/low/unknown）？
6. **Lite 默认范围**：Lite 是否默认关闭 `netcap`、YARA、ClamAV、扫描执行、加固执行、取证、靶场；基础主机规则/Sigma 是否保留？
7. **旧页面保留策略**：是否保留下方所有旧页面与旧 API 作为下钻（推荐），还是逐步收敛部分入口？
8. **实施顺序**：是否先做 M1/M2 只读原型验证业务，再决定是否进入 M3 持久化；还是直接做 M3？

---

## 13. 代码证据索引

| 主题 | 位置 | 关键事实 |
|---|---|---|
| 核心 DDL | `hornwork/store.py:21-168` | event/alert/case_/action_audit/validation/baseline 等；无 Incident/Posture 表 |
| 事件写入 | `hornwork/store.py:244-260` | 按 event_id 幂等；host_id 取 host.host_id |
| 告警写入/查询 | `hornwork/store.py:304-407` | alert 表无 event_id 列；payload 整条保存；按 dedup_key+分钟去重 |
| 工单读写 | `hornwork/store.py:602-636` | case_ 字段；update 只允许 6 个字段；无关联/历史表 |
| 审计链 | `hornwork/store.py:639-665`、`hornwork/respond/actions.py:62-109` | action_audit 哈希链；verify_chain 重算 |
| prune | `hornwork/store.py:850-866` | 只删 event 与 scan_result |
| 状态机 | `hornwork/respond/case.py:21-45,81-174` | 4 状态、4 结论、dedup 复用、无 event/alert 关联列 |
| 自动建单 | `hornwork/daemon.py:246-301` | level>=9；dedup 查含 closed；5 分钟同规则名标题匹配 |
| 告警构造 | `hornwork/schema.py:245-326` | 回填 event_id、继承 host/process/file/network/user/raw；网络规则可能无 event |
| 事件折叠工具 | `hornwork/schema.py:367` | alert_to_event 定义但未被调用 |
| 扫描表 | `hornwork/scan/store.py:31-203` | asset/scan_finding/scan_snapshot/scan_snapshot_item/scan_diff_stat |
| finding 生命周期 | `hornwork/scan/normalize.py:61-84,227-267` | observed/new/confirmed/fixed/reopened；连续 2 次未现且引擎成功才 fixed |
| 资产台账 | `hornwork/scan/assets.py:139-186`、`hornwork/scan/store.py:368-435` | asset_id 可显式指定；同 IP 可多角色 |
| 扫描 API | `hornwork/scan/api.py:225-303` | findings/snapshots/assets 只读；list_assets 无 Web 路由 |
| 加固状态 | `hornwork/harden/core.py:3-5,101-127,222-243` | 文件状态；harden_* 旁路事件 |
| 加固计划/执行 | `hornwork/harden/plan.py:62-128`、`hornwork/harden/executor.py:97-202` | plan.asset_id 默认 A（场景）；run results 有状态/备份 |
| 漏洞档案 | `hornwork/vuln/store.py:26-38,73-97` | vuln_record 知识库；YAML→SQLite |
| 检测验证 | `hornwork/verify/runner.py` | validation.case_id 为测试用例 TC-xx，不是工单 |
| 权限策略 | `hornwork/auth/policy.py:19-44` | read 最低 LOA2、write/admin/sensitive/ssh/sudo 最低 LOA3；角色白名单 AND |
| Web 授权 | `hornwork/web/api/authorize.py:45-94` | 票据判定、403/401 语义、console_access；静态 token/loopback 非用户通道 |
| 路由 | `hornwork/web/routing.py:28-127` | 精确路径表，无动态段；静态路由一次性构建 |
| Web 概览 | `hornwork/web/api/overview.py:20-57` | 只读 counts/engine_stats/recent_scans/validation |
| 前端导航 | `frontend/src/router/nav.ts:13-44`、`frontend/src/router/index.ts` | 无 /incidents 或 /posture；hash 路由；requiresAdmin 仅 UX |
| 配置 | `hornwork/config.py:24-291` | 无 profile/Lite 配置；扫描/加固/认证默认值 |

---

## 14. 术语表

| 术语 | 含义 |
|---|---|
| Event | 采集器产生的原始事实，`event_id` 标识 |
| Alert | 检测规则对事件/流量的判定，`alert_id` 标识；可提升为 Incident 的触发告警 |
| Incident | 需要调查与治理的安全事件；本设计复用 `case_` 工单作为持久化载体 |
| Posture | 单资产的安全状态时点摘要（开放风险、覆盖度、变化、待办、复查） |
| Evidence | 支持判断的事实/判定/产物引用；不是复制品，带置信度与来源 |
| Candidate / Tentative | 证据不足、尚未人工确认的关联；不能进入已确认时间线或计入已确认风险 |
| Coverage | 检查/数据源的实际覆盖程度；不足时为 `unknown/partial/not_covered` |
| FIM | 文件完整性监控；`baseline` 表的文件基线 |
| `case_link` | Incident 到事件/告警等对象的关联关系表 |
| `case_timeline` | Incident 状态变化、备注、关联操作等业务时间线 |
| `review_record` | Incident/资产复查记录（与 `validation` 检测验证分离） |
| `asset_alias` | 资产身份/来源绑定（host_id/ip/hostname/加固 run 的手工绑定） |
| `posture_snapshot` | 资产安全状态摘要快照，可对比、可重建 |

