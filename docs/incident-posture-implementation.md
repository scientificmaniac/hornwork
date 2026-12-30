# 业务记录实现与阶段验收

设计见 [业务架构调研](incident-posture-business-architecture.md)，接口见
[契约](CONTRACT.md) 和 [HTTP 说明](interfaces.md)。以 `2cd3ab8` 为基线。
设计稿提及的前端布局和 POST 路由查表修正均已在该提交中。保持旧导航、旧工单、
自动建单、数据保留策略及所有执行链路不变。不实现 Lite。

## 隔离验证

使用临时 SQLite、合成账号与数据、回环 WebServer，拦截执行器和子进程。
未启动 daemon，未运行包含真实采集、扫描、加固、取证、响应或靶场动作的全量套件。
前端在 `frontend/` 执行 `npm run verify`，把构建目录内容复制到
`hornwork/web/static/app/`，再从仓库根目录执行以下回归。浏览器脚本的可选测试依赖见
[前端说明](../frontend/README.md)。

```bash
python -m compileall -q hornwork
ruff check hornwork tests
python -m unittest tests.test_core tests.test_auth tests.test_console_access \
  tests.test_cli_layout tests.test_intel_respond.TestCaseManager tests.test_web_layout \
  tests.test_verify_web.WebServerTestCase tests.test_scan_report \
  tests.test_scan_regressions.EmptyDatabaseReadTest tests.test_cvss tests.test_vuln_model
python -m unittest tests.test_incident_read tests.test_posture_read
python -m unittest tests.test_incident_migration tests.test_incident_links
python frontend/tests/e2e/records_e2e.py
```

临时目录要独立于测试自行清理的 `tests/_tmp`。基线在构建前跳过 1 项静态托管测试，
构建后补跑通过。隔离后端基线共 215 项，前端 56 项，未发现基线业务失败。
各阶段均检查既有 44 条路由配置、核心库和含扫描、认证、漏洞档案表的临时库。
性能为本次云端单机观测，不能视作生产服务承诺。

## M1 · 安全事件只读视图

- 工单是唯一主记录。设计用例 I-1 的“同键即可确认工单”与关联规则冲突，
  采用保守口径。精确事件引用只在候选卡片上展示，不能据此确认工单。
  同名规则限定完整名称、时间窗和数量，超窗可能遗漏的记录显式提示。
- 历史处置仅显示本工单的动作号、动作、模式和结果码。旧表没有回滚详情和历史流转，
  不推测操作者、回滚状态或处理时间。未决的复发建单方式、证据延长保留留待另行确认。
- 新增 8 项后端、4 项前端单测。浏览器走登录、筛选、翻页、候选详情、返回列表、
  原工单页和缺失工单重试。新接口读取前后 `PRAGMA table_list` 和 `sqlite_schema` 一致。
- 合成 2 万条告警与 2 千条工单，三次查询中 20 条列表约 10–11 毫秒，
  200 条约 100–108 毫秒，单工单详情约 1–3 毫秒。SQL 使用原有去重键和时间索引。
- 回退可撤销本阶段的 Web、页面和聚合模块，数据库无须变更。

## M2 · 资产态势只读视图

- `scan_diff_stat` 统计整批任务。按资产从 `scan_snapshot_item` 对比相邻冻结项，
  历史不跟随今天的开放状态改变。当前详情还核对生命周期，未确认修复单列。
  失败、缺失关键来源、身份不明或时间无效时降级。暂按 30 天作为展示有效期，
  业务阈值和各类资产是否采用不同期限待确认。未改变任务计划或数据保留策略。
- 本机 FIM 只比较现存基线和最近 500 条文件事件，不读取对应文件。
  加固记录仅检查目录中按文件名倒序最近 32 份，每份上限 2 MiB，标记未绑定、
  未覆盖或来源异常。超出窗口时返回 `limited`。不读取凭据引用或返回原始载荷。
- 新增后端 11 项，累计隔离回归 234 项通过。前端新增 3 项，累计 63 项通过，
  lint、类型检查及构建通过。浏览器回归含两个入口、空台账、翻页、搜索、
  详情与历史、无扫描和缺失资产。两种临时库的表清单与 DDL 均与基线一致，
  原 44 条路由配置不变。回退方式与 M1 相同。
- 1 千台合成资产、1 万条开放问题、5 万条冻结项，三次观测中默认列表约
  19–25 毫秒，200 条约 68–98 毫秒，跨源筛选约 266–310 毫秒，
  详情约 14–33 毫秒，历史约 12–16 毫秒。跨源筛选按批遍历符合台账条件的资产。

## M3 · 人工维护事件

- 版本 `incident.schema_version=1`。在首次有效人工写入或显式调用
  `ensure_incident_schema(store)` 时创建 `case_link/case_timeline/review_record`。
  未升级库的 GET 不迁移。确认仅限当前候选告警。因暂无可靠归属依据，暂不接受
  任意主机、事件、文件路径或加固记录作为独立工单关联。人工决定与最小证据摘要同存。
  不做设计草案 §5.3 的自动回填，不改变 `create_from_alert`、去重、自动建单和原有处置。
- 新旧工单状态更新共用 `CaseManager.update`。人工记录和状态必须同事务成功，
  不采用 §6.4 所述历史写入失败仍提交状态的方案。旧入口未传操作者时记为
  `__system__`。Web 取已授权身份，静态和回环模式保留 `__token__`、`__loopback__`。
  复查不自动更新结论或关闭工单。撤销仅解除当前决定，原始审核记录保留。
- 新增后端 17 项，累计 251 项通过。覆盖并发、重试、错误、跨单引用、主告警唯一、
  原始事件清理、非法流转、回滚、三角色与静态通道。直接用替身对象验证旧控制端的
  工单处理函数。流程调用共用状态入口只做静态核对，审计链使用预置合成行校验，
  未执行处置或 playbook。辅助表迁移两次无新增变更，检查原表 DDL、旧记录及
  `PRAGMA integrity_check`，用 SQLite backup 在临时库验证恢复。原 44 条路由不变。
- 前端 lint、类型检查、67 项单测、构建及 4 个浏览器场景通过。包括强认证登录、
  拒绝与撤销、确认、备注、复查、状态更新、刷新持久化、并发冲突和无写权限界面。
  2 万条告警、2 千张工单中每 10 张有一条人工关联与复查，单张另含 5 千条备注。
  三次观测默认列表约 16 毫秒、200 条约 150–195 毫秒、含候选筛选约 280–422 毫秒，
  长时间线详情约 9–11 毫秒。
- 代码回退可保留三张辅助表及其数据。恢复备份会丢失备份后变更，本次只在临时合成库
  演练，未编写生产删表或回填工具。
