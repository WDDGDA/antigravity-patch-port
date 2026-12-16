[Class] Cold Support
[Field] antigravity-traffic
[Created] 2026-10-12
[Retrieval Trigger] Antigravity / language_server.exe 上传流量、带宽或代理流量异常排查；评估上传侧止血（设置键、.aignore、端点覆写）时；与 antigravity-write 的磁盘写入分解互补（本条管网络上行）。

[Claim]
- 来源会话历史采样记录：`language_server.exe` 向 `daily-cloudcode-pa.googleapis.com` 与 `play.googleapis.com` 上传，窗口增量为 3–15 MB/30s，10 分钟约 160 MB。~23 GB/天只是按相同速率持续全天的外推，不是全天实测。一次连接快照有 6 条连接，现存连接中没有最近 2 分钟新建者；它不能覆盖窗口内已关闭连接，也不能排除长连接内的应用层重试。来源会话另记单条 play 连接累计上传约 353 MB，累计数不等于单次请求大小。
- 性能项目另有 1200 秒窗口上传下界 118831274 B 的记录，两者均指向上述域名，但不是同一窗口，不能合并计算或据此证明相同机制。
- GitHub `GoogleCloudPlatform/cloud-code-vscode#1214` 用户自述约 250 GB/天，14–24 MB 突发约每秒出现，同样连接 daily 端点；属于相似症状，根因是否相同 unverified。其他论坛中的磁盘写入、孤儿进程、OOM 和配额投诉是不同故障，不作为本次上传根因证据。
- 本地目录统计记录：`D:\AntigravityData\Profile\.gemini\antigravity\brain/` 约 6.3 GB、`conversations/` 约 2.6 GB。只证明磁盘占用，不能证明这些内容正在上传、上传切片大小或服务端状态所有权。
- 来源会话包含退出前后各一次 10 分钟采样：完全退出 Antigravity 后，该窗口未见 language_server 上传；同期 Codex 记录 ≤499 KB/30s。支持该窗口的大上传来自 Antigravity，不保证所有历史尖峰都已归因。
- Issue #1214 作者同时设置 `antigravity.searchMaxWorkspaceFileCount: 100` 和 `antigravity.persistentLanguageServer: false` 后报告减量；没有隔离单项效果。用户要求保留代码库索引，本机会话只添加后一个设置，未核实默认值、精确生命周期语义或当前版本是否消费此键。
- 来源二进制文本查询发现 `.aignore` 相关字符串，未发现 `.codeiumignore`；这只是实现线索，不证明解析规则或实际生效。已创建 `C:\workspace\<project>\.aignore`：node_modules/、.git/、dist/、build/、out/、target/、.next/、.cache/、__pycache__/、.venv/、venv/、coverage/ 和 *.log。排除规则若生效，会缩小可读取或索引范围；不能保证这些路径没有用户需要的源码，不能称为零风险或保证完整索引不受影响。
- `jetski.cloudCodeUrl` 曾作为候选端点覆写方案提出；当前材料未提供已核实的设置消费路径，不确认有效，也未应用。daily 域名本身不证明错路由或上传根因。
- 遥测关闭为用户自述；上传内容、云端持久化和可关闭范围仍 unverified，没有可靠材料支持“隐私社区共识”的原断言。

[Evidence]
- 来源：C:\workspace\windows 项目会话 01a1268b-dde1-7310-b2cf-0721a733c93f（2026-10-12）经 Mihomo production pipe `/connections` 采样、连接 churn/年龄统计、本地目录体量统计、二进制 strings 验证；原始笔记 `.agentdocs/knowledge/antigravity-traffic-upload-storm.md`（windows 命名空间）。
- 配置落点：`D:\AntigravityData\Profile\AppData\Roaming\Antigravity\User\settings.json` 加 `"antigravity.persistentLanguageServer": false`（备份 `.bak-20261012`）。
- 可定位社区报告：https://github.com/GoogleCloudPlatform/cloud-code-vscode/issues/1214 。来源会话返回过该报告的搜索摘录；本次同步未重新读取网页。此前所写论坛编号 t/335981 未在当前证据中核实，不作为来源。

[Scope]
- 没有采集或解密上传正文。配置写入、字符串命中与历史采样不能代替配置生效、减量效果或索引完整性的实测；本次未重启应用或新增采样。
- 版本注意：来源会话记 v2.21.1，本命名空间 2026-10-12 记录安装为 2.22.0 八层候选。保留两份记录的时间线差异；当前版本须用实机身份核实，不能据两份记录泛化为两版本相同机制。
- 与本项目 `antigravity-session-db-write-anatomy.md`（磁盘写入侧）互补，不重复。

[Invalidation]
- 进程版本、补丁、工作区、配置或端点变化时，历史窗口只能作对照，不能代替新环境证据。改变索引范围仍需遵守用户保留索引的约束；不得将问题归结为必然架构成本或无解。

[Last Verified] 2026-10-12
