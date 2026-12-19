# 从讨论到真实项目落地

AI Engineering OS 研究多阶段工程工作如何自动衔接，又不丢掉需求约束、审批边界和验证证据。Multica 是角色分工与运行平台；Codex Local 是原项目会话和本地读回入口；AIOS 绑定规格、授权操作与可复查结果。

真实 Mac 案例是一个本地 UTF-8 文本计数器。保存需求并生成预览后，项目晋升为独立工作目录；发布到 Backlog 时运行数为零，执行须另行授权。Mac Builder 交付了 CLI、README 和测试，记录中 11 项方法通过。不同的 Mac Reviewer 独立复核了同一候选，未发现阻塞问题。原 Codex CLI Local 会话随后完成 26/26 项有限范围读回检查。工程交接止于 In Review，不冒称人工 Done。

这不是用 1.1.61 重新跑过该历史案例，也不是 Work Cloud 回传或签名安装验收。可先读[英文证据说明](INTEGRATION-TRACE.md)，再看[原生集成入口及配置](NATIVE-INTEGRATION.md)和[离线试用](WORKFLOWS.md)。
