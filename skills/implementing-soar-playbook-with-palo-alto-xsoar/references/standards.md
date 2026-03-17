# 标准与参考资料 - 使用 XSOAR 实施 SOAR 响应手册

## SOAR 行业标准

### Gartner SOAR 定义
安全编排、自动化与响应（SOAR）结合了：
- 安全编排与自动化（SOA）
- 安全事件响应平台（SIRP）
- 威胁情报平台（TIP）

### NIST SP 800-61 Rev 2 - 事件处置
SOAR 响应手册实现 NIST 事件响应生命周期：
1. 准备
2. 检测与分析
3. 遏制、根除与恢复
4. 事后活动

### MITRE ATT&CK 响应应用
响应手册应将遏制操作映射到正在缓解的具体 MITRE ATT&CK 技术。

## XSOAR 架构标准

### 内容包结构
```
content-pack/
  Integrations/
    integration-name/
      integration-name.py
      integration-name.yml
      integration-name_test.py
  Playbooks/
    playbook-name.yml
  Scripts/
    script-name/
      script-name.py
      script-name.yml
  IncidentTypes/
  Layouts/
  Classifiers/
```

### 响应手册设计原则
1. 模块化子手册以实现可复用性
2. 每个集成命令均需错误处理
3. 破坏性操作需人工审查门控
4. 响应目标的 SLA 计时器
5. 生成关闭报告用于存档记录

## 集成最佳实践

| 集成类别 | 示例 | 用途 |
|---|---|---|
| SIEM | Splunk、Sentinel、QRadar | 告警摄入、日志查询 |
| EDR | CrowdStrike、Defender、SentinelOne | 终端隔离、哈希封锁 |
| 邮件安全 | O365、Proofpoint、Mimecast | 邮件分析、发件人封锁 |
| 威胁情报 | VirusTotal、MISP、OTX | IOC 富化 |
| 工单系统 | Jira、ServiceNow | 事件跟踪 |
| 通信 | Slack、Teams、PagerDuty | 通知、审批 |
