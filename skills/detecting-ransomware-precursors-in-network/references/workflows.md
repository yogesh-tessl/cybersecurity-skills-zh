# 工作流程 - 检测网络中的勒索软件（Ransomware）前兆

## 工作流程 1：网络传感器部署

```
开始
  |
  v
[识别网络关键节点] --> 核心交换机、互联网边界、DC 网段
  |
  v
[部署网络 TAP 或配置 SPAN 端口]
  |
  v
[安装 Zeek 传感器] --> 使用站点特定网络配置 local.zeek
  |
  v
[安装 Suricata IDS] --> 加载 ET Open + 自定义勒索软件规则
  |
  v
[配置日志转发至 SIEM]
  |-- Zeek: conn.log, ssl.log, dns.log, smb.log, kerberos.log, notice.log
  |-- Suricata: eve.json (alerts, flow, dns, tls)
  |
  v
[部署 RITA 进行信标分析] --> 安排每小时导入 Zeek 日志
  |
  v
[加载威胁情报（Threat Intelligence）订阅源] --> Feodo、ThreatFox、CISA KEV
  |
  v
[使用受控 Cobalt Strike 信标测试验证检测效果]
  |
  v
结束
```

## 工作流程 2：勒索软件前兆告警分诊（Triage）

```
收到告警
  |
  v
[对告警类型分类]
  |-- C2 信标活动 --> 优先级：严重（CRITICAL），SLA：15 分钟
  |-- 凭据收割 --> 优先级：严重（CRITICAL），SLA：15 分钟
  |-- 内网扫描 --> 优先级：高（HIGH），SLA：30 分钟
  |-- 管理员共享访问 --> 优先级：高（HIGH），SLA：30 分钟
  |-- RDP 暴力破解 --> 优先级：中（MEDIUM），SLA：1 小时
  |-- DNS 异常 --> 优先级：低（LOW），SLA：4 小时
  |
  v
[检查同一源 IP 是否存在关联告警]
  |-- 多个类别？ --> 无论如何提升至严重（CRITICAL）
  |-- 单个类别？ --> 按该类别 SLA 处理
  |
  v
[验证源主机上下文]
  |-- 已知管理员工作站？ --> 检查是否为计划内活动
  |-- 服务器？ --> 检查是否在授权维护窗口期
  |-- 普通工作站？ --> 可能是失陷指标
  |
  v
[判定：真正（True Positive）还是误报（False Positive）？]
  |
  TP --> [遏制主机：通过 NAC/EDR 进行网络隔离]
  |       |
  |       v
  |       [触发事件响应手册（Playbook）]
  |
  FP --> [记录误报原因]
          |
          v
          [更新检测规则以降低误报率]
          |
          v
          结束
```

## 工作流程 3：使用 RITA 进行信标检测

```
每小时定时任务（Cron Job）
  |
  v
[将最新 Zeek 日志导入 RITA 数据库]
  $ rita import /opt/zeek/logs/current rita-db
  |
  v
[分析信标]
  $ rita show-beacons rita-db --human-readable
  |
  v
[过滤信标评分 > 0.7 的结果]
  |
  v
[对每个高分信标：]
  |-- 在威胁情报中查询目标 IP
  |-- 对比已知 C2 指纹检查 JA3/JA4 哈希
  |-- 验证信标间隔和抖动（Jitter）模式
  |
  v
[评分 > 0.9 且与威胁情报匹配？]
  |
  是 --> [生成严重（CRITICAL）告警]
  |
  否 --> [评分 > 0.7？]
          |
          是 --> [生成中等（MEDIUM）告警供分析师审查]
          |
          否 --> [记录日志并继续监控]
  |
  v
结束
```
