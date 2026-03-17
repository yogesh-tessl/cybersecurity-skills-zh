# 工作流程 - 使用 SSVC 框架进行漏洞分诊（Triage）

## 工作流程 1：初始 SSVC 分诊流水线

### 触发条件
从 Nessus、Qualys、OpenVAS 或其他扫描器导入新的漏洞扫描结果。

### 步骤

1. **导入扫描结果**
   - 解析扫描器输出（CSV、XML 或 JSON 格式）
   - 提取 CVE 标识符、受影响主机、CVSS 向量和描述
   - 按 CVE + 主机组合对发现结果去重

2. **关联外部情报**
   - 查询 CISA KEV 目录 JSON 源以获取漏洞利用状态
   - 查询 FIRST EPSS API 以获取漏洞利用概率评分
   - 查询 NVD API v2 以获取 CVSS v3.1/v4.0 向量和 CWE 映射
   - 缓存 API 响应以避免速率限制（NVD：无密钥 5 次/30 秒，有密钥 50 次/30 秒）

3. **评估 SSVC 决策点**
   - **漏洞利用（Exploitation）**：KEV 中的映射为"主动利用（Active）"，EPSS > 0.5 映射为"PoC"，否则映射为"无（None）"
   - **技术影响（Technical Impact）**：解析 CVSS 向量；若 Scope:Changed 或 CIA 全为 High，则标记为"完全（Total）"
   - **可自动化性（Automatability）**：网络向量 + 低复杂度 + 无需用户交互 = "是（Yes）"
   - **任务普及度（Mission Prevalence）**：将受影响资产与 CMDB 关键性标签交叉比对
   - **公众福祉（Public Well-Being）**：将资产功能映射到安全影响类别

4. **应用决策树**
   - 使用已评估的决策点遍历 CISA SSVC 决策树
   - 分配结果：Track、Track*、Attend 或 Act

5. **生成优先级报告**
   - 按 SSVC 结果排序漏洞（Act > Attend > Track* > Track）
   - 在每个类别内，按 EPSS 评分降序进行二级排序
   - 输出 JSON 报告和 CSV 摘要用于工单系统集成

## 工作流程 2：持续 SSVC 监控

### 触发条件
每日定时任务（cron 或 CI/CD 流水线）。

### 步骤

1. **刷新 CISA KEV 目录**
   ```bash
   curl -s -o /tmp/kev_catalog.json \
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
   ```

2. **对照更新的 KEV 检查此前追踪的 CVE**
   - 将当前开放漏洞与 KEV 最新新增项进行比对
   - 若此前"Track"或"Track*"的 CVE 出现在 KEV 中，重新评估为"Attend"或"Act"

3. **刷新 EPSS 评分**
   ```bash
   curl -s "https://api.first.org/data/v1/epss?cve=CVE-2024-3400,CVE-2024-21887" | \
     python3 -c "import sys,json; print(json.dumps(json.load(sys.stdin)['data'], indent=2))"
   ```

4. **更新 SSVC 结果**
   - 使用刷新后的数据对所有开放漏洞重新运行决策树
   - 标记任何结果变更（如 Track -> Attend）

5. **发送通知**
   - 通过 Slack/Teams webhook 推送任何新的"Act"或"Attend"结果
   - 发送"Track*"变更的邮件摘要
   - 更新 Jira/ServiceNow 工单的新 SSVC 分类

## 工作流程 3：资产上下文 SSVC 关联

### 触发条件
新资产上线或资产关键性分类更新。

### 步骤

1. **导入资产清单**
   - 从 CMDB（ServiceNow、Snipe-IT 或类似系统）获取
   - 将每个资产映射到任务普及度类别：
     - 最小：开发、测试环境
     - 支持：备份系统、监控基础设施
     - 必要：生产数据库、身份验证服务器、面向客户的应用程序

2. **映射公众福祉影响**
   - 医疗系统、SCADA/ICS、交通运输：不可逆
   - 公共 Web 服务、金融处理：实质性
   - 内部工具、开发系统：最小

3. **重新评估开放漏洞**
   - 将更新后的资产上下文应用于所有开放漏洞的 SSVC 评估
   - 生成显示结果变更的差异报告

## 工作流程 4：SSVC 指标与报告

### 触发条件
每周/每月报告周期。

### 需要追踪的指标

| 指标 | 计算方式 | 目标 |
|------|---------|------|
| Act 平均整改时间 | Act 分类到关闭的平均天数 | < 2 天 |
| Attend 平均整改时间 | Attend 分类到关闭的平均天数 | < 14 天 |
| SLA 违约率 | 未在 SLA 内整改的漏洞百分比 | < 5% |
| Act 积压量 | 开放 Act 分类漏洞数量 | 0 |
| Attend 积压量 | 开放 Attend 分类漏洞数量 | < 10 |
| 覆盖率 | 通过 SSVC 处理的漏洞百分比 | > 95% |

### 报告生成
```bash
python3 scripts/process.py \
  --mode report \
  --input ssvc_results.json \
  --period weekly \
  --output ssvc_metrics_report.html
```
