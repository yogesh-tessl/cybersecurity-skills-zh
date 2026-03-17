# API 参考：实施 SIEM 检测用例

## 依赖库

### attackcti（MITRE ATT&CK）
- **安装**：`pip install attackcti`
- `attack_client()` -- 初始化 ATT&CK 数据客户端
- `get_techniques()` -- 获取所有技术用于覆盖率计算
- `get_groups()` -- 获取威胁组织用于威胁驱动的用例

### splunk-sdk（Splunk 集成）
- **安装**：`pip install splunk-sdk`
- `splunklib.client.connect()` -- 连接到 Splunk 实例
- `service.jobs.create(query)` -- 执行检测规则 SPL

## 用例生命周期

| 阶段 | 活动 |
|------|------|
| 设计 | 映射到 ATT&CK，定义数据源，编写检测逻辑 |
| 测试 | 使用 Atomic Red Team 验证，衡量误报/真阳性率 |
| 部署 | 推送到 SIEM 并配置告警和 SLA |
| 调优 | 根据误报反馈优化，添加排除项 |
| 退役 | 当被取代或不再相关时弃用 |

## 关键 ATT&CK 用例技术

| ID | 名称 | 战术 |
|----|------|------|
| T1110 | 暴力破解（Brute Force） | 凭据访问 |
| T1021.002 | SMB/Windows 管理共享 | 横向移动 |
| T1059.001 | PowerShell | 执行 |
| T1048.003 | 通过 DNS 外泄 | 渗漏 |
| T1003.001 | LSASS 内存 | 凭据访问 |
| T1098 | 账户操纵 | 持久化 |
| T1486 | 加密数据以造成影响 | 影响 |

## Sigma 规则格式
- **规范**：https://sigmahq.io/docs/basics/rules.html
- 字段：`title`、`logsource`、`detection`、`level`、`tags`
- 工具：`sigma-cli` 用于转换为 Splunk SPL、Elastic EQL、Sentinel KQL
- 仓库：https://github.com/SigmaHQ/sigma

## 检测质量指标
- 真阳性率：目标 >70%
- 误报率：目标 <30%
- 平均检测时间（MTTD）：按严重性不同而异
- 覆盖率：具有检测的 ATT&CK 技术百分比

## 外部参考
- ATT&CK 技术：https://attack.mitre.org/techniques/enterprise/
- Sigma 规则：https://github.com/SigmaHQ/sigma
- Atomic Red Team：https://github.com/redcanaryco/atomic-red-team
- Splunk ES 检测：https://research.splunk.com/detections/
- Elastic 检测规则：https://github.com/elastic/detection-rules
