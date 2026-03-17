# API 参考：违规和攻击模拟 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | 用于 SIEM 检测验证的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --target 10.0.1.50 \
  --siem-url https://siem.example.com \
  --siem-key YOUR_KEY \
  --output-dir /reports/
```

## 函数

### `simulate_technique(technique, target) -> dict`
模拟单个 MITRE ATT&CK 技术，记录检测/阻断状态。

### `check_siem_detection(siem_url, api_key, technique_id, time_window) -> dict`
在指定时间窗口内查询 SIEM API，检查是否有与模拟技术匹配的告警。

### `compute_detection_coverage(results) -> dict`
计算整体检测率和按战术划分的覆盖率统计。

### `generate_report(target, siem_url, siem_key) -> dict`
运行 7 个 ATT&CK 技术模拟，生成检测差距报告。

## 已测试 ATT&CK 技术

| ID | 名称 | 战术 |
|----|------|------|
| T1566.001 | 鱼叉式网络钓鱼附件 | 初始访问 |
| T1059.001 | PowerShell | 执行 |
| T1003.001 | LSASS 内存 | 凭据访问 |
| T1021.002 | SMB 管理共享 | 横向移动 |
| T1486 | 数据加密（影响目标） | 影响 |
| T1071.001 | Web 协议 | 命令与控制 |
| T1048.003 | 非加密协议外泄 | 外泄 |

## 输出格式

```json
{
  "coverage": {"total_tests": 7, "detected": 5, "missed": 2, "detection_rate_pct": 71.4},
  "gaps": [{"technique_id": "T1003.001", "technique_name": "LSASS Memory"}],
  "recommendations": ["为 T1003.001 创建检测规则"]
}
```
