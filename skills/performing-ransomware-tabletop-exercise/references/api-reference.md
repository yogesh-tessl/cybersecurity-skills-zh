# 勒索软件桌面推演 - API 参考

## 场景框架

### 阶段结构
每个阶段包含：

| 字段 | 类型 | 描述 |
|------|------|------|
| `phase` | string | 阶段名称：detection（检测）、containment（遏制）、escalation（升级）、eradication（根除）、recovery（恢复） |
| `inject` | string | 读给参与者的叙述性场景注入内容 |
| `expected_actions` | list | 用于评分的正确响应行动 |
| `time_pressure_minutes` | int | 决策的模拟时间窗口 |

### 演练变体

- **standard** - 正常时间压力，完整场景
- **accelerated** - 时间窗口减半，测试快速决策能力

## 评分算法

```
phase_score = (correct_actions / expected_actions) * 100
overall_score = mean(all_phase_scores)
```

评级阈值：
- >= 90%：优秀
- >= 70%：良好
- >= 50%：需要改进
- < 50%：存在严重差距

## 各阶段预期行动

### 检测（Detection）
- `isolate_host` - 隔离受影响的端点
- `preserve_evidence` - 捕获内存转储和磁盘镜像
- `notify_ir_lead` - 上报事件响应负责人

### 遏制（Containment）
- `network_segmentation` - 限制横向移动路径
- `disable_compromised_accounts` - 锁定受影响凭据
- `block_c2_domains` - 更新防火墙/代理拒绝列表
- `preserve_shadow_copies` - 保护备份快照

### 升级（Escalation）
- `notify_executive_team` - 向 C 级高管汇报
- `engage_legal_counsel` - 启动法律响应团队
- `contact_law_enforcement` - 向 FBI IC3 或本地 CIRT 报告
- `activate_crisis_comms` - 准备利益相关方通信

### 根除（Eradication）
- `remove_persistence` - 清除计划任务、注册表键、WMI 订阅
- `reset_all_credentials` - 全域范围重置密码
- `rebuild_compromised_hosts` - 从黄金镜像重新镜像
- `reset_krbtgt_twice` - 使所有 Kerberos 票据失效

### 恢复（Recovery）
- `restore_from_backup` - 使用已验证的干净备份集
- `validate_restored_systems` - 运行完整性检查
- `monitor_for_reinfection` - 增强监控 72 小时以上
- `staged_network_reconnection` - 分阶段重新连接系统

## 事后分析报告 Schema

```json
{
  "report": "ransomware_tabletop_aar",
  "evaluation": {
    "overall_score_pct": 78.5,
    "rating": "good",
    "phase_scores": [{"phase": "detection", "score_pct": 66.7}]
  },
  "recommendations": [{"phase": "detection", "gap": "Missed: preserve_evidence"}]
}
```

## CLI 用法

```bash
python agent.py --mode demo --output aar.json
python agent.py --mode generate --variant accelerated --output scenario.json
python agent.py --mode score --responses-file responses.json --output aar.json
```
