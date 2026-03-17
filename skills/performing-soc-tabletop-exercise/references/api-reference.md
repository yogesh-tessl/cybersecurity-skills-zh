# API 参考：SOC 桌面推演 Agent

## 概述

管理 SOC 桌面推演（Tabletop Exercise）的完整生命周期：从模板生成场景、跟踪参与者、发布注入（Inject）、对响应评分，到生成事后行动报告（AAR）。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| json | stdlib | 报告序列化 |
| datetime | stdlib | 演练调度和 ID 生成 |

## 核心函数

### `create_exercise(scenario_type, participants, duration_hours=3)`
从场景模板创建结构化桌面推演。
- **参数**：`scenario_type`（str）- 可选值：`ransomware`、`data_breach`、`supply_chain`；`participants`（list[dict]）- 角色/数量对
- **返回**：`dict` - 包含阶段和目标的完整演练对象

### `score_response(category, score)`
对特定评估类别中的参与者响应进行评分。
- **参数**：`category`（str）- 可选值：`detection_and_triage`、`containment_decision`、`communication`、`business_continuity`；`score`（int）- 0-100
- **返回**：`dict` - 类别、分数、评级、权重

### `calculate_overall_score(scores)`
计算所有评分类别的加权平均分。
- **参数**：`scores`（list[dict]）- `score_response` 的输出
- **返回**：`float` - 总体分数

### `generate_after_action_report(exercise, scores, gaps, strengths)`
生成正式的事后行动报告文件。
- **参数**：`exercise`（dict）、`scores`（list）、`gaps`（list[dict]）、`strengths`（list[str]）
- **返回**：`dict` - 包含分数、发现和下次演练日期的 AAR

## 场景模板

| 模板 | 阶段数 | 关注领域 |
|------|--------|----------|
| `ransomware` | 6 个注入 | 检测、遏制、赎金决策、恢复 |
| `data_breach` | 4 个注入 | DLP、内部威胁、PII 通知 |
| `supply_chain` | 4 个注入 | 供应商入侵、横向移动、凭据重置 |

## 评分标准

| 类别 | 权重 | 评级阈值 |
|------|------|----------|
| detection_and_triage | 25% | >=85 优秀，>=70 良好，>=55 合格 |
| containment_decision | 25% | >=85 优秀，>=70 良好，>=55 合格 |
| communication | 25% | >=85 优秀，>=70 良好，>=55 合格 |
| business_continuity | 25% | >=85 优秀，>=70 良好，>=55 合格 |

## 输出模式

```json
{
  "exercise_id": "TTX-2026-Q1",
  "overall_score": "72/100 (Adequate)",
  "scores": {"detection_and_triage": "85/100 (Excellent)"},
  "gaps": [{"finding": "...", "risk": "High", "owner": "SOC Manager"}],
  "strengths": ["Ransomware indicators correctly identified"]
}
```
