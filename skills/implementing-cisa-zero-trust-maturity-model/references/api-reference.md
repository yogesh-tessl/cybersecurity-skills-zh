# API 参考：CISA 零信任成熟度模型评估 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| （仅标准库）| Python 3.8+ | JSON 处理，评估逻辑 |

## CLI 用法

```bash
python scripts/agent.py \
  --data /assessments/zt_responses.json \
  --output-dir /reports/ \
  --output ztmm_report.json
```

## 函数

### `assess_control(control, implemented, maturity) -> dict`
为单个控制项评分：0（传统阶段）到 3（最优阶段）。

### `assess_pillar(pillar, responses) -> dict`
评估 CISA ZT 支柱内的所有控制项。返回评分、百分比和成熟度级别。

### `compute_overall_maturity(pillar_results) -> dict`
将支柱评分汇总为总体成熟度：传统/初始/高级/最优。

### `generate_recommendations(pillar_results) -> list`
识别未实施的控制项，按支柱弱点排序优先级。

### `generate_report(data_path) -> dict`
完整评估流水线：加载数据、评估 5 个支柱、计算成熟度、生成建议。

## CISA ZT 支柱

| 支柱 | 评估的控制项 |
|------|------------|
| 身份 | MFA、抗钓鱼 MFA、JIT 访问、PAM |
| 设备 | 清单、EDR、健康证明、态势 |
| 网络 | 微分段、加密 DNS、SDP |
| 应用程序 | 清单、访问控制、API 安全 |
| 数据 | 分类、DLP、静态加密 |

## 输入数据格式

```json
{
  "Identity": {
    "MFA enforced for all users": {"implemented": true, "maturity": "Advanced"},
    "Phishing-resistant MFA (FIDO2/PIV)": {"implemented": false, "maturity": "Traditional"}
  }
}
```

## 输出结构

```json
{
  "overall_maturity": {"percentage": 52.3, "maturity_level": "Advanced"},
  "pillars": [{"pillar": "Identity", "percentage": 66.7, "maturity_level": "Advanced"}],
  "recommendations": [{"pillar": "Devices", "control": "EDR deployed", "priority": "HIGH"}]
}
```
