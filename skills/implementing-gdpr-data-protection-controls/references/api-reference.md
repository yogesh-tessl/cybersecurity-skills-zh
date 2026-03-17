# API 参考：实施 GDPR 数据保护控制

## 关键 GDPR 条款

| 条款 | 要求 | 技术控制 |
|------|------|---------|
| Art 5 | 处理原则 | 数据最小化、保留策略 |
| Art 25 | 隐私设计（Privacy by Design）| 默认隐私设置 |
| Art 30 | 处理活动记录（ROPA）| ROPA 文档系统 |
| Art 32 | 处理安全性 | 加密、访问控制、测试 |
| Art 33 | 泄露通知 | 72 小时内通知 DPA |
| Art 35 | 数据保护影响评估（DPIA）| 高风险处理的影响评估 |

## 数据主体权利（Art 12-22）

| 权利 | 条款 | SLA |
|------|------|-----|
| 访问权（Access）| Art 15 | 1 个月 |
| 更正权（Rectification）| Art 16 | 1 个月 |
| 删除权（Erasure）| Art 17 | 1 个月 |
| 可携权（Portability）| Art 20 | 1 个月 |
| 反对权（Object）| Art 21 | 不得无故拖延 |

## PII 检测正则模式

```python
import re
patterns = {
    "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "iban": r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    "ip_address": r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
}
```

## ROPA 必填字段（Art 30）

| 字段 | 描述 |
|------|------|
| controller_name | 数据控制者身份 |
| purposes | 处理目的 |
| data_categories | 个人数据类型 |
| data_subjects | 数据主体类别 |
| recipients | 数据接收方 |
| transfers | 跨境传输情况 |
| retention_periods | 数据保留时间表 |
| security_measures | Art 32 控制措施 |

## 跨境传输机制（Art 44-49）

| 机制 | 适用场景 |
|------|---------|
| 充分性决定（Adequacy Decision）| 向充分保护水平国家传输（Art 45） |
| 标准合同条款（SCCs）| 最常用机制（Art 46） |
| 有约束力的公司规则（BCRs）| 集团内部传输（Art 47） |
| 例外情形（Derogations）| 同意、合同必要性（Art 49） |

### 参考资料

- GDPR Official Text: https://gdpr-info.eu/
- EDPB Guidelines: https://edpb.europa.eu/our-work-tools/general-guidance/guidelines-recommendations-best-practices_en
- ICO GDPR Guide: https://ico.org.uk/for-organisations/guide-to-data-protection/guide-to-the-general-data-protection-regulation-gdpr/
