# Android 动态分析报告

## 目标应用

| 字段 | 值 |
|-------|-------|
| 包名 | [PACKAGE] |
| 版本 | [VERSION] |
| 目标 SDK | [SDK] |
| 设备 | [MODEL] / Android [VERSION] |
| 已 Root | [YES/NO] |
| 分析日期 | [DATE] |

## 组件枚举

| 类型 | 数量 | 已导出 | 备注 |
|------|-------|----------|---------|
| Activity | [N] | [N] | [DETAILS] |
| Service | [N] | [N] | [DETAILS] |
| Receiver | [N] | [N] | [DETAILS] |
| Provider | [N] | [N] | [DETAILS] |

## 运行时安全发现

### 发现 [N]：[TITLE]
- **严重程度**: [LEVEL]
- **OWASP Mobile**: [M-ID]
- **类别**: [MASVS-CATEGORY]
- **描述**: [DESCRIPTION]
- **证据**: [RUNTIME_OUTPUT]
- **修复建议**: [REMEDIATION]

## 保护机制评估

| 保护机制 | 状态 | 绕过难度 |
|-----------|--------|------------------|
| Root 检测 | [Present/Absent] | [Easy/Medium/Hard] |
| SSL 证书固定 | [Present/Absent] | [Easy/Medium/Hard] |
| Frida 检测 | [Present/Absent] | [Easy/Medium/Hard] |
| 调试检测 | [Present/Absent] | [Easy/Medium/Hard] |
| 模拟器检测 | [Present/Absent] | [Easy/Medium/Hard] |
| 篡改检测 | [Present/Absent] | [Easy/Medium/Hard] |

## 修复建议

1. [RECOMMENDATION]
