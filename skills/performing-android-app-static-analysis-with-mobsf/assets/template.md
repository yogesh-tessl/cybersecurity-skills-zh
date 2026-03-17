# MobSF 静态分析报告模板

## 评估信息

| 字段 | 值 |
|-------|-------|
| 应用名称 | [APP_NAME] |
| 包名 | [PACKAGE_NAME] |
| 版本 | [VERSION] |
| 目标 SDK | [TARGET_SDK] |
| 最低 SDK | [MIN_SDK] |
| 文件哈希（SHA256） | [HASH] |
| 分析日期 | [DATE] |
| 分析师 | [ANALYST] |
| MobSF 版本 | [MOBSF_VERSION] |

## 执行摘要

**安全评分**: [SCORE]/100

**整体风险等级**: [HIGH/MEDIUM/LOW]

[关键发现与整体安全态势的简要说明]

## 发现摘要

| 严重程度 | 数量 | 类别 |
|----------|-------|------------|
| 严重 | [N] | [Categories] |
| 高危 | [N] | [Categories] |
| 中危 | [N] | [Categories] |
| 低危 | [N] | [Categories] |
| 信息 | [N] | [Categories] |

## 清单分析（Manifest Analysis）

### 导出组件

| 组件类型 | 名称 | 权限守卫 | 风险 |
|---------------|------|-------------------|------|
| Activity | [NAME] | [PERMISSION/None] | [RISK] |
| Service | [NAME] | [PERMISSION/None] | [RISK] |
| Receiver | [NAME] | [PERMISSION/None] | [RISK] |
| Provider | [NAME] | [PERMISSION/None] | [RISK] |

### 申请的权限

| 权限 | 保护级别 | 使用理由 | 风险 |
|-----------|-----------------|---------------|------|
| [PERMISSION] | [dangerous/normal/signature] | [JUSTIFICATION] | [RISK] |

### 清单标志

| 标志 | 值 | 期望值 | 状态 |
|------|-------|----------|--------|
| android:debuggable | [VALUE] | false | [PASS/FAIL] |
| android:allowBackup | [VALUE] | false | [PASS/FAIL] |
| android:usesCleartextTraffic | [VALUE] | false | [PASS/FAIL] |

## 代码分析发现

### 发现 [N]：[TITLE]

- **严重程度**: [CRITICAL/HIGH/MEDIUM/LOW]
- **CWE**: [CWE-ID]
- **OWASP Mobile**: [M1-M10]
- **MASVS**: [MASVS-CATEGORY]
- **描述**: [DESCRIPTION]
- **受影响文件**:
  - [FILE_PATH:LINE_NUMBER]
- **证据**: [CODE_SNIPPET]
- **修复建议**: [REMEDIATION_STEPS]

## 网络安全分析

| 检查项 | 结果 | 详情 |
|-------|--------|---------|
| 证书固定（Certificate Pinning） | [Present/Absent] | [DETAILS] |
| 网络安全配置（Network Security Config） | [Present/Absent] | [DETAILS] |
| 明文流量（Cleartext Traffic） | [Allowed/Blocked] | [DETAILS] |
| TLS 版本 | [VERSION] | [DETAILS] |

## 二进制分析

| 检查项 | 结果 | 详情 |
|-------|--------|---------|
| 代码混淆（Code Obfuscation） | [Yes/No] | [DETAILS] |
| Root 检测 | [Present/Absent] | [DETAILS] |
| 调试检测 | [Present/Absent] | [DETAILS] |
| 模拟器检测 | [Present/Absent] | [DETAILS] |
| 原生库（NX） | [Enabled/Disabled] | [DETAILS] |
| 原生库（PIE） | [Enabled/Disabled] | [DETAILS] |
| 原生库（Stack Canary） | [Present/Absent] | [DETAILS] |

## 修复建议

### 严重（立即处理）

1. [RECOMMENDATION]

### 高危（发布前修复）

1. [RECOMMENDATION]

### 中危（下次迭代处理）

1. [RECOMMENDATION]

### 低危（纳入待办列表）

1. [RECOMMENDATION]

## OWASP Mobile Top 10 2024 合规性

| ID | 风险 | 状态 | 发现 |
|----|------|--------|----------|
| M1 | 凭据使用不当 | [PASS/FAIL] | [DETAILS] |
| M2 | 供应链安全不足 | [PASS/FAIL] | [DETAILS] |
| M3 | 身份认证/授权不安全 | [PASS/FAIL] | [DETAILS] |
| M4 | 输入/输出验证不足 | [PASS/FAIL] | [DETAILS] |
| M5 | 不安全通信 | [PASS/FAIL] | [DETAILS] |
| M6 | 隐私控制不足 | [PASS/FAIL] | [DETAILS] |
| M7 | 二进制保护不足 | [PASS/FAIL] | [DETAILS] |
| M8 | 安全配置错误 | [PASS/FAIL] | [DETAILS] |
| M9 | 不安全数据存储 | [PASS/FAIL] | [DETAILS] |
| M10 | 加密不足 | [PASS/FAIL] | [DETAILS] |
