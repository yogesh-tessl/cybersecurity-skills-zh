# iOS Objection 安全评估报告

## 评估信息

| 字段 | 值 |
|-------|-------|
| 应用程序 | [APP_NAME] |
| Bundle ID | [BUNDLE_ID] |
| iOS 版本 | [IOS_VERSION] |
| 设备 | [DEVICE_MODEL] |
| 设备状态 | [越狱/未越狱] |
| 评估日期 | [DATE] |
| 分析师 | [ANALYST] |
| Objection 版本 | [VERSION] |

## 执行摘要

[objection 运行时分析发现的简要说明]

## Keychain 分析

| Service | Account | 数据类型 | Protection Class | 风险 |
|---------|---------|-----------|-----------------|------|
| [SERVICE] | [ACCOUNT] | [TYPE] | [CLASS] | [RISK] |

**发现**：[Keychain 中发现的敏感数据描述]

## 数据存储评估

### NSUserDefaults
| 键名 | 是否包含敏感数据 | 风险 |
|-----|----------------------|------|
| [KEY] | [是/否] | [RISK] |

### SQLite 数据库
| 数据库 | 是否加密 | 敏感表 | 风险 |
|----------|-----------|-----------------|------|
| [DB_NAME] | [是/否] | [TABLES] | [RISK] |

### 文件系统
| 路径 | 内容 | 保护属性 | 风险 |
|------|----------|-----------|------|
| [PATH] | [DESCRIPTION] | [ATTRIBUTE] | [RISK] |

## 网络安全

| 检查项 | 结果 | 详情 |
|-------|--------|---------|
| SSL Pinning 是否存在 | [是/否] | [IMPLEMENTATION_DETAILS] |
| SSL Pinning 绕过 | [成功/失败] | [METHOD_USED] |
| ATS 配置 | [严格/宽松] | [EXCEPTIONS] |

## 二进制保护评估

| 保护机制 | 状态 | 详情 |
|-----------|--------|---------|
| 越狱检测 | [存在/缺失] | [BYPASS_DIFFICULTY] |
| Frida 检测 | [存在/缺失] | [DETAILS] |
| 调试检测 | [存在/缺失] | [DETAILS] |
| 代码混淆 | [是/否] | [DETAILS] |

## 内存分析

| 搜索模式 | 是否发现 | 风险 | 详情 |
|---------------|-------|------|---------|
| 密码 | [是/否] | [RISK] | [DETAILS] |
| 认证 Token | [是/否] | [RISK] | [DETAILS] |
| API Key | [是/否] | [RISK] | [DETAILS] |
| JWT | [是/否] | [RISK] | [DETAILS] |

## 建议

### 严重
1. [建议措施]

### 高危
1. [建议措施]

### 中危
1. [建议措施]
