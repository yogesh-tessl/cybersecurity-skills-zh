# 移动流量拦截评估报告

## 项目信息

| 字段 | 值 |
|-------|-------|
| 应用程序 | [APP_NAME] |
| 平台 | [Android/iOS] |
| 代理工具 | Burp Suite [VERSION] |
| 评估日期 | [DATE] |
| 捕获请求总数 | [COUNT] |
| 唯一端点数 | [COUNT] |

## API 接口地图

| 方法 | 端点 | 需要认证 | 描述 |
|--------|----------|---------------|-------------|
| [METHOD] | [PATH] | [YES/NO] | [DESCRIPTION] |

## 流量安全发现

### 发现 [N]：[标题]

- **严重级别**：[CRITICAL/HIGH/MEDIUM/LOW]
- **OWASP Mobile**：[M1-M10]
- **CWE**：[CWE-ID]
- **受影响端点**：[URL]
- **描述**：[DESCRIPTION]
- **证据**：[REQUEST/RESPONSE_SNIPPET]
- **建议**：[REMEDIATION]

## 认证分析

| 检查项 | 结果 | 详情 |
|-------|--------|---------|
| Token 格式 | [JWT/Opaque/其他] | [DETAILS] |
| Token 过期时间 | [DURATION] | [DETAILS] |
| Token 是否在 URL 中 | [YES/NO] | [DETAILS] |
| 刷新机制 | [存在/缺失] | [DETAILS] |
| 会话失效 | [有效/失效] | [DETAILS] |

## 安全 Header 合规性

| Header | 是否存在 | 值 | 状态 |
|--------|---------|-------|--------|
| Strict-Transport-Security | [YES/NO] | [VALUE] | [PASS/FAIL] |
| Content-Security-Policy | [YES/NO] | [VALUE] | [PASS/FAIL] |
| X-Content-Type-Options | [YES/NO] | [VALUE] | [PASS/FAIL] |
| Cache-Control | [YES/NO] | [VALUE] | [PASS/FAIL] |

## 建议

1. [RECOMMENDATION]
