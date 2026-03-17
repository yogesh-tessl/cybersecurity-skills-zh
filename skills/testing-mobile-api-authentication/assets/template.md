# 移动 API 认证测试报告

## 目标
| 字段 | 值 |
|-------|-------|
| API 基础 URL | [URL] |
| 应用程序 | [APP_NAME] |
| Token 类型 | [JWT/OAuth/不透明 Token] |
| 测试日期 | [DATE] |

## JWT/Token 分析
| 检查项 | 结果 | 严重级别 |
|-------|--------|----------|
| 算法 | [ALG] | [SEVERITY] |
| 过期时间 | [DURATION] | [SEVERITY] |
| 敏感声明 | [是/否] | [SEVERITY] |
| 签名密钥强度 | [弱/强] | [SEVERITY] |

## 认证测试
| 测试项 | 端点 | 结果 | 严重级别 |
|------|----------|--------|----------|
| 缺少认证 | [ENDPOINT] | [通过/失败] | [SEVERITY] |
| 已过期 Token | [ENDPOINT] | [通过/失败] | [SEVERITY] |
| 空 Token | [ENDPOINT] | [通过/失败] | [SEVERITY] |

## 授权测试（IDOR）
| 端点 | 自己的 ID | 他人 ID | 是否可访问 | 严重级别 |
|----------|--------|----------|-----------|----------|
| [ENDPOINT] | [ID] | [ID] | [是/否] | [SEVERITY] |

## 建议
1. [RECOMMENDATION]
