# 标准参考：Android Intent 漏洞测试（Android Intent Vulnerabilities）

## OWASP 移动端 Top 10 2024
| ID | 风险 | Intent 相关性 |
|----|------|-----------------|
| M4 | 输入/输出验证不足（Insufficient Input/Output Validation） | Intent 参数注入 |
| M8 | 安全配置错误（Security Misconfiguration） | 无权限守护的导出组件 |

## OWASP MASVS v2.0 — MASVS-PLATFORM
| 控制项 | 测试 |
|---------|------|
| MASVS-PLATFORM-1 | 验证导出的组件需要适当的权限 |
| MASVS-PLATFORM-2 | 验证 Intent 数据在处理前已通过验证 |

## CWE 映射
| CWE | 标题 | 攻击向量 |
|-----|-------|--------|
| CWE-926 | Android 应用组件导出不当（Improper Export of Android Application Components） | 未设置权限即导出 |
| CWE-927 | 对敏感通信使用隐式 Intent（Use of Implicit Intent for Sensitive Communication） | 隐式 Intent 中的敏感数据 |
| CWE-925 | 广播接收器对 Intent 的验证不当（Improper Verification of Intent by Broadcast Receiver） | 缺少发送者验证 |
| CWE-89 | SQL 注入（SQL Injection） | 内容提供者查询注入 |
| CWE-22 | 路径穿越（Path Traversal） | 内容提供者路径穿越 |
