# 工作流程：移动 API 身份验证测试（Mobile API Authentication Testing）

## 工作流程 1：身份验证评估

```
[拦截流量] --> [映射认证端点] --> [分析令牌格式]
                                        |
                          +-------------+-------------+
                          |             |             |
                    [JWT 分析]    [OAuth 流程]  [会话管理]
                    [None 算法]   [PKCE 检查]  [过期策略]
                    [密钥暴力破解] [重定向 URI] [注销后令牌失效]
                          |             |             |
                          +-------------+-------------+
                                        |
                                 [IDOR 测试]
                                 [权限提升（Privilege Escalation）]
                                 [报告调查结果]
```

## 决策矩阵：令牌漏洞测试

| 令牌类型 | 主要测试 | 工具 |
|---------|---------|------|
| JWT（HS256）| 密钥暴力破解、none 算法、声明篡改 | jwt_tool、hashcat |
| JWT（RS256）| 算法混淆、公钥检索、key ID 篡改 | jwt_tool |
| 不透明令牌 | 熵分析、可预测性、服务端失效 | Burp Sequencer |
| OAuth Bearer | 权限范围提升、重定向 URI 篡改、PKCE 执行 | Burp、Postman |
