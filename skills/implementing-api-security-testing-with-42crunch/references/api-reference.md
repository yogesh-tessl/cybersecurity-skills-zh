# API 参考：使用 42Crunch 实施 API 安全测试

## 42Crunch API 安全审计

```bash
# 上传 OpenAPI 规范进行审计
curl -X POST https://platform.42crunch.com/api/v2/apis \
  -H "X-API-KEY: $CRUNCH_KEY" \
  -F "specfile=@openapi.yaml"

# 获取审计报告
curl https://platform.42crunch.com/api/v2/apis/{api_id}/assessmentreport \
  -H "X-API-KEY: $CRUNCH_KEY"
```

## OWASP API 安全 Top 10（2023）

| 编号 | 风险类型 | 审计检查项 |
|------|---------|-----------|
| API1 | 对象级授权失效（BOLA） | 路径中的 BOLA 模式 |
| API2 | 认证失效 | 安全方案配置 |
| API3 | 对象属性级授权失效 | 批量赋值风险 |
| API4 | 资源消耗无限制 | 速率限制配置 |
| API5 | 功能级授权失效（BFLA） | 管理端点访问控制 |
| API8 | 安全配置错误 | HTTP、CORS、安全响应头 |

## 安全评分扣减项

| 问题 | 扣分 | 严重性 |
|------|------|--------|
| 无安全方案定义 | -30 | CRITICAL |
| 端点禁用安全验证 | -25 | CRITICAL |
| 无全局安全配置 | -20 | HIGH |
| 服务器 URL 使用 HTTP | -15 | HIGH |
| 无输入 Schema | -15 | HIGH |
| 批量赋值风险 | -10 | MEDIUM |
| 字符串参数无长度限制 | -5 | MEDIUM |

## CI/CD 集成（GitHub Actions）

```yaml
- uses: 42Crunch/api-security-audit-action@v3
  with:
    api-token: ${{ secrets.CRUNCH_TOKEN }}
    min-score: 70
```

### 参考资料

- 42Crunch Platform: https://42crunch.com/
- OWASP API Top 10: https://owasp.org/API-Security/
- 42Crunch GitHub Action: https://github.com/42Crunch/api-security-audit-action
