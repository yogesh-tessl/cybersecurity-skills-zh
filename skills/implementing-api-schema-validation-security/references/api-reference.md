# API 参考：实施 API Schema 验证安全

## jsonschema（Python）

```python
import jsonschema
schema = {
    "type": "object",
    "properties": {
        "name": {"type": "string", "maxLength": 100},
        "email": {"type": "string", "format": "email"},
    },
    "required": ["name", "email"],
    "additionalProperties": False,  # 防止批量赋值攻击
}
jsonschema.validate(instance=payload, schema=schema)
```

## OpenAPI 安全检查项

| 检查项 | 风险 | 严重性 |
|--------|------|--------|
| 缺少请求体 Schema | 注入攻击 | HIGH |
| additionalProperties: true | 批量赋值 | MEDIUM |
| 字符串无 maxLength | 缓冲区溢出 | MEDIUM |
| 无响应 Schema | 数据泄露 | MEDIUM |
| 无安全方案（security scheme） | 认证失效 | CRITICAL |
| 安全验证被显式禁用 | 未授权访问 | CRITICAL |

## OpenAPI Schema 最佳实践

```yaml
components:
  schemas:
    User:
      type: object
      additionalProperties: false
      properties:
        name:
          type: string
          maxLength: 100
          pattern: "^[a-zA-Z ]+$"
        email:
          type: string
          format: email
          maxLength: 255
      required: [name, email]
```

## Spectral（OpenAPI Linter）

```bash
spectral lint openapi.yaml --ruleset .spectral.yaml
# 在 .spectral.yaml 中定义自定义安全规则
```

### 参考资料

- jsonschema: https://python-jsonschema.readthedocs.io/
- OpenAPI 3.0: https://spec.openapis.org/oas/v3.0.3
- Spectral: https://stoplight.io/open-source/spectral
