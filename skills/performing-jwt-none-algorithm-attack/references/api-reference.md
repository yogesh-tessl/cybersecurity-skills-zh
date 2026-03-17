# API 参考：执行 JWT None 算法攻击

## 使用的库

- **base64**：JWT 组件的 Base64url 编码/解码
- **hmac / hashlib**：算法混淆攻击的 HMAC-SHA256 签名
- **json**：JWT 头部/载荷序列化
- **requests**（可选）：对实时端点测试伪造的令牌

## CLI 接口

```
python agent.py decode --token <jwt_string>
python agent.py forge --token <jwt_string> [--claims '{"role":"admin"}']
python agent.py confuse --token <jwt_string> [--pubkey public.pem]
python agent.py test --url <api_endpoint> --token <original_jwt>
```

## 核心函数

### `decode_jwt(token)` — 不经验证解码 JWT

返回：头部、载荷及漏洞检查：alg=none、无过期时间、已过期、无签发者。

### `forge_none_token(token, modify_claims)` — 创建 alg=none 变体

生成 6 个变体：`none`、`None`、`NONE`、`nOnE`、空签名、无末尾点。

### `test_alg_confusion(token, public_key_file)` — 算法混淆攻击

使用 RSA 公钥作为 HMAC 密钥，测试 RS256 到 HS256 的降级攻击。

### `test_jwt_endpoint(url, original_token, forged_tokens)` — 对 API 验证

向目标端点发送伪造令牌。如果任何变体被接受，则报告 CRITICAL。

## 测试的 JWT None 变体

| 变体 | 算法头部 |
|------|----------|
| alg_none | `"alg": "none"` |
| alg_None | `"alg": "None"` |
| alg_NONE | `"alg": "NONE"` |
| alg_nOnE | `"alg": "nOnE"` |
| empty_sig | 无签名段 |

## 严重性分类

- **CRITICAL**：服务器接受任何 none 算法令牌
- **INFO**：所有伪造令牌被拒绝

## 依赖项

```
pip install requests  # 可选，用于端点测试
```
