# API参考：检测对象属性级授权失效

## OWASP API3:2023分类

| 类别 | 描述 |
|----------|-------------|
| 过度数据暴露 | API返回的属性超出客户端所需 |
| 批量赋值 | API接受的属性超出预期 |
| CWE-213 | 因策略不兼容导致的敏感信息暴露 |
| CWE-915 | 对动态确定对象属性的修改控制不当 |

## Python requests库

```python
import requests

# GET - 测试过度暴露
resp = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
resp.status_code  # 200, 401, 403
resp.json()       # 解析后的响应体

# PUT - 测试批量赋值
resp = requests.put(url, json={"role": "admin"}, headers=headers, timeout=10)

# PATCH - 测试部分批量赋值
resp = requests.patch(url, json={"is_admin": True}, headers=headers, timeout=10)
```

## 敏感字段模式

| 严重程度 | 字段 |
|----------|--------|
| 严重 | password, password_hash, secret, token, api_key, private_key |
| 高 | ssn, credit_card, card_number, cvv, bank_account |
| 中 | salary, role, permissions, is_admin, session_id |
| 低 | phone, address, date_of_birth, gender |

## 批量赋值测试载荷

```json
{"role": "admin"}
{"is_admin": true}
{"is_verified": true}
{"account_type": "premium"}
{"discount_rate": 100}
{"permissions": ["admin", "write", "delete"]}
```

## Burp Suite扩展

```
# Autorize - 跨角色测试授权
# Param Miner - 发现隐藏参数
# JSON Beautifier - 检查响应属性
```

## CLI用法

```bash
python agent.py --base-url https://api.example.com \
  --endpoint /api/v1/users/123 \
  --token "eyJhbGciOiJIUzI1NiJ9..." \
  --expected-fields id username name email \
  --test both --method PUT
```

## 修复模式

```python
# 白名单序列化（Django REST Framework）
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ['id', 'username', 'name']  # 显式白名单
        read_only_fields = ['id', 'role', 'is_admin']
```
