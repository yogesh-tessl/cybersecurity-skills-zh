# API 参考：测试访问控制缺陷

## requests 库

### 认证模式
```python
# Bearer token 认证
headers = {"Authorization": "Bearer <token>", "Content-Type": "application/json"}

# 基于 Cookie 的认证
cookies = {"session": "session_value"}

# 多种方法
resp = requests.request("DELETE", url, headers=headers)
```

## 测试类别

### 垂直权限提升
使用普通用户凭证测试管理端点：
```python
for endpoint in admin_endpoints:
    resp = requests.get(url, headers=user_headers)
    # 200 = 存在漏洞，403 = 已正确限制
```

### 水平权限提升（IDOR）
访问其他用户的资源：
```python
# 将 {id} 替换为其他用户的 ID
resp = requests.get(f"/api/users/{other_id}/profile", headers=user_headers)
```

### HTTP 方法覆盖
```python
override_headers = ["X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"]
```

### 批量赋值字段
| 字段 | 描述 |
|-------|-------------|
| `role` | 用户角色（admin、user） |
| `is_admin` | 布尔管理员标志 |
| `permissions` | 权限数组 |
| `access_level` | 数字访问级别 |
| `user_type` | 用户类型分类 |

## 响应状态解读
| 状态码 | 含义 |
|--------|---------|
| 200/201 | 访问已授权（若非预期则为潜在漏洞） |
| 401 | 未认证 |
| 403 | 已认证但未授权（正确行为） |
| 404 | 资源未找到（可能对未授权用户隐藏） |
| 405 | 方法不允许 |

## OWASP 参考
- A01:2021 访问控制缺陷：https://owasp.org/Top10/A01_2021-Broken_Access_Control/
- WSTG 访问控制：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/
- IDOR 测试：https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References
