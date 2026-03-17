# SCIM 预置工作流程

## 用户预置工作流程

```
1. 管理员将用户分配至 Okta 应用程序
       │
2. Okta 检查用户是否已存在（GET /Users?filter=userName eq "user@domain.com"）
       │
       ├── 用户不存在 → Okta 发送 POST /Users 并携带用户属性
       │       │
       │       └── SCIM 服务器创建用户 → 返回 201 Created
       │
       └── 用户存在 → Okta 发送 PUT /Users/{id} 更新属性
               │
               └── SCIM 服务器更新用户 → 返回 200 OK
```

## 用户取消预置工作流程

```
1. 管理员将用户从 Okta 应用程序移除（或用户在 Okta 中被停用）
       │
2. Okta 发送 PATCH /Users/{id}
       Body: {"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
              "Operations":[{"op":"replace","value":{"active":false}}]}
       │
3. SCIM 服务器停用用户（设置 active=false，撤销会话）
       │
4. 返回 200 OK 及更新后的用户对象
```

## 群组推送工作流程

```
1. 管理员为 Okta 群组启用群组推送
       │
2. Okta 发送 POST /Groups，携带群组名称和初始成员
       │
3. 当 Okta 中群组成员关系发生变化时：
       │
       ├── 成员新增 → PATCH /Groups/{id}
       │     Op: add，path: members，value: [{value: userId}]
       │
       └── 成员移除 → PATCH /Groups/{id}
             Op: remove，path: members[value eq "userId"]
```

## 档案同步工作流程

```
1. 用户档案在 Okta 中更新（例如，部门变更）
       │
2. Okta 发送 PUT /Users/{id} 或 PATCH /Users/{id}
       Body 包含更新后的属性
       │
3. SCIM 服务器在本地数据库中更新用户属性
       │
4. 返回 200 OK 及完整的更新后用户数据
```

## 错误恢复工作流程

```
1. SCIM 操作失败（网络超时、服务器错误）
       │
2. Okta 在 Provisioning > Tasks 中记录失败任务
       │
3. 管理员可重试单个失败任务
       │
4. 持续失败时：
       ├── 检查 SCIM 服务器日志获取错误详情
       ├── 验证网络连通性和 TLS 证书
       ├── 确认 bearer token 未过期
       └── 检查属性映射是否存在数据格式问题
```

## 实现测试工作流程

```
1. 将 SCIM 服务器部署至预发布环境
       │
2. 使用预发布 URL 配置 Okta SCIM 集成
       │
3. 运行 Okta SCIM 验证器测试套件
       │
4. 测试手动操作：
       ├── 分配测试用户 → 验证账户已创建
       ├── 更新用户档案 → 验证属性已同步
       ├── 取消分配用户 → 验证账户已停用
       └── 推送群组 → 验证群组及成员已创建
       │
5. 在 Okta 管理控制台查看预置日志
       │
6. 使用生产 SCIM URL 推广至生产环境
```
