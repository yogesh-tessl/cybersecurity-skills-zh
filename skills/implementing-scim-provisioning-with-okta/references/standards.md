# SCIM 配置标准参考

## 协议标准

### RFC 7644 - SCIM 协议
- 定义用于管理身份资源的 RESTful API
- 规定 HTTP 方法、请求头和响应格式
- 强制要求使用 JSON 作为数据交换格式
- 要求所有通信使用 TLS

### RFC 7643 - SCIM 核心模式
- 定义用户（User）、组（Group）和企业用户（EnterpriseUser）模式
- 规定属性类型：string、boolean、decimal、integer、dateTime、reference、complex、binary
- 定义可变性：readOnly、readWrite、immutable、writeOnly
- 规定属性唯一性：none、server、global

### RFC 7642 - SCIM 定义、概述、概念与要求
- 提供 SCIM 规范的背景说明
- 定义术语和使用场景
- 概述跨域配置的设计要求

## Okta SCIM 要求

### 必须实现的端点

| 端点 | 方法 | 用途 |
|----------|---------|---------|
| /Users | GET, POST | 用户列表与创建 |
| /Users/{id} | GET, PUT, PATCH, DELETE | 单个用户操作 |
| /Groups | GET, POST | 组列表与创建 |
| /Groups/{id} | GET, PATCH, DELETE | 单个组操作 |

### 必需的过滤器支持
- `userName eq "value"` - userName 精确匹配
- `id eq "value"` - 用户 ID 精确匹配
- `displayName eq "value"` - 组的精确匹配

### 分页要求
- 支持 `startIndex` 和 `count` 查询参数
- 在 ListResponse 中返回 `totalResults`
- 默认 `startIndex` 为 1（基于 1 的索引）
- 最大 `count` 应可配置

## 合规标准

### SOC 2 Type II
- 自动化配置展示了访问控制的有效性
- 在规定 SLA 内完成取消配置，体现及时撤销访问
- SCIM 操作审计日志为访问审查提供证据

### ISO 27001 - A.9.2 用户访问管理
- A.9.2.1：用户注册与注销（通过 SCIM 自动化）
- A.9.2.2：用户访问配置（基于角色的分配）
- A.9.2.5：用户访问权限审查（SCIM 审计日志）
- A.9.2.6：访问权限撤销（自动化取消配置）

### NIST SP 800-53 - AC（访问控制）
- AC-2：账户管理（自动化生命周期）
- AC-2(1)：自动化系统账户管理
- AC-2(4)：自动化审计操作
- AC-6：最小权限（基于角色的配置）
