# Azure AD PIM - 标准参考

## Microsoft Entra ID 许可证

| 功能 | 所需许可证 |
|---------|-----------------|
| Entra 角色的 PIM | Entra ID P2 或 Entra ID Governance |
| Azure 资源的 PIM | Entra ID P2 或 Entra ID Governance |
| 组的 PIM | Entra ID P2 或 Entra ID Governance |
| 访问审查 | Entra ID P2 或 Entra ID Governance |
| 条件访问 | Entra ID P1（最低要求） |

## 关键 Entra 目录角色

| 角色 | 风险级别 | 推荐 PIM 设置 |
|------|-----------|------------------------|
| 全局管理员 | 严重 | 符合条件，需审批，最长激活 1 小时 |
| 特权角色管理员 | 严重 | 符合条件，需审批 |
| 安全管理员 | 高 | 符合条件，需 MFA |
| Exchange 管理员 | 高 | 符合条件，需 MFA |
| SharePoint 管理员 | 高 | 符合条件，需 MFA |
| 用户管理员 | 中 | 符合条件，需 MFA |
| 应用程序管理员 | 高 | 符合条件，需 MFA |
| 云应用程序管理员 | 高 | 符合条件，需 MFA |
| Intune 管理员 | 中 | 符合条件，需提供理由 |
| 合规管理员 | 中 | 符合条件，需提供理由 |

## 合规框架映射

### NIST SP 800-53 Rev 5
- AC-2(4)：自动审计操作（PIM 审计日志）
- AC-2(5)：非活跃退出登录（有时限的激活）
- AC-6(1)：授权访问安全功能
- AC-6(2)：非安全功能使用非特权访问
- AC-6(5)：特权账户（符合条件与活跃状态）

### CIS Microsoft 365 Foundations Benchmark
- 1.1.1：确保对所有管理员角色用户启用 MFA
- 1.1.3：确保指定 2 到 4 名全局管理员
- 1.1.6：确保管理账户独立且仅限云端
- 1.3.1：确保使用 PIM 管理角色

### SOC 2 信任服务标准
- CC6.1：逻辑和物理访问控制
- CC6.2：颁发凭据前的注册和授权
- CC6.3：及时授权、修改或删除访问权限
