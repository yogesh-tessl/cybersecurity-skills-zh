---
name: implementing-identity-governance-with-sailpoint
description: 部署 SailPoint IdentityNow 或 IdentityIQ 进行身份治理和管理。涵盖身份生命周期管理、访问请求工作流、认证活动、角色挖掘、职责分离（SOD）策略执行以及企业 IAM 的合规报告。
domain: cybersecurity
subdomain: identity-access-management
tags: [iam, identity, access-control, governance, sailpoint, iga, lifecycle]
version: "1.0"
author: mahipal
license: Apache-2.0
---
# 使用 SailPoint 实施身份治理

## 概述
部署 SailPoint IdentityNow 或 IdentityIQ 进行身份治理和管理。涵盖身份生命周期管理、访问请求工作流、认证活动、角色挖掘、职责分离（SOD）策略执行以及企业 IAM 的合规报告。

## 目标
- 实现完整的 SailPoint 身份治理配置能力
- 建立自动化发现和监控流程
- 与企业 IAM 和安全工具集成
- 生成合规就绪的文档和报告
- 符合 NIST 800-53 访问控制要求

## 安全控制
| 控制项 | NIST 800-53 | 描述 |
|---------|-------------|------|
| 账户管理 | AC-2 | 生命周期管理 |
| 访问执行 | AC-3 | 基于策略的访问控制 |
| 最小权限 | AC-6 | 最小必要权限 |
| 审计日志 | AU-3 | 认证和访问事件 |
| 身份识别 | IA-2 | 用户和服务识别 |

## 验证清单
- [ ] 已在非生产环境中测试实施
- [ ] 安全策略已配置并强制执行
- [ ] 审计日志已启用并转发到 SIEM
- [ ] 文档和运行手册已完成
- [ ] 合规证据已生成
