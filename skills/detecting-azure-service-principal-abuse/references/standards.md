# 标准 - 检测 Azure 服务主体滥用

## MITRE ATT&CK 技术
- T1098.001：账户操控 - 附加云凭据
- T1078.004：合法账户 - 云账户
- T1087.004：账户发现 - 云账户
- T1528：窃取应用访问令牌（Steal Application Access Token）
- T1550.001：使用替代认证材料 - 应用访问令牌

## CIS Microsoft Azure Foundations Benchmark v2.1
- 1.11：确保为所有特权用户启用多因素认证
- 1.14：确保定期审查来宾用户
- 1.15：确保将"用户同意应用程序"设置为"不允许用户同意"

## Microsoft 安全分数建议
- 要求管理员审批非托管应用程序
- 删除未使用的应用程序权限
- 限制服务主体凭据的生命周期
- 为工作负载身份实现条件访问（Conditional Access）
