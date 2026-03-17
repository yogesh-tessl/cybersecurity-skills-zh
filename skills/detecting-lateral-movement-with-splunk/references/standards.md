# 标准与参考资料 - 使用 Splunk 检测横向移动

## MITRE ATT&CK 横向移动（Lateral Movement，TA0008）

| 技术编号 | 名称 | 事件指标 |
|-----------|------|-----------------|
| T1021.001 | Remote Desktop Protocol | 登录类型 10，RDP 证书事件 |
| T1021.002 | SMB/Windows Admin Shares | 登录类型 3，ADMIN$/C$/IPC$ 访问 |
| T1021.003 | Distributed COM | 登录类型 3，DCOM 进程创建 |
| T1021.004 | SSH | OpenSSH 认证事件 |
| T1021.006 | Windows Remote Management | WinRM/WSMan 登录事件 |
| T1047 | Windows Management Instrumentation | WMI 远程进程创建 |
| T1569.002 | Service Execution | PsExec 服务安装 + 类型 3 登录 |
| T1570 | Lateral Tool Transfer | 通过 SMB/RDP 复制文件 |
| T1550.002 | Pass the Hash | 使用 NTLM 认证的类型 3 登录 |
| T1550.003 | Pass the Ticket | 无前置 TGT 的 Kerberos TGS |

## Windows 登录类型参考

| 类型 | 名称 | 描述 |
|------|------|-------------|
| 2 | Interactive | 本地控制台登录 |
| 3 | Network | SMB、映射驱动器、WinRM |
| 4 | Batch | 计划任务执行 |
| 5 | Service | 服务启动 |
| 7 | Unlock | 工作站解锁 |
| 8 | NetworkCleartext | IIS 基本认证 |
| 9 | NewCredentials | RunAs /netonly |
| 10 | RemoteInteractive | RDP、终端服务 |
| 11 | CachedInteractive | 缓存的域登录 |

## 横向移动检测的关键 Windows 事件 ID

| 事件 ID | 来源 | 描述 |
|----------|--------|-------------|
| 4624 | Security | 账户登录成功 |
| 4625 | Security | 账户登录失败 |
| 4648 | Security | 使用显式凭据登录 |
| 4672 | Security | 分配特殊权限（管理员登录） |
| 4768 | Security | 请求 Kerberos TGT |
| 4769 | Security | 请求 Kerberos TGS |
| 4776 | Security | NTLM 凭据验证 |
| 5140 | Security | 已访问网络共享 |
| 5145 | Security | 网络共享对象访问检查 |
| 7045 | System | 已安装新服务 |
| 1 | Sysmon | 进程创建 |
| 3 | Sysmon | 网络连接 |

## Splunk 数据模型参考

- `Authentication` 数据模型用于登录事件
- `Network_Traffic` 数据模型用于连接数据
- `Endpoint.Processes` 用于进程创建事件
- `Change.Endpoint_Changes` 用于服务安装

## 认证协议指标

| 协议 | 横向移动方式 | 事件指标 |
|----------|-----------------|-----------------|
| NTLM | 哈希传递（Pass-the-Hash） | 事件 4776，NtLmSsp 包 |
| Kerberos | 票据传递（Pass-the-Ticket） | 事件 4768/4769，票据异常 |
| CredSSP | RDP | 事件 4624 类型 10 |
| WSMan | WinRM | 事件 4624 类型 3，WSMan 来源 |
