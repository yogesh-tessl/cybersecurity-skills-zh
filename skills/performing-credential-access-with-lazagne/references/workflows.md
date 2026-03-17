# 工作流程 - LaZagne 凭据访问（Credential Access）

## 凭据收集工作流程（Credential Harvesting Workflow）

```
1. 执行前准备
   ├── 确认访问级别（标准用户 vs 管理员/SYSTEM）
   ├── 检查目标上的 AV/EDR 状态
   ├── 准备结果输出目录
   └── 规划凭据数据的外泄方法

2. 执行阶段
   ├── 运行 lazagne.exe all -oJ 进行完整提取
   ├── 如果完整扫描噪音过大，则运行特定模块
   ├── 如需提取 DPAPI/LSA，则提升至 SYSTEM 权限
   └── 收集输出文件

3. 分析阶段
   ├── 解析 JSON 输出
   ├── 对凭据去重
   ├── 按来源分类（浏览器、邮件、系统等）
   └── 按价值排列优先级（域凭据 > 本地 > Web）

4. 验证阶段
   ├── 使用 CrackMapExec 测试域凭据
   ├── 验证云凭据（AWS CLI、Azure CLI）
   ├── 检查 VPN/远程访问凭据
   └── 将凭据映射到 BloodHound 攻击路径

5. 横向移动（Lateral Movement）
   ├── 使用已验证的凭据进行下一跳
   ├── 在新目标上重复凭据收集
   └── 为报告记录凭据链
```

## 模块执行优先级

```
高优先级（首先运行）：
  browsers    → Web 应用凭据、SSO 令牌
  windows     → 域缓存凭据、DPAPI
  sysadmin    → SSH 密钥、RDP 凭据、PuTTY

中优先级：
  databases   → 数据库连接字符串
  mails       → 用于 BEC（商业邮件诈骗）的邮件凭据
  git         → 源代码仓库访问

低优先级：
  wifi        → 网络访问，价值有限
  chat        → 通信平台访问
  svn         → 遗留版本控制
```
