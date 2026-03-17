# 工作流程 - WMIExec 横向移动（Lateral Movement）

## 横向移动链

```
1. 初始入侵 → 凭据收集 → WMIExec 到目标
2. 在每台新主机上：
   ├── 枚举本地用户和组
   ├── 收集凭据（LaZagne、Mimikatz、SAM 转储）
   ├── 检查域管理员会话
   └── 使用恢复的凭据横向移动到下一目标
```

## 多方法回退策略

```
主要方法：   wmiexec.py（半交互式，可捕获输出）
备选方法1：  dcomexec.py（使用不同 DCOM 对象，规避 WMI 专项检测）
备选方法2：  原生 PowerShell CIM（融入正常管理活动）
备选方法3：  smbexec.py（使用 SMB 服务，噪音较大但稳定可靠）
```
