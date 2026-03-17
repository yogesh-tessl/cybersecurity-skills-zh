# API 参考：使用 AppLocker 实施应用程序白名单

## PowerShell AppLocker 管理

```powershell
# 导出当前策略
Get-AppLockerPolicy -Effective -Xml | Out-File applocker_policy.xml

# 从 XML 导入策略
Set-AppLockerPolicy -XmlPolicy applocker_policy.xml

# 测试文件是否被允许
Test-AppLockerPolicy -XmlPolicy policy.xml -Path "C:\app.exe" -User Everyone

# 获取 AppLocker 事件日志
Get-WinEvent -LogName "Microsoft-Windows-AppLocker/EXE and DLL"
```

## AppLocker 事件 ID

| 事件 ID | 类型 | 含义 |
|---------|------|------|
| 8002 | EXE/DLL | 已允许 |
| 8003 | EXE/DLL | 已阻断 |
| 8004 | EXE/DLL | 将被阻断（审计） |
| 8005 | 脚本 | 已允许 |
| 8006 | 脚本 | 已阻断 |
| 8007 | 脚本 | 将被阻断（审计） |

## 规则集合

| 集合 | 文件类型 |
|------|---------|
| 可执行文件 | .exe, .com |
| Windows Installer | .msi, .msp, .mst |
| 脚本 | .ps1, .bat, .cmd, .vbs, .js |
| DLL | .dll, .ocx |
| 打包应用 | AppX/MSIX |

## GPO 配置路径

```
计算机配置 > 策略 > Windows 设置 >
  安全设置 > 应用程序控制策略 > AppLocker
```

## 默认规则路径

```
%PROGRAMFILES%\*     - 允许所有人
%WINDIR%\*           - 允许所有人
*                    - 允许 BUILTIN\Administrators
```

### 参考资料

- AppLocker: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview
- AppLocker PowerShell: https://learn.microsoft.com/en-us/powershell/module/applocker/
