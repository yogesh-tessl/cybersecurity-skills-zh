# API 参考：使用 DEP 和 ASLR 实施内存保护

## Windows PowerShell 命令

```powershell
# 检查系统级缓解措施
Get-ProcessMitigation -System
# 检查特定进程
Get-ProcessMitigation -Name chrome.exe
# 设置系统级 DEP
Set-ProcessMitigation -System -Enable DEP
# 导入 XML 策略
Set-ProcessMitigation -PolicyFilePath policy.xml
# 导出当前策略
Get-ProcessMitigation -RegistryConfigFilePath export.xml
```

## 内存保护机制

| 机制 | 操作系统 | 描述 |
|------|---------|------|
| DEP/NX | Windows/Linux | 防止从数据页执行代码 |
| ASLR | Windows/Linux | 随机化内存布局 |
| CFG | Windows | 控制流防护 |
| SEHOP | Windows | SEH 覆盖防护 |
| Stack Canary | Linux | 检测栈缓冲区溢出 |
| PIE | Linux | 位置无关可执行文件 |
| RELRO | Linux | 只读重定位 |
| FORTIFY_SOURCE | Linux | 缓冲区溢出检查 |

## Linux ASLR 检查

```bash
# 检查 ASLR 级别（0=关闭，1=保守，2=完全）
cat /proc/sys/kernel/randomize_va_space
# 启用完全 ASLR
echo 2 > /proc/sys/kernel/randomize_va_space
```

## ELF 二进制检查（checksec）

```bash
checksec --file=/usr/bin/target
# 或使用 readelf
readelf -l binary | grep GNU_STACK
readelf -d binary | grep BIND_NOW
```

## GCC 编译标志

| 标志 | 保护 |
|------|------|
| `-fstack-protector-strong` | 栈保护 canary |
| `-D_FORTIFY_SOURCE=2` | 缓冲区溢出检查 |
| `-pie -fPIE` | 位置无关 |
| `-Wl,-z,relro,-z,now` | 完全 RELRO |
| `-Wl,-z,noexecstack` | 不可执行栈 |

### 参考资料

- Windows Exploit Protection: https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/exploit-protection
- checksec: https://github.com/slimm609/checksec.sh
- ASLR: https://en.wikipedia.org/wiki/Address_space_layout_randomization
