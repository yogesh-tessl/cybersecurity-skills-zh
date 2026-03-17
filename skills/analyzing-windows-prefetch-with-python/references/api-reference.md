# API 参考：使用 Python 分析 Windows Prefetch

## windowsprefetch 库

```python
import windowsprefetch

pf = windowsprefetch.Prefetch("CMD.EXE-1234ABCD.pf")
print(pf.executableName)  # CMD.EXE
print(pf.runCount)        # 42
print(pf.lastRunTime)     # 2025-01-15 10:30:22
print(pf.timestamps)      # 最多 8 个执行时间的列表
print(pf.resources)       # 已加载文件/DLL 列表
print(pf.volumes)         # 卷信息（名称、序列号、创建时间）
```

安装：`pip install windowsprefetch`

## Prefetch 文件版本

| 版本 | Windows 系统 | 最大时间戳数 |
|---------|---------|----------------|
| 17 | XP/2003 | 1 |
| 23 | Vista/7 | 1 |
| 26 | 8/8.1 | 8 |
| 30 | 10/11 | 8（压缩） |

## 文件命名规范

格式：`EXECUTABLE-XXXXXXXX.pf`
- EXECUTABLE：大写可执行文件名
- XXXXXXXX：文件路径的哈希值（允许同一可执行文件有多个条目）

## 需标记的可疑可执行文件

| 类别 | 示例 |
|----------|---------|
| 凭据工具 | mimikatz、rubeus、lazagne、secretsdump |
| 横向移动 | psexec、psexesvc、wmiexec |
| C2 代理 | beacon、meterpreter、covenant、empire |
| 离地攻击（LOLBins） | certutil、mshta、regsvr32、rundll32、bitsadmin |
| 侦察 | sharphound、bloodhound、nmap |

## Prefetch 目录位置

```
C:\Windows\Prefetch\
```

读取需要管理员权限。通过以下方式启用：
```
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"
```

## 参考资料

- windowsprefetch PyPI: https://pypi.org/project/windowsprefetch/
- Windows Prefetch 解析器: https://github.com/PoorBillionaire/Windows-Prefetch-Parser
- libscca/pyscca: https://github.com/libyal/libscca
- SANS Prefetch 分析: https://www.sans.org/blog/a-prescription-for-windows-prefetch-analysis
