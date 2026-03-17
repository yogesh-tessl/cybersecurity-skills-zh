# 检测 Mimikatz 执行模式——API 参考

## Mimikatz 命令签名

| 命令 | MITRE | 影响 |
|------|-------|------|
| `sekurlsa::logonpasswords` | T1003.001 | 转储所有凭据 |
| `lsadump::dcsync` | T1003.006 | DCSync 攻击 |
| `kerberos::golden` | T1558.001 | 黄金票据 |
| `kerberos::ptt` | T1550.003 | 票据传递 |
| `lsadump::sam` | T1003.002 | SAM 转储 |
| `misc::skeleton` | T1556.001 | 万能钥匙（Skeleton Key） |

## LSASS 转储技术

| 方法 | 检测模式 |
|------|---------|
| comsvcs.dll MiniDump | `rundll32.*comsvcs.*MiniDump` |
| ProcDump | `procdump.*-ma.*lsass` |
| SQLDumper | `sqldumper.*lsass` |
| .NET createdump | `createdump.*lsass` |
| PowerShell | `Out-Minidump.*lsass` |

## Sysmon 检测事件

| 事件 ID | 用途 |
|---------|------|
| 1 | 进程创建（mimikatz.exe） |
| 7 | 镜像加载（sekurlsa.dll） |
| 10 | 进程访问（LSASS 访问掩码） |

## Splunk SPL 检测

```spl
index=sysmon (EventCode=1 OR EventCode=10)
| where match(CommandLine, "(?i)(sekurlsa|lsadump|kerberos::golden|privilege::debug)")
   OR (TargetImage="*\\lsass.exe" AND GrantedAccess IN ("0x1010","0x1FFFFF"))
| table _time Image CommandLine GrantedAccess Computer
```

## YARA 规则

```yara
rule Mimikatz_Strings {
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide
        $s2 = "lsadump::dcsync" ascii wide
        $s3 = "kerberos::golden" ascii wide
        $s4 = "mimilib" ascii wide
    condition:
        any of them
}
```

## CLI 使用方法

```bash
python agent.py --evtx-file Sysmon.evtx
python agent.py --text-log process_audit.log
```
