# API 参考：狩猎时间戳篡改（T1070.006）

## NTFS 时间戳属性
| 属性 | 可修改方 | 更新时机 |
|------|---------|---------|
| $STANDARD_INFORMATION | 用户级 API（SetFileTime） | 创建、修改、访问、MFT 变更时 |
| $FILE_NAME | 仅 Windows 内核 | 文件创建、重命名、移动时 |

## 检测逻辑
| 指标 | 描述 |
|------|------|
| SI < FN 创建时间 | $SI 创建时间早于 $FN 创建时间（最可靠） |
| 纳秒为零 | 时间戳中存在 .0000000（工具留下的痕迹） |
| 未来时间戳 | 日期超过当前时间 |
| 早于操作系统安装的时间戳 | $SI 早于操作系统安装时间，但 $FN 在安装之后 |
| 整秒时间戳 | 无小数秒（NTFS 中不常见） |

## analyzeMFT（Python）
```bash
pip install analyzemft

# 将 MFT 解析为 CSV
analyzeMFT.py -f /path/to/$MFT -o mft_output.csv

# 带 body 文件输出（用于时间线分析）
analyzeMFT.py -f $MFT -o mft.csv -b body.txt
```

## MFTECmd（Eric Zimmerman）
```bash
# 将 MFT 解析为 CSV
MFTECmd.exe -f C:\evidence\$MFT --csv C:\output\

# 结合 $J（USN 日志）
MFTECmd.exe -f $MFT --csv output\ --json output\
```

### CSV 列说明
| 列名 | 描述 |
|------|------|
| Record Number | MFT 条目编号 |
| Filename | 文件名 |
| SI Created/Modified/Accessed | $STANDARD_INFORMATION 时间戳 |
| FN Created/Modified/Accessed | $FILE_NAME 时间戳 |
| In Use | 活动记录标志 |

## USN 日志分析
```bash
# 解析 USN 日志进行验证
MFTECmd.exe -f $J --csv output\

# 在运行中的系统使用 fsutil
fsutil usn readjournal C: csv > usn_journal.csv
```

## 时间戳篡改工具（用于检测感知）
| 工具 | 方法 |
|------|------|
| timestomp（Metasploit） | SetFileTime API |
| PowerShell Set-ItemProperty | .NET DateTime |
| NirSoft BulkFileChanger | 批量时间戳编辑 |
| $STANDARD_INFORMATION 直接修改 | 直接编辑 MFT |

## MITRE ATT&CK
- **T1070.006** - 指标移除：时间戳篡改
- **战术**：防御规避
- **平台**：Windows
