# 内存保护（Memory Protection）配置模板

## 系统级缓解措施
| 缓解措施 | 状态 | 备注 |
|-----------|--------|-------|
| DEP | 始终启用 / 可选退出 | |
| ASLR（BottomUp） | 已启用 | |
| ASLR（HighEntropy） | 已启用 | |
| SEHOP | 已启用 | |
| ForceRelocateImages | 已启用 | |

## 按应用缓解措施
| 应用程序 | DEP | ASLR | CFG | SEHOP |
|------------|-----|------|-----|-------|
| WINWORD.EXE | 开 | 开 | 开 | 开 |
| EXCEL.EXE | 开 | 开 | 开 | 开 |

## 签字确认
| 角色 | 姓名 | 日期 |
|------|------|------|
| 安全团队 | | |
