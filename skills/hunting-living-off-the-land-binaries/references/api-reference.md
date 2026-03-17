# API 参考：狩猎离地攻击二进制文件（LOLBAS）

## LOLBAS 项目 API

```python
import requests
resp = requests.get("https://lolbas-project.github.io/api/lolbas.json")
lolbas = resp.json()
# 每条记录结构：{"Name": "Certutil.exe", "Commands": [...], "Paths": [...]}
for entry in lolbas:
    for cmd in entry.get("Commands", []):
        print(cmd["Command"], cmd["Category"])
        # 类别：Download（下载）、Execute（执行）、Compile（编译）、Encode（编码）等
```

## python-evtx（事件日志解析）

```python
import Evtx.Evtx as evtx
from xml.etree import ElementTree as ET

with evtx.Evtx("Security.evtx") as log:
    for record in log.records():
        root = ET.fromstring(record.xml())
        # 事件 ID 4688 = 进程创建
        # Sysmon 事件 ID 1 = 进程创建
```

## 关键 LOLBAS 检测模式

| 二进制文件 | 可疑模式 | ATT&CK |
|-----------|---------|--------|
| certutil.exe | `-urlcache -split -f` | T1105 |
| mshta.exe | `vbscript:Execute` | T1218.005 |
| regsvr32.exe | `/s /n /u /i:http` | T1218.010 |
| rundll32.exe | `javascript:` | T1218.011 |
| wmic.exe | `process call create` | T1047 |
| bitsadmin.exe | `/transfer` | T1197 |
| cmstp.exe | `/s .inf` | T1218.003 |

## Windows 事件 ID

| ID | 来源 | 描述 |
|----|------|------|
| 4688 | Security | 进程创建 |
| 1 | Sysmon | 进程创建（含命令行） |
| 7 | Sysmon | 映像加载 |
| 11 | Sysmon | 文件创建 |

### 参考资料

- LOLBAS Project: https://lolbas-project.github.io/
- python-evtx: https://github.com/williballenthin/python-evtx
- LOLBAS API: https://lolbas-project.github.io/api/lolbas.json
