# API 参考：Windows ShellBag 取证

## SBECmd（Eric Zimmerman）

### 语法
```bash
SBECmd.exe -d <registry_dir>              # 处理配置单元目录
SBECmd.exe --hive <NTUSER.DAT>            # 单个配置单元
SBECmd.exe -d <dir> --csv <output_dir>    # CSV 导出
SBECmd.exe -d <dir> -l                    # 实时系统注册表
```

### 输出字段
| 字段 | 描述 |
|-------|-------------|
| AbsolutePath | 完整重建文件夹路径 |
| CreatedOn | 文件夹创建时间戳 |
| ModifiedOn | 文件夹修改时间戳 |
| AccessedOn | 文件夹访问时间戳 |
| MFTEntryNumber | NTFS MFT 引用 |
| ShellType | 文件夹、网络、zip 等 |

## ShellBags Explorer（GUI）

### 功能
- 文件夹访问历史的树形视图
- 访问模式的时间线视图
- 按日期范围筛选
- 导出为 CSV/JSON

## 注册表路径

### NTUSER.DAT
```
Software\Microsoft\Windows\Shell\BagMRU
Software\Microsoft\Windows\Shell\Bags
Software\Microsoft\Windows\ShellNoRoam\BagMRU
```

### UsrClass.dat
```
Local Settings\Software\Microsoft\Windows\Shell\BagMRU
Local Settings\Software\Microsoft\Windows\Shell\Bags
```

## regipy（Python）

### 安装
```bash
pip install regipy
```

### 用法
```python
from regipy.registry import RegistryHive

hive = RegistryHive("NTUSER.DAT")
key = hive.get_key("Software\Microsoft\Windows\Shell\BagMRU")
for value in key.iter_values():
    print(value.name, type(value.value))
```

## Shell Item 类型
| 类型字节 | 描述 |
|-----------|-------------|
| 0x1F | 根文件夹（GUID - 桌面、我的电脑） |
| 0x2F | 卷（驱动器盘符） |
| 0x31 | 文件条目（目录） |
| 0x32 | 文件条目（文件） |
| 0x41 | 网络位置 |
| 0x42 | 压缩文件夹 |
| 0x46 | 网络共享（UNC 路径） |
| 0x71 | 控制面板项目 |

## 取证价值
| 取证痕迹 | 情报意义 |
|----------|-------------|
| 网络路径 | 远程共享访问（横向移动） |
| USB 路径 | 可移动介质（数据外泄） |
| 已删除文件夹 | 反取证意识的证据 |
| 临时目录 | 工具/恶意软件的暂存区 |
| AppData 路径 | 持久化机制位置 |
| 回收站 | 对已删除内容的感知 |
