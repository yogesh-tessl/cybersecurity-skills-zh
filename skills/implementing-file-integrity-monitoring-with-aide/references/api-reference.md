# AIDE 文件完整性监控 API 参考

## AIDE CLI 命令

```bash
# 初始化基线数据库
aide --init --config=/etc/aide/aide.conf

# 将新数据库复制为基线
cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db

# 针对基线运行完整性检查
aide --check --config=/etc/aide/aide.conf

# 用当前状态更新基线
aide --update --config=/etc/aide/aide.conf

# 比较两个数据库
aide --compare --config=/etc/aide/aide.conf

# 验证配置语法
aide --config-check --config=/etc/aide/aide.conf
```

## 配置文件语法（aide.conf）

```
# 数据库位置
database_in=file:/var/lib/aide/aide.db
database_out=file:/var/lib/aide/aide.db.new

# 报告输出
report_url=stdout
report_url=file:/var/log/aide/aide.log

# gzip 压缩
gzip_dbout=yes

# 规则定义
# p=权限 i=inode n=链接数 u=用户 g=组 s=大小
# b=块数 m=修改时间 c=变更时间 sha256=SHA-256 哈希
NORMAL = p+i+n+u+g+s+b+m+c+sha256
PERMS = p+i+u+g
LOG = p+u+g+i

# 监控路径
/bin NORMAL
/sbin NORMAL
/etc PERMS
/boot NORMAL

# 排除项（以 ! 为前缀）
!/var/log/.*
!/proc
!/sys
!/tmp
```

## 可用检查属性

| 属性 | 描述 |
|------|------|
| `p` | 文件权限 |
| `i` | inode 编号 |
| `n` | 硬链接数量 |
| `u` | 用户所有权 |
| `g` | 组所有权 |
| `s` | 文件大小 |
| `b` | 块数 |
| `m` | 修改时间 |
| `c` | 变更时间（ctime） |
| `sha256` | SHA-256 哈希 |
| `sha512` | SHA-512 哈希 |
| `md5` | MD5 哈希 |
| `xattrs` | 扩展属性 |
| `acl` | 访问控制列表 |
| `selinux` | SELinux 上下文 |

## Cron 自动化

```bash
# 每天上午 5 点运行完整性检查
0 5 * * * root /usr/bin/aide --check --config=/etc/aide/aide.conf \
  | mail -s "AIDE 报告" security@company.com

# 每周更新基线
0 3 * * 0 root /usr/bin/aide --update --config=/etc/aide/aide.conf \
  && cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db
```

## 安装

```bash
# Debian/Ubuntu
apt install aide

# RHEL/CentOS
yum install aide

# 安装后初始化
aideinit       # Debian 封装命令
aide --init    # 直接命令
```
