# OSINT 信息收集工作流程

## 工作流程 1：域名与基础设施侦察

### 步骤 1：被动 DNS 和 WHOIS
```bash
# WHOIS 查询
whois targetdomain.com

# DNS 记录枚举
dig targetdomain.com ANY
dig targetdomain.com MX
dig targetdomain.com TXT
dig targetdomain.com NS

# 反向 DNS 查询
dig -x <IP_ADDRESS>

# 域传送尝试
dig axfr @ns1.targetdomain.com targetdomain.com
```

### 步骤 2：子域名枚举
```bash
# 使用 Subfinder 进行被动枚举
subfinder -d targetdomain.com -o subdomains.txt

# 使用 Amass 进行全面枚举
amass enum -passive -d targetdomain.com -o amass_results.txt

# 搜索证书透明度（Certificate Transparency）日志
curl -s "https://crt.sh/?q=%.targetdomain.com&output=json" | jq -r '.[].name_value' | sort -u

# 使用 httpx 探测已发现的子域名
cat subdomains.txt | httpx -status-code -title -tech-detect -o live_subdomains.txt
```

### 步骤 3：IP 段和 ASN 发现
```bash
# ASN 查询
whois -h whois.radb.net -- '-i origin AS12345'

# 通过 Hurricane Electric 查询 BGP 前缀
curl -s "https://bgp.he.net/AS12345#_prefixes"

# Shodan 组织搜索
shodan search "org:Target Corporation" --fields ip_str,port,product
```

### 步骤 4：云资产发现
```bash
# AWS S3 存储桶枚举
python3 cloud_enum.py -k targetcorp -l cloud_results.txt

# Azure Blob 存储检查
for name in targetcorp targetcorp-dev targetcorp-backup; do
  curl -s -o /dev/null -w "%{http_code}" "https://${name}.blob.core.windows.net/"
done

# GCP 存储桶检查
gsutil ls gs://targetcorp-*
```

## 工作流程 2：人员情报

### 步骤 1：员工枚举
```bash
# 使用 theHarvester 收集邮件和姓名
theHarvester -d targetdomain.com -b all -l 500 -f harvest_results

# LinkedIn 枚举（手动 + 工具）
# 使用 LinkedIn 搜索运算符：
# site:linkedin.com/in "targetcorp" "security engineer"
# site:linkedin.com/in "targetcorp" "system administrator"

# 使用 CrossLinked 采集 LinkedIn 姓名
python3 crosslinked.py -f '{first}.{last}@targetdomain.com' "Target Corporation"
```

### 步骤 2：邮件验证
```bash
# 使用 Hunter.io API 验证邮件格式
curl "https://api.hunter.io/v2/domain-search?domain=targetdomain.com&api_key=YOUR_KEY"

# SMTP 验证（注意：可能被记录）
# 使用 EmailHippo 或 NeverBounce 等工具进行被动验证
```

### 步骤 3：社交媒体画像
```bash
# 使用 Sherlock 跨平台枚举用户名
python3 sherlock username --timeout 5 --output sherlock_results.txt

# 社交媒体搜索
# Twitter 高级搜索：from:username targetcorp
# Instagram：#targetcorp
# GitHub：org:targetcorp
```

## 工作流程 3：凭据和数据泄露发现

### 步骤 1：泄露数据库搜索
```bash
# Have I Been Pwned API 检查
curl "https://haveibeenpwned.com/api/v3/breachedaccount/user@targetdomain.com" \
  -H "hibp-api-key: YOUR_KEY"

# DeHashed 搜索（需要订阅）
curl "https://api.dehashed.com/search?query=domain:targetdomain.com" \
  -u email:api_key
```

### 步骤 2：GitHub 密钥扫描
```bash
# 使用 GitDorker 进行 GitHub 搜索
python3 GitDorker.py -tf tokens.txt -d dorks/alldorksv3 -q targetdomain.com

# 使用 truffleHog 扫描仓库
trufflehog github --org=targetcorp --only-verified

# 手动 GitHub 搜索语法
# 搜索："targetdomain.com" password
# 搜索："targetdomain.com" api_key
# 搜索："targetcorp" filename:.env
# 搜索："targetcorp" filename:wp-config.php
```

### 步骤 3：Google Dorking
```
# 敏感文件
site:targetdomain.com filetype:pdf
site:targetdomain.com filetype:xlsx
site:targetdomain.com filetype:docx confidential

# 配置文件
site:targetdomain.com filetype:xml
site:targetdomain.com filetype:conf
site:targetdomain.com filetype:env

# 登录页面和管理后台
site:targetdomain.com inurl:admin
site:targetdomain.com inurl:login
site:targetdomain.com intitle:"index of"

# 包含敏感信息的错误消息
site:targetdomain.com "error" "sql" "syntax"
site:targetdomain.com "php error" "on line"
```

## 工作流程 4：技术栈识别

### 步骤 1：Web 技术指纹识别
```bash
# Wappalyzer CLI
wappalyzer https://targetdomain.com

# WhatWeb 技术识别
whatweb targetdomain.com -v

# Nuclei 技术检测
nuclei -u https://targetdomain.com -t technologies/
```

### 步骤 2：服务与版本检测
```bash
# Nmap 服务检测（主动扫描 - 需要授权）
nmap -sV -sC -p- targetdomain.com -oA nmap_results

# Shodan 主机查询
shodan host <IP_ADDRESS>

# Censys 主机搜索
censys search "services.tls.certificates.leaf_data.subject.organization:Target Corp"
```

### 步骤 3：职位招聘分析
```
# 在招聘网站搜索技术关键词：
# LinkedIn Jobs："Target Corporation" AND ("AWS" OR "Azure" OR "GCP")
# Indeed："Target Corporation" "security" tools
# Glassdoor：Target Corporation technology stack

# 重点关注：
# - 云平台（AWS、Azure、GCP）
# - 安全工具（CrowdStrike、Carbon Black、Splunk）
# - 开发语言和框架
# - 网络设备厂商（Cisco、Palo Alto、Fortinet）
# - 身份提供商（Okta、Azure AD、Ping Identity）
```

## 工作流程 5：物理情报

### 步骤 1：位置勘察
```
# Google 地图侦察：
# - 办公室位置和建筑布局
# - 停车区域和出入口
# - 邻近企业（用于预置）
# - 装卸码头入口位置

# Google 街景：
# - 门禁系统（读卡器、闸机）
# - 安全摄像头位置
# - 门禁卡/挂绳颜色和设计
# - 建筑标识
```

### 步骤 2：文档元数据提取
```bash
# 使用 ExifTool 提取文档元数据
exiftool -r -ext pdf -ext docx -ext xlsx ./downloaded_documents/

# FOCA 元数据分析（Windows）
# 导入文档并分析：
# - 作者姓名和用户名
# - 软件版本
# - 内部文件路径
# - 打印机名称和网络路径
```

## 工作流程 6：OSINT 报告编制

### 报告结构
```
1. 执行摘要
   - 关键发现概述
   - 风险评估

2. 攻击面地图
   - 外部基础设施图
   - 域名和子域名清单
   - 暴露的服务和应用程序

3. 人员情报
   - 关键人员档案
   - 邮件地址列表
   - 组织架构图

4. 凭据暴露情况
   - 泄露数据库发现
   - 已泄露的密钥和 API Key
   - 密码规律分析

5. 技术栈
   - 已识别的技术和版本
   - 已检测版本的已知漏洞
   - 安全工具覆盖缺口

6. 推荐攻击向量
   - 优先排序的初始访问选项
   - 社会工程学目标列表
   - 技术漏洞目标
```
