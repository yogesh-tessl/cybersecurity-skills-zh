# 工作流程 — 使用 Subfinder 进行子域名枚举（Subdomain Enumeration）

## 标准枚举工作流程
1. 在 provider-config.yaml 中配置 API 密钥以获取最大来源覆盖
2. 使用 `-all` 标志针对目标域名运行 subfinder
3. 对结果去重并删除超出范围的条目
4. 使用 httpx 验证存活主机，包括状态码和技术栈信息
5. 使用 dnsx 解析 DNS 记录以映射 IP 基础设施
6. 使用 gowitness 对存活主机截图以进行可视化审查
7. 将存活主机输入漏洞扫描器（nuclei）进行自动化检查

## 持续监控工作流程
1. 通过 cron 调度 subfinder 定期运行（每日或每周）
2. 将新结果与基线子域名列表进行比对
3. 通过 Webhook 或邮件对新发现的子域名发出告警
4. 自动扫描新子域名以发现已知漏洞
5. 用新发现更新资产清单

## 漏洞赏金侦察流水线
1. 从漏洞赏金计划范围收集目标域名
2. 运行 subfinder + amass + findomain 以获取最大覆盖
3. 合并并去重所有结果
4. 将结果过滤为仅在范围内的资产
5. 使用 httpx 探测存活的 HTTP 服务
6. 运行 nuclei 模板快速发现低垂果实（quick wins）
7. 手动调查有价值的子域名（dev、staging、api、admin 等）

## 集成命令
```bash
# 完整流水线示例
subfinder -d target.com -all -silent | \
  httpx -silent -status-code -title -tech-detect | \
  tee live_hosts.txt | \
  nuclei -t cves/ -t exposures/ -t misconfigurations/ -o findings.txt

# 差异监控
subfinder -d target.com -silent > today_subs.txt
comm -13 <(sort baseline_subs.txt) <(sort today_subs.txt) > new_subs.txt
```
