# 活跃攻陷遏制 API 参考

## CrowdStrike Falcon - 主机遏制

```bash
# 遏制主机（网络隔离）
curl -X POST "https://api.crowdstrike.com/devices/entities/devices-actions/v2?action_name=contain" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"ids": ["device_id_here"]}'

# 解除遏制
curl -X POST "https://api.crowdstrike.com/devices/entities/devices-actions/v2?action_name=lift_containment" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"ids": ["device_id_here"]}'
```

## Microsoft Defender for Endpoint - 隔离

```powershell
# 通过 API 隔离计算机
$body = @{ Comment = "攻陷遏制 INC-2025-001"; IsolationType = "Full" } | ConvertTo-Json
Invoke-RestMethod -Uri "https://api.securitycenter.microsoft.com/api/machines/$machineId/isolate" `
  -Method Post -Headers @{Authorization = "Bearer $token"} -Body $body -ContentType "application/json"

# 解除隔离
Invoke-RestMethod -Uri "https://api.securitycenter.microsoft.com/api/machines/$machineId/unisolate" `
  -Method Post -Headers @{Authorization = "Bearer $token"} `
  -Body (@{Comment = "遏制已解除"} | ConvertTo-Json) -ContentType "application/json"
```

## Active Directory - 凭据操作

```powershell
# 禁用受攻陷账号
Disable-ADAccount -Identity "jsmith"

# 重置密码
Set-ADAccountPassword -Identity "jsmith" -Reset -NewPassword (ConvertTo-SecureString "NewP@ss!" -AsPlainText -Force)

# 撤销 Azure AD 会话
Revoke-AzureADUserAllRefreshToken -ObjectId "user-object-id"

# KRBTGT 双重重置（第一次重置）
Reset-KrbtgtKeys -Server DC01 -Force
```

## 网络遏制 - iptables

```bash
# 阻断 C2 IP
iptables -A INPUT -s 185.220.x.x -j DROP
iptables -A OUTPUT -d 185.220.x.x -j DROP

# 从网络隔离主机（只允许管理流量）
iptables -A FORWARD -s 10.10.5.12 -d 10.10.0.1 -j ACCEPT
iptables -A FORWARD -s 10.10.5.12 -j DROP

# 阻断 SMB 横向移动
iptables -A FORWARD -p tcp --dport 445 -j DROP
```

## DNS Sinkholing

```bash
# 添加 Sinkhole 条目
echo "127.0.0.1 evil.example.com" >> /etc/hosts

# Unbound DNS Sinkhole
unbound-control local_zone "evil.example.com" redirect
unbound-control local_data "evil.example.com A 10.0.0.99"
```

## 证据采集

```bash
# 内存转储（Linux）
sudo dd if=/proc/kcore of=/evidence/memory.raw bs=1M

# 易失性数据采集
ps auxww > /evidence/processes.txt
ss -tunap > /evidence/network.txt
cat /proc/net/arp > /evidence/arp.txt
```
