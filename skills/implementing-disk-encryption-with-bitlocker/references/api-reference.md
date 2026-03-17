# API 参考：使用 BitLocker 实施磁盘加密

## manage-bde CLI

```powershell
# 检查状态
manage-bde -status C:

# 使用 TPM 启用 BitLocker
manage-bde -on C: -RecoveryPassword -EncryptionMethod AES256

# 将恢复密钥备份到 AD
manage-bde -protectors -adbackup C: -ID {protector-id}

# 锁定/解锁
manage-bde -lock D:
manage-bde -unlock D: -RecoveryPassword 123456-...
```

## PowerShell BitLocker Cmdlet

```powershell
# 获取 BitLocker 卷信息
Get-BitLockerVolume -MountPoint "C:"

# 使用 TPM + PIN 启用
Enable-BitLocker -MountPoint "C:" -EncryptionMethod Aes256 `
  -TpmAndPinProtector -Pin (ConvertTo-SecureString "1234" -AsPlainText -Force)

# 添加恢复密码
Add-BitLockerKeyProtector -MountPoint "C:" -RecoveryPasswordProtector

# 备份到 AD
Backup-BitLockerKeyProtector -MountPoint "C:" -KeyProtectorId $id
```

## 合规检查

| 检查项 | 严重性 | 要求 |
|--------|--------|------|
| BitLocker 已启用 | CRITICAL | 所有操作系统驱动器 |
| AES-256 加密 | MEDIUM | FIPS/企业 |
| TPM 保护程序 | HIGH | 硬件支持 |
| 恢复密钥已托管 | HIGH | AD DS 或 Azure AD |
| 全盘已加密 | MEDIUM | 非仅已用空间 |

## Microsoft Graph API（Intune）

```python
import requests
headers = {"Authorization": "Bearer <token>"}
resp = requests.get(
    "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices"
    "?$select=deviceName,isEncrypted",
    headers=headers)
```

### 参考资料

- BitLocker: https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- BitLocker PowerShell: https://learn.microsoft.com/en-us/powershell/module/bitlocker/
