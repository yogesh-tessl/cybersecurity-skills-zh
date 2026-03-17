# 工作流 — 使用 OpenSSL 配置证书颁发机构

## 工作流 1：构建两级 CA 层级结构

```
[生成根 CA 密钥]（RSA 4096 / ECDSA P-384）
      |
[创建根 CA 自签名证书]
（有效期：20 年，basicConstraints: CA:TRUE）
      |
[将根 CA 密钥离线存储]
      |
[生成中间 CA 密钥]
      |
[创建中间 CA CSR]
      |
[使用根 CA 签署中间 CA CSR]
（pathLenConstraint: 0，keyUsage: keyCertSign, cRLSign）
      |
[创建 CA 证书链文件]
（intermediate.crt + root.crt）
```

## 工作流 2：签发终端实体证书

```
[申请方生成密钥 + CSR]
      |
[将 CSR 提交至中间 CA]
      |
[验证 CSR]
（检查主题、SAN、密钥强度）
      |
[使用中间 CA 密钥签署]
（basicConstraints: CA:FALSE）
（extendedKeyUsage: serverAuth / clientAuth）
      |
[签发证书]
      |
[记录至证书数据库]
```

## 工作流 3：证书吊销

```
[吊销请求]
      |
[验证授权]
      |
[吊销证书]
（记录序列号 + 原因 + 日期）
      |
[生成更新后的 CRL]
（使用 CA 密钥签署，设置 nextUpdate）
      |
[将 CRL 发布至分发点]
      |
[更新 OCSP 响应程序数据库]
```

## 工作流 4：OpenSSL CA 命令

```bash
# 1. 创建 CA 目录结构
mkdir -p ca/{certs,crl,newcerts,private}
touch ca/index.txt
echo 1000 > ca/serial
echo 1000 > ca/crlnumber

# 2. 生成根 CA
openssl genrsa -aes256 -out ca/private/ca.key 4096
openssl req -config ca/openssl.cnf -key ca/private/ca.key \
    -new -x509 -days 7300 -sha256 -extensions v3_ca -out ca/certs/ca.crt

# 3. 生成中间 CA
openssl genrsa -aes256 -out intermediate/private/intermediate.key 4096
openssl req -config intermediate/openssl.cnf \
    -key intermediate/private/intermediate.key -new -sha256 -out intermediate/csr/intermediate.csr
openssl ca -config ca/openssl.cnf -extensions v3_intermediate_ca \
    -days 3650 -notext -md sha256 -in intermediate/csr/intermediate.csr \
    -out intermediate/certs/intermediate.crt

# 4. 签发服务器证书
openssl req -config intermediate/openssl.cnf \
    -key server.key -new -sha256 -out server.csr
openssl ca -config intermediate/openssl.cnf -extensions server_cert \
    -days 365 -notext -md sha256 -in server.csr -out server.crt
```
