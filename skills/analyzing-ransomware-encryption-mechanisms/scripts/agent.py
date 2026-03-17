#!/usr/bin/env python3
"""勒索软件加密机制分析 agent。

分析加密算法、密钥管理、文件加密例程，
并评估勒索软件样本和加密文件的解密可行性。
"""

import os
import sys
import struct
import hashlib
import math
import json
import re
from collections import Counter


def compute_hash(filepath):
    """计算文件的 SHA-256 哈希值。"""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def shannon_entropy(data):
    """计算字节数据的香农熵。"""
    if not data:
        return 0.0
    freq = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


CRYPTO_CONSTANTS = {
    bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"): "AES S-Box（Rijndael）",
    bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"): "AES S-Box（续）",
    bytes.fromhex("6a09e667bb67ae853c6ef372a54ff53a"): "SHA-256 初始化向量",
    b"expand 32-byte k": "ChaCha20/Salsa20 常量（256 位密钥）",
    b"expand 16-byte k": "ChaCha20/Salsa20 常量（128 位密钥）",
    bytes.fromhex("d1310ba698dfb5ac"): "Blowfish P-数组片段",
}

CRYPTO_API_NAMES = [
    b"CryptAcquireContext", b"CryptGenKey", b"CryptEncrypt", b"CryptDecrypt",
    b"CryptImportKey", b"CryptExportKey", b"CryptGenRandom", b"CryptDeriveKey",
    b"BCryptOpenAlgorithmProvider", b"BCryptEncrypt", b"BCryptGenerateKeyPair",
    b"BCryptGenerateSymmetricKey", b"BCryptCreateHash",
    b"RtlEncryptMemory", b"RtlDecryptMemory",
]

RANSOMWARE_EXTENSIONS = {
    ".locked": ["LockBit", "Generic"],
    ".encrypt": ["Generic"],
    ".crypt": ["CryptXXX", "Generic"],
    ".locky": ["Locky"],
    ".cerber": ["Cerber"],
    ".zepto": ["Locky variant"],
    ".odin": ["Locky variant"],
    ".aesir": ["Locky variant"],
    ".wncry": ["WannaCry"],
    ".WNCRY": ["WannaCry"],
    ".wnry": ["WannaCry"],
    ".wcry": ["WannaCry"],
    ".dharma": ["Dharma/CrySiS"],
    ".basta": ["Black Basta"],
    ".blackcat": ["BlackCat/ALPHV"],
    ".hive": ["Hive"],
    ".royal": ["Royal"],
    ".rhysida": ["Rhysida"],
    ".akira": ["Akira"],
    ".lockbit": ["LockBit 3.0"],
    ".conti": ["Conti"],
    ".ryuk": ["Ryuk"],
    ".maze": ["Maze"],
    ".revil": ["REvil/Sodinokibi"],
    ".sodinokibi": ["REvil/Sodinokibi"],
    ".phobos": ["Phobos"],
    ".makop": ["Makop"],
    ".stop": ["STOP/Djvu"],
    ".djvu": ["STOP/Djvu"],
}


def identify_ransomware_extension(filepath):
    """从文件扩展名识别勒索软件家族。"""
    ext = os.path.splitext(filepath)[1].lower()
    if ext in RANSOMWARE_EXTENSIONS:
        return {"extension": ext, "families": RANSOMWARE_EXTENSIONS[ext]}
    for known_ext, families in RANSOMWARE_EXTENSIONS.items():
        if ext.endswith(known_ext):
            return {"extension": ext, "families": families}
    return {"extension": ext, "families": ["Unknown"]}


def scan_crypto_constants(filepath):
    """扫描二进制文件中已知的密码学常量。"""
    with open(filepath, "rb") as f:
        data = f.read()
    findings = []
    for const_bytes, description in CRYPTO_CONSTANTS.items():
        offset = data.find(const_bytes)
        if offset != -1:
            findings.append({
                "constant": description,
                "offset": f"0x{offset:08X}",
                "hex": const_bytes[:16].hex(),
            })
    return findings


def scan_crypto_apis(filepath):
    """扫描二进制文件中的 Windows 加密 API 字符串引用。"""
    with open(filepath, "rb") as f:
        data = f.read()
    found = []
    for api in CRYPTO_API_NAMES:
        if api in data:
            found.append(api.decode("ascii", errors="replace"))
    return found


def analyze_encrypted_file(filepath):
    """分析加密文件的勒索软件特征。"""
    with open(filepath, "rb") as f:
        data = f.read()

    file_size = len(data)
    entropy = shannon_entropy(data)

    # 检查附加的元数据（许多勒索软件家族会在末尾附加密钥材料）
    tail_256 = data[-256:] if file_size >= 256 else data
    tail_entropy = shannon_entropy(tail_256)

    # 检查 ECB 模式（重复的 16 字节块）
    blocks_16 = [data[i:i+16] for i in range(0, min(len(data), 65536), 16)]
    unique_16 = len(set(blocks_16))
    total_16 = len(blocks_16)
    ecb_ratio = 1.0 - (unique_16 / total_16) if total_16 > 0 else 0

    # 检查部分加密（低熵区域）
    chunk_size = min(4096, file_size // 4) if file_size > 16 else file_size
    first_entropy = shannon_entropy(data[:chunk_size]) if chunk_size > 0 else 0
    mid_offset = file_size // 2
    mid_entropy = shannon_entropy(data[mid_offset:mid_offset+chunk_size]) if chunk_size > 0 else 0
    last_entropy = shannon_entropy(data[-chunk_size:]) if chunk_size > 0 else 0

    # 检测末尾的魔数（勒索软件标记）
    tail_8 = data[-8:] if file_size >= 8 else data
    tail_marker = tail_8.hex() if all(b > 0 for b in tail_8) else None

    return {
        "file_size": file_size,
        "overall_entropy": round(entropy, 4),
        "tail_256_entropy": round(tail_entropy, 4),
        "ecb_duplicate_ratio": round(ecb_ratio, 4),
        "ecb_likely": ecb_ratio > 0.05,
        "partial_encryption": {
            "first_chunk_entropy": round(first_entropy, 4),
            "mid_chunk_entropy": round(mid_entropy, 4),
            "last_chunk_entropy": round(last_entropy, 4),
            "likely_partial": abs(first_entropy - mid_entropy) > 2.0,
        },
        "tail_marker_hex": tail_marker,
        "fully_encrypted": entropy > 7.5,
    }


def xor_key_recovery(encrypted_data, known_plaintext):
    """尝试从已知明文-密文对恢复 XOR 密钥。"""
    if len(known_plaintext) == 0:
        return None
    key_stream = bytes(c ^ p for c, p in zip(encrypted_data, known_plaintext))
    # 检测重复密钥
    for key_len in range(1, min(256, len(key_stream) // 2)):
        candidate = key_stream[:key_len]
        match = all(
            key_stream[i] == candidate[i % key_len]
            for i in range(min(len(key_stream), key_len * 4))
        )
        if match and key_len < len(key_stream):
            return {"key_hex": candidate.hex(), "key_length": key_len, "key_ascii": candidate.decode("ascii", errors="replace")}
    return None


def check_file_header_known_plaintext(encrypted_filepath):
    """检查加密文件是否保留了已知的文件头（部分加密指标）。"""
    KNOWN_HEADERS = {
        b"%PDF": "PDF 文档",
        b"PK\x03\x04": "ZIP/DOCX/XLSX 压缩包",
        b"\x89PNG": "PNG 图像",
        b"\xff\xd8\xff": "JPEG 图像",
        b"MZ": "PE 可执行文件",
        b"\x7fELF": "ELF 可执行文件",
        b"Rar!": "RAR 压缩包",
        b"\xd0\xcf\x11\xe0": "OLE2（DOC/XLS）",
        b"SQLite format 3": "SQLite 数据库",
    }
    with open(encrypted_filepath, "rb") as f:
        header = f.read(16)
    for magic, filetype in KNOWN_HEADERS.items():
        if header[:len(magic)] == magic:
            return {"detected": True, "original_type": filetype,
                    "note": "文件头完整——部分加密或未加密"}
    return {"detected": False, "note": "未发现已知文件头——可能从头开始完整加密"}


def assess_decryption_feasibility(crypto_constants, crypto_apis, enc_analysis):
    """根据分析结果评估解密可行性。"""
    weaknesses = []
    strong_points = []

    if enc_analysis.get("ecb_likely"):
        weaknesses.append("检测到 ECB 模式——块模式被保留，可能进行部分明文恢复")
    if enc_analysis.get("partial_encryption", {}).get("likely_partial"):
        weaknesses.append("检测到部分加密——文件的未加密区域可能有助于恢复")
    if enc_analysis.get("overall_entropy", 8) < 6.0:
        weaknesses.append("低熵表明加密较弱或为部分加密")

    has_csprng = any("GenRandom" in api for api in crypto_apis)
    has_rsa = any("KeyPair" in api or "ImportKey" in api for api in crypto_apis)
    has_aes = any("AES" in c.get("constant", "") or "Rijndael" in c.get("constant", "") for c in crypto_constants)
    has_chacha = any("ChaCha" in c.get("constant", "") or "Salsa" in c.get("constant", "") for c in crypto_constants)

    if has_csprng:
        strong_points.append("CSPRNG 密钥生成（CryptGenRandom）——密钥不可预测")
    if has_rsa:
        strong_points.append("RSA 密钥包装——每文件密钥受非对称加密保护")
    if has_aes:
        strong_points.append("识别到 AES 加密")
    if has_chacha:
        strong_points.append("识别到 ChaCha20/Salsa20 流密码")

    if not has_csprng:
        weaknesses.append("未检测到 CSPRNG——密钥生成可能是可预测的")

    feasibility = "不可能" if len(strong_points) >= 2 and len(weaknesses) == 0 else \
                  "可能" if len(weaknesses) >= 2 else \
                  "可能性低——检查特定实现缺陷"

    return {
        "feasibility": feasibility,
        "weaknesses": weaknesses,
        "strong_points": strong_points,
        "recommendation": "检查 NoMoreRansom.org 和内存取证" if feasibility != "不可能"
                          else "从备份恢复；未发现密码学弱点",
    }


def generate_report(sample_path=None, encrypted_path=None):
    """生成完整的勒索软件加密分析报告。"""
    report = {"analysis_type": "勒索软件加密机制分析"}

    if sample_path and os.path.exists(sample_path):
        report["sample"] = {
            "path": sample_path,
            "sha256": compute_hash(sample_path),
            "size": os.path.getsize(sample_path),
            "entropy": round(shannon_entropy(open(sample_path, "rb").read()), 4),
        }
        report["crypto_constants"] = scan_crypto_constants(sample_path)
        report["crypto_apis"] = scan_crypto_apis(sample_path)

    if encrypted_path and os.path.exists(encrypted_path):
        report["encrypted_file"] = {
            "path": encrypted_path,
            "sha256": compute_hash(encrypted_path),
            "family_match": identify_ransomware_extension(encrypted_path),
        }
        report["encryption_analysis"] = analyze_encrypted_file(encrypted_path)
        report["header_check"] = check_file_header_known_plaintext(encrypted_path)

    if "crypto_constants" in report or "encryption_analysis" in report:
        report["feasibility"] = assess_decryption_feasibility(
            report.get("crypto_constants", []),
            report.get("crypto_apis", []),
            report.get("encryption_analysis", {}),
        )

    return report


if __name__ == "__main__":
    print("=" * 60)
    print("勒索软件加密机制分析 Agent")
    print("算法识别、密钥分析、解密可行性评估")
    print("=" * 60)

    if len(sys.argv) < 2:
        print("\n[演示] 用法：")
        print("  python agent.py <ransomware_binary>                    # 分析勒索软件样本")
        print("  python agent.py <ransomware_binary> <encrypted_file>   # 完整分析")
        print("  python agent.py --encrypted <encrypted_file>           # 仅分析加密文件")
        sys.exit(0)

    sample = None
    encrypted = None

    if sys.argv[1] == "--encrypted" and len(sys.argv) > 2:
        encrypted = sys.argv[2]
    else:
        sample = sys.argv[1]
        encrypted = sys.argv[2] if len(sys.argv) > 2 else None

    report = generate_report(sample_path=sample, encrypted_path=encrypted)

    if sample and os.path.exists(sample):
        info = report.get("sample", {})
        print(f"\n[*] 样本：{sample}")
        print(f"    SHA-256：{info.get('sha256', 'N/A')}")
        print(f"    大小：{info.get('size', 0)} 字节")
        print(f"    熵值：{info.get('entropy', 0)}")

        print("\n--- 发现的密码学常量 ---")
        for c in report.get("crypto_constants", []):
            print(f"  [{c['offset']}] {c['constant']}")

        print("\n--- 加密 API 导入 ---")
        for api in report.get("crypto_apis", []):
            print(f"  {api}")

    if encrypted and os.path.exists(encrypted):
        fm = report.get("encrypted_file", {}).get("family_match", {})
        print(f"\n[*] 加密文件：{encrypted}")
        print(f"    扩展名：{fm.get('extension', '?')}")
        print(f"    可能的家族：{', '.join(fm.get('families', ['Unknown']))}")

        ea = report.get("encryption_analysis", {})
        print(f"\n--- 加密分析 ---")
        print(f"  总体熵值：{ea.get('overall_entropy', 0)}")
        print(f"  完全加密：{ea.get('fully_encrypted', False)}")
        print(f"  可能 ECB 模式：{ea.get('ecb_likely', False)}")
        partial = ea.get("partial_encryption", {})
        print(f"  部分加密：{partial.get('likely_partial', False)}")

        hc = report.get("header_check", {})
        print(f"\n--- 文件头检查 ---")
        print(f"  已知文件头：{hc.get('detected', False)}")
        print(f"  说明：{hc.get('note', '')}")

    if "feasibility" in report:
        f = report["feasibility"]
        print(f"\n--- 解密可行性 ---")
        print(f"  评估：{f['feasibility']}")
        print(f"  弱点：")
        for w in f.get("weaknesses", []):
            print(f"    [!] {w}")
        print(f"  强项：")
        for s in f.get("strong_points", []):
            print(f"    [+] {s}")
        print(f"  建议：{f['recommendation']}")

    print(f"\n[*] 完整报告：\n{json.dumps(report, indent=2, default=str, ensure_ascii=False)}")
