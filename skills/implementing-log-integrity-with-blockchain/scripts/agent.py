#!/usr/bin/env python3
"""日志完整性链 Agent - 使用 SHA-256 哈希链实现仅追加式日志的篡改检测。"""

import json
import hashlib
import logging
import argparse
from datetime import datetime

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64


def compute_hash(data):
    """计算字符串的 SHA-256 哈希值。"""
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def create_chain_entry(index, timestamp, content, prev_hash):
    """创建带哈希链接的单条链条目。"""
    content_hash = compute_hash(content)
    chain_input = f"{prev_hash}{timestamp}{content_hash}"
    chain_hash = compute_hash(chain_input)
    return {
        "index": index,
        "timestamp": timestamp,
        "content_hash": content_hash,
        "prev_hash": prev_hash,
        "chain_hash": chain_hash,
        "content_preview": content[:200],
    }


def load_chain(chain_file):
    """从 JSON 文件加载现有哈希链。"""
    try:
        with open(chain_file, "r") as f:
            chain = json.load(f)
        logger.info("已从 %s 加载包含 %d 条条目的链", chain_file, len(chain))
        return chain
    except FileNotFoundError:
        logger.info("未找到现有链，开始新链")
        return []


def save_chain(chain, chain_file):
    """将哈希链保存到 JSON 文件。"""
    with open(chain_file, "w") as f:
        json.dump(chain, f, indent=2)
    logger.info("已将包含 %d 条条目的链保存至 %s", len(chain), chain_file)


def ingest_log_file(log_file):
    """从文件读取日志条目（每行一条）。"""
    entries = []
    with open(log_file, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(line)
    logger.info("已从 %s 读取 %d 条日志条目", log_file, len(entries))
    return entries


def ingest_json_log(json_file):
    """从 JSON 数组文件读取结构化日志条目。"""
    with open(json_file, "r") as f:
        data = json.load(f)
    entries = []
    if isinstance(data, list):
        for item in data:
            entries.append(json.dumps(item, sort_keys=True))
    logger.info("已从 %s 读取 %d 条 JSON 日志条目", json_file, len(entries))
    return entries


def append_entries(chain, log_entries):
    """将新日志条目追加到哈希链。"""
    prev_hash = chain[-1]["chain_hash"] if chain else GENESIS_HASH
    start_index = len(chain)
    new_entries = []
    for i, content in enumerate(log_entries):
        timestamp = datetime.utcnow().isoformat() + "Z"
        entry = create_chain_entry(start_index + i, timestamp, content, prev_hash)
        chain.append(entry)
        new_entries.append(entry)
        prev_hash = entry["chain_hash"]
    logger.info("已向链追加 %d 条条目（总计：%d）", len(new_entries), len(chain))
    return new_entries


def verify_chain(chain):
    """验证整个哈希链的完整性。"""
    if not chain:
        return {"valid": True, "entries_checked": 0, "breaks": []}
    breaks = []
    prev_hash = GENESIS_HASH
    for entry in chain:
        expected_input = f"{prev_hash}{entry['timestamp']}{entry['content_hash']}"
        expected_hash = compute_hash(expected_input)
        if entry["chain_hash"] != expected_hash:
            breaks.append({
                "index": entry["index"],
                "expected_hash": expected_hash,
                "actual_hash": entry["chain_hash"],
                "prev_hash_match": entry["prev_hash"] == prev_hash,
            })
        if entry["prev_hash"] != prev_hash:
            breaks.append({
                "index": entry["index"],
                "issue": "prev_hash 不匹配",
                "expected_prev": prev_hash,
                "actual_prev": entry["prev_hash"],
            })
        prev_hash = entry["chain_hash"]
    valid = len(breaks) == 0
    logger.info("链验证：已检查 %d 条，发现 %d 个断点", len(chain), len(breaks))
    return {"valid": valid, "entries_checked": len(chain), "breaks": breaks}


def find_tampered_range(breaks):
    """识别受篡改影响的条目范围。"""
    if not breaks:
        return None
    first_break = min(b["index"] for b in breaks)
    return {
        "first_tampered_entry": first_break,
        "total_affected": len(breaks),
        "tamper_start_index": first_break,
        "note": f"从索引 {first_break} 开始的所有条目可能已被篡改",
    }


def create_checkpoint(chain, checkpoint_file):
    """使用当前链头哈希创建完整性检查点。"""
    if not chain:
        return None
    checkpoint = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "chain_length": len(chain),
        "head_hash": chain[-1]["chain_hash"],
        "head_index": chain[-1]["index"],
        "genesis_hash": GENESIS_HASH,
        "checkpoint_hash": compute_hash(f"{len(chain)}{chain[-1]['chain_hash']}"),
    }
    with open(checkpoint_file, "w") as f:
        json.dump(checkpoint, f, indent=2)
    logger.info("已在索引 %d 创建检查点：%s", checkpoint["head_index"], checkpoint["checkpoint_hash"][:16])
    return checkpoint


def verify_checkpoint(chain, checkpoint_file):
    """对照之前保存的检查点验证链。"""
    with open(checkpoint_file, "r") as f:
        checkpoint = json.load(f)
    cp_index = checkpoint["head_index"]
    if cp_index >= len(chain):
        return {"valid": False, "error": "链比检查点短"}
    actual_hash = chain[cp_index]["chain_hash"]
    valid = actual_hash == checkpoint["head_hash"]
    return {
        "valid": valid,
        "checkpoint_index": cp_index,
        "expected_hash": checkpoint["head_hash"],
        "actual_hash": actual_hash,
    }


def generate_report(verification, checkpoint, chain_length):
    """生成日志完整性验证报告。"""
    report = {
        "timestamp": datetime.utcnow().isoformat(),
        "chain_length": chain_length,
        "integrity_valid": verification["valid"],
        "entries_checked": verification["entries_checked"],
        "breaks_found": len(verification["breaks"]),
        "break_details": verification["breaks"][:20],
        "checkpoint": checkpoint,
    }
    status = "完整" if verification["valid"] else "已篡改"
    print(f"日志完整性：{status} - {chain_length} 条条目，{len(verification['breaks'])} 个断点")
    return report


def main():
    parser = argparse.ArgumentParser(description="日志完整性链 Agent")
    parser.add_argument("--log-file", help="要摄取的日志文件")
    parser.add_argument("--chain-file", default="log_chain.json", help="哈希链存储文件")
    parser.add_argument("--verify", action="store_true", help="验证链完整性")
    parser.add_argument("--checkpoint", help="创建/验证检查点文件")
    parser.add_argument("--output", default="integrity_report.json")
    args = parser.parse_args()

    chain = load_chain(args.chain_file)

    if args.log_file:
        entries = ingest_log_file(args.log_file)
        append_entries(chain, entries)
        save_chain(chain, args.chain_file)

    verification = {"valid": True, "entries_checked": 0, "breaks": []}
    if args.verify:
        verification = verify_chain(chain)

    checkpoint = None
    if args.checkpoint:
        if args.verify:
            checkpoint = verify_checkpoint(chain, args.checkpoint)
        else:
            checkpoint = create_checkpoint(chain, args.checkpoint)

    report = generate_report(verification, checkpoint, len(chain))
    with open(args.output, "w") as f:
        json.dump(report, f, indent=2)
    logger.info("报告已保存至 %s", args.output)


if __name__ == "__main__":
    main()
