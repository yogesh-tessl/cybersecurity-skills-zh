#!/usr/bin/env python3
"""
MFT 已删除文件恢复分析器

解析 MFTECmd 的 CSV 输出，识别已删除文件，
检测时间戳篡改，并生成恢复报告。
"""

import csv
import json
import sys
import os
from datetime import datetime
from collections import defaultdict


class MFTDeletedFileAnalyzer:
    """分析 MFTECmd CSV 输出以恢复已删除文件。"""

    def __init__(self, mft_csv_path: str, output_dir: str):
        self.mft_csv_path = mft_csv_path
        self.output_dir = output_dir
        os.makedirs(output_dir, exist_ok=True)
        self.deleted_files = []
        self.timestomped_files = []
        self.all_records = []

    def parse_csv(self):
        """解析 MFTECmd CSV 输出。"""
        with open(self.mft_csv_path, "r", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            for row in reader:
                self.all_records.append(row)
                if row.get("InUse", "").lower() == "false":
                    self.deleted_files.append(row)

    def detect_timestomping(self):
        """识别具有时间戳篡改（timestomping）指标的文件。"""
        for row in self.all_records:
            si_created = row.get("Created0x10", "")
            fn_created = row.get("Created0x30", "")
            if si_created and fn_created and si_created != fn_created:
                try:
                    si_dt = datetime.fromisoformat(si_created.replace("Z", "+00:00"))
                    fn_dt = datetime.fromisoformat(fn_created.replace("Z", "+00:00"))
                    if si_dt < fn_dt:
                        self.timestomped_files.append({
                            "entry_number": row.get("EntryNumber", ""),
                            "filename": row.get("FileName", ""),
                            "parent_path": row.get("ParentPath", ""),
                            "si_created": si_created,
                            "fn_created": fn_created,
                            "delta_seconds": (fn_dt - si_dt).total_seconds()
                        })
                except (ValueError, TypeError):
                    continue

    def analyze_deleted_by_extension(self) -> dict:
        """按扩展名对已删除文件分类。"""
        by_ext = defaultdict(list)
        for record in self.deleted_files:
            ext = record.get("Extension", "NO_EXT").upper()
            by_ext[ext].append({
                "filename": record.get("FileName", ""),
                "parent_path": record.get("ParentPath", ""),
                "file_size": record.get("FileSize", ""),
                "created": record.get("Created0x10", ""),
                "modified": record.get("LastModified0x10", "")
            })
        return dict(by_ext)

    def generate_report(self) -> str:
        """生成综合分析报告。"""
        self.parse_csv()
        self.detect_timestomping()
        ext_analysis = self.analyze_deleted_by_extension()

        report = {
            "analysis_timestamp": datetime.now().isoformat(),
            "source_file": self.mft_csv_path,
            "total_records": len(self.all_records),
            "deleted_records": len(self.deleted_files),
            "timestomped_records": len(self.timestomped_files),
            "deleted_by_extension": {k: len(v) for k, v in ext_analysis.items()},
            "timestomping_details": self.timestomped_files[:50],
            "notable_deleted_files": [
                {
                    "filename": r.get("FileName", ""),
                    "parent_path": r.get("ParentPath", ""),
                    "file_size": r.get("FileSize", ""),
                    "entry_number": r.get("EntryNumber", "")
                }
                for r in self.deleted_files[:100]
            ]
        }

        report_path = os.path.join(self.output_dir, "mft_deleted_analysis.json")
        with open(report_path, "w") as f:
            json.dump(report, f, indent=2)

        print(f"[*] MFT 记录总数：{report['total_records']}")
        print(f"[*] 已删除记录数：{report['deleted_records']}")
        print(f"[*] 时间戳篡改记录数：{report['timestomped_records']}")
        print(f"[*] 报告已保存至：{report_path}")
        return report_path


def main():
    if len(sys.argv) < 3:
        print("用法：python process.py <mft_csv_path> <output_dir>")
        sys.exit(1)

    analyzer = MFTDeletedFileAnalyzer(sys.argv[1], sys.argv[2])
    analyzer.generate_report()


if __name__ == "__main__":
    main()
