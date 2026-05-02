import argparse
import sys
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime

from .core import IPMatcher, IntelResult, ThreatType
from .database import DatabaseManager


class IntelService:
    def __init__(self, db_path: str):
        self.db = DatabaseManager(db_path)
        self.matcher = IPMatcher()
        self._loaded = False
    
    def load(self) -> None:
        self.db.load_to_matcher(self.matcher)
        self._loaded = True
    
    def ensure_loaded(self) -> None:
        if not self._loaded:
            self.load()
    
    def query_ip(self, ip: str) -> IntelResult:
        self.ensure_loaded()
        
        match_result = self.matcher.match(ip)
        
        if match_result is None:
            return IntelResult(
                ip=ip,
                is_malicious=False
            )
        
        threat_types = []
        for t in match_result.get("threat_types", []):
            try:
                threat_types.append(ThreatType(t))
            except ValueError:
                pass
        
        return IntelResult(
            ip=ip,
            is_malicious=True,
            threat_types=threat_types,
            first_seen=match_result.get("first_seen"),
            last_seen=match_result.get("last_seen"),
            confidence=match_result.get("confidence", 0),
            source=match_result.get("source", ""),
            description=match_result.get("description", ""),
            matched_rule=match_result.get("matched_rule", "")
        )
    
    def batch_query(self, ips: List[str]) -> List[IntelResult]:
        return [self.query_ip(ip) for ip in ips]
    
    def query_from_file(self, file_path: str) -> List[IntelResult]:
        with open(file_path, 'r', encoding='utf-8') as f:
            ips = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        
        return self.batch_query(ips)
    
    def get_stats(self) -> Dict[str, Any]:
        return self.db.get_stats()
    
    def get_matcher_info(self) -> Dict[str, Any]:
        self.ensure_loaded()
        return self.matcher.get_all_entries()


def format_result(result: IntelResult, format_type: str = "simple") -> str:
    if format_type == "json":
        import json
        return json.dumps(result.to_dict(), ensure_ascii=False, default=str)
    elif format_type == "full":
        if result.is_malicious:
            threat_str = ", ".join([t.value for t in result.threat_types])
            lines = [
                f"[危险] {result.ip}",
                f"  威胁类型: {threat_str}",
                f"  首次发现: {result.first_seen or '未知'}",
                f"  最近活动: {result.last_seen or '未知'}",
                f"  可信度: {result.confidence}%",
                f"  来源: {result.source}",
                f"  描述: {result.description}",
                f"  匹配规则: {result.matched_rule}"
            ]
            return "\n".join(lines)
        else:
            return f"[安全] {result.ip} - 无恶意记录"
    else:
        if result.is_malicious:
            threat_str = ", ".join([t.value for t in result.threat_types])
            return f"[危险] {result.ip} - {threat_str}"
        else:
            return f"[安全] {result.ip}"


def main():
    parser = argparse.ArgumentParser(
        description="IP情报查询服务 - 用于应急响应时快速检查IP信誉",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 从文件查询IP列表
  python -m ip_intel --db threat_db.sqlite3 --query-ips suspicious_ips.txt
  
  # 导入模拟数据
  python -m ip_intel --db threat_db.sqlite3 --import-mock
  
  # 查询单个IP
  python -m ip_intel --db threat_db.sqlite3 --ip 192.168.100.10
  
  # 显示统计信息
  python -m ip_intel --db threat_db.sqlite3 --stats
  
  # 输出JSON格式
  python -m ip_intel --db threat_db.sqlite3 --query-ips ips.txt --format json
        """
    )
    
    parser.add_argument("--db", required=True, help="SQLite数据库路径")
    parser.add_argument("--ip", help="查询单个IP")
    parser.add_argument("--query-ips", dest="query_file", help="从文件读取IP列表查询")
    parser.add_argument("--import-mock", action="store_true", help="导入模拟威胁情报数据")
    parser.add_argument("--import-csv", help="从CSV文件导入情报数据")
    parser.add_argument("--stats", action="store_true", help="显示数据库统计信息")
    parser.add_argument("--format", choices=["simple", "full", "json"], default="simple", help="输出格式 (默认: simple)")
    parser.add_argument("--verbose", "-v", action="store_true", help="详细输出")
    
    args = parser.parse_args()
    
    service = IntelService(args.db)
    
    if args.import_mock:
        from .importer import DataImporter
        importer = DataImporter(service.db)
        print("正在导入模拟威胁情报数据...")
        count = importer.import_mock_intelligence()
        print(f"成功导入 {count} 条模拟数据")
        return
    
    if args.import_csv:
        print(f"正在从CSV导入数据: {args.import_csv}")
        count = service.db.import_from_csv(args.import_csv)
        print(f"成功导入 {count} 条记录")
        return
    
    if args.stats:
        stats = service.get_stats()
        import json
        print(json.dumps(stats, ensure_ascii=False, indent=2, default=str))
        return
    
    results = []
    
    if args.ip:
        results.append(service.query_ip(args.ip))
    
    if args.query_file:
        query_path = Path(args.query_file)
        if not query_path.exists():
            print(f"错误: 文件不存在: {args.query_file}")
            sys.exit(1)
        
        results.extend(service.query_from_file(args.query_file))
    
    for result in results:
        output_format = "full" if args.verbose else args.format
        print(format_result(result, output_format))
        if args.format != "json" and result is not results[-1]:
            print()


if __name__ == "__main__":
    main()
