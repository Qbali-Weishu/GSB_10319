import argparse
import csv
import sys
from pathlib import Path
from typing import List, Optional, Dict, Any
from datetime import datetime

from .core import IPMatcher, IntelResult
from .database import DatabaseManager


COLUMN_MAPPINGS = {
    "ip": [
        "ip_address", "ip", "IP", "IpAddress", "ip_addr", "address", 
        "dst_ip", "src_ip", "remote_ip", "IP地址", "ip地址", "目标IP", "源IP"
    ],
    "threat_types": [
        "threat_types", "tags", "type", "category", "classification", 
        "threat_tag", "标签", "威胁类型", "分类", "type", "威胁标签"
    ],
    "first_seen": [
        "first_seen", "first_seen_time", "发现时间", "首次发现", 
        "first_detected", "create_time", "created_at", "首次检测", "发现日期"
    ],
    "last_seen": [
        "last_seen", "last_seen_time", "最近活动", "last_detected", 
        "update_time", "updated_at", "最后更新", "最近检测", "最后活动"
    ],
    "confidence": [
        "confidence", "可信度", "score", "置信度", "trust_level", 
        "分数", "可信值", "置信值"
    ],
    "source": [
        "source", "来源", "情报源", "provider", "数据源", 
        "情报来源", "数据来源"
    ],
    "description": [
        "description", "描述", "note", "备注", "comment", 
        "说明", "详情", "描述信息"
    ],
}


def detect_column_mapping(header_row: List[str]) -> Dict[str, str]:
    mapping = {}
    
    for field, possible_names in COLUMN_MAPPINGS.items():
        for header in header_row:
            normalized_header = header.strip().lower()
            for possible in possible_names:
                if normalized_header == possible.lower() or normalized_header == possible.replace('_', '').lower():
                    mapping[field] = header
                    break
            if field in mapping:
                break
    
    return mapping


def parse_datetime(value: str) -> Optional[datetime]:
    if not value or not value.strip():
        return None
    
    value = value.strip()
    
    year_first_formats = [
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
        "%Y/%m/%d",
        "%Y.%m.%d %H:%M:%S",
        "%Y.%m.%d",
    ]
    
    for fmt in year_first_formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    
    month_day_year_formats = [
        "%m-%d-%Y %H:%M:%S",
        "%m-%d-%Y %H:%M",
        "%m-%d-%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y",
        "%m.%d.%Y %H:%M:%S",
        "%m.%d.%Y",
    ]
    
    for fmt in month_day_year_formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    
    day_month_year_formats = [
        "%d-%m-%Y %H:%M:%S",
        "%d-%m-%Y %H:%M",
        "%d-%m-%Y",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%d/%m/%Y",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y",
    ]
    
    for fmt in day_month_year_formats:
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        pass
    
    return None


class CSVIntelLoader:
    def __init__(self, csv_path: str):
        self.csv_path = Path(csv_path)
        if not self.csv_path.exists():
            raise FileNotFoundError(f"CSV文件不存在: {csv_path}")
        
        self.column_mapping = None
        self._detect_columns()
    
    def _detect_columns(self):
        with open(self.csv_path, 'r', encoding='utf-8') as f:
            reader = csv.reader(f)
            try:
                header_row = next(reader)
            except StopIteration:
                raise ValueError("CSV文件为空")
        
        self.column_mapping = detect_column_mapping(header_row)
        
        if "ip" not in self.column_mapping:
            raise ValueError(f"CSV文件缺少IP地址列。支持的列名: {COLUMN_MAPPINGS['ip']}")
    
    def get_column(self, row: Dict, field: str, default: Any = "") -> Any:
        col_name = self.column_mapping.get(field)
        if col_name and col_name in row:
            return row[col_name]
        return default
    
    def load_to_matcher(self, matcher: IPMatcher) -> int:
        matcher.clear()
        loaded_count = 0
        
        with open(self.csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row_num, row in enumerate(reader, start=2):
                ip_address = self.get_column(row, 'ip', '').strip()
                if not ip_address:
                    continue
                
                threat_types_str = self.get_column(row, 'threat_types', '').strip()
                if not threat_types_str:
                    threat_types = ["可疑IP"]
                else:
                    separators = [',', ';', '|', '、']
                    for sep in separators:
                        if sep in threat_types_str:
                            threat_types = [t.strip() for t in threat_types_str.split(sep) if t.strip()]
                            break
                    else:
                        threat_types = [threat_types_str.strip()]
                
                first_seen_str = self.get_column(row, 'first_seen', '')
                first_seen = parse_datetime(first_seen_str)
                
                last_seen_str = self.get_column(row, 'last_seen', '')
                last_seen = parse_datetime(last_seen_str)
                
                confidence_str = self.get_column(row, 'confidence', '50')
                try:
                    confidence = int(confidence_str.strip())
                except (ValueError, TypeError):
                    confidence = 50
                
                source = self.get_column(row, 'source', 'csv').strip()
                description = self.get_column(row, 'description', '').strip()
                
                metadata = {
                    "threat_types": threat_types,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "confidence": confidence,
                    "source": source,
                    "description": description,
                    "row_num": row_num,
                }
                
                try:
                    if '/' in ip_address:
                        matcher.add_cidr_range(ip_address, metadata)
                    else:
                        matcher.add_exact_ip(ip_address, metadata)
                    loaded_count += 1
                except ValueError as e:
                    print(f"跳过无效记录 (行{row_num}): {ip_address} - {e}")
        
        return loaded_count
    
    def get_stats(self) -> Dict[str, Any]:
        temp_matcher = IPMatcher()
        self.load_to_matcher(temp_matcher)
        entries = temp_matcher.get_all_entries()
        return {
            "source": "csv",
            "file": str(self.csv_path),
            "column_mapping": self.column_mapping,
            "exact_ips": len(entries.get("exact_ips", [])),
            "cidr_ranges": len(entries.get("cidr_ranges", []))
        }


class IntelService:
    def __init__(self, db_path: Optional[str] = None, csv_path: Optional[str] = None):
        if db_path:
            self.db = DatabaseManager(db_path)
            self.source_type = "sqlite"
            self.csv_loader = None
        elif csv_path:
            self.db = None
            self.source_type = "csv"
            self.csv_loader = CSVIntelLoader(csv_path)
        else:
            raise ValueError("必须提供db_path或csv_path")
        
        self.matcher = IPMatcher()
        self._loaded = False
    
    def load(self) -> None:
        if self.source_type == "sqlite" and self.db:
            self.db.load_to_matcher(self.matcher)
        elif self.source_type == "csv" and self.csv_loader:
            self.csv_loader.load_to_matcher(self.matcher)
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
        
        threat_types = match_result.get("threat_types", [])
        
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
        if self.source_type == "sqlite" and self.db:
            return self.db.get_stats()
        elif self.source_type == "csv" and self.csv_loader:
            return self.csv_loader.get_stats()
        return {}
    
    def get_matcher_info(self) -> Dict[str, Any]:
        self.ensure_loaded()
        return self.matcher.get_all_entries()


def format_datetime(dt: Optional[datetime]) -> str:
    if dt is None:
        return "未知"
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def format_result(result: IntelResult, format_type: str = "simple") -> str:
    if format_type == "json":
        import json
        return json.dumps(result.to_dict(), ensure_ascii=False, default=str)
    elif format_type == "full":
        if result.is_malicious:
            threat_str = ", ".join(result.threat_types)
            lines = [
                f"[危险] {result.ip}",
                f"  威胁类型: {threat_str}",
                f"  首次发现: {format_datetime(result.first_seen)}",
                f"  最近活动: {format_datetime(result.last_seen)}",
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
            threat_str = ", ".join(result.threat_types)
            first_seen = format_datetime(result.first_seen)
            last_seen = format_datetime(result.last_seen)
            return (
                f"[危险] {result.ip} - {threat_str}\n"
                f"        首次发现: {first_seen}\n"
                f"        最近活动: {last_seen}\n"
                f"        可信度: {result.confidence}%\n"
                f"        匹配规则: {result.matched_rule}"
            )
        else:
            return f"[安全] {result.ip}"


def main():
    parser = argparse.ArgumentParser(
        description="IP情报查询服务 - 用于应急响应时快速检查IP信誉",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
CSV列名自动识别（支持多种别名）:
  IP: ip_address, ip, IP, IpAddress, ip_addr, address, dst_ip, src_ip, remote_ip
  威胁类型: threat_types, tags, type, category, classification, threat_tag, 标签, 威胁类型, 分类
  首次发现: first_seen, first_seen_time, 发现时间, 首次发现, first_detected, create_time, created_at
  最近活动: last_seen, last_seen_time, 最近活动, last_detected, update_time, updated_at, 最后更新
  可信度: confidence, 可信度, score, 置信度, trust_level
  来源: source, 来源, 情报源, provider, 数据源
  描述: description, 描述, note, 备注, comment, 说明

示例:
  # 使用SQLite数据库查询
  python -m ip_intel --db threat_db.sqlite3 --query-ips suspicious_ips.txt
  
  # 直接使用CSV文件作为库（无需导入，支持任意列名）
  python -m ip_intel --csv intel.csv --query-ips suspicious_ips.txt
  
  # 导入模拟数据到SQLite
  python -m ip_intel --db threat_db.sqlite3 --import-mock
  
  # 查询单个IP
  python -m ip_intel --db threat_db.sqlite3 --ip 192.168.100.10
  
  # 显示统计信息
  python -m ip_intel --csv intel.csv --stats
        """
    )
    
    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--db", help="SQLite数据库路径")
    source_group.add_argument("--csv", help="CSV情报库路径（直接使用，支持任意列名）")
    
    parser.add_argument("--ip", help="查询单个IP")
    parser.add_argument("--query-ips", dest="query_file", help="从文件读取IP列表查询")
    parser.add_argument("--import-mock", action="store_true", help="导入模拟威胁情报数据（仅SQLite模式）")
    parser.add_argument("--import-csv", help="从CSV文件导入情报数据到SQLite（仅SQLite模式）")
    parser.add_argument("--stats", action="store_true", help="显示数据库/CSV统计信息")
    parser.add_argument("--format", choices=["simple", "full", "json"], default="simple", help="输出格式 (默认: simple)")
    parser.add_argument("--verbose", "-v", action="store_true", help="详细输出（等同于--format full）")
    
    args = parser.parse_args()
    
    if args.csv:
        service = IntelService(csv_path=args.csv)
    else:
        service = IntelService(db_path=args.db)
    
    if args.import_mock:
        if args.csv:
            print("错误: --import-mock 仅适用于SQLite模式（使用--db参数）")
            sys.exit(1)
        from .importer import DataImporter
        importer = DataImporter(service.db)
        print("正在导入模拟威胁情报数据...")
        count = importer.import_mock_intelligence()
        print(f"成功导入 {count} 条模拟数据")
        return
    
    if args.import_csv:
        if args.csv:
            print("错误: --import-csv 仅适用于SQLite模式（使用--db参数）")
            sys.exit(1)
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
        if args.verbose:
            output_format = "full"
        else:
            output_format = args.format
        print(format_result(result, output_format))
        if args.format != "json" and result is not results[-1]:
            print()


if __name__ == "__main__":
    main()
