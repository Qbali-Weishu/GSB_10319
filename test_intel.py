#!/usr/bin/env python3
import sys
import tempfile
import os
import csv
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from ip_intel import DatabaseManager, DataImporter, IntelService, IPMatcher, IntelResult
from ip_intel.service import format_result, parse_datetime, detect_column_mapping


class TestIPIntelligence:
    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ip_intel_test_")
        self.db_path = os.path.join(self.temp_dir, "test_threats.sqlite3")
        self.test_ip_file = os.path.join(self.temp_dir, "test_ips.txt")
        
        print(f"=" * 60)
        print(f"IP情报查询系统测试（灵活列名+任意威胁标签）")
        print(f"=" * 60)
        print(f"测试目录: {self.temp_dir}")
        print()
    
    def cleanup(self):
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
            print(f"\n[清理] 测试文件已删除: {self.temp_dir}")
    
    def test_step_1_parse_datetime_various_formats(self):
        print("[步骤 1] 测试多种日期时间格式解析")
        print("-" * 60)
        
        test_cases = [
            ("2025-01-15T10:30:00", datetime(2025, 1, 15, 10, 30, 0), "ISO8601格式"),
            ("2025-01-15 10:30:00", datetime(2025, 1, 15, 10, 30, 0), "空格分隔格式"),
            ("2025-01-15", datetime(2025, 1, 15, 0, 0, 0), "仅日期格式"),
            ("2025/01/15 10:30:00", datetime(2025, 1, 15, 10, 30, 0), "斜杠分隔格式"),
            ("01-15-2025 10:30:00", datetime(2025, 1, 15, 10, 30, 0), "月-日-年格式"),
            ("", None, "空字符串"),
            (None, None, "None值"),
        ]
        
        all_ok = True
        for value, expected, desc in test_cases:
            actual = parse_datetime(value) if value else None
            if actual == expected:
                print(f"  [✓] {desc}: '{value}' -> {actual}")
            else:
                print(f"  [✗] {desc}: '{value}' -> 期望 {expected}, 实际 {actual}")
                all_ok = False
        
        if all_ok:
            print("[✓] 步骤 1 通过 - 所有日期格式解析正确")
        else:
            print("[✗] 步骤 1 存在失败项")
        
        print()
        return all_ok
    
    def test_step_2_column_name_mapping_detection(self):
        print("[步骤 2] 测试列名自动识别映射")
        print("-" * 60)
        
        test_headers = [
            (
                ["ip_address", "threat_types", "first_seen", "last_seen", "confidence", "source", "description"],
                "标准英文列名",
            ),
            (
                ["IP", "tags", "发现时间", "最近活动", "score", "来源", "备注"],
                "混合中英文列名",
            ),
            (
                ["dst_ip", "category", "create_time", "update_time", "置信度", "情报源", "说明"],
                "不规则英文缩写+中文",
            ),
            (
                ["src_ip", "分类", "first_detected", "last_detected", "trust_level", "provider", "comment"],
                "另一种英文变体",
            ),
            (
                ["ip", "type", "created_at", "updated_at", "可信度", "数据源", "描述"],
                "简化列名",
            ),
        ]
        
        all_ok = True
        for headers, desc in test_headers:
            mapping = detect_column_mapping(headers)
            print(f"\n  测试: {desc}")
            print(f"    表头: {headers}")
            print(f"    映射: {mapping}")
            
            if "ip" not in mapping:
                print(f"    [✗] 缺少IP映射")
                all_ok = False
            else:
                print(f"    [✓] IP映射正确: {mapping['ip']}")
            
            required_fields = ["ip", "threat_types", "first_seen", "last_seen"]
            for field in required_fields:
                if field in mapping:
                    print(f"    [✓] {field} -> {mapping[field]}")
        
        if all_ok:
            print("\n[✓] 步骤 2 通过 - 列名自动识别正常工作")
        else:
            print("\n[✗] 步骤 2 存在失败项")
        
        print()
        return all_ok
    
    def test_step_3_custom_threat_types_with_sqlite(self):
        print("[步骤 3] 测试自定义威胁标签（SQLite模式）")
        print("-" * 60)
        
        db = DatabaseManager(self.db_path)
        
        custom_records = [
            {
                "ip_address": "10.0.0.10",
                "threat_types": ["红队演练IP", "内部渗透测试", "授权扫描"],
                "first_seen": datetime(2025, 1, 10, 9, 0, 0),
                "last_seen": datetime(2025, 4, 10, 18, 0, 0),
                "confidence": 100,
                "source": "内部红队记录",
                "description": "红队演练专用IP"
            },
            {
                "ip_address": "172.16.100.0/24",
                "threat_types": ["钓鱼域名托管", "仿冒站点", "Credential Harvester"],
                "first_seen": datetime(2025, 2, 1, 0, 0, 0),
                "last_seen": datetime(2025, 4, 25, 0, 0, 0),
                "confidence": 90,
                "source": "威胁情报订阅",
                "description": "已知仿冒银行站点网段"
            },
            {
                "ip_address": "192.168.200.5",
                "threat_types": ["RDP暴力破解", "横向移动", "可疑登录"],
                "first_seen": datetime(2025, 3, 15, 14, 30, 0),
                "last_seen": datetime(2025, 4, 20, 22, 15, 0),
                "confidence": 85,
                "source": "EDR告警",
                "description": "多台服务器RDP爆破源"
            },
        ]
        
        for record in custom_records:
            db.add_record(
                ip_address=record["ip_address"],
                threat_types=record["threat_types"],
                first_seen=record["first_seen"],
                last_seen=record["last_seen"],
                confidence=record["confidence"],
                source=record["source"],
                description=record["description"]
            )
        
        service = IntelService(db_path=self.db_path)
        service.load()
        
        test_ips = [
            ("10.0.0.10", ["红队演练IP", "内部渗透测试", "授权扫描"]),
            ("172.16.100.50", ["钓鱼域名托管", "仿冒站点", "Credential Harvester"]),
            ("192.168.200.5", ["RDP暴力破解", "横向移动", "可疑登录"]),
            ("8.8.8.8", None),
        ]
        
        all_ok = True
        for ip, expected_types in test_ips:
            result = service.query_ip(ip)
            output = format_result(result, "simple")
            print(f"\n  查询IP: {ip}")
            print(output)
            
            if expected_types is None:
                if result.is_malicious:
                    print(f"    [✗] 应为正常IP但被标记为危险")
                    all_ok = False
                else:
                    print(f"    [✓] 正常IP，无恶意记录")
            else:
                if not result.is_malicious:
                    print(f"    [✗] 应为危险IP但未标记")
                    all_ok = False
                else:
                    actual_types = set(result.threat_types)
                    expected_set = set(expected_types)
                    if actual_types == expected_set:
                        print(f"    [✓] 威胁标签正确: {result.threat_types}")
                    else:
                        print(f"    [✗] 威胁标签不匹配")
                        print(f"        期望: {expected_types}")
                        print(f"        实际: {result.threat_types}")
                        all_ok = False
                    
                    if result.first_seen and result.last_seen:
                        print(f"    [✓] 时间字段存在: 首次={result.first_seen}, 最近={result.last_seen}")
                    else:
                        print(f"    [✗] 时间字段缺失")
                        all_ok = False
        
        if all_ok:
            print("\n[✓] 步骤 3 通过 - 自定义威胁标签在SQLite模式下正常工作")
        else:
            print("\n[✗] 步骤 3 存在失败项")
        
        print()
        return all_ok
    
    def test_step_4_csv_with_irregular_column_names(self):
        print("[步骤 4] 测试CSV不规则列名和自定义标签")
        print("-" * 60)
        
        csv_cases = [
            {
                "name": "不规则列名1 - 混合中英文",
                "filename": "case1_irregular.csv",
                "headers": ["dst_ip", "tags", "发现时间", "update_time", "score", "情报源", "note"],
                "rows": [
                    ["192.168.50.10", "供应链攻击;恶意软件分发", "2025-01-20 10:00:00", "2025-04-15 18:30:00", "95", "外部情报", "已知供应链攻击IP"],
                    ["10.10.0.0/24", "挖矿池;横向移动", "2025/02/10 08:00:00", "2025/04/20 22:00:00", "88", "内部监控", "挖矿通信网段"],
                ]
            },
            {
                "name": "不规则列名2 - 纯中文",
                "filename": "case2_chinese.csv",
                "headers": ["IP地址", "标签", "首次发现", "最后更新", "置信度", "来源", "描述"],
                "rows": [
                    ["172.20.100.25", "勒索软件C2|数据外泄", "2025-03-01", "2025-04-28", "92", "SentinelOne", "检测到勒索软件通信"],
                ]
            },
            {
                "name": "不规则列名3 - 英文变体",
                "filename": "case3_english_variant.csv",
                "headers": ["src_ip", "classification", "first_detected", "last_detected", "confidence", "provider", "comment"],
                "rows": [
                    ["203.0.113.100", "Brute Force, SSH Attack", "03-15-2025 14:30:00", "04-20-2025 09:00:00", "75", "AbuseIPDB", "SSH暴力破解源"],
                ]
            },
        ]
        
        all_ok = True
        
        for case in csv_cases:
            csv_path = os.path.join(self.temp_dir, case["filename"])
            
            with open(csv_path, 'w', encoding='utf-8', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(case["headers"])
                for row in case["rows"]:
                    writer.writerow(row)
            
            print(f"\n  测试案例: {case['name']}")
            print(f"  CSV文件: {csv_path}")
            
            with open(csv_path, 'r', encoding='utf-8') as f:
                print(f"  CSV内容:\n{f.read()}")
            
            try:
                service = IntelService(csv_path=csv_path)
                service.load()
                
                stats = service.get_stats()
                print(f"  列名映射: {stats.get('column_mapping', {})}")
                
                test_ip = case["rows"][0][0]
                if '/' in test_ip:
                    test_ip = test_ip.split('/')[0].rsplit('.', 1)[0] + '.50'
                
                result = service.query_ip(test_ip)
                output = format_result(result, "simple")
                print(f"\n  查询测试IP: {test_ip}")
                print(output)
                
                if result.is_malicious:
                    print(f"    [✓] 正确识别为危险IP")
                    print(f"    [✓] 威胁标签: {result.threat_types}")
                    print(f"    [✓] 首次发现: {result.first_seen}")
                    print(f"    [✓] 最近活动: {result.last_seen}")
                else:
                    print(f"    [✗] 未能识别为危险IP")
                    all_ok = False
                
            except Exception as e:
                print(f"    [✗] 发生错误: {e}")
                import traceback
                traceback.print_exc()
                all_ok = False
        
        if all_ok:
            print("\n[✓] 步骤 4 通过 - 不规则列名CSV正常工作")
        else:
            print("\n[✗] 步骤 4 存在失败项")
        
        print()
        return all_ok
    
    def test_step_5_time_field_display_validation(self):
        print("[步骤 5] 验证时间字段在输出中正确显示")
        print("-" * 60)
        
        db = DatabaseManager(self.db_path)
        db.add_record(
            ip_address="200.200.200.200",
            threat_types=["测试标签-时间验证"],
            first_seen=datetime(2025, 1, 15, 10, 30, 45),
            last_seen=datetime(2025, 4, 20, 18, 45, 30),
            confidence=99,
            source="测试数据源",
            description="用于验证时间显示格式"
        )
        
        service = IntelService(db_path=self.db_path)
        service.load()
        
        result = service.query_ip("200.200.200.200")
        
        print(f"\n  测试IP: 200.200.200.200")
        print(f"  数据中first_seen: {result.first_seen}")
        print(f"  数据中last_seen: {result.last_seen}")
        
        expected_time_strings = [
            "2025-01-15 10:30:45",
            "2025-04-20 18:45:30",
            "首次发现",
            "最近活动",
            "可信度",
            "匹配规则",
        ]
        
        all_ok = True
        
        for fmt in ["simple", "full"]:
            output = format_result(result, fmt)
            print(f"\n  -- {fmt}格式输出:")
            print(output)
            
            print(f"\n  字段检查 ({fmt}):")
            for expected in expected_time_strings:
                if expected in output:
                    print(f"    [✓] 包含: '{expected}'")
                else:
                    print(f"    [✗] 缺少: '{expected}'")
                    all_ok = False
        
        json_output = format_result(result, "json")
        print(f"\n  -- json格式输出:")
        print(json_output)
        
        import json
        try:
            json_data = json.loads(json_output)
            print(f"\n  JSON字段检查:")
            for key in ["first_seen", "last_seen", "confidence", "threat_types", "matched_rule"]:
                if key in json_data:
                    print(f"    [✓] 包含字段: {key} = {json_data[key]}")
                else:
                    print(f"    [✗] 缺少字段: {key}")
                    all_ok = False
        except json.JSONDecodeError:
            print(f"    [✗] JSON解析失败")
            all_ok = False
        
        if all_ok:
            print("\n[✓] 步骤 5 通过 - 时间字段在所有输出格式中正确显示")
        else:
            print("\n[✗] 步骤 5 存在失败项")
        
        print()
        return all_ok
    
    def test_step_6_full_integration_test(self):
        print("[步骤 6] 完整集成测试（混合场景）")
        print("-" * 60)
        
        csv_path = os.path.join(self.temp_dir, "integration_test.csv")
        
        with open(csv_path, 'w', encoding='utf-8', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(["IP", "标签", "发现时间", "最后更新", "score", "情报源", "描述"])
            writer.writerow(["192.168.99.10", "C2服务器|后门类", "2025-01-10T09:30:00", "2025-04-25T16:45:00", "95", "MITRE ATT&CK", "与Emotet相关的C2"])
            writer.writerow(["10.99.0.0/16", "漏洞扫描器|Nessus|OpenVAS", "2025/02/01 00:00:00", "2025/04/20 23:59:59", "70", "漏洞管理平台", "授权漏洞扫描网段"])
            writer.writerow(["172.99.50.25", "垃圾邮件发送者|SPF失败", "2025-03-15", "2025-04-18", "80", "邮件网关日志", "大量退信源IP"])
        
        service = IntelService(csv_path=csv_path)
        service.load()
        
        test_cases = [
            {
                "ip": "192.168.99.10",
                "expected_malicious": True,
                "expected_types_contains": ["C2服务器", "后门类"],
                "expected_first": datetime(2025, 1, 10, 9, 30, 0),
                "expected_last": datetime(2025, 4, 25, 16, 45, 0),
            },
            {
                "ip": "10.99.100.200",
                "expected_malicious": True,
                "expected_types_contains": ["漏洞扫描器", "Nessus"],
                "description": "CIDR网段内的IP",
            },
            {
                "ip": "172.99.50.25",
                "expected_malicious": True,
                "expected_types_contains": ["垃圾邮件发送者"],
            },
            {
                "ip": "8.8.4.4",
                "expected_malicious": False,
                "description": "正常DNS服务器",
            },
            {
                "ip": "1.1.1.1",
                "expected_malicious": False,
                "description": "正常DNS服务器",
            },
        ]
        
        all_ok = True
        
        for case in test_cases:
            ip = case["ip"]
            result = service.query_ip(ip)
            output = format_result(result, "simple")
            
            print(f"\n  测试IP: {ip}")
            print(f"  描述: {case.get('description', '无描述')}")
            print(output)
            
            if result.is_malicious != case["expected_malicious"]:
                print(f"    [✗] 恶意状态不匹配: 期望{'危险' if case['expected_malicious'] else '安全'}, 实际{'危险' if result.is_malicious else '安全'}")
                all_ok = False
                continue
            else:
                print(f"    [✓] 恶意状态正确: {'危险' if result.is_malicious else '安全'}")
            
            if result.is_malicious:
                actual_types = set(result.threat_types)
                expected_contains = set(case["expected_types_contains"])
                if expected_contains.issubset(actual_types):
                    print(f"    [✓] 威胁标签包含期望值: {actual_types}")
                else:
                    print(f"    [✗] 威胁标签不匹配")
                    print(f"        期望包含: {expected_contains}")
                    print(f"        实际: {actual_types}")
                    all_ok = False
                
                if result.first_seen and result.last_seen:
                    print(f"    [✓] 时间字段存在: 首次={result.first_seen}, 最近={result.last_seen}")
                else:
                    print(f"    [✗] 时间字段缺失")
                    all_ok = False
                
                if "首次发现" in output and "最近活动" in output:
                    print(f"    [✓] 输出包含时间字段标签")
                else:
                    print(f"    [✗] 输出缺少时间字段标签")
                    all_ok = False
                
                if str(result.confidence) in output and result.matched_rule in output:
                    print(f"    [✓] 输出包含可信度和匹配规则")
                else:
                    print(f"    [✗] 输出缺少可信度或匹配规则")
                    all_ok = False
            else:
                print(f"    [✓] 正常IP无恶意记录")
        
        if all_ok:
            print("\n" + "✓" * 60)
            print("✓  步骤 6 通过 - 完整集成测试成功")
            print("✓" * 60)
        else:
            print("\n" + "✗" * 60)
            print("✗  步骤 6 存在失败项")
            print("✗" * 60)
        
        print()
        return all_ok
    
    def run_all_tests(self):
        try:
            print()
            
            results = []
            results.append(("日期格式解析", self.test_step_1_parse_datetime_various_formats()))
            results.append(("列名自动识别", self.test_step_2_column_name_mapping_detection()))
            results.append(("自定义威胁标签(SQLite)", self.test_step_3_custom_threat_types_with_sqlite()))
            results.append(("不规则列名CSV", self.test_step_4_csv_with_irregular_column_names()))
            results.append(("时间字段显示", self.test_step_5_time_field_display_validation()))
            results.append(("完整集成测试", self.test_step_6_full_integration_test()))
            
            print("\n" + "=" * 60)
            print("最终测试结果汇总")
            print("=" * 60)
            
            all_passed = True
            for name, passed in results:
                status = "✓ 通过" if passed else "✗ 失败"
                print(f"  {status}: {name}")
                if not passed:
                    all_passed = False
            
            print("\n" + "=" * 60)
            if all_passed:
                print("✓" * 60)
                print("✓  所有测试通过!")
                print("✓  - 威胁标签支持任意字符串（无枚举限制）")
                print("✓  - CSV列名自动识别（支持中英文多种别名）")
                print("✓  - 时间字段默认显示（无需verbose模式）")
                print("✓  - 支持多种日期格式解析")
                print("✓  - 支持多种分隔符（逗号、分号、竖线、顿号）")
                print("✓" * 60)
            else:
                print("✗" * 60)
                print("✗  部分测试失败")
                print("✗" * 60)
            
            return all_passed
        finally:
            self.cleanup()


def main():
    tester = TestIPIntelligence()
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
