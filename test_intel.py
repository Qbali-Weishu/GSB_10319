#!/usr/bin/env python3
import sys
import tempfile
import os
import csv
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from ip_intel import DatabaseManager, DataImporter, IntelService, IPMatcher, IntelResult, ThreatType
from ip_intel.service import format_result


class TestIPIntelligence:
    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ip_intel_test_")
        self.db_path = os.path.join(self.temp_dir, "test_threats.sqlite3")
        self.csv_path = os.path.join(self.temp_dir, "test_intel.csv")
        self.test_ip_file = os.path.join(self.temp_dir, "test_ips.txt")
        
        print(f"=" * 60)
        print(f"IP情报查询系统测试")
        print(f"=" * 60)
        print(f"测试目录: {self.temp_dir}")
        print()
    
    def cleanup(self):
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
            print(f"\n[清理] 测试文件已删除: {self.temp_dir}")
    
    def test_step_1_import_mock_data(self):
        print("[步骤 1] 导入模拟威胁情报数据到SQLite")
        print("-" * 60)
        
        db = DatabaseManager(self.db_path)
        importer = DataImporter(db)
        
        count = importer.import_mock_intelligence()
        print(f"导入记录数: {count}")
        
        stats = db.get_stats()
        print(f"\n数据库统计:")
        print(f"  总记录数: {stats['total_records']}")
        print(f"  精确IP: {stats['exact_ips']}")
        print(f"  CIDR网段: {stats['cidr_ranges']}")
        
        records = db.get_all_records()
        print(f"\n已导入的记录（验证时间字段）:")
        for r in records:
            type_str = ", ".join(r['threat_types'])
            first_seen = r.get('first_seen')
            last_seen = r.get('last_seen')
            print(f"  {r['ip_address']}")
            print(f"    威胁类型: {type_str}")
            print(f"    首次发现: {first_seen}")
            print(f"    最近活动: {last_seen}")
            assert first_seen is not None, f"记录 {r['ip_address']} 缺少first_seen"
            assert last_seen is not None, f"记录 {r['ip_address']} 缺少last_seen"
        
        assert count > 0, "导入失败"
        print("[✓] 步骤 1 通过 - SQLite数据导入成功，时间字段完整")
        print()
        return True
    
    def test_step_2_create_test_csv(self):
        print("[步骤 2] 创建测试CSV情报库（用于直接读取模式）")
        print("-" * 60)
        
        csv_data = [
            {
                "ip_address": "192.168.100.10",
                "threat_types": "C2,恶意软件",
                "first_seen": "2025-01-15T10:30:00",
                "last_seen": "2025-04-20T14:15:00",
                "confidence": "95",
                "source": "CSV测试",
                "description": "已知C2服务器"
            },
            {
                "ip_address": "10.0.0.0/24",
                "threat_types": "扫描器",
                "first_seen": "2025-02-01T08:00:00",
                "last_seen": "2025-04-25T23:00:00",
                "confidence": "80",
                "source": "CSV测试",
                "description": "扫描器网段"
            },
            {
                "ip_address": "172.16.10.5",
                "threat_types": "钓鱼",
                "first_seen": "2025-03-10T12:00:00",
                "last_seen": "2025-04-15T18:00:00",
                "confidence": "75",
                "source": "CSV测试",
                "description": "钓鱼IP"
            }
        ]
        
        fieldnames = ["ip_address", "threat_types", "first_seen", "last_seen", 
                      "confidence", "source", "description"]
        
        with open(self.csv_path, 'w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in csv_data:
                writer.writerow(row)
        
        print(f"CSV文件已创建: {self.csv_path}")
        print(f"\nCSV内容:")
        with open(self.csv_path, 'r', encoding='utf-8') as f:
            print(f.read())
        
        print("[✓] 步骤 2 通过 - CSV测试库创建完成")
        print()
        return True
    
    def test_step_3_create_test_ip_list(self):
        print("[步骤 3] 创建测试IP列表（混合恶意和正常IP）")
        print("-" * 60)
        
        test_ips = [
            "192.168.100.10",
            "203.0.113.45",
            "198.51.100.50",
            "104.244.75.25",
            "172.100.50.5",
            "45.33.32.156",
            "91.121.100.200",
            "8.8.8.8",
            "1.1.1.1",
            "223.5.5.5",
            "114.114.114.114",
        ]
        
        self.expected_malicious = {
            "192.168.100.10": {
                "types": ["C2", "恶意软件"],
                "first_seen": datetime(2025, 1, 15, 10, 30, 0),
                "last_seen": datetime(2025, 4, 20, 14, 15, 0),
            },
            "203.0.113.45": {
                "types": ["扫描器", "暴力破解"],
                "first_seen": datetime(2025, 2, 5, 8, 0, 0),
                "last_seen": datetime(2025, 4, 25, 23, 59, 0),
            },
            "198.51.100.50": {
                "types": ["僵尸网络", "垃圾邮件"],
                "first_seen": datetime(2024, 12, 1, 0, 0, 0),
                "last_seen": datetime(2025, 3, 10, 18, 30, 0),
            },
            "104.244.75.25": {
                "types": ["Tor出口节点"],
                "first_seen": datetime(2025, 3, 1, 12, 0, 0),
                "last_seen": datetime(2025, 4, 30, 12, 0, 0),
            },
            "172.100.50.5": {
                "types": ["钓鱼", "恶意软件"],
                "first_seen": datetime(2025, 1, 20, 9, 45, 0),
                "last_seen": datetime(2025, 4, 15, 16, 20, 0),
            },
            "45.33.32.156": {
                "types": ["扫描器", "VPN服务"],
                "first_seen": datetime(2025, 2, 10, 11, 0, 0),
                "last_seen": datetime(2025, 4, 28, 9, 30, 0),
            },
            "91.121.100.200": {
                "types": ["暴力破解", "扫描器"],
                "first_seen": datetime(2024, 11, 15, 0, 0, 0),
                "last_seen": datetime(2025, 4, 20, 0, 0, 0),
            },
        }
        
        self.expected_clean = {
            "8.8.8.8",
            "1.1.1.1",
            "223.5.5.5",
            "114.114.114.114",
        }
        
        with open(self.test_ip_file, 'w', encoding='utf-8') as f:
            f.write("# 测试IP列表 - 混合恶意和正常IP\n")
            for ip in test_ips:
                f.write(f"{ip}\n")
        
        print(f"测试IP文件已创建: {self.test_ip_file}")
        print(f"\n测试IP分布:")
        print(f"  预期恶意IP: {len(self.expected_malicious)} 个")
        for ip, info in self.expected_malicious.items():
            print(f"    {ip} -> {info['types']}")
        
        print(f"\n  预期正常IP: {len(self.expected_clean)} 个")
        for ip in self.expected_clean:
            print(f"    {ip}")
        
        print("[✓] 步骤 3 通过 - 测试IP列表创建完成")
        print()
        return True
    
    def test_step_4_sqlite_queries_with_time_validation(self):
        print("[步骤 4] SQLite模式查询验证（含时间字段检查）")
        print("-" * 60)
        
        service = IntelService(db_path=self.db_path)
        service.load()
        
        results = service.query_from_file(self.test_ip_file)
        
        print(f"\n查询结果（默认输出应包含时间字段）:")
        print("-" * 60)
        
        false_positives = []
        false_negatives = []
        type_mismatches = []
        time_mismatches = []
        
        for result in results:
            ip = result.ip
            
            if ip in self.expected_malicious:
                expected = self.expected_malicious[ip]
                
                if not result.is_malicious:
                    false_negatives.append(ip)
                    print(f"[漏报!] {ip} - 应标记为恶意但未标记")
                    continue
                
                actual_types = {t.value for t in result.threat_types}
                expected_types = set(expected["types"])
                
                if not actual_types >= expected_types:
                    type_mismatches.append({
                        "ip": ip,
                        "expected": expected_types,
                        "actual": actual_types
                    })
                
                expected_first = expected["first_seen"]
                expected_last = expected["last_seen"]
                
                time_ok = True
                if result.first_seen != expected_first:
                    time_mismatches.append({
                        "ip": ip,
                        "field": "first_seen",
                        "expected": expected_first,
                        "actual": result.first_seen
                    })
                    time_ok = False
                
                if result.last_seen != expected_last:
                    time_mismatches.append({
                        "ip": ip,
                        "field": "last_seen",
                        "expected": expected_last,
                        "actual": result.last_seen
                    })
                    time_ok = False
                
                output = format_result(result, "simple")
                print(output)
                
                expected_time_str = expected_first.strftime("%Y-%m-%d %H:%M:%S")
                if "首次发现" not in output:
                    print(f"    [警告!] 默认输出缺少'首次发现'字段")
                if expected_time_str not in output:
                    print(f"    [警告!] 输出中未找到预期时间: {expected_time_str}")
                
                print()
            
            elif ip in self.expected_clean:
                if result.is_malicious:
                    false_positives.append(ip)
                    print(f"[误报!] {ip} - 应为正常但被标记为恶意")
                else:
                    output = format_result(result, "simple")
                    print(output)
                    print()
        
        print("\n" + "=" * 60)
        print("SQLite模式测试结果汇总")
        print("=" * 60)
        
        total_tests = len(self.expected_malicious) + len(self.expected_clean)
        failed = (
            len(false_positives) + 
            len(false_negatives) + 
            len(type_mismatches) + 
            len(time_mismatches)
        )
        passed = total_tests - failed
        
        print(f"\n统计:")
        print(f"  总测试数: {total_tests}")
        print(f"  通过: {passed}")
        print(f"  失败: {failed}")
        
        if false_positives:
            print(f"\n  误报 ({len(false_positives)}):")
            for ip in false_positives:
                print(f"    - {ip}")
        
        if false_negatives:
            print(f"\n  漏报 ({len(false_negatives)}):")
            for ip in false_negatives:
                print(f"    - {ip}")
        
        if type_mismatches:
            print(f"\n  类型不匹配 ({len(type_mismatches)}):")
            for tm in type_mismatches:
                print(f"    - {tm['ip']}: 期望 {tm['expected']}, 实际 {tm['actual']}")
        
        if time_mismatches:
            print(f"\n  时间字段不匹配 ({len(time_mismatches)}):")
            for tm in time_mismatches:
                print(f"    - {tm['ip']} {tm['field']}: 期望 {tm['expected']}, 实际 {tm['actual']}")
        
        all_passed = failed == 0
        
        if all_passed:
            print("\n" + "✓" * 60)
            print("✓  SQLite模式测试通过!")
            print("✓  恶意IP识别正确")
            print("✓  正常IP无误报")
            print("✓  时间字段完整匹配")
            print("✓" * 60)
        else:
            print("\n" + "✗" * 60)
            print("✗  SQLite模式存在测试失败")
            print("✗" * 60)
        
        print()
        return all_passed
    
    def test_step_5_csv_direct_mode(self):
        print("[步骤 5] CSV直接读取模式测试")
        print("-" * 60)
        
        service = IntelService(csv_path=self.csv_path)
        service.load()
        
        test_ips_csv = [
            "192.168.100.10",
            "10.0.0.100",
            "172.16.10.5",
            "8.8.8.8",
        ]
        
        expected_csv_results = {
            "192.168.100.10": {
                "malicious": True,
                "types": ["C2", "恶意软件"],
                "first_seen": datetime(2025, 1, 15, 10, 30, 0),
                "last_seen": datetime(2025, 4, 20, 14, 15, 0),
            },
            "10.0.0.100": {
                "malicious": True,
                "types": ["扫描器"],
                "first_seen": datetime(2025, 2, 1, 8, 0, 0),
                "last_seen": datetime(2025, 4, 25, 23, 0, 0),
            },
            "172.16.10.5": {
                "malicious": True,
                "types": ["钓鱼"],
                "first_seen": datetime(2025, 3, 10, 12, 0, 0),
                "last_seen": datetime(2025, 4, 15, 18, 0, 0),
            },
            "8.8.8.8": {
                "malicious": False,
            },
        }
        
        print(f"\nCSV模式查询测试:")
        print("-" * 60)
        
        failures = []
        
        for ip in test_ips_csv:
            result = service.query_ip(ip)
            expected = expected_csv_results[ip]
            
            print(f"\n查询IP: {ip}")
            output = format_result(result, "simple")
            print(output)
            
            if result.is_malicious != expected["malicious"]:
                failures.append(f"{ip}: 恶意状态不匹配 - 期望{expected['malicious']}, 实际{result.is_malicious}")
                print(f"    [错误!] 恶意状态不匹配")
                continue
            
            if result.is_malicious:
                actual_types = {t.value for t in result.threat_types}
                expected_types = set(expected["types"])
                if not actual_types >= expected_types:
                    failures.append(f"{ip}: 威胁类型不匹配 - 期望{expected_types}, 实际{actual_types}")
                    print(f"    [错误!] 类型不匹配")
                
                if result.first_seen != expected["first_seen"]:
                    failures.append(f"{ip}: first_seen不匹配 - 期望{expected['first_seen']}, 实际{result.first_seen}")
                    print(f"    [错误!] first_seen不匹配")
                
                if result.last_seen != expected["last_seen"]:
                    failures.append(f"{ip}: last_seen不匹配 - 期望{expected['last_seen']}, 实际{result.last_seen}")
                    print(f"    [错误!] last_seen不匹配")
                
                if "首次发现" not in output:
                    print(f"    [警告!] 默认输出缺少时间字段")
        
        print("\n" + "=" * 60)
        print("CSV模式测试结果汇总")
        print("=" * 60)
        
        if failures:
            print(f"\n失败项 ({len(failures)}):")
            for f in failures:
                print(f"  - {f}")
            return False
        else:
            print("\n" + "✓" * 60)
            print("✓  CSV直接读取模式测试通过!")
            print("✓  精确匹配和网段匹配正常工作")
            print("✓  时间字段正确解析和显示")
            print("✓" * 60)
        
        print()
        return True
    
    def test_step_6_format_validation(self):
        print("[步骤 6] 默认输出格式验证（确保包含时间字段）")
        print("-" * 60)
        
        service = IntelService(db_path=self.db_path)
        service.load()
        
        test_ip = "192.168.100.10"
        result = service.query_ip(test_ip)
        
        print(f"\n测试IP: {test_ip}")
        print(f"\n-- format='simple' (默认):")
        simple_output = format_result(result, "simple")
        print(simple_output)
        
        print(f"\n-- format='full':")
        full_output = format_result(result, "full")
        print(full_output)
        
        print(f"\n-- format='json':")
        json_output = format_result(result, "json")
        print(json_output)
        
        print(f"\n验证默认输出是否包含必要字段:")
        
        checks = [
            ("首次发现", "首次发现时间字段"),
            ("最近活动", "最近活动时间字段"),
            ("可信度", "可信度字段"),
            ("匹配规则", "匹配规则字段"),
            ("2025-01-15", "具体日期格式"),
            ("C2", "威胁类型标签"),
        ]
        
        all_ok = True
        for check_str, desc in checks:
            if check_str in simple_output:
                print(f"  [✓] 包含 {desc}")
            else:
                print(f"  [✗] 缺少 {desc}")
                all_ok = False
        
        if all_ok:
            print("\n" + "✓" * 60)
            print("✓  默认输出格式验证通过!")
            print("✓  所有必要字段（时间、可信度、匹配规则）都已显示")
            print("✓" * 60)
        else:
            print("\n" + "✗" * 60)
            print("✗  默认输出格式缺少必要字段")
            print("✗" * 60)
        
        print()
        return all_ok
    
    def run_all_tests(self):
        try:
            print()
            
            self.test_step_1_import_mock_data()
            self.test_step_2_create_test_csv()
            self.test_step_3_create_test_ip_list()
            
            sqlite_ok = self.test_step_4_sqlite_queries_with_time_validation()
            csv_ok = self.test_step_5_csv_direct_mode()
            format_ok = self.test_step_6_format_validation()
            
            all_ok = sqlite_ok and csv_ok and format_ok
            
            print("\n" + "=" * 60)
            print("最终测试结果")
            print("=" * 60)
            print(f"  SQLite模式: {'通过' if sqlite_ok else '失败'}")
            print(f"  CSV直接模式: {'通过' if csv_ok else '失败'}")
            print(f"  输出格式: {'通过' if format_ok else '失败'}")
            
            if all_ok:
                print("\n" + "✓" * 60)
                print("✓  所有测试通过!")
                print("✓  - SQLite数据库模式工作正常")
                print("✓  - CSV直接读取模式工作正常")
                print("✓  - 默认输出包含时间字段")
                print("✓  - 无漏报、无误报")
                print("✓" * 60)
            else:
                print("\n" + "✗" * 60)
                print("✗  部分测试失败")
                print("✗" * 60)
            
            return all_ok
        finally:
            self.cleanup()


def main():
    tester = TestIPIntelligence()
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
