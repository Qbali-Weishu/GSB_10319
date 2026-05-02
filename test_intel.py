#!/usr/bin/env python3
import sys
import tempfile
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from ip_intel import DatabaseManager, DataImporter, IntelService, IPMatcher, IntelResult, ThreatType


class TestIPIntelligence:
    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ip_intel_test_")
        self.db_path = os.path.join(self.temp_dir, "test_threats.sqlite3")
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
        print("[步骤 1] 导入模拟威胁情报数据")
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
        print(f"  威胁类型分布: {stats['threat_type_distribution']}")
        
        records = db.get_all_records()
        print(f"\n已导入的记录:")
        for r in records:
            type_str = ", ".join(r['threat_types'])
            print(f"  {r['ip_address']} -> [{type_str}]")
        
        assert count > 0, "导入失败"
        print("[✓] 步骤 1 通过")
        print()
        return True
    
    def test_step_2_create_test_ip_list(self):
        print("[步骤 2] 创建测试IP列表（混合恶意和正常IP）")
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
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
        ]
        
        expected_malicious = {
            "192.168.100.10": ["C2", "恶意软件"],
            "203.0.113.45": ["扫描器", "暴力破解"],
            "198.51.100.50": ["僵尸网络", "垃圾邮件"],
            "104.244.75.25": ["Tor出口节点"],
            "172.100.50.5": ["钓鱼", "恶意软件"],
            "45.33.32.156": ["扫描器", "VPN服务"],
            "91.121.100.200": ["暴力破解", "扫描器"],
        }
        
        expected_clean = {
            "8.8.8.8",
            "1.1.1.1",
            "223.5.5.5",
            "114.114.114.114",
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
        }
        
        with open(self.test_ip_file, 'w', encoding='utf-8') as f:
            f.write("# 测试IP列表 - 混合恶意和正常IP\n")
            for ip in test_ips:
                f.write(f"{ip}\n")
        
        print(f"测试IP文件已创建: {self.test_ip_file}")
        print(f"\n测试IP分布:")
        print(f"  预期恶意IP: {len(expected_malicious)} 个")
        for ip, types in expected_malicious.items():
            print(f"    {ip} -> {types}")
        
        print(f"\n  预期正常IP: {len(expected_clean)} 个")
        for ip in expected_clean:
            print(f"    {ip}")
        
        print("[✓] 步骤 2 通过")
        print()
        return expected_malicious, expected_clean
    
    def test_step_3_run_queries(self, expected_malicious, expected_clean):
        print("[步骤 3] 执行IP查询验证")
        print("-" * 60)
        
        service = IntelService(self.db_path)
        service.load()
        
        results = service.query_from_file(self.test_ip_file)
        
        print(f"\n查询结果:")
        print("-" * 60)
        
        false_positives = []
        false_negatives = []
        type_mismatches = []
        
        for result in results:
            ip = result.ip
            
            if ip in expected_malicious:
                if not result.is_malicious:
                    false_negatives.append(ip)
                    print(f"[漏报!] {ip} - 应标记为恶意但未标记")
                else:
                    actual_types = {t.value for t in result.threat_types}
                    expected_types = set(expected_malicious[ip])
                    
                    if not actual_types >= expected_types:
                        type_mismatches.append({
                            "ip": ip,
                            "expected": expected_types,
                            "actual": actual_types
                        })
                    
                    print(f"[危险] {ip} - {', '.join([t.value for t in result.threat_types])}")
                    print(f"        匹配规则: {result.matched_rule}")
                    print(f"        可信度: {result.confidence}%")
            
            elif ip in expected_clean:
                if result.is_malicious:
                    false_positives.append(ip)
                    print(f"[误报!] {ip} - 应为正常但被标记为恶意")
                else:
                    print(f"[安全] {ip} - 无恶意记录")
        
        print("\n" + "=" * 60)
        print("测试结果汇总")
        print("=" * 60)
        
        total_tests = len(expected_malicious) + len(expected_clean)
        passed = total_tests - len(false_positives) - len(false_negatives) - len(type_mismatches)
        
        print(f"\n统计:")
        print(f"  总测试数: {total_tests}")
        print(f"  通过: {passed}")
        print(f"  失败: {total_tests - passed}")
        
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
        
        all_passed = (
            len(false_positives) == 0 and 
            len(false_negatives) == 0 and 
            len(type_mismatches) == 0
        )
        
        if all_passed:
            print("\n" + "✓" * 60)
            print("✓  所有测试通过!")
            print("✓  恶意IP全部正确识别")
            print("✓  正常IP无误报")
            print("✓" * 60)
        else:
            print("\n" + "✗" * 60)
            print("✗  部分测试失败，请检查问题")
            print("✗" * 60)
        
        print()
        return all_passed
    
    def test_step_4_edge_cases(self):
        print("[步骤 4] 边界情况测试")
        print("-" * 60)
        
        service = IntelService(self.db_path)
        service.load()
        
        edge_cases = [
            ("", "空字符串"),
            ("not-an-ip", "无效IP格式"),
            ("256.256.256.256", "超出范围的IP"),
            ("::1", "IPv6地址"),
            ("192.168.100.10.1", "多余点号"),
        ]
        
        print("\n测试无效/边界输入:")
        for ip, desc in edge_cases:
            result = service.query_ip(ip)
            status = "安全(正确)" if not result.is_malicious else "危险(异常)"
            print(f"  [{desc}] '{ip}' -> {status}")
        
        print("\n测试CIDR边界:")
        cidr_tests = [
            ("198.51.100.0", "198.51.100.0/24 网络地址"),
            ("198.51.100.255", "198.51.100.0/24 广播地址"),
            ("198.51.101.0", "198.51.100.0/24 相邻网段"),
        ]
        
        for ip, desc in cidr_tests:
            result = service.query_ip(ip)
            expected_malicious = "198.51.100" in ip
            actual_malicious = result.is_malicious
            status = "正确" if (expected_malicious == actual_malicious) else "错误"
            print(f"  [{desc}] {ip} -> 期望:{'危险' if expected_malicious else '安全'}, 实际:{'危险' if actual_malicious else '安全'} [{status}]")
        
        print("[✓] 步骤 4 完成")
        print()
        return True
    
    def run_all_tests(self):
        try:
            print()
            self.test_step_1_import_mock_data()
            expected_malicious, expected_clean = self.test_step_2_create_test_ip_list()
            main_result = self.test_step_3_run_queries(expected_malicious, expected_clean)
            self.test_step_4_edge_cases()
            
            print("\n" + "=" * 60)
            if main_result:
                print("最终结果: 所有测试通过!")
            else:
                print("最终结果: 存在测试失败")
            print("=" * 60)
            
            return main_result
        finally:
            self.cleanup()


def main():
    tester = TestIPIntelligence()
    success = tester.run_all_tests()
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
