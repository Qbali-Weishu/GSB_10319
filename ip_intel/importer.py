from datetime import datetime
from typing import List, Optional, Dict, Any
from .database import DatabaseManager


class DataImporter:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
    
    def import_mock_intelligence(self) -> int:
        mock_data = [
            {
                "ip_address": "192.168.100.10",
                "threat_types": ["C2", "恶意软件"],
                "first_seen": datetime(2025, 1, 15, 10, 30, 0),
                "last_seen": datetime(2025, 4, 20, 14, 15, 0),
                "confidence": 95,
                "source": "模拟情报",
                "description": "已知C2服务器，与APT组织相关"
            },
            {
                "ip_address": "203.0.113.45",
                "threat_types": ["扫描器", "暴力破解"],
                "first_seen": datetime(2025, 2, 5, 8, 0, 0),
                "last_seen": datetime(2025, 4, 25, 23, 59, 0),
                "confidence": 80,
                "source": "模拟情报",
                "description": "持续扫描SSH和RDP端口"
            },
            {
                "ip_address": "198.51.100.0/24",
                "threat_types": ["僵尸网络", "垃圾邮件"],
                "first_seen": datetime(2024, 12, 1, 0, 0, 0),
                "last_seen": datetime(2025, 3, 10, 18, 30, 0),
                "confidence": 75,
                "source": "模拟情报",
                "description": "已知垃圾邮件发送者网段"
            },
            {
                "ip_address": "104.244.75.25",
                "threat_types": ["Tor出口节点"],
                "first_seen": datetime(2025, 3, 1, 12, 0, 0),
                "last_seen": datetime(2025, 4, 30, 12, 0, 0),
                "confidence": 90,
                "source": "模拟情报",
                "description": "Tor网络出口节点"
            },
            {
                "ip_address": "172.100.50.0/28",
                "threat_types": ["钓鱼", "恶意软件"],
                "first_seen": datetime(2025, 1, 20, 9, 45, 0),
                "last_seen": datetime(2025, 4, 15, 16, 20, 0),
                "confidence": 85,
                "source": "模拟情报",
                "description": "钓鱼网站托管网段"
            },
            {
                "ip_address": "45.33.32.156",
                "threat_types": ["扫描器", "VPN服务"],
                "first_seen": datetime(2025, 2, 10, 11, 0, 0),
                "last_seen": datetime(2025, 4, 28, 9, 30, 0),
                "confidence": 70,
                "source": "模拟情报",
                "description": "VPN服务出口IP"
            },
            {
                "ip_address": "91.121.0.0/16",
                "threat_types": ["暴力破解", "扫描器"],
                "first_seen": datetime(2024, 11, 15, 0, 0, 0),
                "last_seen": datetime(2025, 4, 20, 0, 0, 0),
                "confidence": 65,
                "source": "模拟情报",
                "description": "已知攻击源网段"
            }
        ]
        
        imported = 0
        for data in mock_data:
            existing = self.db.get_record_by_ip(data["ip_address"])
            if existing:
                print(f"跳过已存在的记录: {data['ip_address']}")
                continue
            
            self.db.add_record(
                ip_address=data["ip_address"],
                threat_types=data["threat_types"],
                first_seen=data["first_seen"],
                last_seen=data["last_seen"],
                confidence=data["confidence"],
                source=data["source"],
                description=data["description"]
            )
            imported += 1
            print(f"导入成功: {data['ip_address']} -> {data['threat_types']}")
        
        return imported
    
    def import_from_json(self, json_path: str) -> int:
        import json
        with open(json_path, 'r', encoding='utf-8') as f:
            data_list = json.load(f)
        
        if not isinstance(data_list, list):
            data_list = [data_list]
        
        imported = 0
        for data in data_list:
            try:
                first_seen = None
                if data.get('first_seen'):
                    first_seen = datetime.fromisoformat(data['first_seen'])
                
                last_seen = None
                if data.get('last_seen'):
                    last_seen = datetime.fromisoformat(data['last_seen'])
                
                threat_types = data.get('threat_types', [])
                if isinstance(threat_types, str):
                    threat_types = [t.strip() for t in threat_types.split(',') if t.strip()]
                
                self.db.add_record(
                    ip_address=data['ip_address'],
                    threat_types=threat_types,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    confidence=data.get('confidence', 50),
                    source=data.get('source', 'json_import'),
                    description=data.get('description', '')
                )
                imported += 1
            except Exception as e:
                print(f"导入记录失败: {e}")
        
        return imported
