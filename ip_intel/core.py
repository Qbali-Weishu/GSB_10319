import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import List, Optional, Set, Dict


class ThreatType(Enum):
    C2 = "C2"
    SCANNER = "扫描器"
    SPAM = "垃圾邮件"
    MALWARE = "恶意软件"
    PHISHING = "钓鱼"
    BOTNET = "僵尸网络"
    BRUTE_FORCE = "暴力破解"
    TOR_EXIT = "Tor出口节点"
    VPN = "VPN服务"
    PROXY = "代理服务"


@dataclass
class IntelResult:
    ip: str
    is_malicious: bool
    threat_types: List[ThreatType] = field(default_factory=list)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    confidence: int = 0
    source: str = ""
    description: str = ""
    matched_rule: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "ip": self.ip,
            "is_malicious": self.is_malicious,
            "threat_types": [t.value for t in self.threat_types],
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "confidence": self.confidence,
            "source": self.source,
            "description": self.description,
            "matched_rule": self.matched_rule
        }


class IPMatcher:
    def __init__(self):
        self.exact_ips: Dict[str, dict] = {}
        self.cidr_ranges: List[dict] = []
    
    def add_exact_ip(self, ip: str, metadata: dict) -> None:
        try:
            parsed = ipaddress.ip_address(ip)
            normalized = str(parsed)
            self.exact_ips[normalized] = metadata
        except ValueError:
            raise ValueError(f"无效的IP地址: {ip}")
    
    def add_cidr_range(self, cidr: str, metadata: dict) -> None:
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            self.cidr_ranges.append({
                "network": network,
                "metadata": metadata
            })
        except ValueError:
            raise ValueError(f"无效的CIDR网段: {cidr}")
    
    def match(self, ip: str) -> Optional[dict]:
        try:
            parsed = ipaddress.ip_address(ip)
            normalized = str(parsed)
            
            if normalized in self.exact_ips:
                result = self.exact_ips[normalized].copy()
                result["matched_rule"] = f"精确匹配: {normalized}"
                return result
            
            for cidr_entry in self.cidr_ranges:
                if parsed in cidr_entry["network"]:
                    result = cidr_entry["metadata"].copy()
                    result["matched_rule"] = f"网段匹配: {cidr_entry['network']}"
                    return result
            
            return None
        except ValueError:
            return None
    
    def batch_match(self, ips: List[str]) -> Dict[str, Optional[dict]]:
        results = {}
        for ip in ips:
            results[ip] = self.match(ip)
        return results
    
    def get_all_entries(self) -> dict:
        return {
            "exact_ips": list(self.exact_ips.keys()),
            "cidr_ranges": [str(e["network"]) for e in self.cidr_ranges]
        }
    
    def clear(self) -> None:
        self.exact_ips.clear()
        self.cidr_ranges.clear()
