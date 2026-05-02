import sqlite3
import csv
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Dict, Any
from contextlib import contextmanager

from .core import IPMatcher, ThreatType


class DatabaseManager:
    SCHEMA_SQL = """
    CREATE TABLE IF NOT EXISTS threat_records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL,
        is_cidr INTEGER DEFAULT 0,
        threat_types TEXT NOT NULL,
        first_seen TIMESTAMP,
        last_seen TIMESTAMP,
        confidence INTEGER DEFAULT 50,
        source TEXT DEFAULT 'local',
        description TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    
    CREATE INDEX IF NOT EXISTS idx_ip_address ON threat_records(ip_address);
    CREATE INDEX IF NOT EXISTS idx_is_cidr ON threat_records(is_cidr);
    CREATE INDEX IF NOT EXISTS idx_threat_types ON threat_records(threat_types);
    """
    
    def __init__(self, db_path: str):
        self.db_path = Path(db_path)
        self._init_db()
    
    @contextmanager
    def get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()
    
    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self.get_connection() as conn:
            conn.executescript(self.SCHEMA_SQL)
            conn.commit()
    
    def add_record(
        self,
        ip_address: str,
        threat_types: List[str],
        first_seen: Optional[datetime] = None,
        last_seen: Optional[datetime] = None,
        confidence: int = 50,
        source: str = "local",
        description: str = ""
    ) -> int:
        is_cidr = 1 if '/' in ip_address else 0
        threat_types_str = ','.join(threat_types)
        
        with self.get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO threat_records 
                (ip_address, is_cidr, threat_types, first_seen, last_seen, confidence, source, description)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip_address,
                    is_cidr,
                    threat_types_str,
                    first_seen.isoformat() if first_seen else None,
                    last_seen.isoformat() if last_seen else None,
                    confidence,
                    source,
                    description
                )
            )
            conn.commit()
            return cursor.lastrowid
    
    def update_record(
        self,
        record_id: int,
        threat_types: Optional[List[str]] = None,
        last_seen: Optional[datetime] = None,
        confidence: Optional[int] = None,
        description: Optional[str] = None
    ) -> bool:
        updates = []
        params = []
        
        if threat_types is not None:
            updates.append("threat_types = ?")
            params.append(','.join(threat_types))
        
        if last_seen is not None:
            updates.append("last_seen = ?")
            params.append(last_seen.isoformat())
        
        if confidence is not None:
            updates.append("confidence = ?")
            params.append(confidence)
        
        if description is not None:
            updates.append("description = ?")
            params.append(description)
        
        if not updates:
            return False
        
        updates.append("updated_at = CURRENT_TIMESTAMP")
        params.append(record_id)
        
        with self.get_connection() as conn:
            cursor = conn.execute(
                f"UPDATE threat_records SET {', '.join(updates)} WHERE id = ?",
                params
            )
            conn.commit()
            return cursor.rowcount > 0
    
    def delete_record(self, record_id: int) -> bool:
        with self.get_connection() as conn:
            cursor = conn.execute("DELETE FROM threat_records WHERE id = ?", (record_id,))
            conn.commit()
            return cursor.rowcount > 0
    
    def get_record_by_ip(self, ip_address: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM threat_records WHERE ip_address = ?",
                (ip_address,)
            )
            row = cursor.fetchone()
            if row:
                return self._row_to_dict(row)
            return None
    
    def get_all_records(self) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT * FROM threat_records ORDER BY created_at DESC")
            return [self._row_to_dict(row) for row in cursor.fetchall()]
    
    def get_records_paginated(self, page: int = 1, per_page: int = 50) -> Dict[str, Any]:
        offset = (page - 1) * per_page
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT COUNT(*) FROM threat_records")
            total = cursor.fetchone()[0]
            
            cursor = conn.execute(
                "SELECT * FROM threat_records ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (per_page, offset)
            )
            
            return {
                "total": total,
                "page": page,
                "per_page": per_page,
                "records": [self._row_to_dict(row) for row in cursor.fetchall()]
            }
    
    def import_from_csv(self, csv_path: str) -> int:
        imported_count = 0
        with open(csv_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                threat_types = [t.strip() for t in row.get('threat_types', '').split(',') if t.strip()]
                if not threat_types:
                    continue
                
                first_seen = None
                if row.get('first_seen'):
                    try:
                        first_seen = datetime.fromisoformat(row['first_seen'])
                    except ValueError:
                        pass
                
                last_seen = None
                if row.get('last_seen'):
                    try:
                        last_seen = datetime.fromisoformat(row['last_seen'])
                    except ValueError:
                        pass
                
                try:
                    self.add_record(
                        ip_address=row['ip_address'],
                        threat_types=threat_types,
                        first_seen=first_seen,
                        last_seen=last_seen,
                        confidence=int(row.get('confidence', 50)),
                        source=row.get('source', 'csv_import'),
                        description=row.get('description', '')
                    )
                    imported_count += 1
                except Exception as e:
                    print(f"导入记录失败 {row.get('ip_address', 'unknown')}: {e}")
        
        return imported_count
    
    def export_to_csv(self, csv_path: str) -> int:
        records = self.get_all_records()
        with open(csv_path, 'w', encoding='utf-8', newline='') as f:
            if records:
                fieldnames = [
                    'id', 'ip_address', 'is_cidr', 'threat_types',
                    'first_seen', 'last_seen', 'confidence', 'source',
                    'description', 'created_at', 'updated_at'
                ]
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for record in records:
                    writer.writerow(record)
        
        return len(records)
    
    def load_to_matcher(self, matcher: IPMatcher) -> None:
        matcher.clear()
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT * FROM threat_records")
            for row in cursor:
                record = self._row_to_dict(row)
                metadata = {
                    "id": record["id"],
                    "threat_types": record["threat_types"],
                    "first_seen": record["first_seen"],
                    "last_seen": record["last_seen"],
                    "confidence": record["confidence"],
                    "source": record["source"],
                    "description": record["description"]
                }
                
                if record["is_cidr"]:
                    matcher.add_cidr_range(record["ip_address"], metadata)
                else:
                    matcher.add_exact_ip(record["ip_address"], metadata)
    
    def get_stats(self) -> Dict[str, Any]:
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT COUNT(*) FROM threat_records")
            total = cursor.fetchone()[0]
            
            cursor = conn.execute("SELECT COUNT(*) FROM threat_records WHERE is_cidr = 1")
            cidr_count = cursor.fetchone()[0]
            
            cursor = conn.execute(
                """
                SELECT threat_types, COUNT(*) as cnt 
                FROM threat_records 
                GROUP BY threat_types 
                ORDER BY cnt DESC
                """
            )
            type_distribution = {}
            for row in cursor:
                types = row[0].split(',')
                for t in types:
                    t = t.strip()
                    type_distribution[t] = type_distribution.get(t, 0) + row[1]
            
            cursor = conn.execute(
                "SELECT MIN(first_seen), MAX(last_seen) FROM threat_records"
            )
            row = cursor.fetchone()
            
            return {
                "total_records": total,
                "exact_ips": total - cidr_count,
                "cidr_ranges": cidr_count,
                "threat_type_distribution": type_distribution,
                "earliest_seen": row[0],
                "latest_seen": row[1]
            }
    
    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        result = dict(row)
        result["threat_types"] = result["threat_types"].split(',') if result.get("threat_types") else []
        result["is_cidr"] = bool(result["is_cidr"])
        
        for field in ["first_seen", "last_seen"]:
            if result.get(field):
                try:
                    result[field] = datetime.fromisoformat(result[field])
                except (ValueError, TypeError):
                    result[field] = None
        
        return result
