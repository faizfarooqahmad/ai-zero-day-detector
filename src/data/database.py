import sqlite3
import json
from typing import Dict, Any, List, Optional
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

class DatabaseManager:
    def __init__(self, db_path: str = "data/security_events.db"):
        self.db_path = db_path
        self._init_database()
    
    def _init_database(self) -> None:
        """Initialize database schema"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS security_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_id TEXT UNIQUE,
                        timestamp DATETIME,
                        threat_score REAL,
                        anomaly_score REAL,
                        behavior_score REAL,
                        is_anomaly BOOLEAN,
                        is_high_threat BOOLEAN,
                        event_data JSON,
                        recommendations TEXT,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                conn.execute('''
                    CREATE TABLE IF NOT EXISTS model_performance (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp DATETIME,
                        model_type TEXT,
                        accuracy REAL,
                        precision REAL,
                        recall REAL,
                        f1_score REAL,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_events_timestamp 
                    ON security_events(timestamp)
                ''')
                
                conn.execute('''
                    CREATE INDEX IF NOT EXISTS idx_events_threat_score 
                    ON security_events(threat_score)
                ''')
                
            logger.info("Database initialized successfully")
            
        except Exception as e:
            logger.error(f"Error initializing database: {e}")
            raise
    
    def save_event(self, event_data: Dict[str, Any]) -> bool:
        """Save security event to database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute('''
                    INSERT OR REPLACE INTO security_events 
                    (event_id, timestamp, threat_score, anomaly_score, behavior_score, 
                     is_anomaly, is_high_threat, event_data, recommendations)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    event_data.get('event_id'),
                    event_data.get('timestamp'),
                    event_data.get('threat_score', 0),
                    event_data.get('anomaly_score', 0),
                    event_data.get('behavior_score', 0),
                    event_data.get('is_anomaly', False),
                    event_data.get('is_high_threat', False),
                    json.dumps(event_data.get('event_data', {})),
                    json.dumps(event_data.get('recommendations', []))
                ))
                
            return True
            
        except Exception as e:
            logger.error(f"Error saving event: {e}")
            return False
    
    def get_recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get recent security events"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute('''
                    SELECT * FROM security_events 
                    ORDER BY timestamp DESC 
                    LIMIT ?
                ''', (limit,))
                
                events = []
                for row in cursor.fetchall():
                    event = dict(row)
                    event['event_data'] = json.loads(event['event_data'])
                    event['recommendations'] = json.loads(event['recommendations'])
                    events.append(event)
                    
                return events
                
        except Exception as e:
            logger.error(f"Error fetching events: {e}")
            return []
    
    def get_events_by_threshold(self, min_threshold: float = 0.7) -> List[Dict[str, Any]]:
        """Get events with threat score above threshold"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute('''
                    SELECT * FROM security_events 
                    WHERE threat_score >= ? 
                    ORDER BY threat_score DESC
                ''', (min_threshold,))
                
                events = []
                for row in cursor.fetchall():
                    event = dict(row)
                    event['event_data'] = json.loads(event['event_data'])
                    event['recommendations'] = json.loads(event['recommendations'])
                    events.append(event)
                    
                return events
                
        except Exception as e:
            logger.error(f"Error fetching events by threshold: {e}")
            return []