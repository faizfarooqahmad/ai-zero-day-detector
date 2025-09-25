#!/usr/bin/env python3

import sqlite3
import os
import logging
from datetime import datetime

def init_database(db_path: str = "data/security_events.db"):
    """Initialize the SQLite database with required tables."""
    
    # Create data directory if it doesn't exist
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)
    
    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()
        
        # Create security_events table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                timestamp DATETIME NOT NULL,
                threat_score REAL NOT NULL,
                anomaly_score REAL NOT NULL,
                behavior_score REAL NOT NULL,
                is_anomaly BOOLEAN NOT NULL,
                is_high_threat BOOLEAN NOT NULL,
                threat_level TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                event_type TEXT,
                event_data JSON,
                recommendations TEXT,
                processing_time_ms REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create model_performance table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS model_performance (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                model_type TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                metric_value REAL NOT NULL,
                dataset_size INTEGER,
                training_time_seconds REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create system_metrics table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS system_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_usage_percent REAL,
                events_processed_total INTEGER,
                events_processed_last_hour INTEGER,
                average_processing_time_ms REAL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # Create indexes for better performance
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp 
            ON security_events(timestamp)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_security_events_threat_score 
            ON security_events(threat_score)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_security_events_source_ip 
            ON security_events(source_ip)
        ''')
        
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_model_performance_timestamp 
            ON model_performance(timestamp)
        ''')
        
        conn.commit()
        conn.close()
        
        logger.info(f"Database initialized successfully at {db_path}")
        logger.info("Created tables: security_events, model_performance, system_metrics")
        
        # Insert sample data if database is empty
        if _is_database_empty(db_path):
            _insert_sample_data(db_path)
            logger.info("Inserted sample data for testing")
        
    except Exception as e:
        logger.error(f"Error initializing database: {e}")
        raise

def _is_database_empty(db_path: str) -> bool:
    """Check if the database is empty."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM security_events")
    count = cursor.fetchone()[0]
    
    conn.close()
    return count == 0

def _insert_sample_data(db_path: str):
    """Insert sample data for testing."""
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    sample_events = [
        {
            'event_id': 'sample_001',
            'timestamp': datetime.now().isoformat(),
            'threat_score': 0.15,
            'anomaly_score': 0.12,
            'behavior_score': 0.08,
            'is_anomaly': False,
            'is_high_threat': False,
            'threat_level': 'low',
            'source_ip': '192.168.1.100',
            'destination_ip': '10.0.0.1',
            'event_type': 'network_connection',
            'event_data': '{"duration": 10, "protocol": "tcp"}',
            'recommendations': '["Continue monitoring"]',
            'processing_time_ms': 25.5
        },
        {
            'event_id': 'sample_002',
            'timestamp': datetime.now().isoformat(),
            'threat_score': 0.75,
            'anomaly_score': 0.82,
            'behavior_score': 0.45,
            'is_anomaly': True,
            'is_high_threat': True,
            'threat_level': 'high',
            'source_ip': '10.0.0.50',
            'destination_ip': '192.168.1.1',
            'event_type': 'suspicious_activity',
            'event_data': '{"duration": 1000, "protocol": "udp", "src_bytes": 1000000}',
            'recommendations': '["Enhanced monitoring", "Review logs"]',
            'processing_time_ms': 42.1
        }
    ]
    
    for event in sample_events:
        cursor.execute('''
            INSERT OR IGNORE INTO security_events 
            (event_id, timestamp, threat_score, anomaly_score, behavior_score, 
             is_anomaly, is_high_threat, threat_level, source_ip, destination_ip, 
             event_type, event_data, recommendations, processing_time_ms)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            event['event_id'],
            event['timestamp'],
            event['threat_score'],
            event['anomaly_score'],
            event['behavior_score'],
            event['is_anomaly'],
            event['is_high_threat'],
            event['threat_level'],
            event['source_ip'],
            event['destination_ip'],
            event['event_type'],
            event['event_data'],
            event['recommendations'],
            event['processing_time_ms']
        ))
    
    conn.commit()
    conn.close()

def main():
    """Main function to initialize the database."""
    import argparse
    
    parser = argparse.ArgumentParser(description='Initialize the security events database')
    parser.add_argument('--db-path', default='data/security_events.db',
                       help='Path to the SQLite database file')
    parser.add_argument('--force', action='store_true',
                       help='Force reinitialization (drop existing tables)')
    
    args = parser.parse_args()
    
    if args.force and os.path.exists(args.db_path):
        os.remove(args.db_path)
        print(f"Removed existing database at {args.db_path}")
    
    init_database(args.db_path)

if __name__ == "__main__":
    main()