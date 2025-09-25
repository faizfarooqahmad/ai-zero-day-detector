import pandas as pd
import numpy as np
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)

# Don't import Kafka at the top level - import it only when needed
# from kafka import KafkaConsumer
# import json

class DataCollector:
    def __init__(self, kafka_brokers: str = '', topic: str = '', group_id: str = ''):
        self.kafka_brokers = kafka_brokers
        self.topic = topic
        self.group_id = group_id
        self.consumer = None
        self._kafka_available = False
        
    def _check_kafka_available(self):
        """Check if Kafka is available and import it only when needed."""
        try:
            from kafka import KafkaConsumer
            import json
            self._kafka_available = True
            return True
        except ImportError as e:
            logger.warning(f"Kafka not available: {e}")
            self._kafka_available = False
            return False
        
    def connect(self) -> None:
        """Connect to Kafka (only if available)."""
        if not self._check_kafka_available():
            logger.warning("Kafka not available, skipping connection")
            return
            
        try:
            from kafka import KafkaConsumer
            import json
            
            self.consumer = KafkaConsumer(
                self.topic,
                bootstrap_servers=self.kafka_brokers,
                group_id=self.group_id,
                value_deserializer=lambda m: json.loads(m.decode('utf-8')),
                auto_offset_reset='earliest',
                enable_auto_commit=True
            )
            logger.info(f"Connected to Kafka topic: {self.topic}")
        except Exception as e:
            logger.error(f"Failed to connect to Kafka: {e}")
            raise
    
    def collect_data(self, max_messages: int = 1000) -> List[Dict[str, Any]]:
        """Collect data from Kafka (if available)."""
        if not self._kafka_available or not self.consumer:
            logger.warning("Kafka not available, returning empty data")
            return []
            
        messages = []
        try:
            for i, message in enumerate(self.consumer):
                if i >= max_messages:
                    break
                messages.append(message.value)
                
            logger.info(f"Collected {len(messages)} messages")
            return messages
            
        except Exception as e:
            logger.error(f"Error collecting data: {e}")
            return []
    
    def generate_sample_data(self, num_samples: int = 1000) -> pd.DataFrame:
        """Generate sample network data for testing."""
        np.random.seed(42)
        
        data = {
            'duration': np.random.exponential(10, num_samples),
            'protocol_type': np.random.choice(['tcp', 'udp', 'icmp'], num_samples),
            'service': np.random.choice(['http', 'ftp', 'smtp', 'ssh'], num_samples),
            'flag': np.random.choice(['SF', 'S0', 'REJ', 'RSTO'], num_samples),
            'src_bytes': np.random.lognormal(5, 2, num_samples),
            'dst_bytes': np.random.lognormal(6, 2, num_samples),
            'wrong_fragment': np.random.poisson(0.1, num_samples),
            'urgent': np.random.poisson(0.01, num_samples),
            'hot': np.random.poisson(0.5, num_samples),
            'num_failed_logins': np.random.poisson(0.1, num_samples),
            'logged_in': np.random.binomial(1, 0.3, num_samples),
            'root_shell': np.random.binomial(1, 0.01, num_samples),
            'su_attempted': np.random.binomial(1, 0.02, num_samples),
            'is_host_login': np.random.binomial(1, 0.1, num_samples),
            'is_guest_login': np.random.binomial(1, 0.05, num_samples)
        }
        
        return pd.DataFrame(data)