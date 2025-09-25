import asyncio
import pandas as pd
import numpy as np
from datetime import datetime
from typing import Dict, Any, List, Optional
import logging
from concurrent.futures import ThreadPoolExecutor

from ..data.preprocessor import SecurityDataPreprocessor
from ..models.anomaly_detector import LSTMAutoencoder
from ..models.behavioral_analyzer import BehavioralAnalyzer
from .threat_scorer import ThreatScorer
from ..storage.redis_client import RedisClient

logger = logging.getLogger(__name__)

class RealTimeDetectionEngine:
    def __init__(self, 
                 preprocessor: SecurityDataPreprocessor,
                 anomaly_detector: LSTMAutoencoder,
                 behavioral_analyzer: BehavioralAnalyzer,
                 threat_scorer: ThreatScorer,
                 redis_client: RedisClient):
        
        self.preprocessor = preprocessor
        self.anomaly_detector = anomaly_detector
        self.behavioral_analyzer = behavioral_analyzer
        self.threat_scorer = threat_scorer
        self.redis_client = redis_client
        self.executor = ThreadPoolExecutor(max_workers=10)
        
        # Statistics
        self.processed_count = 0
        self.anomaly_count = 0
        self.high_threat_count = 0
        self.start_time = datetime.now()
        
    async def process_event(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single security event"""
        try:
            self.processed_count += 1
            
            # Convert to DataFrame for preprocessing
            event_df = self._event_to_dataframe(event_data)
            
            # Extract features
            features = self.preprocessor.transform(event_df)
            sequence = self._create_sequence(features)
            
            if sequence is None:
                return self._create_error_result(event_data, "Insufficient data for sequence")
            
            # Parallel detection
            anomaly_task = asyncio.get_event_loop().run_in_executor(
                self.executor, self._detect_anomalies, sequence
            )
            behavior_task = asyncio.get_event_loop().run_in_executor(
                self.executor, self._analyze_behavior, event_data
            )
            
            anomaly_result, behavior_result = await asyncio.gather(
                anomaly_task, behavior_task
            )
            
            # Calculate threat score
            threat_score = self.threat_scorer.calculate_score(
                anomaly_result, behavior_result, event_data
            )
            
            # Prepare result
            result = {
                'timestamp': datetime.now().isoformat(),
                'event_id': event_data.get('id', f"event_{self.processed_count}"),
                'threat_score': threat_score,
                'anomaly_detected': anomaly_result[0],
                'anomaly_score': anomaly_result[1],
                'behavior_score': behavior_result,
                'is_high_threat': threat_score > 0.8,
                'event_type': event_data.get('type', 'unknown'),
                'source_ip': event_data.get('source_ip', 'unknown'),
                'destination_ip': event_data.get('destination_ip', 'unknown'),
                'recommendations': self._generate_recommendations(threat_score),
                'processing_time_ms': (datetime.now() - datetime.fromisoformat(
                    result['timestamp'] if 'timestamp' in result else datetime.now().isoformat()
                )).total_seconds() * 1000
            }
            
            # Update statistics
            if anomaly_result[0]:
                self.anomaly_count += 1
            if result['is_high_threat']:
                self.high_threat_count += 1
                
            # Store result in Redis
            await self._store_detection_result(result)
                
            logger.info(f"Event processed: {result['event_id']}, "
                       f"Threat Score: {threat_score:.3f}, "
                       f"Anomaly: {anomaly_result[0]}")
            
            return result
            
        except Exception as e:
            logger.error(f"Error processing event: {e}")
            return self._create_error_result(event_data, str(e))
    
    def _detect_anomalies(self, sequence: np.ndarray) -> Tuple[bool, float]:
        """Detect anomalies in sequence data"""
        try:
            anomalies, scores = self.anomaly_detector.detect(
                sequence.reshape(1, *sequence.shape)
            )
            return bool(anomalies[0]), float(scores[0])
        except Exception as e:
            logger.error(f"Anomaly detection error: {e}")
            return False, 0.0
    
    def _analyze_behavior(self, event_data: Dict[str, Any]) -> float:
        """Analyze behavioral patterns"""
        try:
            user_id = event_data.get('user_id', event_data.get('source_ip', 'default'))
            user_activities = self._get_user_activities(user_id)
            
            # Add current event to activities
            current_activity = self._event_to_activity(event_data)
            user_activities.append(current_activity)
            
            return self.behavioral_analyzer.analyze(user_activities, user_id)
        except Exception as e:
            logger.error(f"Behavior analysis error: {e}")
            return 0.0
    
    def _event_to_dataframe(self, event_data: Dict[str, Any]) -> pd.DataFrame:
        """Convert event data to DataFrame format"""
        # Map event data to expected feature columns
        df_data = {}
        
        # Numerical features mapping
        numerical_mapping = {
            'duration': 'duration',
            'src_bytes': 'src_bytes', 
            'dst_bytes': 'dst_bytes',
            'packet_count': 'count',
            'service_count': 'srv_count'
        }
        
        for event_key, feature_key in numerical_mapping.items():
            df_data[feature_key] = [event_data.get(event_key, 0)]
        
        # Categorical features mapping  
        categorical_mapping = {
            'protocol': 'protocol_type',
            'service': 'service',
            'flags': 'flag'
        }
        
        for event_key, feature_key in categorical_mapping.items():
            df_data[feature_key] = [event_data.get(event_key, 'unknown')]
        
        # Fill missing features with defaults
        expected_features = self.preprocessor._get_numerical_features() + self.preprocessor._get_categorical_features()
        for feature in expected_features:
            if feature not in df_data:
                if feature in self.preprocessor._get_numerical_features():
                    df_data[feature] = [0]
                else:
                    df_data[feature] = ['unknown']
        
        return pd.DataFrame(df_data)
    
    def _create_sequence(self, features: np.ndarray) -> Optional[np.ndarray]:
        """Create sequence from features"""
        try:
            sequences = self.preprocessor.create_sequences(features)
            return sequences[0] if len(sequences) > 0 else None
        except Exception as e:
            logger.error(f"Error creating sequence: {e}")
            return None
    
    def _get_user_activities(self, user_id: str) -> List[Dict[str, Any]]:
        """Get user activities from Redis"""
        try:
            activities = self.redis_client.get(f"user_activities:{user_id}")
            return activities if activities else []
        except Exception as e:
            logger.error(f"Error getting user activities: {e}")
            return []
    
    def _event_to_activity(self, event_data: Dict[str, Any]) -> Dict[str, Any]:
        """Convert event to activity format for behavioral analysis"""
        return {
            'timestamp': event_data.get('timestamp', datetime.now().isoformat()),
            'login_hour': datetime.now().hour,
            'resources_accessed': 1,
            'data_transfer_size': event_data.get('src_bytes', 0) + event_data.get('dst_bytes', 0),
            'request_frequency': 1,
            'session_duration': event_data.get('duration', 0),
            'failed_attempts': event_data.get('failed_logins', 0),
            'unique_ports': 1,
            'geographical_variance': 0,
            'protocol_diversity': 1
        }
    
    def _generate_recommendations(self, threat_score: float) -> List[str]:
        """Generate security recommendations based on threat score"""
        recommendations = []
        
        if threat_score > 0.9:
            recommendations.extend([
                "Immediate isolation recommended",
                "Full system scan required",
                "Notify security team immediately",
                "Block source IP temporarily"
            ])
        elif threat_score > 0.7:
            recommendations.extend([
                "Enhanced monitoring recommended",
                "Review user permissions",
                "Schedule security audit",
                "Check related events"
            ])
        elif threat_score > 0.5:
            recommendations.extend([
                "Continue monitoring",
                "Log additional details",
                "Update threat intelligence"
            ])
        else:
            recommendations.append("Continue normal monitoring")
        
        return recommendations
    
    async def _store_detection_result(self, result: Dict[str, Any]) -> None:
        """Store detection result in Redis"""
        try:
            # Store recent results
            await self.redis_client.lpush('recent_detections', result)
            await self.redis_client.ltrim('recent_detections', 0, 999)  # Keep last 1000
            
            # Store high threat results separately
            if result['is_high_threat']:
                await self.redis_client.lpush('high_threat_detections', result)
                await self.redis_client.ltrim('high_threat_detections', 0, 499)  # Keep last 500
                
        except Exception as e:
            logger.error(f"Error storing detection result: {e}")
    
    def _create_error_result(self, event_data: Dict[str, Any], error: str) -> Dict[str, Any]:
        """Create error result for failed processing"""
        return {
            'timestamp': datetime.now().isoformat(),
            'event_id': event_data.get('id', 'unknown'),
            'threat_score': 0.0,
            'anomaly_detected': False,
            'anomaly_score': 0.0,
            'behavior_score': 0.0,
            'is_high_threat': False,
            'recommendations': ["Processing error occurred"],
            'error': error,
            'event_type': event_data.get('type', 'unknown')
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get processing statistics"""
        uptime = datetime.now() - self.start_time
        
        return {
            'processed_count': self.processed_count,
            'anomaly_count': self.anomaly_count,
            'high_threat_count': self.high_threat_count,
            'anomaly_rate': self.anomaly_count / max(self.processed_count, 1),
            'high_threat_rate': self.high_threat_count / max(self.processed_count, 1),
            'uptime_seconds': uptime.total_seconds(),
            'events_per_second': self.processed_count / max(uptime.total_seconds(), 1),
            'start_time': self.start_time.isoformat()
        }
    
    def shutdown(self) -> None:
        """Shutdown the detection engine"""
        self.executor.shutdown(wait=True)
        logger.info("Detection engine shutdown completed")