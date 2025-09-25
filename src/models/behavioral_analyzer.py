from sklearn.ensemble import IsolationForest
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler
import numpy as np
import pandas as pd
from typing import Dict, List, Any, Optional
import logging
from datetime import datetime, timedelta
import joblib

logger = logging.getLogger(__name__)

class BehavioralAnalyzer:
    def __init__(self, contamination: float = 0.1, window_size: int = 100):
        self.isolation_forest = IsolationForest(
            contamination=contamination,
            random_state=42,
            n_estimators=100
        )
        self.dbscan = DBSCAN(eps=0.5, min_samples=5)
        self.scaler = StandardScaler()
        self.behavior_profiles = {}
        self.user_history = {}
        self.window_size = window_size
        self.is_fitted = False
        
    def fit(self, normal_behavior_data: List[Dict[str, Any]]) -> None:
        """Fit the behavioral analyzer on normal behavior data"""
        try:
            if not normal_behavior_data:
                raise ValueError("No data provided for fitting")
                
            features = self._extract_features(normal_behavior_data)
            
            if len(features) == 0:
                raise ValueError("No features extracted from data")
                
            # Scale features
            features_scaled = self.scaler.fit_transform(features)
            
            # Fit isolation forest
            self.isolation_forest.fit(features_scaled)
            
            # Cluster normal behaviors for profiling
            normal_predictions = self.isolation_forest.predict(features_scaled)
            normal_data = features_scaled[normal_predictions == 1]
            
            if len(normal_data) > 0:
                clusters = self.dbscan.fit_predict(normal_data)
                self._create_behavior_profiles(clusters, normal_data)
                
            self.is_fitted = True
            logger.info("Behavioral analyzer fitted successfully")
            
        except Exception as e:
            logger.error(f"Error fitting behavioral analyzer: {e}")
            raise
    
    def analyze(self, user_activities: List[Dict[str, Any]], user_id: str = "default") -> float:
        """Analyze user behavior and return anomaly score"""
        if not self.is_fitted:
            raise ValueError("Behavioral analyzer must be fitted before analysis")
            
        try:
            # Update user history
            self._update_user_history(user_id, user_activities)
            
            # Get recent activities for analysis
            recent_activities = self._get_recent_activities(user_id, self.window_size)
            
            if not recent_activities:
                return 0.0  # No data to analyze
                
            features = self._extract_features(recent_activities)
            features_scaled = self.scaler.transform(features)
            
            # Get anomaly scores (negative scores are more anomalous)
            anomaly_scores = self.isolation_forest.decision_function(features_scaled)
            
            # Convert to 0-1 scale where 1 is most anomalous
            normalized_scores = 1 - (anomaly_scores - anomaly_scores.min()) / (anomaly_scores.max() - anomaly_scores.min())
            
            # Return maximum anomaly score in the window
            max_anomaly_score = float(np.max(normalized_scores))
            
            return max_anomaly_score
            
        except Exception as e:
            logger.error(f"Error analyzing behavior: {e}")
            return 0.0
    
    def _extract_features(self, activities: List[Dict[str, Any]]) -> np.ndarray:
        """Extract behavioral features from activity logs"""
        features = []
        
        for activity in activities:
            feature_vector = [
                activity.get('login_hour', 0),
                activity.get('resources_accessed', 0),
                activity.get('data_transfer_size', 0),
                activity.get('request_frequency', 0),
                activity.get('session_duration', 0),
                activity.get('failed_attempts', 0),
                activity.get('unique_ports', 0),
                activity.get('geographical_variance', 0),
                activity.get('protocol_diversity', 0),
                activity.get('time_between_requests', 0)
            ]
            features.append(feature_vector)
            
        return np.array(features)
    
    def _create_behavior_profiles(self, clusters: np.ndarray, data: np.ndarray) -> None:
        """Create behavior profiles based on clustering"""
        for cluster_id in set(clusters):
            if cluster_id != -1:  # Ignore noise
                cluster_data = data[clusters == cluster_id]
                profile = {
                    'center': np.mean(cluster_data, axis=0).tolist(),
                    'variance': np.var(cluster_data, axis=0).tolist(),
                    'size': len(cluster_data),
                    'last_updated': datetime.now().isoformat()
                }
                self.behavior_profiles[cluster_id] = profile
                
        logger.info(f"Created {len(self.behavior_profiles)} behavior profiles")
    
    def _update_user_history(self, user_id: str, activities: List[Dict[str, Any]]) -> None:
        """Update user activity history"""
        if user_id not in self.user_history:
            self.user_history[user_id] = []
            
        self.user_history[user_id].extend(activities)
        
        # Keep only recent activities within window size
        if len(self.user_history[user_id]) > self.window_size * 2:
            self.user_history[user_id] = self.user_history[user_id][-self.window_size:]
    
    def _get_recent_activities(self, user_id: str, limit: int) -> List[Dict[str, Any]]:
        """Get recent activities for a user"""
        if user_id not in self.user_history:
            return []
            
        return self.user_history[user_id][-limit:]
    
    def get_behavior_profile(self, user_id: str) -> Dict[str, Any]:
        """Get behavior profile for a user"""
        if user_id not in self.user_history:
            return {'error': 'No data available for user'}
            
        recent_activities = self._get_recent_activities(user_id, 50)
        if not recent_activities:
            return {'error': 'Insufficient data for profiling'}
            
        features = self._extract_features(recent_activities)
        features_scaled = self.scaler.transform(features)
        
        profile = {
            'user_id': user_id,
            'activity_count': len(recent_activities),
            'feature_mean': np.mean(features_scaled, axis=0).tolist(),
            'feature_std': np.std(features_scaled, axis=0).tolist(),
            'last_activity': recent_activities[-1].get('timestamp', 'unknown'),
            'profile_created': datetime.now().isoformat()
        }
        
        return profile
    
    def save(self, filepath: str) -> None:
        """Save behavioral analyzer state"""
        state = {
            'isolation_forest': self.isolation_forest,
            'scaler': self.scaler,
            'behavior_profiles': self.behavior_profiles,
            'window_size': self.window_size,
            'is_fitted': self.is_fitted
        }
        joblib.dump(state, filepath)
        logger.info(f"Behavioral analyzer saved to {filepath}")
    
    def load(self, filepath: str) -> None:
        """Load behavioral analyzer state"""
        state = joblib.load(filepath)
        self.isolation_forest = state['isolation_forest']
        self.scaler = state['scaler']
        self.behavior_profiles = state['behavior_profiles']
        self.window_size = state['window_size']
        self.is_fitted = state['is_fitted']
        logger.info(f"Behavioral analyzer loaded from {filepath}")