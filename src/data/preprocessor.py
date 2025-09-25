import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.feature_extraction import FeatureHasher
import joblib
from typing import Dict, Any, List, Optional
import logging

logger = logging.getLogger(__name__)

class SecurityDataPreprocessor:
    def __init__(self, sequence_length: int = 50):
        self.sequence_length = sequence_length
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_hasher = FeatureHasher(n_features=50, input_type='string')
        self.is_fitted = False
        
    def fit(self, normal_data: pd.DataFrame) -> None:
        """Fit preprocessor on normal data"""
        try:
            # Fit numerical scaler
            numerical_features = self._get_numerical_features()
            self.scaler.fit(normal_data[numerical_features].fillna(0))
            
            # Fit label encoders for categorical features
            categorical_features = self._get_categorical_features()
            for feature in categorical_features:
                if feature in normal_data.columns:
                    le = LabelEncoder()
                    le.fit(normal_data[feature].astype(str).fillna('unknown'))
                    self.label_encoders[feature] = le
                
            self.is_fitted = True
            logger.info("Preprocessor fitted successfully")
            
        except Exception as e:
            logger.error(f"Error fitting preprocessor: {e}")
            raise
            
    def transform(self, raw_data: pd.DataFrame) -> np.ndarray:
        """Transform raw data into features"""
        if not self.is_fitted:
            raise ValueError("Preprocessor must be fitted before transformation")
            
        try:
            # Process numerical features
            numerical_features = self._get_numerical_features()
            numerical_data = raw_data[numerical_features].fillna(0)
            numerical_scaled = self.scaler.transform(numerical_data)
            
            # Process categorical features
            categorical_features = self._get_categorical_features()
            categorical_encoded = []
            
            for feature in categorical_features:
                if feature in raw_data.columns and feature in self.label_encoders:
                    try:
                        encoded = self.label_encoders[feature].transform(
                            raw_data[feature].astype(str).fillna('unknown')
                        )
                        categorical_encoded.append(encoded.reshape(-1, 1))
                    except ValueError:
                        # Handle unseen categories
                        default_encoding = np.zeros(len(raw_data))
                        categorical_encoded.append(default_encoding.reshape(-1, 1))
            
            if categorical_encoded:
                categorical_combined = np.hstack(categorical_encoded)
                all_features = np.hstack([numerical_scaled, categorical_combined])
            else:
                all_features = numerical_scaled
                
            return all_features
            
        except Exception as e:
            logger.error(f"Error transforming data: {e}")
            raise
    
    def create_sequences(self, data: np.ndarray) -> np.ndarray:
        """Create sequences for time-series analysis"""
        if len(data) < self.sequence_length:
            # Pad sequence if insufficient data
            padding = np.zeros((self.sequence_length - len(data), data.shape[1]))
            data = np.vstack([padding, data])
            
        sequences = []
        for i in range(len(data) - self.sequence_length + 1):
            sequences.append(data[i:i + self.sequence_length])
        return np.array(sequences)
    
    def _get_numerical_features(self) -> List[str]:
        """Define numerical features for network data"""
        return [
            'duration', 'src_bytes', 'dst_bytes', 'wrong_fragment',
            'urgent', 'hot', 'num_failed_logins', 'num_compromised',
            'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'num_outbound_cmds',
            'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
            'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count',
            'dst_host_srv_count', 'dst_host_same_srv_rate',
            'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate',
            'dst_host_srv_serror_rate', 'dst_host_rerror_rate',
            'dst_host_srv_rerror_rate'
        ]
    
    def _get_categorical_features(self) -> List[str]:
        """Define categorical features for network data"""
        return ['protocol_type', 'service', 'flag']
    
    def save(self, filepath: str) -> None:
        """Save preprocessor state"""
        joblib.dump({
            'scaler': self.scaler,
            'label_encoders': self.label_encoders,
            'sequence_length': self.sequence_length,
            'is_fitted': self.is_fitted
        }, filepath)
        logger.info(f"Preprocessor saved to {filepath}")
    
    def load(self, filepath: str) -> None:
        """Load preprocessor state"""
        state = joblib.load(filepath)
        self.scaler = state['scaler']
        self.label_encoders = state['label_encoders']
        self.sequence_length = state['sequence_length']
        self.is_fitted = state['is_fitted']
        logger.info(f"Preprocessor loaded from {filepath}")