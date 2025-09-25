import pandas as pd
import numpy as np
import logging
from typing import Dict, Any, Tuple, List, Optional  # Added missing imports
from datetime import datetime
import os

from .anomaly_detector import LSTMAutoencoder
from .behavioral_analyzer import BehavioralAnalyzer
from ..data.preprocessor import SecurityDataPreprocessor
from ..data.database import DatabaseManager

logger = logging.getLogger(__name__)

class ModelTrainer:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.preprocessor = SecurityDataPreprocessor(
            sequence_length=config.get('sequence_length', 50)
        )
        self.anomaly_detector = None
        self.behavioral_analyzer = None
        self.database = DatabaseManager()
        
    def prepare_training_data(self, data_path: str) -> Tuple[np.ndarray, np.ndarray]:
        """Prepare training data from CSV file."""
        try:
            logger.info(f"Loading data from {data_path}")
            data = pd.read_csv(data_path)
            
            # Assume normal data (for unsupervised learning)
            normal_data = data  # Use all data for initial training
            
            logger.info(f"Loaded {len(normal_data)} samples")
            
            # Preprocess data
            logger.info("Preprocessing data...")
            self.preprocessor.fit(normal_data)
            features = self.preprocessor.transform(normal_data)
            
            # Create sequences
            sequences = self.preprocessor.create_sequences(features)
            logger.info(f"Created {len(sequences)} sequences")
            
            return sequences, features
            
        except Exception as e:
            logger.error(f"Error preparing training data: {e}")
            raise
    
    def train_anomaly_detector(self, sequences: np.ndarray) -> Dict[str, Any]:
        """Train the anomaly detection model."""
        try:
            logger.info("Training anomaly detector...")
            
            self.anomaly_detector = LSTMAutoencoder(
                sequence_length=self.config.get('sequence_length', 50),
                feature_dim=sequences.shape[2],
                encoding_dim=self.config.get('encoding_dim', 32)
            )
            
            training_stats = self.anomaly_detector.train(
                sequences,
                epochs=self.config.get('epochs', 100),
                batch_size=self.config.get('batch_size', 32),
                validation_split=0.1
            )
            
            logger.info("Anomaly detector training completed")
            return training_stats
            
        except Exception as e:
            logger.error(f"Error training anomaly detector: {e}")
            raise
    
    def train_behavioral_analyzer(self, normal_behavior_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Train the behavioral analyzer."""
        try:
            logger.info("Training behavioral analyzer...")
            
            self.behavioral_analyzer = BehavioralAnalyzer(
                contamination=self.config.get('contamination', 0.1),
                window_size=self.config.get('window_size', 100)
            )
            
            self.behavioral_analyzer.fit(normal_behavior_data)
            
            logger.info("Behavioral analyzer training completed")
            return {'status': 'success', 'profiles_created': len(self.behavioral_analyzer.behavior_profiles)}
            
        except Exception as e:
            logger.error(f"Error training behavioral analyzer: {e}")
            raise
    
    def evaluate_models(self, test_data: pd.DataFrame, test_labels: np.ndarray = None) -> Dict[str, Any]:
        """Evaluate model performance on test data."""
        try:
            logger.info("Evaluating models...")
            
            results = {}
            
            # Evaluate anomaly detector
            if self.anomaly_detector and self.anomaly_detector.is_trained:
                test_features = self.preprocessor.transform(test_data)
                test_sequences = self.preprocessor.create_sequences(test_features)
                
                anomaly_results = self.anomaly_detector.evaluate(test_sequences, test_labels)
                results['anomaly_detector'] = anomaly_results
                
                # Save evaluation results to database
                self._save_evaluation_results('anomaly_detector', anomaly_results)
            
            # Evaluate behavioral analyzer (simplified)
            if self.behavioral_analyzer and self.behavioral_analyzer.is_fitted:
                # This would require behavioral test data
                results['behavioral_analyzer'] = {'status': 'evaluation_pending'}
            
            logger.info("Model evaluation completed")
            return results
            
        except Exception as e:
            logger.error(f"Error evaluating models: {e}")
            return {'error': str(e)}
    
    def save_models(self, model_dir: str) -> None:
        """Save trained models to disk."""
        try:
            os.makedirs(model_dir, exist_ok=True)
            
            # Save anomaly detector
            if self.anomaly_detector:
                model_path = os.path.join(model_dir, 'anomaly_detector.h5')
                self.anomaly_detector.save_model(model_path)
            
            # Save behavioral analyzer
            if self.behavioral_analyzer:
                analyzer_path = os.path.join(model_dir, 'behavioral_analyzer.joblib')
                self.behavioral_analyzer.save(analyzer_path)
            
            # Save preprocessor
            preprocessor_path = os.path.join(model_dir, 'preprocessor.joblib')
            self.preprocessor.save(preprocessor_path)
            
            logger.info(f"Models saved to {model_dir}")
            
        except Exception as e:
            logger.error(f"Error saving models: {e}")
            raise
    
    def load_models(self, model_dir: str) -> None:
        """Load trained models from disk."""
        try:
            # Load preprocessor
            preprocessor_path = os.path.join(model_dir, 'preprocessor.joblib')
            if os.path.exists(preprocessor_path):
                self.preprocessor.load(preprocessor_path)
            
            # Load anomaly detector
            model_path = os.path.join(model_dir, 'anomaly_detector.h5')
            if os.path.exists(model_path):
                self.anomaly_detector = LSTMAutoencoder(
                    sequence_length=self.config.get('sequence_length', 50),
                    feature_dim=self.preprocessor._get_numerical_features().__len__() + 
                               self.preprocessor._get_categorical_features().__len__()
                )
                self.anomaly_detector.load_model(model_path)
            
            # Load behavioral analyzer
            analyzer_path = os.path.join(model_dir, 'behavioral_analyzer.joblib')
            if os.path.exists(analyzer_path):
                self.behavioral_analyzer = BehavioralAnalyzer()
                self.behavioral_analyzer.load(analyzer_path)
            
            logger.info(f"Models loaded from {model_dir}")
            
        except Exception as e:
            logger.error(f"Error loading models: {e}")
            raise
    
    def _save_evaluation_results(self, model_type: str, results: Dict[str, Any]) -> None:
        """Save evaluation results to database."""
        try:
            self.database.conn.execute('''
                INSERT INTO model_performance 
                (timestamp, model_type, accuracy, precision, recall, f1_score)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                model_type,
                results.get('accuracy', 0),
                results.get('precision', 0),
                results.get('recall', 0),
                results.get('f1_score', 0)
            ))
            self.database.conn.commit()
            
        except Exception as e:
            logger.error(f"Error saving evaluation results: {e}")