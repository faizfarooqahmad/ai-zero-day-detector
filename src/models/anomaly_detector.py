import tensorflow as tf
from tensorflow.keras.models import Model
from tensorflow.keras.layers import LSTM, Dense, Input, RepeatVector, TimeDistributed, Dropout
from tensorflow.keras.optimizers import Adam
from tensorflow.keras.callbacks import EarlyStopping, ReduceLROnPlateau
import numpy as np
import logging
from typing import Tuple, Optional, Dict, Any
import os

logger = logging.getLogger(__name__)

class LSTMAutoencoder:
    def __init__(self, sequence_length: int, feature_dim: int, encoding_dim: int = 32):
        self.sequence_length = sequence_length
        self.feature_dim = feature_dim
        self.encoding_dim = encoding_dim
        self.model = self._build_model()
        self.threshold = None
        self.is_trained = False
        
    def _build_model(self) -> Model:
        """Build LSTM Autoencoder architecture"""
        inputs = Input(shape=(self.sequence_length, self.feature_dim))
        
        # Encoder
        encoded = LSTM(128, activation='relu', return_sequences=True)(inputs)
        encoded = Dropout(0.2)(encoded)
        encoded = LSTM(64, activation='relu', return_sequences=True)(encoded)
        encoded = Dropout(0.2)(encoded)
        encoded = LSTM(32, activation='relu', return_sequences=False)(encoded)
        encoded = Dropout(0.2)(encoded)
        encoded = Dense(self.encoding_dim, activation='relu')(encoded)
        
        # Decoder
        decoded = RepeatVector(self.sequence_length)(encoded)
        decoded = LSTM(32, activation='relu', return_sequences=True)(decoded)
        decoded = Dropout(0.2)(decoded)
        decoded = LSTM(64, activation='relu', return_sequences=True)(decoded)
        decoded = Dropout(0.2)(decoded)
        decoded = LSTM(128, activation='relu', return_sequences=True)(decoded)
        decoded = Dropout(0.2)(decoded)
        decoded = TimeDistributed(Dense(self.feature_dim))(decoded)
        
        autoencoder = Model(inputs, decoded)
        autoencoder.compile(
            optimizer=Adam(learning_rate=0.001), 
            loss='mse',
            metrics=['mae']
        )
        
        logger.info("LSTM Autoencoder model built successfully")
        return autoencoder
    
    def train(self, normal_data: np.ndarray, epochs: int = 100,
              batch_size: int = 32, validation_split: float = 0.1,
              patience: int = 10) -> Dict[str, Any]:
        """Train the autoencoder on normal data"""
        try:
            # Callbacks
            callbacks = [
                EarlyStopping(monitor='val_loss', patience=patience, restore_best_weights=True),
                ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=5)
            ]
            
            history = self.model.fit(
                normal_data, normal_data,
                epochs=epochs,
                batch_size=batch_size,
                validation_split=validation_split,
                shuffle=True,
                verbose=1,
                callbacks=callbacks
            )
            
            # Calculate reconstruction threshold
            reconstructions = self.model.predict(normal_data, verbose=0)
            mse = np.mean(np.power(normal_data - reconstructions, 2), axis=(1, 2))
            self.threshold = np.percentile(mse, 95)  # 95th percentile
            
            self.is_trained = True
            
            training_stats = {
                'final_loss': history.history['loss'][-1],
                'final_val_loss': history.history['val_loss'][-1],
                'threshold': float(self.threshold),
                'epochs_trained': len(history.history['loss'])
            }
            
            logger.info(f"Model trained successfully. Anomaly threshold: {self.threshold:.4f}")
            return training_stats
            
        except Exception as e:
            logger.error(f"Error training model: {e}")
            raise
    
    def detect(self, data: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """Detect anomalies in data"""
        if not self.is_trained:
            raise ValueError("Model must be trained before detection")
            
        try:
            reconstructions = self.model.predict(data, verbose=0)
            mse = np.mean(np.power(data - reconstructions, 2), axis=(1, 2))
            anomalies = mse > self.threshold
            
            return anomalies, mse
            
        except Exception as e:
            logger.error(f"Error during anomaly detection: {e}")
            return np.array([False] * len(data)), np.array([0.0] * len(data))
    
    def save_model(self, filepath: str) -> None:
        """Save model weights and configuration"""
        if not self.is_trained:
            raise ValueError("Model must be trained before saving")
            
        try:
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            
            # Save model
            self.model.save(filepath)
            
            # Save configuration
            config = {
                'threshold': self.threshold,
                'sequence_length': self.sequence_length,
                'feature_dim': self.feature_dim,
                'encoding_dim': self.encoding_dim
            }
            
            config_path = filepath.replace('.h5', '_config.npy')
            np.save(config_path, config)
            
            logger.info(f"Model saved to {filepath}")
            
        except Exception as e:
            logger.error(f"Error saving model: {e}")
            raise
    
    def load_model(self, filepath: str) -> None:
        """Load model weights and configuration"""
        try:
            if not os.path.exists(filepath):
                raise FileNotFoundError(f"Model file not found: {filepath}")
                
            # Load model
            self.model = tf.keras.models.load_model(filepath)
            
            # Load configuration
            config_path = filepath.replace('.h5', '_config.npy')
            if os.path.exists(config_path):
                config = np.load(config_path, allow_pickle=True).item()
                self.threshold = config['threshold']
                self.sequence_length = config['sequence_length']
                self.feature_dim = config['feature_dim']
                self.encoding_dim = config['encoding_dim']
            else:
                logger.warning("Configuration file not found, using default values")
                
            self.is_trained = True
            
            logger.info(f"Model loaded from {filepath}")
            
        except Exception as e:
            logger.error(f"Error loading model: {e}")
            raise
    
    def evaluate(self, test_data: np.ndarray, labels: Optional[np.ndarray] = None) -> Dict[str, float]:
        """Evaluate model performance"""
        try:
            anomalies, scores = self.detect(test_data)
            
            results = {
                'mean_reconstruction_error': float(np.mean(scores)),
                'anomaly_rate': float(np.mean(anomalies))
            }
            
            if labels is not None:
                from sklearn.metrics import precision_score, recall_score, f1_score
                
                precision = precision_score(labels, anomalies, zero_division=0)
                recall = recall_score(labels, anomalies, zero_division=0)
                f1 = f1_score(labels, anomalies, zero_division=0)
                
                results.update({
                    'precision': float(precision),
                    'recall': float(recall),
                    'f1_score': float(f1)
                })
            
            return results
            
        except Exception as e:
            logger.error(f"Error evaluating model: {e}")
            return {}