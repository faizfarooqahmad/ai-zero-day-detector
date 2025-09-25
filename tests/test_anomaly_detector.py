import pytest
import numpy as np
import tempfile
import os

from src.models.anomaly_detector import LSTMAutoencoder

class TestAnomalyDetector:
    
    def test_model_creation(self, anomaly_detector):
        """Test that model is created correctly."""
        assert anomaly_detector.model is not None
        assert anomaly_detector.sequence_length == 10
        assert anomaly_detector.feature_dim == 5
        assert not anomaly_detector.is_trained
    
    def test_training(self, anomaly_detector):
        """Test model training."""
        # Generate sample data
        normal_data = np.random.normal(0, 1, (100, 10, 5))
        
        # Train model
        history = anomaly_detector.train(normal_data, epochs=2)
        
        assert anomaly_detector.is_trained
        assert anomaly_detector.threshold is not None
        assert anomaly_detector.threshold > 0
        assert 'final_loss' in history
    
    def test_anomaly_detection(self, anomaly_detector):
        """Test anomaly detection."""
        # Train first
        normal_data = np.random.normal(0, 1, (100, 10, 5))
        anomaly_detector.train(normal_data, epochs=2)
        
        # Test on normal data
        test_data = np.random.normal(0, 1, (10, 10, 5))
        anomalies, scores = anomaly_detector.detect(test_data)
        
        assert len(anomalies) == 10
        assert len(scores) == 10
        assert anomalies.dtype == bool
        assert scores.dtype == np.float64
    
    def test_model_saving_loading(self, anomaly_detector):
        """Test model saving and loading."""
        # Train first
        normal_data = np.random.normal(0, 1, (50, 10, 5))
        anomaly_detector.train(normal_data, epochs=2)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = os.path.join(temp_dir, "test_model.h5")
            
            # Save model
            anomaly_detector.save_model(model_path)
            assert os.path.exists(model_path)
            assert os.path.exists(model_path.replace('.h5', '_config.npy'))
            
            # Create new detector and load model
            new_detector = LSTMAutoencoder(sequence_length=10, feature_dim=5)
            new_detector.load_model(model_path)
            
            assert new_detector.is_trained
            assert new_detector.threshold == anomaly_detector.threshold
            
            # Test that loaded model works
            test_data = np.random.normal(0, 1, (5, 10, 5))
            anomalies, scores = new_detector.detect(test_data)
            assert len(anomalies) == 5
    
    def test_error_handling(self, anomaly_detector):
        """Test error handling for untrained model."""
        # Should raise error when detecting without training
        test_data = np.random.normal(0, 1, (5, 10, 5))
        
        with pytest.raises(ValueError, match="must be trained"):
            anomaly_detector.detect(test_data)
        
        # Should raise error when saving untrained model
        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = os.path.join(temp_dir, "test_model.h5")
            with pytest.raises(ValueError, match="must be trained"):
                anomaly_detector.save_model(model_path)