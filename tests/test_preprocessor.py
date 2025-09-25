import pytest
import pandas as pd
import numpy as np
import tempfile

from src.data.preprocessor import SecurityDataPreprocessor

class TestSecurityDataPreprocessor:
    
    def test_initialization(self, preprocessor):
        """Test preprocessor initialization."""
        assert preprocessor.sequence_length == 10
        assert not preprocessor.is_fitted
    
    def test_fitting(self, preprocessor, sample_network_data):
        """Test preprocessor fitting."""
        preprocessor.fit(sample_network_data)
        assert preprocessor.is_fitted
    
    def test_transformation(self, preprocessor, sample_network_data):
        """Test data transformation."""
        preprocessor.fit(sample_network_data)
        features = preprocessor.transform(sample_network_data)
        
        assert features.shape[0] == len(sample_network_data)
        assert features.ndim == 2
    
    def test_sequence_creation(self, preprocessor, sample_network_data):
        """Test sequence creation."""
        preprocessor.fit(sample_network_data)
        features = preprocessor.transform(sample_network_data)
        sequences = preprocessor.create_sequences(features)
        
        assert sequences.ndim == 3
        assert sequences.shape[1] == preprocessor.sequence_length
        assert sequences.shape[0] <= len(sample_network_data)
    
    def test_insufficient_data(self, preprocessor):
        """Test handling of insufficient data."""
        # Create very small dataset
        small_data = pd.DataFrame({
            'duration': [1, 2],
            'src_bytes': [100, 200],
            'dst_bytes': [50, 150],
            'protocol_type': ['tcp', 'udp']
        })
        
        preprocessor.fit(small_data)
        features = preprocessor.transform(small_data)
        sequences = preprocessor.create_sequences(features)
        
        # Should handle padding for insufficient data
        assert sequences.shape[0] > 0
    
    def test_saving_loading(self, preprocessor, sample_network_data):
        """Test preprocessor saving and loading."""
        preprocessor.fit(sample_network_data)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = os.path.join(temp_dir, "preprocessor.joblib")
            preprocessor.save(filepath)
            assert os.path.exists(filepath)
            
            # Create new preprocessor and load
            new_preprocessor = SecurityDataPreprocessor(sequence_length=10)
            new_preprocessor.load(filepath)
            
            assert new_preprocessor.is_fitted
            # Test that loaded preprocessor works
            features = new_preprocessor.transform(sample_network_data)
            assert features.shape[0] == len(sample_network_data)
    
    def test_error_handling(self, preprocessor, sample_network_data):
        """Test error handling."""
        # Should raise error when transforming without fitting
        with pytest.raises(ValueError, match="must be fitted"):
            preprocessor.transform(sample_network_data)
        
        # Test with missing columns
        preprocessor.fit(sample_network_data)
        incomplete_data = sample_network_data.drop(columns=['duration'])
        # Should handle missing columns gracefully
        features = preprocessor.transform(incomplete_data)
        assert features.shape[0] == len(incomplete_data)