import pytest
import numpy as np
import tempfile
import os
from datetime import datetime

from src.models.behavioral_analyzer import BehavioralAnalyzer

class TestBehavioralAnalyzer:
    
    def test_initialization(self, behavioral_analyzer):
        """Test behavioral analyzer initialization."""
        assert behavioral_analyzer.isolation_forest is not None
        assert behavioral_analyzer.dbscan is not None
        assert not behavioral_analyzer.is_fitted
    
    def test_fitting(self, behavioral_analyzer):
        """Test behavioral analyzer fitting."""
        # Generate sample behavioral data
        normal_behavior_data = [
            {
                'login_hour': 9,
                'resources_accessed': 10,
                'data_transfer_size': 1000,
                'request_frequency': 5,
                'session_duration': 3600,
                'failed_attempts': 0,
                'unique_ports': 3,
                'geographical_variance': 0,
                'protocol_diversity': 1,
                'timestamp': datetime.now().isoformat()
            }
            for _ in range(100)
        ]
        
        behavioral_analyzer.fit(normal_behavior_data)
        assert behavioral_analyzer.is_fitted
        assert len(behavioral_analyzer.behavior_profiles) > 0
    
    def test_behavior_analysis(self, behavioral_analyzer):
        """Test behavior analysis."""
        # First fit the model
        normal_behavior_data = [
            {
                'login_hour': 9,
                'resources_accessed': 10,
                'data_transfer_size': 1000,
                'request_frequency': 5,
                'session_duration': 3600,
                'failed_attempts': 0,
                'unique_ports': 3,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(50)
        ]
        
        behavioral_analyzer.fit(normal_behavior_data)
        
        # Test analysis with normal behavior
        normal_activities = [
            {
                'login_hour': 9,
                'resources_accessed': 8,
                'data_transfer_size': 800,
                'request_frequency': 4,
                'session_duration': 3000,
                'failed_attempts': 0,
                'unique_ports': 2,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
        ]
        
        score = behavioral_analyzer.analyze(normal_activities, "test_user")
        assert 0 <= score <= 1
        
        # Test analysis with anomalous behavior
        anomalous_activities = [
            {
                'login_hour': 3,  # Unusual hour
                'resources_accessed': 100,  # Excessive resources
                'data_transfer_size': 1000000,  # Large transfer
                'request_frequency': 100,  # High frequency
                'session_duration': 10,  # Very short session
                'failed_attempts': 10,  # Many failures
                'unique_ports': 50,  # Many ports
                'geographical_variance': 10,  # High variance
                'protocol_diversity': 5  # High diversity
            }
        ]
        
        anomalous_score = behavioral_analyzer.analyze(anomalous_activities, "test_user")
        assert 0 <= anomalous_score <= 1
        # Anomalous behavior should have higher score
        assert anomalous_score > score
    
    def test_behavior_profile(self, behavioral_analyzer):
        """Test behavior profile generation."""
        # Fit with some data first
        behavior_data = [
            {
                'login_hour': 9,
                'resources_accessed': 10,
                'data_transfer_size': 1000,
                'request_frequency': 5,
                'session_duration': 3600,
                'failed_attempts': 0,
                'unique_ports': 3,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(30)
        ]
        
        behavioral_analyzer.fit(behavior_data)
        
        # Add user activities
        user_activities = [
            {
                'login_hour': 9,
                'resources_accessed': 8,
                'data_transfer_size': 800,
                'request_frequency': 4,
                'session_duration': 3000,
                'failed_attempts': 0,
                'unique_ports': 2,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(10)
        ]
        
        # Analyze to populate user history
        behavioral_analyzer.analyze(user_activities, "test_user")
        
        # Get behavior profile
        profile = behavioral_analyzer.get_behavior_profile("test_user")
        
        assert 'user_id' in profile
        assert 'activity_count' in profile
        assert 'feature_mean' in profile
        assert profile['user_id'] == "test_user"
        assert profile['activity_count'] == 10
    
    def test_saving_loading(self, behavioral_analyzer):
        """Test saving and loading behavioral analyzer."""
        # Fit with some data first
        behavior_data = [
            {
                'login_hour': 9,
                'resources_accessed': 10,
                'data_transfer_size': 1000,
                'request_frequency': 5,
                'session_duration': 3600,
                'failed_attempts': 0,
                'unique_ports': 3,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(50)
        ]
        
        behavioral_analyzer.fit(behavior_data)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = os.path.join(temp_dir, "behavioral_analyzer.joblib")
            behavioral_analyzer.save(filepath)
            assert os.path.exists(filepath)
            
            # Create new analyzer and load
            new_analyzer = BehavioralAnalyzer()
            new_analyzer.load(filepath)
            
            assert new_analyzer.is_fitted
            assert len(new_analyzer.behavior_profiles) == len(behavioral_analyzer.behavior_profiles)
            
            # Test that loaded analyzer works
            test_activities = [{
                'login_hour': 9,
                'resources_accessed': 8,
                'data_transfer_size': 800,
                'request_frequency': 4,
                'session_duration': 3000,
                'failed_attempts': 0,
                'unique_ports': 2,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }]
            
            score = new_analyzer.analyze(test_activities, "test_user")
            assert 0 <= score <= 1
    
    def test_error_handling(self, behavioral_analyzer):
        """Test error handling."""
        # Should raise error when analyzing without fitting
        test_activities = [{
            'login_hour': 9,
            'resources_accessed': 8,
            'data_transfer_size': 800,
            'request_frequency': 4,
            'session_duration': 3000,
            'failed_attempts': 0,
            'unique_ports': 2,
            'geographical_variance': 0,
            'protocol_diversity': 1
        }]
        
        with pytest.raises(ValueError, match="must be fitted"):
            behavioral_analyzer.analyze(test_activities, "test_user")
        
        # Test with empty data
        with pytest.raises(ValueError, match="No data provided"):
            behavioral_analyzer.fit([])
    
    def test_user_history_management(self, behavioral_analyzer):
        """Test user history management."""
        # Fit first
        behavior_data = [
            {
                'login_hour': 9,
                'resources_accessed': 10,
                'data_transfer_size': 1000,
                'request_frequency': 5,
                'session_duration': 3600,
                'failed_attempts': 0,
                'unique_ports': 3,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(50)
        ]
        
        behavioral_analyzer.fit(behavior_data)
        
        # Add activities beyond window size
        many_activities = [
            {
                'login_hour': 9,
                'resources_accessed': 8,
                'data_transfer_size': 800,
                'request_frequency': 4,
                'session_duration': 3000,
                'failed_attempts': 0,
                'unique_ports': 2,
                'geographical_variance': 0,
                'protocol_diversity': 1
            }
            for _ in range(300)  # More than default window size (100)
        ]
        
        behavioral_analyzer.analyze(many_activities, "test_user")
        
        # Should only keep recent activities within window
        profile = behavioral_analyzer.get_behavior_profile("test_user")
        assert profile['activity_count'] <= behavioral_analyzer.window_size