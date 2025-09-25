import pytest
import asyncio
import pandas as pd
import numpy as np
from unittest.mock import Mock, AsyncMock, patch

from src.detection.engine import RealTimeDetectionEngine
from src.detection.threat_scorer import ThreatScorer

class TestDetectionEngine:
    
    @pytest.fixture
    def mock_components(self):
        """Create mock components for testing."""
        preprocessor = Mock()
        preprocessor.transform.return_value = np.random.random((1, 10))
        preprocessor.create_sequences.return_value = np.random.random((1, 5, 10))
        preprocessor.is_fitted = True
        
        anomaly_detector = Mock()
        anomaly_detector.detect.return_value = (np.array([False]), np.array([0.1]))
        anomaly_detector.is_trained = True
        
        behavioral_analyzer = Mock()
        behavioral_analyzer.analyze.return_value = 0.2
        behavioral_analyzer.is_fitted = True
        
        threat_scorer = ThreatScorer()
        
        redis_client = AsyncMock()
        redis_client.get.return_value = []
        redis_client.lpush.return_value = True
        
        return preprocessor, anomaly_detector, behavioral_analyzer, threat_scorer, redis_client
    
    @pytest.fixture
    def detection_engine(self, mock_components):
        """Create detection engine with mock components."""
        preprocessor, anomaly_detector, behavioral_analyzer, threat_scorer, redis_client = mock_components
        
        engine = RealTimeDetectionEngine(
            preprocessor=preprocessor,
            anomaly_detector=anomaly_detector,
            behavioral_analyzer=behavioral_analyzer,
            threat_scorer=threat_scorer,
            redis_client=redis_client
        )
        
        return engine
    
    @pytest.mark.asyncio
    async def test_event_processing(self, detection_engine):
        """Test event processing."""
        event_data = {
            'id': 'test_event_123',
            'type': 'network_connection',
            'source_ip': '192.168.1.100',
            'destination_ip': '10.0.0.1',
            'timestamp': '2024-01-01T12:00:00Z',
            'duration': 10,
            'src_bytes': 100,
            'dst_bytes': 200,
            'protocol': 'tcp'
        }
        
        result = await detection_engine.process_event(event_data)
        
        assert 'event_id' in result
        assert 'threat_score' in result
        assert 'anomaly_detected' in result
        assert 'recommendations' in result
        assert 0 <= result['threat_score'] <= 1
        
        # Verify statistics were updated
        assert detection_engine.processed_count == 1
    
    @pytest.mark.asyncio
    async def test_high_threat_detection(self, mock_components):
        """Test high threat detection."""
        preprocessor, anomaly_detector, behavioral_analyzer, threat_scorer, redis_client = mock_components
        
        # Configure mocks for high threat scenario
        anomaly_detector.detect.return_value = (np.array([True]), np.array([0.9]))
        behavioral_analyzer.analyze.return_value = 0.8
        
        engine = RealTimeDetectionEngine(
            preprocessor=preprocessor,
            anomaly_detector=anomaly_detector,
            behavioral_analyzer=behavioral_analyzer,
            threat_scorer=threat_scorer,
            redis_client=redis_client
        )
        
        event_data = {
            'id': 'test_event_456',
            'type': 'suspicious_activity',
            'source_ip': '10.0.0.100',
            'destination_ip': '192.168.1.1',
            'timestamp': '2024-01-01T12:00:00Z',
            'duration': 1000,
            'src_bytes': 1000000,
            'dst_bytes': 500000,
            'protocol': 'udp'
        }
        
        result = await engine.process_event(event_data)
        
        assert result['is_high_threat'] is True
        assert result['threat_score'] > 0.7
        assert 'High threat' in str(result['recommendations'])
        
        # Verify high threat count was updated
        assert engine.high_threat_count == 1
    
    @pytest.mark.asyncio
    async def test_error_handling(self, detection_engine):
        """Test error handling during event processing."""
        # Mock component to raise exception
        detection_engine.preprocessor.transform.side_effect = Exception("Preprocessing failed")
        
        event_data = {
            'id': 'test_event_789',
            'type': 'network_connection',
            'source_ip': '192.168.1.100',
            'destination_ip': '10.0.0.1'
        }
        
        result = await detection_engine.process_event(event_data)
        
        # Should return error result instead of crashing
        assert 'error' in result
        assert result['threat_score'] == 0.0
        assert result['anomaly_detected'] is False
        
        # Statistics should still be updated
        assert detection_engine.processed_count == 1
    
    @pytest.mark.asyncio
    async def test_insufficient_data(self, mock_components):
        """Test handling of insufficient data for sequences."""
        preprocessor, anomaly_detector, behavioral_analyzer, threat_scorer, redis_client = mock_components
        
        # Mock preprocessor to return None for sequences (insufficient data)
        preprocessor.create_sequences.return_value = None
        
        engine = RealTimeDetectionEngine(
            preprocessor=preprocessor,
            anomaly_detector=anomaly_detector,
            behavioral_analyzer=behavioral_analyzer,
            threat_scorer=threat_scorer,
            redis_client=redis_client
        )
        
        event_data = {
            'id': 'test_event_999',
            'type': 'network_connection',
            'source_ip': '192.168.1.100',
            'destination_ip': '10.0.0.1'
        }
        
        result = await engine.process_event(event_data)
        
        # Should handle insufficient data gracefully
        assert 'error' in result
        assert 'Insufficient data' in result['error']
    
    def test_statistics_tracking(self, detection_engine):
        """Test statistics tracking."""
        # Initial statistics
        stats = detection_engine.get_statistics()
        assert stats['processed_count'] == 0
        assert stats['anomaly_count'] == 0
        assert stats['high_threat_count'] == 0
        assert stats['anomaly_rate'] == 0
        assert stats['high_threat_rate'] == 0
        assert stats['uptime_seconds'] > 0
        
        # Simulate some processing
        detection_engine.processed_count = 10
        detection_engine.anomaly_count = 2
        detection_engine.high_threat_count = 1
        
        stats = detection_engine.get_statistics()
        assert stats['processed_count'] == 10
        assert stats['anomaly_count'] == 2
        assert stats['high_threat_count'] == 1
        assert stats['anomaly_rate'] == 0.2
        assert stats['high_threat_rate'] == 0.1
    
    @pytest.mark.asyncio
    async def test_redis_storage(self, detection_engine):
        """Test Redis storage of detection results."""
        event_data = {
            'id': 'test_event_111',
            'type': 'network_connection',
            'source_ip': '192.168.1.100',
            'destination_ip': '10.0.0.1'
        }
        
        result = await detection_engine.process_event(event_data)
        
        # Verify Redis storage was called
        detection_engine.redis_client.lpush.assert_called()
        detection_engine.redis_client.ltrim.assert_called()
    
    def test_recommendation_generation(self, detection_engine):
        """Test threat recommendation generation."""
        # Test different threat levels
        low_threat_recommendations = detection_engine._generate_recommendations(0.3)
        medium_threat_recommendations = detection_engine._generate_recommendations(0.6)
        high_threat_recommendations = detection_engine._generate_recommendations(0.8)
        critical_threat_recommendations = detection_engine._generate_recommendations(0.95)
        
        assert len(low_threat_recommendations) > 0
        assert len(medium_threat_recommendations) > len(low_threat_recommendations)
        assert len(high_threat_recommendations) > len(medium_threat_recommendations)
        assert len(critical_threat_recommendations) > len(high_threat_recommendations)
        
        # Verify appropriate recommendations for critical threat
        assert any('Immediate isolation' in rec for rec in critical_threat_recommendations)
        assert any('Full system scan' in rec for rec in critical_threat_recommendations)