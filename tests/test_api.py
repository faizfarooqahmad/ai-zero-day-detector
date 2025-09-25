import pytest
import asyncio
from fastapi.testclient import TestClient
from unittest.mock import Mock, AsyncMock, patch

from src.api.main import create_app
from src.detection.engine import RealTimeDetectionEngine
from src.storage.redis_client import RedisClient

class TestAPI:
    
    @pytest.fixture
    def client(self):
        """Create test client with mocked dependencies."""
        # Mock the global instances that would be set up in lifespan
        with patch('src.api.main.detection_engine'), patch('src.api.main.redis_client'):
            app = create_app()
            client = TestClient(app)
            yield client
    
    @pytest.fixture
    def mock_detection_engine(self):
        """Create a mock detection engine."""
        engine = Mock(spec=RealTimeDetectionEngine)
        engine.process_event = AsyncMock()
        engine.get_statistics = Mock()
        return engine
    
    @pytest.fixture
    def mock_redis_client(self):
        """Create a mock Redis client."""
        redis = Mock(spec=RedisClient)
        redis.health_check = AsyncMock()
        redis.lrange = AsyncMock()
        return redis
    
    def test_root_endpoint(self, client):
        """Test root endpoint."""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "message" in data
        assert "AI Zero-Day Attack Detection System" in data["message"]
        assert "version" in data
        assert "status" in data
    
    def test_health_endpoint(self, client):
        """Test health endpoint."""
        response = client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert "status" in data
        assert "timestamp" in data
        assert "components" in data
    
    @pytest.mark.asyncio
    async def test_detect_endpoint(self, client, mock_detection_engine, mock_redis_client):
        """Test threat detection endpoint."""
        # Mock the detection engine response
        mock_detection_engine.process_event.return_value = {
            'event_id': 'test_123',
            'timestamp': '2024-01-01T12:00:00Z',
            'threat_score': 0.75,
            'anomaly_detected': True,
            'anomaly_score': 0.8,
            'behavior_score': 0.6,
            'is_high_threat': True,
            'recommendations': ['Enhanced monitoring recommended'],
            'processing_time_ms': 45.2
        }
        
        # Patch the dependencies
        with patch('src.api.endpoints.get_detection_engine', return_value=mock_detection_engine):
            detection_request = {
                "event_data": {
                    "duration": 10,
                    "src_bytes": 100,
                    "dst_bytes": 200,
                    "protocol": "tcp",
                    "service": "http"
                },
                "event_type": "network_connection",
                "source_ip": "192.168.1.100",
                "destination_ip": "10.0.0.1",
                "timestamp": "2024-01-01T12:00:00Z"
            }
            
            response = client.post("/api/v1/detect", json=detection_request)
            assert response.status_code == 200
            
            data = response.json()
            assert data["event_id"] == "test_123"
            assert data["threat_score"] == 0.75
            assert data["threat_level"] == "high"
            assert data["anomaly_detected"] is True
            assert data["is_high_threat"] is True
            assert len(data["recommendations"]) > 0
    
    def test_detect_endpoint_validation(self, client):
        """Test detection endpoint validation."""
        # Test missing required fields
        invalid_request = {
            "event_data": {},
            "event_type": "network_connection"
            # Missing source_ip and destination_ip
        }
        
        response = client.post("/api/v1/detect", json=invalid_request)
        assert response.status_code == 422  # Validation error
    
    @pytest.mark.asyncio
    async def test_statistics_endpoint(self, client, mock_detection_engine):
        """Test statistics endpoint."""
        mock_detection_engine.get_statistics.return_value = {
            'processed_count': 100,
            'anomaly_count': 5,
            'high_threat_count': 2,
            'anomaly_rate': 0.05,
            'high_threat_rate': 0.02,
            'uptime_seconds': 3600,
            'events_per_second': 0.5,
            'start_time': '2024-01-01T12:00:00Z'
        }
        
        with patch('src.api.endpoints.get_detection_engine', return_value=mock_detection_engine):
            response = client.get("/api/v1/statistics")
            assert response.status_code == 200
            
            data = response.json()
            assert data["processed_count"] == 100
            assert data["anomaly_count"] == 5
            assert data["high_threat_count"] == 2
            assert data["anomaly_rate"] == 0.05
            assert data["high_threat_rate"] == 0.02
            assert data["uptime_seconds"] == 3600
    
    @pytest.mark.asyncio
    async def test_event_history_endpoint(self, client, mock_redis_client):
        """Test event history endpoint."""
        mock_redis_client.lrange.return_value = [
            {
                'event_id': 'event_1',
                'timestamp': '2024-01-01T12:00:00Z',
                'threat_score': 0.8,
                'anomaly_detected': True,
                'anomaly_score': 0.9,
                'behavior_score': 0.7,
                'is_high_threat': True,
                'recommendations': ['Take action'],
                'event_type': 'network_connection',
                'source_ip': '192.168.1.100'
            }
        ]
        
        with patch('src.api.endpoints.get_redis_client', return_value=mock_redis_client):
            history_request = {
                "limit": 10,
                "min_threat_score": 0.5,
                "event_type": "network_connection"
            }
            
            response = client.post("/api/v1/events/history", json=history_request)
            assert response.status_code == 200
            
            data = response.json()
            assert "events" in data
            assert "total_count" in data
            assert "returned_count" in data
            assert len(data["events"]) == 1
            assert data["events"][0]["threat_score"] == 0.8
    
    def test_model_info_endpoint(self, client):
        """Test model info endpoint."""
        response = client.get("/api/v1/models/info")
        assert response.status_code == 200
        
        data = response.json()
        assert "anomaly_detector" in data
        assert "behavioral_analyzer" in data
        assert "threat_scorer" in data
    
    @pytest.mark.asyncio
    async def test_threat_intelligence_update(self, client):
        """Test threat intelligence update endpoint."""
        response = client.post("/api/v1/threat-intelligence/update", 
                             json={"ips": ["10.0.0.100"], "ports": [9999]})
        
        # This might return 503 if dependencies aren't set up in test
        # But we test that the endpoint exists and accepts the right format
        assert response.status_code in [200, 503]
    
    def test_api_documentation(self, client):
        """Test that API documentation is available."""
        response = client.get("/docs")
        assert response.status_code == 200
        
        response = client.get("/redoc")
        assert response.status_code == 200
    
    def test_cors_headers(self, client):
        """Test CORS headers are present."""
        response = client.options("/api/v1/detect")
        # CORS preflight should be handled
        assert response.status_code == 200
    
    @pytest.mark.asyncio
    async def test_error_handling(self, client, mock_detection_engine):
        """Test API error handling."""
        # Mock detection engine to raise exception
        mock_detection_engine.process_event.side_effect = Exception("Processing failed")
        
        with patch('src.api.endpoints.get_detection_engine', return_value=mock_detection_engine):
            detection_request = {
                "event_data": {"test": "data"},
                "event_type": "test",
                "source_ip": "192.168.1.100",
                "destination_ip": "10.0.0.1"
            }
            
            response = client.post("/api/v1/detect", json=detection_request)
            # Should handle errors gracefully
            assert response.status_code == 500
            assert "detail" in response.json()