import pytest
import asyncio
import pandas as pd
import numpy as np
from unittest.mock import Mock, AsyncMock

from src.data.preprocessor import SecurityDataPreprocessor
from src.models.anomaly_detector import LSTMAutoencoder
from src.models.behavioral_analyzer import BehavioralAnalyzer
from src.detection.threat_scorer import ThreatScorer
from src.storage.redis_client import RedisClient

@pytest.fixture
def sample_network_data():
    """Generate sample network data for testing."""
    np.random.seed(42)
    data = {
        'duration': np.random.exponential(10, 100),
        'protocol_type': np.random.choice(['tcp', 'udp', 'icmp'], 100),
        'service': np.random.choice(['http', 'ftp', 'smtp', 'ssh'], 100),
        'flag': np.random.choice(['SF', 'S0', 'REJ', 'RSTO'], 100),
        'src_bytes': np.random.lognormal(5, 2, 100),
        'dst_bytes': np.random.lognormal(6, 2, 100),
        'wrong_fragment': np.random.poisson(0.1, 100),
        'urgent': np.random.poisson(0.01, 100),
    }
    return pd.DataFrame(data)

@pytest.fixture
def preprocessor():
    """Create a preprocessor instance for testing."""
    return SecurityDataPreprocessor(sequence_length=10)

@pytest.fixture
def anomaly_detector():
    """Create an anomaly detector instance for testing."""
    return LSTMAutoencoder(sequence_length=10, feature_dim=5)

@pytest.fixture
def behavioral_analyzer():
    """Create a behavioral analyzer instance for testing."""
    return BehavioralAnalyzer()

@pytest.fixture
def threat_scorer():
    """Create a threat scorer instance for testing."""
    return ThreatScorer()

@pytest.fixture
def mock_redis_client():
    """Create a mock Redis client for testing."""
    redis_mock = AsyncMock(spec=RedisClient)
    redis_mock.is_connected = True
    redis_mock.get.return_value = None
    redis_mock.set.return_value = True
    redis_mock.lpush.return_value = True
    redis_mock.lrange.return_value = []
    return redis_mock

@pytest.fixture
def sample_event_data():
    """Generate sample event data for testing."""
    return {
        'id': 'test_event_123',
        'type': 'network_connection',
        'source_ip': '192.168.1.100',
        'destination_ip': '10.0.0.1',
        'timestamp': '2024-01-01T12:00:00Z',
        'duration': 10,
        'src_bytes': 100,
        'dst_bytes': 200,
        'protocol': 'tcp',
        'service': 'http'
    }

@pytest.fixture(scope="session")
def event_loop():
    """Create event loop for async tests."""
    loop = asyncio.get_event_loop()
    yield loop
    loop.close()