"""
Detection engine for real-time zero-day attack detection.
"""

from .engine import RealTimeDetectionEngine
from .threat_scorer import ThreatScorer
from .kafka_consumer import KafkaEventConsumer

__all__ = ['RealTimeDetectionEngine', 'ThreatScorer', 'KafkaEventConsumer']