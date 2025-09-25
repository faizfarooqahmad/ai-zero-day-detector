"""
AI-Based Zero-Day Attack Detection System

A comprehensive machine learning system for detecting zero-day attacks 
using behavioral analysis and anomaly detection.
"""

__version__ = '1.0.0'
__author__ = 'Security AI Team'
__description__ = 'Zero-Day Attack Detection using AI and ML'

from .data import SecurityDataPreprocessor, DataCollector
from .models import LSTMAutoencoder, BehavioralAnalyzer
from .detection import RealTimeDetectionEngine, ThreatScorer
from .api import create_app

__all__ = [
    'SecurityDataPreprocessor',
    'DataCollector', 
    'LSTMAutoencoder',
    'BehavioralAnalyzer',
    'RealTimeDetectionEngine', 
    'ThreatScorer',
    'create_app'
]