"""
Configuration package for AI Zero-Day Attack Detection System.

Provides centralized configuration management with environment-aware loading.
"""

import os
import logging
from typing import Optional, Dict, Any

from .settings import config, AppConfig, KafkaConfig, ModelConfig, RedisConfig, APIConfig, LoggingConfig

# Set up logging
logger = logging.getLogger(__name__)

# Export main configuration instance and classes
__all__ = [
    'config',
    'AppConfig', 
    'KafkaConfig',
    'ModelConfig', 
    'RedisConfig', 
    'APIConfig',
    'LoggingConfig',
    'get_config',
    'reload_config',
    'validate_config'
]

# Package metadata
__version__ = '1.0.0'
__description__ = 'Centralized configuration management for zero-day detection system'

def get_config(environment: Optional[str] = None) -> AppConfig:
    """
    Get configuration for specific environment.
    
    Args:
        environment: Environment name (prod, dev, test). If None, uses current env.
    
    Returns:
        AppConfig: Configuration instance for the specified environment
    """
    if environment is None:
        environment = os.getenv('APP_ENV', 'development')
    
    # In a more complex setup, you might load different configs per environment
    if environment == 'production':
        return _get_production_config()
    elif environment == 'testing':
        return _get_testing_config()
    else:
        return config

def reload_config() -> AppConfig:
    """
    Reload configuration from environment variables.
    
    Returns:
        AppConfig: Reloaded configuration instance
    """
    logger.info("Reloading configuration from environment variables")
    
    # Recreate configuration with current environment
    global config
    config = AppConfig()
    return config

def validate_config() -> Dict[str, Any]:
    """
    Validate current configuration settings.
    
    Returns:
        Dict with validation results
    """
    validation_results = {
        'kafka': _validate_kafka_config(),
        'redis': _validate_redis_config(),
        'model': _validate_model_config(),
        'api': _validate_api_config(),
        'overall': True
    }
    
    # Check if all validations passed
    validation_results['overall'] = all(
        result['valid'] for result in validation_results.values() 
        if isinstance(result, dict) and 'valid' in result
    )
    
    return validation_results

def _get_production_config() -> AppConfig:
    """Get production-specific configuration."""
    prod_config = AppConfig()
    prod_config.api.DEBUG = False
    prod_config.logging.LEVEL = 'WARNING'
    return prod_config

def _get_testing_config() -> AppConfig:
    """Get testing-specific configuration."""
    test_config = AppConfig()
    test_config.api.DEBUG = True
    test_config.kafka.BROKERS = 'test-kafka:9092'
    test_config.redis.HOST = 'test-redis'
    return test_config

def _validate_kafka_config() -> Dict[str, Any]:
    """Validate Kafka configuration."""
    try:
        if not config.kafka.BROKERS:
            return {'valid': False, 'error': 'Kafka brokers not configured'}
        
        return {'valid': True, 'message': 'Kafka configuration valid'}
    except Exception as e:
        return {'valid': False, 'error': f'Kafka validation error: {str(e)}'}

def _validate_redis_config() -> Dict[str, Any]:
    """Validate Redis configuration."""
    try:
        if not config.redis.HOST:
            return {'valid': False, 'error': 'Redis host not configured'}
        
        return {'valid': True, 'message': 'Redis configuration valid'}
    except Exception as e:
        return {'valid': False, 'error': f'Redis validation error: {str(e)}'}

def _validate_model_config() -> Dict[str, Any]:
    """Validate model configuration."""
    try:
        if config.model.ANOMALY_THRESHOLD < 0 or config.model.ANOMALY_THRESHOLD > 1:
            return {'valid': False, 'error': 'Anomaly threshold must be between 0 and 1'}
        
        if config.model.SEQUENCE_LENGTH <= 0:
            return {'valid': False, 'error': 'Sequence length must be positive'}
            
        return {'valid': True, 'message': 'Model configuration valid'}
    except Exception as e:
        return {'valid': False, 'error': f'Model validation error: {str(e)}'}

def _validate_api_config() -> Dict[str, Any]:
    """Validate API configuration."""
    try:
        if config.api.PORT <= 0 or config.api.PORT > 65535:
            return {'valid': False, 'error': 'API port must be between 1 and 65535'}
            
        return {'valid': True, 'message': 'API configuration valid'}
    except Exception as e:
        return {'valid': False, 'error': f'API validation error: {str(e)}'}

# Initialize configuration on package import
logger.info("Configuration package initialized")