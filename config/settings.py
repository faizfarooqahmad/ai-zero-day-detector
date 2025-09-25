import os
from dataclasses import dataclass
from typing import Optional

@dataclass
class KafkaConfig:
    BROKERS: str = os.getenv('KAFKA_BROKERS', 'localhost:9092')
    SECURITY_TOPIC: str = os.getenv('KAFKA_SECURITY_TOPIC', 'security-events')
    ALERTS_TOPIC: str = os.getenv('KAFKA_ALERTS_TOPIC', 'security-alerts')
    GROUP_ID: str = os.getenv('KAFKA_GROUP_ID', 'zday-detector-group')
    CLIENT_ID: str = os.getenv('KAFKA_CLIENT_ID', 'zday-detector')

@dataclass
class ModelConfig:
    SEQUENCE_LENGTH: int = int(os.getenv('SEQUENCE_LENGTH', '50'))
    FEATURE_DIM: int = int(os.getenv('FEATURE_DIM', '150'))
    ANOMALY_THRESHOLD: float = float(os.getenv('ANOMALY_THRESHOLD', '0.8'))
    BEHAVIOR_THRESHOLD: float = float(os.getenv('BEHAVIOR_THRESHOLD', '0.7'))
    MODEL_PATH: str = os.getenv('MODEL_PATH', './models/detector.h5')
    ENCODING_DIM: int = 32
    TRAINING_EPOCHS: int = 100

@dataclass
class RedisConfig:
    HOST: str = os.getenv('REDIS_HOST', 'localhost')
    PORT: int = int(os.getenv('REDIS_PORT', '6379'))
    DB: int = int(os.getenv('REDIS_DB', '0'))
    PASSWORD: Optional[str] = os.getenv('REDIS_PASSWORD')
    KEY_PREFIX: str = 'zday:'

@dataclass
class APIConfig:
    HOST: str = os.getenv('API_HOST', '0.0.0.0')
    PORT: int = int(os.getenv('API_PORT', '8000'))
    DEBUG: bool = os.getenv('DEBUG', 'false').lower() == 'true'
    WORKERS: int = int(os.getenv('API_WORKERS', '1'))
    CORS_ORIGINS: list = None
    
    def __post_init__(self):
        if self.CORS_ORIGINS is None:
            self.CORS_ORIGINS = ["http://localhost:8050", "http://127.0.0.1:8050"]

@dataclass
class LoggingConfig:
    LEVEL: str = os.getenv('LOG_LEVEL', 'INFO')
    FILE: str = os.getenv('LOG_FILE', 'logs/app.log')
    FORMAT: str = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    MAX_SIZE: int = 10485760  # 10MB
    BACKUP_COUNT: int = 5

@dataclass
class AppConfig:
    kafka: KafkaConfig = KafkaConfig()
    model: ModelConfig = ModelConfig()
    redis: RedisConfig = RedisConfig()
    api: APIConfig = APIConfig()
    logging: LoggingConfig = LoggingConfig()
    app_env: str = os.getenv('APP_ENV', 'development')

# Global configuration instance
config = AppConfig()