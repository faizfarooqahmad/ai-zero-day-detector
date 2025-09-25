import logging
import logging.config
import os
from typing import Optional, Dict, Any
import json
from datetime import datetime

class JSONFormatter(logging.Formatter):
    """Custom JSON formatter for structured logging."""
    
    def format(self, record: logging.LogRecord) -> str:
        """Format log record as JSON."""
        log_entry = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno
        }
        
        # Add exception info if present
        if record.exc_info:
            log_entry['exception'] = self.formatException(record.exc_info)
            
        # Add extra fields
        if hasattr(record, 'extra'):
            log_entry.update(record.extra)
            
        return json.dumps(log_entry)

def setup_logging(log_level: str = 'INFO', 
                 log_file: Optional[str] = None,
                 enable_json: bool = False) -> None:
    """Setup logging configuration."""
    
    log_level = getattr(logging, log_level.upper(), logging.INFO)
    
    # Basic configuration
    logging.basicConfig(
        level=log_level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s' if not enable_json else '',
        handlers=[]
    )
    
    # Create handlers
    handlers = []
    
    # Console handler
    console_handler = logging.StreamHandler()
    if enable_json:
        console_handler.setFormatter(JSONFormatter())
    else:
        console_handler.setFormatter(logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        ))
    handlers.append(console_handler)
    
    # File handler if specified
    if log_file:
        # Create log directory if it doesn't exist
        log_dir = os.path.dirname(log_file)
        if log_dir and not os.path.exists(log_dir):
            os.makedirs(log_dir)
            
        file_handler = logging.FileHandler(log_file)
        if enable_json:
            file_handler.setFormatter(JSONFormatter())
        else:
            file_handler.setFormatter(logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            ))
        handlers.append(file_handler)
    
    # Apply handlers to root logger
    root_logger = logging.getLogger()
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)
    
    for handler in handlers:
        root_logger.addHandler(handler)

def get_logger(name: str, extra: Optional[Dict[str, Any]] = None) -> logging.Logger:
    """Get logger with optional extra fields."""
    logger = logging.getLogger(name)
    
    if extra:
        # Create a filter to add extra fields
        class ExtraFieldsFilter(logging.Filter):
            def __init__(self, extra_fields):
                super().__init__()
                self.extra_fields = extra_fields
                
            def filter(self, record):
                for key, value in self.extra_fields.items():
                    setattr(record, key, value)
                return True
                
        # Add filter if not already present
        if not any(isinstance(f, ExtraFieldsFilter) for f in logger.filters):
            logger.addFilter(ExtraFieldsFilter(extra))
    
    return logger

class PerformanceLogger:
    """Logger for performance monitoring."""
    
    def __init__(self, name: str = "performance"):
        self.logger = get_logger(name)
        self.timers = {}
    
    def start_timer(self, operation: str) -> None:
        """Start timer for an operation."""
        self.timers[operation] = datetime.now()
    
    def stop_timer(self, operation: str, details: Dict[str, Any] = None) -> float:
        """Stop timer and log duration."""
        if operation not in self.timers:
            self.logger.warning(f"No timer found for operation: {operation}")
            return 0.0
            
        start_time = self.timers[operation]
        duration = (datetime.now() - start_time).total_seconds()
        
        log_data = {
            'operation': operation,
            'duration_seconds': duration,
            'timestamp': datetime.now().isoformat()
        }
        
        if details:
            log_data.update(details)
            
        self.logger.info(f"Performance: {operation} completed in {duration:.3f}s", 
                        extra=log_data)
        
        del self.timers[operation]
        return duration
    
    def log_metric(self, metric_name: str, value: float, tags: Dict[str, str] = None) -> None:
        """Log a performance metric."""
        log_data = {
            'metric': metric_name,
            'value': value,
            'timestamp': datetime.now().isoformat()
        }
        
        if tags:
            log_data['tags'] = tags
            
        self.logger.info(f"Metric: {metric_name} = {value}", extra=log_data)