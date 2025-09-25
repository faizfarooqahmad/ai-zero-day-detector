import ipaddress
import math
import re
from datetime import datetime
from typing import Any, Dict, List, Optional
import hashlib
import json
import logging

logger = logging.getLogger(__name__)

def format_timestamp(timestamp: Any, format_str: str = "%Y-%m-%d %H:%M:%S") -> str:
    """Format timestamp to readable string."""
    try:
        if isinstance(timestamp, str):
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        elif isinstance(timestamp, (int, float)):
            dt = datetime.fromtimestamp(timestamp)
        else:
            dt = timestamp
            
        return dt.strftime(format_str)
    except Exception as e:
        logger.warning(f"Error formatting timestamp: {e}")
        return str(timestamp)

def validate_ip(ip_address: str) -> bool:
    """Validate IP address format."""
    try:
        ipaddress.ip_address(ip_address)
        return True
    except ValueError:
        return False

def calculate_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    
    # Count frequency of each character
    freq_dict = {}
    for char in data:
        freq_dict[char] = freq_dict.get(char, 0) + 1
    
    # Calculate entropy
    entropy = 0.0
    data_len = len(data)
    
    for count in freq_dict.values():
        probability = count / data_len
        entropy -= probability * math.log2(probability)
    
    return entropy

def generate_event_id(event_data: Dict[str, Any]) -> str:
    """Generate unique event ID from event data."""
    try:
        # Create a stable string representation
        event_str = json.dumps(event_data, sort_keys=True)
        # Generate MD5 hash
        return hashlib.md5(event_str.encode()).hexdigest()[:16]
    except Exception as e:
        logger.error(f"Error generating event ID: {e}")
        return str(int(datetime.now().timestamp()))

def sanitize_filename(filename: str) -> str:
    """Sanitize filename by removing invalid characters."""
    return re.sub(r'[<>:"/\\|?*]', '_', filename)

def deep_merge(dict1: Dict, dict2: Dict) -> Dict:
    """Deep merge two dictionaries."""
    result = dict1.copy()
    
    for key, value in dict2.items():
        if (key in result and isinstance(result[key], dict) 
            and isinstance(value, dict)):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    
    return result

def size_to_readable(size_bytes: int) -> str:
    """Convert bytes to human readable format."""
    if size_bytes == 0:
        return "0B"
    
    size_names = ["B", "KB", "MB", "GB", "TB"]
    i = 0
    while size_bytes >= 1024 and i < len(size_names) - 1:
        size_bytes /= 1024.0
        i += 1
    
    return f"{size_bytes:.2f} {size_names[i]}"

def is_valid_json(data: str) -> bool:
    """Check if string is valid JSON."""
    try:
        json.loads(data)
        return True
    except (json.JSONDecodeError, TypeError):
        return False

def retry_on_exception(max_retries: int = 3, delay: float = 1.0):
    """Decorator for retrying functions on exception."""
    def decorator(func):
        def wrapper(*args, **kwargs):
            last_exception = None
            for attempt in range(max_retries):
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    last_exception = e
                    logger.warning(f"Attempt {attempt + 1} failed: {e}")
                    if attempt < max_retries - 1:
                        import time
                        time.sleep(delay * (2 ** attempt))  # Exponential backoff
            raise last_exception
        return wrapper
    return decorator

class Timer:
    """Context manager for timing code execution."""
    
    def __init__(self, name: str = "Operation"):
        self.name = name
        self.start_time = None
        
    def __enter__(self):
        self.start_time = datetime.now()
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        end_time = datetime.now()
        duration = (end_time - self.start_time).total_seconds()
        logger.info(f"{self.name} completed in {duration:.3f} seconds")
        
    def get_elapsed(self) -> float:
        """Get elapsed time in seconds."""
        if self.start_time:
            return (datetime.now() - self.start_time).total_seconds()
        return 0.0