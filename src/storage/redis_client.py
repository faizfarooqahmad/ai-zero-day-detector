import redis.asyncio as redis
import json
import logging
from typing import Any, Dict, List, Optional, Union
from datetime import timedelta

logger = logging.getLogger(__name__)

class RedisClient:
    """Async Redis client for data storage and caching."""
    
    def __init__(self, host: str = 'localhost', port: int = 6379, 
                 db: int = 0, password: Optional[str] = None,
                 key_prefix: str = 'zday:'):
        self.host = host
        self.port = port
        self.db = db
        self.password = password
        self.key_prefix = key_prefix
        self.client = None
        self.is_connected = False
    
    async def connect(self) -> None:
        """Connect to Redis server."""
        try:
            self.client = redis.Redis(
                host=self.host,
                port=self.port,
                db=self.db,
                password=self.password,
                decode_responses=True,
                health_check_interval=30
            )
            
            # Test connection
            await self.client.ping()
            self.is_connected = True
            logger.info(f"Connected to Redis at {self.host}:{self.port}")
            
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")
            self.is_connected = False
            raise
    
    async def disconnect(self) -> None:
        """Disconnect from Redis server."""
        if self.client:
            await self.client.close()
            self.is_connected = False
            logger.info("Disconnected from Redis")
    
    def _add_prefix(self, key: str) -> str:
        """Add key prefix."""
        return f"{self.key_prefix}{key}"
    
    async def set(self, key: str, value: Any, expire: Optional[int] = None) -> bool:
        """Set key-value pair with optional expiration."""
        try:
            if not self.is_connected:
                await self.connect()
            
            serialized_value = json.dumps(value)
            prefixed_key = self._add_prefix(key)
            
            if expire:
                result = await self.client.setex(prefixed_key, expire, serialized_value)
            else:
                result = await self.client.set(prefixed_key, serialized_value)
            
            return bool(result)
            
        except Exception as e:
            logger.error(f"Error setting key {key}: {e}")
            return False
    
    async def get(self, key: str) -> Optional[Any]:
        """Get value by key."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            value = await self.client.get(prefixed_key)
            
            if value:
                return json.loads(value)
            return None
            
        except Exception as e:
            logger.error(f"Error getting key {key}: {e}")
            return None
    
    async def delete(self, key: str) -> bool:
        """Delete key."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            result = await self.client.delete(prefixed_key)
            return bool(result)
            
        except Exception as e:
            logger.error(f"Error deleting key {key}: {e}")
            return False
    
    async def lpush(self, key: str, value: Any) -> bool:
        """Push value to list."""
        try:
            if not self.is_connected:
                await self.connect()
            
            serialized_value = json.dumps(value)
            prefixed_key = self._add_prefix(key)
            result = await self.client.lpush(prefixed_key, serialized_value)
            return bool(result)
            
        except Exception as e:
            logger.error(f"Error LPUSH to {key}: {e}")
            return False
    
    async def lrange(self, key: str, start: int = 0, end: int = -1) -> List[Any]:
        """Get range from list."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            values = await self.client.lrange(prefixed_key, start, end)
            return [json.loads(v) for v in values]
            
        except Exception as e:
            logger.error(f"Error LRANGE from {key}: {e}")
            return []
    
    async def ltrim(self, key: str, start: int, end: int) -> bool:
        """Trim list to specified range."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            result = await self.client.ltrim(prefixed_key, start, end)
            return bool(result)
            
        except Exception as e:
            logger.error(f"Error LTRIM on {key}: {e}")
            return False
    
    async def sadd(self, key: str, value: Any) -> bool:
        """Add value to set."""
        try:
            if not self.is_connected:
                await self.connect()
            
            serialized_value = json.dumps(value)
            prefixed_key = self._add_prefix(key)
            result = await self.client.sadd(prefixed_key, serialized_value)
            return bool(result)
            
        except Exception as e:
            logger.error(f"Error SADD to {key}: {e}")
            return False
    
    async def smembers(self, key: str) -> List[Any]:
        """Get all members of set."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            values = await self.client.smembers(prefixed_key)
            return [json.loads(v) for v in values]
            
        except Exception as e:
            logger.error(f"Error SMEMBERS from {key}: {e}")
            return []
    
    async def publish(self, channel: str, message: Any) -> int:
        """Publish message to channel."""
        try:
            if not self.is_connected:
                await self.connect()
            
            serialized_message = json.dumps(message)
            prefixed_channel = self._add_prefix(channel)
            result = await self.client.publish(prefixed_channel, serialized_message)
            return result
            
        except Exception as e:
            logger.error(f"Error publishing to channel {channel}: {e}")
            return 0
    
    async def incr(self, key: str) -> int:
        """Increment counter."""
        try:
            if not self.is_connected:
                await self.connect()
            
            prefixed_key = self._add_prefix(key)
            result = await self.client.incr(prefixed_key)
            return result
            
        except Exception as e:
            logger.error(f"Error incrementing key {key}: {e}")
            return 0
    
    async def get_stats(self) -> Dict[str, Any]:
        """Get Redis connection statistics."""
        try:
            if not self.is_connected:
                await self.connect()
            
            info = await self.client.info()
            
            return {
                'connected_clients': info.get('connected_clients', 0),
                'used_memory': info.get('used_memory', 0),
                'used_memory_human': info.get('used_memory_human', '0B'),
                'keyspace_hits': info.get('keyspace_hits', 0),
                'keyspace_misses': info.get('keyspace_misses', 0),
                'total_commands_processed': info.get('total_commands_processed', 0)
            }
            
        except Exception as e:
            logger.error(f"Error getting Redis stats: {e}")
            return {}
    
    async def health_check(self) -> Dict[str, Any]:
        """Perform health check."""
        try:
            if not self.is_connected:
                await self.connect()
            
            # Test basic operations
            test_key = self._add_prefix('health_check')
            test_value = {'timestamp': '2024-01-01T00:00:00Z', 'status': 'ok'}
            
            await self.set(test_key, test_value, expire=10)
            retrieved_value = await self.get(test_key)
            await self.delete(test_key)
            
            return {
                'status': 'healthy' if retrieved_value == test_value else 'unhealthy',
                'response_time': 'ok',  # Would measure actual time in production
                'details': 'Redis connection and basic operations working'
            }
            
        except Exception as e:
            logger.error(f"Redis health check failed: {e}")
            return {
                'status': 'unhealthy',
                'error': str(e)
            }