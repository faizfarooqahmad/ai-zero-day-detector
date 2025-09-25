import asyncio
import json
import logging
from kafka import KafkaConsumer
from typing import Dict, Any, Callable, Optional
import threading

logger = logging.getLogger(__name__)

class KafkaEventConsumer:
    def __init__(self, 
                 bootstrap_servers: str,
                 topic: str,
                 group_id: str,
                 message_handler: Callable[[Dict[str, Any]], None]):
        
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self.group_id = group_id
        self.message_handler = message_handler
        self.consumer = None
        self.is_running = False
        self.consumer_thread = None
        
    async def start(self) -> None:
        """Start the Kafka consumer"""
        try:
            self.consumer = KafkaConsumer(
                self.topic,
                bootstrap_servers=self.bootstrap_servers,
                group_id=self.group_id,
                value_deserializer=lambda m: json.loads(m.decode('utf-8')),
                auto_offset_reset='earliest',
                enable_auto_commit=True,
                session_timeout_ms=30000,
                heartbeat_interval_ms=10000
            )
            
            self.is_running = True
            self.consumer_thread = threading.Thread(target=self._consume_messages)
            self.consumer_thread.daemon = True
            self.consumer_thread.start()
            
            logger.info(f"Kafka consumer started for topic: {self.topic}")
            
        except Exception as e:
            logger.error(f"Error starting Kafka consumer: {e}")
            raise
    
    def _consume_messages(self) -> None:
        """Consume messages from Kafka (run in separate thread)"""
        try:
            while self.is_running:
                # Poll for messages with timeout
                message_batch = self.consumer.poll(timeout_ms=1000)
                
                for topic_partition, messages in message_batch.items():
                    for message in messages:
                        try:
                            # Handle message in main thread via asyncio
                            asyncio.run_coroutine_threadsafe(
                                self._handle_message_async(message.value),
                                asyncio.get_event_loop()
                            )
                        except Exception as e:
                            logger.error(f"Error handling message: {e}")
                            
                # Commit offsets periodically
                self.consumer.commit_async()
                
        except Exception as e:
            logger.error(f"Error in Kafka consumer thread: {e}")
        finally:
            if self.consumer:
                self.consumer.close()
    
    async def _handle_message_async(self, message: Dict[str, Any]) -> None:
        """Handle message asynchronously"""
        try:
            await self.message_handler(message)
        except Exception as e:
            logger.error(f"Error in message handler: {e}")
    
    async def stop(self) -> None:
        """Stop the Kafka consumer"""
        self.is_running = False
        
        if self.consumer_thread and self.consumer_thread.is_alive():
            self.consumer_thread.join(timeout=10)
            
        if self.consumer:
            self.consumer.close()
            
        logger.info("Kafka consumer stopped")
    
    def get_consumer_metrics(self) -> Dict[str, Any]:
        """Get consumer metrics"""
        if not self.consumer:
            return {}
            
        try:
            metrics = self.consumer.metrics()
            return {
                'connection_count': metrics.get('connection-count', 0),
                'request_rate': metrics.get('request-rate', 0),
                'response_rate': metrics.get('response-rate', 0),
                'is_running': self.is_running
            }
        except Exception as e:
            logger.error(f"Error getting consumer metrics: {e}")
            return {}