from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional
from datetime import datetime
from enum import Enum

class ThreatLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class DetectionRequest(BaseModel):
    """Request model for detection API."""
    
    event_data: Dict[str, Any] = Field(..., description="Event data to analyze")
    event_type: str = Field(..., description="Type of event")
    source_ip: str = Field(..., description="Source IP address")
    destination_ip: str = Field(..., description="Destination IP address")
    timestamp: Optional[str] = Field(None, description="Event timestamp")
    user_id: Optional[str] = Field(None, description="User ID if available")
    
    class Config:
        schema_extra = {
            "example": {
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
        }

class DetectionResponse(BaseModel):
    """Response model for detection API."""
    
    event_id: str = Field(..., description="Unique event ID")
    timestamp: str = Field(..., description="Processing timestamp")
    threat_score: float = Field(..., ge=0, le=1, description="Threat score (0-1)")
    threat_level: ThreatLevel = Field(..., description="Threat level")
    anomaly_detected: bool = Field(..., description="Whether anomaly was detected")
    anomaly_score: float = Field(..., ge=0, le=1, description="Anomaly score")
    behavior_score: float = Field(..., ge=0, le=1, description="Behavior score")
    is_high_threat: bool = Field(..., description="Whether threat is high")
    recommendations: List[str] = Field(..., description="Security recommendations")
    processing_time_ms: float = Field(..., description="Processing time in milliseconds")
    
    class Config:
        schema_extra = {
            "example": {
                "event_id": "event_12345",
                "timestamp": "2024-01-01T12:00:01Z",
                "threat_score": 0.75,
                "threat_level": "high",
                "anomaly_detected": True,
                "anomaly_score": 0.8,
                "behavior_score": 0.6,
                "is_high_threat": True,
                "recommendations": [
                    "Enhanced monitoring recommended",
                    "Review user permissions"
                ],
                "processing_time_ms": 45.2
            }
        }

class HealthResponse(BaseModel):
    """Health check response model."""
    
    status: str = Field(..., description="Overall system status")
    timestamp: str = Field(..., description="Health check timestamp")
    components: Dict[str, Dict[str, Any]] = Field(..., description="Component statuses")
    version: str = Field(..., description="System version")
    
    class Config:
        schema_extra = {
            "example": {
                "status": "healthy",
                "timestamp": "2024-01-01T12:00:00Z",
                "components": {
                    "api": {"status": "healthy", "response_time": 0.01},
                    "redis": {"status": "healthy", "connected_clients": 5},
                    "models": {"status": "healthy", "anomaly_detector": "loaded"}
                },
                "version": "1.0.0"
            }
        }

class StatisticsResponse(BaseModel):
    """Statistics response model."""
    
    processed_count: int = Field(..., description="Total events processed")
    anomaly_count: int = Field(..., description="Anomalies detected")
    high_threat_count: int = Field(..., description="High threats detected")
    anomaly_rate: float = Field(..., description="Anomaly rate")
    high_threat_rate: float = Field(..., description="High threat rate")
    uptime_seconds: float = Field(..., description="System uptime in seconds")
    events_per_second: float = Field(..., description="Events processed per second")
    start_time: str = Field(..., description="System start time")

class EventHistoryRequest(BaseModel):
    """Request model for event history."""
    
    limit: int = Field(100, ge=1, le=1000, description="Number of events to return")
    min_threat_score: float = Field(0.0, ge=0, le=1, description="Minimum threat score")
    event_type: Optional[str] = Field(None, description="Filter by event type")

class EventHistoryResponse(BaseModel):
    """Response model for event history."""
    
    events: List[DetectionResponse] = Field(..., description="List of events")
    total_count: int = Field(..., description="Total events matching criteria")
    returned_count: int = Field(..., description="Number of events returned")