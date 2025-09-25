from fastapi import APIRouter, HTTPException, Depends, BackgroundTasks
from fastapi.responses import JSONResponse
from typing import List, Dict, Any
import logging
from datetime import datetime

from .models import (
    DetectionRequest, DetectionResponse, HealthResponse, 
    StatisticsResponse, EventHistoryRequest, EventHistoryResponse
)
from ..detection.engine import RealTimeDetectionEngine
from ..storage.redis_client import RedisClient
from ..utils.helpers import generate_event_id
from config import config

logger = logging.getLogger(__name__)

# Create router
router = APIRouter(prefix="/api/v1", tags=["detection"])

# Global dependencies
def get_detection_engine() -> RealTimeDetectionEngine:
    """Dependency to get detection engine instance."""
    # This would be initialized in main.py
    from src.api.main import detection_engine
    if not detection_engine:
        raise HTTPException(status_code=503, detail="Detection engine not available")
    return detection_engine

def get_redis_client() -> RedisClient:
    """Dependency to get Redis client instance."""
    from src.api.main import redis_client
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis client not available")
    return redis_client

@router.post("/detect", response_model=DetectionResponse)
async def detect_threat(
    request: DetectionRequest,
    background_tasks: BackgroundTasks,
    engine: RealTimeDetectionEngine = Depends(get_detection_engine)
) -> DetectionResponse:
    """
    Analyze an event for zero-day threats.
    
    This endpoint processes security events through the AI detection pipeline
    and returns threat assessment results.
    """
    try:
        # Prepare event data
        event_data = {
            'id': generate_event_id(request.dict()),
            'type': request.event_type,
            'source_ip': request.source_ip,
            'destination_ip': request.destination_ip,
            'timestamp': request.timestamp or datetime.now().isoformat(),
            'user_id': request.user_id,
            **request.event_data
        }
        
        # Process event
        result = await engine.process_event(event_data)
        
        # Convert to response model
        threat_level = _calculate_threat_level(result['threat_score'])
        
        response = DetectionResponse(
            event_id=result['event_id'],
            timestamp=result['timestamp'],
            threat_score=result['threat_score'],
            threat_level=threat_level,
            anomaly_detected=result['anomaly_detected'],
            anomaly_score=result['anomaly_score'],
            behavior_score=result['behavior_score'],
            is_high_threat=result['is_high_threat'],
            recommendations=result['recommendations'],
            processing_time_ms=result.get('processing_time_ms', 0)
        )
        
        logger.info(f"Threat detection completed: {result['event_id']}, "
                   f"score: {result['threat_score']:.3f}, level: {threat_level}")
        
        return response
        
    except Exception as e:
        logger.error(f"Error in detect_threat endpoint: {e}")
        raise HTTPException(status_code=500, detail=f"Detection failed: {str(e)}")

@router.get("/health", response_model=HealthResponse)
async def health_check(
    redis: RedisClient = Depends(get_redis_client)
) -> HealthResponse:
    """
    Check system health and component status.
    
    Returns detailed health information about all system components.
    """
    try:
        components = {}
        
        # Check Redis health
        redis_health = await redis.health_check()
        components['redis'] = {
            'status': redis_health.get('status', 'unknown'),
            'details': redis_health.get('details', ''),
            'error': redis_health.get('error')
        }
        
        # Check detection engine health
        try:
            from src.api.main import detection_engine
            if detection_engine:
                stats = detection_engine.get_statistics()
                components['detection_engine'] = {
                    'status': 'healthy',
                    'processed_count': stats['processed_count'],
                    'uptime_seconds': stats['uptime_seconds']
                }
            else:
                components['detection_engine'] = {'status': 'unavailable'}
        except Exception as e:
            components['detection_engine'] = {
                'status': 'unhealthy', 
                'error': str(e)
            }
        
        # Check model health
        try:
            from src.api.main import detection_engine
            if detection_engine and detection_engine.anomaly_detector:
                components['anomaly_detector'] = {
                    'status': 'healthy' if detection_engine.anomaly_detector.is_trained else 'not_trained',
                    'is_trained': detection_engine.anomaly_detector.is_trained
                }
            else:
                components['anomaly_detector'] = {'status': 'unavailable'}
        except Exception as e:
            components['anomaly_detector'] = {'status': 'unhealthy', 'error': str(e)}
        
        # Determine overall status
        overall_status = 'healthy'
        for component, status_info in components.items():
            if status_info.get('status') not in ['healthy', 'ok']:
                overall_status = 'degraded'
            if status_info.get('status') in ['unhealthy', 'error']:
                overall_status = 'unhealthy'
                break
        
        response = HealthResponse(
            status=overall_status,
            timestamp=datetime.now().isoformat(),
            components=components,
            version="1.0.0"
        )
        
        return response
        
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        raise HTTPException(status_code=500, detail=f"Health check failed: {str(e)}")

@router.get("/statistics", response_model=StatisticsResponse)
async def get_statistics(
    engine: RealTimeDetectionEngine = Depends(get_detection_engine)
) -> StatisticsResponse:
    """
    Get system statistics and performance metrics.
    
    Returns real-time statistics about event processing and detection performance.
    """
    try:
        stats = engine.get_statistics()
        
        response = StatisticsResponse(
            processed_count=stats['processed_count'],
            anomaly_count=stats['anomaly_count'],
            high_threat_count=stats['high_threat_count'],
            anomaly_rate=stats['anomaly_rate'],
            high_threat_rate=stats['high_threat_rate'],
            uptime_seconds=stats['uptime_seconds'],
            events_per_second=stats['events_per_second'],
            start_time=stats['start_time']
        )
        
        return response
        
    except Exception as e:
        logger.error(f"Error getting statistics: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get statistics: {str(e)}")

@router.post("/events/history", response_model=EventHistoryResponse)
async def get_event_history(
    request: EventHistoryRequest,
    redis: RedisClient = Depends(get_redis_client)
) -> EventHistoryResponse:
    """
    Get historical event data with filtering options.
    
    Returns a list of processed events matching the specified criteria.
    """
    try:
        # Get recent events from Redis
        events_data = await redis.lrange('recent_detections', 0, request.limit - 1)
        
        # Filter events
        filtered_events = []
        for event_data in events_data:
            if event_data.get('threat_score', 0) >= request.min_threat_score:
                if not request.event_type or event_data.get('event_type') == request.event_type:
                    filtered_events.append(event_data)
        
        # Convert to response models
        events = []
        for event_data in filtered_events[:request.limit]:
            threat_level = _calculate_threat_level(event_data['threat_score'])
            
            event_response = DetectionResponse(
                event_id=event_data['event_id'],
                timestamp=event_data['timestamp'],
                threat_score=event_data['threat_score'],
                threat_level=threat_level,
                anomaly_detected=event_data['anomaly_detected'],
                anomaly_score=event_data['anomaly_score'],
                behavior_score=event_data['behavior_score'],
                is_high_threat=event_data['is_high_threat'],
                recommendations=event_data['recommendations'],
                processing_time_ms=event_data.get('processing_time_ms', 0)
            )
            events.append(event_response)
        
        response = EventHistoryResponse(
            events=events,
            total_count=len(filtered_events),
            returned_count=len(events)
        )
        
        return response
        
    except Exception as e:
        logger.error(f"Error getting event history: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get event history: {str(e)}")

@router.get("/models/info")
async def get_model_info() -> Dict[str, Any]:
    """
    Get information about loaded AI models.
    
    Returns details about the anomaly detection and behavioral analysis models.
    """
    try:
        from src.api.main import detection_engine
        
        if not detection_engine:
            raise HTTPException(status_code=503, detail="Detection engine not available")
        
        info = {
            'anomaly_detector': {
                'is_trained': detection_engine.anomaly_detector.is_trained if detection_engine.anomaly_detector else False,
                'type': 'LSTM Autoencoder',
                'sequence_length': config.model.SEQUENCE_LENGTH,
                'feature_dim': config.model.FEATURE_DIM
            },
            'behavioral_analyzer': {
                'is_trained': detection_engine.behavioral_analyzer.is_fitted if detection_engine.behavioral_analyzer else False,
                'type': 'Isolation Forest + Behavioral Profiling',
                'window_size': getattr(detection_engine.behavioral_analyzer, 'window_size', 100) if detection_engine.behavioral_analyzer else 100
            },
            'threat_scorer': {
                'weights': detection_engine.threat_scorer.weights if detection_engine.threat_scorer else {}
            }
        }
        
        return info
        
    except Exception as e:
        logger.error(f"Error getting model info: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to get model info: {str(e)}")

@router.post("/threat-intelligence/update")
async def update_threat_intelligence(ips: List[str] = None, ports: List[int] = None) -> Dict[str, Any]:
    """
    Update threat intelligence data.
    
    Add suspicious IPs and ports to the threat intelligence database.
    """
    try:
        from src.api.main import detection_engine
        
        if not detection_engine:
            raise HTTPException(status_code=503, detail="Detection engine not available")
        
        detection_engine.threat_scorer.update_threat_intelligence(
            ips=ips or [],
            ports=ports or []
        )
        
        return {
            "status": "success",
            "updated_ips": len(ips or []),
            "updated_ports": len(ports or []),
            "message": "Threat intelligence updated successfully"
        }
        
    except Exception as e:
        logger.error(f"Error updating threat intelligence: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to update threat intelligence: {str(e)}")

def _calculate_threat_level(score: float) -> str:
    """Calculate threat level from score."""
    if score >= 0.9:
        return "critical"
    elif score >= 0.7:
        return "high"
    elif score >= 0.5:
        return "medium"
    else:
        return "low"