# AI Zero-Day Detection System - API Reference

## Base URL
http://localhost:8000/api/v1


## Authentication
Currently, the API does not require authentication for development. In production, JWT tokens or API keys will be implemented.

## Endpoints

### 1. Threat Detection

**POST** `/detect`

Analyze a security event for zero-day threats.

**Request Body:**
```json
{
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
  "timestamp": "2024-01-01T12:00:00Z",
  "user_id": "user123"
}

**Response:**

{
  "event_id": "event_12345",
  "timestamp": "2024-01-01T12:00:01Z",
  "threat_score": 0.75,
  "threat_level": "high",
  "anomaly_detected": true,
  "anomaly_score": 0.8,
  "behavior_score": 0.6,
  "is_high_threat": true,
  "recommendations": [
    "Enhanced monitoring recommended",
    "Review user permissions"
  ],
  "processing_time_ms": 45.2
}


2. Health Check
GET /health

Check system health and component status.

Response:

{
  "status": "healthy",
  "timestamp": "2024-01-01T12:00:00Z",
  "components": {
    "redis": {
      "status": "healthy",
      "connected_clients": 5
    },
    "detection_engine": {
      "status": "healthy",
      "processed_count": 1000
    }
  },
  "version": "1.0.0"
}

3. System Statistics
GET /statistics

Get real-time system statistics.

Response:
{
  "processed_count": 1000,
  "anomaly_count": 50,
  "high_threat_count": 20,
  "anomaly_rate": 0.05,
  "high_threat_rate": 0.02,
  "uptime_seconds": 3600,
  "events_per_second": 5.2,
  "start_time": "2024-01-01T11:00:00Z"
}

4. Event History
POST /events/history

Get historical event data with filtering.

Request Body:
{
  "limit": 100,
  "min_threat_score": 0.7,
  "event_type": "network_connection"
}

Response:

{
  "events": [
    {
      "event_id": "event_123",
      "timestamp": "2024-01-01T12:00:00Z",
      "threat_score": 0.8,
      "threat_level": "high",
      "...": "..."
    }
  ],
  "total_count": 25,
  "returned_count": 25
}

5. Model Information
GET /models/info

Get information about loaded AI models.

Response:

{
  "anomaly_detector": {
    "is_trained": true,
    "type": "LSTM Autoencoder",
    "sequence_length": 50,
    "feature_dim": 150
  },
  "behavioral_analyzer": {
    "is_trained": true,
    "type": "Isolation Forest"
  }
}

6. Threat Intelligence Update
POST /threat-intelligence/update

Update threat intelligence data.

Request Body:


{
  "ips": ["10.0.0.100", "192.168.1.200"],
  "ports": [9999, 1337],
  "protocols": ["arp"]
}

Response:

{
  "status": "success",
  "updated_ips": 2,
  "updated_ports": 2,
  "message": "Threat intelligence updated successfully"
}

Error Responses
All endpoints return standard HTTP status codes:

200 - Success

400 - Bad request (validation error)

500 - Internal server error

Error response format:

{
  "detail": "Error message describing what went wrong"
}

Rate Limiting
In production, API rate limiting will be implemented:

1000 requests per hour per IP address

100 requests per minute per user

WebSocket Support
Future versions will include WebSocket endpoints for real-time event streaming.

