# AI-Based Zero-Day Attack Detection System

A comprehensive machine learning system for detecting zero-day attacks using behavioral analysis and anomaly detection.

## Features

- Real-time anomaly detection using LSTM Autoencoders
- Behavioral analysis with Isolation Forest and DBSCAN clustering
- Multi-layer threat scoring
- Real-time dashboard visualization
- REST API for integration
- Docker containerization
- Kafka-based event streaming
- Redis caching and storage

## Quick Start

### Prerequisites

- Python 3.8+
- Docker and Docker Compose
- 8GB+ RAM recommended

### Installation

1. Clone the repository:
```bash
git clone https://github.com/faizfarooqahmad/ai-zero-day-detector.git
cd ai-zero-day-detector

2. Copy environment file:
```bash
cp .env.example .env
```

3. Run setup script:
```bash
chmod +x scripts/setup.sh
./scripts/setup.sh
```

4. Start the system:
```bash
docker-compose up -d
```

5. Access the services:

Dashboard: http://localhost:8050
API Documentation: http://localhost:8000/docs
Health Check: http://localhost:8000/health

### Project Structure
- src/ - Core source code
- dashboard/ - Real-time monitoring dashboard
- notebooks/ - Jupyter notebooks for experimentation
- tests/ - Unit and integration tests
- scripts/ - Utility scripts
- config/ - Configuration management

### API Documentation
The system provides REST API endpoints for integration. Please refer to the docs/api_reference.md for details.

### Configuration
Edit config/settings.py or environment variables in .env to modify system parameters.

### Development

Run tests:
```bash
pytest tests/
```

Start development server:

```bash
python src/api/main.py
```

License
MIT License
