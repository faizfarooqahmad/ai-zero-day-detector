#!/bin/bash

echo "Setting up AI Zero-Day Detection System for Python 3.12..."

# Check Python version
PYTHON_VERSION=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "Python version: $PYTHON_VERSION"

if [[ "$PYTHON_VERSION" == "3.12" ]]; then
    echo "Detected Python 3.12 - using compatible dependency versions"
fi

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip and setuptools first (critical for Python 3.12)
echo "Upgrading pip and setuptools..."
pip install --upgrade pip setuptools wheel

# Install compatible versions for Python 3.12
echo "Installing Python dependencies with Python 3.12 compatible versions..."

# Create a temporary requirements file with compatible versions
cat > requirements_compatible.txt << 'EOL'
# Python 3.12 compatible versions
setuptools>=68.0.0
wheel>=0.40.0

# Core data science libraries
numpy==1.26.0
pandas==2.1.3
scikit-learn==1.3.2

# Visualization
matplotlib==3.8.0
seaborn==0.13.0
plotly==5.17.0

# Web framework
dash==2.14.2
dash-bootstrap-components==1.5.0

# API framework
fastapi==0.104.1
uvicorn[standard]==0.24.0

# Database and messaging
redis==5.0.1
kafka-python==2.0.2
sqlalchemy==2.0.23

# Utilities
python-dotenv==1.0.0
pydantic==2.5.0
psutil==5.9.5
requests==2.31.0
joblib==1.3.2
aiofiles==23.2.1
python-multipart==0.0.6

# Development
jupyter==1.0.0
pytest==7.4.3
black==23.11.0
flake8==6.1.0
EOL

# Install compatible dependencies
pip install -r requirements_compatible.txt

# Try to install TensorFlow separately (often has issues on macOS)
echo "Installing TensorFlow..."
pip install tensorflow>=2.15.0

# If TensorFlow fails, install without it and use scikit-learn only
if [ $? -ne 0 ]; then
    echo "TensorFlow installation failed. Creating lightweight version without TensorFlow..."
    
    # Create lightweight requirements
    cat > requirements_lightweight.txt << 'EOL'
# Lightweight version without TensorFlow
setuptools>=68.0.0
wheel>=0.40.0
numpy==1.26.0
pandas==2.1.3
scikit-learn==1.3.2
matplotlib==3.8.0
seaborn==0.13.0
plotly==5.17.0
dash==2.14.2
dash-bootstrap-components==1.5.0
fastapi==0.104.1
uvicorn[standard]==0.24.0
redis==5.0.1
kafka-python==2.0.2
sqlalchemy==2.0.23
python-dotenv==1.0.0
pydantic==2.5.0
psutil==5.9.5
requests==2.31.0
joblib==1.3.2
aiofiles==23.2.1
python-multipart==0.0.6
EOL

    pip install -r requirements_lightweight.txt
fi

# Create necessary directories
echo "Creating directories..."
mkdir -p models data/raw data/processed data/samples logs

# Download/generate sample data
echo "Setting up sample data..."
if command -v curl &> /dev/null; then
    curl -o data/samples/sample_network_data.csv \
    https://raw.githubusercontent.com/your-org/sample-data/main/network_traffic.csv || \
    echo "Download failed, will generate sample data"
else
    echo "curl not available, will generate sample data"
fi

# Generate sample data if download fails or not available
if [ ! -f "data/samples/sample_network_data.csv" ]; then
    echo "Generating sample data..."
    python scripts/generate_test_data.py --samples 1000 --output data/samples/sample_network_data.csv
fi

# Initialize database
echo "Initializing database..."
python scripts/init_database.py

# Check if we can import required modules
echo "Testing imports..."
if python -c "
try:
    import pandas as pd
    import numpy as np
    from sklearn.ensemble import IsolationForest
    print('✓ Basic imports successful')
    
    # Try TensorFlow import
    try:
        import tensorflow as tf
        print('✓ TensorFlow import successful')
        HAS_TENSORFLOW = True
    except ImportError:
        print('⚠ TensorFlow not available, using scikit-learn only')
        HAS_TENSORFLOW = False
        
except ImportError as e:
    print(f'✗ Import error: {e}')
    exit(1)
"; then
    echo "Imports successful!"
    
    # Train initial model only if imports work
    echo "Training initial model..."
    python scripts/train_model.py --data data/samples/sample_network_data.csv --epochs 5 --output models/
else
    echo "Import test failed. Please check dependency installation."
fi

echo "Setup completed!"
echo ""
echo "Next steps:"
echo "1. Start the system: docker-compose up -d"
echo "2. Access dashboard: http://localhost:8050"
echo "3. Check API: http://localhost:8000/health"
echo ""
echo "If you need TensorFlow, try: pip install tensorflow-macos"