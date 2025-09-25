#!/bin/bash

echo "Setting up AI Zero-Day Detection System..."

# Check if on macOS and install command line tools if needed
if [[ "$OSTYPE" == "darwin"* ]]; then
    echo "Detected macOS. Checking for Xcode command line tools..."
    
    if ! xcode-select -p &>/dev/null; then
        echo "Xcode command line tools not found. Installing..."
        xcode-select --install
        echo "Please complete the Xcode installation and run this script again."
        exit 1
    fi
fi

# Create virtual environment
echo "Creating virtual environment..."
python3 -m venv venv
source venv/bin/activate

# Upgrade pip first
echo "Upgrading pip..."
pip install --upgrade pip setuptools wheel

# Install compatible kafka-python version first
echo "Installing compatible kafka-python..."
pip install "kafka-python>=2.0.2,<2.1.0"

# Install basic dependencies first (without TensorFlow)
echo "Installing basic dependencies..."
pip install numpy pandas scikit-learn matplotlib seaborn plotly joblib

# Install web framework dependencies
pip install dash fastapi uvicorn redis kafka-python sqlalchemy python-dotenv pydantic psutil requests

# Create necessary directories
echo "Creating directories..."
mkdir -p models data/raw data/processed data/samples logs

# Generate sample data
echo "Generating sample data..."
python scripts/generate_test_data.py --samples 500 --output data/samples/network_data.csv

# Initialize database
echo "Initializing database..."
python scripts/init_database.py

# Train initial model with scikit-learn only
echo "Training initial model (scikit-learn only)..."
python scripts/train_model.py --no-tensorflow --data data/samples/network_data.csv --epochs 5 --output models/

# Try to install TensorFlow separately (optional)
echo "Attempting to install TensorFlow (optional)..."
pip install tensorflow>=2.13.0 || echo "TensorFlow installation failed - using scikit-learn models only"

# If TensorFlow installed successfully, try training with it
if python -c "import tensorflow" &> /dev/null; then
    echo "TensorFlow installed successfully. Training TensorFlow models..."
    python scripts/train_model.py --data data/samples/network_data.csv --epochs 3 --output models/tensorflow/
else
    echo "Using scikit-learn models only."
fi

echo "Setup completed successfully!"
echo ""
echo "Next steps:"
echo "1. Start the system: docker-compose up -d"
echo "2. Access dashboard: http://localhost:8050"
echo "3. API documentation: http://localhost:8000/docs"