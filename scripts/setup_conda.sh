#!/bin/bash

echo "Setting up AI Zero-Day Detection System using Conda..."

# Check if conda is available
if ! command -v conda &> /dev/null; then
    echo "Conda not found. Please install Miniconda or Anaconda first."
    echo "Download from: https://docs.conda.io/en/latest/miniconda.html"
    exit 1
fi

# Create conda environment
echo "Creating conda environment..."
conda create -n zero-day-detector python=3.11 -y

# Activate environment
conda activate zero-day-detector

# Install packages using conda (more reliable on macOS)
echo "Installing packages with conda..."
conda install -c conda-forge -y \
    numpy pandas scikit-learn matplotlib seaborn \
    plotly jupyter pytest black flake8

# Install remaining packages with pip
pip install dash dash-bootstrap-components fastapi uvicorn \
    redis kafka-python sqlalchemy python-dotenv pydantic \
    psutil requests joblib aiofiles python-multipart

# Try to install TensorFlow
conda install -c conda-forge tensorflow -y || \
pip install tensorflow>=2.13.0

# Create directories
mkdir -p models data/raw data/processed data/samples logs

# Generate sample data
python scripts/generate_test_data.py --samples 1000 --output data/samples/sample_network_data.csv

# Initialize database
python scripts/init_database.py

# Train model
python scripts/train_model.py --data data/samples/sample_network_data.csv --epochs 10 --output models/

echo "Conda setup completed successfully!"
echo ""
echo "To activate the environment: conda activate zero-day-detector"
echo "To start the system: docker-compose up -d"