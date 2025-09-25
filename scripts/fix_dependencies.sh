#!/bin/bash

# Fix for macOS dependencies
echo "Fixing dependency issues..."

source venv/bin/activate

# Method 1: Use pre-compiled wheels
pip uninstall scikit-learn -y
pip install --pre --extra-index-url https://pypi.anaconda.org/scipy-wheels/simple scikit-learn

# Method 2: Use conda if available
if command -v conda &> /dev/null; then
    echo "Using conda to install scikit-learn..."
    conda install scikit-learn -y
fi

# Method 3: Install from pip with specific flags
pip install scikit-learn --no-cache-dir --no-build-isolation

echo "Dependency fix completed. Try running setup again."