#!/usr/bin/env python3

import requests
import sys
import time
import logging
from datetime import datetime

def check_api_health(base_url: str = "http://localhost:8000", timeout: int = 10) -> bool:
    """Check if the API is healthy."""
    try:
        response = requests.get(f"{base_url}/health", timeout=timeout)
        if response.status_code == 200:
            data = response.json()
            return data.get('status') == 'healthy'
        return False
    except requests.exceptions.RequestException:
        return False

def check_dashboard_health(base_url: str = "http://localhost:8050", timeout: int = 10) -> bool:
    """Check if the dashboard is healthy."""
    try:
        response = requests.get(base_url, timeout=timeout)
        return response.status_code == 200
    except requests.exceptions.RequestException:
        return False

def main():
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)
    
    # Check API health
    api_healthy = check_api_health()
    dashboard_healthy = check_dashboard_health()
    
    if api_healthy and dashboard_healthy:
        logger.info("All services are healthy")
        sys.exit(0)
    else:
        logger.error(f"Service status - API: {'healthy' if api_healthy else 'unhealthy'}, "
                    f"Dashboard: {'healthy' if dashboard_healthy else 'unhealthy'}")
        sys.exit(1)

if __name__ == "__main__":
    main()