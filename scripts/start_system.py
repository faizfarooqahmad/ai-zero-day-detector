#!/usr/bin/env python3

import argparse
import logging
import sys
import os

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.api.main import run_server
from config import config, setup_logging

def main():
    """Main function to start the zero-day detection system."""
    parser = argparse.ArgumentParser(description='Start AI Zero-Day Detection System')
    parser.add_argument('--env', choices=['dev', 'prod'], default='dev',
                       help='Environment to run in')
    parser.add_argument('--port', type=int, default=8000,
                       help='Port to run the API server on')
    parser.add_argument('--host', default='0.0.0.0',
                       help='Host to bind the server to')
    parser.add_argument('--debug', action='store_true',
                       help='Enable debug mode')
    
    args = parser.parse_args()
    
    # Setup logging
    log_level = 'DEBUG' if args.debug else config.logging.LEVEL
    setup_logging(
        log_level=log_level,
        log_file=config.logging.FILE,
        enable_json=(args.env == 'prod')
    )
    
    logger = logging.getLogger(__name__)
    
    try:
        logger.info(f"Starting AI Zero-Day Detection System in {args.env} mode")
        logger.info(f"API server will run on {args.host}:{args.port}")
        
        # Update config with command line arguments
        config.api.HOST = args.host
        config.api.PORT = args.port
        config.api.DEBUG = args.debug
        
        # Start the server
        run_server()
        
    except KeyboardInterrupt:
        logger.info("System shutdown requested by user")
    except Exception as e:
        logger.error(f"Failed to start system: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()