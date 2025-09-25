#!/usr/bin/env python3

import pandas as pd
import numpy as np
import argparse
import logging
import os  # Missing import added here
from datetime import datetime, timedelta

def generate_network_data(num_samples: int = 1000, include_anomalies: bool = True) -> pd.DataFrame:
    """Generate synthetic network data for testing."""
    np.random.seed(42)
    
    # Ensure we have proper numeric columns
    data = {
        'timestamp': [],
        'duration': [],
        'src_bytes': [],
        'dst_bytes': [],
        'packet_count': [],
        'error_count': [],
        'connection_count': [],
        'service_count': [],
        'unique_ports': [],
        'failed_logins': [],
        'threat_score': [],
        'label': []  # 0 = normal, 1 = anomaly
    }
    
    base_time = datetime.now() - timedelta(days=1)
    
    for i in range(num_samples):
        # Timestamp with some randomness
        time_offset = np.random.exponential(60)  # Average 1 minute between events
        base_time += timedelta(seconds=time_offset)
        data['timestamp'].append(base_time.isoformat())
        
        # Determine if this is an anomaly (5% chance if enabled)
        is_anomaly = include_anomalies and np.random.random() < 0.05
        
        if is_anomaly:
            # Anomalous traffic patterns
            data['duration'].append(np.random.exponential(100))  # Longer durations
            data['src_bytes'].append(np.random.lognormal(12, 3))  # Large transfers
            data['dst_bytes'].append(np.random.lognormal(12, 3))
            data['packet_count'].append(np.random.poisson(100))  # High packet count
            data['error_count'].append(np.random.poisson(5))  # More errors
            data['connection_count'].append(np.random.poisson(50))  # Many connections
            data['service_count'].append(np.random.poisson(20))  # Many services
            data['unique_ports'].append(np.random.poisson(15))  # Many ports
            data['failed_logins'].append(np.random.poisson(3))  # Failed attempts
            data['threat_score'].append(np.random.uniform(0.7, 1.0))  # High threat
            data['label'].append(1)
        else:
            # Normal traffic patterns
            data['duration'].append(np.random.exponential(10))
            data['src_bytes'].append(np.random.lognormal(8, 2))
            data['dst_bytes'].append(np.random.lognormal(9, 2))
            data['packet_count'].append(np.random.poisson(10))
            data['error_count'].append(np.random.poisson(0.1))
            data['connection_count'].append(np.random.poisson(5))
            data['service_count'].append(np.random.poisson(3))
            data['unique_ports'].append(np.random.poisson(2))
            data['failed_logins'].append(np.random.poisson(0.1))
            data['threat_score'].append(np.random.uniform(0.0, 0.3))  # Low threat
            data['label'].append(0)
    
    return pd.DataFrame(data)

def main():
    parser = argparse.ArgumentParser(description='Generate test data for zero-day detection')
    parser.add_argument('--samples', type=int, default=1000, help='Number of samples to generate')
    parser.add_argument('--output', default='data/samples/network_data.csv', help='Output file path')
    parser.add_argument('--include-anomalies', action='store_true', default=True, help='Include anomalous samples')
    
    args = parser.parse_args()
    
    logging.basicConfig(level=logging.INFO)
    logger = logging.getLogger(__name__)
    
    try:
        logger.info(f"Generating {args.samples} network data samples...")
        df = generate_network_data(args.samples, args.include_anomalies)
        
        # Create directory if it doesn't exist
        os.makedirs(os.path.dirname(args.output), exist_ok=True)
        
        # Save to CSV
        df.to_csv(args.output, index=False)
        logger.info(f"Data saved to {args.output}")
        
        # Print statistics
        normal_count = len(df[df['label'] == 0])
        anomaly_count = len(df[df['label'] == 1])
        logger.info(f"Normal samples: {normal_count}")
        logger.info(f"Anomalous samples: {anomaly_count}")
        logger.info(f"Anomaly rate: {anomaly_count/args.samples:.3f}")
        
        # Show data summary
        logger.info(f"Data columns: {list(df.columns)}")
        logger.info(f"Data types:\n{df.dtypes}")
        logger.info(f"Basic statistics:\n{df.describe()}")
        
    except Exception as e:
        logger.error(f"Error generating test data: {e}")
        raise

if __name__ == "__main__":
    main()