import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np
from typing import List, Dict, Any, Optional
import logging
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

def create_threat_chart(threat_data: List[Dict[str, Any]], 
                       window_hours: int = 24) -> go.Figure:
    """Create a real-time threat monitoring chart."""
    try:
        if not threat_data:
            return _create_empty_chart("No threat data available")
            
        df = pd.DataFrame(threat_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        
        # Filter by time window
        cutoff_time = datetime.now() - timedelta(hours=window_hours)
        df = df[df['timestamp'] >= cutoff_time]
        
        fig = go.Figure()
        
        # Add threat score line
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['threat_score'],
            mode='lines+markers',
            name='Threat Score',
            line=dict(color='#e74c3c', width=3),
            marker=dict(size=6)
        ))
        
        # Add anomaly score line
        if 'anomaly_score' in df.columns:
            fig.add_trace(go.Scatter(
                x=df['timestamp'],
                y=df['anomaly_score'],
                mode='lines',
                name='Anomaly Score',
                line=dict(color='#f39c12', width=2, dash='dash')
            ))
        
        # Add behavior score line
        if 'behavior_score' in df.columns:
            fig.add_trace(go.Scatter(
                x=df['timestamp'],
                y=df['behavior_score'],
                mode='lines',
                name='Behavior Score',
                line=dict(color='#3498db', width=2, dash='dot')
            ))
        
        # Add threshold lines
        fig.add_hline(y=0.9, line_dash="dash", line_color="red",
                     annotation_text="Critical Threat", 
                     annotation_position="top left")
        fig.add_hline(y=0.7, line_dash="dash", line_color="orange",
                     annotation_text="High Threat", 
                     annotation_position="top left")
        fig.add_hline(y=0.5, line_dash="dash", line_color="yellow",
                     annotation_text="Medium Threat", 
                     annotation_position="top left")
        
        fig.update_layout(
            title="Real-time Threat Monitoring",
            xaxis_title="Time",
            yaxis_title="Threat Score",
            yaxis_range=[0, 1],
            hovermode='x unified',
            height=500,
            showlegend=True,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating threat chart: {e}")
        return _create_empty_chart("Error creating chart")

def create_anomaly_plot(anomaly_scores: List[float], 
                       labels: Optional[List[str]] = None) -> go.Figure:
    """Create an anomaly score distribution plot."""
    try:
        fig = go.Figure()
        
        # Create histogram of anomaly scores
        fig.add_trace(go.Histogram(
            x=anomaly_scores,
            nbinsx=50,
            name='Anomaly Score Distribution',
            marker_color='#3498db',
            opacity=0.7
        ))
        
        # Add mean line
        mean_score = np.mean(anomaly_scores)
        fig.add_vline(x=mean_score, line_dash="dash", line_color="red",
                     annotation_text=f"Mean: {mean_score:.3f}")
        
        fig.update_layout(
            title="Anomaly Score Distribution",
            xaxis_title="Anomaly Score",
            yaxis_title="Frequency",
            showlegend=False,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating anomaly plot: {e}")
        return _create_empty_chart("Error creating anomaly plot")

def create_behavior_analysis_chart(behavior_data: List[Dict[str, Any]]) -> go.Figure:
    """Create behavioral analysis radar chart."""
    try:
        if not behavior_data:
            return _create_empty_chart("No behavior data available")
            
        # Extract features for radar chart
        features = ['login_hour', 'resources_accessed', 'data_transfer_size', 
                   'request_frequency', 'session_duration']
        
        # Calculate average values
        avg_values = []
        for feature in features:
            values = [d.get(feature, 0) for d in behavior_data if feature in d]
            avg_values.append(np.mean(values) if values else 0)
        
        # Normalize values for radar chart (0-1 scale)
        max_vals = [max([d.get(f, 0) for d in behavior_data]) for f in features]
        normalized_values = [v/max_v if max_v > 0 else 0 for v, max_v in zip(avg_values, max_vals)]
        
        fig = go.Figure()
        
        fig.add_trace(go.Scatterpolar(
            r=normalized_values + [normalized_values[0]],  # Close the circle
            theta=features + [features[0]],
            fill='toself',
            name='Behavior Profile',
            line=dict(color='#9b59b6')
        ))
        
        fig.update_layout(
            polar=dict(
                radialaxis=dict(visible=True, range=[0, 1])
            ),
            title="User Behavior Profile",
            showlegend=True,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating behavior chart: {e}")
        return _create_empty_chart("Error creating behavior chart")

def create_system_metrics_chart(metrics_data: Dict[str, Any]) -> go.Figure:
    """Create system metrics gauge chart."""
    try:
        fig = go.Figure()
        
        # CPU usage gauge
        fig.add_trace(go.Indicator(
            mode="gauge+number",
            value=metrics_data.get('cpu_percent', 0),
            domain={'x': [0, 0.3], 'y': [0, 0.5]},
            title={'text': "CPU Usage"},
            gauge={'axis': {'range': [0, 100]},
                  'bar': {'color': "#2ecc71"},
                  'steps': [{'range': [0, 50], 'color': "lightgray"},
                           {'range': [50, 80], 'color': "yellow"},
                           {'range': [80, 100], 'color': "red"}]}
        ))
        
        # Memory usage gauge
        fig.add_trace(go.Indicator(
            mode="gauge+number",
            value=metrics_data.get('memory_percent', 0),
            domain={'x': [0.35, 0.65], 'y': [0, 0.5]},
            title={'text': "Memory Usage"},
            gauge={'axis': {'range': [0, 100]},
                  'bar': {'color': "#3498db"}}
        ))
        
        # Events processed gauge
        fig.add_trace(go.Indicator(
            mode="gauge+number",
            value=metrics_data.get('events_per_second', 0),
            domain={'x': [0.7, 1], 'y': [0, 0.5]},
            title={'text': "Events/Sec"},
            gauge={'axis': {'range': [0, 100]},
                  'bar': {'color': "#e74c3c"}}
        ))
        
        fig.update_layout(
            title="System Metrics",
            height=400,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating metrics chart: {e}")
        return _create_empty_chart("Error creating metrics chart")

def _create_empty_chart(message: str) -> go.Figure:
    """Create an empty chart with a message."""
    fig = go.Figure()
    fig.add_annotation(
        text=message,
        xref="paper", yref="paper",
        x=0.5, y=0.5,
        showarrow=False,
        font=dict(size=16)
    )
    fig.update_layout(
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        plot_bgcolor='white'
    )
    return fig