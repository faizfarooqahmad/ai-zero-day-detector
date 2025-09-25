import dash
from dash import dcc, html, Input, Output, callback
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

def create_analytics_tab():
    """Create the analytics tab layout."""
    return html.Div([
        html.Div([
            html.H3("Threat Analytics & Historical Analysis", 
                   className="text-center mb-4"),
            
            # Filters and controls
            html.Div([
                html.Div([
                    html.Label("Time Range:", className="fw-bold"),
                    dcc.Dropdown(
                        id='time-range-filter',
                        options=[
                            {'label': 'Last 1 hour', 'value': '1h'},
                            {'label': 'Last 6 hours', 'value': '6h'},
                            {'label': 'Last 24 hours', 'value': '24h'},
                            {'label': 'Last 7 days', 'value': '7d'},
                            {'label': 'Custom', 'value': 'custom'}
                        ],
                        value='24h',
                        className="mb-3"
                    )
                ], className="col-md-3"),
                
                html.Div([
                    html.Label("Threat Level:", className="fw-bold"),
                    dcc.Dropdown(
                        id='threat-level-filter',
                        options=[
                            {'label': 'All Levels', 'value': 'all'},
                            {'label': 'Critical Only', 'value': 'critical'},
                            {'label': 'High+', 'value': 'high_plus'},
                            {'label': 'Medium+', 'value': 'medium_plus'},
                            {'label': 'Low Only', 'value': 'low'}
                        ],
                        value='all',
                        className="mb-3"
                    )
                ], className="col-md-3"),
                
                html.Div([
                    html.Label("Event Type:", className="fw-bold"),
                    dcc.Dropdown(
                        id='event-type-filter',
                        options=[
                            {'label': 'All Types', 'value': 'all'},
                            {'label': 'Network Events', 'value': 'network'},
                            {'label': 'Authentication Events', 'value': 'auth'},
                            {'label': 'System Events', 'value': 'system'}
                        ],
                        value='all',
                        className="mb-3"
                    )
                ], className="col-md-3"),
                
                html.Div([
                    html.Label("Refresh Data", className="fw-bold"),
                    html.Br(),
                    html.Button("Refresh Now", id="refresh-analytics", 
                               className="btn btn-primary btn-sm")
                ], className="col-md-3 text-center")
            ], className="row mb-4"),
            
            # Custom date range (hidden by default)
            html.Div(id="custom-date-range", className="row mb-4", style={"display": "none"}),
        ], className="container-fluid"),
        
        # Analytics charts
        html.Div([
            # First row of charts
            html.Div([
                html.Div([
                    dcc.Graph(id='threat-timeline-chart'),
                ], className="col-md-6"),
                
                html.Div([
                    dcc.Graph(id='threat-distribution-chart'),
                ], className="col-md-6"),
            ], className="row mb-4"),
            
            # Second row of charts
            html.Div([
                html.Div([
                    dcc.Graph(id='anomaly-correlation-chart'),
                ], className="col-md-4"),
                
                html.Div([
                    dcc.Graph(id='source-ip-analysis-chart'),
                ], className="col-md-4"),
                
                html.Div([
                    dcc.Graph(id='protocol-analysis-chart'),
                ], className="col-md-4"),
            ], className="row mb-4"),
            
            # Third row - detailed analysis
            html.Div([
                html.Div([
                    dcc.Graph(id='behavioral-patterns-chart'),
                ], className="col-md-8"),
                
                html.Div([
                    dcc.Graph(id='threat-score-breakdown-chart'),
                ], className="col-md-4"),
            ], className="row"),
            
        ], className="container-fluid"),
        
        # Data table for detailed view
        html.Div([
            html.H4("Detailed Event Analysis", className="mb-3"),
            html.Div(id="analytics-data-table"),
        ], className="container-fluid mt-4"),
        
        # Hidden div for storing analytics data
        dcc.Store(id='analytics-data-store'),
        
        # Interval for auto-refresh
        dcc.Interval(id='analytics-interval', interval=30000, n_intervals=0),
    ])

def create_threat_timeline_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create timeline chart of threat events."""
    if not events_data:
        return _create_empty_chart("No threat data available for the selected period")
    
    try:
        df = pd.DataFrame(events_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        
        # Create rolling average for smoother trend line
        df['threat_score_ma'] = df['threat_score'].rolling(window=10, min_periods=1).mean()
        
        fig = go.Figure()
        
        # Add individual threat scores as scatter points
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['threat_score'],
            mode='markers',
            name='Threat Scores',
            marker=dict(
                size=8,
                color=df['threat_score'],
                colorscale='RdYlGn_r',  # Red to Green (reversed for threat)
                showscale=True,
                colorbar=dict(title="Threat Score")
            ),
            hovertemplate=(
                '<b>Time:</b> %{x}<br>' +
                '<b>Threat Score:</b> %{y:.3f}<br>' +
                '<b>Event ID:</b> %{customdata}<br>' +
                '<extra></extra>'
            ),
            customdata=df.get('event_id', 'Unknown')
        ))
        
        # Add moving average trend line
        fig.add_trace(go.Scatter(
            x=df['timestamp'],
            y=df['threat_score_ma'],
            mode='lines',
            name='Trend (10-event MA)',
            line=dict(color='blue', width=3),
            hovertemplate='<b>Trend:</b> %{y:.3f}<extra></extra>'
        ))
        
        # Add threshold lines
        fig.add_hline(y=0.9, line_dash="dash", line_color="red",
                     annotation_text="Critical", annotation_position="top left")
        fig.add_hline(y=0.7, line_dash="dash", line_color="orange",
                     annotation_text="High", annotation_position="top left")
        fig.add_hline(y=0.5, line_dash="dash", line_color="yellow",
                     annotation_text="Medium", annotation_position="top left")
        
        fig.update_layout(
            title="Threat Score Timeline",
            xaxis_title="Time",
            yaxis_title="Threat Score",
            yaxis_range=[0, 1],
            height=400,
            showlegend=True,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating threat timeline chart: {e}")
        return _create_empty_chart("Error creating timeline chart")

def create_threat_distribution_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create distribution analysis of threat scores."""
    if not events_data:
        return _create_empty_chart("No data available for distribution analysis")
    
    try:
        df = pd.DataFrame(events_data)
        
        # Create histogram of threat scores
        fig = go.Figure()
        
        fig.add_trace(go.Histogram(
            x=df['threat_score'],
            nbinsx=20,
            name='Threat Score Distribution',
            marker_color='#3498db',
            opacity=0.7,
            hovertemplate='<b>Score Range:</b> %{x}<br><b>Count:</b> %{y}<extra></extra>'
        ))
        
        # Add statistical lines
        mean_score = df['threat_score'].mean()
        median_score = df['threat_score'].median()
        
        fig.add_vline(x=mean_score, line_dash="dash", line_color="red",
                     annotation_text=f"Mean: {mean_score:.3f}")
        fig.add_vline(x=median_score, line_dash="dash", line_color="green",
                     annotation_text=f"Median: {median_score:.3f}")
        
        fig.update_layout(
            title="Threat Score Distribution",
            xaxis_title="Threat Score",
            yaxis_title="Number of Events",
            bargap=0.1,
            height=400,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating threat distribution chart: {e}")
        return _create_empty_chart("Error creating distribution chart")

def create_anomaly_correlation_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create correlation analysis between anomaly and behavior scores."""
    if not events_data:
        return _create_empty_chart("No data available for correlation analysis")
    
    try:
        df = pd.DataFrame(events_data)
        
        # Ensure we have the required columns
        if 'anomaly_score' not in df.columns or 'behavior_score' not in df.columns:
            return _create_empty_chart("Insufficient data for correlation analysis")
        
        fig = go.Figure()
        
        # Create scatter plot with color coding by threat level
        df['threat_level'] = df['threat_score'].apply(_get_threat_level)
        color_map = {'critical': 'red', 'high': 'orange', 'medium': 'yellow', 'low': 'green'}
        
        for level, color in color_map.items():
            level_data = df[df['threat_level'] == level]
            if len(level_data) > 0:
                fig.add_trace(go.Scatter(
                    x=level_data['anomaly_score'],
                    y=level_data['behavior_score'],
                    mode='markers',
                    name=f'{level.title()} Threat',
                    marker=dict(color=color, size=10, opacity=0.6),
                    hovertemplate=(
                        '<b>Anomaly Score:</b> %{x:.3f}<br>' +
                        '<b>Behavior Score:</b> %{y:.3f}<br>' +
                        '<b>Threat Level:</b> ' + level + '<br>' +
                        '<extra></extra>'
                    )
                ))
        
        # Add correlation line
        z = np.polyfit(df['anomaly_score'], df['behavior_score'], 1)
        p = np.poly1d(z)
        fig.add_trace(go.Scatter(
            x=df['anomaly_score'],
            y=p(df['anomaly_score']),
            mode='lines',
            name='Correlation Trend',
            line=dict(color='black', dash='dash')
        ))
        
        # Calculate correlation coefficient
        correlation = df['anomaly_score'].corr(df['behavior_score'])
        
        fig.update_layout(
            title=f"Anomaly vs Behavior Correlation (r = {correlation:.3f})",
            xaxis_title="Anomaly Score",
            yaxis_title="Behavior Score",
            xaxis_range=[0, 1],
            yaxis_range=[0, 1],
            height=350,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating correlation chart: {e}")
        return _create_empty_chart("Error creating correlation chart")

def create_source_ip_analysis_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create analysis of source IP addresses."""
    if not events_data:
        return _create_empty_chart("No data available for IP analysis")
    
    try:
        df = pd.DataFrame(events_data)
        
        if 'source_ip' not in df.columns:
            return _create_empty_chart("Source IP data not available")
        
        # Analyze top source IPs by threat score
        ip_analysis = df.groupby('source_ip').agg({
            'threat_score': ['count', 'mean', 'max'],
            'event_id': 'count'
        }).round(3)
        
        ip_analysis.columns = ['event_count', 'avg_threat_score', 'max_threat_score', 'total_events']
        ip_analysis = ip_analysis.nlargest(10, 'avg_threat_score')
        
        fig = go.Figure()
        
        fig.add_trace(go.Bar(
            x=ip_analysis.index,
            y=ip_analysis['avg_threat_score'],
            name='Average Threat Score',
            marker_color='#e74c3c',
            hovertemplate=(
                '<b>IP:</b> %{x}<br>' +
                '<b>Avg Threat:</b> %{y:.3f}<br>' +
                '<b>Events:</b> %{customdata}<br>' +
                '<extra></extra>'
            ),
            customdata=ip_analysis['event_count']
        ))
        
        fig.update_layout(
            title="Top Source IPs by Threat Score",
            xaxis_title="Source IP Address",
            yaxis_title="Average Threat Score",
            yaxis_range=[0, 1],
            height=350,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating source IP analysis chart: {e}")
        return _create_empty_chart("Error creating IP analysis chart")

def create_protocol_analysis_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create analysis of network protocols."""
    if not events_data:
        return _create_empty_chart("No data available for protocol analysis")
    
    try:
        df = pd.DataFrame(events_data)
        
        # Extract protocol information (assuming it's in event_data)
        protocols = []
        for event in events_data:
            protocol = event.get('protocol', event.get('event_data', {}).get('protocol', 'unknown'))
            protocols.append(protocol)
        
        df['protocol'] = protocols
        
        protocol_analysis = df.groupby('protocol').agg({
            'threat_score': ['count', 'mean'],
            'event_id': 'count'
        }).round(3)
        
        protocol_analysis.columns = ['event_count', 'avg_threat_score', 'total_events']
        
        fig = go.Figure()
        
        # Create pie chart for protocol distribution
        fig.add_trace(go.Pie(
            labels=protocol_analysis.index,
            values=protocol_analysis['event_count'],
            name='Protocol Distribution',
            hovertemplate=(
                '<b>Protocol:</b> %{label}<br>' +
                '<b>Events:</b> %{value}<br>' +
                '<b>Percentage:</b> %{percent}<br>' +
                '<extra></extra>'
            )
        ))
        
        fig.update_layout(
            title="Network Protocol Distribution",
            height=350,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating protocol analysis chart: {e}")
        return _create_empty_chart("Error creating protocol analysis chart")

def create_behavioral_patterns_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create analysis of behavioral patterns over time."""
    if not events_data:
        return _create_empty_chart("No data available for behavioral analysis")
    
    try:
        df = pd.DataFrame(events_data)
        df['timestamp'] = pd.to_datetime(df['timestamp'])
        df = df.sort_values('timestamp')
        
        # Resample to hourly intervals
        df_resampled = df.set_index('timestamp').resample('1H').agg({
            'threat_score': 'mean',
            'anomaly_score': 'mean',
            'behavior_score': 'mean',
            'event_id': 'count'
        }).reset_index()
        
        fig = go.Figure()
        
        # Add multiple lines for different scores
        fig.add_trace(go.Scatter(
            x=df_resampled['timestamp'],
            y=df_resampled['threat_score'],
            mode='lines+markers',
            name='Threat Score',
            line=dict(color='#e74c3c', width=3)
        ))
        
        fig.add_trace(go.Scatter(
            x=df_resampled['timestamp'],
            y=df_resampled['anomaly_score'],
            mode='lines',
            name='Anomaly Score',
            line=dict(color='#f39c12', width=2, dash='dash')
        ))
        
        fig.add_trace(go.Scatter(
            x=df_resampled['timestamp'],
            y=df_resampled['behavior_score'],
            mode='lines',
            name='Behavior Score',
            line=dict(color='#3498db', width=2, dash='dot')
        ))
        
        # Add event count as bar chart (secondary y-axis)
        fig.add_trace(go.Bar(
            x=df_resampled['timestamp'],
            y=df_resampled['event_id'],
            name='Event Count',
            yaxis='y2',
            opacity=0.3,
            marker_color='#2ecc71'
        ))
        
        fig.update_layout(
            title="Behavioral Patterns Over Time",
            xaxis_title="Time",
            yaxis_title="Score",
            yaxis2=dict(
                title="Event Count",
                overlaying='y',
                side='right',
                showgrid=False
            ),
            height=400,
            template="plotly_white",
            legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1)
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating behavioral patterns chart: {e}")
        return _create_empty_chart("Error creating behavioral analysis chart")

def create_threat_score_breakdown_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create breakdown of threat score components."""
    if not events_data:
        return _create_empty_chart("No data available for score breakdown")
    
    try:
        # This would require detailed score breakdown data
        # For now, create a simplified version
        
        df = pd.DataFrame(events_data)
        
        # Calculate average scores by threat level
        threat_levels = ['low', 'medium', 'high', 'critical']
        level_data = []
        
        for level in threat_levels:
            level_events = df[df['threat_score'].apply(lambda x: _get_threat_level(x) == level)]
            if len(level_events) > 0:
                level_data.append({
                    'threat_level': level,
                    'avg_anomaly_score': level_events['anomaly_score'].mean(),
                    'avg_behavior_score': level_events['behavior_score'].mean(),
                    'count': len(level_events)
                })
        
        if not level_data:
            return _create_empty_chart("Insufficient data for breakdown")
        
        breakdown_df = pd.DataFrame(level_data)
        
        fig = go.Figure()
        
        fig.add_trace(go.Bar(
            name='Anomaly Score',
            x=breakdown_df['threat_level'],
            y=breakdown_df['avg_anomaly_score'],
            marker_color='#f39c12'
        ))
        
        fig.add_trace(go.Bar(
            name='Behavior Score',
            x=breakdown_df['threat_level'],
            y=breakdown_df['avg_behavior_score'],
            marker_color='#3498db'
        ))
        
        fig.update_layout(
            title="Threat Score Component Breakdown",
            xaxis_title="Threat Level",
            yaxis_title="Average Score",
            barmode='group',
            height=400,
            template="plotly_white"
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error creating threat score breakdown chart: {e}")
        return _create_empty_chart("Error creating score breakdown chart")

def _get_threat_level(score: float) -> str:
    """Convert threat score to threat level."""
    if score >= 0.9:
        return 'critical'
    elif score >= 0.7:
        return 'high'
    elif score >= 0.5:
        return 'medium'
    else:
        return 'low'

def _create_empty_chart(message: str) -> go.Figure:
    """Create an empty chart with a message."""
    fig = go.Figure()
    fig.add_annotation(
        text=message,
        xref="paper", yref="paper",
        x=0.5, y=0.5,
        showarrow=False,
        font=dict(size=16, color="gray")
    )
    fig.update_layout(
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        plot_bgcolor='white',
        height=300
    )
    return fig

# Callbacks for the analytics tab
@callback(
    [Output('threat-timeline-chart', 'figure'),
     Output('threat-distribution-chart', 'figure'),
     Output('anomaly-correlation-chart', 'figure'),
     Output('source-ip-analysis-chart', 'figure'),
     Output('protocol-analysis-chart', 'figure'),
     Output('behavioral-patterns-chart', 'figure'),
     Output('threat-score-breakdown-chart', 'figure')],
    [Input('analytics-data-store', 'data'),
     Input('analytics-interval', 'n_intervals')]
)
def update_analytics_charts(analytics_data, n_intervals):
    """Update all analytics charts with new data."""
    if not analytics_data:
        empty_chart = _create_empty_chart("Loading data...")
        return [empty_chart] * 7
    
    try:
        events_data = analytics_data.get('events', [])
        
        timeline_chart = create_threat_timeline_chart(events_data)
        distribution_chart = create_threat_distribution_chart(events_data)
        correlation_chart = create_anomaly_correlation_chart(events_data)
        ip_analysis_chart = create_source_ip_analysis_chart(events_data)
        protocol_analysis_chart = create_protocol_analysis_chart(events_data)
        behavioral_chart = create_behavioral_patterns_chart(events_data)
        breakdown_chart = create_threat_score_breakdown_chart(events_data)
        
        return [
            timeline_chart,
            distribution_chart,
            correlation_chart,
            ip_analysis_chart,
            protocol_analysis_chart,
            behavioral_chart,
            breakdown_chart
        ]
        
    except Exception as e:
        logger.error(f"Error updating analytics charts: {e}")
        error_chart = _create_empty_chart("Error loading charts")
        return [error_chart] * 7

@callback(
    Output('custom-date-range', 'style'),
    Input('time-range-filter', 'value')
)
def toggle_custom_date_range(selected_range):
    """Show/hide custom date range controls."""
    if selected_range == 'custom':
        return {'display': 'block'}
    else:
        return {'display': 'none'}