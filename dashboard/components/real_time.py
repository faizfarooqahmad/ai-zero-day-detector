import dash
from dash import dcc, html, Input, Output, callback, dash_table
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

def create_real_time_tab():
    """Create the real-time monitoring tab layout."""
    return html.Div([
        html.Div([
            html.H3("Real-Time Threat Monitoring", 
                   className="text-center mb-4 text-primary"),
            
            # Key metrics summary
            html.Div([
                html.Div([
                    html.Div([
                        html.Div([
                            html.H4("0", id="total-events", className="metric-value text-info"),
                            html.P("Total Events", className="metric-label")
                        ], className="metric-card", id="total-events-card")
                    ], className="col-md-3"),
                    
                    html.Div([
                        html.Div([
                            html.H4("0", id="anomaly-count", className="metric-value text-warning"),
                            html.P("Anomalies Detected", className="metric-label")
                        ], className="metric-card", id="anomaly-count-card")
                    ], className="col-md-3"),
                    
                    html.Div([
                        html.Div([
                            html.H4("0", id="high-threat-count", className="metric-value text-danger"),
                            html.P("High Threats", className="metric-label")
                        ], className="metric-card", id="high-threat-card")
                    ], className="col-md-3"),
                    
                    html.Div([
                        html.Div([
                            html.H4("0.0/s", id="events-per-second", className="metric-value text-success"),
                            html.P("Events per Second", className="metric-label")
                        ], className="metric-card", id="eps-card")
                    ], className="col-md-3"),
                ], className="row mb-4"),
            ], className="container-fluid"),
            
            # Main monitoring charts
            html.Div([
                html.Div([
                    dcc.Graph(id='real-time-threat-chart'),
                ], className="col-md-8"),
                
                html.Div([
                    dcc.Graph(id='threat-gauge-chart'),
                    html.Div([
                        html.H5("Current Threat Level", className="text-center mt-3"),
                        html.H2(id="current-threat-level", className="text-center threat-critical")
                    ], className="mt-3")
                ], className="col-md-4"),
            ], className="row mb-4"),
            
            # Secondary charts
            html.Div([
                html.Div([
                    dcc.Graph(id='anomaly-score-chart'),
                ], className="col-md-6"),
                
                html.Div([
                    dcc.Graph(id='behavior-score-chart'),
                ], className="col-md-6"),
            ], className="row mb-4"),
            
            # Recent events table
            html.Div([
                html.H4("Recent Security Events", className="mb-3"),
                html.Div(id="recent-events-table"),
            ], className="container-fluid"),
            
        ], className="container-fluid"),
        
        # Hidden components for data management
        dcc.Store(id='real-time-data-store', data={'events': [], 'statistics': {}}),
        dcc.Interval(id='real-time-interval', interval=2000, n_intervals=0),  # Update every 2 seconds
        dcc.Interval(id='slow-interval', interval=10000, n_intervals=0),  # Update every 10 seconds
        
    ])

def create_threat_gauge(current_score: float) -> go.Figure:
    """Create a threat level gauge chart."""
    # Determine threat level and color
    if current_score >= 0.9:
        level = "CRITICAL"
        color = "red"
    elif current_score >= 0.7:
        level = "HIGH"
        color = "orange"
    elif current_score >= 0.5:
        level = "MEDIUM"
        color = "yellow"
    else:
        level = "LOW"
        color = "green"
    
    fig = go.Figure(go.Indicator(
        mode = "gauge+number+delta",
        value = current_score * 100,
        domain = {'x': [0, 1], 'y': [0, 1]},
        title = {'text': f"THREAT LEVEL: {level}", 'font': {'size': 20}},
        delta = {'reference': 50, 'increasing': {'color': "red"}},
        gauge = {
            'axis': {'range': [0, 100], 'tickwidth': 1, 'tickcolor': "darkblue"},
            'bar': {'color': color},
            'bgcolor': "white",
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, 50], 'color': 'lightgreen'},
                {'range': [50, 70], 'color': 'yellow'},
                {'range': [70, 90], 'color': 'orange'},
                {'range': [90, 100], 'color': 'red'}
            ],
            'threshold': {
                'line': {'color': "black", 'width': 4},
                'thickness': 0.75,
                'value': current_score * 100
            }
        }
    ))
    
    fig.update_layout(
        height=300,
        margin=dict(l=20, r=20, t=50, b=20),
        font={'color': "darkblue", 'family': "Arial"}
    )
    
    return fig

def create_events_table(events_data: List[Dict[str, Any]]) -> dash_table.DataTable:
    """Create a table of recent security events."""
    if not events_data:
        return html.Div("No recent events", className="text-muted p-3")
    
    # Convert to DataFrame for easier handling
    df = pd.DataFrame(events_data)
    
    # Select and format columns for display
    display_columns = ['timestamp', 'event_id', 'source_ip', 'destination_ip', 
                      'threat_score', 'threat_level', 'anomaly_detected']
    
    # Ensure we only use available columns
    available_columns = [col for col in display_columns if col in df.columns]
    
    # Format the data
    formatted_data = []
    for event in events_data[:20]:  # Show last 20 events
        formatted_event = {}
        for col in available_columns:
            if col == 'timestamp':
                # Format timestamp
                try:
                    dt = datetime.fromisoformat(event[col].replace('Z', '+00:00'))
                    formatted_event[col] = dt.strftime('%H:%M:%S')
                except:
                    formatted_event[col] = event[col]
            elif col == 'threat_score':
                formatted_event[col] = f"{event[col]:.3f}"
            elif col == 'threat_level':
                # Add color coding
                level = event.get('threat_level', 'low')
                formatted_event[col] = level.upper()
            else:
                formatted_event[col] = event[col]
        formatted_data.append(formatted_event)
    
    # Create the data table
    table = dash_table.DataTable(
        id='recent-events-datatable',
        columns=[{"name": col.replace('_', ' ').title(), "id": col} for col in available_columns],
        data=formatted_data,
        style_cell={
            'textAlign': 'left',
            'padding': '10px',
            'fontFamily': 'Arial',
            'fontSize': '12px'
        },
        style_header={
            'backgroundColor': 'rgb(230, 230, 230)',
            'fontWeight': 'bold',
            'textAlign': 'center'
        },
        style_data_conditional=[
            {
                'if': {
                    'filter_query': '{threat_level} = "CRITICAL"',
                },
                'backgroundColor': '#ffcccc',
                'color': 'black'
            },
            {
                'if': {
                    'filter_query': '{threat_level} = "HIGH"',
                },
                'backgroundColor': '#ffe6cc',
                'color': 'black'
            },
            {
                'if': {
                    'filter_query': '{anomaly_detected} = True',
                },
                'fontWeight': 'bold'
            }
        ],
        page_size=10,
        sort_action='native',
        filter_action='native',
        style_table={'overflowX': 'auto', 'height': '400px', 'overflowY': 'auto'}
    )
    
    return table

def create_system_metrics_display(metrics: Dict[str, Any]) -> html.Div:
    """Create a display for system metrics."""
    if not metrics:
        return html.Div("Loading system metrics...", className="text-muted")
    
    return html.Div([
        html.H5("System Performance", className="mb-3"),
        html.Div([
            html.Div([
                html.Span("CPU Usage: "),
                html.Span(f"{metrics.get('cpu_percent', 0):.1f}%", 
                         className="fw-bold text-success"),
                dcc.Graph(
                    figure=create_mini_gauge(metrics.get('cpu_percent', 0), 'CPU', 100),
                    config={'displayModeBar': False},
                    style={'height': '80px'}
                )
            ], className="col-md-3 text-center"),
            
            html.Div([
                html.Span("Memory Usage: "),
                html.Span(f"{metrics.get('memory_percent', 0):.1f}%", 
                         className="fw-bold text-info"),
                dcc.Graph(
                    figure=create_mini_gauge(metrics.get('memory_percent', 0), 'Memory', 100),
                    config={'displayModeBar': False},
                    style={'height': '80px'}
                )
            ], className="col-md-3 text-center"),
            
            html.Div([
                html.Span("Events Processed: "),
                html.Span(f"{metrics.get('processed_count', 0):,}", 
                         className="fw-bold text-primary"),
                html.Br(),
                html.Small(f"{metrics.get('events_per_second', 0):.1f} events/sec", 
                          className="text-muted")
            ], className="col-md-3 text-center"),
            
            html.Div([
                html.Span("Uptime: "),
                html.Span(_format_uptime(metrics.get('uptime_seconds', 0)), 
                         className="fw-bold text-warning"),
                html.Br(),
                html.Small("System runtime", className="text-muted")
            ], className="col-md-3 text-center"),
        ], className="row")
    ], className="system-metrics-panel p-3 border rounded")

def create_mini_gauge(value: float, title: str, max_value: float) -> go.Figure:
    """Create a mini gauge for system metrics."""
    fig = go.Figure(go.Indicator(
        mode = "gauge+number",
        value = value,
        number = {'suffix': '%', 'font': {'size': 14}},
        domain = {'x': [0, 1], 'y': [0, 1]},
        gauge = {
            'axis': {'range': [0, max_value], 'visible': False},
            'bar': {'color': "blue"},
            'steps': [
                {'range': [0, 50], 'color': "lightgreen"},
                {'range': [50, 80], 'color': "yellow"},
                {'range': [80, max_value], 'color': "red"}
            ],
        }
    ))
    
    fig.update_layout(
        height=80,
        margin=dict(l=10, r=10, t=20, b=10),
        title=dict(text=title, font=dict(size=12))
    )
    
    return fig

def _format_uptime(seconds: float) -> str:
    """Format uptime in a human-readable way."""
    if seconds < 60:
        return f"{int(seconds)}s"
    elif seconds < 3600:
        return f"{int(seconds/60)}m"
    elif seconds < 86400:
        return f"{int(seconds/3600)}h"
    else:
        return f"{int(seconds/86400)}d"

# Callbacks for real-time updates
@callback(
    [Output('real-time-threat-chart', 'figure'),
     Output('threat-gauge-chart', 'figure'),
     Output('anomaly-score-chart', 'figure'),
     Output('behavior-score-chart', 'figure'),
     Output('recent-events-table', 'children'),
     Output('total-events', 'children'),
     Output('anomaly-count', 'children'),
     Output('high-threat-count', 'children'),
     Output('events-per-second', 'children'),
     Output('current-threat-level', 'children'),
     Output('current-threat-level', 'className')],
    [Input('real-time-interval', 'n_intervals'),
     Input('real-time-data-store', 'data')]
)
def update_real_time_charts(n_intervals, stored_data):
    """Update all real-time charts and displays."""
    try:
        events_data = stored_data.get('events', [])
        statistics = stored_data.get('statistics', {})
        
        if not events_data:
            # Return empty charts if no data
            empty_fig = _create_empty_chart("Waiting for data...")
            empty_table = html.Div("No events received yet", className="text-muted")
            
            return (empty_fig, empty_fig, empty_fig, empty_fig, empty_table, 
                   "0", "0", "0", "0.0/s", "LOW", "text-center threat-low")
        
        # Get recent events (last 50 for charts)
        recent_events = events_data[-50:] if len(events_data) > 50 else events_data
        
        # Create main threat chart
        threat_chart = _create_threat_timeline(recent_events)
        
        # Create threat gauge with latest score
        latest_score = recent_events[-1]['threat_score'] if recent_events else 0.0
        gauge_chart = create_threat_gauge(latest_score)
        
        # Create anomaly score chart
        anomaly_chart = _create_anomaly_chart(recent_events)
        
        # Create behavior score chart
        behavior_chart = _create_behavior_chart(recent_events)
        
        # Create events table
        events_table = create_events_table(events_data[-20:])  # Last 20 events
        
        # Update metrics
        total_events = statistics.get('processed_count', 0)
        anomaly_count = statistics.get('anomaly_count', 0)
        high_threat_count = statistics.get('high_threat_count', 0)
        events_per_second = statistics.get('events_per_second', 0)
        
        # Determine current threat level
        threat_level_text, threat_level_class = _get_threat_level_display(latest_score)
        
        return (threat_chart, gauge_chart, anomaly_chart, behavior_chart, events_table,
               f"{total_events:,}", f"{anomaly_count:,}", f"{high_threat_count:,}",
               f"{events_per_second:.1f}/s", threat_level_text, threat_level_class)
        
    except Exception as e:
        logger.error(f"Error updating real-time charts: {e}")
        error_fig = _create_empty_chart("Error updating display")
        error_msg = html.Div(f"Error: {str(e)}", className="text-danger")
        
        return (error_fig, error_fig, error_fig, error_fig, error_msg,
               "0", "0", "0", "0.0/s", "ERROR", "text-center text-danger")

def _create_threat_timeline(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create the main threat timeline chart."""
    df = pd.DataFrame(events_data)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')
    
    fig = go.Figure()
    
    # Add threat score line
    fig.add_trace(go.Scatter(
        x=df['timestamp'],
        y=df['threat_score'],
        mode='lines+markers',
        name='Threat Score',
        line=dict(color='#e74c3c', width=3),
        marker=dict(size=6),
        hovertemplate=(
            '<b>Time:</b> %{x}<br>' +
            '<b>Threat Score:</b> %{y:.3f}<br>' +
            '<extra></extra>'
        )
    ))
    
    # Add threshold lines
    fig.add_hline(y=0.9, line_dash="dash", line_color="red",
                 annotation_text="Critical", annotation_position="top left")
    fig.add_hline(y=0.7, line_dash="dash", line_color="orange",
                 annotation_text="High", annotation_position="top left")
    fig.add_hline(y=0.5, line_dash="dash", line_color="yellow",
                 annotation_text="Medium", annotation_position="top left")
    
    fig.update_layout(
        title="Real-time Threat Score Timeline",
        xaxis_title="Time",
        yaxis_title="Threat Score",
        yaxis_range=[0, 1],
        height=400,
        template="plotly_white",
        showlegend=False
    )
    
    return fig

def _create_anomaly_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create anomaly score chart."""
    df = pd.DataFrame(events_data)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')
    
    fig = go.Figure()
    
    fig.add_trace(go.Scatter(
        x=df['timestamp'],
        y=df['anomaly_score'],
        mode='lines',
        name='Anomaly Score',
        line=dict(color='#f39c12', width=2),
        hovertemplate='<b>Anomaly Score:</b> %{y:.3f}<extra></extra>'
    ))
    
    # Highlight anomaly detections
    anomalies = df[df['anomaly_detected'] == True]
    if len(anomalies) > 0:
        fig.add_trace(go.Scatter(
            x=anomalies['timestamp'],
            y=anomalies['anomaly_score'],
            mode='markers',
            name='Anomaly Detected',
            marker=dict(color='red', size=8, symbol='x'),
            hovertemplate='<b>ANOMALY DETECTED</b><br>Score: %{y:.3f}<extra></extra>'
        ))
    
    fig.update_layout(
        title="Anomaly Score",
        xaxis_title="Time",
        yaxis_title="Score",
        yaxis_range=[0, 1],
        height=300,
        template="plotly_white",
        showlegend=False
    )
    
    return fig

def _create_behavior_chart(events_data: List[Dict[str, Any]]) -> go.Figure:
    """Create behavior score chart."""
    df = pd.DataFrame(events_data)
    df['timestamp'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('timestamp')
    
    fig = go.Figure()
    
    fig.add_trace(go.Scatter(
        x=df['timestamp'],
        y=df['behavior_score'],
        mode='lines',
        name='Behavior Score',
        line=dict(color='#3498db', width=2),
        hovertemplate='<b>Behavior Score:</b> %{y:.3f}<extra></extra>'
    ))
    
    fig.update_layout(
        title="Behavioral Analysis Score",
        xaxis_title="Time",
        yaxis_title="Score",
        yaxis_range=[0, 1],
        height=300,
        template="plotly_white",
        showlegend=False
    )
    
    return fig

def _get_threat_level_display(score: float) -> tuple:
    """Get threat level text and CSS class for display."""
    if score >= 0.9:
        return "CRITICAL", "text-center threat-critical"
    elif score >= 0.7:
        return "HIGH", "text-center threat-high"
    elif score >= 0.5:
        return "MEDIUM", "text-center threat-medium"
    else:
        return "LOW", "text-center threat-low"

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

# Callback to fetch data from API
@callback(
    Output('real-time-data-store', 'data'),
    [Input('real-time-interval', 'n_intervals'),
     Input('slow-interval', 'n_intervals')]
)
def fetch_real_time_data(fast_interval, slow_interval):
    """Fetch real-time data from the API."""
    try:
        # This would make actual API calls in a real implementation
        # For now, return sample data structure
        
        # Simulate API response
        sample_events = _generate_sample_events(10)  # Generate 10 sample events
        sample_stats = {
            'processed_count': 1000 + slow_interval * 5,
            'anomaly_count': 50 + slow_interval,
            'high_threat_count': 20 + slow_interval // 2,
            'events_per_second': 5.2 + np.random.random() * 2,
            'uptime_seconds': 3600 + slow_interval * 10
        }
        
        return {
            'events': sample_events,
            'statistics': sample_stats
        }
        
    except Exception as e:
        logger.error(f"Error fetching real-time data: {e}")
        return {'events': [], 'statistics': {}}

def _generate_sample_events(count: int) -> List[Dict[str, Any]]:
    """Generate sample events for demonstration."""
    events = []
    base_time = datetime.now() - timedelta(minutes=60)
    
    for i in range(count):
        threat_score = max(0, min(1, 0.3 + 0.6 * (i % 20) / 20))
        anomaly_score = threat_score * 0.8 + np.random.random() * 0.2
        behavior_score = threat_score * 0.6 + np.random.random() * 0.3
        
        event = {
            'timestamp': (base_time + timedelta(minutes=i*3)).isoformat(),
            'event_id': f"event_{1000 + i}",
            'threat_score': threat_score,
            'anomaly_score': anomaly_score,
            'behavior_score': behavior_score,
            'anomaly_detected': anomaly_score > 0.7,
            'threat_level': _get_threat_level_display(threat_score)[0].lower(),
            'source_ip': f"192.168.1.{i % 255}",
            'destination_ip': f"10.0.0.{i % 100}",
            'event_type': 'network_connection'
        }
        events.append(event)
    
    return events