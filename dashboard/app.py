import dash
from dash import dcc, html, Input, Output, callback
import plotly.graph_objects as go
import plotly.express as px
import pandas as pd
from datetime import datetime, timedelta
import requests
import logging

logger = logging.getLogger(__name__)

# Initialize the Dash app
app = dash.Dash(__name__, title="Zero-Day Attack Detection Dashboard")
app.config.suppress_callback_exceptions = True

# Sample data (in production, this would come from API)
sample_threat_data = pd.DataFrame({
    'timestamp': [datetime.now() - timedelta(minutes=i) for i in range(60)],
    'threat_score': [max(0, min(1, 0.3 + 0.6 * (i % 20) / 20)) for i in range(60)],
    'anomaly_score': [max(0, min(1, 0.2 + 0.5 * (i % 15) / 15)) for i in range(60)],
    'behavior_score': [max(0, min(1, 0.4 + 0.4 * (i % 25) / 25)) for i in range(60)]
})

def create_layout():
    return html.Div([
        html.Div([
            html.H1("AI-Powered Zero-Day Attack Detection", 
                   style={'textAlign': 'center', 'color': '#2c3e50'}),
            html.Div(id="last-update", style={'textAlign': 'center', 'color': '#7f8c8d'})
        ], className="header"),
        
        dcc.Tabs(id="main-tabs", value='real-time', children=[
            dcc.Tab(label='Real-time Monitoring', value='real-time', children=[
                html.Div([
                    dcc.Graph(id='real-time-threat-chart'),
                    dcc.Interval(id='interval-component', interval=5000, n_intervals=0)
                ])
            ]),
            
            dcc.Tab(label='Threat Analytics', value='analytics', children=[
                html.Div([
                    dcc.Graph(id='threat-distribution-chart'),
                    dcc.Graph(id='anomaly-timeline-chart')
                ])
            ]),
            
            dcc.Tab(label='System Health', value='system-health', children=[
                html.Div([
                    dcc.Graph(id='system-metrics-chart'),
                    html.Div(id='model-performance')
                ])
            ])
        ]),
        
        html.Div(id="alert-panel", className="alert-panel")
    ])

app.layout = create_layout

@app.callback(
    Output('real-time-threat-chart', 'figure'),
    Input('interval-component', 'n_intervals')
)
def update_real_time_chart(n):
    """Update real-time threat monitoring chart"""
    try:
        # In production, fetch real data from API
        # response = requests.get('http://localhost:8000/api/threats/recent')
        # data = response.json()
        
        # Using sample data for demonstration
        recent_data = sample_threat_data.tail(20)
        
        fig = go.Figure()
        
        # Add threat score line
        fig.add_trace(go.Scatter(
            x=recent_data['timestamp'],
            y=recent_data['threat_score'],
            mode='lines+markers',
            name='Threat Score',
            line=dict(color='#e74c3c', width=3)
        ))
        
        # Add anomaly score line
        fig.add_trace(go.Scatter(
            x=recent_data['timestamp'],
            y=recent_data['anomaly_score'],
            mode='lines',
            name='Anomaly Score',
            line=dict(color='#f39c12', width=2, dash='dash')
        ))
        
        # Add behavior score line
        fig.add_trace(go.Scatter(
            x=recent_data['timestamp'],
            y=recent_data['behavior_score'],
            mode='lines',
            name='Behavior Score',
            line=dict(color='#3498db', width=2, dash='dot')
        ))
        
        # Add threshold lines
        fig.add_hline(y=0.8, line_dash="dash", line_color="red",
                     annotation_text="High Threat", annotation_position="top left")
        fig.add_hline(y=0.6, line_dash="dash", line_color="orange",
                     annotation_text="Medium Threat", annotation_position="top left")
        
        fig.update_layout(
            title="Real-time Threat Monitoring",
            xaxis_title="Time",
            yaxis_title="Score",
            hovermode='x unified',
            height=500
        )
        
        return fig
        
    except Exception as e:
        logger.error(f"Error updating chart: {e}")
        return go.Figure()

if __name__ == '__main__':
    app.run_server(host='0.0.0.0', port=8050, debug=True)