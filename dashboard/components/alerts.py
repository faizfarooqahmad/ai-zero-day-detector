import dash_bootstrap_components as dbc
from dash import html, dcc, Input, Output, callback
import logging
from typing import List, Dict, Any
from datetime import datetime

logger = logging.getLogger(__name__)

def create_alert_panel(alert_data: List[Dict[str, Any]]) -> html.Div:
    """Create the main alert panel component."""
    if not alert_data:
        return html.Div([
            html.H5("Alerts & Notifications", className="text-center"),
            html.Div("No recent alerts", className="text-muted text-center p-3")
        ], className="alert-panel")
    
    # Sort alerts by threat score (highest first)
    sorted_alerts = sorted(alert_data, key=lambda x: x.get('threat_score', 0), reverse=True)
    
    alert_items = []
    for alert in sorted_alerts[:10]:  # Show top 10 alerts
        alert_item = create_alert_item(alert)
        alert_items.append(alert_item)
    
    return html.Div([
        html.H5("High Priority Alerts", className="text-center mb-3"),
        html.Div(alert_items, style={"maxHeight": "500px", "overflowY": "auto"})
    ], className="alert-panel border rounded p-3")

def create_alert_item(alert: Dict[str, Any]) -> dbc.Alert:
    """Create an individual alert item."""
    threat_score = alert.get('threat_score', 0)
    threat_level = alert.get('threat_level', 'low')
    
    # Determine alert color based on threat level
    color_map = {
        'critical': 'danger',
        'high': 'warning',
        'medium': 'info',
        'low': 'secondary'
    }
    color = color_map.get(threat_level, 'secondary')
    
    # Format timestamp
    timestamp = alert.get('timestamp', '')
    try:
        dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        formatted_time = dt.strftime('%H:%M:%S')
    except:
        formatted_time = timestamp
    
    return dbc.Alert([
        html.Div([
            html.Div([
                html.Strong(f"Threat Score: {threat_score:.3f}"),
                html.Span(f" ({threat_level.upper()})", 
                         className=f"badge bg-{color} ms-2")
            ], className="d-flex justify-content-between align-items-center"),
            
            html.P([
                html.Small(f"Event: {alert.get('event_id', 'Unknown')}"),
                html.Br(),
                html.Small(f"Source: {alert.get('source_ip', 'Unknown')} → {alert.get('destination_ip', 'Unknown')}"),
                html.Br(),
                html.Small(f"Time: {formatted_time}")
            ], className="mb-1"),
            
            html.Div([
                html.Small("Recommendations:", className="fw-bold"),
                html.Ul([html.Li(rec) for rec in alert.get('recommendations', [])[:2]], 
                       className="small mb-0")
            ])
        ])
    ], color=color, className="mb-2")

def create_alert_summary(statistics: Dict[str, Any]) -> dbc.Card:
    """Create an alert summary card."""
    if not statistics:
        return dbc.Card([
            dbc.CardHeader("Threat Summary"),
            dbc.CardBody("Loading statistics...")
        ])
    
    return dbc.Card([
        dbc.CardHeader("Threat Summary (Last 24h)"),
        dbc.CardBody([
            html.Div([
                html.Div([
                    html.H4(statistics.get('high_threat_count', 0), 
                           className="text-danger text-center"),
                    html.P("High+ Threats", className="text-center text-muted mb-0")
                ], className="col-4"),
                
                html.Div([
                    html.H4(statistics.get('anomaly_count', 0), 
                           className="text-warning text-center"),
                    html.P("Anomalies", className="text-center text-muted mb-0")
                ], className="col-4"),
                
                html.Div([
                    html.H4(f"{statistics.get('anomaly_rate', 0)*100:.1f}%", 
                           className="text-info text-center"),
                    html.P("Anomaly Rate", className="text-center text-muted mb-0")
                ], className="col-4"),
            ], className="row text-center")
        ])
    ])

def create_high_priority_alerts_table(alerts_data: List[Dict[str, Any]]) -> html.Div:
    """Create a table view of high priority alerts."""
    if not alerts_data:
        return html.Div("No high priority alerts", className="text-muted p-3")
    
    # Filter high priority alerts (threat_score > 0.7)
    high_priority_alerts = [
        alert for alert in alerts_data 
        if alert.get('threat_score', 0) > 0.7
    ]
    
    if not high_priority_alerts:
        return html.Div("No high priority alerts in the selected period", 
                       className="text-muted p-3")
    
    # Create table rows
    table_rows = []
    for alert in high_priority_alerts[:10]:  # Limit to 10 alerts
        timestamp = alert.get('timestamp', '')
        try:
            dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            formatted_time = dt.strftime('%m/%d %H:%M:%S')
        except:
            formatted_time = timestamp
        
        row = html.Tr([
            html.Td(formatted_time),
            html.Td(alert.get('event_id', 'Unknown')),
            html.Td(alert.get('source_ip', 'Unknown')),
            html.Td(alert.get('destination_ip', 'Unknown')),
            html.Td(f"{alert.get('threat_score', 0):.3f}"),
            html.Td(alert.get('threat_level', 'unknown').upper()),
            html.Td("✓" if alert.get('anomaly_detected', False) else "✗")
        ])
        table_rows.append(row)
    
    return html.Div([
        html.H5("High Priority Alerts Table", className="mb-3"),
        dbc.Table([
            html.Thead(html.Tr([
                html.Th("Time"),
                html.Th("Event ID"),
                html.Th("Source IP"),
                html.Th("Destination IP"),
                html.Th("Threat Score"),
                html.Th("Level"),
                html.Th("Anomaly")
            ])),
            html.Tbody(table_rows)
        ], striped=True, bordered=True, hover=True, responsive=True)
    ])

def generate_alert_notification(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Generate a notification payload for an alert."""
    return {
        'type': 'security_alert',
        'timestamp': datetime.now().isoformat(),
        'alert_id': alert.get('event_id', 'unknown'),
        'severity': alert.get('threat_level', 'low'),
        'score': alert.get('threat_score', 0),
        'source': alert.get('source_ip', 'unknown'),
        'destination': alert.get('destination_ip', 'unknown'),
        'message': f"Security alert detected: {alert.get('event_id', 'unknown')}",
        'recommendations': alert.get('recommendations', [])
    }

# Callbacks for alert components
@callback(
    Output('alert-panel-container', 'children'),
    [Input('alert-data-store', 'data'),
     Input('alert-interval', 'n_intervals')]
)
def update_alert_panel(alert_data, n_intervals):
    """Update the alert panel with new data."""
    if not alert_data:
        return create_alert_panel([])
    
    return create_alert_panel(alert_data.get('alerts', []))

@callback(
    Output('alert-summary-container', 'children'),
    Input('statistics-data-store', 'data')
)
def update_alert_summary(statistics_data):
    """Update the alert summary with new statistics."""
    if not statistics_data:
        return create_alert_summary({})
    
    return create_alert_summary(statistics_data)