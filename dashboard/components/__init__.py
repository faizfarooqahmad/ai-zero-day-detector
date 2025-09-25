"""
Dashboard components for the AI Zero-Day Attack Detection System.

This package contains reusable components for the real-time monitoring dashboard.
"""

from .real_time import (
    create_real_time_tab,
    create_threat_gauge,
    create_events_table,
    create_system_metrics_display,
    update_real_time_charts
)

from .analytics import (
    create_analytics_tab,
    create_threat_timeline_chart,
    create_threat_distribution_chart,
    create_anomaly_correlation_chart,
    create_source_ip_analysis_chart,
    create_protocol_analysis_chart,
    create_behavioral_patterns_chart,
    create_threat_score_breakdown_chart,
    update_analytics_charts,
    toggle_custom_date_range
)

from .alerts import (
    create_alert_panel,
    create_alert_summary,
    create_high_priority_alerts_table,
    generate_alert_notification
)

# Component exports for easy importing
__all__ = [
    # Real-time monitoring components
    'create_real_time_tab',
    'create_threat_gauge',
    'create_events_table',
    'create_system_metrics_display',
    'update_real_time_charts',
    
    # Analytics components
    'create_analytics_tab',
    'create_threat_timeline_chart',
    'create_threat_distribution_chart',
    'create_anomaly_correlation_chart',
    'create_source_ip_analysis_chart',
    'create_protocol_analysis_chart',
    'create_behavioral_patterns_chart',
    'create_threat_score_breakdown_chart',
    'update_analytics_charts',
    'toggle_custom_date_range',
    
    # Alert components
    'create_alert_panel',
    'create_alert_summary',
    'create_high_priority_alerts_table',
    'generate_alert_notification',
]

# Package metadata
__version__ = '1.0.0'
__description__ = 'Dashboard components for zero-day attack detection system'
__author__ = 'Security AI Team'

# Component categories for organized imports
REAL_TIME_COMPONENTS = [
    'create_real_time_tab',
    'create_threat_gauge',
    'create_events_table',
    'create_system_metrics_display',
    'update_real_time_charts'
]

ANALYTICS_COMPONENTS = [
    'create_analytics_tab',
    'create_threat_timeline_chart',
    'create_threat_distribution_chart',
    'create_anomaly_correlation_chart',
    'create_source_ip_analysis_chart',
    'create_protocol_analysis_chart',
    'create_behavioral_patterns_chart',
    'create_threat_score_breakdown_chart',
    'update_analytics_charts',
    'toggle_custom_date_range'
]

ALERT_COMPONENTS = [
    'create_alert_panel',
    'create_alert_summary',
    'create_high_priority_alerts_table',
    'generate_alert_notification'
]

def get_component_categories():
    """Return available component categories."""
    return {
        'real_time': REAL_TIME_COMPONENTS,
        'analytics': ANALYTICS_COMPONENTS,
        'alerts': ALERT_COMPONENTS
    }

def import_component(component_name: str):
    """Dynamically import a component by name."""
    import importlib
    
    if component_name in REAL_TIME_COMPONENTS:
        from . import real_time
        return getattr(real_time, component_name)
    elif component_name in ANALYTICS_COMPONENTS:
        from . import analytics
        return getattr(analytics, component_name)
    elif component_name in ALERT_COMPONENTS:
        from . import alerts
        return getattr(alerts, component_name)
    else:
        raise ValueError(f"Component '{component_name}' not found")

class ComponentRegistry:
    """Registry for managing dashboard components."""
    
    def __init__(self):
        self._components = {}
        self._load_components()
    
    def _load_components(self):
        """Load all available components."""
        # Real-time components
        from .real_time import (
            create_real_time_tab, create_threat_gauge, create_events_table,
            create_system_metrics_display, update_real_time_charts
        )
        
        self._components.update({
            'create_real_time_tab': create_real_time_tab,
            'create_threat_gauge': create_threat_gauge,
            'create_events_table': create_events_table,
            'create_system_metrics_display': create_system_metrics_display,
            'update_real_time_charts': update_real_time_charts,
        })
        
        # Analytics components
        from .analytics import (
            create_analytics_tab, create_threat_timeline_chart,
            create_threat_distribution_chart, create_anomaly_correlation_chart,
            create_source_ip_analysis_chart, create_protocol_analysis_chart,
            create_behavioral_patterns_chart, create_threat_score_breakdown_chart,
            update_analytics_charts, toggle_custom_date_range
        )
        
        self._components.update({
            'create_analytics_tab': create_analytics_tab,
            'create_threat_timeline_chart': create_threat_timeline_chart,
            'create_threat_distribution_chart': create_threat_distribution_chart,
            'create_anomaly_correlation_chart': create_anomaly_correlation_chart,
            'create_source_ip_analysis_chart': create_source_ip_analysis_chart,
            'create_protocol_analysis_chart': create_protocol_analysis_chart,
            'create_behavioral_patterns_chart': create_behavioral_patterns_chart,
            'create_threat_score_breakdown_chart': create_threat_score_breakdown_chart,
            'update_analytics_charts': update_analytics_charts,
            'toggle_custom_date_range': toggle_custom_date_range,
        })
        
        # Alert components
        from .alerts import (
            create_alert_panel, create_alert_summary,
            create_high_priority_alerts_table, generate_alert_notification
        )
        
        self._components.update({
            'create_alert_panel': create_alert_panel,
            'create_alert_summary': create_alert_summary,
            'create_high_priority_alerts_table': create_high_priority_alerts_table,
            'generate_alert_notification': generate_alert_notification,
        })
    
    def get_component(self, name: str):
        """Get a component by name."""
        if name not in self._components:
            raise KeyError(f"Component '{name}' not found in registry")
        return self._components[name]
    
    def list_components(self):
        """List all available components."""
        return list(self._components.keys())
    
    def get_components_by_type(self, component_type: str):
        """Get components by type (real_time, analytics, alerts)."""
        type_map = {
            'real_time': REAL_TIME_COMPONENTS,
            'analytics': ANALYTICS_COMPONENTS,
            'alerts': ALERT_COMPONENTS
        }
        
        if component_type not in type_map:
            raise ValueError(f"Invalid component type: {component_type}")
        
        return {name: self._components[name] for name in type_map[component_type] 
                if name in self._components}

# Create global registry instance
component_registry = ComponentRegistry()

# Convenience functions for common operations
def create_dashboard_layout():
    """Create the complete dashboard layout using all components."""
    from .real_time import create_real_time_tab
    from .analytics import create_analytics_tab
    from .alerts import create_alert_panel
    
    # This would typically create the main layout structure
    # Actual implementation would be in app.py
    return {
        'real_time_tab': create_real_time_tab(),
        'analytics_tab': create_analytics_tab(),
        'alert_panel': create_alert_panel([])
    }

def initialize_components():
    """Initialize all dashboard components."""
    # Placeholder for any initialization logic needed by components
    print("Dashboard components initialized successfully")
    return True

# Export the registry for external use
__registry__ = component_registry