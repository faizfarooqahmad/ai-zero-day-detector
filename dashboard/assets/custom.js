// Custom JavaScript for the zero-day detection dashboard

// Auto-refresh functionality
function setupAutoRefresh(interval = 30000) {
    setInterval(() => {
        if (document.visibilityState === 'visible') {
            window.dispatchEvent(new Event('refresh'));
        }
    }, interval);
}

// Threat level color coding
function getThreatLevelColor(score) {
    if (score >= 0.9) return '#e74c3c'; // Critical - red
    if (score >= 0.7) return '#e67e22'; // High - orange
    if (score >= 0.5) return '#f1c40f'; // Medium - yellow
    return '#2ecc71'; // Low - green
}

// Format threat score for display
function formatThreatScore(score) {
    return (score * 100).toFixed(1) + '%';
}

// Update dashboard metrics
function updateMetrics(metrics) {
    // Update metric cards
    document.querySelectorAll('.metric-card').forEach(card => {
        const metricType = card.dataset.metric;
        if (metrics[metricType] !== undefined) {
            const valueElement = card.querySelector('.metric-value');
            if (valueElement) {
                valueElement.textContent = metrics[metricType];
            }
        }
    });
}

// Show alert notification
function showAlert(message, level = 'warning') {
    const alertPanel = document.getElementById('alert-panel');
    if (!alertPanel) return;
    
    const alertItem = document.createElement('div');
    alertItem.className = `alert-item threat-${level}`;
    alertItem.innerHTML = `
        <div style="display: flex; justify-content: between; align-items: center;">
            <span>${message}</span>
            <button onclick="this.parentElement.parentElement.remove()" 
                    style="background: none; border: none; font-size: 1.2rem; cursor: pointer;">
                ×
            </button>
        </div>
    `;
    
    alertPanel.appendChild(alertItem);
    
    // Auto-remove after 10 seconds
    setTimeout(() => {
        if (alertItem.parentElement) {
            alertItem.remove();
        }
    }, 10000);
}

// Initialize dashboard when page loads
document.addEventListener('DOMContentLoaded', function() {
    console.log('Zero-Day Detection Dashboard initialized');
    
    // Setup auto-refresh
    setupAutoRefresh();
    
    // Add keyboard shortcuts
    document.addEventListener('keydown', function(e) {
        // Ctrl+R to manually refresh
        if (e.ctrlKey && e.key === 'r') {
            e.preventDefault();
            window.dispatchEvent(new Event('refresh'));
            showAlert('Dashboard refreshed manually', 'info');
        }
        
        // Ctrl+H to show/hide help
        if (e.ctrlKey && e.key === 'h') {
            e.preventDefault();
            // Toggle help panel
            const helpPanel = document.getElementById('help-panel');
            if (helpPanel) {
                helpPanel.style.display = helpPanel.style.display === 'none' ? 'block' : 'none';
            }
        }
    });
});

// Export functions for use in Dash callbacks
if (typeof window.dashboardUtils === 'undefined') {
    window.dashboardUtils = {
        getThreatLevelColor,
        formatThreatScore,
        showAlert,
        updateMetrics
    };
}