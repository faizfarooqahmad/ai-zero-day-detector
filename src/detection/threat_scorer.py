import numpy as np
from typing import Dict, Any, Tuple
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

class ThreatScorer:
    def __init__(self, weights: Dict[str, float] = None):
        self.weights = weights or {
            'anomaly_score': 0.6,
            'behavior_score': 0.3,
            'context_bonus': 0.1
        }
        
        # Threat intelligence patterns (simplified)
        self.suspicious_ips = set()
        self.suspicious_ports = {4444, 31337, 12345}  # Common malware ports
        self.suspicious_protocols = {'icmp', 'arp'}  # Protocols often used in attacks
        
    def calculate_score(self, 
                       anomaly_result: Tuple[bool, float], 
                       behavior_score: float,
                       event_data: Dict[str, Any]) -> float:
        """Calculate comprehensive threat score"""
        try:
            anomaly_detected, anomaly_score = anomaly_result
            
            # Base scores
            base_anomaly_score = anomaly_score if anomaly_detected else 0.0
            base_behavior_score = behavior_score
            
            # Contextual adjustments
            context_bonus = self._calculate_context_bonus(event_data)
            
            # Weighted combination
            threat_score = (
                self.weights['anomaly_score'] * base_anomaly_score +
                self.weights['behavior_score'] * base_behavior_score +
                self.weights['context_bonus'] * context_bonus
            )
            
            # Apply non-linear scaling (emphasize high scores)
            threat_score = self._apply_nonlinear_scaling(threat_score)
            
            # Ensure score is between 0 and 1
            threat_score = max(0.0, min(1.0, threat_score))
            
            return threat_score
            
        except Exception as e:
            logger.error(f"Error calculating threat score: {e}")
            return 0.0
    
    def _calculate_context_bonus(self, event_data: Dict[str, Any]) -> float:
        """Calculate bonus based on contextual information"""
        bonus = 0.0
        
        # Check for suspicious IPs
        source_ip = event_data.get('source_ip', '')
        if source_ip in self.suspicious_ips:
            bonus += 0.3
            
        # Check for suspicious ports
        dest_port = event_data.get('destination_port', 0)
        if dest_port in self.suspicious_ports:
            bonus += 0.2
            
        # Check for suspicious protocols
        protocol = event_data.get('protocol', '').lower()
        if protocol in self.suspicious_protocols:
            bonus += 0.1
            
        # Check for unusual times (off-hours)
        if self._is_off_hours():
            bonus += 0.1
            
        # Check for high data transfer
        src_bytes = event_data.get('src_bytes', 0)
        dst_bytes = event_data.get('dst_bytes', 0)
        if src_bytes > 1000000 or dst_bytes > 1000000:  # 1MB threshold
            bonus += 0.1
            
        # Check for multiple failed attempts
        failed_attempts = event_data.get('failed_attempts', 0)
        if failed_attempts > 5:
            bonus += min(0.2, failed_attempts * 0.02)
            
        return min(bonus, 1.0)  # Cap at 1.0
    
    def _is_off_hours(self) -> bool:
        """Check if current time is outside normal business hours"""
        now = datetime.now()
        hour = now.hour
        
        # Consider off-hours as 10 PM to 6 AM and weekends
        is_weekend = now.weekday() >= 5  # Saturday or Sunday
        is_night = hour < 6 or hour >= 22
        
        return is_weekend or is_night
    
    def _apply_nonlinear_scaling(self, score: float) -> float:
        """Apply nonlinear scaling to emphasize high threat scores"""
        # Use exponential scaling to make high scores more distinct
        if score > 0.7:
            return 0.7 + (score - 0.7) * 1.5  # Amplify high scores
        elif score < 0.3:
            return score * 0.8  # Compress low scores
        else:
            return score
    
    def update_threat_intelligence(self, 
                                 ips: list = None, 
                                 ports: list = None, 
                                 protocols: list = None) -> None:
        """Update threat intelligence data"""
        if ips:
            self.suspicious_ips.update(ips)
        if ports:
            self.suspicious_ports.update(ports)
        if protocols:
            self.suspicious_protocols.update(protocols)
            
        logger.info(f"Updated threat intelligence: {len(self.suspicious_ips)} IPs, "
                   f"{len(self.suspicious_ports)} ports, {len(self.suspicious_protocols)} protocols")
    
    def get_score_breakdown(self, 
                          anomaly_result: Tuple[bool, float], 
                          behavior_score: float,
                          event_data: Dict[str, Any]) -> Dict[str, float]:
        """Get detailed breakdown of threat score components"""
        anomaly_detected, anomaly_score = anomaly_result
        base_anomaly_score = anomaly_score if anomaly_detected else 0.0
        context_bonus = self._calculate_context_bonus(event_data)
        
        return {
            'anomaly_component': base_anomaly_score * self.weights['anomaly_score'],
            'behavior_component': behavior_score * self.weights['behavior_score'],
            'context_component': context_bonus * self.weights['context_bonus'],
            'base_anomaly_score': base_anomaly_score,
            'base_behavior_score': behavior_score,
            'context_bonus': context_bonus,
            'final_score': self.calculate_score(anomaly_result, behavior_score, event_data)
        }