#!/usr/bin/env python3
"""
ICMP Network Monitor & Traffic Analyzer
A comprehensive network monitoring system for college course project

Features:
- Real-time ICMP packet capture and analysis
- Network latency monitoring with statistical analysis
- ICMP message type classification
- Anomaly detection and alerting
- Web-based dashboard with live updates
- Historical data storage and reporting
- Network health assessment

Requirements:
- Python 3.7+
- scapy (pip install scapy)
- flask (pip install flask)
- flask-socketio (pip install flask-socketio)
- sqlite3 (built-in)
- matplotlib (pip install matplotlib)
- numpy (pip install numpy)
- threading, json, datetime (built-in)

Author: College Course Project
"""

import threading
import time
import json
import sqlite3
import statistics
from datetime import datetime, timedelta
from collections import defaultdict, deque
import logging

# Third-party imports
try:
    from scapy.all import *
    from scapy.layers.inet import IP, ICMP
    import numpy as np
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates
    from flask import Flask, render_template, jsonify, request
    from flask_socketio import SocketIO, emit
except ImportError as e:
    print(f"Missing required package: {e}")
    print("Install with: pip install scapy flask flask-socketio matplotlib numpy")
    exit(1)

class ICMPAnalyzer:
    """ICMP packet analyzer with pattern detection"""
    
    def __init__(self):
        self.packet_count = 0
        self.icmp_types = defaultdict(int)
        self.source_ips = defaultdict(int)
        self.dest_ips = defaultdict(int)
        self.packet_sizes = []
        self.timestamps = []
        self.anomalies = []
        
        # ICMP type definitions
        self.icmp_type_names = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            4: "Source Quench",
            5: "Redirect",
            8: "Echo Request",
            9: "Router Advertisement",
            10: "Router Solicitation",
            11: "Time Exceeded",
            12: "Parameter Problem",
            13: "Timestamp Request",
            14: "Timestamp Reply",
            15: "Information Request",
            16: "Information Reply",
            17: "Address Mask Request",
            18: "Address Mask Reply"
        }
        
        # Anomaly detection thresholds
        self.max_packets_per_second = 100
        self.max_packet_size = 1500
        self.suspicious_types = [4, 5, 12]  # Source Quench, Redirect, Parameter Problem
        
    def analyze_packet(self, packet):
        """Analyze individual ICMP packet"""
        if not packet.haslayer(ICMP):
            return
            
        icmp_layer = packet[ICMP]
        ip_layer = packet[IP]
        
        # Basic statistics
        self.packet_count += 1
        self.icmp_types[icmp_layer.type] += 1
        self.source_ips[ip_layer.src] += 1
        self.dest_ips[ip_layer.dst] += 1
        self.packet_sizes.append(len(packet))
        self.timestamps.append(time.time())
        
        # Anomaly detection
        self._detect_anomalies(packet, icmp_layer, ip_layer)
        
    def _detect_anomalies(self, packet, icmp_layer, ip_layer):
        """Detect unusual patterns in ICMP traffic"""
        current_time = time.time()
        
        # Check for packet flooding
        recent_packets = [ts for ts in self.timestamps if current_time - ts < 1.0]
        if len(recent_packets) > self.max_packets_per_second:
            self.anomalies.append({
                'type': 'flooding',
                'timestamp': current_time,
                'source': ip_layer.src,
                'description': f'High packet rate: {len(recent_packets)} packets/second'
            })
        
        # Check for oversized packets
        if len(packet) > self.max_packet_size:
            self.anomalies.append({
                'type': 'oversized',
                'timestamp': current_time,
                'source': ip_layer.src,
                'size': len(packet),
                'description': f'Oversized packet: {len(packet)} bytes'
            })
        
        # Check for suspicious ICMP types
        if icmp_layer.type in self.suspicious_types:
            self.anomalies.append({
                'type': 'suspicious_type',
                'timestamp': current_time,
                'source': ip_layer.src,
                'icmp_type': icmp_layer.type,
                'description': f'Suspicious ICMP type: {self.icmp_type_names.get(icmp_layer.type, "Unknown")}'
            })
    
    def get_statistics(self):
        """Get comprehensive traffic statistics"""
        if not self.timestamps:
            return {}
            
        current_time = time.time()
        recent_packets = [ts for ts in self.timestamps if current_time - ts < 60.0]
        
        stats = {
            'total_packets': self.packet_count,
            'packets_per_minute': len(recent_packets),
            'icmp_types': dict(self.icmp_types),
            'top_sources': dict(sorted(self.source_ips.items(), key=lambda x: x[1], reverse=True)[:10]),
            'top_destinations': dict(sorted(self.dest_ips.items(), key=lambda x: x[1], reverse=True)[:10]),
            'avg_packet_size': statistics.mean(self.packet_sizes) if self.packet_sizes else 0,
            'recent_anomalies': [a for a in self.anomalies if current_time - a['timestamp'] < 300]  # Last 5 minutes
        }
        
        return stats

class LatencyMonitor:
    """Network latency monitor using ICMP echo requests"""
    
    def __init__(self, targets=None):
        self.targets = targets or ['10.10.1.2', '1.1.1.1', 'google.com']
        self.results = defaultdict(lambda: {
            'latencies': deque(maxlen=1000),
            'packet_loss': deque(maxlen=100),
            'timestamps': deque(maxlen=1000),
            'status': 'unknown'
        })
        self.monitoring = False
        self.monitor_thread = None
        
    def start_monitoring(self, interval=5):
        """Start continuous latency monitoring"""
        self.monitoring = True
        self.monitor_thread = threading.Thread(target=self._monitor_loop, args=(interval,))
        self.monitor_thread.daemon = True
        self.monitor_thread.start()
        
    def stop_monitoring(self):
        """Stop latency monitoring"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join()
            
    def _monitor_loop(self, interval):
        """Main monitoring loop"""
        while self.monitoring:
            for target in self.targets:
                self._ping_target(target)
            time.sleep(interval)
            
    def _ping_target(self, target):
        """Ping a single target and record results"""
        try:
            # Create ICMP packet
            packet = IP(dst=target) / ICMP()
            start_time = time.time()
            
            # Send packet and wait for response
            response = sr1(packet, timeout=3, verbose=0)
            end_time = time.time()
            
            if response:
                latency = (end_time - start_time) * 1000  # Convert to milliseconds
                self.results[target]['latencies'].append(latency)
                self.results[target]['packet_loss'].append(0)  # No loss
                self.results[target]['status'] = 'up'
            else:
                self.results[target]['packet_loss'].append(1)  # Packet lost
                self.results[target]['status'] = 'down'
                
            self.results[target]['timestamps'].append(datetime.now())
            
        except Exception as e:
            logging.error(f"Error pinging {target}: {e}")
            self.results[target]['packet_loss'].append(1)
            self.results[target]['status'] = 'error'
            
    def get_statistics(self):
        """Get latency statistics for all targets"""
        stats = {}
        
        for target, data in self.results.items():
            if data['latencies']:
                latencies = list(data['latencies'])
                packet_loss = list(data['packet_loss'])
                
                stats[target] = {
                    'current_latency': latencies[-1] if latencies else None,
                    'avg_latency': statistics.mean(latencies),
                    'min_latency': min(latencies),
                    'max_latency': max(latencies),
                    'jitter': statistics.stdev(latencies) if len(latencies) > 1 else 0,
                    'packet_loss_rate': sum(packet_loss) / len(packet_loss) * 100 if packet_loss else 0,
                    'status': data['status'],
                    'last_check': data['timestamps'][-1] if data['timestamps'] else None
                }
            else:
                stats[target] = {
                    'current_latency': None,
                    'avg_latency': 0,
                    'min_latency': 0,
                    'max_latency': 0,
                    'jitter': 0,
                    'packet_loss_rate': 100,
                    'status': 'unknown',
                    'last_check': None
                }
                
        return stats

class NetworkHealthReporter:
    """Generate comprehensive network health reports"""
    
    def __init__(self, analyzer, monitor):
        self.analyzer = analyzer
        self.monitor = monitor
        
    def generate_report(self):
        """Generate comprehensive network health report"""
        analyzer_stats = self.analyzer.get_statistics()
        monitor_stats = self.monitor.get_statistics()
        
        # Calculate overall health score
        health_score = self._calculate_health_score(analyzer_stats, monitor_stats)
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'health_score': health_score,
            'traffic_analysis': analyzer_stats,
            'latency_monitoring': monitor_stats,
            'recommendations': self._generate_recommendations(analyzer_stats, monitor_stats),
            'alerts': self._generate_alerts(analyzer_stats, monitor_stats)
        }
        
        return report
        
    def _calculate_health_score(self, analyzer_stats, monitor_stats):
        """Calculate overall network health score (0-100)"""
        score = 100
        
        # Deduct points for anomalies
        if analyzer_stats.get('recent_anomalies'):
            score -= len(analyzer_stats['recent_anomalies']) * 10
            
        # Deduct points for high latency
        for target, stats in monitor_stats.items():
            if stats['avg_latency'] > 100:  # High latency threshold
                score -= 15
            if stats['packet_loss_rate'] > 5:  # High packet loss threshold
                score -= 20
                
        return max(0, min(100, score))
        
    def _generate_recommendations(self, analyzer_stats, monitor_stats):
        """Generate network optimization recommendations"""
        recommendations = []
        
        # Check for high packet loss
        for target, stats in monitor_stats.items():
            if stats['packet_loss_rate'] > 5:
                recommendations.append(f"High packet loss to {target} ({stats['packet_loss_rate']:.1f}%) - Check network connectivity")
                
        # Check for high latency
        for target, stats in monitor_stats.items():
            if stats['avg_latency'] > 100:
                recommendations.append(f"High latency to {target} ({stats['avg_latency']:.1f}ms) - Consider network optimization")
                
        # Check for anomalies
        if analyzer_stats.get('recent_anomalies'):
            recommendations.append("Recent network anomalies detected - Review security logs")
            
        return recommendations
        
    def _generate_alerts(self, analyzer_stats, monitor_stats):
        """Generate network alerts"""
        alerts = []
        
        # Critical alerts
        for target, stats in monitor_stats.items():
            if stats['status'] == 'down':
                alerts.append({
                    'severity': 'critical',
                    'message': f"Target {target} is unreachable",
                    'timestamp': datetime.now().isoformat()
                })
                
        # Warning alerts
        for anomaly in analyzer_stats.get('recent_anomalies', []):
            alerts.append({
                'severity': 'warning',
                'message': anomaly['description'],
                'timestamp': datetime.fromtimestamp(anomaly['timestamp']).isoformat()
            })
            
        return alerts

class DatabaseManager:
    """Database manager for storing historical data"""
    
    def __init__(self, db_path='network_monitor.db'):
        self.db_path = db_path
        self.init_database()
        
    def init_database(self):
        """Initialize database tables"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create tables
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS latency_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                target TEXT,
                latency REAL,
                packet_loss INTEGER,
                status TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS traffic_data (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                icmp_type INTEGER,
                source_ip TEXT,
                dest_ip TEXT,
                packet_size INTEGER
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                type TEXT,
                source_ip TEXT,
                description TEXT,
                severity TEXT
            )
        ''')
        
        conn.commit()
        conn.close()
        
    def store_latency_data(self, target, latency, packet_loss, status):
        """Store latency measurement"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO latency_data (timestamp, target, latency, packet_loss, status)
            VALUES (?, ?, ?, ?, ?)
        ''', (datetime.now(), target, latency, packet_loss, status))
        
        conn.commit()
        conn.close()
        
    def store_traffic_data(self, icmp_type, source_ip, dest_ip, packet_size):
        """Store traffic analysis data"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO traffic_data (timestamp, icmp_type, source_ip, dest_ip, packet_size)
            VALUES (?, ?, ?, ?, ?)
        ''', (datetime.now(), icmp_type, source_ip, dest_ip, packet_size))
        
        conn.commit()
        conn.close()
        
    def store_anomaly(self, anomaly_type, source_ip, description, severity='warning'):
        """Store network anomaly"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO anomalies (timestamp, type, source_ip, description, severity)
            VALUES (?, ?, ?, ?, ?)
        ''', (datetime.now(), anomaly_type, source_ip, description, severity))
        
        conn.commit()
        conn.close()

# Main application class
class ICMPNetworkMonitor:
    """Main ICMP Network Monitor application"""
    
    def __init__(self):
        self.analyzer = ICMPAnalyzer()
        self.monitor = LatencyMonitor()
        self.reporter = NetworkHealthReporter(self.analyzer, self.monitor)
        self.db = DatabaseManager()
        
        # Flask app setup
        self.app = Flask(__name__)
        self.app.config['SECRET_KEY'] = 'network_monitor_secret'
        self.socketio = SocketIO(self.app, cors_allowed_origins="*")
        
        # Setup routes
        self.setup_routes()
        
        # Capture thread
        self.capture_thread = None
        self.capturing = False
        
    def setup_routes(self):
        """Setup Flask routes"""
        
        @self.app.route('/')
        def index():
            return render_template('dashboard.html')
            
        @self.app.route('/api/stats')
        def get_stats():
            return jsonify(self.reporter.generate_report())
            
        @self.app.route('/api/start_capture', methods=['POST'])
        def start_capture():
            return jsonify(self.start_packet_capture())
            
        @self.app.route('/api/stop_capture', methods=['POST'])
        def stop_capture():
            return jsonify(self.stop_packet_capture())
            
        @self.app.route('/api/start_monitoring', methods=['POST'])
        def start_monitoring():
            targets = request.json.get('targets', ['10.10.1.2', '1.1.1.1'])
            self.monitor.targets = targets
            self.monitor.start_monitoring()
            return jsonify({'status': 'started', 'targets': targets})
            
        @self.app.route('/api/stop_monitoring', methods=['POST'])
        def stop_monitoring():
            self.monitor.stop_monitoring()
            return jsonify({'status': 'stopped'})
            
    def start_packet_capture(self, interface=None):
        """Start packet capture"""
        if self.capturing:
            return {'status': 'already_running'}
            
        self.capturing = True
        self.capture_thread = threading.Thread(target=self._capture_packets, args=(interface,))
        self.capture_thread.daemon = True
        self.capture_thread.start()
        
        return {'status': 'started'}
        
    def stop_packet_capture(self):
        """Stop packet capture"""
        self.capturing = False
        if self.capture_thread:
            self.capture_thread.join()
            
        return {'status': 'stopped'}
        
    def _capture_packets(self, interface):
        """Capture ICMP packets"""
        def packet_handler(packet):
            if self.capturing:
                self.analyzer.analyze_packet(packet)
                
        # Start packet capture
        sniff(filter="icmp", prn=packet_handler, iface=interface, stop_filter=lambda x: not self.capturing)
        
    def run(self, host='0.0.0.0', port=5000, debug=False):
        """Run the application"""
        print(f"Starting ICMP Network Monitor on http://{host}:{port}")
        print("Features:")
        print("- Real-time ICMP traffic analysis")
        print("- Network latency monitoring")
        print("- Anomaly detection")
        print("- Web dashboard")
        print("- Historical data storage")
        
        self.socketio.run(self.app, host=host, port=port, debug=debug)

if __name__ == '__main__':
    # Setup logging
    logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
    
    # Create and run monitor
    monitor = ICMPNetworkMonitor()
    
    # Start latency monitoring by default
    monitor.monitor.start_monitoring()
    
    # Run the application
    monitor.run(debug=True)