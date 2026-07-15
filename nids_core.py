# nids_core.py
from scapy.all import *
import threading
import time
# from datetime import datetime
from django.utils import timezone
import json
from anamoly_detection import AnomalyDetector
from django_db import store_alert
from colorama import Fore,Style

class NIDSCore:
    def __init__(self):
        self.rules = self.load_rules('rules/signature_rules.json')
        self.anomaly_detector = AnomalyDetector()
        self.running = False
        self.interface = 'wlan0'  # Change to your network interface
        self.packet_count = 0
        
    def load_rules(self, rule_file):
        """Load signature-based detection rules from JSON file"""
        with open(rule_file) as f:
            return json.load(f)
    
    def packet_callback(self, packet):
        """Process each captured packet"""
        if not self.running:
            return
            
        self.packet_count += 1
        packet_info = {
            'timestamp': timezone.now().isoformat(),
            'src_ip': packet[IP].src if IP in packet else None,
            'dst_ip': packet[IP].dst if IP in packet else None,
            'src_port': packet[TCP].sport if TCP in packet else None,
            'dst_port': packet[TCP].dport if TCP in packet else None,
            'protocol': packet[IP].proto if IP in packet else None,
            'length': len(packet),
            'payload': str(packet.payload)[:500]  # Limit payload size
        }
        
        # Debugging linej
        # if ICMP in packet:
        #     print("[ICMP] Packet captured:", packet[IP].src, "->", packet[IP].dst)
        #     print("Packet Info:", packet_info) 
        
        # if IP in packet:
        #     if packet[TCP].sport == 80 or packet[TCP].dport == 80:
        #         print("Packet Info:", packet_info)

        # Signature-based detection
        alert = self.signature_detection(packet_info)
        if alert:
            store_alert(alert)
            
        # Anomaly detection (sample every 100 packets for performance)
        if self.packet_count % 50 == 0:
            anomaly_score = self.anomaly_detector.detect(packet_info)
            # if anomaly_score > 0.9:  # Threshold
            # Dynamic threshold based on traffic
            baseline = 0.4  # Start here
            if anomaly_score > baseline:
                alert = {
                    'type': 'ANOMALY',
                    'severity': 'HIGH',
                    'timestamp': timezone.now().isoformat(),
                    'details': f"Anomalous network activity detected (score: {anomaly_score:.2f})",
                    'packet_info': packet_info
                }
                store_alert(alert)
    
    def signature_detection(self, packet_info):
        """Apply signature-based rules to detect known threats"""
        for rule in self.rules:
            match = True
            for field, pattern in rule['conditions'].items():
                if field in packet_info and packet_info[field] is not None:
                    if isinstance(pattern, str):
                        if pattern.lower() not in str(packet_info[field]).lower():
                            match = False
                            break
                    elif isinstance(pattern, (int, float)):
                        if packet_info[field] != pattern:
                            match = False
                            break
                    elif isinstance(pattern, dict):
                        # Handle numeric comparisons (e.g., port ranges)
                        if 'gte' in pattern and packet_info[field] < pattern['gte']:
                            match = False
                            break
                else:
                    match = False
                    break
            
            if match:
                return {
                    'type': 'SIGNATURE',
                    'severity': rule['severity'],
                    'timestamp': packet_info['timestamp'],
                    'details': rule['description'],
                    'packet_info': packet_info
                }
        return None
    
    def start(self):
        """Start the NIDS"""
        self.running = True
        # print(f"[*] Starting NIDS on interface {self.interface}")
        print(f"{Fore.GREEN}[*] Starting NIDS on interface {self.interface}{Style.RESET_ALL}")
        print("-" * 60)

        # Start packet sniffing in a separate thread
        sniff_thread = threading.Thread(
            target=sniff,
            kwargs={
                'iface': self.interface,
                'prn': self.packet_callback,
                'store': 0
            },
            daemon=True
        )
        sniff_thread.start()
        
        # Start anomaly detector training if needed
        if not self.anomaly_detector.is_trained():
            print("[*] Training anomaly detection model...")
            print(f"{Fore.GREEN}[*] Starting NIDS on interface {self.interface}{Style.RESET_ALL}")

            print("-" * 60)
            self.anomaly_detector.train_model('data/normal_traffic.csv')
    
    def stop(self):
        """Stop the NIDS"""
        self.running = False
        print(f"{Fore.GREEN}[*] Stopping NIDS{Style.RESET_ALL}")

if __name__ == "__main__":
    nids = NIDSCore()
    try:
        nids.start()
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        nids.stop()
