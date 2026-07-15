# log_shipper.py
from elasticsearch import Elasticsearch
import json
from datetime import datetime
import time

ELASTICSEARCH_HOST = 'http://localhost:9200'
INDEX_NAME = 'nids-alerts'

def connect_elasticsearch():
    es = Elasticsearch([ELASTICSEARCH_HOST])
    if es.ping():
        print('Connected to Elasticsearch')
    else:
        print('Could not connect to Elasticsearch')
    return es

def create_index(es):
    if not es.indices.exists(index=INDEX_NAME):
        mapping = {
            "mappings": {
                "properties": {
                    "timestamp": {"type": "date"},
                    "type": {"type": "keyword"},
                    "severity": {"type": "keyword"},
                    "details": {"type": "text"},
                    "packet_info": {
                        "type": "nested",
                        "properties": {
                            "src_ip": {"type": "ip"},
                            "dst_ip": {"type": "ip"},
                            "src_port": {"type": "integer"},
                            "dst_port": {"type": "integer"},
                            "protocol": {"type": "keyword"},
                            "length": {"type": "integer"}
                        }
                    }
                }
            }
        }
        es.indices.create(index=INDEX_NAME, body=mapping)
        print(f'Created index {INDEX_NAME}')

def ship_logs():
    es = connect_elasticsearch()
    create_index(es)
    
    print("Starting to process alerts.json...")
    
    # First, process existing alerts
    with open('alerts.json', 'r') as f:
        for line in f:
            line = line.strip()  # Remove whitespace
            if line:  # Skip empty lines
                try:
                    alert = json.loads(line)
                    es.index(index=INDEX_NAME, document=alert)
                    print(f"✅ Shipped existing alert: {alert['timestamp']}")
                except json.JSONDecodeError as e:
                    print(f"❌ Failed to decode: {line[:50]}... (Error: {e})")

    # Then watch for new alerts
    with open('alerts.json', 'r') as f:
        f.seek(0, 2)  # Move to end
        
        while True:
            line = f.readline()
            if line:
                line = line.strip()
                try:
                    alert = json.loads(line)
                    es.index(index=INDEX_NAME, document=alert)
                    print(f"🚨 New alert shipped: {alert['timestamp']}")
                except json.JSONDecodeError:
                    continue
            time.sleep(0.1)

if __name__ == "__main__":
    ship_logs()