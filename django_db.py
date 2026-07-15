# django_db.py for database operations
import json
from django.core.serializers.json import DjangoJSONEncoder
import os
import sys
import django
from colorama import Fore,Style

# 1. Set the correct project root path (where manage.py lives)
PROJECT_ROOT = '/media/cybter/Combo/Internships/Techciti-Intern/CSec/NIDS/nids_project/nids_dashboard'
sys.path.append(PROJECT_ROOT)

# 2. Set Django settings module
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'nids_dashboard.settings')

# 3. Setup Django
django.setup()

# 4. Now safely import models
from alerts.models import Alert


def store_alert(alert_data):
    """Store alert in Django database"""
    alert = Alert(
        type=alert_data['type'],
        severity=alert_data['severity'],
        timestamp=alert_data['timestamp'],
        details=alert_data['details'],
        packet_info=alert_data.get('packet_info', {})
    )
    print(f"{Fore.RED}[ALERT]{Style.RESET_ALL} {alert_data['details']}")
    print(f"Source: {alert_data['packet_info']['src_ip']}:{alert_data['packet_info']['src_port']} → "
    f"Destination: {alert_data['packet_info']['dst_ip']}:{alert_data['packet_info']['dst_port']}")
    print("-" * 60)

    alert.save()
    
    # Also log to file for ELK stack
    with open('alerts.json', 'a') as f:
        json.dump(alert_data, f, cls=DjangoJSONEncoder)
        f.write('\n')

