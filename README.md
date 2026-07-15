# NIDS — Network Intrusion Detection System

A Snort-inspired Network Intrusion Detection System built from scratch in Python. It sniffs live traffic, flags known attack signatures, scores traffic for anomalies with an Isolation Forest model, stores alerts in a Django-backed database and a web dashboard, and ships every alert to the ELK stack for search and visualization.

## Project Components

1. **Core packet sniffing** ([nids_core.py](nids_core.py)) — captures live packets with Scapy and applies signature-based rules.
2. **Anomaly detection** ([anamoly_detection.py](anamoly_detection.py)) — an Isolation Forest model trained on normal traffic, used to score live packets.
3. **Web dashboard** ([nids_dashboard/](nids_dashboard/)) — a Django app that stores alerts in SQLite and renders them in a browser.
4. **Log visualization** ([elk/](elk/), [log_shipper.py](log_shipper.py)) — ships alerts to Elasticsearch and visualizes them in Kibana.

## Architecture

```
        ┌────────────────┐
        │  Scapy sniffer │  nids_core.py (interface: wlan0)
        └───────┬────────┘
                │ packet_info
     ┌──────────┴───────────┐
     ▼                      ▼
┌───────────┐        ┌─────────────────┐
│ Signature │        │ Anomaly Detector │  Isolation Forest
│  rules    │        │ (every 50th pkt) │  models/anomaly_detector.joblib
└─────┬─────┘        └────────┬─────────┘
      │                       │
      └────────┬──────────────┘
               ▼
        store_alert()  (django_db.py)
               │
     ┌─────────┴──────────┐
     ▼                    ▼
┌──────────┐        ┌────────────┐
│  SQLite  │        │ alerts.json│
│ (Django) │        │ (append)   │
└────┬─────┘        └─────┬──────┘
     ▼                    ▼
┌──────────┐        ┌─────────────┐
│   Web    │        │ log_shipper │  → Elasticsearch → Kibana
│dashboard │        │    .py      │
└──────────┘        └─────────────┘
```

## How Detection Works

- **Signature-based** ([rules/signature_rules.json](rules/signature_rules.json)): each packet is matched against JSON rule conditions (destination port, payload substring, protocol, numeric thresholds). Current rules cover SQL injection attempts, SSH brute force, and ICMP ping floods.
- **Anomaly-based**: every 50th packet is scored by an `IsolationForest` trained on `src_port`, `dst_port`, and `length` from [data/normal_traffic.csv](data/normal_traffic.csv). Scores above a `0.4` baseline raise a `HIGH` severity alert.

Every alert is printed to the terminal, saved to the Django `Alert` model, and appended as a line to `alerts.json` for the ELK pipeline.

## Tech Stack

| Layer              | Tool                                   |
|--------------------|-----------------------------------------|
| Packet capture     | Scapy                                   |
| Anomaly detection  | scikit-learn (Isolation Forest), pandas, joblib |
| Alert storage      | Django 5.2 + SQLite                     |
| Log shipping       | elasticsearch-py                        |
| Visualization      | Elasticsearch + Kibana 8.12 (Docker)    |

## Project Layout

```
nids_core.py            # sniffer + signature/anomaly detection entrypoint
anamoly_detection.py     # AnomalyDetector: train_model() / detect()
django_db.py             # store_alert(): writes to Django DB + alerts.json
log_shipper.py           # ships alerts.json to Elasticsearch
rules/signature_rules.json
models/                  # trained anomaly_detector.joblib + scaler.joblib
data/                    # training/sample traffic CSVs + convert.ipynb
elk/docker-compose.yaml  # Elasticsearch + Kibana containers
nids_dashboard/          # Django project (alerts app, templates, admin)
```

## Getting Started

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Prepare training data

`data/convert.ipynb` cleans the [UNSW-NB15](data/UNSW-NB15_1.csv) dataset down to the columns the detector needs (`src_port`, `dst_port`, `length`, ...) and writes `data/normal_traffic.csv`, which `AnomalyDetector.train_model()` trains on the first time it runs.

### 3. Set up the Django dashboard

```bash
cd nids_dashboard
python manage.py migrate
python manage.py createsuperuser   # optional, for /admin
python manage.py runserver
```

### 4. Run the sniffer

`nids_core.py` reads `interface` from `NIDSCore.__init__` (defaults to `wlan0` — change it to match your NIC), then trains the anomaly model on first run and starts sniffing:

```bash
sudo python nids_core.py
```

Signature and anomaly alerts print live to the terminal, get stored via the Django app, and are appended to `alerts.json`.

### 5. Bring up the ELK stack

```bash
cd elk
docker compose up -d
```

### 6. Ship alerts to Elasticsearch

```bash
python log_shipper.py
```

This ships existing entries from `alerts.json`, then tails the file and indexes new alerts into the `nids-alerts` index as they arrive.

## Screenshots

**Fig. 1 — Signature and anomaly alerts.** `alerts.json` populated with SQL/SSH signature matches and anomaly detections, alongside `nids_core.py` running live against interface `wlan0`.

![Signature and anomaly-based alerts](docs/screenshots/fig01-signature-anomaly-alerts.png)

**Fig. 2 — Preparing the sample dataset.** Cleaning the UNSW-NB15 dataset in `data/convert.ipynb` — filling missing `attack_cat` values, normalizing port fields, and deriving `length` for training data.

![Preprocessing the training dataset](docs/screenshots/fig02-dataset-preprocessing.png)

**Fig. 3 — Exploring the parsed dataset.** VS Code's Data Wrangler summarizing the 50,000-row / 49-column traffic dataset before training.

![Data Wrangler dataset exploration](docs/screenshots/fig03-data-wrangler-exploration.png)

**Fig. 4 — Django admin.** Managing stored alerts (signature- and anomaly-based) through the built-in Django admin interface.

![Django admin alert list](docs/screenshots/fig04-django-admin-alerts.png)

**Fig. 5 — Web dashboard.** The `alerts.html` dashboard listing alerts with type, severity, source/destination, and resolution status, with a "View in ELK" shortcut.

![NIDS web dashboard](docs/screenshots/fig05-web-dashboard.png)

**Fig. 6 — Setting up the ELK stack.** Starting the `elasticsearch` and `kibana` Docker containers defined in `elk/docker-compose.yaml`.

![Elasticsearch and Kibana docker setup](docs/screenshots/fig06-elk-docker-setup.png)

**Fig. 7 — Live log shipping.** `log_shipper.py` connecting to Elasticsearch, backfilling existing alerts, and shipping new ones as they're written to `alerts.json`.

![Live log shipping to the ELK stack](docs/screenshots/fig07-log-shipper-live.png)

**Fig. 8 — Kibana Discover.** Ingested `nids-alerts` documents in Kibana Discover, showing alert volume over time and full packet details per hit.

![Kibana Discover view of NIDS alerts](docs/screenshots/fig08-kibana-discover.png)

**Fig. 9 — Kibana Lens breakdown.** A donut chart breaking down alerts by `type` (ANOMALY/SIGNATURE) and `severity` (HIGH/MEDIUM).

![Kibana Lens alert breakdown](docs/screenshots/fig09-kibana-lens-pie.png)

## Notes

- `nids_core.py` requires root/administrator privileges to open a raw socket for packet capture (`sudo python nids_core.py`).
- `django_db.py` hardcodes `PROJECT_ROOT` to the Django project path — update it to match your local checkout before running.
- The anomaly detection baseline (`0.4`) and sampling rate (every 50th packet) in `nids_core.py` are tunable based on your traffic volume and false-positive tolerance.
