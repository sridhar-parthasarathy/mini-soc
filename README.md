**Mini SOC — Authentication Threat Detection**

**Overview**

A SOC-inspired cybersecurity monitoring application built using Python, Pandas and Streamlit. The application analyses authentication logs to identify potentially malicious login activity through rule-based detection and configurable time windows.

**Features**

- CSV-based authentication log ingestion and input validation
- Interactive security monitoring dashboard
- Configurable detection thresholds and time windows
- Five authentication threat detection rules
- Severity-based security alerts
- Downloadable incident reports
- Authentication activity visualisations

**Detection Rules**

| Detection Rule | Detection Criteria | Severity |
|---|---|---|
| Potential Brute Force | Repeated failures from one IP targeting one account | High |
| Potential Password Spraying | One IP targeting multiple distinct accounts | Medium |
| Suspicious Successful Login | Successful authentication following repeated failures | High |
| Potential Distributed Brute Force | Multiple distinct IPs targeting one account | High |
| Privileged Account Attack | Three failed attempts from one IP targeting admin or root | Medium |

**Technology Stack**

- Python — application and detection logic
- Pandas — log processing, filtering and aggregation
- Streamlit — interactive dashboard and visualisation
- CSV — authentication datasets and report exports

**Installation**

Create a virtual environment and install the required dependencies:

```bash
python -m venv .venv
```

Activate the environment, then run:

```bash
pip install -r requirements.txt
python -m streamlit run app.py
```

**Project Structure**

```text
mini-soc/
├── app.py
├── detection.py
├── sample_logs.csv
├── false_positive.csv
├── invalid_logs.csv
├── privileged_logs.csv
├── requirements.txt
├── README.md
├── .gitignore
└── .streamlit/
    └── config.toml
```

**Testing and Validation**

The application was manually tested using synthetic authentication datasets, including:

- Simulated brute-force activity
- Normal authentication behaviour
- Detection threshold and time window changes
- Invalid CSV input
- Incident report generation
- False positive scenarios
- Privileged account detection and boundary value testing

**Limitations**

- Relies on manually supplied authentication logs rather than live ingestion.
- Rule-based detection may generate false positives or miss slower attacks.
- Does not incorporate IP reputation, device identity or geolocation.
- Does not perform automated incident response.
- Privileged accounts are identified using predefined usernames.

**Future Improvements**

- Real-time log ingestion
- Automated unit testing
- IP reputation and contextual enrichment
- Configurable privileged account monitoring
- Incident response recommendations

**Learning Outcomes**

This project developed my understanding of authentication security, rule-based threat detection, temporal event correlation, security testing and modular software architecture.

AI assistance was used during development and debugging. I manually tested the application, adapted the privileged account detection rule with guidance and reviewed the underlying detection logic.

**Disclaimer**

This is an educational cybersecurity project using synthetic authentication data. It is not intended to replace a production SIEM or enterprise SOC platform.
