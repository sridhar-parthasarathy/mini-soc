# Mini SOC – Authentication Threat Detection

A small cybersecurity project I built to explore how a Security Operations Centre (SOC) detects suspicious authentication activity.

The application uses Python, Pandas and Streamlit to analyse login logs and flag potential threats based on failed login attempts, IP addresses, usernames and timestamps.

**Features**

- Upload and analyse authentication logs
- Adjust detection thresholds and time windows
- View security alerts and authentication statistics
- Download incident reports as CSV files
- Detect and reject invalid log files

**Threat Detection**

| Threat | Severity |
|---|---|
| Brute force | High |
| Password spraying | Medium |
| Suspicious successful login | High |
| Distributed brute force | High |
| Privileged account attacks | Medium |

**Running the Project**

```bash
pip install -r requirements.txt
python -m streamlit run app.py
```

Sample authentication logs are included in the repository, along with additional CSV files used for testing.

**What I Learned**

Through this project, I explored how authentication logs can be used to detect suspicious behaviour, how detection thresholds affect alerts and why false positives occur.

I used AI to assist with development and debugging while manually testing the detection rules and extending the privileged account detection functionality.

**Future Improvements**

- Live log monitoring
- Automated testing
- IP reputation checks
- Incident response recommendations

This project uses synthetic data and was built for learning purposes.
