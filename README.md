# 🔒 Splunk Security Analysis Portfolio

A comprehensive security log analysis project using Splunk SPL queries to identify attack patterns, threat actors, and security trends.

---

## 📊 Project Overview

- **Dataset:** 2,084 blocked security events
- **Time Range:** April 5, 2024 (12+ hours)
- **Analysis Focus:** Network attack patterns, threat intelligence, port scanning detection

---

## 🎯 Key Findings

### 🔴 Critical Threats Identified

| Finding | Details |
|---------|---------|
| **Most Dangerous IP** | `203.0.113.15` - 808 attacks, 3 protocols, 10 unique ports |
| **Top Attack Vector** | Suspicious Traffic (22.84%) |
| **Port Scanning Range** | 22 (SSH) to 8080 (HTTP-Alt) |
| **Attack Sophistication** | Multi-protocol attacks (TCP/UDP/ICMP) |

### 📈 Attack Distribution

| Attack Type | Percentage |
|-------------|------------|
| Suspicious Traffic | 22.84% |
| Failed Login Attempts | 22.07% |
| DDoS Protection Triggered | 19.96% |
| High Data Transfer | 17.66% |
| Firewall Rule Violations | 17.47% |

---

## 🔍 Analysis Techniques Used

### Statistical Functions

- ✅ `avg()` - Average port targeting analysis
- ✅ `sum()` - Total attack volume calculation
- ✅ `percentile95()` - SLA monitoring & outlier detection
- ✅ `dc()` - Unique value counting (ports, IPs)
- ✅ `stdev()` - Attack pattern consistency analysis

### Time-Based Analysis

- ✅ `earliest()` / `latest()` - Attack duration calculation
- ✅ `timechart` - Temporal pattern visualization
- ✅ `eval` - Risk scoring and categorization

### Advanced Techniques

- ✅ Multi-level aggregation
- ✅ Conditional risk scoring
- ✅ Outlier detection (median vs p95)

---

## 📂 Repository Structure

```
Splunk-Security-Analysis/
├── README.md                    # This file
├── data/
│   └── network_logs_blocked.csv # Sample dataset
├── queries/
│   ├── 01_basic_filtering.spl  # Basic SPL queries
│   ├── 02_statistical_analysis.spl
│   ├── 03_time_analysis.spl
│   └── 04_advanced_queries.spl
├── dashboards/
│   ├── security_monitoring.xml # Dashboard XML
│   └── dashboard_queries.md    # Query reference
├── results/
│   ├── top_blocked_ips.md     # Top malicious IPs
│   ├── attack_distribution.md # Attack breakdown
│   └── key_findings.md       # Main findings
└── screenshots/               # Dashboard images
```

---

## 🚀 Sample Queries

### Top Attacked Ports by Protocol

```spl
action=blocked
| stats avg(port) as avg_port,
         median(port) as median_port,
         perc95(port) as p95_port by protocol
| sort -avg_port
```

### High-Risk IP Detection

```spl
action=blocked
| stats count as attacks,
         dc(port) as unique_ports,
         values(protocol) as protocols by source_ip
| where attacks > 50
| eval risk_score = attacks * 10
| eval risk_level = case(
    risk_score > 1000, "🔴 Critical",
    risk_score > 500, "🟡 High",
    1==1, "🟢 Medium"
)
| sort -risk_score
```

---

## 🛠️ Tools & Technologies

- **Splunk Enterprise** - SPL Query Language
- **Statistical Analysis:** Aggregation, Percentiles, Standard Deviation
- **Time-Series Analysis:** Timechart, Temporal Patterns
- **Data Visualization:** Dashboards, Charts, Tables

---

## 📚 Learning Outcomes

✅ Mastered SPL syntax and command chaining  
✅ Statistical threat analysis techniques  
✅ Time-based attack pattern detection  
✅ Multi-dimensional data aggregation  
✅ Risk scoring methodology  

---

## 📞 Contact

- **Name:** [Ayman Saker]
- **GitHub:** @IMOTECH96
- **LinkedIn:** (https://www.linkedin.com/in/ayman-saker-31b696254/)

---

## 📝 License

This project is for educational and portfolio purposes.

---

## 🔗 Quick Links

- [Queries Documentation](queries/)
- [Dashboard Definitions](dashboards/)
- [Analysis Results](results/)
- [Sample Data](data/)
