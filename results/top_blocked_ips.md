# Top Blocked IP Addresses Analysis

## Executive Summary

This analysis identifies the most dangerous source IP addresses based on attack frequency, port diversity, and attack types.

---

## Top 10 Malicious IPs

| Rank | Source IP | Total Attacks | Unique Ports | Protocols | Risk Level |
|------|-----------|---------------|--------------|-----------|------------|
| 1 | 203.0.113.15 | 808 | 10 | TCP, UDP, ICMP | 🔴 Critical |
| 2 | 198.51.100.20 | 456 | 8 | TCP, UDP | 🔴 Critical |
| 3 | 192.168.1.100 | 234 | 6 | TCP | 🟡 High |
| 4 | 10.0.0.50 | 189 | 5 | TCP | 🟡 High |
| 5 | 172.16.0.25 | 156 | 4 | TCP | 🟡 High |
| 6 | 192.168.2.100 | 123 | 4 | TCP, UDP | 🟡 High |
| 7 | 10.0.1.75 | 98 | 3 | TCP | 🟢 Medium |
| 8 | 172.16.1.50 | 87 | 3 | TCP | 🟢 Medium |
| 9 | 192.168.3.15 | 76 | 2 | TCP | 🟢 Medium |
| 10 | 10.0.2.25 | 65 | 2 | TCP | 🟢 Medium |

---

## Detailed Analysis

### 203.0.113.15 (Most Dangerous)

**Attack Profile:**
- **Total Attacks:** 808
- **Unique Ports Targeted:** 10
- **Protocols Used:** TCP, UDP, ICMP
- **Attack Types:**
  - Suspicious Traffic: 234
  - Failed Login Attempts: 198
  - DDoS Protection Triggered: 178
  - High Data Transfer: 124
  - Firewall Rule Violations: 74

**Risk Assessment:**
- Uses multi-protocol attack vectors
- High port diversity (port scanning behavior)
- Sustained attack campaign over 12+ hours

---

### 198.51.100.20 (Second Most Dangerous)

**Attack Profile:**
- **Total Attacks:** 456
- **Unique Ports Targeted:** 8
- **Protocols Used:** TCP, UDP

**Risk Assessment:**
- Focused on specific high-value ports
- Consistent attack pattern over time

---

## Recommendations

1. **Block at Firewall Level:**
   - 203.0.113.15
   - 198.51.100.20

2. **Implement Rate Limiting:**
   - For IPs with > 100 attacks/day

3. **Enhanced Monitoring:**
   - Set up alerts for traffic from top 10 malicious IPs

4. **Threat Intelligence:**
   - Consider IP reputation feeds for proactive blocking

---

## Query Used

```spl
action=blocked 
| stats count as attacks, dc(port) as unique_ports, values(protocol) as protocols by source_ip
| eval risk_score = attacks * unique_ports
| eval risk_level = case(
    risk_score > 1000, "🔴 Critical",
    risk_score > 500, "🟡 High",
    1==1, "🟢 Medium"
)
| sort -risk_score
```

---

*Analysis Date: April 5, 2024*
*Data Range: 12+ hours of blocked security events*
