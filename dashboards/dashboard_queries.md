# Dashboard Queries Reference

This document contains all the SPL queries used in the security monitoring dashboard.

---

## Attack Overview Panel

### Query: Total Blocked Events by Reason
```spl
action=blocked 
| stats count by reason 
| sort -count
```

---

## Top Attacking IPs Panel

### Query: Most Active Threat Actors
```spl
action=blocked 
| stats count as attacks, dc(port) as unique_ports by source_ip 
| sort -attacks 
| head 10
```

---

## Attack Timeline Panel

### Query: Blocked Events Over Time
```spl
action=blocked 
| timechart span=1h count by reason
```

---

## Protocol Distribution Panel

### Query: Events by Protocol
```spl
action=blocked 
| stats count by protocol
```

---

## Most Targeted Ports Panel

### Query: Top 10 Targeted Ports
```spl
action=blocked 
| stats count by port, protocol 
| sort -count 
| head 10
```

---

## Risk Score Analysis Panel

### Query: High-Risk IP Addresses
```spl
action=blocked 
| stats count as attacks, dc(port) as unique_ports by source_ip 
| eval risk_score = attacks * unique_ports 
| where risk_score > 50 
| sort -risk_score
```

---

## Dashboard Best Practices

1. **Time Range**: Always specify time range with `earliest` and `latest`
2. **Data Indexing**: Ensure events are indexed with `action=blocked` field
3. **Performance**: Use `head` or `limit` for large result sets
4. **Visualization**: Choose appropriate chart types:
   - Pie/Donut: For distribution percentages
   - Line: For trends over time
   - Bar: For comparisons
   - Table: For detailed data

---

## Additional Dashboard Ideas

### Geographic Map
```spl
action=blocked 
| iplocation source_ip 
| geostats count by Country
```

### Real-Time Alerting
```spl
index=security_logs action=blocked 
| where _time >= relative_time(now(), "-5m") 
| stats count 
| where count > threshold
| alert
```
