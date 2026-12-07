# Honeypot Attack Map

An end-to-end security data pipeline: raw honeypot logs go in, and a live-style threat map comes out. Each attack is mapped to MITRE ATT&CK.

**Live dashboard:** (https://seanlanning.github.io/honeypot-attack-map)

![Attack map](Screenshot%202026-12-07%20112257.png)

## What it does
- Ingests real connection attempts against AWS honeypots ([Kaggle: AWS Honeypot Attack Data](https://www.kaggle.com/datasets/casimian2000/aws-honeypot-attack-data))
- Cleans, dedupes and labels each event by targeted service (SSH, Telnet, SMB, RDP, HTTP, SQL)
- Maps traffic to MITRE ATT&CK techniques (T1110 Brute Force, T1190 Exploit Public-Facing Application, T1595 Active Scanning)
- Builds Gold summary tables by country, service, hour and technique for the dashboard

## Architecture
```
Honeypot CSV ──► Bronze (raw + load metadata)
             ──► Silver (typed, deduped, service + ATT&CK labels)
             ──► Gold (country / service / hour / technique / map points)
             ──► Attack map dashboard
```

## Stack
Databricks Free Edition · PySpark · Delta Lake · Unity Catalog Volumes · HTML/SVG dashboard

## Run it yourself
1. Sign up for Databricks Free Edition (free, no card needed)
2. Download `AWS_Honeypot_marx-geo.csv` from Kaggle
3. In Databricks, create a Volume named `honeypot` under `workspace.default` and upload the CSV into it
4. Import `honeypot_pipeline.py` as a notebook and click **Run all**

## What I found
338,429 attack events from 69,602 unique IPs in 177 countries (March–September 2013), after cleaning and deduplication.

- **China and the US** sent 70% of all traffic (48.9% and 20.6%)
- **MSSQL (port 1433)** was the most targeted service at 32.1%. SSH was only 4.0%
- **Brute force (T1110)** made up 50.2% of events
- **Iceland:** 1,272 events from only 17 IPs, about 75 per address
- **Around the clock:** the quietest hour still had 78% of the busiest hour's traffic, a pattern typical of automated bots

## Next
Deploy my own Cowrie honeypot and stream live data through the same pipeline.

---
Built by Sean Lanning · [LinkedIn](https://www.linkedin.com/in/sean-lanning-628893443)
