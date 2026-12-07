# Databricks notebook source
# MAGIC %md
# MAGIC # Honeypot Attack Pipeline (Bronze → Silver → Gold)
# MAGIC Real attack traffic captured by AWS honeypots (public Kaggle dataset "AWS Honeypot Attack Data", file `AWS_Honeypot_marx-geo.csv`).
# MAGIC
# MAGIC **Before running:** in Databricks, go to Catalog → workspace → default → Create → Volume, name it `honeypot`, then upload the CSV into it.

# COMMAND ----------

from pyspark.sql import functions as F

CATALOG, SCHEMA = "workspace", "default"
RAW_PATH = f"/Volumes/{CATALOG}/{SCHEMA}/honeypot/AWS_Honeypot_marx-geo.csv"
spark.sql(f"USE {CATALOG}.{SCHEMA}")

# COMMAND ----------

# MAGIC %md ## Bronze: raw data, untouched, plus load metadata

# COMMAND ----------

bronze = (spark.read.option("header", True).csv(RAW_PATH)
          .withColumn("_ingested_at", F.current_timestamp())
          .withColumn("_source_file", F.col("_metadata.file_path")))
bronze.write.mode("overwrite").saveAsTable("hp_bronze")
print(f"Bronze rows: {spark.table('hp_bronze').count():,}")

# COMMAND ----------

# MAGIC %md ## Silver: clean types, drop junk, label service and MITRE ATT&CK technique

# COMMAND ----------

service = (F.when(F.col("dst_port") == 22, "SSH")
           .when(F.col("dst_port") == 23, "Telnet")
           .when(F.col("dst_port").isin(80, 8080, 443), "HTTP")
           .when(F.col("dst_port") == 445, "SMB")
           .when(F.col("dst_port") == 1433, "MSSQL")
           .when(F.col("dst_port") == 3306, "MySQL")
           .when(F.col("dst_port") == 3389, "RDP")
           .when(F.col("proto") == "ICMP", "ICMP ping")
           .otherwise("Other"))

technique = (F.when(F.col("service").isin("SSH", "Telnet", "RDP", "MSSQL", "MySQL"), "T1110 Brute Force")
             .when(F.col("service").isin("HTTP", "SMB"), "T1190 Exploit Public-Facing Application")
             .otherwise("T1595 Active Scanning"))

silver = (spark.table("hp_bronze")
          .select(
              F.to_timestamp("datetime", "M/d/yy H:mm").alias("event_time"),
              F.col("host").alias("honeypot"),
              F.col("proto"),
              F.col("srcstr").alias("src_ip"),
              F.col("dpt").cast("int").alias("dst_port"),
              F.col("country"),
              F.col("cc").alias("country_code"),
              F.col("latitude").cast("double").alias("lat"),
              F.col("longitude").cast("double").alias("lon"))
          .filter(F.col("event_time").isNotNull() & F.col("src_ip").isNotNull())
          .dropDuplicates(["event_time", "src_ip", "dst_port", "honeypot"])
          .withColumn("service", service)
          .withColumn("mitre_technique", technique)
          .withColumn("event_date", F.to_date("event_time"))
          .withColumn("hour_of_day", F.hour("event_time")))
silver.write.mode("overwrite").saveAsTable("hp_silver")
print(f"Silver rows: {spark.table('hp_silver').count():,}")

# COMMAND ----------

# MAGIC %md ## Gold: tables the dashboard reads

# COMMAND ----------

s = spark.table("hp_silver")
total = s.count()

(s.groupBy("country", "country_code").agg(F.count("*").alias("events"), F.countDistinct("src_ip").alias("unique_ips"))
   .withColumn("share_pct", F.round(F.col("events") / total * 100, 1))
   .orderBy(F.desc("events"))).write.mode("overwrite").saveAsTable("hp_gold_by_country")

(s.groupBy("service").agg(F.count("*").alias("events"))
   .withColumn("share_pct", F.round(F.col("events") / total * 100, 1))
   .orderBy(F.desc("events"))).write.mode("overwrite").saveAsTable("hp_gold_by_service")

(s.groupBy("hour_of_day").agg(F.count("*").alias("events"))
   .orderBy("hour_of_day")).write.mode("overwrite").saveAsTable("hp_gold_by_hour")

(s.groupBy("mitre_technique").agg(F.count("*").alias("events"))
   .orderBy(F.desc("events"))).write.mode("overwrite").saveAsTable("hp_gold_by_technique")

(s.filter(F.col("lat").isNotNull())
   .groupBy(F.round("lat", 1).alias("lat"), F.round("lon", 1).alias("lon"), "country")
   .agg(F.count("*").alias("events"))
   .orderBy(F.desc("events")).limit(300)).write.mode("overwrite").saveAsTable("hp_gold_map_points")

display(spark.table("hp_gold_by_country").limit(15))

# COMMAND ----------

# MAGIC %md ## Export for the dashboard
# MAGIC Run this cell, then copy the JSON output and send it over to bake into the attack map.

# COMMAND ----------

import json
out = {name: [r.asDict() for r in spark.table(f"hp_gold_{name}").collect()]
       for name in ["by_country", "by_service", "by_hour", "by_technique", "map_points"]}
out["totals"] = {"events": total,
                 "unique_ips": s.select("src_ip").distinct().count(),
                 "first": str(s.agg(F.min("event_time")).first()[0]),
                 "last": str(s.agg(F.max("event_time")).first()[0])}
print(json.dumps(out, default=str))
