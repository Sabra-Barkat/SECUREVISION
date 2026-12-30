# SECUREVISION Architecture Guide

## Layered Design

SECUREVISION separates responsibilities across four clean layers so beginners can trace how data flows from a CSV file to charts and alerts:

1. **Configuration & Utilities (`config/`, `utils/`)**
   - `config/settings.py`: Defines project paths, Obsidian Cyber palette constants, and default threshold settings.
   - `utils/validators.py`: Validates IPv4/IPv6 syntax (`ipaddress`), parses timestamps (`datetime`), checks login statuses (`success` / `failed`), and sanitizes filenames/HTML.
   - `utils/logger.py`: Configures rotating file + console logging (`logs/securevision.log`).
   - `utils/helpers.py`: Renders consistent inline Lucide SVG icons and formats timestamps.

2. **Database Layer (`database/`)**
   - `connection.py`: Creates the SQLite SQLAlchemy engine (`check_same_thread=False`, `PRAGMA foreign_keys=ON`) and provides `get_session()` context manager with automatic commit/rollback.
   - `models.py`: Defines ORM tables (`UploadedDataset`, `LoginEvent`, `SecurityAlert`, `ApplicationSetting`).
   - `init_db.py`: Automatically creates missing tables and seeds default settings on startup.
   - `crud.py`: Implements parameterized queries, duplicate event prevention, alert window deduplication, and settings persistence.

3. **Backend Processing & Analytics (`backend/`)**
   - `auth_log_parser.py`: Safely reads CSV bytes with file-size limits and encoding fallbacks, normalizes column headers, and generates synthetic demo records.
   - `data_cleaner.py`: Strips whitespace and profiles missing values/duplicates.
   - `data_validator.py`: Produces a structured `ValidationResult` separating valid, invalid, and duplicate rows.
   - `analytics.py` & `ip_analyzer.py`: Computes vectorized KPIs, time-series trends, 24-hour distributions, and IP drill-downs.
   - `detection_engine.py`: Runs 6 defensive rules using configurable SQLite thresholds.
   - `ml_anomaly.py`: Optional experimental Isolation Forest scoring module.
   - `report_generator.py`: Builds CSV summaries and ReportLab PDF reports with vector charts.

4. **Presentation Layer (`app.py`, `frontend/`)**
   - `app.py`: Initializes DB, caches read queries cleanly (`st.cache_data`), renders the persistent sidebar + top header, and routes between all 8 pages.
   - `frontend/styles.py`: Injects the Obsidian Cyber dark SOC theme and reusable KPI/header components.
