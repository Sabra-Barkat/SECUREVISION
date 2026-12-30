"""
Module E: Data Explorer & CSV Ingestion Pipeline for SECUREVISION.

Allows users to upload CSV authentication logs, load the built-in synthetic
sample dataset, or generate demonstration records locally, inspect data quality
before import, and store validated records in SQLite.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pandas as pd
import streamlit as st

from backend.auth_log_parser import generate_demo_records, parse_csv_bytes
from backend.data_cleaner import profile_dataframe
from backend.data_validator import ValidationResult, validate_login_dataframe
from backend.detection_engine import run_detection_engine
from config.settings import COLORS, SAMPLE_DATA_PATH
from database.connection import get_session
from database.crud import (
    clear_demo_data,
    create_uploaded_dataset,
    get_all_settings,
    get_login_events_df,
    get_uploaded_datasets,
    insert_login_events,
    insert_security_alerts,
)
from frontend.styles import render_empty_state, render_kpi_card, render_section_header
from utils.validators import sanitize_filename


def ingest_dataframe_into_db(
    raw_df: pd.DataFrame,
    source_name: str,
    strict_mode: bool = False,
) -> dict[str, Any]:
    """
    Execute Steps 3–15 of the SECUREVISION processing pipeline:
    Validate -> Separate valid/invalid -> Store in SQLite -> Run Detection Engine -> Save Alerts.
    """
    safe_source = sanitize_filename(source_name)
    validation: ValidationResult = validate_login_dataframe(raw_df, strict_mode=strict_mode)

    if not validation.is_structure_valid:
        with get_session() as session:
            create_uploaded_dataset(
                session,
                filename=safe_source,
                total_rows=validation.total_rows,
                valid_rows=0,
                invalid_rows=validation.total_rows,
                dataset_status="Rejected (Invalid Schema)",
            )
        return {
            "success": False,
            "message": "Upload rejected: " + "; ".join(validation.error_summary),
            "validation": validation,
            "inserted": 0,
            "skipped_db_duplicates": 0,
            "alerts_added": 0,
        }

    if strict_mode and validation.invalid_rows > 0:
        with get_session() as session:
            create_uploaded_dataset(
                session,
                filename=safe_source,
                total_rows=validation.total_rows,
                valid_rows=validation.valid_rows,
                invalid_rows=validation.invalid_rows,
                dataset_status="Rejected (Strict Mode)",
            )
        return {
            "success": False,
            "message": (
                f"Strict validation rejected '{safe_source}' because {validation.invalid_rows} "
                f"invalid row(s) were found. Switch to Partial Import mode to import valid rows."
            ),
            "validation": validation,
            "inserted": 0,
            "skipped_db_duplicates": 0,
            "alerts_added": 0,
        }

    if validation.valid_rows == 0:
        with get_session() as session:
            create_uploaded_dataset(
                session,
                filename=safe_source,
                total_rows=validation.total_rows,
                valid_rows=0,
                invalid_rows=validation.invalid_rows,
                dataset_status="Rejected (No Valid Rows)",
            )
        return {
            "success": False,
            "message": f"No valid rows found in '{safe_source}'.",
            "validation": validation,
            "inserted": 0,
            "skipped_db_duplicates": 0,
            "alerts_added": 0,
        }

    with get_session() as session:
        status_label = "Partial Import" if validation.invalid_rows > 0 else "Imported"
        dataset_row = create_uploaded_dataset(
            session,
            filename=safe_source,
            total_rows=validation.total_rows,
            valid_rows=validation.valid_rows,
            invalid_rows=validation.invalid_rows,
            dataset_status=status_label,
        )
        records = validation.valid_df.to_dict(orient="records")
        inserted_count, skipped_db_duplicates = insert_login_events(
            session,
            records=records,
            source_file=safe_source,
            dataset_id=dataset_row.id,
        )

        # Re-evaluate detection rules against all stored events so rolling windows stay accurate
        settings = get_all_settings(session)
        all_events_df = get_login_events_df(session)
        detected_alerts = run_detection_engine(
            all_events_df,
            settings=settings,
            invalid_rows_df=validation.invalid_df if not validation.invalid_df.empty else None,
        )
        alerts_added, _ = insert_security_alerts(session, detected_alerts)

    st.session_state["last_analysis_ts"] = datetime.now()
    st.cache_data.clear()

    return {
        "success": True,
        "message": (
            f"Processed {validation.total_rows} row(s) from '{safe_source}': "
            f"{inserted_count} accepted into SQLite, {validation.invalid_rows} invalid row(s) reported, "
            f"{validation.duplicate_rows + skipped_db_duplicates} duplicate(s) skipped, "
            f"{alerts_added} new alert(s) generated."
        ),
        "validation": validation,
        "inserted": inserted_count,
        "skipped_db_duplicates": skipped_db_duplicates,
        "alerts_added": alerts_added,
    }


def render_data_explorer(settings: dict[str, str]) -> None:
    """Render the Data Explorer, CSV validation inspector, and upload history page."""
    max_mb = float(settings.get("max_csv_size_mb", "10"))

    # Quick Sample & Synthetic Data Controls
    render_section_header(
        "Dataset Ingestion & Quick Demo Controls",
        "upload",
        f"Expected CSV columns: username, ip_address, timestamp, status (max {max_mb:.0f} MB)",
    )

    col_upload, col_quick = st.columns([2.1, 1.2])
    with col_upload:
        uploaded_file = st.file_uploader(
            "Upload Authentication Log CSV",
            type=["csv"],
            help="Upload a CSV file containing username, ip_address, timestamp, and status columns.",
        )

    with col_quick:
        st.markdown("<div style='height:0.35rem;'></div>", unsafe_allow_html=True)
        import_mode = st.radio(
            "Validation Policy",
            options=[
                "Allow valid rows & report invalid rows",
                "Reject entire upload if any row is invalid",
            ],
            index=0,
            key="csv_import_mode",
        )
        strict_mode = import_mode.startswith("Reject")

        btn_col1, btn_col2 = st.columns(2)
        with btn_col1:
            if st.button("Load Sample CSV", width="stretch", type="primary"):
                if SAMPLE_DATA_PATH.exists():
                    with st.spinner("Loading and analyzing synthetic sample dataset..."):
                        raw_bytes = SAMPLE_DATA_PATH.read_bytes()
                        raw_df, err = parse_csv_bytes(raw_bytes, filename="sample_login_data.csv", max_size_mb=max_mb)
                        if err:
                            st.error(err)
                        else:
                            res = ingest_dataframe_into_db(raw_df, "sample_login_data.csv", strict_mode=strict_mode)
                            if res["success"]:
                                st.success(res["message"])
                            else:
                                st.error(res["message"])
                else:
                    st.error("Sample dataset file not found in data/sample_login_data.csv.")

        with btn_col2:
            if st.button("Generate Demo", width="stretch"):
                with st.spinner("Generating synthetic demonstration records..."):
                    demo_df = generate_demo_records(num_events=80)
                    res = ingest_dataframe_into_db(demo_df, "generated_demo_records.csv", strict_mode=False)
                    if res["success"]:
                        st.success(res["message"])
                    else:
                        st.error(res["message"])

    # Uploaded File Inspection & Preview Pipeline
    if uploaded_file is not None:
        raw_bytes = uploaded_file.getvalue()
        raw_df, parse_error = parse_csv_bytes(raw_bytes, filename=uploaded_file.name, max_size_mb=max_mb)

        if parse_error:
            st.error(parse_error)
        elif raw_df is not None:
            profile = profile_dataframe(raw_df)
            validation = validate_login_dataframe(raw_df, strict_mode=strict_mode)

            st.markdown("---")
            render_section_header(
                f"Pre-Import Inspection: {sanitize_filename(uploaded_file.name)}",
                "search",
                "Review schema, missing values, duplicates, and row-level validation before saving.",
            )

            k1, k2, k3, k4 = st.columns(4)
            with k1:
                render_kpi_card("Total Rows", f"{validation.total_rows:,}", "file-text", COLORS["primary_accent"])
            with k2:
                render_kpi_card("Valid Rows", f"{validation.valid_rows:,}", "check-circle", COLORS["success"])
            with k3:
                render_kpi_card("Invalid Rows", f"{validation.invalid_rows:,}", "alert-triangle", COLORS["critical"] if validation.invalid_rows else COLORS["secondary_text"])
            with k4:
                render_kpi_card("In-File Duplicates", f"{validation.duplicate_rows:,}", "filter", COLORS["warning"] if validation.duplicate_rows else COLORS["secondary_text"])

            if not validation.is_structure_valid:
                st.error("Structure validation failed: " + "; ".join(validation.error_summary))
            elif validation.invalid_rows > 0:
                st.warning("; ".join(validation.error_summary))

            tab_preview, tab_schema, tab_invalid = st.tabs(
                ["File Preview", "Columns, Types & Missing Values", "Invalid / Duplicate Rows"]
            )

            with tab_preview:
                st.dataframe(raw_df.head(50), width="stretch", hide_index=True)

            with tab_schema:
                schema_rows = [
                    {
                        "Column Name": col,
                        "Detected Type": profile["dtypes"].get(col, "object"),
                        "Missing / Blank Values": profile["missing_counts"].get(col, 0),
                    }
                    for col in profile["columns"]
                ]
                st.dataframe(pd.DataFrame(schema_rows), width="stretch", hide_index=True)
                st.caption(f"Exact raw duplicate rows detected in file: {profile['duplicate_count']}")

            with tab_invalid:
                if validation.invalid_df.empty and validation.duplicate_df.empty:
                    st.success("All rows passed IP, timestamp, username, and status validation.")
                else:
                    if not validation.invalid_df.empty:
                        st.markdown("**Invalid Rows (Rejected Fields)**")
                        st.dataframe(validation.invalid_df, width="stretch", hide_index=True)
                    if not validation.duplicate_df.empty:
                        st.markdown("**Duplicate Rows Inside Uploaded CSV**")
                        st.dataframe(validation.duplicate_df, width="stretch", hide_index=True)

            if st.button("Upload & Analyze Dataset", type="primary", width="content"):
                with st.spinner("Validating, storing records in SQLite, and running detection rules..."):
                    result = ingest_dataframe_into_db(
                        raw_df,
                        source_name=uploaded_file.name,
                        strict_mode=strict_mode,
                    )
                    if result["success"]:
                        st.success(result["message"])
                    else:
                        st.error(result["message"])

    # Uploaded Dataset History & Destructive Cleanup Controls
    st.markdown("---")
    render_section_header(
        "Stored Datasets & Database Management",
        "database",
        "Audit log of imported CSV datasets and safe database cleanup tools.",
    )

    with get_session() as session:
        datasets = get_uploaded_datasets(session)

    if not datasets:
        render_empty_state(
            "No Datasets Imported Yet",
            "Upload a CSV authentication log above, load the synthetic sample dataset, or generate demonstration records.",
            icon_name="database",
        )
    else:
        history_df = pd.DataFrame(
            [
                {
                    "Dataset ID": d.id,
                    "Filename": d.filename,
                    "Total Rows": d.total_rows,
                    "Valid Rows": d.valid_rows,
                    "Invalid Rows": d.invalid_rows,
                    "Status": d.dataset_status,
                    "Uploaded At": d.uploaded_at.strftime("%Y-%m-%d %H:%M:%S"),
                }
                for d in datasets
            ]
        )
        st.dataframe(history_df, width="stretch", hide_index=True)

        with st.expander("Clear Stored / Demonstration Data", expanded=False):
            st.warning(
                "Clearing stored data permanently deletes imported login events, generated alerts, "
                "and dataset history from SQLite. Application settings are preserved."
            )
            clear_scope = st.radio(
                "Choose deletion scope",
                options=["Clear only built-in demo datasets", "Clear ALL stored datasets & alerts"],
                key="clear_data_scope",
            )
            confirm_delete = st.checkbox(
                "I understand this action permanently removes the selected records from SQLite.",
                key="confirm_clear_data_checkbox",
            )
            if st.button("Clear Demo Data", disabled=not confirm_delete):
                with get_session() as session:
                    if clear_scope.startswith("Clear only"):
                        summary = clear_demo_data(
                            session,
                            only_source_files=["sample_login_data.csv", "generated_demo_records.csv"],
                        )
                    else:
                        summary = clear_demo_data(session)
                st.cache_data.clear()
                st.success(
                    f"Removed {summary['deleted_events']} event(s), "
                    f"{summary['deleted_alerts']} alert(s), and "
                    f"{summary['deleted_datasets']} dataset record(s)."
                )
                st.rerun()
