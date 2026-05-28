from pathlib import Path

import pandas as pd
import numpy as np


BASE_DIR = Path(__file__).resolve().parents[2]

CICIDS_DIR = BASE_DIR / "data" / "external" / "cicids2017"
OUTPUT_DIR = BASE_DIR / "data" / "sample_processed"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = OUTPUT_DIR / "cicids2017_network_flows.csv"


MAX_ROWS_PER_FILE = 100_000


def clean_column_name(column_name):
    return (
        column_name.strip()
        .lower()
        .replace(" ", "_")
        .replace("/", "_")
        .replace("-", "_")
        .replace(".", "")
    )


def find_csv_files():
    csv_files = list(CICIDS_DIR.rglob("*.csv"))

    if not csv_files:
        raise FileNotFoundError(
            f"No CSV files found in {CICIDS_DIR}. "
            "Make sure CICIDS2017 MachineLearningCSV files are unzipped there."
        )

    return csv_files


def load_single_file(file_path):
    print(f"Loading: {file_path.name}")

    df = pd.read_csv(file_path, low_memory=False)

    df.columns = [clean_column_name(col) for col in df.columns]

    if "label" not in df.columns:
        raise ValueError(f"Missing label column in file: {file_path.name}")

    if len(df) > MAX_ROWS_PER_FILE:
        df = df.sample(n=MAX_ROWS_PER_FILE, random_state=42)

    df["source_file"] = file_path.name

    return df


def normalize_labels(df):
    df["attack_type"] = df["label"].astype(str).str.strip()

    df["binary_label"] = np.where(
        df["attack_type"].str.upper() == "BENIGN",
        0,
        1,
    )

    return df


def clean_numeric_values(df):
    df = df.replace([np.inf, -np.inf], np.nan)

    numeric_columns = df.select_dtypes(include=["number"]).columns

    for column in numeric_columns:
        df[column] = df[column].fillna(df[column].median())

    return df


def add_project_columns(df):
    """
    Adds columns that make CICIDS2017 easier to compare with our synthetic logs.
    """

    df["dataset_source"] = "CICIDS2017"
    df["log_type"] = "network_flow"

    if "destination_port" in df.columns:
        df["destination_port"] = pd.to_numeric(
            df["destination_port"], errors="coerce"
        ).fillna(0).astype(int)

    if "flow_duration" in df.columns:
        df["flow_duration"] = pd.to_numeric(df["flow_duration"], errors="coerce").fillna(0)

    return df


def select_useful_columns(df):
    """
    CICIDS2017 has many flow features. We keep a strong subset so training is manageable.
    """

    preferred_columns = [
        "dataset_source",
        "source_file",
        "log_type",
        "destination_port",
        "flow_duration",
        "total_fwd_packets",
        "total_backward_packets",
        "total_length_of_fwd_packets",
        "total_length_of_bwd_packets",
        "fwd_packet_length_max",
        "fwd_packet_length_min",
        "fwd_packet_length_mean",
        "fwd_packet_length_std",
        "bwd_packet_length_max",
        "bwd_packet_length_min",
        "bwd_packet_length_mean",
        "bwd_packet_length_std",
        "flow_bytes_s",
        "flow_packets_s",
        "flow_iat_mean",
        "flow_iat_std",
        "flow_iat_max",
        "flow_iat_min",
        "fwd_iat_total",
        "fwd_iat_mean",
        "fwd_iat_std",
        "fwd_iat_max",
        "fwd_iat_min",
        "bwd_iat_total",
        "bwd_iat_mean",
        "bwd_iat_std",
        "bwd_iat_max",
        "bwd_iat_min",
        "fwd_psh_flags",
        "bwd_psh_flags",
        "fwd_urg_flags",
        "bwd_urg_flags",
        "fwd_header_length",
        "bwd_header_length",
        "fwd_packets_s",
        "bwd_packets_s",
        "min_packet_length",
        "max_packet_length",
        "packet_length_mean",
        "packet_length_std",
        "packet_length_variance",
        "fin_flag_count",
        "syn_flag_count",
        "rst_flag_count",
        "psh_flag_count",
        "ack_flag_count",
        "urg_flag_count",
        "cwe_flag_count",
        "ece_flag_count",
        "down_up_ratio",
        "average_packet_size",
        "avg_fwd_segment_size",
        "avg_bwd_segment_size",
        "subflow_fwd_packets",
        "subflow_fwd_bytes",
        "subflow_bwd_packets",
        "subflow_bwd_bytes",
        "init_win_bytes_forward",
        "init_win_bytes_backward",
        "act_data_pkt_fwd",
        "min_seg_size_forward",
        "active_mean",
        "active_std",
        "active_max",
        "active_min",
        "idle_mean",
        "idle_std",
        "idle_max",
        "idle_min",
        "attack_type",
        "binary_label",
    ]

    existing_columns = [col for col in preferred_columns if col in df.columns]

    return df[existing_columns]


def main():
    csv_files = find_csv_files()

    print(f"Found {len(csv_files)} CICIDS2017 CSV files")

    frames = []

    for file_path in csv_files:
        df = load_single_file(file_path)
        frames.append(df)

    combined = pd.concat(frames, ignore_index=True)

    print(f"\nCombined rows before cleaning: {len(combined)}")
    print(f"Combined columns before cleaning: {len(combined.columns)}")

    combined = normalize_labels(combined)
    combined = clean_numeric_values(combined)
    combined = add_project_columns(combined)
    combined = select_useful_columns(combined)

    combined.to_csv(OUTPUT_FILE, index=False)

    print("\nSaved cleaned CICIDS2017 dataset")
    print(f"Output file: {OUTPUT_FILE}")
    print(f"Rows: {len(combined)}")
    print(f"Columns: {len(combined.columns)}")

    print("\nBinary label counts:")
    print(combined["binary_label"].value_counts())

    print("\nAttack type counts:")
    print(combined["attack_type"].value_counts().head(20))


if __name__ == "__main__":
    main()