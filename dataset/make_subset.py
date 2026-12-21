"""Create a small, real CICIDS 2017 subset for the repository.

The full cleaned dataset is ~2.2 million rows (>100 MB), too big for GitHub.
This script applies the same cleaning as the notebook and writes a stratified
sample that keeps every attack class (rare classes are kept in full).

Usage (e.g. in Colab after the notebook's download cell, or locally):
    python dataset/make_subset.py path/to/combine.csv --rows 20000

Output: dataset/cicids2017_subset.csv
"""

import argparse
import os

import numpy as np
import pandas as pd


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("csv", help="Path to the CICIDS 2017 combine.csv")
    parser.add_argument("--rows", type=int, default=20000, help="Approximate subset size")
    parser.add_argument("--min-per-class", type=int, default=50)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    df = pd.read_csv(args.csv, low_memory=False)
    df.columns = df.columns.str.strip()
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    df["Label"] = df["Label"].astype(str).str.strip()
    print(f"Cleaned dataset: {df.shape}")

    frac = min(1.0, args.rows / len(df))
    parts = []
    for label, group in df.groupby("Label"):
        n = max(int(round(len(group) * frac)), min(args.min_per_class, len(group)))
        parts.append(group.sample(n=n, random_state=args.seed))
    subset = pd.concat(parts).sample(frac=1.0, random_state=args.seed)

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cicids2017_subset.csv")
    subset.to_csv(out, index=False)
    print(f"Wrote {len(subset)} rows to {out}")
    print(subset["Label"].value_counts().to_string())


if __name__ == "__main__":
    main()
