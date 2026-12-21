# Dataset: CICIDS 2017

**Source:** Canadian Institute for Cybersecurity, University of New Brunswick.
<https://www.unb.ca/cic/datasets/ids-2017.html>
(processed copy used in the notebook: Kaggle `sweety18/cicids2017-full-dataset`, file `combine.csv`)

**Citation:** I. Sharafaldin, A. H. Lashkari and A. A. Ghorbani, "Toward Generating a New Intrusion
Detection Dataset and Intrusion Traffic Characterization," *Proc. 4th Int. Conf. on Information Systems
Security and Privacy (ICISSP)*, 2018, pp. 108–116.

The full dataset (~2.2 M flows after cleaning, >100 MB) is **not** stored in Git. This folder holds
documented subsets and the scripts that produce them.

| File | What it is |
|---|---|
| `sample_flows.csv` | 49 synthetic demo flows in raw CICIDS layout (leading spaces in headers, `Destination Port`, `Label`, one row with `inf`). Used by the E2E tests and the UI's batch upload. Produced by `make_sample_csv.py`. |
| `make_subset.py` | Makes `cicids2017_subset.csv`, a real stratified sample (~20k rows, every attack class kept), from `combine.csv`. |

## Class distribution (cleaned full dataset)
| Label | Flows |
|---|---|
| BENIGN | 1,671,484 |
| DoS Hulk | 230,124 |
| PortScan | 158,804 |
| DDoS | 128,027 |
| DoS GoldenEye | 10,293 |
| DoS slowloris | 5,796 |
| DoS Slowhttptest | 5,499 |
| Bot | 1,956 |
| Infiltration | 36 |
| Heartbleed | 11 |
| **Total** | **2,212,030** (75.6% benign / 24.4% attack) |

## Preprocessing (same in the notebook, `make_subset.py`, the ML service and the PHP backend)
1. Strip whitespace from column names.
2. Treat `inf`, `-inf`, missing and non-numeric values as invalid; drop those rows (the app reports them as `INVALID`).
3. `Label` → binary target: `BENIGN` = 0, every attack class = 1.
4. Drop `Destination Port` (a shortcut feature).
5. The remaining **77 numeric CICFlowMeter features** go to the model unscaled.

## Data dictionary (feature groups)
| Group | Features | Meaning |
|---|---|---|
| Duration | `Flow Duration` | Flow length in microseconds |
| Packet counts | `Total Fwd Packets`, `Total Backward Packets`, `Subflow Fwd/Bwd Packets`, `act_data_pkt_fwd` | Packets per direction (forward = client → server) |
| Byte totals | `Total Length of Fwd/Bwd Packets`, `Subflow Fwd/Bwd Bytes` | Payload bytes per direction |
| Packet size stats | `Fwd/Bwd Packet Length Max/Min/Mean/Std`, `Min/Max Packet Length`, `Packet Length Mean/Std/Variance`, `Average Packet Size`, `Avg Fwd/Bwd Segment Size` | Payload size distribution |
| Rates | `Flow Bytes/s`, `Flow Packets/s`, `Fwd Packets/s`, `Bwd Packets/s`, `Down/Up Ratio` | Throughput |
| Inter-arrival times | `Flow IAT Mean/Std/Max/Min`, `Fwd IAT Total/Mean/Std/Max/Min`, `Bwd IAT Total/Mean/Std/Max/Min` | Gaps between packets (µs) |
| TCP flags | `FIN/SYN/RST/PSH/ACK/URG/CWE/ECE Flag Count`, `Fwd/Bwd PSH Flags`, `Fwd/Bwd URG Flags` | Flag occurrences |
| Headers & windows | `Fwd/Bwd Header Length`, `Fwd Header Length.1`, `Init_Win_bytes_forward/backward`, `min_seg_size_forward` | TCP header bytes and initial window sizes |
| Bulk | `Fwd/Bwd Avg Bytes/Bulk`, `Fwd/Bwd Avg Packets/Bulk`, `Fwd/Bwd Avg Bulk Rate` | Bulk-transfer statistics (mostly 0 in this dataset) |
| Activity | `Active Mean/Std/Max/Min`, `Idle Mean/Std/Max/Min` | Active vs idle periods of the flow |
| Target | `Label` | `BENIGN` or the attack name |
