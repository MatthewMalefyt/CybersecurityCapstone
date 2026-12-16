# Lightweight Machine Learning for Real-Time DDoS Detection in Resource-Constrained Network Environments

Code and results for the capstone paper of the same title (Matthew Malefyt, Fordham University, CISC 6090 Capstone, Dr. Thaier Hayajneh).

DDoS detectors are usually judged on accuracy alone. This project measures what a detector costs to run: the time to extract flow features from raw packets, the time to classify a flow, and the size of the model. It does so for three model families (Random Forest, XGBoost, MLP) on CIC-DDoS2019, under a random split and a harder cross-day split, and it tests how far each model can be compressed (fewer or shallower trees, smaller networks, pruning, distillation, ONNX export and int8 quantization) before detection quality drops.

## Repository layout

```
00_setup_and_harness.ipynb      project folders, machine/package record
01_data_prep_v2.ipynb           cleaning, sampling, train/validation/test splits
02_baselines_v2.ipynb           baseline models, both splits, 5 seeds
03_pcap_feature_cost.ipynb      per-packet cost of each feature tier, from raw PCAP
04_feature_tier_tradeoff.ipynb  accuracy vs. pipeline cost for feature tiers 1-4
05_compression.ipynb            tree/network size, pruning, distillation
06_onnx_runtime_benchmark.ipynb ONNX export, int8 quantization, runtime comparison
07_final_analysis.ipynb         summary tables and Pareto figures
harness.py                      shared data loading, feature tiers, metrics and timing helpers
extract_cost.py                 PCAP parser and tiered flow-feature extractor used for timing
requirements.txt                exact package versions used
results/                        result CSVs, tables, machine record (committed)
figures/                        figures used in the paper (committed)
paper/                          LaTeX source of the paper (main.tex, figures, PDF)
models/                         exported ONNX models (committed)
data/processed/                 cleaned data and splits from notebook 01 (committed)
LICENSE                         MIT license
```

The raw CIC-DDoS2019 data (data/CIC-DDoS2019/, data/pcap/) is not committed. The cleaned data (data/processed/) and the exported models (models/) are committed, so notebooks 02 to 07 can be run without re-running notebook 01.

## Tested platform

| | |
|---|---|
| OS | Windows 10 (build 19045) |
| CPU | Intel Core i5-10210U @ 1.60 GHz (4 cores, 8 threads) |
| RAM | 8 GB |
| Python | 3.14.6 |

All inference is timed on a single CPU thread. Absolute timings depend on the machine, so expect different latencies and throughputs on other hardware. The relative ordering of models, tiers and compression levels is what the paper reports. The full package record is in `results/dev_machine.json` and `requirements.txt`.

## Setup

```
pip install -r requirements.txt
```

Then open the notebooks with Jupyter and run them from the project root (the folder that contains `harness.py`).

## Paper source

The LaTeX source of the paper is in `paper/`:

- `paper/main.tex` - the manuscript (IEEE conference format, `IEEEtran` class; references are in the file itself, so there is no separate .bib)
- `paper/figures/` - the images used by the paper

To compile, either upload the contents of `paper/` to a new Overleaf project (Overleaf compiles `main.tex` with pdfLaTeX by default), or run, from inside `paper/`:

    pdflatex main.tex
    pdflatex main.tex

(run it twice so the cross-references resolve). This needs a LaTeX installation with the `IEEEtran` class (included in TeX Live and MiKTeX). The figure files in `paper/figures/` are copies of the figures produced by the notebooks in `figures/`, renamed for the paper.

## Data (not included; download it yourself)

The CIC-DDoS2019 dataset is available from the Canadian Institute for Cybersecurity: https://www.unb.ca/cic/datasets/ddos-2019.html

**Flow CSV files.** Put the files in folders whose names contain the capture-day tag:

| Folder | Files used in the paper | Role |
|---|---|---|
| `data/CIC-DDoS2019/01-12/` | `DrDoS_DNS.csv`, `DrDoS_LDAP.csv` | training day |
| `data/CIC-DDoS2019/03-11/` | `Portmap.csv` | testing day (attack type not seen in training) |

**PCAP files** (raw packets, used only by notebook 03). Put the raw capture files in `data/pcap/`. They have no file extension. Notebook 03 uses 3 files spread evenly across the folder and reads the first 100,000 packets of each. With the full 215-file set this selects `SAT-01-12-2018_0750`, `SAT-03-11-2018_010` and `SAT-03-11-2018_033`. If you use fewer files, the selection changes slightly.

## Running

Run the notebooks in order, each from top to bottom.

| Notebook | Reads | Writes |
|---|---|---|
| 00 | data folders | project folders, `results/dev_machine.json` |
| 01 | CIC-DDoS2019 CSVs | `data/processed/` (`clean.parquet`, `feature_cols.json`, `split_*.npz`, `data_report.json`), `figures/class_balance.png` |
| 02 | `data/processed/` | `results/baselines.csv` |
| 03 | `data/pcap/` | `results/extraction_cost.csv`, `results/extraction_cost_by_pcap.csv`, `results/parse_cost_by_pcap.csv`, `figures/extraction_cost_stages.png` |
| 04 | `data/processed/`, `results/extraction_cost.csv` | `results/tier_tradeoff.csv`, `figures/tier_tradeoff.png` |
| 05 | `data/processed/` | `results/compression.csv` |
| 06 | `data/processed/` | `models/*.onnx`, `models/test_slice.npz`, `results/onnx_runtime.csv` |
| 07 | `results/*.csv` | `results/table_baselines.*`, `results/table_tiers.*`, `figures/pareto_latency.png`, `figures/pareto_size.png` |

Notebook 03 takes about 20 seconds with the settings above. The other notebooks take longer, and the paper's results use 5 seeds (42, 1, 2, 3, 4).

## Design notes

- **Splits.** Random: stratified 70/15/15. Day: train and validation from the training day (85/15), test on the whole testing day. The cross-day split is the harder and more realistic test.
- **Cleaning.** Identifier and capture-artifact columns are dropped, as are rows with inf or NaN, duplicate rows (training-day rows come first, so a row found on both days is removed from the test day), duplicate columns and constant columns. All benign rows are kept and 2% of attack rows are sampled.
- **Feature tiers.** Features are grouped by the state a live extractor must keep: tier 1 counters (17 features), tier 2 packet-length statistics (14), tier 3 timing (19), tier 4 active/idle and bulk (8).
- **Extraction cost.** `extract_cost.py` re-implements each feature group in Python and times it per packet on top of the PCAP parse cost. It is state-equivalent, not a CICFlowMeter reimplementation. Per-flow cost converts per-packet cost using the mean packets per flow in the CSVs (45.9). The PCAP slices contain much shorter flows (about 2 to 4.6 packets per flow), so the paper includes a sensitivity analysis.
- **Metrics.** F1 and false alarm rate (benign flows flagged as attacks, the primary metric), plus recall, precision, model size, median and 99th-percentile single-sample latency, and throughput. Model size is the memory measure. The process-memory measurement in `harness.py` is unreliable and not used.
- **Model selection.** The compression grid is fixed in advance and every configuration is reported. The saved validation split is not used for model selection, and compressed models are compared on the test split. The results are exploratory.

## Limitations

- The cross-day test set contains 189 attack flows, so differences of a few points in F1 are within noise.
- One dataset (CIC-DDoS2019, collected in 2018) and one attack family in the test day.
- Timings come from a single laptop CPU. No embedded hardware (such as a Raspberry Pi) is evaluated.
- The ONNX Runtime speedups compare against scikit-learn and XGBoost calls made one sample at a time, and mostly reflect Python call overhead.

## Citation

M. Malefyt, "Lightweight Machine Learning for Real-Time DDoS Detection in Resource-Constrained Network Environments," capstone paper, CISC 6090, Fordham University, 2026.
