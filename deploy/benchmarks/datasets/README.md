# Open-Source Benchmark Datasets

This directory stores the machine-readable manifest (`MANIFEST.json`) and vendored log corpora used by Intermind's open-source evaluation suite (`evals.dataset_benchmark`).

## Registered Datasets

| ID | Status | License | Upstream | Notes |
| --- | --- | --- | --- | --- |
| `loghub-2k` | Vendored | Academic/Research | <https://github.com/logpai/loghub> | 11 files under `loghub/`: 7 corpora (14,000 log lines) + 4 template CSVs (ISSRE 2023) |
| `rcaeval` | Schema fixtures + external | `MIT` | <https://github.com/phamquiluan/RCAEval> | 8 offline schema cases; full corpus via `--rcaeval-dir` (WWW 2025) |
| `openrca` | Schema fixtures + external | `MIT` | <https://github.com/microsoft/OpenRCA> | 6 offline schema cases; full corpus via `--openrca-dir` (ICLR 2025) |
| `aiopslab` | Optional live K8s | `MIT` | <https://github.com/microsoft/AIOpsLab> | External live Kubernetes evaluation target |
| `itbench` | Optional live K8s | `Apache-2.0` | <https://github.com/ibm-research/ITBench> | External live Kubernetes evaluation target |

### Vendored `loghub-2k` Files (11 Files, 14,000 Log Lines)

| File | Subsystem | Kind | Lines | Bytes |
| --- | --- | --- | ---: | ---: |
| `loghub/Apache_2k.log` | Apache | logs | 2000 | 171239 |
| `loghub/Apache_2k.log_templates.csv` | Apache | templates | 7 | 287 |
| `loghub/BGL_2k.log` | BGL | logs | 2000 | 317150 |
| `loghub/HDFS_2k.log` | HDFS | logs | 2000 | 287848 |
| `loghub/Linux_2k.log` | Linux | logs | 2000 | 216485 |
| `loghub/Linux_2k.log_templates.csv` | Linux | templates | 119 | 5469 |
| `loghub/OpenSSH_2k.log` | OpenSSH | logs | 2000 | 225216 |
| `loghub/OpenSSH_2k.log_templates.csv` | OpenSSH | templates | 28 | 1937 |
| `loghub/OpenStack_2k.log` | OpenStack | logs | 2000 | 595119 |
| `loghub/Zookeeper_2k.log` | Zookeeper | logs | 2000 | 279891 |
| `loghub/Zookeeper_2k.log_templates.csv` | Zookeeper | templates | 51 | 3038 |

**Totals**: 7 log corpora (`Apache`, `BGL`, `HDFS`, `Linux`, `OpenSSH`, `OpenStack`, `Zookeeper`) = **14,000 log lines** (`2,092,948` bytes), plus 4 ground-truth template CSV files (`205` lines, `10,731` bytes).

All SHA-256 digests are recorded in [`MANIFEST.json`](./MANIFEST.json) against the unmodified upstream raw byte sequences (note: upstream Loghub files use CRLF line endings).

## Canonical RCAEval & OpenRCA Schema Suites

Because the full upstream **RCAEval** and **OpenRCA** corpora are too large to vendor in Git, Intermind keeps compact schema-compatible fixtures in `services/harness/evals/` for deterministic CI evaluation and supports pointing the benchmark CLI at full locally downloaded corpora:

- **RCAEval (`services/harness/evals/fixtures/rcaeval/`)**: **8** multi-modal microservice fault cases evaluated blindly from raw metrics, logs, and traces.
- **OpenRCA (`services/harness/evals/fixtures/openrca/`)**: **6** enterprise multi-modal root cause analysis cases evaluated blindly from telemetry observations.

## Common Commands

```bash
# Verify SHA-256 digests and byte sizes of all 11 vendored files
just verify-datasets
# (equivalent)
python3 scripts/fetch_datasets.py --verify

# List all registered vendored and external datasets
python3 scripts/fetch_datasets.py --list

# Re-download vendored Loghub-2k files from allowlisted raw.githubusercontent.com HTTPS URLs
python3 scripts/fetch_datasets.py --fetch loghub

# Run the offline dataset benchmark (Loghub-2k + RCAEval + OpenRCA schema suites)
just eval-datasets
# (equivalent)
cd services/harness && uv run python -m evals.dataset_benchmark
```

## Evaluating Full Upstream Corpora

Download the upstream datasets externally, then pass their directories to `evals.dataset_benchmark`:

```bash
cd services/harness
uv run python -m evals.dataset_benchmark \
  --rcaeval-dir /path/to/RCAEval \
  --openrca-dir /path/to/OpenRCA
```
