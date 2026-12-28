# Open-Source Benchmark Datasets

This directory stores the machine-readable manifest (`MANIFEST.json`) and vendored log corpora used by Intermind's open-source evaluation suite (`evals.dataset_benchmark`).

## Registered Datasets

| ID | Status | License | Upstream | Notes |
| --- | --- | --- | --- | --- |
| `loghub-2k` | Vendored | Academic/Research | <https://github.com/logpai/loghub> | 6 files under `loghub/` (ISSRE 2023) |
| `rcaeval` | Schema fixtures + external | `MIT` | <https://github.com/phamquiluan/RCAEval> | Full corpus via `--rcaeval-dir` (WWW 2025) |
| `openrca` | Schema fixtures + external | `MIT` | <https://github.com/microsoft/OpenRCA> | Full corpus via `--openrca-dir` (ICLR 2025) |
| `aiopslab` | Optional live K8s | `MIT` | <https://github.com/microsoft/AIOpsLab> | External live Kubernetes evaluation target |
| `itbench` | Optional live K8s | `Apache-2.0` | <https://github.com/ibm-research/ITBench> | External live Kubernetes evaluation target |

### Vendored `loghub-2k` Files

| File | Subsystem | Kind | Lines | Bytes |
| --- | --- | --- | ---: | ---: |
| `loghub/Apache_2k.log` | Apache | logs | 2000 | 171239 |
| `loghub/Apache_2k.log_templates.csv` | Apache | templates | 7 | 287 |
| `loghub/HDFS_2k.log` | HDFS | logs | 2000 | 287848 |
| `loghub/Linux_2k.log` | Linux | logs | 2000 | 216485 |
| `loghub/Linux_2k.log_templates.csv` | Linux | templates | 119 | 5469 |
| `loghub/OpenStack_2k.log` | OpenStack | logs | 2000 | 595119 |

All SHA-256 digests are recorded in [`MANIFEST.json`](./MANIFEST.json) against the unmodified upstream raw byte sequences (note: upstream Loghub files use CRLF line endings).

## Canonical RCAEval & OpenRCA Schema Suites

Because the full upstream **RCAEval** and **OpenRCA** corpora are too large to vendor in Git, Intermind keeps compact schema-compatible fixtures in `services/harness/evals/` for deterministic CI evaluation and supports pointing the benchmark CLI at full locally downloaded corpora.

## Common Commands

```bash
# Verify SHA-256 digests and byte sizes of all vendored files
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
