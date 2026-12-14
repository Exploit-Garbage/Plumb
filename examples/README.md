# Plumb Sanitized Reasoning Trace Examples

To keep this Git repository lightweight and avoid hosting large binary archives or target-specific verification scripts inside source control, all full sanitized Plumb reasoning & execution trace archives are hosted externally on **Hugging Face Datasets**:

- **Dataset Repository**: [https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces)
- **Interactive Dataset Viewer**: Browse and search all **349 specialist & conductor sessions** directly in your browser on Hugging Face (`data/sessions.jsonl`), or load the session index via `datasets.load_dataset("PlumbDataset/plumb-reasoning-traces")`.

## Available Full Trace Archives (`traces/`)

| Archive | Target | Work Orders | Sessions | Reasoning Blocks | Tool Calls | Size |
|---|---|---:|---:|---:|---:|---:|
| [`plumb-accusoft-prizmdoc-20261211-211219-adaptive-live.tar.zst`](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces/resolve/main/traces/plumb-accusoft-prizmdoc-20261211-211219-adaptive-live.tar.zst) | `accusoft-prizmdoc` | 36 | 102 | 1,645 | 3,188 | 62.50 MB |
| [`plumb-akana-20261210-212939.tar.zst`](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces/resolve/main/traces/plumb-akana-20261210-212939.tar.zst) | `akana-api-platform` | 21 | 67 | 1,232 | 2,052 | 43.69 MB |
| [`plumb-akana-20261211-005802.tar.zst`](https://huggingface.co/datasets/PlumbDataset/plumb-reasoning-traces/resolve/main/traces/plumb-akana-20261211-005802.tar.zst) | `akana-api-platform` | 49 | 180 | 2,478 | 4,250 | 88.06 MB |

## Download & Extract

```sh
# Install Hugging Face CLI (if not already installed)
pip install -U "huggingface_hub[cli]"

# Download a sanitized trace archive
hf download PlumbDataset/plumb-reasoning-traces \
  traces/plumb-accusoft-prizmdoc-20261211-211219-adaptive-live.tar.zst \
  --repo-type dataset --local-dir .

# Extract with zstd
tar --use-compress-program=zstd -xf traces/plumb-accusoft-prizmdoc-20261211-211219-adaptive-live.tar.zst
```

## Step-by-Step Walkthroughs

- **English**: [Case Study: Accusoft PrizmDoc (Full Thinking-Process Anatomy)](https://docs.superhuman.com/@plumb/plumb-official-documentation-english)
- **中文**: [实战案例详解：Accusoft PrizmDoc 启动与完整思考过程](https://docs.superhuman.com/@plumb/plumb-official-documentation-chinese)
