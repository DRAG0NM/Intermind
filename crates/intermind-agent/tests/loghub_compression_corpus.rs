use std::fs;
use std::path::Path;

use intermind_agent::compression::{
    DictCodec, DEFAULT_COMPRESSION_LEVEL, DEFAULT_DICT_SIZE_BYTES,
};

const LOGHUB_FILES: &[&str] = &[
    "Linux_2k.log",
    "Apache_2k.log",
    "OpenStack_2k.log",
    "HDFS_2k.log",
    "OpenSSH_2k.log",
    "Zookeeper_2k.log",
    "BGL_2k.log",
    "Spark_2k.log",
    "Hadoop_2k.log",
    "Proxifier_2k.log",
    "Thunderbird_2k.log",
    "HPC_2k.log",
];

const LINES_PER_BATCH: usize = 50;

fn load_batched_corpora() -> Vec<(&'static str, Vec<Vec<u8>>)> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/benchmarks/datasets/loghub");
    LOGHUB_FILES
        .iter()
        .map(|&name| {
            let path = base.join(name);
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            let lines: Vec<&str> = raw.lines().collect();
            assert_eq!(lines.len(), 2000, "expected 2000 lines in {name}");
            let batches: Vec<Vec<u8>> = lines
                .chunks(LINES_PER_BATCH)
                .map(|chunk| chunk.join("\n").into_bytes())
                .collect();
            assert_eq!(batches.len(), 40, "expected 40 batches in {name}");
            (name, batches)
        })
        .collect()
}

#[test]
fn loghub_real_logs_zstd_dict_roundtrip_and_compression_ratio() {
    let corpora = load_batched_corpora();
    let total_batches: usize = corpora.iter().map(|(_, b)| b.len()).sum();
    assert_eq!(total_batches, 480, "expected 480 real Loghub batches");

    // Train a shared 64KB zstd dictionary on the first 25% of batches from each corpus (120 batches).
    let mut train_samples = Vec::with_capacity(120);
    for (_, batches) in &corpora {
        let split = batches.len() / 4;
        for batch in &batches[..split] {
            train_samples.push(batch.clone());
        }
    }
    assert_eq!(train_samples.len(), 120);

    let trained = DictCodec::train_from_samples(
        &train_samples,
        DEFAULT_DICT_SIZE_BYTES,
        DEFAULT_COMPRESSION_LEVEL,
    )
    .expect("train zstd dictionary on Loghub-2k training split");
    assert!(
        trained.dict_bytes().len() <= DEFAULT_DICT_SIZE_BYTES,
        "dictionary size {} exceeds 64KB limit",
        trained.dict_bytes().len()
    );

    // Reload dictionary bytes to mirror gateway/agent distribution path.
    let codec = DictCodec::from_dict_bytes(
        trained.dict_bytes().to_vec(),
        DEFAULT_COMPRESSION_LEVEL,
    )
    .expect("reload trained dictionary");
    assert_eq!(trained.dictionary_id(), codec.dictionary_id());

    let mut total_raw = 0usize;
    let mut total_compressed = 0usize;
    let mut total_tested_batches = 0usize;

    for (name, batches) in &corpora {
        let split = batches.len() / 4;
        let eval_batches = &batches[split..];
        let mut raw_bytes = 0usize;
        let mut compressed_bytes = 0usize;

        for (i, batch) in eval_batches.iter().enumerate() {
            let compressed = codec
                .compress(batch)
                .unwrap_or_else(|e| panic!("compress failed on {name} batch {i}: {e}"));
            let roundtrip = codec
                .decompress(&compressed, batch.len().max(64 * 1024))
                .unwrap_or_else(|e| panic!("decompress failed on {name} batch {i}: {e}"));
            assert_eq!(
                roundtrip, *batch,
                "byte-for-byte round-trip mismatch on {name} batch {i}"
            );

            raw_bytes += batch.len();
            compressed_bytes += compressed.len();
            total_tested_batches += 1;
        }

        let ratio = raw_bytes as f64 / compressed_bytes as f64;
        println!(
            "[Loghub Zstd Dict] {name}: {} eval batches, raw={raw_bytes} B, compressed={compressed_bytes} B, ratio={ratio:.2}x",
            eval_batches.len()
        );
        total_raw += raw_bytes;
        total_compressed += compressed_bytes;
    }

    assert_eq!(total_tested_batches, 360);
    let overall_ratio = total_raw as f64 / total_compressed as f64;
    println!(
        "[Loghub Zstd Dict] OVERALL: dict_bytes={} B, dict_id={:#010x}, eval_batches={total_tested_batches}, raw={total_raw} B, compressed={total_compressed} B, ratio={overall_ratio:.2}x",
        codec.dict_bytes().len(),
        codec.dictionary_id()
    );
    assert!(
        overall_ratio >= 3.0,
        "expected overall zstd dict compression ratio >= 3.0x on Loghub-2k, got {overall_ratio:.2}x"
    );
}
