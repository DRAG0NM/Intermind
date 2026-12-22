//! Built-in WAT micro-plugins for Intermind L1 runtime verification and scoring.

/// Pure WASM L1 alert severity scorer.
///
/// Exports:
/// - `score_alert(error_rate_bp: i32, latency_ms: i32, cpu_pct: i32, is_prod: i32) -> i32`
///   Computes a deterministic severity score in `[0, 100]` using zero ambient authority.
/// - `classify_tier(score: i32) -> i32`
///   Maps a score to `0` (info), `1` (warning), `2` (critical), `3` (emergency).
/// - `bump_counter() -> i32`
///   Mutates an internal global counter to verify per-call `Store` isolation.
pub const ALERT_SEVERITY_SCORER_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (global $calls (mut i32) (i32.const 0))

  (func (export "bump_counter") (result i32)
    global.get $calls
    i32.const 1
    i32.add
    global.set $calls
    global.get $calls
  )

  (func (export "score_alert")
    (param $error_rate_bp i32)
    (param $latency_ms i32)
    (param $cpu_pct i32)
    (param $is_prod i32)
    (result i32)
    (local $score i32)

    ;; Error rate contribution (basis points: 100 bp = 1.0%)
    (if (i32.ge_s (local.get $error_rate_bp) (i32.const 500))
      (then (local.set $score (i32.add (local.get $score) (i32.const 45))))
      (else
        (if (i32.ge_s (local.get $error_rate_bp) (i32.const 100))
          (then (local.set $score (i32.add (local.get $score) (i32.const 25))))
          (else
            (if (i32.ge_s (local.get $error_rate_bp) (i32.const 20))
              (then (local.set $score (i32.add (local.get $score) (i32.const 10))))
            )
          )
        )
      )
    )

    ;; Latency contribution (milliseconds)
    (if (i32.ge_s (local.get $latency_ms) (i32.const 1000))
      (then (local.set $score (i32.add (local.get $score) (i32.const 30))))
      (else
        (if (i32.ge_s (local.get $latency_ms) (i32.const 300))
          (then (local.set $score (i32.add (local.get $score) (i32.const 15))))
          (else
            (if (i32.ge_s (local.get $latency_ms) (i32.const 100))
              (then (local.set $score (i32.add (local.get $score) (i32.const 5))))
            )
          )
        )
      )
    )

    ;; CPU saturation contribution (%)
    (if (i32.ge_s (local.get $cpu_pct) (i32.const 90))
      (then (local.set $score (i32.add (local.get $score) (i32.const 20))))
      (else
        (if (i32.ge_s (local.get $cpu_pct) (i32.const 70))
          (then (local.set $score (i32.add (local.get $score) (i32.const 10))))
        )
      )
    )

    ;; Production environment boost
    (if (i32.ne (local.get $is_prod) (i32.const 0))
      (then (local.set $score (i32.add (local.get $score) (i32.const 15))))
    )

    ;; Clamp to [0, 100]
    (if (i32.gt_s (local.get $score) (i32.const 100))
      (then (local.set $score (i32.const 100)))
    )
    (if (i32.lt_s (local.get $score) (i32.const 0))
      (then (local.set $score (i32.const 0)))
    )

    local.get $score
  )

  (func (export "classify_tier") (param $score i32) (result i32)
    (if (i32.ge_s (local.get $score) (i32.const 90))
      (then (return (i32.const 3)))
    )
    (if (i32.ge_s (local.get $score) (i32.const 70))
      (then (return (i32.const 2)))
    )
    (if (i32.ge_s (local.get $score) (i32.const 40))
      (then (return (i32.const 1)))
    )
    (i32.const 0)
  )
)
"#;

/// Adversarial WAT module that enters an unbounded loop to validate fuel exhaustion.
pub const INFINITE_LOOP_ADVERSARY_WAT: &str = r#"
(module
  (func (export "spin") (param $seed i32) (result i32)
    (local $acc i32)
    (local.set $acc (local.get $seed))
    (loop $forever
      (local.set $acc (i32.add (local.get $acc) (i32.const 1)))
      (br $forever)
    )
    local.get $acc
  )
)
"#;

/// Adversarial WAT module that attempts to grow linear memory beyond sandbox bounds.
pub const MEMORY_BOMB_ADVERSARY_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (func (export "allocate_pages") (param $pages i32) (result i32)
    (memory.grow (local.get $pages))
  )
)
"#;

/// Adversarial WAT module declaring a WASI import to prove ambient authority is rejected.
pub const WASI_IMPORT_ADVERSARY_WAT: &str = r#"
(module
  (import "wasi_snapshot_preview1" "fd_write"
    (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (func (export "noop") (result i32)
    (i32.const 0)
  )
)
"#;
