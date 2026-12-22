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

/// Pure-WASM L1 JSON alert normalizer implementing the linear-memory JSON ABI:
/// - `memory`: 1..4 pages linear memory
/// - `alloc(len: i32) -> i32`: bump allocator starting at offset 1024 (returns `-1` on failure)
/// - `normalize_alert(ptr: i32, len: i32) -> i64`: reads input JSON bytes from `[ptr..ptr+len)`,
///   extracts `service` and `severity`, maps severity to canonical label & numeric tier (`0..=3`),
///   validates outer `{...}` envelope, writes normalized JSON into guest memory, and returns
///   `(out_ptr << 32) | out_len`.
pub const JSON_ALERT_NORMALIZER_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (global $bump (mut i32) (i32.const 1024))

  ;; Static keys and vocabulary in [0..256)
  (data (i32.const 0)   "\"service\"")
  (data (i32.const 16)  "\"severity\"")
  (data (i32.const 32)  "unknown")
  (data (i32.const 48)  "emergency")
  (data (i32.const 64)  "critical")
  (data (i32.const 80)  "warning")
  (data (i32.const 96)  "info")
  (data (i32.const 112) "fatal")
  (data (i32.const 128) "crit")
  (data (i32.const 144) "error")
  (data (i32.const 160) "warn")
  (data (i32.const 176) "p0")
  (data (i32.const 192) "p1")
  (data (i32.const 208) "p2")

  ;; Static JSON fragments in [256..480)
  (data (i32.const 256) "{\"schema\":\"intermind.alert.normalized.v1\",\"service\":\"")
  (data (i32.const 320) "\",\"severity\":\"")
  (data (i32.const 352) "\",\"tier\":")
  (data (i32.const 384) ",\"input_bytes\":")
  (data (i32.const 416) ",\"valid_envelope\":")
  (data (i32.const 448) "true}")
  (data (i32.const 464) "false}")

  ;; Bump allocator with 8-byte alignment and memory.grow check.
  (func $alloc (export "alloc") (param $len i32) (result i32)
    (local $ptr i32)
    (local $next i32)
    (local $cur_bytes i32)
    (local $need_pages i32)
    (if (i32.lt_s (local.get $len) (i32.const 0))
      (then (return (i32.const -1)))
    )
    (local.set $ptr (global.get $bump))
    (local.set $next
      (i32.and
        (i32.add (i32.add (local.get $ptr) (local.get $len)) (i32.const 7))
        (i32.const -8)
      )
    )
    ;; Guard against i32 wraparound.
    (if (i32.lt_u (local.get $next) (local.get $ptr))
      (then (return (i32.const -1)))
    )
    (local.set $cur_bytes (i32.mul (memory.size) (i32.const 65536)))
    (if (i32.gt_u (local.get $next) (local.get $cur_bytes))
      (then
        (local.set $need_pages
          (i32.div_u
            (i32.add (i32.sub (local.get $next) (local.get $cur_bytes)) (i32.const 65535))
            (i32.const 65536)
          )
        )
        (if (i32.eq (memory.grow (local.get $need_pages)) (i32.const -1))
          (then (return (i32.const -1)))
        )
      )
    )
    (global.set $bump (local.get $next))
    (local.get $ptr)
  )

  (func $is_ws (param $b i32) (result i32)
    (i32.or
      (i32.or (i32.eq (local.get $b) (i32.const 32)) (i32.eq (local.get $b) (i32.const 9)))
      (i32.or (i32.eq (local.get $b) (i32.const 10)) (i32.eq (local.get $b) (i32.const 13)))
    )
  )

  (func $to_lower (param $b i32) (result i32)
    (if (result i32)
      (i32.and
        (i32.ge_u (local.get $b) (i32.const 65))
        (i32.le_u (local.get $b) (i32.const 90))
      )
      (then (i32.add (local.get $b) (i32.const 32)))
      (else (local.get $b))
    )
  )

  ;; Exact byte equality between memory[a..a+len] and memory[b..b+len].
  (func $bytes_eq (param $a i32) (param $b i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.ne
              (i32.load8_u (i32.add (local.get $a) (local.get $i)))
              (i32.load8_u (i32.add (local.get $b) (local.get $i))))
          (then (return (i32.const 0)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (i32.const 1)
  )

  ;; Case-insensitive ASCII equality where memory[b..] is already lowercase.
  (func $bytes_eq_ci (param $a i32) (param $alen i32) (param $b i32) (param $blen i32) (result i32)
    (local $i i32)
    (if (i32.ne (local.get $alen) (local.get $blen))
      (then (return (i32.const 0)))
    )
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $alen)))
        (if (i32.ne
              (call $to_lower (i32.load8_u (i32.add (local.get $a) (local.get $i))))
              (i32.load8_u (i32.add (local.get $b) (local.get $i))))
          (then (return (i32.const 0)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (i32.const 1)
  )

  ;; Copy `len` raw bytes from src to dst; returns dst + len.
  (func $append_bytes (param $dst i32) (param $src i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (i32.add (local.get $dst) (local.get $len))
  )

  ;; Copy up to 64 bytes from src to dst, replacing quotes, backslashes, and control chars with '_'.
  (func $append_sanitized (param $dst i32) (param $src i32) (param $len i32) (result i32)
    (local $i i32)
    (local $n i32)
    (local $b i32)
    (local.set $n (local.get $len))
    (if (i32.gt_u (local.get $n) (i32.const 64))
      (then (local.set $n (i32.const 64)))
    )
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $b (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (if (i32.or
              (i32.or (i32.eq (local.get $b) (i32.const 34)) (i32.eq (local.get $b) (i32.const 92)))
              (i32.lt_u (local.get $b) (i32.const 32)))
          (then (local.set $b (i32.const 95)))
        )
        (i32.store8 (i32.add (local.get $dst) (local.get $i)) (local.get $b))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (i32.add (local.get $dst) (local.get $n))
  )

  ;; Format unsigned 32-bit integer as ASCII decimal digits at dst; returns new dst.
  (func $append_u32 (param $dst i32) (param $val i32) (result i32)
    (local $tmp i32)
    (local $digits i32)
    (local $v i32)
    (local $start i32)
    (local $end i32)
    (local $swap i32)
    (if (i32.eqz (local.get $val))
      (then
        (i32.store8 (local.get $dst) (i32.const 48))
        (return (i32.add (local.get $dst) (i32.const 1)))
      )
    )
    (local.set $v (local.get $val))
    (local.set $start (local.get $dst))
    (block $done
      (loop $loop
        (br_if $done (i32.eqz (local.get $v)))
        (local.set $tmp (i32.rem_u (local.get $v) (i32.const 10)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $digits))
          (i32.add (local.get $tmp) (i32.const 48))
        )
        (local.set $v (i32.div_u (local.get $v) (i32.const 10)))
        (local.set $digits (i32.add (local.get $digits) (i32.const 1)))
        (br $loop)
      )
    )
    ;; Reverse digits in-place.
    (local.set $end (i32.sub (i32.add (local.get $dst) (local.get $digits)) (i32.const 1)))
    (block $rev_done
      (loop $rev
        (br_if $rev_done (i32.ge_u (local.get $start) (local.get $end)))
        (local.set $swap (i32.load8_u (local.get $start)))
        (i32.store8 (local.get $start) (i32.load8_u (local.get $end)))
        (i32.store8 (local.get $end) (local.get $swap))
        (local.set $start (i32.add (local.get $start) (i32.const 1)))
        (local.set $end (i32.sub (local.get $end) (i32.const 1)))
        (br $rev)
      )
    )
    (i32.add (local.get $dst) (local.get $digits))
  )

  ;; Check whether input starts with '{' and ends with '}' after trimming ASCII whitespace.
  (func $is_valid_envelope (param $ptr i32) (param $len i32) (result i32)
    (local $start i32)
    (local $end i32)
    (if (i32.lt_s (local.get $len) (i32.const 2))
      (then (return (i32.const 0)))
    )
    (local.set $start (i32.const 0))
    (block $s_done
      (loop $s_loop
        (br_if $s_done (i32.ge_u (local.get $start) (local.get $len)))
        (br_if $s_done
          (i32.eqz (call $is_ws (i32.load8_u (i32.add (local.get $ptr) (local.get $start)))))
        )
        (local.set $start (i32.add (local.get $start) (i32.const 1)))
        (br $s_loop)
      )
    )
    (local.set $end (i32.sub (local.get $len) (i32.const 1)))
    (block $e_done
      (loop $e_loop
        (br_if $e_done (i32.le_s (local.get $end) (local.get $start)))
        (br_if $e_done
          (i32.eqz (call $is_ws (i32.load8_u (i32.add (local.get $ptr) (local.get $end)))))
        )
        (local.set $end (i32.sub (local.get $end) (i32.const 1)))
        (br $e_loop)
      )
    )
    (if (result i32)
      (i32.and
        (i32.lt_s (local.get $start) (local.get $end))
        (i32.and
          (i32.eq (i32.load8_u (i32.add (local.get $ptr) (local.get $start))) (i32.const 123))
          (i32.eq (i32.load8_u (i32.add (local.get $ptr) (local.get $end))) (i32.const 125))
        )
      )
      (then (i32.const 1))
      (else (i32.const 0))
    )
  )

  ;; Find `"<key>": "<value>"` inside [ptr..ptr+len).
  ;; Returns packed (val_ptr << 32) | val_len, or -1 if not found.
  (func $find_json_string_value
    (param $ptr i32) (param $len i32) (param $key_ptr i32) (param $key_len i32)
    (result i64)
    (local $i i32)
    (local $j i32)
    (local $val_start i32)
    (local $end i32)
    (local $b i32)
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))
    (local.set $i (local.get $ptr))
    (block $not_found
      (loop $scan
        (br_if $not_found
          (i32.gt_u (i32.add (local.get $i) (local.get $key_len)) (local.get $end))
        )
        (if (call $bytes_eq (local.get $i) (local.get $key_ptr) (local.get $key_len))
          (then
            (local.set $j (i32.add (local.get $i) (local.get $key_len)))
            ;; Skip whitespace before ':'
            (block $ws1_done
              (loop $ws1
                (br_if $ws1_done (i32.ge_u (local.get $j) (local.get $end)))
                (br_if $ws1_done (i32.eqz (call $is_ws (i32.load8_u (local.get $j)))))
                (local.set $j (i32.add (local.get $j) (i32.const 1)))
                (br $ws1)
              )
            )
            (if (i32.and
                  (i32.lt_u (local.get $j) (local.get $end))
                  (i32.eq (i32.load8_u (local.get $j)) (i32.const 58))) ;; ':'
              (then
                (local.set $j (i32.add (local.get $j) (i32.const 1)))
                ;; Skip whitespace after ':'
                (block $ws2_done
                  (loop $ws2
                    (br_if $ws2_done (i32.ge_u (local.get $j) (local.get $end)))
                    (br_if $ws2_done (i32.eqz (call $is_ws (i32.load8_u (local.get $j)))))
                    (local.set $j (i32.add (local.get $j) (i32.const 1)))
                    (br $ws2)
                  )
                )
                (if (i32.and
                      (i32.lt_u (local.get $j) (local.get $end))
                      (i32.eq (i32.load8_u (local.get $j)) (i32.const 34))) ;; '"'
                  (then
                    (local.set $val_start (i32.add (local.get $j) (i32.const 1)))
                    (local.set $j (local.get $val_start))
                    (block $val_done
                      (loop $val_scan
                        (br_if $val_done (i32.ge_u (local.get $j) (local.get $end)))
                        (local.set $b (i32.load8_u (local.get $j)))
                        ;; Skip backslash-escaped character
                        (if (i32.eq (local.get $b) (i32.const 92))
                          (then
                            (local.set $j (i32.add (local.get $j) (i32.const 2)))
                            (br $val_scan)
                          )
                        )
                        (if (i32.eq (local.get $b) (i32.const 34))
                          (then
                            (return
                              (i64.or
                                (i64.shl (i64.extend_i32_u (local.get $val_start)) (i64.const 32))
                                (i64.extend_i32_u (i32.sub (local.get $j) (local.get $val_start)))
                              )
                            )
                          )
                        )
                        (local.set $j (i32.add (local.get $j) (i32.const 1)))
                        (br $val_scan)
                      )
                    )
                  )
                )
              )
            )
          )
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $scan)
      )
    )
    (i64.const -1)
  )

  (func (export "normalize_alert") (param $ptr i32) (param $len i32) (result i64)
    (local $svc_packed i64)
    (local $svc_ptr i32)
    (local $svc_len i32)
    (local $sev_packed i64)
    (local $sev_raw_ptr i32)
    (local $sev_raw_len i32)
    (local $sev_out_ptr i32)
    (local $sev_out_len i32)
    (local $tier i32)
    (local $valid_env i32)
    (local $out_ptr i32)
    (local $cur i32)

    ;; 1. Validate outer JSON object envelope.
    (local.set $valid_env (call $is_valid_envelope (local.get $ptr) (local.get $len)))

    ;; 2. Extract "service" field (default: "unknown").
    (local.set $svc_packed
      (call $find_json_string_value (local.get $ptr) (local.get $len) (i32.const 0) (i32.const 9))
    )
    (if (i64.eq (local.get $svc_packed) (i64.const -1))
      (then
        (local.set $svc_ptr (i32.const 32))
        (local.set $svc_len (i32.const 7))
      )
      (else
        (local.set $svc_ptr (i32.wrap_i64 (i64.shr_u (local.get $svc_packed) (i64.const 32))))
        (local.set $svc_len (i32.wrap_i64 (local.get $svc_packed)))
        (if (i32.eqz (local.get $svc_len))
          (then
            (local.set $svc_ptr (i32.const 32))
            (local.set $svc_len (i32.const 7))
          )
        )
      )
    )

    ;; 3. Extract and normalize "severity" field (default: "info", tier 0).
    (local.set $sev_out_ptr (i32.const 96))
    (local.set $sev_out_len (i32.const 4))
    (local.set $tier (i32.const 0))

    (local.set $sev_packed
      (call $find_json_string_value (local.get $ptr) (local.get $len) (i32.const 16) (i32.const 10))
    )
    (if (i64.ne (local.get $sev_packed) (i64.const -1))
      (then
        (local.set $sev_raw_ptr (i32.wrap_i64 (i64.shr_u (local.get $sev_packed) (i64.const 32))))
        (local.set $sev_raw_len (i32.wrap_i64 (local.get $sev_packed)))

        (block $mapped
          ;; Tier 3: emergency | fatal | p0
          (if (i32.or
                (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 48) (i32.const 9))
                (i32.or
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 112) (i32.const 5))
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 176) (i32.const 2))))
            (then
              (local.set $sev_out_ptr (i32.const 48))
              (local.set $sev_out_len (i32.const 9))
              (local.set $tier (i32.const 3))
              (br $mapped)
            )
          )
          ;; Tier 2: critical | crit | error | p1
          (if (i32.or
                (i32.or
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 64) (i32.const 8))
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 128) (i32.const 4)))
                (i32.or
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 144) (i32.const 5))
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 192) (i32.const 2))))
            (then
              (local.set $sev_out_ptr (i32.const 64))
              (local.set $sev_out_len (i32.const 8))
              (local.set $tier (i32.const 2))
              (br $mapped)
            )
          )
          ;; Tier 1: warning | warn | p2
          (if (i32.or
                (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 80) (i32.const 7))
                (i32.or
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 160) (i32.const 4))
                  (call $bytes_eq_ci (local.get $sev_raw_ptr) (local.get $sev_raw_len) (i32.const 208) (i32.const 2))))
            (then
              (local.set $sev_out_ptr (i32.const 80))
              (local.set $sev_out_len (i32.const 7))
              (local.set $tier (i32.const 1))
              (br $mapped)
            )
          )
        )
      )
    )

    ;; 4. Allocate output buffer (256 bytes comfortably fits max normalized JSON).
    (local.set $out_ptr (call $alloc (i32.const 256)))
    (if (i32.lt_s (local.get $out_ptr) (i32.const 0))
      (then (return (i64.const 0)))
    )
    (local.set $cur (local.get $out_ptr))

    ;; Assemble: {"schema":"intermind.alert.normalized.v1","service":"<svc>","severity":"<sev>","tier":<t>,"input_bytes":<n>,"valid_envelope":<bool>}
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 256) (i32.const 53)))
    (local.set $cur (call $append_sanitized (local.get $cur) (local.get $svc_ptr) (local.get $svc_len)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 320) (i32.const 14)))
    (local.set $cur (call $append_bytes (local.get $cur) (local.get $sev_out_ptr) (local.get $sev_out_len)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 352) (i32.const 9)))
    (local.set $cur (call $append_u32 (local.get $cur) (local.get $tier)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 384) (i32.const 15)))
    (local.set $cur (call $append_u32 (local.get $cur) (local.get $len)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 416) (i32.const 18)))
    (if (local.get $valid_env)
      (then (local.set $cur (call $append_bytes (local.get $cur) (i32.const 448) (i32.const 5))))
      (else (local.set $cur (call $append_bytes (local.get $cur) (i32.const 464) (i32.const 6))))
    )

    ;; Pack (out_ptr << 32) | out_len
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $out_ptr)) (i64.const 32))
      (i64.extend_i32_u (i32.sub (local.get $cur) (local.get $out_ptr)))
    )
  )
)
"#;
