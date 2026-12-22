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

/// Pure-WASM L1 JSON anomaly scorer implementing the linear-memory JSON ABI:
/// - `memory`: 1..4 pages linear memory
/// - `alloc(len: i32) -> i32`: bump allocator starting at offset 1024 (returns `-1` on failure)
/// - `score_anomaly(ptr: i32, len: i32) -> i64`: reads input JSON containing metric name
///   (`metric_name` or `metric`) and integer values (`value`, `baseline_mean`/`baseline`,
///   `baseline_stddev`/`stddev`), computes deterministic integer z-score (`z_score_x100`),
///   marks `is_anomalous: true` when `|z| >= 3.00`, clamps `score` to `0..=100`, and returns
///   `(out_ptr << 32) | out_len`.
pub const JSON_ANOMALY_SCORER_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (global $bump (mut i32) (i32.const 1024))

  ;; Static keys and labels in [0..176)
  (data (i32.const 0)   "\"metric_name\"")
  (data (i32.const 16)  "\"metric\"")
  (data (i32.const 32)  "\"value\"")
  (data (i32.const 48)  "\"baseline_mean\"")
  (data (i32.const 64)  "\"baseline\"")
  (data (i32.const 80)  "\"baseline_stddev\"")
  (data (i32.const 112) "\"stddev\"")
  (data (i32.const 128) "unknown")
  (data (i32.const 144) "sigma_spike")
  (data (i32.const 160) "nominal")

  ;; Static JSON fragments in [256..480)
  (data (i32.const 256) "{\"schema\":\"intermind.anomaly.score.v1\",\"metric\":\"")
  (data (i32.const 320) "\",\"score\":")
  (data (i32.const 336) ",\"z_score_x100\":")
  (data (i32.const 368) ",\"is_anomalous\":")
  (data (i32.const 400) "true,\"reason_code\":\"")
  (data (i32.const 432) "false,\"reason_code\":\"")
  (data (i32.const 464) "\"}")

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
                  (i32.eq (i32.load8_u (local.get $j)) (i32.const 58)))
              (then
                (local.set $j (i32.add (local.get $j) (i32.const 1)))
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
                      (i32.eq (i32.load8_u (local.get $j)) (i32.const 34)))
                  (then
                    (local.set $val_start (i32.add (local.get $j) (i32.const 1)))
                    (local.set $j (local.get $val_start))
                    (block $val_done
                      (loop $val_scan
                        (br_if $val_done (i32.ge_u (local.get $j) (local.get $end)))
                        (local.set $b (i32.load8_u (local.get $j)))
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

  ;; Find `"<key>": <signed_int>` inside [ptr..ptr+len).
  ;; Truncates any fractional part after '.'. Returns (found=1 << 32) | val_u32, or 0 if absent.
  (func $find_json_i32_value
    (param $ptr i32) (param $len i32) (param $key_ptr i32) (param $key_len i32)
    (result i64)
    (local $i i32)
    (local $j i32)
    (local $end i32)
    (local $b i32)
    (local $neg i32)
    (local $acc i32)
    (local $digits i32)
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
                  (i32.eq (i32.load8_u (local.get $j)) (i32.const 58)))
              (then
                (local.set $j (i32.add (local.get $j) (i32.const 1)))
                (block $ws2_done
                  (loop $ws2
                    (br_if $ws2_done (i32.ge_u (local.get $j) (local.get $end)))
                    (br_if $ws2_done (i32.eqz (call $is_ws (i32.load8_u (local.get $j)))))
                    (local.set $j (i32.add (local.get $j) (i32.const 1)))
                    (br $ws2)
                  )
                )
                (local.set $neg (i32.const 0))
                (local.set $acc (i32.const 0))
                (local.set $digits (i32.const 0))
                (if (i32.and
                      (i32.lt_u (local.get $j) (local.get $end))
                      (i32.eq (i32.load8_u (local.get $j)) (i32.const 45))) ;; '-'
                  (then
                    (local.set $neg (i32.const 1))
                    (local.set $j (i32.add (local.get $j) (i32.const 1)))
                  )
                )
                (block $num_done
                  (loop $num_loop
                    (br_if $num_done (i32.ge_u (local.get $j) (local.get $end)))
                    (local.set $b (i32.load8_u (local.get $j)))
                    (if (i32.and
                          (i32.ge_u (local.get $b) (i32.const 48))
                          (i32.le_u (local.get $b) (i32.const 57)))
                      (then
                        (local.set $acc
                          (i32.add
                            (i32.mul (local.get $acc) (i32.const 10))
                            (i32.sub (local.get $b) (i32.const 48))
                          )
                        )
                        (local.set $digits (i32.add (local.get $digits) (i32.const 1)))
                        (local.set $j (i32.add (local.get $j) (i32.const 1)))
                        (br $num_loop)
                      )
                    )
                  )
                )
                (if (i32.gt_u (local.get $digits) (i32.const 0))
                  (then
                    (if (local.get $neg)
                      (then (local.set $acc (i32.sub (i32.const 0) (local.get $acc))))
                    )
                    (return
                      (i64.or
                        (i64.shl (i64.const 1) (i64.const 32))
                        (i64.extend_i32_u (local.get $acc))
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
    (i64.const 0)
  )

  (func (export "score_anomaly") (param $ptr i32) (param $len i32) (result i64)
    (local $m_packed i64)
    (local $m_ptr i32)
    (local $m_len i32)
    (local $tmp i64)
    (local $val i32)
    (local $base i32)
    (local $stddev i32)
    (local $diff i32)
    (local $z_x100 i32)
    (local $score i32)
    (local $anomalous i32)
    (local $out_ptr i32)
    (local $cur i32)

    ;; 1. Extract metric name ("metric_name" or "metric", fallback "unknown").
    (local.set $m_packed
      (call $find_json_string_value (local.get $ptr) (local.get $len) (i32.const 0) (i32.const 13))
    )
    (if (i64.eq (local.get $m_packed) (i64.const -1))
      (then
        (local.set $m_packed
          (call $find_json_string_value (local.get $ptr) (local.get $len) (i32.const 16) (i32.const 8))
        )
      )
    )
    (if (i64.eq (local.get $m_packed) (i64.const -1))
      (then
        (local.set $m_ptr (i32.const 128))
        (local.set $m_len (i32.const 7))
      )
      (else
        (local.set $m_ptr (i32.wrap_i64 (i64.shr_u (local.get $m_packed) (i64.const 32))))
        (local.set $m_len (i32.wrap_i64 (local.get $m_packed)))
        (if (i32.eqz (local.get $m_len))
          (then
            (local.set $m_ptr (i32.const 128))
            (local.set $m_len (i32.const 7))
          )
        )
      )
    )

    ;; 2. Extract integer fields (value, baseline_mean/baseline, baseline_stddev/stddev).
    (local.set $tmp
      (call $find_json_i32_value (local.get $ptr) (local.get $len) (i32.const 32) (i32.const 7))
    )
    (if (i64.ne (i64.shr_u (local.get $tmp) (i64.const 32)) (i64.const 0))
      (then (local.set $val (i32.wrap_i64 (local.get $tmp))))
    )

    (local.set $tmp
      (call $find_json_i32_value (local.get $ptr) (local.get $len) (i32.const 48) (i32.const 15))
    )
    (if (i64.eq (i64.shr_u (local.get $tmp) (i64.const 32)) (i64.const 0))
      (then
        (local.set $tmp
          (call $find_json_i32_value (local.get $ptr) (local.get $len) (i32.const 64) (i32.const 10))
        )
      )
    )
    (if (i64.ne (i64.shr_u (local.get $tmp) (i64.const 32)) (i64.const 0))
      (then (local.set $base (i32.wrap_i64 (local.get $tmp))))
    )

    (local.set $tmp
      (call $find_json_i32_value (local.get $ptr) (local.get $len) (i32.const 80) (i32.const 17))
    )
    (if (i64.eq (i64.shr_u (local.get $tmp) (i64.const 32)) (i64.const 0))
      (then
        (local.set $tmp
          (call $find_json_i32_value (local.get $ptr) (local.get $len) (i32.const 112) (i32.const 8))
        )
      )
    )
    (if (i64.ne (i64.shr_u (local.get $tmp) (i64.const 32)) (i64.const 0))
      (then (local.set $stddev (i32.wrap_i64 (local.get $tmp))))
    )

    ;; 3. Compute |value - baseline| and deterministic z_score_x100.
    (local.set $diff (i32.sub (local.get $val) (local.get $base)))
    (if (i32.lt_s (local.get $diff) (i32.const 0))
      (then (local.set $diff (i32.sub (i32.const 0) (local.get $diff))))
    )
    (if (i32.gt_s (local.get $stddev) (i32.const 0))
      (then
        (local.set $z_x100
          (i32.div_u
            (i32.mul (local.get $diff) (i32.const 100))
            (local.get $stddev)
          )
        )
      )
      (else
        ;; Zero stddev: any non-zero deviation is treated as a 5.00-sigma spike.
        (if (i32.gt_u (local.get $diff) (i32.const 0))
          (then (local.set $z_x100 (i32.const 500)))
          (else (local.set $z_x100 (i32.const 0)))
        )
      )
    )

    ;; Map z_score_x100 -> score [0..100], anomalous if >= 300 (3.00 sigma).
    (local.set $score (i32.div_u (local.get $z_x100) (i32.const 5)))
    (if (i32.gt_u (local.get $score) (i32.const 100))
      (then (local.set $score (i32.const 100)))
    )
    (local.set $anomalous (i32.ge_u (local.get $z_x100) (i32.const 300)))

    ;; 4. Allocate output buffer and serialize JSON.
    (local.set $out_ptr (call $alloc (i32.const 256)))
    (if (i32.lt_s (local.get $out_ptr) (i32.const 0))
      (then (return (i64.const 0)))
    )
    (local.set $cur (local.get $out_ptr))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 256) (i32.const 49)))
    (local.set $cur (call $append_sanitized (local.get $cur) (local.get $m_ptr) (local.get $m_len)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 320) (i32.const 10)))
    (local.set $cur (call $append_u32 (local.get $cur) (local.get $score)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 336) (i32.const 16)))
    (local.set $cur (call $append_u32 (local.get $cur) (local.get $z_x100)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 368) (i32.const 16)))
    (if (local.get $anomalous)
      (then
        (local.set $cur (call $append_bytes (local.get $cur) (i32.const 400) (i32.const 20)))
        (local.set $cur (call $append_bytes (local.get $cur) (i32.const 144) (i32.const 11)))
      )
      (else
        (local.set $cur (call $append_bytes (local.get $cur) (i32.const 432) (i32.const 21)))
        (local.set $cur (call $append_bytes (local.get $cur) (i32.const 160) (i32.const 7)))
      )
    )
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 464) (i32.const 2)))

    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $out_ptr)) (i64.const 32))
      (i64.extend_i32_u (i32.sub (local.get $cur) (local.get $out_ptr)))
    )
  )
)
"#;

/// Pure-WASM L1 custom secret redactor implementing the linear-memory JSON ABI:
/// - `memory`: 1..4 pages linear memory
/// - `alloc(len: i32) -> i32`: bump allocator starting at offset 1024 (returns `-1` on failure)
/// - `redact_custom(ptr: i32, len: i32) -> i64`: scans input bytes in linear memory,
///   masks `Bearer <token>` (case-insensitive scheme) with `[REDACTED_BEARER]` and
///   boundary-delimited `sk-<key>` (>= 4 key chars) with `[REDACTED_SK]`, JSON-escapes
///   the sanitized text, and returns `(out_ptr << 32) | out_len`.
pub const JSON_CUSTOM_REDACTOR_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (global $bump (mut i32) (i32.const 1024))

  ;; Static match needles and replacement tokens in [0..96)
  (data (i32.const 0)  "bearer")
  (data (i32.const 16) "sk-")
  (data (i32.const 32) "[REDACTED_BEARER]")
  (data (i32.const 64) "[REDACTED_SK]")

  ;; Static JSON fragments in [96..352)
  (data (i32.const 96)  "{\"schema\":\"intermind.redaction.result.v1\",\"redacted_text\":\"")
  (data (i32.const 160) "\",\"hits\":")
  (data (i32.const 176) ",\"modified\":")
  (data (i32.const 192) "true,\"rules\":[")
  (data (i32.const 224) "false,\"rules\":[")
  (data (i32.const 256) "\"bearer_token\"")
  (data (i32.const 288) "\"openai_style_key\"")
  (data (i32.const 320) "]}")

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

  (func $is_alnum_or_underscore (param $b i32) (result i32)
    (i32.or
      (i32.or
        (i32.and (i32.ge_u (local.get $b) (i32.const 48)) (i32.le_u (local.get $b) (i32.const 57)))
        (i32.and (i32.ge_u (local.get $b) (i32.const 65)) (i32.le_u (local.get $b) (i32.const 90)))
      )
      (i32.or
        (i32.and (i32.ge_u (local.get $b) (i32.const 97)) (i32.le_u (local.get $b) (i32.const 122)))
        (i32.eq (local.get $b) (i32.const 95))
      )
    )
  )

  (func $is_sk_char (param $b i32) (result i32)
    (i32.or
      (call $is_alnum_or_underscore (local.get $b))
      (i32.eq (local.get $b) (i32.const 45)) ;; '-'
    )
  )

  (func $is_bearer_token_char (param $b i32) (result i32)
    ;; Stop at whitespace, quotes, JSON/HTTP delimiters, and backslash.
    (if (i32.le_u (local.get $b) (i32.const 32))
      (then (return (i32.const 0)))
    )
    (if (i32.or
          (i32.or (i32.eq (local.get $b) (i32.const 34)) (i32.eq (local.get $b) (i32.const 39)))
          (i32.or (i32.eq (local.get $b) (i32.const 44)) (i32.eq (local.get $b) (i32.const 59))))
      (then (return (i32.const 0)))
    )
    (if (i32.or
          (i32.or (i32.eq (local.get $b) (i32.const 92)) (i32.eq (local.get $b) (i32.const 93)))
          (i32.eq (local.get $b) (i32.const 125)))
      (then (return (i32.const 0)))
    )
    (i32.const 1)
  )

  (func $bytes_eq_ci (param $a i32) (param $b i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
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

  (func $append_json_escaped_byte (param $dst i32) (param $b i32) (result i32)
    (if (i32.eq (local.get $b) (i32.const 34)) ;; '"'
      (then
        (i32.store8 (local.get $dst) (i32.const 92))
        (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.const 34))
        (return (i32.add (local.get $dst) (i32.const 2)))
      )
    )
    (if (i32.eq (local.get $b) (i32.const 92)) ;; '\'
      (then
        (i32.store8 (local.get $dst) (i32.const 92))
        (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.const 92))
        (return (i32.add (local.get $dst) (i32.const 2)))
      )
    )
    (if (i32.eq (local.get $b) (i32.const 10)) ;; '\n'
      (then
        (i32.store8 (local.get $dst) (i32.const 92))
        (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.const 110))
        (return (i32.add (local.get $dst) (i32.const 2)))
      )
    )
    (if (i32.eq (local.get $b) (i32.const 13)) ;; '\r'
      (then
        (i32.store8 (local.get $dst) (i32.const 92))
        (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.const 114))
        (return (i32.add (local.get $dst) (i32.const 2)))
      )
    )
    (if (i32.eq (local.get $b) (i32.const 9)) ;; '\t'
      (then
        (i32.store8 (local.get $dst) (i32.const 92))
        (i32.store8 (i32.add (local.get $dst) (i32.const 1)) (i32.const 116))
        (return (i32.add (local.get $dst) (i32.const 2)))
      )
    )
    (if (i32.lt_u (local.get $b) (i32.const 32))
      (then
        (i32.store8 (local.get $dst) (i32.const 63)) ;; '?'
        (return (i32.add (local.get $dst) (i32.const 1)))
      )
    )
    (i32.store8 (local.get $dst) (local.get $b))
    (i32.add (local.get $dst) (i32.const 1))
  )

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

  (func (export "redact_custom") (param $ptr i32) (param $len i32) (result i64)
    (local $i i32)
    (local $j i32)
    (local $tok_end i32)
    (local $end i32)
    (local $out_ptr i32)
    (local $cur i32)
    (local $alloc_len i32)
    (local $hits i32)
    (local $hit_bearer i32)
    (local $hit_sk i32)
    (local $at_boundary i32)
    (local $b i32)

    ;; Worst case: repeated "Bearer a " expands ~2.8x; allocate 3*len + 256.
    (local.set $alloc_len (i32.add (i32.mul (local.get $len) (i32.const 3)) (i32.const 256)))
    (local.set $out_ptr (call $alloc (local.get $alloc_len)))
    (if (i32.lt_s (local.get $out_ptr) (i32.const 0))
      (then (return (i64.const 0)))
    )

    (local.set $cur (call $append_bytes (local.get $out_ptr) (i32.const 96) (i32.const 59)))
    (local.set $i (local.get $ptr))
    (local.set $end (i32.add (local.get $ptr) (local.get $len)))

    (block $scan_done
      (loop $scan
        (br_if $scan_done (i32.ge_u (local.get $i) (local.get $end)))

        ;; Determine word boundary before current position.
        (if (i32.eq (local.get $i) (local.get $ptr))
          (then (local.set $at_boundary (i32.const 1)))
          (else
            (local.set $at_boundary
              (i32.eqz
                (call $is_alnum_or_underscore
                  (i32.load8_u (i32.sub (local.get $i) (i32.const 1)))
                )
              )
            )
          )
        )

        ;; Pattern 1: Bearer <token> (case-insensitive scheme, >= 1 token char).
        (if (i32.and
              (local.get $at_boundary)
              (i32.le_u (i32.add (local.get $i) (i32.const 7)) (local.get $end)))
          (then
            (if (call $bytes_eq_ci (local.get $i) (i32.const 0) (i32.const 6))
              (then
                (local.set $j (i32.add (local.get $i) (i32.const 6)))
                ;; Require at least one space or tab after "Bearer".
                (if (i32.and
                      (i32.lt_u (local.get $j) (local.get $end))
                      (i32.or
                        (i32.eq (i32.load8_u (local.get $j)) (i32.const 32))
                        (i32.eq (i32.load8_u (local.get $j)) (i32.const 9))))
                  (then
                    (block $sp_done
                      (loop $sp_loop
                        (br_if $sp_done (i32.ge_u (local.get $j) (local.get $end)))
                        (local.set $b (i32.load8_u (local.get $j)))
                        (br_if $sp_done
                          (i32.eqz
                            (i32.or
                              (i32.eq (local.get $b) (i32.const 32))
                              (i32.eq (local.get $b) (i32.const 9)))
                          )
                        )
                        (local.set $j (i32.add (local.get $j) (i32.const 1)))
                        (br $sp_loop)
                      )
                    )
                    (local.set $tok_end (local.get $j))
                    (block $bt_done
                      (loop $bt_loop
                        (br_if $bt_done (i32.ge_u (local.get $tok_end) (local.get $end)))
                        (br_if $bt_done
                          (i32.eqz (call $is_bearer_token_char (i32.load8_u (local.get $tok_end))))
                        )
                        (local.set $tok_end (i32.add (local.get $tok_end) (i32.const 1)))
                        (br $bt_loop)
                      )
                    )
                    (if (i32.gt_u (local.get $tok_end) (local.get $j))
                      (then
                        ;; Copy "Bearer " prefix verbatim and mask token.
                        (local.set $cur
                          (call $append_bytes
                            (local.get $cur)
                            (local.get $i)
                            (i32.sub (local.get $j) (local.get $i))
                          )
                        )
                        (local.set $cur
                          (call $append_bytes (local.get $cur) (i32.const 32) (i32.const 17))
                        )
                        (local.set $hits (i32.add (local.get $hits) (i32.const 1)))
                        (local.set $hit_bearer (i32.const 1))
                        (local.set $i (local.get $tok_end))
                        (br $scan)
                      )
                    )
                  )
                )
              )
            )
          )
        )

        ;; Pattern 2: sk-<key> (boundary-delimited, >= 4 key chars).
        (if (i32.and
              (local.get $at_boundary)
              (i32.le_u (i32.add (local.get $i) (i32.const 7)) (local.get $end)))
          (then
            (if (call $bytes_eq (local.get $i) (i32.const 16) (i32.const 3))
              (then
                (local.set $j (i32.add (local.get $i) (i32.const 3)))
                (local.set $tok_end (local.get $j))
                (block $sk_done
                  (loop $sk_loop
                    (br_if $sk_done (i32.ge_u (local.get $tok_end) (local.get $end)))
                    (br_if $sk_done
                      (i32.eqz (call $is_sk_char (i32.load8_u (local.get $tok_end))))
                    )
                    (local.set $tok_end (i32.add (local.get $tok_end) (i32.const 1)))
                    (br $sk_loop)
                  )
                )
                (if (i32.ge_u (i32.sub (local.get $tok_end) (local.get $j)) (i32.const 4))
                  (then
                    (local.set $cur
                      (call $append_bytes (local.get $cur) (i32.const 64) (i32.const 13))
                    )
                    (local.set $hits (i32.add (local.get $hits) (i32.const 1)))
                    (local.set $hit_sk (i32.const 1))
                    (local.set $i (local.get $tok_end))
                    (br $scan)
                  )
                )
              )
            )
          )
        )

        ;; Default: copy byte JSON-escaped.
        (local.set $cur
          (call $append_json_escaped_byte (local.get $cur) (i32.load8_u (local.get $i)))
        )
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $scan)
      )
    )

    ;; Close redacted_text and append hits, modified, and rules list.
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 160) (i32.const 9)))
    (local.set $cur (call $append_u32 (local.get $cur) (local.get $hits)))
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 176) (i32.const 12)))
    (if (i32.gt_u (local.get $hits) (i32.const 0))
      (then (local.set $cur (call $append_bytes (local.get $cur) (i32.const 192) (i32.const 14))))
      (else (local.set $cur (call $append_bytes (local.get $cur) (i32.const 224) (i32.const 15))))
    )
    (if (local.get $hit_bearer)
      (then (local.set $cur (call $append_bytes (local.get $cur) (i32.const 256) (i32.const 14))))
    )
    (if (local.get $hit_sk)
      (then
        (if (local.get $hit_bearer)
          (then
            (i32.store8 (local.get $cur) (i32.const 44)) ;; ','
            (local.set $cur (i32.add (local.get $cur) (i32.const 1)))
          )
        )
        (local.set $cur (call $append_bytes (local.get $cur) (i32.const 288) (i32.const 18)))
      )
    )
    (local.set $cur (call $append_bytes (local.get $cur) (i32.const 320) (i32.const 2)))

    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $out_ptr)) (i64.const 32))
      (i64.extend_i32_u (i32.sub (local.get $cur) (local.get $out_ptr)))
    )
  )
)
"#;
