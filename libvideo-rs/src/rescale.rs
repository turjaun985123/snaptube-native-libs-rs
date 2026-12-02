//! Timestamp arithmetic identical to the libav helpers the original calls:
//! `av_rescale_q_rnd` (with the exact rounding flags `0x2005` found in the
//! disassembly: `AV_ROUND_NEAR_INF | AV_ROUND_PASS_MINMAX`) and
//! `av_compare_ts`.

/// `AV_ROUND_NEAR_INF` (5) combined with `AV_ROUND_PASS_MINMAX` (0x2000) —
/// the literal `0x2005` immediate loaded before both `av_rescale_q_rnd`
/// calls in `combvideo`.
pub const ROUND_FLAGS: u32 = 0x2005;

/// Rescale `value` from timebase `from` to timebase `to`
/// (`value * from_num * to_den / (from_den * to_num)`), rounding to nearest,
/// ties away from zero — `AV_ROUND_NEAR_INF` semantics. `i64::MIN/MAX`
/// pass through unchanged (`AV_ROUND_PASS_MINMAX`), as in the original.
///
/// Timebases are `(num, den)` pairs, e.g. `(1, 90_000)`.
pub fn rescale_q_rnd(value: i64, from: (i64, i64), to: (i64, i64)) -> i64 {
    if value == i64::MIN || value == i64::MAX {
        return value; // PASS_MINMAX
    }
    let num = (from.0 as i128) * (to.1 as i128);
    let den = (from.1 as i128) * (to.0 as i128);
    if den == 0 {
        return 0;
    }
    let v = (value as i128) * num;
    // Round to nearest, ties away from zero.
    let q = if (v >= 0) == (den >= 0) {
        (v + den.abs() / 2) / den
    } else {
        (v - den.abs() / 2) / den
    };
    q.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Rescale with truncation, like `av_rescale_q` (used for packet duration
/// in the original).
pub fn rescale_q(value: i64, from: (i64, i64), to: (i64, i64)) -> i64 {
    if value == i64::MIN || value == i64::MAX {
        return value;
    }
    let num = (from.0 as i128) * (to.1 as i128);
    let den = (from.1 as i128) * (to.0 as i128);
    if den == 0 {
        return 0;
    }
    let q = (value as i128) * num / den;
    q.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Compare two timestamps in different timebases, like `av_compare_ts`:
/// negative if `ts_a < ts_b`, zero if equal, positive if greater.
/// Compares `ts_a * tb_a` against `ts_b * tb_b` in seconds, exactly.
pub fn compare_ts(ts_a: i64, tb_a: (i64, i64), ts_b: i64, tb_b: (i64, i64)) -> i32 {
    // a_seconds ? b_seconds  <=>  ts_a*tb_a.num*tb_b.den  ?  ts_b*tb_b.num*tb_a.den
    let left = (ts_a as i128) * (tb_a.0 as i128) * (tb_b.1 as i128);
    let right = (ts_b as i128) * (tb_b.0 as i128) * (tb_a.1 as i128);
    match left.cmp(&right) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rescale_identity_and_basic() {
        assert_eq!(rescale_q_rnd(90_000, (1, 90_000), (1, 90_000)), 90_000);
        assert_eq!(rescale_q_rnd(1, (1, 90_000), (1, 1000)), 0); // 0.011 -> 0
        assert_eq!(rescale_q_rnd(45, (1, 90_000), (1, 1000)), 1); // 0.5 -> 1 (ties away)
        assert_eq!(rescale_q_rnd(-45, (1, 90_000), (1, 1000)), -1);
        assert_eq!(rescale_q_rnd(3000, (1, 90_000), (1, 44_100)), 1470);
    }

    #[test]
    fn rescale_pass_minmax() {
        assert_eq!(rescale_q_rnd(i64::MIN, (1, 90_000), (1, 1000)), i64::MIN);
        assert_eq!(rescale_q_rnd(i64::MAX, (1, 90_000), (1, 1000)), i64::MAX);
    }

    #[test]
    fn compare_across_timebases() {
        // 3000/90000 (33.3ms) < 1024/44100 (23.2ms)? No: 33.3 > 23.2 -> positive
        assert_eq!(compare_ts(3000, (1, 90_000), 1024, (1, 44_100)), 1);
        assert_eq!(compare_ts(1024, (1, 44_100), 3000, (1, 90_000)), -1);
        assert_eq!(compare_ts(3000, (1, 90_000), 1470, (1, 44_100)), 0);
        assert_eq!(compare_ts(0, (1, 90_000), 0, (1, 44_100)), 0);
    }
}
