//! Tests for flex-wrap line breaking, align-content, baseline
//! alignment, and measure callbacks.
//!
//! Every expected frame below is computed by hand from CSS-flexbox /
//! Yoga rules; the arithmetic is stated in each test's comment.
//!
//! Verification status: **UNVERIFIED — awaiting CI.** Per project rule
//! these tests are executed by GitHub Actions, not locally.

use tt_ugen_layout::{
    calculate_layout, Align, FlexDirection, Gutter, Justify, Layout, MeasureMode, MeasureSize, Node,
    Style, Value, Wrap,
};

fn approx(a: f32, b: f32) -> bool {
    (a - b).abs() < 0.01
}

fn assert_frame(node: &Node, x: f32, y: f32, w: f32, h: f32) {
    let l: Layout = node.layout;
    assert!(
        approx(l.x, x) && approx(l.y, y) && approx(l.width, w) && approx(l.height, h),
        "expected frame ({x}, {y}, {w}, {h}), got ({}, {}, {}, {})",
        l.x, l.y, l.width, l.height
    );
}

fn wrap_root(direction: FlexDirection, w: f32, h: f32, wrap: Wrap) -> Node {
    let mut s = Style::default();
    s.flex_direction = direction;
    s.width = Value::Point(w);
    s.height = Value::Point(h);
    s.flex_wrap = wrap;
    Node::with_style(s)
}

// ---------------------------------------------------------------------------
// Flex-wrap
// ---------------------------------------------------------------------------

#[test]
fn wrap_row_spills_to_second_line() {
    // Container 200 wide. Items 80 + 80 = 160 fit line 1; a third 80
    // would make 240 > 200, so it wraps. Line cross sizes are 20
    // each; align-content defaults to flex-start, so line 2 is at
    // y = 20.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::Wrap);
    for _ in 0..3 {
        root.add_child(Node::sized(80.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[1], 80.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[2], 0.0, 20.0, 80.0, 20.0);
}

#[test]
fn wrap_row_with_main_and_cross_gaps() {
    // Container 210 wide, column gap 10, row gap 5.
    // Line 1: 100 + 10 + 100 = 210, an exact fit. The third item
    // wraps to line 2 at y = 20 (line cross) + 5 (row gap) = 25.
    let mut root = wrap_root(FlexDirection::Row, 210.0, 100.0, Wrap::Wrap);
    root.style.set_gap(Gutter::Column, Value::Point(10.0));
    root.style.set_gap(Gutter::Row, Value::Point(5.0));
    for _ in 0..3 {
        root.add_child(Node::sized(100.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 100.0, 20.0);
    assert_frame(&root.children[1], 110.0, 0.0, 100.0, 20.0);
    assert_frame(&root.children[2], 0.0, 25.0, 100.0, 20.0);
}

#[test]
fn wrap_column_spills_to_second_column() {
    // Container 200 tall, column direction. Items 80 + 80 = 160 fit
    // the first column; the third wraps to a second column at
    // x = 20 (first column's cross size).
    let mut root = wrap_root(FlexDirection::Column, 100.0, 200.0, Wrap::Wrap);
    for _ in 0..3 {
        root.add_child(Node::sized(20.0, 80.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 20.0, 80.0);
    assert_frame(&root.children[1], 0.0, 80.0, 20.0, 80.0);
    assert_frame(&root.children[2], 20.0, 0.0, 20.0, 80.0);
}

#[test]
fn wrap_justify_applies_per_line() {
    // Container 200 wide, justify center, three 80x20 items.
    // Line 1 (two items): used 160, leftover 40, lead 20 -> x 20, 100.
    // Line 2 (one item): used 80, leftover 120, lead 60 -> x 60, y 20.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::Wrap);
    root.style.justify_content = Justify::Center;
    for _ in 0..3 {
        root.add_child(Node::sized(80.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 20.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[1], 100.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[2], 60.0, 20.0, 80.0, 20.0);
}

#[test]
fn wrap_reverse_stacks_lines_from_cross_end() {
    // Same tree as wrap_row_spills_to_second_line but wrap-reverse
    // in a 100-tall container: line 1 (cross size 20) is mirrored to
    // y = 100 - 0 - 20 = 80, line 2 to y = 100 - 20 - 20 = 60.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::WrapReverse);
    for _ in 0..3 {
        root.add_child(Node::sized(80.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 80.0, 80.0, 20.0);
    assert_frame(&root.children[1], 80.0, 80.0, 80.0, 20.0);
    assert_frame(&root.children[2], 0.0, 60.0, 80.0, 20.0);
}

// ---------------------------------------------------------------------------
// align-content
// ---------------------------------------------------------------------------

#[test]
fn align_content_space_between_lines() {
    // Four 80x20 items in 200x100: two lines of cross size 20.
    // Leftover cross space = 100 - 40 = 60, all of it between the
    // lines: line 1 at y 0, line 2 at y 20 + 60 = 80.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::Wrap);
    root.style.align_content = Align::SpaceBetween;
    for _ in 0..4 {
        root.add_child(Node::sized(80.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[1], 80.0, 0.0, 80.0, 20.0);
    assert_frame(&root.children[2], 0.0, 80.0, 80.0, 20.0);
    assert_frame(&root.children[3], 80.0, 80.0, 80.0, 20.0);
}

#[test]
fn align_content_center_lines() {
    // Three 80x20 items in 200x100: two lines, total cross 40,
    // leftover 60, centered lead = 30. Lines at y 30 and y 50.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::Wrap);
    root.style.align_content = Align::Center;
    for _ in 0..3 {
        root.add_child(Node::sized(80.0, 20.0));
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 30.0, 80.0, 20.0);
    assert_frame(&root.children[1], 80.0, 30.0, 80.0, 20.0);
    assert_frame(&root.children[2], 0.0, 50.0, 80.0, 20.0);
}

#[test]
fn align_content_stretch_grows_lines() {
    // Three 80-wide items with auto height in 200x100, align-content
    // stretch and default align-items stretch. Two lines; leftover
    // cross space 100 split evenly: each line's cross size becomes
    // 50, and the auto-height items stretch to fill their line.
    let mut root = wrap_root(FlexDirection::Row, 200.0, 100.0, Wrap::Wrap);
    root.style.align_content = Align::Stretch;
    for _ in 0..3 {
        let mut child = Node::sized(80.0, 0.0);
        child.style.height = Value::Undefined;
        root.add_child(child);
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 80.0, 50.0);
    assert_frame(&root.children[1], 80.0, 0.0, 80.0, 50.0);
    assert_frame(&root.children[2], 0.0, 50.0, 80.0, 50.0);
}

// ---------------------------------------------------------------------------
// Baseline alignment
// ---------------------------------------------------------------------------

#[test]
fn baseline_row_lines_up_on_shared_baseline() {
    // Row 300x100, align-items baseline. Baselines (from each item's
    // top): A = 30, B = 10, C = 25. The shared baseline sits at the
    // maximum, 30, so the tops are 30-30=0, 30-10=20, 30-25=5 and
    // every item's baseline lands at y = 30.
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(300.0);
        s.height = Value::Point(100.0);
        s.align_items = Align::Baseline;
        s
    });
    let mut a = Node::sized(50.0, 40.0);
    a.baseline = Some(30.0);
    let mut b = Node::sized(50.0, 20.0);
    b.baseline = Some(10.0);
    let mut c = Node::sized(50.0, 30.0);
    c.baseline = Some(25.0);
    root.add_child(a);
    root.add_child(b);
    root.add_child(c);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 50.0, 20.0, 50.0, 20.0);
    assert_frame(&root.children[2], 100.0, 5.0, 50.0, 30.0);
}

#[test]
fn baseline_row_with_baseline_callbacks() {
    // Same rule, baselines supplied by baseline callbacks instead of
    // explicit values: A returns 35, B returns 15. Shared baseline at
    // 35: tops are 0 and 20.
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(300.0);
        s.height = Value::Point(100.0);
        s.align_items = Align::Baseline;
        s
    });
    let mut a = Node::sized(50.0, 40.0);
    a.set_baseline_func(|_w, _h| 35.0);
    let mut b = Node::sized(50.0, 20.0);
    b.set_baseline_func(|_w, _h| 15.0);
    root.add_child(a);
    root.add_child(b);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 50.0, 20.0, 50.0, 20.0);
}

#[test]
fn baseline_auto_height_container_sizes_to_baseline_extents() {
    // Row with width 300 and auto height, align-items baseline.
    // Two 50x20 items with baselines 18 and 5. The line needs
    // 18 above-baseline room and max(20-18, 20-5) = 15 below it, so
    // the container height is 18 + 15 = 33. Tops: 0 and 18-5 = 13.
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(300.0);
        s.align_items = Align::Baseline;
        s
    });
    let mut a = Node::sized(50.0, 20.0);
    a.baseline = Some(18.0);
    let mut b = Node::sized(50.0, 20.0);
    b.baseline = Some(5.0);
    root.add_child(a);
    root.add_child(b);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root, 0.0, 0.0, 300.0, 33.0);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 20.0);
    assert_frame(&root.children[1], 50.0, 13.0, 50.0, 20.0);
}

// ---------------------------------------------------------------------------
// Measure callbacks
// ---------------------------------------------------------------------------

#[test]
fn measured_leaf_fixed_size_and_parent_sizes_to_it() {
    // The callback always reports 70x30. In the fixed 300x100 row
    // (align-items flex-start so nothing stretches it) the leaf is
    // exactly 70x30 at the origin.
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(300.0);
        s.height = Value::Point(100.0);
        s.align_items = Align::FlexStart;
        s
    });
    root.add_child(Node::measured(|_wm, _w, _hm, _h| MeasureSize::new(70.0, 30.0)));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 70.0, 30.0);

    // An auto-sized column container holding only that leaf takes
    // the leaf's height (30) as its own main size.
    let mut outer = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Column;
        s.width = Value::Point(300.0);
        s.height = Value::Point(200.0);
        s
    });
    let mut inner = Node::new();
    inner.style.flex_direction = FlexDirection::Row;
    inner.add_child(Node::measured(|_wm, _w, _hm, _h| MeasureSize::new(70.0, 30.0)));
    outer.add_child(inner);
    calculate_layout(&mut outer, f32::NAN, f32::NAN);
    assert!(approx(outer.children[0].layout.height, 30.0), "inner height {}", outer.children[0].layout.height);
    assert_frame(&outer.children[0].children[0], 0.0, 0.0, 70.0, 30.0);
}

#[test]
fn measured_leaf_at_most_clamps() {
    // The callback reports 250x20, but the parent row is only 100
    // wide, so the width constraint arrives as AtMost(100) and the
    // engine clamps the measured width to 100. Height 20 is within
    // AtMost(50) and passes through.
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(100.0);
        s.height = Value::Point(50.0);
        s.align_items = Align::FlexStart;
        s
    });
    root.add_child(Node::measured(|wm, _w, _hm, _h| {
        assert_eq!(wm, MeasureMode::AtMost);
        MeasureSize::new(250.0, 20.0)
    }));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 100.0, 20.0);
}

#[test]
fn measured_leaf_exactly_and_undefined_modes() {
    // Exactly: the leaf's style fixes its width at 60, so the width
    // constraint is Exactly(60) and the engine uses 60 whatever the
    // callback reports for that axis; the height is unconstrained
    // by style and comes from the callback (25).
    let mut root = Node::with_style({
        let mut s = Style::default();
        s.flex_direction = FlexDirection::Row;
        s.width = Value::Point(300.0);
        s.height = Value::Point(100.0);
        s.align_items = Align::FlexStart;
        s
    });
    let mut leaf = Node::measured(|wm, w, _hm, _h| {
        assert_eq!(wm, MeasureMode::Exactly);
        assert!(approx(w, 60.0));
        MeasureSize::new(999.0, 25.0)
    });
    leaf.style.width = Value::Point(60.0);
    root.add_child(leaf);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 60.0, 25.0);

    // Undefined: an auto-sized root offers no constraint at all, so
    // the first (sizing) call to the callback sees Undefined on both
    // axes and its 45x15 result sizes both the leaf and the root.
    // (Later calls during placement see AtMost against the now-known
    // root size, so the modes are recorded and checked afterwards
    // rather than asserted inside the callback.)
    let seen_modes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let seen_modes_cb = std::rc::Rc::clone(&seen_modes);
    let mut auto_root = Node::new();
    auto_root.style.flex_direction = FlexDirection::Row;
    auto_root.add_child(Node::measured(move |wm, _w, hm, _h| {
        seen_modes_cb.borrow_mut().push((wm, hm));
        MeasureSize::new(45.0, 15.0)
    }));
    calculate_layout(&mut auto_root, f32::NAN, f32::NAN);
    assert_frame(&auto_root, 0.0, 0.0, 45.0, 15.0);
    assert_frame(&auto_root.children[0], 0.0, 0.0, 45.0, 15.0);
    assert_eq!(
        seen_modes.borrow()[0],
        (MeasureMode::Undefined, MeasureMode::Undefined)
    );
}

#[test]
fn measure_mode_ordinals_match_binary_table() {
    assert_eq!(MeasureMode::Undefined.yoga_ordinal(), 0);
    assert_eq!(MeasureMode::Exactly.yoga_ordinal(), 1);
    assert_eq!(MeasureMode::AtMost.yoga_ordinal(), 2);
    assert_eq!(MeasureMode::AtMost.yoga_name(), "at-most");
}
