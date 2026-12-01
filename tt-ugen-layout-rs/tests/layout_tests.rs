//! Layout tests with hand-computed expected frames.
//!
//! Verification status: **UNVERIFIED — awaiting CI.** Per project rule
//! these tests are executed by GitHub Actions, not locally.
//!
//! Frames are (x, y, width, height) relative to the parent's border-box
//! origin — the same convention as the original's
//! `YGNodeLayoutGetLeft/Top/Width/Height`.

use tt_ugen_layout::{
    calculate_layout, Align, BoxSizing, Direction, Display, Edges, FlexDirection, Gutter, Justify,
    Layout, Node, PositionType, Style, Value,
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

fn root_style(direction: FlexDirection, w: f32, h: f32) -> Style {
    let mut s = Style::default();
    s.flex_direction = direction;
    s.width = Value::Point(w);
    s.height = Value::Point(h);
    s
}

#[test]
fn row_stacking_flex_start() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 300.0, 100.0));
    root.add_child(Node::sized(50.0, 40.0));
    root.add_child(Node::sized(60.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root, 0.0, 0.0, 300.0, 100.0);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 50.0, 0.0, 60.0, 40.0);
}

#[test]
fn column_stacking_with_margin() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 100.0, 300.0));
    let mut first = Node::sized(40.0, 50.0);
    first.style.margin.bottom = Value::Point(10.0);
    root.add_child(first);
    root.add_child(Node::sized(40.0, 50.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 40.0, 50.0);
    // 50 height + 10 bottom margin = next child at y 60.
    assert_frame(&root.children[1], 0.0, 60.0, 40.0, 50.0);
}

#[test]
fn justify_space_between_row() {
    let mut s = root_style(FlexDirection::Row, 300.0, 100.0);
    s.justify_content = Justify::SpaceBetween;
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(50.0, 40.0));
    root.add_child(Node::sized(50.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
    // Leftover 200 goes entirely between the two children.
    assert_frame(&root.children[1], 250.0, 0.0, 50.0, 40.0);
}

#[test]
fn justify_center_column() {
    let mut s = root_style(FlexDirection::Column, 100.0, 300.0);
    s.justify_content = Justify::Center;
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(40.0, 50.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 125.0, 40.0, 50.0);
}

#[test]
fn justify_space_evenly_row() {
    let mut s = root_style(FlexDirection::Row, 400.0, 100.0);
    s.justify_content = Justify::SpaceEvenly;
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(50.0, 40.0));
    root.add_child(Node::sized(50.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Leftover 300 split into 3 equal slots of 100.
    assert_frame(&root.children[0], 100.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 250.0, 0.0, 50.0, 40.0);
}

#[test]
fn flex_grow_distributes_free_space() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 300.0, 100.0));
    for _ in 0..2 {
        let mut child = Node::sized(0.0, 40.0);
        child.style.width = Value::Undefined;
        child.style.flex_basis = Value::Point(50.0);
        child.style.flex_grow = 1.0;
        root.add_child(child);
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Bases 50 + 50, free space 200 split evenly: 150 each.
    assert_frame(&root.children[0], 0.0, 0.0, 150.0, 40.0);
    assert_frame(&root.children[1], 150.0, 0.0, 150.0, 40.0);
}

#[test]
fn flex_shrink_distributes_overflow() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 100.0, 50.0));
    for _ in 0..2 {
        let mut child = Node::sized(0.0, 20.0);
        child.style.width = Value::Undefined;
        child.style.flex_basis = Value::Point(100.0);
        child.style.flex_shrink = 1.0;
        root.add_child(child);
    }
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Bases 100 + 100 in a 100-wide row: each shrinks by 50.
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 20.0);
    assert_frame(&root.children[1], 50.0, 0.0, 50.0, 20.0);
}

#[test]
fn gap_between_row_children() {
    let mut s = root_style(FlexDirection::Row, 300.0, 50.0);
    s.set_gap(Gutter::Column, Value::Point(10.0));
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(50.0, 20.0));
    root.add_child(Node::sized(50.0, 20.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 20.0);
    assert_frame(&root.children[1], 60.0, 0.0, 50.0, 20.0);
}

#[test]
fn row_reverse_places_from_main_end() {
    let mut root = Node::with_style(root_style(FlexDirection::RowReverse, 300.0, 100.0));
    root.add_child(Node::sized(50.0, 40.0));
    root.add_child(Node::sized(60.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // First child flush right, second to its left.
    assert_frame(&root.children[0], 250.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 190.0, 0.0, 60.0, 40.0);
}

#[test]
fn align_items_flex_end_cross_axis() {
    let mut s = root_style(FlexDirection::Row, 200.0, 80.0);
    s.align_items = Align::FlexEnd;
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(50.0, 30.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 50.0, 50.0, 30.0);
}

#[test]
fn align_stretch_fills_cross_axis() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 200.0, 80.0));
    let mut child = Node::sized(50.0, 0.0);
    child.style.height = Value::Undefined;
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Default align-items is stretch: auto height becomes 80.
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 80.0);
}

#[test]
fn percent_width_and_percent_margin() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 200.0, 100.0));
    let mut child = Node::sized(0.0, 40.0);
    child.style.width = Value::Percent(50.0);
    child.style.margin.left = Value::Percent(10.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Margin: 10% of parent content width (200) = 20. Width: 50% = 100.
    assert_frame(&root.children[0], 20.0, 0.0, 100.0, 40.0);
}

#[test]
fn padding_shrinks_content_box_border_box() {
    let mut s = root_style(FlexDirection::Row, 100.0, 100.0);
    s.padding = Edges::shorthand(Value::Point(10.0));
    let mut root = Node::with_style(s);
    let mut child = Node::sized(0.0, 20.0);
    child.style.width = Value::Percent(50.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Content box is 80 wide starting at (10, 10); 50% of 80 = 40.
    assert_frame(&root.children[0], 10.0, 10.0, 40.0, 20.0);
}

#[test]
fn content_box_adds_padding_to_explicit_size() {
    let mut s = root_style(FlexDirection::Row, 100.0, 50.0);
    s.box_sizing = BoxSizing::ContentBox;
    s.padding = Edges::shorthand(Value::Point(10.0));
    let mut root = Node::with_style(s);
    root.add_child(Node::sized(10.0, 10.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // content-box: border-box width = 100 + 2*10, height = 50 + 2*10.
    assert_frame(&root, 0.0, 0.0, 120.0, 70.0);
    assert_frame(&root.children[0], 10.0, 10.0, 10.0, 10.0);
}

#[test]
fn absolute_left_top() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 200.0, 200.0));
    let mut child = Node::sized(30.0, 30.0);
    child.style.position_type = PositionType::Absolute;
    child.style.position.left = Value::Point(10.0);
    child.style.position.top = Value::Point(20.0);
    root.add_child(child);
    root.add_child(Node::sized(10.0, 10.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 10.0, 20.0, 30.0, 30.0);
    // The in-flow sibling is unaffected by the absolute child.
    assert_frame(&root.children[1], 0.0, 0.0, 10.0, 10.0);
}

#[test]
fn absolute_right_bottom() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 200.0, 200.0));
    let mut child = Node::sized(30.0, 30.0);
    child.style.position_type = PositionType::Absolute;
    child.style.position.right = Value::Point(10.0);
    child.style.position.bottom = Value::Point(10.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 160.0, 160.0, 30.0, 30.0);
}

#[test]
fn absolute_both_insets_stretch_auto_size() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 200.0, 200.0));
    let mut child = Node::new();
    child.style.position_type = PositionType::Absolute;
    child.style.position.left = Value::Point(10.0);
    child.style.position.right = Value::Point(10.0);
    child.style.position.top = Value::Point(5.0);
    child.style.position.bottom = Value::Point(5.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 10.0, 5.0, 180.0, 190.0);
}

#[test]
fn relative_offset_shifts_frame() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 200.0, 100.0));
    let mut child = Node::sized(50.0, 40.0);
    child.style.position.left = Value::Point(5.0);
    child.style.position.top = Value::Point(7.0);
    root.add_child(child);
    root.add_child(Node::sized(50.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 5.0, 7.0, 50.0, 40.0);
    // Sibling flow position is not affected by the offset.
    assert_frame(&root.children[1], 50.0, 0.0, 50.0, 40.0);
}

#[test]
fn display_none_takes_no_space() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 300.0, 100.0));
    root.add_child(Node::sized(50.0, 40.0));
    let mut hidden = Node::sized(50.0, 40.0);
    hidden.style.display = Display::None;
    root.add_child(hidden);
    root.add_child(Node::sized(50.0, 40.0));
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
    assert_frame(&root.children[1], 0.0, 0.0, 0.0, 0.0);
    assert_frame(&root.children[2], 50.0, 0.0, 50.0, 40.0);
}

#[test]
fn aspect_ratio_derives_height() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 300.0, 300.0));
    let mut child = Node::sized(100.0, 0.0);
    child.style.height = Value::Undefined;
    child.style.aspect_ratio = Some(2.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 100.0, 50.0);
}

#[test]
fn max_width_clamps_child() {
    let mut root = Node::with_style(root_style(FlexDirection::Row, 300.0, 100.0));
    let mut child = Node::sized(200.0, 40.0);
    child.style.max_width = Value::Point(120.0);
    root.add_child(child);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    assert_frame(&root.children[0], 0.0, 0.0, 120.0, 40.0);
}

#[test]
fn auto_root_fills_available_size() {
    let mut root = Node::new();
    root.style.flex_direction = FlexDirection::Row;
    root.add_child(Node::sized(50.0, 40.0));
    calculate_layout(&mut root, 300.0, 100.0);
    assert_frame(&root, 0.0, 0.0, 300.0, 100.0);
    assert_frame(&root.children[0], 0.0, 0.0, 50.0, 40.0);
}

#[test]
fn auto_container_shrinks_to_content() {
    let mut root = Node::with_style(root_style(FlexDirection::Column, 500.0, 500.0));
    let mut inner = Node::new();
    inner.style.flex_direction = FlexDirection::Row;
    inner.add_child(Node::sized(30.0, 20.0));
    inner.add_child(Node::sized(40.0, 25.0));
    root.add_child(inner);
    calculate_layout(&mut root, f32::NAN, f32::NAN);
    // Inner row container: width = 30 + 40, height = max(20, 25).
    // (Its cross size is content-driven, not stretched: it is measured
    // before the parent's stretch is applied to its frame height only
    // in the main flow — here width is the parent's cross axis and the
    // child has no explicit width, so stretch applies to width.)
    let inner_layout = root.children[0].layout;
    assert!(approx(inner_layout.height, 25.0), "inner height {}", inner_layout.height);
    assert_frame(&root.children[0].children[0], 0.0, 0.0, 30.0, 20.0);
    assert_frame(&root.children[0].children[1], 30.0, 0.0, 40.0, 25.0);
}

#[test]
fn enum_ordinals_and_names_match_binary_tables() {
    assert_eq!(FlexDirection::Column.yoga_ordinal(), 0);
    assert_eq!(FlexDirection::Row.yoga_ordinal(), 2);
    assert_eq!(FlexDirection::RowReverse.yoga_name(), "row-reverse");
    assert_eq!(Justify::SpaceEvenly.yoga_ordinal(), 5);
    assert_eq!(Align::Auto.yoga_ordinal(), 0);
    assert_eq!(Align::Stretch.yoga_ordinal(), 4);
    assert_eq!(Align::SpaceEvenly.yoga_name(), "space-evenly");
    assert_eq!(PositionType::Static.yoga_ordinal(), 0);
    assert_eq!(PositionType::Absolute.yoga_ordinal(), 2);
    assert_eq!(Display::Contents.yoga_ordinal(), 2);
    assert_eq!(BoxSizing::BorderBox.yoga_ordinal(), 0);
    assert_eq!(BoxSizing::ContentBox.yoga_name(), "content-box");
    assert_eq!(Direction::Rtl.yoga_ordinal(), 2);
    assert_eq!(Value::Percent(50.0).unit_ordinal(), 2);
    assert_eq!(Value::Auto.unit_ordinal(), 3);
}

#[test]
fn edges_precedence_specific_then_logical_then_axis_then_all() {
    let mut e = Edges::shorthand(Value::Point(1.0));
    e.horizontal = Value::Point(2.0);
    e.start = Value::Point(3.0);
    // LTR: left = start (3). RTL: left = end, which is undefined, so
    // the horizontal shorthand (2) wins over all (1).
    assert_eq!(e.left_value(Direction::Ltr), Value::Point(3.0));
    assert_eq!(e.left_value(Direction::Rtl), Value::Point(2.0));
    e.left = Value::Point(4.0);
    assert_eq!(e.left_value(Direction::Ltr), Value::Point(4.0));
    assert_eq!(e.top_value(), Value::Point(1.0));
}
