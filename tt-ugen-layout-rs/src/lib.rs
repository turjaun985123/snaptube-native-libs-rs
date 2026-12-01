#![forbid(unsafe_code)]
//! Pure-Rust port of the layout-model core of `libtt_ugen_layout.so`
//! (440,672 bytes, arm64) from the SnapTube APK.
//!
//! Reverse engineering (see `README.md` for the full evidence trail) shows
//! the library is **Facebook Yoga**, vendored by ByteDance for its UGen
//! ad-template engine and exposed to Java as
//! `com.bytedance.adsdk.ugeno.yoga.YogaNative`. The native library contains
//! no JSON or template parsing at all: it is a node-tree flexbox engine with
//! a C API (`YGNode*` / `YGConfig*`, 155 exported functions) plus a
//! dynamically registered JNI surface (96 `jni_*` method names).
//!
//! This crate re-implements the evidenced core of that model:
//!
//! * a node tree ([`Node`]) with the recovered style attributes ([`Style`]),
//! * the recovered enum value sets, with the exact ordinals and names the
//!   binary's `YG*ToString` jump tables produce,
//! * a single-pass layout pass ([`calculate_layout`]) computing a
//!   [`Layout`] frame (left/top/width/height, relative to the parent —
//!   the same shape as `YGNodeLayoutGetLeft/Top/Width/Height`) for every
//!   node: flex row/column (incl. reverse), flex grow/shrink/basis,
//!   justify-content distribution, align-items/align-self (incl. stretch),
//!   gap, percent/point/auto dimensions, min/max clamping, aspect ratio,
//!   box sizing, margins/padding/border, relative offsets and absolute
//!   positioning by insets.
//!
//! Attributes the binary evidences but this port does **not** implement
//! (flex-wrap line breaking, baseline alignment, measure/baseline
//! callbacks, pixel-grid rounding, errata/experimental flags, …) are
//! listed explicitly in `README.md`. Nothing is implemented without
//! evidence in the binary.
//!
//! Verification status: **UNVERIFIED — awaiting CI.** Tests are written
//! under `tests/` but, per project rule, are executed by GitHub Actions,
//! not locally.

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

/// A style dimension value. Mirrors the binary's `YGUnit` table
/// (`YGUnitToString` @0x3d4b8): `undefined`=0, `point`=1, `percent`=2,
/// `auto`=3.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value {
    /// No value set (`YGValueUndefined` / unit `undefined`).
    Undefined,
    /// Absolute points (`YGValue{value, YGUnitPoint}`).
    Point(f32),
    /// Percentage of a basis dimension (`YGUnitPercent`).
    Percent(f32),
    /// Automatic sizing (`YGValueAuto` / unit `auto`).
    Auto,
}

impl Default for Value {
    fn default() -> Self {
        Value::Undefined
    }
}

impl Value {
    /// Convenience constructor for a point value.
    pub fn point(v: f32) -> Value {
        Value::Point(v)
    }

    /// Convenience constructor for a percent value (`50.0` means 50%).
    pub fn percent(v: f32) -> Value {
        Value::Percent(v)
    }

    /// The `YGUnit` ordinal of this value, as recovered from the binary.
    pub fn unit_ordinal(self) -> u32 {
        match self {
            Value::Undefined => 0,
            Value::Point(_) => 1,
            Value::Percent(_) => 2,
            Value::Auto => 3,
        }
    }

    /// True for [`Value::Auto`].
    pub fn is_auto(self) -> bool {
        matches!(self, Value::Auto)
    }

    /// True for [`Value::Undefined`].
    pub fn is_undefined(self) -> bool {
        matches!(self, Value::Undefined)
    }

    /// Resolve to points against `basis` (the parent dimension a percent
    /// refers to). Returns `None` for undefined/auto values and for
    /// percents without a definite basis.
    pub fn resolve(self, basis: Option<f32>) -> Option<f32> {
        match self {
            Value::Point(v) => Some(v),
            Value::Percent(p) => basis.map(|b| b * p / 100.0),
            Value::Undefined | Value::Auto => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Enums — ordinals and names are the binary's *ToString jump tables.
// ---------------------------------------------------------------------------

/// Layout direction. `YGDirectionToString` @0x3d254:
/// `inherit`=0, `ltr`=1, `rtl`=2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inherit,
    Ltr,
    Rtl,
}

impl Direction {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Direction::Inherit => 0,
            Direction::Ltr => 1,
            Direction::Rtl => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Direction::Inherit => "inherit",
            Direction::Ltr => "ltr",
            Direction::Rtl => "rtl",
        }
    }
}

/// Main-axis direction. `YGFlexDirectionToString` @0x3d374:
/// `column`=0, `column-reverse`=1, `row`=2, `row-reverse`=3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirection {
    Column,
    ColumnReverse,
    Row,
    RowReverse,
}

impl FlexDirection {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            FlexDirection::Column => 0,
            FlexDirection::ColumnReverse => 1,
            FlexDirection::Row => 2,
            FlexDirection::RowReverse => 3,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            FlexDirection::Column => "column",
            FlexDirection::ColumnReverse => "column-reverse",
            FlexDirection::Row => "row",
            FlexDirection::RowReverse => "row-reverse",
        }
    }
    /// True for the two row directions (main axis is horizontal).
    pub fn is_row(self) -> bool {
        matches!(self, FlexDirection::Row | FlexDirection::RowReverse)
    }
    /// True for the two reverse directions (main axis runs end-to-start).
    pub fn is_reverse(self) -> bool {
        matches!(self, FlexDirection::ColumnReverse | FlexDirection::RowReverse)
    }
}

/// Main-axis distribution. `YGJustifyToString` @0x3d3c4:
/// `flex-start`=0, `center`=1, `flex-end`=2, `space-between`=3,
/// `space-around`=4, `space-evenly`=5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Justify {
    FlexStart,
    Center,
    FlexEnd,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
}

impl Justify {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Justify::FlexStart => 0,
            Justify::Center => 1,
            Justify::FlexEnd => 2,
            Justify::SpaceBetween => 3,
            Justify::SpaceAround => 4,
            Justify::SpaceEvenly => 5,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Justify::FlexStart => "flex-start",
            Justify::Center => "center",
            Justify::FlexEnd => "flex-end",
            Justify::SpaceBetween => "space-between",
            Justify::SpaceAround => "space-around",
            Justify::SpaceEvenly => "space-evenly",
        }
    }
}

/// Alignment, used for align-items / align-self / align-content.
/// `YGAlignToString` @0x3d1d4: `auto`=0, `flex-start`=1, `center`=2,
/// `flex-end`=3, `stretch`=4, `baseline`=5, `space-between`=6,
/// `space-around`=7, `space-evenly`=8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Auto,
    FlexStart,
    Center,
    FlexEnd,
    Stretch,
    Baseline,
    SpaceBetween,
    SpaceAround,
    SpaceEvenly,
}

impl Align {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Align::Auto => 0,
            Align::FlexStart => 1,
            Align::Center => 2,
            Align::FlexEnd => 3,
            Align::Stretch => 4,
            Align::Baseline => 5,
            Align::SpaceBetween => 6,
            Align::SpaceAround => 7,
            Align::SpaceEvenly => 8,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Align::Auto => "auto",
            Align::FlexStart => "flex-start",
            Align::Center => "center",
            Align::FlexEnd => "flex-end",
            Align::Stretch => "stretch",
            Align::Baseline => "baseline",
            Align::SpaceBetween => "space-between",
            Align::SpaceAround => "space-around",
            Align::SpaceEvenly => "space-evenly",
        }
    }
}

/// Flex line wrapping. `YGWrapToString` @0x3d4e0:
/// `no-wrap`=0, `wrap`=1, `wrap-reverse`=2.
///
/// Only `NoWrap` layout is implemented in this port; `Wrap` and
/// `WrapReverse` are accepted as style values but laid out as `NoWrap`
/// (see the not-implemented list in `README.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrap {
    NoWrap,
    Wrap,
    WrapReverse,
}

impl Wrap {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Wrap::NoWrap => 0,
            Wrap::Wrap => 1,
            Wrap::WrapReverse => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Wrap::NoWrap => "no-wrap",
            Wrap::Wrap => "wrap",
            Wrap::WrapReverse => "wrap-reverse",
        }
    }
}

/// Positioning scheme. `YGPositionTypeToString` @0x3d490:
/// `static`=0, `relative`=1, `absolute`=2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PositionType {
    Static,
    Relative,
    Absolute,
}

impl PositionType {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            PositionType::Static => 0,
            PositionType::Relative => 1,
            PositionType::Absolute => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            PositionType::Static => "static",
            PositionType::Relative => "relative",
            PositionType::Absolute => "absolute",
        }
    }
}

/// Display mode. `YGDisplayToString` @0x3d27c:
/// `flex`=0, `none`=1, `contents`=2.
///
/// `None` is implemented (the subtree gets a zero frame and takes no
/// space). `Contents` is accepted but laid out like `Flex`
/// (not implemented; see `README.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Flex,
    None,
    Contents,
}

impl Display {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Display::Flex => 0,
            Display::None => 1,
            Display::Contents => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Display::Flex => "flex",
            Display::None => "none",
            Display::Contents => "contents",
        }
    }
}

/// Overflow behaviour. `YGOverflowToString` @0x3d468:
/// `visible`=0, `hidden`=1, `scroll`=2. Stored as a style value; it has
/// no effect on frame computation in this port (as in the original, it
/// does not change Yoga's computed frames).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    Visible,
    Hidden,
    Scroll,
}

impl Overflow {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Overflow::Visible => 0,
            Overflow::Hidden => 1,
            Overflow::Scroll => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Overflow::Visible => "visible",
            Overflow::Hidden => "hidden",
            Overflow::Scroll => "scroll",
        }
    }
}

/// Box sizing. `YGBoxSizingToString` @0x3d1fc:
/// `border-box`=0, `content-box`=1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxSizing {
    BorderBox,
    ContentBox,
}

impl BoxSizing {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            BoxSizing::BorderBox => 0,
            BoxSizing::ContentBox => 1,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            BoxSizing::BorderBox => "border-box",
            BoxSizing::ContentBox => "content-box",
        }
    }
}

/// Gap axis selector. `YGGutterToString` @0x3d39c:
/// `column`=0, `row`=1, `all`=2. Used by [`Style::set_gap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gutter {
    Column,
    Row,
    All,
}

impl Gutter {
    pub fn yoga_ordinal(self) -> u32 {
        match self {
            Gutter::Column => 0,
            Gutter::Row => 1,
            Gutter::All => 2,
        }
    }
    pub fn yoga_name(self) -> &'static str {
        match self {
            Gutter::Column => "column",
            Gutter::Row => "row",
            Gutter::All => "all",
        }
    }
}

// ---------------------------------------------------------------------------
// Edge sets
// ---------------------------------------------------------------------------

/// Per-edge values, mirroring the binary's `YGEdge` table
/// (`YGEdgeToString` @0x3d2a4): `left`=0, `top`=1, `right`=2, `bottom`=3,
/// `start`=4, `end`=5, `horizontal`=6, `vertical`=7, `all`=8.
///
/// Resolution precedence for a physical side is: the physical edge
/// itself, then `start`/`end` (mapped through the layout direction),
/// then `horizontal`/`vertical`, then `all` — the shorthand behaviour
/// the original's `Style::compute*Edge` functions implement (e.g.
/// `computeLeftEdge` @0x2fd10).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Edges {
    pub left: Value,
    pub top: Value,
    pub right: Value,
    pub bottom: Value,
    pub start: Value,
    pub end: Value,
    pub horizontal: Value,
    pub vertical: Value,
    pub all: Value,
}

impl Edges {
    /// All nine slots set to `v` (equivalent to setting `all` plus every
    /// specific edge; resolution finds the specific slots first).
    pub fn all(v: Value) -> Edges {
        Edges {
            left: v,
            top: v,
            right: v,
            bottom: v,
            start: v,
            end: v,
            horizontal: v,
            vertical: v,
            all: v,
        }
    }

    /// Only the `all` shorthand set.
    pub fn shorthand(v: Value) -> Edges {
        let mut e = Edges::default();
        e.all = v;
        e
    }

    fn pick(&self, specific: Value, logical: Value, axis: Value) -> Value {
        if !specific.is_undefined() {
            specific
        } else if !logical.is_undefined() {
            logical
        } else if !axis.is_undefined() {
            axis
        } else {
            self.all
        }
    }

    /// The effective value for the left side under direction `dir`.
    pub fn left_value(&self, dir: Direction) -> Value {
        let logical = if dir == Direction::Rtl { self.end } else { self.start };
        self.pick(self.left, logical, self.horizontal)
    }

    /// The effective value for the right side under direction `dir`.
    pub fn right_value(&self, dir: Direction) -> Value {
        let logical = if dir == Direction::Rtl { self.start } else { self.end };
        self.pick(self.right, logical, self.horizontal)
    }

    /// The effective value for the top side.
    pub fn top_value(&self) -> Value {
        self.pick(self.top, Value::Undefined, self.vertical)
    }

    /// The effective value for the bottom side.
    pub fn bottom_value(&self) -> Value {
        self.pick(self.bottom, Value::Undefined, self.vertical)
    }

    /// Resolve all four sides to points. Percents resolve against
    /// `basis` (for margins/padding the parent content width, matching
    /// the original's convention); unresolved/auto values become 0.
    pub fn resolve(&self, basis: Option<f32>, dir: Direction) -> Sides {
        Sides {
            left: self.left_value(dir).resolve(basis).unwrap_or(0.0),
            top: self.top_value().resolve(basis).unwrap_or(0.0),
            right: self.right_value(dir).resolve(basis).unwrap_or(0.0),
            bottom: self.bottom_value().resolve(basis).unwrap_or(0.0),
        }
    }
}

/// Border widths in points. The binary evidences point-only borders:
/// `YGNodeStyleSetBorder` exists (@0x41ea8) but there is no
/// percent/auto border setter anywhere in the export list.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Border {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Border {
    pub fn all(v: f32) -> Border {
        Border { left: v, top: v, right: v, bottom: v }
    }
    fn sides(&self) -> Sides {
        Sides { left: self.left, top: self.top, right: self.right, bottom: self.bottom }
    }
}

/// Four resolved physical sides, in points.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sides {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Sides {
    /// left + right.
    pub fn horizontal(&self) -> f32 {
        self.left + self.right
    }
    /// top + bottom.
    pub fn vertical(&self) -> f32 {
        self.top + self.bottom
    }
}

// ---------------------------------------------------------------------------
// Style
// ---------------------------------------------------------------------------

/// The style of a node: every attribute below is backed by a
/// `YGNodeStyleSet*` / `jni_YGNodeStyleSet*JNI` pair in the binary
/// (see `README.md` for the mapping). Defaults follow the original's
/// native defaults (flex-direction `column`, align-items `stretch`,
/// flex-shrink 0, position `relative`, …).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Style {
    pub direction: Direction,
    pub flex_direction: FlexDirection,
    pub justify_content: Justify,
    pub align_items: Align,
    pub align_content: Align,
    pub align_self: Align,
    pub flex_wrap: Wrap,
    pub overflow: Overflow,
    pub display: Display,
    pub position_type: PositionType,
    pub box_sizing: BoxSizing,
    pub flex_grow: f32,
    pub flex_shrink: f32,
    pub flex_basis: Value,
    pub width: Value,
    pub height: Value,
    pub min_width: Value,
    pub min_height: Value,
    pub max_width: Value,
    pub max_height: Value,
    pub margin: Edges,
    pub padding: Edges,
    pub border: Border,
    /// Insets (`left`/`top`/`right`/`bottom`/`start`/`end`): used by
    /// absolutely positioned nodes, and as offsets for relative ones.
    pub position: Edges,
    /// Gap between rows (horizontal gaps in a column container).
    pub row_gap: Value,
    /// Gap between columns (vertical gaps in a row container).
    pub column_gap: Value,
    pub aspect_ratio: Option<f32>,
}

impl Default for Style {
    fn default() -> Style {
        Style {
            direction: Direction::Inherit,
            flex_direction: FlexDirection::Column,
            justify_content: Justify::FlexStart,
            align_items: Align::Stretch,
            align_content: Align::FlexStart,
            align_self: Align::Auto,
            flex_wrap: Wrap::NoWrap,
            overflow: Overflow::Visible,
            display: Display::Flex,
            position_type: PositionType::Relative,
            box_sizing: BoxSizing::BorderBox,
            flex_grow: 0.0,
            flex_shrink: 0.0,
            flex_basis: Value::Auto,
            width: Value::Undefined,
            height: Value::Undefined,
            min_width: Value::Undefined,
            min_height: Value::Undefined,
            max_width: Value::Undefined,
            max_height: Value::Undefined,
            margin: Edges::default(),
            padding: Edges::default(),
            border: Border::default(),
            position: Edges::default(),
            row_gap: Value::Undefined,
            column_gap: Value::Undefined,
            aspect_ratio: None,
        }
    }
}

impl Style {
    /// Set a gap, mirroring `YGNodeStyleSetGap(node, gutter, value)`:
    /// [`Gutter::Column`] sets the column gap, [`Gutter::Row`] the row
    /// gap, [`Gutter::All`] both.
    pub fn set_gap(&mut self, gutter: Gutter, value: Value) {
        match gutter {
            Gutter::Column => self.column_gap = value,
            Gutter::Row => self.row_gap = value,
            Gutter::All => {
                self.column_gap = value;
                self.row_gap = value;
            }
        }
    }

    /// The `flex` shorthand, mirroring `YGNodeStyleSetFlex`
    /// (@0x40e00): a positive value sets grow to it, shrink to 1 and
    /// basis to 0%; zero sets grow/shrink to 0 with an auto basis; a
    /// negative value sets grow 0, shrink 1, auto basis.
    pub fn set_flex(&mut self, flex: f32) {
        if flex > 0.0 {
            self.flex_grow = flex;
            self.flex_shrink = 1.0;
            self.flex_basis = Value::Percent(0.0);
        } else if flex == 0.0 {
            self.flex_grow = 0.0;
            self.flex_shrink = 0.0;
            self.flex_basis = Value::Auto;
        } else {
            self.flex_grow = 0.0;
            self.flex_shrink = 1.0;
            self.flex_basis = Value::Auto;
        }
    }
}

// ---------------------------------------------------------------------------
// Node tree + layout result
// ---------------------------------------------------------------------------

/// A computed frame: the mirror of the original's layout getters
/// (`YGNodeLayoutGetLeft` @0x408dc, `…Top`, `…Width`, `…Height`).
/// `x`/`y` are relative to the parent node's border-box origin; the
/// root sits at (0, 0).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Layout {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Layout {
    pub fn right(&self) -> f32 {
        self.x + self.width
    }
    pub fn bottom(&self) -> f32 {
        self.y + self.height
    }
}

/// One node of the layout tree (`YGNodeRef` in the original).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub style: Style,
    pub children: Vec<Node>,
    /// Intrinsic (measured) size of a leaf, e.g. a text/image extent.
    /// This is the data a measure callback (`YGNodeSetMeasureFunc`,
    /// evidenced @0x3ffec) would return for the leaf; the callback
    /// mechanism itself is not part of this port.
    pub intrinsic: Option<(f32, f32)>,
    /// Filled in by [`calculate_layout`].
    pub layout: Layout,
}

impl Node {
    pub fn new() -> Node {
        Node::default()
    }

    pub fn with_style(style: Style) -> Node {
        Node { style, children: Vec::new(), intrinsic: None, layout: Layout::default() }
    }

    /// A leaf with a fixed intrinsic size (a "measured" leaf).
    pub fn leaf(width: f32, height: f32) -> Node {
        Node {
            style: Style::default(),
            children: Vec::new(),
            intrinsic: Some((width, height)),
            layout: Layout::default(),
        }
    }

    /// A leaf with an explicit point size in its style.
    pub fn sized(width: f32, height: f32) -> Node {
        let mut style = Style::default();
        style.width = Value::Point(width);
        style.height = Value::Point(height);
        Node::with_style(style)
    }

    pub fn add_child(&mut self, child: Node) {
        self.children.push(child);
    }

    /// True if this node participates in its parent's flex flow
    /// (not `display: none`, not absolutely positioned).
    fn in_flow(&self) -> bool {
        self.style.display != Display::None && self.style.position_type != PositionType::Absolute
    }
}

// ---------------------------------------------------------------------------
// Layout engine
// ---------------------------------------------------------------------------

fn clamp(v: f32, min: Option<f32>, max: Option<f32>) -> f32 {
    let mut r = v;
    if let Some(mn) = min {
        if r < mn {
            r = mn;
        }
    }
    if let Some(mx) = max {
        if r > mx {
            r = mx;
        }
    }
    r
}

fn resolve_direction(style: &Style, parent: Direction) -> Direction {
    match style.direction {
        Direction::Inherit => parent,
        d => d,
    }
}

/// Convert an explicitly resolved dimension to border-box space
/// (adds padding+border under `content-box`).
fn to_border_box(style: &Style, resolved: f32, axis_extras: f32) -> f32 {
    match style.box_sizing {
        BoxSizing::BorderBox => resolved,
        BoxSizing::ContentBox => resolved + axis_extras,
    }
}

/// Measure a node's natural border-box size.
///
/// `avail_w` / `avail_h` are the parent's content-box dimensions when
/// definite (the basis for percent values). Flex-basis and flex
/// grow/shrink are *not* applied here — they are the parent's job.
fn measure(node: &Node, avail_w: Option<f32>, avail_h: Option<f32>, parent_dir: Direction) -> (f32, f32) {
    let st = &node.style;
    let dir = resolve_direction(st, parent_dir);
    if st.display == Display::None {
        return (0.0, 0.0);
    }
    let pad = st.padding.resolve(avail_w, dir);
    let bor = st.border.sides();
    let extra_w = pad.horizontal() + bor.horizontal();
    let extra_h = pad.vertical() + bor.vertical();

    let mut w = st.width.resolve(avail_w).map(|v| to_border_box(st, v, extra_w));
    let mut h = st.height.resolve(avail_h).map(|v| to_border_box(st, v, extra_h));

    // Aspect ratio fills in one dimension from the other.
    if let Some(ratio) = st.aspect_ratio {
        if ratio > 0.0 {
            match (w, h) {
                (Some(wv), None) => h = Some(wv / ratio),
                (None, Some(hv)) => w = Some(hv * ratio),
                _ => {}
            }
        }
    }

    if w.is_none() || h.is_none() {
        // Content size: aggregate in-flow children, or fall back to the
        // leaf's intrinsic size.
        let content_w = w.map(|v| (v - extra_w).max(0.0));
        let content_h = h.map(|v| (v - extra_h).max(0.0));
        let row = st.flex_direction.is_row();
        let mut agg_main = 0.0f32;
        let mut agg_cross = 0.0f32;
        let mut seen = false;
        let child_avail_w = content_w.or(avail_w);
        let child_avail_h = content_h.or(avail_h);
        let gap_main = if row {
            st.column_gap.resolve(content_w.or(avail_w)).unwrap_or(0.0)
        } else {
            st.row_gap.resolve(content_h.or(avail_h)).unwrap_or(0.0)
        };
        let mut count = 0usize;
        for child in &node.children {
            if !child.in_flow() {
                continue;
            }
            seen = true;
            count += 1;
            let cm = child.style.margin.resolve(child_avail_w, resolve_direction(&child.style, dir));
            let (mut cw, mut ch) = measure(child, child_avail_w, child_avail_h, dir);
            // A flex basis overrides the measured main size.
            let basis_avail = if row { content_w } else { content_h };
            if let Some(b) = child.style.flex_basis.resolve(basis_avail) {
                if row {
                    cw = b;
                } else {
                    ch = b;
                }
            }
            let (main, cross, m_main, m_cross) = if row {
                (cw, ch, cm.horizontal(), cm.vertical())
            } else {
                (ch, cw, cm.vertical(), cm.horizontal())
            };
            agg_main += main + m_main;
            agg_cross = agg_cross.max(cross + m_cross);
        }
        if count > 1 {
            agg_main += gap_main * (count as f32 - 1.0);
        }
        let (content_agg_w, content_agg_h) = if row {
            (agg_main, agg_cross)
        } else {
            (agg_cross, agg_main)
        };
        if w.is_none() {
            let base = if seen { content_agg_w } else { node.intrinsic.map(|i| i.0).unwrap_or(0.0) };
            w = Some(base + extra_w);
        }
        if h.is_none() {
            let base = if seen { content_agg_h } else { node.intrinsic.map(|i| i.1).unwrap_or(0.0) };
            h = Some(base + extra_h);
        }
        // Aspect ratio may still apply after content sizing.
        if let Some(ratio) = st.aspect_ratio {
            if ratio > 0.0 {
                if st.width.is_undefined() && !st.height.is_undefined() {
                    if let Some(hv) = h {
                        w = Some(hv * ratio);
                    }
                } else if st.height.is_undefined() && !st.width.is_undefined() {
                    if let Some(wv) = w {
                        h = Some(wv / ratio);
                    }
                }
            }
        }
    }

    let w = clamp(w.unwrap_or(0.0), st.min_width.resolve(avail_w), st.max_width.resolve(avail_w));
    let h = clamp(h.unwrap_or(0.0), st.min_height.resolve(avail_h), st.max_height.resolve(avail_h));
    (w, h)
}

/// Per-child scratch state while a container lays out its children.
struct ChildPlan {
    index: usize,
    margin: Sides,
    main: f32,
    cross: f32,
    base_main: f32,
}

/// Lay out the children of `node`, whose own frame size is already in
/// `node.layout`. `parent_content_w` is the basis for this node's own
/// percent padding.
fn layout_children(node: &mut Node, parent_content_w: Option<f32>, parent_dir: Direction) {
    let st = node.style;
    let dir = resolve_direction(&st, parent_dir);
    let w = node.layout.width;
    let h = node.layout.height;
    let pad = st.padding.resolve(parent_content_w, dir);
    let bor = st.border.sides();
    let content_w = (w - bor.horizontal() - pad.horizontal()).max(0.0);
    let content_h = (h - bor.vertical() - pad.vertical()).max(0.0);
    let origin_x = bor.left + pad.left;
    let origin_y = bor.top + pad.top;
    let row = st.flex_direction.is_row();
    let reverse = st.flex_direction.is_reverse();
    let content_main = if row { content_w } else { content_h };
    let content_cross = if row { content_h } else { content_w };
    let gap_main = if row {
        st.column_gap.resolve(Some(content_w)).unwrap_or(0.0)
    } else {
        st.row_gap.resolve(Some(content_h)).unwrap_or(0.0)
    };

    // ---- in-flow children -------------------------------------------------
    let mut plans: Vec<ChildPlan> = Vec::new();
    for (i, child) in node.children.iter().enumerate() {
        if child.style.display == Display::None {
            continue;
        }
        if child.style.position_type == PositionType::Absolute {
            continue;
        }
        let cdir = resolve_direction(&child.style, dir);
        let margin = child.style.margin.resolve(Some(content_w), cdir);
        let (nw, nh) = measure(child, Some(content_w), Some(content_h), dir);
        let (mut main, cross) = if row { (nw, nh) } else { (nh, nw) };
        if let Some(b) = child.style.flex_basis.resolve(Some(content_main)) {
            main = b;
        }
        plans.push(ChildPlan { index: i, margin, main, cross, base_main: main });
    }

    let n = plans.len();
    if n > 0 {
        let gaps_total = if n > 1 { gap_main * (n as f32 - 1.0) } else { 0.0 };
        let used: f32 = plans
            .iter()
            .map(|p| {
                p.main
                    + if row { p.margin.horizontal() } else { p.margin.vertical() }
            })
            .sum();
        let free = content_main - used - gaps_total;
        if free > 0.0 {
            let total_grow: f32 = plans.iter().map(|p| node.children[p.index].style.flex_grow.max(0.0)).sum();
            if total_grow > 0.0 {
                for p in plans.iter_mut() {
                    let g = node.children[p.index].style.flex_grow.max(0.0);
                    p.main += free * g / total_grow;
                }
            }
        } else if free < 0.0 {
            let denom: f32 = plans
                .iter()
                .map(|p| node.children[p.index].style.flex_shrink.max(0.0) * p.base_main)
                .sum();
            if denom > 0.0 {
                for p in plans.iter_mut() {
                    let s = node.children[p.index].style.flex_shrink.max(0.0) * p.base_main;
                    p.main = (p.main + free * s / denom).max(0.0);
                }
            }
        }
        // Clamp each child's main size to its min/max on that axis.
        for p in plans.iter_mut() {
            let cs = &node.children[p.index].style;
            let (mn, mx) = if row {
                (cs.min_width.resolve(Some(content_w)), cs.max_width.resolve(Some(content_w)))
            } else {
                (cs.min_height.resolve(Some(content_h)), cs.max_height.resolve(Some(content_h)))
            };
            p.main = clamp(p.main, mn, mx);
        }

        // Justify: leftover after final sizes.
        let final_used: f32 = plans
            .iter()
            .map(|p| p.main + if row { p.margin.horizontal() } else { p.margin.vertical() })
            .sum();
        let leftover = (content_main - final_used - gaps_total).max(0.0);
        let (lead, between) = match st.justify_content {
            Justify::FlexStart => (0.0, 0.0),
            Justify::Center => (leftover / 2.0, 0.0),
            Justify::FlexEnd => (leftover, 0.0),
            Justify::SpaceBetween => {
                if n > 1 {
                    (0.0, leftover / (n as f32 - 1.0))
                } else {
                    (0.0, 0.0)
                }
            }
            Justify::SpaceAround => {
                let unit = leftover / n as f32;
                (unit / 2.0, unit)
            }
            Justify::SpaceEvenly => {
                let unit = leftover / (n as f32 + 1.0);
                (unit, unit)
            }
        };

        let mut cursor = lead;
        for p in plans.iter() {
            let child = &mut node.children[p.index];
            let cs = child.style;
            let (m_main_start, m_cross_start, m_cross_total) = if row {
                (p.margin.left, p.margin.top, p.margin.vertical())
            } else {
                (p.margin.top, p.margin.left, p.margin.horizontal())
            };
            // Cross size/position.
            let align = if cs.align_self == Align::Auto { st.align_items } else { cs.align_self };
            let mut cross_size = p.cross;
            let cross_pos;
            match align {
                Align::Stretch => {
                    let cross_auto = if row { cs.height.is_undefined() || cs.height.is_auto() } else { cs.width.is_undefined() || cs.width.is_auto() };
                    if cross_auto {
                        cross_size = (content_cross - m_cross_total).max(0.0);
                    }
                    cross_pos = m_cross_start;
                }
                Align::Center => {
                    cross_pos = (content_cross - cross_size - m_cross_total) / 2.0 + m_cross_start;
                }
                Align::FlexEnd => {
                    cross_pos = content_cross - cross_size - (m_cross_total - m_cross_start);
                }
                _ => {
                    // FlexStart, Baseline (falls back to flex-start in
                    // this port), and the space-* values (meaningful
                    // only for align-content, not a single child).
                    cross_pos = m_cross_start;
                }
            }
            let (mn_c, mx_c) = if row {
                (cs.min_height.resolve(Some(content_h)), cs.max_height.resolve(Some(content_h)))
            } else {
                (cs.min_width.resolve(Some(content_w)), cs.max_width.resolve(Some(content_w)))
            };
            cross_size = clamp(cross_size, mn_c, mx_c);

            let margin_box_main = p.main + if row { p.margin.horizontal() } else { p.margin.vertical() };
            let box_start = if reverse {
                content_main - cursor - margin_box_main
            } else {
                cursor
            };
            let main_pos = box_start + m_main_start;
            cursor += margin_box_main + gap_main + between;

            let (x, y, cw, ch) = if row {
                (origin_x + main_pos, origin_y + cross_pos, p.main, cross_size)
            } else {
                (origin_x + cross_pos, origin_y + main_pos, cross_size, p.main)
            };
            child.layout = Layout { x, y, width: cw, height: ch };
            apply_relative_offset(child, Some(content_w), Some(content_h), dir);
        }
    }

    // Recurse into in-flow children now that their frames are set.
    for i in 0..node.children.len() {
        if node.children[i].style.display == Display::None {
            node.children[i].layout = Layout::default();
            continue;
        }
        if node.children[i].style.position_type == PositionType::Absolute {
            continue;
        }
        layout_children(&mut node.children[i], Some(content_w), dir);
    }

    // ---- absolutely positioned children -----------------------------------
    let inner_w = (w - bor.horizontal()).max(0.0);
    let inner_h = (h - bor.vertical()).max(0.0);
    for i in 0..node.children.len() {
        if node.children[i].style.display == Display::None {
            node.children[i].layout = Layout::default();
            continue;
        }
        if node.children[i].style.position_type != PositionType::Absolute {
            continue;
        }
        let (cw, ch) = {
            let child = &node.children[i];
            let cdir = resolve_direction(&child.style, dir);
            let margin = child.style.margin.resolve(Some(content_w), cdir);
            let pos = &child.style.position;
            let left = pos.left_value(cdir).resolve(Some(inner_w));
            let right = pos.right_value(cdir).resolve(Some(inner_w));
            let top = pos.top_value().resolve(Some(inner_h));
            let bottom = pos.bottom_value().resolve(Some(inner_h));
            let (mut nw, mut nh) = measure(child, Some(inner_w), Some(inner_h), dir);
            if child.style.width.is_undefined() {
                if let (Some(l), Some(r)) = (left, right) {
                    nw = (inner_w - l - r - margin.horizontal()).max(0.0);
                }
            }
            if child.style.height.is_undefined() {
                if let (Some(t), Some(b)) = (top, bottom) {
                    nh = (inner_h - t - b - margin.vertical()).max(0.0);
                }
            }
            let x = if let Some(l) = left {
                bor.left + l + margin.left
            } else if let Some(r) = right {
                bor.left + inner_w - r - margin.right - nw
            } else {
                origin_x + margin.left
            };
            let y = if let Some(t) = top {
                bor.top + t + margin.top
            } else if let Some(b) = bottom {
                bor.top + inner_h - b - margin.bottom - nh
            } else {
                origin_y + margin.top
            };
            node.children[i].layout = Layout { x, y, width: nw, height: nh };
            (nw, nh)
        };
        let _ = (cw, ch);
        layout_children(&mut node.children[i], Some(content_w), dir);
    }
}

/// Apply `position` insets as a visual offset for a relatively
/// positioned node (left wins over right, top over bottom).
fn apply_relative_offset(node: &mut Node, basis_w: Option<f32>, basis_h: Option<f32>, parent_dir: Direction) {
    if node.style.position_type != PositionType::Relative {
        return;
    }
    let dir = resolve_direction(&node.style, parent_dir);
    let pos = &node.style.position;
    if let Some(l) = pos.left_value(dir).resolve(basis_w) {
        node.layout.x += l;
    } else if let Some(r) = pos.right_value(dir).resolve(basis_w) {
        node.layout.x -= r;
    }
    if let Some(t) = pos.top_value().resolve(basis_h) {
        node.layout.y += t;
    } else if let Some(b) = pos.bottom_value().resolve(basis_h) {
        node.layout.y -= b;
    }
}

/// Compute layout for the whole tree — the mirror of
/// `YGNodeCalculateLayout` (@0x3fa68, tail-calling
/// `facebook::yoga::calculateLayout` @0x37208).
///
/// `available_width` / `available_height` are the space offered to the
/// root; pass `f32::NAN` for an undefined dimension (the original's
/// `YGUndefined` convention). A root with an explicit style size uses
/// it; a root with an auto size and a definite available size fills the
/// available size; otherwise the root shrinks to its content.
pub fn calculate_layout(root: &mut Node, available_width: f32, available_height: f32) {
    let avail_w = if available_width.is_nan() { None } else { Some(available_width) };
    let avail_h = if available_height.is_nan() { None } else { Some(available_height) };
    let dir = resolve_direction(&root.style, Direction::Ltr);
    if root.style.display == Display::None {
        root.layout = Layout::default();
        return;
    }
    let pad = root.style.padding.resolve(avail_w, dir);
    let bor = root.style.border.sides();
    let extra_w = pad.horizontal() + bor.horizontal();
    let extra_h = pad.vertical() + bor.vertical();
    let explicit_w = root.style.width.resolve(avail_w).map(|v| to_border_box(&root.style, v, extra_w));
    let explicit_h = root.style.height.resolve(avail_h).map(|v| to_border_box(&root.style, v, extra_h));
    let (mut w, mut h) = match (explicit_w.or(avail_w), explicit_h.or(avail_h)) {
        (Some(w), Some(h)) => (w, h),
        (ew, eh) => {
            let (mw, mh) = measure(root, avail_w, avail_h, Direction::Ltr);
            (ew.unwrap_or(mw), eh.unwrap_or(mh))
        }
    };
    if let Some(ratio) = root.style.aspect_ratio {
        if ratio > 0.0 && explicit_w.is_none() && explicit_h.is_some() {
            w = h * ratio;
        } else if ratio > 0.0 && explicit_h.is_none() && explicit_w.is_some() {
            h = w / ratio;
        }
    }
    w = clamp(w, root.style.min_width.resolve(avail_w), root.style.max_width.resolve(avail_w));
    h = clamp(h, root.style.min_height.resolve(avail_h), root.style.max_height.resolve(avail_h));
    root.layout = Layout { x: 0.0, y: 0.0, width: w, height: h };
    layout_children(root, avail_w, Direction::Ltr);
}
