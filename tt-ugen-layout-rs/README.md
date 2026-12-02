# tt-ugen-layout-rs

A pure-Rust, zero-dependency port of the layout-model core of
**`libtt_ugen_layout.so`** (440,672 bytes, arm64) from the SnapTube APK —
the native library ByteDance's UGen ad-template engine uses to lay out
dynamic (Pangle/TT) ad templates.

**Verification status: UNVERIFIED — awaiting CI.** The tests under
`tests/` are written but, per project rule (no local builds), they have
not been run locally; they are executed by GitHub Actions. No test
result is claimed here.

Reverse-engineered by static analysis only (readelf/nm/strings,
Capstone spot disassembly, a minimal dex parser) — nothing was executed
and nothing was downloaded.

---

## 1. Headline finding: the "UGen layout engine" is Facebook Yoga

Despite the file name, the library contains **no UGen-specific layout
code and no JSON/template parsing at all**. It is **Facebook Yoga**
(the flexbox engine, `facebook::yoga` C++ namespace throughout) vendored
by ByteDance under the Java package `com.bytedance.adsdk.ugeno.yoga`.
The UGen template layer that *builds* node trees lives on the Java side
(obfuscated `com.bytedance.adsdk.ugeno.*` classes in classes.dex); this
`.so` only receives a node tree through JNI and computes frames.

Evidence: 464 defined dynamic functions, of which the overwhelming
majority are `facebook::yoga::*` (C++ core), `YG*` (C API), Yoga's
`vanillajni` JNI glue, and libc++ runtime support. The `.rodata` string
set contains Yoga enum names, Yoga assertion messages ("Measure
function returned an invalid dimension to Yoga: …", "Cannot add child:
Nodes with measure functions cannot have children."), and the JNI class
name `com/bytedance/adsdk/ugeno/yoga/YogaNative` — and **zero** JSON
keys, template keys, or UGen attribute names. A search of the APK's
`assets/` found no UGen template/JSON assets either.

## 2. ELF census

| | |
|---|---|
| File | `apk/lib/arm64-v8a/libtt_ugen_layout.so` (an `armeabi-v7a` build also ships) |
| Size | 440,672 bytes |
| Type | ELF64 AArch64 DYN, **stripped** |
| BuildID | `0b79305d4f4aecc6960a8cd57aeca75b4e80efbf` |
| SONAME | `libtt_ugen_layout.so` (same as the file name) |
| NEEDED | `liblog.so`, `libm.so`, `libdl.so`, `libc.so` — everything else statically linked |
| Toolchain (.comment) | Android clang 17.0.2 (r487747d, +pgo +bolt +lto), Linker LLD 17.0.2; `.note.android.ident` = r26b, API 10909125 |
| Sections | `.text` @0x2de70 (224,032 B), `.rodata` @0x1a948 (22,724 B), `.dynsym` 760 entries |
| Dynamic symbols | 760 total; **464 defined functions**, 155 of them the `YG*` C API; the rest are imports (libc/libm/pthread/`__android_log_print`) |

Version fingerprints in the binary (features that only exist in
modern Yoga): `YGNodeStyleSetBoxSizing`, `YGNodeStyleSetGap` /
`…GapPercent` + `YGGutterToString`, `YGDisplay` value `contents`,
`YGConfigSetErrata` + errata strings `absolute-percent-against-inner-size`,
`absolute-position-without-insets-excludes-padding`, `stretch-flex-basis`,
`web-flex-basis`, `classic`, and `SizingMode` in the C++ signatures
(`calculateLayoutInternal(..., SizingMode, ...)`) — i.e. a Yoga 3.x-era
snapshot. No explicit version string is present in the binary.

### Key exports (arm64 virtual addresses)

C API (155 `YG*` functions, all exported — the full list is grouped in
§4 by the style attribute each one drives):

| Address | Size | Symbol |
|---:|---:|---|
| 0x3d0d0 | 92 | `YGConfigNew` |
| 0x3f338 | 184 | `YGNodeNew` |
| 0x3f3f0 | 180 | `YGNodeNewWithConfig` |
| 0x3f4a4 | 168 | `YGNodeClone` |
| 0x3f74c | 248 | `YGNodeFree` |
| 0x3fa68 | 4 | `YGNodeCalculateLayout` (tail-branch stub) |
| 0x3fae0 | 120 | `YGNodeInsertChild` |
| 0x3fcac | 740 | `YGNodeSetChildren` |
| 0x408dc | 8 | `YGNodeLayoutGetLeft` (+Top/Right/Bottom/Width/Height @0x408e4…) |
| 0x40e00 | 204 | `YGNodeStyleSetFlex` |
| 0x41ea8 | 440 | `YGNodeStyleSetBorder` |
| 0x424a4 | 240 | `YGNodeStyleSetAspectRatio` |
| 0x443cc | 12 | `YGFloatIsUndefined` |

C++ core (`facebook::yoga`):

| Address | Size | Symbol |
|---:|---:|---|
| 0x37208 | 1024 | `facebook::yoga::calculateLayout(Node*, float, float, Direction)` |
| 0x31d6c | 1532 | `facebook::yoga::calculateLayoutInternal(...)` |
| 0x2dec0 | 2872 | `facebook::yoga::layoutAbsoluteChild(...)` |
| 0x2f3f4 | 1948 | `facebook::yoga::layoutAbsoluteDescendants(...)` |
| 0x3b89c | 1008 | `facebook::yoga::Node::processDimensions()` |
| 0x4489c | 120 | `facebook::yoga::vanillajni::registerNatives(...)` |
| 0x4505c | 96 | `JNI_OnLoad` |

**There are no `Java_*` JNI exports.** `JNI_OnLoad` @0x4505c (96 bytes,
disassembled) obtains the JNIEnv and delegates to the `vanillajni`
initialisation path, which registers the natives dynamically with
`registerNatives` against the class named in `.rodata`:
`com/bytedance/adsdk/ugeno/yoga/YogaNative`.

## 3. Java surface (classes.dex)

`com.bytedance.adsdk.ugeno.yoga.YogaNative` declares **97 native
methods**, all named `jni_*JNI` and taking the native node/config
pointer as a leading `long` (signatures in `.rodata` include `(J)V`,
`(JF)V`, `(JIF)V`, `(JI)F`, `(JJI)V`, `(JIZ)V`, `(JF)V`, …). The `.so`'s
`.rodata` contains **96** `jni_*` method-name strings — the same set
**except `jni_YGNodeSetStyleInputsJNI`**, which the dex declares but
which has no name string (and therefore no registration) in this build
of the library: a Java/native version skew worth knowing about.

Supporting classes in the same (unobfuscated) package:

- `YogaNative` — the native method table (below).
- `YogaNodeJNIBase` — the Java node base class with `measure(...)` /
  `baseline(...)` callbacks (the Java ends of `YGNodeSetMeasureFunc` /
  `YGNodeSetBaselineFunc`) and child management (`replaceChild`, …).
  The calculate-layout JNI descriptor found in `.rodata` is
  `(JFF[J[Lcom/bytedance/adsdk/ugeno/yoga/YogaNodeJNIBase;)V` —
  native pointer, available width/height, then the layout-output
  plumbing for the node and its children.
- `YogaLogger` — single method `log(YogaLogLevel, String)`
  (descriptor `(Lcom/bytedance/adsdk/ugeno/yoga/YogaLogLevel;Ljava/lang/String;)V` in `.rodata`).
- `YogaLogLevel` — enum with `fromInt(I)` (descriptor in `.rodata`).

The library is loaded by the string name `tt_ugen_layout`
(`loadLibrary` call site evidence in classes2.dex). The remaining
`com.bytedance.adsdk.ugeno.yoga.*` classes are obfuscated (single-token
names) — they are the Java Yoga node/config wrappers and the UGen
view integration (a `ViewGroup` subclass with `getYogaNode` /
`onLayout` / `onMeasure`).

### The 96 registered JNI natives (from `.rodata`)

Config (8): `jni_YGConfigNewJNI`, `jni_YGConfigFreeJNI`,
`jni_YGConfigGetErrataJNI`, `jni_YGConfigSetErrataJNI`,
`jni_YGConfigSetExperimentalFeatureEnabledJNI`,
`jni_YGConfigSetLoggerJNI`, `jni_YGConfigSetPointScaleFactorJNI`,
`jni_YGConfigSetUseWebDefaultsJNI`.

Node lifecycle/tree (18): `jni_YGNodeCalculateLayoutJNI`,
`jni_YGNodeCloneJNI`, `jni_YGNodeCopyStyleJNI`, `jni_YGNodeFinalizeJNI`,
`jni_YGNodeInsertChildJNI`, `jni_YGNodeIsDirtyJNI`,
`jni_YGNodeIsReferenceBaselineJNI`, `jni_YGNodeMarkDirtyJNI`,
`jni_YGNodeNewJNI`, `jni_YGNodeNewWithConfigJNI`,
`jni_YGNodeRemoveAllChildrenJNI`, `jni_YGNodeRemoveChildJNI`,
`jni_YGNodeResetJNI`, `jni_YGNodeSetAlwaysFormsContainingBlockJNI`,
`jni_YGNodeSetHasBaselineFuncJNI`, `jni_YGNodeSetHasMeasureFuncJNI`,
`jni_YGNodeSetIsReferenceBaselineJNI`, `jni_YGNodeSwapChildJNI`.

Style getters/setters (the remaining 70; 8 + 18 + 70 = 96): one `jni_…JNI` per
`YGNodeStyleGet*` / `YGNodeStyleSet*` C function listed in §4,
including the `…Percent`, `…Auto` variants for
width/height/min/max/flex-basis/position/margin/padding/gap.

## 4. The layout model, as evidenced by the binary

### Enums — ordinals recovered from the `YG*ToString` jump tables

Each `*ToString` function (@0x3d1d4–0x3d504) is a bounds check plus a
jump table of string offsets in `.rodata`; resolving the tables gives
the exact ordinal → name mapping the binary itself uses:

| Enum | Ordinals (from the binary) |
|---|---|
| `YGDirection` | inherit=0, ltr=1, rtl=2 |
| `YGFlexDirection` | column=0, column-reverse=1, row=2, row-reverse=3 |
| `YGJustify` | flex-start=0, center=1, flex-end=2, space-between=3, space-around=4, space-evenly=5 |
| `YGAlign` | auto=0, flex-start=1, center=2, flex-end=3, stretch=4, baseline=5, space-between=6, space-around=7, space-evenly=8 |
| `YGWrap` | no-wrap=0, wrap=1, wrap-reverse=2 |
| `YGPositionType` | static=0, relative=1, absolute=2 |
| `YGDisplay` | flex=0, none=1, contents=2 |
| `YGOverflow` | visible=0, hidden=1, scroll=2 |
| `YGBoxSizing` | border-box=0, content-box=1 |
| `YGUnit` | undefined=0, point=1, percent=2, auto=3 |
| `YGEdge` | left=0, top=1, right=2, bottom=3, start=4, end=5, horizontal=6, vertical=7, all=8 |
| `YGGutter` | column=0, row=1, all=2 |
| `YGDimension` | width=0, height=1 |
| `YGMeasureMode` | undefined=0, exactly=1, at-most=2 |
| `YGNodeType` | default=0, text=1 |

(Out-of-range values return the string `"unknown"` @0x1b35f, seen in
every ToString function's fallback path.)

### Style attributes — one C setter/getter pair each (export evidence)

Every attribute below has a `YGNodeStyleSet*` export (address range
0x40b80–0x433c8) **and** a matching `jni_*JNI` registration:

- **Size:** width, height, min-width, min-height, max-width, max-height
  — each in point, `…Percent`, and (width/height) `…Auto` variants.
- **Flex:** flex-direction, flex-wrap, flex-grow, flex-shrink,
  flex-basis (point / percent / auto), and the `flex` shorthand
  (`YGNodeStyleSetFlex` @0x40e00).
- **Alignment:** justify-content, align-items, align-content,
  align-self.
- **Box edges:** margin (point / percent / auto), padding (point /
  percent), border (**point only** — `YGNodeStyleSetBorder` @0x41ea8
  exists, but there is no percent/auto border setter in the export
  list), position insets (point / percent / auto).
- **Gap:** `YGNodeStyleSetGap` / `…SetGapPercent` per gutter
  (column/row/all).
- **Misc:** direction, position-type, overflow, display, box-sizing,
  aspect-ratio (`YGNodeStyleSetAspectRatio` @0x424a4).
- **Config:** point-scale-factor (pixel-grid rounding), use-web-defaults,
  errata bitmask, experimental features, logger, clone-node callback.

### Layout pass

`YGNodeCalculateLayout` @0x3fa68 is a 4-byte tail branch into the C++
core: `facebook::yoga::calculateLayout` @0x37208 →
`calculateLayoutInternal` @0x31d6c, with dedicated absolute-positioning
passes (`layoutAbsoluteChild` @0x2dec0, `layoutAbsoluteDescendants`
@0x2f3f4). Results are read back through
`YGNodeLayoutGetLeft/Top/Right/Bottom/Width/Height` and the resolved
`…GetMargin/Border/Padding` getters (@0x408dc–0x40af8). Internal helper
names confirm the algorithm's shape: `Node::processDimensions`,
`Node::processFlexBasis`, `boundAxis` / `boundAxisWithinMinAndMax`
(min/max clamping), `calculateBaseline` / `isBaselineLayout`,
`roundValueToPixelGrid` (@0x38acc, driven by the config point-scale
factor), and a measurement cache (`canUseCachedMeasurement`).

## 5. Port scope (this crate)

Implemented, in `src/lib.rs` (pure Rust, `#![forbid(unsafe_code)]`,
zero dependencies):

- **Node tree** (`Node`, `Style`, `Layout`) mirroring `YGNodeRef` and
  the layout getters: frames are (left, top, width, height) relative
  to the parent's border-box origin.
- **All enums above** with the binary's exact ordinals and names
  (`yoga_ordinal()` / `yoga_name()`), and `Value` mirroring `YGUnit`
  (undefined / point / percent / auto).
- **Edge sets** (`Edges`) with the evidenced shorthand precedence:
  physical edge → start/end (direction-mapped) → horizontal/vertical →
  all, as implemented by the original's `Style::compute*Edge`
  functions. Border is point-only, matching the export evidence.
- **Layout pass** (`calculate_layout`, the `YGNodeCalculateLayout`
  mirror; NaN = undefined available size, the `YGUndefined`
  convention):
  - flex row / column and both reverse directions;
  - flex-basis (point/percent/auto), flex-grow distribution,
    flex-shrink distribution (scaled by basis, as in the original);
  - justify-content: flex-start / center / flex-end / space-between /
    space-around / space-evenly;
  - align-items / align-self: flex-start / center / flex-end /
    stretch, and baseline (row containers: items align on the
    largest per-node baseline in the line);
  - flex-wrap: `wrap` / `wrap-reverse` line breaking into multiple
    flex lines, per-line flex grow/shrink and justify-content,
    align-content distribution across lines (flex-start / center /
    flex-end / stretch / space-between / space-around /
    space-evenly), and cross-gap (`row-gap` / `column-gap`) between
    lines. `wrap-reverse` stacks lines from the cross-end side by
    mirroring each item's cross position in the content box;
  - measure callbacks (`Node::set_measure_func` / `Node::measured`,
    mirroring `YGNodeSetMeasureFunc`): a leaf with no in-flow
    children is sized by a closure receiving per-axis
    `MeasureMode`s (undefined / exactly / at-most, the binary's
    `YGMeasureMode` table) and returning a content-box
    `MeasureSize`; the engine enforces the modes on the result
    (exactly takes the offered size, at-most clamps to it);
  - baseline callbacks (`Node::set_baseline_func`, mirroring
    `YGNodeSetBaselineFunc`) and explicit per-node baselines
    (`Node::baseline`), falling back to the node's bottom edge;
  - gap (row/column, point/percent);
  - width/height/min/max in point/percent, min/max clamping
    (`boundAxis` equivalent), aspect-ratio derivation;
  - box-sizing border-box / content-box for explicit sizes;
  - margins/padding (point/percent; percent margins/padding resolve
    against the parent content width, the original's convention),
    borders, padding+border content-box computation;
  - relative positioning offsets from insets;
  - absolute positioning: insets (point/percent, resolved against the
    padding box — cf. the errata string
    `absolute-percent-against-inner-size`), left/top priority,
    right/bottom placement, and both-insets sizing of auto dimensions;
  - `display: none` (zero frame, no space taken);
  - auto (content) sizing of containers from their in-flow children,
    root fills the available size when its own size is auto;
  - the `flex` shorthand (`Style::set_flex`) and per-gutter gap
    setter (`Style::set_gap`), mirroring the C functions;
  - intrinsic leaf sizes (`Node::intrinsic`) as static data in the
    shape a measure callback would supply (a set measure callback
    takes precedence over it).
- **No JSON API.** The native library evidences no JSON surface at
  all, so — per the no-fabrication rule — this port exposes only the
  Rust-native tree API. Any UGen template-JSON → node-tree mapping
  lives in the obfuscated Java layer and was not recovered.

### Explicitly NOT implemented (evidenced in the binary, out of port scope)

- **Reference baselines** (`YGNodeSetIsReferenceBaseline` /
  `jni_YGNodeIsReferenceBaselineJNI`) — baseline alignment itself is
  implemented (see §5), but designating a child subtree as the
  reference-baseline provider for its parent is not; a container's
  baseline is its own explicit/callback baseline, or its bottom
  edge.
- **`display: contents`** flattening — accepted, laid out as `flex`.
- **Auto margins** (`YGNodeStyleSetMarginAuto`) — auto margins resolve
  to 0 in this port.
- **Pixel-grid rounding** (`roundValueToPixelGrid`, config
  point-scale factor) and **layout caching / dirty flags**
  (`YGNodeMarkDirty`, `canUseCachedMeasurement`) — every
  `calculate_layout` recomputes from scratch, unrounded.
- **Config object** (`YGConfig*`: errata bitmask, experimental
  features, use-web-defaults, logger, clone-node callback) — defaults
  are baked in; the errata strings show the original has behavioural
  variants this port does not reproduce.
- **RTL cross-axis mirroring beyond start/end edge resolution**,
  text-node type (`YGNodeType` text), overflow effects (stored only,
  as in the original it does not change frames), and the JNI/Java
  surface itself (this is a Rust API port, not a JNI shim).

## 6. Usage

```rust
use tt_ugen_layout::{calculate_layout, FlexDirection, Node, Style, Value};

let mut style = Style::default();
style.flex_direction = FlexDirection::Row;
style.width = Value::Point(300.0);
style.height = Value::Point(100.0);

let mut root = Node::with_style(style);
root.add_child(Node::sized(50.0, 40.0));
root.add_child(Node::sized(60.0, 40.0));

calculate_layout(&mut root, f32::NAN, f32::NAN);
// root.children[1].layout == Layout { x: 50.0, y: 0.0, width: 60.0, height: 40.0 }
```

## 7. Tests

`tests/layout_tests.rs` contains hand-computed frame expectations for:
row/column stacking, margins, all justify modes exercised
(space-between / center / space-evenly), flex grow, flex shrink, gap,
row-reverse, cross-axis flex-end and stretch, percent width/margin,
padding under border-box, content-box sizing, absolute positioning
(left/top, right/bottom, both-insets), relative offsets,
`display: none`, aspect ratio, max-width clamping, auto root sizing,
auto container content sizing, enum ordinal/name tables, and edge
shorthand precedence.

`tests/wrap_baseline_measure_tests.rs` covers the later additions,
again with hand-computed frames and the arithmetic stated in each
test: wrapping rows/columns spilling to a second line (with and
without gaps), per-line justify under wrap, wrap-reverse line
stacking, align-content space-between / center / stretch, baseline
rows aligned via explicit baselines and via baseline callbacks,
baseline-driven auto height, and measure callbacks (fixed size with
the parent sizing to it, at-most clamping, exactly and undefined
modes, and the `YGMeasureMode` ordinal table).

**Status: UNVERIFIED — awaiting CI** (written, not run locally; see
the banner at the top of this file).
