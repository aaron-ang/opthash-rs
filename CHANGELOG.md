# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.14.0](https://github.com/aaron-ang/opthash-rs/compare/v0.13.0...v0.14.0) - 2026-12-16

### Added

- *(funnel)* redraw probe seeds, whole-group buckets, one placement walk ([#202](https://github.com/aaron-ang/opthash-rs/pull/202))
- *(elastic)* permutation probes, no probe cap, no settled gate ([#201](https://github.com/aaron-ang/opthash-rs/pull/201))
- *(python)* order sets with <, <=, > and >=
- *(python)* [**breaking**] show contents in map and set repr
- *(python)* add mapping to map views
- *(bench)* [**breaking**] measure CPU cycles instead of wall time

### Fixed

- *(python)* cache the interpreter version in a std OnceLock
- *(python)* stop update at an added dict entry before Python 3.13
- *(python)* build intersection_update on the limited API
- *(python)* [**breaking**] read a dict subclass as dict.update does
- *(python)* lock a dict or set operand with the receiver
- *(python)* [**breaking**] read a set subclass operand as set does
- *(python)* wait for a collection another thread is using
- *(python)* [**breaking**] run key __eq__ outside the borrow, in dict's order
- *(python)* compare map values outside the borrow in ==
- *(python)* hash keys before borrowing the map, and honor pop(key, None)
- *(python)* [**breaking**] make map views and iterators behave like dict's

### Other

- codebase sweep, part 2 — reshape non-test code ([#200](https://github.com/aaron-ang/opthash-rs/pull/200))
- codebase sweep — prune duplicated docs, share test scaffolding ([#199](https://github.com/aaron-ang/opthash-rs/pull/199))
- *(funnel)* move backend code into child modules
- *(elastic)* move backend code into child modules
- split Elastic and Funnel support code into child modules
- share duplicated backend, Python binding, and test code

## [0.13.0](https://github.com/aaron-ang/opthash-rs/compare/v0.12.1...v0.13.0) - 2026-11-29

### Fixed

- keep the map consistent when a drain or removal scan is leaked or unwinds ([#194](https://github.com/aaron-ang/opthash-rs/pull/194))
- keep live keys reachable when a filter refresh unwinds ([#192](https://github.com/aaron-ang/opthash-rs/pull/192))

### Other

- [**breaking**] cut Elastic and Funnel instructions on lookup, insert and removal, and derive Elastic probe words by double hashing ([#191](https://github.com/aaron-ang/opthash-rs/pull/191))
- *(funnel)* [**breaking**] cut lookup and insert instructions and prepare a probe with one folded multiply ([#190](https://github.com/aaron-ang/opthash-rs/pull/190))
- *(funnel)* derive an ordinary level's first probe word with one multiply ([#187](https://github.com/aaron-ang/opthash-rs/pull/187))
- *(funnel)* answer lookups from the first fingerprint match ([#186](https://github.com/aaron-ang/opthash-rs/pull/186))
- *(deps)* update rust crate hashbrown to v0.17.2 ([#195](https://github.com/aaron-ang/opthash-rs/pull/195))
- *(deps)* update rust crate criterion to v6.1.0 ([#193](https://github.com/aaron-ang/opthash-rs/pull/193))
- use one initial capacity and document the prefetch constants ([#189](https://github.com/aaron-ang/opthash-rs/pull/189))
- prefetch placements ahead during large rebuilds ([#185](https://github.com/aaron-ang/opthash-rs/pull/185))
- Use plain Renovate schedule and grouping

## [0.12.1](https://github.com/aaron-ang/opthash-rs/compare/v0.12.0...v0.12.1) - 2026-11-06

### Added

- *(bench)* add high_load sweep vs a hashbrown-calibrated greedy control ([#172](https://github.com/aaron-ang/opthash-rs/pull/172))

### Other

- *(funnel)* skip unrecorded levels on lookups ([#178](https://github.com/aaron-ang/opthash-rs/pull/178))
- *(funnel)* load the padded tail group whole in occupied scans ([#177](https://github.com/aaron-ang/opthash-rs/pull/177))
- *(funnel)* walk get and contains with a read-only lookup kernel ([#176](https://github.com/aaron-ang/opthash-rs/pull/176))
- *(funnel)* outline full-scan and recovery fallbacks as cold ([#175](https://github.com/aaron-ang/opthash-rs/pull/175))
- *(elastic)* record three filter bits per key ([#174](https://github.com/aaron-ang/opthash-rs/pull/174))
- *(deps)* let Renovate bump pre-commit hooks
- *(build)* pick the control-group cfg with one match
- *(deps)* switch from Dependabot to Renovate

## [0.12.0](https://github.com/aaron-ang/opthash-rs/compare/v0.11.1...v0.12.0) - 2026-10-26

### Added

- close std API parity gaps (Debug, entries, must_use, deprecations) ([#157](https://github.com/aaron-ang/opthash-rs/pull/157))
- expose generic map and set shells in public hash_map/hash_set modules ([#156](https://github.com/aaron-ang/opthash-rs/pull/156))

### Fixed

- panic-safe resize, bounded placement recovery, smallest funnel sizing ([#163](https://github.com/aaron-ang/opthash-rs/pull/163))
- make the elastic slot limit check meaningful on 32-bit targets ([#160](https://github.com/aaron-ang/opthash-rs/pull/160))

### Other

- *(deps)* bump codspeed-criterion-compat from 4 to 6 ([#166](https://github.com/aaron-ang/opthash-rs/pull/166))
- *(deps)* bump pyo3 from 0.29 to 0.30 ([#165](https://github.com/aaron-ang/opthash-rs/pull/165))
- bump GitHub Actions, refresh lockfiles, add Dependabot ([#164](https://github.com/aaron-ang/opthash-rs/pull/164))
- drop the pinned version from the README no_std snippet ([#162](https://github.com/aaron-ang/opthash-rs/pull/162))
- [**breaking**] std-shaped iterators, generic set ExtractIf, remove as_f64 ([#158](https://github.com/aaron-ang/opthash-rs/pull/158))
- [**breaking**] mark public enums and EpochSnapshot non_exhaustive ([#155](https://github.com/aaron-ang/opthash-rs/pull/155))
- enforce unsafe contracts and document every unsafe block ([#154](https://github.com/aaron-ang/opthash-rs/pull/154))
- pin release-plz tag format to v{{ version }} ([#152](https://github.com/aaron-ang/opthash-rs/pull/152))

## [0.11.1](https://github.com/aaron-ang/opthash-rs/compare/opthash-v0.11.0...opthash-v0.11.1) - 2026-10-23

### Fixed

- *(python)* propagate errors raised by a key's __eq__ ([#151](https://github.com/aaron-ang/opthash-rs/pull/151))
- *(python)* fix aliasing, iterator invalidation, and swallowed errors in in-place ops ([#146](https://github.com/aaron-ang/opthash-rs/pull/146))

### Other

- build wheels only for binding changes, cross-check targets, tidy build config ([#149](https://github.com/aaron-ang/opthash-rs/pull/149))
- scan slots by control group and keep dropping after a panicking Drop ([#148](https://github.com/aaron-ang/opthash-rs/pull/148))
- share one resize path and drop `S: Clone` from `try_reserve` ([#147](https://github.com/aaron-ang/opthash-rs/pull/147))
- lean pass — prune redundant code, comments, and docs ([#144](https://github.com/aaron-ang/opthash-rs/pull/144))
- cut Miri runtime with nextest and a const probe-schedule table ([#143](https://github.com/aaron-ang/opthash-rs/pull/143))
- prune self-explanatory and stale comments ([#142](https://github.com/aaron-ang/opthash-rs/pull/142))
- align file layout with module hierarchy ([#141](https://github.com/aaron-ang/opthash-rs/pull/141))
- streamline Elastic metadata and Funnel traversal ([#140](https://github.com/aaron-ang/opthash-rs/pull/140))
- measure every map at its full insert budget; shrink mode for the memory example ([#139](https://github.com/aaron-ang/opthash-rs/pull/139))
- *(elastic)* keep the geometry plan on the stack
- add a memory footprint harness
- remove unused lint warnings from Cargo.toml

## [0.11.0](https://github.com/aaron-ang/opthash-rs/compare/v0.10.4...v0.11.0) - 2026-09-07

### Other

- [**breaking**] leave CHANGELOG.md to release-plz
- share SIMD lane-mask and fingerprint-load helpers
- share one floor_div_pow2 between reserve and geometry
- drop unused survivor count from epoch transitions
- wrap reserve failures in TryBuildError::Reserve
- replace ControlByte trait with free control-byte predicates
- share the delete tail and the level drain between callers
- walk Elastic phi routes through one shared visitor
- start the Funnel special-array walks from const counter bases
- carry only the placement outcome out of Elastic slot selection
- share the membership tail layout and word helpers between backends
- check the scalar oracles' lookup and occupancy views against both backends
- group the control-scan backends into cfg-selected simd modules
- define GROUP_SIZE directly and derive level_count from ceil_log2
- reuse geometry::floor_div_pow2 and name the paper budget max_insertions
- share the fixed-seed distribution checks between probe oracles
- fold the Funnel domain check into funnel_plan
- share RANGE_WORD_CAP through exact::probe and drop Elastic hash_key
- clone Funnel storage through ArenaSlots::clone_region_from
- build every ElasticTable constructor through try_from_geometry
- return the Elastic membership region from the arena allocator
- drop the unused f64 reserve constructor on ElasticTable
- define the Elastic insertion case once in exact::geometry
- share the membership refresh-threshold test between backends
- share backend test fixtures through common::test_support
- *(python)* share pyclass state and bump helpers between map and set
- *(python)* [**breaking**] stop exporting iterator and view helper classes
- *(python)* inline single-use wrappers and merge map __or__ bodies
- *(python)* share one constructor across iterator classes
- *(python)* route set mutation through one bump helper
- *(python)* hash probe key once on setdefault miss
- emit the map scan iterators' size impls from one macro
- consolidate the HashSet shell around two local macros
- pack the epoch transition from the enum discriminant
- chain map constructors and entry helpers through one general form
- make TableBackend::insert required and drop OccupiedEntry marker
- generate the key/value projection iterators from one macro
- fold the post-delete settle and trim the probe-walk docs
- cut wasted probing and filter work in both maps ([#135](https://github.com/aaron-ang/opthash-rs/pull/135))
- add Spanish README ([#133](https://github.com/aaron-ang/opthash-rs/pull/133))

## [0.10.4](https://github.com/aaron-ang/opthash-rs/compare/v0.10.3...v0.10.4) - 2026-07-26

### Added

- make paper-exact hashing the default ([#115](https://github.com/aaron-ang/opthash-rs/pull/115))

### Fixed

- update exclude paths in Cargo.toml

### Other

- cut wasted probing on both maps ([#132](https://github.com/aaron-ang/opthash-rs/pull/132))
- pack Elastic probe counters ([#131](https://github.com/aaron-ang/opthash-rs/pull/131))
- reduce Funnel probe preparation cost
- accelerate elastic and funnel map operations ([#130](https://github.com/aaron-ang/opthash-rs/pull/130))
- update README to clarify opthash features and usage
- streamline exact probes and Elastic membership ([#129](https://github.com/aaron-ang/opthash-rs/pull/129))
- *(x86)* retain sixteen-lane control groups for AVX-512 ([#128](https://github.com/aaron-ang/opthash-rs/pull/128))
- explain hashing algorithms in more detail
- preserve paper fidelity in hot paths ([#127](https://github.com/aaron-ang/opthash-rs/pull/127))
- streamline paper-faithful hot paths ([#121](https://github.com/aaron-ang/opthash-rs/pull/121))
- qualify exact probe functions ([#120](https://github.com/aaron-ang/opthash-rs/pull/120))
- define exact-default benchmark methodology ([#116](https://github.com/aaron-ang/opthash-rs/pull/116))
- remove benchmark plotting machinery ([#114](https://github.com/aaron-ang/opthash-rs/pull/114))

## [0.10.3](https://github.com/aaron-ang/opthash-rs/compare/v0.10.2...v0.10.3) - 2026-07-05

### Added

- *(simd)* SWAR-8 generic control-scan fallback ([#112](https://github.com/aaron-ang/opthash-rs/pull/112))

### Fixed

- *(tests)* ignore slow tests under Miri ([#102](https://github.com/aaron-ang/opthash-rs/pull/102))
- make funnel fallback choose emptier bucket ([#98](https://github.com/aaron-ang/opthash-rs/pull/98))
- use paper-linear elastic probe budget ([#99](https://github.com/aaron-ang/opthash-rs/pull/99))

### Other

- no_std support, optional foldhash, Cargo/lint hygiene ([#111](https://github.com/aaron-ang/opthash-rs/pull/111))
- *(funnel)* assert clear/reinsert invariants, not special-array placement ([#109](https://github.com/aaron-ang/opthash-rs/pull/109))
- *(bench,docs)* drop redundant bench, relocate helpers, tidy README ([#107](https://github.com/aaron-ang/opthash-rs/pull/107))
- cut hot-path instructions in elastic insert and funnel remove ([#108](https://github.com/aaron-ang/opthash-rs/pull/108))
- deterministic hasher + drop redundant crate:: qualification ([#106](https://github.com/aaron-ang/opthash-rs/pull/106))
- deepen backend seams and shared internals ([#105](https://github.com/aaron-ang/opthash-rs/pull/105))
- consolidate backend code-gen mechanisms and contracts ([#104](https://github.com/aaron-ang/opthash-rs/pull/104))
- hash table backend architecture ([#103](https://github.com/aaron-ang/opthash-rs/pull/103))
- *(funnel)* exact paper bucket counts on cold levels ([#101](https://github.com/aaron-ang/opthash-rs/pull/101))
- fix flaky Miri (limited_group_budget) + steady-state delete_heavy bench ([#100](https://github.com/aaron-ang/opthash-rs/pull/100))
- *(deps)* bump pyo3 from 0.28.3 to 0.29.0 in the cargo group across 1 directory ([#95](https://github.com/aaron-ang/opthash-rs/pull/95))

## [0.10.2](https://github.com/aaron-ang/opthash-rs/compare/v0.10.1...v0.10.2) - 2026-06-09

### Added

- optimize funnel throughput paths ([#91](https://github.com/aaron-ang/opthash-rs/pull/91))
- add nightly AVX-512 SIMD groups ([#77](https://github.com/aaron-ang/opthash-rs/pull/77))

### Other

- *(elastic)* amortized defrag + raise default reserve to 0.45 ([#92](https://github.com/aaron-ang/opthash-rs/pull/92))
- *(map)* deepen RawTable lookup helpers ([#87](https://github.com/aaron-ang/opthash-rs/pull/87))
- *(funnel)* centralize region removal ([#89](https://github.com/aaron-ang/opthash-rs/pull/89))
- *(elastic)* package geometry setup ([#86](https://github.com/aaron-ang/opthash-rs/pull/86))
- *(arena)* unify arena lifecycle guards ([#88](https://github.com/aaron-ang/opthash-rs/pull/88))
- *(python)* centralize adapter policies ([#90](https://github.com/aaron-ang/opthash-rs/pull/90))
- *(arena)* extract LayoutCursor for region offset stamping ([#81](https://github.com/aaron-ang/opthash-rs/pull/81))
- name backend type aliases consistently at definition ([#83](https://github.com/aaron-ang/opthash-rs/pull/83))
- flatten EntryView into a concrete OccupiedError ([#82](https://github.com/aaron-ang/opthash-rs/pull/82))
- drive backend white-box tests through the public shell ([#80](https://github.com/aaron-ang/opthash-rs/pull/80))
- *(funnel)* fold arena builders into FunnelGeometry methods ([#79](https://github.com/aaron-ang/opthash-rs/pull/79))
- deepen RawTable resize + scan seams ([#78](https://github.com/aaron-ang/opthash-rs/pull/78))
- replace raw pointers with MaybeUninit in arena and funnel modules

## [0.10.1](https://github.com/aaron-ang/opthash-rs/compare/v0.10.0...v0.10.1) - 2026-05-31

### Added

- add max_probe_groups to elastic Level to restore query bound

### Fixed

- update default reserve fraction to improve allocation efficiency

### Other

- replot bench assets
- change salt type from u64 to u32 in Level structs
- update benchmark commands to use 'uv run' for consistency
- optimize funnel bucket level access with unsafe indexing to eliminate bounds checks
- split benches from speedup.rs
- inline funnel higher level probe
- set shell over map primitives ([#74](https://github.com/aaron-ang/opthash-rs/pull/74))
- remove tail latency benchmarking and associated plotting scripts
- Generic HashMap shell over a RawTable trait + Elastic/Funnel hash sets ([#72](https://github.com/aaron-ang/opthash-rs/pull/72))
- Refactor shared slot iterators ([#71](https://github.com/aaron-ang/opthash-rs/pull/71))
- update README to clarify probing methods for ElasticHashMap and FunnelHashMap
- hashbrown-style iter primitives (IterRange, SlotHandle, ScanCursor) ([#70](https://github.com/aaron-ang/opthash-rs/pull/70))
- drop &Arena arg from ArenaSlots + descriptor cleanup ([#69](https://github.com/aaron-ang/opthash-rs/pull/69))
- single-arena descriptors + ArenaSlots trait ([#68](https://github.com/aaron-ang/opthash-rs/pull/68))
- Equivalent trait, FreeSlot, IterPhase, common cleanup ([#67](https://github.com/aaron-ang/opthash-rs/pull/67))
- *(funnel)* skip special-array dedup on clean probe chain ([#66](https://github.com/aaron-ang/opthash-rs/pull/66))
- *(scripts)* swap to process-local noise mitigations ([#63](https://github.com/aaron-ang/opthash-rs/pull/63))

## [0.10.0](https://github.com/aaron-ang/opthash-rs/compare/v0.9.0...v0.10.0) - 2026-05-25

### Other

- [**breaking**] drop ElasticOptions / FunnelOptions in favor of ad-hoc ctors ([#61](https://github.com/aaron-ang/opthash-rs/pull/61))
- broaden clippy scope; switch release-plz to PAT ([#60](https://github.com/aaron-ang/opthash-rs/pull/60))

## [0.9.0](https://github.com/aaron-ang/opthash-rs/compare/v0.8.0...v0.9.0) - 2026-05-25

### Fixed

- *(funnel)* floor special_capacity to keep A_{α+1} non-empty ([#52](https://github.com/aaron-ang/opthash-rs/pull/52))

### Other

- [**breaking**] hide probe_scale + primary_probe_limit from public Options ([#59](https://github.com/aaron-ang/opthash-rs/pull/59))
- *(probe)* unify elastic on shared TriangularProbe helper ([#58](https://github.com/aaron-ang/opthash-rs/pull/58))
- remove unnecessary Clone and Copy derives from various structs ([#57](https://github.com/aaron-ang/opthash-rs/pull/57))
- *(funnel)* extract ProbeSeq + drop resize_if_needed on extract_if drop ([#56](https://github.com/aaron-ang/opthash-rs/pull/56))
- trim data layout; compute probe budget on demand ([#55](https://github.com/aaron-ang/opthash-rs/pull/55))
- drop unused metadata + ineffective prefetches; bench tooling ([#53](https://github.com/aaron-ang/opthash-rs/pull/53))

## [0.8.0](https://github.com/aaron-ang/opthash-rs/compare/v0.7.0...v0.8.0) - 2026-05-24

### Added

- *(api)* impl Clone + clone_from for ElasticHashMap and FunnelHashMap ([#46](https://github.com/aaron-ang/opthash-rs/pull/46))
- *(parity)* hashbrown parity tests + std-style API + Miri CI ([#37](https://github.com/aaron-ang/opthash-rs/pull/37))

### Fixed

- *(funnel)* route insert overflow through bucket levels per paper §5 ([#47](https://github.com/aaron-ang/opthash-rs/pull/47))

### Other

- add rust-cache to pre-commit, migrate codspeed off raw actions/cache ([#51](https://github.com/aaron-ang/opthash-rs/pull/51))
- add MSRV + rust-test matrix; slim bench docs ([#49](https://github.com/aaron-ang/opthash-rs/pull/49))
- add release-plz, decouple python release workflow ([#48](https://github.com/aaron-ang/opthash-rs/pull/48))
- *(simd)* fix import cfg gate
- *(funnel)* skip free-slot SIMD scan when insert candidate exists ([#45](https://github.com/aaron-ang/opthash-rs/pull/45))
- *(scan)* cursor API + bulk-walk helper ([#34](https://github.com/aaron-ang/opthash-rs/pull/34))
- split latency into mean_latency + tail_latency ([#43](https://github.com/aaron-ang/opthash-rs/pull/43))
- stage jobs + cap matrix parallelism ([#42](https://github.com/aaron-ang/opthash-rs/pull/42))
- *(bench)* drop iai-callgrind in favor of CodSpeed callgrind sim
- Add CodSpeed continuous performance benchmarking ([#36](https://github.com/aaron-ang/opthash-rs/pull/36))
- *(python)* iter lazy take + bulk-drop clear + int eq fast path ([#35](https://github.com/aaron-ang/opthash-rs/pull/35))
- *(funnel,elastic)* paper-audit pass + cold-path opts
- *(pyproject)* move test extras to dependency-groups
- *(resize)* drain via SIMD scan, skip intermediate Vec
