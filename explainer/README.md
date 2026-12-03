# VideoLevel lattice-ZK explainer website

An interactive, chapter-by-chapter walkthrough of how VideoLevel hides a
post-quantum, lattice-based zero-knowledge proof inside an H.264 video. It
starts with frames and carriers, explains lattices, polynomial rings, SIS and
LWE from scratch, then builds the BDLOP commitment, the opening proof with
aborts, the video statement, the registry, sessions, and the full embed and
verify flow. It ends with measured results, limits, a comparison with the
earlier Groth16 design, a reading list, the benchmark and test suite in plain
numbers, and a questions-and-answers chapter. It is written for readers with no
background in post-quantum cryptography or lattices. Every chapter is available
in English and Vietnamese.

The site is plain HTML, CSS and JavaScript ES modules. It has no build step,
no npm packages and no CDN, so it works offline.

## Open it

Run this from `VideoLevel/` (any Python 3):

```
py -m http.server 8000 -d explainer
```

Then open <http://localhost:8000/>. The page needs `http://`. Browsers block
ES module imports from `file://`.

Navigation:

- Sidebar or arrow keys: move between chapters.
- `#ch-9`: deep link to a chapter.
- `#glossary-<term>`: deep link to a glossary entry.
- Dotted words: hover them to see the glossary definition.
- Theme button: switch between light and dark theme.
- Language button (EN / VI): switch between English and Vietnamese. The choice
  is saved and the page reloads. `?lang=vi` in the URL also selects it.
  Citations, file paths, result-table headers and test descriptions stay in
  English.

## Chapters

| Part | Chapters |
|---|---|
| Overview | 0 The big picture |
| I. Video as bits | 1 From pixels to H.264 · 2 Carriers · 3 Blind sync and chunks |
| II. Background: post-quantum math (optional) | 4 Why post-quantum · 5 Lattices · 6 Polynomial rings · 7 SIS and LWE |
| III. The lattice proof | 8 Our proof, step by step · 9 BDLOP commitment · 10 Opening proof with aborts · 11 Parameters and security |
| IV. Binding to the video | 12 The statement · 13 Registry and ML-DSA · 14 Sessions and replay · 15 Embed and verify |
| V. Results and limits | 16 Measured results · 17 Attacks and limits · 18 Groth16 vs lattice · 19 Further reading · 20 Glossary |
| VI. Benchmark and testing | 21 Benchmark in plain numbers · 22 How it is tested |
| VII. Questions and answers | 23 Questions and answers |

Chapter 19 is a graded reading list (intro, core, deep) with papers, standards
and books for each topic.

## Where the numbers come from

Each widget has a badge that says where its numbers come from.

| Badge | Meaning |
|---|---|
| live crypto | Computed in your browser by `js/lib/lattice.js`, a port of `src/lattice_zk/` that reproduces the Python known-answer tests byte for byte |
| measured | Measured by the project's Python benchmarks (`benchmark/results/v3/`), exported by `tools/export_data.py` |
| teaching model | Toy numbers that show the idea, not the sizes or code paths the system uses |
| stand-in | Placeholder value, not produced by the real system |
| earlier project | Measured in the earlier Groth16 project, not in this repository |
| cited | Taken from a published paper or standard |

The browser library covers SHA-256, SHA3-256 and SHAKE-256 (`js/lib/hash.js`),
the ring R_q = Z_q[X]/(X^N+1), the BDLOP key expansion and commitment, and the
Fiat–Shamir-with-aborts opening proof (prove and verify) for the `TOY` and
`bdlop-open-128-v1/v2/v3` parameter sets. The production set is v3. The
chapters that make proofs use v3 by default and offer the toy set for speed.

The video sweep was run twice. The production v3 sweep (24 cases: 23 verified,
1 did not fit its video) is shown first in chapters 16 and 21. The first sweep
used v1 and is kept for comparison; chapters that show v1 numbers say so.

## Check it

From `VideoLevel/`:

```
node explainer/tests/run_tests.mjs       # browser library vs Python KATs (Node 18+)
node explainer/tests/check_pages.mjs     # every chapter in headless Chrome/Edge (Node 22+)
```

`run_tests.mjs` checks the browser library against
`research/bdlop_params/kat_v*.json`: parameter id, key digest, commitment
digest, opening-proof digest and attempt count. By default it checks TOY and
v3. Set `FULL=1` to also check v1 and v2.

`check_pages.mjs` opens every chapter in a headless browser. It reports:

- console errors and warnings
- exceptions and failed requests
- a chapter that fails to load
- the text `undefined`, `NaN`, `null` or `[object Object]` in the page

Extra options:

- Append chapter numbers to check only those chapters: `check_pages.mjs 9 10`.
- `SHOTS=<dir>`: save full-page screenshots.
- `THEME=dark`: check the dark theme.
- `UI_LANG=vi`: check the Vietnamese pages.
- `CLICK=1`: also press every button and move every select and slider.
- `CHROME=<path>`: use a specific browser executable.

## Regenerate the data

`explainer/data/results.js` is produced by:

```
python explainer/tools/export_data.py
```

It reads only files that are checked into the repository:

- `benchmark/results/v3/`: the v3 evaluation (`SUMMARY.md` tables, `e2e_*.json`,
  `capacity_*.json`, `crypto_bench.json`, `baselines.json`, `lay_metrics.json`,
  `ml_eval.json`, `attack_suite.json`, `groth16_rerun.json`, `unit_tests.junit.xml`).
- `research/bdlop_params/*.estimate.json` and `lattice_estimator_crosscheck_v3.json`:
  core-SVP estimates and the independent lattice-estimator cross-check.
- `benchmark/results/cnn_v1/`: CNN steganalysis from v1, labelled as not re-run.
- `explainer/img/frames/manifest.json`: cover, stego and difference frames
  (made by `explainer/tools/export_frames.py`).
- `benchmark/results/robust/robust_transcode_20261026_fp2.json`: robust mode
  under transcoding.
- `scripts/repro.py` and `src/runtest/`: the unit-test inventory.

## Layout

```
explainer/
  index.html            page shell (sidebar, top bar, chapter area)
  css/style.css         light/dark themes, all components
  js/main.js            router (#ch-N, #glossary), progress, theme, keyboard
  js/glossary.js        all glossary terms (linked from chapters with [[term]])
  js/chapters/          one module per chapter: export default { render(root) }
  js/lib/ui.js          DOM helpers, tables, bars, widgets, badges
  js/lib/i18n.js        language choice and t(en, vi) for every visible string
  js/lib/hash.js        SHA-256, SHA3-256, SHAKE-256, byte helpers
  js/lib/lattice.js     parameter sets, ring arithmetic, BDLOP, opening proof
  data/results.js       exported measured data (ES module)
  tools/export_data.py  data exporter
  tests/                run_tests.mjs (KAT cross-checks), check_pages.mjs (headless page check)
```

## Caveats

- The browser code is a teaching port. It is not constant time and must not be
  used to handle real secrets.
- The system itself is an unaudited research prototype. Chapter 17 lists its
  known limits.
