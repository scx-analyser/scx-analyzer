# Final report (CS-477, D9)

Integrated two-column research paper. The chapters in `docs/report/0*.md` stay as
detailed technical documentation; this paper is the submitted report.

```
report.tex          main file (preamble, title, section includes)
sections/*.tex      one file per section; figures are inline TikZ
refs.bib            bibliography (verification status in the header comment)
claim-audit.md      claim-to-evidence audit for every number and technical claim
report.pdf          compiled output
```

## Build

Any TeX Live 2022+ (or MiKTeX) with `tikz`, `booktabs`, `tabularx`, `enumitem`,
`caption`, `microtype` and the PSNFSS fonts:

```sh
cd docs/report/paper
latexmk -pdf report.tex          # or: pdflatex report; bibtex report; pdflatex report; pdflatex report
```

Without a TeX installation, [Tectonic](https://tectonic-typesetting.github.io/)
builds it in one step and fetches packages on demand:

```sh
tectonic report.tex
```

Check after building: 6-8 pages including references, no `??` citations or
references in the log (`grep -n "undefined" report.log`), no overfull boxes wider
than a few points (`grep -n "Overfull" report.log`).

## Sources of numbers

Every number comes from committed canonical artifacts, never from the slides or
older chapter snapshots. See `claim-audit.md`. Main sources:
`docs/report/04-results.md` (generated, canonical), `validation/scoring/inputs/family-execution-b684a3b.json`,
`validation/evaluation/{coverage,mutation-results,cross-version}.json`,
`catalog/invariants/I{1,2,3}.yaml`, `catalog/ground_truth.csv`,
`extractor/out/v7.1.callgraph.json` and `validation/scoring/inputs/outcomes.jsonl`.
