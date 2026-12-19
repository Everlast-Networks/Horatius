# Horatius ML Gen1

Alpha.19 embeds the supplied `horatius-ml-gen1.json` at compilation. Its coefficients are unchanged from the operator's export. A missing model stops the build; the release unit test checks its expected SHA-256 digest.

Source: Athanasios Lagopoulos and Grigorios Tsoumakas, Aristotle University of Thessaloniki, *Web robot detection - Server logs* (2019), [Zenodo](https://doi.org/10.5281/zenodo.3477932), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The project fitted a new logistic model to nine proportions derived from the labelled data. No original session records are included. No endorsement is implied.

Default and Learn load the embedded model unless a candidate path is explicitly configured; Disable skips it. The model estimates possible web automation, not AI identity. Its uncalibrated scores cannot authorise restrictions.

See `docs/INFERENCE-ML-GEN1.md` and `research/open-data/gen1/report.json` for performance, provenance and limitations.
