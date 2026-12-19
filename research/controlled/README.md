# Controlled HTTP observation corpus

This development-only laboratory binds exclusively to `127.0.0.1` on an ephemeral port. It serves inert documents, does not scan external systems, does not access an LLM service and does not modify a firewall. No browser credentials, bodies or cookies are collected. Query strings are discarded. Each trial's loopback address is replaced with the documentation address `192.0.2.1` to permit the normal offline feature parser to operate. Timestamps, HTTP status, request paths and selected HTTP headers are observed values. No transport fingerprints are fabricated.

## Included pilot data

- `starter-corpus/`: 15 measured conventional automation sessions, 13 HTTP requests per session (195 requests). Python urllib and curl are training groups. Python http.client and wget are held-out groups. They are genuine scripted requests, not simulated log entries. The task and environment are narrow and these groups are not an independent deployment test.
- `ai-directed-example/`: one measured 11-request session directed by ChatGPT using curl in the same development environment, with navigation decisions made after inspecting the returned documents. This is an AI-directed tool-use example, not a self-hosted agent or independent agent family. It shares the curl HTTP implementation with the bot training set. It must not be treated as proof of AI-specific fingerprints.

The operator labels each controlled experiment according to its independently known controller, not Horatius's assessment. The supplied data were collected in an isolated development environment for this project on 15 December 2026 (UTC timestamps in records). They are included under the repository's Apache-2.0 licence. There are no measured human trials in the starter corpus. No fitted model or validated accuracy claim is included. The default model is research-informed, not fitted on these data.

## Capture additional observations

Run as an ordinary user on a development workstation with Python 3. For automatic conventional clients, also install curl and wget.

```sh
python3 research/controlled/capture.py --generate-bots "$HOME/horatius-bot-trials"
```

For human sessions, run an independently controlled browser, click links and collect between 10 and 128 requests within 15 minutes. Choose a group identifying the operator/browser/environment. Use a different group in the held-out split.

```sh
python3 research/controlled/capture.py "$HOME/human-01" --label human --group human-firefox-operator-01 --split train
```

For an autonomous agent, independently control the client and provide the printed localhost address. It must actually make its own browsing decisions. Do not label a scripted HTTP replay as AI. Use different frameworks/operators in the test set. A local LLM may be used in the research client but is not required by Horatius.

```sh
python3 research/controlled/capture.py "$HOME/agent-01" --label ai_agent --group agent-framework-01 --split train
```

Use the same feature extractor for every trial. The manifest records the script SHA-256, the source, independent label, split, group and raw file digest. Preserve those manifests when combining datasets. The utility rejects bad digests, duplicate raw files within a manifest, mixed addresses, invalid windows and conflicting train/test groups. The final trainer rejects groups present in both splits. Review duplicates across separate manifests yourself. Use actual independent groups, not renamed copies of the same trial.

```sh
make dataset-importer model-trainer
bin/en-horatius-dataset research/controlled/starter-corpus/manifest.json > bot.jsonl
bin/en-horatius-dataset research/controlled/ai-directed-example/manifest.json > ai-pilot.jsonl
# Append output of independently collected human and AI manifests to a new combined JSONL file.
# Training requires at least ten training and five test records per class,
# from at least two distinct experiment groups in each split per class.
bin/en-horatius-model labelled-observations.jsonl > candidate-model.json
```

The starter corpus alone intentionally fails the three-class trainer. It has no human records and only one AI record. Do not circumvent the minimums. They are software guardrails, not sufficient statistical validation. Runtime candidate loading is optional and advisory. No candidate authorises firewall changes. See the deployment guide for installation and validation.
