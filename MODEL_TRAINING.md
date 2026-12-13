# TrustPull model and benchmark

TrustPull has two separate analysis signals: deterministic static rules and an experimental repository-level text classifier. The classifier only scores Python and JavaScript-family source files. It never executes code, and its score is not a safety verdict.

## Reproduce training

The model is trained from the [Open Malicious-Code Benchmark (OMCBench)](https://github.com/False-Positive-Community/open-malicious-code-benchmark), pinned by the downloader to a Git commit and verified against Git blob hashes. The benchmark contains 800 package archives, evenly split between benign and malicious Python and JavaScript packages. It is a selected research corpus, not a representative sample of all repositories.

Install the optional training dependencies:

```sh
python3 -m pip install -r training/requirements.txt
```

Fetch the benchmark to a temporary directory. The downloader saves the manifest, provenance, and hash-verified package archives. It does not extract, install, or execute packages.

```sh
python3 -m training.fetch_benchmark --dest /tmp/trustpull-omcbench
```

Train the model and produce a held-out metrics report:

```sh
python3 -m training.train_model \
  --dataset /tmp/trustpull-omcbench \
  --model-out models/trustpull-ml-v1.json \
  --metrics-out models/training-metrics.json
```

The trainer uses a stratified, package-level 75/25 split with seed 42; TF-IDF word unigrams and bigrams; and logistic regression. It reads bounded source/configuration text directly from package archives in memory. It skips binaries, unsafe paths, and files over the configured limits. No archive contents are persisted after training.

## Local harness

Run deterministic, inert static-rule cases offline:

```sh
python3 benchmarks/run_scanner_benchmark.py --strict
python3 -m unittest discover -s tests -v
```

The model holdout results are saved in `models/training-metrics.json`. Current corpus metrics are **95.5% accuracy, 100% precision, and 91% recall on 200 held-out packages**. These are results on this one benchmark split only. They are not real-world accuracy claims. The corpus is small and selected, package-level labels can be noisy, and the split is not time-based or an independent external validation.

## Deployment behavior and limits

When `models/trustpull-ml-v1.json` is present, scans include its experimental score as a separate report layer and may add a manual-review finding at the model's fixed 0.5 threshold. The report identifies the model as experimental. Without the artifact, deterministic rules continue to run and the model layer reports unavailable. Runtime inference uses the Python standard library; scikit-learn is only needed to retrain.

The text model has no meaningful support outside Python and JavaScript-family code. It does not detect every malicious technique, inspect binaries, resolve runtime behavior, or validate whether a finding is exploitable. TrustPull still bounds GitHub inspection to 2,000 eligible files and 32 MB of text per scan and ZIP inspection to 2,000 entries and 32 MB expanded; a report must be treated as partial if it says a scan limit was reached. The benchmark packages have their own licenses; review those terms before commercial use of data or derived artifacts.


## Project-advice model is separate

The personalized project-advice feature calls a configured pretrained OpenAI model for one request at a time. It does not train or update the scanner model. Only a user's explicit request text and bounded repository metadata are sent; source files are not sent by this feature. TrustPull does not retain advice prompts as a training corpus. Collecting feedback for future model improvement would require explicit opt-in and separate privacy/retention controls; it is not implemented as automatic training.
