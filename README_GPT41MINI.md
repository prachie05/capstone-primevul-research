# Running the gpt-4.1-mini experiment

**Temperature 0 / gpt-4.1:** use `colab_gpt_t0.ipynb`, or on a computer
`python run_gpt41mini.py --temperature 0` (add `--model gpt-4.1` for the full model). Each model and
temperature gets its own folder under `runs/`; spending stops at twice the estimate unless you pass `--cap`.

**On Google Colab (easiest):** open `colab_gpt41mini.ipynb` in Colab (*File → Upload notebook*) and run its
cells in order. It asks you to upload this zip and the 5 input files, reads the OpenAI key from a Colab
secret, and saves everything to your own Google Drive. The rest of this file is for running it on a computer instead.

One script does everything. It costs about **$2–3** of OpenAI credit, never more than
**$3.50** (a hard limit), and takes about **30–60 minutes**. No GPU is needed: any laptop
with Python works (Windows, macOS or Linux).

## 1. Install Python packages

You need Python 3.9 or newer (`python --version`). In this folder:

```
python -m pip install -r requirements-min.txt
```

(On macOS/Linux you may need `python3` instead of `python`.)

## 2. Put the 5 input files in `inputs/`

These come from the 7B run (Google Drive: `MyDrive/vulnctx_work/`). Copy them **unchanged**:

| File | Where it is on Drive |
|---|---|
| `manifest.jsonl` | `runs/colab_qwen7b/manifest.jsonl` |
| `prepared.jsonl` | `runs/colab_qwen7b/prepared.jsonl` |
| `coverage.json` | `runs/colab_qwen7b/coverage.json` |
| `sampling_stats.json` | `runs/colab_qwen7b/sampling_stats.json` |
| `config.yaml` | `config.yaml` (in `vulnctx_work/` itself, the 7B config) |

The script checks that they belong together and stops if anything is missing.

## 3. Set the OpenAI key

Create a key at platform.openai.com → API keys. **Also set a usage limit** under
Billing → Limits, so the account can't spend more than its credit.

- Windows (Command Prompt): `set OPENAI_API_KEY=sk-...`
- Windows (PowerShell): `$env:OPENAI_API_KEY="sk-..."`
- macOS / Linux: `export OPENAI_API_KEY=sk-...`

Set it in the same terminal window you run the script from. Never put the key in a file
you send to anyone.

## 4. Run

```
python run_gpt41mini.py
```

It will:
1. check the input files
2. prepare the run folder `runs/gpt41mini/`
3. show the estimated cost and ask you to type `yes`
4. make 5 test calls
5. run 3,000 calls (500 functions × 6 conditions × 1 run)
6. evaluate and create **`gpt41mini_results.zip`**

**If it stops** (internet drops, laptop sleeps, window closed): run the same command again.
Finished calls are kept and never paid for twice.

**If it says the cost cap was reached:** don't raise the cap without checking the OpenAI
credit balance first. Send back what exists so far (zip the `runs/gpt41mini` folder).

## 5. Send back

Send **`gpt41mini_results.zip`** (a few MB). It contains every prompt, answer and result.
The one-page summary is `results/SUMMARY.md` inside it.

## Optional: test first without spending anything

```
python run_gpt41mini.py --fake --yes
```

This uses a fake offline model to check that everything works on this computer. It writes
only to `runs/fake_test/` and `fake_test_results.zip`, which you can delete afterwards; the
real run never uses them.
