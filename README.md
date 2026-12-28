# Phish-Hawk AI

> [!IMPORTANT]
> **This engine now lives in [phish-hawk](https://github.com/lochana-dahanayake/phish-hawk/tree/main/engine)**, together with the web app that uses it.
> The history was moved along with it. This repository is archived and no longer updated.

The detection engine behind [Phish-Hawk](https://github.com/lochana-dahanayake/phish-hawk-v2). Give it an email and it returns
a verdict, a 0–100 risk score, and the evidence for it, including where in the message each suspicious phrase is.

```
POST /analyze        {"content": "<email>", "online": true}
POST /analyze/file?filename=mail.eml      (body: .eml, .msg, .pdf or .txt)
  -> {"verdict": "phishing", "score": 97, "signals": [...], "links": [...], "email": {..., "highlights": [...]}}
```

## How it decides

No single detector is trusted on its own. Each adds or removes evidence (in log-odds), so every point of the score
traces back to a reason a person can read.

| Evidence | What it looks at | Where |
|---|---|---|
| **Wording** | A fine-tuned DistilRoBERTa judges what the message asks for. Long messages are read in overlapping parts, so a request buried at the end still counts. | `text_model.py` |
| **Phrases** | Requests for passwords, gift cards, transfers or a salary redirect; threats, deadlines, secrecy. This is what remains of version 1's keyword list, now as one input among many. | `signals.py` |
| **Sender** | Look-alike domains (of brands and of *your own* organisation), brands on the wrong domain, free-mailbox "executives", SPF / DKIM / DMARC. | `signals.py` |
| **Links** | Raw IPs, shorteners, look-alikes, text that shows one site and opens another, redirects through trusted sites, and a URL classifier trained on 640k URLs. | `signals.py`, `unwrap.py`, `url_model.py` |
| **Attachments** | Login pages sent as files, QR codes in images and PDFs, macros, programs hidden in archives. Nothing is opened or run. | `attachments.py` |
| **Reputation** (optional, needs network) | Domain age, DNS, the OpenPhish feed; Google Safe Browsing and VirusTotal with your own keys. | `reputation.py` |

The language model sees links and addresses masked (`[URL]`, `[EMAIL]`), so it judges what a message *says*. Its influence is
capped, so wording alone can never push a score to the extremes.

## Tricks it sees through

Each of these used to come back "safe" and is now a test in `tests/test_evasion.py`:

- a forged `From: paypal.com` whose SPF and DKIM pass *for the attacker's own domain*
- a fake `Authentication-Results` header added by the sender
- a link hidden behind `google.com/url?q=…`, Safe Links or URL Defense
- a harmless plain-text part covering for a malicious HTML part
- invisible characters or look-alike letters inside words (`РayРal` with Cyrillic letters)
- a message that is only a picture
- a request placed after several pages of ordinary text

Crafted input that tries to hang the parser (megabytes of repeated text, 50,000 nested tags) is tested too.

## Results

"Caught" means the verdict was *suspicious* or *phishing*. "Before" is version 3.0 of this engine on the same emails.

**On datasets written by other people, never used for training** (`eval/external.py`). These are the numbers to trust.

| Data | n | Phishing caught: before → now | Legitimate mail flagged: before → now |
|---|---|---|---|
| Business fraud, hijacked threads, payroll scams (DaveyD347 test templates) | 120 | 55.8% → **98.1%** | 0% → 0% |
| Hand-written challenge emails (DaveyD347) | 40 | 80% → **100%** | 10% → 5% |
| infosec4tc | 120 | 100% → 100% | 0% → 0% |
| Real phishing from 2021–2022 (Nazario) | 267 | 92.1% → 91.4% | (phishing only) |
| One-line messages (darkknight25) | 200 | 93% → 90% | 4% → 1% |
| **Real modern inbox mail, pasted without headers** | 57 | (legitimate only) | 15.8% → 17.5% |

Reading them honestly:

- **False alarms on real mail are the weak spot.** Account notices such as "your document was rejected" read like phishing
  when nothing shows who sent them. Of those 57 emails, 5% are now called *phishing* (7% before) and the rest of the flagged
  ones *suspicious*. With the full source and a verified, well-known sender, 3.5% are flagged (headers simulated, because the
  originals were lost). The sample is small, so treat these as rough.
- **Wording alone never gives a "phishing" verdict**, only "suspicious". Many corpora have lost their headers and links, so
  a good part of their phishing is reported as *suspicious* (56% of the Nazario test set is called *phishing* outright).
- DaveyD347's other templates were used for training. Its test templates are different by design, but share an author and style.
- **Other languages:** on Tamarillo's validation split (9 languages, 77 emails, same generator as part of the training data)
  92% of phishing is caught, but 26% of legitimate mail is flagged. It was 64% before.

**On held-out rows of the training sources** (`eval/evaluate.py`): 94–100% caught and 0–2.3% of legitimate mail flagged across
seven sources. This shows the model learned those sources, not that it generalises.

**Speed** on a laptop CPU (i5-13420H): about 10–20 ms for a typical email without online lookups. The model is 83 MB, down from
328 MB, and PyTorch is no longer needed to run it.

## Run it

```
python -m venv .venv
.venv\Scripts\activate             # macOS / Linux: source .venv/bin/activate
pip install -r requirements.txt    # no PyTorch needed to run
python download_models.py          # trained models, 93 MB, checksum-verified
python api.py                      # http://127.0.0.1:5000, interactive docs at /docs
```

Python 3.11 or newer. Without the models the engine still runs on rules alone, and `/health` says so.

### Train the models yourself

```
pip install -r requirements-dev.txt
python data/download.py            # public datasets -> data/raw/
python train/build_dataset.py      # clean, de-duplicate, split
python train/train_url.py          # link classifier
python train/train_text.py --epochs 2      # first language model (about 30 minutes on a 6 GB GPU)
```

The shipped model then went through two short refinement rounds that run on a laptop CPU:

```
python train/refine_text.py                               # teach it the gaps       -> models/text_v2
python train/blend.py --save 0.75                         # average with the original -> models/text_blend
python train/refine_text.py --base models/text_blend --out models/text_v3 --replay 700 --new-share 0.28 --lr 2e-5 \
       --focus nazario=1000 llm_gpt=450 spamassassin=250      # restore classic phishing -> models/text_v3
python train/export_onnx.py --src models/text_v3              # small 8-bit model for serving

# Check it
python -m pytest tests             # fast tests, no models needed
python eval/evaluate.py            # held-out rows
python eval/external.py            # datasets it never trained on
```

### Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `PHISHHAWK_ONLINE` | `1` | Outside lookups on by default (a request can override with `"online": false`) |
| `PHISHHAWK_THREADS` | up to 4 | CPU threads for the language model |
| `GOOGLE_SAFE_BROWSING_API_KEY` | none | Enables Google Safe Browsing |
| `VIRUSTOTAL_API_KEY` | none | Enables VirusTotal for the first 3 links |
| `PHISHHAWK_HOST` / `PHISHHAWK_PORT` | `127.0.0.1` / `5000` | Where the API listens |

Online lookups send only the domains and URLs found in the email, never its text.

## Data

| Source | Used for |
|---|---|
| CEAS-08, TREC-07, SpamAssassin, Enron, Nigerian-fraud | older spam, fraud and legitimate mail (capped so it does not dominate) |
| Nazario phishing corpus | real phishing 2015–2020; 2021–2022 is kept for testing |
| Dizzzy0x00 LLM-written phishing; `data/synth.py` | modern phishing and legitimate notices |
| Tamarillo 2026, imnim, DaveyD347 (training templates only); `data/synth_gaps.py` | business fraud, hijacked threads, 10 languages, and harmless mail that uses the same words |
| kmack and pirocheto URL sets; Tranco | link classifier; list of established domains |
| **Never trained on:** DaveyD347 test templates and challenge set, infosec4tc, joohans, darkknight25, Nazario 2021–2022 | testing only |

Sources are listed in `data/download.py`. Check each dataset's licence before using it for something other than research.

## Known limits

- **Pasted text without headers** can't be sender-verified, so the verdict rests on wording and links alone.
- **`Authentication-Results` is believed as written.** That is right for mail copied from your own mailbox, not for a source
  someone else sent you.
- **Text inside pictures is not read** (QR codes are). A picture-only email is flagged as such.
- **Other languages work less well than English**, and the phrase rules are English only.
- **Outlook `.msg` support** is tested against a simulated file, not a range of real ones.

## Layout

```
api.py          web service
download_models.py   fetches the trained models
phishhawk/      parsing, evidence, models, scoring (engine.py)
data/ train/    datasets, synthetic mail, training, export
eval/           benchmarks and the hand-written challenge set
tests/          unit and evasion tests
```

`train_model.ipynb`, `phish_hawk_model.pth`, `vocab.pkl` and `emails.csv` belong to the first LSTM model and are only used by
`eval/legacy_baseline.py`.
