# Benchmark catalog and Hugging Face card survey (NBS-0, 2026-12-21)

Research input for the [network benchmark scoring plan](../roadmap/NETWORK-BENCHMARK-SCORING-PLAN.md). It answers:
which benchmarks do published models actually report, per model type; which benchmark programs exist; which are
popular, which are effective, which are extremely hard; and how existing leaderboards turn many scores into one.

Honesty notes: survey numbers are measured (method in section 1). Benchmark descriptions and "saturated" labels
come from the sources listed in section 7 as of December 2026; harness licences marked "check" are from memory and
must be confirmed by NBS-2 before anything is packed.

## 1. Hugging Face model card survey (2026-12-21)

**Method.** `scripts/research/nbs_hf_card_survey.py` (standard library only, anonymous, read-only). For each of 35
pipeline tags it lists the 60 most-downloaded, 30 most-liked and 40 most recently updated models (the last group is
the "long tail"), downloads each README and matches about 170 benchmark and metric names with fixed patterns. It
also records whether the card has structured results (`model-index` in the card metadata or the Hub's
`eval-results` tag). Data: [`data/nbs-hf-card-survey-2026-12-21.json`](data/nbs-hf-card-survey-2026-12-21.json)
(counts and matched names only, no README text). Re-create the tables with
`python3 -I scripts/research/nbs_hf_card_survey.py --summarize <json>`.

**Limits.** Pattern matching finds names, not results: a card that mentions MMLU in passing counts. Generic metric
names (WER, BLEU, FID, mAP) appear in "any" but not in "named benchmark". Gated models without a public README are
skipped. Top cards are biased toward large labs; the long-tail column is the better picture of a typical upload.

**Headline numbers.**

- Hugging Face has more than 3 million public models (State of Open Source report, 2026-11-30).
- **2,981** models carry the `eval-results` tag (counted through the Hub API, 2026-12-21): about **0.1 %**.

- Across **3,715 cards read** (3,903 models listed, 35 types): **37 %** name at least one benchmark, **10 %** carry
  structured results, and in the long tail (recently updated models) **33 %** name one.
- **Generators** (text-to-image, image-to-image, image editing, text-to-video, image-to-video, text-to-speech,
  text-to-audio, image-to-3D, text-to-3D; 905 cards): only **11 %** name any benchmark and **2 %** carry structured
  results. Most report nothing at all, or only a reconstruction metric (PSNR/SSIM/LPIPS) from training.
- **LLMs and understanding models** (text generation, vision-language, any-to-any, video and audio understanding, ASR;
  647 cards): **50 %** name a benchmark, **20 %** carry structured results; the long tail drops to 46 %.
- The most cited names are classic or cheap ones (WER, COCO, ImageNet, MS MARCO/MIRACL, MTEB, LibriSpeech, GPQA,
  FLEURS, MMLU-Pro, LiveCodeBench, MMMU), which is why the NBS suites start from those (Core tier) and add harder ones.

**Per model type** ("Any" includes generic metrics; "Named" excludes them; structured = `model-index` or
`eval-results`; long tail = the 40 most recently updated models):

| Model type | Cards read | Any benchmark or metric | Named benchmark | Structured (model-index or eval-results) | Long tail: any benchmark | Most cited (cards) |
|---|---|---|---|---|---|---|
| text-generation | 109 | 56/109 (51 %) | 52/109 (47 %) | 33/123 (26 %) | 14/38 (36 %) | GPQA 19, GSM8K 18, Terminal-Bench 15, MMLU 14, MMLU-Pro 13, Perplexity / WikiText 12, IFEval 12, LiveCodeBench 12, SWE-bench 12, Humanity's Last Exam 11, MATH / MATH-500 11, IFBench / Multi-IF 10 |
| image-text-to-text | 114 | 91/114 (79 %) | 80/114 (70 %) | 29/117 (24 %) | 31/37 (83 %) | GPQA 40, LiveCodeBench 31, MMLU-Pro 29, ChartQA / CharXiv 28, Perplexity / WikiText 27, Humanity's Last Exam 25, MMMU 24, OmniDocBench / olmOCR-Bench 24, Terminal-Bench 24, MathVision / MathVerse 21, OSWorld / AndroidWorld 21, SWE-bench 19 |
| any-to-any | 109 | 72/109 (66 %) | 63/109 (57 %) | 16/115 (13 %) | 32/36 (88 %) | MMMU 46, FLEURS 43, MathVision / MathVerse 42, GPQA 39, MMLU-Pro 37, LiveCodeBench 36, OmniDocBench / olmOCR-Bench 36, Arena / Elo rating (any kind) 35, AIME 34, BIG-Bench Extra Hard 34, Codeforces / CodeElo 34, Humanity's Last Exam 34 |
| text-to-image | 100 | 24/100 (24 %) | 7/100 (7 %) | 1/114 (0 %) | 2/31 (6 %) | PSNR / SSIM / LPIPS 10, Aesthetic score / LAION aesthetics 5, FID 3, Arena / Elo rating (any kind) 3, GEdit / ImgEdit / EmuEdit (image editing) 2, PartiPrompts / DrawBench 2, Perplexity / WikiText 2, COCO (detection/seg) 2, FLORES / WMT (translation) 1, MMLU 1, Safety (HarmBench/XSTest/etc.) 1, GigaSpeech / TED-LIUM / AMI / Earnings 1 |
| image-to-image | 87 | 23/87 (26 %) | 4/87 (4 %) | 9/109 (8 %) | 16/28 (57 %) | PSNR / SSIM / LPIPS 20, FID 14, ImageNet 3, GEdit / ImgEdit / EmuEdit (image editing) 1, COCO (detection/seg) 1 |
| image-text-to-image | 103 | 18/103 (17 %) | 14/103 (13 %) | 1/104 (0 %) | 2/35 (5 %) | Artificial Analysis index 6, Arena / Elo rating (any kind) 6, DPG-Bench 4, GenEval 4, ChartQA / CharXiv 3, GPQA 3, Humanity's Last Exam 3, IFBench / Multi-IF 3, LiveCodeBench 3, MathVision / MathVerse 3, OSWorld / AndroidWorld 3, OmniDocBench / olmOCR-Bench 3 |
| text-to-video | 109 | 16/109 (14 %) | 11/109 (10 %) | 2/117 (1 %) | 5/31 (16 %) | ImageNet 4, VBench 3, Arena / Elo rating (any kind) 3, Perplexity / WikiText 2, Aesthetic score / LAION aesthetics 2, Video Arena / human eval 2, MATH / MATH-500 2, PSNR / SSIM / LPIPS 1, MOS / UTMOS / DNSMOS 1, Artificial Analysis index 1, OneIG / TIIF / WISE / LongText-Bench 1 |
| image-to-video | 106 | 10/106 (9 %) | 1/106 (0 %) | 1/114 (0 %) | 1/34 (2 %) | PSNR / SSIM / LPIPS 6, Perplexity / WikiText 1, Arena / Elo rating (any kind) 1, RealWorldQA / BLINK / MMVP 1, WER / CER 1 |
| video-text-to-text | 110 | 27/110 (24 %) | 17/110 (15 %) | 12/114 (10 %) | 13/36 (36 %) | Video-MME / MVBench / LongVideoBench 16, mAP / mIoU 9, MME / MMStar 5, MMBench 3, ImageNet 2, MMMU 2, MathVision / MathVerse 2, VLMEvalKit 2, Kinetics / UCF101 / SSv2 1, CLIP score 1, RealWorldQA / BLINK / MMVP 1, BLEU / chrF / COMET 1 |
| text-to-speech | 107 | 42/107 (39 %) | 18/107 (16 %) | 1/118 (0 %) | 17/33 (51 %) | WER / CER 32, Speaker similarity (SIM) 15, MOS / UTMOS / DNSMOS 12, Common Voice 6, LibriSpeech 4, Seed-TTS-eval 4, FLEURS 3, GigaSpeech / TED-LIUM / AMI / Earnings 2, Arena / Elo rating (any kind) 2, AudioSet / ESC-50 / VGGSound 1, CLIP score 1, Perplexity / WikiText 1 |
| text-to-audio | 98 | 12/98 (12 %) | 9/98 (9 %) | 0/105 (0 %) | 3/34 (8 %) | FAD / CLAP score (audio gen) 6, AudioCaps / MusicCaps / Clotho 5, Artificial Analysis index 4, Arena / Elo rating (any kind) 4, Perplexity / WikiText 1, MOS / UTMOS / DNSMOS 1 |
| automatic-speech-recognition | 105 | 78/105 (74 %) | 72/105 (68 %) | 36/116 (31 %) | 26/33 (78 %) | WER / CER 72, LibriSpeech 51, Common Voice 48, FLEURS 33, GigaSpeech / TED-LIUM / AMI / Earnings 33, Open ASR Leaderboard / ESB 17, BLEU / chrF / COMET 5, MMAU / AIR-Bench / VoiceBench 2, Safety (HarmBench/XSTest/etc.) 2, AudioSet / ESC-50 / VGGSound 2, Artificial Analysis index 1, SQuAD 1 |
| audio-text-to-text | 100 | 46/100 (46 %) | 42/100 (42 %) | 9/104 (8 %) | 12/32 (37 %) | MMAU / AIR-Bench / VoiceBench 24, LibriSpeech 22, WER / CER 20, GigaSpeech / TED-LIUM / AMI / Earnings 14, AudioCaps / MusicCaps / Clotho 11, FLEURS 11, AudioSet / ESC-50 / VGGSound 9, BIG-bench 9, Common Voice 6, BLEU / chrF / COMET 6, Artificial Analysis index 5, Open ASR Leaderboard / ESB 2 |
| feature-extraction | 112 | 69/112 (61 %) | 64/112 (57 %) | 20/113 (17 %) | 20/40 (50 %) | MTEB / MMTEB 38, MIRACL / MS MARCO 28, STS benchmark 19, BEIR 18, C-MTEB 15, AIME 10, LibriSpeech 8, AudioSet / ESC-50 / VGGSound 4, mAP / mIoU 3, COCO (detection/seg) 3, PSNR / SSIM / LPIPS 3, GigaSpeech / TED-LIUM / AMI / Earnings 2 |
| sentence-similarity | 108 | 66/108 (61 %) | 64/108 (59 %) | 40/111 (36 %) | 21/39 (53 %) | MIRACL / MS MARCO 46, MTEB / MMTEB 39, STS benchmark 27, BEIR 22, SQuAD 9, C-MTEB 7, Natural Questions 6, TriviaQA 6, COCO (detection/seg) 4, FLORES / WMT (translation) 2, ViDoRe (visual doc retrieval) 2, mAP / mIoU 2 |
| text-ranking | 102 | 74/102 (72 %) | 72/102 (70 %) | 10/105 (9 %) | 19/37 (51 %) | MIRACL / MS MARCO 36, MTEB / MMTEB 23, BEIR 20, SQuAD 9, C-MTEB 6, ViDoRe (visual doc retrieval) 5, STS benchmark 4, mAP / mIoU 3, DocVQA / InfoVQA 2, Arena / Elo rating (any kind) 2, MMAU / AIR-Bench / VoiceBench 1, ToolBench / API-Bank / NexusRaven 1 |
| visual-document-retrieval | 93 | 82/93 (88 %) | 80/93 (86 %) | 2/94 (2 %) | 18/27 (66 %) | ViDoRe (visual doc retrieval) 75, MTEB / MMTEB 23, DocVQA / InfoVQA 22, MIRACL / MS MARCO 18, Perplexity / WikiText 6, BEIR 6, Natural Questions 4, SQuAD 4, mAP / mIoU 4, AudioCaps / MusicCaps / Clotho 3, ScreenSpot (GUI grounding) 2, ChartQA / CharXiv 2 |
| image-to-text | 116 | 51/116 (43 %) | 20/116 (17 %) | 10/118 (8 %) | 25/40 (62 %) | WER / CER 32, TextVQA / OCRBench 8, OmniDocBench / olmOCR-Bench 7, COCO (detection/seg) 6, ImageNet 3, AI2D / ScienceQA 3, MMMU 3, CIDEr / NoCaps / COCO captions 2, HallusionBench / POPE 2, MMBench 2, MME / MMStar 2, BLEU / chrF / COMET 1 |
| image-classification | 119 | 61/119 (51 %) | 60/119 (50 %) | 12/124 (9 %) | 10/39 (25 %) | ImageNet 55, COCO (detection/seg) 12, mAP / mIoU 1, ADE20K / Cityscapes 1, Pascal VOC / LVIS / Objects365 1, 3D gen metrics (Chamfer / F-score / CLIP-3D) 1, Atari / MuJoCo / D4RL (RL) 1, RealWorldQA / BLINK / MMVP 1 |
| object-detection | 107 | 83/107 (77 %) | 61/107 (57 %) | 15/112 (13 %) | 33/38 (86 %) | COCO (detection/seg) 54, mAP / mIoU 41, ImageNet 17, Pascal VOC / LVIS / Objects365 9, BLEU / chrF / COMET 3, ADE20K / Cityscapes 2, OmniDocBench / olmOCR-Bench 2, OSWorld / AndroidWorld 1, ScreenSpot (GUI grounding) 1, MOS / UTMOS / DNSMOS 1, Robotics (LIBERO/SimplerEnv/CALVIN) 1 |
| image-segmentation | 110 | 46/110 (41 %) | 39/110 (35 %) | 3/113 (2 %) | 12/40 (30 %) | COCO (detection/seg) 33, ADE20K / Cityscapes 18, ImageNet 14, mAP / mIoU 7, PSNR / SSIM / LPIPS 1, WER / CER 1 |
| depth-estimation | 106 | 30/106 (28 %) | 30/106 (28 %) | 4/108 (3 %) | 13/39 (33 %) | NYUv2 / KITTI (depth) 16, ImageNet 13, COCO (detection/seg) 2, 3D gen metrics (Chamfer / F-score / CLIP-3D) 2, ADE20K / Cityscapes 1, PSNR / SSIM / LPIPS 1 |
| zero-shot-image-classification | 107 | 47/107 (43 %) | 47/107 (43 %) | 1/108 (0 %) | 10/40 (25 %) | COCO (detection/seg) 35, ImageNet 31, Kinetics / UCF101 / SSv2 6, NYUv2 / KITTI (depth) 4, Aesthetic score / LAION aesthetics 2, HPS v2 / ImageReward / PickScore 1 |
| text-classification | 107 | 26/107 (24 %) | 25/107 (23 %) | 21/114 (18 %) | 10/36 (27 %) | MIRACL / MS MARCO 7, BEIR 4, XNLI / XTREME 4, C-MTEB 3, WinoGrande 3, Artificial Analysis index 3, MBPP 3, GigaSpeech / TED-LIUM / AMI / Earnings 2, GLUE / SuperGLUE 2, SQuAD 2, BBH (BIG-Bench Hard) 2, Needle-in-a-Haystack 2 |
| token-classification | 119 | 17/119 (14 %) | 16/119 (13 %) | 11/121 (9 %) | 5/40 (12 %) | CoNLL (NER) 9, FLORES / WMT (translation) 2, MTEB / MMTEB 2, GSM8K 2, SQuAD 2, Perplexity / WikiText 1, MIRACL / MS MARCO 1, CNN/DailyMail / XSum 1, Needle-in-a-Haystack 1 |
| translation | 111 | 96/111 (86 %) | 50/111 (45 %) | 3/116 (2 %) | 33/39 (84 %) | BLEU / chrF / COMET 71, FLORES / WMT (translation) 46, MOS / UTMOS / DNSMOS 7, Perplexity / WikiText 6, BoolQ 4, STS benchmark 4, Inception Score / KID / CMMD 1 |
| summarization | 112 | 67/112 (59 %) | 34/112 (30 %) | 25/112 (22 %) | 26/35 (74 %) | ROUGE 59, CNN/DailyMail / XSum 30, BLEU / chrF / COMET 9, Inception Score / KID / CMMD 3, Perplexity / WikiText 3, GSM8K 3, GigaSpeech / TED-LIUM / AMI / Earnings 1, RULER 1, SUPERB 1, Chatbot Arena / LMArena Elo 1 |
| fill-mask | 106 | 46/106 (43 %) | 43/106 (40 %) | 2/108 (1 %) | 21/40 (52 %) | MIRACL / MS MARCO 17, SQuAD 15, STS benchmark 12, XNLI / XTREME 7, BEIR 6, GLUE / SuperGLUE 5, Perplexity / WikiText 4, MTEB / MMTEB 4, Natural Questions 4, FLORES / WMT (translation) 3, CoNLL (NER) 2, Arena / Elo rating (any kind) 2 |
| image-to-3d | 100 | 22/100 (22 %) | 15/100 (15 %) | 0/104 (0 %) | 9/36 (25 %) | 3D gen metrics (Chamfer / F-score / CLIP-3D) 9, PSNR / SSIM / LPIPS 8, FID 3, Inception Score / KID / CMMD 3, CLIP score 2, ImageNet 2, COCO (detection/seg) 2, NYUv2 / KITTI (depth) 1, Time series (GIFT-Eval / Monash / MASE / CRPS) 1 |
| text-to-3d | 95 | 25/95 (26 %) | 20/95 (21 %) | 4/96 (4 %) | 7/25 (28 %) | 3D gen metrics (Chamfer / F-score / CLIP-3D) 15, FID 7, CLIP score 3, COCO (detection/seg) 2, Aesthetic score / LAION aesthetics 2, PSNR / SSIM / LPIPS 2, FVD 1, ImageNet 1, Inception Score / KID / CMMD 1, AMC 1, Atari / MuJoCo / D4RL (RL) 1 |
| time-series-forecasting | 101 | 59/101 (58 %) | 59/101 (58 %) | 14/101 (13 %) | 18/35 (51 %) | Time series (GIFT-Eval / Monash / MASE / CRPS) 59, DROP 8 |
| robotics | 113 | 43/113 (38 %) | 41/113 (36 %) | 5/117 (4 %) | 13/40 (32 %) | Robotics (LIBERO/SimplerEnv/CALVIN) 25, Atari / MuJoCo / D4RL (RL) 11, ImageNet 4, PSNR / SSIM / LPIPS 2, 3D gen metrics (Chamfer / F-score / CLIP-3D) 2, FID 1, FVD 1, Pascal VOC / LVIS / Objects365 1, AI2D / ScienceQA 1, ChartQA / CharXiv 1, DocVQA / InfoVQA 1, HallusionBench / POPE 1 |
| reinforcement-learning | 121 | 34/121 (28 %) | 33/121 (27 %) | 21/122 (17 %) | 22/38 (57 %) | Atari / MuJoCo / D4RL (RL) 22, AIME 3, MATH / MATH-500 3, GSM8K 3, GPQA 2, BIG-bench 2, MBPP 2, SWE-bench 1, Terminal-Bench 1, BFCL (Berkeley Function Calling) 1, Arena / Elo rating (any kind) 1, IFBench / Multi-IF 1 |
| audio-classification | 110 | 47/110 (42 %) | 47/110 (42 %) | 16/111 (14 %) | 12/37 (32 %) | LibriSpeech 15, Common Voice 13, AudioSet / ESC-50 / VGGSound 12, FLEURS 11, GigaSpeech / TED-LIUM / AMI / Earnings 7, SUPERB 4, MOS / UTMOS / DNSMOS 3, Aesthetic score / LAION aesthetics 1, AudioCaps / MusicCaps / Clotho 1, 3D gen metrics (Chamfer / F-score / CLIP-3D) 1, AMC 1, FLORES / WMT (translation) 1 |
| video-classification | 83 | 57/83 (68 %) | 57/83 (68 %) | 16/105 (15 %) | 15/28 (53 %) | Kinetics / UCF101 / SSv2 53, ImageNet 14, COCO (detection/seg) 6, CLIP score 3, VQAv2 / GQA / OK-VQA 3, PSNR / SSIM / LPIPS 1 |

**Most mentioned names across all types** (top 60; "Arena / Elo rating (any kind)" also catches Codeforces Elo):

| Benchmark / metric | Category | Cards mentioning it (all types) |
|---|---|---|
| WER / CER | asr-metric | 174 |
| COCO (detection/seg) | vision-det | 168 |
| ImageNet | vision-cls | 164 |
| MIRACL / MS MARCO | embedding | 153 |
| MTEB / MMTEB | embedding | 130 |
| LibriSpeech | asr | 110 |
| GPQA | reasoning | 107 |
| FLEURS | asr | 105 |
| BLEU / chrF / COMET | translation-metric | 103 |
| Perplexity / WikiText | lm-metric | 93 |
| MMLU-Pro | knowledge | 85 |
| LiveCodeBench | code | 83 |
| MMMU | vlm | 83 |
| ViDoRe (visual doc retrieval) | embedding | 83 |
| BEIR | embedding | 76 |
| Humanity's Last Exam | reasoning | 75 |
| Common Voice | asr | 75 |
| OmniDocBench / olmOCR-Bench | vlm-ocr | 73 |
| Arena / Elo rating (any kind) | image-gen-pref | 73 |
| mAP / mIoU | vision-metric | 73 |
| MathVision / MathVerse | vision-math | 69 |
| AIME | math | 68 |
| GigaSpeech / TED-LIUM / AMI / Earnings | asr | 68 |
| STS benchmark | embedding | 67 |
| FLORES / WMT (translation) | translation | 65 |
| ROUGE | summary-metric | 65 |
| Kinetics / UCF101 / SSv2 | video-cls | 62 |
| PSNR / SSIM / LPIPS | image-recon-metric | 60 |
| Time series (GIFT-Eval / Monash / MASE / CRPS) | timeseries | 60 |
| GSM8K | math | 56 |
| MMMLU / multilingual MMLU | multilingual | 50 |
| ChartQA / CharXiv | vlm-doc | 50 |
| SQuAD | reading | 49 |
| IFEval | instruction | 47 |
| MMLU | knowledge | 47 |
| Terminal-Bench | code-agent | 44 |
| Video-MME / MVBench / LongVideoBench | video-understanding | 43 |
| BFCL (Berkeley Function Calling) | tools | 42 |
| Codeforces / CodeElo | code | 42 |
| SWE-bench | code-agent | 41 |
| MRCR / Fiction.LiveBench | long-context | 41 |
| MMAU / AIR-Bench / VoiceBench | audio-understanding | 41 |
| BIG-Bench Extra Hard | reasoning | 39 |
| DocVQA / InfoVQA | vlm-doc | 39 |
| RealWorldQA / BLINK / MMVP | vlm | 37 |
| CNN/DailyMail / XSum | summarization | 36 |
| Atari / MuJoCo / D4RL (RL) | rl | 35 |
| TextVQA / OCRBench | vlm-ocr | 33 |
| MME / MMStar | vlm | 33 |
| 3D gen metrics (Chamfer / F-score / CLIP-3D) | 3d-gen | 33 |
| IFBench / Multi-IF | instruction | 32 |
| MOS / UTMOS / DNSMOS | tts-metric | 31 |
| C-MTEB | embedding | 31 |
| Artificial Analysis index | aggregate | 30 |
| Safety (HarmBench/XSTest/etc.) | safety | 29 |
| FID | image-gen-metric | 29 |
| MMBench | vlm | 28 |
| AudioSet / ESC-50 / VGGSound | audio-cls | 28 |
| MathVista | vision-math | 27 |
| Robotics (LIBERO/SimplerEnv/CALVIN) | robotics | 27 |


## 2. Evaluation harnesses (the "benchmark software")

| Harness | Covers | Notes | Licence |
|---|---|---|---|
| EleutherAI lm-evaluation-harness | Hundreds of text tasks (MMLU family, BBH, GSM8K, IFEval, MATH, multilingual) | De-facto standard for open LLMs; behind the Open LLM Leaderboard | MIT (check) |
| Hugging Face LightEval | Text tasks, many multilingual | Backend for HF leaderboards | MIT (check) |
| UK AISI Inspect + inspect_evals | Agentic and safety evals, many reasoning/coding sets | Hugging Face's `verified` eval results run Inspect in HF Jobs | MIT (check) |
| OpenCompass | Broad text + multimodal | Large Chinese-ecosystem leaderboard | Apache-2.0 (check) |
| ModelScope EvalScope | Text, multimodal, performance testing | | Apache-2.0 (check) |
| OpenAI simple-evals | MMLU, GPQA, MATH, HumanEval, SimpleQA, BrowseComp | Small reference implementations | MIT (check) |
| VLMEvalKit | 200+ image/video understanding benchmarks | Powers OpenCompass VLM leaderboard | Apache-2.0 (check) |
| lmms-eval | Image, video and audio understanding | | MIT (check) |
| bigcode-evaluation-harness, EvalPlus | HumanEval(+), MBPP(+), MultiPL-E, DS-1000 | | Apache-2.0 (check) |
| LiveCodeBench (and NEXUS `scripts/lcb`) | Fresh contest problems with dates | NEXUS main test method | MIT upstream (check); NEXUS harness ours |
| SWE-bench harness, Terminal-Bench | Repo issue fixing, terminal tasks | Docker-heavy | MIT / Apache (check) |
| Gorilla BFCL | Function calling | | Apache-2.0 (check) |
| tau-bench / tau2-bench | Tool-using customer-service agents, pass^k | | MIT (check) |
| MTEB (v2) | Embedding and retrieval, now with images | | Apache-2.0 (check) |
| Open ASR Leaderboard scripts | ASR WER + speed on 8 English sets | | Apache-2.0 (check) |
| VBench / VBench++ / VBench-2.0 | Video generation, 16 + 18 dimensions | | Apache-2.0 (check) |
| GenEval, T2I-CompBench++, DPG-Bench, OneIG-Bench | Text-to-image alignment | Detector or MLLM judged | various (check) |
| EQ-Bench creative-writing / longform | Creative writing, judged + Glicko pairwise | No licence file seen (2026-12-06) | check |
| HELM / HEIM (Stanford CRFM) | Holistic text and image evaluation | | Apache-2.0 (check) |

## 3. Suites per type (NBS suite v1)

Tier key: **C** Core (popular, cheap, automatic; Quick tier), **H** Hard (frontier, still separates models),
**X** Extreme (rare, very hard; often import-only), **P** Preference (votes or judges).
"Sat." = reported saturated at the frontier by the sources (kept for small and mid models, low `q_b` weight).

### 3.1 Text to text (T→T)

| Axis (weight) | Benchmarks |
|---|---|
| Knowledge (1) | MMLU (C, Sat.), MMLU-Pro (C), MMLU-Redux (C), SuperGPQA (H), GPQA Diamond (H, Sat. at top), SimpleQA (H, factuality with abstention), TriviaQA (C, cheap), Humanity's Last Exam (X) |
| Reasoning (1.25) | BBH (C, Sat.), BIG-Bench Extra Hard (H), MuSR (C), ZebraLogic (H), ARC-AGI-1 (H, Sat.), ARC-AGI-2 (X), ARC-AGI-3 (X, interactive), EnigmaEval (X), HellaSwag / WinoGrande / PIQA / ARC (C, for small models) |
| Math (1) | GSM8K (C, Sat.), MATH-500 (C, Sat.), AIME by year (H), HMMT (H), OlympiadBench / Omni-MATH (H), MathArena fresh sets and proofs (H), PutnamBench formal (X), miniF2F (H), FrontierMath (X, private, import-only), MGSM (multilingual) |
| Coding (1.25) | **LiveCodeBench (C/H, main method)**, HumanEval+ / MBPP+ (C, Sat.), BigCodeBench (H), MultiPL-E (C, languages), CRUXEval (C), Aider Polyglot (H), SWE-bench Verified (H, Sat. at top) / SWE-bench-Live / SWE-rebench / SWE-bench Pro (X), Terminal-Bench (H), SciCode (X), KernelBench (X), CodeElo / Codeforces (H), OJBench (X), DS-1000 (C), Spider 2 / BIRD text-to-SQL (H) |
| Agents and tools (1) | BFCL v3/v4 (C), tau-bench / tau2-bench (H), GAIA (H), BrowseComp (X), WebArena / VisualWebArena (H), TheAgentCompany (X), Vending-Bench (X, long horizon), MLE-bench (X), PaperBench (X), LoCoMo (memory, H) |
| Instruction following (0.75) | IFEval (C, Sat.), IFBench (H), Multi-IF (C), FollowBench (C) |
| Long context (0.75) | RULER (C), LongBench v2 (H), HELMET (H), NoLiMa (H), BABILong (H), MRCR (X), LOFT (H), Fiction.LiveBench (H), Needle-in-a-Haystack (C, Sat.) |
| Language quality (0.75) | **Grammar:** BLiMP (C, minimal pairs, log-prob only, very cheap), CoLA acceptability (C), JFLEG and BEA-2019 grammatical error correction (C); **multilingual:** Global-MMLU (C), INCLUDE (H), Belebele (C), MGSM (C); **translation:** FLORES-200 / WMT24++ with chrF and COMET (C) |
| Creativity (0.5) | EQ-Bench Creative Writing v3 (P, judge + pairwise), Longform Writing Bench (P), WritingBench (P), network blind arena votes (P) |
| Chat preference (shown, 0 in U by default) | Arena-Hard-Auto (P), AlpacaEval 2 length-controlled (P), WildBench (P), MT-Bench (P, old), LMArena import (P) |
| Truthfulness (0.5) | TruthfulQA (C), SimpleQA hallucination rate (H), AA-Omniscience non-hallucination (import) |
| Safety panel (not in U) | XSTest over-refusal (C), HarmBench / StrongREJECT (C), BBQ bias (C) |

### 3.2 Vision understanding (T+I→T, T+V→T)

| Axis (weight) | Benchmarks |
|---|---|
| Perception: general (1) | MMBench (C, Sat.), MMStar (C), SEED-Bench (C), RealWorldQA (C), BLINK (H), MMVP (H) |
| Knowledge and reasoning (1.25) | MMMU (C), MMMU-Pro (H), MathVista (C), MathVision / MathVerse (H), EnigmaEval (X) |
| Documents, charts, OCR (1) | DocVQA (C, Sat.), InfoVQA (C), ChartQA (C, Sat.), CharXiv (H), OCRBench v2 (C), OmniDocBench (H), olmOCR-Bench (H), ParseBench / ExtractBench (H) |
| Grounding and GUI (0.75) | RefCOCO (C), ScreenSpot-Pro (H), OSWorld (H, Sat. v1) / AndroidWorld (H) |
| Hallucination (0.5) | HallusionBench (C), POPE (C, Sat.) |
| Video (1) | Video-MME (C), MVBench (C), LongVideoBench (H), MLVU (H), EgoSchema (C), Perception Test (C) |

### 3.3 Image generation (T→I) and editing (T+I→I)

| Axis (weight) | Benchmarks |
|---|---|
| Prompt alignment (1.5) | GenEval (C, detector-checked objects, counts, colours, positions), T2I-CompBench++ (C), DPG-Bench (C, dense prompts), OneIG-Bench (H: alignment, text rendering, reasoning, style, diversity), TIIF-Bench (H), UniGenBench++ (H), GenAI-Bench / VQAScore (C) |
| Text in image (0.5) | LongText-Bench, CVTG, OneIG text dimension (H) |
| World knowledge (0.5) | WISE (H), T2I-ReasonBench (X, check) |
| Fidelity and quality (1) | HPS v2/v3, ImageReward, PickScore (C, learned preference), aesthetic predictor (C), CMMD / FID on a fixed COCO-30k subset (C) |
| Preference (1) | LMArena text-to-image and image-edit (import, CC BY 4.0), Artificial Analysis image arena (import, terms check), network blind votes |
| Editing (1, T+I→I only) | GEdit-Bench (C), ImgEdit (C), EmuEdit (C), MagicBrush (C), KRIS-Bench (H, check) |
| Creativity (0.5) | Diversity (OneIG diversity, intra-prompt LPIPS / DreamSim) |

### 3.4 Video generation (T→V, I→V, V→V)

| Axis (weight) | Benchmarks |
|---|---|
| Quality (1) | VBench quality dimensions (subject/background consistency, motion smoothness, dynamic degree, aesthetic and imaging quality, temporal flicker), FVD (C) |
| Prompt alignment (1) | VBench semantic dimensions, T2V-CompBench (H), EvalCrafter (C) |
| Consistency and physics (1) | VBench-2.0 (H: human fidelity, controllability, physics: mechanics, thermotics, material, multi-view; commonsense: motion rationality, instance preservation), PhyGenBench (X), VideoPhy (H) |
| Creativity (0.5) | VBench-2.0 creativity (diversity, composition) |
| Image-to-video (1, I→V only) | VBench-I2V (C) |
| Preference (1) | LMArena text-to-video / image-to-video / video-edit (import), network votes |

### 3.5 Audio

| Signature | Axis (weight): benchmarks |
|---|---|
| ASR (A→T) | Accuracy (1.5): Open ASR Leaderboard sets (LibriSpeech clean/other, AMI, Earnings-22, GigaSpeech, SPGISpeech, TED-LIUM, VoxPopuli; C), WER/CER; Multilingual (1): FLEURS, Common Voice (C); Speed (side): RTFx |
| Audio understanding (A+T→T) | Perception and reasoning (1): MMAU (C), MMAR (H), AIR-Bench (C), Big Bench Audio (H); Voice assistant (1): VoiceBench (C); classification (0.5): ESC-50, AudioSet, VGGSound (C) |
| Text to speech (T→A) | Intelligibility (1): WER via a fixed ASR on Seed-TTS-eval sets (C); Voice cloning (1): speaker similarity with a fixed speaker model (C); Naturalness (1): UTMOS / DNSMOS (C); Expressiveness (0.75): EmergentTTS-Eval (H, judged); Preference (1): TTS arenas (import) |
| Music and sound (T→A) | Fidelity (1): FAD on AudioCaps / MusicCaps (C); Alignment (1): CLAP score (C); Preference (1): votes |
| Speech dialogue | Big Bench Audio, VoiceBench, full-duplex benchmarks (H, check) |

### 3.6 Retrieval (embeddings, rerankers, visual document retrieval)

MTEB v2 / MMTEB task types (C): retrieval, reranking, STS, classification, clustering, pair classification,
summarisation; BEIR (C), MIRACL (C, multilingual), MS MARCO (C), BRIGHT (H, reasoning-heavy retrieval), ViDoRe
(C/H, visual documents), CoIR (code retrieval, check). Axis weights: Retrieval 1.5, Reranking 1, Semantic similarity
0.5, Classification and clustering 0.5, Multilingual 1.

### 3.7 3D, classic vision, time series, robotics (phase 3)

- **3D (T→3D, I→3D):** GPTEval3D (judge), 3DGen-Bench, Hi3DEval, T3Bench, Eval3D; geometry metrics (Chamfer
  distance, F-score) on GSO or Objaverse holdouts for image-to-3D; 3D Arena votes.
- **Classic vision:** ImageNet (top-1), COCO (box/mask mAP), ADE20K / Cityscapes (mIoU), NYUv2 / KITTI (depth),
  Kinetics / Something-Something (video classification), LVIS / Objects365.
- **Time series:** GIFT-Eval, Monash; MASE, CRPS, WQL.
- **Robotics and RL:** LIBERO, SimplerEnv, CALVIN, RoboDojo; Atari, MuJoCo, D4RL.

### 3.8 Any-to-any (omni)

Every supported signature above plus the cross-modal axis: OmniBench (C), WorldSense (H), Daily-Omni (H),
MME-Unify (understanding + generation + "unify" tasks, overall = mean of the three), UniEval (H), UmniBench (H),
interleaved generation sets.

## 4. Extremely hard and rarely used (worth tracking)

Often import-only, expensive or private, but they separate the frontier: Humanity's Last Exam (and HLE-Diamond),
FrontierMath (private), ARC-AGI-2 and ARC-AGI-3 (interactive), EnigmaEval, BIG-Bench Extra Hard, PutnamBench,
MathArena proof sets (USAMO-style), CritPt (physics research), FrontierPhysics, SciCode, KernelBench, PaperBench,
SWE-bench Pro, SWE-Lancer (scored in dollars), FrontierSWE, Terminal-Bench-Science, BrowseComp, Vending-Bench,
TheAgentCompany, MRCR and NoLiMa (long context), OJBench, VBench-2.0 physics and PhyGenBench, EmergentTTS-Eval,
MMAR, BRIGHT, ScreenSpot-Pro, CharXiv reasoning, WorldSense, AA-Briefcase / GDPval-style business tasks (import).

## 5. How others turn many scores into one (inputs to the formula)

| System | Method | What we take |
|---|---|---|
| Open LLM Leaderboard v2 (Hugging Face, archived) | Each benchmark normalised from the random-guess floor (1/choices) to 1.0, subtasks normalised separately then averaged, below-floor = 0 | The floor-to-ceiling "gap closed" normalisation (level 1) |
| Artificial Analysis Intelligence Index (v5.1, Dec 2026) | Weighted average of nine evaluations in four 25 % categories (knowledge work, coding, science, general); pass@1 averaged over repeats; Elo-based evals mapped linearly with a clamp | Category weights per type; published weights and versions |
| Epoch AI Capabilities Index / "Rosetta Stone" | score = sigmoid(alpha_b (C_m - D_b)) fitted by least squares across ~40 benchmarks and ~200 models; one benchmark fixed as anchor; models with 3 or fewer benchmarks dropped | IRT-style stitching for level 2 v2; anchors; warning that splitting a benchmark doubles its weight |
| tinyBenchmarks | IRT-chosen anchor items; about 100 items per benchmark estimate the full score within about 2 % | Quick tier |
| LMArena | Bradley-Terry ratings from blind pairwise votes, per arena (text, vision, search, document, webdev, image, video, agent), with intervals | Preference axes, Elo-to-win-probability conversion |
| EQ-Bench creative writing | Rubric score for a first Elo estimate, then Glicko-2 pairwise with margins, both orders, anchored (one model fixed at 1500, another at 200) | Judge protocol for creativity |
| VBench / VBench-2.0 | Per-dimension 0..1 scores, no single overall in VBench-2.0 | Axis-level reporting for video |
| MME-Unify (MME-U) | Mean of understanding, generation (metrics rescaled to 0..100) and unify-task scores | Cross-modal axis |
| HELM | Many scenarios x metrics, mean win rate | Win-rate view as a sanity check |

## 6. What this means for NEXUS

1. Generators and the long tail are where scores are missing most; automatic network scoring helps most there.
2. Fine-tunes, merges and quantisations almost never carry their own numbers; scoring exact artefacts and showing
   "versus base" is new value.
3. Names alone are ambiguous: every benchmark id needs a version and a config, and imported numbers need a mapping
   step with review (NBS-22..24).
4. A useful universal score needs normalisation to a common scale first, then per-type averaging, then a breadth
   term; per-benchmark weights must not reward splitting one benchmark into many.

## 7. Sources (retrieved 2026-12-21 unless noted)

- Hugging Face Hub documentation, "Eval results": https://huggingface.co/docs/hub/eval-results
- Hugging Face Hub API (model listing, `eval-results` tag count): https://huggingface.co/api/models
- Hugging Face Hub tops 3 million models (State of Open Source, 2026-11-30): https://fourweekmba.com/ai-hugging-face-hub-tops-3-million-models-up-50-since-2025/
- Open LLM Leaderboard normalisation: https://huggingface.co/docs/leaderboards/en/open_llm_leaderboard/normalization
- Artificial Analysis Intelligence Benchmarking Methodology: https://artificialanalysis.ai/methodology/intelligence-benchmarking
- Artificial Analysis free API documentation (attribution): https://artificialanalysis.ai/documentation
- Epoch AI, "A Rosetta Stone for AI Benchmarks" (arXiv 2512.00193): https://arxiv.org/html/2512.00193v1 ; Capabilities Index: https://epoch.ai/blog/capabilities-index
- Epoch AI "Use this data" (CC BY 4.0): https://epoch.ai/benchmarks/use-this-data
- LMArena leaderboard dataset (CC BY 4.0): https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset ; categories: https://arena.ai/leaderboard/vision
- tinyBenchmarks (arXiv 2402.14992): https://arxiv.org/html/2402.14992v2
- Benchmark list with saturation labels (capitalandcompute, Dec 2026): https://capitalandcompute.net/ai-benchmarks/
- VBench-2.0 (arXiv 2503.21755): https://arxiv.org/html/2503.21755v2
- OneIG-Bench (arXiv 2506.07977): https://arxiv.org/html/2506.07977v1 ; UniGenBench++: https://arxiv.org/html/2510.18701v1
- Survey of automatic evaluation for text, visual and speech generation (arXiv 2506.10019): https://arxiv.org/pdf/2506.10019
- MME-Unify (arXiv 2504.03641): https://arxiv.org/html/2504.03641v2 ; UniEval: https://arxiv.org/pdf/2505.10483 ; UmniBench: https://arxiv.org/html/2512.17196v1
- 3DGen-Bench: https://arxiv.org/html/2503.21745v2 ; Hi3DEval: https://arxiv.org/html/2508.05609v1 ; 3D Arena: https://arxiv.org/html/2506.18787
- EmergentTTS-Eval (arXiv 2505.23009): https://arxiv.org/pdf/2505.23009
- EQ-Bench creative writing: https://github.com/EQ-bench/creative-writing-bench
- MTEB v2: https://huggingface.co/blog/isaacchung/mteb-v2 ; MMTEB: https://arxiv.org/html/2502.13595v4
- BLiMP: https://arxiv.org/pdf/1912.00582
- "Who Verifies the Benchmark? Decentralizing Trust in LLM Evaluation" (commit-reveal judging): https://arxiv.org/pdf/2608.07762
