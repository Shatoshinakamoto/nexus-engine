# Conformance report (`UNX-QA-03`)

Base URL: `http://127.0.0.1:37883`; suites: 15

## text-generation [blocked-without-model] -> pass
- PASS live: text-generation answers 200 with generated content — status=200 chars=18

## chat [blocked-without-model] -> pass
- PASS live: chat answers 200 with generated content — status=200 chars=18

## tool-use [blocked-without-model] -> pass
- PASS live: tool-use answers 200 with generated content — status=200 chars=21

## structured-output [blocked-without-model] -> pass
- PASS live: response_format is refused with a named reason — status=400

## reasoning [blocked-without-model] -> blocked
- PASS reasoning: suite blocked without a loaded model (no probe route; blocked is not pass) — no probe defined

## code [blocked-without-model] -> blocked
- PASS code: suite blocked without a loaded model (no probe route; blocked is not pass) — no probe defined

## fill-in-middle [blocked-without-model] -> blocked
- PASS fill-in-middle: suite blocked without a loaded model (no probe route; blocked is not pass) — no probe defined

## embeddings [blocked-without-model] -> pass
- PASS live: embeddings returns a finite vector — status=200 dim=576

## rerank [blocked-without-model] -> pass
- PASS live: rerank returns one score per document — status=200

## speculative-preview [executable] -> pass
- PASS prompt-lookup replay answers with a report — status=200
- PASS ngram_n 0 fails closed — status=400
- PASS token ids above the cap are refused with the cap named — status=400

## generation-schema [executable] -> pass
- PASS schema route answers 200 with UNX-API-13 — status=200
- PASS text-generation carries at least seven neutral parameters — n=7
- PASS the OpenAI dialect refuses presence_penalty with a named reason
- PASS every isolated backend is declared, never bundled (UNX-D6)
- PASS alias 'nucleus' resolves to top_p — resolved={'kind': 'sampler', 'resolved': 'top_p'}
- PASS alias 'DPM++ 2M Karras' resolves to dpm++_2m_karras — resolved={'kind': 'scheduler', 'resolved': 'dpm++_2m_karras'}
- PASS unknown names resolve to null, never a guess — {'resolved': None}

## adapters-validate [executable] -> pass
- PASS a fitting adapter answers ok — status=200 body={'ok': True, 'rank': 8, 'targets': 1}
- PASS a non-fitting adapter is refused with field and reason — {'ok': False, 'refused': {'field': 'target', 'reason': 'target model.layers.31.self_attn.v_proj does not exist in the loaded engine (no tensor model.layers.31.self_attn.v_proj.weight)'}}
- PASS a declared vocabulary outside the base's token space is refused — {'ok': False, 'refused': {'field': 'vocabulary', 'reason': 'adapter vocabulary 128256 does not match the base vocabulary 32000: embeddings do not share the token space'}}

## taxonomy-and-stores [executable] -> pass
- PASS the taxonomy route answers with the vocabulary — status=200
- PASS the stores scan reports ollama and optuna entries — status=200

## text-to-image [declared] -> declared
- PASS the scheduler registry offers the nine neutral schedulers — status=200
- PASS the backend is declared, never bundled (UNX-D6) — status=200

## text-to-speech [declared] -> declared
- PASS voice/speed/sample-rate are named in the schema — status=200
- PASS the backend is declared, never bundled (UNX-D6) — status=200

