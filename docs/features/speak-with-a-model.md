# NEXUS Desktop: speak with a model in Chat

*Added 2026-12-26 (row `UIX-39` of the [plan](../roadmap/EASY-USE-INTERFACE-PLAN.md)). Code: `claude-ui/src/lib/{talk,useVoice,voice,chat}.ts`,
`claude-ui/src/views/Chat.tsx`, `claude-rust/core/src/{voice,voice_bridge}.rs`. Controls: NIST SP 800-53 AC-3, SI-10, CWE-359, CWE-400, CWE-494.*

## 1. Overview

| In Chat | What it does |
|---|---|
| **Dictate** | Your words go into the message box. You read them and send them yourself |
| **Talk** | A spoken conversation: it listens until you pause, sends your words, reads the answer aloud and listens again |
| **Read aloud** below an answer | Reads this answer. Code is not read |

Develop has Dictate and Read aloud too, with the same code. Before this, both were only in Develop, and no screen offered the
model that turns speech into text, so dictation did not work without a script. Studio offers it now under **Speech**.

## 2. How it works

```mermaid
flowchart LR
  A[Listening<br>microphone on] -- 1.4 s of quiet after speech --> B[Speech to text<br>local runtime]
  A -- 20 s without speech --> E[Ends]
  B --> C[Answer in the chat] --> D[Read aloud<br>microphone off] --> A
  D -- Skip and speak --> A
```

- Speech starts when the sound stays well above the level of the room for 0.2 s, so a click does not count.
- Each spoken question asks the model for a short answer in plain text. The answer is also in the chat, with its receipt.
- **End conversation** ends it at any step. An answer that is being written goes on in the chat, where **Stop** ends it.
- Opening another chat ends the conversation.

## 3. How it is secure

| Threat | Control |
|---|---|
| The microphone is on without the person knowing | The system window asks once per run of the app. The shell opens it for one recording at a time and closes it afterwards. The bar always says whether it is on (NIST AC-3, CWE-359) |
| The computer hears its own answer and sends it | The microphone is closed while it thinks and speaks |
| A forgotten conversation goes on listening | It ends after 20 s without speech. One recording is two minutes at most |
| Words reach another chat | The conversation belongs to one chat and ends when another one opens |
| Speech leaves the computer | The recording and the text go to the runtime on 127.0.0.1 only. With a model on another service, the text goes there as a typed message does |
| A swapped model file | Both Whisper models are pinned to a commit with a SHA-256 for every file (CWE-494, [list](../files/studio-models.md)) |

**What is kept.** The recording is not stored. The runtime keeps the text, and the sound of answers that were read aloud, with its
AI-generated mark in **Studio › Gallery**, where they can be deleted. The question for the microphone says so since 2026-12-26; it did not before.

## 4. How to use it

1. Studio › Models for Studio › Speech: get **Understand speech** (295 MB) and **Fast voice** (149 MB, English).
2. Start the NEXUS runtime.
3. Chat › **Talk**. Allow the microphone, speak, and pause.

## 5. Dependencies

No new package. Models: `openai/whisper-base` and `openai/whisper-tiny` (Apache-2.0), `kakao-enterprise/vits-ljs` (MIT). Source and licence
were read on their pages on 2026-12-26.

## 6. Limitations

- Reading starts when the whole answer is there. On a slow computer this is a wait.
- The fast voice speaks English only. Whisper understands many languages.
- Speaking does not interrupt the reading by itself; press **Skip and speak**.
- The Linux window (WebKitGTK) offers no microphone, so Dictate and Talk do not show there. Read aloud does.
- Not yet tried with a real microphone in the installed app. The parts were tried one by one, see section 8.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "The model for this is not on this computer yet" | Get the two models in Studio (section 4) |
| "The microphone could not be opened" | Allow the app in the privacy settings of the system, and connect a microphone |
| It ends before you spoke | It waits 20 s. Move closer, or turn the microphone up |

## 8. Test evidence

- `claude-ui/tests/talk.test.ts` (pause detector, order of the steps, every end) and `tests/voice.test.ts`.
- `claude-ui/tests/ui-smoke.mjs`: Dictate, Talk, Skip and speak, End, Read aloud in both colour schemes, with a sound file as microphone.
- Real runtime with the real models on 2026-12-26 (4 processor cores): the fast voice spoke a sentence of 13 words in 1.2 to 1.7 s, and
  Whisper base gave the same 13 words back in 2.3 to 3.0 s, with the requests that the shell sends.
