# Design: several people on one computer (`UIX-21`, `PAR-K5`)

*Written 2026-12-26. The owner chose on the same day: system accounts, and step 1 for everyone. **Step 1 is built** ([page](../features/shared-computer.md)); steps 2 and 3 are built in NEXUS Desktop. Controls named: NIST SP 800-53 AC-2, AC-3, AC-6,
AU-2, IA-2, SC-28; OWASP ASVS 5.0 V6 to V8; CWE-306, CWE-862, CWE-639, CWE-668.*

## 1. The question

A family, a class or a small office shares one computer. Each person wants their own chats, projects, pictures and keys. One of them
decides which models are there and which safeguards are on. AnythingLLM and Open WebUI solve this with their own accounts, because
they are servers. NEXUS Desktop is a program in the account of one person, so the answer can be simpler.

## 2. What was true before step 1 (read in the code)

| Thing | Today | Separate for each system account? |
|---|---|---|
| Chats, projects, saved workflows | `<data>/vault/*.enc`, AES-256-GCM, key in the key store of the system account | Yes |
| Keys and tokens | Key store of the system account | Yes |
| Settings, activity log | Data folder of the account | Yes |
| Models | A folder; can be shared | As the folder allows |
| Services (runtime 11436, proxy, gateway) | Listen on 127.0.0.1 | **No.** Every account on the computer can reach that address |
| Management token of the runtime | Supported (`NEXUS_MANAGEMENT_TOKEN`), but the app does not set it | **No** |

So the data is separate already, and the open door is the services: while one person is signed in, another account on the same
computer can call their runtime: read its gallery, run models, and change safeguards that need no system dialog of the app.
A page in a browser cannot, because the gate checks `Host` and `Origin`.

## 3. Threats

| # | Who and what | Weakness | Answer |
|---|---|---|---|
| T1 | Another account calls the runtime of the person who is signed in | CWE-306, CWE-668 | Step 1: a token for each start |
| T2 | A second account starts its own service on the port first and collects prompts | CWE-290 | Step 1: the app checks an answer that only its own service can give |
| T3 | A child switches a safeguard off or removes models | CWE-862 | Step 3: roles |
| T4 | Someone copies the data folder | CWE-312 | Done: the vault |
| T5 | An administrator of the computer reads everything | none | Accepted. No program can prevent this, and the app must say so |
| T6 | A lost password locks a person out of their chats | availability | Step 2: no new password |

## 4. Design

**One person is one system account.** NEXUS adds no passwords of its own. The system already does sign-in, lock-out, recovery and
separate folders, better than an app can (NIST IA-2). An own account system would add password storage, recovery and a second lock on
the same door.

**Step 1: close the services (built, in a simpler way).** While building it, a better answer than a token was found: the system
knows which account holds the other end of a local connection. The service asks for that and refuses other accounts. There is no
secret that could leak, editors and scripts of the same person need no key, and the app checks in the same way whose program
listens on a port. The first plan, kept here for the record, was: At each start the app makes a random token of 256 bits, passes it to the services it starts in their
environment, and sends it with each call. The token covers *every* route, not only management. It is never written to disk or a log.
- Programs that the person connects (an editor, a script) get their own named key from Connections, which can be taken back.
- To know its own service, the app sends a random number, and the service answers with an HMAC-SHA-256 of it under the token.
- Without the app (`nexus-runtime serve` in a terminal) nothing changes, and the start line says that other accounts can connect.

**Step 2: share the models, not the data.** "Use a models folder for everyone" picks a folder that all may read and the owner may
write. The app checks these rights and says what is wrong. Everything else stays in the account.

*Built 2026-12-26 as a note beside each models folder. The app does not change the rights of a folder.*

**Step 3: roles.** Two are enough: **Manager** and **Member**.

| Action | Manager | Member |
|---|---|---|
| Chat, projects, Studio, own files | yes | yes |
| Load a model that is there | yes | yes, inside the memory limit |
| Download or remove shared models | yes | no, may ask |
| Safeguards, extra features, outside tools | yes | may only make them stricter |
| See another person's chats | **no** | no |

The rules are a file that only an administrator of the computer can write: `/etc/nexus/policy.json`, or
`%ProgramData%\NEXUS\policy.json` with matching rights. It names accounts or groups and what a Member may change. The shell and the
services read it at the start. If it is there but unreadable, damaged or writable by others, everyone is a Member (fail closed).
No file means one person, as today. Each refusal is in the activity log (AU-2).

*Built 2026-12-26 with these differences:* the shell holds the roles, not the services, because a member who can call their own runtime
in a terminal could also start it with other options. The file names accounts, not groups. It is read before each action, not only at the
start. "May ask" is not built.

A Manager cannot read the chats of others through NEXUS. "May ask" writes a request that the Manager sees; nothing is approved by itself.

## 5. What a person sees

- One question in Settings › Privacy: "Does somebody else use this computer?" The answer explains system accounts with a link to
  the system's own settings, and offers the shared models folder.
- A Member sees a lock and "Your computer's manager decides this" beside a setting, not a missing screen.

## 6. Not part of this

Use over a network with sign-in by browser is a server product. The P2P-AI gateway has accounts, MFA and keys for that; NEXUS should
use those instead of a second system.

## 7. Order and proof

| Step | Done when |
|---|---|
| 1 (done on Linux; Windows to be checked on a PC) | A test with a second system account gets 403 from every service; the app, `nexus` and a connected editor still work |
| 2 (note built; rights are those of the system) | Two accounts use one folder of models; a Member cannot write to it |
| 3 (done in the shell; Windows to be checked on a PC) | Tests for each row of the table, in the shell and in the services; a damaged policy file gives Member rights |

Step 1 is worth doing even if nobody shares the computer, because it also stops other programs that run under another account.

## 8. Decisions of the owner (2026-12-26: 1. system accounts; 2. yes, for everyone)

1. System accounts instead of accounts inside NEXUS (recommended), or own accounts.
2. Step 1 on for everyone (recommended). Programs that call port 11436 without a key today would need one, so the first version
   should show who was refused and offer a key with one click.
