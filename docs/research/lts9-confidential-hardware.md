# LTS-9 study: private training data on protected hardware (2026-12-26)

Roadmap row: `LTS-9` in the [distillation and LoRA service plan](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md).
Status: research, nothing built. Security references: NIST SP 800-53 SC-8, SC-28, SI-7; CWE-311, CWE-345, CWE-1300.
**Decision: do not build it now. `private` data stays at home, and no page may say that protected hardware changes that.**

## 1. Question

A provider that trains a LoRA adapter can read the rows. Some processors run a virtual machine whose memory the owner of the
computer cannot read, and sign a statement about what runs in it (remote attestation). Can the LoRA service use that to let
`private` rows go to somebody else's computer?

## 2. What it would take

| Part | What exists | What is missing |
|---|---|---|
| Statement of the machine | Linux gives a program the signed report through `configfs-tsm`, with up to 64 bytes of the caller's own data ([kernel ABI](https://kernel.org/doc/Documentation/ABI/testing/configfs-tsm-report)) | The provider's data key (`nexus-distil data-key`) would have to be made inside the protected machine and its hash put into these 64 bytes, together with a number that the requester chose |
| Check at home | Libraries for the two processor makers, for example [`dcap-qvl`](https://docs.rs/crate/dcap-qvl/0.6.1) (MIT, Intel). Its page names no audit; by default it asks a third party for the maker's certificates | A new dependency per processor maker, with its own certificates, revocation lists and firmware versions to follow |
| What is allowed to run | - | A reproducible build of `nexus-runtime`, its kernel and start image, and a signed list of their measurements. The report is worthless without it: it says *which* program runs, not that the program is good |
| Graphics card | NVIDIA offers a protected mode for data centre cards ([paper on H200 with Intel TDX](https://arxiv.org/abs/2606.31408)) | Ordinary graphics cards are not part of it |

## 3. Why it does not fit this network

The makers' promise holds against software on the machine and against a cloud operator's staff at a keyboard. It does not hold
against **somebody who can open the case**, and that is exactly who a provider in this network is.

- [TEE.fail](https://thehackernews.com/2025/10/new-teefail-side-channel-attack.html?hl=da) (October 2025): a device for under 1,000
  US dollars on the DDR5 memory of a server took attestation keys from fully updated Intel machines and secrets from AMD ones.
  With such a key a machine can claim to run the right program when it does not. The same article quotes both makers: physical attacks are
  outside what these products promise, and AMD plans no repair.
- [DDRop](https://research.google/pubs/ddrop-generic-memory-interposer-attacks-on-confidential-vms-by-dropping-ddr5-writes/) (ACM CCS 2026):
  a device for under 200 US dollars, against Intel TDX, Scalable SGX and AMD SEV-SNP. The authors forged attestation reports on an
  up-to-date TDX system. They ask for stronger protection of the memory in hardware.

So a stranger with a server and a few hundred dollars can produce a valid statement for a machine that reads everything. The
requester cannot see the difference.

Two more reasons: the home computers that this network is made for do not have these processors, and an adapter can still leak
what it learned, whatever hardware made it.

## 4. Where it would help

A machine in a data centre that the requester already trusts, rented from a company with guards at the door. That is the
placement `trusted` today: named machines, sealed data, deletion after the job. Attestation would add protection against
the company's software there, and not replace the trust in the company.

## 5. When to look again

All of these, not one of them:

1. A processor maker counts an attacker with access to the memory among the ones its product protects against, and
   independent researchers fail against it for a year.
2. Hardware that people in this network own has it.
3. A reproducible build of the training program exists, so that a measurement can be compared.

Until then the rule of the record stands: `private` is only allowed with the placement `local`, checked on both sides.

## 6. What was not done

No protected machine was available, so nothing was measured: not the speed of a training inside one, not the reading of a
report. The facts above are from the linked pages, read on 2026-12-26.
