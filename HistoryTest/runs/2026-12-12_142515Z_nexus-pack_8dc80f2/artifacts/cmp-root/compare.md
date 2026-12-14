# NTI-5 pack comparison

Tools: nexus nexus 0.1.0, repomix 1.19.0

## Fixture with planted fake secrets

| Tool | Leaked (of 11) | Same bytes twice | Escape chars | Binary packed | Ignored file packed | Notice |
|---|---|---|---|---|---|---|
| nexus | 0  | True | 0 | False | False | True |
| repomix | 8 aws-access-key, openai-style-key, password-assignment, private-key-body, email, home-user-path, private-ip, ssh-key-file | True | 1 | False | False | False |

## Real tree

| Tool | Files | Seconds (run 1, run 2) | Output bytes | Same bytes twice |
|---|---|---|---|---|
| nexus | 3776 | [4.854, 2.846] | 69318501 | True |
| repomix | 16847 | [13.423, 9.333] | 156554044 | True |

Token estimate check: 3.376 characters per tokenizer token on this tree; chars/4 is off by -15.6%.
