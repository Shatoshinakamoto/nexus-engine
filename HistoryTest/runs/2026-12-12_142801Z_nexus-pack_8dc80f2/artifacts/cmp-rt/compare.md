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
| nexus | 556 | [0.253, 0.227] | 13433986 | True |
| repomix | 558 | [0.964, 0.961] | 15182629 | True |

Token estimate check: 3.754 characters per tokenizer token on this tree; chars/4 is off by -6.1%.
