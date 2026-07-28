# Lab Journal

Worked solutions and technical notes from web application security labs, with an emphasis on **why an exploit chain works**, not just the keystrokes that solve it.

Most lab writeups are step lists that get you to a "Solved" banner. These aim to leave you able to reconstruct the attack from first principles against a target that isn't the lab.

## Contents

### PortSwigger Web Security Academy

| Lab | Topic | Tools |
|---|---|---|
| [0.CL request smuggling](./portswigger/0cl-request-smuggling.md) | HTTP desync, double-desync chain | `Burp Suite` `Turbo Intruder` |

> [Turbo Intruder](https://github.com/portswigger/turbo-intruder) is a Burp extension,
installed from the [BApp Store](https://portswigger.net/bappstore) under the Extensions tab.

## Conventions

- Lab hostnames are always redacted to `<LAB-HOST>`. No live instance identifiers are committed.
- Each entry states its **objective**, the **primitive** being abused, and the **reason** the primitive exists, in that order.
- Companion concept pieces live beside the walkthrough that needs them and are
  linked from within it, not indexed here. The index lists labs.
- Exploit scripts are included verbatim and annotated. Where a line looks like a typo but is load-bearing, it is called out explicitly.

## Scope and intended use

Everything here targets **deliberately vulnerable training environments** that explicitly permit publication of solutions, primarily the PortSwigger Web Security Academy.

Nothing in this repository is written against, or intended for use against, systems the reader does not own or hold written authorization to test. The techniques are documented because understanding them is how you defend against them.

## License

Prose and technical notes are licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code and exploit snippets are MIT. See [LICENSE](./LICENSE).

Third-party research is cited inline and remains the property of its authors.
