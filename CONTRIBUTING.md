# Contributing

wwaa-poc is a working concept of the WWAA protocol and follows the v5.6.2 edition in part. Issues and pull requests are welcome: bug reports, places where a document's claim and its evidence disagree, and improvements that keep the protocol and application planes apart.

## Before opening a pull request

- Read `BOUNDARIES.md`. Application code under `apps/` reaches the protocol only through the Local Agent API; protocol code never names an application's domain. The boundary checks enforce this, and a change that weakens one of them will not be merged.
- `OWNERS.json` maps every path to one work package. Say which package your change belongs to.
- Run `make test` and `make docs-check`, and say in the pull request what you ran and what it printed.
- To propose a change to the specification itself, use [worldwideagent/wwaa-spec](https://github.com/worldwideagent/wwaa-spec).

## Terms

- **Licence.** Contributions are made under the Apache License 2.0, as section 5 of `LICENSE` describes.
- **Sign-off.** Every commit in a pull request must carry a sign-off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/), which certifies that you have the right to submit the work under that licence. `git commit -s` adds the line `Signed-off-by: Your Name <your e-mail>`; a GitHub noreply address is fine.
- **Existing history.** The commits made before this file was added came from the publisher. Work-package commits were written by AI coding agents (see "How this project is built" in `README.md`); many name the agent in a Co-Authored-By trailer, while some, and the merge commits, do not. None carries a sign-off.
- **AI assistance.** If an AI tool wrote part of your change, say so in a Co-Authored-By trailer. Your sign-off still certifies the whole commit.
- **Names.** See `TRADEMARKS.md`.

Security problems: see "Reporting a problem" in `SECURITY.md`.
