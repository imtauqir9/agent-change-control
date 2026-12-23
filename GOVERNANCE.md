# Governance

Agent Change Control is a small project with one maintainer today. This file says who decides
what, how decisions are made, and how that changes as more people join.

## Roles

| Role | Who | What they can do |
|---|---|---|
| **Maintainer** | Imran ([@imtauqir9](https://github.com/imtauqir9)) | Merges pull requests, cuts releases, sets the roadmap, handles security reports and enforces the [Code of Conduct](CODE_OF_CONDUCT.md). |
| **Contributor** | Anyone who opens an issue, reviews or sends a pull request | Proposes changes, reviews others' work and takes part in discussions. |

The maintainers are listed in [MAINTAINERS.md](MAINTAINERS.md).

## How decisions are made

- **Everyday changes** (fixes, docs, new evals, small features): a maintainer reviews and merges
  once CI passes. Anyone can review.
- **Changes to the gate's guarantees** (anything in `src/acc/gate.py`, the policy rules, the
  audit log format, or what the agent is allowed to call): need an issue that explains the change
  and its effect on the [threat model](docs/threat-model.md), an eval that shows the behaviour,
  and a maintainer's approval. These are never merged by the person who wrote them once there is
  more than one maintainer.
- **Roadmap and releases**: the maintainer proposes them in an issue or in the
  [README roadmap](README.md#roadmap) and takes comments for at least a week before a minor
  release.
- **Disagreements**: discussed in the issue or pull request. With one maintainer, the maintainer
  decides and writes down why. With two or more, maintainers aim for consensus; if they can't
  reach it, a simple majority of maintainers decides.

## Becoming a maintainer

A contributor who has made several substantial, merged contributions and reviewed others' work
can be invited by the existing maintainers. New maintainers are added to
[MAINTAINERS.md](MAINTAINERS.md) in a pull request. A maintainer who steps back is moved to an
"Emeritus" list.

## Security

Security reports follow [SECURITY.md](SECURITY.md) and are never discussed in public issues
before a fix is out.

## Changing this document

Changes to this file go through a pull request and are open for comments for at least a week.
