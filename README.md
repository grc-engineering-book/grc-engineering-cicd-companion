# GRC Engineering with GitHub and CI/CD: Companion Repository

Code, configuration, figures and review answers for *GRC Engineering with GitHub and CI/CD* by Owen J. Hartley.

## Layout

| Folder | Contents |
| --- | --- |
| `chapters/` | Code for Chapters 3 to 25, one folder per chapter (`ch03`, `ch04`, ...) |
| `projects/` | The six Part VIII projects, each runnable on its own |
| `figures/` | Diagram sources (Graphviz) and rendered PNGs |
| `answers/` | Answers to the end-of-chapter review questions |
| `.github/workflows/` | CI that tests this repository on every push |

## Getting started

1. Install Git, Python 3.12 or later, and the GitHub CLI (`gh`). Chapter 3 walks through each install.
2. Fork this repository, then clone your fork.
3. Each chapter folder has its own README with prerequisites, commands and expected output.

## Security notes

- No example contains a real credential. Scripts read tokens from environment variables only.
- Third-party GitHub Actions are pinned to full commit SHAs. The version tag sits in a comment beside each pin.
- Cloud examples tell you how to tear down every resource they create.

## License

MIT. See `LICENSE`.
