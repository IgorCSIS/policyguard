# PolicyGuard

[![PolicyGuard by Lima Lane](assets/readme/banner.webp)](https://nifty-policyguard.pages.dev/)

Open a server log. Each line comes back as allow, alert or ignore, with the rule that decided it in plain words.

**[Live site: nifty-policyguard.pages.dev](https://nifty-policyguard.pages.dev/)** · [Lima Lane](https://limalane.com/) · [Get a fixed quote](https://limalane.com/#contact)

## See it move

[![PolicyGuard: Step through the alerts, then see the rules behind them.](assets/readme/scroll.webp)](assets/readme/scroll.mp4)

Step through the alerts, then see the rules behind them. [Watch it in full size](assets/readme/scroll.mp4).

## Screens

![An alert with the rule that caught it, the list of rules, and the phone version](assets/readme/screens.webp)

An alert and the rule that caught it, the rules you can switch off, and the phone version.

## How it reads a line

| Answer | When |
| --- | --- |
| Allow | A rule for something you expect matches, and it beats an alert on the same line |
| Alert | A rule for something worth a look matches |
| Ignore | No rule matches, or the matching rule marks routine noise |

The rules compile into one fixed map of states, so the same log always gives the same answers. [Design notes](docs/DESIGN.md) works through an example by hand.

## Good to know

- Logs are read on your machine and never uploaded.
- The rules are one readable file you can edit, [policies/baseline.json](policies/baseline.json).
- It is a demonstration. It sorts a text file, and it cannot block or contact anyone.

The Python version needs Python 3.10 or newer and uses only the standard library.

## How to run

```bash
python -m policyguard
python -m policyguard --explain
python -m unittest discover -s tests -t .

# Browser demo
cd web && npm ci && npm run dev
```

## License

All rights reserved. See [LICENSE](LICENSE).

---

<a href="https://limalane.com/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/readme/logo-dark.svg">
    <img src="assets/readme/logo-light.svg" alt="Lima Lane" width="150">
  </picture>
</a>

Designed and built by Igor Lima in San Diego, California. [Get a fixed quote](https://limalane.com/#contact) or email [hello@limalane.com](mailto:hello@limalane.com).
