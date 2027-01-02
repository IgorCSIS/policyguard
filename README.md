# PolicyGuard by Nifty Studio

Sort through security logs to find the lines that need attention, and see exactly which rule flagged each one.

**[Live site: nifty-policyguard.pages.dev](https://nifty-policyguard.pages.dev/)** · [Nifty Studio](https://niftystudio.pages.dev/)

[![PolicyGuard classifying log lines and explaining a decision](assets/screenshot.jpg)](https://nifty-policyguard.pages.dev/)

## Features

- Labels each log line as allow, alert or ignore.
- Shows the rule and reason behind every decision.
- Supports your own editable rule packs.
- Processes logs locally, from the command line or in the browser.

PolicyGuard is a defensive classifier and demonstration project. The Python version needs Python 3.10 or newer and uses only the standard library.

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

Built by Igor Lima for **[Nifty Studio](https://niftystudio.pages.dev/)**. [Get a fixed quote](https://niftystudio.pages.dev/#contact).
