# env-secret-leak-checker

[![CI](https://github.com/iamumarmushtaq/env-secret-leak-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/env-secret-leak-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/env-secret-leak-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/env-secret-leak-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find leaked API keys, tokens and passwords in a project folder, with every value masked.**

Walks a project and checks `.env` files, config and source code for credentials that should not be there: cloud and SaaS keys with a known shape, private key blocks, JWTs, passwords inside connection URLs, and `password=`/`secret=`/`token=`/`api_key=` assignments whose value looks random enough to be real. It never prints a full value, only the first 4 characters and the length, so the report itself is safe to paste into a ticket. It also warns when a `.env` file is sitting in the folder without being ignored by git.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 env_secret_leak_checker.py examples/demo-project
```

More ways to use it:

```bash
python3 env_secret_leak_checker.py                        # scan the current folder
python3 env_secret_leak_checker.py ~/code/app config.yml  # folders and single files
python3 env_secret_leak_checker.py . --json               # machine-readable report
python3 env_secret_leak_checker.py --list-rules           # what it looks for
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/env-secret-leak-checker` and run `env-secret-leak-checker`.

## Sample output

```console
$ python3 env_secret_leak_checker.py examples/demo-project
examples/demo-project: scanned 5 files (skipped: 1 .secretignore)

  .env:4                url-credentials        Xk9m… (15 chars)
  .env:5                aws-access-key-id      AKIA… (20 chars)
  .env:6                aws-secret-access-key  wJal… (40 chars)
  .env:7                generic-secret         f4ke… (29 chars)  (SESSION_SECRET)
  config/settings.py:6  generic-secret         Tr0u… (21 chars)  (SMTP_PASSWORD)
  src/client.js:3       jwt                    eyJh… (106 chars)

Warnings
  env-not-ignored  .env is not ignored by any .gitignore here; add .env to .gitignore before it gets committed

6 possible secrets in 3 files. Values are masked. Rotate any real one: deleting it from the code does not un-leak it.
```

## What it looks for

- AWS access key IDs and secret access keys, GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), Slack `xox*` tokens, Stripe live keys (`sk_live_`, `rk_live_`), Google API keys (`AIza...`)
- `-----BEGIN ... PRIVATE KEY-----` blocks and JWTs
- Passwords inside connection URLs like `postgres://user:pass@host`
- Assignments to names containing `password`, `secret`, `token`, `api_key` and similar, when the value has at least `--min-entropy` bits per character (default 3.0) and is not a placeholder, an env lookup or `${VAR}`
- `.env` files that no `.gitignore` in the scanned folder ignores (checked with real gitignore rules)
- Skips `.git`, `node_modules`, virtualenvs, caches, binary files and files over `--max-bytes` (default 1 MB). Skip paths with glob lines in a `.secretignore` file, or a single line with a `# secret-ok` comment

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | No secrets and no unignored `.env` files |
| `1` | A possible secret was found, or a `.env` file is not ignored |
| `2` | A path does not exist |

## Scope

Reads files on your machine and sends nothing anywhere. Output is masked, but the files themselves still hold the secrets: rotate anything real it finds. The demo project uses AWS's published example key and clearly fake values.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## How this was made

The initial scaffold was written with AI assistance. I reviewed the code, ran the tests and checked the sample output above by hand before publishing.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
