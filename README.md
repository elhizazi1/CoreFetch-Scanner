# CoreFetch Scanner

[العربية](README.ar.md) · [CoreFetch store](https://corefetch.siwane.xyz/)

CoreFetch Scanner checks the APKs listed in a [CoreFetch](https://github.com/elhizazi1/CoreFetch-Catalog) catalog against [VirusTotal](https://www.virustotal.com/) and publishes the results as a JSON file and a small web page.

It is a separate project on purpose: the catalog collects and classifies apps, and this tool answers a different question, "has any antivirus engine flagged this file?". The result is information for the user, not a verdict. A single detection from one engine is often a false positive, especially for apps that use powerful permissions such as Shizuku apps.

## How it works

1. It reads the catalog (`catalog.json`). It only looks at apps released on GitHub or GitLab. Apps that come from F-Droid, IzzyOnDroid or Google Play are already vetted by those platforms and are skipped.
2. For every new or changed release it downloads the APK once, computes its SHA-256 and asks VirusTotal for the report of that hash. If VirusTotal has never seen the file and it is 32 MB or smaller, it uploads it. The report is collected on a later run.
3. It writes `results.json` (see [docs/results-schema.md](docs/results-schema.md)) and a web page that shows the grades.

There is no schedule. The scan starts when the catalog publishes a change (the catalog triggers the `Scan catalog` workflow), or when you run it by hand from the Actions tab. Only new or changed releases are scanned, so a normal run needs very few requests.

### Grades

| Grade | Engines that flagged the file |
| --- | --- |
| clean | 0 |
| low | 1 to 2 |
| medium | 3 to 5 |
| high | 6 or more |

These thresholds are a heuristic. They only help to sort the list.

## Free use and VirusTotal limits

This project uses the VirusTotal public API. Its terms apply to you:

- The free key is limited to 4 requests per minute and 500 per day.
- It must not be used in commercial products or services. This tool is free and open source, intended for non-commercial use. If you want to use it commercially, you need a paid VirusTotal plan.
- Every operator uses their own API key. Never share or commit a key.

Read the current [VirusTotal terms](https://docs.virustotal.com/docs/public-vs-premium-api) before you start. The first scan of a large catalog takes several days of quota; the tool stops cleanly when the budget is used up and continues from the same place on the next run.

## Set up your own instance

1. Create a repository from this code (public, so that GitHub Pages works on the free plan).
2. Create a VirusTotal account and copy your API key.
3. In the repository: **Settings → Secrets and variables → Actions → New repository secret**, name `VT_API_KEY`.
4. **Settings → Pages → Source: GitHub Actions**.
5. Optional: add the variable `CATALOG_URL` if your catalog is not `https://corefetch.siwane.xyz/catalog.json`.
6. Open **Actions → Scan catalog → Run workflow**. Repeat on the following days until the first scan is complete.

Results are stored on the `scanner-data` branch and published to GitHub Pages.

### Run it locally

```bash
python -m unittest discover -s tests -q
python -m scanner run --dry-run                    # show the plan, no API key needed
VT_API_KEY=... python -m scanner run --limit 5     # scan five apps
```

Options: `--catalog`, `--results`, `--max-requests` (default 450), `--limit`, `--rescan-days` (default 30), `--no-upload`. Python 3.10 or newer; there are no dependencies.

## Use it with another store

Any catalog works if it is a JSON object with an `apps` list where each entry has:

```json
{ "package": "com.example.app", "name": "Example", "repository": "owner/repo",
  "releaseTag": "v1.0", "apk": { "download": "https://github.com/owner/repo/releases/download/v1.0/app.apk", "size": 123456 } }
```

Only `https://github.com/...` and `https://gitlab.com/...` download links are accepted. Everything else is skipped. The output format is described in [docs/results-schema.md](docs/results-schema.md).

## Security

- The API key is read from the `VT_API_KEY` environment variable and is never printed.
- Downloads are limited to GitHub and GitLab hosts, over HTTPS, with a size cap, and redirects to other hosts are refused.
- Downloaded files are deleted right after they are hashed or uploaded.
- Report vulnerabilities privately through GitHub's **Report a vulnerability** option.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Not affiliated with or endorsed by VirusTotal.
