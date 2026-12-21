# Results file (`results.json`), schema version 1

The file is the contract between the scanner and whatever shows the results (the CoreFetch catalog, the web page, another store). Fields are only ever added, never renamed.

```json
{
  "schemaVersion": 1,
  "generatedAt": "2026-12-21T12:00:00Z",
  "catalogGeneratedAt": "2026-12-21T11:30:00Z",
  "tool": "corefetch-scanner/0.1.0",
  "apps": [ { "...": "see below" } ]
}
```

`apps` is sorted by `package`, then `distribution`.

## App entry

| Field | Type | Meaning |
| --- | --- | --- |
| `package` | string | Android package name. |
| `distribution` | string | `github` or `gitlab`. `package` + `distribution` is unique. |
| `name`, `repository`, `versionName`, `releaseTag` | string | Copied from the catalog for display. |
| `apkUrl`, `apkSize` | string, integer | The file that was checked. `apkSize` is the real downloaded size. |
| `fingerprint` | string | `releaseTag`, `apkUrl` and size joined by `|`. See "Matching" below. |
| `sha256` | string | Hash of the downloaded file. Absent when the download failed. |
| `status` | string | `scanned`, `pending`, `not_found`, `too_large` or `error`. |
| `level` | string | `clean`, `low`, `medium` or `high`. Only when `status` is `scanned`. |
| `engines` | object | `malicious`, `suspicious`, `harmless`, `undetected`, `total` (integers). |
| `detections` | array | Up to 20 of `{ "engine", "category", "result" }` for engines that flagged the file. |
| `scannedAt` | string | When VirusTotal last analysed the file (UTC, ISO 8601). |
| `checkedAt` | string | When the scanner last queried VirusTotal (UTC, ISO 8601). |
| `vtUrl` | string | Link to the VirusTotal report. Always starts with `https://www.virustotal.com/gui/file/`. |
| `error` | string | Short reason, only when `status` is `error`. |

### Status

- `scanned`: VirusTotal has a finished report.
- `pending`: the file was uploaded or has no finished report yet; it is looked up again on the next run.
- `not_found`: VirusTotal has never seen the file and it was not uploaded (uploads disabled).
- `too_large`: unknown to VirusTotal and larger than the 32 MB simple upload limit.
- `error`: the download failed; it is retried on the next run.

### Grades

`level` is derived from `malicious + suspicious`: 0 is `clean`, 1 to 2 is `low`, 3 to 5 is `medium`, 6 or more is `high`. It is a heuristic, not a verdict.

## Matching with a catalog

An entry describes one specific release. A consumer must show a badge only if the entry's `fingerprint` equals the fingerprint of the catalog app it belongs to (`releaseTag|apk.download|apk.size`, using the catalog's `size` value). If it differs, the scanner has not processed the new release yet and the badge should be hidden or shown as "waiting".

Note that `apkSize` in the entry is the size the scanner downloaded; the fingerprint keeps the size the catalog declared at scan time, so compare fingerprints rather than sizes.
