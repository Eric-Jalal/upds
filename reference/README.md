Reference material used while writing the curated manifests in `manifests/`.

* `pike/` - copies of Pike (https://github.com/JamesWoolfenden/pike, Apache-2.0) per-resource
  permission mappings, used as one cross-check among the documentation sources.
* `check-log.json` - for each manifest, the corrections made by an independent second review
  against the provider source and the platform authorization reference, with the evidence URL
  for each correction. The counts in the accompanying paper come from this file.
* `iam-map.json` - iann0036/iam-dataset (MIT) mapping of AWS SDK methods to IAM actions, used by
  the first version of the emulator check (October 2026). `upds verify` now maps observed calls
  to permissions through the catalogs themselves.
