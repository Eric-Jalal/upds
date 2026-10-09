Reference material used while deriving the manifests.

* `pike/` - copies of Pike (https://github.com/JamesWoolfenden/pike, Apache-2.0) per-resource
  permission mappings, used as one cross-check among the documentation sources.
* `check-log.json` - for each manifest, the corrections made by an independent second review
  against the provider source and the platform authorization reference, with the evidence URL
  for each correction. The counts in the accompanying paper come from this file.
* `iam-map.json` - iann0036/iam-dataset (MIT) mapping of AWS SDK methods to IAM actions, used to
  compare observed API operations with declared permissions at the permission level.
