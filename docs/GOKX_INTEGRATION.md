# GökX AutoEncoder integration

## What was integrated

The maintainer supplied the INT8 ONNX model and states that GökX was built for X-Security
by a new Arena.ai session and is owned by Arena.ai. That provenance is recorded as a
maintainer statement, not an independent legal audit. The bundled file is
`app/src/main/assets/models/gokx_autoencoder_int8.onnx` (14,319 bytes; SHA-256:
`6be67ecdd73d5985aaf1245e5d60db3edb58f3324ec9cdd34d1d10fb55f6fb5c`). Release variants
require the pinned size and SHA-256 before creating an ONNX Runtime session. The explicit
`BuildConfig.BUILD_DEBUG` flag is true only for debug variants (including their unit and
instrumentation tests), which may bypass that SHA-256 pin for model development; every
variant still enforces the pinned 14,319-byte length, the 30 MiB maximum, and the ONNX
input/output interface. A FP32 companion was also examined but is
not bundled in this pilot.

The ONNX graph was checked with ONNX 1.17 and executed with ONNX Runtime CPU 1.20.1.
It has one float input named `input`, shape `[batch, 96]`, and one float output named
`reconstructed`, also `[batch, 96]`. “INT8” describes dynamically quantized internal
weights/operations; callers still pass 96 normalized float values. The output is a
reconstruction, not a threat label. GökX is integrated here as this AutoEncoder diagnostic,
not as an LLM or chat model.

## Runtime and scan flow

- `com.microsoft.onnxruntime:onnxruntime-android:1.20.0` is the pinned CPU runtime;
  GitHub CI confirmed this Maven artifact resolves. Upstream documentation describes
  Android CPU builds for older API levels, but the exact 1.20.0 AAR manifest/minSdk and
  API 26 behavior have not yet been inspected or device-tested. Do not treat API 26
  compatibility as certified until the AAR and API 26 emulator/device smoke test pass.
- The GökX Kotlin path makes no network request and declares no new Android permission.
  The app's existing network permission remains for its separately documented signed
  OTA channel. Upstream documents that telemetry-enabled Android AARs may add network
  permissions for the 1DS transport (see the
  [Java API build notes](https://github.com/microsoft/onnxruntime/blob/main/java/README.md)).
  The app manifest removes
  `ai.onnxruntime.TelemetryInitializer` if present, and the runtime is asked to disable
  telemetry before session creation; an instrumented test rejects any merged component
  from `ai.onnxruntime`. The actual merged manifest still needs inspection before release.
  ONNX Runtime's v1.29 release notes later introduced POSIX telemetry support for Android
  builds when enabled; do not upgrade beyond the pinned 1.20.0 without rechecking its build flags,
  native code, manifest, and device behavior
  ([release notes](https://github.com/microsoft/onnxruntime/releases/tag/v1.29.0)).
- GökX is opt-in in **Settings** and is off by default. When enabled, it runs after the
  existing signature scan for supported APKs in file, installed-app, and install-shield
  scans. Device-scan cache keys include the GökX setting, model hash, and feature-schema
  version so changing those cannot reuse stale model results. This pilot bundles one
  pinned model only; it adds neither external/SAF model import nor an in-app model
  download/update path. Keep both acquisition choices in any future model-management
  design, backed by a signed source and per-model license metadata.
- The extractor populates only values it can obtain from the parsed manifest,
  bounded ZIP samples (up to 64 KiB of `assets/` and 1 MiB of DEX data), and (for
  installed apps) existing package metadata. It does not invent runtime/EDR values.
  The demo's index names are only a provisional guide; the training-time feature
  semantics and normalization were not supplied for verification. Unknown dimensions
  are passed as zero because the graph has no mask input; the observed-feature count
  is retained to expose this gap.
- The GökX assessment record stores raw reconstruction MSE, feature coverage,
  evaluated/skipped counts, model hash, and provisional feature-schema identifier. If
  inference is unavailable, it may also store one fixed diagnostic code (native runtime,
  model/session, or inference failure); it never stores exception text or paths. It does
  not persist the feature vector, DEX bytes, file path, app label, screen text, or media,
  and GökX sends none of them. Existing X-Security scan/history records retain
  their pre-existing metadata behavior. No Dropbox uploader or model updater was added.

## Safety and calibration boundary

GökX results are `GokXAssessment` metadata, not `ThreatMatch` entries. They do not change
`ScanResult.status`, `isInfected`, AutoPilot verdicts, notifications, install decisions,
or quarantine/uninstall behavior. The UI calls the number **raw reconstruction error**
and explicitly says it is not a probability or malware verdict.

This is intentional: the supplied package does not include the training dataset, a
reproducible training pipeline, or a complete verified feature contract. The accompanying
demo README claims thresholds and validation values, but the supplied Kotlin demo also applies
`sigmoid(MSE * 100 - 5)` with those thresholds; those statements do not agree numerically.
Its extractor includes placeholder values, and its inference-error path synthesizes a
stub reconstruction. That demo code was therefore not copied. No anomaly/critical
threshold is enabled until the model owner supplies a reproducible feature schema,
calibration data, and measured false-positive results for the Android population. No
Android-device latency, battery, or memory benchmark has been run; the setting remains
off by default pending those measurements.

The current adapter is a **static APK diagnostic**, not device-wide behavior monitoring:
standard Android apps cannot inspect another app's arbitrary network traffic or private
process state. Runtime/EDR feature dimensions remain unavailable and are reported through
coverage; no broader visibility is claimed.

## Licensing and provenance

The upstream ONNX Runtime MIT notice is in
`app/src/main/assets/licenses/ONNXRUNTIME-LICENSE.txt`. This is not a completed
artifact-level license review: the exact Android 1.20.0 AAR and its bundled third-party
notices were not available for inspection in this workspace. Verify them before
redistribution or any runtime upgrade; see `THIRD_PARTY.txt`.

The maintainer states that Arena.ai owns and built the GökX model; this is recorded in
`app/src/main/assets/licenses/GOKX-MODEL-NOTICE.txt` as supplied provenance, not an
independent legal audit. No model-specific license or downstream redistribution terms
were supplied with the artifact. Ownership and the request to include it in this PR do
not by themselves choose a public license; decide and document those terms before a
release. Code, ONNX Runtime, model, and GökX branding/trademark rights remain separate
review items; no zero-risk legal conclusion is made.
