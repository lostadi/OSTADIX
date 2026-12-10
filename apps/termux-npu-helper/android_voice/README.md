# Optional Android speech bridge source

The Python transport and two Java classes are included for source and fake-test
closure. Building does not record audio or change a phone. Actual speech requires
an explicitly installed bridge, Android microphone permission and user action.

Prerequisites: JDK 17+, Android SDK platform android.jar supporting the manifest
(API 33+), aapt2, d8 and apksigner on PATH. Use a separately controlled private
signing keystore, and set OSTADIX_SIGNER_PASSWORD privately in the build environment.
The password is passed to the tools by environment reference and never printed.

```sh
python3 android_voice/build.py \
  --android-jar /path/to/android-sdk/platforms/android-37.2/android.jar \
  --keystore /private/path/voice-signing.p12
```

The build writes `android_voice/build/ostadix-voice.apk`. `--generate-key` explicitly
creates a new keystore and refuses to overwrite one; replacing an installed APK
requires the same signing identity. The build script performs no installation,
permission grants or service start. Existing tests in `test_bridge.py` and the
main `tests/` use fake transports. The unused historical `verify_stop.py`
diagnostic is excluded because it depends on a private device-specific ASR
preflight harness; no bridge/runtime/test import requires it. Its original
identity and reason for exclusion are retained in `SOURCE_PROVENANCE.json`.
