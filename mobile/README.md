# Mobile security lab

A conservative checklist for Android application security learning on a dedicated emulator or test device. Use only your own applications, deliberately vulnerable training apps, or targets covered by written authorization.

## Isolation baseline

1. Prefer an Android emulator or a dedicated test device without personal accounts, banking apps, contacts, photos, or 2FA seeds.
2. Use a disposable Google account only when the lab strictly requires Play services. Keep the lab network separate from personal devices.
3. Take an emulator snapshot or device backup before modifying boot images, trust stores, or network settings.
4. Start without root. Add instrumentation only when the learning objective requires it and document the changed trust boundary.
5. Use synthetic credentials and test data. Do not analyze unknown malware on a networked daily-use device.

## Static analysis

```bash
# Inspect metadata and decompile an authorized training APK.
apktool d training.apk -o apktool-out
jadx -d jadx-out training.apk

# Record provenance; a hash identifies the exact analyzed sample.
sha256sum training.apk
```

Review the manifest, exported components, deep links, backup policy, network security configuration, permissions, embedded endpoints, and hard-coded secrets. A decompiler view is a hypothesis source, not proof of runtime behavior.

## Dynamic analysis

Install a user CA only in the isolated lab and only when the target's network security configuration permits it. Remove it during cleanup. For applications you own, prefer a debug build with an explicit debug-only proxy configuration over bypassing production protections.

```bash
adb devices
adb install training.apk
adb shell pm list packages
adb logcat
```

When using Frida on an emulator or owned test device, match the server architecture and the Frida client version, keep the server in `/data/local/tmp`, and stop it after the session. Record versions and scripts in the lab report.

## Minimum evidence

- exact APK SHA-256, package, and version;
- device/emulator image, Android version, architecture, and root state;
- proxy and instrumentation versions;
- reproduction steps with synthetic data;
- impact, remediation, retest, and cleanup.

## Cleanup

Stop instrumentation, uninstall test apps and CA certificates, revoke test accounts, remove proxy settings, and restore the snapshot. Never reuse lab secrets elsewhere.

Use [`../docs/lab-report-template.md`](../docs/lab-report-template.md) for each exercise.
