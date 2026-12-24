# Test Data Fixtures

All files in `test_data/` are harmless, synthetic fixtures for automated and manual testing. None contain real malware or personal data.

| Path | Description |
|---|---|
| `network_samples/sample_traffic.pcap` | Synthetic 5-packet PCAP (DNS + TCP flows) |
| `network_samples/sample_empty.pcap` | Valid empty PCAP (0 packets) |
| `network_samples/sample_malformed.pcap` | Truncated/corrupted PCAP for resilience tests |
| `usb_samples/sample_usb_events.json` | Synthetic USB event fixture |
| `android_samples/sample_harmless_test.apk` | Minimal dummy APK with plain XML manifest |
| `android_samples/sample_binary_manifest.apk` | Benign APK with valid binary AXML (`RES_XML_TYPE`) manifest, dummy `classes.dex`, `lib/arm64-v8a/libsample.so`, and `META-INF/CERT.RSA` |
| `pdf_samples/sample_harmless.pdf` | Harmless PDF containing `/Author`, `/Producer`, `/OpenAction`, and `/JavaScript` tags for static extractor and YARA indicator tests |

